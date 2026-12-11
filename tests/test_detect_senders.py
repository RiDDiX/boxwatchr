import json
import unittest

import requests
import support
from boxwatchr import database
from boxwatchr.detect import senders
from boxwatchr.detect.common import Mail
from test_detect_schema import make_db

ACCOUNT = {"id": "acc", "username": "me@example.com"}


def mail(sender, name=""):
    return Mail({"account": ACCOUNT, "sender": sender, "sender_display_name": name,
                 "raw_message": b"Subject: x\r\n\r\nbody"})


class FakeClient:
    def __init__(self, folders, messages):
        self.folders = folders
        self.messages = messages
        self.selected = []
        self.fetches = 0
        self.searches = []

    def list_folders(self):
        return self.folders

    def select_folder(self, folder, readonly=False):
        self.selected.append((folder, readonly))

    def search(self, criteria):
        self.searches.append(criteria)
        return list(self.messages)

    def fetch(self, uids, items):
        self.fetches += 1
        return {uid: {b"SEQ": uid, items[0].replace(b".PEEK", b""): self.messages[uid]} for uid in uids}


class Job:
    def __init__(self, cancel_after=None):
        self.calls = []
        self.cancel_after = cancel_after

    def progress(self, done, total):
        self.calls.append((done, total))

    def cancelled(self):
        return self.cancel_after is not None and len(self.calls) > self.cancel_after


class FakeResponse:
    def __init__(self, status, body=b"", reason="OK"):
        self.status_code = status
        self.reason = reason
        self.body = body

    def iter_content(self, size):
        for start in range(0, len(self.body), size):
            yield self.body[start:start + size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def multistatus(*responses):
    return ('<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">%s'
            "</d:multistatus>" % "".join(responses)).encode("utf-8")


def card_response(vcard):
    return ("<d:response><d:href>/c/1.vcf</d:href><d:propstat><d:prop><card:address-data>%s"
            "</card:address-data></d:prop></d:propstat></d:response>" % vcard)


class HistoryTests(unittest.TestCase):
    def setUp(self):
        make_db()

    def test_record_counts_and_merges_names(self):
        self.assertIsNone(senders.history("acc", "A@Example.org"))
        senders.record("acc", "A@Example.org", "Anna", ip="203.0.113.5")
        senders.record("acc", "a@example.org", "Anna B", spam=True)
        senders.record("acc", "a@example.org", "Anna")
        row = senders.history("acc", "a@example.org")
        self.assertEqual(row["count"], 3)
        self.assertEqual(row["spam_count"], 1)
        self.assertEqual(row["display_names"], ["Anna", "Anna B"])
        self.assertEqual(row["last_ip"], "203.0.113.5")
        self.assertEqual(row["domain"], "example.org")
        self.assertIsNone(senders.history("other", "a@example.org"))

    def test_record_ignores_bad_input(self):
        senders.record("", "a@example.org")
        senders.record("acc", "not an address")
        with database.db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM senders").fetchone()[0], 0)

    def test_enrich_new_and_known_sender(self):
        self.assertEqual(senders.enrich({}, mail("new@example.org")), {
            "sender_first_seen_days": 0, "sender_message_count": 0, "sender_is_new": True,
            "sender_in_contacts": False})
        senders.record("acc", "old@example.org")
        with database.db_connection() as conn:
            conn.execute("UPDATE senders SET first_seen = '2020-01-01 00:00:00'")
            conn.commit()
        senders.add_trusted("acc", "old@example.org", "Old Friend")
        result = senders.enrich({}, mail("Old@Example.org"))
        self.assertGreater(result["sender_first_seen_days"], 1000)
        self.assertEqual(result["sender_message_count"], 1)
        self.assertFalse(result["sender_is_new"])
        self.assertTrue(result["sender_in_contacts"])

    def test_enrich_without_sender(self):
        self.assertEqual(senders.enrich({}, mail("")), {})


class TrustedTests(unittest.TestCase):
    def setUp(self):
        make_db()

    def test_add_list_remove(self):
        senders.add_trusted("acc", "Boss@Example.com", "The Boss")
        self.assertEqual(senders.contacts("acc"), {"boss@example.com": "The Boss"})
        self.assertEqual(senders.trusted("acc"), {"boss@example.com"})
        row = senders.list_trusted("acc")[0]
        self.assertEqual((row["source"], row["domain"]), ("manual", "example.com"))
        senders.remove_trusted("acc", "boss@example.com")
        self.assertEqual(senders.contacts("acc"), {})
        with self.assertRaises(ValueError):
            senders.add_trusted("acc", "nobody")
        with self.assertRaises(ValueError):
            senders.add_trusted("acc", "a@b.c", source="web")

    def test_first_name_stays_and_manual_wins(self):
        with database.db_connection() as conn:
            senders._store_trusted(conn, "acc", {"x@example.com": ""}, "sent")
            senders._store_trusted(conn, "acc", {"x@example.com": "From Book"}, "carddav")
            senders._store_trusted(conn, "acc", {"x@example.com": "Other"}, "carddav")
            conn.commit()
        self.assertEqual(senders.contacts("acc"), {"x@example.com": "From Book"})
        self.assertEqual(senders.list_trusted("acc")[0]["source"], "sent")
        senders.add_trusted("acc", "x@example.com", "Mine")
        row = senders.list_trusted("acc")[0]
        self.assertEqual((row["display_name"], row["source"]), ("Mine", "manual"))


class SentScanTests(unittest.TestCase):
    def setUp(self):
        make_db()

    def test_find_sent_folder(self):
        client = FakeClient([((b"\\HasNoChildren",), b"/", "INBOX"), ((b"\\Sent",), b"/", "Gesendet")], {})
        self.assertEqual(senders.find_sent_folder(ACCOUNT, client), "Gesendet")
        self.assertEqual(senders.find_sent_folder(dict(ACCOUNT, sent_folder="Mine"), client), "Mine")
        client = FakeClient([((), b".", "INBOX"), ((), b".", "INBOX.Sent")], {})
        self.assertEqual(senders.find_sent_folder(ACCOUNT, client), "INBOX.Sent")
        self.assertIsNone(senders.find_sent_folder(ACCOUNT, FakeClient([((), b"/", "INBOX")], {})))

    def test_parse_sent_headers(self):
        block = (b"Message-ID: <m1@example.com>\r\nDate: Tue, 06 Oct 2026 10:00:00 +0200\r\n"
                 b"To: =?utf-8?q?J=C3=BCrgen_M=C3=BCller?= <JM@Example.org>, me@example.com\r\n"
                 b"Cc: \"Doe, Jane\" <jane@example.net>\r\nBcc: hidden@example.net\r\n\r\n")
        message_id, sent_at, recipients = senders.parse_sent_headers(block, own={"me@example.com"})
        self.assertEqual(message_id, "<m1@example.com>")
        self.assertEqual(sent_at, "2026-10-06 08:00:00")
        self.assertEqual(recipients, {"jm@example.org": "Jürgen Müller", "jane@example.net": "Doe, Jane",
                                      "hidden@example.net": ""})

    def test_scan_fills_sent_index_and_contacts(self):
        messages = {
            uid: b"Message-ID: <m%d@example.com>\r\nDate: Tue, 06 Oct 2026 10:00:00 +0000\r\n"
                 b"To: Friend <friend@example.org>\r\n\r\n" % uid
            for uid in range(1, 251)
        }
        messages[7] = b"To: Other <other@example.net>, me@example.com\r\n\r\n"
        client = FakeClient([((b"\\Sent",), b"/", "Sent")], messages)
        job = Job()
        result = senders.scan_sent_folder(ACCOUNT, client, job)
        self.assertEqual(result, {"folder": "Sent", "messages": 250, "contacts": 2})
        self.assertEqual(client.selected, [("Sent", True)])
        self.assertEqual(client.searches, [["ALL", "UNDELETED"]])
        self.assertEqual(client.fetches, 2)
        self.assertEqual(job.calls, [(0, 250), (200, 250), (250, 250)])
        with database.db_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sent_index").fetchone()[0], 249)
            row = conn.execute("SELECT * FROM sent_index WHERE message_id = '<m1@example.com>'").fetchone()
        self.assertEqual(json.loads(row["recipients"]), ["friend@example.org"])
        self.assertEqual(row["sent_at"], "2026-10-06 10:00:00")
        self.assertEqual(senders.contacts("acc"), {"friend@example.org": "Friend", "other@example.net": "Other"})
        # A second run adds nothing twice.
        senders.scan_sent_folder(ACCOUNT, client)
        self.assertEqual(len(senders.contacts("acc")), 2)

    def test_scan_stops_when_cancelled(self):
        messages = {uid: b"Message-ID: <c%d@x>\r\nTo: a@example.org\r\n\r\n" % uid for uid in range(1, 501)}
        client = FakeClient([((b"\\Sent",), b"/", "Sent")], messages)
        result = senders.scan_sent_folder(ACCOUNT, client, Job(cancel_after=1))
        self.assertEqual(result["messages"], 200)

    def test_scan_without_sent_folder(self):
        client = FakeClient([((), b"/", "INBOX")], {})
        self.assertEqual(senders.scan_sent_folder(ACCOUNT, client)["folder"], None)


class CardDavTests(unittest.TestCase):
    def setUp(self):
        make_db()
        self._orig = (senders.requests.request, senders.netcheck.is_local_target)
        senders.netcheck.is_local_target = lambda host, port: False
        self.calls = []
        self.responses = []

    def tearDown(self):
        senders.requests.request, senders.netcheck.is_local_target = self._orig

    def serve(self, *responses):
        self.responses = list(responses)

        def request(method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            response = self.responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        senders.requests.request = request

    def test_parse_vcards(self):
        text = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Doe\\, Jane\r\nitem1.EMAIL;TYPE=INTERNET:Jane@Example.org\r\n"
                "EMAIL:jane.doe@exam\r\n ple.net\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:No Mail\r\nEND:VCARD\r\n"
                "BEGIN:VCARD\r\nEMAIL:mailto:solo@example.com\r\nEND:VCARD\r\n")
        self.assertEqual(senders.parse_vcards(text), {
            "jane@example.org": "Doe, Jane", "jane.doe@example.net": "Doe, Jane", "solo@example.com": ""})

    def test_import_report(self):
        vcard = "BEGIN:VCARD&#13;\nFN:Max Mustermann&#13;\nEMAIL:max@example.de&#13;\nEND:VCARD&#13;\n"
        self.serve(FakeResponse(207, multistatus(card_response(vcard))))
        result = senders.import_carddav(ACCOUNT, "https://dav.example.org/book/", "u", "p")
        self.assertEqual(result, {"contacts": 1})
        self.assertEqual(senders.contacts("acc"), {"max@example.de": "Max Mustermann"})
        method, url, kwargs = self.calls[0]
        self.assertEqual((method, kwargs["headers"]["Depth"], kwargs["allow_redirects"]), ("REPORT", "1", False))
        self.assertEqual(kwargs["auth"], ("u", "p"))
        self.assertEqual(senders.list_trusted("acc")[0]["source"], "carddav")

    def test_import_finds_books_below_a_home(self):
        books = multistatus(
            "<d:response><d:href>/home/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/>"
            "</d:resourcetype></d:prop></d:propstat></d:response>",
            "<d:response><d:href>/home/contacts/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/>"
            "<card:addressbook/></d:resourcetype></d:prop></d:propstat></d:response>",
        )
        vcard = "BEGIN:VCARD\nFN:A\nEMAIL:a@example.org\nEND:VCARD\n"
        self.serve(FakeResponse(400, reason="Bad Request"), FakeResponse(207, books),
                   FakeResponse(207, multistatus(card_response(vcard))))
        job = Job()
        self.assertEqual(senders.import_carddav(ACCOUNT, "https://dav.example.org/home/", "", "", job),
                         {"contacts": 1})
        self.assertEqual([c[0] for c in self.calls], ["REPORT", "PROPFIND", "REPORT"])
        self.assertEqual(self.calls[2][1], "https://dav.example.org/home/contacts/")
        self.assertIsNone(self.calls[2][2]["auth"])
        self.assertEqual(job.calls, [(0, 1), (1, 1)])

    def test_refuses_local_targets_and_bad_urls(self):
        senders.netcheck.is_local_target = lambda host, port: True
        self.serve()
        with self.assertRaises(ValueError):
            senders.import_carddav(ACCOUNT, "https://127.0.0.1/", "", "")
        with self.assertRaisesRegex(ValueError, "https://"):
            senders.import_carddav(ACCOUNT, "http://dav.example.org/", "u", "p")
        with self.assertRaises(ValueError):
            senders.import_carddav(ACCOUNT, "file:///etc/passwd", "", "")
        self.assertEqual(self.calls, [])

    def test_book_discovery_keeps_credentials_on_the_configured_origin(self):
        books = multistatus(
            "<d:response><d:href>https://other.example/book</d:href><d:propstat><d:prop>"
            "<d:resourcetype><card:addressbook/></d:resourcetype></d:prop></d:propstat></d:response>",
        )
        self.serve(FakeResponse(400), FakeResponse(207, books))
        with self.assertRaisesRegex(ValueError, "different origin"):
            senders.import_carddav(ACCOUNT, "https://dav.example.org/", "u", "p")
        self.assertEqual([url for _, url, _ in self.calls], ["https://dav.example.org/"] * 2)

    def test_refuses_doctype(self):
        evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><d:multistatus xmlns:d="DAV:"/>'
        self.serve(FakeResponse(207, evil), FakeResponse(207, evil))
        with self.assertRaises(ValueError):
            senders.import_carddav(ACCOUNT, "https://dav.example.org/", "", "")

    def test_refuses_utf16(self):
        evil = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x [<!ENTITY a "aaaa">]><d:multistatus xmlns:d="DAV:"/>'
        for body in (evil.encode("utf-16"), evil.encode("utf-16-le"), evil.encode("utf-32"), b"  junk <x/>"):
            with self.assertRaises(ValueError, msg=body[:8]):
                senders._multistatus(body)
        self.assertEqual(senders._multistatus(b'\xef\xbb\xbf\n<d:multistatus xmlns:d="DAV:"/>').tag,
                         "{DAV:}multistatus")

    def test_network_error_is_a_value_error(self):
        self.serve(requests.ConnectionError("down"))
        with self.assertRaises(ValueError) as caught:
            senders.import_carddav(ACCOUNT, "https://dav.example.org/", "", "")
        self.assertIn("ConnectionError", str(caught.exception))
        support.drain_logs()

    def test_auth_failure_is_reported(self):
        self.serve(FakeResponse(401, reason="Unauthorized"), FakeResponse(401, reason="Unauthorized"))
        with self.assertRaises(ValueError) as caught:
            senders.import_carddav(ACCOUNT, "https://dav.example.org/", "u", "bad")
        self.assertIn("401", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
