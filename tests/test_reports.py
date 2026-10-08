import imaplib
import json
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

import support
from boxwatchr import config, database, imap, reports, rules, spam
from imapclient.response_types import Address, Envelope

import main


def make_raw(sender="bob@bad.example", subject="Cheap stuff", message_id="<r1@bad.example>"):
    name, _, host = sender.partition("@")
    raw = ("From: Bob <%s>\r\nTo: me@example.org\r\nSubject: %s\r\nMessage-ID: %s\r\n\r\nbody\r\n"
           % (sender, subject, message_id)).encode()
    envelope = Envelope(
        datetime(2026, 1, 2, 3, 4, 5), subject.encode(),
        (Address(b"Bob", None, name.encode(), host.encode()),), None, None,
        (Address(None, None, b"me", b"example.org"),), None, None, None, message_id.encode(),
    )
    return raw, envelope


class FakeClient:
    """IMAP folders in memory: {folder: {uid: (raw, envelope)}}."""

    def __init__(self, folders):
        self.folders = {name: dict(msgs) for name, msgs in folders.items()}
        self.uidvalidity = {name: 1 for name in folders}
        self.next_uid = {name: max(msgs, default=0) + 1 for name, msgs in folders.items()}
        self.selected = None
        self.moves = []

    def add(self, folder, message):
        uid = self.next_uid[folder]
        self.next_uid[folder] += 1
        self.folders[folder][uid] = message
        return uid

    def list_folders(self):
        return [((b"\\HasNoChildren",) + ((b"\\Junk",) if name == "Junk" else ()), b"/", name)
                for name in self.folders]

    def has_capability(self, cap):
        return cap == "MOVE"

    def select_folder(self, folder, readonly=False):
        self.selected = folder
        return {b"UIDVALIDITY": self.uidvalidity[folder], b"EXISTS": len(self.folders[folder])}

    def search(self, criteria):
        msgs = self.folders[self.selected]
        if criteria[0] == "ALL":
            return sorted(msgs)
        if criteria[0] == "UID":
            low, _, high = criteria[1].partition(":")
            if high != "*":
                return [int(low)] if int(low) in msgs else []
            return sorted(u for u in msgs if u >= int(low)) or sorted(msgs)[-1:]
        if criteria[0] == "HEADER":
            return [u for u, (raw, _env) in msgs.items() if ("Message-ID: %s" % criteria[2]).encode() in raw]
        raise AssertionError(criteria)

    def fetch(self, uids, items):
        out = {}
        for uid in uids:
            if uid in self.folders[self.selected]:
                raw, envelope = self.folders[self.selected][uid]
                if any("HEADER.FIELDS" in item for item in items):
                    line = next((l for l in raw.split(b"\r\n") if l.lower().startswith(b"message-id:")), b"")
                    out[uid] = {b"BODY[HEADER.FIELDS (MESSAGE-ID)]": line + b"\r\n\r\n"}
                else:
                    out[uid] = {b"BODY[]": raw, b"ENVELOPE": envelope, b"RFC822.SIZE": len(raw)}
        return out

    def move(self, uids, destination):
        for uid in uids:
            message = self.folders[self.selected].pop(uid)
            self.moves.append((self.selected, uid, destination))
            self.add(destination, message)

    def logout(self):
        pass


def account(**overrides):
    acct = dict(support.account_dict("acct"), report_spam_folder="", report_ham_folder="", report_blocklist=True)
    acct.update(overrides)
    return acct


class ReportTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self.learned = []
        self._saved = (spam.learn_spam, spam.learn_ham, imap.connect, config.DRYRUN)
        spam.learn_spam = lambda raw, email_id=None: self.learned.append(("spam", raw)) or "learned"
        spam.learn_ham = lambda raw, email_id=None: self.learned.append(("ham", raw)) or "learned"
        config.DRYRUN = False

    def tearDown(self):
        spam.learn_spam, spam.learn_ham, imap.connect, config.DRYRUN = self._saved

    def rows(self):
        database._flush(force=True)
        with database._db() as conn:
            return conn.execute("SELECT * FROM emails ORDER BY rowid").fetchall()

    def seen(self, client, uid, folder="INBOX"):
        """Let the watcher process a message, so it has an emails row."""
        saved, rules_saved = spam.check_message, rules._rules.get("acct")
        spam.check_message = lambda raw, **kw: {"score": 1.0, "action": "no action", "symbols": []}
        rules._rules["acct"] = []
        try:
            client.select_folder(folder)
            main.process_email(client, uid, client.fetch([uid], ["BODY.PEEK[]"]), account=account())
        finally:
            spam.check_message = saved
            rules._rules.pop("acct", None) if rules_saved is None else rules._rules.update(acct=rules_saved)


class FolderTests(ReportTestCase):
    def test_spam_report_learns_lists_and_moves(self):
        database.add_account_list_entry("acct", "allow_sender", "bob@bad.example")
        client = FakeClient({"INBOX": {}, "Junk": {}, "Report": {}})
        acct = account(report_spam_folder="Report")
        self.assertEqual(reports.poll_folder(client, acct, "Report", "spam", "Junk"), 0)  # baseline
        client.add("Report", make_raw())
        # No emails row yet: the watcher may still be writing it, wait a poll.
        self.assertEqual(reports.poll_folder(client, acct, "Report", "spam", "Junk"), 0)
        self.assertEqual(database.get_report_state("acct", "Report"), (1, 0))
        self.assertEqual(reports.poll_folder(client, acct, "Report", "spam", "Junk"), 1)
        self.assertEqual([kind for kind, _raw in self.learned], ["spam"])
        lists = database.get_account_lists("acct")
        self.assertEqual((lists["block_sender"], lists["allow_sender"]), (["bob@bad.example"], []))
        self.assertEqual(client.moves, [("Report", 1, "Junk")])
        [row] = self.rows()
        self.assertEqual((row["folder"], row["uid"], row["processed"]), ("Report", "1", 1))
        self.assertEqual(row["processed_notes"], "Reported as spam by user (folder).")
        self.assertEqual([(h["by"], h["action"]) for h in json.loads(row["history"])], [("user", "report_spam")])
        self.assertEqual(database.get_report_state("acct", "Report"), (1, 1))

        # Nothing new, nothing reported twice.
        self.assertEqual(reports.poll_folder(client, acct, "Report", "spam", "Junk"), 0)
        self.assertEqual(len(self.learned), 1)

    def test_no_list_change_when_turned_off(self):
        client = FakeClient({"INBOX": {1: make_raw()}, "Junk": {}, "Report": {}})
        reports.poll_folder(client, account(report_blocklist=False), "Report", "spam", "Junk")
        self.seen(client, 1)
        client.move([1], "Report")
        self.assertEqual(reports.poll_folder(client, account(report_blocklist=False), "Report", "spam", "Junk"), 1)
        self.assertEqual(database.get_account_lists("acct")["block_sender"], [])
        self.assertEqual(len(self.learned), 1)

    def test_spam_folder_skips_existing_mail_and_own_moves(self):
        client = FakeClient({"INBOX": {7: make_raw(sender="eve@evil.example", message_id="<user@x>")},
                             "Junk": {1: make_raw(message_id="<old@x>")}})
        acct = account(report_spam_folder="Junk")
        self.assertEqual(reports.poll_folder(client, acct, "Junk", "spam", "Junk"), 0)
        self.assertEqual(database.get_report_state("acct", "Junk"), (1, 1))

        # boxwatchr moved this one there itself.
        database.enqueue_email(
            uid="9", folder="INBOX", sender="bob@bad.example", recipients="me@example.org", subject="Mine",
            date_received="", message_size=1, spam_score=9.0, rule_matched=None,
            actions=[{"type": "move", "destination": "Junk"}], raw_headers="", attachments=[], processed=1,
            processed_at=support.now(), processed_notes="Moved to Junk.", email_id="moved",
            history=[{"at": support.now(), "by": "boxwatchr", "action": "move", "destination": "Junk"}],
            message_id="<moved@x>", account_id="acct", content_hash="h1")
        client.add("Junk", make_raw(message_id="<moved@x>"))
        # Seen in the inbox, then moved to Junk by the user: a report.
        self.seen(client, 7)
        client.move([7], "Junk")
        self.assertEqual(reports.poll_folder(client, acct, "Junk", "spam", "Junk"), 1)
        self.assertEqual(len(self.learned), 1)
        self.assertIn(b"<user@x>", self.learned[0][1])
        self.assertEqual(client.moves, [("INBOX", 7, "Junk")])
        self.assertEqual(database.get_account_lists("acct")["block_sender"], ["eve@evil.example"])
        self.assertEqual(database.get_report_state("acct", "Junk"), (1, 3))
        self.assertEqual(reports.poll_folder(client, acct, "Junk", "spam", "Junk"), 0)
        self.assertEqual(len(self.learned), 1)

        # Filed there by the provider, never seen by boxwatchr: never a report.
        client.add("Junk", make_raw(sender="news@shop.example", message_id="<provider@x>"))
        for _ in range(3):
            self.assertEqual(reports.poll_folder(client, acct, "Junk", "spam", "Junk"), 0)
        self.assertEqual(len(self.learned), 1)
        self.assertNotIn("news@shop.example", database.get_account_lists("acct")["block_sender"])
        self.assertEqual(database.get_report_state("acct", "Junk"), (1, 4))

    def test_first_poll_and_uidvalidity_change_start_after_existing_mail(self):
        client = FakeClient({"Junk": {}, "Archive": {i: make_raw(message_id="<a%d@x>" % i) for i in range(1, 6)}})
        acct = account(report_ham_folder="Archive")
        self.assertEqual(reports.poll_folder(client, acct, "Archive", "ham", "Junk"), 0)
        self.assertEqual(database.get_report_state("acct", "Archive"), (1, 5))
        # The server renumbered the folder: what is in it is not reported.
        client.uidvalidity["Archive"] = 2
        client.folders["Archive"] = {1: make_raw(message_id="<r2@bad.example>")}
        client.next_uid["Archive"] = 2
        self.assertEqual(reports.poll_folder(client, acct, "Archive", "ham", "Junk"), 0)
        self.assertEqual(database.get_report_state("acct", "Archive"), (2, 1))
        self.assertEqual((self.learned, client.moves), ([], []))
        self.assertEqual(database.get_account_lists("acct")["allow_sender"], [])

    def test_ham_report_goes_back_and_is_not_processed_again(self):
        # The watcher moved the message to Junk; the user reports it as ham.
        spam_check = spam.check_message
        calls = []
        spam.check_message = lambda raw, **kw: calls.append(1) or {"score": 9.0, "action": "add header", "symbols": []}
        try:
            database.insert_rule("acct", "To Junk", "all",
                                 json.dumps([{"field": "subject", "operator": "contains", "value": "cheap"}]),
                                 json.dumps([{"type": "move", "destination": "Junk"}]))
            rules.load_rules("acct")
            client = FakeClient({"INBOX": {5: make_raw()}, "Junk": {}, "NotSpam": {}})
            acct = account(report_ham_folder="NotSpam")
            reports.poll_folder(client, acct, "NotSpam", "ham", "Junk")
            client.select_folder("INBOX")
            main.process_email(client, 5, client.fetch([5], ["BODY.PEEK[]"]), account=account())
            self.assertEqual(client.moves, [("INBOX", 5, "Junk")])
            database.add_account_list_entry("acct", "block_sender", "bob@bad.example")

            client.select_folder("Junk")
            client.move([1], "NotSpam")
            self.assertEqual(reports.poll_folder(client, acct, "NotSpam", "ham", "Junk"), 1)
            self.assertEqual([kind for kind, _raw in self.learned], ["ham"])
            lists = database.get_account_lists("acct")
            self.assertEqual((lists["allow_sender"], lists["block_sender"]), (["bob@bad.example"], []))
            self.assertEqual(client.moves[-1], ("NotSpam", 1, "INBOX"))
            [row] = self.rows()
            self.assertEqual([h["action"] for h in json.loads(row["history"])], ["move", "report_ham"])
            self.assertIn("Reported as ham by user (folder).", row["processed_notes"])

            # Back in the inbox the watcher knows it and leaves it alone.
            new_uid = max(client.folders["INBOX"])
            client.select_folder("INBOX")
            main.process_email(client, new_uid, client.fetch([new_uid], ["BODY.PEEK[]"]), account=account())
            self.assertEqual(len(calls), 1)
            [row] = self.rows()
            self.assertEqual((row["folder"], row["uid"]), ("INBOX", str(new_uid)))
        finally:
            spam.check_message = spam_check
            rules._rules.pop("acct", None)


class SafetyTests(ReportTestCase):
    INJECTIONS = (
        b"Message-ID: <x@y>\r\n\tA2 DELETE INBOX\r\n",  # folded onto a second command line
        b"Message-ID: <x@y>{5}\r\n",  # an IMAP literal
        b"Message-ID: x@y\r\n",  # no angle brackets
        b"Message-ID: <x y@z>\r\n",
        b"Message-ID: <x\"@y>\r\n",
        b"Message-ID: <x%*@y>\r\n",
    )

    def test_unsafe_message_ids_are_learned_but_never_searched(self):
        self.assertEqual(imap.clean_message_id(" <a.b-c$1@x.example> "), "<a.b-c$1@x.example>")
        self.assertEqual(imap.clean_message_id("<%s@x>" % ("a" * 995)), "")
        self.assertEqual(imap.clean_message_id(None), "")
        for header in self.INJECTIONS:
            raw = b"From: a@b.example\r\n" + header + b"Subject: hi\r\n\r\nbody"
            self.assertEqual(reports._details(raw)["message_id"], "", header)
            self.assertEqual(main._message_id(rules.header_block(raw)), "", header)
            client = FakeClient({"INBOX": {1: (raw, None)}, "Junk": {}})
            searches = []
            client.search = lambda criteria, real=client.search, log=searches: log.append(criteria) or real(criteria)
            imap.connect = lambda account=None, tls_mode=None, found=client: found
            result = reports.report_raw("acct", raw, "spam")
            self.assertEqual((result["found"], result["moved_to"], result["learned"]), (False, None, "learned"))
            self.assertEqual(imap.search_message_id(client, "<x@y>{5}"), [])
            self.assertEqual((searches, client.moves), ([], []), header)

    def test_search_hit_must_match_exactly(self):
        # SEARCH HEADER matches substrings; the header of the hit decides.
        client = FakeClient({"INBOX": {3: make_raw(message_id="<r1@bad.example>.x")}, "Junk": {}})
        imap.connect = lambda account=None, tls_mode=None: client
        raw, _ = make_raw()
        client.select_folder("INBOX")
        self.assertEqual(client.search(["HEADER", "Message-ID", "<r1@bad.example>"]), [3])
        self.assertEqual(imap.search_message_id(client, "<r1@bad.example>"), [])
        result = reports.report_raw("acct", raw, "spam")
        self.assertEqual((result["found"], client.moves), (False, []))

    def test_refused_move_is_not_retried_and_lost_connection_is(self):
        client = FakeClient({"INBOX": {1: make_raw()}, "Report": {}})  # no Junk folder
        acct = account(report_spam_folder="Report")
        reports.poll_folder(client, acct, "Report", "spam", "Junk")
        self.seen(client, 1)
        client.move([1], "Report")
        real_move = client.move

        def refused(uids, destination):
            raise imaplib.IMAP4.error("NO [TRYCREATE] Mailbox doesn't exist: Junk")

        client.move = refused
        for _ in range(3):
            reports.poll_folder(client, acct, "Report", "spam", "Junk")
        [row] = self.rows()
        self.assertEqual(len(self.learned), 1)
        self.assertEqual(row["processed_notes"].count("Reported as spam"), 1)
        self.assertEqual([h["action"] for h in json.loads(row["history"])], ["report_spam"])
        self.assertEqual(database.get_report_state("acct", "Report"), (1, 1))

        # A dropped connection leaves the UID for the next poll, which only moves it.
        client.add("INBOX", make_raw(message_id="<r2@bad.example>"))
        self.seen(client, 2)
        client.select_folder("INBOX")
        real_move([2], "Report")
        client.folders["Junk"], client.next_uid["Junk"], client.uidvalidity["Junk"] = {}, 1, 1

        def dropped(uids, destination):
            raise imaplib.IMAP4.abort("socket error: EOF")

        client.move = dropped
        with self.assertRaises(imaplib.IMAP4.abort):
            reports.poll_folder(client, acct, "Report", "spam", "Junk")
        self.assertEqual(database.get_report_state("acct", "Report"), (1, 1))
        client.move = real_move
        self.assertEqual(reports.poll_folder(client, acct, "Report", "spam", "Junk"), 0)
        self.assertEqual(client.moves[-1], ("Report", 2, "Junk"))
        self.assertEqual(len(self.learned), 2)
        row = self.rows()[-1]
        self.assertEqual(row["processed_notes"].count("Reported as spam"), 1)
        self.assertEqual(database.get_report_state("acct", "Report"), (1, 2))

    def test_ham_folder_never_the_spam_folder_and_own_moves_skipped(self):
        client = FakeClient({"INBOX": {}, "Junk": {}, "Archive": {}})
        self.assertEqual(reports.poll_folder(client, account(report_ham_folder="Junk"), "Junk", "ham", "Junk"), 0)
        self.assertIsNone(database.get_report_state("acct", "Junk"))
        watcher = reports.ReportWatcher(account(report_ham_folder="Junk"))
        with mock.patch.object(reports, "_spam_folder", return_value="Junk"):
            watcher._poll(client)
        self.assertIn("is the spam folder", watcher.last_error)

        # A rule moved this one to Archive, the not-spam report folder.
        acct = account(report_ham_folder="Archive")
        reports.poll_folder(client, acct, "Archive", "ham", "Junk")
        database.enqueue_email(
            uid="9", folder="INBOX", sender="bob@bad.example", recipients="me@example.org", subject="Mine",
            date_received="", message_size=1, spam_score=1.0, rule_matched=None,
            actions=[{"type": "move", "destination": "Archive"}], raw_headers="", attachments=[], processed=1,
            processed_at=support.now(), processed_notes="Moved to Archive.", email_id="moved",
            history=[{"at": support.now(), "by": "boxwatchr", "action": "move", "destination": "Archive"}],
            message_id="<moved@x>", account_id="acct", content_hash="h1")
        client.add("Archive", make_raw(message_id="<moved@x>"))
        self.assertEqual(reports.poll_folder(client, acct, "Archive", "ham", "Junk"), 0)
        self.assertEqual((self.learned, client.moves), ([], []))
        self.assertEqual(database.get_account_lists("acct")["allow_sender"], [])

    def test_api_report_is_not_reported_again_from_the_spam_folder(self):
        client = FakeClient({"INBOX": {3: make_raw()}, "Junk": {}})
        imap.connect = lambda account=None, tls_mode=None: client
        acct = account(report_spam_folder="Junk")
        reports.poll_folder(client, acct, "Junk", "spam", "Junk")
        self.seen(client, 3)
        raw, _ = make_raw()
        reports.report_raw("acct", raw, "spam")
        self.assertEqual(reports.poll_folder(client, acct, "Junk", "spam", "Junk"), 0)
        self.assertEqual(len(self.learned), 1)
        [row] = self.rows()
        self.assertEqual(row["processed_notes"].count("Reported as spam"), 1)

    def test_round_trip_back_in_the_inbox_is_not_filtered_again(self):
        calls = []
        saved = spam.check_message
        spam.check_message = lambda raw, **kw: calls.append(1) or {"score": 1.0, "action": "no action", "symbols": []}
        self.addCleanup(setattr, spam, "check_message", saved)
        self.addCleanup(rules._rules.pop, "acct", None)
        client = FakeClient({"INBOX": {5: make_raw()}, "Junk": {}, "Report": {}, "NotSpam": {}})
        spam_acct, ham_acct = account(report_spam_folder="Report"), account(report_ham_folder="NotSpam")
        reports.poll_folder(client, spam_acct, "Report", "spam", "Junk")
        reports.poll_folder(client, ham_acct, "NotSpam", "ham", "Junk")
        rules._rules["acct"] = []
        client.select_folder("INBOX")
        main.process_email(client, 5, client.fetch([5], ["BODY.PEEK[]"]), account=account())
        client.move([5], "Report")
        self.assertEqual(reports.poll_folder(client, spam_acct, "Report", "spam", "Junk"), 1)
        client.select_folder("Junk")
        client.move([1], "NotSpam")
        self.assertEqual(reports.poll_folder(client, ham_acct, "NotSpam", "ham", "Junk"), 1)
        # A rule would move it, but it came back from a ham report.
        database.insert_rule("acct", "Cheap to Junk", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "cheap"}]),
                             json.dumps([{"type": "move", "destination": "Junk"}]))
        rules.load_rules("acct")
        new = max(client.folders["INBOX"])
        client.select_folder("INBOX")
        main.process_email(client, new, client.fetch([new], ["BODY.PEEK[]"]), account=account())
        self.assertEqual(len(calls), 1)
        self.assertEqual(client.moves[-1], ("NotSpam", 1, "INBOX"))
        [row] = self.rows()
        self.assertEqual(row["uid"], str(new))


class ApiTests(ReportTestCase):
    def test_report_by_message_id(self):
        client = FakeClient({"INBOX": {3: make_raw()}, "Junk": {}})
        imap.connect = lambda account=None, tls_mode=None: client
        raw, _envelope = make_raw()
        # Putting reported senders on the lists is off until the user turns it on.
        self.assertFalse(config.account_dict(database.get_account("acct"))["report_blocklist"])
        database.set_account_report_settings("acct", "", "", True)
        result = reports.report_raw("acct", raw, "spam")
        json.dumps(result)
        self.assertEqual((result["found"], result["moved_to"], result["learned"], result["list"]),
                         (True, "Junk", "learned", "block_sender"))
        self.assertEqual(client.moves, [("INBOX", 3, "Junk")])
        [row] = self.rows()
        self.assertEqual(row["processed_notes"], "Reported as spam by user (api).")
        self.assertEqual(row["message_id"], "<r1@bad.example>")

        result = reports.report_raw("acct", raw, "ham")
        self.assertEqual((result["found"], result["moved_to"]), (True, "INBOX"))
        self.assertEqual(database.get_account_lists("acct")["allow_sender"], ["bob@bad.example"])
        self.assertEqual(database.get_account_lists("acct")["block_sender"], [])

        # Not on the server: still learned, nothing moved.
        other, _ = make_raw(message_id="<gone@x>")
        result = reports.report_raw("acct", other, "spam")
        self.assertEqual((result["found"], result["moved_to"], result["learned"]), (False, None, "learned"))
        with self.assertRaises(ValueError):
            reports.report_raw("acct", raw, "maybe")

    def test_disabled_account_is_refused(self):
        database.update_account_enabled("acct", 0)
        raw, _ = make_raw()
        with self.assertRaises(ValueError):
            reports.report_raw("acct", raw, "spam")
        self.assertEqual(self.learned, [])

    def test_connection_failure_still_learns(self):
        def broken(account=None, tls_mode=None):
            raise OSError("no route")
        imap.connect = broken
        raw, _ = make_raw()
        result = reports.report_raw("acct", raw, "spam")
        self.assertEqual(result["learned"], "learned")
        self.assertIn("could not be moved", result["error"])


class ThreadTests(unittest.TestCase):
    def setUp(self):
        self.accounts = []
        self._saved = (config.get_all_account_dicts, reports.ReportWatcher._main)
        config.get_all_account_dicts = lambda: [dict(a) for a in self.accounts]

        def fake_main(watcher):
            watcher.state = "idle"
            watcher._stop_event.wait()

        reports.ReportWatcher._main = fake_main

    def tearDown(self):
        reports.stop_all(timeout=2)
        config.get_all_account_dicts, reports.ReportWatcher._main = self._saved

    def test_sync(self):
        self.accounts = [account(), dict(account(report_spam_folder="Report"), id="b", name="B")]
        self.assertEqual(reports.sync(), {"started": ["b"], "stopped": []})
        old = reports._watchers["b"]
        self.assertEqual(reports.sync(), {"started": [], "stopped": []})
        self.accounts[1]["report_ham_folder"] = "NotSpam"
        self.assertEqual(reports.sync(), {"started": ["b"], "stopped": ["b"]})
        deadline = time.monotonic() + 2
        while old.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(old.is_alive())
        [row] = reports.status()
        self.assertEqual(row["folders"], {"spam": "Report", "ham": "NotSpam"})
        self.assertTrue(row["alive"])
        self.accounts = []
        self.assertEqual(reports.sync(), {"started": [], "stopped": ["b"]})
        self.assertEqual(reports.status(), [])
        self.assertTrue(isinstance(reports._account_lock("b"), type(threading.Lock())))

    def test_watched_folder_is_never_a_report_folder(self):
        watcher = reports.ReportWatcher(account(report_spam_folder="INBOX", report_ham_folder="NotSpam"))
        self.assertEqual(watcher.folders(), [("ham", "NotSpam")])


if __name__ == "__main__":
    unittest.main()
