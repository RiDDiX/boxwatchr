import json
import socket
import statistics
import threading
import time
import unittest

import requests
import support
from boxwatchr import database, detect
from boxwatchr.detect import common, senders
from test_detect_schema import make_db

RAW = (b"Received: from mail.example.org (mail.example.org [91.198.174.192]) by mx.example.com with ESMTPS\r\n"
       b"Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org;"
       b"\r\n dmarc=pass header.from=example.org\r\n"
       b"From: Alice Example <alice@example.org>\r\nTo: bob@example.com\r\nSubject: Re: Meeting next week\r\n"
       b"Message-ID: <reply1@example.org>\r\nIn-Reply-To: <orig1@example.com>\r\nMIME-Version: 1.0\r\n"
       b"Content-Type: multipart/alternative; boundary=B\r\n\r\n"
       b"--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
       b"Hi Bob, thank you for the agenda. We will be there on Tuesday and you can send the notes to me.\r\n"
       b"--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi Bob, thank you for the agenda.</p>\r\n--B--\r\n")


def context(**changes):
    ctx = {
        "account": {"id": "acc", "username": "bob@bobcorp.example", "authserv_id": "mx.example.com",
                    "own_domains": '["bobcorp.example"]'},
        "raw_message": RAW,
        "headers": {},
        "sender": "alice@example.org",
        "sender_display_name": "Alice Example",
        "recipients": ["bob@example.com"],
        "attachments": [],
        "url_hosts": [],
        "rspamd_symbols": ["R_SPF_ALLOW"],
        "spam_score": 0.5,
    }
    ctx.update(changes)
    return ctx


class NoNetwork:
    """Fails the test when anything opens a socket or an HTTP request."""

    def __enter__(self):
        self._orig = (socket.socket, socket.create_connection, requests.get, requests.post, requests.request)

        def refuse(*args, **kwargs):
            raise AssertionError("network used")
        socket.socket = socket.create_connection = refuse
        requests.get = requests.post = requests.request = refuse
        return self

    def __exit__(self, *exc):
        socket.socket, socket.create_connection, requests.get, requests.post, requests.request = self._orig
        return False


class FieldTests(unittest.TestCase):
    def test_registry(self):
        names = [name for name, _kind, _label in detect.FIELDS]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names), set(detect.DEFAULTS))
        self.assertTrue(all(kind in ("text", "bool", "number") for _n, kind, _l in detect.FIELDS))
        self.assertTrue(all(label for _n, _k, label in detect.FIELDS))
        fields = detect.rule_fields()
        self.assertEqual(fields, detect.FIELDS)
        fields.append(("x", "text", "X"))
        self.assertNotIn(("x", "text", "X"), detect.FIELDS)

    def test_contract_names(self):
        self.assertEqual({name for name, _k, _l in detect.FIELDS}, {
            "sender_first_seen_days", "sender_message_count", "sender_is_new", "sender_in_contacts",
            "sender_lookalike_of_contact", "display_name_impersonates_contact", "display_name_impersonates_own",
            "domain_lookalike_of_own", "domain_age_days", "domain_is_new", "auth_spf", "auth_dkim", "auth_dmarc",
            "own_domain_unauthenticated", "sending_country", "sending_asn", "language", "html_smuggling",
            "qr_code_url", "qr_code_host", "encrypted_archive", "archive_password_in_body", "archive_scan_result",
            "attachment_hash_verdict", "is_bounce", "backscatter", "thread_hijack", "ocr_text_hit", "llm_verdict",
            "llm_reason"})


class EnrichTests(unittest.TestCase):
    def setUp(self):
        make_db()

    def tearDown(self):
        support.drain_logs()

    def assert_types(self, result):
        kinds = {"text": str, "bool": bool, "number": int}
        for name, kind, _label in detect.FIELDS:
            self.assertIs(type(result[name]), kinds[kind], name)
        json.dumps(result)

    def test_empty_context_gives_defaults(self):
        with NoNetwork():
            self.assertEqual(detect.enrich({}), detect.DEFAULTS)
            self.assertEqual(detect.enrich(None), detect.DEFAULTS)
            self.assertEqual(detect.enrich({"raw_message": 12345, "account": "junk"}), detect.DEFAULTS)
            self.assertEqual(detect.enrich({"raw_message": b"\xff\xfe garbage \x00"})["language"], "")

    def test_full_field_set_with_optional_checks_off(self):
        with NoNetwork():
            result = detect.enrich(context())
        self.assert_types(result)
        self.assertEqual(set(result), set(detect.DEFAULTS))
        expected = dict(detect.DEFAULTS, sender_first_seen_days=0, sender_is_new=True, auth_spf="pass",
                        auth_dkim="pass", auth_dmarc="pass", language="en", thread_hijack=False)
        self.assertEqual(result, expected)

    def test_known_contact_and_hijack(self):
        senders.record("acc", "alice@example.org", "Alice Example")
        senders.add_trusted("acc", "alice@example.org", "Alice Example")
        with database.db_connection() as conn:
            conn.execute("INSERT INTO sent_index (account_id, message_id) VALUES ('acc', '<other@example.com>')")
            conn.commit()
        result = detect.enrich(context())
        self.assertEqual((result["sender_is_new"], result["sender_message_count"], result["sender_in_contacts"]),
                         (False, 1, True))
        self.assertTrue(result["thread_hijack"])
        spoof = detect.enrich(context(sender="alice@examp1e.org"))
        self.assertEqual(spoof["sender_lookalike_of_contact"], "alice@example.org")
        self.assertEqual(spoof["display_name_impersonates_contact"], "alice@example.org")

    def test_failing_check_is_isolated_and_logged_once(self):
        warnings = []
        orig_steps, orig_warning = detect._STEPS, common.logger.warning
        common._warned.pop("broken", None)

        def broken(ctx, mail):
            raise RuntimeError("boom")
        detect._STEPS = (("broken", broken),) + orig_steps
        common.logger.warning = lambda message, *args: warnings.append(message % args)
        try:
            first = detect.enrich(context())
            detect.enrich(context())
        finally:
            detect._STEPS, common.logger.warning = orig_steps, orig_warning
        self.assertEqual(first["auth_dmarc"], "pass")
        self.assertEqual(warnings, ["Detection check broken failed: boom"])

    def test_wrong_value_types_are_coerced(self):
        orig = detect._STEPS
        detect._STEPS = (("odd", lambda ctx, mail: {"domain_age_days": "12", "is_bounce": 1, "nope": 3}),)
        try:
            result = detect.enrich(context())
        finally:
            detect._STEPS = orig
        self.assertEqual((result["domain_age_days"], result["is_bounce"]), (12, True))
        self.assertNotIn("nope", result)
        detect._STEPS = (("bad", lambda ctx, mail: {"domain_age_days": None}),)
        try:
            self.assertEqual(detect.enrich(context())["domain_age_days"], -1)
        finally:
            detect._STEPS = orig

    def test_threads(self):
        expected = detect.enrich(context())
        results, errors = [], []

        def run():
            try:
                for _ in range(10):
                    results.append(detect.enrich(context()))
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)
        threads = [threading.Thread(target=run) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 80)
        self.assertTrue(all(r == expected for r in results))

    def test_fast_with_optional_checks_off(self):
        detect.enrich(context())
        timings = []
        with NoNetwork():
            for _ in range(30):
                started = time.perf_counter()
                detect.enrich(context())
                timings.append(time.perf_counter() - started)
        self.assertLess(statistics.median(timings), 0.005)


class CommonTests(unittest.TestCase):
    def test_warn_once(self):
        calls = []
        orig = common.logger.warning
        common.logger.warning = lambda message, *args: calls.append(message % args)
        try:
            common._warned.pop("t1", None)
            common._warned.pop("t2", None)
            common.warn_once("t1", "a %s", 1)
            common.warn_once("t1", "a %s", 2)
            common.warn_once("t2", "b")
            common._warned["t1"] -= common._WARN_EVERY + 1
            common.warn_once("t1", "a %s", 3)
        finally:
            common.logger.warning = orig
        self.assertEqual(calls, ["a 1", "b", "a 3"])

    def test_own_domains(self):
        self.assertEqual(common.own_domains({"own_domains": '["Example.com", "@corp.example"]', "username": "me@x.org"}),
                         {"example.com", "corp.example", "x.org"})
        self.assertEqual(common.own_domains({"own_domains": "a.example, b.example", "username": "plain"}),
                         {"a.example", "b.example"})
        self.assertEqual(common.own_domains({}), set())

    def test_header_fallback_without_raw_message(self):
        mail = common.Mail({"headers": {"received": "from a\n by b\nfrom c by d"}})
        self.assertEqual(mail.header_all("Received"), ["from a by b", "from c by d"])
        self.assertEqual(mail.header("Subject"), "")
        self.assertEqual((mail.text, mail.html, mail.parts), ("", [], []))

    def test_html_to_text(self):
        html = "<p>Hi &amp; <b>you</b></p><script>var x = '<p>no</p>';</script><STYLE>p {}</STYLE>there<br>now"
        self.assertEqual(common.html_to_text(html), "Hi & you there now")
        self.assertEqual(common.html_to_text("a < b <!-- c --> d<script>e"), "a < b d e")
        self.assertIn("visible", common.html_to_text("<script>x" + "visible"))
        self.assertEqual(common.html_to_text("<script>x</script>visible"), "visible")

    def test_html_to_text_is_linear(self):
        for html in ("<" * 200000, "<script " * 25000, "<script>" + "x" * 200000):
            started = time.monotonic()
            common.html_to_text(html)
            self.assertLess(time.monotonic() - started, 5)

    def test_registrable_and_days(self):
        self.assertEqual(common.registrable("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(common.registrable("localhost"), "localhost")
        self.assertEqual(common.days_since("not a date"), -1)
        self.assertEqual(common.days_since(common.now_text()), 0)


if __name__ == "__main__":
    unittest.main()
