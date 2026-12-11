import json
import smtplib
import ssl
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from apprise import Apprise

import support
from boxwatchr import config, database, notify

V9_STATEMENTS = [
    """CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('webhook','ntfy','telegram','matrix','email')),
        name TEXT NOT NULL DEFAULT '', config TEXT NOT NULL DEFAULT '{}', events TEXT NOT NULL DEFAULT '[]',
        enabled INTEGER NOT NULL DEFAULT 1, last_sent_at TEXT, last_error TEXT)""",
    """CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY, at TEXT, account_id TEXT, email_id TEXT, actor TEXT, action TEXT,
        reason TEXT, details TEXT)""",
]
V9_EMAIL_COLUMNS = ["reported_at TEXT", "released_at TEXT", "quarantined_at TEXT", "shadow INTEGER NOT NULL DEFAULT 0"]


class FakeApprise:
    instances = []
    succeed = True

    def __init__(self):
        self.urls = []
        self.sent = []
        FakeApprise.instances.append(self)

    def add(self, urls):
        self.urls.extend(urls)
        return True

    def notify(self, title, body):
        self.sent.append((title, body))
        return FakeApprise.succeed


def ts(at):
    return at.strftime("%Y-%m-%d %H:%M:%S")


def channel_row(channel_id):
    with database.db_connection() as conn:
        return conn.execute("SELECT * FROM notifications WHERE id = ?", (channel_id,)).fetchone()


class NotifyTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        with database.db_connection() as conn:
            for statement in V9_STATEMENTS:
                conn.execute(statement)
            for column in V9_EMAIL_COLUMNS:
                name, declaration = column.split(" ", 1)
                database._add_column(conn, "emails", name, declaration)
            conn.commit()
        support.add_account("acc1", name="Home")
        FakeApprise.instances = []
        FakeApprise.succeed = True
        notify._held.clear()
        notify._next_allowed.clear()
        notify._stop.clear()
        while not notify._queue.empty():
            notify._queue.get_nowait()
        patches = [
            mock.patch("boxwatchr.notify.apprise.Apprise", FakeApprise),
            mock.patch("boxwatchr.blocklists.netcheck.is_local_target",
                       lambda host, port: host in ("127.0.0.1", "localhost")),
            mock.patch.object(notify, "RETRY_DELAYS", (0, 0)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def drain(self):
        while not notify._queue.empty():
            notify._hold(*notify._queue.get_nowait())


class ChannelTests(NotifyTestCase):
    def test_secrets_are_encrypted_and_masked(self):
        cid = notify.save_channel(None, "telegram", "Phone", {"bot_token": "123:ABC", "chat_id": "-100"}, ["quarantined", "bogus"])
        row = channel_row(cid)
        self.assertNotIn("123:ABC", row["config"])
        self.assertEqual(json.loads(row["events"]), ["quarantined"])
        listed = notify.channels()[0]
        self.assertEqual(listed["config"], {"chat_id": "-100"})
        self.assertEqual(listed["secrets_set"], ["bot_token"])
        self.assertTrue(listed["enabled"])

        # A blank secret keeps the stored one.
        notify.save_channel(cid, "telegram", "Phone", {"bot_token": "", "chat_id": "-200"}, ["digest"], enabled=False)
        cfg = notify._decrypt_config(channel_row(cid)["config"])
        self.assertEqual(cfg, {"bot_token": "123:ABC", "chat_id": "-200"})
        self.assertFalse(notify.channels()[0]["enabled"])

        notify.delete_channel(cid)
        self.assertEqual(notify.channels(), [])

    def test_invalid_settings(self):
        cases = [
            ("pager", {}),
            ("webhook", {}),
            ("webhook", {"url": "http://127.0.0.1:8080/hook"}),
            ("ntfy", {"server": "http://ntfy.example", "topic": "t"}),
            ("ntfy", {"server": "https://ntfy.sh"}),
            ("telegram", {"bot_token": "x"}),
            ("telegram", {"bot_token": "123:ABC?verify=no", "chat_id": "123"}),
            ("matrix", {"homeserver": "matrix.org", "room": "#r:matrix.org", "user": "bot"}),
            ("matrix", {"homeserver": "http://matrix.example", "room": "#r:matrix.example", "token": "test"}),
            ("email", {}),
        ]
        for kind, cfg in cases:
            with self.subTest(kind=kind, cfg=cfg), self.assertRaises(ValueError):
                notify.save_channel(None, kind, "x", cfg, [])

    def test_apprise_urls(self):
        url = notify._apprise_url("webhook", {"url": "https://hooks.example/in/abc?key=1"}, "quarantined", "acc1")
        self.assertTrue(url.startswith("jsons://hooks.example/in/abc?"))
        self.assertIn("-key=1", url)
        self.assertIn("%3Aevent=quarantined", url)
        self.assertEqual(notify._apprise_url("ntfy", {"server": "", "topic": "mail alerts", "token": "tk"}),
                         "ntfys://ntfy.sh/mail%20alerts?token=tk")
        self.assertEqual(notify._apprise_url("ntfy", {"server": "https://ntfy.lan:8080", "topic": "t"}),
                         "ntfys://ntfy.lan:8080/t")
        self.assertEqual(notify._apprise_url("telegram", {"bot_token": "123:ABC", "chat_id": "-100"}),
                         "tgram://123:ABC/-100")
        self.assertEqual(notify._apprise_url("matrix", {"homeserver": "https://matrix.org", "room": "#ops:matrix.org", "token": "syt"}),
                         "matrixs://syt@matrix.org/%23ops%3Amatrix.org?discovery=no")
        self.assertEqual(notify._apprise_url("matrix", {"homeserver": "matrix.lan", "room": "!r:x", "user": "bot", "password": "p@ss"}),
                         "matrixs://bot:p%40ss@matrix.lan/%21r%3Ax?discovery=no")

    def test_test_message_records_result(self):
        cid = notify.save_channel(None, "webhook", "Hook", {"url": "https://hooks.example/x"}, [])
        self.assertEqual(notify.test(cid), (True, None))
        self.assertEqual(FakeApprise.instances[-1].sent[0][0], "boxwatchr test")
        self.assertIsNotNone(channel_row(cid)["last_sent_at"])

        FakeApprise.succeed = False
        ok, error = notify.test(cid)
        self.assertFalse(ok)
        self.assertEqual(channel_row(cid)["last_error"], error)
        self.assertEqual(notify.test("nope"), (False, "Unknown channel."))

    def test_retry_until_success(self):
        cid = notify.save_channel(None, "ntfy", "Phone", {"topic": "t"}, ["job_done"])
        results = [False, True]

        def flaky(self, title, body):
            return results.pop(0)

        with mock.patch.object(FakeApprise, "notify", flaky):
            self.assertIsNone(notify._deliver_to(channel_row(cid), "t", "b"))
        self.assertEqual(results, [])
        self.assertIsNone(channel_row(cid)["last_error"])

    def test_send_mail(self):
        smtp = mock.MagicMock()
        smtp.return_value.__enter__.return_value = smtp.return_value
        config.save({"smtp_host": "smtp.example", "smtp_port": "587", "smtp_tls": "starttls",
                     "smtp_user": "bw", "smtp_password": "pw", "smtp_from": "bw@example.org"})
        with mock.patch("boxwatchr.notify.smtplib.SMTP", smtp):
            notify.send_mail("me@example.org", "Subject", "Body")
        smtp.assert_called_once_with("smtp.example", 587, timeout=notify.SMTP_TIMEOUT)
        client = smtp.return_value
        client.starttls.assert_called_once()
        context = client.starttls.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        client.login.assert_called_once_with("bw", "pw")
        message = client.send_message.call_args[0][0]
        self.assertEqual(message["To"], "me@example.org")
        self.assertEqual(message["From"], "bw@example.org")

    def test_smtp_refuses_legacy_plaintext_and_requires_starttls(self):
        config.save({"smtp_host": "smtp.example", "smtp_user": "bw", "smtp_password": "pw", "smtp_tls": "none"})
        with mock.patch.object(notify.smtplib, "SMTP") as smtp, mock.patch.object(notify.smtplib, "SMTP_SSL") as smtp_ssl:
            with self.assertRaisesRegex(notify.NotifyError, "STARTTLS or SSL"):
                notify.send_mail("test@example.org", "s", "b")
            smtp.assert_not_called()
            smtp_ssl.assert_not_called()
            config.save({"smtp_tls": "starttls"})
            client = smtp.return_value
            client.starttls.side_effect = smtplib.SMTPNotSupportedError("private diagnostic")
            with self.assertRaisesRegex(notify.NotifyError, "required STARTTLS") as caught:
                notify.send_mail("test@example.org", "s", "b")
            self.assertNotIn("private diagnostic", str(caught.exception))
            client.login.assert_not_called()
            client.send_message.assert_not_called()

    def test_send_mail_needs_settings(self):
        with self.assertRaises(notify.NotifyError):
            notify.send_mail("me@example.org", "s", "b")

    def test_send_mail_refuses_line_breaks_in_headers(self):
        config.save({"smtp_host": "smtp.example", "smtp_from": "bw@example.org"})
        with mock.patch("boxwatchr.notify.smtplib.SMTP") as smtp, self.assertRaises(notify.NotifyError):
            notify.send_mail("me@example.org", "hi\r\nBcc: victim@example.com", "b")
        smtp.assert_not_called()

    def test_apprise_follows_no_redirects(self):
        cid = notify.save_channel(None, "webhook", "Hook", {"url": "https://hooks.example/x"}, [])
        notify.test(cid)
        cid = notify.save_channel(None, "telegram", "Bot", {"bot_token": "123:ABC", "chat_id": "-100"}, [])
        notify.test(cid)
        urls = [url for instance in FakeApprise.instances[-2:] for url in instance.urls]
        self.assertEqual(len(urls), 2)
        self.assertTrue(urls[0].endswith("&verify=yes&redirect=no"))
        self.assertEqual(urls[1], "tgram://123:ABC/-100?verify=yes&redirect=no")

    def test_apprise_enforces_verified_tls_and_pins_matrix(self):
        sender = Apprise()
        with mock.patch.object(notify.apprise, "Apprise", return_value=sender), \
                mock.patch.object(sender, "notify", return_value=True):
            notify._send("webhook", {"url": "https://hooks.example/path?verify=no&redirect=yes"}, "s", "b")
            notify._send("matrix", {"homeserver": "https://matrix.example", "room": "#r:matrix.example",
                                    "user": "bot", "password": "pw"}, "s", "b")
        webhook, matrix = sender.services
        for service in (webhook, matrix):
            self.assertTrue(service.secure)
            self.assertTrue(service.verify_certificate)
            self.assertFalse(service.redirects)
        self.assertEqual(matrix.base_url, "https://matrix.example")
        self.assertFalse(matrix.discovery)


class EventTests(NotifyTestCase):
    def setUp(self):
        super().setUp()
        self.delivered = []
        patch = mock.patch.object(notify, "_deliver", lambda event, title, body, account_id=None:
                                  self.delivered.append((event, title, body, account_id)) or (1, 1))
        patch.start()
        self.addCleanup(patch.stop)

    def test_unknown_event(self):
        with self.assertRaises(ValueError):
            notify.emit("nonsense")

    def test_quarantined_is_rate_limited_with_count(self):
        for n in range(3):
            notify.emit("quarantined", "acc1", {"sender": "s%d@x.example" % n, "subject": "Win"})
        notify.emit("job_done", None, {"message": "Rescan finished"})
        self.drain()
        start = time.monotonic()
        notify._flush_due(start)
        # All three arrived before the first flush, so they go out as one message.
        self.assertEqual(sorted(d[0] for d in self.delivered), ["job_done", "quarantined"])
        quarantined = [d for d in self.delivered if d[0] == "quarantined"]
        self.assertEqual(len(quarantined), 1)
        self.assertIn("3 times", quarantined[0][1])
        self.assertIn("(Home)", quarantined[0][1])
        self.assertIn("s2@x.example", quarantined[0][2])

    def test_a_wave_holds_ten_and_counts_the_rest(self):
        for n in range(25):
            notify.emit("quarantined", "acc1", {"sender": "s%d@x.example" % n})
        self.drain()
        payloads, count = notify._held[("quarantined", "acc1")]
        self.assertEqual((len(payloads), count), (10, 25))
        notify._flush_due(time.monotonic())
        [(_event, title, body, _account)] = self.delivered
        self.assertIn("25 times", title)
        self.assertIn("s9@x.example", body)
        self.assertNotIn("s10@x.example", body)
        self.assertIn("... and 15 more", body)

    def test_no_channel_does_not_start_the_limit(self):
        with mock.patch.object(notify, "_deliver", return_value=(0, 0)):
            notify.emit("quarantined", "acc1", {"message": "nobody listens"})
            self.drain()
            start = time.monotonic()
            notify._flush_due(start)
        notify.emit("quarantined", "acc1", {"message": "channel added"})
        self.drain()
        notify._flush_due(start + 1)
        self.assertEqual([d[2] for d in self.delivered], ["channel added"])

    def test_hold_until_window_passes(self):
        notify.emit("quarantined", "acc1", {"message": "first"})
        self.drain()
        start = time.monotonic()
        notify._flush_due(start)
        self.assertEqual(len(self.delivered), 1)

        notify.emit("quarantined", "acc1", {"message": "second"})
        notify.emit("quarantined", "acc1", {"message": "third"})
        notify.emit("quarantined", "acc2", {"message": "other account"})
        self.drain()
        notify._flush_due(start + 10)
        self.assertEqual([d[3] for d in self.delivered], ["acc1", "acc2"])
        notify._flush_due(start + notify.RATE_LIMITS["quarantined"] + 1)
        self.assertEqual(len(self.delivered), 3)
        self.assertIn("2 times", self.delivered[-1][1])
        self.assertEqual(self.delivered[-1][2], "second\nthird")

    def test_thread_delivers(self):
        notify.start()
        self.addCleanup(notify.stop)
        notify.start()
        notify.emit("job_done", "acc1", {"message": "Cleanup finished"})
        deadline = time.monotonic() + 5
        while not self.delivered and time.monotonic() < deadline:
            time.sleep(0.02)
        notify.stop()
        self.assertEqual(self.delivered[0][0], "job_done")
        self.assertIsNone(notify._thread)


class DigestTests(NotifyTestCase):
    def add_email(self, email_id, sender, **columns):
        now = datetime.now(timezone.utc)
        values = {"id": email_id, "account_id": "acc1", "uid": email_id, "folder": "INBOX", "sender": sender,
                  "processed_at": ts(now - timedelta(hours=1))}
        values.update(columns)
        with database.db_connection() as conn:
            conn.execute(
                "INSERT INTO emails (%s) VALUES (%s)" % (", ".join(values), ", ".join("?" * len(values))),  # noqa: S608 - our own column names
                list(values.values()))
            conn.commit()

    def test_digest_counts(self):
        now = datetime.now(timezone.utc)
        recent = ts(now - timedelta(hours=2))
        old = ts(now - timedelta(days=3))
        self.add_email("1", "spam@a.example", quarantined_at=recent)
        self.add_email("2", "spam@a.example", quarantined_at=recent)
        self.add_email("3", "promo@b.example", quarantined_at=recent, released_at=recent)
        self.add_email("4", "x@c.example", reported_at=recent, shadow=1)
        self.add_email("5", "old@d.example", processed_at=old, quarantined_at=old)
        with database.db_connection() as conn:
            conn.execute("INSERT INTO audit (at, account_id, actor, action) VALUES (?, 'acc1', 'rule', 'move')", (recent,))
            conn.execute("INSERT INTO audit (at, account_id, actor, action) VALUES (?, 'acc1', 'user', 'release')", (recent,))
            conn.execute("INSERT INTO audit (at, account_id, actor, action) VALUES (?, 'acc1', 'rule', 'move')", (old,))
            conn.commit()

        stats = notify.digest_stats(now - timedelta(days=1))
        self.assertEqual((stats["processed"], stats["moved"], stats["released"], stats["reported"], stats["shadow"]),
                         (4, 3, 1, 1, 1))
        self.assertEqual(stats["top_senders"][0], ("spam@a.example", 2))
        self.assertEqual(dict(stats["actions"]), {"move": 1, "release": 1})

        title, body = notify.build_digest("weekly", now)
        self.assertIn("week", title)
        self.assertIn("Moved: 4", body)
        self.assertIn("old@d.example (1)", body)

    def test_digest_schedule(self):
        self.assertFalse(notify._digest_due())
        config.save({"digest_cadence": "daily"})
        self.assertFalse(notify._digest_due())
        self.assertTrue(database.get_config("digest_last_sent"))
        later = datetime.now(timezone.utc) + timedelta(days=1, minutes=1)
        self.assertTrue(notify._digest_due(later))

        sent = []
        with mock.patch.object(notify, "_deliver", lambda event, title, body, account_id=None: sent.append(event) or (1, 1)), \
                mock.patch.object(notify, "send_mail", lambda to, title, body: sent.append(to)):
            config.save({"digest_to": "me@example.org"})
            notify.send_digest()
        self.assertEqual(sent, ["digest", "me@example.org"])
        self.assertFalse(notify._digest_due())

    def test_failed_digest_waits_for_the_next_period(self):
        config.save({"digest_cadence": "daily"})
        database.set_config("digest_last_sent", "2000-01-01 00:00:00")

        def fail(to, title, body):
            raise notify.NotifyError("down")
        with mock.patch.object(notify, "_deliver", return_value=(1, 0)), mock.patch.object(notify, "send_mail", fail), \
                self.assertLogs("boxwatchr.notify", "ERROR") as logs:
            config.save({"digest_to": "me@example.org"})
            notify.send_digest()
        self.assertIn("not delivered to any channel", logs.output[-1])
        self.assertNotEqual(database.get_config("digest_last_sent"), "2000-01-01 00:00:00")


if __name__ == "__main__":
    unittest.main()
