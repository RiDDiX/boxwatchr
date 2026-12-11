import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import support
from boxwatchr import audit, config, database, newsletters, notify

V9_STATEMENTS = [
    """CREATE TABLE IF NOT EXISTS newsletter_senders (
        account_id TEXT NOT NULL, list_id TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL, name TEXT,
        count INTEGER NOT NULL DEFAULT 0, unread INTEGER NOT NULL DEFAULT 0, last_seen TEXT,
        unsubscribe_http TEXT, unsubscribe_mailto TEXT, one_click INTEGER NOT NULL DEFAULT 0, status TEXT,
        PRIMARY KEY (account_id, list_id, sender))""",
]
V9_COLUMNS = [
    ("emails", "is_newsletter", "INTEGER NOT NULL DEFAULT 0"),
    ("emails", "list_id", "TEXT"),
    ("accounts", "trash_folder", "TEXT"),
    ("accounts", "shadow", "INTEGER NOT NULL DEFAULT 0"),
]

NEWSLETTER = (
    "From: \"Shop News\" <news@shop.example>\r\n"
    "To: me@example.org\r\n"
    "Subject: Deals\r\n"
    "List-Id: Shop Weekly <weekly.shop.example>\r\n"
    "List-Unsubscribe: <mailto:leave@shop.example?subject=unsub%20me>, <https://shop.example/u/123>\r\n"
    "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    "\r\n"
)


class FakeResponse:
    def __init__(self, status, location=None):
        self.status_code = status
        self.headers = {"Location": location} if location else {}
        self.is_redirect = location is not None


class FakeClient:
    def __init__(self, present, capabilities=("MOVE",), uidvalidity=7, flags=None):
        self.present = set(present)
        self.capabilities = set(capabilities)
        self.uidvalidity = uidvalidity
        self.flags = flags or {}
        self.selected = []
        self.moved = []
        self.copied = []
        self.flagged = []
        self.expunged = False

    def select_folder(self, folder, readonly=False):
        self.selected.append((folder, readonly))
        return {b"UIDVALIDITY": self.uidvalidity}

    def fetch(self, uids, items):
        if items == ["FLAGS"]:
            return {uid: {b"FLAGS": self.flags.get(uid, ())} for uid in uids if uid in self.present}
        return {uid: {b"RFC822.SIZE": 1000} for uid in uids if uid in self.present}

    def has_capability(self, name):
        return name in self.capabilities

    def move(self, uids, folder):
        self.moved.append((list(uids), folder))

    def copy(self, uids, folder):
        self.copied.append((list(uids), folder))

    def add_flags(self, uids, flags):
        self.flagged.append((list(uids), list(flags)))

    def expunge(self, *args):
        self.expunged = True


class GoneFolderClient(FakeClient):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.fetched = []

    def select_folder(self, folder, readonly=False):
        if folder == "Gone":
            raise RuntimeError("no such folder")
        return super().select_folder(folder, readonly)

    def fetch(self, uids, items):
        self.fetched.extend(uids)
        return super().fetch(uids, items)


def ts(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


class NewsletterTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        with database.db_connection() as conn:
            for statement in V9_STATEMENTS:
                conn.execute(statement)
            for table, column, declaration in V9_COLUMNS:
                database._add_column(conn, table, column, declaration)
            conn.commit()
        support.add_account("acc1")
        self.orig_dryrun = config.DRYRUN
        config.DRYRUN = False
        patch = mock.patch("boxwatchr.blocklists.netcheck.is_local_target",
                           lambda host, port: host in ("127.0.0.1", "localhost"))
        patch.start()
        self.addCleanup(patch.stop)
        # URLs from mail must resolve to public addresses only.
        patch = mock.patch("boxwatchr.blocklists.netcheck.is_public_target",
                           lambda host, port: host not in ("127.0.0.1", "localhost", "nas.lan", "192.168.1.20"))
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        config.DRYRUN = self.orig_dryrun

    def add_email(self, uid, days_ago, headers=NEWSLETTER, folder="INBOX", uidvalidity=7, sender="news@shop.example"):
        with database.db_connection() as conn:
            conn.execute(
                "INSERT INTO emails (id, account_id, uid, folder, sender, raw_headers, processed_at, date_received,"
                " uidvalidity, is_newsletter, message_size) VALUES (?, 'acc1', ?, ?, ?, ?, ?, ?, ?, 1, 900)",
                ("e%s" % uid, str(uid), folder, sender, headers, ts(0), ts(days_ago), uidvalidity),
            )
            conn.commit()

    def sender_row(self, list_id="weekly.shop.example", sender="news@shop.example"):
        with database.db_connection() as conn:
            return conn.execute(
                "SELECT * FROM newsletter_senders WHERE account_id = 'acc1' AND list_id = ? AND sender = ?",
                (list_id, sender)).fetchone()


class ClassifyTests(NewsletterTestCase):
    def test_list_headers(self):
        info = newsletters.classify(NEWSLETTER)
        self.assertEqual(info["list_id"], "weekly.shop.example")
        self.assertEqual(info["sender"], "news@shop.example")
        self.assertEqual(info["name"], "Shop Weekly")
        self.assertEqual(info["unsubscribe_http"], "https://shop.example/u/123")
        self.assertEqual(info["unsubscribe_mailto"], "mailto:leave@shop.example?subject=unsub%20me")
        self.assertTrue(info["one_click"])
        self.assertTrue(info["is_newsletter"])

    def test_parsed_dict_and_fingerprints(self):
        info = newsletters.classify({"From": "Promo <p@esp.example>", "Precedence": "bulk"})
        self.assertTrue(info["is_newsletter"])
        self.assertEqual(info["list_id"], "")
        self.assertFalse(info["one_click"])
        self.assertTrue(newsletters.classify({"from": "a@b.example", "x-mc-user": "abc"})["is_newsletter"])
        plain = newsletters.classify({"from": "friend@b.example", "subject": "hi"})
        self.assertFalse(plain["is_newsletter"])
        # One-click needs an http(s) target, not only the Post header.
        info = newsletters.classify({"list-unsubscribe": "<mailto:x@y.example>",
                                     "list-unsubscribe-post": "List-Unsubscribe=One-Click"})
        self.assertFalse(info["one_click"])

    def test_upsert_counts_and_unread(self):
        row = {"account_id": "acc1", "sender": "news@shop.example", "raw_headers": NEWSLETTER, "processed_at": ts(1)}
        self.assertIsNotNone(newsletters.upsert(row, flags=(b"\\Recent",)))
        newsletters.upsert(dict(row, processed_at=ts(0)), flags=(b"\\Seen",))
        newsletters.upsert(row)
        stored = self.sender_row()
        self.assertEqual((stored["count"], stored["unread"]), (3, 1))
        self.assertEqual(stored["last_seen"], ts(0))
        self.assertEqual(stored["status"], "active")
        self.assertEqual(stored["one_click"], 1)
        self.assertIsNone(newsletters.upsert({"account_id": "acc1", "sender": "a@b.example",
                                              "raw_headers": "From: a@b.example\r\n\r\n"}))
        self.assertEqual(len(newsletters.list_senders("acc1")), 1)


class UnsubscribeTests(NewsletterTestCase):
    def setUp(self):
        super().setUp()
        newsletters.upsert({"account_id": "acc1", "sender": "news@shop.example", "raw_headers": NEWSLETTER,
                            "processed_at": ts(0)})
        self.posts = []
        self.mails = []

    def post(self, *responses):
        responses = list(responses)

        def fake(url, data=None, headers=None, timeout=None, allow_redirects=True):
            self.posts.append({"url": url, "data": data, "headers": headers, "timeout": timeout,
                               "allow_redirects": allow_redirects})
            return responses.pop(0)
        return mock.patch("boxwatchr.newsletters.requests.post", fake)

    def mail(self):
        return mock.patch("boxwatchr.newsletters.notify.send_mail",
                          lambda to, subject, body: self.mails.append((to, subject, body)))

    def test_one_click_post(self):
        with self.post(FakeResponse(200)), self.mail():
            ok, _message = newsletters.unsubscribe("acc1", "weekly.shop.example", "news@shop.example")
        self.assertTrue(ok)
        post = self.posts[0]
        self.assertEqual(post["url"], "https://shop.example/u/123")
        self.assertEqual(post["data"], "List-Unsubscribe=One-Click")
        self.assertEqual(post["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertNotIn("Cookie", post["headers"])
        self.assertEqual(post["timeout"], 15)
        self.assertFalse(post["allow_redirects"])
        self.assertEqual(self.mails, [])
        self.assertEqual(self.sender_row()["status"], "unsubscribed")

    def test_redirects_are_checked(self):
        with self.post(FakeResponse(302, "/next"), FakeResponse(204)):
            self.assertIsNone(newsletters.one_click("https://shop.example/u/1"))
        self.assertEqual(self.posts[1]["url"], "https://shop.example/next")

        self.posts.clear()
        with self.post(FakeResponse(307, "http://127.0.0.1/admin")):
            error = newsletters.one_click("https://shop.example/u/1")
        self.assertIn("https://", error)
        self.assertEqual(len(self.posts), 1)

        with self.post(*[FakeResponse(302, "/again")] * 10):
            self.assertEqual(newsletters.one_click("https://shop.example/u/1"), "too many redirects")

        # A LAN address is fine for a feed the admin adds, not for a URL from a mail.
        self.posts.clear()
        with self.post(FakeResponse(302, "https://nas.lan/admin")):
            self.assertIn("public", newsletters.one_click("https://shop.example/u/1"))
        self.assertEqual(len(self.posts), 1)
        self.assertIn("public", newsletters.one_click("https://192.168.1.20/u/1"))
        self.assertEqual(len(self.posts), 1)

    def test_plaintext_is_refused_before_sending(self):
        with self.post():
            self.assertIn("https://", newsletters.one_click("http://shop.example/u/private"))
        self.assertEqual(self.posts, [])

    def test_mailto_one_recipient_one_line(self):
        with self.mail():
            newsletters._mailto("mailto:leave@shop.example?subject=hi%0D%0ABcc:%20victim@example.com"
                                "&to=other@example.com")
            for target in ("mailto:a@shop.example,b@shop.example", "mailto:a@shop.example;b@shop.example",
                           "mailto:nobody"):
                with self.assertRaises(notify.NotifyError):
                    newsletters._mailto(target)
        self.assertEqual(self.mails, [("leave@shop.example", "hi Bcc: victim@example.com", "unsubscribe")])

    def test_unsubscribe_never_raises(self):
        def boom(*args, **kwargs):
            raise RuntimeError("surprise")
        with mock.patch("boxwatchr.newsletters.requests.post", boom), \
                mock.patch("boxwatchr.newsletters.notify.send_mail", boom):
            ok, message = newsletters.unsubscribe("acc1", "weekly.shop.example", "news@shop.example")
        self.assertFalse(ok)
        self.assertIn("RuntimeError", message)
        self.assertNotIn("surprise", message)

    def test_failed_post_falls_back_to_mailto(self):
        with self.post(FakeResponse(501)), self.mail():
            ok, message = newsletters.unsubscribe("acc1", "weekly.shop.example", "news@shop.example")
        self.assertTrue(ok, message)
        self.assertEqual(self.mails, [("leave@shop.example", "unsub me", "unsubscribe")])
        self.assertEqual(self.sender_row()["status"], "requested")

    def test_everything_fails(self):
        def broken(to, subject, body):
            raise notify.NotifyError("SMTP is not configured")
        with self.post(FakeResponse(501)), mock.patch("boxwatchr.newsletters.notify.send_mail", broken):
            ok, message = newsletters.unsubscribe("acc1", "weekly.shop.example", "news@shop.example")
        self.assertFalse(ok)
        self.assertIn("SMTP", message)
        self.assertEqual(self.sender_row()["status"], "failed")
        self.assertEqual(newsletters.unsubscribe("acc1", "x", "y")[0], False)

    def test_page_only(self):
        newsletters.upsert({"account_id": "acc1", "sender": "info@page.example", "processed_at": ts(0),
                            "raw_headers": "From: info@page.example\r\nList-Unsubscribe: <https://page.example/u>\r\n\r\n"})
        with self.post():
            ok, message = newsletters.unsubscribe("acc1", "", "info@page.example")
        self.assertFalse(ok)
        self.assertIn("browser", message)
        self.assertEqual(self.posts, [])

    def test_block_with_rule(self):
        rule_id = newsletters.block("acc1", "news@shop.example", rule_folder="Trash")
        self.assertIn("news@shop.example", database.get_account_list("acc1", "block_sender"))
        rule = database.get_rule(rule_id)
        self.assertEqual(json.loads(rule["conditions"])[0]["value"], "news@shop.example")
        self.assertEqual(json.loads(rule["actions"]), [{"type": "move", "destination": "Trash"}])
        self.assertEqual(self.sender_row()["status"], "blocked")
        self.assertIsNone(newsletters.block("acc1", "other@shop.example"))


class CleanupTests(NewsletterTestCase):
    def setUp(self):
        super().setUp()
        for uid, days in ((1, 90), (2, 60), (3, 45), (4, 5)):
            self.add_email(uid, days)
        self.add_email(5, 80, uidvalidity=99)
        other = NEWSLETTER.replace("weekly.shop.example", "daily.other.example").replace("news@shop", "a@other")
        self.add_email(6, 100, headers=other, sender="a@other.example")

    def test_dry_run(self):
        client = FakeClient(present={1, 2, 3, 4, 5, 6})
        result = newsletters.cleanup(client, "acc1", older_than_days=30, keep_latest_n=1, dry_run=True,
                                     trash_folder="Trash")
        # The newest of each newsletter (4 and 6) stays; 5 has another UIDVALIDITY.
        self.assertEqual(result["candidates"], 4)
        self.assertEqual(result["matched"], 3)
        self.assertEqual(result["moved"], 0)
        self.assertEqual(result["bytes"], 3000)
        self.assertEqual(client.selected, [("INBOX", True)])
        self.assertEqual(client.moved, [])
        self.assertEqual(result["newsletters"], [
            {"list_id": "weekly.shop.example", "sender": "news@shop.example", "count": 3, "bytes": 3000}])

    def test_move_skips_missing(self):
        client = FakeClient(present={2, 3, 6})
        result = newsletters.cleanup(client, "acc1", older_than_days=30, dry_run=False, trash_folder="Trash")
        self.assertEqual(result["matched"], 3)
        self.assertEqual(client.moved, [([2, 3, 6], "Trash")])
        self.assertEqual(client.selected, [("INBOX", False)])

    def test_a_missing_folder_does_not_stop_the_others(self):
        self.add_email(9, 90, folder="Gone")
        client = GoneFolderClient(present={1, 2, 3, 6, 9})
        result = newsletters.cleanup(client, "acc1", older_than_days=30, dry_run=False, trash_folder="Trash")
        self.assertEqual(result["moved"], 4)
        self.assertEqual(client.selected, [("INBOX", False)])

    def test_without_move_nothing_is_expunged(self):
        client = FakeClient(present={1, 2, 3}, capabilities=())
        newsletters.cleanup(client, "acc1", older_than_days=30, dry_run=False, trash_folder="Trash",
                            only=[("weekly.shop.example", "News@Shop.example")])
        self.assertEqual(client.copied, [([1, 2, 3], "Trash")])
        self.assertEqual(client.flagged, [([1, 2, 3], [b"\\Deleted"])])
        self.assertFalse(client.expunged)

    def test_global_dry_run_and_trash_from_account(self):
        config.DRYRUN = True
        with database.db_connection() as conn:
            conn.execute("UPDATE accounts SET trash_folder = 'Deleted Items' WHERE id = 'acc1'")
            conn.commit()
        client = FakeClient(present={1, 2, 3})
        result = newsletters.cleanup(client, "acc1", dry_run=False)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["trash_folder"], "Deleted Items")
        self.assertEqual(client.moved, [])

    def test_moved_rows_follow_with_history_and_audit(self):
        client = FakeClient(present={1, 2})
        newsletters.cleanup(client, "acc1", older_than_days=30, dry_run=False, trash_folder="Trash")
        for email_id in ("e1", "e2"):
            row = database.get_email(email_id)
            self.assertEqual(row["folder"], "Trash")
            self.assertTrue(row["uid"].startswith("-"))
            self.assertEqual(json.loads(row["history"])[-1]["destination"], "Trash")
            [entry] = audit.entries(email_id=email_id)
            self.assertEqual((entry["actor"], entry["action"], entry["reason"]), ("job", "move", "newsletter cleanup"))
        self.assertEqual(database.get_email("e3")["folder"], "INBOX")

    def test_shadow_mode_moves_nothing(self):
        for scope in ("account", "global"):
            with self.subTest(scope):
                with database.db_connection() as conn:
                    conn.execute("UPDATE accounts SET shadow = ?", (int(scope == "account"),))
                    conn.commit()
                database.set_config("shadow_mode_global", "true" if scope == "global" else "false")
                client = FakeClient(present={1, 2, 3})
                result = newsletters.cleanup(client, "acc1", older_than_days=30, dry_run=False, trash_folder="Trash")
                self.assertTrue(result["dry_run"] and result["shadow"])
                self.assertEqual((client.moved, result["moved"]), ([], 0))
                self.assertEqual(database.get_email("e1")["folder"], "INBOX")

    def test_refresh_unread_soon_is_throttled(self):
        started = []
        with mock.patch.object(newsletters.threading, "Thread") as thread:
            thread.return_value.start.side_effect = lambda: started.append(1)
            self.assertTrue(newsletters.refresh_unread_soon("acc1"))
            self.assertFalse(newsletters.refresh_unread_soon("acc1"))
            self.assertTrue(newsletters.refresh_unread_soon("acc2"))
        self.assertEqual(len(started), 2)
        newsletters._refreshed.clear()

    def test_refresh_unread(self):
        newsletters.upsert({"account_id": "acc1", "sender": "news@shop.example", "raw_headers": NEWSLETTER,
                            "processed_at": ts(0)})
        client = FakeClient(present={1, 2, 3, 4}, flags={1: (b"\\Seen",), 2: (), 3: (b"\\Flagged",)})
        unread = newsletters.refresh_unread("acc1", client)
        self.assertEqual(unread[("weekly.shop.example", "news@shop.example")], 3)
        self.assertEqual(self.sender_row()["unread"], 3)

    def test_refresh_unread_skips_parked_rows_and_missing_folders(self):
        newsletters.upsert({"account_id": "acc1", "sender": "news@shop.example", "raw_headers": NEWSLETTER,
                            "processed_at": ts(0)})
        self.add_email(-8, 10, folder="Trash", uidvalidity=None)
        self.add_email(9, 10, folder="Gone")
        client = GoneFolderClient(present={1, 2, 3, 4, -8, 9})
        unread = newsletters.refresh_unread("acc1", client)
        self.assertEqual(unread[("weekly.shop.example", "news@shop.example")], 4)
        self.assertNotIn(-8, client.fetched)


if __name__ == "__main__":
    unittest.main()
