import json
import sqlite3
import threading
import unittest
from datetime import datetime
from unittest import mock

import support
from boxwatchr import audit, config, database, detect, health, imap, reports, rescan, rules, spam, watchers
from imapclient.response_types import Address, Envelope

import main


class FakeClient:
    """Just enough of IMAPClient for process_email and the scan helpers."""

    def __init__(self, uids=(), fail=(), messages=None, recent=None, folders=None):
        self.uids = set(uids)
        self.recent = recent
        self.fail = set(fail)
        self.messages = messages or {}
        # Message-IDs in folders other than the watched one.
        self.folders = folders or {}
        self.selected = "INBOX"
        self.calls = []

    def _maybe_fail(self, name):
        self.calls.append(name)
        if name in self.fail:
            raise OSError("%s failed" % name)

    def has_capability(self, cap):
        return cap == "MOVE"

    def add_flags(self, uids, flags):
        self._maybe_fail("add_flags")

    def remove_flags(self, uids, flags):
        self._maybe_fail("remove_flags")

    def move(self, uids, destination):
        self._maybe_fail("move")
        self.uids -= set(uids)

    def select_folder(self, folder, readonly=False):
        self.calls.append(("select", folder, readonly))
        if folder in self.fail:
            raise OSError("select %s failed" % folder)
        self.selected = folder
        return {}

    def search(self, criteria):
        self.calls.append(("search", tuple(str(c) for c in criteria)))
        if criteria[0] == "HEADER":
            self.header_hit = criteria[2]
            return [1] if criteria[2] in self.folders.get(self.selected, ()) else []
        if criteria[0] == "UID":
            uid = int(criteria[1])
            return [uid] if uid in self.uids else []
        if criteria[0] == "SINCE" and self.recent is not None:
            return sorted(self.uids & set(self.recent))
        return sorted(self.uids)

    def fetch(self, uids, items):
        self.calls.append(("fetch", tuple(items)))
        if items == ["BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"]:
            return {uid: {b"BODY[HEADER.FIELDS (MESSAGE-ID)]": b"Message-ID: %s\r\n\r\n" % self.header_hit.encode()}
                    for uid in uids}
        out = {}
        for uid in uids:
            if uid in self.messages and uid in self.uids:
                data = dict(self.messages[uid])
                if "BODY.PEEK[HEADER]" in items:
                    data[b"BODY[HEADER]"] = data[b"BODY[]"].split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                out[uid] = data
        return out


class GoneClient(FakeClient):
    """move() fails the way a server does when the message is already gone."""

    def move(self, uids, destination):
        self.calls.append("move")
        self.uids -= set(uids)
        raise OSError("move failed: [EXPUNGEISSUED] Some of the requested messages no longer exist")


def make_message(uid, subject="Hello", message_id="<m1@example.com>", sender=("alice", "example.com")):
    raw = (
        "From: Alice <%s@%s>\r\nTo: me@example.org\r\nSubject: %s\r\n" % (sender[0], sender[1], subject)
        + ("Message-ID: %s\r\n" % message_id if message_id else "")
        + "\r\nbody\r\n"
    ).encode()
    envelope = Envelope(
        datetime(2026, 1, 2, 3, 4, 5), subject.encode(),
        (Address(b"Alice", None, sender[0].encode(), sender[1].encode()),), None, None,
        (Address(None, None, b"me", b"example.org"),), None, None, None,
        message_id.encode() if message_id else None,
    )
    return {uid: {b"BODY[]": raw, b"RFC822.SIZE": len(raw), b"ENVELOPE": envelope}}


ACCOUNT = support.account_dict("acct")
OK_RESULT = {"score": 1.5, "action": "no action", "symbols": ["MIME_GOOD"]}


class PipelineTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self._check = spam.check_message
        self._learn_spam = spam.learn_spam
        self._dryrun = config.DRYRUN
        self._baseline = config.BASELINE_NEW_ACCOUNTS
        config.DRYRUN = False
        self.rspamd_calls = 0
        self.rspamd_scan_only = []
        self.set_rspamd(OK_RESULT)
        rules._rules["acct"] = []

    def tearDown(self):
        spam.check_message = self._check
        spam.learn_spam = self._learn_spam
        config.DRYRUN = self._dryrun
        config.BASELINE_NEW_ACCOUNTS = self._baseline
        with rules._rules_lock:
            rules._rules.clear()
            rules._missing_destinations.clear()

    def set_rspamd(self, result):
        def fake(raw, email_id=None, sender=None, recipients=None, *, scan_only=False):
            self.rspamd_calls += 1
            self.rspamd_envelope = (sender, recipients)
            self.rspamd_scan_only.append(scan_only)
            return result
        spam.check_message = fake

    def add_rule(self, actions, name="Move it"):
        database.insert_rule("acct", name, "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "hello"}]),
                             json.dumps(actions))
        rules.load_rules("acct")

    def rows(self):
        database._flush()
        with database._db() as conn:
            return conn.execute("SELECT * FROM emails ORDER BY CAST(uid AS INTEGER)").fetchall()


class ProcessEmailTests(PipelineTestCase):
    def test_scans_and_explicit_learning_use_the_processing_mode(self):
        self.add_rule([{"type": "learn_spam"}])
        client = FakeClient(uids=[10])
        data = make_message(10)[10]
        with mock.patch.object(spam, "learn_spam", return_value="learned") as learn:
            main.scan_message(client, 10, data, ACCOUNT, "INBOX", "live-mail")
            learn.assert_called_once()
            learn.reset_mock()
            main.scan_message(client, 10, data, ACCOUNT, "INBOX", "preview-mail", preview=True)
            learn.assert_not_called()
            main.scan_message(client, 10, data, ACCOUNT, "INBOX", "historical-mail", historical=True)
            learn.assert_called_once()
            learn.reset_mock()
            config.DRYRUN = True
            main.scan_message(client, 10, data, ACCOUNT, "INBOX", "dry-run-mail")
            config.DRYRUN = False
            database.set_config("shadow_mode_global", "true")
            main.scan_message(client, 10, data, ACCOUNT, "INBOX", "shadow-mail")
            learn.assert_not_called()
        self.assertEqual(self.rspamd_scan_only, [False, True, True, True, True])

    def test_action_failure_is_recorded_not_raised(self):
        self.add_rule([{"type": "mark_read"}, {"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[10], fail={"move"})
        main.process_email(client, 10, make_message(10), account=ACCOUNT, uidvalidity=7)
        [row] = self.rows()
        self.assertEqual(row["processed"], 0)
        self.assertEqual(row["uidvalidity"], 7)
        self.assertIn("Marked as read.", row["processed_notes"])
        self.assertIn("Failed to move to Junk.", row["processed_notes"])
        self.assertEqual(json.loads(row["rule_matched"])["name"], "Move it")
        history = json.loads(row["history"])
        self.assertEqual([h["action"] for h in history], ["mark_read"])
        self.assertEqual(self.rspamd_envelope, ("alice@example.com", ["me@example.org"]))

    def test_display_name_reaches_the_rules(self):
        database.insert_rule("acct", "By name", "all",
                             json.dumps([{"field": "sender_display_name", "operator": "equals", "value": "alice"}]),
                             json.dumps([{"type": "flag"}]))
        rules.load_rules("acct")
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.assertIn("add_flags", client.calls)

    def test_rspamd_transient_keeps_row_pending(self):
        self.add_rule([{"type": "flag"}])
        self.set_rspamd({"error": "transient", "detail": "down"})
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 0)
        self.assertIsNone(row["spam_score"])
        self.assertIn("rspamd unavailable, will retry", row["processed_notes"])

    def test_rspamd_permanent_runs_rules_without_score(self):
        self.add_rule([{"type": "flag"}])
        self.set_rspamd({"error": "permanent", "detail": "status 400"})
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertIsNone(row["spam_score"])
        self.assertIn("could not score", row["processed_notes"])
        self.assertIn("add_flags", client.calls)

    def test_already_tracked_uid_is_skipped(self):
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.rspamd_calls, 1)

    def test_missing_uid_in_fetch_is_skipped(self):
        client = FakeClient(uids=[])
        self.assertIsNone(imap.fetch_message(client, 10))
        main.process_email(client, 10, {}, account=ACCOUNT)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rspamd_calls, 0)

    def test_copy_with_old_uid_still_present_is_processed(self):
        client = FakeClient(uids=[10, 11])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        # IDLE path: no current_uids, so the old UID gets looked up on the server.
        main.process_email(client, 11, make_message(11), account=ACCOUNT)
        rows = self.rows()
        self.assertEqual([r["uid"] for r in rows], ["10", "11"])
        self.assertEqual(self.rspamd_calls, 2)
        self.assertIn(("search", ("UID", "10", "UNDELETED")), client.calls)

    def test_second_copy_while_first_is_in_junk_is_processed(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[6], folders={"Junk": {"<m1@example.com>"}})
        main.process_email(client, 6, make_message(6), account=ACCOUNT)
        self.rows()
        client.uids.add(7)
        # IDLE path: UID 6 is gone, so Junk is checked for the Message-ID.
        main.process_email(client, 7, make_message(7), account=ACCOUNT)
        rows = self.rows()
        self.assertEqual([r["uid"] for r in rows], ["6", "7"])
        self.assertEqual(self.rspamd_calls, 2)
        self.assertIn(("select", "Junk", True), client.calls)
        after = client.calls[client.calls.index(("select", "Junk", True)) + 1:][:3]
        self.assertEqual(after, [("search", ("HEADER", "Message-ID", "<m1@example.com>")),
                                 ("fetch", ("BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]",)), ("select", "INBOX", False)])
        self.assertEqual(client.selected, "INBOX")

    def test_moved_back_updates_uid(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[6], folders={"Junk": set()})
        main.process_email(client, 6, make_message(6), account=ACCOUNT)
        self.rows()
        client.uids = {8}
        # Startup scan path: current_uids is known.
        main.process_email(client, 8, make_message(8), account=ACCOUNT, current_uids={8})
        [row] = self.rows()
        self.assertEqual(row["uid"], "8")
        self.assertIn("Moved to Junk", row["processed_notes"])
        self.assertEqual(self.rspamd_calls, 1)
        self.assertEqual(client.selected, "INBOX")

    def test_failed_lookup_reselects_folder_and_keeps_old_behaviour(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[6])
        main.process_email(client, 6, make_message(6), account=ACCOUNT)
        self.rows()
        client.fail = {"Junk"}
        client.uids = {8}
        main.process_email(client, 8, make_message(8), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["uid"], "8")
        self.assertEqual(client.calls[-1], ("select", "INBOX", False))
        self.assertEqual(client.selected, "INBOX")

    def test_gone_without_move_is_processed_as_new_copy(self):
        self.add_rule([{"type": "flag"}])
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        client.uids = {12}
        main.process_email(client, 12, make_message(12), account=ACCOUNT, current_uids={12})
        self.assertEqual([r["uid"] for r in self.rows()], ["10", "12"])
        self.assertEqual(self.rspamd_calls, 2)
        self.assertFalse(any(c[0] == "select" for c in client.calls if isinstance(c, tuple)))

    def test_dedup_without_message_id_uses_content_hash(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[10], folders={"Junk": set()})
        main.process_email(client, 10, make_message(10, message_id=None), account=ACCOUNT)
        self.rows()
        client.uids = {12}
        main.process_email(client, 12, make_message(12, message_id=None), account=ACCOUNT, current_uids={12})
        [row] = self.rows()
        self.assertEqual(row["uid"], "12")
        self.assertIsNone(row["message_id"])
        self.assertEqual(self.rspamd_calls, 1)
        self.assertFalse(any(c[0] == "select" for c in client.calls if isinstance(c, tuple)))

    def test_uidvalidity_change(self):
        client = FakeClient(uids=[5, 6])
        self.assertIsNone(database.record_uidvalidity("acct", "INBOX", 100))
        main.process_email(client, 5, make_message(5), account=ACCOUNT, uidvalidity=100)
        self.set_rspamd({"error": "transient", "detail": "down"})
        main.process_email(client, 6, make_message(6, subject="Pending", message_id="<p@x>"), account=ACCOUNT, uidvalidity=100)
        self.rows()

        self.assertEqual(database.record_uidvalidity("acct", "INBOX", 200), 100)
        rows = {r["message_id"]: r for r in self.rows()}
        self.assertTrue(int(rows["<m1@example.com>"]["uid"]) < 0)
        self.assertEqual(rows["<p@x>"]["processed"], 1)
        self.assertIn("UIDVALIDITY changed", rows["<p@x>"]["processed_notes"])
        self.assertEqual({u for u in database.get_known_uids("INBOX", "acct") if u > 0}, set())

        # The server renumbered the same message to UID 1: matched by
        # Message-ID, so the row is moved over instead of processed again.
        self.set_rspamd(OK_RESULT)
        calls_before = self.rspamd_calls
        client.uids = {1}
        main.process_email(client, 1, make_message(1), account=ACCOUNT, current_uids={1}, uidvalidity=200)
        rows = {r["message_id"]: r for r in self.rows()}
        self.assertEqual(rows["<m1@example.com>"]["uid"], "1")
        self.assertEqual(rows["<m1@example.com>"]["uidvalidity"], 200)
        self.assertEqual(self.rspamd_calls, calls_before)


class HeaderAndDedupTests(PipelineTestCase):
    def raw(self, uid, subject, message_id):
        raw = ("From: a@example.com\r\nTo: me@example.org\r\nSubject: %s\r\n"
               "List-Id: <news.example>\r\nMessage-ID: %s\r\n\r\nbody line\r\n" % (subject, message_id)).encode()
        envelope = Envelope(datetime(2026, 1, 1), subject.encode(), (Address(None, None, b"a", b"example.com"),),
                            None, None, (Address(None, None, b"me", b"example.org"),), None, None, None, None)
        return {uid: {b"BODY[]": raw, b"RFC822.SIZE": len(raw), b"ENVELOPE": envelope}}

    def test_encoded_subject_keeps_headers_apart(self):
        database.insert_rule("acct", "lists", "all",
                             json.dumps([{"field": "header_list_id", "operator": "contains", "value": "news.example"}]),
                             json.dumps([{"type": "flag"}]))
        rules.load_rules("acct")
        message = self.raw(2, "=?utf-8?b?w6TDtsO8?=", "<enc@x>")
        main.process_email(FakeClient(uids=[2]), 2, message, account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["message_id"], "<enc@x>")
        self.assertEqual(json.loads(row["rule_matched"])["name"], "lists")
        self.assertIn("\r\nList-Id: <news.example>", row["raw_headers"])
        self.assertNotIn("body line", row["raw_headers"])
        self.assertEqual(main._parse_headers(row["raw_headers"])["subject"], "\u00e4\u00f6\u00fc")

    def test_header_block_from_bytes(self):
        self.assertEqual(main._header_block(b"A: 1\nB: =?utf-8?q?x?=\n\nbody\r\n\r\nmore"), "A: 1\nB: =?utf-8?q?x?=")
        self.assertEqual(main._header_block(b"A: 1\r\n\r\nbody\n\nmore"), "A: 1")
        self.assertEqual(main._header_block(b"A: 1"), "A: 1")

    def test_reused_message_id_with_other_content_is_filtered(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[1, 2], folders={"Junk": set()})
        main.process_email(client, 1, make_message(1, message_id="<same@x>"), account=ACCOUNT, current_uids={1})
        self.rows()
        # Same Message-ID, other sender and subject, first one gone from
        # the folder and not in Junk. A new message, not a move back.
        other = make_message(2, subject="Hello again", message_id="<same@x>", sender=("bob", "example.net"))
        main.process_email(client, 2, other, account=ACCOUNT)
        rows = self.rows()
        self.assertEqual([r["uid"] for r in rows], ["1", "2"])
        self.assertEqual(self.rspamd_calls, 2)
        self.assertEqual(client.calls.count("move"), 2)
        self.assertNotIn(2, client.uids)


class KeepActionTests(PipelineTestCase):
    def test_keep_stops_processing_without_imap_calls(self):
        database.insert_rule("acct", "Keep newsletters", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "hello"}]),
                             json.dumps([{"type": "keep"}]))
        self.add_rule([{"type": "flag"}, {"type": "move", "destination": "Junk"}], name="Junk it")
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertEqual(json.loads(row["rule_matched"])["name"], "Keep newsletters")
        self.assertEqual(json.loads(row["actions"]), [{"type": "keep"}])
        self.assertIn("Kept in place.", row["processed_notes"])
        self.assertEqual(json.loads(row["history"]), [])
        self.assertEqual(client.calls, [])
        self.assertIn(10, client.uids)


class ScanTests(PipelineTestCase):
    def test_first_scan_baselines_new_account(self):
        config.BASELINE_NEW_ACCOUNTS = True
        self.add_rule([{"type": "flag"}])
        messages = {}
        for uid in (1, 2, 3):
            messages.update(make_message(uid, message_id="<%s@x>" % uid))
        client = FakeClient(uids=[1, 2, 3], messages=messages)
        current = main.startup_scan(client, ACCOUNT, uidvalidity=9)
        self.assertEqual(current, {1, 2, 3})
        rows = self.rows()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["processed"] == 1 and r["spam_score"] is None for r in rows))
        self.assertTrue(all("baseline, no action taken" in r["processed_notes"] for r in rows))
        self.assertEqual(self.rspamd_calls, 0)

        messages.update(make_message(4, message_id="<4@x>"))
        client.uids.add(4)
        main.startup_scan(client, ACCOUNT, uidvalidity=9)
        self.assertEqual(self.rspamd_calls, 1)
        self.assertIn("add_flags", client.calls)

    def test_empty_first_scan_still_ends_the_baseline(self):
        config.BASELINE_NEW_ACCOUNTS = True
        client = FakeClient(uids=[], messages={})
        main.startup_scan(client, ACCOUNT)
        client.uids.add(5)
        client.messages.update(make_message(5))
        main.startup_scan(client, ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["spam_score"], 1.5)
        self.assertEqual(self.rspamd_calls, 1)

    def test_pruned_rows_do_not_bring_the_baseline_back(self):
        config.BASELINE_NEW_ACCOUNTS = True
        client = FakeClient(uids=[1], messages=make_message(1, message_id="<1@x>"))
        main.startup_scan(client, ACCOUNT)
        with database._db() as conn:
            conn.execute("DELETE FROM emails")
            conn.commit()
        client.uids = {2}
        client.messages.update(make_message(2, message_id="<2@x>"))
        main.startup_scan(client, ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["uid"], "2")
        self.assertEqual(self.rspamd_calls, 1)

    def test_baseline_writes_each_batch_and_stops_between_batches(self):
        config.BASELINE_NEW_ACCOUNTS = True
        messages = {}
        for uid in range(1, 6):
            messages.update(make_message(uid, message_id="<%s@x>" % uid))
        client = FakeClient(uids=messages, messages=messages)
        stop = threading.Event()
        flushes = []
        original_batch, original_size = main._record_baseline_batch, imap.HEADER_FETCH_BATCH

        def batch(*args):
            count = original_batch(*args)
            flushes.append(count)
            if len(flushes) == 2:
                stop.set()
            return count

        main._record_baseline_batch, imap.HEADER_FETCH_BATCH = batch, 2
        try:
            main.startup_scan(client, ACCOUNT, stop_event=stop)
            self.assertEqual(len(self.rows()), 4)
            self.assertFalse(database.baseline_done("acct", "INBOX"))
            # The flag stays clear until a scan records the remaining messages.
            main.startup_scan(client, ACCOUNT)
        finally:
            main._record_baseline_batch, imap.HEADER_FETCH_BATCH = original_batch, original_size
        self.assertEqual(flushes, [2, 2, 1])
        self.assertEqual(len(self.rows()), 5)
        self.assertTrue(database.baseline_done("acct", "INBOX"))
        self.assertEqual(self.rspamd_calls, 0)

    def test_scan_and_reprocess_stop_between_uids(self):
        messages = {}
        for uid in (1, 2, 3):
            messages.update(make_message(uid, message_id="<%s@x>" % uid))
        database.mark_baseline_done("acct", "INBOX")
        client = FakeClient(uids=[1, 2, 3], messages=messages)
        stop = threading.Event()
        original = main.process_email

        def process(*args, **kwargs):
            original(*args, **kwargs)
            stop.set()

        main.process_email = process
        try:
            main.startup_scan(client, ACCOUNT, stop_event=stop)
        finally:
            main.process_email = original
        self.assertEqual([r["uid"] for r in self.rows()], ["3"])

        self.set_rspamd({"error": "transient", "detail": "down"})
        main.process_email(client, 2, messages, account=ACCOUNT)
        self.rows()
        main.reprocess_pending_emails(client, {1, 2, 3}, ACCOUNT, stop_event=stop)
        self.assertEqual({r["uid"]: r["retry_count"] for r in self.rows()}, {"2": 0, "3": 0})

    def test_mail_older_than_prune_window_is_not_processed(self):
        config.BASELINE_NEW_ACCOUNTS = True
        days = config.EMAIL_PRUNE_DAYS
        config.EMAIL_PRUNE_DAYS = 30
        try:
            self.add_rule([{"type": "flag"}])
            messages = {}
            for uid in (1, 2, 3):
                messages.update(make_message(uid, message_id="<%s@x>" % uid))
            client = FakeClient(uids=[1], messages=messages)
            main.startup_scan(client, ACCOUNT)
            client.uids = {1, 2, 3}
            client.recent = {3}
            main.startup_scan(client, ACCOUNT)
            rows = {r["uid"]: r for r in self.rows()}
        finally:
            config.EMAIL_PRUNE_DAYS = days
        self.assertEqual(sorted(rows), ["1", "2", "3"])
        self.assertIn("retention window", rows["2"]["processed_notes"])
        self.assertIsNone(rows["2"]["spam_score"])
        self.assertEqual(rows["3"]["spam_score"], 1.5)
        self.assertEqual(self.rspamd_calls, 1)

    def test_log_retention_alone_processes_old_mail(self):
        saved = (config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS)
        config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = 30, 0
        try:
            database.mark_baseline_done("acct", "INBOX")
            messages = {}
            for uid in (1, 2):
                messages.update(make_message(uid, message_id="<%s@x>" % uid))
            client = FakeClient(uids=[1, 2], messages=messages, recent={2})
            main.startup_scan(client, ACCOUNT)
        finally:
            config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = saved
        self.assertEqual([r["spam_score"] for r in self.rows()], [1.5, 1.5])
        self.assertFalse(any(c[0] == "search" and c[1][0] == "SINCE" for c in client.calls if isinstance(c, tuple)))

    def test_reprocess_gives_up_after_max_retries(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[10], messages=make_message(10))
        self.set_rspamd({"error": "transient", "detail": "down"})
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        for attempt in range(1, main.MAX_RETRIES + 1):
            self.assertNotIn("move", client.calls)
            main.reprocess_pending_emails(client, {10}, ACCOUNT)
            [row] = self.rows()
            self.assertEqual(row["retry_count"], attempt)
            self.assertEqual(row["processed"], 1 if attempt == main.MAX_RETRIES else 0)
        # The last attempt runs the rules without a score instead of
        # leaving the message unfiltered.
        self.assertIn("rules evaluated without a score", row["processed_notes"])
        self.assertIn("Moved to Junk.", row["processed_notes"])
        self.assertEqual(json.loads(row["rule_matched"])["name"], "Move it")
        self.assertIsNone(row["spam_score"])
        self.assertEqual(client.calls.count("move"), 1)

    def test_message_gone_during_actions_is_settled(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = GoneClient(uids=[10], messages=make_message(10))
        with self.assertNoLogs(imap.logger, "ERROR"), self.assertLogs(main.logger, "INFO") as logs:
            main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertEqual(row["retry_count"], 0)
        self.assertIn("Message was moved or deleted elsewhere before the actions ran.", row["processed_notes"])
        self.assertNotIn("Will retry", row["processed_notes"])
        self.assertFalse([r for r in logs.records if r.levelname == "ERROR"])

    def test_message_gone_when_uid_vanished(self):
        self.add_rule([{"type": "flag"}])
        client = FakeClient(uids=[10], messages=make_message(10), fail=["add_flags"])
        original = client.add_flags

        def vanish(uids, flags):
            client.uids.clear()
            original(uids, flags)

        client.add_flags = vanish
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertIn("moved or deleted elsewhere", row["processed_notes"])

    def test_reprocess_message_gone_is_settled(self):
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = GoneClient(uids=[10], messages=make_message(10))
        self.set_rspamd({"error": "transient", "detail": "down"})
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        self.set_rspamd(OK_RESULT)
        main.reprocess_pending_emails(client, {10}, ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertEqual(row["retry_count"], 0)
        self.assertIn("moved or deleted elsewhere", row["processed_notes"])

    def test_reprocess_scores_when_rspamd_is_back(self):
        self.add_rule([{"type": "flag"}])
        client = FakeClient(uids=[10], messages=make_message(10))
        self.set_rspamd({"error": "transient", "detail": "down"})
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        self.rows()
        self.set_rspamd(OK_RESULT)
        main.reprocess_pending_emails(client, {10}, ACCOUNT)
        [row] = self.rows()
        self.assertEqual(row["processed"], 1)
        self.assertEqual(row["spam_score"], 1.5)
        self.assertEqual(json.loads(row["rspamd_symbols"]), ["MIME_GOOD"])
        self.assertIn("add_flags", client.calls)
        self.assertEqual(self.rspamd_envelope, ("alice@example.com", ["me@example.org"]))



RICH = (
    b"From: Alice <alice@example.com>\r\nTo: me@example.org\r\nSubject: Hello\r\nMessage-ID: <rich@x>\r\n"
    b"List-Id: Deals <deals.shop.example>\r\nMIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
    b"--b\r\nContent-Type: text/html\r\n\r\n<a href=\"https://User@Evil.Example:8443/x?y\">x</a> "
    b"http://second.example/ https://evil.example/again\r\n"
    b"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n"
)


def rich_message(uid):
    message = make_message(uid, message_id="<rich@x>")
    message[uid][b"BODY[]"] = RICH
    return message


class EnrichTests(PipelineTestCase):
    def setUp(self):
        super().setUp()
        main._warned.clear()

    def test_body_details_are_stored_and_enrich_reaches_the_rules(self):
        database.insert_rule("acct", "New domain", "all", json.dumps([
            {"field": "domain_is_new", "operator": "equals", "value": "true"},
            {"field": "domain_age_days", "operator": "less_than", "value": "30"},
            {"field": "language", "operator": "equals", "value": "de"},
        ]), json.dumps([{"type": "flag"}]))
        rules.load_rules("acct")
        seen = {}

        def enrich(ctx):
            seen.update(ctx)
            return {"domain_is_new": True, "domain_age_days": 3, "language": "DE"}

        client = FakeClient(uids=[10])
        with mock.patch.object(detect, "enrich", enrich):
            main.process_email(client, 10, rich_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertIn("add_flags", client.calls)
        self.assertEqual(json.loads(row["enrich"]), {"domain_is_new": True, "domain_age_days": 3, "language": "DE"})
        self.assertEqual(json.loads(row["url_hosts"]), ["evil.example", "second.example"])
        self.assertEqual(json.loads(row["attachment_hashes"]),
                         ["2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"])
        self.assertEqual((row["list_id"], row["is_newsletter"]), ("deals.shop.example", 1))
        self.assertEqual(json.loads(row["attachments"]),
                         [{"name": "a.pdf", "extension": "pdf", "content_type": "application/pdf"}])
        self.assertEqual(seen["attachments"][0]["payload"], b"hello")
        self.assertEqual(seen["account"]["max_moves_per_run"], 200)
        self.assertNotIn("password", seen["account"])
        self.assertEqual((seen["sender"], seen["spam_score"], seen["rspamd_symbols"]),
                         ("alice@example.com", 1.5, ["MIME_GOOD"]))
        with database._db() as conn:
            sender = conn.execute("SELECT * FROM senders WHERE address = 'alice@example.com'").fetchone()
        self.assertEqual((sender["count"], sender["spam_count"]), (1, 0))
        with database._db() as conn:
            newsletter = conn.execute("SELECT * FROM newsletter_senders").fetchone()
        self.assertEqual((newsletter["list_id"], newsletter["count"]), ("deals.shop.example", 1))

    def test_failing_detection_is_logged_once_and_skipped(self):
        self.add_rule([{"type": "flag"}])
        client = FakeClient(uids=[10, 11])
        with mock.patch.object(detect, "enrich", side_effect=RuntimeError("broken")), \
                self.assertLogs(main.logger, "WARNING") as logs:
            main.process_email(client, 10, make_message(10, message_id="<a@x>"), account=ACCOUNT)
            main.process_email(client, 11, make_message(11, message_id="<b@x>"), account=ACCOUNT)
        self.assertEqual(sum("Detection is not available" in m for m in logs.output), 1)
        self.assertEqual([json.loads(r["enrich"]) for r in self.rows()], [{}, {}])
        self.assertEqual(client.calls.count("add_flags"), 2)


class ShadowTests(PipelineTestCase):
    def test_shadow_rule_only_takes_notes(self):
        database.insert_rule("acct", "Try junk", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "hello"}]),
                             json.dumps([{"type": "move", "destination": "Junk"}]), shadow=1)
        self.add_rule([{"type": "flag"}], name="Flag it")
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual(client.calls, ["add_flags"])
        self.assertEqual(row["shadow"], 1)
        self.assertEqual(json.loads(row["actions"]), [{"type": "flag"}])
        self.assertIn("Flagged. Shadow: would have moved to Junk.", row["processed_notes"])
        self.assertEqual(json.loads(row["rule_matched"])["name"], "Flag it")
        self.assertIsNone(row["quarantined_at"])
        [shadow] = [e for e in audit.entries(email_id=row["id"]) if e["action"] == "shadow"]
        self.assertEqual((shadow["details"]["rule"], shadow["details"]["actions"]),
                         ("Try junk", [{"type": "move", "destination": "Junk"}]))

    def test_account_and_global_shadow_run_nothing(self):
        self.add_rule([{"type": "flag"}, {"type": "move", "destination": "Junk"}])
        with database._db() as conn:
            conn.execute("UPDATE accounts SET shadow = 1")
            conn.commit()
        client = FakeClient(uids=[10, 11])
        main.process_email(client, 10, make_message(10, message_id="<a@x>"), account=ACCOUNT)
        with database._db() as conn:
            conn.execute("UPDATE accounts SET shadow = 0")
            conn.commit()
        database.set_config("shadow_mode_global", "true")
        main.process_email(client, 11, make_message(11, message_id="<b@x>"), account=ACCOUNT)
        self.assertEqual(client.calls, [])
        for row in self.rows():
            self.assertEqual((row["shadow"], row["processed"], json.loads(row["actions"])), (1, 1, []))
            self.assertIn("No action taken. Shadow: would have flagged. Shadow: would have moved to Junk.",
                          row["processed_notes"])
            self.assertTrue(json.loads(row["rule_matched"])["shadow"])


class MoveTests(PipelineTestCase):
    def test_move_sets_quarantine_and_audit(self):
        self.add_rule([{"type": "flag"}, {"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[10])
        main.process_email(client, 10, make_message(10), account=ACCOUNT)
        [row] = self.rows()
        self.assertEqual((row["quarantine_folder"], row["origin_folder"]), ("Junk", "INBOX"))
        self.assertEqual(row["quarantined_at"], row["processed_at"])
        log = audit.entries(email_id=row["id"])
        self.assertEqual([(e["actor"], e["action"]) for e in log], [("rule", "flag"), ("rule", "move")])
        self.assertEqual(log[1]["details"]["conditions"], ["subject"])
        self.assertEqual(log[1]["details"]["destination"], "Junk")
        self.assertEqual(log[1]["reason"], "rule 'Move it'")

    def test_only_spam_and_trash_moves_count_as_spam(self):
        with database._db() as conn:
            conn.execute("UPDATE accounts SET trash_folder = 'Trash'")
            conn.commit()
        for subject, folder in (("hello junk", "Junk"), ("hello trash", "Trash"), ("hello news", "Newsletters")):
            database.insert_rule("acct", folder, "all",
                                 json.dumps([{"field": "subject", "operator": "equals", "value": subject}]),
                                 json.dumps([{"type": "move", "destination": folder}]))
        rules.load_rules("acct")
        client = FakeClient(uids=[10, 11, 12, 13])
        for uid, subject in ((10, "hello junk"), (11, "hello trash"), (12, "hello news"), (13, "kept")):
            main.process_email(client, uid, make_message(uid, subject=subject, message_id="<%s@x>" % uid),
                               account=ACCOUNT)
        self.assertEqual([r["is_spam"] for r in self.rows()], [1, 1, 0, None])

    def test_sender_history_keeps_the_sending_ip(self):
        message = make_message(10)
        message[10][b"BODY[]"] = (b"Received: from mx.example.net (mx.example.net [192.168.1.5]) by mx.local\r\n"
                                  b"Received: from out.sender.example (out.sender.example [93.184.215.7]) by mx\r\n"
                                  + message[10][b"BODY[]"])
        main.process_email(FakeClient(uids=[10]), 10, message, account=ACCOUNT)
        with database._db() as conn:
            row = conn.execute("SELECT last_ip FROM senders WHERE address = 'alice@example.com'").fetchone()
        self.assertEqual(row["last_ip"], "93.184.215.7")

    def test_move_limit_stops_the_scan(self):
        database.mark_baseline_done("acct", "INBOX")
        with database._db() as conn:
            conn.execute("UPDATE accounts SET max_moves_per_run = 2")
            conn.commit()
        self.add_rule([{"type": "move", "destination": "Junk"}])
        messages = {}
        for uid in range(1, 6):
            messages.update(make_message(uid, message_id="<%s@x>" % uid))
        client = FakeClient(uids=messages, messages=messages)
        events = []
        with mock.patch.object(audit, "notify", lambda *args: events.append(args)):
            main.startup_scan(client, ACCOUNT)
            self.assertEqual(client.calls.count("move"), 2)
            self.assertEqual(len(self.rows()), 2)
            self.assertEqual(client.uids, {1, 2, 3})
            main.startup_scan(client, ACCOUNT)
            main.startup_scan(client, ACCOUNT)
        self.assertEqual(client.calls.count("move"), 5)
        self.assertEqual(client.uids, set())
        self.assertEqual([e[0] for e in events if e[0] == "move_limit"], ["move_limit", "move_limit"])
        limits = [e for e in audit.entries(account_id="acct") if e["action"] == "move_limit"]
        self.assertEqual([(e["actor"], e["details"]["limit"]) for e in limits], [("system", 2), ("system", 2)])

    def test_trash_first_sends_spam_folder_moves_to_trash(self):
        with database._db() as conn:
            conn.execute("UPDATE accounts SET trash_first = 1, trash_folder = 'Trash'")
            conn.commit()
        self.add_rule([{"type": "move", "destination": "Junk"}])
        database.insert_rule("acct", "Archive", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "other"}]),
                             json.dumps([{"type": "move", "destination": "Archive"}]))
        rules.load_rules("acct")
        client = FakeClient(uids=[10, 11])
        main.process_email(client, 10, make_message(10, message_id="<a@x>"), account=ACCOUNT)
        main.process_email(client, 11, make_message(11, subject="other", message_id="<b@x>"), account=ACCOUNT)
        self.assertEqual([json.loads(r["actions"]) for r in self.rows()],
                         [[{"type": "move", "destination": "Trash"}], [{"type": "move", "destination": "Archive"}]])

    def test_moved_back_from_junk_is_reported_as_not_spam(self):
        learned = []
        self.add_rule([{"type": "move", "destination": "Junk"}])
        client = FakeClient(uids=[6], folders={"Junk": set()})
        main.process_email(client, 6, make_message(6), account=ACCOUNT)
        self.rows()
        client.uids = {8}
        with mock.patch.object(spam, "learn_ham", lambda raw, email_id=None: learned.append(raw) or "learned"):
            main.process_email(client, 8, make_message(8), account=ACCOUNT, current_uids={8})
        [row] = self.rows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(row["uid"], "8")
        self.assertIsNone(row["quarantined_at"])
        # Learned, but a keyword-type report never puts the sender on a list.
        self.assertEqual(database.get_account_lists("acct")["allow_sender"], [])
        self.assertEqual(reports.row_history(row)[-1]["action"], "report_ham")


class AnalyzeTests(unittest.TestCase):
    def test_url_hosts(self):
        text = ('<a href="HTTPS://a.Example./p">x</a> https://u:p@b.example:8080 http://[2001:db8::1]/ '
                'https://c.example&amp;x https://a.example')
        self.assertEqual(main.url_hosts(text), ["a.example", "b.example", "2001:db8::1", "c.example"])
        self.assertEqual(main.url_hosts(None), [])

    def test_unparsable_body_gives_empty_details(self):
        self.assertEqual(main.analyze_message(b""), {"attachments": [], "parts": [], "url_hosts": [],
                                                      "attachment_hashes": []})
        self.assertEqual(main._parse_attachments(RICH)[0]["name"], "a.pdf")


class LockedDatabaseTests(PipelineTestCase):
    def test_locked_database_during_scan_keeps_the_connection(self):
        database.mark_baseline_done("acct", "INBOX")
        client = FakeClient(uids=[1], messages=make_message(1))
        connects, lookups = [], []
        watching = threading.Event()
        real_known = main.get_known_uids

        def known(*args, **kwargs):
            lookups.append(1)
            if len(lookups) <= 2:
                raise sqlite3.OperationalError("database is locked")
            return real_known(*args, **kwargs)

        def connect(account=None, tls_mode=None):
            connects.append(1)
            return client

        def watch(client, known_uids, callback, account, stop_event, rescan_callback=None, flags_callback=None):
            watching.set()
            stop_event.wait(5)

        saved = (imap.connect, imap.list_folder_names, imap.select_folder, imap.watch,
                 rules.load_rules, main.get_known_uids, database._LOCK_RETRY_DELAY)
        imap.connect, imap.list_folder_names, imap.watch = connect, lambda c: ["INBOX"], watch
        imap.select_folder = lambda c, folder: {b"UIDVALIDITY": 7}
        rules.load_rules = lambda account_id: []
        main.get_known_uids = known
        database._LOCK_RETRY_DELAY = (0, 0)
        w = watchers.AccountWatcher(ACCOUNT)
        try:
            with self.assertLogs("boxwatchr.database", "WARNING") as cm:
                w.start()
                self.assertTrue(watching.wait(5))
        finally:
            w.stop()
            w.join(5)
            (imap.connect, imap.list_folder_names, imap.select_folder, imap.watch,
             rules.load_rules, main.get_known_uids, database._LOCK_RETRY_DELAY) = saved
        self.assertEqual(connects, [1])
        self.assertEqual(len(lookups), 3)
        self.assertIsNone(w.last_error)
        self.assertEqual(sum("Database is locked" in m for m in cm.output), 2)
        [row] = self.rows()
        self.assertEqual(row["spam_score"], 1.5)


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        self._start = main._start
        main._start = lambda: None

    def tearDown(self):
        main._start = self._start
        health.shutdown_event.clear()
        health.exit_code = 0
        rescan._stop.clear()

    def test_sigterm_exits_zero(self):
        main._handle_sigterm(15, None)
        with self.assertRaises(SystemExit) as cm:
            main.main()
        self.assertEqual(cm.exception.code, 0)

    def test_fatal_from_thread_exits_one(self):
        t = threading.Thread(target=health.fatal_shutdown, args=(1,))
        t.start()
        t.join()
        with self.assertRaises(SystemExit) as cm:
            main.main()
        self.assertEqual(cm.exception.code, 1)

    def test_fatal_on_main_thread_raises(self):
        with self.assertRaises(SystemExit) as cm:
            health.fatal_shutdown(1)
        self.assertEqual(cm.exception.code, 1)
        self.assertTrue(health.shutdown_event.is_set())


if __name__ == "__main__":
    unittest.main()
