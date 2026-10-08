import json
import sqlite3
import threading
import unittest
from datetime import datetime

import support
from boxwatchr import config, database, health, imap, rules, spam, watchers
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
        def fake(raw, email_id=None, sender=None, recipients=None):
            self.rspamd_calls += 1
            self.rspamd_envelope = (sender, recipients)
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
        self.assertIn(("search", ("UID", "10")), client.calls)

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

        def watch(client, known_uids, callback, account, stop_event, rescan_callback=None):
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
