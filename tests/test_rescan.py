import json
import time
import unittest
from datetime import datetime
from unittest import mock

import support
from boxwatchr import audit, config, database, imap, rescan, rules, spam
from imapclient.response_types import Address, Envelope

import main  # noqa: F401 - hands the pipeline to rescan


def message(subject, message_id, sender="bob@bad.example"):
    name, _, host = sender.partition("@")
    raw = ("From: Bob <%s>\r\nTo: me@example.org\r\nSubject: %s\r\nMessage-ID: %s\r\n\r\nbody\r\n"
           % (sender, subject, message_id)).encode()
    envelope = Envelope(datetime(2026, 1, 2), subject.encode(), (Address(b"Bob", None, name.encode(), host.encode()),),
                        None, None, (Address(None, None, b"me", b"example.org"),), None, None, None, message_id.encode())
    return raw, envelope


class FakeClient:
    SPECIAL = {"Trash": b"\\Trash", "Sent": b"\\Sent", "Junk": b"\\Junk"}

    def __init__(self, folders):
        self.folders = {name: dict(msgs) for name, msgs in folders.items()}
        self.next_uid = {name: max(msgs, default=0) + 1 for name, msgs in folders.items()}
        self.selected = None
        self.moves = []
        self.fetches = []
        self.created = []

    def list_folders(self):
        return [((self.SPECIAL[n],) if n in self.SPECIAL else (), b"/", n) for n in self.folders]

    def folder_exists(self, name):
        return name in self.folders

    def create_folder(self, name):
        self.folders[name] = {}
        self.next_uid[name] = 1
        self.created.append(name)

    def subscribe_folder(self, name):
        pass

    def has_capability(self, cap):
        return cap == "MOVE"

    def select_folder(self, folder, readonly=False):
        self.selected = folder
        return {b"UIDVALIDITY": 1, b"UIDNEXT": self.next_uid[folder]}

    def search(self, criteria):
        msgs = self.folders[self.selected]
        if criteria[0] == "HEADER":
            return [u for u, (raw, _e) in msgs.items() if ("Message-ID: %s" % criteria[2]).encode() in raw]
        if criteria[0] == "UID":
            return [int(criteria[1])] if int(criteria[1]) in msgs else []
        return sorted(msgs)

    def fetch(self, uids, items):
        self.fetches.append(list(uids))
        out = {}
        for uid in uids:
            if uid not in self.folders[self.selected]:
                continue
            raw, envelope = self.folders[self.selected][uid]
            if any("HEADER.FIELDS" in i for i in items):
                line = next(l for l in raw.split(b"\r\n") if l.startswith(b"Message-ID"))
                out[uid] = {b"BODY[HEADER.FIELDS (MESSAGE-ID)]": line + b"\r\n\r\n"}
            else:
                out[uid] = {b"BODY[]": raw, b"ENVELOPE": envelope, b"RFC822.SIZE": len(raw)}
        return out

    def move(self, uids, destination):
        for uid in uids:
            self.moves.append((self.selected, uid, destination))
            msg = self.folders[self.selected].pop(uid)
            self.folders[destination][self.next_uid[destination]] = msg
            self.next_uid[destination] += 1

    def logout(self):
        pass


class JobTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        support.add_account("other")
        self._saved = (imap.connect, spam.check_message, config.DRYRUN)
        config.DRYRUN = False
        spam.check_message = lambda raw, **kw: {"score": 7.0 if b"Cheap" in raw else 0.5, "action": "no action",
                                                "symbols": []}
        self.client = FakeClient({
            "INBOX": {1: message("Cheap stuff", "<c1@x>"), 2: message("Hello", "<h1@x>")},
            "Archive": {1: message("Cheap pills", "<c2@x>")},
            "Junk": {},
            "Trash": {1: message("Cheap old", "<t1@x>")},
            "Sent": {1: message("Cheap sent", "<s1@x>")},
        })
        imap.connect = lambda account=None, tls_mode=None: self.client
        database.insert_rule("acct", "Cheap", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "cheap"}]),
                             json.dumps([{"type": "move", "destination": "Junk"}]))

    def tearDown(self):
        imap.connect, spam.check_message, config.DRYRUN = self._saved
        rescan._stop.clear()
        with rules._rules_lock:
            rules._rules.clear()

    def run_next(self):
        job = rescan._claim()
        self.assertIsNotNone(job)
        rescan._run(job)
        return rescan.get(job.id)

    def rows(self):
        database.flush()
        with database._db() as conn:
            return conn.execute("SELECT * FROM emails ORDER BY folder, CAST(uid AS INTEGER)").fetchall()


class RescanTests(JobTestCase):
    def test_dry_run_then_apply(self):
        rescan.submit("rescan", "acct", {"mode": "dry_run"})
        job = self.run_next()
        self.assertEqual(job["status"], "done")
        self.assertEqual(sorted((w["folder"], w["uid"]) for w in job["result"]["would"]), [("Archive", 1), ("INBOX", 1)])
        self.assertEqual(job["result"]["would"][0]["actions"], [{"type": "move", "destination": "Junk"}])
        self.assertEqual((job["progress"], job["total"]), (3, 3))  # Trash and Sent are left out
        self.assertEqual((self.client.moves, self.rows()), ([], []))

        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX", "Archive"]})
        job = self.run_next()
        self.assertEqual(job["status"], "done")
        self.assertEqual(sorted(self.client.moves), [("Archive", 1, "Junk"), ("INBOX", 1, "Junk")])
        self.assertEqual(job["result"]["counts"]["applied"], 2)
        rows = {(r["folder"], r["uid"]): r for r in self.rows()}
        self.assertEqual(set(rows), {("Archive", "1"), ("INBOX", "1"), ("INBOX", "2")})
        self.assertEqual((rows[("INBOX", "1")]["quarantine_folder"], rows[("Archive", "1")]["origin_folder"]),
                         ("Junk", "Archive"))
        moves = [e for e in audit.entries(account_id="acct") if e["action"] == "move"]
        self.assertEqual(len(moves), 2)
        done = [e for e in audit.entries(account_id="acct") if e["actor"] == "job"]
        self.assertEqual([e["reason"] for e in done], ["done", "done"])

        # Tracked mail is updated, not added, and not counted twice. Nothing
        # new ran on it, so notes and processed_at stay; rescanned_at is new.
        [before] = [r for r in self.rows() if r["folder"] == "INBOX" and r["uid"] == "2"]
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX"]})
        self.run_next()
        [row] = [r for r in self.rows() if r["folder"] == "INBOX" and r["uid"] == "2"]
        self.assertEqual((row["processed_notes"], row["processed_at"]),
                         (before["processed_notes"], before["processed_at"]))
        self.assertTrue(row["rescanned_at"])
        self.assertEqual(len(self.rows()), 3)
        # A move to the spam folder counts as spam, the job's own move included.
        self.assertEqual(rows[("INBOX", "1")]["is_spam"], 1)

    def test_rescans_run_only_new_actions(self):
        database.insert_rule("acct", "Read hello", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "hello"}]),
                             json.dumps([{"type": "mark_read"}]))
        old = "2026-10-03 08:00:00"
        database.enqueue_email(
            uid="2", folder="INBOX", sender="bob@bad.example", recipients="me@example.org", subject="Hello",
            date_received="", message_size=1, spam_score=0.5, rule_matched=None, actions=[], raw_headers="",
            attachments=[], processed=1, processed_at=old, processed_notes="Kept.", email_id="hello",
            account_id="acct", uidvalidity=1, message_id="<h1@x>")
        database.flush()
        calls = []
        with mock.patch.object(imap, "execute_action",
                               lambda client, action, uid, email_id=None: calls.append((action["type"], uid))):
            for _ in range(2):
                rescan.retro_scan("acct", days=7)
                self.run_next()
        row = database.get_email("hello")
        self.assertEqual(calls, [("mark_read", 2)])
        self.assertEqual(row["processed_at"], old)
        self.assertTrue(row["rescanned_at"])
        self.assertEqual(json.loads(row["actions"]), [{"type": "mark_read"}])
        self.assertEqual(row["processed_notes"].count("Rescan:"), 1)

    def test_worker_survives_a_failing_job(self):
        job_id = rescan.submit("rescan", "acct", {"mode": "dry_run"})
        with mock.patch.dict(rescan._HANDLERS, rescan=mock.Mock(side_effect=RuntimeError("handler broke"))):
            job = self.run_next()
        self.assertEqual((job["id"], job["status"], job["error"]), (job_id, "failed", "handler broke"))

        # Even a job whose end cannot be written does not end the worker thread.
        rescan.submit("rescan", "acct", {"mode": "dry_run"})
        runs = []

        def broken_run(job):
            runs.append(job.id)
            rescan._stop.set()
            raise OSError("disk full")
        with mock.patch.object(rescan, "_run", broken_run), mock.patch.object(rescan, "_maybe_check_bayes"), \
                mock.patch.object(rescan, "_maybe_housekeeping"):
            rescan._worker()
        self.assertEqual(len(runs), 1)
        rescan._running.clear()

    def test_housekeeping_drops_old_sessions_hourly(self):
        rescan._last_housekeeping = time.monotonic() - rescan.HOUSEKEEPING_SECONDS - 1
        with mock.patch("boxwatchr.sessions.cleanup", return_value=2) as cleanup:
            rescan._maybe_housekeeping()
            rescan._maybe_housekeeping()
        cleanup.assert_called_once_with()

    def test_requeued_job_keeps_its_password(self):
        job_id = rescan.submit("carddav_import", "acct", {"url": "https://dav.example/", "user": "u",
                                                           "password": "s3cret"})
        stored = json.loads(database.get_job(job_id)["params"])["password"]
        self.assertNotEqual(stored, "s3cret")

        def stopping(job):
            rescan._stop.set()
            job.check()
        with mock.patch.dict(rescan._HANDLERS, carddav_import=stopping):
            self.assertEqual(self.run_next()["status"], "queued")
        self.assertEqual(json.loads(database.get_job(job_id)["params"])["password"], stored)
        rescan._stop.clear()
        with mock.patch.dict(rescan._HANDLERS, carddav_import=lambda job: {}):
            self.assertEqual(self.run_next()["status"], "done")
        self.assertNotIn("password", json.loads(database.get_job(job_id)["params"]))

    def test_important_and_flagged_folders_are_skipped(self):
        self.client.folders.update({"[Gmail]/Important": {}, "[Gmail]/Starred": {}})
        self.client.next_uid.update({"[Gmail]/Important": 1, "[Gmail]/Starred": 1})
        self.client.SPECIAL = dict(FakeClient.SPECIAL, **{"[Gmail]/Important": b"\\Important",
                                                          "[Gmail]/Starred": b"\\Flagged"})
        self.assertEqual(rescan.default_folders(self.client, "acct"), ["INBOX", "Archive", "Junk"])

    def test_mail_the_user_put_back_is_left_alone(self):
        database.enqueue_email(
            uid="1", folder="INBOX", sender="bob@bad.example", recipients="me@example.org", subject="Cheap stuff",
            date_received="", message_size=1, spam_score=1.0, rule_matched=None, actions=[], raw_headers="",
            attachments=[], processed=1, processed_at=support.now(), processed_notes="Released.", email_id="back",
            account_id="acct", uidvalidity=1)
        database.flush()
        database.update_email_fields("back", released_at=support.now())
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX"], "since": "2026-01-01"})
        job = self.run_next()
        self.assertEqual([s["reason"] for s in job["result"]["skipped"]], ["released by the user"])
        self.assertEqual(self.client.moves, [])
        self.assertEqual(rescan._user_override({"released_at": None, "history": json.dumps(
            [{"by": "user", "action": "report_spam"}, {"by": "user", "action": "undo"}])}), "put back by the user")

    def test_cancel_and_resume(self):
        queued = rescan.submit("rescan", "acct", {"mode": "dry_run"})
        self.assertTrue(rescan.cancel(queued))
        self.assertEqual(rescan.get(queued)["status"], "cancelled")
        self.assertFalse(rescan.cancel(queued))

        # A worker that stops mid-job leaves it queued, and it goes on where it stopped.
        checks = []
        original = spam.check_message

        def stop_after_first(raw, **kw):
            checks.append(raw)
            rescan._stop.set()
            return original(raw, **kw)

        spam.check_message = stop_after_first
        job_id = rescan.submit("rescan", "acct", {"mode": "dry_run", "folders": ["INBOX", "Archive"]})
        job = self.run_next()
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["result"]["folders"], {"INBOX": [1, 1]})
        rescan._stop.clear()
        spam.check_message = original
        job = self.run_next()
        self.assertEqual((job["id"], job["status"]), (job_id, "done"))
        self.assertEqual(sorted((w["folder"], w["uid"]) for w in job["result"]["would"]), [("Archive", 1), ("INBOX", 1)])
        self.assertEqual(len(checks), 1)

        # Cancelling a running job ends it as cancelled.
        job_id = rescan.submit("rescan", "acct", {"mode": "dry_run"})
        job = rescan._claim()
        self.assertTrue(rescan.cancel(job_id))
        rescan._run(job)
        self.assertEqual(rescan.get(job_id)["status"], "cancelled")

    def test_failed_uid_holds_the_checkpoint(self):
        original = spam.check_message

        def fail_first(raw, **kw):
            if b"Cheap stuff" in raw:
                raise ValueError("boom")
            return original(raw, **kw)

        spam.check_message = fail_first
        searches = []
        search = self.client.search
        self.client.search = lambda criteria: searches.append(criteria) or search(criteria)
        rescan.submit("rescan", "acct", {"mode": "dry_run", "folders": ["INBOX", "Archive"]})
        job = self.run_next()
        self.assertTrue(searches and all("UNDELETED" in c for c in searches))
        self.assertEqual(job["result"]["counts"]["errors"], 1)
        self.assertEqual([(w["folder"], w["uid"]) for w in job["result"]["would"]], [("Archive", 1)])
        self.assertEqual(job["result"]["folders"], {"Archive": [1, 1]})

    def test_one_job_per_account_at_a_time(self):
        first = rescan.submit("rescan", "acct", {"mode": "dry_run"})
        second = rescan.submit("rescan", "acct", {"mode": "dry_run"})
        other = rescan.submit("rescan", "other", {"mode": "dry_run"})
        job = rescan._claim()
        self.assertEqual(job.id, first)
        self.assertEqual(rescan._claim().id, other)
        self.assertIsNone(rescan._claim())
        rescan._running.clear()
        self.assertEqual(rescan._claim().id, second)
        rescan._running.clear()
        with self.assertRaises(ValueError):
            rescan.submit("rescan", "acct", {"mode": "now"})
        with self.assertRaises(ValueError):
            rescan.submit("nope", "acct")

    def test_move_limit_stops_the_job(self):
        with database._db() as conn:
            conn.execute("UPDATE accounts SET max_moves_per_run = 1")
            conn.commit()
        events = []
        with mock.patch.object(audit, "notify", lambda *args: events.append(args[0])):
            rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX", "Archive"]})
            job = self.run_next()
        self.assertEqual(job["status"], "stopped")
        self.assertIn("move limit", job["error"])
        self.assertEqual(len(self.client.moves), 1)
        self.assertEqual(events, ["quarantined", "move_limit", "job_done"])

    def test_retro_scan(self):
        database.set_config("retro_scan_days", "3")
        [job_id] = rescan.retro_scan("acct")
        self.assertEqual(rescan.retro_scan("acct"), [])  # one is waiting already
        params = rescan.get(job_id)["params"]
        self.assertEqual((params["mode"], params["folders"]), ("apply", ["INBOX"]))
        # Only mail boxwatchr has processed is looked at again.
        job = self.run_next()
        self.assertEqual((job["status"], self.client.moves), ("done", []))
        self.assertEqual(rescan.retro_scan("acct", days=0), [])

        # A feed update that changes entries queues one per account; a 304
        # or the same entries again do not.
        def check():
            rescan._last_feed_check = 0.0
            rescan._maybe_retro_scan()
            return sorted(j["account_id"] for j in rescan.status() if j["status"] == "queued")
        self.assertEqual(check(), [])  # no feed fetched yet
        database.replace_blocklist_entries("builtin-urlhaus", ["a.example"], "2026-01-01 00:00:00")
        self.assertEqual(check(), [])  # first mark: remembered only
        database.record_blocklist_not_modified("builtin-urlhaus", "2026-01-01 06:00:00")
        database.replace_blocklist_entries("builtin-urlhaus", ["a.example"], "2026-01-01 12:00:00")
        self.assertEqual(check(), [])
        database.replace_blocklist_entries("builtin-urlhaus", ["a.example", "b.example"], "2026-01-02 00:00:00")
        self.assertEqual(check(), ["acct", "other"])


class CampaignTests(JobTestCase):
    def test_search_and_quarantine(self):
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX"]})
        with database._db() as conn:
            conn.execute("DELETE FROM rules")
            conn.commit()
        self.run_next()
        self.assertEqual(self.client.moves, [])
        self.assertEqual(rescan.campaign_search(), [])
        found = rescan.campaign_search(domain="bad.example", subject="cheap")
        self.assertEqual([m["uid"] for m in found], ["1"])
        with self.assertRaises(ValueError):
            rescan.campaign_search(body="x")

        rescan.start_campaign({"sender": "bob@bad.example"})
        job = self.run_next()
        self.assertEqual((job["result"]["counts"], self.client.moves), ({"matches": 2}, []))

        rescan.start_campaign({"subject": "cheap"}, apply=True)
        job = self.run_next()
        self.assertEqual(job["status"], "done")
        self.assertEqual(self.client.moves, [("INBOX", 1, "Junk")])
        self.assertEqual(job["result"]["counts"]["quarantined"], 1)
        [row] = [r for r in self.rows() if r["uid"] == "1"]
        self.assertEqual((row["quarantine_folder"], row["origin_folder"]), ("Junk", "INBOX"))
        self.assertEqual([e["actor"] for e in audit.entries(email_id=row["id"]) if e["action"] == "quarantine"],
                         ["job"])
        with self.assertRaises(ValueError):
            rescan.start_campaign({})

    def test_campaign_leaves_the_users_decisions(self):
        with database._db() as conn:
            conn.execute("DELETE FROM rules")
            conn.commit()
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX", "Archive"]})
        self.run_next()
        ids = {(r["folder"], r["uid"]): r["id"] for r in self.rows()}
        database.update_email_fields(ids[("INBOX", "1")], released_at=support.now())
        database.update_email_fields(ids[("Archive", "1")], history=[{"by": "user", "action": "report_ham"}])
        rescan.start_campaign({"subject": "cheap"}, apply=True)
        job = self.run_next()
        self.assertEqual(self.client.moves, [])
        self.assertEqual(sorted(s["reason"] for s in job["result"]["skipped"]),
                         ["put back by the user", "released by the user"])
        self.assertEqual(rescan.CAMPAIGN_LIMIT, 500)


class BulkTests(JobTestCase):
    def items(self):
        return [(i["ok"], i["message"]) for i in self.run_next()["result"]["items"]]

    def test_bulk_actions_report_each_message(self):
        learned = []
        saved = (spam.learn_spam, spam.learn_ham)
        spam.learn_spam = lambda raw, email_id=None: learned.append(("spam", raw)) or "learned"
        spam.learn_ham = lambda raw, email_id=None: learned.append(("ham", raw)) or "already"
        self.addCleanup(lambda: (setattr(spam, "learn_spam", saved[0]), setattr(spam, "learn_ham", saved[1])))
        with database._db() as conn:
            conn.execute("DELETE FROM rules")
            conn.commit()
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX"]})
        self.run_next()
        ids = {r["uid"]: r["id"] for r in self.rows()}

        rescan.enqueue_bulk("acct", "learn_spam", [ids["1"], "missing"])
        job = self.run_next()
        self.assertEqual([(i["ok"], i["message"], i["subject"]) for i in job["result"]["items"]],
                         [(True, "learned as spam", "Cheap stuff"), (False, "no such message in this account", None)])
        self.assertEqual(job["result"]["counts"], {"ok": 1, "failed": 1})
        self.assertEqual((job["progress"], job["total"]), (2, 2))
        self.assertEqual(database.get_email(ids["1"])["rspamd_learned"], "spam")

        rescan.enqueue_bulk("acct", "block", [ids["1"]])
        self.assertEqual(self.items(), [(True, "bob@bad.example is on block_sender")])
        self.assertEqual(database.get_account_lists("acct")["block_sender"], ["bob@bad.example"])

        rescan.enqueue_bulk("acct", "junk", [ids["1"]])
        self.assertEqual(self.items(), [(True, "moved to Junk")])
        rescan.enqueue_bulk("acct", "junk", [ids["1"]])
        self.assertEqual(self.items(), [(True, "already in Junk")])
        rescan.enqueue_bulk("acct", "learn_ham", [ids["1"]])  # found in the quarantine folder
        self.assertEqual(self.items(), [(True, "rspamd had learned it already")])
        rescan.enqueue_bulk("acct", "rerun", [ids["1"]])
        self.assertIn("release it first", self.items()[0][1])
        rescan.enqueue_bulk("acct", "release", [ids["1"], ids["2"]])
        self.assertEqual(self.items(), [(True, "moved to INBOX"), (False, "not in quarantine")])
        self.assertEqual([kind for kind, _raw in learned], ["spam", "ham"])

        # Run the rules again on a message where it is.
        database.insert_rule("acct", "Hello", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "hello"}]),
                             json.dumps([{"type": "move", "destination": "Junk"}]))
        rescan.enqueue_bulk("acct", "rerun", [ids["2"]])
        self.assertIn("Moved to Junk.", self.items()[0][1])
        self.assertEqual(self.client.moves[-1], ("INBOX", 2, "Junk"))
        with self.assertRaises(ValueError):
            rescan.enqueue_bulk("acct", "explode", [ids["2"]])

    def test_move_limit_and_unknown_kinds(self):
        with database._db() as conn:
            conn.execute("DELETE FROM rules")
            conn.commit()
        rescan.submit("rescan", "acct", {"mode": "apply", "folders": ["INBOX"]})
        self.run_next()
        with database._db() as conn:
            conn.execute("UPDATE accounts SET max_moves_per_run = 1")
            conn.commit()
        ids = [r["id"] for r in self.rows()]
        rescan.enqueue_bulk("acct", "junk", ids)
        job = self.run_next()
        self.assertEqual((job["status"], job["result"]["counts"]), ("stopped", {"ok": 1, "failed": 0}))
        job_id = database.insert_job("mystery", "acct")
        job = self.run_next()
        self.assertEqual((job["id"], job["status"], job["error"]), (job_id, "failed", "unknown job kind 'mystery'"))


class BudgetTests(unittest.TestCase):
    def test_budget(self):
        budget = rescan.MoveBudget(2)
        budget.take()
        budget.take()
        with self.assertRaises(rescan.MoveLimitReached):
            budget.take()
        unlimited = rescan.MoveBudget(0)
        for _ in range(500):
            unlimited.take()


if __name__ == "__main__":
    unittest.main()
