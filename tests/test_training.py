import threading
import time
import unittest

import requests
import support
from boxwatchr import config, imap, spam, training


class FakeClient:
    def __init__(self, uids, gate=None):
        self.uids = list(uids)
        self.gate = gate
        self.selected = []
        self.fetch_items = []
        self.batches = 0

    def select_folder(self, folder, readonly=False):
        self.selected.append((folder, readonly))
        return {b"EXISTS": len(self.uids)}

    def search(self, criteria):
        return list(self.uids)

    def fetch(self, uids, items):
        self.fetch_items.append(tuple(items))
        self.batches += 1
        if self.gate is not None:
            self.gate.wait(5)
        return {uid: {b"BODY[]": b"Subject: x\r\n\r\nbody %d" % uid} for uid in uids}

    def logout(self):
        pass


def wait_done(job_id, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = next(j for j in training.list_jobs() if j["id"] == job_id)
        if job["status"] != "running":
            return job
        time.sleep(0.01)
    raise AssertionError("job %s did not finish" % job_id)


class TrainingTests(unittest.TestCase):
    def setUp(self):
        self._orig = (imap.connect, spam.learn_spam, spam.learn_ham, config.DRYRUN)
        config.DRYRUN = False
        self.clients = []
        with training._jobs_lock:
            training._jobs.clear()

    def tearDown(self):
        imap.connect, spam.learn_spam, spam.learn_ham, config.DRYRUN = self._orig

    def use_client(self, client):
        def connect(account=None, tls_mode=None):
            self.clients.append(client)
            return client
        imap.connect = connect

    def test_peek_readonly_and_counters(self):
        client = FakeClient([1, 2, 3])
        self.use_client(client)
        results = {1: "learned", 2: "already", 3: False}
        spam.learn_spam = lambda raw, email_id=None: results[int(raw.rsplit(b" ", 1)[1])]

        job_id = training.start_job(support.account_dict("a"), "Junk", "spam")
        job = wait_done(job_id)
        self.assertEqual(job["status"], "done")
        self.assertEqual((job["submitted"], job["already"], job["failed"], job["total"]), (1, 1, 1, 3))
        self.assertEqual(job["last_error"], "rspamd did not learn the message")
        self.assertEqual(client.selected, [("Junk", True)])
        self.assertEqual(client.fetch_items, [("BODY.PEEK[]",)])
        self.assertTrue(job["started_at_utc"] and job["finished_at_utc"])

    def test_rejected_learn_reports_last_error(self):
        self.use_client(FakeClient([1, 2]))
        response = requests.Response()
        response.status_code = 400
        response._content = b'{"error": "<x@y> has too few tokens: 3, not learned"}'
        post = spam.requests.post
        spam.requests.post = lambda *a, **kw: response
        try:
            job = wait_done(training.start_job(support.account_dict("a"), "Junk", "spam"))
        finally:
            spam.requests.post = post
        self.assertEqual((job["submitted"], job["already"], job["failed"]), (0, 0, 2))
        self.assertEqual(job["last_error"], "rspamd returned status 400: <x@y> has too few tokens: 3, not learned")
        self.assertIsNone(spam.last_learn_error())

    def test_stops_when_rspamd_is_down(self):
        self.use_client(FakeClient(range(1, 31)))
        calls = []

        def down(raw, email_id=None):
            calls.append(raw)
            spam._learn_state.error = "could not connect to rspamd"
            return False

        spam.learn_spam = down
        job = wait_done(training.start_job(support.account_dict("a"), "Junk", "spam"))
        self.assertEqual(job["status"], "failed")
        self.assertIn("in a row", job["error"])
        self.assertEqual((len(calls), job["failed"]), (training.MAX_FAILURES_IN_A_ROW, training.MAX_FAILURES_IN_A_ROW))

    def test_duplicate_and_concurrency_limits(self):
        gate = threading.Event()
        self.use_client(FakeClient([1], gate=gate))
        spam.learn_spam = lambda raw, email_id=None: "learned"
        spam.learn_ham = lambda raw, email_id=None: "learned"
        acct = support.account_dict("a")
        try:
            first = training.start_job(acct, "Junk", "spam")
            with self.assertRaises(training.TrainingBusy):
                training.start_job(acct, "Junk", "ham")
            second = training.start_job(acct, "Ham", "ham")
            with self.assertRaises(training.TrainingBusy):
                training.start_job(support.account_dict("b"), "Other", "spam")
        finally:
            gate.set()
        self.assertEqual(wait_done(first)["status"], "done")
        self.assertEqual(wait_done(second)["status"], "done")
        # Once finished, the same folder can be trained again.
        self.assertEqual(wait_done(training.start_job(acct, "Junk", "spam"))["status"], "done")

    def test_cancel_stops_after_current_batch(self):
        gate = threading.Event()
        client = FakeClient(range(1, 3 * training._FETCH_BATCH + 1), gate=gate)
        self.use_client(client)
        spam.learn_spam = lambda raw, email_id=None: "learned"
        job_id = training.start_job(support.account_dict("a"), "Junk", "spam")
        deadline = time.monotonic() + 3
        while client.batches == 0 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(training.cancel(job_id))
        gate.set()
        job = wait_done(job_id)
        self.assertEqual(job["status"], "cancelled")
        self.assertEqual(client.batches, 1)
        self.assertFalse(training.cancel(job_id))
        self.assertFalse(training.cancel("nope"))


if __name__ == "__main__":
    unittest.main()
