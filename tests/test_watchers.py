import threading
import time
import unittest
from unittest import mock

import support
from boxwatchr import audit, config, imap, rescan, rspamd_admin, rules, supervisor, watchers

STATUS_KEYS = {
    "account_id", "name", "alive", "state", "last_error", "last_error_at",
    "last_ok_at", "backoff", "processed_count",
}


def wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


class WatcherTestCase(unittest.TestCase):
    def setUp(self):
        self.accounts = []
        self.runs = []
        self._orig = (config.get_all_account_dicts, watchers.AccountWatcher._run)
        config.get_all_account_dicts = lambda: [dict(a) for a in self.accounts]
        test = self

        def fake_run(watcher):
            test.runs.append(watcher.account_id)
            watcher._set(state="idle")
            watcher._stop_event.wait()

        watchers.AccountWatcher._run = fake_run

    def tearDown(self):
        watchers.stop_all(timeout=2)
        config.get_all_account_dicts, watchers.AccountWatcher._run = self._orig

    def states(self):
        return {s["account_id"]: s for s in watchers.status()}


class SyncTests(WatcherTestCase):
    def test_sync_starts_the_job_workers(self):
        # After the first-run setup nothing else would start them.
        with mock.patch.object(rescan, "start_workers") as start:
            watchers.sync()
        start.assert_called_once_with()

    def test_sync_starts_stops_and_restarts(self):
        self.accounts = [support.account_dict("a", "Alpha"), support.account_dict("b", "Beta")]
        self.assertEqual(watchers.start_all(), ["a", "b"])
        self.assertTrue(wait_for(lambda: sorted(self.runs) == ["a", "b"]))
        self.assertEqual(watchers.start_all(), [])

        status = watchers.status()
        self.assertEqual([s["name"] for s in status], ["Alpha", "Beta"])
        for row in status:
            self.assertEqual(set(row), STATUS_KEYS)
            self.assertTrue(row["alive"])
            self.assertEqual(row["state"], "idle")

        old_a = watchers._watchers["a"]
        self.accounts = [
            dict(support.account_dict("a", "Alpha"), password="changed"),  # noqa: S106 - test fixture
            support.account_dict("c", "Gamma"),
        ]
        actions = watchers.sync()
        self.assertEqual(actions, {"started": ["c"], "stopped": ["b"], "restarted": ["a"]})
        self.assertFalse(old_a.is_alive())
        self.assertIsNot(watchers._watchers["a"], old_a)
        self.assertEqual(set(self.states()), {"a", "c"})

        # A rename alone does not reconnect.
        self.accounts[1]["name"] = "Gamma 2"
        self.assertEqual(watchers.sync(), {"started": [], "stopped": [], "restarted": []})
        self.assertEqual(self.states()["c"]["name"], "Gamma 2")

        self.assertTrue(watchers.restart("c"))
        self.assertFalse(watchers.restart("gone"))

        watchers.stop_all(timeout=2)
        self.assertEqual(watchers.status(), [])


class OverlapTests(WatcherTestCase):
    def setUp(self):
        super().setUp()
        self._timeout = watchers.SYNC_JOIN_TIMEOUT
        watchers.SYNC_JOIN_TIMEOUT = 0.2
        self.release = threading.Event()
        test = self

        def busy_run(watcher):
            # A scan that does not look at the stop event.
            test.runs.append(watcher.account_id)
            test.release.wait()

        watchers.AccountWatcher._run = busy_run

    def tearDown(self):
        self.release.set()
        watchers.SYNC_JOIN_TIMEOUT = self._timeout
        super().tearDown()

    def test_replacement_waits_for_old_thread(self):
        self.accounts = [support.account_dict("a")]
        watchers.start_all()
        self.assertTrue(wait_for(lambda: self.runs == ["a"]))
        old = watchers._watchers["a"]

        self.accounts[0]["password"] = "changed"  # noqa: S105 - test fixture
        self.assertEqual(watchers.sync()["restarted"], ["a"])
        self.assertTrue(watchers.restart("a"))
        self.assertIs(watchers._watchers["a"], old)
        self.assertTrue(old.restart_pending)
        self.assertEqual(self.runs, ["a"])
        self.assertEqual(watchers.ensure_alive(), [])

        self.release.set()
        old.join(2)
        self.assertEqual(watchers.ensure_alive(), ["a"])
        self.assertTrue(wait_for(lambda: self.runs == ["a", "a"]))
        self.assertIsNot(watchers._watchers["a"], old)
        self.assertEqual(watchers._watchers["a"].account["password"], "changed")

    def test_mark_failed_leaves_a_live_watcher_alone(self):
        self.accounts = [support.account_dict("a")]
        watchers.start_all()
        live = watchers._watchers["a"]
        watchers.mark_failed(self.accounts[0], "auth_failed", "bad password")
        self.assertIs(watchers._watchers["a"], live)
        self.assertTrue(self.states()["a"]["alive"])


class EnsureAliveTests(WatcherTestCase):
    def test_dead_thread_is_restarted(self):
        self.accounts = [support.account_dict("a")]

        def crash(watcher):
            self.runs.append(watcher.account_id)
            raise RuntimeError("bug")

        watchers.AccountWatcher._run = crash
        watchers.start_all()
        self.assertTrue(wait_for(lambda: self.states()["a"]["state"] == "stopped" and not self.states()["a"]["alive"]))
        self.assertIn("bug", self.states()["a"]["last_error"])

        # Not before the backoff has passed.
        self.assertEqual(watchers.ensure_alive(), [])
        watchers._watchers["a"].ended_at -= 60
        self.assertEqual(watchers.ensure_alive(), ["a"])
        self.assertTrue(wait_for(lambda: len(self.runs) == 2))
        self.assertEqual(watchers._watchers["a"].backoff, watchers.BACKOFF_MIN * 2)

    def test_auth_failure_is_retried_slowly(self):
        self.accounts = [support.account_dict("a")]
        watchers.mark_failed(self.accounts[0], "auth_failed", "bad password")
        self.assertEqual(watchers.start_all(), [])
        self.assertEqual(self.states()["a"]["state"], "auth_failed")
        self.assertEqual(watchers.ensure_alive(), [])
        watchers._watchers["a"].ended_at -= watchers.AUTH_RETRY_INTERVAL + 1
        self.assertEqual(watchers.ensure_alive(), ["a"])
        self.assertTrue(wait_for(lambda: self.runs == ["a"]))

    def test_stopped_on_request_is_not_restarted(self):
        self.accounts = [support.account_dict("a")]
        watchers.start_all()
        w = watchers._watchers["a"]
        w.stop()
        w.join(2)
        w.ended_at -= 3600
        self.assertEqual(watchers.ensure_alive(), [])


class RealLoopTests(unittest.TestCase):
    """Runs the real AccountWatcher._run against a fake IMAP layer."""

    def setUp(self):
        self._orig = (imap.connect, rules.load_rules, watchers._pipeline)
        rules.load_rules = lambda account_id: []

    def tearDown(self):
        watchers.stop_all(timeout=2)
        imap.connect, rules.load_rules, watchers._pipeline = self._orig

    def test_auth_failure_stops_watcher(self):
        def connect(account=None, tls_mode=None):
            raise imap.FatalImapError("Authentication failed: [AUTHENTICATIONFAILED] nope")
        imap.connect = connect
        watchers.set_pipeline(None, None, None)
        w = watchers.AccountWatcher(support.account_dict("a"))
        w.start()
        w.join(2)
        self.assertFalse(w.is_alive())
        self.assertEqual(w.state, "auth_failed")
        self.assertIn("AUTHENTICATIONFAILED", w.last_error)

    def test_transient_error_reconnects(self):
        attempts = []
        done = threading.Event()

        def connect(account=None, tls_mode=None):
            attempts.append(1)
            if len(attempts) >= 2:
                done.set()
            raise ConnectionResetError("network down")
        imap.connect = connect
        watchers.set_pipeline(None, None, None)
        w = watchers.AccountWatcher(support.account_dict("a"), backoff=0)
        with self.assertLogs("boxwatchr.watchers", "WARNING") as cm:
            w.start()
            self.assertTrue(done.wait(2))
            w.stop()
            w.join(2)
        self.assertFalse(w.is_alive())
        self.assertEqual(w.state, "stopped")
        self.assertIn("network down", w.last_error)
        self.assertTrue(any("IMAP connection dropped: network down" in m for m in cm.output))

    def test_other_errors_are_not_called_connection_drops(self):
        attempts = []
        done = threading.Event()

        def connect(account=None, tls_mode=None):
            attempts.append(1)
            if len(attempts) >= 2:
                done.set()
            raise ValueError("bad state")
        imap.connect = connect
        watchers.set_pipeline(None, None, None)
        w = watchers.AccountWatcher(support.account_dict("a"), backoff=0)
        with self.assertLogs("boxwatchr.watchers", "WARNING") as cm:
            w.start()
            self.assertTrue(done.wait(2))
            w.stop()
            w.join(2)
        self.assertTrue(any("watcher error: bad state" in m for m in cm.output))
        self.assertFalse(any("IMAP connection dropped" in m for m in cm.output))


class RescanTests(unittest.TestCase):
    class Client:
        def __init__(self):
            self.folders = ["INBOX", "Junk"]
            self.created = []

        def list_folders(self):
            return [((), b"/", n) for n in self.folders]

        def folder_exists(self, name):
            return name in self.folders

        def create_folder(self, name):
            self.folders.append(name)
            self.created.append(name)

        def has_capability(self, cap):
            return False

        def subscribe_folder(self, name):
            pass

    def setUp(self):
        support.fresh_db()
        support.add_account("a")

    def tearDown(self):
        with rules._rules_lock:
            rules._rules.clear()
            rules._missing_destinations.clear()

    def _rescan(self):
        rule = rules.validate_rule({
            "name": "To Archive", "conditions": [{"field": "subject", "operator": "contains", "value": "x"}],
            "actions": [{"type": "move", "destination": "Archive"}],
        })
        rules._rules["a"] = [rule]
        calls = []

        def scan(client, account, uidvalidity=None, stop_event=None):
            calls.append(("scan", stop_event))
            return {1}

        def reprocess(client, current_uids, account, stop_event=None):
            calls.append(("reprocess", stop_event))

        client = self.Client()
        w = watchers.AccountWatcher(support.account_dict("a"))
        self.assertEqual(w._rescan(scan, reprocess, client, 5), {1})
        self.assertEqual(calls, [("scan", w._stop_event), ("reprocess", w._stop_event)])
        return w, client

    def test_rescan_creates_missing_destinations(self):
        w, client = self._rescan()
        self.assertEqual(client.created, ["Archive"])
        self.assertEqual(w.missing_destinations, [])
        self.assertEqual(len(rules.evaluate({"subject": "x"}, account_id="a")), 1)

    def test_rescan_only_notes_missing_destinations_when_creating_is_off(self):
        from boxwatchr import database
        database.set_config("create_missing_folders", "false")
        w, client = self._rescan()
        self.assertEqual(client.created, [])
        self.assertEqual(w.missing_destinations, ["Archive"])
        self.assertEqual(rules.evaluate({"subject": "x"}, account_id="a"), [])


class IdleFlagTests(unittest.TestCase):
    class Client:
        """Two IDLE rounds: a flag change on seq 2 plus a new message, then nothing."""

        def __init__(self, stop):
            self.stop = stop
            self.use_uid = True
            self.uids = [10, 11]
            self.rounds = [[(2, b"FETCH", (b"FLAGS", (b"$Junk",))), (3, b"EXISTS"),
                            (1, b"FETCH", (b"UID", 10, b"FLAGS", ()))]]
            self.seq_fetches = []

        def idle(self):
            pass

        def idle_check(self, timeout=1):
            if self.rounds:
                self.uids.append(12)
                return self.rounds.pop(0)
            self.stop.set()
            return []

        def idle_done(self):
            pass

        def search(self, criteria):
            return list(self.uids)

        def fetch(self, ids, items):
            if not self.use_uid:
                self.seq_fetches.append(ids)
                return {seq: {b"UID": self.uids[seq - 1]} for seq in ids}
            return {}

    def test_flag_changes_reach_the_callback(self):
        stop = threading.Event()
        client = self.Client(stop)
        changed, new = [], []
        imap._watch_idle(client, {10, 11}, lambda c, uid, msg: new.append(uid), stop,
                         flags_callback=lambda c, uids: changed.append(uids))
        self.assertEqual(changed, [{10, 11}])
        self.assertEqual(client.seq_fetches, [[2]])
        self.assertTrue(client.use_uid)

    def test_new_mail_is_not_a_flag_change(self):
        client = self.Client(threading.Event())
        self.assertEqual(imap.flag_change_uids(client, [(3, b"FETCH", (b"UID", 12, b"FLAGS", (b"$Junk",))),
                                                        (3, b"FETCH", (b"RFC822.SIZE", 5)), (b"OK", b"Still here")]),
                         {12})


class ServiceTests(WatcherTestCase):
    def test_job_workers_start_and_stop_with_the_watchers(self):
        watchers.start_all()
        self.assertTrue(rescan._workers and all(t.is_alive() for t in rescan._workers))
        watchers.stop_all(timeout=5)
        self.assertEqual(rescan._workers, [])
        rescan._stop.clear()

    def test_failures_are_notified(self):
        events = []
        with mock.patch.object(audit, "notify", lambda event, account_id, payload: events.append((event, account_id))):
            watchers.mark_failed(support.account_dict("a"), "auth_failed", "bad password")
            watchers.mark_failed(support.account_dict("b"), "stopped", "folder gone", config_error=True)
            watchers.mark_failed(support.account_dict("c"), "reconnecting", "network")
        self.assertEqual(events, [("watcher_auth_failed", "a"), ("watcher_down", "b")])

    def test_supervisor_restart(self):
        with self.assertRaises(ValueError):
            supervisor.restart("rspamd; reboot")
        with mock.patch.object(config, "SUPERVISOR_PASSWORD", ""):
            self.assertFalse(supervisor.restart("boxwatchr")[0])
        with mock.patch.object(config, "SUPERVISOR_PASSWORD", "x"), \
                mock.patch.object(rspamd_admin, "_run", return_value=(0, "boxwatchr: started")) as run:
            self.assertEqual(supervisor.restart("boxwatchr"), (True, "boxwatchr: started"))
        self.assertEqual(run.call_args[0][0][-2:], ["restart", "boxwatchr"])


class ConnectTests(unittest.TestCase):
    class Client:
        def __init__(self, host, port=None, ssl=None, ssl_context=None, timeout=None):
            self.logins = []
            self.host = host
            self.ssl_context = ssl_context

        def starttls(self, ssl_context=None):
            self.ssl_context = ssl_context

        def login(self, username, password):
            self.logins.append(("password", username, password))

        def oauth2_login(self, username, token):
            self.logins.append(("oauth2", username, token))

        def oauthbearer_login(self, username, token):
            self.logins.append(("oauthbearer", username, token))

        def capabilities(self):
            return (b"IMAP4REV1",)

    def test_oauth2_accounts_sign_in_with_a_token(self):
        from boxwatchr import oauth2
        account = dict(support.account_dict("a"), auth_type="oauth2", oauth_provider="google",
                       username="user@example.com", host="imap.googlemail.com")
        with mock.patch.object(imap, "IMAPClient", self.Client), \
                mock.patch.object(oauth2, "access_token", return_value="tok") as token:
            client = imap.connect(account=account)
            self.assertEqual(client.host, "imap.googlemail.com")
            self.assertEqual(client.logins, [("oauth2", "user@example.com", "tok")])
            self.assertTrue(client.ssl_context.check_hostname)
            token.assert_called_once()
            client = imap.connect(account=dict(support.account_dict("a"), auth_type="password", tls_mode="starttls"))
            self.assertEqual(client.logins, [("password", "user", "secret")])
            self.assertTrue(client.ssl_context.check_hostname)
            token.side_effect = oauth2.SignInRequired("grant expired")
            with self.assertRaises(imap.FatalImapError):
                imap.connect(account=account)
            token.side_effect = oauth2.OAuth2Error("token endpoint not reachable")
            with self.assertRaises(oauth2.OAuth2Error):
                imap.connect(account=account)

    def test_insecure_tls_or_oauth_destination_is_rejected_before_credentials_or_network(self):
        from boxwatchr import oauth2
        account = dict(support.account_dict("a"), auth_type="oauth2", oauth_provider="google", host="imap.gmail.com")
        with mock.patch.object(imap, "IMAPClient") as client, mock.patch.object(oauth2, "access_token") as token:
            for change in ({"host": "not-the-provider.example"}, {"port": 143}, {"tls_mode": "starttls"},
                           {"tls_mode": "none"}, {"tls_mode": "unknown"}, {"oauth_provider": "unknown"},
                           {"auth_type": "password", "tls_mode": "none"}):
                with self.subTest(change=change), self.assertRaises(imap.FatalImapError):
                    imap.connect(account=dict(account, **change))
            token.assert_not_called()
            client.assert_not_called()

    def test_operator_provider_can_use_oauthbearer(self):
        from boxwatchr import oauth2
        provider = {"imap_host": "mail.example", "mechanism": "OAUTHBEARER"}
        account = dict(support.account_dict("a"), auth_type="oauth2", oauth_provider="other", host="mail.example")
        with mock.patch.dict(oauth2.PROVIDERS, {"other": provider}), \
                mock.patch.object(oauth2, "access_token", return_value="tok"), \
                mock.patch.object(imap, "IMAPClient", self.Client):
            self.assertEqual(imap.connect(account=account).logins, [("oauthbearer", "user", "tok")])


class AuthClassificationTests(unittest.TestCase):
    def test_only_credential_errors_are_fatal(self):
        self.assertTrue(imap.is_auth_failure("[AUTHENTICATIONFAILED] Invalid credentials (Failure)"))
        self.assertTrue(imap.is_auth_failure("LOGIN failed."))
        self.assertTrue(imap.is_auth_failure("Authentication failed."))
        self.assertFalse(imap.is_auth_failure("[UNAVAILABLE] Temporary server failure, try again later"))
        self.assertFalse(imap.is_auth_failure("Too many simultaneous connections"))


if __name__ == "__main__":
    unittest.main()
