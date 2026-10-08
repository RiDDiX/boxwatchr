import json
import os
import re
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import support
from boxwatchr import blocklists, config, crypto, database, imap, netcheck, spam, watchers

crypto._KEY_PATH = os.path.join(support.TMP_DIR, "secret.key")
support.fresh_db()

from boxwatchr.web import app as web_app  # noqa: E402
from boxwatchr.web.app import app, init_app  # noqa: E402

init_app()

from boxwatchr.web import login as login_web, rule_form as rule_form_web, rules as rules_web  # noqa: E402
from boxwatchr.web import setup as setup_web, training as training_web  # noqa: E402

app.config["TESTING"] = True
web_app._PBKDF2_ITERATIONS = 1000  # the real 600000 rounds make every login slow

A1, A2 = "acct-one", "acct-two"
FOLDERS = []
SYNC_CALLS = []


def _fake_sync():
    row = database.get_account(A1)
    SYNC_CALLS.append(None if row is None else row["enabled"])


# No network and no watcher threads anywhere in this file.
imap.get_folder_list = lambda account: list(FOLDERS)
watchers.sync = _fake_sync
watchers.status = lambda: []
watchers.restart = lambda account_id: True
blocklists.refresh_now = lambda source_id=None: None
spam.get_stat = lambda: None
DNS_OK = [True]
netcheck.dns_status = lambda: DNS_OK[0]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeIMAP:
    calls = []

    def __init__(self, host, port=None, ssl=True, timeout=None):
        FakeIMAP.calls.append({"host": host, "port": port, "ssl": ssl, "timeout": timeout})

    def starttls(self):
        pass

    def login(self, username, password):
        FakeIMAP.calls[-1]["password"] = password

    def list_folders(self):
        return [((), b"/", "INBOX"), ((), b"/", "Junk")]

    def logout(self):
        pass


def csrf(client, path="/accounts"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


class WebTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        database.set_config("setup_complete", "true")
        database.set_config("check_for_updates", "false")
        for account_id, name in ((A1, "One"), (A2, "Two")):
            database.upsert_account(account_id, name, "192.0.2.10", 993, "u@example.com",
                                    crypto.encrypt_password("stored-pw"), "INBOX", 60, "ssl")
        config.reload()
        rs_dir = os.path.join(support.TMP_DIR, "rspamd-%s" % id(self))
        config.RSPAMD_LOCAL_D = os.path.join(rs_dir, "local.d")
        config.RSPAMD_MAPS_DIR = os.path.join(rs_dir, "maps")
        os.makedirs(config.RSPAMD_LOCAL_D)
        os.makedirs(config.RSPAMD_MAPS_DIR)
        FOLDERS[:] = ["INBOX", "Junk", "Archive"]
        SYNC_CALLS.clear()
        FakeIMAP.calls.clear()
        login_web._login_failures.clear()
        setup_web._test_imap_attempts.clear()
        self.c = app.test_client()
        self.tok = csrf(self.c)

    def post(self, path, **data):
        data.setdefault("_csrf_token", self.tok)
        return self.c.post(path, data=data)

    def select(self, account_id):
        self.assertEqual(self.post("/accounts/select/%s" % account_id).status_code, 302)

    def flashes(self, path="/rules"):
        return self.c.get(path).get_data(as_text=True)

    def set_password(self, password):
        database.set_config("web_password", web_app._hash_password(password))
        config.reload()

    def login(self, client, password):
        token = csrf(client, "/login")
        return client.post("/login", data={"_csrf_token": token, "password": password})


class PageTests(WebTestCase):
    def test_pages_render(self):
        r = self.c.get("/dashboard")
        self.assertEqual(r.status_code, 200)
        for header in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(header, r.headers)
        any_account = ["/dashboard", "/emails", "/training", "/training/jobs.json", "/logs", "/logs?account_id=nope",
                       "/accounts", "/accounts/%s/edit" % A1, "/config", "/rspamd", "/rspamd?new=1", "/blocklists",
                       "/blocklists/status.json", "/blocklists?q=x@example.org", "/api/version/check",
                       "/presets/crypto-investment-scams", "/presets/crypto-investment-scams/edit"]
        choosers = ["/rules", "/presets", "/lists"]
        per_account = ["/rules/new", "/presets/crypto-investment-scams/actions"]
        for path in any_account + choosers:
            self.assertEqual(self.c.get(path).status_code, 200, path)
        for path in per_account:
            self.assertEqual(self.c.get(path).status_code, 302, path)
        self.assertEqual(self.c.get("/emails/missing").status_code, 404)

        self.select(A1)
        for path in any_account + choosers + per_account:
            self.assertEqual(self.c.get(path).status_code, 200, path)

    def test_per_account_forms_carry_the_account(self):
        self.select(A1)
        database.insert_rule(account_id=A1, name="r", match="all", conditions_json="[]",
                             actions_json=json.dumps([{"type": "flag"}]))
        database.add_account_list_entry(A1, "block_domain", "spam.example")
        field = 'name="account_id" value="%s"' % A1
        for path in ("/rules", "/rules/new", "/presets", "/presets/crypto-investment-scams/actions", "/lists",
                     "/blocklists", "/training"):
            self.assertIn(field, self.c.get(path).get_data(as_text=True), path)
        self.assertEqual(self.c.get("/rules").get_data(as_text=True).count(field), 6)

    def test_page_number_is_clamped(self):
        for path in ("/emails", "/logs"):
            for page in ("1e18", str(10 ** 18), "-5", "x"):
                self.assertEqual(self.c.get("%s?page=%s" % (path, page)).status_code, 200, (path, page))

    def test_rule_form_offers_keep(self):
        self.select(A1)
        html = self.c.get("/rules/new").get_data(as_text=True)
        self.assertEqual(html.count('<option value="keep">Keep in place (stop processing)</option>'), 1)
        self.assertEqual(rules_web._ACTION_LABELS["keep"], "Keep in place (stop processing)")

    def test_proxy_examples_leave_rspamd_path_to_the_dashboard(self):
        for name in ("nginx.conf.example", "apache.conf.example"):
            with open(os.path.join(ROOT, "reverse-proxy", name)) as f:
                text = f.read()
            self.assertIn("/rspamd-ui/", text, name)
            self.assertNotRegex(text, r"(location|Location) /rspamd/", name)


class AccountSelectionTests(WebTestCase):
    def test_navbar_dropdown_has_a_form_per_account(self):
        r = self.c.get("/dashboard")
        html = r.get_data(as_text=True)
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertIn('data-bs-toggle="dropdown"', html)
        for target in ("all", A1, A2):
            self.assertEqual(html.count('action="/accounts/select/%s"' % target), 1, target)
        self.assertLess(html.index("/static/vendor/bootstrap/bootstrap.bundle.min.js"), html.index("</body>"))
        js = self.c.get("/static/vendor/bootstrap/bootstrap.bundle.min.js")
        self.assertEqual(js.status_code, 200)
        js.close()

    def test_per_account_pages_offer_a_chooser(self):
        for path in ("/rules", "/presets", "/lists", "/training"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertIn("Choose an account", html, path)
            # Navbar menu plus the chooser.
            self.assertEqual(html.count('action="/accounts/select/%s"' % A2), 2, path)
        self.select(A2)
        for path in ("/rules", "/presets", "/lists", "/training"):
            self.assertNotIn("Choose an account", self.c.get(path).get_data(as_text=True), path)

    def test_accounts_page_use_button(self):
        html = self.c.get("/accounts").get_data(as_text=True)
        self.assertEqual(html.count("Use this account</button>"), 2)
        self.assertNotIn('text-bg-primary">selected<', html)
        self.select(A1)
        html = self.c.get("/accounts").get_data(as_text=True)
        self.assertEqual(html.count("Use this account</button>"), 1)
        self.assertEqual(html.count('text-bg-primary">selected<'), 1)
        self.assertLess(html.index('data-name="One"'), html.index("selected<"))
        self.assertLess(html.index("selected<"), html.index('data-name="Two"'))

    def test_post_without_account_explains_how_to_pick(self):
        r = self.post("/lists/add", kind="block_domain", value="a.example")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/accounts"))
        self.assertIn("Use button on the Accounts page", self.flashes("/accounts"))


class SettingsTests(WebTestCase):
    def test_config_saves_both_retention_values(self):
        fields = dict(log_level="ERROR", dry_run="false", check_for_updates="false")
        self.assertEqual(self.post("/config", db_prune_days="7", email_prune_days="-3", **fields).status_code, 302)
        self.assertEqual((config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS), (7, 0))
        self.post("/config", db_prune_days="7", email_prune_days="90", **fields)
        self.assertEqual((config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS), (7, 90))
        self.assertEqual(database.get_config("email_prune_days"), "90")
        html = self.c.get("/config").get_data(as_text=True)
        self.assertIn('name="email_prune_days" class="form-control" value="90"', html)
        self.assertIn("0 keeps every email record", html)

    def test_rspamd_page_shows_dns_state(self):
        self.assertIn('DNS resolver</td><td><span class="badge text-bg-success">ok', self.c.get("/rspamd").get_data(as_text=True))
        DNS_OK[0] = False
        try:
            self.assertIn("failing", self.c.get("/rspamd").get_data(as_text=True))
        finally:
            DNS_OK[0] = True


class CsrfTests(WebTestCase):
    def test_non_ascii_token_is_refused_not_crashing(self):
        self.select(A1)
        self.assertEqual(self.c.post("/lists/add", data={"_csrf_token": "é", "kind": "block_domain",
                                                          "value": "x.example"}).status_code, 403)
        r = self.c.post("/api/test-imap", json={"host": "h"}, headers={"X-CSRF-Token": "é"})
        self.assertEqual(r.status_code, 403)

    def test_non_ascii_setup_token(self):
        database.set_config("setup_token", "abc")
        self.assertFalse(setup_web._setup_token_valid("é"))
        self.assertTrue(setup_web._setup_token_valid(" abc "))


class LoginLimitTests(WebTestCase):
    def test_parallel_wrong_passwords_hit_the_limit(self):
        self.set_password("pw")
        evaluated = []
        lock = threading.Lock()

        def slow_check(password, stored):
            with lock:
                evaluated.append(password)
            time.sleep(0.2)
            return False

        clients = []
        for _ in range(30):
            client = app.test_client()
            clients.append((client, csrf(client, "/login")))

        def attempt(pair):
            client, token = pair
            return client.post("/login", data={"_csrf_token": token, "password": "nope"}).status_code

        with mock.patch.object(login_web, "_check_password", slow_check):
            with ThreadPoolExecutor(max_workers=30) as pool:
                codes = list(pool.map(attempt, clients))
        self.assertLessEqual(len(evaluated), 5)
        self.assertGreaterEqual(codes.count(429), 25)

    def test_successful_logins_do_not_count(self):
        self.set_password("pw")
        for _ in range(8):
            self.assertEqual(self.login(app.test_client(), "pw").status_code, 302)

    def test_password_change_uses_the_login_limiter(self):
        self.set_password("pw")
        self.assertEqual(self.login(self.c, "pw").status_code, 302)
        self.tok = csrf(self.c, "/config")
        stored = config.WEB_PASSWORD
        for _ in range(5):
            r = self.post("/config", web_password="new", current_password="wrong")
            self.assertEqual(r.status_code, 302)
        r = self.post("/config", web_password="new", current_password="pw")
        self.assertEqual(r.status_code, 429)
        self.assertIn("Too many failed attempts", r.get_data(as_text=True))
        self.assertEqual(config.WEB_PASSWORD, stored)


class AccountTests(WebTestCase):
    def account_form(self, **overrides):
        data = {"account_name": "One", "imap_host": "192.0.2.10", "imap_port": "993",
                "imap_username": "u@example.com", "imap_folder": "INBOX", "tls_mode": "ssl",
                "poll_interval": "60", "imap_password": ""}
        data.update(overrides)
        return data

    def test_edit_needs_password_when_server_changes(self):
        for change in ({"imap_host": "192.0.2.99"}, {"imap_port": "143"}, {"tls_mode": "starttls"}):
            r = self.post("/accounts/%s/edit" % A1, **self.account_form(**change))
            self.assertEqual(r.status_code, 200, change)
            self.assertIn("Enter the password again", r.get_data(as_text=True))
        row = database.get_account(A1)
        self.assertEqual((row["host"], row["port"], row["tls_mode"]), ("192.0.2.10", 993, "ssl"))

        r = self.post("/accounts/%s/edit" % A1, **self.account_form(imap_host="192.0.2.10", poll_interval="120"))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(database.get_account(A1)["poll_interval"], 120)
        r = self.post("/accounts/%s/edit" % A1, **self.account_form(imap_host="192.0.2.99", imap_password="new"))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(database.get_account(A1)["host"], "192.0.2.99")

    def test_local_hosts_need_allow_local_imap(self):
        before = len(database.get_all_accounts())
        with mock.patch.dict(os.environ, {"ALLOW_LOCAL_IMAP": ""}):
            r = self.post("/accounts/new", **self.account_form(imap_host="127.0.0.1", imap_password="p"))
            self.assertEqual(r.status_code, 200)
            self.assertIn("ALLOW_LOCAL_IMAP", r.get_data(as_text=True))
            self.assertEqual(len(database.get_all_accounts()), before)
            # Private LAN hosts stay allowed.
            r = self.post("/accounts/new", **self.account_form(imap_host="192.168.1.20", imap_password="p"))
            self.assertEqual(r.status_code, 302)
        with mock.patch.dict(os.environ, {"ALLOW_LOCAL_IMAP": "true"}):
            r = self.post("/accounts/new", **self.account_form(imap_host="127.0.0.1", imap_password="p"))
            self.assertEqual(r.status_code, 302)
        self.assertEqual(len(database.get_all_accounts()), before + 2)

    def test_test_imap_stored_password_only_for_the_stored_server(self):
        payload = {"host": "192.0.2.10", "port": 993, "tls_mode": "ssl", "username": "u",
                   "use_stored": True, "account_id": A1}
        with mock.patch("imapclient.IMAPClient", FakeIMAP):
            for change in ({"host": "192.0.2.99"}, {"port": 143}, {"tls_mode": "starttls"}):
                r = self.c.post("/api/test-imap", json=dict(payload, **change), headers={"X-CSRF-Token": self.tok})
                self.assertFalse(r.get_json()["success"], change)
                self.assertIn("Enter the password", r.get_json()["error"])
            self.assertEqual(FakeIMAP.calls, [])
            r = self.c.post("/api/test-imap", json=payload, headers={"X-CSRF-Token": self.tok})
        self.assertTrue(r.get_json()["success"])
        self.assertEqual(FakeIMAP.calls[-1]["password"], "stored-pw")

    def test_delete_stops_the_watcher_before_deleting(self):
        r = self.post("/accounts/%s/delete" % A1)
        self.assertEqual(r.status_code, 302)
        self.assertIsNone(database.get_account(A1))
        self.assertEqual(SYNC_CALLS[0], 0)  # still in the database, but disabled
        self.assertIsNone(SYNC_CALLS[-1])


class ListTests(WebTestCase):
    def test_allowlist_rule_only_keeps(self):
        self.select(A1)
        self.assertEqual(self.post("/lists/rules").status_code, 302)
        rows = database.get_rules(A1)
        self.assertEqual([r["name"] for r in rows[:2]], ["Allowlisted senders", "Blocklisted senders"])
        self.assertEqual(json.loads(rows[0]["actions"]), [{"type": "keep"}])
        self.assertFalse(rows[0]["continue_processing"])
        self.assertEqual(json.loads(rows[1]["actions"]), [{"type": "learn_spam"}, {"type": "move", "destination": "Junk"}])
        self.assertIn("can be forged", self.c.get("/lists").get_data(as_text=True))


class AccountMismatchTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def test_lists(self):
        r = self.post("/lists/add", account_id=A2, kind="block_domain", value="a.example")
        self.assertEqual(r.status_code, 409)
        self.assertIn("different account", r.get_data(as_text=True))
        self.assertEqual(database.get_account_list(A1, "block_domain"), [])
        self.assertEqual(database.get_account_list(A2, "block_domain"), [])
        self.assertEqual(self.post("/lists/add", account_id=A1, kind="block_domain", value="a.example").status_code, 302)
        self.assertEqual(self.post("/lists/add", kind="block_domain", value="b.example").status_code, 302)
        self.assertEqual(sorted(database.get_account_list(A1, "block_domain")), ["a.example", "b.example"])
        self.assertEqual(self.post("/lists/remove", account_id=A2, kind="block_domain", value="a.example").status_code, 409)
        self.assertEqual(self.post("/lists/rules", account_id=A2).status_code, 409)
        self.assertEqual(database.get_rules(A1), [])

    def test_rules(self):
        rule_id = database.insert_rule(account_id=A1, name="r", match="all", conditions_json="[]",
                                       actions_json=json.dumps([{"type": "flag"}]))
        for action in ("delete", "move-up", "move-down", "toggle-enabled", "run"):
            r = self.post("/rules/%s/%s" % (rule_id, action), account_id=A2)
            self.assertEqual(r.status_code, 409, action)
        self.assertEqual(self.post("/rules/%s/edit" % rule_id, account_id=A2, name="x").status_code, 409)
        self.assertEqual(self.post("/rules/new", account_id=A2, name="x").status_code, 409)
        self.assertEqual(self.post("/rules/import", account_id=A2, rules_json="[]").status_code, 409)
        rows = database.get_rules(A1)
        self.assertEqual([(r["name"], r["enabled"]) for r in rows], [("r", 1)])
        self.assertEqual(self.post("/rules/%s/delete" % rule_id, account_id=A1).status_code, 302)
        self.assertEqual(database.get_rules(A1), [])

    def test_presets_training_blocklists(self):
        self.assertEqual(self.post("/presets/crypto-investment-scams/toggle", account_id=A2).status_code, 409)
        self.assertEqual(self.post("/presets/crypto-investment-scams/actions", account_id=A2, clear="1").status_code, 409)
        self.assertFalse(any(p["ap_enabled"] for p in database.get_account_presets(A1)))
        self.assertEqual(self.post("/training/run", account_id=A2, folder="Junk", learn_type="spam").status_code, 409)
        self.assertEqual(self.post("/blocklists/rule", account_id=A2).status_code, 409)
        self.assertEqual(database.get_rules(A1), [])
        self.assertEqual(self.post("/presets/crypto-investment-scams/toggle", account_id=A1).status_code, 302)


class RuleImportTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def rule(self, name, actions, **extra):
        return dict({"name": name, "match": "all", "actions": actions,
                     "conditions": [{"field": "subject", "operator": "contains", "value": name}]}, **extra)

    def test_import(self):
        data = [
            self.rule("a", [{"type": "flag"}], continue_processing="false"),
            self.rule("b", [{"type": "mark_read"}], continue_processing="true"),
            self.rule("c", [{"type": "move", "destination": "Nowhere"}]),
            self.rule("d", [{"type": "move", "destination": "Archive"}], enabled="false"),
        ]
        with mock.patch("boxwatchr.rules.refresh_missing_destinations") as refresh:
            r = self.post("/rules/import", rules_json=json.dumps(data))
        self.assertEqual(r.status_code, 302)
        refresh.assert_called_once_with(A1, FOLDERS)
        rows = {r["name"]: r for r in database.get_rules(A1)}
        self.assertEqual(sorted(rows), ["a", "b", "d"])
        self.assertEqual(rows["a"]["continue_processing"], 0)
        self.assertEqual(rows["b"]["continue_processing"], 1)
        self.assertEqual(rows["d"]["enabled"], 0)
        self.assertIn("Missing folder(s): Nowhere.", self.flashes())

        FOLDERS[:] = []  # server unreachable: import anyway, but say so
        with mock.patch("boxwatchr.rules.refresh_missing_destinations") as refresh:
            self.post("/rules/import", rules_json=json.dumps([self.rule("e", [{"type": "move", "destination": "Nowhere"}])]))
        refresh.assert_not_called()
        self.assertIn("e", {r["name"] for r in database.get_rules(A1)})
        self.assertIn("Could not reach the IMAP server to check folder(s) Nowhere.", self.flashes())

    def test_import_errors(self):
        for raw in ("[1]", "{}", "[{"):
            self.assertEqual(self.post("/rules/import", rules_json=raw).status_code, 400, raw)

    def test_rule_form_checks_folders_and_refreshes(self):
        form = {"name": "mv", "match": "all", "condition_field": "subject", "condition_operator": "contains",
                "condition_value": "y", "action_type": "move", "action_destination": "Nowhere"}
        r = self.post("/rules/new", **form)
        self.assertEqual(r.status_code, 200)
        self.assertIn("does not exist on the server", r.get_data(as_text=True))
        with mock.patch.object(rule_form_web, "refresh_missing_destinations") as refresh:
            r = self.post("/rules/new", **dict(form, action_destination="Archive"))
        self.assertEqual(r.status_code, 302)
        refresh.assert_called_once_with(A1, FOLDERS)


class TrainingTests(WebTestCase):
    def test_folder_lookup_uses_short_timeout(self):
        with mock.patch.object(training_web, "IMAPClient", FakeIMAP):
            r = self.c.get("/training/folders/%s" % A1)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"folders": ["INBOX", "Junk"]})
        self.assertEqual(FakeIMAP.calls[-1]["timeout"], 10)
        self.assertEqual(self.c.get("/training/folders/nope").status_code, 404)

    def test_unreachable_server(self):
        with mock.patch.object(training_web, "IMAPClient", side_effect=OSError("refused")):
            self.assertEqual(self.c.get("/training/folders/%s" % A1).status_code, 502)


class RspamdFileTests(WebTestCase):
    def test_custom_files_refuse_lua_and_includes(self):
        self.assertIn("rspamd's privileges", self.c.get("/rspamd?new=1").get_data(as_text=True))
        for content in ('.include "/etc/passwd"', "LUA_SCRIPT = 1;", "x = rspamd_config;"):
            r = self.post("/rspamd/files", name="mine.conf", content=content, new="1")
            self.assertEqual(r.status_code, 400, content)
            self.assertIn("Lua code and includes are not allowed", r.get_data(as_text=True))
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "mine.conf")))


if __name__ == "__main__":
    unittest.main()
