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
from boxwatchr.web import presets as presets_web, report_api, rspamd_admin as rspamd_web  # noqa: E402
from boxwatchr import presets, rspamd_admin  # noqa: E402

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
                       "/presets/crypto-scams", "/presets/crypto-scams/edit"]
        choosers = ["/rules", "/presets", "/lists"]
        per_account = ["/rules/new", "/presets/crypto-scams/actions"]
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
        for path in ("/rules", "/rules/new", "/presets", "/presets/crypto-scams/actions", "/lists",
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
            # The navbar menu and the one next to the page title.
            self.assertEqual(html.count('action="/accounts/select/%s"' % target), 2, target)
        self.assertLess(html.index("/static/vendor/bootstrap/bootstrap.bundle.min.js"), html.index("</body>"))
        js = self.c.get("/static/vendor/bootstrap/bootstrap.bundle.min.js")
        self.assertEqual(js.status_code, 200)
        js.close()

    def test_per_account_pages_offer_a_chooser(self):
        for path in ("/rules", "/presets", "/lists", "/training"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertIn("Choose an account", html, path)
            # Navbar menu plus the chooser; training also keeps its title menu.
            self.assertEqual(html.count('action="/accounts/select/%s"' % A2), 3 if path == "/training" else 2, path)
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
        self.assertEqual(self.post("/presets/crypto-scams/toggle", account_id=A2).status_code, 409)
        self.assertEqual(self.post("/presets/crypto-scams/actions", account_id=A2, clear="1").status_code, 409)
        self.assertFalse(any(p["ap_enabled"] for p in database.get_account_presets(A1)))
        self.assertEqual(self.post("/training/run", account_id=A2, folder="Junk", learn_type="spam").status_code, 409)
        self.assertEqual(self.post("/blocklists/rule", account_id=A2).status_code, 409)
        self.assertEqual(database.get_rules(A1), [])
        self.assertEqual(self.post("/presets/crypto-scams/toggle", account_id=A1).status_code, 302)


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

TITLE_RE = re.compile(r'<h1 [^>]*page-title[^>]*>.*?</h1>', re.S)


class AccountSwitchTests(WebTestCase):
    PAGES = ("/dashboard", "/emails", "/rules", "/presets", "/lists", "/training", "/logs")

    def test_title_menu_sits_next_to_the_title(self):
        self.select(A1)
        for path in self.PAGES:
            html = self.c.get(path).get_data(as_text=True)
            self.assertEqual(html.count('action="/accounts/select/%s"' % A2), 2, path)
            self.assertNotIn("badge", TITLE_RE.search(html).group(0), path)
            # Selected account: both menus use the filled button.
            self.assertEqual(html.count("btn btn-sm btn-primary dropdown-toggle"), 2, path)
            self.assertNotIn("btn-outline-secondary dropdown-toggle", html, path)

    def test_all_accounts_uses_the_outline_button(self):
        for path in ("/dashboard", "/emails", "/logs"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertEqual(html.count("btn btn-sm btn-outline-secondary dropdown-toggle"), 2, path)
            self.assertNotIn("btn-primary dropdown-toggle", html, path)

    def test_single_account_gets_a_plain_badge(self):
        database.delete_account(A2)
        config.reload()
        for path in self.PAGES + ("/rules/new", "/presets/crypto-scams/actions"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertNotIn('data-bs-toggle="dropdown"', html, path)
            self.assertIn('<span class="badge account-badge"><i class="bi bi-person-fill me-1"></i>One</span>', html, path)
            self.assertNotIn("account-badge", TITLE_RE.search(html).group(0), path)

    def test_badge_is_readable(self):
        with open(os.path.join(ROOT, "boxwatchr", "web", "static", "styles", "main.css")) as f:
            css = f.read()
        block = css[css.index(".account-badge {"):]
        block = block[:block.index("}")]
        self.assertIn("color: var(--c-primary-text)", block)
        self.assertIn("background-color: var(--c-primary)", block)


class TemplateHygieneTests(unittest.TestCase):
    def test_no_inline_event_handlers(self):
        folder = os.path.join(ROOT, "boxwatchr", "web", "templates")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name)) as f:
                text = f.read()
            self.assertNotIn("onclick=", text, name)
            self.assertNotIn("onsubmit=", text, name)
            self.assertNotRegex(text, r"<[^>]*\son[a-z]+\s*=", name)


class RuleFormOperatorTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def test_form_offers_any_operators_and_display_name(self):
        html = self.c.get("/rules/new").get_data(as_text=True)
        self.assertIn('<option value="contains_any">contains any of</option>', html)
        self.assertIn('<option value="not_contains_any">contains none of</option>', html)
        self.assertIn('value="sender_display_name"', html)
        self.assertIn("separate the values with <code>|</code>", html)
        js = self.c.get("/static/scripts/rules_edit.js")
        self.assertIn(b"contains_any", js.data)
        self.assertIn(b"separate with |", js.data)
        js.close()
        self.assertEqual(rules_web._FIELD_LABELS["sender_display_name"], "Display name")

    def test_save_and_show_contains_any(self):
        form = {"name": "lure", "match": "all", "condition_field": "sender_display_name",
                "condition_operator": "contains_any", "condition_value": "paypal|bank", "action_type": "flag"}
        self.assertEqual(self.post("/rules/new", **form).status_code, 302)
        row = database.get_rules(A1)[0]
        self.assertEqual(json.loads(row["conditions"]),
                         [{"field": "sender_display_name", "operator": "contains_any", "value": "paypal|bank"}])
        html = self.c.get("/rules/%s/edit" % row["id"]).get_data(as_text=True)
        self.assertIn('<option value="contains_any" selected>contains any of</option>', html)
        self.assertIn('placeholder="a|b|c (separate with |)"', html)
        self.assertIn("contains any of", self.c.get("/rules").get_data(as_text=True))

    def test_run_rule_passes_the_display_name(self):
        rule_id = database.insert_rule(
            account_id=A1, name="r", match="all",
            conditions_json=json.dumps([{"field": "sender_display_name", "operator": "contains", "value": "paypal"}]),
            actions_json=json.dumps([{"type": "flag"}]))
        with database._db() as conn:
            conn.execute(
                "INSERT INTO emails (id, account_id, uid, folder, sender, raw_headers, processed_at)"
                " VALUES ('e1', ?, '5', 'INBOX', 'x@evil.example', ?, ?)",
                (A1, 'From: "PayPal Service" <x@evil.example>\r\nSubject: hi\r\n', support.now()))
            conn.commit()
        client = mock.Mock()
        client.search.return_value = [5]
        with mock.patch.object(rule_form_web.imap, "connect", return_value=client), \
                mock.patch.object(rule_form_web.imap, "select_folder"), \
                mock.patch.object(rule_form_web, "check_rule", return_value=False) as check:
            self.assertEqual(self.post("/rules/%s/run" % rule_id, account_id=A1).status_code, 302)
        self.assertEqual(check.call_args[0][1]["sender_display_name"].lower(), "paypal service")


class BlocklistLabelTests(WebTestCase):
    def test_kind_labels_and_license_note(self):
        database.add_blocklist_source("Links", "https://example.org/hosts.txt", "url_host")
        html = self.c.get("/blocklists").get_data(as_text=True)
        self.assertIn('<td class="small">sender domain</td>', html)
        self.assertIn('<td class="small">link host</td>', html)
        self.assertIn('<option value="url_host">Lists link hosts</option>', html)
        self.assertIn("BW_BLOCKLIST_URL", html)
        if database.get_blocklist_source("builtin-phishing-army") is not None:
            self.assertIn("CC BY-NC 4.0", html)

    def test_add_link_host_feed(self):
        r = self.post("/blocklists/add", name="Links", url="https://example.org/hosts.txt", kind="url_host",
                      refresh_hours="6")
        self.assertEqual(r.status_code, 302)
        self.assertIn("url_host", [s["kind"] for s in database.get_blocklist_sources()])
        r = self.post("/blocklists/add", name="X", url="https://example.org/x.txt", kind="nope", refresh_hours="6")
        self.assertEqual(r.status_code, 400)
        self.assertIn("link hosts", r.get_data(as_text=True))


def _rules(*actions_list):
    return json.dumps([
        {"name": "r%s" % i, "match": "any",
         "conditions": [{"field": "subject", "operator": "contains_any", "value": "a|b"}],
         "actions": actions, "continue_processing": False}
        for i, actions in enumerate(actions_list, start=1)
    ])


def _preset_row(preset_id, risk, rules, enabled=0, requires="[]", category="spam", version=1, built_in=1):
    return {"id": preset_id, "name": preset_id.title(), "description": "About %s" % preset_id, "category": category,
            "risk": risk, "notes": "Notes of %s" % preset_id, "requires": requires, "version": version,
            "built_in": built_in, "rules": rules, "patterns": "[]", "default_actions": "[]",
            "ap_enabled": enabled, "actions_override": None}


class PresetPageTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)
        move = [{"type": "learn_spam"}, {"type": "move", "destination": "{spam_folder}"}]
        own = json.dumps([{"name": "own", "match": "all", "actions": [{"type": "flag"}],
                           "conditions": [{"field": "sender_display_name", "operator": "contains", "value": "{own_address}"}]}])
        self.rows = [
            _preset_row("phishing", "low", _rules(move, [{"type": "flag"}]), enabled=1, category="phishing", version=1),
            _preset_row("spoof-display-name", "medium", own, requires='["own_address"]', category="phishing"),
            _preset_row("bec-replyto", "high", _rules([{"type": "flag"}]), category="fraud"),
            _preset_row("malware-av", "low", _rules(move), requires='["antivirus"]', category="malware"),
            _preset_row("custom-1", "medium", _rules(move), built_in=0, category="custom"),
        ]
        shipped = [{"id": "phishing", "version": 2}, {"id": "malware-av", "version": 1}]
        self.patches = [mock.patch.object(presets_web, "get_account_presets", return_value=self.rows),
                        mock.patch.object(presets_web, "BUILT_IN_PRESETS", shipped)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def html(self):
        r = self.c.get("/presets")
        self.assertEqual(r.status_code, 200)
        return r.get_data(as_text=True)

    def card(self, html, preset_id):
        start = html.index('data-preset="%s"' % preset_id)
        end = html.find("data-preset=", start + 1)
        return html[start:end if end > 0 else len(html)]

    def test_cards_by_category_with_risk_and_rules(self):
        html = self.html()
        for category in ("phishing", "fraud", "malware", "custom"):
            self.assertIn(">%s</h2>" % category, html)
        self.assertLess(html.index(">phishing</h2>"), html.index('data-preset="phishing"'))
        phishing = self.card(html, "phishing")
        self.assertIn('class="badge text-bg-success" title="Rarely catches wanted mail.">low risk', phishing)
        self.assertIn("2 rule(s)</summary>", phishing)
        self.assertIn("<details", phishing)
        self.assertIn("contains any of", phishing)
        self.assertIn("Notes of phishing", phishing)
        self.assertIn(">active<", phishing)
        self.assertIn("update available", phishing)
        self.assertIn(">Disable<", phishing.replace("\n", "").replace(" ", ""))
        self.assertIn('class="badge text-bg-warning"', self.card(html, "spoof-display-name"))
        self.assertIn('class="badge text-bg-danger"', self.card(html, "bec-replyto"))
        self.assertNotIn("update available", self.card(html, "malware-av"))
        self.assertIn(">custom<", self.card(html, "custom-1"))
        self.assertIn("/presets/custom-1/delete", html)
        self.assertNotIn("/presets/phishing/delete", html)
        self.assertIn('action="/presets/recommended"', html)
        self.assertIn('href="/presets/new"', html)

    def test_requirements(self):
        html = self.html()
        self.assertIn("Uses your address u@example.com.", self.card(html, "spoof-display-name"))
        self.assertIn("Needs an antivirus scanner on the rspamd page.", self.card(html, "malware-av"))
        database.upsert_account(A1, "One", "192.0.2.10", 993, "localuser", crypto.encrypt_password("pw"),
                                "INBOX", 60, "ssl")
        self.assertIn("rules that use it are skipped for &#39;localuser&#39;",
                      self.card(self.html(), "spoof-display-name"))

    def test_destination_dropdown(self):
        html = self.html()
        phishing = self.card(html, "phishing")
        self.assertIn('action="/presets/phishing/destination"', phishing)
        self.assertIn('<option value="">spam folder (Junk) (default)</option>', phishing)
        self.assertIn('<option value="Archive">Archive</option>', phishing)
        self.assertNotIn("/destination", self.card(html, "bec-replyto"))  # flag only
        FOLDERS[:] = []
        self.assertIn("folder list unavailable", self.card(self.html(), "phishing"))

    def test_preset_rules_validation(self):
        ok = [{"name": "a", "match": "any", "actions": [{"type": "move", "destination": "{spam_folder}"}],
               "conditions": [{"field": "subject", "operator": "contains", "value": "{own_domain}"}]}]
        clean, error = presets_web.validate_preset_rules(ok)
        self.assertIsNone(error)
        self.assertEqual(clean[0]["actions"], [{"type": "move", "destination": "{spam_folder}"}])
        bad = [
            [],
            {},
            [1],
            [dict(ok[0], name="")],
            [dict(ok[0], conditions=[{"field": "nope", "operator": "contains", "value": "x"}])],
            [dict(ok[0], conditions=[{"field": "subject", "operator": "wat", "value": "x"}])],
            [dict(ok[0], actions=[{"type": "move"}])],
            [dict(ok[0], actions=[{"type": "flag"}, {"type": "explode"}])],
            [dict(ok[0], actions=[{"type": "move", "destination": "{trash}"}])],
            ok * 51,
        ]
        for rules in bad:
            clean, error = presets_web.validate_preset_rules(rules)
            self.assertIsNone(clean, rules)
            self.assertTrue(error, rules)


class PresetRouteTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def enabled(self, account_id=A1):
        return {p["id"] for p in database.get_account_presets(account_id) if p["ap_enabled"]}

    def test_recommended_set(self):
        self.assertEqual(self.post("/presets/recommended", account_id=A2).status_code, 409)
        self.assertEqual(self.enabled(), set())
        self.assertEqual(self.post("/presets/recommended", account_id=A1).status_code, 302)
        expected = {p["id"] for p in presets.BUILT_IN_PRESETS if p["risk"] == "low"}
        expected |= {"dangerous-attachments", "auth-dmarc"}
        self.assertEqual(self.enabled(), expected)
        self.assertNotIn("newsletters", self.enabled())
        self.assertEqual(self.enabled(A2), set())
        names = [r["name"] for r in database.get_rules(A1)]
        self.assertTrue(names and all(n.startswith("[Preset] ") for n in names), names)
        self.post("/presets/recommended", account_id=A1)
        self.assertIn("already enabled", self.flashes("/presets"))

    def test_toggle_and_destination(self):
        self.assertEqual(self.post("/presets/phishing/toggle", account_id=A1).status_code, 302)
        self.assertIn("phishing", self.enabled())
        r = self.post("/presets/phishing/destination", account_id=A2, destination="Archive")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.post("/presets/phishing/destination", account_id=A1, destination="Archive").status_code, 302)
        override = json.loads(next(p["actions_override"] for p in database.get_account_presets(A1) if p["id"] == "phishing"))
        self.assertEqual(override, {"destination": "Archive", "mode": "full"})
        moves = [a["destination"] for r in database.get_rules(A1) if r["preset_id"] == "phishing"
                 for a in json.loads(r["actions"]) if a["type"] == "move"]
        self.assertTrue(moves and set(moves) == {"Archive"}, moves)
        self.assertIn('<option value="Archive" selected>Archive</option>', self.c.get("/presets").get_data(as_text=True))

        self.post("/presets/phishing/destination", account_id=A1, destination="Nowhere")
        self.assertIn("does not exist on the server", self.flashes("/presets"))
        self.post("/presets/phishing/destination", account_id=A1, destination="")
        self.assertIsNone(next(p["actions_override"] for p in database.get_account_presets(A1) if p["id"] == "phishing"))
        self.post("/presets/bec-replyto/destination", account_id=A1, destination="Archive")
        self.assertIn("does not move mail", self.flashes("/presets"))
        self.assertEqual(self.post("/presets/nope/destination", account_id=A1).status_code, 404)

    def override(self, preset_id="phishing"):
        return next(p["actions_override"] for p in database.get_account_presets(A1) if p["id"] == preset_id)

    def test_actions_page_destination_and_flag_only(self):
        self.post("/presets/phishing/toggle", account_id=A1)
        html = self.c.get("/presets/phishing/actions").get_data(as_text=True)
        self.assertIn('<option value="">spam folder (Junk) (default)</option>', html)
        self.assertIn('<option value="Archive">Archive</option>', html)
        self.assertIn('name="flag_only" value="1" id="flag_only">', html)
        self.assertNotIn("actions_json", html)

        r = self.post("/presets/phishing/actions", account_id=A1, destination="Archive", flag_only="1")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(json.loads(self.override()), {"destination": "Archive", "mode": "flag_only"})
        actions = [json.loads(r["actions"]) for r in database.get_rules(A1) if r["preset_id"] == "phishing"]
        self.assertTrue(actions and all({"type": "flag"} in a for a in actions), actions)
        self.assertFalse(any(x["type"] in ("move", "learn_spam", "learn_ham") for a in actions for x in a), actions)
        html = self.c.get("/presets/phishing/actions").get_data(as_text=True)
        self.assertIn('id="flag_only" checked>', html)
        self.assertIn('<option value="Archive" selected>Archive</option>', html)
        self.assertIn("Flag only on this account", self.c.get("/presets").get_data(as_text=True))
        # The destination dropdown on the presets page keeps the mode.
        self.post("/presets/phishing/destination", account_id=A1, destination="Junk")
        self.assertEqual(json.loads(self.override()), {"destination": "Junk", "mode": "flag_only"})

        r = self.post("/presets/phishing/actions", account_id=A1, destination="Nowhere")
        self.assertEqual(r.status_code, 400)
        self.assertIn("does not exist on the server", r.get_data(as_text=True))
        r = self.post("/presets/bec-replyto/actions", account_id=A1, destination="Archive")
        self.assertIn("does not move mail", r.get_data(as_text=True))
        self.assertEqual(self.post("/presets/bec-replyto/actions", account_id=A1, flag_only="1").status_code, 302)
        self.assertEqual(json.loads(self.override("bec-replyto")), {"destination": "", "mode": "flag_only"})

        self.post("/presets/phishing/actions", account_id=A1, destination="", flag_only="")
        self.assertIsNone(self.override())
        self.post("/presets/phishing/actions", account_id=A1, destination="Archive")
        self.post("/presets/phishing/actions", account_id=A1, clear="1")
        self.assertIsNone(self.override())

    def test_page_views_write_no_config(self):
        database.set_account_preset(A1, "phishing", True, json.dumps([{"type": "move", "destination": "Archive"}]))
        FOLDERS[:] = ["INBOX", "Spam", "Archive"]
        with mock.patch.object(database, "set_config", side_effect=AssertionError("written on GET")):
            html = self.c.get("/presets").get_data(as_text=True)
            self.assertIn("spam folder (Spam) (default)", html)
            self.assertIn('<option value="Archive" selected>Archive</option>', html)
            self.assertEqual(self.c.get("/presets/phishing/actions").status_code, 200)
            self.assertIn("(auto: Spam)", self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True))
        self.assertIsNone(database.get_config(database.ACCOUNT_SPAM_FOLDER_KEY % A1))
        # The remembered folder wins over a guess from the names.
        database.set_config(database.ACCOUNT_SPAM_FOLDER_KEY % A1, "Archive")
        self.assertIn("spam folder (Archive) (default)", self.c.get("/presets").get_data(as_text=True))

    def test_create_edit_and_delete_custom_preset(self):
        self.assertEqual(self.c.get("/presets/new").status_code, 200)
        rules = [{"name": "lure", "match": "any", "actions": [{"type": "move", "destination": "{spam_folder}"}],
                  "conditions": [{"field": "subject", "operator": "contains_any", "value": "gift card|wire"}]}]
        form = {"name": "Mine", "description": "d", "category": "custom", "risk": "low", "notes": "n",
                "rules_json": json.dumps(rules)}
        for change, message in (({"rules_json": "[{"}, "Invalid JSON"), ({"rules_json": "[]"}, "non-empty"),
                                ({"risk": "extreme"}, "Pick a risk"), ({"name": " "}, "Name is required")):
            r = self.post("/presets/new", **dict(form, **change))
            self.assertEqual(r.status_code, 400, change)
            self.assertIn(message, r.get_data(as_text=True))
        self.assertEqual(self.post("/presets/new", **form).status_code, 302)
        row = next(p for p in database.get_presets() if p["name"] == "Mine")
        self.assertFalse(row["built_in"])
        self.assertEqual((row["risk"], row["notes"], row["category"]), ("low", "n", "custom"))
        self.assertEqual(json.loads(row["rules"]), [dict(rules[0], continue_processing=False)])

        self.post("/presets/%s/toggle" % row["id"], account_id=A1)
        rules[0]["conditions"][0]["value"] = "gift card|wire|crypto"
        self.assertEqual(self.post("/presets/%s/edit" % row["id"], **dict(form, rules_json=json.dumps(rules))).status_code, 302)
        synced = [json.loads(r["conditions"]) for r in database.get_rules(A1) if r["preset_id"] == row["id"]]
        self.assertEqual(synced[0][0]["value"], "gift card|wire|crypto")
        self.assertIn("Mine", self.c.get("/presets/%s" % row["id"]).get_data(as_text=True))

        self.assertEqual(self.post("/presets/%s/delete" % row["id"]).status_code, 302)
        self.assertIsNone(database.get_preset(row["id"]))
        self.assertEqual([r for r in database.get_rules(A1) if r["preset_id"] == row["id"]], [])
        self.post("/presets/phishing/delete")
        self.assertIsNotNone(database.get_preset("phishing"))

    def test_built_in_pages_render_v2(self):
        html = self.c.get("/presets/auth-dmarc").get_data(as_text=True)
        self.assertIn("DMARC_POLICY_REJECT|DMARC_POLICY_QUARANTINE", html)
        self.assertIn("risk</span>", html)
        html = self.c.get("/presets/auth-dmarc/edit").get_data(as_text=True)
        self.assertIn("This is a built-in preset", html)
        self.assertIn("{spam_folder}", html)


class AccountReportTests(WebTestCase):
    def form(self, **overrides):
        data = {"account_name": "One", "imap_host": "192.0.2.10", "imap_port": "993",
                "imap_username": "u@example.com", "imap_folder": "INBOX", "tls_mode": "ssl",
                "poll_interval": "60", "imap_password": ""}
        data.update(overrides)
        return data

    def test_report_folders(self):
        # Off and unchecked until the user turns reporting on.
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertIn('<option value="" selected>Off</option>', html)
        self.assertIn('<option value="Junk">(auto: Junk)</option>', html)
        self.assertIn('name="report_blocklist" value="1" id="report_blocklist">', html)
        self.assertIn("contrib/thunderbird-report/", html)
        self.assertEqual(self.post("/accounts/%s/edit" % A1, **self.form(report_spam_folder="",
                                                                          report_ham_folder="")).status_code, 302)
        row = database.get_account(A1)
        self.assertEqual((row["report_spam_folder"], row["report_ham_folder"], row["report_blocklist"]), ("", "", 0))
        for spam_folder, ham_folder, message in (("INBOX", "", "watched folder"), ("Nowhere", "", "does not exist"),
                                                 ("Junk", "Junk", "must differ"), ("", "Junk", "the spam folder")):
            r = self.post("/accounts/%s/edit" % A1, **self.form(report_spam_folder=spam_folder,
                                                                 report_ham_folder=ham_folder))
            self.assertEqual(r.status_code, 200)
            self.assertIn(message, r.get_data(as_text=True))
        r = self.post("/accounts/%s/edit" % A1, **self.form(report_spam_folder="Junk", report_ham_folder="Archive"))
        self.assertEqual(r.status_code, 302)
        row = database.get_account(A1)
        self.assertEqual((row["report_spam_folder"], row["report_ham_folder"], row["report_blocklist"]),
                         ("Junk", "Archive", 0))
        self.post("/accounts/%s/edit" % A1, **self.form(report_spam_folder="", report_ham_folder="", report_blocklist="1"))
        row = database.get_account(A1)
        self.assertEqual((row["report_spam_folder"] or "", row["report_ham_folder"] or "", row["report_blocklist"]),
                         ("", "", 1))
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertIn('<option value="" selected>Off</option>', html)

        FOLDERS[:] = []  # no folder list: the form leaves the report settings alone
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertNotIn('name="report_spam_folder"', html)
        self.assertEqual(self.post("/accounts/%s/edit" % A1, **self.form()).status_code, 302)
        self.assertEqual(database.get_account(A1)["report_blocklist"], 1)

    def test_new_user_name_resyncs_the_presets(self):
        self.select(A1)
        self.post("/presets/spoof-display-name/toggle", account_id=A1)
        values = lambda: [c["value"] for r in database.get_rules(A1) if r["preset_id"] == "spoof-display-name"
                          for c in json.loads(r["conditions"]) if c["field"] == "sender_display_name"]
        self.assertIn("u@example.com", values())
        self.assertEqual(self.post("/accounts/%s/edit" % A1, **self.form(imap_username="me@new.example")).status_code, 302)
        self.assertIn("me@new.example", values())
        self.assertNotIn("u@example.com", values())

    def test_token_is_shown_once_and_can_be_revoked(self):
        self.assertIn("No token yet.", self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True))
        r = self.post("/accounts/%s/token" % A1)
        self.assertEqual(r.status_code, 200)
        token = re.search(r'value="([A-Za-z0-9_-]{40,})" readonly', r.get_data(as_text=True)).group(1)
        self.assertEqual(database.find_account_by_token(token)["id"], A1)
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertNotIn(token, html)
        self.assertIn("A token ending in <code>%s</code> is active." % token[-4:], html)
        self.assertNotIn(token, json.dumps([dict(r) for r in database.get_all_accounts()]))

        second = re.search(r'value="([A-Za-z0-9_-]{40,})" readonly',
                           self.post("/accounts/%s/token" % A1).get_data(as_text=True)).group(1)
        self.assertIsNone(database.find_account_by_token(token))
        self.assertEqual(self.post("/accounts/%s/token/revoke" % A1).status_code, 302)
        self.assertIsNone(database.find_account_by_token(second))
        self.assertIn("No token yet.", self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True))
        self.assertEqual(self.c.post("/accounts/%s/token" % A1).status_code, 403)  # CSRF
        self.assertEqual(self.post("/accounts/nope/token").status_code, 404)


class ReportApiTests(WebTestCase):
    TOKEN = "t" * 43
    RAW = b"From: a@example.org\r\nSubject: hi\r\nMessage-ID: <m1@example.org>\r\n\r\nbody\r\n"

    def setUp(self):
        super().setUp()
        database.set_api_token(A1, self.TOKEN)
        report_api._hits.clear()
        patcher = mock.patch.object(report_api, "reports")
        self.reports = patcher.start()
        self.addCleanup(patcher.stop)
        self.reports.report_raw.return_value = {"moved": True}
        self.api = app.test_client()  # no session, no CSRF token

    def call(self, kind="spam", body=RAW, auth="Bearer " + TOKEN):
        headers = {"Authorization": auth} if auth else {}
        return self.api.post("/api/report?kind=%s" % kind, data=body, headers=headers, content_type="message/rfc822")

    def test_token_auth(self):
        for auth in (None, "Bearer", "Bearer wrong", "Basic " + self.TOKEN, "Bearer " + self.TOKEN.upper()):
            r = self.call(auth=auth)
            self.assertEqual(r.status_code, 401, auth)
            self.assertFalse(r.get_json()["ok"])
        self.reports.report_raw.assert_not_called()
        r = self.call()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"ok": True, "kind": "spam", "moved": True})
        self.reports.report_raw.assert_called_once_with(A1, self.RAW, "spam")
        self.assertEqual(self.call(kind="ham", auth="bearer " + self.TOKEN).status_code, 200)
        self.assertEqual(self.reports.report_raw.call_args[0][2], "ham")
        database.set_api_token(A1, None)
        self.assertEqual(self.call().status_code, 401)

    def test_disabled_account_is_refused(self):
        database.update_account_enabled(A1, 0)
        r = self.call()
        self.assertEqual(r.status_code, 403)
        self.assertIn("disabled", r.get_json()["error"])
        self.reports.report_raw.assert_not_called()

    def test_bad_requests(self):
        self.assertEqual(self.call(kind="maybe").status_code, 400)
        self.assertEqual(self.call(kind="").status_code, 400)
        self.assertEqual(self.call(body=b"").status_code, 400)
        r = self.call(body=b"x" * (25 * 1024 * 1024 + 1))
        self.assertEqual(r.status_code, 413)
        self.assertIn("25 MB", r.get_json()["error"])
        # Larger than the 2 MB form limit is fine here.
        self.assertEqual(self.call(body=self.RAW + b"x" * (3 * 1024 * 1024)).status_code, 200)
        self.reports.report_raw.side_effect = RuntimeError("imap down")
        self.assertEqual(self.call().status_code, 500)
        self.assertEqual(self.api.get("/api/report").status_code, 405)

    def test_rate_limit_per_token(self):
        codes = [self.call().status_code for _ in range(61)]
        self.assertEqual(codes[:60], [200] * 60)
        self.assertEqual(codes[60], 429)
        database.set_api_token(A2, "u" * 43)
        self.assertEqual(self.call(auth="Bearer " + "u" * 43).status_code, 200)


class RspamdAntivirusTests(WebTestCase):
    def form(self, **fields):
        data = {"reject": "15", "add_header": "6", "greylist": "4", "min_learns": "200", "spam_threshold": "6",
                "ham_threshold": "-0.5", "autolearn": "1", "check_balance": "1", "rbl": list(rspamd_admin.RBL_NAMES),
                "av_icap_product": "custom", "av_virustotal_minimum_engines": "3"}
        data.update(fields)
        return data

    def test_page_shows_the_scanners(self):
        html = self.c.get("/rspamd").get_data(as_text=True)
        self.assertIn("Antivirus and content scanners", html)
        for scanner in ("clamav", "icap", "kaspersky_se", "virustotal", "metadefender", "oletools"):
            self.assertIn('name="av_%s_enabled"' % scanner, html)
        self.assertIn('<option value="eset" data-scheme="scan">ESET</option>', html)
        self.assertIn('data-scheme="squidclamav"', html)
        for secret in ("av_virustotal_apikey", "av_metadefender_apikey", "av_kaspersky_se_auth_string"):
            self.assertIn('type="password" id="%s" name="%s" value=""' % (secret, secret), html)
        self.assertIn("/static/scripts/rspamd.js", html)
        self.assertEqual(self.c.get("/static/scripts/rspamd.js").status_code, 200)

    def test_validation_errors(self):
        key = "a" * 64
        cases = (
            ({"av_clamav_enabled": "1", "av_clamav_servers": 'clamav:3310"; .include "/etc/passwd'}, "ClamAV servers must be host:port"),
            ({"av_clamav_enabled": "1", "av_clamav_servers": ""}, "ClamAV servers must be host:port"),
            ({"av_oletools_enabled": "1", "av_oletools_servers": "olefy"}, "oletools servers must be host:port"),
            ({"av_virustotal_enabled": "1", "av_virustotal_apikey": ""}, "VirusTotal needs an API key."),
            ({"av_kaspersky_se_enabled": "1", "av_kaspersky_se_servers": "kse:9999",
              "av_kaspersky_se_auth_string": "a\"b"}, "contains characters that are not allowed"),
            ({"av_metadefender_enabled": "1", "av_metadefender_apikey": 'k"; x'}, "contains characters that are not allowed"),
            ({"av_virustotal_enabled": "1", "av_virustotal_minimum_engines": "0"}, "minimum engines must be a whole number"),
            ({"av_virustotal_enabled": "1", "av_virustotal_minimum_engines": "many"}, "minimum engines must be a whole number"),
            ({"av_icap_enabled": "1", "av_icap_servers": "icap:1344", "av_icap_product": "nope"}, "Pick an ICAP product."),
            ({"av_icap_enabled": "1", "av_icap_servers": "icap:1344", "av_icap_scheme": "av respmod;"}, "ICAP scheme"),
        )
        for fields, message in cases:
            data = self.form(av_virustotal_apikey=key)
            data.update(fields)
            r = self.post("/rspamd/settings", **data)
            html = r.get_data(as_text=True)
            self.assertEqual(r.status_code, 400, fields)
            self.assertIn(message, html.replace("&#34;", '"').replace("&#39;", "'"), fields)
            self.assertNotIn(key, html, fields)
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf")))

    def test_own_scanner_file_is_left_alone_with_a_note(self):
        mine = 'clamav { servers = "10.0.0.9:3310"; }\n'
        with open(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf"), "w") as f:
            f.write(mine)
        r = self.post("/rspamd/settings", **self.form(av_clamav_enabled="1", av_clamav_servers="clamav:3310"))
        self.assertEqual(r.status_code, 302)
        self.assertIn("antivirus.conf in local.d was not written by boxwatchr", self.flashes("/rspamd"))
        with open(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf")) as f:
            self.assertEqual(f.read(), mine)
        self.assertIn("score 0 in rspamd 4.2", self.c.get("/rspamd").get_data(as_text=True))

    def test_secrets_are_kept_and_never_echoed(self):
        key = "0123456789abcdef" * 4
        fields = {"av_clamav_enabled": "1", "av_clamav_servers": "clamav:3310",
                  "av_icap_product": "kaspersky", "av_icap_scheme": "av/respmod", "av_icap_servers": "kse:1344",
                  "av_virustotal_enabled": "1", "av_virustotal_apikey": key, "av_virustotal_minimum_engines": "5"}
        self.assertEqual(self.post("/rspamd/settings", **self.form(**fields)).status_code, 302)
        av = rspamd_admin.load_settings()["antivirus"]
        self.assertEqual(av["virustotal"]["apikey"], key)
        self.assertEqual(int(av["virustotal"]["minimum_engines"]), 5)
        self.assertTrue(av["clamav"]["enabled"])
        self.assertEqual(av["icap"]["product"], "kaspersky")
        html = self.c.get("/rspamd").get_data(as_text=True)
        self.assertNotIn(key, html)
        self.assertIn('placeholder="saved, ends in ...cdef"', html)
        self.assertIn('value="clamav:3310"', html)
        self.assertIn('<option value="kaspersky" data-scheme="av/respmod" selected>', html)
        # A blank key field keeps the stored key.
        fields["av_virustotal_apikey"] = ""
        self.assertEqual(self.post("/rspamd/settings", **self.form(**fields)).status_code, 302)
        self.assertEqual(rspamd_admin.load_settings()["antivirus"]["virustotal"]["apikey"], key)
        self.assertEqual(rspamd_web._secret_hint("short"), "saved")
        self.assertEqual(rspamd_web._secret_hint(""), "")


if __name__ == "__main__":
    unittest.main()
