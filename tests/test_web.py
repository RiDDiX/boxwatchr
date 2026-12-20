import io
import json
import os
import re
from urllib.parse import parse_qs, urlparse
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
from boxwatchr.web import setup as setup_web  # noqa: E402
from boxwatchr.web import presets as presets_web, report_api, rspamd_admin as rspamd_web  # noqa: E402
from boxwatchr import presets, rspamd_admin  # noqa: E402
from boxwatchr import newsletters, oauth2, oidc, rescan, sessions, totp  # noqa: E402
from boxwatchr.web import api_stats, email_detail as email_detail_web  # noqa: E402
from boxwatchr.web import settings as settings_web  # noqa: E402
from boxwatchr.detect import llm  # noqa: E402

app.config["TESTING"] = True
web_app._PBKDF2_ITERATIONS = 1000  # the real 600000 rounds make every login slow
newsletters.refresh_unread_soon = lambda account_id: False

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

    def __init__(self, host, port=None, ssl=True, ssl_context=None, timeout=None):
        FakeIMAP.calls.append({"host": host, "port": port, "ssl": ssl, "ssl_context": ssl_context, "timeout": timeout})

    def starttls(self, ssl_context=None):
        FakeIMAP.calls[-1]["ssl_context"] = ssl_context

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
        # /config redirects to /settings/general
        any_account = ["/dashboard", "/dashboard?range=24h", "/dashboard?range=nope", "/activity", "/emails",
                       "/emails?filter=spam&q=x", "/training", "/training/jobs.json", "/logs", "/logs?account_id=nope",
                       "/accounts", "/accounts/new", "/accounts/%s/edit" % A1, "/settings/general", "/rspamd",
                       "/rspamd?new=1", "/blocklists", "/blocklists/status.json", "/blocklists?q=x@example.org",
                       "/api/version/check", "/api/stats", "/api/search?q=ab",
                       "/presets/crypto-scams", "/presets/crypto-scams/edit"]
        choosers = ["/rules", "/presets", "/lists"]
        per_account = ["/rules/new", "/rules/new?template=lookalike", "/presets/crypto-scams/actions"]
        for path in any_account + choosers:
            self.assertEqual(self.c.get(path).status_code, 200, path)
        for path in per_account:
            self.assertEqual(self.c.get(path).status_code, 302, path)
        self.assertEqual(self.c.get("/emails/missing").status_code, 404)
        self.assertEqual(self.c.get("/config").status_code, 302)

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
        # Import, reorder, and per rule: up, down, enable, shadow, run, delete.
        self.assertEqual(self.c.get("/rules").get_data(as_text=True).count(field), 8)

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

    def test_proxy_cannot_override_the_actual_transport_or_host(self):
        def capture(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            request_info = "%s://%s %s" % (
                environ["wsgi.url_scheme"], environ["HTTP_HOST"], environ["REMOTE_ADDR"],
            )
            return [request_info.encode()]

        with mock.patch.object(config, "TRUST_PROXY", True), mock.patch.object(app, "wsgi_app", capture):
            init_app()
            client = app.test_client()
            response = client.get("/", base_url="https://mail.example", headers={
                "X-Forwarded-Proto": "http",
                "X-Forwarded-Host": "other.example",
                "X-Forwarded-For": "192.0.2.10",
            })
        self.assertEqual(response.get_data(as_text=True), "https://mail.example 192.0.2.10")
        self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")


class AccountSelectionTests(WebTestCase):
    def test_navbar_dropdown_has_a_form_per_account(self):
        r = self.c.get("/dashboard")
        html = r.get_data(as_text=True)
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertIn('data-bs-toggle="dropdown"', html)
        for target in ("all", A1, A2):
            # one menu, in the top bar, not next to the title
            self.assertEqual(html.count('action="/accounts/select/%s"' % target), 1, target)
        self.assertLess(html.index("/static/vendor/bootstrap/bootstrap.bundle.min.js"), html.index("</body>"))
        js = self.c.get("/static/vendor/bootstrap/bootstrap.bundle.min.js")
        self.assertEqual(js.status_code, 200)
        js.close()

    def test_per_account_pages_offer_a_chooser(self):
        for path in ("/rules", "/presets", "/lists", "/training"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertIn("Choose an account", html, path)
            # Top bar menu plus the chooser.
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


class LocalTimeTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(time, "tzset"), "needs time.tzset")
    def test_offset_follows_daylight_saving(self):
        old = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Berlin"
        time.tzset()
        try:
            self.assertEqual(web_app._utc_to_local("2026-01-15 12:00:00"), "2026-01-15 13:00:00")
            self.assertEqual(web_app._utc_to_local("2026-07-15 12:00:00"), "2026-07-15 14:00:00")
            self.assertEqual(web_app._local_date_to_utc("2026-01-15", "00:00:00"), "2026-01-14 23:00:00")
            self.assertEqual(web_app._local_date_to_utc("2026-07-15", "00:00:00"), "2026-07-14 22:00:00")
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()


class SettingsTests(WebTestCase):
    def test_banner_without_password(self):
        self.assertIn("No web password set", self.c.get("/dashboard").get_data(as_text=True))
        self.set_password("pw")
        client = app.test_client()
        self.login(client, "pw")
        self.assertNotIn("No web password set", client.get("/dashboard").get_data(as_text=True))

    def test_config_saves_both_retention_values(self):
        fields = dict(log_level="ERROR", dry_run="false", check_for_updates="false")
        self.assertEqual(self.post("/settings/general", db_prune_days="7", email_prune_days="-3", **fields).status_code, 302)
        self.assertEqual((config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS), (7, 0))
        self.post("/settings/general", db_prune_days="7", email_prune_days="90", **fields)
        self.assertEqual((config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS), (7, 90))
        self.assertEqual(database.get_config("email_prune_days"), "90")
        html = self.c.get("/settings/general").get_data(as_text=True)
        self.assertIn('name="email_prune_days" class="form-control" value="90"', html)
        self.assertIn("0 keeps every email record", html)

    def test_processing_and_notifications_refuse_plaintext_settings(self):
        r = self.post("/settings/processing", llm_url="http://ollama.example", llm_model="llama3.2")
        self.assertEqual(r.status_code, 400)
        self.assertIn("https://", r.get_data(as_text=True))
        self.assertEqual(config.get("llm_url"), "")

        r = self.post("/settings/notifications/smtp", smtp_host="smtp.example", smtp_tls="none")
        self.assertEqual(r.status_code, 400)
        self.assertIn("Select STARTTLS or SSL", r.get_data(as_text=True))
        self.assertEqual(config.get("smtp_tls"), "starttls")

    def test_oidc_provider_change_drops_the_old_client_secret(self):
        config.save({"oidc_issuer": "https://old.example", "oidc_client_id": "same-id", "oidc_client_secret": "old"})
        r = self.post("/settings/security/oidc", issuer="https://new.example", client_id="same-id", allowed_emails="u@example.org")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(config.get("oidc_issuer"), "https://new.example")
        self.assertEqual(config.get("oidc_client_secret"), "")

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


class FirstRunSetupTests(WebTestCase):
    def setUp(self):
        super().setUp()
        support.fresh_db()
        database.set_config("setup_token", "first-run-token")
        config.reload()
        self.tok = csrf(self.c, "/setup")

    def test_browser_setup_creates_authenticated_dashboard_without_an_imap_account(self):
        form = {"browser_setup": "1", "setup_token": "first-run-token"}
        self.assertEqual(self.post("/setup", browser_setup="1", setup_token="wrong", web_password="p").status_code, 400)
        self.assertEqual(self.post("/setup", **form).status_code, 400)
        self.assertEqual(database.get_config("setup_token"), "first-run-token")
        response = self.post("/setup", **form, web_password="dashboard-password", disable_password="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/accounts/new")
        self.assertIsNone(database.get_config("setup_token"))
        self.assertEqual(database.get_all_accounts(), [])
        self.assertNotEqual(database.get_config("web_password"), "dashboard-password")
        self.assertEqual(self.c.get("/accounts/new").status_code, 200)
        self.assertEqual(app.test_client().get("/accounts/new").headers["Location"], "/login")
        config.reload()
        self.assertTrue(config.SETUP_COMPLETE)
        self.assertTrue(config.DRYRUN)
        self.assertEqual(self.c.get("/setup").headers["Location"], "/dashboard")
        self.tok = csrf(self.c, "/accounts/new")
        response = self.post("/accounts/new", account_options="1", connection="google",
                             imap_username="mailbox@example.com", oauth_client_id="app", oauth_client_secret="secret")
        self.assertEqual(response.status_code, 303)
        self.assertTrue(response.headers["Location"].startswith("https://accounts.google.com/"))

    def test_manual_setup_keeps_starttls_and_consumes_the_setup_token(self):
        decrypt = crypto.decrypt_password

        def guarded_decrypt(value):
            self.assertFalse(config.SETUP_COMPLETE and not config.WEB_PASSWORD)
            return decrypt(value)

        with mock.patch.object(crypto, "decrypt_password", side_effect=guarded_decrypt):
            response = self.post("/setup", setup_token="first-run-token", imap_host="192.0.2.10",
                                 imap_port="143", tls_mode="starttls", imap_username="user",
                                 imap_password="pass", imap_folder="INBOX", web_password="dashboard-password")
        self.assertEqual(response.status_code, 302)
        row = database.get_first_account()
        self.assertEqual((row["host"], row["port"], row["tls_mode"], row["auth_type"]),
                         ("192.0.2.10", 143, "starttls", "password"))
        self.assertIsNone(database.get_config("setup_token"))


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
        self.tok = csrf(self.c, "/settings/general")
        stored = config.WEB_PASSWORD
        for _ in range(5):
            r = self.post("/settings/security/password", web_password="new", current_password="wrong")
            self.assertEqual(r.status_code, 302)
        r = self.post("/settings/security/password", web_password="new", current_password="pw")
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
        payload = {"host": "192.0.2.10", "port": 993, "tls_mode": "ssl", "username": "u@example.com",
                   "use_stored": True, "account_id": A1}
        with mock.patch.object(imap, "IMAPClient", FakeIMAP):
            for change in ({"host": "192.0.2.99"}, {"port": 143}, {"tls_mode": "starttls"}, {"username": "other"}):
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
        self.assertEqual(self.post("/lists/add", kind="block_domain", value="shop.xn--p1ai").status_code, 302)
        self.assertIn("shop.xn--p1ai", database.get_account_list(A1, "block_domain"))
        self.post("/lists/add", kind="block_domain", value="1.2.3.44")
        self.assertNotIn("1.2.3.44", database.get_account_list(A1, "block_domain"))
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
        database.set_config("create_missing_folders", "false")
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

    def test_import_creates_missing_folders(self):
        created = []

        class Client:
            def list_folders(self):
                return [((), b"/", n) for n in FOLDERS + created]

            def folder_exists(self, name):
                return name in FOLDERS + created

            def create_folder(self, name):
                created.append(name)

            def has_capability(self, cap):
                return False

            def subscribe_folder(self, name):
                pass

            def logout(self):
                pass

        with mock.patch.object(imap, "connect", return_value=Client()):
            r = self.post("/rules/import", rules_json=json.dumps([self.rule("c", [{"type": "move", "destination": "Nowhere"}])]))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(created, ["Nowhere"])
        self.assertIn("c", {r["name"] for r in database.get_rules(A1)})
        self.assertIn("Created the folder(s) Nowhere on the server.", self.flashes())

    def test_import_errors(self):
        for raw in ("[1]", "{}", "[{"):
            self.assertEqual(self.post("/rules/import", rules_json=raw).status_code, 400, raw)

    def test_rule_form_checks_folders_and_refreshes(self):
        database.set_config("create_missing_folders", "false")
        form = {"name": "mv", "match": "all", "condition_field": "subject", "condition_operator": "contains",
                "condition_value": "y", "action_type": "move", "action_destination": "Nowhere"}
        r = self.post("/rules/new", **form)
        self.assertEqual(r.status_code, 200)
        self.assertIn("does not exist on the server", r.get_data(as_text=True))
        with mock.patch.object(rule_form_web, "refresh_destinations") as refresh:
            r = self.post("/rules/new", **dict(form, action_destination="Archive"))
        self.assertEqual(r.status_code, 302)
        refresh.assert_called_once_with(A1, FOLDERS)


class TrainingTests(WebTestCase):
    def test_folder_lookup_uses_short_timeout(self):
        with mock.patch.object(imap, "IMAPClient", FakeIMAP):
            r = self.c.get("/training/folders/%s" % A1)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"folders": ["INBOX", "Junk"]})
        self.assertEqual(FakeIMAP.calls[-1]["timeout"], 10)
        self.assertEqual(self.c.get("/training/folders/nope").status_code, 404)

    def test_unreachable_server(self):
        with mock.patch.object(imap, "IMAPClient", side_effect=OSError("refused")):
            self.assertEqual(self.c.get("/training/folders/%s" % A1).status_code, 502)


class RspamdFileTests(WebTestCase):
    def test_custom_files_refuse_lua_and_includes(self):
        self.assertIn("rspamd's privileges", self.c.get("/rspamd?new=1").get_data(as_text=True))
        for content in ('.include "/etc/passwd"', '.try_include "/etc/passwd"', "LUA_SCRIPT = 1;", "x = rspamd_config;"):
            r = self.post("/rspamd/files", name="mine.conf", content=content, new="1")
            self.assertEqual(r.status_code, 400, content)
            self.assertIn("Lua code and includes are not allowed", r.get_data(as_text=True))
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "mine.conf")))

TITLE_RE = re.compile(r'<h1 [^>]*page-title[^>]*>.*?</h1>', re.S)


class AccountSwitchTests(WebTestCase):
    PAGES = ("/dashboard", "/emails", "/rules", "/presets", "/lists", "/training", "/logs")

    def test_menu_sits_in_the_top_bar(self):
        # the account menu is in the top bar only, never in the title
        self.select(A1)
        for path in self.PAGES:
            html = self.c.get(path).get_data(as_text=True)
            self.assertEqual(html.count('action="/accounts/select/%s"' % A2), 1, path)
            self.assertLess(html.index('<header class="app-topbar'), html.index('action="/accounts/select/%s"' % A2), path)
            self.assertNotIn("badge", TITLE_RE.search(html).group(0), path)
            # Selected account: the menu uses the filled button.
            self.assertEqual(html.count("btn btn-sm btn-primary dropdown-toggle"), 1, path)
            self.assertNotIn("btn-outline-secondary dropdown-toggle", html, path)

    def test_all_accounts_uses_the_outline_button(self):
        for path in ("/dashboard", "/emails", "/logs"):
            html = self.c.get(path).get_data(as_text=True)
            self.assertEqual(html.count("btn btn-sm btn-outline-secondary dropdown-toggle"), 1, path)
            self.assertNotIn("btn-primary dropdown-toggle", html, path)

    def test_single_account_gets_a_plain_badge(self):
        database.delete_account(A2)
        config.reload()
        for path in self.PAGES + ("/rules/new", "/presets/crypto-scams/actions"):
            html = self.c.get(path).get_data(as_text=True)
            # The user menu is a dropdown too, so look for the account forms.
            self.assertNotIn('action="/accounts/select/', html, path)
            self.assertIn('<span class="badge account-badge"><i class="bi bi-person-fill me-1"></i>One</span>', html, path)
            self.assertNotIn("account-badge", TITLE_RE.search(html).group(0), path)

    def test_badge_is_readable(self):
        # the badge lives in components.css
        with open(os.path.join(ROOT, "boxwatchr", "web", "static", "styles", "components.css")) as f:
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

    def test_run_rule_skips_rows_from_an_old_uidvalidity(self):
        rule_id = database.insert_rule(
            account_id=A1, name="r", match="all",
            conditions_json=json.dumps([{"field": "subject", "operator": "contains", "value": "hi"}]),
            actions_json=json.dumps([{"type": "flag"}]))
        with database._db() as conn:
            for email_id, uid, uidvalidity in (("e1", "5", 7), ("e2", "6", 9)):
                conn.execute(
                    "INSERT INTO emails (id, account_id, uid, folder, uidvalidity, subject, processed_at)"
                    " VALUES (?, ?, ?, 'INBOX', ?, 'hi', ?)", (email_id, A1, uid, uidvalidity, support.now()))
            conn.commit()
        client = mock.Mock()
        client.search.return_value = [5, 6]
        with mock.patch.object(rule_form_web.imap, "connect", return_value=client), \
                mock.patch.object(rule_form_web.imap, "select_folder", return_value={b"UIDVALIDITY": 7}), \
                mock.patch.object(rule_form_web, "check_rule", return_value=False) as check:
            self.post("/rules/%s/run" % rule_id, account_id=A1)
        self.assertEqual(check.call_count, 1)
        self.assertIn("1 stored email(s) skipped", self.flashes())

    def test_new_folder_with_create_missing_folders_is_not_unreachable(self):
        database.set_config("create_missing_folders", "true")
        config.reload()
        form = {"name": "m", "match": "all", "condition_field": "subject", "condition_operator": "contains",
                "condition_value": "x", "action_type": "move", "action_destination": "Brand-new"}
        with mock.patch("boxwatchr.web.rule_form.refresh_destinations"):
            self.assertEqual(self.post("/rules/new", **form).status_code, 302)
        self.assertNotIn("Could not reach the IMAP server", self.flashes())
        FOLDERS[:] = []
        form["name"] = "n"
        self.post("/rules/new", **form)
        self.assertIn("Could not reach the IMAP server", self.flashes())


class BlocklistLabelTests(WebTestCase):
    def setUp(self):
        super().setUp()
        fetch = mock.patch.object(blocklists, "fetch", return_value=("bad.example\nspam.example\nbad.example", "new", None))
        self.fetch = fetch.start()
        self.addCleanup(fetch.stop)

    def test_kind_labels_and_license_note(self):
        database.add_blocklist_source("Links", "https://example.org/hosts.txt", "url_host")
        html = self.c.get("/blocklists").get_data(as_text=True)
        self.assertIn('<td class="small">sender domain</td>', html)
        self.assertIn('<td class="small">link host</td>', html)
        self.assertIn('<option value="url_host">Lists link hosts</option>', html)
        self.assertIn("https://phishing.army/license/", html)
        self.assertNotIn("Blackbook", html)
        self.assertNotIn("Block List Project", html)
        self.assertTrue(all(not row["enabled"] for row in database.get_blocklist_sources() if row["built_in"]))

    def test_add_link_host_feed(self):
        r = self.post("/blocklists/add", name="Links", url="https://example.org/hosts.txt", kind="url_host",
                      refresh_hours="6")
        self.assertEqual(r.status_code, 302)
        [row] = [s for s in database.get_blocklist_sources() if s["name"] == "Links"]
        self.assertEqual((row["kind"], row["entry_count"], row["enabled"]), ("url_host", 2, 0))
        self.assertIn("Found 2 usable entries", self.flashes())
        self.assertEqual(database.get_enabled_blocklist_values("url_host"), [])
        path = "/blocklists/apply"
        desired = {"source_id": [row["id"]], "enabled": [row["id"]]}
        self.assertEqual(self.post(path, **desired).status_code, 302)
        self.assertEqual(self.post(path, **desired).status_code, 302)
        self.assertEqual(database.get_enabled_blocklist_values("url_host"), ["bad.example", "spam.example"])
        self.assertEqual(self.post(path, source_id=[row["id"]]).status_code, 302)
        self.assertEqual(database.get_enabled_blocklist_values("url_host"), [])
        self.assertEqual(database.count_entries(row["id"]), 2)
        delete = "/blocklists/%s/delete" % row["id"]
        self.assertEqual(self.post(delete).status_code, 302)
        self.assertEqual(self.post(delete).status_code, 302)
        self.assertIsNone(database.get_blocklist_source(row["id"]))
        self.assertEqual(database.count_entries(row["id"]), 0)
        self.assertEqual(database.get_jobs(), [])
        r = self.post("/blocklists/add", name="X", url="https://example.org/x.txt", kind="nope", refresh_hours="6")
        self.assertEqual(r.status_code, 400)
        self.assertIn("link hosts", r.get_data(as_text=True))
        self.fetch.return_value = ("<html>bad format</html>", None, None)
        r = self.post("/blocklists/add", name="X", url="https://example.org/x.txt", kind="sender", refresh_hours="6")
        self.assertEqual(r.status_code, 400)
        self.assertTrue(all(s["name"] != "X" for s in database.get_blocklist_sources()))

    def test_batch_select_requires_a_key_and_preserves_unsubmitted_sources(self):
        urlhaus, optional = "builtin-urlhaus", "builtin-sfs-toxic"
        legacy = database.add_blocklist_source("Unsubmitted", "https://example.org/old.txt", "domain")
        form = {"source_id": [urlhaus, optional], "enabled": [urlhaus, optional]}
        self.assertEqual(self.post("/blocklists/apply", **form).status_code, 400)
        self.assertFalse(database.get_blocklist_source(optional)["enabled"])
        self.assertEqual(self.post("/settings/processing", hash_mb_key="test-key").status_code, 302)
        row = database.get_blocklist_source(urlhaus)
        self.assertEqual(row["last_status"], "pending verification")
        status = self.c.get("/blocklists/status.json").get_json()["sources"]
        self.assertEqual(next(s for s in status if s["id"] == urlhaus)["display_status"], "Pending successful download")
        with mock.patch("boxwatchr.web.blocklists._in_background") as refresh:
            self.assertEqual(self.post("/blocklists/apply", **form).status_code, 302)
            self.assertEqual(self.post("/blocklists/apply", **form).status_code, 302)
            refresh.assert_called_once_with(due=True)
        for source_id in (urlhaus, optional, legacy):
            self.assertTrue(database.get_blocklist_source(source_id)["enabled"])
        self.assertTrue(blocklists.refresh_source(database.get_blocklist_source(urlhaus)))
        self.assertEqual(database.get_blocklist_source(urlhaus)["last_status"], "ok")

    def test_editing_feed_origin_requires_explicit_key_choice(self):
        original = "https://example.org/keyed"
        source_id = database.add_blocklist_source("Keyed", original, "domain", auth_key="saved-key")
        path = "/blocklists/%s/auth" % source_id
        moved = "https://example.org:8443/other"
        for candidate in (moved, "https://example.net/other"):
            self.assertEqual(self.post(path, url=candidate).status_code, 302)
            self.assertIn("changing the feed host or port", self.flashes())
            self.assertEqual(database.get_blocklist_source(source_id)["url"], original)
        self.fetch.assert_not_called()
        self.assertEqual(self.post(path, url=moved, clear_auth_key="1").status_code, 302)
        self.fetch.assert_called_once_with(moved, None, None, {})
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["url"], row["auth_key"]), (moved, None))

    def test_feed_auth_key_is_encrypted_and_never_shown(self):
        r = self.post("/blocklists/add", name="Keyed", url="https://example.org/keyed.txt", kind="domain",
                      refresh_hours="6", auth_key="feed-secret-1")
        self.assertEqual(r.status_code, 302)
        [row] = [s for s in database.get_blocklist_sources() if s["name"] == "Keyed"]
        self.assertNotEqual(row["auth_key"], "feed-secret-1")
        self.assertEqual(crypto.decrypt_password(row["auth_key"]), "feed-secret-1")
        self.assertEqual(row["auth_header"], "Auth-Key")
        r = self.post("/blocklists/add", name="Bad", url="https://example.org/bad.txt", kind="domain",
                      refresh_hours="6", auth_header="Bad Header")
        self.assertEqual(r.status_code, 400)

        path = "/blocklists/%s/auth" % row["id"]
        self.assertEqual(self.post(path, auth_header="X-Key", auth_key="").status_code, 302)
        row = database.get_blocklist_source(row["id"])
        self.assertEqual((row["auth_header"], crypto.decrypt_password(row["auth_key"])), ("X-Key", "feed-secret-1"))
        self.post("/blocklists/builtin-urlhaus/auth", auth_header="Auth-Key", auth_key="abuse-secret-2")
        self.assertEqual(crypto.decrypt_password(database.get_blocklist_source("builtin-urlhaus")["auth_key"]),
                         "abuse-secret-2")
        html = self.c.get("/blocklists").get_data(as_text=True)
        self.assertIn("saved, blank keeps it", html)
        for page in (html, self.c.get("/blocklists/status.json").get_data(as_text=True)):
            for secret in ("feed-secret-1", "abuse-secret-2", row["auth_key"]):
                self.assertNotIn(secret, page)

        self.post(path, auth_header="X-Key", clear_auth_key="1")
        self.assertIsNone(database.get_blocklist_source(row["id"])["auth_key"])
        self.assertEqual(self.post("/blocklists/nope/auth", auth_key="x").status_code, 404)

    def test_feed_url_with_auth_key_placeholder(self):
        export = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt"
        self.assertEqual(database.get_blocklist_source("builtin-urlhaus")["url"], export)
        self.assertIn("Needs an auth key", self.c.get("/blocklists").get_data(as_text=True))

        path = "/blocklists/builtin-urlhaus/auth"
        recent = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
        database.replace_blocklist_entries("builtin-urlhaus", ["lastgood.example"], support.now())
        with database._db() as conn:
            conn.execute("UPDATE blocklist_sources SET etag = 'e', last_error = 'HTTP status 410'"
                         " WHERE id = 'builtin-urlhaus'")
            conn.commit()
        with mock.patch.object(blocklists, "fetch", return_value=("<html>error</html>", None, None)):
            self.assertEqual(self.post(path, url=recent, auth_key="abuse-secret-3").status_code, 302)
        row = database.get_blocklist_source("builtin-urlhaus")
        self.assertEqual((row["url"], row["etag"], row["entry_count"], row["auth_key"]), (export, "e", 1, None))
        self.assertIn("previous source is still configured", self.flashes())
        self.assertEqual(self.post(path, url=recent, auth_key="abuse-secret-3").status_code, 302)
        row = database.get_blocklist_source("builtin-urlhaus")
        self.assertEqual((row["url"], row["etag"], row["entry_count"], row["last_error"]), (recent, "new", 2, None))
        for bad in ("ftp://example.org/x", "https://example.org/" + "x" * 2048,
                    database.get_blocklist_source("builtin-disposable")["url"]):
            self.post(path, url=bad)
            self.assertEqual(database.get_blocklist_source("builtin-urlhaus")["url"], recent)

        html = self.c.get("/blocklists").get_data(as_text=True)
        self.assertIn("exports/{auth_key}/recent.csv", html)
        self.assertNotIn("abuse-secret-3", html)
        self.assertNotIn("Needs an auth key", html.split("builtin-urlhaus/auth")[1].split("</tr>")[0])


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
        expected.discard("malware-av")  # no scanner configured
        self.assertEqual(self.enabled(), expected)
        self.assertNotIn("newsletters", self.enabled())
        self.assertEqual(self.enabled(A2), set())
        names = [r["name"] for r in database.get_rules(A1)]
        self.assertTrue(names and all(n.startswith("[Preset] ") for n in names), names)
        self.post("/presets/recommended", account_id=A1)
        self.assertIn("already enabled", self.flashes("/presets"))

    def test_explicit_enable_is_idempotent(self):
        for _ in range(2):
            self.post("/presets/phishing/toggle", account_id=A1, enabled="1")
        self.assertIn("phishing", self.enabled())
        ids = [r["id"] for r in database.get_rules(A1)]
        self.post("/presets/phishing/toggle", account_id=A1, enabled="1")
        self.assertEqual(ids, [r["id"] for r in database.get_rules(A1)])
        for _ in range(2):
            self.post("/presets/phishing/toggle", account_id=A1, enabled="0")
        self.assertEqual(database.get_rules(A1), [])
        self.assertNotIn("phishing", self.enabled())

    def test_bulk_preset_failure_rolls_back_state_and_rules(self):
        sync = database._sync_preset_rules
        def fail_second(conn, account_id, preset, *args):
            if preset["id"] == "phishing":
                raise RuntimeError("rule rebuild interrupted")
            return sync(conn, account_id, preset, *args)

        with mock.patch.object(database, "_sync_preset_rules", side_effect=fail_second), self.assertRaises(RuntimeError):
            database.apply_account_presets(A1, ["auth-dmarc", "phishing"],
                                           presets.account_context(database.get_account(A1)), enabled=True)
        self.assertEqual(self.enabled(), set())
        self.assertEqual(database.get_rules(A1), [])

    def test_toggle_and_destination(self):
        database.set_config("create_missing_folders", "false")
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
        database.set_config("create_missing_folders", "false")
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
        self.assertEqual(sessions.check(token, "report")["account_id"], A1)
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertNotIn(token, html)
        self.assertIn("A token ending in <code>%s</code> is active." % token[-4:], html)
        self.assertNotIn(token, json.dumps([dict(r) for r in database.get_all_accounts()]))

        second = re.search(r'value="([A-Za-z0-9_-]{40,})" readonly',
                           self.post("/accounts/%s/token" % A1).get_data(as_text=True)).group(1)
        self.assertIsNone(sessions.check(token, "report"))
        self.assertEqual(self.post("/accounts/%s/token/revoke" % A1).status_code, 302)
        self.assertIsNone(sessions.check(second, "report"))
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
        js = self.c.get("/static/scripts/rspamd.js")
        self.assertEqual(js.status_code, 200)
        js.close()

    def test_validation_errors(self):
        key = "a" * 64
        cases = (
            ({"av_clamav_enabled": "1", "av_clamav_servers": 'clamav:3310"; .include "/etc/passwd'}, "ClamAV servers must be absolute Unix socket paths"),
            ({"av_clamav_enabled": "1", "av_clamav_servers": ""}, "ClamAV servers must be absolute Unix socket paths"),
            ({"av_oletools_enabled": "1", "av_oletools_servers": "olefy"}, "oletools servers must be absolute Unix socket paths"),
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
        r = self.post("/rspamd/settings", **self.form(av_clamav_enabled="1", av_clamav_servers="/run/clamav/clamd.sock"))
        self.assertEqual(r.status_code, 302)
        self.assertIn("antivirus.conf in local.d was not written by boxwatchr", self.flashes("/rspamd"))
        with open(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf")) as f:
            self.assertEqual(f.read(), mine)
        self.assertIn("score 0 in rspamd 4.2", self.c.get("/rspamd").get_data(as_text=True))

    def test_secrets_are_kept_and_never_echoed(self):
        key = "0123456789abcdef" * 4
        fields = {"av_clamav_enabled": "1", "av_clamav_servers": "/run/clamav/clamd.sock",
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
        self.assertIn('value="/run/clamav/clamd.sock"', html)
        self.assertIn('<option value="kaspersky" data-scheme="av/respmod" selected>', html)
        # A blank key field keeps the stored key.
        fields["av_virustotal_apikey"] = ""
        self.assertEqual(self.post("/rspamd/settings", **self.form(**fields)).status_code, 302)
        self.assertEqual(rspamd_admin.load_settings()["antivirus"]["virustotal"]["apikey"], key)
        self.assertEqual(rspamd_web._secret_hint("short"), "saved")
        self.assertEqual(rspamd_web._secret_hint(""), "")


def add_email(email_id, account_id=A1, ago="-1 hours", **fields):
    """An emails row processed `ago` (an SQLite modifier) with the given columns."""
    row = {"id": email_id, "account_id": account_id, "uid": str(abs(hash(email_id)) % 100000), "folder": "INBOX",
           "sender": "%s@example.org" % email_id, "subject": "subject %s" % email_id, "processed": 1}
    row.update(fields)
    names = ", ".join(row)
    marks = ", ".join("?" * len(row))
    with database._db() as conn:
        conn.execute("INSERT INTO emails (%s, processed_at) VALUES (%s, datetime('now', ?))" % (names, marks),  # noqa: S608 - test column names
                     tuple(row.values()) + (ago,))
        conn.commit()


class ShellTests(WebTestCase):
    def test_sidebar_entries_and_active_item(self):
        html = self.c.get("/dashboard").get_data(as_text=True)
        for href in ("/dashboard", "/activity", "/emails", "/quarantine", "/newsletters", "/senders", "/training",
                     "/rescan", "/rules", "/lists", "/blocklists", "/rspamd", "/campaigns", "/accounts",
                     "/settings/general", "/logs", "/settings/about"):
            self.assertIn('href="%s" class="side-link' % href, html, href)
        self.assertIn('<a href="/dashboard" class="side-link active" aria-current="page">', html)
        for path, href in (("/settings/about", "/settings/about"), ("/settings/security", "/settings/general"),
                           ("/config", "/settings/general"), ("/emails/x", "/emails"), ("/", "/dashboard"),
                           ("/blocklists/status.json", "/blocklists"), ("/presets", "/rules"), ("/nowhere", None)):
            item = web_app.nav_item_for(path)
            self.assertEqual(item["href"] if item else None, href, path)

    def test_protection_navigation_and_scope(self):
        self.select(A1)
        expected = (
            ("/blocklists", "Global catalog"),
            ("/lists", "Account · One"),
            ("/rules", "Account · One"),
            ("/presets", "Account · One"),
            ("/presets/new", "Global preset definition"),
            ("/presets/phishing", "Global preset definition"),
            ("/presets/phishing/edit", "Global preset definition"),
            ("/presets/phishing/actions", "Account · One"),
        )
        for path, scope in expected:
            html = self.c.get(path).get_data(as_text=True)
            self.assertIn('aria-label="Protection"', html, path)
            self.assertIn(scope, html, path)
            self.assertIn('href="/rescan#historical-preview"', html, path)
        self.assertIn('aria-label="Rule setup"', html)
        self.assertIn('href="/presets" aria-current="location"', html)

    def test_historical_preview_is_separate_from_apply(self):
        self.select(A1)
        database.set_config("retro_scan_days", "7")
        config.reload()
        html = self.c.get("/rescan").get_data(as_text=True)
        self.assertIn('id="historical-preview"', html)
        self.assertRegex(html, r'name="mode" value="dry_run"[^>]*>Preview rescan')
        self.assertRegex(html, r'name="mode" value="apply"[^>]*data-confirm="[^"]+"[^>]*>Apply rescan')
        self.assertIn("Apply retro-scan", html)

        database.set_config("dry_run", "true")
        config.reload()
        html = self.c.get("/rescan").get_data(as_text=True)
        self.assertRegex(html, r'name="mode" value="apply"[^>]* disabled>Apply rescan')
        self.assertNotIn('action="/rescan/retro"', html)

    def test_top_bar_pills_toasts_and_theme(self):
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertNotIn("pill-danger", html)
        self.assertNotIn("pill-violet", html)
        self.assertLess(html.index("/static/scripts/theme.js"), html.index("</head>"))
        database.set_config("dry_run", "true")
        database.set_config("shadow_mode_global", "true")
        config.reload()
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn('class="pill pill-danger"', html)
        self.assertIn('class="pill pill-violet"', html)
        # Flash messages arrive as toasts.
        self.post("/lists/add", kind="block_domain", value="a.example")
        html = self.c.get("/accounts").get_data(as_text=True)
        self.assertIn('class="toast bw-toast bw-toast-warning show"', html)
        self.assertIn("Use button on the Accounts page", html)

    def test_account_dots(self):
        watchers.status = lambda: [{"account_id": A1, "alive": True, "state": "idle", "last_error": None}]
        try:
            database.update_account_enabled(A2, 0)
            html = self.c.get("/dashboard").get_data(as_text=True)
        finally:
            watchers.status = lambda: []
        self.assertRegex(html, r'<li title="idle"><span class="status-dot ok"[^>]*></span><span>One.*?\(idle\)')
        self.assertRegex(html, r'<li title="disabled"><span class="status-dot off"[^>]*></span><span>Two.*?\(disabled\)')

    def test_scripts_are_files(self):
        # CSP script-src 'self': every <script> loads a file.
        folder = os.path.join(ROOT, "boxwatchr", "web", "templates")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name)) as f:
                for tag in re.findall(r"<script\b[^>]*>", f.read()):
                    self.assertIn(" src=", tag, name)

    def test_embed_mode_has_no_shell(self):
        add_email("e1")
        html = self.c.get("/emails/e1?embed=1").get_data(as_text=True)
        self.assertNotIn('class="app-sidebar', html)
        self.assertIn('class="embed-body"', html)
        self.assertIn('class="app-sidebar', self.c.get("/emails/e1").get_data(as_text=True))


class StatsApiTests(WebTestCase):
    def setUp(self):
        super().setUp()
        api_stats.clear_cache()
        add_email("spam1", spam_score=12.0, rspamd_action="add header", rule_matched=json.dumps(
            {"name": "r", "matched": ["r"]}), rspamd_symbols=json.dumps(["BAYES_SPAM"]),
            actions=json.dumps([{"type": "move", "destination": "Junk"}]), quarantined_at=support.now())
        add_email("ham1", spam_score=0.5, rspamd_action="no action")
        add_email("ham2", spam_score=-1.0, rspamd_action="no action", ago="-3 days")
        add_email("old", spam_score=6.0, rspamd_action="add header", ago="-10 days")
        add_email("pend", processed=0)
        add_email("rel", spam_score=7.0, rspamd_action="add header", released_at=support.now())
        add_email("other", account_id=A2, spam_score=20.0, rspamd_action="reject")

    def stats(self, query="range=7d&account=%s" % A1, client=None, headers=None):
        r = (client or self.c).get("/api/stats?" + query, headers=headers or {})
        return r

    def test_kpis_series_and_breakdowns(self):
        data = self.stats().get_json()
        kpis = {k["key"]: k for k in data["kpis"]}
        self.assertEqual(kpis["processed"]["value"], 5)  # the pending row counts as recorded
        self.assertEqual(kpis["processed"]["prev"], 1)
        self.assertEqual(kpis["spam"]["value"], 2)
        self.assertEqual(kpis["ham"]["value"], 2)
        self.assertEqual(kpis["pending"]["value"], 1)
        self.assertEqual(kpis["false_positives"]["value"], 1)
        self.assertIsNone(kpis["bayes"]["value"])  # rspamd is not reachable in the tests
        self.assertEqual(len(data["labels"]), 7)
        self.assertEqual(sum(kpis["processed"]["series"]), 5)
        self.assertEqual(sum(data["volume"]["spam"]), 2)
        self.assertEqual({a["key"]: a["count"] for a in data["actions"]}, {"move": 1, "none": 3})
        self.assertEqual([s["count"] for s in data["scores"]], [1, 1, 0, 1, 1, 0])
        self.assertEqual(data["top_rules"], [{"name": "r", "count": 1}])
        self.assertEqual(data["top_symbols"], [{"name": "BAYES_SPAM", "count": 1}])
        self.assertEqual(data["top_domains"], [{"name": "example.org", "count": 2}])
        self.assertTrue(data["status"]["dns"])
        hourly = self.stats("range=24h&account=%s" % A1).get_json()
        self.assertEqual(len(hourly["labels"]), 24)
        self.assertEqual({k["key"]: k["value"] for k in hourly["kpis"]}["processed"], 4)

    def test_scope_cache_and_errors(self):
        everything = {k["key"]: k["value"] for k in self.stats("range=7d&account=all").get_json()["kpis"]}
        self.assertEqual(everything["processed"], 6)
        self.select(A2)
        mine = {k["key"]: k["value"] for k in self.stats("range=7d").get_json()["kpis"]}
        self.assertEqual(mine["processed"], 1)
        self.assertEqual({k["key"]: k["value"] for k in self.stats().get_json()["kpis"]}["processed"], 5)
        add_email("later")
        self.assertEqual({k["key"]: k["value"] for k in self.stats().get_json()["kpis"]}["processed"], 5)
        api_stats.clear_cache()
        self.assertEqual({k["key"]: k["value"] for k in self.stats().get_json()["kpis"]}["processed"], 6)
        self.assertEqual(self.stats("range=1y").status_code, 400)
        self.assertEqual(self.stats("account=nope").status_code, 404)

    def test_needs_login_or_a_read_token(self):
        self.set_password("pw")
        anon = app.test_client()
        self.assertEqual(self.stats(client=anon).status_code, 401)
        _id, read = sessions.create_token("dash", "read")
        _id, report = sessions.create_token("addon", "report", A1)
        _id, bound = sessions.create_token("one", "read", A1)
        self.assertEqual(self.stats(client=anon, headers={"Authorization": "Bearer " + read}).status_code, 200)
        self.assertEqual(self.stats(client=anon, headers={"Authorization": "Bearer " + report}).status_code, 401)
        self.assertEqual(self.stats(client=anon, headers={"Authorization": "Bearer nope"}).status_code, 401)
        r = self.stats("range=7d", client=anon, headers={"Authorization": "Bearer " + bound})
        self.assertEqual(r.get_json()["account"], A1)
        self.assertEqual(self.stats("account=%s" % A2, client=anon,
                                    headers={"Authorization": "Bearer " + bound}).status_code, 403)
        self.assertEqual(anon.get("/api/search?q=sp", headers={"Authorization": "Bearer " + read}).status_code, 200)

    def test_sorting_moves_are_not_spam(self):
        add_email("sorted", rspamd_action="no action", quarantined_at=support.now(), quarantine_folder="Newsletters",
                  is_spam=0)
        add_email("trashed", rspamd_action="no action", quarantined_at=support.now(), quarantine_folder="Trash",
                  is_spam=1)
        api_stats.clear_cache()
        kpis = {k["key"]: k["value"] for k in self.stats().get_json()["kpis"]}
        self.assertEqual((kpis["spam"], kpis["ham"]), (3, 3))
        html = self.c.get("/emails?account=%s&filter=spam" % A1).get_data(as_text=True)
        self.assertIn("subject trashed", html)
        self.assertNotIn("subject sorted", html)

    def test_dashboard_page(self):
        html = self.c.get("/dashboard?range=24h").get_data(as_text=True)
        self.assertIn('data-stats-url="/api/stats?range=24h&amp;account=all"', html)
        self.assertIn('DNS resolver</td><td><span class="badge text-bg-success">ok', html)
        self.assertIn("/static/vendor/chartjs/chart.umd.min.js", html)
        self.assertIn('<a href="?range=24h" class="active" aria-current="true">24h</a>', html)
        self.assertIn('data-kpi="spam"', html)
        database.insert_audit(A1, "spam1", "rule", "move", "rule r", {"destination": "Junk"})
        api_stats.clear_cache()
        html = self.c.get("/activity").get_data(as_text=True)
        self.assertIn('<a href="/emails/spam1" data-drawer', html)


class SearchTests(WebTestCase):
    def test_groups_and_scope(self):
        add_email("needle1", subject="invoice overdue")
        add_email("needle2", account_id=A2, subject="invoice two")
        database.insert_rule(account_id=A1, name="Invoices", match="all", conditions_json="[]", actions_json="[]")
        data = self.c.get("/api/search?q=invoice").get_json()
        groups = {g["label"]: g["items"] for g in data["groups"]}
        self.assertEqual(len(groups["Mail"]), 2)
        self.assertEqual(groups["Rules"][0]["url"].split("/")[-1], "open")
        self.assertEqual(self.c.get("/api/search?q=i").get_json()["groups"], [])
        self.assertEqual({g["label"] for g in self.c.get("/api/search?q=quarant").get_json()["groups"]}, {"Pages"})
        self.select(A2)
        groups = {g["label"]: g["items"] for g in self.c.get("/api/search?q=invoice").get_json()["groups"]}
        self.assertEqual([i["url"] for i in groups["Mail"]], ["/emails/needle2"])
        self.assertNotIn("Rules", groups)
        # LIKE wildcards in the query are literal.
        self.assertEqual(self.c.get("/api/search?q=%25%25").get_json()["groups"], [])

    def test_rule_result_selects_its_account(self):
        rule_id = database.insert_rule(account_id=A2, name="x", match="all", conditions_json="[]", actions_json="[]")
        r = self.c.get("/rules/%s/open" % rule_id)
        self.assertTrue(r.headers["Location"].endswith("/rules/%s/edit" % rule_id))
        self.assertEqual(self.c.get("/rules/%s/edit" % rule_id).status_code, 200)


class EmailListTests(WebTestCase):
    def test_keyset_pages_and_filters(self):
        for i in range(55):
            add_email("m%02d" % i, ago="-%d minutes" % (i + 1), spam_score=9.0 if i % 5 == 0 else 1.0,
                      rspamd_action="add header" if i % 5 == 0 else "no action")
        html = self.c.get("/emails").get_data(as_text=True)
        self.assertEqual(html.count("data-row-check"), 50)
        self.assertIn('href="/emails/m00"', html)
        self.assertNotIn(">Newer</a>", html)
        older = re.search(r'&amp;before=([^"]+)"', html).group(1)
        html = self.c.get("/emails?filter=all&before=" + older.replace("&amp;", "&")).get_data(as_text=True)
        self.assertEqual(html.count("data-row-check"), 5)
        self.assertIn('href="/emails/m54"', html)
        self.assertNotIn("Older<i", html)
        newer = re.search(r'&amp;after=([^"]+)"', html).group(1)
        html = self.c.get("/emails?filter=all&after=" + newer.replace("&amp;", "&")).get_data(as_text=True)
        self.assertEqual(html.count("data-row-check"), 50)
        self.assertIn('href="/emails/m00"', html)
        spam = self.c.get("/emails?filter=spam").get_data(as_text=True)
        self.assertEqual(spam.count("data-row-check"), 11)
        self.assertIn('class="chip active" href="?filter=spam" aria-current="true">Spam <span class="count">11</span>', spam)
        self.assertEqual(self.c.get("/emails?q=m07@").get_data(as_text=True).count("data-row-check"), 1)
        self.assertEqual(self.c.get("/emails?before=garbage").status_code, 200)

    def test_detail_trace_explain_and_neighbours(self):
        database.insert_rule(account_id=A1, name="dmarc", match="all", conditions_json=json.dumps(
            [{"field": "auth_dmarc", "operator": "equals", "value": "fail"},
             {"field": "subject", "operator": "contains", "value": "nomatch"}]), actions_json=json.dumps([{"type": "flag"}]))
        add_email("a", ago="-3 minutes")
        add_email("b", ago="-2 minutes", spam_score=4.2, rspamd_action="no action", rspamd_symbols=json.dumps(["X_SYM"]),
                  enrich=json.dumps({"auth_dmarc": "fail", "sender_is_new": True, "domain_age_days": -1}))
        add_email("c", ago="-1 minutes")
        database.insert_audit(A1, "b", "user", "release", "released", {"destination": "INBOX"})
        html = self.c.get("/emails/b").get_data(as_text=True)
        self.assertIn('href="/emails/c"', html)
        self.assertIn('href="/emails/a"', html)
        self.assertIn("after rspamd scored 4.2", html)
        self.assertIn('<li class="trace-ok"><i class="bi bi-check me-1"></i><code>auth_dmarc</code>', html)
        self.assertIn('<li class="trace-no"><i class="bi bi-x me-1"></i><code>subject</code>', html)
        self.assertIn("DMARC result", html)
        self.assertIn("release", html)
        self.assertIn("X_SYM", html)
        embed = self.c.get("/emails/b?embed=1").get_data(as_text=True)
        self.assertIn('href="/emails/c?embed=1"', embed)
        self.assertEqual(email_detail_web.symbol_rows(json.dumps({"A": 1.5, "B": -3})), [("B", -3.0), ("A", 1.5)])
        self.assertEqual(email_detail_web.symbol_rows(json.dumps([{"name": "A", "score": 2}])), [("A", 2.0)])
        self.assertEqual(email_detail_web.symbol_rows("not json"), [])


class BulkTests(WebTestCase):
    def setUp(self):
        super().setUp()
        add_email("x1")
        add_email("x2")
        add_email("y1", account_id=A2)

    def test_queues_one_job_per_account(self):
        with mock.patch.object(rescan, "enqueue_bulk", side_effect=["job-a", "job-b"]) as enqueue:
            r = self.c.post("/emails/bulk", data={"_csrf_token": self.tok, "account_id": "", "action": "junk",
                                                  "ids": ["x1", "y1", "x2", "missing"]},
                            headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["count"], 3)
        calls = {c.args[0]: c.args[2] for c in enqueue.call_args_list}
        self.assertEqual(calls, {A1: ["x1", "x2"], A2: ["y1"]})
        self.assertEqual({c.args[1] for c in enqueue.call_args_list}, {"junk"})
        self.assertEqual({c.kwargs["actor"] for c in enqueue.call_args_list}, {"user"})

    def test_selected_account_only_and_refusals(self):
        self.select(A1)
        with mock.patch.object(rescan, "enqueue_bulk", return_value="job") as enqueue:
            r = self.post("/emails/bulk", account_id=A1, action="learn_spam", ids=["x1", "y1"], next="/emails?filter=spam")
            self.assertEqual(r.status_code, 302)
            self.assertTrue(r.headers["Location"].endswith("/emails?filter=spam"))
            enqueue.assert_called_once_with(A1, "learn_spam", ["x1"], actor="user")
            self.assertEqual(self.post("/emails/bulk", account_id=A2, action="junk", ids=["x1"]).status_code, 409)
            self.assertEqual(self.post("/emails/bulk", account_id=A1, action="junk", ids=["y1"]).status_code, 404)
            r = self.c.post("/emails/bulk", data={"_csrf_token": self.tok, "account_id": A1, "action": "nuke",
                                                  "ids": ["x1"]}, headers={"Accept": "application/json"})
            self.assertEqual(r.status_code, 400)
            for target in ("https://evil.example/", "//evil.example/", "/\\evil.example/"):
                r = self.post("/emails/bulk", account_id=A1, action="junk", ids=["x1"], next=target)
                self.assertTrue(r.headers["Location"].endswith("/emails"), target)
        self.assertEqual(enqueue.call_count, 4)
        self.assertEqual(self.c.post("/emails/bulk", data={"action": "junk", "ids": ["x1"]}).status_code, 403)

    def test_job_status(self):
        job_id = rescan.enqueue_bulk(A1, "block", ["x1"])
        data = self.c.get("/emails/bulk/%s" % job_id).get_json()
        self.assertEqual((data["status"], data["kind"], data["account_id"]), ("queued", "bulk", A1))
        other = rescan.submit("rescan", A1, {"mode": "dry_run"})
        self.assertEqual(self.c.get("/emails/bulk/%s" % other).status_code, 404)
        self.select(A2)
        self.assertEqual(self.c.get("/emails/bulk/%s" % job_id).status_code, 404)


class RuleBuilderTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def test_detect_fields_templates_and_shadow(self):
        html = self.c.get("/rules/new").get_data(as_text=True)
        self.assertIn('<optgroup label="Detection">', html)
        self.assertIn('<option value="domain_age_days" data-kind="number"', html)
        self.assertIn('<option value="sender_is_new" data-kind="bool"', html)
        self.assertIn('href="/rules/new?template=lookalike"', html)
        html = self.c.get("/rules/new?template=high-score").get_data(as_text=True)
        self.assertIn('value="High spam score"', html)
        self.assertIn('<option value="Junk" selected>Junk</option>', html)
        form = {"name": "new", "match": "all", "condition_field": "sender_is_new", "condition_operator": "equals",
                "condition_value": "true", "action_type": "flag", "shadow": "1"}
        self.assertEqual(self.post("/rules/new", **form).status_code, 302)
        row = database.get_rules(A1)[0]
        self.assertEqual(row["shadow"], 1)
        self.assertIn('name="shadow" value="1" id="shadow" checked', self.c.get("/rules/%s/edit" % row["id"]).get_data(as_text=True))
        self.assertEqual(self.post("/rules/%s/toggle-shadow" % row["id"], account_id=A1).status_code, 302)
        self.assertEqual(database.get_rule(row["id"])["shadow"], 0)

    def test_dry_run_against_stored_mail(self):
        add_email("hit", enrich=json.dumps({"auth_dmarc": "fail"}))
        add_email("miss", enrich=json.dumps({"auth_dmarc": "pass"}))
        add_email("other", account_id=A2, enrich=json.dumps({"auth_dmarc": "fail"}))
        form = {"name": "", "match": "all", "condition_field": "auth_dmarc", "condition_operator": "equals",
                "condition_value": "fail", "n": "200", "account_id": A1}
        data = self.post("/rules/test", **form).get_json()
        self.assertEqual((data["checked"], data["matched"]), (2, 1))
        self.assertEqual(data["matches"][0]["id"], "hit")
        self.assertEqual(database.get_rules(A1), [])
        r = self.post("/rules/test", **dict(form, condition_value="", condition_field="subject"))
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.post("/rules/test", **dict(form, account_id=A2)).status_code, 409)
        self.assertEqual(self.post("/rules/test", **dict(form, n="1")).get_json()["checked"], 1)

    def test_reorder_and_week_stats(self):
        ids = [database.insert_rule(account_id=A1, name=n, match="all", conditions_json="[]", actions_json="[]")
               for n in ("a", "b", "c")]
        add_email("m1", rule_matched=json.dumps({"name": "b", "matched": ["a", "b"]}))
        add_email("m2", rule_matched=json.dumps({"name": "b"}), shadow=1)
        html = self.c.get("/rules").get_data(as_text=True)
        self.assertIn("2 in 7 days (1 in shadow)", html)
        self.assertIn("1 in 7 days", html)
        r = self.c.post("/rules/reorder", data={"_csrf_token": self.tok, "account_id": A1,
                                                "rule_id": [ids[2], ids[0], ids[1]]},
                        headers={"Accept": "application/json"})
        self.assertEqual(r.get_json(), {"ok": True})
        self.assertEqual([row["name"] for row in database.get_rules(A1)], ["c", "a", "b"])
        r = self.c.post("/rules/reorder", data={"_csrf_token": self.tok, "account_id": A1, "rule_id": [ids[0]]},
                        headers={"Accept": "application/json"})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.post("/rules/reorder", account_id=A2, rule_id=ids).status_code, 409)


class TotpLoginTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.set_password("pw")
        self.secret = totp.new_secret()
        key = totp._key(self.secret)
        self.codes = totp.enable(self.secret, totp.hotp(key, totp.counter_at()))
        self.next_code = totp.hotp(key, totp.counter_at() + 1)

    def test_password_then_code(self):
        client = app.test_client()
        r = self.login(client, "pw")
        self.assertTrue(r.headers["Location"].endswith("/login/totp"))
        self.assertEqual(client.get("/dashboard").status_code, 302)
        page = client.get("/login/totp").get_data(as_text=True)
        self.assertIn('name="code"', page)
        token = csrf(client, "/login/totp")
        r = client.post("/login/totp", data={"_csrf_token": token, "code": "000000"})
        self.assertIn("That code is not valid", r.get_data(as_text=True))
        r = client.post("/login/totp", data={"_csrf_token": token, "code": self.next_code})
        self.assertTrue(r.headers["Location"].endswith("/dashboard"))
        self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_recovery_code_works_once(self):
        for expected in (302, 200):
            client = app.test_client()
            self.login(client, "pw")
            token = csrf(client, "/login/totp")
            r = client.post("/login/totp", data={"_csrf_token": token, "code": self.codes[0]})
            self.assertEqual(r.status_code, expected)
        self.assertEqual(totp.recovery_codes_left(), 9)

    def test_code_step_needs_the_password_step(self):
        client = app.test_client()
        self.assertTrue(client.get("/login/totp").headers["Location"].endswith("/login"))
        token = csrf(client, "/login")
        r = client.post("/login/totp", data={"_csrf_token": token, "code": self.next_code})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(client.get("/dashboard").status_code, 302)


class SessionTests(WebTestCase):
    def test_server_side_session(self):
        self.set_password("pw")
        client = app.test_client()
        self.login(client, "pw")
        self.assertEqual(client.get("/dashboard").status_code, 200)
        [row] = sessions.list()
        with client.session_transaction() as cookie:
            self.assertEqual(row["id"], sessions.key(cookie["sid"]))
            self.assertNotEqual(row["id"], cookie["sid"])
        sessions.revoke_id(row["id"])
        r = client.get("/dashboard")
        self.assertTrue(r.headers["Location"].endswith("/login"))
        self.login(client, "pw")
        [row] = sessions.list()
        token = csrf(client, "/dashboard")
        client.post("/logout", data={"_csrf_token": token})
        self.assertEqual(sessions.list(), [])
        self.assertEqual(client.get("/dashboard").status_code, 302)

    def test_oidc_start_does_not_lock_password_login(self):
        self.set_password("pw")
        client = app.test_client()
        with mock.patch.object(oidc, "enabled", return_value=True), \
                mock.patch.object(oidc, "login_url", return_value="https://idp.example/auth?x=1"):
            codes = [client.get("/login/oidc").status_code for _ in range(login_web._LOGIN_MAX_FAILURES + 1)]
        self.assertEqual(codes, [302] * login_web._LOGIN_MAX_FAILURES + [429])
        self.assertEqual(self.login(client, "pw").status_code, 302)

    def test_oidc_button_and_callback(self):
        self.set_password("pw")
        client = app.test_client()
        self.assertNotIn("/login/oidc", client.get("/login").get_data(as_text=True))
        self.assertEqual(client.get("/login/oidc/callback").status_code, 404)
        with mock.patch.object(oidc, "enabled", return_value=True), \
                mock.patch.object(oidc, "callback", return_value="me@example.com") as callback:
            self.assertIn('href="/login/oidc"', client.get("/login").get_data(as_text=True))
            error = client.get("/login/oidc/callback?error=denied&error_description=private-provider-message")
            self.assertEqual(error.status_code, 400)
            self.assertNotIn("private-provider-message", error.get_data(as_text=True))
            r = client.get("/login/oidc/callback?code=c&state=s")
            callback.assert_called_once_with("c", "s")
            self.assertIn('content="0;url=/dashboard"', r.get_data(as_text=True))
            self.assertEqual(client.get("/dashboard").status_code, 200)
            with mock.patch.object(oidc, "callback", side_effect=oidc.OIDCError("nope")):
                r = app.test_client().get("/login/oidc/callback?code=c&state=s")
                self.assertEqual(r.status_code, 403)
                self.assertIn("Single sign-on failed: nope", r.get_data(as_text=True))


class OAuthAccountTests(WebTestCase):
    def form(self, **overrides):
        data = {"account_name": "One", "imap_host": "192.0.2.10", "imap_port": "993",
                "imap_username": "u@example.com", "imap_folder": "INBOX", "tls_mode": "ssl",
                "poll_interval": "60", "imap_password": "", "account_options": "1", "auth_type": "password",
                "keyword_reports": "1", "max_moves_per_run": "200", "sent_folder": "", "trash_folder": ""}
        data.update(overrides)
        return data

    def test_options_are_saved_and_restart_the_watcher(self):
        with mock.patch.object(watchers, "restart") as restart:
            r = self.post("/accounts/%s/edit" % A1, **self.form(
                own_domains="Example.com, @example.org", authserv_id="mx.example.com", shadow="1",
                max_moves_per_run="50", trash_folder="Archive", trash_first="1"))
        self.assertEqual(r.status_code, 302)
        restart.assert_called_once_with(A1)
        row = database.get_account(A1)
        self.assertEqual(json.loads(row["own_domains"]), ["example.com", "example.org"])
        self.assertEqual((row["shadow"], row["max_moves_per_run"], row["trash_folder"], row["trash_first"],
                          row["keyword_reports"], row["authserv_id"]), (1, 50, "Archive", 1, 1, "mx.example.com"))
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertIn('value="example.com, example.org"', html)
        self.assertIn('id="shadow" checked', html)
        for bad in ({"max_moves_per_run": "0"}, {"own_domains": "not a domain"}, {"sent_folder": "Nope"}):
            r = self.post("/accounts/%s/edit" % A1, **self.form(**bad))
            self.assertEqual(r.status_code, 200, bad)
        with mock.patch.object(watchers, "restart") as restart:
            self.post("/accounts/%s/edit" % A1, **self.form(
                own_domains="example.com, example.org", authserv_id="mx.example.com", shadow="1",
                max_moves_per_run="50", trash_folder="Archive", trash_first="1"))
        restart.assert_not_called()

    def test_oauth_start_and_callback(self):
        r = self.post("/accounts/%s/edit" % A1, **self.form(auth_type="oauth2", oauth_provider="microsoft",
                                                         oauth_client_id="client-1", oauth_client_secret="s3cret"))
        self.assertEqual(r.status_code, 302)
        row = database.get_account(A1)
        self.assertEqual((row["auth_type"], row["oauth_provider"]), ("oauth2", "microsoft"))
        self.assertIn("Connect with Outlook / Microsoft 365", self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True))
        self.assertEqual(self.post("/oauth2/google/start", account_id=A1).status_code, 302)  # wrong provider
        self.assertEqual(self.post("/oauth2/nope/start", account_id=A1).status_code, 404)
        r = self.post("/oauth2/microsoft/start", account_id=A1)
        location = r.headers["Location"]
        self.assertTrue(location.startswith(oauth2.endpoint("microsoft", "authorize_url") + "?"))
        query = parse_qs(urlparse(location).query)
        self.assertEqual(query["client_id"], ["client-1"])
        self.assertEqual(query["redirect_uri"], ["http://localhost/oauth2/callback"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        state = query["state"][0]

        anon = app.test_client()  # callbacks can arrive without a browser session
        self.assertEqual(anon.get("/oauth2/callback?state=bogus&code=x").status_code, 400)
        with mock.patch.object(oauth2, "exchange") as exchange, mock.patch.object(watchers, "restart") as restart:
            r = anon.get("/oauth2/callback?state=%s&code=the-code" % state)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("Set-Cookie", r.headers)
        self.assertIn('url=/accounts/%s/edit#sign-in' % A1, r.get_data(as_text=True))
        entry, code = exchange.call_args.args
        self.assertEqual((entry["account_id"], entry["redirect_uri"], code),
                         (A1, "http://localhost/oauth2/callback", "the-code"))
        restart.assert_called_once_with(A1)
        # The state works once.
        self.assertEqual(anon.get("/oauth2/callback?state=%s&code=x" % state).status_code, 400)

    def test_global_apps_and_tenant(self):
        r = self.post("/settings/security/oauth", microsoft_client_id="ms-app", microsoft_client_secret="ms-s3cret",
                      microsoft_tenant="contoso.onmicrosoft.com", google_client_id="g-app", google_client_secret="")
        self.assertEqual(r.status_code, 302)
        self.assertEqual((config.get("oauth_microsoft_client_id"), config.get("oauth_microsoft_client_secret"),
                          config.get("oauth_google_client_id"), config.get("oauth_google_client_secret")),
                         ("ms-app", "ms-s3cret", "g-app", ""))
        self.assertNotEqual(database.get_config("oauth_microsoft_client_secret"), "ms-s3cret")
        html = self.c.get("/settings/security").get_data(as_text=True)
        self.assertNotIn("ms-s3cret", html)
        self.assertIn('value="contoso.onmicrosoft.com"', html)
        self.assertEqual(oauth2.endpoint("microsoft", "token_url"),
                         "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token")
        # A blank secret keeps the saved one; the checkbox removes it.
        self.post("/settings/security/oauth", microsoft_client_id="ms-app", microsoft_tenant="")
        self.assertEqual(config.get("oauth_microsoft_client_secret"), "ms-s3cret")
        self.assertEqual(config.get("oauth_microsoft_tenant"), "common")
        self.post("/settings/security/oauth", microsoft_client_id="ms-app", microsoft_clear_secret="1")
        self.assertEqual(config.get("oauth_microsoft_client_secret"), "")
        self.assertEqual(self.post("/settings/security/oauth", microsoft_tenant="../evil").status_code, 400)

    def test_account_form_folders_and_labels(self):
        FOLDERS[:] = ["INBOX", "Junk", "Archive", "Sent", "Deleted"]
        database.set_config(database.ACCOUNT_TRASH_FOLDER_KEY % A1, "Deleted")
        html = self.c.get("/accounts/%s/edit" % A1).get_data(as_text=True)
        self.assertIn('name="sent_folder"', html)
        self.assertIn('name="trash_folder"', html)
        self.assertIn("Detect from the server (Sent)", html)
        self.assertIn("Detect from the server (Deleted)", html)
        self.assertIn("Send rule moves to the Trash folder instead of the spam folder", html)
        self.assertIn('name="sent_folder"', self.c.get("/accounts/new").get_data(as_text=True))

    def test_new_oauth_account_needs_no_password(self):
        r = self.post("/accounts/new", **self.form(account_name="Three", imap_host="192.0.2.30",
                                                   auth_type="oauth2", oauth_provider="google"))
        self.assertEqual(r.status_code, 302)
        self.assertIn("#sign-in", r.headers["Location"])
        r = self.post("/accounts/new", **self.form(account_name="Four", imap_host="192.0.2.40"))
        self.assertIn("Password is required", r.get_data(as_text=True))

    def test_new_browser_sign_in_persists_pinned_account_and_reuses_draft(self):
        config.save({"oauth_google_client_id": "g-app", "oauth_microsoft_client_id": "ms-app"})
        for provider, host in (("google", "imap.gmail.com"), ("microsoft", "outlook.office365.com")):
            with self.subTest(provider=provider):
                initial = {row["id"] for row in database.get_all_accounts()}
                html = self.c.get("/accounts/new").get_data(as_text=True)
                draft = re.search(r'name="draft" value="([^"]+)"', html).group(1)
                form = {"account_options": "1", "draft": draft, "connection": provider,
                        "imap_username": "me@example.com", "imap_host": "untrusted.example",
                        "imap_port": "143", "tls_mode": "none", "token_url": "https://untrusted.example/"}
                response = self.post("/accounts/new", **form)
                self.assertEqual(response.status_code, 303)
                location = response.headers["Location"]
                self.assertTrue(location.startswith(oauth2.endpoint(provider, "authorize_url") + "?"))
                query = parse_qs(urlparse(location).query)
                self.assertEqual(query["login_hint"], ["me@example.com"])
                rows = [r for r in database.get_all_accounts() if r["id"] not in initial]
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual((row["host"], row["port"], row["tls_mode"], row["password"]), (host, 993, "ssl", ""))
                response = self.c.get("/oauth2/callback", query_string={"state": query["state"][0],
                                      "error": "access_denied", "error_description": "sensitive provider text"})
                html = response.get_data(as_text=True)
                self.assertIn("Sign-in was canceled.", html)
                self.assertNotIn("sensitive provider text", html)
                self.assertIn("/accounts/%s/edit#sign-in" % row["id"], html)
                self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
                self.assertEqual(self.post("/accounts/new", **form).status_code, 303)
                self.assertEqual(len(database.get_all_accounts()), len(initial) + 1)

    def test_new_browser_sign_in_rejects_bad_email_and_guides_missing_app(self):
        initial = len(database.get_all_accounts())
        form = {"account_options": "1", "connection": "google"}
        response = self.post("/accounts/new", imap_username="bad", **form)
        self.assertIn("Enter a valid mailbox email address.", response.get_data(as_text=True))
        self.assertEqual(len(database.get_all_accounts()), initial)
        response = self.post("/accounts/new", imap_username="me@example.com", **form)
        self.assertEqual(response.status_code, 302)
        pending = self.c.get(response.headers["Location"]).get_data(as_text=True)
        self.assertIn("Configure an OAuth2 app for Gmail", pending)
        self.assertIn("/settings/security#oauth-apps", pending)
        self.assertEqual(len(database.get_all_accounts()), initial + 1)

    def test_oauth_registration_failure_rolls_back_account(self):
        before = len(database.get_all_accounts())
        response = self.post("/accounts/new", account_options="1", connection="google",
                             imap_username="me@example.com", oauth_client_secret="without-a-client")
        self.assertIn("Enter the OAuth2 client ID with its client secret.", response.get_data(as_text=True))
        self.assertEqual(len(database.get_all_accounts()), before)


# Output of `codex login --device-auth` 0.179.0, piped; only the code is changed.
CODEX_DEVICE_OUTPUT = (
    "\nWelcome to Codex [v\x1b[90m0.179.0\x1b[0m]\n\x1b[90mOpenAI's command-line coding agent\x1b[0m\n\n"
    "Follow these steps to sign in with ChatGPT using device code authorization:\n\n"
    "1. Open this link in your browser and sign in to your account\n"
    "   \x1b[94mhttps://auth.openai.com/codex/device\x1b[0m\n\n"
    "2. Enter this one-time code \x1b[90m(expires in 15 minutes)\x1b[0m\n"
    "   \x1b[94mK7QX-4MZPD\x1b[0m\n\n"
    "\x1b[90mContinue only if you started this login in Codex. If a website or another person gave you this code, "
    "cancel.\x1b[0m\n"
)


class FakeLogin:
    started = []

    def __init__(self, argv, **kwargs):
        FakeLogin.started.append((argv, kwargs))
        self.stdout = io.StringIO(CODEX_DEVICE_OUTPUT)
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class LlmSettingsTests(WebTestCase):
    def setUp(self):
        super().setUp()
        FakeLogin.started.clear()
        for patch in (mock.patch.object(llm, "cli_status", side_effect=lambda provider: "not signed in"),
                      mock.patch.object(llm, "kill_group", side_effect=lambda proc: proc.kill()),
                      mock.patch.object(settings_web.shutil, "which", side_effect=lambda name: "/usr/bin/" + name),
                      mock.patch.object(settings_web.subprocess, "Popen", FakeLogin)):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(settings_web._stop_codex_login)

    def test_provider_is_validated(self):
        for provider, extra in (("codex", {}), ("claude", {"llm_model": "sonnet"})):
            r = self.post("/settings/processing", llm_provider=provider, llm_enabled="1", llm_url="http://ignored", **extra)
            self.assertEqual(r.status_code, 302, provider)
            self.assertEqual(config.get("llm_provider"), provider)
        for bad in ({"llm_provider": "openai"}, {"llm_provider": "ollama", "llm_enabled": "1"},
                    {"llm_provider": "ollama", "llm_url": "http://ollama.example", "llm_model": "llama3.2"},
                    {"llm_provider": "codex", "llm_model": "--dangerously-bypass-approvals-and-sandbox"}):
            self.assertEqual(self.post("/settings/processing", **bad).status_code, 400, bad)
        self.assertEqual(config.get("llm_provider"), "claude")
        r = self.post("/settings/processing", llm_provider="ollama", llm_enabled="1", llm_url="https://ollama.example",
                      llm_model="llama3.2:3b")
        self.assertEqual(r.status_code, 302)
        self.assertEqual((config.get("llm_provider"), config.get("llm_url")), ("ollama", "https://ollama.example"))
        html = self.c.get("/settings/processing").get_data(as_text=True)
        self.assertIn('<option value="ollama" selected>', html)
        self.assertIn("CLAUDE_CONFIG_DIR=%s" % os.path.join(config.DATA_DIR, "claude"), html)
        self.assertIn("scripts/llm.js", html)

    def test_device_code_is_read_from_the_real_output(self):
        self.assertEqual(settings_web.device_code(CODEX_DEVICE_OUTPUT), ("https://auth.openai.com/codex/device", "K7QX-4MZPD"))
        self.assertIsNone(settings_web.device_code(CODEX_DEVICE_OUTPUT.split("2.")[0]))
        self.assertIsNone(settings_web.device_code("ABCD-EFGHI first, then https://auth.openai.com/codex/device"))

    def test_codex_device_sign_in(self):
        r = self.c.post("/settings/processing/codex-login", headers={"X-CSRF-Token": self.tok})
        self.assertEqual(r.get_json(), {"url": "https://auth.openai.com/codex/device", "code": "K7QX-4MZPD"})
        argv, kwargs = FakeLogin.started[0]
        self.assertEqual(argv, ["/usr/bin/codex", "login", "--device-auth"])
        self.assertEqual(kwargs["env"]["CODEX_HOME"], os.path.join(config.DATA_DIR, "codex"))
        self.assertTrue(kwargs["start_new_session"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(self.c.get("/settings/processing/codex-login").get_json(), {"pending": True, "status": ""})
        # A second start replaces the first, so only one sign-in is ever pending.
        first, first_timer = settings_web._codex_login["proc"], settings_web._codex_login["timer"]
        self.c.post("/settings/processing/codex-login", headers={"X-CSRF-Token": self.tok})
        self.assertEqual(first.returncode, -9)
        self.assertTrue(first_timer.finished.is_set())  # cancelled
        settings_web._codex_login["proc"].returncode = 0
        self.assertEqual(self.c.get("/settings/processing/codex-login").get_json(),
                         {"pending": False, "status": "not signed in"})
        self.assertEqual(self.c.post("/settings/processing/codex-login").status_code, 403)

    def test_codex_sign_in_that_fails_or_is_cancelled(self):
        self.c.post("/settings/processing/codex-login", headers={"X-CSRF-Token": self.tok})
        settings_web._codex_login["proc"].returncode = 1
        self.assertEqual(self.c.get("/settings/processing/codex-login").get_json(), {
            "pending": False, "status": "not signed in", "error": "The Codex sign-in did not complete (exit status 1)."})
        settings_web._codex_login["proc"].returncode = -9  # killed by the 15-minute timer
        self.assertIn("the code expired", self.c.get("/settings/processing/codex-login").get_json()["error"])
        self.c.post("/settings/processing/codex-login", headers={"X-CSRF-Token": self.tok})
        proc, timer = settings_web._codex_login["proc"], settings_web._codex_login["timer"]
        with mock.patch.object(llm, "cli_run", return_value=mock.Mock(returncode=0)):
            self.c.post("/settings/processing/codex-logout", data={"_csrf_token": self.tok})
        self.assertEqual((proc.returncode, timer.finished.is_set()), (-9, True))
        self.assertEqual(self.c.get("/settings/processing/codex-login").get_json(),
                         {"pending": False, "status": "not signed in"})

    def test_a_replaced_sign_in_does_not_report_a_tool_failure(self):
        class SlowLogin(FakeLogin):  # shows no code until it is killed
            def __init__(self, argv, **kwargs):
                super().__init__(argv, **kwargs)
                self.killed = threading.Event()
                self.stdout = iter(lambda: self.killed.wait(5) and "", "")

            def kill(self):
                super().kill()
                self.killed.set()

        def second_click(_seconds):
            with settings_web._codex_lock:
                settings_web._stop_codex_login()
                settings_web._codex_login["proc"] = FakeLogin(["codex"])
        with mock.patch.object(settings_web.subprocess, "Popen", SlowLogin), \
                mock.patch.object(settings_web.time, "sleep", side_effect=second_click):
            r = self.c.post("/settings/processing/codex-login", headers={"X-CSRF-Token": self.tok})
        self.assertEqual(r.status_code, 409)
        self.assertIn("replaced by a newer one", r.get_json()["error"])

    def test_test_button_asks_the_saved_provider(self):
        with mock.patch.object(llm, "query", return_value=('{"verdict": "ham", "reason": "An order mail."}', None)) as query:
            r = self.c.post("/settings/processing/llm-test", headers={"X-CSRF-Token": self.tok})
        self.assertEqual(r.get_json(), {"verdict": "ham", "reason": "An order mail."})
        self.assertIn("Subject:", query.call_args[0][0])
        with mock.patch.object(llm, "query", return_value=(None, "Codex is not signed in.")):
            r = self.c.post("/settings/processing/llm-test", headers={"X-CSRF-Token": self.tok})
        self.assertEqual(r.get_json(), {"error": "Codex is not signed in."})
        with mock.patch.object(llm, "query", return_value=("```json {} ```", None)):
            r = self.c.post("/settings/processing/llm-test", headers={"X-CSRF-Token": self.tok})
        self.assertIn("not the expected JSON", r.get_json()["error"])

    def test_llm_routes_require_login_and_csrf(self):
        self.set_password("pw")
        client = app.test_client()
        for method, path in (("post", "/settings/processing/llm-test"), ("post", "/settings/processing/codex-login"),
                             ("get", "/settings/processing/codex-login"), ("post", "/settings/processing/codex-logout")):
            self.assertEqual(getattr(client, method)(path).status_code, 302, path)
        self.login(client, "pw")
        for path in ("/settings/processing/llm-test", "/settings/processing/codex-login", "/settings/processing/codex-logout"):
            self.assertEqual(client.post(path).status_code, 403, path)
        self.assertEqual(FakeLogin.started, [])


if __name__ == "__main__":
    unittest.main()
