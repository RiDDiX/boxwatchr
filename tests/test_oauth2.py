import base64
import hashlib
import json
import threading
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import support
from boxwatchr import config, database, oauth2
from boxwatchr.crypto import decrypt_password

ACCOUNT = {"id": "acc1"}


class FakeResponse:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeTokenEndpoint:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, data=None, timeout=None, allow_redirects=True):
        self.calls.append({"url": url, "data": dict(data), "timeout": timeout, "allow_redirects": allow_redirects})
        return self.responses.pop(0)


def stored_tokens():
    with database.db_connection() as conn:
        row = conn.execute("SELECT oauth_tokens, auth_type FROM accounts WHERE id = 'acc1'").fetchone()
    return row["oauth_tokens"], row["auth_type"]


class OAuth2Tests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acc1")
        with oauth2._pending_lock:
            oauth2._pending.clear()

    def configure(self, account_id, provider, client_id="", secret=""):
        host, _ = oauth2.imap_settings(provider)
        settings = {"host": host, "username": "u@example.com", "port": 993, "tls_mode": "ssl"}
        with database.db_connection() as conn, database._transaction(conn):
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            tokens = oauth2.registration(row, settings, provider, client_id, secret)
            conn.execute("UPDATE accounts SET host = ?, username = ?, tls_mode = 'ssl', port = 993, "
                         "auth_type = 'oauth2', oauth_provider = ?, oauth_tokens = ? WHERE id = ?",
                         (host, settings["username"], provider, tokens, account_id))

    def pending(self, account=ACCOUNT):
        oauth2.authorize_url(account, "https://bw.example/oauth2/callback", "pending")
        return oauth2.pop_state("pending")

    def sign_in(self, expires_in=3600):
        self.configure("acc1", "microsoft", "client-1", "s3cret")
        endpoint = FakeTokenEndpoint(FakeResponse(200, {
            "access_token": "at-1", "refresh_token": "rt-1", "expires_in": expires_in,
        }))
        with mock.patch("boxwatchr.oauth2.requests.post", endpoint):
            oauth2.exchange(self.pending(), "code-1")
        return endpoint

    def test_authorize_url_uses_pkce(self):
        self.configure("acc1", "google", "client-g")
        url = oauth2.authorize_url(ACCOUNT, "https://bw.example/oauth2/callback", "state-1")
        parts = urlsplit(url)
        self.assertEqual("%s://%s%s" % (parts.scheme, parts.netloc, parts.path), oauth2.PROVIDERS["google"]["authorize_url"])
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.assertEqual(query["client_id"], "client-g")
        self.assertEqual(query["scope"], "https://mail.google.com/")
        self.assertEqual(query["state"], "state-1")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertEqual(query["access_type"], "offline")

        pending = oauth2.pop_state("state-1")
        self.assertEqual(pending["account_id"], "acc1")
        self.assertEqual(pending["redirect_uri"], "https://bw.example/oauth2/callback")
        expected = base64.urlsafe_b64encode(hashlib.sha256(pending["verifier"].encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(query["code_challenge"], expected)
        self.assertIsNone(oauth2.pop_state("state-1"))
        self.assertIsNone(oauth2.pop_state(None))

    def test_expired_state(self):
        self.configure("acc1", "microsoft", "client-1")
        oauth2.authorize_url(ACCOUNT, "https://bw.example/cb", "old")
        with oauth2._pending_lock:
            oauth2._pending["old"]["expires"] = time.monotonic() - 1
        self.assertIsNone(oauth2.pop_state("old"))

    def test_client_id_from_config(self):
        self.configure("acc1", "microsoft")
        with self.assertRaises(oauth2.OAuth2Error):
            oauth2.authorize_url(ACCOUNT, "https://bw.example/cb", "s")
        config.save({"oauth_microsoft_client_id": "from-config"})
        url = oauth2.authorize_url(ACCOUNT, "https://bw.example/cb", "s")
        self.assertIn("client_id=from-config", url)
        self.assertIn("IMAP.AccessAsUser.All", parse_qs(urlsplit(url).query)["scope"][0])

    def test_exchange_stores_encrypted_tokens(self):
        endpoint = self.sign_in()
        call = endpoint.calls[0]
        self.assertEqual(call["url"], "https://login.microsoftonline.com/common/oauth2/v2.0/token")
        self.assertEqual(call["data"]["grant_type"], "authorization_code")
        self.assertGreaterEqual(len(call["data"]["code_verifier"]), 43)
        self.assertEqual(call["data"]["client_secret"], "s3cret")
        self.assertEqual(call["timeout"], oauth2.TIMEOUT)
        self.assertFalse(call["allow_redirects"])

        raw, auth_type = stored_tokens()
        self.assertEqual(auth_type, "oauth2")
        self.assertNotIn("rt-1", raw)
        self.assertNotIn("s3cret", raw)
        tokens = json.loads(decrypt_password(raw))
        self.assertEqual(tokens["refresh_token"], "rt-1")
        self.assertTrue(oauth2.signed_in("acc1"))

    def test_exchange_without_refresh_token_fails(self):
        self.configure("acc1", "google", "client-g", "sec")
        endpoint = FakeTokenEndpoint(FakeResponse(200, {"access_token": "at", "expires_in": 3600}))
        with mock.patch("boxwatchr.oauth2.requests.post", endpoint), self.assertRaises(oauth2.OAuth2Error):
            oauth2.exchange(self.pending(), "code")
        self.assertFalse(oauth2.signed_in("acc1"))

    def test_access_token_cached_until_close_to_expiry(self):
        self.sign_in(expires_in=3600)
        endpoint = FakeTokenEndpoint()
        with mock.patch("boxwatchr.oauth2.requests.post", endpoint):
            self.assertEqual(oauth2.access_token(ACCOUNT), "at-1")
        self.assertEqual(endpoint.calls, [])

    def test_refresh_keeps_or_rotates_refresh_token(self):
        self.sign_in(expires_in=200)
        endpoint = FakeTokenEndpoint(
            FakeResponse(200, {"access_token": "at-2", "expires_in": 200}),
            FakeResponse(200, {"access_token": "at-3", "refresh_token": "rt-2", "expires_in": 3600}),
        )
        with mock.patch("boxwatchr.oauth2.requests.post", endpoint):
            self.assertEqual(oauth2.access_token(ACCOUNT), "at-2")
            self.assertEqual(oauth2.access_token(ACCOUNT), "at-3")
            self.assertEqual(oauth2.access_token(ACCOUNT), "at-3")
        self.assertEqual(len(endpoint.calls), 2)
        first, second = endpoint.calls
        self.assertEqual(first["data"]["grant_type"], "refresh_token")
        self.assertEqual(first["data"]["refresh_token"], "rt-1")
        self.assertEqual(first["data"]["client_id"], "client-1")
        # No new refresh token in the first answer, so the old one is used again.
        self.assertEqual(second["data"]["refresh_token"], "rt-1")
        tokens = json.loads(decrypt_password(stored_tokens()[0]))
        self.assertEqual(tokens["refresh_token"], "rt-2")

    def test_hung_refresh_blocks_only_its_account(self):
        support.add_account("acc2")
        for account_id in ("acc1", "acc2"):
            self.configure(account_id, "microsoft", "client-1")
            endpoint = FakeTokenEndpoint(FakeResponse(200, {
                "access_token": "old", "refresh_token": "rt-" + account_id, "expires_in": 10,
            }))
            with mock.patch("boxwatchr.oauth2.requests.post", endpoint):
                oauth2.exchange(self.pending({"id": account_id}), "code")
        release = threading.Event()

        def post(url, data=None, timeout=None, allow_redirects=True):
            if data["refresh_token"] == "rt-acc1":
                release.wait(5)
            return FakeResponse(200, {"access_token": "new-" + data["refresh_token"], "expires_in": 3600})

        results = {}
        with mock.patch("boxwatchr.oauth2.requests.post", post):
            hung = threading.Thread(target=lambda: results.update(acc1=oauth2.access_token(ACCOUNT)))
            hung.start()
            time.sleep(0.05)
            other = threading.Thread(target=lambda: results.update(acc2=oauth2.access_token({"id": "acc2"})))
            other.start()
            other.join(1)
            self.assertEqual(results, {"acc2": "new-rt-acc2"})
            release.set()
            hung.join(5)
        self.assertEqual(results["acc1"], "new-rt-acc1")

    def test_refresh_error_is_raised(self):
        self.sign_in(expires_in=10)
        endpoint = FakeTokenEndpoint(FakeResponse(400, {"error": "invalid_grant", "error_description": "AADSTS70000: expired\nTrace"}))
        with mock.patch("boxwatchr.oauth2.requests.post", endpoint):
            with self.assertRaises(oauth2.SignInRequired) as raised:
                oauth2.access_token(ACCOUNT)
        self.assertNotIn("AADSTS70000", str(raised.exception))

    def test_not_signed_in(self):
        self.configure("acc1", "microsoft", "client-1")
        with self.assertRaises(oauth2.OAuth2Error):
            oauth2.access_token(ACCOUNT)
        with self.assertRaises(oauth2.OAuth2Error):
            self.configure("acc1", "yahoo", "x")

    def test_new_client_drops_tokens(self):
        self.sign_in()
        self.configure("acc1", "microsoft", "client-1")
        self.assertTrue(oauth2.signed_in("acc1"))
        self.configure("acc1", "microsoft", "client-2")
        self.assertFalse(oauth2.signed_in("acc1"))
        tokens = json.loads(decrypt_password(stored_tokens()[0]))
        self.assertEqual(tokens, {"client_id": "client-2"})

    def test_state_rejects_an_account_or_app_change_before_exchange(self):
        for field in ("provider", "username", "tenant", "client_id", "client_secret"):
            with self.subTest(field=field):
                config.save({"oauth_microsoft_tenant": "common"})
                self.configure("acc1", "microsoft", "original", "original-secret")
                entry = self.pending()
                if field == "provider":
                    self.configure("acc1", "google", "original", "original-secret")
                elif field == "username":
                    with database.db_connection() as conn, database._transaction(conn):
                        conn.execute("UPDATE accounts SET username = ? WHERE id = ?", ("other@example.com", "acc1"))
                elif field == "tenant":
                    config.save({"oauth_microsoft_tenant": "organizations"})
                elif field == "client_id":
                    self.configure("acc1", "microsoft", "different", "original-secret")
                else:
                    self.configure("acc1", "microsoft", "original", "different-secret")
                with mock.patch.object(oauth2.requests, "post") as post, self.assertRaises(oauth2.SignInRequired):
                    oauth2.exchange(entry, "code")
                post.assert_not_called()

    def test_exchange_cannot_restore_an_account_changed_during_request(self):
        self.configure("acc1", "google", "client-g", "sec")
        entry = self.pending()

        def post(*args, **kwargs):
            with database.db_connection() as conn, database._transaction(conn):
                conn.execute("UPDATE accounts SET auth_type = 'password', oauth_provider = NULL, oauth_tokens = NULL")
            return FakeResponse(200, {"access_token": "at", "refresh_token": "rt"})

        with mock.patch.object(oauth2.requests, "post", side_effect=post), self.assertRaises(oauth2.SignInRequired):
            oauth2.exchange(entry, "code")
        self.assertEqual(stored_tokens(), (None, "password"))

    def test_refresh_cannot_update_credentials_after_global_app_changes(self):
        config.save({"oauth_google_client_id": "client-g", "oauth_google_client_secret": "original"})
        self.configure("acc1", "google")
        endpoint = FakeTokenEndpoint(FakeResponse(200, {"access_token": "old", "refresh_token": "rt", "expires_in": 10}))
        with mock.patch.object(oauth2.requests, "post", endpoint):
            oauth2.exchange(self.pending(), "code")
        old = stored_tokens()

        def post(*args, **kwargs):
            config.save({"oauth_google_client_secret": "changed"})
            return FakeResponse(200, {"access_token": "new", "refresh_token": "rt-new"})

        with mock.patch.object(oauth2.requests, "post", side_effect=post), self.assertRaises(oauth2.SignInRequired):
            oauth2.access_token(ACCOUNT)
        self.assertEqual(stored_tokens(), old)
        self.assertFalse(oauth2.signed_in("acc1"))

    def test_operator_registry_requires_fixed_https_endpoints(self):
        provider = {"label": "Mail", "authorize_url": "https://login.example/oauth",
                    "token_url": "https://login.example/token", "scope": "imap offline_access",
                    "imap_host": "mail.example", "mechanism": "OAUTHBEARER"}
        self.assertEqual(oauth2._deployment_providers(json.dumps({"other": provider})), {"other": provider})
        for invalid in ("http://login.example/oauth", "https://x@login.example/token", "https://login.example/token#secret"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "IMAP_OAUTH_PROVIDERS"):
                oauth2._deployment_providers(json.dumps({"other": dict(provider, token_url=invalid)}))


if __name__ == "__main__":
    unittest.main()
