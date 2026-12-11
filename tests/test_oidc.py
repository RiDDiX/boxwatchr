import json
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import support
import requests
from authlib.integrations.requests_client import OAuth2Session
from boxwatchr import config, oidc

ISSUER = "https://idp.example/realms/home"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": ISSUER + "/auth",
    "token_endpoint": ISSUER + "/token",
    "userinfo_endpoint": ISSUER + "/userinfo",
}


class FakeResponse:
    def __init__(self, body, status=200, location=None):
        self.body = body
        self.status_code = status
        self.headers = {"Location": location} if location else {}
        self.is_redirect = location is not None

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError("HTTP %s" % self.status_code)


class OidcTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        config.save({
            "oidc_issuer": ISSUER + "/",
            "oidc_client_id": "boxwatchr",
            "oidc_client_secret": "oidc-secret",
            "oidc_allowed_emails": "admin@example.org, @family.example\nfriends.example",
        })
        oidc._discovery.update(issuer=None, at=0.0, metadata=None)
        oidc._pending.clear()
        self.discovery_calls = []

        def fake_get(url, timeout=None, allow_redirects=True):
            self.discovery_calls.append(url)
            return FakeResponse(dict(METADATA))

        patches = [
            mock.patch("boxwatchr.oidc.requests.get", fake_get),
            mock.patch("boxwatchr.oidc.netcheck.is_local_target", return_value=False),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def login(self):
        url = oidc.login_url("https://bw.example/oidc/callback")
        return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}, url

    def fake_provider(self, userinfo):
        tokens = []

        def fetch_token(session, url, **kwargs):
            tokens.append((url, kwargs))
            session.token = {"access_token": "at", "token_type": "Bearer"}
            return session.token

        def get(session, url, **kwargs):
            return FakeResponse(userinfo)

        patches = [
            mock.patch.object(OAuth2Session, "fetch_token", fetch_token),
            mock.patch.object(OAuth2Session, "get", get),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return tokens

    def test_enabled(self):
        self.assertTrue(oidc.enabled())
        config.save({"oidc_issuer": ""})
        self.assertFalse(oidc.enabled())

    def test_login_url(self):
        query, url = self.login()
        self.assertTrue(url.startswith(METADATA["authorization_endpoint"] + "?"))
        self.assertEqual(query["client_id"], "boxwatchr")
        self.assertEqual(query["redirect_uri"], "https://bw.example/oidc/callback")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertIn("openid", query["scope"].split())
        self.assertIn("email", query["scope"].split())
        self.assertIn(query["state"], oidc._pending)
        # Discovery is cached.
        self.login()
        self.assertEqual(self.discovery_calls, [ISSUER + "/.well-known/openid-configuration"])

    def test_callback_returns_allowed_email(self):
        tokens = self.fake_provider({"email": "Admin@Example.org", "email_verified": True})
        query, _url = self.login()
        verifier = oidc._pending[query["state"]]["verifier"]
        self.assertEqual(oidc.callback("code-1", query["state"]), "admin@example.org")
        url, kwargs = tokens[0]
        self.assertEqual(url, METADATA["token_endpoint"])
        self.assertEqual(kwargs["code"], "code-1")
        self.assertEqual(kwargs["code_verifier"], verifier)
        # The state is spent.
        with self.assertRaises(oidc.OIDCError):
            oidc.callback("code-1", query["state"])

    def test_callback_refusals(self):
        cases = [
            {"email": "stranger@example.com"},
            {"email": "admin@example.org", "email_verified": False},
            {"email": "admin@example.org", "email_verified": "false"},
            {"sub": "123"},
        ]
        for userinfo in cases:
            with self.subTest(userinfo=userinfo):
                self.fake_provider(userinfo)
                query, _url = self.login()
                with self.assertRaises(oidc.OIDCError):
                    oidc.callback("code", query["state"])

    def test_unknown_or_expired_state(self):
        with self.assertRaises(oidc.OIDCError):
            oidc.callback("code", "made-up")
        query, _url = self.login()
        oidc._pending[query["state"]]["expires"] = time.monotonic() - 1
        with self.assertRaises(oidc.OIDCError):
            oidc.callback("code", query["state"])

    def test_issuer_mismatch(self):
        with mock.patch("boxwatchr.oidc.requests.get", lambda url, timeout=None, allow_redirects=True: FakeResponse(
                dict(METADATA, issuer="https://evil.example"))):
            with self.assertRaises(oidc.OIDCError):
                oidc.login_url("https://bw.example/cb")

    def test_allowed(self):
        self.assertTrue(oidc.allowed("admin@example.org"))
        self.assertTrue(oidc.allowed("kid@family.example", verified=True))
        self.assertTrue(oidc.allowed("pal@friends.example", verified=True))
        # A domain entry trusts the provider's word that the address is real.
        self.assertFalse(oidc.allowed("kid@family.example"))
        self.assertFalse(oidc.allowed("other@example.org", verified=True))
        self.assertFalse(oidc.allowed("kid@sub.family.example", verified=True))
        self.assertFalse(oidc.allowed("family.example", verified=True))
        config.save({"oidc_allowed_emails": " "})
        self.assertFalse(oidc.allowed("admin@example.org"))

    def test_domain_entry_needs_email_verified_true(self):
        for verified, ok in ((True, True), ("true", True), ("TRUE", True), (None, False), ("false", False),
                             (False, False), ("yes", False)):
            with self.subTest(verified=verified):
                userinfo = {"email": "kid@family.example"}
                if verified is not None:
                    userinfo["email_verified"] = verified
                self.fake_provider(userinfo)
                query, _url = self.login()
                if ok:
                    self.assertEqual(oidc.callback("code", query["state"]), "kid@family.example")
                else:
                    with self.assertRaises(oidc.OIDCError):
                        oidc.callback("code", query["state"])

    def test_discovery_redirects_must_be_public(self):
        oidc._discovery.update(issuer=None, at=0.0, metadata=None)
        answers = [FakeResponse({}, 302, "https://10.0.0.5/meta"), FakeResponse(dict(METADATA))]
        checked = []

        def check_url(url, public=False):
            checked.append((url, public))
            return "not public" if public and "10.0.0.5" in url else None
        with mock.patch("boxwatchr.oidc.requests.get", lambda url, **kw: answers.pop(0)), \
                mock.patch("boxwatchr.oidc.blocklists.check_url", check_url):
            with self.assertRaises(oidc.OIDCError):
                oidc.login_url("https://bw.example/cb")
        self.assertEqual(checked, [(ISSUER + "/.well-known/openid-configuration", False),
                                   ("https://10.0.0.5/meta", True)])

    def test_discovery_and_advertised_endpoints_require_https(self):
        config.save({"oidc_issuer": "http://idp.example/realms/home?secret=hidden"})
        with self.assertRaisesRegex(oidc.OIDCError, "https://") as caught:
            self.login()
        self.assertNotIn("hidden", str(caught.exception))
        self.assertEqual(self.discovery_calls, [])
        config.save({"oidc_issuer": ISSUER})
        with mock.patch.object(oidc.requests, "get", return_value=FakeResponse({}, 302, "http://idp.example/file")) as get:
            with self.assertRaisesRegex(oidc.OIDCError, "https://"):
                self.login()
            self.assertEqual(get.call_count, 1)
        for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            with self.subTest(key=key), mock.patch.object(oidc.requests, "get", return_value=FakeResponse(
                    dict(METADATA, **{key: "http://idp.example/file?secret=hidden"}))):
                with self.assertRaisesRegex(oidc.OIDCError, key) as caught:
                    self.login()
                self.assertNotIn("hidden", str(caught.exception))

    def test_authlib_refuses_redirects_from_token_and_userinfo(self):
        def response(status, data):
            result = requests.Response()
            result.status_code = status
            result._content = json.dumps(data).encode()
            if status == 307:
                result.headers["Location"] = "https://elsewhere.example/endpoint"
            return result

        token = {"access_token": "private-token", "token_type": "Bearer"}
        for statuses in ((307,), (200, 307)):
            query, _url = self.login()
            answers = [response(status, token) for status in statuses]

            def deliver(prepared, answers=answers, **_kwargs):
                answer = answers.pop(0)
                answer.request = prepared
                answer.url = prepared.url
                return answer

            with self.subTest(statuses=statuses), \
                    mock.patch.object(requests.adapters.HTTPAdapter, "send", side_effect=deliver) as send:
                with self.assertRaisesRegex(oidc.OIDCError, "HTTP 307"):
                    oidc.callback("private-code", query["state"])
                self.assertEqual(send.call_count, len(statuses))
                sent = [call.args[0] for call in send.call_args_list]
                self.assertTrue(all(call.kwargs["verify"] for call in send.call_args_list))
                self.assertEqual(sent[0].url, METADATA["token_endpoint"])
                self.assertIn("code=private-code", sent[0].body)
                if len(sent) == 2:
                    self.assertEqual(sent[1].url, METADATA["userinfo_endpoint"])
                    self.assertEqual(sent[1].headers["Authorization"], "Bearer private-token")

    def test_callback_keeps_the_endpoints_used_to_start_sign_in(self):
        tokens = self.fake_provider({"email": "admin@example.org"})
        query, _url = self.login()
        oidc._discovery["metadata"] = dict(METADATA, token_endpoint="https://other.example/token")
        oidc.callback("code", query["state"])
        self.assertEqual(tokens[0][0], METADATA["token_endpoint"])

        query, _url = self.login()
        config.save({"oidc_client_id": "new-client"})
        with self.assertRaisesRegex(oidc.OIDCError, "settings changed"):
            oidc.callback("code", query["state"])
        self.assertEqual(len(tokens), 1)

    def test_pending_states_are_capped(self):
        for _ in range(oidc.MAX_PENDING + 20):
            self.login()
        self.assertEqual(len(oidc._pending), oidc.MAX_PENDING)


if __name__ == "__main__":
    unittest.main()
