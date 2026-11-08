"""OAuth2 sign-in for IMAP accounts at Microsoft 365 / Outlook.com and Gmail.

Authorization-code flow with PKCE. The client id and secret come from the
account form (stored with the tokens) or from the config keys
oauth_<provider>_client_id / oauth_<provider>_client_secret (Settings,
Security). Microsoft signs in at the tenant oauth_microsoft_tenant
(common, organizations, consumers or the tenant id or domain). Tokens are
kept Fernet-encrypted as JSON in accounts.oauth_tokens; imap.connect asks
access_token() for a fresh access token before XOAUTH2 login.

Provider setup:
- Microsoft: register an app in Entra ID (App registrations), platform
  "Web" with the redirect URI https://<dashboard>/oauth2/callback, add the
  delegated permission IMAP.AccessAsUser.All (Office 365 Exchange Online)
  and offline_access, create a client secret.
- Google: create an OAuth client of type "Web application" in the Google
  Cloud console with the same redirect URI, enable the Gmail API and add
  the scope https://mail.google.com/ to the consent screen.
"""

import base64
import hashlib
import json
import re
import secrets
import threading
import time
from urllib.parse import urlencode

import requests

from boxwatchr import config, database
from boxwatchr.crypto import decrypt_password, encrypt_password
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.oauth2")

PROVIDERS = {
    "microsoft": {
        "authorize_url": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    },
    "google": {
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scope": "https://mail.google.com/",
    },
}

TIMEOUT = 15
REFRESH_MARGIN = 300
STATE_TTL = 600
TENANT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}")

_pending = {}
_pending_lock = threading.Lock()
# Per account, so a hung provider stalls only its own accounts.
_refresh_locks = {}
_refresh_locks_lock = threading.Lock()


class OAuth2Error(Exception):
    pass


def _load(account_id):
    with database.db_connection() as conn:
        row = conn.execute("SELECT oauth_provider, oauth_tokens FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if row is None:
        raise OAuth2Error("unknown account %s" % account_id)
    tokens = {}
    if row["oauth_tokens"]:
        try:
            tokens = json.loads(decrypt_password(row["oauth_tokens"]) or "{}")
        except ValueError:
            logger.error("Stored OAuth2 tokens of account %s could not be read", account_id)
    return row["oauth_provider"] or "", tokens


def _store(account_id, provider, tokens):
    with database.db_connection() as conn:
        conn.execute(
            "UPDATE accounts SET oauth_provider = ?, oauth_tokens = ? WHERE id = ?",
            (provider, encrypt_password(json.dumps(tokens)), account_id),
        )
        conn.commit()


def save_client(account_id, provider, client_id, client_secret=""):
    """Remember the app registration of an account. A blank secret keeps
    the stored one; another client id or provider drops the old secret and
    tokens."""
    if provider not in PROVIDERS:
        raise OAuth2Error("unknown provider %r" % provider)
    old_provider, tokens = _load(account_id)
    if tokens.get("client_id") != client_id or old_provider != provider:
        tokens = {}
    tokens["client_id"] = client_id
    if client_secret:
        tokens["client_secret"] = client_secret
    _store(account_id, provider, tokens)


def _client(provider, tokens):
    client_id = tokens.get("client_id") or config.get("oauth_%s_client_id" % provider)
    client_secret = tokens.get("client_secret") or config.get("oauth_%s_client_secret" % provider)
    if not client_id:
        raise OAuth2Error("no OAuth2 client id configured for %s" % provider)
    return client_id, client_secret


def endpoint(provider, key):
    """authorize_url or token_url of a provider, with the Microsoft tenant filled in."""
    tenant = config.get("oauth_microsoft_tenant").strip() or "common"
    if not TENANT_RE.fullmatch(tenant):
        tenant = "common"
    return PROVIDERS[provider][key].replace("{tenant}", tenant)


def _account_lock(account_id):
    with _refresh_locks_lock:
        return _refresh_locks.setdefault(account_id, threading.Lock())


def _provider(account_id):
    provider, tokens = _load(account_id)
    if provider not in PROVIDERS:
        raise OAuth2Error("account %s has no OAuth2 provider" % account_id)
    return provider, tokens


def _challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def authorize_url(account, redirect_uri, state):
    """URL to send the browser to. The PKCE verifier is kept under state
    for STATE_TTL seconds; pop_state(state) hands it to the callback."""
    provider, tokens = _provider(account["id"])
    client_id, _secret = _client(provider, tokens)
    verifier = secrets.token_urlsafe(64)
    now = time.monotonic()
    with _pending_lock:
        for key in [k for k, v in _pending.items() if v["expires"] < now]:
            del _pending[key]
        _pending[state] = {
            "account_id": account["id"], "verifier": verifier,
            "redirect_uri": redirect_uri, "expires": now + STATE_TTL,
        }
    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": PROVIDERS[provider]["scope"],
        "state": state,
        "code_challenge": _challenge(verifier),
        "code_challenge_method": "S256",
    }
    if provider == "google":
        # Without these Google hands out a refresh token only on the first consent.
        params.update(access_type="offline", prompt="consent")
    return "%s?%s" % (endpoint(provider, "authorize_url"), urlencode(params))


def pop_state(state):
    """{account_id, verifier, redirect_uri} for a state from authorize_url,
    once, or None when it is unknown or expired."""
    with _pending_lock:
        entry = _pending.pop(state, None) if state else None
    if entry is None or entry["expires"] < time.monotonic():
        return None
    return entry


def _token_request(provider, data):
    try:
        response = requests.post(endpoint(provider, "token_url"), data=data, timeout=TIMEOUT)
    except requests.RequestException as e:
        raise OAuth2Error("token endpoint not reachable: %s" % e) from e
    try:
        body = response.json()
    except ValueError:
        body = {}
    if response.status_code != 200 or "access_token" not in body:
        detail = body.get("error_description") or body.get("error") or "HTTP %s" % response.status_code
        raise OAuth2Error(str(detail).splitlines()[0][:300])
    return body


def _merge(tokens, body):
    tokens["access_token"] = body["access_token"]
    # Microsoft rotates refresh tokens, Google usually sends none on refresh.
    if body.get("refresh_token"):
        tokens["refresh_token"] = body["refresh_token"]
    tokens["expires_at"] = int(time.time()) + int(body.get("expires_in") or 3600)
    return tokens


def exchange(account, code, redirect_uri, verifier):
    """Trade the authorization code for tokens and store them."""
    provider, tokens = _provider(account["id"])
    client_id, client_secret = _client(provider, tokens)
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": verifier,
    }
    if client_secret:
        data["client_secret"] = client_secret
    body = _token_request(provider, data)
    if not body.get("refresh_token"):
        raise OAuth2Error("the provider sent no refresh token (offline access not granted)")
    with _account_lock(account["id"]):
        _store(account["id"], provider, _merge(tokens, body))
        with database.db_connection() as conn:
            conn.execute("UPDATE accounts SET auth_type = 'oauth2' WHERE id = ?", (account["id"],))
            conn.commit()
    logger.info("OAuth2 sign-in for account %s at %s completed", account["id"], provider)


def access_token(account):
    """A valid access token, refreshed when less than REFRESH_MARGIN seconds remain."""
    with _account_lock(account["id"]):
        provider, tokens = _provider(account["id"])
        if tokens.get("access_token") and tokens.get("expires_at", 0) - time.time() > REFRESH_MARGIN:
            return tokens["access_token"]
        if not tokens.get("refresh_token"):
            raise OAuth2Error("account %s is not signed in with %s" % (account["id"], provider))
        client_id, client_secret = _client(provider, tokens)
        data = {
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
            "scope": PROVIDERS[provider]["scope"],
        }
        if client_secret:
            data["client_secret"] = client_secret
        body = _token_request(provider, data)
        _store(account["id"], provider, _merge(tokens, body))
        logger.debug("Refreshed the OAuth2 access token of account %s", account["id"])
        return tokens["access_token"]


def signed_in(account_id):
    try:
        return bool(_load(account_id)[1].get("refresh_token"))
    except OAuth2Error:
        return False
