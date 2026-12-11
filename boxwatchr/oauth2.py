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
import os
import re
import secrets
import threading
import time
from urllib.parse import urlencode, urlsplit

import requests

from boxwatchr import config, database
from boxwatchr.crypto import decrypt_password, encrypt_password, is_encrypted
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.oauth2")

PROVIDERS = {
    "microsoft": {
        "label": "Outlook / Microsoft 365",
        "imap_host": "outlook.office365.com",
        "mechanism": "XOAUTH2",
        "authorize_url": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    },
    "google": {
        "label": "Gmail",
        "imap_host": "imap.gmail.com",
        "imap_aliases": ("imap.googlemail.com",),
        "mechanism": "XOAUTH2",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scope": "https://mail.google.com/",
    },
}

TIMEOUT = 15
REFRESH_MARGIN = 300
STATE_TTL = 600
TENANT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}")
_HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]+", re.I)
_EMAIL_RE = re.compile(r"[^\s@<>\x00-\x20\x7f]+@[^\s@<>\x00-\x20\x7f]+\.[^\s@<>\x00-\x20\x7f]+")
_APP_FIELDS = ("client_id", "client_secret")
_AUTH_FIELDS = ("auth_type", "oauth_provider", "username", "host", "port", "tls_mode")


def _deployment_providers(raw):
    if not raw:
        return {}
    try:
        providers = json.loads(raw)
        if not isinstance(providers, dict):
            raise ValueError
        for key, provider in providers.items():
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", key) or key in PROVIDERS or key == "password":
                raise ValueError
            fields = {"label", "authorize_url", "token_url", "scope", "imap_host", "mechanism"}
            if not isinstance(provider, dict) or set(provider) != fields:
                raise ValueError
            if any(not isinstance(value, str) or not value.strip() for value in provider.values()):
                raise ValueError
            if not _HOST_RE.fullmatch(provider["imap_host"]) or provider["mechanism"] not in ("XOAUTH2", "OAUTHBEARER"):
                raise ValueError
            for name in ("authorize_url", "token_url"):
                url = provider[name]
                parts = urlsplit(url)
                if (parts.scheme != "https" or not _HOST_RE.fullmatch(parts.hostname or "")
                        or parts.username is not None or parts.query or parts.fragment or not parts.path
                        or any(c.isspace() or c in "\\{}" for c in url)):
                    raise ValueError
                _ = parts.port
    except (TypeError, ValueError):
        raise ValueError("Invalid IMAP_OAUTH_PROVIDERS configuration") from None
    return providers


PROVIDERS.update(_deployment_providers(os.environ.get("IMAP_OAUTH_PROVIDERS")))
for _provider_key in PROVIDERS:
    config.DEFAULTS.setdefault("oauth_%s_client_id" % _provider_key, "")
    _secret_key = "oauth_%s_client_secret" % _provider_key
    config.DEFAULTS.setdefault(_secret_key, "")
    config.SECRET_KEYS.add(_secret_key)

_pending = {}
_pending_lock = threading.Lock()
# Per account, so a hung provider stalls only its own accounts.
_refresh_locks = {}
_refresh_locks_lock = threading.Lock()


class OAuth2Error(Exception):
    pass


class SignInRequired(OAuth2Error):
    pass


def valid_email(value):
    return len(value) <= 254 and _EMAIL_RE.fullmatch(value) is not None


def imap_settings(provider, host=None, port=993, mode="ssl"):
    settings = PROVIDERS.get(provider)
    if not settings:
        raise SignInRequired("Choose a supported OAuth2 provider.")
    canonical = settings["imap_host"].lower()
    host = canonical if host is None else host.lower()
    if host not in (canonical, *settings.get("imap_aliases", ())) or port != 993 or mode != "ssl":
        raise SignInRequired("Save the account with the provider's SSL IMAP settings.")
    return host, settings["mechanism"]


def _tokens(row):
    if not row or not row["oauth_tokens"]:
        return {}
    if not is_encrypted(row["oauth_tokens"]):
        raise SignInRequired("The stored OAuth2 credentials could not be read.")
    try:
        tokens = json.loads(decrypt_password(row["oauth_tokens"]))
    except ValueError:
        raise SignInRequired("The stored OAuth2 credentials could not be read.") from None
    if not isinstance(tokens, dict):
        raise SignInRequired("The stored OAuth2 credentials could not be read.")
    return tokens


def registration(row, account, provider, client_id, client_secret):
    """Keep the per-account registration when the mailbox changes, and drop its grant."""
    same_provider = row is not None and row["auth_type"] == "oauth2" and row["oauth_provider"] == provider
    tokens = _tokens(row) if same_provider else {}
    old_client_id = tokens.get("client_id")
    client_id = client_id or old_client_id
    if client_secret and not client_id:
        raise OAuth2Error("Enter the OAuth2 client ID with its client secret.")
    if client_id != old_client_id:
        tokens = {"client_id": client_id}
    old_secret = tokens.get("client_secret")
    if client_secret:
        tokens["client_secret"] = client_secret
    binding_changed = not same_provider or any(row[key] != account[key] for key in ("username", "host", "port", "tls_mode"))
    if binding_changed or client_id != old_client_id or (client_secret and client_secret != old_secret):
        tokens = {key: tokens[key] for key in _APP_FIELDS if key in tokens}
        return encrypt_password(json.dumps(tokens))
    return row["oauth_tokens"]


def endpoint(provider, key):
    """authorize_url or token_url of a provider, with the Microsoft tenant filled in."""
    return _endpoint(provider, key, config.get("oauth_microsoft_tenant"))


def _endpoint(provider, key, tenant):
    if provider != "microsoft":
        return PROVIDERS[provider][key]
    tenant = tenant.strip() or "common"
    if not TENANT_RE.fullmatch(tenant):
        tenant = "common"
    return PROVIDERS[provider][key].replace("{tenant}", tenant)


def _account_lock(account_id):
    with _refresh_locks_lock:
        return _refresh_locks.setdefault(account_id, threading.Lock())


def _digest(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def _snapshot(conn, account_id):
    row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if row is None or row["auth_type"] != "oauth2":
        raise SignInRequired("The account no longer uses OAuth2.")
    if not valid_email(row["username"]):
        raise SignInRequired("Save a valid mailbox email address before signing in.")
    provider = row["oauth_provider"]
    imap_settings(provider, row["host"], row["port"], row["tls_mode"])
    tokens = _tokens(row)
    keys = ["oauth_%s_%s" % (provider, field) for field in _APP_FIELDS]
    tenant_key = "oauth_microsoft_tenant" if provider == "microsoft" else ""
    saved = dict(conn.execute("SELECT key, value FROM config WHERE key IN (?, ?, ?)", (*keys, tenant_key)))
    client_id = tokens.get("client_id") or saved.get(keys[0], "")
    client_secret = tokens.get("client_secret", "")
    if not client_secret and client_id == saved.get(keys[0]):
        client_secret = decrypt_password(saved.get(keys[1], ""))
    if not client_id:
        raise SignInRequired("Configure an OAuth2 app for %s in Settings → Security or enter its client ID on this account." %
                             PROVIDERS[provider]["label"])
    tenant = saved.get(tenant_key, "common")
    authorize = _endpoint(provider, "authorize_url", tenant)
    token_url = _endpoint(provider, "token_url", tenant)
    registration_id = _digest([provider, row["username"], client_id, client_secret, authorize, token_url, PROVIDERS[provider]])
    binding = _digest([[row[key] for key in _AUTH_FIELDS], row["oauth_tokens"], saved, registration_id])
    return row, tokens, (client_id, client_secret, authorize, token_url), registration_id, binding


def _read(account_id):
    with database.db_connection() as conn:
        conn.execute("BEGIN")
        return _snapshot(conn, account_id)


def _store(account_id, binding, tokens):
    try:
        encrypted = encrypt_password(json.dumps(tokens))
    except RuntimeError:
        raise OAuth2Error("Restore the account encryption key before signing in.") from None
    with database.db_connection() as conn, database._transaction(conn):
        if _snapshot(conn, account_id)[-1] != binding:
            raise SignInRequired("Account sign-in settings changed. Start the sign-in again.")
        conn.execute("UPDATE accounts SET oauth_tokens = ? WHERE id = ?", (encrypted, account_id))


def _challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def authorize_url(account, redirect_uri, state):
    """URL to send the browser to. The PKCE verifier is kept under state
    for STATE_TTL seconds; pop_state(state) hands it to the callback."""
    row, _, (client_id, _, authorize, _), _, binding = _read(account["id"])
    provider = row["oauth_provider"]
    if account.get("oauth_provider", provider) != provider:
        raise SignInRequired("Account sign-in settings changed. Start the sign-in again.")
    verifier = secrets.token_urlsafe(64)
    now = time.monotonic()
    with _pending_lock:
        for key in [k for k, v in _pending.items() if v["expires"] < now]:
            del _pending[key]
        _pending[state] = {
            "account_id": account["id"], "verifier": verifier,
            "redirect_uri": redirect_uri, "expires": now + STATE_TTL, "binding": binding,
        }
    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": PROVIDERS[provider]["scope"],
        "state": state,
        "login_hint": row["username"],
        "code_challenge": _challenge(verifier),
        "code_challenge_method": "S256",
    }
    if provider == "google":
        # Without these Google hands out a refresh token only on the first consent.
        params.update(access_type="offline", prompt="consent")
    return "%s?%s" % (authorize, urlencode(params))


def pop_state(state):
    """{account_id, verifier, redirect_uri} for a state from authorize_url,
    once, or None when it is unknown or expired."""
    with _pending_lock:
        entry = _pending.pop(state, None) if state else None
    if entry is None or entry["expires"] < time.monotonic():
        return None
    return entry


def _token_request(url, data):
    try:
        response = requests.post(url, data=data, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException:
        raise OAuth2Error("The token endpoint could not be reached.") from None
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    if response.status_code != 200:
        if body.get("error") == "invalid_grant":
            raise SignInRequired("The provider rejected the OAuth2 grant. Sign in again.")
        if body.get("error") in ("invalid_client", "unauthorized_client"):
            raise SignInRequired("The provider rejected the OAuth2 app. Check its client ID and secret.")
        raise OAuth2Error("The provider rejected the token request (HTTP %s)." % response.status_code)
    for key in ("access_token", "refresh_token"):
        token = body.get(key)
        if token is None and key == "refresh_token":
            continue
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
            raise OAuth2Error("The provider returned an invalid token response.")
    return body


def _merge(tokens, body):
    tokens["access_token"] = body["access_token"]
    # Microsoft rotates refresh tokens, Google usually sends none on refresh.
    if body.get("refresh_token"):
        tokens["refresh_token"] = body["refresh_token"]
    try:
        tokens["expires_at"] = int(time.time()) + int(body.get("expires_in", 3600))
    except (TypeError, ValueError, OverflowError):
        raise OAuth2Error("The provider returned an invalid token lifetime.") from None
    return tokens


def exchange(entry, code):
    """Trade the authorization code for tokens and store them."""
    if not code:
        raise OAuth2Error("The provider returned no authorization code.")
    account_id = entry["account_id"]
    row, tokens, (client_id, client_secret, _, token_url), registration_id, binding = _read(account_id)
    if binding != entry["binding"]:
        raise SignInRequired("Account sign-in settings changed. Start the sign-in again.")
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": entry["redirect_uri"],
        "client_id": client_id,
        "code_verifier": entry["verifier"],
    }
    if client_secret:
        data["client_secret"] = client_secret
    body = _token_request(token_url, data)
    if not body.get("refresh_token"):
        raise OAuth2Error("the provider sent no refresh token (offline access not granted)")
    tokens["registration"] = registration_id
    _store(account_id, binding, _merge(tokens, body))
    logger.info("OAuth2 sign-in for account %s at %s completed", account_id, row["oauth_provider"])


def access_token(account):
    """A valid access token, refreshed when less than REFRESH_MARGIN seconds remain."""
    with _account_lock(account["id"]):
        row, tokens, (client_id, client_secret, _, token_url), registration_id, binding = _read(account["id"])
        if any(account.get(key, row[key]) != row[key] for key in _AUTH_FIELDS):
            raise SignInRequired("Account sign-in settings changed. Reload the account.")
        if tokens.get("registration", registration_id) != registration_id or not tokens.get("refresh_token"):
            raise SignInRequired("Connect the account to its OAuth2 provider.")
        if tokens.get("access_token") and tokens.get("expires_at", 0) > time.time() + REFRESH_MARGIN:
            return tokens["access_token"]
        data = {
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
            "scope": PROVIDERS[row["oauth_provider"]]["scope"],
        }
        if client_secret:
            data["client_secret"] = client_secret
        body = _token_request(token_url, data)
        tokens["registration"] = registration_id
        _store(account["id"], binding, _merge(tokens, body))
        logger.debug("Refreshed the OAuth2 access token of account %s", account["id"])
        return tokens["access_token"]


def signed_in(account_id):
    try:
        _, tokens, _, registration_id, _ = _read(account_id)
        return bool(tokens.get("refresh_token")) and tokens.get("registration", registration_id) == registration_id
    except OAuth2Error:
        return False
