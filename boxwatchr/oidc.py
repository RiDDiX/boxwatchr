"""Single sign-on to the dashboard through an OpenID Connect provider.

Code flow with PKCE against the provider found at oidc_issuer
(/.well-known/openid-configuration). The e-mail address comes from the
userinfo endpoint, fetched with the access token straight from the token
endpoint, and must be on oidc_allowed_emails (addresses, or domains
written as @example.com; those need email_verified true). Anyone allowed
signs in as the one admin.
"""

import re
import secrets
import threading
import time
from urllib.parse import urljoin

import requests
from authlib.integrations.requests_client import OAuth2Session

from boxwatchr import blocklists, config, crypto, database, netcheck
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.oidc")

TIMEOUT = 10
STATE_TTL = 600
DISCOVERY_TTL = 3600
SCOPE = "openid email profile"
MAX_PENDING = 200
MAX_REDIRECTS = 3

_pending = {}
_lock = threading.Lock()
_discovery = {"issuer": None, "at": 0.0, "metadata": None}


class OIDCError(Exception):
    pass


def enabled():
    return bool(config.get("oidc_issuer") and config.get("oidc_client_id"))


def issuer_url(issuer):
    parts = netcheck.require_https(issuer)
    if "?" in issuer or "#" in issuer:
        raise ValueError("The issuer URL cannot contain a query or fragment.")
    return parts


def _client_settings():
    with database.db_connection() as conn:
        settings = dict(conn.execute(
            "SELECT key, value FROM config WHERE key IN ('oidc_issuer', 'oidc_client_id', 'oidc_client_secret')"
        ).fetchall())
    return (settings.get("oidc_issuer", "").strip().rstrip("/"), settings.get("oidc_client_id", ""),
            crypto.decrypt_password(settings.get("oidc_client_secret", "")) or None)


def _check_endpoint(key, url):
    error = blocklists.check_url(url)
    if error:
        raise OIDCError("Provider metadata has an invalid %s. %s" % (key, error))


def _metadata(issuer):
    try:
        issuer_url(issuer)
    except ValueError as e:
        raise OIDCError(str(e)) from None
    with _lock:
        cached = _discovery["metadata"]
        if cached and _discovery["issuer"] == issuer and time.monotonic() - _discovery["at"] < DISCOVERY_TTL:
            return cached
    url = issuer + "/.well-known/openid-configuration"
    public = False
    try:
        for _ in range(MAX_REDIRECTS + 1):
            error = blocklists.check_url(url, public=public)
            if error:
                raise OIDCError(error)
            response = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
            if not response.is_redirect:
                break
            # The issuer may sit on the LAN; where it redirects to must be public.
            url = urljoin(url, response.headers["Location"])
            public = True
        else:
            raise OIDCError("The provider discovery returned too many redirects.")
    except requests.RequestException as e:
        raise OIDCError("Provider discovery failed. %s" % netcheck.request_error(e)) from None
    except ValueError:
        raise OIDCError("The provider discovery redirect must be a valid HTTPS URL.") from None
    if response.status_code != 200:
        raise OIDCError("Provider discovery returned HTTP %s." % response.status_code)
    try:
        metadata = response.json()
    except ValueError:
        raise OIDCError("Provider discovery did not return valid JSON.") from None
    if not isinstance(metadata, dict) or str(metadata.get("issuer", "")).rstrip("/") != issuer:
        raise OIDCError("The provider metadata does not match the configured issuer.")
    for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
        if key == "jwks_uri" and key not in metadata:
            continue
        _check_endpoint(key, metadata.get(key, ""))
    with _lock:
        _discovery.update(issuer=issuer, at=time.monotonic(), metadata=metadata)
    return metadata


def _check_exchange(response):
    if not 200 <= response.status_code < 300:
        raise OIDCError("The provider returned HTTP %s during sign-in." % response.status_code)
    return response


def _session(client_id, client_secret, redirect_uri):
    session = OAuth2Session(
        client_id, client_secret,
        scope=SCOPE, redirect_uri=redirect_uri, code_challenge_method="S256", default_timeout=TIMEOUT,
    )
    session.register_compliance_hook("access_token_response", _check_exchange)
    return session


def login_url(redirect_uri):
    """Where to send the browser to sign in."""
    issuer, client_id, client_secret = _client_settings()
    metadata = _metadata(issuer)
    _check_endpoint("authorization_endpoint", metadata["authorization_endpoint"])
    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    try:
        url, _state = _session(client_id, client_secret, redirect_uri).create_authorization_url(
            metadata["authorization_endpoint"], state=state, code_verifier=verifier)
    except Exception:
        raise OIDCError("The provider authorization URL could not be prepared.") from None
    now = time.monotonic()
    with _lock:
        for key in [k for k, v in _pending.items() if v["expires"] < now]:
            del _pending[key]
        # Dicts keep insertion order: the oldest requests go first.
        while len(_pending) >= MAX_PENDING:
            del _pending[next(iter(_pending))]
        _pending[state] = {
            "verifier": verifier, "redirect_uri": redirect_uri, "expires": now + STATE_TTL,
            "provider": (issuer, client_id), "endpoints": (metadata["token_endpoint"], metadata["userinfo_endpoint"]),
        }
    return url


def _verified(value):
    """The email_verified claim as True, False or None (missing or unreadable).
    Some providers send it as the string "true" or "false"."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def allowed(email, verified=False):
    """email is on the allowed list. A domain entry also needs the provider
    to vouch for the address (email_verified)."""
    email = (email or "").strip().lower()
    if "@" not in email:
        return False
    domain = email.rsplit("@", 1)[1]
    for entry in re.split(r"[\s,;]+", config.get("oidc_allowed_emails").lower()):
        if not entry:
            continue
        if entry.startswith("@") or "@" not in entry:
            if verified and domain == entry.lstrip("@"):
                return True
        elif email == entry:
            return True
    return False


def callback(code, state):
    """The signed-in e-mail address. Raises OIDCError when the state is
    unknown, the exchange fails or the address is not allowed."""
    with _lock:
        pending = _pending.pop(state, None) if state else None
    if pending is None or pending["expires"] < time.monotonic():
        raise OIDCError("the sign-in request expired, try again")
    if not code:
        raise OIDCError("the provider returned no authorization code")
    issuer, client_id, client_secret = _client_settings()
    if (issuer, client_id) != pending["provider"]:
        raise OIDCError("The provider settings changed. Restart sign-in.")
    token_url, userinfo_url = pending["endpoints"]
    _check_endpoint("token_endpoint", token_url)
    _check_endpoint("userinfo_endpoint", userinfo_url)
    try:
        with _session(client_id, client_secret, pending["redirect_uri"]) as session:
            session.fetch_token(token_url, code=code, code_verifier=pending["verifier"], allow_redirects=False)
            response = session.get(userinfo_url, allow_redirects=False)
            userinfo = _check_exchange(response).json()
    except OIDCError:
        raise
    except requests.RequestException as e:
        raise OIDCError("Provider sign-in failed. %s" % netcheck.request_error(e)) from None
    except Exception:
        # authlib raises its own error types besides the requests ones.
        raise OIDCError("The provider did not complete sign-in. Check its client settings.") from None
    if not isinstance(userinfo, dict):
        raise OIDCError("The provider returned invalid user information.")
    email = str(userinfo.get("email") or "").strip().lower()
    if not email:
        raise OIDCError("the provider did not share an e-mail address (scope email)")
    verified = _verified(userinfo.get("email_verified"))
    # A missing claim is trusted for exact entries; domain entries need it True.
    if verified is False:
        raise OIDCError("The provider did not verify the account's e-mail address.")
    if not allowed(email, verified=verified is True):
        logger.warning("OIDC sign-in refused for an address outside the allowed list")
        raise OIDCError("This provider account may not sign in here.")
    logger.info("OIDC sign-in as %r", email)
    return email
