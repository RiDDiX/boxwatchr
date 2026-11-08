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

from boxwatchr import blocklists, config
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


def _metadata():
    issuer = config.get("oidc_issuer").strip().rstrip("/")
    with _lock:
        cached = _discovery["metadata"]
        if cached and _discovery["issuer"] == issuer and time.monotonic() - _discovery["at"] < DISCOVERY_TTL:
            return cached
    url = issuer + "/.well-known/openid-configuration"
    error = blocklists.check_url(url)
    try:
        for _ in range(MAX_REDIRECTS + 1):
            if error:
                raise OIDCError(error)
            response = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
            if not response.is_redirect:
                break
            # The issuer may sit on the LAN; where it redirects to must be public.
            url = urljoin(url, response.headers.get("Location", ""))
            error = blocklists.check_url(url, public=True)
        else:
            raise OIDCError("discovery at %s: too many redirects" % issuer)
        response.raise_for_status()
        metadata = response.json()
    except (requests.RequestException, ValueError) as e:
        raise OIDCError("discovery at %s failed: %s" % (url, e)) from e
    if str(metadata.get("issuer", "")).rstrip("/") != issuer:
        raise OIDCError("the provider reports issuer %r, expected %r" % (metadata.get("issuer"), issuer))
    for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint"):
        if not metadata.get(key):
            raise OIDCError("the provider metadata has no %s" % key)
    with _lock:
        _discovery.update(issuer=issuer, at=time.monotonic(), metadata=metadata)
    return metadata


def _session(redirect_uri):
    return OAuth2Session(
        config.get("oidc_client_id"), config.get("oidc_client_secret") or None,
        scope=SCOPE, redirect_uri=redirect_uri, code_challenge_method="S256", default_timeout=TIMEOUT,
    )


def login_url(redirect_uri):
    """Where to send the browser to sign in."""
    metadata = _metadata()
    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    now = time.monotonic()
    with _lock:
        for key in [k for k, v in _pending.items() if v["expires"] < now]:
            del _pending[key]
        # Dicts keep insertion order: the oldest requests go first.
        while len(_pending) >= MAX_PENDING:
            del _pending[next(iter(_pending))]
        _pending[state] = {"verifier": verifier, "redirect_uri": redirect_uri, "expires": now + STATE_TTL}
    url, _state = _session(redirect_uri).create_authorization_url(
        metadata["authorization_endpoint"], state=state, code_verifier=verifier)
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
    metadata = _metadata()
    session = _session(pending["redirect_uri"])
    try:
        session.fetch_token(metadata["token_endpoint"], code=code, code_verifier=pending["verifier"])
        response = session.get(metadata["userinfo_endpoint"])
        response.raise_for_status()
        userinfo = response.json()
    except Exception as e:
        # authlib raises its own error types besides the requests ones.
        raise OIDCError("sign-in at the provider failed: %s" % e) from e
    email = str(userinfo.get("email") or "").strip().lower()
    if not email:
        raise OIDCError("the provider did not share an e-mail address (scope email)")
    verified = _verified(userinfo.get("email_verified"))
    # A missing claim is trusted for exact entries; domain entries need it True.
    if verified is False:
        raise OIDCError("the e-mail address %s is not verified at the provider" % email)
    if not allowed(email, verified=verified is True):
        logger.warning("OIDC sign-in refused for %s: not on the allowed list", email)
        raise OIDCError("%s may not sign in here" % email)
    logger.info("OIDC sign-in as %s", email)
    return email
