import hmac
import time
import threading
from flask import abort, render_template, request, redirect, session, url_for
from boxwatchr import config, oidc, sessions, totp
from boxwatchr.database import set_config
from boxwatchr.web.app import (
    app, _check_csrf, _require_csrf, _check_password, _needs_rehash, _hash_password, _login_session,
    _password_fingerprint, logger,
)

# How long the password step stays good while the second factor is asked for.
_TOTP_STEP_SECONDS = 300

_login_failures = {}
_login_failures_lock = threading.Lock()
_LOGIN_WINDOW = 60.0
_LOGIN_MAX_FAILURES = 5

def _count_attempt(kind=""):
    """Check the limit and count this attempt in one step, before the slow
    password hash runs, so parallel guesses can't all slip past the check.
    Returns a token for _forget_attempt, or None when rate limited."""
    ip = kind + (request.remote_addr or "")
    now = time.monotonic()
    with _login_failures_lock:
        stale = [k for k, v in _login_failures.items() if k != ip and not any(now - t < _LOGIN_WINDOW for t in v)]
        for k in stale:
            del _login_failures[k]
        attempts = [t for t in _login_failures.get(ip, []) if now - t < _LOGIN_WINDOW]
        _login_failures[ip] = attempts
        if len(attempts) >= _LOGIN_MAX_FAILURES:
            return None
        attempts.append(now)
        return now

def _forget_attempt(token):
    """Drop a counted attempt again once the password turned out right."""
    ip = request.remote_addr or ""
    with _login_failures_lock:
        attempts = _login_failures.get(ip, [])
        if token in attempts:
            attempts.remove(token)

def _page(error=None, step="password", code=200):
    return render_template("login.html", error=error, step=step, oidc_enabled=_oidc_enabled()), code


def _oidc_enabled():
    try:
        return oidc.enabled()
    except Exception as e:
        logger.warning("Could not read the OIDC settings: %s", e)
        return False


def _finish():
    _login_session(config.WEB_PASSWORD)
    return redirect(url_for("dashboard"))


def _pending_totp():
    """True while a correct password waits for its TOTP code."""
    pending = session.get("totp_step")
    if not isinstance(pending, dict) or time.time() - pending.get("at", 0) > _TOTP_STEP_SECONDS:
        return False
    return hmac.compare_digest(str(pending.get("pw_fp", "")), _password_fingerprint(config.WEB_PASSWORD))


@app.route("/login", methods=["GET", "POST"])
def login():
    if not config.SETUP_COMPLETE:
        return redirect(url_for("setup"))
    if not config.WEB_PASSWORD:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        _check_csrf()
        attempt = _count_attempt()
        if attempt is None:
            logger.warning("Login rate limit exceeded for %s", request.remote_addr)
            return _page("Too many failed attempts. Try again in a minute.", code=429)
        password = request.form.get("password", "")
        if _check_password(password, config.WEB_PASSWORD):
            _forget_attempt(attempt)
            stored = config.WEB_PASSWORD
            if _needs_rehash(stored):
                stored = _hash_password(password)
                set_config("web_password", stored)
                config.reload()
                logger.info("Upgraded stored web password hash")
            if totp.enabled():
                session.clear()
                session["totp_step"] = {"pw_fp": _password_fingerprint(config.WEB_PASSWORD), "at": time.time()}
                return redirect(url_for("login_totp"))
            return _finish()
        return _page("Incorrect password.")

    return _page()


@app.route("/login/totp", methods=["GET", "POST"])
def login_totp():
    if not config.SETUP_COMPLETE or not config.WEB_PASSWORD:
        return redirect(url_for("login"))
    if not _pending_totp():
        session.pop("totp_step", None)
        return redirect(url_for("login"))
    if request.method == "POST":
        _check_csrf()
        attempt = _count_attempt()
        if attempt is None:
            logger.warning("Login rate limit exceeded for %s (second factor)", request.remote_addr)
            return _page("Too many failed attempts. Try again in a minute.", step="totp", code=429)
        if totp.verify(request.form.get("code", "")):
            _forget_attempt(attempt)
            return _finish()
        logger.warning("Wrong second-factor code from %s", request.remote_addr)
        return _page("That code is not valid. Codes work once; wait for the next one.", step="totp")
    return _page(step="totp")


@app.route("/login/oidc")
def login_oidc():
    if not config.SETUP_COMPLETE or not config.WEB_PASSWORD or not _oidc_enabled():
        abort(404)
    # Every start holds a pending state; its own bucket keeps a flood from locking password login.
    if _count_attempt("oidc:") is None:
        logger.warning("Login rate limit exceeded for %s (single sign-on)", request.remote_addr)
        return _page("Too many attempts. Try again in a minute.", code=429)
    try:
        return redirect(oidc.login_url(url_for("login_oidc_callback", _external=True)))
    except oidc.OIDCError as e:
        logger.warning("OIDC sign-in could not start: %s", e)
        return _page("Single sign-on is not available: %s" % e, code=502)


@app.route("/login/oidc/callback")
def login_oidc_callback():
    # The provider redirects here cross-site, so the Strict session cookie
    # is missing; oidc keeps the state server-side.
    if not config.SETUP_COMPLETE or not config.WEB_PASSWORD or not _oidc_enabled():
        abort(404)
    if request.args.get("error"):
        detail = request.args.get("error_description") or request.args.get("error")
        return _page("The provider refused the sign-in: %s" % detail[:300], code=400)
    try:
        oidc.callback(request.args.get("code", ""), request.args.get("state", ""))
    except oidc.OIDCError as e:
        return _page("Single sign-on failed: %s" % e, code=403)
    _login_session(config.WEB_PASSWORD)
    # A same-site hop, so the browser sends the new cookie on the next page.
    return render_template("_oauth_result.html", ok=True, message="Signed in.", target=url_for("dashboard"), delay=0)


@app.route("/logout", methods=["POST"])
@_require_csrf
def logout():
    if not config.SETUP_COMPLETE:
        return redirect(url_for("setup"))
    sid = session.get("sid")
    if sid:
        sessions.revoke(sid)
    session.clear()
    return redirect(url_for("login"))
