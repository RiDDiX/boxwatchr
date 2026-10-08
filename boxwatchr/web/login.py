import time
import threading
from flask import render_template, request, redirect, session, url_for
from boxwatchr import config
from boxwatchr.database import set_config
from boxwatchr.web.app import app, _check_csrf, _require_csrf, _check_password, _needs_rehash, _hash_password, _login_session, logger

_login_failures = {}
_login_failures_lock = threading.Lock()
_LOGIN_WINDOW = 60.0
_LOGIN_MAX_FAILURES = 5

def _count_attempt():
    """Check the limit and count this attempt in one step, before the slow
    password hash runs, so parallel guesses can't all slip past the check.
    Returns a token for _forget_attempt, or None when rate limited."""
    ip = request.remote_addr or ""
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
            return render_template("login.html", error="Too many failed attempts. Try again in a minute."), 429
        password = request.form.get("password", "")
        if _check_password(password, config.WEB_PASSWORD):
            _forget_attempt(attempt)
            stored = config.WEB_PASSWORD
            if _needs_rehash(stored):
                stored = _hash_password(password)
                set_config("web_password", stored)
                config.reload()
                logger.info("Upgraded stored web password hash")
            _login_session(stored)
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Incorrect password.")

    return render_template("login.html", error=None)

@app.route("/logout", methods=["POST"])
@_require_csrf
def logout():
    if not config.SETUP_COMPLETE:
        return redirect(url_for("setup"))
    session.clear()
    return redirect(url_for("login"))
