import hmac
import os
import time
import threading
from flask import render_template, request, redirect, session, url_for
from boxwatchr import config, database, imap, oauth2
from boxwatchr.netcheck import is_local_target
from boxwatchr.database import get_config, db_connection
from boxwatchr.web.app import (
    app, _require_csrf, _csrf_valid, _is_authenticated, _login_session, _save_app_config, _setup_token_path,
    get_account_dict, _TLS_MODES, _LEVELS, KEY_MISSING_MESSAGE, logger,
)

_test_imap_attempts = {}
_test_imap_lock = threading.Lock()
_TEST_IMAP_MAX_ATTEMPTS = 10
_TEST_IMAP_WINDOW = 60.0

_SETUP_TOKEN_HINT = (
    "The setup token is printed in the container log at startup "
    "(\"First-run setup token\") and stored in data/setup-token."
)

def _test_imap_rate_limited():
    ip = request.remote_addr or ""
    now = time.monotonic()
    with _test_imap_lock:
        attempts = [t for t in _test_imap_attempts.get(ip, []) if now - t < _TEST_IMAP_WINDOW]
        _test_imap_attempts[ip] = attempts
        stale = [k for k, v in _test_imap_attempts.items() if k != ip and not any(now - t < _TEST_IMAP_WINDOW for t in v)]
        for k in stale:
            del _test_imap_attempts[k]
        if len(attempts) >= _TEST_IMAP_MAX_ATTEMPTS:
            return True
        attempts.append(now)
        return False

def _setup_token_valid(token, *, conn=None):
    if conn is None:
        expected = get_config("setup_token")
    else:
        row = conn.execute("SELECT value FROM config WHERE key = 'setup_token'").fetchone()
        expected = row["value"] if row else None
    return bool(expected and isinstance(token, str)
                and hmac.compare_digest(token.strip().encode("utf-8"), expected.encode("utf-8")))

def _clear_setup_token_file():
    try:
        os.remove(_setup_token_path())
    except OSError:
        pass

def _is_local_target(host, port):
    # LAN addresses are allowed.
    # ALLOW_LOCAL_IMAP also allows this machine itself.
    if os.environ.get("ALLOW_LOCAL_IMAP", "").strip().lower() == "true":
        return False
    return is_local_target(host, port)

def _text(data, key):
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""

@app.route("/setup", methods=["GET"])
def setup():
    if config.SETUP_COMPLETE:
        if session.pop("setup_done", False):
            return render_template("setup.html", completed=True, levels=_LEVELS,
                                   tls_modes=_TLS_MODES,
                                   show_logout=False, setup_mode=True)
        return redirect(url_for("dashboard"))
    return render_template("setup.html", levels=_LEVELS, tls_modes=_TLS_MODES,
                           show_logout=False, setup_mode=True, setup_token_hint=_SETUP_TOKEN_HINT)


def _setup_errors(errors, browser_setup):
    return render_template("setup.html", errors=errors, levels=_LEVELS, tls_modes=_TLS_MODES,
                           show_logout=False, setup_mode=True, setup_token_hint=_SETUP_TOKEN_HINT,
                           browser_setup=browser_setup), 400


@app.route("/setup", methods=["POST"])
@_require_csrf
def setup_post():
    if config.SETUP_COMPLETE:
        return redirect(url_for("dashboard"))

    browser_setup = request.form.get("browser_setup") == "1"
    setup_token = request.form.get("setup_token", "")
    token_error = "Setup token is missing or wrong. " + _SETUP_TOKEN_HINT
    if not _setup_token_valid(setup_token):
        return _setup_errors([token_error], browser_setup)
    errors = []
    if browser_setup:
        if not request.form.get("web_password", "").strip():
            errors.append("Choose a dashboard password to continue.")
    else:
        host = request.form.get("imap_host", "").strip()
        if request.form.get("tls_mode", "ssl").strip() not in _TLS_MODES:
            errors.append("Choose SSL or STARTTLS for IMAP.")
        if not host:
            errors.append("IMAP host is required.")
        try:
            port = int(request.form.get("imap_port", "993"))
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            errors.append("Port must be between 1 and 65535.")
        if not errors and _is_local_target(host, port):
            errors.append("%s points at this machine or a link-local address. Set ALLOW_LOCAL_IMAP=true to allow it." % host)
        if not request.form.get("imap_username", "").strip():
            errors.append("IMAP username is required.")
        if not request.form.get("imap_password", ""):
            errors.append("IMAP password is required.")
        if not request.form.get("imap_folder", "").strip():
            errors.append("Watch folder is required. Use Test Credentials to load available folders.")
    if errors:
        return _setup_errors(errors, browser_setup)

    try:
        with db_connection() as conn, database._transaction(conn):
            if not _setup_token_valid(setup_token, conn=conn):
                return _setup_errors([token_error], browser_setup)
            password_hash = _save_app_config(conn, request.form, mailbox=not browser_setup)
            conn.execute("DELETE FROM config WHERE key = 'setup_token'")
    except RuntimeError:
        return _setup_errors([KEY_MISSING_MESSAGE], browser_setup)
    _clear_setup_token_file()
    config.reload()

    from boxwatchr import watchers
    try:
        watchers.sync()
    except Exception as e:
        logger.error("Could not start the account watcher after setup: %s", e)
    if browser_setup:
        _login_session(password_hash)
        logger.info("Dashboard setup completed. Ready to add the first mailbox.")
        return redirect(url_for("account_new"), code=303)
    logger.info("Setup completed. Monitoring starts now.")
    session["setup_done"] = True
    return redirect(url_for("setup"))

@app.route("/api/test-imap", methods=["POST"])
def test_imap():
    if config.SETUP_COMPLETE and not _is_authenticated():
        return {"error": "Unauthorized."}, 401

    if not _csrf_valid():
        return {"error": "Invalid CSRF token."}, 403

    if _test_imap_rate_limited():
        logger.warning("test-imap rate limit exceeded for %s", request.remote_addr)
        return {"error": "Too many attempts. Try again in a minute."}, 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {"success": False, "error": "Expected a JSON object."}, 400

    if not config.SETUP_COMPLETE and not _setup_token_valid(data.get("setup_token")):
        return {"success": False, "error": "Setup token is missing or wrong. " + _SETUP_TOKEN_HINT}, 403

    tls_mode = _text(data, "tls_mode") or "ssl"
    if tls_mode not in _TLS_MODES:
        return {"success": False, "error": "Choose SSL or STARTTLS for IMAP."}

    if data.get("auth_type") == "oauth2":
        account_id = _text(data, "account_id")
        account = get_account_dict(account_id) if config.SETUP_COMPLETE and account_id else None
        if (account is None or account["auth_type"] != "oauth2"
                or account["username"] != _text(data, "username")
                or account["oauth_provider"] != _text(data, "oauth_provider")):
            return {"success": False, "error": "Save and connect the account before testing its sign-in."}
        return _test_connection(account)

    host = _text(data, "host")
    username = _text(data, "username")
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    try:
        port = int(data.get("port", 993))
    except (ValueError, TypeError):
        return {"success": False, "error": "Port must be a number."}
    if not 1 <= port <= 65535:
        return {"success": False, "error": "Port must be between 1 and 65535."}

    if not password and data.get("use_stored") is True:
        account_id = _text(data, "account_id")
        if not (config.SETUP_COMPLETE and account_id):
            return {"success": False, "error": "Enter the password to test these credentials."}
        account = get_account_dict(account_id)
        if account is None:
            return {"success": False, "error": "Unknown account."}
        if (account["auth_type"] != "password" or account["username"] != username
                or account["host"].strip().lower() != host.lower() or account["port"] != port
                or account["tls_mode"] != tls_mode):
            return {"success": False, "error": "The server or username changed. Enter the password to test them."}
        password = account["password"]

    if not host or not username or not password:
        return {"success": False, "error": "Host, username, and password are required."}

    if _is_local_target(host, port):
        return {"success": False, "error": "%s points at this machine or a link-local address. Set ALLOW_LOCAL_IMAP=true to allow it." % host}

    return _test_connection(dict(host=host, port=port, username=username, password=password, tls_mode=tls_mode))


def _test_connection(account):
    try:
        client = imap.connect(account=account, timeout=10)
        try:
            folders = sorted(f[2] for f in client.list_folders())
        finally:
            client.logout()
        return {"success": True, "folders": folders}
    except (imap.FatalImapError, oauth2.OAuth2Error) as e:
        return {"success": False, "error": str(e)}
    except Exception:
        return {"success": False, "error": "Could not connect to the IMAP server or list its folders."}
