import functools
import hashlib
import hmac
import base64
import json
import os
import secrets
import threading
import logging
import uuid
from datetime import datetime, timedelta, timezone
from flask import Flask, abort, flash, jsonify, make_response, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from boxwatchr import config, imap
from boxwatchr.crypto import encrypt_password, decrypt_password
from boxwatchr.database import get_config, set_config, bulk_set_config, upsert_account, get_first_account, get_all_accounts, get_account
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.web")

_VERSION_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "VERSION")
try:
    with open(_VERSION_FILE) as _f:
        APP_VERSION = _f.read().strip()
except OSError:
    APP_VERSION = "unknown"

app = Flask(__name__, template_folder="templates")

_EMAILS_PAGE_SIZE = 15
_LOGS_PAGE_SIZE = 100
_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR"]
_TLS_MODES = ["ssl", "starttls", "none"]

_PBKDF2_ITERATIONS = 600000
_LEGACY_PBKDF2_ITERATIONS = 260000

# encrypt_password raises RuntimeError("encryption key missing") when the
# key file is gone but other accounts still hold passwords encrypted with it.
KEY_MISSING_MESSAGE = (
    "The encryption key (data/secret.key) is missing while encrypted IMAP passwords are stored, "
    "so no new password can be saved. Restore the key file, or delete the accounts and add them again."
)

_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; frame-ancestors 'self'"
)

def _csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

def _csrf_valid():
    token = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
    # compare_digest raises TypeError on non-ASCII str, so compare bytes.
    return bool(token and hmac.compare_digest(token.encode("utf-8"), _csrf_token().encode("utf-8")))

def _check_csrf():
    if not _csrf_valid():
        abort(403)

def _require_csrf(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        _check_csrf()
        return f(*args, **kwargs)
    return decorated

def _hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        _PBKDF2_ITERATIONS, base64.b64encode(salt).decode(), base64.b64encode(digest).decode()
    )

def _check_password(password, stored):
    if not stored or not password:
        return False
    try:
        if stored.startswith("pbkdf2_sha256$"):
            _scheme, iterations, salt_b64, hash_b64 = stored.split("$", 3)
            iterations = int(iterations)
        else:
            # Pre-2.1 format: "salt:hash" at a fixed 260000 rounds.
            salt_b64, hash_b64 = stored.split(":", 1)
            iterations = _LEGACY_PBKDF2_ITERATIONS
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False

def _needs_rehash(stored):
    try:
        scheme, iterations, _salt, _hash = stored.split("$", 3)
        return scheme != "pbkdf2_sha256" or int(iterations) < _PBKDF2_ITERATIONS
    except ValueError:
        return True

def _password_fingerprint(stored):
    return hashlib.sha256((stored or "").encode("utf-8")).hexdigest()[:16]

def _is_authenticated():
    if not config.WEB_PASSWORD:
        return True
    if not session.get("authenticated"):
        return False
    return hmac.compare_digest(str(session.get("pw_fp", "")), _password_fingerprint(config.WEB_PASSWORD))

def _login_session(stored_hash):
    session.clear()
    session.permanent = True
    session["authenticated"] = True
    session["pw_fp"] = _password_fingerprint(stored_hash)

_LOCAL_TZ = datetime.now(timezone.utc).astimezone().tzinfo

def _utc_to_local(dt_str):
    if not dt_str:
        return dt_str
    try:
        dt = datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.astimezone(_LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception as e:
        logger.warning("Failed to convert UTC timestamp %r to local time: %s", dt_str, e)
        return dt_str

def _local_date_to_utc(date_str, time_str):
    try:
        naive = datetime.strptime("%s %s" % (date_str, time_str), "%Y-%m-%d %H:%M:%S")
        local_dt = naive.replace(tzinfo=_LOCAL_TZ)
        return local_dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception as e:
        logger.warning("Failed to convert local date %r %r to UTC: %s", date_str, time_str, e)
        return "%s %s" % (date_str, time_str)

def _get_or_create_session_secret():
    stored = get_config("session_secret")
    if stored:
        return stored
    secret = secrets.token_hex(32)
    set_config("session_secret", secret)
    return secret

def _require_auth(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        if config.SETUP_COMPLETE and _is_authenticated():
            return f(*args, **kwargs)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Unauthorized."}), 401
        if not config.SETUP_COMPLETE:
            return redirect(url_for("setup"))
        session.pop("authenticated", None)
        session.pop("pw_fp", None)
        return redirect(url_for("login"))
    return decorated


def _score_class(score):
    if score is None:
        return ""
    if score >= 10:
        return "text-danger fw-bold"
    if score >= 5:
        return "text-warning fw-bold"
    return ""

def _is_stale_uid(uid):
    # record_uidvalidity parks rows after a UIDVALIDITY change on a
    # negative UID. They do not point at a message on the server.
    return str(uid or "").startswith("-")

app.jinja_env.tests["stale_uid"] = _is_stale_uid

def _matched_rule_names(rule_matched):
    """Names from an emails.rule_matched value: {"name", "id", "matched": [...]}."""
    try:
        data = json.loads(rule_matched) if rule_matched else None
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    names = data.get("matched")
    if isinstance(names, list) and names:
        return [str(n) for n in names]
    return [str(data["name"])] if data.get("name") else []

def _days(form, key):
    """A retention value in days from a form; 0 (keep forever) when blank or invalid."""
    try:
        return max(int(form.get(key, "0")), 0)
    except ValueError:
        return 0

def _save_app_config(form):
    host = form.get("imap_host", "").strip()
    port = form.get("imap_port", "993").strip()
    username = form.get("imap_username", "").strip()
    new_password = form.get("imap_password", "")
    folder = form.get("imap_folder", "").strip()
    tls_mode = form.get("tls_mode", "ssl").strip()
    if tls_mode not in _TLS_MODES:
        tls_mode = "ssl"

    existing_account = get_first_account()
    existing_encrypted = existing_account["password"] if (existing_account and not new_password) else ""

    try:
        port_int = int(port)
    except ValueError:
        port_int = 993

    account_id = config.ACCOUNT_ID if config.ACCOUNT_ID else str(uuid.uuid4())
    account_name = form.get("account_name", "Default").strip() or "Default"
    encrypted_password = encrypt_password(new_password) if new_password else existing_encrypted

    upsert_account(
        account_id=account_id,
        name=account_name,
        host=host,
        port=port_int,
        username=username,
        password=encrypted_password,
        folder=folder,
        poll_interval=60,
        tls_mode=tls_mode,
    )

    log_level = form.get("log_level", "INFO").strip().upper()
    if log_level not in _LEVELS:
        log_level = "INFO"

    dry_run = form.get("dry_run") == "true"
    check_for_updates = form.get("check_for_updates") != "false"

    disable_password = form.get("disable_password") == "1"
    new_web_password_raw = form.get("web_password", "")
    if disable_password:
        web_password_stored = ""
    elif new_web_password_raw:
        web_password_stored = _hash_password(new_web_password_raw)
    else:
        web_password_stored = config.WEB_PASSWORD

    bulk_set_config({
        "log_level": log_level,
        "dry_run": "true" if dry_run else "false",
        "web_password": web_password_stored,
        "db_prune_days": str(_days(form, "db_prune_days")),
        "email_prune_days": str(_days(form, "email_prune_days")),
        "check_for_updates": "true" if check_for_updates else "false",
    })

    return web_password_stored

app.jinja_env.globals["csrf_token"] = _csrf_token
app.jinja_env.filters["localtime"] = _utc_to_local

def get_selected_account_id():
    acct_id = session.get("selected_account_id") or ""
    if acct_id and get_account(acct_id) is None:
        session.pop("selected_account_id", None)
        return ""
    return acct_id

def resolve_account_id(require=False):
    """Account a single-account page should act on.

    The selected account, or the only account when "All Accounts" is
    selected. With several accounts and none selected: "" (all accounts),
    or None when require=True so the caller can send the user to pick one.
    """
    acct_id = get_selected_account_id()
    if acct_id:
        return acct_id
    accounts = get_all_accounts()
    if len(accounts) == 1:
        return accounts[0]["id"]
    return None if require else ""

def check_form_account(account_id, view):
    """Per-account forms post the account they were rendered for. When
    another tab has selected a different account, refuse with 409 and
    show `view` for that account. Forms without the field use the session."""
    posted = request.form.get("account_id")
    if posted is not None and posted != account_id:
        flash("That form was for a different account than the one selected now. Nothing was changed.", "warning")
        response = make_response(view())
        response.status_code = 409
        abort(response)

def _select_account_first():
    flash("Select an account first: use the account menu in the top bar or the Use button on the Accounts page.", "warning")
    return redirect(url_for("accounts_list"))

def account_chooser(title, icon):
    """Chooser for a per-account page when none is selected."""
    return render_template(
        "account_chooser.html",
        page_title=title,
        page_icon=icon,
        show_logout=bool(config.WEB_PASSWORD),
    )

def _account_name(account_id):
    row = get_account(account_id) if account_id else None
    return row["name"] if row else ""

def get_account_dict(account_id):
    row = get_account(account_id)
    if row is None:
        return None
    acct = dict(row)
    acct["port"] = int(acct["port"])
    acct["password"] = decrypt_password(row["password"])
    return acct

def get_account_folders(account_id):
    """Folder names for one account, or [] when the server cannot be reached."""
    try:
        return imap.get_folder_list(get_account_dict(account_id))
    except Exception as e:
        logger.warning("Could not list folders for account %s: %s", account_id, e)
        return []

def get_selected_account_name():
    acct_id = get_selected_account_id()
    if not acct_id:
        return "All Accounts"
    row = get_account(acct_id)
    return row["name"] if row else "All Accounts"

@app.context_processor
def _inject_globals():
    accounts = get_all_accounts() if config.SETUP_COMPLETE else []
    selected_id = get_selected_account_id()
    return {
        "dry_run": config.DRYRUN,
        "app_version": APP_VERSION,
        "all_accounts": [{"id": a["id"], "name": a["name"], "enabled": a["enabled"]} for a in accounts],
        "selected_account_id": selected_id,
        # What resolve_account_id() returns; per-account forms post it back.
        "resolved_account_id": selected_id or (accounts[0]["id"] if len(accounts) == 1 else ""),
        "selected_account_name": get_selected_account_name(),
    }

@app.after_request
def _security_headers(response):
    response.headers.setdefault("Content-Security-Policy", _CSP)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response

@app.route("/")
def index():
    return redirect(url_for("dashboard"))

def _run_server():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    logging.getLogger("werkzeug").propagate = False
    logging.getLogger("flask").setLevel(logging.ERROR)
    logging.getLogger("flask").propagate = False
    from werkzeug.serving import make_server
    server = make_server("0.0.0.0", config.WEB_PORT, app, threaded=True)
    server.serve_forever()

def _setup_token_path():
    return os.path.join(config.DATA_DIR, "setup-token")

def _ensure_setup_token():
    """Create (once) and announce the token that gates first-run setup."""
    token = get_config("setup_token")
    if not token:
        token = secrets.token_urlsafe(24)
        set_config("setup_token", token)
    logger.info("First-run setup token: %s", token)
    try:
        os.makedirs(config.DATA_DIR, exist_ok=True)
        fd = os.open(_setup_token_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(token + "\n")
        os.chmod(_setup_token_path(), 0o600)
    except OSError as e:
        logger.warning("Could not write setup token file: %s", e)
    return token

def init_app():
    app.secret_key = _get_or_create_session_secret()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=bool(config.SECURE_COOKIES),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    )
    if config.TRUST_PROXY and not isinstance(app.wsgi_app, ProxyFix):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    import boxwatchr.web.login  # noqa: F401
    import boxwatchr.web.setup  # noqa: F401
    import boxwatchr.web.config  # noqa: F401
    import boxwatchr.web.dashboard  # noqa: F401
    import boxwatchr.web.emails  # noqa: F401
    import boxwatchr.web.email_detail  # noqa: F401
    import boxwatchr.web.logs  # noqa: F401
    import boxwatchr.web.rules  # noqa: F401
    import boxwatchr.web.rule_form  # noqa: F401
    import boxwatchr.web.version  # noqa: F401
    import boxwatchr.web.accounts  # noqa: F401
    import boxwatchr.web.presets  # noqa: F401
    import boxwatchr.web.lists  # noqa: F401
    import boxwatchr.web.training  # noqa: F401
    import boxwatchr.web.rspamd_admin  # noqa: F401
    import boxwatchr.web.blocklists  # noqa: F401
    import boxwatchr.web.report_api  # noqa: F401

def start_dashboard():
    init_app()
    if not config.SETUP_COMPLETE:
        _ensure_setup_token()
    t = threading.Thread(target=_run_server, daemon=True, name="web-server")
    t.start()
    logger.debug("Web server started on port %s", config.WEB_PORT)
