import json
import re
import secrets
import uuid
from urllib.parse import urlparse
from flask import render_template, request, redirect, url_for, abort, session, flash
from itsdangerous import BadSignature, URLSafeSerializer
from boxwatchr import config, database, imap, oauth2, presets, rules, watchers
from boxwatchr.crypto import encrypt_password
from boxwatchr.database import (
    db_connection, get_all_accounts, get_account, delete_account, update_account_enabled,
)
from boxwatchr.web.app import app, _require_auth, _require_csrf, _check_csrf, get_account_dict, _TLS_MODES, KEY_MISSING_MESSAGE, logger
from boxwatchr.web.oauth_routes import start_sign_in
from boxwatchr.web.setup import _is_local_target

AUTH_TYPES = ("password", "oauth2")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_MOVES_LIMIT = 100000


def _sync_watchers(message):
    try:
        watchers.sync()
    except Exception as e:
        logger.error("Watcher sync failed: %s", e)
        flash("Saved, but the watchers could not be updated: %s" % e, "warning")
        return
    flash(message, "success")


def _watcher_status():
    try:
        return {s["account_id"]: s for s in watchers.status()}
    except Exception as e:
        logger.warning("Could not read watcher status: %s", e)
        return {}


@app.route("/accounts")
@_require_auth
def accounts_list():
    status = _watcher_status()
    accounts = []
    for row in get_all_accounts():
        accounts.append({
            "id": row["id"],
            "name": row["name"],
            "host": row["host"],
            "port": row["port"],
            "username": row["username"],
            "folder": row["folder"],
            "tls_mode": row["tls_mode"],
            "poll_interval": row["poll_interval"],
            "enabled": row["enabled"],
            "watcher": status.get(row["id"]),
            "shadow": row["shadow"],
            "auth_type": row["auth_type"],
            "oauth_provider": row["oauth_provider"],
            "oauth_pending": row["auth_type"] == "oauth2" and not oauth2.signed_in(row["id"]),
            "keyword_reports": row["keyword_reports"],
            "max_moves_per_run": row["max_moves_per_run"],
        })
    return render_template("accounts.html", accounts=accounts)


@app.route("/accounts/new", methods=["GET", "POST"])
@_require_auth
def account_new():
    error = None
    account = {"name": "", "host": "", "port": 993, "username": "", "folder": "INBOX", "tls_mode": "ssl", "poll_interval": 60}
    folders = []

    options = dict(database.ACCOUNT_OPTION_DEFAULTS, own_domains="", auth_type="oauth2", oauth_provider="google")
    drafts = URLSafeSerializer(app.secret_key, salt="new-mail-account")
    draft = drafts.dumps(str(uuid.uuid4()))
    if request.method == "POST":
        _check_csrf()
        initial = dict(database.ACCOUNT_OPTION_DEFAULTS, own_domains="")
        options, options_error = _options_from_form(request.form, folders, initial)
        account, error = _validate_account_form(request.form, options, is_new=True)
        error = options_error or error
        if request.form.get("draft"):
            draft = request.form["draft"]
        try:
            account_id = drafts.loads(draft)
        except BadSignature:
            abort(400)
        if not error:
            try:
                with db_connection() as conn, database._transaction(conn):
                    existing = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
                    if existing is None:
                        _save_account(conn, account_id, None, account, options)
            except RuntimeError:
                error = KEY_MISSING_MESSAGE
            except oauth2.OAuth2Error as exc:
                error = str(exc)
        if not error:
            if existing is not None:
                if (existing["auth_type"] == options["auth_type"] == "oauth2"
                        and existing["oauth_provider"] == options["oauth_provider"]
                        and existing["username"] == account["username"]):
                    return start_sign_in(existing)
                return redirect(url_for("account_edit", account_id=account_id))
            config.reload()
            logger.info("User created account '%s'", account["name"])
            if options["auth_type"] == "oauth2":
                return start_sign_in(get_account(account_id))
            _sync_watchers("Account '%s' created. Watcher started." % account["name"])
            return redirect(url_for("accounts_list"))

    return render_template(
        "account_form.html",
        account=account,
        options=options,
        form_action=url_for("account_new"),
        form_title="Add Account",
        error=error,
        folders=folders,
        detected=_detected_folders(None, folders),
        tls_modes=_TLS_MODES,
        providers=oauth2.PROVIDERS,
        draft=draft,
        is_new=True,
    )


def _spam_folder(row, folders):
    # The remembered one (the watcher stores the folder flagged \Junk); never stored from here.
    return presets.account_context(row, folders, remember=False)["spam_folder"]


def _report_view(row, folders):
    """Report settings for the form. Reporting is off until the user picks
    a folder; the account's spam folder is marked (auto) in the list."""
    return {
        "spam_folder": row["report_spam_folder"] or "",
        "ham_folder": row["report_ham_folder"] or "",
        "blocklist": bool(row["report_blocklist"]),
        "auto_folder": _spam_folder(row, folders),
        "token_hint": row["api_token_hint"] or "",
    }


def _save_report_settings(conn, account_id, form, folders, watch_folder, spam_folder):
    """Store the report folders from the form. Returns an error message or None.
    Skipped when the form had no folder list to choose from."""
    if "report_spam_folder" not in form:
        return None
    report_spam = form.get("report_spam_folder", "").strip()
    report_ham = form.get("report_ham_folder", "").strip()
    chosen = [f for f in (report_spam, report_ham) if f]
    if any(f not in folders for f in chosen):
        return "A report folder does not exist on the server."
    if watch_folder in chosen:
        return "A report folder can't be the watched folder: every message in it would be reported."
    if report_spam and report_spam == report_ham:
        return "The spam and the not-spam report folder must differ."
    if report_ham and report_ham == spam_folder:
        return ("The not-spam report folder can't be the spam folder (%s): everything filed there "
                "would be reported as not spam." % spam_folder)
    database.set_account_report_settings(account_id, report_spam, report_ham, form.get("report_blocklist") == "1", conn=conn)
    return None


@app.route("/accounts/<account_id>/edit", methods=["GET", "POST"])
@_require_auth
def account_edit(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)

    error = None
    account = _account_view(row)
    folders = _folders(row)
    options = _options_view(row)

    if request.method == "POST":
        _check_csrf()
        options, options_error = _options_from_form(request.form, folders, options)
        account, error = _validate_account_form(request.form, options, default_poll=row["poll_interval"])
        account["id"] = account_id
        error = options_error or error
        if not error:
            try:
                with db_connection() as conn, database._transaction(conn):
                    current = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
                    if current is None:
                        abort(404)
                    error = _save_report_settings(conn, account_id, request.form, folders, account["folder"],
                                                  _spam_folder(row, folders))
                    if not error:
                        _save_account(conn, account_id, current, account, options)
            except RuntimeError:
                error = KEY_MISSING_MESSAGE
            except oauth2.OAuth2Error as exc:
                error = str(exc)
        if not error:
            config.reload()
            logger.info("User updated account '%s'", account["name"])
            if account["username"] != row["username"]:
                _resync_presets(account_id)
            if row["enabled"]:
                _sync_watchers("Account '%s' saved. Watcher restarted." % account["name"])
                _restart_for_options(row, get_account(account_id))
            else:
                _sync_watchers("Account '%s' saved. It is disabled, so no watcher runs." % account["name"])
            if options["auth_type"] == "oauth2" and request.form.get("connect") == "1":
                return start_sign_in(get_account(account_id))
            return redirect(url_for("accounts_list"))

    return _edit_page(row, account, folders, error, options=options)


# watchers.sync() restarts a watcher when one of these changes...
_SYNC_KEYS = ("host", "port", "username", "password", "folder", "tls_mode", "poll_interval", "auth_type")
# ...but the watcher reads these at start too.
_OPTION_KEYS = ("oauth_provider", "oauth_tokens", "keyword_reports", "shadow", "sent_folder", "trash_folder",
                "own_domains", "authserv_id", "max_moves_per_run", "trash_first")


def _restart_for_options(before, after):
    if after is None or any(before[k] != after[k] for k in _SYNC_KEYS):
        return
    if any(before[k] != after[k] for k in _OPTION_KEYS):
        try:
            watchers.restart(after["id"])
        except Exception as e:
            logger.error("Could not restart the watcher of '%s': %s", after["name"], e)
            flash("Saved, but the watcher could not be restarted: %s" % e, "warning")


def _resync_presets(account_id):
    # {own_address} and {own_domain} in the presets come from the user name.
    try:
        for message in presets.resync_account(account_id):
            flash(message, "warning")
        rules.load_rules(account_id)
    except Exception as e:
        logger.error("Could not re-sync the presets of account %s: %s", account_id, e)
        flash("Saved, but the presets could not be updated for the new user name: %s" % e, "warning")


def _account_view(row):
    return {key: row[key] for key in ("id", "name", "host", "port", "username", "folder", "tls_mode", "poll_interval")}


def _folders(row):
    try:
        return imap.get_folder_list(get_account_dict(row["id"]))
    except Exception as e:
        logger.debug("Could not list folders for account '%s': %s", row["name"], e)
        return []


def _detected_folders(account_id, folders):
    """What "Detect from the server" picks: the \\Trash folder the
    watcher saw, and a Sent folder by its usual names."""
    from boxwatchr.detect import senders
    trash = database.get_config(database.ACCOUNT_TRASH_FOLDER_KEY % account_id) if account_id else None
    return {"trash_folder": trash or "",
            "sent_folder": next((name for name in senders.SENT_FALLBACKS if name in folders), "")}


def _edit_page(row, account, folders, error=None, new_token=None, options=None):
    report = _report_view(row, folders)
    if error and "report_spam_folder" in request.form:
        report.update(spam_folder=request.form.get("report_spam_folder", ""),
                      ham_folder=request.form.get("report_ham_folder", ""),
                      blocklist=request.form.get("report_blocklist") == "1")
    return render_template(
        "account_form.html",
        account=account,
        options=options or _options_view(row),
        form_action=url_for("account_edit", account_id=row["id"]),
        form_title="Edit Account",
        error=error,
        folders=folders,
        detected=_detected_folders(row["id"], folders),
        tls_modes=_TLS_MODES,
        providers=oauth2.PROVIDERS,
        oauth_connected=oauth2.signed_in(row["id"]),
        is_new=False,
        report=report,
        new_token=new_token,
        report_url=request.host_url.rstrip("/") + "/api/report",
    )


@app.route("/accounts/<account_id>/token", methods=["POST"])
@_require_auth
@_require_csrf
def account_token(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)
    token = secrets.token_urlsafe(32)
    database.set_api_token(account_id, token)
    logger.info("User generated a new API token for account '%s'", row["name"])
    flash("New API token for '%s' created. Copy it now: it is shown only once." % row["name"], "success")
    # Rendered, not redirected: the token is shown this once and never stored in clear.
    row = get_account(account_id)
    return _edit_page(row, _account_view(row), _folders(row), new_token=token)


@app.route("/accounts/<account_id>/token/revoke", methods=["POST"])
@_require_auth
@_require_csrf
def account_token_revoke(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)
    database.set_api_token(account_id, None)
    logger.info("User revoked the API token of account '%s'", row["name"])
    flash("API token of '%s' revoked." % row["name"], "success")
    return redirect(url_for("account_edit", account_id=account_id))


@app.route("/accounts/<account_id>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def account_delete(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)
    acct_name = row["name"]
    try:
        # Stop the watcher first so it can't write rows for the account
        # while they are being deleted.
        if row["enabled"]:
            update_account_enabled(account_id, 0)
            config.reload()
            watchers.sync()
        delete_account(account_id)
    except Exception as e:
        logger.error("Failed to delete account '%s': %s", acct_name, e)
        flash("Could not delete account '%s'. Check the logs." % acct_name, "danger")
        return redirect(url_for("accounts_list"))
    if session.get("selected_account_id") == account_id:
        session.pop("selected_account_id", None)
    config.reload()
    logger.info("User deleted account '%s'", acct_name)
    _sync_watchers("Account '%s' deleted. Watcher stopped." % acct_name)
    return redirect(url_for("accounts_list"))


@app.route("/accounts/<account_id>/toggle", methods=["POST"])
@_require_auth
@_require_csrf
def account_toggle(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)
    new_state = 0 if row["enabled"] else 1
    update_account_enabled(account_id, new_state)
    config.reload()
    label = "enabled" if new_state else "disabled"
    logger.info("User %s account '%s'", label, row["name"])
    _sync_watchers("Account '%s' %s. Watcher %s." % (row["name"], label, "started" if new_state else "stopped"))
    return redirect(url_for("accounts_list"))


@app.route("/accounts/<account_id>/restart", methods=["POST"])
@_require_auth
@_require_csrf
def account_restart(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)
    try:
        watchers.restart(account_id)
        flash("Watcher for '%s' restarted." % row["name"], "success")
    except Exception as e:
        logger.error("Failed to restart watcher for '%s': %s", row["name"], e)
        flash("Could not restart the watcher for '%s': %s" % (row["name"], e), "danger")
    return redirect(url_for("accounts_list"))


@app.route("/accounts/select/<account_id>", methods=["POST"])
@_require_auth
@_require_csrf
def account_select(account_id):
    if account_id == "all":
        session.pop("selected_account_id", None)
    else:
        row = get_account(account_id)
        if row is None:
            abort(404)
        session["selected_account_id"] = account_id
    referrer = request.referrer
    if referrer and urlparse(referrer).netloc == request.host:
        return redirect(referrer)
    return redirect(url_for("dashboard"))


def _server_changed(row, account):
    return (
        account["host"].lower() != (row["host"] or "").strip().lower()
        or account["port"] != int(row["port"])
        or account["tls_mode"] != row["tls_mode"]
    )


def _validate_account_form(form, options, is_new=False, default_poll=60):
    account = {
        "name": form.get("account_name", "").strip() or "Default",
        "host": form.get("imap_host", "").strip(),
        "port": form.get("imap_port", "993").strip(),
        "username": form.get("imap_username", "").strip(),
        "folder": form.get("imap_folder", "INBOX" if is_new else "").strip(),
        "tls_mode": form.get("tls_mode", "ssl").strip(),
        "poll_interval": form.get("poll_interval", str(default_poll)).strip(),
    }
    errors = []
    if options["auth_type"] == "oauth2":
        if options["oauth_provider"]:
            account["host"], _ = oauth2.imap_settings(options["oauth_provider"])
        account.update(port=993, tls_mode="ssl")
        if not oauth2.valid_email(account["username"]):
            errors.append("Enter a valid mailbox email address.")
    else:
        if account["tls_mode"] not in _TLS_MODES:
            errors.append("Choose SSL or STARTTLS for IMAP.")
        if not account["host"]:
            errors.append("IMAP host is required.")
        try:
            account["port"] = int(account["port"])
            if not 1 <= account["port"] <= 65535:
                raise ValueError
        except ValueError:
            errors.append("Port must be between 1 and 65535.")
        if account["host"] and not errors and _is_local_target(account["host"], account["port"]):
            errors.append("%s points at this machine or a link-local address. Set ALLOW_LOCAL_IMAP=true to allow it." % account["host"])
        if not account["username"]:
            errors.append("Username is required.")
        if is_new and not form.get("imap_password", ""):
            errors.append("Password is required for new accounts.")
    if not account["folder"]:
        errors.append("Watch folder is required.")
    try:
        account["poll_interval"] = int(account["poll_interval"])
        if not 10 <= account["poll_interval"] <= 3600:
            raise ValueError
    except ValueError:
        errors.append("Poll interval must be between 10 and 3600 seconds.")

    return account, " ".join(errors) if errors else None


def _options_view(row):
    options = {key: row[key] for key in database.ACCOUNT_OPTION_DEFAULTS}
    options["own_domains"] = ", ".join(_json_list(row["own_domains"]))
    return options


def _json_list(value):
    try:
        data = json.loads(value) if value else []
    except ValueError:
        return []
    return [str(v) for v in data] if isinstance(data, list) else []


def _options_from_form(form, folders, current):
    """The account option settings from the form, and an error message or None.
    Forms without the account_options marker leave them as they are."""
    if form.get("account_options") != "1":
        return current, None
    errors = []
    options = dict(current)
    connection = form.get("connection")
    options["auth_type"] = ("password" if connection == "password" else "oauth2") if connection else form.get("auth_type", "password")
    if options["auth_type"] not in AUTH_TYPES:
        errors.append("Choose a supported sign-in method.")
        options["auth_type"] = "password"
    provider = connection or form.get("oauth_provider", "")
    options["oauth_provider"] = provider if options["auth_type"] == "oauth2" and provider in oauth2.PROVIDERS else None
    if options["auth_type"] == "oauth2" and not options["oauth_provider"]:
        errors.append("Pick the OAuth2 provider.")
    for key in ("sent_folder", "trash_folder"):
        value = form.get(key, "").strip()
        if value and folders and value not in folders:
            errors.append("The folder %s does not exist on the server." % value)
        options[key] = value or None
    domains = []
    for part in re.split(r"[\s,;]+", form.get("own_domains", "").lower()):
        part = part.strip().lstrip("@")
        if not part:
            continue
        if not _DOMAIN_RE.match(part):
            errors.append("%s is not a domain name." % part)
        elif part not in domains:
            domains.append(part)
    options["own_domains"] = ", ".join(domains)
    options["authserv_id"] = form.get("authserv_id", "").strip()[:255] or None
    options["keyword_reports"] = 1 if form.get("keyword_reports") == "1" else 0
    options["shadow"] = 1 if form.get("shadow") == "1" else 0
    options["trash_first"] = 1 if form.get("trash_first") == "1" else 0
    try:
        options["max_moves_per_run"] = int(form.get("max_moves_per_run", "200"))
        if not 1 <= options["max_moves_per_run"] <= MAX_MOVES_LIMIT:
            raise ValueError
    except ValueError:
        errors.append("Moves per run must be between 1 and %s." % MAX_MOVES_LIMIT)
    return options, " ".join(errors) if errors else None


def _save_account(conn, account_id, row, account, options):
    provider = options["oauth_provider"]
    tokens = None
    password = ""
    if options["auth_type"] == "oauth2":
        if row and row["oauth_provider"] == provider and row["tls_mode"] == "ssl" and row["port"] == 993:
            if row["host"].lower() in oauth2.PROVIDERS[provider].get("imap_aliases", ()):
                account["host"] = row["host"]
        tokens = oauth2.registration(row, account, provider, request.form.get("oauth_client_id", "").strip(),
                                     request.form.get("oauth_client_secret", "").strip())
    else:
        new_password = request.form.get("imap_password", "")
        if new_password:
            password = encrypt_password(new_password)
        elif not row or row["auth_type"] != "password" or _server_changed(row, account):
            raise oauth2.OAuth2Error("Enter the password again when changing the host, port, TLS mode or sign-in method.")
        else:
            password = row["password"]
    database.write_account(conn, account_id, password=password, **{key: account[key] for key in
                           ("name", "host", "port", "username", "folder", "poll_interval", "tls_mode")})
    domains = options["own_domains"].split(", ") if options["own_domains"] else None
    conn.execute(
        "UPDATE accounts SET sent_folder = ?, trash_folder = ?, own_domains = ?, authserv_id = ?,"
        " keyword_reports = ?, shadow = ?, max_moves_per_run = ?, trash_first = ?, auth_type = ?,"
        " oauth_provider = ?, oauth_tokens = ? WHERE id = ?",
        (options["sent_folder"], options["trash_folder"], json.dumps(domains) if domains else None,
         options["authserv_id"], options["keyword_reports"], options["shadow"], options["max_moves_per_run"],
         options["trash_first"], options["auth_type"], provider, tokens, account_id),
    )
