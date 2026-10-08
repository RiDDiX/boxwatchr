import uuid
from urllib.parse import urlparse
from flask import render_template, request, redirect, url_for, abort, session, flash
from boxwatchr import config, imap, watchers
from boxwatchr.crypto import encrypt_password
from boxwatchr.database import get_all_accounts, get_account, upsert_account, delete_account, update_account_enabled
from boxwatchr.web.app import app, _require_auth, _require_csrf, _check_csrf, get_account_dict, _TLS_MODES, KEY_MISSING_MESSAGE, logger
from boxwatchr.web.setup import _is_local_target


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
        })
    return render_template(
        "accounts.html",
        accounts=accounts,
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/accounts/new", methods=["GET", "POST"])
@_require_auth
def account_new():
    error = None
    account = {"name": "", "host": "", "port": 993, "username": "", "folder": "INBOX", "tls_mode": "ssl", "poll_interval": 60}
    folders = []

    if request.method == "POST":
        _check_csrf()
        account, error = _validate_account_form(request.form, is_new=True, default_poll=60)
        if not error:
            try:
                encrypted = encrypt_password(request.form.get("imap_password", ""))
            except RuntimeError:
                error = KEY_MISSING_MESSAGE
        if not error:
            account_id = str(uuid.uuid4())
            upsert_account(
                account_id=account_id,
                name=account["name"],
                host=account["host"],
                port=account["port"],
                username=account["username"],
                password=encrypted,
                folder=account["folder"],
                poll_interval=account["poll_interval"],
                tls_mode=account["tls_mode"],
            )
            config.reload()
            logger.info("User created account '%s'", account["name"])
            _sync_watchers("Account '%s' created. Watcher started." % account["name"])
            return redirect(url_for("accounts_list"))

    return render_template(
        "account_form.html",
        account=account,
        form_action=url_for("account_new"),
        form_title="Add Account",
        error=error,
        folders=folders,
        tls_modes=_TLS_MODES,
        is_new=True,
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/accounts/<account_id>/edit", methods=["GET", "POST"])
@_require_auth
def account_edit(account_id):
    row = get_account(account_id)
    if row is None:
        abort(404)

    error = None
    account = {
        "id": row["id"],
        "name": row["name"],
        "host": row["host"],
        "port": row["port"],
        "username": row["username"],
        "folder": row["folder"],
        "tls_mode": row["tls_mode"],
        "poll_interval": row["poll_interval"],
    }

    folders = []
    try:
        folders = imap.get_folder_list(get_account_dict(account_id))
    except Exception as e:
        logger.debug("Could not list folders for account '%s': %s", row["name"], e)

    if request.method == "POST":
        _check_csrf()
        account, error = _validate_account_form(request.form, is_new=False, default_poll=row["poll_interval"])
        account["id"] = account_id
        new_password = request.form.get("imap_password", "")
        if not error and not new_password and _server_changed(row, account):
            # The stored password must not follow the account to another server.
            error = "Enter the password again when changing the host, port or TLS mode."
        if not error:
            try:
                encrypted = encrypt_password(new_password) if new_password else row["password"]
            except RuntimeError:
                error = KEY_MISSING_MESSAGE
        if not error:
            upsert_account(
                account_id=account_id,
                name=account["name"],
                host=account["host"],
                port=account["port"],
                username=account["username"],
                password=encrypted,
                folder=account["folder"],
                poll_interval=account["poll_interval"],
                tls_mode=account["tls_mode"],
            )
            config.reload()
            logger.info("User updated account '%s'", account["name"])
            if row["enabled"]:
                _sync_watchers("Account '%s' saved. Watcher restarted." % account["name"])
            else:
                _sync_watchers("Account '%s' saved. It is disabled, so no watcher runs." % account["name"])
            return redirect(url_for("accounts_list"))

    return render_template(
        "account_form.html",
        account=account,
        form_action=url_for("account_edit", account_id=account_id),
        form_title="Edit Account",
        error=error,
        folders=folders,
        tls_modes=_TLS_MODES,
        is_new=False,
        show_logout=bool(config.WEB_PASSWORD),
    )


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


def _validate_account_form(form, is_new=False, default_poll=60):
    account = {
        "name": form.get("account_name", "").strip() or "Default",
        "host": form.get("imap_host", "").strip(),
        "port": form.get("imap_port", "993").strip(),
        "username": form.get("imap_username", "").strip(),
        "folder": form.get("imap_folder", "").strip(),
        "tls_mode": form.get("tls_mode", "ssl").strip(),
        "poll_interval": form.get("poll_interval", str(default_poll)).strip(),
    }
    if account["tls_mode"] not in _TLS_MODES:
        account["tls_mode"] = "ssl"

    errors = []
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
