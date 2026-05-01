from flask import render_template, request, redirect, url_for, flash
from boxwatchr import config
from boxwatchr.database import (
    get_account_lists,
    add_account_list_entry,
    remove_account_list_entry,
    get_all_accounts,
    ACCOUNT_LIST_KINDS,
)
from boxwatchr.web.app import app, _require_auth, _require_csrf, get_selected_account_id, logger


_LIST_LABELS = {
    "allow_sender": "Allowed sender addresses",
    "block_sender": "Blocked sender addresses",
    "allow_domain": "Allowed sender domains",
    "block_domain": "Blocked sender domains",
}


def _resolve_account_id():
    # Lists are per-account. If the navbar is on "All accounts" we still
    # need to pick one to show, so fall back to the first configured
    # account (same pattern as the presets page).
    acct = get_selected_account_id()
    if acct:
        return acct
    rows = get_all_accounts()
    if rows:
        return rows[0]["id"]
    return None


@app.route("/lists")
@_require_auth
def lists_view():
    account_id = _resolve_account_id()
    if not account_id:
        flash("Add an account first to manage allow / block lists.", "warning")
        return redirect(url_for("accounts_list"))

    grouped = get_account_lists(account_id)
    lists = [
        {"kind": kind, "label": _LIST_LABELS[kind], "entries": grouped.get(kind, [])}
        for kind in ACCOUNT_LIST_KINDS
    ]
    accounts = [{"id": a["id"], "name": a["name"]} for a in get_all_accounts()]
    return render_template(
        "lists.html",
        lists=lists,
        accounts=accounts,
        active_account_id=account_id,
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/lists/add", methods=["POST"])
@_require_auth
@_require_csrf
def lists_add():
    account_id = _resolve_account_id()
    if not account_id:
        return redirect(url_for("accounts_list"))

    kind = request.form.get("kind", "").strip()
    value = request.form.get("value", "").strip()
    if kind not in ACCOUNT_LIST_KINDS:
        flash("Unknown list kind.", "danger")
        return redirect(url_for("lists_view"))
    if not value:
        flash("Value cannot be empty.", "danger")
        return redirect(url_for("lists_view"))

    if "domain" in kind:
        # Domain entries should not contain @. Strip a leading address part.
        if "@" in value:
            value = value.rsplit("@", 1)[-1]
    if not value:
        flash("Value cannot be empty.", "danger")
        return redirect(url_for("lists_view"))

    try:
        added = add_account_list_entry(account_id, kind, value)
    except Exception as e:
        logger.error("Failed to add %s entry %r: %s", kind, value, e)
        flash("Could not save entry: %s" % e, "danger")
        return redirect(url_for("lists_view"))

    if added:
        logger.info("Added %s entry %r for account %s", kind, value, account_id)
    return redirect(url_for("lists_view"))


@app.route("/lists/remove", methods=["POST"])
@_require_auth
@_require_csrf
def lists_remove():
    account_id = _resolve_account_id()
    if not account_id:
        return redirect(url_for("accounts_list"))

    kind = request.form.get("kind", "").strip()
    value = request.form.get("value", "").strip()
    if kind not in ACCOUNT_LIST_KINDS:
        flash("Unknown list kind.", "danger")
        return redirect(url_for("lists_view"))

    try:
        remove_account_list_entry(account_id, kind, value)
    except Exception as e:
        logger.error("Failed to remove %s entry %r: %s", kind, value, e)
        flash("Could not remove entry: %s" % e, "danger")
        return redirect(url_for("lists_view"))

    logger.info("Removed %s entry %r for account %s", kind, value, account_id)
    return redirect(url_for("lists_view"))
