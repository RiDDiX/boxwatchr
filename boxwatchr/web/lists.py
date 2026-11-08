import json
import re
from flask import render_template, request, redirect, url_for, flash
from boxwatchr import config
from boxwatchr.database import (
    get_account_list,
    get_account_lists,
    add_account_list_entry,
    remove_account_list_entry,
    get_rules,
    insert_rule,
    db_connection,
    ACCOUNT_LIST_KINDS,
)
from boxwatchr.presets import pick_spam_folder
from boxwatchr.rules import load_rules
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _account_name, resolve_account_id, _select_account_first, account_chooser,
    check_form_account, get_account_folders, logger,
)


_LIST_LABELS = {
    "allow_sender": "Allowed sender addresses",
    "block_sender": "Blocked sender addresses",
    "allow_domain": "Allowed sender domains",
    "block_domain": "Blocked sender domains",
}

_SENDER_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.(?:[a-z]{2,}|xn--[a-z0-9-]+)$")
_MAX_ENTRY_LENGTH = 254

_ALLOW_RULE = "Allowlisted senders"
BLOCK_RULE_NAME = "Blocklisted senders"


def _normalize_entry(kind, value):
    """Return (value, error) for a list entry typed by the user."""
    value = (value or "").strip().lower()
    if not value:
        return None, "Value cannot be empty."
    if len(value) > _MAX_ENTRY_LENGTH:
        return None, "Entries are limited to %s characters." % _MAX_ENTRY_LENGTH
    if "*" in value or "?" in value:
        return None, ("Wildcards are not supported. Add the plain domain (example.com) to a domain list "
                      "instead; it also matches its subdomains.")
    if kind.endswith("_domain"):
        if "@" in value:
            value = value.rsplit("@", 1)[-1]
        if not _DOMAIN_RE.match(value):
            return None, "'%s' is not a domain like example.com." % value
    elif not _SENDER_RE.match(value):
        return None, "'%s' is not an address like user@example.com." % value
    return value, None


@app.route("/lists")
@_require_auth
def lists_view():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Lists", "bi-shield-check")

    grouped = get_account_lists(account_id)
    lists = [
        {"kind": kind, "label": _LIST_LABELS[kind], "entries": grouped.get(kind, [])}
        for kind in ACCOUNT_LIST_KINDS
    ]
    rule_names = {r["name"] for r in get_rules(account_id)}
    return render_template(
        "lists.html",
        lists=lists,
        account_name=_account_name(account_id),
        missing_rules=[n for n in (_ALLOW_RULE, BLOCK_RULE_NAME) if n not in rule_names],
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/lists/add", methods=["POST"])
@_require_auth
@_require_csrf
def lists_add():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, lists_view)

    kind = request.form.get("kind", "").strip()
    if kind not in ACCOUNT_LIST_KINDS:
        flash("Unknown list kind.", "danger")
        return redirect(url_for("lists_view"))
    value, error = _normalize_entry(kind, request.form.get("value", ""))
    if error:
        flash(error, "danger")
        return redirect(url_for("lists_view"))

    try:
        if value in get_account_list(account_id, kind):
            flash("'%s' is already on the %s list." % (value, _LIST_LABELS[kind].lower()), "info")
            return redirect(url_for("lists_view"))
        add_account_list_entry(account_id, kind, value)
    except Exception as e:
        logger.error("Failed to add %s entry %r: %s", kind, value, e)
        flash("Could not save the entry. Check the logs.", "danger")
        return redirect(url_for("lists_view"))

    logger.info("Added %s entry %r for account %s", kind, value, account_id)
    flash("Added '%s'." % value, "success")
    return redirect(url_for("lists_view"))


@app.route("/lists/remove", methods=["POST"])
@_require_auth
@_require_csrf
def lists_remove():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, lists_view)

    kind = request.form.get("kind", "").strip()
    value = request.form.get("value", "").strip()
    if kind not in ACCOUNT_LIST_KINDS:
        flash("Unknown list kind.", "danger")
        return redirect(url_for("lists_view"))

    try:
        remove_account_list_entry(account_id, kind, value)
    except Exception as e:
        logger.error("Failed to remove %s entry %r: %s", kind, value, e)
        flash("Could not remove the entry. Check the logs.", "danger")
        return redirect(url_for("lists_view"))

    logger.info("Removed %s entry %r for account %s", kind, value, account_id)
    return redirect(url_for("lists_view"))


def _list_condition(*fields):
    return json.dumps([{"field": f, "operator": "equals", "value": "true"} for f in fields])


def create_list_rules(account_id):
    """Add the "Allowlisted senders" / "Blocklisted senders" rules that are
    missing for an account, at the top of its rule list. Returns
    (number created, notes for the user). Raises on database errors."""
    existing = {r["name"] for r in get_rules(account_id)}
    placement = {}
    notes = []
    if _ALLOW_RULE not in existing:
        rule_id = insert_rule(
            account_id=account_id,
            name=_ALLOW_RULE,
            match="any",
            conditions_json=_list_condition("sender_in_allowlist", "sender_domain_in_allowlist"),
            # Only keep: the From header is not authenticated, so a spoofed
            # allowlisted sender must not train Bayes as ham.
            actions_json=json.dumps([{"type": "keep"}]),
        )
        placement[rule_id] = 0
    if BLOCK_RULE_NAME not in existing:
        actions = [{"type": "learn_spam"}]
        folders = get_account_folders(account_id)
        spam_folder = pick_spam_folder(folders) if folders else None
        if spam_folder:
            actions.append({"type": "move", "destination": spam_folder})
        else:
            notes.append("No spam folder was found, so '%s' only trains rspamd. Edit it to add a move." % BLOCK_RULE_NAME)
        rule_id = insert_rule(
            account_id=account_id,
            name=BLOCK_RULE_NAME,
            match="any",
            conditions_json=_list_condition("sender_in_blocklist", "sender_domain_in_blocklist"),
            actions_json=json.dumps(actions),
        )
        placement[rule_id] = 1

    if placement:
        ids = [r["id"] for r in get_rules(account_id) if r["id"] not in placement]
        for rule_id, index in sorted(placement.items(), key=lambda item: item[1]):
            ids.insert(index, rule_id)
        with db_connection() as conn:
            for position, rule_id in enumerate(ids, start=1):
                conn.execute(
                    "UPDATE rules SET position = ? WHERE id = ? AND account_id = ?",
                    (position, rule_id, account_id),
                )
            conn.commit()
        load_rules(account_id)
        logger.info("Created %s allow/block list rule(s) for account %s", len(placement), account_id)
    return len(placement), notes


def flash_list_rules_result(account_id):
    """Run create_list_rules and flash the outcome. Returns True on success."""
    try:
        created, notes = create_list_rules(account_id)
    except Exception as e:
        logger.error("Failed to create list rules for account %s: %s", account_id, e)
        flash("Could not create the rules. Check the logs.", "danger")
        return False
    if created:
        flash(" ".join(["Created %s rule(s) at the top of the rule list for %s." % (created, _account_name(account_id))] + notes),
              "success")
    else:
        flash("Both list rules already exist for %s." % _account_name(account_id), "info")
    return True


@app.route("/lists/rules", methods=["POST"])
@_require_auth
@_require_csrf
def lists_create_rules():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, lists_view)
    flash_list_rules_result(account_id)
    return redirect(url_for("lists_view"))
