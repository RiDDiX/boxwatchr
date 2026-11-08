import json
from datetime import datetime, timedelta, timezone
from flask import render_template, request, redirect, url_for, abort, flash, jsonify, session
from boxwatchr import config, rules as _rules_engine
from boxwatchr.rules import validate_rule
from boxwatchr.database import (
    db_connection, get_rules, get_rule, update_rule, delete_rule, move_rule_up, move_rule_down, insert_rule,
    get_account, get_account_presets, get_presets, set_account_preset,
)
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, resolve_account_id, _select_account_first, account_chooser, check_form_account,
    get_account_folders, logger, refresh_destinations,
)

_FIELD_LABELS = {
    "sender": "Full address",
    "sender_local": "Username",
    "sender_domain": "Full domain",
    "sender_domain_name": "Subdomain + domain",
    "sender_domain_root": "Domain (no subdomain)",
    "sender_domain_tld": "TLD",
    "sender_display_name": "Display name",
    "recipient": "Full address",
    "recipient_local": "Username",
    "recipient_domain": "Full domain",
    "recipient_domain_name": "Subdomain + domain",
    "recipient_domain_root": "Domain (no subdomain)",
    "recipient_domain_tld": "TLD",
    "subject": "Subject",
    "raw_headers": "Raw headers",
    "attachment_name": "File name",
    "attachment_extension": "Extension",
    "attachment_content_type": "Content type",
    "rspamd_score": "Spam score",
    "rspamd_action": "rspamd action",
    "rspamd_symbol": "rspamd symbol",
    "header_from": "Header: From",
    "header_reply_to": "Header: Reply-To",
    "header_list_id": "Header: List-Id",
    "header_list_unsubscribe": "Header: List-Unsubscribe",
    "header_return_path": "Header: Return-Path",
    "header_authentication_results": "Header: Authentication-Results",
    "header_received": "Header: Received",
    "sender_in_allowlist": "Sender on allowlist",
    "sender_in_blocklist": "Sender on blocklist",
    "sender_domain_in_allowlist": "Sender domain on allowlist",
    "sender_domain_in_blocklist": "Sender domain on blocklist",
}

_ACTION_LABELS = {
    "move": "Move to folder",
    "mark_read": "Mark as read",
    "mark_unread": "Mark as unread",
    "flag": "Mark as flagged",
    "unflag": "Mark as unflagged",
    "learn_spam": "Submit to rspamd as spam",
    "learn_ham": "Submit to rspamd as ham",
    "keep": "Keep in place (stop processing)",
}


def _account_rule(rule_id):
    account_id = resolve_account_id(require=True)
    if account_id:
        check_form_account(account_id, rules_list)
    row = get_rule(rule_id) if account_id else None
    if row is None or row["account_id"] != account_id:
        abort(404)
    return account_id, row


def _truthy(value):
    return value in (True, 1, "1", "true")


def _week_stats(account_id):
    """{rule name: matches in the last 7 days} from emails.rule_matched."""
    since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT j.value, COUNT(*), SUM(e.shadow = 1) FROM emails e,"
            " json_each(COALESCE(json_extract(e.rule_matched, '$.matched'),"
            " json_array(json_extract(e.rule_matched, '$.name')))) j"
            " WHERE e.account_id = ? AND e.processed_at >= ? AND e.rule_matched IS NOT NULL"
            " AND json_valid(e.rule_matched) GROUP BY j.value",
            (account_id, since),
        ).fetchall()
    return {row[0]: {"matches": row[1], "shadow": row[2] or 0} for row in rows if row[0]}


@app.route("/rules")
@_require_auth
def rules_list():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Rules", "bi-funnel-fill")
    account = get_account(account_id)
    rows = get_rules(account_id)
    stats = _week_stats(account_id)
    preset_names = {p["id"]: p["name"] for p in get_presets()}
    rules = []
    export = []
    for row in rows:
        conditions = json.loads(row["conditions"] or "[]")
        actions = json.loads(row["actions"] or "[]")
        rules.append({
            "id": row["id"],
            "name": row["name"],
            "match": row["match"],
            "conditions": conditions,
            "actions": actions,
            "enabled": row["enabled"],
            "preset_id": row["preset_id"],
            "preset_name": preset_names.get(row["preset_id"]),
            "continue_processing": row["continue_processing"],
            "shadow": row["shadow"],
            "week": stats.get(row["name"], {"matches": 0, "shadow": 0}),
        })
        if not row["preset_id"]:
            export.append({
                "name": row["name"],
                "match": row["match"],
                "conditions": conditions,
                "actions": actions,
                "continue_processing": bool(row["continue_processing"]),
                "enabled": bool(row["enabled"]),
                "shadow": bool(row["shadow"]),
            })
    return render_template(
        "rules.html",
        rules=rules,
        export_json=json.dumps(export),
        field_labels=_FIELD_LABELS,
        action_labels=_ACTION_LABELS,
        account_name=account["name"],
        account_shadow=bool(account["shadow"]),
        run_folder=account["folder"],
    )

@app.route("/rules/<rule_id>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def rule_delete(rule_id):
    account_id, row = _account_rule(rule_id)
    rule_name = row["name"]
    try:
        delete_rule(rule_id, account_id)
        if row["preset_id"]:
            # Otherwise the preset stays "active" with no rule behind it and
            # the next preset sync would silently bring the rule back.
            override = next(
                (ap["actions_override"] for ap in get_account_presets(account_id) if ap["id"] == row["preset_id"]),
                None,
            )
            set_account_preset(account_id, row["preset_id"], False, override)
        _rules_engine.load_rules(account_id)
        logger.info("User deleted rule '%s'", rule_name)
    except Exception as e:
        logger.error("Failed to delete rule '%s': %s", rule_name, e)
        flash("Could not delete rule '%s'. Check the logs." % rule_name, "danger")
    return redirect(url_for("rules_list"))

@app.route("/rules/<rule_id>/move-up", methods=["POST"])
@_require_auth
@_require_csrf
def rule_move_up(rule_id):
    account_id, _row = _account_rule(rule_id)
    try:
        move_rule_up(rule_id, account_id)
        _rules_engine.load_rules(account_id)
    except Exception as e:
        logger.error("Failed to move rule up: %s", e)
        flash("Could not move the rule up. Check the logs.", "danger")
    return redirect(url_for("rules_list"))

@app.route("/rules/<rule_id>/move-down", methods=["POST"])
@_require_auth
@_require_csrf
def rule_move_down(rule_id):
    account_id, _row = _account_rule(rule_id)
    try:
        move_rule_down(rule_id, account_id)
        _rules_engine.load_rules(account_id)
    except Exception as e:
        logger.error("Failed to move rule down: %s", e)
        flash("Could not move the rule down. Check the logs.", "danger")
    return redirect(url_for("rules_list"))

@app.route("/rules/<rule_id>/toggle-enabled", methods=["POST"])
@_require_auth
@_require_csrf
def rule_toggle_enabled(rule_id):
    account_id, row = _account_rule(rule_id)
    new_enabled = 0 if row["enabled"] else 1
    update_rule(
        rule_id=rule_id,
        name=row["name"],
        match=row["match"],
        conditions_json=row["conditions"],
        actions_json=row["actions"],
        continue_processing=row["continue_processing"],
        enabled=new_enabled,
    )
    _rules_engine.load_rules(account_id)
    label = "enabled" if new_enabled else "disabled"
    logger.info("User %s rule '%s'", label, row["name"])
    return redirect(url_for("rules_list"))

@app.route("/rules/<rule_id>/open")
@_require_auth
def rule_open(rule_id):
    """Edit page of any rule; selects its account first (search results)."""
    row = get_rule(rule_id)
    if row is None:
        abort(404)
    session["selected_account_id"] = row["account_id"]
    return redirect(url_for("rule_edit", rule_id=rule_id))


@app.route("/rules/<rule_id>/toggle-shadow", methods=["POST"])
@_require_auth
@_require_csrf
def rule_toggle_shadow(rule_id):
    account_id, row = _account_rule(rule_id)
    shadow = 0 if row["shadow"] else 1
    update_rule(rule_id=rule_id, name=row["name"], match=row["match"], conditions_json=row["conditions"],
                actions_json=row["actions"], continue_processing=row["continue_processing"],
                enabled=row["enabled"], shadow=shadow)
    _rules_engine.load_rules(account_id)
    logger.info("User turned shadow mode %s for rule '%s'", "on" if shadow else "off", row["name"])
    flash("Rule '%s' %s." % (row["name"], "now only records what it would do" if shadow else "acts again"), "success")
    return redirect(url_for("rules_list"))


@app.route("/rules/reorder", methods=["POST"])
@_require_auth
@_require_csrf
def rules_reorder():
    """New order from the drag handles: every rule id of the account, top first."""
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, rules_list)
    order = request.form.getlist("rule_id")
    current = [row["id"] for row in get_rules(account_id)]
    if sorted(order) != sorted(current):
        if request.accept_mimetypes.best == "application/json":
            return jsonify({"error": "The rule list changed meanwhile. Reload the page."}), 409
        flash("The rule list changed meanwhile. Nothing was moved.", "warning")
        return redirect(url_for("rules_list"))
    with db_connection() as conn:
        conn.executemany("UPDATE rules SET position = ? WHERE id = ? AND account_id = ?",
                         [(i, rule_id, account_id) for i, rule_id in enumerate(order)])
        conn.commit()
    _rules_engine.load_rules(account_id)
    logger.info("User reordered the rules of account %s", account_id)
    if request.accept_mimetypes.best == "application/json":
        return jsonify({"ok": True})
    flash("Rule order saved.", "success")
    return redirect(url_for("rules_list"))


def _import_error(message):
    flash(message, "danger")
    return rules_list(), 400

@app.route("/rules/import", methods=["POST"])
@_require_auth
@_require_csrf
def rules_import():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, rules_list)
    raw = request.form.get("rules_json", "").strip()
    if not raw:
        return _import_error("No data provided.")

    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as e:
        return _import_error("Invalid JSON: %s" % e)

    if not isinstance(data, list):
        return _import_error("Expected a JSON array of rules.")
    if not all(isinstance(item, dict) for item in data):
        return _import_error("Every entry in the array must be a rule object.")

    existing_set = set()
    for row in get_rules(account_id):
        existing_set.add((
            row["name"],
            json.dumps(json.loads(row["conditions"] or "[]"), sort_keys=True),
            json.dumps(json.loads(row["actions"] or "[]"), sort_keys=True),
        ))

    # Only ask the server when a rule moves mail; [] means it can't be reached.
    wants_folders = any(isinstance(a, dict) and a.get("type") == "move"
                        for item in data if isinstance(item.get("actions"), list) for a in item["actions"])
    folders = get_account_folders(account_id) if wants_folders else []

    imported = 0
    skipped = 0
    duplicates = 0
    unchecked = set()
    missing_folders = set()
    for item in data:
        # validate_rule uses bool(), which turns the string "false" into True.
        validated = validate_rule(dict(item, continue_processing=_truthy(item.get("continue_processing"))))
        if validated is None:
            skipped += 1
            continue
        destinations = {a["destination"] for a in validated["actions"] if a["type"] == "move"}
        if folders and destinations - set(folders) and not config.enabled("create_missing_folders"):
            missing_folders |= destinations - set(folders)
            skipped += 1
            continue
        if not folders:
            unchecked |= destinations
        key = (
            validated["name"],
            json.dumps(validated["conditions"], sort_keys=True),
            json.dumps(validated["actions"], sort_keys=True),
        )
        if key in existing_set:
            duplicates += 1
            continue
        try:
            insert_rule(
                account_id=account_id,
                name=validated["name"],
                match=validated["match"],
                conditions_json=json.dumps(validated["conditions"]),
                actions_json=json.dumps(validated["actions"]),
                continue_processing=1 if validated.get("continue_processing") else 0,
                enabled=0 if item.get("enabled") in (False, 0, "0", "false") else 1,
                shadow=1 if _truthy(item.get("shadow")) else 0,
            )
            existing_set.add(key)
            imported += 1
        except Exception as e:
            logger.error("Failed to import rule '%s': %s", validated.get("name", "?"), e)
            skipped += 1

    if imported:
        _rules_engine.load_rules(account_id)
        if folders:
            refresh_destinations(account_id, folders)
        logger.info("User imported %s rule(s) (%s duplicate(s), %s skipped)", imported, duplicates, skipped)

    parts = ["Imported %s rule(s)." % imported]
    if duplicates:
        parts.append("%s already existed and were skipped." % duplicates)
    if skipped:
        parts.append("%s skipped (invalid, missing required fields, or moving to a folder that does not exist)." % skipped)
    if missing_folders:
        parts.append("Missing folder(s): %s." % ", ".join(sorted(missing_folders)))
    if unchecked and imported:
        parts.append("Could not reach the IMAP server to check folder(s) %s." % ", ".join(sorted(unchecked)))
    flash(" ".join(parts), "success" if not (skipped or unchecked) else "warning")
    return redirect(url_for("rules_list"))
