import json
import sqlite3
from datetime import datetime, timezone
from flask import flash, jsonify, redirect, render_template, request, url_for
from boxwatchr import audit, config, imap, newsletters, presets, reports, rules as rules_engine, spam
from boxwatchr.database import db_connection, get_account, insert_rule, update_rule, enqueue_email_update
from boxwatchr.notes import action_sentence
from boxwatchr.rules import (
    validate_rule, check_rule, load_rules, parse_headers, build_list_flags,
    sender_display_name, TERMINAL_ACTIONS,
)
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _check_csrf, _account_name, resolve_account_id,
    _select_account_first, check_form_account, get_account_dict, get_account_folders, logger, refresh_destinations,
)
from boxwatchr.web.rules import _ACTION_LABELS, _account_rule, rules_list

# Builder field groups: (group, [(field, label, kind)]). The detection
# fields are added from rules.detect_fields().
BASE_FIELD_GROUPS = [
    ("Sender", [
        ("sender", "Full address", "text"),
        ("sender_local", "Username", "text"),
        ("sender_domain", "Full domain", "text"),
        ("sender_domain_name", "Subdomain + domain", "text"),
        ("sender_domain_root", "Domain (no subdomain)", "text"),
        ("sender_domain_tld", "TLD", "text"),
        ("sender_display_name", "Display name", "text"),
    ]),
    ("Recipient", [
        ("recipient", "Full address", "text"),
        ("recipient_local", "Username", "text"),
        ("recipient_domain", "Full domain", "text"),
        ("recipient_domain_name", "Subdomain + domain", "text"),
        ("recipient_domain_root", "Domain (no subdomain)", "text"),
        ("recipient_domain_tld", "TLD", "text"),
    ]),
    ("Message", [
        ("subject", "Subject", "text"),
        ("raw_headers", "Raw headers", "text"),
    ]),
    ("Attachment", [
        ("attachment_name", "Attachment file name", "text"),
        ("attachment_extension", "Attachment extension", "text"),
        ("attachment_content_type", "Attachment content type", "text"),
    ]),
    ("rspamd verdict", [
        ("rspamd_score", "rspamd score", "number"),
        ("rspamd_action", "rspamd action", "text"),
        ("rspamd_symbol", "rspamd symbol", "text"),
    ]),
    ("Header", [
        ("header_from", "From", "text"),
        ("header_reply_to", "Reply-To", "text"),
        ("header_list_id", "List-Id", "text"),
        ("header_list_unsubscribe", "List-Unsubscribe", "text"),
        ("header_return_path", "Return-Path", "text"),
        ("header_authentication_results", "Authentication-Results", "text"),
        ("header_received", "Received", "text"),
    ]),
    ("Allow / block list", [
        ("sender_in_allowlist", "Sender on allowlist", "bool"),
        ("sender_in_blocklist", "Sender on blocklist", "bool"),
        ("sender_domain_in_allowlist", "Sender domain on allowlist", "bool"),
        ("sender_domain_in_blocklist", "Sender domain on blocklist", "bool"),
    ]),
]

FIELD_HINTS = {
    "rspamd_score": "rspamd's total score, e.g. 6 or 10.5.",
    "sender_first_seen_days": "Days since the first message from this address; -1 when unknown.",
    "sender_message_count": "Messages seen from this address so far.",
    "sender_lookalike_of_contact": "The contact address the sender resembles, empty when none.",
    "display_name_impersonates_contact": "The contact whose name the display name copies, empty when none.",
    "domain_age_days": "Days since the sender domain was registered; -1 when unknown (needs the domain age check).",
    "auth_spf": "pass, fail, none or unknown.",
    "auth_dkim": "pass, fail, none or unknown.",
    "auth_dmarc": "pass, fail, none or unknown.",
    "sending_country": "Two-letter country code such as RU (needs the origin check).",
    "sending_asn": "AS number of the sending network, such as AS12345.",
    "language": "Two-letter language code such as de or en.",
    "qr_code_host": "Host of the link in a QR code image.",
    "archive_scan_result": "clean, infected or unknown.",
    "attachment_hash_verdict": "clean, malicious or unknown.",
    "llm_verdict": "spam, ham, unsure, or empty when the LLM check is off.",
}

# Starting points for new rules. "{spam_folder}" becomes the account's spam folder.
TEMPLATES = [
    {"key": "high-score", "name": "High spam score to the spam folder",
     "description": "rspamd scored 10 or more: learn as spam and move away.",
     "rule": {"name": "High spam score", "match": "all",
              "conditions": [{"field": "rspamd_score", "operator": "greater_than_or_equal", "value": "10"}],
              "actions": [{"type": "learn_spam"}, {"type": "move", "destination": "{spam_folder}"}]}},
    {"key": "lookalike", "name": "Lookalike senders",
     "description": "The sender imitates a contact or your own domain.",
     "rule": {"name": "Lookalike sender", "match": "any",
              "conditions": [{"field": "sender_lookalike_of_contact", "operator": "is_empty", "value": "false"},
                             {"field": "domain_lookalike_of_own", "operator": "equals", "value": "true"},
                             {"field": "display_name_impersonates_own", "operator": "equals", "value": "true"}],
              "actions": [{"type": "flag"}, {"type": "move", "destination": "{spam_folder}"}]}},
    {"key": "dmarc-fail", "name": "Failed DMARC",
     "description": "The From domain failed DMARC.",
     "rule": {"name": "DMARC failed", "match": "all",
              "conditions": [{"field": "auth_dmarc", "operator": "equals", "value": "fail"}],
              "actions": [{"type": "move", "destination": "{spam_folder}"}]}},
    {"key": "new-domain", "name": "Brand-new sender domain",
     "description": "Domain registered in the last 30 days and some spam signs.",
     "rule": {"name": "New domain", "match": "all",
              "conditions": [{"field": "domain_is_new", "operator": "equals", "value": "true"},
                             {"field": "rspamd_score", "operator": "greater_than_or_equal", "value": "3"}],
              "actions": [{"type": "move", "destination": "{spam_folder}"}]}},
    {"key": "smuggling", "name": "Dangerous attachments",
     "description": "HTML smuggling, encrypted archives or known-bad attachment hashes.",
     "rule": {"name": "Dangerous attachment", "match": "any",
              "conditions": [{"field": "html_smuggling", "operator": "equals", "value": "true"},
                             {"field": "encrypted_archive", "operator": "equals", "value": "true"},
                             {"field": "attachment_hash_verdict", "operator": "equals", "value": "malicious"}],
              "actions": [{"type": "move", "destination": "{spam_folder}"}]}},
    {"key": "contacts", "name": "Keep mail from contacts",
     "description": "Trusted contacts stay in place; later rules are skipped.",
     "rule": {"name": "Trusted contacts", "match": "all",
              "conditions": [{"field": "sender_in_contacts", "operator": "equals", "value": "true"}],
              "actions": [{"type": "keep"}]}},
    {"key": "newsletters", "name": "Newsletters to a folder",
     "description": "Anything with a List-Unsubscribe header.",
     "rule": {"name": "Newsletters", "match": "all",
              "conditions": [{"field": "header_list_unsubscribe", "operator": "is_empty", "value": "false"}],
              "actions": [{"type": "move", "destination": ""}]}},
]

TEST_SIZES = (50, 200, 500, 1000)


def field_groups():
    """BASE_FIELD_GROUPS plus a Detection group from the rules engine."""
    detect = [(name, label, kind) for name, (kind, label) in rules_engine.detect_fields().items()]
    return BASE_FIELD_GROUPS + ([("Detection", detect)] if detect else [])


def field_kinds():
    return {name: kind for _group, fields in field_groups() for name, _label, kind in fields}


def _parse_rule_form(form):
    condition_fields = form.getlist("condition_field")
    condition_operators = form.getlist("condition_operator")
    condition_values = form.getlist("condition_value")
    action_types = form.getlist("action_type")
    action_destinations = form.getlist("action_destination")

    conditions = []
    for field, operator, value in zip(condition_fields, condition_operators, condition_values, strict=False):
        if field and operator:
            conditions.append({"field": field, "operator": operator, "value": value})

    actions = []
    dest_idx = 0
    for action_type in action_types:
        if not action_type:
            continue
        action = {"type": action_type}
        if action_type == "move":
            action["destination"] = action_destinations[dest_idx] if dest_idx < len(action_destinations) else ""
            dest_idx += 1
        actions.append(action)

    return {
        "name": form.get("name", "").strip(),
        "match": form.get("match", "all"),
        "conditions": conditions,
        "actions": actions,
        "continue_processing": form.get("continue_processing") == "1",
        "shadow": form.get("shadow") == "1",
    }


def stored_check_args(row, flags_cache=None):
    """(email_data, keyword arguments) for rules.check_rule from a stored
    emails row: the same inputs the pipeline used, enrich fields included."""
    raw = row["raw_headers"] or ""
    try:
        attachments = json.loads(row["attachments"] or "[]")
        symbols = json.loads(row["rspamd_symbols"] or "[]")
        extra = json.loads(row["enrich"] or "{}")
    except ValueError:
        attachments, symbols, extra = [], [], {}
    if isinstance(symbols, dict):
        symbols = list(symbols)
    symbols = [s.get("name") if isinstance(s, dict) else s for s in symbols]
    key = (row["account_id"], (row["sender"] or "").lower())
    if flags_cache is None or key not in flags_cache:
        flags = build_list_flags(row["account_id"], row["sender"])
        if flags_cache is not None:
            flags_cache[key] = flags
    else:
        flags = flags_cache[key]
    email_data = {
        "sender": row["sender"] or "",
        "sender_display_name": sender_display_name(raw),
        "subject": row["subject"] or "",
        "recipients": [r for r in (row["recipients"] or "").split(",") if r],
        "raw_headers": raw,
        "headers": parse_headers(raw),
        "attachments": attachments if isinstance(attachments, list) else [],
    }
    return email_data, {
        "spam_score": row["spam_score"],
        "rspamd_action": row["rspamd_action"],
        "rspamd_symbols": symbols,
        "list_flags": flags,
        "email_id": row["id"],
        "extra_fields": extra if isinstance(extra, dict) else {},
    }


def _spam_folder(account_id, folders):
    row = get_account(account_id)
    return presets.account_context(row, folders, remember=False)["spam_folder"] if row else "Junk"


def _from_template(key, account_id, folders):
    template = next((t for t in TEMPLATES if t["key"] == key), None)
    if template is None:
        return None
    rule = json.loads(json.dumps(template["rule"]))
    spam_folder = _spam_folder(account_id, folders)
    for action in rule["actions"]:
        if action.get("destination") == "{spam_folder}":
            action["destination"] = spam_folder
    rule.update(continue_processing=0, shadow=0)
    return rule


def _rule_form(account_id, rule, row, form_action):
    folders = get_account_folders(account_id)
    error = None

    if request.method == "POST":
        _check_csrf()
        check_form_account(account_id, rules_list)
        rule = _parse_rule_form(request.form)
        if row is not None:
            rule["id"] = row["id"]
        validated = validate_rule(rule)
        missing = []
        if validated is None:
            error = "Rule is invalid. Check that all fields are filled in correctly and try again."
        else:
            missing = [a["destination"] for a in validated["actions"]
                       if a["type"] == "move" and a["destination"] not in folders]
            if missing and folders and not config.enabled("create_missing_folders"):
                error = "Folder %s does not exist on the server." % ", ".join(missing)

        if error is None:
            fields = {
                "name": validated["name"],
                "match": validated["match"],
                "conditions_json": json.dumps(validated["conditions"]),
                "actions_json": json.dumps(validated["actions"]),
                "continue_processing": 1 if validated.get("continue_processing") else 0,
                "shadow": 1 if rule["shadow"] else 0,
            }
            try:
                if row is None:
                    insert_rule(account_id=account_id, **fields)
                else:
                    update_rule(rule_id=row["id"], enabled=row["enabled"], **fields)
                load_rules(account_id)
                if folders:
                    refresh_destinations(account_id, folders)
            except Exception as e:
                logger.error("Failed to save rule '%s': %s", validated["name"], e)
                error = "Failed to save rule. Check the logs."

        if error is None:
            logger.info("User %s rule '%s'", "updated" if row is not None else "created", validated["name"])
            if missing and not folders:
                flash("Could not reach the IMAP server to check folder %s. The rule was saved anyway." % ", ".join(missing), "warning")
            return redirect(url_for("rules_list"))

    return render_template(
        "rule_form.html",
        rule=rule,
        form_action=form_action,
        error=error,
        folders=folders,
        field_groups=field_groups(),
        field_kinds=field_kinds(),
        field_hints=FIELD_HINTS,
        operator_labels=OPERATOR_LABELS,
        action_labels=_ACTION_LABELS,
        account_name=_account_name(account_id),
        templates=TEMPLATES if row is None else [],
        test_sizes=TEST_SIZES,
        preset_id=row["preset_id"] if row is not None else None,
    )


OPERATOR_LABELS = {
    "equals": "equals",
    "not_equals": "does not equal",
    "contains": "contains",
    "not_contains": "does not contain",
    "contains_any": "contains any of",
    "not_contains_any": "contains none of",
    "is_empty": "is empty",
    "greater_than": "greater than",
    "less_than": "less than",
    "greater_than_or_equal": "greater than or equal",
    "less_than_or_equal": "less than or equal",
}


@app.route("/rules/new", methods=["GET", "POST"])
@_require_auth
def rule_new():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    rule = None
    if request.method == "GET" and request.args.get("template"):
        rule = _from_template(request.args["template"], account_id, get_account_folders(account_id))
    if rule is None:
        rule = {"name": "", "match": "all", "conditions": [], "actions": [], "continue_processing": 0, "shadow": 0}
    return _rule_form(account_id, rule, None, url_for("rule_new"))


@app.route("/rules/<rule_id>/edit", methods=["GET", "POST"])
@_require_auth
def rule_edit(rule_id):
    account_id, row = _account_rule(rule_id)
    rule = {
        "id": row["id"],
        "name": row["name"],
        "match": row["match"],
        "conditions": json.loads(row["conditions"] or "[]"),
        "actions": json.loads(row["actions"] or "[]"),
        "continue_processing": row["continue_processing"],
        "shadow": row["shadow"],
    }
    return _rule_form(account_id, rule, row, url_for("rule_edit", rule_id=rule_id))


@app.route("/rules/test", methods=["POST"])
@_require_auth
@_require_csrf
def rule_test():
    """Dry run of the rule in the form against the last N stored mails,
    with the real evaluator. Nothing is changed."""
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return jsonify({"error": "Select an account first."}), 400
    if request.form.get("account_id", account_id) != account_id:
        return jsonify({"error": "That form was for a different account than the one selected now."}), 409
    rule = _parse_rule_form(request.form)
    rule["name"] = rule["name"] or "test"
    if not rule["actions"]:
        rule["actions"] = [{"type": "keep"}]  # actions don't matter for a test
    validated = validate_rule(rule)
    if validated is None:
        return jsonify({"error": "The rule is not complete yet: check its conditions."}), 400
    try:
        size = int(request.form.get("n", "200"))
    except ValueError:
        size = 200
    size = min(max(size, 1), max(TEST_SIZES))
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM emails WHERE account_id = ? ORDER BY processed_at DESC, id DESC LIMIT ?",
            (account_id, size),
        ).fetchall()
    cache = {}
    matches = []
    for row in rows:
        email_data, kwargs = stored_check_args(row, cache)
        if check_rule(validated, email_data, **kwargs):
            matches.append({
                "id": row["id"], "sender": row["sender"] or "", "subject": row["subject"] or "",
                "score": row["spam_score"], "at": row["processed_at"],
            })
    return jsonify({"checked": len(rows), "matched": len(matches), "matches": matches[:100]})


def _shadowed(account_id, row):
    if config.SHADOW_MODE_GLOBAL or row["shadow"]:
        return True
    account = get_account(account_id)
    return bool(account and account["shadow"])


@app.route("/rules/<rule_id>/run", methods=["POST"])
@_require_auth
@_require_csrf
def rule_run(rule_id):
    account_id, row = _account_rule(rule_id)

    rule_dict = {
        "name": row["name"],
        "match": row["match"],
        "conditions": json.loads(row["conditions"] or "[]"),
        "actions": json.loads(row["actions"] or "[]"),
    }
    rule = validate_rule(rule_dict)
    if rule is None:
        flash("Rule '%s' is invalid and was not run." % row["name"], "danger")
        return redirect(url_for("rules_list"))

    # Shadow mode holds the run back exactly like a dry run.
    shadow = _shadowed(account_id, row)
    dry = config.DRYRUN or shadow
    prefix = "[DRY RUN] " if config.DRYRUN else ("[SHADOW] " if shadow else "")
    logger.info("Rule '%s' run manually (DRYRUN=%s, shadow=%s)", rule["name"], config.DRYRUN, shadow)

    matched = 0
    actioned = 0
    would_have_actioned = 0
    stale = 0

    run_account = get_account_dict(account_id)
    run_folder = run_account["folder"]
    rule_matched_json = json.dumps({"name": rule["name"], "id": rule_id, "matched": [rule["name"]]})

    try:
        with db_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM emails WHERE folder = ? AND account_id = ?",
                (run_folder, account_id)
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Rule run: database error for rule '%s': %s", rule["name"], e)
        return redirect(url_for("rules_list"))

    if not rows:
        logger.debug("Rule run: no emails in database for folder %s", run_folder)
        flash("Rule '%s' ran: no emails in database." % rule["name"], "success")
        return redirect(url_for("rules_list"))

    logger.debug("Rule run: evaluating %s email(s) against rule '%s'", len(rows), rule["name"])

    rule_actions = rule["actions"]
    resolved_actions = [a for a in rule_actions if a["type"] not in TERMINAL_ACTIONS] + \
                       [a for a in rule_actions if a["type"] in TERMINAL_ACTIONS]

    needs_rfc822 = any(a["type"] in {"learn_spam", "learn_ham"} for a in resolved_actions)
    # Read-write only when an IMAP action has to change something.
    needs_write = not dry and any(a["type"] not in {"learn_spam", "learn_ham", "keep"} for a in resolved_actions)
    flags_cache = {}

    try:
        client = imap.connect(account=run_account)
        try:
            uidvalidity = newsletters._uidvalidity(imap.select_folder(client, run_folder, readonly=not needs_write))
            current_uids = set(client.search(["ALL"]))
            logger.debug("Rule run: %s UID(s) currently in %s", len(current_uids), run_folder)
            processed_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            for email_row in rows:
                uid = int(email_row["uid"])
                email_id = email_row["id"]
                if uidvalidity is not None and email_row["uidvalidity"] not in (None, uidvalidity):
                    logger.debug("Rule run: UID %s is from an older UIDVALIDITY, skipping", uid)
                    stale += 1
                    continue

                if uid not in current_uids:
                    logger.debug("Rule run: UID %s not in current folder, skipping", uid)
                    continue

                email_data, check_args = stored_check_args(email_row, flags_cache)
                if not check_rule(rule, email_data, **check_args):
                    logger.debug("Rule run: UID %s did not match rule '%s'", uid, rule["name"])
                    continue

                matched += 1
                logger.debug(
                    "Rule run: UID %s (email_id=%s) matched rule '%s'",
                    uid, email_id, rule["name"],
                    extra={"email_id": email_id}
                )

                raw_message = b""
                if needs_rfc822 and not dry:
                    logger.debug(
                        "Rule run: fetching the message body of UID %s for learning",
                        uid, extra={"email_id": email_id}
                    )
                    try:
                        # PEEK so learning does not mark the message as read.
                        fetch_result = client.fetch([uid], ["BODY.PEEK[]"])
                        raw_message = fetch_result.get(uid, {}).get(b"BODY[]", b"")
                        if not raw_message:
                            logger.warning(
                                "Rule run: message body empty for UID %s",
                                uid, extra={"email_id": email_id}
                            )
                    except Exception as e:
                        logger.error(
                            "Rule run: failed to fetch the message body of UID %s: %s",
                            uid, e, extra={"email_id": email_id}
                        )

                executed = []
                rspamd_learned = None
                for action in resolved_actions:
                    action_type = action["type"]
                    logger.debug(
                        "Rule run: executing action %s for UID %s",
                        action_type, uid, extra={"email_id": email_id}
                    )

                    if action_type in {"learn_spam", "learn_ham"}:
                        if not dry:
                            if raw_message:
                                try:
                                    if action_type == "learn_spam":
                                        ok = spam.learn_spam(raw_message, email_id=email_id)
                                    else:
                                        ok = spam.learn_ham(raw_message, email_id=email_id)
                                    if ok:
                                        rspamd_learned = "spam" if action_type == "learn_spam" else "ham"
                                        actioned += 1
                                        executed.append(action)
                                    else:
                                        logger.warning(
                                            "Rule run: %s returned failure for UID %s",
                                            action_type, uid, extra={"email_id": email_id}
                                        )
                                except Exception as e:
                                    logger.error(
                                        "Rule run: %s failed for UID %s: %s",
                                        action_type, uid, e, extra={"email_id": email_id}
                                    )
                            else:
                                logger.warning(
                                    "Rule run: skipping %s for UID %s: no message body",
                                    action_type, uid, extra={"email_id": email_id}
                                )
                        else:
                            executed.append(action)
                        continue

                    if shadow and not config.DRYRUN:
                        # imap.execute_action only holds back under DRYRUN.
                        executed.append(action)
                    else:
                        try:
                            imap.execute_action(client, action, uid, email_id=email_id)
                            executed.append(action)
                            if not dry and action_type != "keep":
                                actioned += 1
                        except Exception as e:
                            logger.error(
                                "Rule run: failed action %s on UID %s: %s",
                                action_type, uid, e, extra={"email_id": email_id}
                            )
                    if action_type in TERMINAL_ACTIONS:
                        break

                if dry:
                    would_have_actioned += len(executed)

                notes_parts = ["%sRule '%s' applied manually." % (prefix, rule["name"])]
                for a in executed:
                    notes_parts.append(action_sentence(a, dry))

                history = json.loads(email_row["history"] or "[]")
                new_entries = []
                moved = None
                if not dry:
                    new_entries = [
                        dict({"at": processed_at, "by": "boxwatchr", "action": a["type"]},
                             **{"destination": a["destination"]} if "destination" in a else {})
                        for a in executed
                        if a["type"] not in {"learn_spam", "learn_ham", "keep"}
                    ]
                    moved = next((a for a in executed if a["type"] == "move"), None)
                    for a in executed:
                        audit.record(account_id, email_id, "user", a["type"],
                                     "rule '%s' run manually" % rule["name"],
                                     dict({"rule_id": rule_id}, **{k: v for k, v in a.items() if k != "type"}))
                elif shadow and executed:
                    audit.record(account_id, email_id, "user", "shadow", "rule '%s' run manually" % rule["name"],
                                 {"rule_id": rule_id, "actions": executed})
                enqueue_email_update(
                    email_id,
                    rule_matched_json,
                    executed,
                    processed=0 if config.DRYRUN else 1,
                    processed_at=processed_at,
                    processed_notes=" ".join(notes_parts),
                    history=history + new_entries,
                    rspamd_learned=rspamd_learned,
                    shadow=True if shadow and not config.DRYRUN else None,
                    quarantined_at=processed_at if moved else None,
                    quarantine_folder=moved["destination"] if moved else None,
                    origin_folder=run_folder if moved else None,
                    is_spam=int(moved["destination"] in (reports.spam_folder_of(account_id),
                                                         reports.trash_folder_of(account_id))) if moved else None,
                )
                logger.debug(
                    "Rule run: enqueued update for email_id=%s (actions=%s)",
                    email_id, [a["type"] for a in executed],
                    extra={"email_id": email_id}
                )

        finally:
            client.logout()
    except Exception as e:
        logger.error("Rule run: IMAP error for rule '%s': %s", rule["name"], e)
        flash("Rule '%s' stopped early: IMAP error (%s). %s email(s) matched before that." % (rule["name"], e, matched), "danger")
        return redirect(url_for("rules_list"))

    skipped = " %s stored email(s) skipped: the folder's UIDVALIDITY changed." % stale if stale else ""
    if dry:
        logger.info("Rule '%s' run manually (%s): %s matched, %s action(s) would have been taken",
                    rule["name"], "DRYRUN" if config.DRYRUN else "shadow", matched, would_have_actioned)
        flash("%sRule '%s' ran: %s email(s) matched, %s action(s) would have been taken.%s" % (
            prefix, rule["name"], matched, would_have_actioned, skipped), "success")
    else:
        logger.info("Rule '%s' run manually: %s matched, %s action(s) taken", rule["name"], matched, actioned)
        flash("Rule '%s' ran: %s email(s) matched, %s action(s) taken.%s" % (
            rule["name"], matched, actioned, skipped), "success")
    return redirect(url_for("rules_list"))
