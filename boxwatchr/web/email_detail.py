import json
import sqlite3
from flask import abort, render_template, request
from boxwatchr import audit, rules as rules_engine
from boxwatchr.database import db_connection, get_rules
from boxwatchr.rules import check_rule, validate_rule
from boxwatchr.web.app import app, _require_auth, _score_class, _matched_rule_names, get_selected_account_id, logger
from boxwatchr.web.emails import BULK_ACTIONS
from boxwatchr.web.quarantine import preview_response
from boxwatchr.web.rule_form import OPERATOR_LABELS, stored_check_args

# Values a detection field has when its check found nothing or was off.
_NEUTRAL = (None, "", "unknown", -1, False)


def _loads(value, default):
    try:
        data = json.loads(value) if value else default
    except ValueError:
        return default
    return data if isinstance(data, type(default)) else default


def symbol_rows(raw):
    """[(name, score or None)] from any stored symbol shape, highest |score| first."""
    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    if isinstance(data, dict):
        rows = [(k, v.get("score") if isinstance(v, dict) else v) for k, v in data.items()]
    elif isinstance(data, list):
        rows = [(s.get("name"), s.get("score")) if isinstance(s, dict) else (s, None) for s in data]
    else:
        return []
    rows = [(str(n), float(s) if isinstance(s, (int, float)) else None) for n, s in rows if n]
    if any(s is not None for _n, s in rows):
        rows.sort(key=lambda r: -abs(r[1] or 0))
    return rows


def rule_trace(row):
    """Every rule of the account checked against the stored message now,
    with the result of each condition. Shows why a rule did or did not match."""
    trace = []
    email_data, kwargs = stored_check_args(row)
    for rule_row in get_rules(row["account_id"]) if row["account_id"] else []:
        rule = validate_rule({
            "name": rule_row["name"], "match": rule_row["match"],
            "conditions": _loads(rule_row["conditions"], []), "actions": _loads(rule_row["actions"], []),
        })
        entry = {"id": rule_row["id"], "name": rule_row["name"], "enabled": bool(rule_row["enabled"]),
                 "shadow": bool(rule_row["shadow"]), "valid": rule is not None, "conditions": [], "matched": False}
        if rule is not None:
            for condition in rule["conditions"]:
                single = {"name": rule["name"], "match": "all", "conditions": [condition]}
                entry["conditions"].append(dict(condition, ok=check_rule(single, email_data, **kwargs)))
            results = [c["ok"] for c in entry["conditions"]]
            entry["matched"] = any(results) if rule["match"] == "any" else all(results)
            entry["match"] = rule["match"]
        trace.append(entry)
    return trace


def enrich_rows(raw):
    data = _loads(raw, {})
    labels = rules_engine.detect_fields()
    rows = []
    for name, value in data.items():
        label = labels.get(name, (None, name))[1]
        if isinstance(value, bool):
            shown = "yes" if value else "no"
        elif value == -1:
            shown = "unknown"
        else:
            shown = "-" if value in ("", None) else str(value)
        rows.append({"name": name, "label": label, "value": shown, "notable": value not in _NEUTRAL})
    rows.sort(key=lambda r: not r["notable"])
    return rows


def timeline(row):
    """History entries of the row and audit entries, oldest first."""
    items = []
    for entry in _loads(row["history"], []):
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        text = {"move": "Moved to %s" % (entry.get("destination") or "?"), "mark_read": "Marked as read",
                "mark_unread": "Marked as unread", "flag": "Flagged", "unflag": "Removed flag"}.get(action, action)
        items.append({"at": entry.get("at"), "who": "User" if entry.get("by") == "user" else "boxwatchr",
                      "text": text, "tone": "t-muted" if entry.get("by") == "user" else ""})
    for entry in audit.entries(email_id=row["id"]):
        details = entry["details"] if isinstance(entry["details"], dict) else {}
        text = entry["action"].replace("_", " ")
        if details.get("destination"):
            text += " to %s" % details["destination"]
        tone = {"release": "t-ok", "undo": "t-ok", "shadow": "t-muted", "delete": "t-err"}.get(entry["action"], "")
        items.append({"at": entry["at"], "who": entry["actor"], "text": text, "reason": entry["reason"], "tone": tone})
    items.sort(key=lambda i: i["at"] or "")
    return items


def _neighbours(conn, row, account_id):
    """(newer id, older id) in the email list's order."""
    scope = "(? IS NULL OR account_id = ?)"
    newer = conn.execute(
        "SELECT id FROM emails WHERE " + scope + " AND (processed_at, id) > (?, ?)"  # noqa: S608 - fixed SQL fragments, values bound
        " ORDER BY processed_at, id LIMIT 1", (account_id, account_id, row["processed_at"], row["id"])).fetchone()
    older = conn.execute(
        "SELECT id FROM emails WHERE " + scope + " AND (processed_at, id) < (?, ?)"  # noqa: S608 - fixed SQL fragments, values bound
        " ORDER BY processed_at DESC, id DESC LIMIT 1", (account_id, account_id, row["processed_at"], row["id"])).fetchone()
    return (newer[0] if newer else None), (older[0] if older else None)


@app.route("/emails/<email_id>")
@_require_auth
def email_detail(email_id):
    selected = get_selected_account_id() or None
    try:
        with db_connection() as conn:
            row = conn.execute(
                """SELECT e.*, a.name AS account_name
                   FROM emails e
                   LEFT JOIN accounts a ON a.id = e.account_id
                   WHERE e.id = ?""", (email_id,)
            ).fetchone()
            if row is None:
                abort(404)
            log_rows = conn.execute(
                """SELECT level, logger_name, message, logged_at
                   FROM logs
                   WHERE email_id = ?
                   ORDER BY logged_at ASC""",
                (email_id,)
            ).fetchall()
            newer, older = _neighbours(conn, row, selected)
    except sqlite3.Error as e:
        logger.error("Failed to query email detail for %s: %s", email_id, e)
        raise

    try:
        explain = audit.explain(row)
    except Exception as e:
        logger.warning("Could not explain email %s: %s", email_id, e)
        explain = ""
    try:
        trace = rule_trace(row)
    except Exception as e:
        logger.warning("Could not trace the rules for email %s: %s", email_id, e)
        trace = []
    try:
        history = timeline(row)
    except Exception as e:
        logger.warning("Could not build the history of email %s: %s", email_id, e)
        history = []
    try:
        enrich = enrich_rows(row["enrich"])
    except Exception as e:
        logger.warning("Could not list the detection results of email %s: %s", email_id, e)
        enrich = []

    symbols = symbol_rows(row["rspamd_symbols"])
    email = dict(row)
    email.update(
        score_class=_score_class(row["spam_score"]),
        rule_names=_matched_rule_names(row["rule_matched"]),
        symbols=symbols,
        attachments=_loads(row["attachments"], []),
        url_hosts=_loads(row["url_hosts"], []),
        attachment_hashes=_loads(row["attachment_hashes"], []),
    )
    embed = request.args.get("embed") == "1"
    return render_template(
        "email_detail.html",
        email=email,
        explain=explain,
        trace=trace,
        timeline=history,
        enrich=enrich,
        logs=[dict(r) for r in log_rows],
        newer=newer,
        older=older,
        embed=embed,
        suffix="?embed=1" if embed else "",
        bulk_actions=BULK_ACTIONS,
        operator_labels=OPERATOR_LABELS,
        symbol_top=max((abs(s or 0) for _n, s in symbols), default=0) or 1,
    )


@app.route("/emails/<email_id>/preview")
@_require_auth
def email_preview(email_id):
    with db_connection() as conn:
        row = conn.execute("SELECT * FROM emails WHERE id = ?", (email_id,)).fetchone()
    if row is None:
        abort(404)
    return preview_response(row)
