"""Who did what to which message, and why.

record() is called for every move, flag, learn, release, report,
quarantine and job; explain() turns an emails row and its audit entries
into one readable paragraph for the detail view.
"""

import json
import sqlite3

from boxwatchr import database
from boxwatchr.logger import get_logger
from boxwatchr.notes import action_sentence

logger = get_logger("boxwatchr.audit")

ACTORS = ("rule", "user", "api", "job", "system")
SYMBOLS_SHOWN = 5

_warned = set()


def record(account_id, email_id, actor, action, reason="", details=None):
    """Add one audit entry. Never raises: a failed write is logged."""
    if actor not in ACTORS:
        raise ValueError("unknown actor %r" % actor)
    try:
        return database.insert_audit(account_id, email_id, actor, action, reason, details)
    except sqlite3.Error as e:
        logger.warning("Could not write the audit entry (%s %s for %s): %s", actor, action, email_id, e)
        return None


def entries(email_id=None, account_id=None, since=None, limit=200):
    """Audit entries as dicts with their details parsed, oldest first."""
    result = []
    for row in database.get_audit(email_id=email_id, account_id=account_id, since=since, limit=limit):
        entry = dict(row)
        entry["details"] = _loads(entry["details"], {})
        result.append(entry)
    return result


def notify(event, account_id=None, payload=None):
    """Hand an event to boxwatchr.notify when it is there. Never raises."""
    try:
        from boxwatchr import notify as notifier
        notifier.emit(event, account_id, payload or {})
    except Exception as e:
        if "notify" not in _warned:
            _warned.add("notify")
            logger.warning("Notifications are not available (%s), %s not sent", e, event)


def _loads(value, default):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return default
    return default if parsed is None else parsed


def _lower_first(text):
    return text[:1].lower() + text[1:]


def _rule_part(matched, entry):
    if not matched:
        return ""
    fields = (entry or {}).get("details", {}).get("conditions")
    if not fields and matched.get("id"):
        rule = database.get_rule(matched["id"])
        conditions = _loads(rule["conditions"], []) if rule is not None else []
        fields = [c.get("field") for c in conditions if isinstance(c, dict)]
    text = " by rule '%s'" % matched.get("name", "?")
    if fields:
        text += " (matched %s)" % ", ".join(dict.fromkeys(f for f in fields if f))
    return text


def _score_part(row):
    if row.get("spam_score") is None:
        return " without an rspamd score"
    symbols = _loads(row.get("rspamd_symbols"), [])
    detail = [row.get("rspamd_action") or "no action"]
    if symbols:
        shown = ", ".join(str(s) for s in symbols[:SYMBOLS_SHOWN])
        more = len(symbols) - SYMBOLS_SHOWN
        detail.append("symbols %s%s" % (shown, " and %d more" % more if more > 0 else ""))
    return " after rspamd scored %.1f (%s)" % (row["spam_score"], "; ".join(detail))


_LATER = {
    "release": "Released by the %s",
    "undo": "Moved back by the %s (undo)",
    "delete": "Deleted from quarantine by the %s",
    "quarantine": "Quarantined by the %s",
    "report_spam": "Reported as spam by the %s",
    "report_ham": "Reported as not spam by the %s",
    "learn_spam": "Learned as spam by the %s",
    "learn_ham": "Learned as ham by the %s",
}


def explain(email_row):
    """Why this message is where it is, in one paragraph: what happened,
    which rule did it, what rspamd said, whether shadow mode held it back,
    and what users did with it afterwards."""
    row = dict(email_row)
    actions = _loads(row.get("actions"), [])
    matched = _loads(row.get("rule_matched"), None)
    log = entries(email_id=row["id"]) if row.get("id") else []
    rule_entries = [e for e in log if e["actor"] == "rule"]
    shadow_entry = next((e for e in reversed(rule_entries) if e["action"] == "shadow"), None)
    moves = [a for a in actions if isinstance(a, dict) and a.get("type") == "move"]

    if moves:
        entry = next((e for e in rule_entries if e["action"] == "move"), None)
        text = "Moved to %s" % moves[-1].get("destination")
    elif shadow_entry and any(a.get("type") == "move" for a in shadow_entry["details"].get("actions", [])):
        entry = shadow_entry
        would = next(a for a in shadow_entry["details"]["actions"] if a.get("type") == "move")
        text = "Would have moved to %s" % would.get("destination")
    elif actions:
        entry = next((e for e in rule_entries if e["action"] != "shadow"), None)
        text = " and ".join(_lower_first(action_sentence(a, False)).rstrip(".") for a in actions)
        text = text[:1].upper() + text[1:]
    else:
        entry = None
        text = "Left in %s" % (row.get("folder") or "its folder")
    text += _rule_part(matched if (moves or actions or shadow_entry) else None, entry)
    text += _score_part(row)
    text += "; shadow: %s." % ("yes" if row.get("shadow") else "no")

    later = []
    for e in log:
        template = _LATER.get(e["action"])
        if e["actor"] == "rule" or template is None:
            continue
        sentence = template % e["actor"]
        where = e["details"].get("destination")
        if where:
            sentence += " to %s" % where
        later.append("%s at %s." % (sentence, e["at"]))
    return " ".join([text] + later)
