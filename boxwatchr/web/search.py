"""Global search behind the top bar: mail, rules, senders and pages."""

from urllib.parse import quote
from flask import jsonify, request
from boxwatchr.database import db_connection
from boxwatchr.web.api_stats import requested_account
from boxwatchr.web.app import NAV, app, require_api
from boxwatchr.web.emails import like_pattern

LIMITS = {"emails": 8, "rules": 5, "senders": 5, "pages": 5}


def search(q, account_id=None):
    """Grouped results for q (at least two characters), scoped to account_id (None: all)."""
    q = (q or "").strip()[:200]
    if len(q) < 2:
        return []
    pattern = like_pattern(q)
    scope = (account_id, account_id)
    with db_connection() as conn:
        emails = conn.execute(
            "SELECT id, sender, subject, spam_score, processed_at FROM emails"
            " WHERE (? IS NULL OR account_id = ?)"
            " AND (sender LIKE ? ESCAPE '\\' OR subject LIKE ? ESCAPE '\\' OR message_id = ?)"
            " ORDER BY processed_at DESC LIMIT ?",
            scope + (pattern, pattern, q, LIMITS["emails"]),
        ).fetchall()
        rules = conn.execute(
            "SELECT r.id, r.name, a.name AS account_name FROM rules r JOIN accounts a ON a.id = r.account_id"
            " WHERE (? IS NULL OR r.account_id = ?) AND r.name LIKE ? ESCAPE '\\' ORDER BY r.name LIMIT ?",
            scope + (pattern, LIMITS["rules"]),
        ).fetchall()
        senders = conn.execute(
            "SELECT address, SUM(count) AS count, SUM(spam_count) AS spam_count FROM senders"
            " WHERE (? IS NULL OR account_id = ?) AND address LIKE ? ESCAPE '\\'"
            " GROUP BY address ORDER BY count DESC LIMIT ?",
            scope + (pattern, LIMITS["senders"]),
        ).fetchall()
    needle = q.lower()
    pages = [item for _group, items in NAV for item in items]
    pages.append({"label": "Presets", "href": "/presets"})
    pages = [item for item in pages if needle in item["label"].lower()][:LIMITS["pages"]]
    groups = [
        {"label": "Mail", "items": [
            {"title": r["sender"] or "Unknown sender",
             "detail": "%s%s" % (r["subject"] or "(no subject)",
                                 "  ·  score %.1f" % r["spam_score"] if r["spam_score"] is not None else ""),
             "url": "/emails/%s" % r["id"]} for r in emails]},
        {"label": "Rules", "items": [
            {"title": r["name"], "detail": r["account_name"], "url": "/rules/%s/open" % r["id"]} for r in rules]},
        {"label": "Senders", "items": [
            {"title": r["address"], "detail": "%s message(s), %s spam" % (r["count"], r["spam_count"]),
             "url": "/emails?q=%s" % quote(r["address"])} for r in senders]},
        {"label": "Pages", "items": [{"title": p["label"], "detail": "", "url": p["href"]} for p in pages]},
    ]
    return [g for g in groups if g["items"]]


@app.route("/api/search")
@require_api("read")
def api_search():
    q = request.args.get("q", "")
    return jsonify({"query": q, "groups": search(q, requested_account())})
