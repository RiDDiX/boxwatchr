import sqlite3
from urllib.parse import urlparse
from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from boxwatchr.database import db_connection
from boxwatchr.web.api_stats import SPAM_SQL
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _score_class, _matched_rule_names, get_selected_account_id,
    check_form_account, logger,
)

PAGE_SIZE = 50
BULK_MAX = 500

# Filter chips: key -> (label, SQL condition).
FILTERS = {
    "all": ("All", "1"),
    "spam": ("Spam", SPAM_SQL),
    "ham": ("Kept", "(processed = 1 AND NOT " + SPAM_SQL + ")"),
    "pending": ("Pending", "processed = 0"),
    "quarantined": ("In quarantine", "(quarantined_at IS NOT NULL AND released_at IS NULL)"),
    "shadow": ("Shadow", "shadow = 1"),
    "reported": ("Reported", "reported_at IS NOT NULL"),
    "released": ("Released", "released_at IS NOT NULL"),
    "rules": ("Matched a rule", "rule_matched IS NOT NULL"),
    "newsletters": ("Newsletters", "is_newsletter = 1"),
}

# Bulk action -> (label, confirmation or None). The jobs worker runs them.
BULK_ACTIONS = {
    "junk": ("Move to spam", None),
    "release": ("Release", None),
    "learn_spam": ("Learn as spam", None),
    "learn_ham": ("Learn as ham", None),
    "block": ("Block sender", "Block the senders of the selected messages?"),
    "allow": ("Allow sender", "Allow the senders of the selected messages?"),
    "rerun": ("Run rules again", None),
}


def like_pattern(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _search_sql(q):
    if not q:
        return "1", ()
    pattern = like_pattern(q)
    return ("(sender LIKE ? ESCAPE '\\' OR subject LIKE ? ESCAPE '\\' OR message_id = ? OR id = ?)",
            (pattern, pattern, q, q))


def _cursor(value):
    """(processed_at, id) from a "time|id" cursor, or None."""
    if not value or "|" not in value:
        return None
    at, _, email_id = value.partition("|")
    return (at, email_id) if at and email_id else None


def _cursor_of(row):
    return "%s|%s" % (row["processed_at"], row["id"])


def list_emails(account_id, filter_key="all", q="", before=None, after=None, size=PAGE_SIZE):
    """One page in (processed_at, id) order, newest first. Returns
    (rows, newer_cursor, older_cursor); a cursor is None at that end."""
    where = ["(? IS NULL OR account_id = ?)", FILTERS[filter_key][1]]
    params = [account_id, account_id]
    search_where, search_params = _search_sql(q)
    where.append(search_where)
    params += search_params
    order = "DESC"
    if before:
        where.append("(processed_at, id) < (?, ?)")
        params += before
    elif after:
        where.append("(processed_at, id) > (?, ?)")
        params += after
        order = "ASC"
    sql = (
        "SELECT e.*, a.name AS account_name FROM ("
        " SELECT id, uid, account_id, sender, subject, date_received, spam_score, processed, processed_at,"
        " processed_notes, rule_matched, rspamd_action, shadow, quarantined_at, released_at, reported_at,"
        " is_newsletter FROM emails WHERE " + " AND ".join(where) +
        " ORDER BY processed_at %s, id %s LIMIT ?) e" % (order, order) +
        " LEFT JOIN accounts a ON a.id = e.account_id ORDER BY e.processed_at %s, e.id %s" % (order, order)
    )
    with db_connection() as conn:
        rows = conn.execute(sql, params + [size + 1]).fetchall()
    more = len(rows) > size
    rows = rows[:size]
    if after:
        rows.reverse()
    if not rows:
        return [], None, None
    newer = _cursor_of(rows[0]) if (before or (after and more)) else None
    older = _cursor_of(rows[-1]) if (more or after) else None
    return rows, newer, older


def _counts(account_id, q):
    search_where, search_params = _search_sql(q)
    sums = ", ".join("SUM(%s)" % cond for key, (_label, cond) in FILTERS.items() if key != "all")
    with db_connection() as conn:
        row = conn.execute(
            "SELECT COUNT(*), " + sums + " FROM emails WHERE (? IS NULL OR account_id = ?) AND " + search_where,  # noqa: S608 - fixed SQL fragments, values bound
            (account_id, account_id) + search_params,
        ).fetchone()
    return dict(zip(FILTERS, (v or 0 for v in row), strict=True))


def email_view(row):
    return {
        "id": row["id"],
        "uid": row["uid"],
        "sender": row["sender"],
        "subject": row["subject"],
        "date_received": row["date_received"],
        "processed_at": row["processed_at"],
        "spam_score": row["spam_score"],
        "score_class": _score_class(row["spam_score"]),
        "score_tone": "score-high" if (row["spam_score"] or 0) >= 10 else
                      "score-med" if (row["spam_score"] or 0) >= 5 else "score-low",
        "processed_notes": row["processed_notes"],
        "processed": row["processed"],
        "rule_names": _matched_rule_names(row["rule_matched"]),
        "account_name": row["account_name"],
        "shadow": row["shadow"],
        "quarantined": row["quarantined_at"] and not row["released_at"],
        "released": bool(row["released_at"]),
        "reported": bool(row["reported_at"]),
        "newsletter": row["is_newsletter"],
    }


@app.route("/emails")
@_require_auth
def emails():
    account_id = get_selected_account_id() or None
    filter_key = request.args.get("filter", "all")
    if filter_key not in FILTERS:
        filter_key = "all"
    q = request.args.get("q", "").strip()[:200]
    before = _cursor(request.args.get("before"))
    after = None if before else _cursor(request.args.get("after"))
    try:
        rows, newer, older = list_emails(account_id, filter_key, q, before, after)
        if not rows and (before or after):
            rows, newer, older = list_emails(account_id, filter_key, q)
        counts = _counts(account_id, q)
    except sqlite3.Error as e:
        logger.error("Failed to query emails: %s", e)
        raise
    return render_template(
        "emails.html",
        emails=[email_view(r) for r in rows],
        filters=[(key, label, counts[key]) for key, (label, _cond) in FILTERS.items()],
        filter_key=filter_key,
        q=q,
        total=counts[filter_key],
        newer=newer,
        older=older,
        bulk_actions=BULK_ACTIONS,
        show_account_column=not account_id,
    )


def _safe_next(value):
    """A local path to return to after a POST; the email list otherwise."""
    parsed = urlparse(value or "")
    # "//host" and "/\\host" both leave the site in a browser.
    if value and not parsed.scheme and not parsed.netloc and value[:1] == "/" and value[1:2] not in ("/", "\\"):
        return value
    return url_for("emails")


@app.route("/emails/bulk", methods=["POST"])
@_require_auth
@_require_csrf
def emails_bulk():
    wants_json = request.accept_mimetypes.best == "application/json"
    selected = get_selected_account_id()
    if selected:
        check_form_account(selected, emails)
    action = request.form.get("action", "")
    ids = list(dict.fromkeys(i for i in request.form.getlist("ids") if i))[:BULK_MAX]
    if action not in BULK_ACTIONS or not ids:
        if wants_json:
            return jsonify({"error": "Pick at least one message and an action."}), 400
        flash("Pick at least one message and an action.", "warning")
        return redirect(_safe_next(request.form.get("next")))

    # Only messages of the selected account (or of any account under
    # "All Accounts"); one job per account.
    by_account = {}
    with db_connection() as conn:
        for chunk_start in range(0, len(ids), 200):
            chunk = ids[chunk_start:chunk_start + 200]
            rows = conn.execute(
                "SELECT id, account_id FROM emails WHERE id IN (%s)" % ",".join("?" * len(chunk)), chunk  # noqa: S608 - fixed SQL fragments, values bound
            ).fetchall()
            for row in rows:
                if not selected or row["account_id"] == selected:
                    by_account.setdefault(row["account_id"], []).append(row["id"])
    if not by_account:
        abort(404)

    from boxwatchr import rescan
    jobs = [rescan.enqueue_bulk(account_id, action, email_ids, actor="user")
            for account_id, email_ids in by_account.items()]
    count = sum(len(v) for v in by_account.values())
    logger.info("User queued bulk %s for %s message(s) in %s job(s)", action, count, len(jobs))
    message = "%s queued for %s message(s)." % (BULK_ACTIONS[action][0], count)
    if wants_json:
        return jsonify({"jobs": jobs, "count": count, "message": message})
    flash(message + " The results show up on the Rescan page and in each message's history.", "success")
    return redirect(_safe_next(request.form.get("next")))


@app.route("/emails/bulk/<job_id>")
@_require_auth
def emails_bulk_status(job_id):
    from boxwatchr import rescan
    job = rescan.get(job_id)
    selected = get_selected_account_id()
    if job is None or job["kind"] != "bulk" or (selected and job["account_id"] != selected):
        abort(404)
    return jsonify({key: job[key] for key in ("id", "kind", "account_id", "status", "progress", "total", "result", "error")})
