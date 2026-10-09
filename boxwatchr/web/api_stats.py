"""Numbers for the dashboard and /api/stats.

Everything is counted in SQL over the v9 indexes; Python only shapes the
rows. Results are cached for 30 s per (range, account).
"""

import functools
import time
from datetime import datetime, timedelta, timezone
from flask import abort, jsonify, request
from boxwatchr import config, netcheck, reports, spam, watchers
from boxwatchr.database import db_connection, get_account, get_all_accounts, get_blocklist_sources
from boxwatchr.web.app import app, require_api, get_selected_account_id, logger

# range -> (bucket unit, bucket count)
RANGES = {"24h": ("hour", 24), "7d": ("day", 7), "30d": ("day", 30), "90d": ("day", 90)}
DEFAULT_RANGE = "7d"
CACHE_SECONDS = 30

# What counts as spam on the dashboard: moved to the spam folder or the Trash
# (is_spam, set at the move), learned as spam, or rspamd's own verdict says so.
# Sorting moves (Newsletters, Archive) are not spam.
# IS and COALESCE keep it 0/1: a NULL here would drop the row from NOT SPAM_SQL too.
SPAM_SQL = ("(is_spam IS 1 OR rspamd_learned IS 'spam'"
            " OR COALESCE(rspamd_action, '') IN ('reject', 'add header', 'rewrite subject'))")

SCORE_LABELS = ["<0", "0-2", "2-5", "5-10", "10-15", "15+"]
ACTION_LABELS = {
    "move": "Moved", "keep": "Kept in place", "flag": "Flagged", "unflag": "Unflagged",
    "mark_read": "Marked read", "mark_unread": "Marked unread", "learn_spam": "Learned spam",
    "learn_ham": "Learned ham", "none": "No action", "shadow": "Shadow (not executed)",
}

# Chart colour (the --chart-N token) per action, the same in both themes.
ACTION_COLORS = {"move": 2, "keep": 3, "learn_ham": 3, "none": 7, "shadow": 5, "flag": 4, "unflag": 4,
                 "learn_spam": 2, "mark_read": 6, "mark_unread": 6}

# Bucket key of a timestamp column, first bucket, next bucket. Local time,
# like every timestamp the pages show.
_UNITS = {
    "hour": ("strftime('%Y-%m-%d %H:00', {col}, 'localtime')",
             "strftime('%Y-%m-%d %H:00', 'now', 'localtime', '-{back} hours')",
             "strftime('%Y-%m-%d %H:00', k, '+1 hour')"),
    "day": ("date({col}, 'localtime')",
            "date('now', 'localtime', '-{back} days')",
            "date(k, '+1 day')"),
}
# Columns a series may be built from (they go into the SQL text).
_SERIES_COLUMNS = {"processed_at", "reported_at", "released_at"}


def _ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _series(conn, unit, count, column, select, where, params):
    """[(bucket, *values)] for every bucket of the range, zeros included."""
    assert column in _SERIES_COLUMNS
    key, first, step = _UNITS[unit]
    sql = (
        "WITH RECURSIVE b(k, n) AS (SELECT " + first.format(back=count - 1) + ", 1"  # noqa: S608 - fixed SQL fragments, values bound
        " UNION ALL SELECT " + step + ", n + 1 FROM b WHERE n < ?),"
        " e AS (SELECT " + key.format(col=column) + " AS k, " + select +
        " FROM emails WHERE " + column + " >= ? AND " + where + " GROUP BY 1)"
        " SELECT b.k, e.* FROM b LEFT JOIN e ON e.k = b.k ORDER BY b.k"
    )
    first_utc = conn.execute(
        "SELECT datetime(" + first.format(back=count - 1) + (", 'utc')" if unit == "day" else " || ':00', 'utc')")
    ).fetchone()[0]
    rows = conn.execute(sql, (count, first_utc) + params).fetchall()
    return [(row[0],) + tuple(v or 0 for v in tuple(row)[2:]) for row in rows]


def _delta(value, prev):
    if not prev:
        return None
    return round((value - prev) * 100.0 / prev)


def _kpi(key, label, value, prev=None, series=None, good=None, detail=None):
    return {
        "key": key, "label": label, "value": value, "prev": prev,
        "delta_pct": _delta(value, prev) if prev is not None else None,
        # "up" when a rise is good news, "down" when a fall is, None when neither.
        "good": good, "series": series, "detail": detail,
    }


def _account_sql(account_id, column="account_id"):
    return "(? IS NULL OR %s = ?)" % column, (account_id, account_id)


def _status(account_id):
    try:
        watcher_rows = watchers.status()
    except Exception as e:
        logger.warning("Could not read watcher status: %s", e)
        watcher_rows = []
    try:
        report_rows = reports.status()
    except Exception as e:
        logger.debug("Could not read report watcher status: %s", e)
        report_rows = []
    by_id = {w["account_id"]: w for w in watcher_rows}
    reports_by_id = {r["account_id"]: r for r in report_rows}
    accounts = []
    for a in get_all_accounts():
        if account_id and a["id"] != account_id:
            continue
        w = by_id.get(a["id"]) or {}
        r = reports_by_id.get(a["id"]) or {}
        accounts.append({
            "id": a["id"], "name": a["name"], "enabled": bool(a["enabled"]),
            "state": w.get("state") or ("disabled" if not a["enabled"] else "not running"),
            "alive": bool(w.get("alive")), "last_ok_at": w.get("last_ok_at"), "last_error": w.get("last_error"),
            "reports": r.get("state") if r else None, "shadow": bool(a["shadow"]),
        })
    feeds = []
    for src in get_blocklist_sources():
        if not src["enabled"]:
            continue
        status = src["last_status"] or "not fetched yet"
        feeds.append({"name": src["name"], "ok": status != "error", "fetched": bool(src["last_fetched_at"]),
                      "status": src["last_error"] or status,
                      "entries": src["entry_count"], "last_fetched_at": src["last_fetched_at"]})
    stat = spam.get_stat()
    learns = spam.bayes_learns(stat)
    try:
        from boxwatchr import rspamd_admin
        min_learns = int(rspamd_admin.load_settings().get("min_learns") or 200)
    except Exception:
        min_learns = 200
    jobs = []
    try:
        with db_connection() as conn:
            jobs = [dict(r) for r in conn.execute(
                "SELECT id, kind, status, progress, total, created_at FROM jobs"
                " WHERE status IN ('queued', 'running') ORDER BY created_at LIMIT 5").fetchall()]
    except Exception as e:
        logger.debug("Could not read the job queue: %s", e)
    return {
        "accounts": accounts,
        "feeds": feeds,
        "feeds_failing": sum(1 for f in feeds if not f["ok"]),
        "rspamd": stat is not None,
        "bayes": {"spam": learns["spam"], "ham": learns["ham"], "min_learns": min_learns,
                  "ready": learns["spam"] >= min_learns and learns["ham"] >= min_learns} if learns else None,
        "dns": bool(netcheck.dns_status()),
        "jobs": jobs,
        "dry_run": config.DRYRUN,
        "shadow_global": config.SHADOW_MODE_GLOBAL,
    }


def _activity(conn, account_id, limit):
    acct_where, acct_params = _account_sql(account_id)
    rows = conn.execute(
        "SELECT * FROM ("  # noqa: S608 - fixed SQL fragments, values bound
        " SELECT at AS t, 'audit' AS kind, action AS title, reason AS detail, actor, email_id, account_id"
        " FROM audit WHERE " + acct_where + " ORDER BY at DESC LIMIT ?)"
        " UNION ALL SELECT * FROM ("
        " SELECT logged_at, lower(level), logger_name, message, NULL, email_id, NULL FROM logs"
        " WHERE level IN ('WARNING', 'ERROR')"
        " AND (? IS NULL OR email_id IN (SELECT id FROM emails WHERE account_id = ?))"
        " ORDER BY logged_at DESC LIMIT ?)"
        " ORDER BY t DESC LIMIT ?",
        acct_params + (limit, account_id, account_id, limit, limit),
    ).fetchall()
    return [dict(r) for r in rows]


def activity(account_id=None, limit=200):
    with db_connection() as conn:
        return _activity(conn, account_id, limit)


def _top(conn, sql, params, limit=8):
    return [{"name": r[0], "count": r[1]} for r in conn.execute(sql + " LIMIT ?", params + (limit,)).fetchall() if r[0]]


def _compute(range_key, account_id):
    unit, count = RANGES[range_key]
    span = timedelta(hours=count) if unit == "hour" else timedelta(days=count)
    now = datetime.now(timezone.utc)
    since, prev_since = _ts(now - span), _ts(now - 2 * span)
    acct_where, acct_params = _account_sql(account_id)

    with db_connection() as conn:
        volume = _series(
            conn, unit, count, "processed_at",
            "COUNT(*), SUM(" + SPAM_SQL + "), SUM(processed = 1 AND NOT " + SPAM_SQL + "), SUM(shadow = 1)",
            acct_where, acct_params,
        )
        reported_series = _series(conn, unit, count, "reported_at", "COUNT(*)", acct_where, acct_params)
        released_series = _series(conn, unit, count, "released_at", "COUNT(*)", acct_where, acct_params)

        k = conn.execute(
            "SELECT SUM(processed_at >= ?), SUM(processed_at < ?),"  # noqa: S608 - fixed SQL fragments, values bound
            " SUM(processed_at >= ? AND " + SPAM_SQL + "), SUM(processed_at < ? AND " + SPAM_SQL + "),"
            " SUM(processed_at >= ? AND processed = 1 AND NOT " + SPAM_SQL + "),"
            " SUM(processed_at < ? AND processed = 1 AND NOT " + SPAM_SQL + "),"
            " SUM(processed_at >= ? AND shadow = 1)"
            " FROM emails WHERE processed_at >= ? AND " + acct_where,
            (since, since, since, since, since, since, since, prev_since) + acct_params,
        ).fetchone()
        processed, processed_prev, spam_now, spam_prev, ham_now, ham_prev, shadow_now = (v or 0 for v in k)
        pending = conn.execute("SELECT COUNT(*) FROM emails WHERE processed = 0 AND " + acct_where,  # noqa: S608 - fixed SQL fragments, values bound
                               acct_params).fetchone()[0]
        reported, reported_prev = (v or 0 for v in conn.execute(
            "SELECT SUM(reported_at >= ?), SUM(reported_at < ?) FROM emails WHERE reported_at >= ? AND " + acct_where,  # noqa: S608 - fixed SQL fragments, values bound
            (since, since, prev_since) + acct_params).fetchone())
        # Mail released from quarantine or reported as not spam: the closest
        # thing to a false-positive count there is.
        fp, fp_prev = (v or 0 for v in conn.execute(
            "SELECT SUM(t >= ?), SUM(t < ?) FROM ("  # noqa: S608 - fixed SQL fragments, values bound
            " SELECT released_at AS t FROM emails WHERE released_at >= ? AND " + acct_where +
            " UNION ALL SELECT reported_at FROM emails WHERE reported_at >= ? AND rspamd_learned = 'ham' AND "
            + acct_where + ")",
            (since, since, prev_since) + acct_params + (prev_since,) + acct_params).fetchone())

        actions = conn.execute(
            "SELECT CASE WHEN e.shadow = 1 THEN 'shadow' ELSE COALESCE(json_extract(j.value, '$.type'), 'none') END"  # noqa: S608 - fixed SQL fragments, values bound
            " AS t, COUNT(DISTINCT e.id) FROM emails e"
            " LEFT JOIN json_each(CASE WHEN json_valid(e.actions) THEN e.actions ELSE '[]' END) j"
            " WHERE e.processed_at >= ? AND e.processed = 1 AND " + _account_sql(account_id, "e.account_id")[0] +
            " GROUP BY t ORDER BY 2 DESC",
            (since,) + acct_params,
        ).fetchall()

        score_rows = dict(conn.execute(
            "SELECT CASE WHEN spam_score < 0 THEN 0 WHEN spam_score < 2 THEN 1 WHEN spam_score < 5 THEN 2"  # noqa: S608 - fixed SQL fragments, values bound
            " WHEN spam_score < 10 THEN 3 WHEN spam_score < 15 THEN 4 ELSE 5 END AS b, COUNT(*)"
            " FROM emails WHERE spam_score IS NOT NULL AND processed_at >= ? AND " + acct_where + " GROUP BY b",
            (since,) + acct_params,
        ).fetchall())

        # rule_matched holds {"name", "matched": [every rule]}; rows from
        # before 2.1 only have "name".
        top_rules = _top(
            conn,
            "SELECT j.value, COUNT(*) FROM emails e, json_each(COALESCE(json_extract(e.rule_matched, '$.matched'),"  # noqa: S608 - fixed SQL fragments, values bound
            " json_array(json_extract(e.rule_matched, '$.name')))) j"
            " WHERE e.rule_matched IS NOT NULL AND json_valid(e.rule_matched) AND e.processed_at >= ?"
            " AND " + _account_sql(account_id, "e.account_id")[0] + " GROUP BY 1 ORDER BY 2 DESC",
            (since,) + acct_params,
        )
        # Symbols are stored as names, as {name, score} objects or as a
        # {name: score} map, depending on the version that wrote the row.
        top_symbols = _top(
            conn,
            "SELECT CASE WHEN j.type = 'object' THEN json_extract(j.value, '$.name')"  # noqa: S608 - fixed SQL fragments, values bound
            " WHEN j.type = 'text' THEN j.value ELSE j.key END, COUNT(*)"
            " FROM emails e, json_each(CASE WHEN json_valid(e.rspamd_symbols) THEN e.rspamd_symbols ELSE '[]' END) j"
            " WHERE e.processed_at >= ? AND " + SPAM_SQL.replace("(is_spam", "(e.is_spam") +
            " AND " + _account_sql(account_id, "e.account_id")[0] + " GROUP BY 1 ORDER BY 2 DESC",
            (since,) + acct_params,
        )
        top_domains = _top(
            conn,
            "SELECT lower(substr(sender, instr(sender, '@') + 1)), COUNT(*) FROM emails"  # noqa: S608 - fixed SQL fragments, values bound
            " WHERE processed_at >= ? AND instr(sender, '@') > 0 AND " + SPAM_SQL + " AND " + acct_where +
            " GROUP BY 1 ORDER BY 2 DESC",
            (since,) + acct_params,
        )
        stream = _activity(conn, account_id, 15)

    status = _status(account_id)
    bayes = status["bayes"]
    labels = [row[0] for row in volume]
    short = [label[11:16] if unit == "hour" else label[5:] for label in labels]
    return {
        "range": range_key,
        "unit": unit,
        "account": account_id,
        "generated_at": _ts(now),
        "labels": labels,
        "short_labels": short,
        "kpis": [
            _kpi("processed", "Processed", processed, processed_prev, [r[1] for r in volume]),
            _kpi("spam", "Spam caught", spam_now, spam_prev, [r[2] for r in volume]),
            _kpi("ham", "Ham kept", ham_now, ham_prev, [r[3] for r in volume]),
            _kpi("pending", "Pending", pending, good="down",
                 detail="waiting for rspamd or a retry" if pending else "nothing waiting"),
            _kpi("reported", "Reported", reported, reported_prev, [r[1] for r in reported_series]),
            _kpi("false_positives", "Released / not spam", fp, fp_prev, [r[1] for r in released_series], good="down",
                 detail="released from quarantine or reported as not spam"),
            _kpi("bayes", "Bayes learns", (bayes["spam"] + bayes["ham"]) if bayes else None,
                 detail=("%s spam / %s ham" % (bayes["spam"], bayes["ham"])) if bayes else "rspamd not reachable"),
        ],
        "shadow": shadow_now,
        "volume": {
            "spam": [r[2] for r in volume],
            "ham": [r[3] for r in volume],
            "shadow": [r[4] for r in volume],
            "other": [max(r[1] - r[2] - r[3], 0) for r in volume],
        },
        "actions": [{"key": t, "label": ACTION_LABELS.get(t, t), "count": n, "color": ACTION_COLORS.get(t, 1)}
                    for t, n in actions],
        "scores": [{"label": label, "count": score_rows.get(i, 0)} for i, label in enumerate(SCORE_LABELS)],
        "top_rules": top_rules,
        "top_symbols": top_symbols,
        "top_domains": top_domains,
        "activity": stream,
        "status": status,
    }


@functools.lru_cache(maxsize=32)
def _cached(range_key, account_id, _slot):
    return _compute(range_key, account_id)


def get_stats(range_key=DEFAULT_RANGE, account_id=None):
    """Dashboard numbers for a range key of RANGES and an account id (None: all)."""
    if range_key not in RANGES:
        range_key = DEFAULT_RANGE
    return _cached(range_key, account_id or None, int(time.monotonic() // CACHE_SECONDS))


def clear_cache():
    _cached.cache_clear()


def requested_account():
    """The account a stats/search request is about. ?account= wins (all
    or an id); without it the selected account. A token bound to an
    account only ever sees that account."""
    token = getattr(request, "api_token", None)
    bound = token.get("account_id") if token else None
    wanted = request.args.get("account")
    if wanted is None:
        wanted = bound or ("" if token else get_selected_account_id())
    if wanted in ("", "all"):
        wanted = None
    if bound and wanted != bound:
        abort(403)
    if wanted and get_account(wanted) is None:
        abort(404)
    return wanted


@app.route("/api/stats")
@require_api("read")
def api_stats():
    range_key = request.args.get("range", DEFAULT_RANGE)
    if range_key not in RANGES:
        return jsonify({"error": "range must be one of %s." % ", ".join(RANGES)}), 400
    return jsonify(get_stats(range_key, requested_account()))
