import sqlite3
from flask import render_template, request
from boxwatchr import config
from boxwatchr.database import db_connection, get_all_accounts
from boxwatchr.web.app import app, _require_auth, _LEVELS, _LOGS_PAGE_SIZE, _local_date_to_utc, logger

@app.route("/logs")
@_require_auth
def system_logs():
    try:
        # Capped so the OFFSET stays inside SQLite's integer range.
        page = min(max(1, int(request.args.get("page", 1))), 100000)
    except ValueError:
        page = 1

    level = request.args.get("level", config.LOG_LEVEL).upper()
    if level not in _LEVELS:
        level = config.LOG_LEVEL if config.LOG_LEVEL in _LEVELS else "INFO"

    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    accounts = [{"id": a["id"], "name": a["name"]} for a in get_all_accounts()]
    account_id = request.args.get("account_id", "all").strip() or "all"
    if account_id != "all" and account_id not in {a["id"] for a in accounts}:
        account_id = "all"

    level_index = _LEVELS.index(level)
    visible_levels = _LEVELS[level_index:]
    placeholders = ",".join("?" * len(visible_levels))

    where_clauses = ["l.level IN (%s)" % placeholders]
    params = list(visible_levels)

    if date_from:
        where_clauses.append("l.logged_at >= ?")
        params.append(_local_date_to_utc(date_from, "00:00:00"))
    if date_to:
        where_clauses.append("l.logged_at <= ?")
        params.append(_local_date_to_utc(date_to, "23:59:59"))
    if account_id != "all":
        where_clauses.append("e.account_id = ?")
        params.append(account_id)

    from_sql = "FROM logs l LEFT JOIN emails e ON e.id = l.email_id WHERE " + " AND ".join(where_clauses)
    offset = (page - 1) * _LOGS_PAGE_SIZE

    try:
        with db_connection() as conn:
            total = conn.execute("SELECT COUNT(*) %s" % from_sql, params).fetchone()[0]
            rows = conn.execute(
                """SELECT l.id, l.level, l.logger_name, l.message, l.logged_at, l.email_id
                   %s
                   ORDER BY l.logged_at DESC
                   LIMIT ? OFFSET ?""" % from_sql,
                params + [_LOGS_PAGE_SIZE, offset]
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to query system logs (page=%s): %s", page, e)
        raise

    total_pages = max(1, (total + _LOGS_PAGE_SIZE - 1) // _LOGS_PAGE_SIZE)

    return render_template(
        "logs.html",
        log_rows=[dict(r) for r in rows],
        page=page,
        total_pages=total_pages,
        total=total,
        levels=_LEVELS,
        selected_level=level,
        date_from=date_from,
        date_to=date_to,
        accounts=accounts,
        selected_account=account_id,
        show_logout=bool(config.WEB_PASSWORD),
    )
