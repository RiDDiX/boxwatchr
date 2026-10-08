import sqlite3
from flask import render_template
from boxwatchr import config, spam, watchers
from boxwatchr.database import db_connection, get_all_accounts
from boxwatchr.web.app import app, _require_auth, get_selected_account_id, logger

def _get_stats(account_id=None):
    # (? IS NULL OR account_id = ?) keeps the queries static; None means all accounts.
    params = (account_id, account_id)
    try:
        with db_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(processed = 0), 0),"
                " COALESCE(SUM(rspamd_learned = 'spam'), 0), COALESCE(SUM(rspamd_learned = 'ham'), 0)"
                " FROM emails WHERE (? IS NULL OR account_id = ?)",
                params
            ).fetchone()
            total, pending, spam_caught, ham_learned = row

            # rule_matched holds {"name": last, "matched": [all names]}; older
            # rows only have "name". Count every matched rule.
            rule_rows = conn.execute(
                "SELECT j.value AS rule_name, COUNT(*) AS cnt"
                " FROM emails, json_each(COALESCE(JSON_EXTRACT(emails.rule_matched, '$.matched'),"
                " JSON_ARRAY(JSON_EXTRACT(emails.rule_matched, '$.name')))) AS j"
                " WHERE emails.rule_matched IS NOT NULL AND json_valid(emails.rule_matched)"
                " AND (? IS NULL OR emails.account_id = ?)"
                " GROUP BY rule_name ORDER BY cnt DESC",
                params
            ).fetchall()
            rule_counts = [(row["rule_name"], row["cnt"]) for row in rule_rows if row["rule_name"]]

            score_rows = conn.execute(
                "SELECT spam_score FROM emails WHERE spam_score IS NOT NULL AND (? IS NULL OR account_id = ?)",
                params
            ).fetchall()

            buckets = {"<0": 0, "0-2": 0, "2-5": 0, "5-10": 0, "10-15": 0, "15+": 0}
            for row in score_rows:
                s = row["spam_score"]
                if s < 0:
                    buckets["<0"] += 1
                elif s < 2:
                    buckets["0-2"] += 1
                elif s < 5:
                    buckets["2-5"] += 1
                elif s < 10:
                    buckets["5-10"] += 1
                elif s < 15:
                    buckets["10-15"] += 1
                else:
                    buckets["15+"] += 1

            return {
                "total": total,
                "pending": pending,
                "spam_caught": spam_caught,
                "ham_learned": ham_learned,
                "trained_from_rspamd": False,
                "rule_counts": rule_counts,
                "score_buckets": buckets,
            }
    except sqlite3.Error as e:
        logger.error("Failed to query stats: %s", e)
        raise

@app.route("/dashboard")
@_require_auth
def dashboard():
    account_id = get_selected_account_id()
    stats = _get_stats(account_id or None)
    # rspamd's own Bayes learn counts cover every way a message got learned
    # (rules, training page, autolearn). The database counts are the fallback.
    learns = spam.bayes_learns(spam.get_stat())
    if learns is not None:
        stats["spam_caught"] = learns["spam"]
        stats["ham_learned"] = learns["ham"]
        stats["trained_from_rspamd"] = True
    try:
        status = {s["account_id"]: s for s in watchers.status()}
    except Exception as e:
        logger.warning("Could not read watcher status: %s", e)
        status = {}
    watcher_cards = [
        {"name": a["name"], "enabled": a["enabled"], "watcher": status.get(a["id"])}
        for a in get_all_accounts()
        if not account_id or a["id"] == account_id
    ]
    return render_template(
        "dashboard.html",
        stats=stats,
        watcher_cards=watcher_cards,
        show_logout=bool(config.WEB_PASSWORD),
    )
