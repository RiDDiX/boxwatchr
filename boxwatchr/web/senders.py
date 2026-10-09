from flask import flash, redirect, render_template, request, url_for
from boxwatchr.database import db_connection
from boxwatchr.detect import senders as detect_senders
from boxwatchr.web.rescan import start
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, resolve_account_id, _select_account_first, account_chooser,
    check_form_account, logger,
)

_LIMIT = 200


def _like(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _history(account_id, q):
    sql = "SELECT * FROM senders WHERE account_id = ?"
    params = [account_id]
    if q:
        sql += " AND (address LIKE ? ESCAPE '\\' OR display_names LIKE ? ESCAPE '\\')"
        params += [_like(q), _like(q)]
    with db_connection() as conn:
        rows = conn.execute(sql + " ORDER BY last_seen DESC LIMIT ?", params + [_LIMIT]).fetchall()
    return [dict(row, display_names=detect_senders._names(row["display_names"])) for row in rows]


def _lookalikes(account_id):
    """Recent mail the pipeline flagged as imitating a trusted contact."""
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT id, sender, subject, processed_at,"
            " json_extract(enrich, '$.sender_lookalike_of_contact') AS address_of,"
            " json_extract(enrich, '$.display_name_impersonates_contact') AS name_of"
            " FROM emails WHERE account_id = ? AND enrich IS NOT NULL AND json_valid(enrich)"
            " AND (COALESCE(json_extract(enrich, '$.sender_lookalike_of_contact'), '') != ''"
            " OR COALESCE(json_extract(enrich, '$.display_name_impersonates_contact'), '') != '')"
            " ORDER BY processed_at DESC LIMIT 50", (account_id,)).fetchall()
    return [dict(row) for row in rows]


def _jobs(account_id):
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT id, kind, status, progress, total, error, created_at, finished_at FROM jobs"
            " WHERE account_id = ? AND kind IN ('sent_scan', 'carddav_import') ORDER BY created_at DESC LIMIT 5",
            (account_id,)).fetchall()
    return [dict(row) for row in rows]


@app.route("/senders")
@_require_auth
def senders_view():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Senders", "bi-person-lines-fill")
    q = request.args.get("q", "").strip()[:200]
    trusted = detect_senders.list_trusted(account_id)
    return render_template(
        "senders.html",
        q=q,
        history=_history(account_id, q),
        trusted=trusted,
        trusted_counts={s: sum(1 for t in trusted if t["source"] == s) for s in detect_senders.SOURCES},
        lookalikes=_lookalikes(account_id),
        jobs=_jobs(account_id),
        limit=_LIMIT,
    )


def _account():
    account_id = resolve_account_id(require=True)
    if account_id is not None:
        check_form_account(account_id, senders_view)
    return account_id


@app.route("/senders/trusted", methods=["POST"])
@_require_auth
@_require_csrf
def senders_trusted():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    address = request.form.get("address", "").strip()
    if request.form.get("remove") == "1":
        detect_senders.remove_trusted(account_id, address)
        flash("Removed %s from the trusted contacts." % address, "success")
        return redirect(url_for("senders_view"))
    try:
        detect_senders.add_trusted(account_id, address, request.form.get("display_name", "")[:200])
    except ValueError as e:
        flash(str(e), "danger")
        return redirect(url_for("senders_view"))
    logger.info("Trusted contact %s added for account %s", address, account_id)
    flash("Added %s to the trusted contacts." % address, "success")
    return redirect(url_for("senders_view"))


@app.route("/senders/sent-scan", methods=["POST"])
@_require_auth
@_require_csrf
def senders_sent_scan():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    if start("sent_scan", account_id, {}) is None:
        return redirect(url_for("senders_view"))
    flash("Scanning the Sent folder. The people you wrote to become trusted contacts.", "success")
    return redirect(url_for("senders_view"))


@app.route("/senders/carddav", methods=["POST"])
@_require_auth
@_require_csrf
def senders_carddav():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    url = request.form.get("url", "").strip()
    if not url:
        flash("Enter the address book URL.", "danger")
        return redirect(url_for("senders_view"))
    # The jobs table keeps the password encrypted and drops it after the run.
    if start("carddav_import", account_id, {"url": url, "user": request.form.get("user", ""),
                                            "password": request.form.get("password", "")}) is None:
        return redirect(url_for("senders_view"))
    flash("Importing the address book. The result shows up below.", "success")
    return redirect(url_for("senders_view"))
