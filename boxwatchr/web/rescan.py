import json
from datetime import datetime
from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from boxwatchr import config, database
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, resolve_account_id, _select_account_first, account_chooser,
    check_form_account, get_account_dict, logger,
)
from boxwatchr.web import training

ACTIVE = ("queued", "running", "cancelling")
_MAX_FOLDERS = 50
_RESULT_ROWS = 500


def job_view(row):
    """A jobs row for the page and the JSON endpoint: the result split into
    summary values (counts included) and one table per list of messages."""
    job = dict(row)
    try:
        result = json.loads(job.get("result") or "null")
    except ValueError:
        result = None
    params = json.loads(job.get("params") or "{}")
    job["params"] = {k: v for k, v in params.items() if k != "password"}
    job["summary"], job["tables"] = {}, []
    if isinstance(result, dict):
        for key, value in result.items():
            if key == "counts" and isinstance(value, dict):
                job["summary"].update(value)
            elif isinstance(value, list) and value and isinstance(value[0], dict):
                columns = list(dict.fromkeys(k for item in value[:50] for k in item))
                job["tables"].append((key, columns, value[:_RESULT_ROWS]))
            elif not isinstance(value, (list, dict)):
                job["summary"][key] = value
    job["active"] = job["status"] in ACTIVE
    job["percent"] = int(100 * job["progress"] / job["total"]) if job["total"] else (0 if job["active"] else 100)
    return job


def get_job_or_404(job_id, account_id=None):
    row = database.get_job(job_id)
    if row is None or (account_id and row["account_id"] not in (account_id, None)):
        abort(404)
    return row


def start(kind, account_id, params):
    """Queue a job; returns its id or None after flashing why not."""
    from boxwatchr import rescan
    try:
        job_id = rescan.submit(kind, account_id, params)
    except ValueError as e:
        flash(str(e), "warning")
        return None
    logger.info("Started %s job %s for account %s", kind, job_id, account_id or "all")
    return job_id


@app.route("/rescan")
@_require_auth
def rescan_view():
    account_id = resolve_account_id(require=True)
    job_id = request.args.get("job", "")
    if account_id is None and not job_id:
        return account_chooser("Rescan", "bi-arrow-repeat")
    selected = job_view(get_job_or_404(job_id, account_id)) if job_id else None
    jobs, folders = [], []
    if account_id:
        jobs = [job_view(r) for r in database.get_jobs(limit=25, account_id=account_id)]
        selected = selected or (jobs[0] if jobs else None)
        try:
            folders = training._folders(get_account_dict(account_id))
        except TimeoutError:
            folders = []
    return render_template(
        "rescan.html",
        account_id=account_id,
        folders=folders,
        jobs=jobs,
        job=selected,
        retro_days=config.RETRO_SCAN_DAYS,
        dry_run=config.DRYRUN,
    )


def _account():
    account_id = resolve_account_id(require=True)
    if account_id is not None:
        check_form_account(account_id, rescan_view)
    return account_id


@app.route("/rescan/start", methods=["POST"])
@_require_auth
@_require_csrf
def rescan_start():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    form = request.form
    folders = [f for f in form.getlist("folders") if f.strip()][:_MAX_FOLDERS]
    mode = form.get("mode", "dry_run")
    since = form.get("since", "").strip()
    if mode not in ("dry_run", "apply"):
        abort(400)
    if since:
        try:
            datetime.strptime(since, "%Y-%m-%d")
        except ValueError:
            flash("The date must look like 2026-01-31.", "danger")
            return redirect(url_for("rescan_view"))
    job_id = start("rescan", account_id, {"folders": folders, "mode": mode, "since": since or None})
    if job_id is None:
        return redirect(url_for("rescan_view"))
    flash("Rescan started (%s)." % ("dry run, nothing is moved" if mode == "dry_run" else "actions are applied"),
          "success")
    return redirect(url_for("rescan_view", job=job_id))


@app.route("/rescan/retro", methods=["POST"])
@_require_auth
@_require_csrf
def rescan_retro():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    from boxwatchr import rescan
    jobs = rescan.retro_scan(account_id)
    if not jobs:
        flash("No retro-scan queued: one is already waiting, or the window under Settings, Processing is 0.",
              "warning")
        return redirect(url_for("rescan_view"))
    flash("Retro-scan of the last %d day(s) started." % config.RETRO_SCAN_DAYS, "success")
    return redirect(url_for("rescan_view", job=jobs[0]))


@app.route("/rescan/jobs/<job_id>.json")
@_require_auth
def rescan_job_json(job_id):
    job = job_view(get_job_or_404(job_id, resolve_account_id()))
    return jsonify({key: job[key] for key in ("id", "kind", "status", "progress", "total", "percent", "active",
                                              "error", "summary", "started_at", "finished_at")})


@app.route("/rescan/jobs/<job_id>/cancel", methods=["POST"])
@_require_auth
@_require_csrf
def rescan_cancel(job_id):
    row = get_job_or_404(job_id, resolve_account_id())
    from boxwatchr import rescan
    if row["status"] in ACTIVE and rescan.cancel(job_id):
        flash("Cancel requested.", "success")
    else:
        flash("The job is not running.", "warning")
    target = request.form.get("next", "")
    return redirect(target if target in ("/campaigns", "/newsletters", "/senders") else
                    url_for("rescan_view", job=job_id))
