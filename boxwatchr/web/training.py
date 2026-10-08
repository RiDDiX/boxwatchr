import concurrent.futures
from flask import render_template, request, redirect, url_for, flash, jsonify
from imapclient import IMAPClient
from boxwatchr import config, training
from boxwatchr.database import get_all_accounts
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _account_name, _utc_to_local, resolve_account_id, check_form_account,
    get_account_dict, logger,
)

_FOLDER_TIMEOUT = 15
_CONNECT_TIMEOUT = 10
_folder_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="training-folders")


def _list_folders(account):
    # Own short socket timeout instead of imap.connect's 60 s, so a dead
    # server can't keep the few pool workers busy long after the page gave up.
    try:
        client = IMAPClient(account["host"], port=account["port"], ssl=account["tls_mode"] == "ssl",
                            timeout=_CONNECT_TIMEOUT)
        try:
            if account["tls_mode"] == "starttls":
                client.starttls()
            client.login(account["username"], account["password"])
            return sorted(name for _flags, _delimiter, name in client.list_folders())
        finally:
            try:
                client.logout()
            except Exception:
                pass
    except Exception as e:
        logger.warning("Could not list folders for training on %s: %s", account["name"], e)
        return []


def _folders(account):
    """Folder list for an account dict; raises TimeoutError after 15 s."""
    return _folder_pool.submit(_list_folders, account).result(timeout=_FOLDER_TIMEOUT)


@app.route("/training")
@_require_auth
def training_view():
    account_id = resolve_account_id()
    accounts = [{"id": a["id"], "name": a["name"]} for a in get_all_accounts()
                if not account_id or a["id"] == account_id]
    return render_template(
        "training.html",
        accounts=accounts,
        account_name=_account_name(account_id),
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/training/folders/<account_id>")
@_require_auth
def training_folders(account_id):
    acct = get_account_dict(account_id)
    if acct is None:
        return jsonify({"error": "Unknown account."}), 404
    try:
        folders = _folders(acct)
    except TimeoutError:
        return jsonify({"error": "The IMAP server did not answer within %s seconds." % _FOLDER_TIMEOUT}), 504
    if not folders:
        return jsonify({"error": "Could not read the folder list from the server."}), 502
    return jsonify({"folders": folders})


@app.route("/training/run", methods=["POST"])
@_require_auth
@_require_csrf
def training_run():
    selected = resolve_account_id()
    if selected:
        check_form_account(selected, training_view)
    account_id = request.form.get("account_id", "").strip()
    folder = request.form.get("folder", "").strip()
    learn_type = request.form.get("learn_type", "").strip()

    if learn_type not in ("spam", "ham"):
        flash("Pick spam or ham.", "danger")
        return redirect(url_for("training_view"))
    if not account_id or not folder:
        flash("Pick an account and a folder.", "danger")
        return redirect(url_for("training_view"))

    acct = get_account_dict(account_id)
    if acct is None:
        flash("Unknown account.", "danger")
        return redirect(url_for("training_view"))

    try:
        folders = _folders(acct)
    except TimeoutError:
        folders = []
    if folder not in folders:
        flash("Folder '%s' was not found on %s (or the server did not answer)." % (folder, acct["name"]), "danger")
        return redirect(url_for("training_view"))

    try:
        job_id = training.start_job(acct, folder, learn_type)
    except (ValueError, training.TrainingBusy) as e:
        flash(str(e), "warning")
        return redirect(url_for("training_view"))

    logger.info(
        "Started %s training on %s/%s (job %s)",
        learn_type, acct["name"], folder, job_id
    )
    flash(
        "Started %s training on %s / %s. Watch progress below or in the logs." % (
            learn_type, acct["name"], folder
        ),
        "success",
    )
    return redirect(url_for("training_view"))


@app.route("/training/<job_id>/cancel", methods=["POST"])
@_require_auth
@_require_csrf
def training_cancel(job_id):
    try:
        result = training.cancel(job_id)
    except (KeyError, ValueError) as e:
        flash("Could not cancel job %s: %s" % (job_id, e), "danger")
        return redirect(url_for("training_view"))
    if result is False:
        flash("Job %s is not running." % job_id, "warning")
    else:
        logger.info("User cancelled training job %s", job_id)
        flash("Cancel requested for job %s." % job_id, "success")
    return redirect(url_for("training_view"))


@app.route("/training/jobs.json")
@_require_auth
def training_jobs_json():
    jobs = training.list_jobs()
    for job in jobs:
        if "started_at_str" not in job:
            job["started_at_str"] = _utc_to_local(job.get("started_at_utc")) or ""
    return jsonify(jobs)
