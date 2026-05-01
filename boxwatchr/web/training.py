from flask import render_template, request, redirect, url_for, flash, jsonify
from boxwatchr import config, imap, training
from boxwatchr.web.app import app, _require_auth, _require_csrf, logger


def _account_options():
    accounts = config.get_all_account_dicts()
    out = []
    for acct in accounts:
        try:
            folders = imap.get_folder_list(account=acct)
        except Exception as e:
            logger.warning("Could not list folders for %s: %s", acct["name"], e)
            folders = []
        out.append({
            "id": acct["id"],
            "name": acct["name"],
            "folders": folders,
        })
    return out


@app.route("/training")
@_require_auth
def training_view():
    return render_template(
        "training.html",
        accounts=_account_options(),
        jobs=training.list_jobs(),
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/training/run", methods=["POST"])
@_require_auth
@_require_csrf
def training_run():
    account_id = request.form.get("account_id", "").strip()
    folder = request.form.get("folder", "").strip()
    learn_type = request.form.get("learn_type", "").strip()

    if learn_type not in ("spam", "ham"):
        flash("Pick spam or ham.", "danger")
        return redirect(url_for("training_view"))
    if not account_id or not folder:
        flash("Pick an account and a folder.", "danger")
        return redirect(url_for("training_view"))

    accounts = {a["id"]: a for a in config.get_all_account_dicts()}
    acct = accounts.get(account_id)
    if not acct:
        flash("Unknown account.", "danger")
        return redirect(url_for("training_view"))

    job_id = training.start_job(acct, folder, learn_type)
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


@app.route("/training/jobs.json")
@_require_auth
def training_jobs_json():
    return jsonify(training.list_jobs())
