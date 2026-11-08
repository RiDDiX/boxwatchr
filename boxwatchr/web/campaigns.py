from flask import flash, redirect, render_template, request, url_for
from boxwatchr import database, rescan
from boxwatchr.web.app import app, _require_auth, _require_csrf, logger
from boxwatchr.web.rescan import job_view

# Search field -> database.find_campaign_emails keyword.
FIELDS = {
    "sender": ("sender", "Sender address"),
    "domain": ("domain", "Sender domain"),
    "url_host": ("url_host", "Link host"),
    "hash": ("sha256", "Attachment SHA-256"),
    "subject": ("subject", "Subject contains"),
}
CONFIRM_WORD = "QUARANTINE"
# A shorter subject substring matches far too much mail.
MIN_SUBJECT = 4


def _search_args(form):
    field = form.get("field", "sender")
    q = form.get("q", "").strip()[:500]
    return (field if field in FIELDS else "sender"), q


@app.route("/campaigns")
@_require_auth
def campaigns_view(code=200):
    field, q = _search_args(request.values)
    rows = []
    if q:
        names = {a["id"]: a["name"] for a in database.get_all_accounts()}
        rows = [dict(r, account_name=names.get(r["account_id"], "")) for r in
                database.find_campaign_emails(**{FIELDS[field][0]: q}, limit=rescan.CAMPAIGN_LIMIT)]
    return render_template(
        "campaigns.html",
        fields=FIELDS,
        field=field,
        q=q,
        rows=rows,
        limit=rescan.CAMPAIGN_LIMIT,
        held=sum(1 for r in rows if r["quarantined_at"] and not r["released_at"]),
        confirm_word=CONFIRM_WORD,
        jobs=[job_view(r) for r in database.get_jobs(limit=10, kind="campaign")],
    ), code


@app.route("/campaigns/quarantine", methods=["POST"])
@_require_auth
@_require_csrf
def campaigns_quarantine():
    field, q = _search_args(request.form)
    if not q:
        flash("Search for something first.", "warning")
        return redirect(url_for("campaigns_view"))
    if field == "subject" and len(q) < MIN_SUBJECT:
        flash("A subject search needs at least %s characters. Nothing was moved." % MIN_SUBJECT, "danger")
        return campaigns_view(400)
    if request.form.get("confirm", "").strip() != CONFIRM_WORD:
        flash("Type %s to confirm. Nothing was moved." % CONFIRM_WORD, "danger")
        return campaigns_view(400)
    from boxwatchr import audit
    try:
        job_id = rescan.start_campaign({FIELDS[field][0]: q}, apply=True)
    except ValueError as e:
        flash(str(e), "warning")
        return redirect(url_for("campaigns_view", field=field, q=q))
    audit.record(None, None, "user", "campaign_quarantine", "%s = %s" % (field, q),
                 {"job_id": job_id, "field": field, "value": q})
    logger.info("Campaign quarantine started for %s = %r (job %s)", field, q, job_id)
    flash("Quarantining every match. Progress below.", "success")
    return redirect(url_for("campaigns_view", field=field, q=q))
