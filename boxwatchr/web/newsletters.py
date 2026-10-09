from flask import flash, redirect, render_template, request, url_for
from boxwatchr import imap, newsletters
from boxwatchr.web.rescan import start
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, resolve_account_id, _select_account_first, account_chooser,
    check_form_account, get_account_dict, logger,
)

_STATUSES = ("active", "requested", "unsubscribed", "blocked", "failed")


def _int(value, default, low, high):
    try:
        return min(max(int(value), low), high)
    except (TypeError, ValueError):
        return default


def _cleanup_params(form):
    only = []
    for key in form.getlist("only"):
        list_id, _, sender = key.partition("\t")
        if sender:
            only.append((list_id, sender))
    return {
        "older_than_days": _int(form.get("older_than_days"), 30, 0, 3650),
        "keep_latest_n": _int(form.get("keep_latest_n"), 3, 0, 1000),
        "only": only,
    }


def _render(account_id, code=200, preview=None, params=None):
    status = request.args.get("status", "")
    rows = newsletters.list_senders(account_id)
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in _STATUSES}
    if status in _STATUSES:
        rows = [r for r in rows if r["status"] == status]
    q = request.args.get("q", "").strip().lower()
    if q:
        rows = [r for r in rows if q in (r["sender"] or "").lower() or q in (r["name"] or "").lower()
                or q in (r["list_id"] or "").lower()]
    return render_template(
        "newsletters.html",
        rows=rows,
        counts=counts,
        status=status,
        q=q,
        preview=preview,
        params=params or {"older_than_days": 30, "keep_latest_n": 3, "only": []},
    ), code


@app.route("/newsletters")
@_require_auth
def newsletters_view():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Newsletters", "bi-newspaper")
    # The unread counts come from the server's \Seen flags; refreshed for the next look.
    newsletters.refresh_unread_soon(account_id)
    return _render(account_id)


def _account():
    account_id = resolve_account_id(require=True)
    if account_id is not None:
        check_form_account(account_id, newsletters_view)
    return account_id


@app.route("/newsletters/unsubscribe", methods=["POST"])
@_require_auth
@_require_csrf
def newsletters_unsubscribe():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    list_id = request.form.get("list_id", "")
    sender = request.form.get("sender", "").strip().lower()
    ok, message = newsletters.unsubscribe(account_id, list_id, sender)
    if request.form.get("block") == "1" and sender:
        newsletters.block(account_id, sender)
        message += " %s is on the block list now." % sender
        ok = True
    logger.info("Unsubscribe from %s for account %s: %s", sender, account_id, message)
    flash(message, "success" if ok else "warning")
    return redirect(url_for("newsletters_view"))


@app.route("/newsletters/cleanup", methods=["POST"])
@_require_auth
@_require_csrf
def newsletters_cleanup():
    account_id = _account()
    if account_id is None:
        return _select_account_first()
    params = _cleanup_params(request.form)
    if request.form.get("mode") == "apply":
        if request.form.get("confirm") != "1":
            flash("Tick the box to confirm the move to Trash.", "warning")
            return _render(account_id, 400, params=params)
        job_id = start("newsletter_cleanup", account_id, dict(params, dry_run=False))
        if job_id is None:
            return redirect(url_for("newsletters_view"))
        flash("Cleanup started. Progress is on the Rescan page.", "success")
        return redirect(url_for("rescan_view", job=job_id))
    account = get_account_dict(account_id)
    try:
        client = imap.connect(account=account)
        try:
            preview = newsletters.cleanup(client, account_id, params["older_than_days"], params["keep_latest_n"],
                                          dry_run=True, only=params["only"] or None)
        finally:
            try:
                client.logout()
            except Exception:
                pass
    except Exception as e:
        logger.warning("Newsletter cleanup preview for %s failed: %s", account_id, e)
        flash("The preview failed: %s" % e, "danger")
        return _render(account_id, 502, params=params)
    return _render(account_id, preview=preview, params=params)
