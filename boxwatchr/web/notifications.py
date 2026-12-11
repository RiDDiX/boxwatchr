import re
from flask import abort, flash, redirect, render_template, request, url_for
from boxwatchr import config, notify
from boxwatchr.web.app import app, _require_auth, _require_csrf, logger
from boxwatchr.web.settings import GROUPS

_FIELD_LABELS = {
    "url": "Webhook HTTPS URL",
    "server": "ntfy HTTPS server (blank for ntfy.sh)",
    "topic": "Topic",
    "token": "Access token",
    "bot_token": "Bot token",
    "chat_id": "Chat ID",
    "homeserver": "HTTPS homeserver",
    "room": "Room ID or alias",
    "user": "User",
    "password": "Password",
    "to": "Send to (blank for the digest address)",
}
_KIND_LABELS = {"webhook": "Webhook (JSON POST)", "ntfy": "ntfy", "telegram": "Telegram", "matrix": "Matrix",
                "email": "E-mail"}
_CADENCES = ("off", "daily", "weekly")
_ADDRESS_RE = re.compile(r"^[^@\s,]+@[^@\s,]+$")


def _channel(channel_id):
    for row in notify.channels():
        if row["id"] == channel_id:
            return row
    abort(404)


def render_notifications(code=200, form_channel=None):
    edit_id = request.args.get("edit", "")
    new_kind = request.args.get("new", "")
    if form_channel is None:
        if edit_id:
            form_channel = _channel(edit_id)
        elif new_kind in notify.KINDS:
            form_channel = {"id": "", "kind": new_kind, "name": "", "config": {}, "secrets_set": [],
                            "events": ["watcher_down", "watcher_auth_failed", "feed_failed", "move_limit"],
                            "enabled": True}
    return render_template(
        "notifications.html",
        groups=GROUPS,
        group="notifications",
        channels=notify.channels(),
        kinds=notify.KINDS,
        kind_labels=_KIND_LABELS,
        field_labels=_FIELD_LABELS,
        secret_fields=notify.SECRET_FIELDS,
        events=notify.EVENTS,
        form_channel=form_channel,
        cadences=_CADENCES,
        tls_modes=notify.SMTP_TLS_MODES,
        digest={"cadence": config.get("digest_cadence"), "to": config.get("digest_to")},
        smtp={key: config.get("smtp_" + key) for key in ("host", "port", "tls", "user", "from")},
        smtp_password_saved=bool(config.get("smtp_password")),
    ), code


@app.route("/settings/notifications")
@_require_auth
def settings_notifications():
    return render_notifications()


@app.route("/settings/notifications/channels", methods=["POST"])
@_require_auth
@_require_csrf
def notification_channel_save():
    form = request.form
    channel_id = form.get("channel_id", "") or None
    kind = form.get("kind", "")
    if kind not in notify.KINDS:
        abort(400)
    name = form.get("name", "").strip()[:100] or _KIND_LABELS[kind]
    cfg = {key: form.get("cfg_" + key, "") for key in notify.KINDS[kind]}
    events = form.getlist("events")
    enabled = form.get("enabled") == "1"
    try:
        notify.save_channel(channel_id, kind, name, cfg, events, enabled)
    except ValueError as e:
        flash(str(e), "danger")
        shown = {k: v for k, v in cfg.items() if k not in notify.SECRET_FIELDS}
        return render_notifications(400, {"id": channel_id or "", "kind": kind, "name": name, "config": shown,
                                          "secrets_set": [], "events": events, "enabled": enabled})
    logger.info("Notification channel '%s' (%s) saved", name, kind)
    flash("Channel '%s' saved. Send a test to check it." % name, "success")
    return redirect(url_for("settings_notifications"))


@app.route("/settings/notifications/channels/<channel_id>/<action>", methods=["POST"])
@_require_auth
@_require_csrf
def notification_channel_action(channel_id, action):
    if action not in ("delete", "test"):
        abort(404)
    row = _channel(channel_id)
    if action == "delete":
        notify.delete_channel(channel_id)
        logger.info("Notification channel '%s' deleted", row["name"])
        flash("Channel '%s' deleted." % row["name"], "success")
    else:
        ok, error = notify.test(channel_id)
        if ok:
            flash("Test sent to '%s'." % row["name"], "success")
        else:
            flash("The test to '%s' failed: %s" % (row["name"], error), "danger")
    return redirect(url_for("settings_notifications"))


@app.route("/settings/notifications/digest", methods=["POST"])
@_require_auth
@_require_csrf
def notification_digest():
    cadence = request.form.get("digest_cadence", "off")
    to = request.form.get("digest_to", "").strip()
    if cadence not in _CADENCES or (to and not _ADDRESS_RE.match(to)):
        flash("Pick off, daily or weekly and enter one address.", "danger")
        return render_notifications(400)
    config.save({"digest_cadence": cadence, "digest_to": to})
    if request.form.get("send_now") == "1":
        try:
            notify.send_digest(cadence)
            flash("Digest sent.", "success")
        except Exception as e:
            logger.warning("Sending the digest failed: %s", e)
            flash("The digest could not be sent: %s" % e, "danger")
    else:
        flash("Digest settings saved.", "success")
    return redirect(url_for("settings_notifications"))


@app.route("/settings/notifications/smtp", methods=["POST"])
@_require_auth
@_require_csrf
def notification_smtp():
    form = request.form
    tls = form.get("smtp_tls", "starttls")
    port = form.get("smtp_port", "").strip()
    sender = form.get("smtp_from", "").strip()
    errors = []
    if tls not in notify.SMTP_TLS_MODES:
        errors.append("Select STARTTLS or SSL.")
    if port and (not port.isdigit() or not 0 < int(port) < 65536):
        errors.append("The port must be a number from 1 to 65535.")
    if sender and not _ADDRESS_RE.match(sender.rsplit("<", 1)[-1].rstrip(">")):
        errors.append("The sender must be an address.")
    if errors:
        for error in errors:
            flash(error, "danger")
        return render_notifications(400)
    config.save({"smtp_host": form.get("smtp_host", "").strip(), "smtp_port": port, "smtp_tls": tls,
                 "smtp_user": form.get("smtp_user", "").strip(), "smtp_from": sender,
                 "smtp_password": form.get("smtp_password", "")})
    test_to = form.get("test_to", "").strip()
    if test_to:
        try:
            notify.send_mail(test_to, "boxwatchr test", "This is a test mail from boxwatchr.")
            flash("SMTP saved and a test mail sent to %s." % test_to, "success")
        except notify.NotifyError as e:
            flash("SMTP saved, but the test mail failed: %s" % e, "danger")
    else:
        flash("SMTP settings saved.", "success")
    return redirect(url_for("settings_notifications"))
