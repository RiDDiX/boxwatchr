from flask import flash, render_template, request, redirect, session, url_for
from boxwatchr import config
from boxwatchr.database import bulk_set_config
from boxwatchr.web.app import app, _require_auth, _require_csrf, _hash_password, _check_password, _days, _LEVELS, logger
from boxwatchr.web.login import _count_attempt, _forget_attempt

@app.route("/config", methods=["GET"])
@_require_auth
def config_page():
    return render_template(
        "config.html",
        levels=_LEVELS,
        log_level=config.LOG_LEVEL,
        dry_run=config.DRYRUN,
        db_prune_days=config.DB_PRUNE_DAYS,
        email_prune_days=config.EMAIL_PRUNE_DAYS,
        check_for_updates=config.CHECK_FOR_UPDATES,
        has_password=bool(config.WEB_PASSWORD),
        show_logout=bool(config.WEB_PASSWORD),
    )

@app.route("/config", methods=["POST"])
@_require_auth
@_require_csrf
def config_save():
    old_password_hash = config.WEB_PASSWORD

    log_level = request.form.get("log_level", "INFO").strip().upper()
    if log_level not in _LEVELS:
        log_level = "INFO"

    db_prune_days = _days(request.form, "db_prune_days")
    email_prune_days = _days(request.form, "email_prune_days")

    dry_run = request.form.get("dry_run") == "true"
    check_for_updates = request.form.get("check_for_updates") != "false"

    disable_password = request.form.get("disable_password") == "1"
    new_web_password_raw = request.form.get("web_password", "")
    if (disable_password or new_web_password_raw) and old_password_hash:
        # Same limiter as the login form, or this is a second guessing oracle.
        attempt = _count_attempt()
        if attempt is None:
            logger.warning("Password change rate limit exceeded for %s", request.remote_addr)
            flash("Too many failed attempts. Try again in a minute. Nothing was saved.", "danger")
            return config_page(), 429
        if not _check_password(request.form.get("current_password", ""), old_password_hash):
            flash("Current password is incorrect. Nothing was saved.", "danger")
            return redirect(url_for("config_page"))
        _forget_attempt(attempt)

    if disable_password:
        web_password_stored = ""
    elif new_web_password_raw:
        web_password_stored = _hash_password(new_web_password_raw)
    else:
        web_password_stored = config.WEB_PASSWORD

    bulk_set_config({
        "log_level": log_level,
        "dry_run": "true" if dry_run else "false",
        "web_password": web_password_stored,
        "db_prune_days": str(db_prune_days),
        "email_prune_days": str(email_prune_days),
        "check_for_updates": "true" if check_for_updates else "false",
    })

    config.reload()

    if web_password_stored != old_password_hash:
        session.clear()
        if web_password_stored:
            return redirect(url_for("login"))
    flash("Settings saved.", "success")
    return redirect(url_for("config_page"))
