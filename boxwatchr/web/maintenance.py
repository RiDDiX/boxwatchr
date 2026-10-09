import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from flask import flash, redirect, render_template, request, send_file, url_for
from boxwatchr import config, database
from boxwatchr.database import get_config, set_config
from boxwatchr.web import version
from boxwatchr.web.app import app, _require_auth, _require_csrf, _check_csrf, _LEVELS, APP_VERSION, logger
from boxwatchr.web.settings import GROUPS

MAX_RESTORE_BYTES = 1024 * 1024 * 1024
RESTORE_WORD = "RESTORE"


def _module_names():
    return sorted(name for name in logging.Logger.manager.loggerDict if name.startswith("boxwatchr"))


def module_levels():
    try:
        levels = json.loads(get_config("log_levels", "{}") or "{}")
    except (ValueError, sqlite3.Error):
        return {}
    return {k: v for k, v in levels.items() if v in _LEVELS} if isinstance(levels, dict) else {}


def apply_module_levels():
    """Per-module log levels on top of the global one.

    config.reload() resets every handler to the global level, so callers
    that reload re-apply this; a module set louder than the global level
    falls back to it until the next apply (quieter ones stick, they live on
    the logger itself).
    """
    for name, level in module_levels().items():
        log = logging.getLogger(name)
        log.setLevel(level)
        for handler in log.handlers:
            handler.setLevel(level)


def _db_size():
    try:
        return os.path.getsize(database.DB_PATH)
    except OSError:
        return 0


def _update_info():
    latest = version._latest() if config.CHECK_FOR_UPDATES else None
    return {"enabled": config.CHECK_FOR_UPDATES, "current": APP_VERSION, "latest": latest[0] if latest else None,
            "available": bool(latest) and _newer(latest[0], APP_VERSION)}


def _newer(latest, current):
    try:
        return tuple(int(x) for x in latest.split(".")) > tuple(int(x) for x in current.split("."))
    except ValueError:
        return False


def render_maintenance(code=200, **extra):
    overrides = module_levels()
    context = {
        "groups": GROUPS,
        "group": "maintenance",
        "modules": [(name, overrides.get(name, "")) for name in _module_names()],
        "levels": _LEVELS,
        "global_level": config.LOG_LEVEL,
        "db_size": _db_size(),
        "update": _update_info(),
        "can_restart": bool(config.SUPERVISOR_PASSWORD),
        "restore_word": RESTORE_WORD,
    }
    context.update(extra)
    return render_template("maintenance.html", **context), code


@app.route("/settings/maintenance")
@_require_auth
def settings_maintenance():
    return render_maintenance()


@app.route("/settings/maintenance/backup", methods=["POST"])
@_require_auth
@_require_csrf
def maintenance_backup():
    from boxwatchr import backup
    fd, path = tempfile.mkstemp(prefix="backup-", suffix=".tar.gz", dir=config.DATA_DIR)
    os.close(fd)
    try:
        backup.create(path, include_bayes=request.form.get("include_bayes") == "1",
                      include_key=request.form.get("include_key") == "1")
    except Exception as e:
        os.unlink(path)
        logger.error("Backup failed: %s", e)
        flash("The backup failed: %s" % e, "danger")
        return redirect(url_for("settings_maintenance"))
    logger.info("Backup downloaded (%s bytes)", os.path.getsize(path))
    # The open file outlives its name, so nothing is left behind in DATA_DIR.
    archive = open(path, "rb")  # noqa: SIM115 - send_file closes it
    os.unlink(path)
    return send_file(archive, mimetype="application/gzip", as_attachment=True,
                     download_name="boxwatchr-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S"))


# Not @_require_csrf: the limit has to go up before anything reads the form.
@app.route("/settings/maintenance/restore", methods=["POST"])
@_require_auth
def maintenance_restore():
    request.max_content_length = MAX_RESTORE_BYTES
    _check_csrf()
    if request.form.get("confirm", "").strip() != RESTORE_WORD:
        flash("Type %s to confirm. Nothing was restored." % RESTORE_WORD, "danger")
        return render_maintenance(400)
    upload = request.files.get("backup")
    if upload is None or not upload.filename:
        flash("Choose a backup file.", "danger")
        return render_maintenance(400)
    from boxwatchr import backup
    fd, path = tempfile.mkstemp(prefix="restore-", suffix=".tar.gz", dir=config.DATA_DIR)
    os.close(fd)
    try:
        upload.save(path)
        result = backup.restore(path)
    except Exception as e:
        logger.error("Restore failed: %s", e)
        flash("The restore failed, nothing was changed: %s" % e, "danger")
        return render_maintenance(400)
    finally:
        if os.path.exists(path):
            os.unlink(path)
    logger.warning("Backup restored from %s; restart pending", upload.filename)
    return render_maintenance(restored=result)


@app.route("/settings/maintenance/restart", methods=["POST"])
@_require_auth
@_require_csrf
def maintenance_restart():
    if not config.SUPERVISOR_PASSWORD:
        flash("A restart only works inside the boxwatchr container. Restart the container instead.", "warning")
        return redirect(url_for("settings_maintenance"))
    from boxwatchr import supervisor
    # Give this response time to leave before the process goes away.
    threading.Timer(1.0, supervisor.restart, ("boxwatchr",)).start()
    logger.warning("Restart requested from the dashboard")
    flash("boxwatchr is restarting. Reload the page in half a minute.", "info")
    return redirect(url_for("settings_maintenance"))


@app.route("/settings/maintenance/vacuum", methods=["POST"])
@_require_auth
@_require_csrf
def maintenance_vacuum():
    before = _db_size()
    try:
        with database.db_connection() as conn:
            conn.execute("VACUUM")
            conn.execute("PRAGMA optimize")
    except sqlite3.Error as e:
        logger.warning("VACUUM failed: %s", e)
        flash("Compacting failed (%s). Try again when no scan is running." % e, "danger")
        return redirect(url_for("settings_maintenance"))
    after = _db_size()
    logger.info("Database compacted from %s to %s bytes", before, after)
    flash("Database compacted: %.1f MB to %.1f MB." % (before / 1048576, after / 1048576), "success")
    return redirect(url_for("settings_maintenance"))


@app.route("/settings/maintenance/log-levels", methods=["POST"])
@_require_auth
@_require_csrf
def maintenance_log_levels():
    known = set(_module_names())
    levels = {name[6:]: value for name, value in request.form.items()
              if name.startswith("level:") and name[6:] in known and value in _LEVELS}
    previous = module_levels()
    set_config("log_levels", json.dumps(levels, sort_keys=True))
    # Modules taken off the list go back to the global level.
    for name in set(previous) - set(levels):
        log = logging.getLogger(name)
        log.setLevel(logging.DEBUG)
        for handler in log.handlers:
            handler.setLevel(config.LOG_LEVEL)
    apply_module_levels()
    logger.info("Per-module log levels saved: %s", levels or "none")
    flash("Log levels saved.", "success")
    return redirect(url_for("settings_maintenance"))


@app.route("/settings/maintenance/update-check", methods=["POST"])
@_require_auth
@_require_csrf
def maintenance_update_check():
    with version._cache_lock:
        version._cache["expires"] = 0.0
    version._latest()
    flash("Asked GitHub for the latest release. Reload in a few seconds.", "info")
    return redirect(url_for("settings_maintenance"))


try:
    apply_module_levels()
except Exception as e:  # the database may not be there yet
    logger.debug("Per-module log levels not applied: %s", e)
