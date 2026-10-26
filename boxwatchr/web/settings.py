import importlib.metadata
import os
import platform
import re
import sqlite3
from urllib.parse import urlsplit
from flask import abort, flash, redirect, render_template, request, url_for
from boxwatchr import config, database, spam
from boxwatchr.database import bulk_set_config, get_config
from boxwatchr.web.app import app, _require_auth, _require_csrf, _days, _LEVELS, APP_VERSION, logger

GROUPS = (
    ("general", "General", "bi-sliders"),
    ("processing", "Processing", "bi-cpu"),
    ("protection", "Protection", "bi-shield-check"),
    ("notifications", "Notifications", "bi-bell"),
    ("security", "Security", "bi-lock"),
    ("maintenance", "Maintenance", "bi-tools"),
    ("about", "About", "bi-info-circle"),
)

# Opt-in detection switches on the Processing page: (config key, label, help).
PROCESSING_FLAGS = (
    ("shadow_mode_global", "Shadow mode for every account",
     "Rules are evaluated and recorded but nothing is moved, flagged or learned."),
    ("create_missing_folders", "Create missing folders",
     "A rule or preset that moves mail to a folder the server does not have gets the folder created "
     "when the watcher connects. Off: such rules are skipped until the folder exists."),
    ("nrd_enabled", "Domain age lookups (RDAP)",
     "Asks rdap.org when a sender domain was registered. Sends the domain name out."),
    ("geo_enabled", "Sending country and network",
     "Team Cymru DNS lookup of the first public IP in the Received headers."),
    ("hash_lookup_enabled", "Attachment hash lookups",
     "Sends the SHA-256 of attachments (never the files) to CIRCL hashlookup and MalwareBazaar."),
    ("ocr_enabled", "Text in images (OCR)", "Needs an image built with WITH_OCR=true."),
    ("llm_enabled", "Second opinion from a local LLM", "Sends subject and body text to the URL below."),
)
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,100}$")
# Optional API keys for the attachment hash lookups: (config key, label).
LOOKUP_KEYS = (("hash_vt_key", "VirusTotal API key"), ("hash_mb_key", "abuse.ch Auth-Key (MalwareBazaar, URLhaus, ThreatFox)"))


def settings_page(group, template, **context):
    return render_template(template, groups=GROUPS, group=group, **context)


def _general_context():
    return {
        "levels": _LEVELS,
        "log_level": config.LOG_LEVEL,
        "dry_run": config.DRYRUN,
        "db_prune_days": config.DB_PRUNE_DAYS,
        "email_prune_days": config.EMAIL_PRUNE_DAYS,
        "check_for_updates": config.CHECK_FOR_UPDATES,
        "baseline_new_accounts": config.BASELINE_NEW_ACCOUNTS,
    }


def _processing_context():
    return {
        "flags": [(key, label, hint, config.enabled(key)) for key, label, hint in PROCESSING_FLAGS],
        "retro_scan_days": config.get("retro_scan_days"),
        "llm_url": config.get("llm_url"),
        "llm_model": config.get("llm_model"),
        "lookup_keys": [(key, label, bool(get_config(key, ""))) for key, label in LOOKUP_KEYS],
    }


def _package_rows():
    """Installed versions and licenses of the packages in requirements.txt."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "requirements.txt")
    rows = []
    try:
        with open(path) as f:
            names = [re.split(r"[=<>;\s]", line.strip(), maxsplit=1)[0] for line in f
                     if line.strip() and not line.startswith("#")]
    except OSError:
        names = []
    for name in names:
        try:
            meta = importlib.metadata.metadata(name)
        except importlib.metadata.PackageNotFoundError:
            continue
        classifiers = [c.rsplit(" :: ", 1)[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
        license_name = (meta.get("License-Expression") or ", ".join(classifiers)
                        or (meta.get("License") or "").strip().split("\n")[0][:60] or "see package")
        rows.append({"name": meta["Name"], "version": meta["Version"], "license": license_name})
    return rows


def _about_context():
    return {
        "versions": [
            ("boxwatchr", APP_VERSION),
            ("rspamd", spam.get_version() or "not reachable"),
            ("Python", platform.python_version()),
            ("SQLite", sqlite3.sqlite_version),
            ("Database schema", "v%s" % database.CURRENT_VERSION),
        ],
        "vendored": [
            ("Bootstrap", "5.3.3", "MIT", "static/vendor/bootstrap/"),
            ("Bootstrap Icons", "1.11.3", "MIT", "static/vendor/bootstrap-icons/"),
            ("Chart.js", "4", "MIT", "static/vendor/chartjs/"),
        ],
        "packages": _package_rows(),
    }


_CONTEXTS = {
    "general": ("settings_general.html", _general_context),
    "processing": ("settings_processing.html", _processing_context),
    "protection": ("settings_protection.html", dict),
    "about": ("about.html", _about_context),
}


@app.route("/settings")
@_require_auth
def settings_index():
    return redirect(url_for("settings_group", group="general"))


@app.route("/config")
@_require_auth
def config_page():
    return redirect(url_for("settings_group", group="general"))


@app.route("/about")
@_require_auth
def about_redirect():
    return redirect(url_for("settings_group", group="about"))


@app.route("/settings/<group>")
@_require_auth
def settings_group(group):
    if group not in _CONTEXTS:
        abort(404)
    template, context = _CONTEXTS[group]
    return settings_page(group, template, **context())


def save_general(form):
    log_level = form.get("log_level", "INFO").strip().upper()
    bulk_set_config({
        "log_level": log_level if log_level in _LEVELS else "INFO",
        "dry_run": "true" if form.get("dry_run") == "true" else "false",
        "db_prune_days": str(_days(form, "db_prune_days")),
        "email_prune_days": str(_days(form, "email_prune_days")),
        "check_for_updates": "false" if form.get("check_for_updates") == "false" else "true",
        "baseline_new_accounts": "false" if form.get("baseline_new_accounts") == "false" else "true",
    })
    config.reload()
    from boxwatchr.web.maintenance import apply_module_levels
    apply_module_levels()


@app.route("/settings/general", methods=["POST"])
@_require_auth
@_require_csrf
def settings_general_save():
    save_general(request.form)
    logger.info("General settings saved")
    flash("Settings saved.", "success")
    return redirect(url_for("settings_group", group="general"))


@app.route("/config", methods=["POST"])
@_require_auth
@_require_csrf
def config_save():
    # general settings and, optionally, the password
    if request.form.get("web_password") or request.form.get("disable_password") == "1":
        from boxwatchr.web.security import change_password
        response = change_password(request.form, url_for("settings_group", group="general"))
        if response is not None:
            return response
    save_general(request.form)
    flash("Settings saved.", "success")
    return redirect(url_for("settings_group", group="general"))


@app.route("/settings/processing", methods=["POST"])
@_require_auth
@_require_csrf
def settings_processing_save():
    form = request.form
    errors = []
    try:
        retro_days = int(form.get("retro_scan_days", "7"))
        if not 0 <= retro_days <= 365:
            raise ValueError
    except ValueError:
        errors.append("Retro-scan days must be a number from 0 to 365.")
        retro_days = 7
    llm_url = form.get("llm_url", "").strip()
    if llm_url and (urlsplit(llm_url).scheme not in ("http", "https") or not urlsplit(llm_url).hostname):
        errors.append("The LLM URL must start with http:// or https://.")
    llm_model = form.get("llm_model", "").strip()
    if llm_model and not _MODEL_RE.match(llm_model):
        errors.append("The model name may only contain letters, digits and . _ : / -")
    if form.get("llm_enabled") == "1" and not (llm_url and llm_model):
        errors.append("The LLM needs a URL and a model.")
    if errors:
        for error in errors:
            flash(error, "danger")
        return settings_page("processing", "settings_processing.html", **_processing_context()), 400

    values = {key: "true" if form.get(key) == "1" else "false" for key, _label, _hint in PROCESSING_FLAGS}
    values.update({"retro_scan_days": str(retro_days), "llm_url": llm_url, "llm_model": llm_model})
    values.update({key: form.get(key, "").strip() for key, _label in LOOKUP_KEYS})
    config.save(values)
    # A blank field keeps a saved key; removing one is its own checkbox.
    cleared = {key: "" for key, _label in LOOKUP_KEYS if form.get("clear_" + key) == "1"}
    if cleared:
        bulk_set_config(cleared)
    config.reload()
    logger.info("Processing settings saved")
    flash("Settings saved.", "success")
    return redirect(url_for("settings_group", group="processing"))
