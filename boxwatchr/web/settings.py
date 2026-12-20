import atexit
import importlib.metadata
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from boxwatchr import blocklists, config, database, netcheck, spam
from boxwatchr.detect import common, llm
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
    ("llm_enabled", "Second opinion from an LLM",
     "Sends the main headers and the first 2000 characters of the text to the provider below: "
     "your Ollama URL, OpenAI (Codex) or Anthropic (Claude Code)."),
)
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")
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
    claude_home = os.path.join(config.DATA_DIR, "claude")
    return {
        "flags": [(key, label, hint, config.enabled(key)) for key, label, hint in PROCESSING_FLAGS],
        "retro_scan_days": config.get("retro_scan_days"),
        "llm_provider": config.get("llm_provider"),
        "llm_providers": [(key, llm.NAMES[key]) for key in llm.PROVIDERS],
        "llm_url": config.get("llm_url"),
        "llm_model": config.get("llm_model"),
        "codex_status": llm.cli_status("codex"),
        "claude_status": llm.cli_status("claude"),
        "claude_login": "docker exec -it -u %s:%s -e HOME=%s -e CLAUDE_CONFIG_DIR=%s boxwatchr claude auth login" % (
            os.getuid(), os.getgid(), claude_home, claude_home),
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
    llm_provider = form.get("llm_provider", "ollama")
    if llm_provider not in llm.PROVIDERS:
        errors.append("Select Ollama, Codex or Claude Code as the LLM provider.")
    llm_url = form.get("llm_url", "").strip()
    if llm_url and llm_provider == "ollama":
        try:
            netcheck.require_https(llm_url, userinfo=True)
        except ValueError as e:
            errors.append(str(e))
    llm_model = form.get("llm_model", "").strip()
    if llm_model and not _MODEL_RE.match(llm_model):
        errors.append("The model name must start with a letter or digit and may only contain letters, digits and . _ : / -")
    # Codex and Claude Code use their own default model when none is set.
    if form.get("llm_enabled") == "1" and llm_provider == "ollama" and not (llm_url and llm_model):
        errors.append("The LLM needs a URL and a model.")
    if errors:
        for error in errors:
            flash(error, "danger")
        return settings_page("processing", "settings_processing.html", **_processing_context()), 400

    values = {key: "true" if form.get(key) == "1" else "false" for key, _label, _hint in PROCESSING_FLAGS}
    values.update({"retro_scan_days": str(retro_days), "llm_provider": llm_provider, "llm_url": llm_url,
                   "llm_model": llm_model})
    values.update({key: form.get(key, "").strip() for key, _label in LOOKUP_KEYS})
    previous_abuse_key = config.get("hash_mb_key")
    config.save(values)
    # A blank field keeps a saved key; removing one is its own checkbox.
    cleared = {key: "" for key, _label in LOOKUP_KEYS if form.get("clear_" + key) == "1"}
    if cleared:
        bulk_set_config(cleared)
    if config.get("hash_mb_key") != previous_abuse_key:
        blocklists.shared_auth_changed()
    config.reload()
    logger.info("Processing settings saved")
    flash("Settings saved.", "success")
    return redirect(url_for("settings_group", group="processing"))


# The one pending Codex device sign-in, in memory only: a restart ends it.
_codex_login = {}
_codex_lock = threading.Lock()
CODEX_LOGIN_SECONDS = 900  # the one-time code expires after 15 minutes
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_DEVICE_CODE_RE = re.compile(r"\b[A-Z0-9]{4,}-[A-Z0-9]{4,}\b")
_TEST_HEADERS = "From: Example Shop <orders@shop.example>\nSubject: Your order has shipped"
_TEST_TEXT = "Hello, your order 1042 is on its way and arrives on Friday. Thank you for shopping with us."


def device_code(output):
    """(verification URL, one-time code) from codex login --device-auth output, or None."""
    text = _ANSI_RE.sub("", output)
    url = re.search(r"https://\S+", text)
    code = url and _DEVICE_CODE_RE.search(text, url.end())
    return (url.group(0), code.group(0)) if code else None


def _stop_codex_login():
    """Ends the pending sign-in; call it holding _codex_lock."""
    timer = _codex_login.pop("timer", None)
    if timer is not None:
        timer.cancel()
    proc = _codex_login.pop("proc", None)
    if proc is not None and proc.poll() is None:
        llm.kill_group(proc)


atexit.register(_stop_codex_login)


def _read_codex_login(proc, output):
    for line in proc.stdout:
        if len(output) < 200:
            output.append(line)
    proc.wait()


def _expire_codex_login(proc):
    # Once it has exited, its PID may belong to something else.
    if proc.poll() is None:
        llm.kill_group(proc)


@app.route("/settings/processing/codex-login", methods=["POST"])
@_require_auth
@_require_csrf
def settings_codex_login():
    binary = shutil.which("codex")
    if binary is None:
        return jsonify({"error": "Codex is not installed in this image. Build it with LLM_CLIS=codex."}), 400
    with _codex_lock:
        _stop_codex_login()
        proc = subprocess.Popen([binary, "login", "--device-auth"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
                                cwd=llm.cli_home("codex"), env=llm.cli_env("codex"), start_new_session=True)
        output = []
        reader = threading.Thread(target=_read_codex_login, args=(proc, output), daemon=True)
        reader.start()
        timer = threading.Timer(CODEX_LOGIN_SECONDS, _expire_codex_login, args=(proc,))
        timer.daemon = True
        timer.start()
        _codex_login.update(proc=proc, timer=timer)
    found = None
    for _ in range(100):  # 20 s for the code to appear
        found = device_code("".join(output))
        if found or not reader.is_alive():
            break
        time.sleep(0.2)
    found = found or device_code("".join(output))
    with _codex_lock:
        current = _codex_login.get("proc") is proc
        if current and not found:
            _stop_codex_login()
    if not current:
        return jsonify({"error": "This sign-in was cancelled or replaced by a newer one."}), 409
    if found:
        logger.info("Codex sign-in started")
        return jsonify({"url": found[0], "code": found[1]})
    return jsonify({"error": "Codex did not show a sign-in code: %s" % (llm._error_line("".join(output)) or "no output")}), 502


@app.route("/settings/processing/codex-login")
@_require_auth
def settings_codex_login_state():
    with _codex_lock:
        proc = _codex_login.get("proc")
        code = None if proc is None else proc.poll()
    if proc is not None and code is None:
        return jsonify({"pending": True, "status": ""})
    state = {"pending": False, "status": llm.cli_status("codex")}
    if code:
        state["error"] = "The Codex sign-in did not complete (%s)." % (
            "the code expired" if code < 0 else "exit status %s" % code)
    return jsonify(state)


@app.route("/settings/processing/codex-logout", methods=["POST"])
@_require_auth
@_require_csrf
def settings_codex_logout():
    with _codex_lock:
        _stop_codex_login()
    try:
        ok = llm.cli_run("codex", ["logout"], 15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    logger.info("Codex sign-out %s", "done" if ok else "failed")
    flash("Signed out of Codex." if ok else "Codex could not sign out.", "success" if ok else "danger")
    return redirect(url_for("settings_group", group="processing"))


@app.route("/settings/processing/llm-test", methods=["POST"])
@_require_auth
@_require_csrf
def settings_llm_test():
    """Ask the saved provider about a fixed harmless sample."""
    answer, error = llm.query(_TEST_HEADERS, _TEST_TEXT)
    if error:
        return jsonify({"error": error})
    verdict, reason = llm.parse_answer(answer)
    if not verdict:
        return jsonify({"error": "The answer was not the expected JSON object: %s" % " ".join(answer.split())[:200]})
    common.source_ok("llm")  # a working provider is no longer skipped
    return jsonify({"verdict": verdict, "reason": reason})
