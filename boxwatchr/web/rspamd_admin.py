import re
from flask import flash, redirect, render_template, request, url_for
from boxwatchr import config, netcheck, rspamd_admin
from boxwatchr.web.app import app, _require_auth, _require_csrf, logger

_NUMBER_FIELDS = ("reject", "add_header", "greylist", "min_learns", "spam_threshold", "ham_threshold")
# The file content may not include other files or scripts.
_FORBIDDEN_CONTENT = re.compile(r"\.(?:try_)?include|\.load|\.inherit|\.priority|lua_script|rspamd_config",
                                re.IGNORECASE)

# Saved secrets are never sent back to the browser; an empty field keeps them.
_SECRET_KEYS = ("apikey", "auth_string")


def _antivirus_form(form):
    """Antivirus settings from the form, checked by rspamd_admin.save_settings."""
    stored = rspamd_admin.load_settings()["antivirus"]
    av = {}
    for scanner, defaults in rspamd_admin.ANTIVIRUS_DEFAULTS.items():
        entry = {}
        for key, default in defaults.items():
            name = "av_%s_%s" % (scanner, key)
            if isinstance(default, bool):
                entry[key] = form.get(name) == "1"
                continue
            entry[key] = form.get(name, "").strip()
            if not entry[key] and key in _SECRET_KEYS:
                entry[key] = stored[scanner][key]
        av[scanner] = entry
    return av


def _secret_hint(value):
    """Placeholder for a saved secret: never the secret itself, at most its last four characters."""
    if not value:
        return ""
    return "saved, ends in ...%s" % value[-4:] if len(value) >= 12 else "saved"


def _render(code=200, settings=None, errors=(), result=None, editor=None):
    saved = rspamd_admin.load_settings()
    return render_template(
        "rspamd.html",
        status=rspamd_admin.get_status(),
        dns_ok=netcheck.dns_status(),
        settings=settings or saved,
        secret_hints={"%s_%s" % (scanner, key): _secret_hint(value)
                      for scanner, entry in saved["antivirus"].items()
                      for key, value in entry.items() if key in _SECRET_KEYS},
        icap_products=rspamd_admin.ICAP_PRODUCTS,
        rbl_names=[name for name in rspamd_admin.RBL_NAMES if name != "DBL"],
        legacy_dbl=saved["dbl_mode"] == "preserve",
        foreign_rbl=rspamd_admin.foreign_rbl_file(),
        files=rspamd_admin.list_custom_files(),
        local_d=config.RSPAMD_LOCAL_D,
        errors=errors,
        result=result,
        editor=editor,
        can_restart=rspamd_admin.can_restart(),
        max_file_kb=rspamd_admin.MAX_CUSTOM_FILE // 1024,
        show_logout=bool(config.WEB_PASSWORD),
    ), code


def _result(title, ok, output):
    return {"title": title, "ok": ok, "output": output}


@app.route("/rspamd")
@_require_auth
def rspamd_view():
    editor = None
    name = request.args.get("edit", "").strip()
    if request.args.get("new") == "1":
        editor = {"name": "", "content": "", "new": True}
    elif name:
        try:
            content = rspamd_admin.read_custom_file(name)
        except ValueError as e:
            flash(str(e), "danger")
            return redirect(url_for("rspamd_view"))
        if content is None:
            flash("%s does not exist." % name, "warning")
            return redirect(url_for("rspamd_view"))
        editor = {"name": name, "content": content, "new": False}
    return _render(editor=editor)


@app.route("/rspamd/settings", methods=["POST"])
@_require_auth
@_require_csrf
def rspamd_settings_save():
    raw = {key: request.form.get(key, "").strip() for key in _NUMBER_FIELDS}
    raw["autolearn"] = request.form.get("autolearn") == "1"
    raw["check_balance"] = request.form.get("check_balance") == "1"
    enabled = set(request.form.getlist("rbl"))
    raw["disabled_rbls"] = [name for name in rspamd_admin.RBL_NAMES if name != "DBL" and name not in enabled]
    raw["dbl_mode"] = request.form.get("dbl_mode", rspamd_admin.load_settings()["dbl_mode"])
    raw["antivirus"] = _antivirus_form(request.form)

    ok, errors, output = rspamd_admin.save_settings(raw)
    if not ok:
        result = _result("Configuration test", False, output) if output else None
        return _render(400, settings=raw, errors=errors, result=result)
    for name in rspamd_admin.foreign_scanner_files():
        flash("%s in local.d was not written by boxwatchr, so it was left alone. The scanners on this page "
              "are not used until you remove it." % name, "warning")
    if rspamd_admin.foreign_rbl_file():
        flash("The hand-written rbl.conf controls DNS block lists.", "warning")
    if not rspamd_admin.configtest_available():
        flash("Settings saved. %s" % output, "warning")
    else:
        flash("Settings saved and the configuration test passed. Apply them by restarting rspamd.", "success")
    return redirect(url_for("rspamd_view"))


@app.route("/rspamd/test", methods=["POST"])
@_require_auth
@_require_csrf
def rspamd_test():
    ok, output = rspamd_admin.configtest()
    return _render(result=_result("Configuration test", ok, output))


@app.route("/rspamd/apply", methods=["POST"])
@_require_auth
@_require_csrf
def rspamd_apply():
    ok, output = rspamd_admin.apply()
    logger.info("User applied the rspamd configuration: %s", "restarted" if ok else "not restarted")
    return _render(result=_result("Apply (restart rspamd)", ok, output))


@app.route("/rspamd/files", methods=["POST"])
@_require_auth
@_require_csrf
def rspamd_file_save():
    name = request.form.get("name", "").strip()
    content = request.form.get("content", "")
    editor = {"name": name, "content": content, "new": request.form.get("new") == "1"}
    forbidden = _FORBIDDEN_CONTENT.search(content)
    if forbidden:
        return _render(400, errors=["Custom files can't use %s. Lua code and includes are not allowed here." %
                                    forbidden.group(0)], editor=editor)
    try:
        ok, output = rspamd_admin.write_custom_file(name, content)
    except ValueError as e:
        return _render(400, errors=[str(e)], editor=editor)
    except OSError as e:
        logger.error("Could not write rspamd file %s: %s", name, e)
        return _render(400, errors=["Could not write %s: %s" % (name, e)], editor=editor)
    if not ok:
        return _render(400, errors=["rspamd rejected %s, so the previous version was kept." % name],
                       result=_result("Configuration test", False, output), editor=editor)
    flash("Saved %s. Restart rspamd (Apply) to use it." % name, "success")
    return redirect(url_for("rspamd_view"))


@app.route("/rspamd/files/<name>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def rspamd_file_delete(name):
    try:
        rspamd_admin.delete_custom_file(name)
    except ValueError as e:
        flash(str(e), "danger")
    except FileNotFoundError:
        flash("%s does not exist." % name, "warning")
    except OSError as e:
        logger.error("Could not delete rspamd file %s: %s", name, e)
        flash("Could not delete %s: %s" % (name, e), "danger")
    else:
        flash("Deleted %s. Restart rspamd (Apply) to drop it." % name, "success")
    return redirect(url_for("rspamd_view"))
