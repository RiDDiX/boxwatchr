import re
import threading
from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from boxwatchr import blocklists, config, rspamd_admin
from boxwatchr.database import (
    add_blocklist_source, delete_blocklist_source, get_blocklist_source, get_blocklist_sources,
    get_rules, set_blocklist_source_auth, set_blocklist_source_enabled,
)
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, KEY_MISSING_MESSAGE, _account_name, _utc_to_local, resolve_account_id, check_form_account, logger,
)
from boxwatchr.web.lists import BLOCK_RULE_NAME, flash_list_rules_result

_MAX_NAME = 80
_MAX_URL = 2048
_MAX_AUTH_KEY = 512
_AUTH_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def _in_background(source_id=None):
    threading.Thread(
        target=blocklists.refresh_now, args=(source_id,), daemon=True, name="blocklist-refresh-ui"
    ).start()


def _sources():
    running = blocklists.running_ids()
    # Only whether a key is set ever reaches a page.
    return [dict(row, running=row["id"] in running, auth_key=bool(row["auth_key"]),
                 needs_key="{auth_key}" in row["url"] and not blocklists.feed_auth(row)[0])
            for row in get_blocklist_sources()]


def _render(code=200, form=None):
    account_id = resolve_account_id()
    query = request.args.get("q", "").strip()[:254]
    result = None
    lookup_error = None
    if query:
        value = blocklists.parse_line(query)
        if value is None:
            lookup_error = "'%s' is not an address like user@example.com or a domain like example.com." % query
        else:
            result = blocklists.lookup(value, account_id or None)
    has_block_rule = bool(account_id) and BLOCK_RULE_NAME in {r["name"] for r in get_rules(account_id)}
    return render_template(
        "blocklists.html",
        sources=_sources(),
        busy=blocklists.busy() or request.args.get("refreshing") == "1",
        query=query,
        result=result,
        lookup_error=lookup_error,
        account_id=account_id,
        account_name=_account_name(account_id),
        has_block_rule=has_block_rule,
        rspamd_maps=rspamd_admin.boxwatchr_maps(),
        form=form or {"name": "", "url": "", "kind": "domain", "refresh_hours": 24, "auth_header": "Auth-Key"},
        kinds=blocklists.KINDS,
        show_logout=bool(config.WEB_PASSWORD),
    ), code


@app.route("/blocklists")
@_require_auth
def blocklists_view():
    return _render()


@app.route("/blocklists/status.json")
@_require_auth
def blocklists_status():
    return jsonify({
        "busy": blocklists.busy(),
        "sources": [
            {
                "id": s["id"],
                "name": s["name"],
                "running": s["running"],
                "entry_count": s["entry_count"],
                "last_fetched_at": _utc_to_local(s["last_fetched_at"]),
                "last_status": s["last_status"],
                "last_error": s["last_error"],
            }
            for s in _sources()
        ],
    })


@app.route("/blocklists/add", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_add():
    form = {
        "name": request.form.get("name", "").strip(),
        "url": request.form.get("url", "").strip(),
        "kind": request.form.get("kind", "").strip(),
        "refresh_hours": request.form.get("refresh_hours", "").strip(),
        "auth_header": request.form.get("auth_header", "").strip() or "Auth-Key",
    }
    auth_key = request.form.get("auth_key", "").strip()
    errors = _auth_errors(form["auth_header"], auth_key)
    if not 1 <= len(form["name"]) <= _MAX_NAME:
        errors.append("The name must be 1 to %s characters." % _MAX_NAME)
    if form["kind"] not in blocklists.KINDS:
        errors.append("Pick whether the feed lists sender domains, sender addresses or link hosts.")
    try:
        refresh_hours = int(form["refresh_hours"])
    except ValueError:
        refresh_hours = 0
    if not 1 <= refresh_hours <= 168:
        errors.append("The refresh interval must be 1 to 168 hours.")
    errors += _url_errors(form["url"])
    if errors:
        for error in errors:
            flash(error, "danger")
        return _render(400, form)

    try:
        source_id = add_blocklist_source(form["name"], form["url"], form["kind"], refresh_hours,
                                         auth_header=form["auth_header"], auth_key=auth_key or None)
    except RuntimeError:
        flash(KEY_MISSING_MESSAGE, "danger")
        return _render(400, form)
    logger.info("User added blocklist feed '%s' (%s, %s)", form["name"], form["kind"], form["url"])
    _in_background(source_id)
    flash("Added '%s'. The first download started." % form["name"], "success")
    return redirect(url_for("blocklists_view", refreshing=1))


def _url_errors(url, source_id=None):
    if len(url) > _MAX_URL:
        return ["The URL is longer than %s characters." % _MAX_URL]
    url_error = blocklists.check_url(url)
    if url_error:
        return [url_error]
    if any(s["url"] == url and s["id"] != source_id for s in get_blocklist_sources()):
        return ["A feed with this URL already exists."]
    return []


def _auth_errors(auth_header, auth_key):
    errors = []
    if not _AUTH_HEADER_RE.match(auth_header):
        errors.append("The auth header name may only hold letters, digits and dashes (up to 64).")
    if len(auth_key) > _MAX_AUTH_KEY:
        errors.append("The auth key is longer than %s characters." % _MAX_AUTH_KEY)
    return errors


def _source_or_404(source_id):
    row = get_blocklist_source(source_id)
    if row is None:
        abort(404)
    return row


@app.route("/blocklists/<source_id>/toggle", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_toggle(source_id):
    row = _source_or_404(source_id)
    enabled = not row["enabled"]
    set_blocklist_source_enabled(source_id, enabled)
    logger.info("User %s blocklist feed '%s'", "enabled" if enabled else "disabled", row["name"])
    if enabled and not row["last_fetched_at"]:
        _in_background(source_id)
        flash("Enabled '%s'. The first download started." % row["name"], "success")
        return redirect(url_for("blocklists_view", refreshing=1))
    blocklists.write_maps()
    flash("%s '%s'." % ("Enabled" if enabled else "Disabled", row["name"]), "success")
    return redirect(url_for("blocklists_view"))


@app.route("/blocklists/<source_id>/auth", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_auth(source_id):
    row = _source_or_404(source_id)
    auth_header = request.form.get("auth_header", "").strip() or "Auth-Key"
    auth_key = request.form.get("auth_key", "").strip()
    url = request.form.get("url", "").strip() or row["url"]
    errors = _auth_errors(auth_header, auth_key)
    if url != row["url"]:
        errors += _url_errors(url, source_id)
    if errors:
        for error in errors:
            flash(error, "danger")
        return redirect(url_for("blocklists_view"))
    # A blank key keeps the saved one; removing it is its own checkbox.
    cleared = request.form.get("clear_auth_key") == "1"
    try:
        set_blocklist_source_auth(source_id, auth_header, "" if cleared else auth_key or None, url)
    except RuntimeError:
        flash(KEY_MISSING_MESSAGE, "danger")
        return redirect(url_for("blocklists_view"))
    logger.info("User %s the auth key of blocklist feed '%s' (header %s)",
                "removed" if cleared else "changed" if auth_key else "kept", row["name"], auth_header)
    if url != row["url"]:
        logger.info("User changed the URL of blocklist feed '%s' to %s", row["name"], url)
    flash("Saved the auth settings of '%s'." % row["name"], "success")
    return redirect(url_for("blocklists_view"))


@app.route("/blocklists/<source_id>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_delete(source_id):
    row = _source_or_404(source_id)
    if row["built_in"]:
        flash("Built-in feeds cannot be deleted. Disable it instead.", "danger")
        return redirect(url_for("blocklists_view"))
    delete_blocklist_source(source_id)
    blocklists.write_maps()
    logger.info("User deleted blocklist feed '%s'", row["name"])
    flash("Deleted '%s'." % row["name"], "success")
    return redirect(url_for("blocklists_view"))


@app.route("/blocklists/<source_id>/refresh", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_refresh(source_id):
    row = _source_or_404(source_id)
    _in_background(source_id)
    logger.info("User started a refresh of blocklist feed '%s'", row["name"])
    flash("Refresh of '%s' started." % row["name"], "info")
    return redirect(url_for("blocklists_view", refreshing=1))


@app.route("/blocklists/refresh-all", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_refresh_all():
    _in_background()
    logger.info("User started a refresh of all enabled blocklist feeds")
    flash("Refresh of all enabled feeds started.", "info")
    return redirect(url_for("blocklists_view", refreshing=1))


@app.route("/blocklists/rule", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_create_rule():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        flash("Select an account first; rules belong to one account.", "warning")
        return redirect(url_for("blocklists_view"))
    check_form_account(account_id, _render)
    flash_list_rules_result(account_id)
    return redirect(url_for("blocklists_view"))
