import re
import threading
from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from boxwatchr import blocklists, config, netcheck, rspamd_admin
from boxwatchr.database import (
    add_blocklist_source, delete_blocklist_source, get_blocklist_source, get_blocklist_sources,
    get_rules, set_blocklist_source_auth, set_blocklist_sources_enabled,
)
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, KEY_MISSING_MESSAGE, _account_name, _utc_to_local, resolve_account_id, check_form_account, logger,
)
from boxwatchr.web.lists import BLOCK_RULE_NAME, flash_list_rules_result

_MAX_NAME = 80
_MAX_URL = 2048
_MAX_AUTH_KEY = 512
_AUTH_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def _in_background(source_id=None, *, due=False):
    threading.Thread(
        target=blocklists.refresh_due if due else blocklists.refresh_now,
        args=() if due else (source_id,), daemon=True, name="blocklist-refresh-ui"
    ).start()


def _sources():
    running = blocklists.running_ids()
    notes = {s["id"]: s["note"] for s in blocklists.BUILT_IN_SOURCES}
    sources = []
    # Only whether a key is set ever reaches a page.
    for row in sorted(get_blocklist_sources(), key=lambda s: s["id"] != blocklists.RECOMMENDED_ID):
        source_id = row["id"]
        needs_key = blocklists.needs_key(row)
        pending = row["last_status"] == "pending verification" or (
            "{auth_key}" in row["url"] and not row["last_fetched_at"] and not row["last_error"])
        status = row["last_status"] or "Not downloaded"
        if needs_key:
            status = "Needs an auth key"
        elif pending:
            status = "Pending successful download"
        sources.append(dict(row, running=source_id in running, auth_key=bool(row["auth_key"]),
                            needs_key=needs_key, pending=pending, display_status=status, note=notes.get(source_id, ""),
                            legacy=source_id in blocklists.LEGACY_IDS, recommended=source_id == blocklists.RECOMMENDED_ID))
    return sources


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
                "display_status": s["display_status"],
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
        download = blocklists.preview(dict(form, auth_key=None), auth_key)
        add_blocklist_source(form["name"], form["url"], form["kind"], refresh_hours, enabled=False,
                             auth_header=form["auth_header"], auth_key=auth_key or None, download=download)
    except (blocklists.FetchError, ValueError) as e:
        flash(str(e), "danger")
        return _render(400, form)
    except RuntimeError:
        flash(KEY_MISSING_MESSAGE, "danger")
        return _render(400, form)
    logger.info("User previewed blocklist feed '%s' (%s)", form["name"], form["kind"])
    flash("Previewed '%s' with the %s parser. Found %s usable entries%s. Saved disabled."
          % (form["name"], form["kind"], format(len(download[0]), ","),
             " (entry limit reached)" if download[2] == "truncated" else ""), "success")
    return redirect(url_for("blocklists_view", _anchor="feed-catalog"))


def _url_errors(url, source_id=None):
    if len(url) > _MAX_URL:
        return ["The URL is longer than %s characters." % _MAX_URL]
    url_error = blocklists.check_url(url, userinfo=True)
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


@app.route("/blocklists/apply", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_apply():
    presented = set(request.form.getlist("source_id"))
    selected = set(request.form.getlist("enabled"))
    if not selected <= presented:
        abort(400)
    desired = {}
    first_download = False
    for row in get_blocklist_sources():
        source_id = row["id"]
        if source_id not in presented:
            continue
        enabled = source_id in selected
        if enabled and not row["enabled"]:
            if blocklists.needs_key(row):
                flash("Set an auth key for '%s' before enabling it." % row["name"], "danger")
                return _render(400)
            if not row["last_fetched_at"] or row["last_status"] == "pending verification":
                first_download = True
                blocklists.clear_retry(source_id)
        desired[source_id] = enabled
    set_blocklist_sources_enabled(desired)
    blocklists.write_maps()
    if first_download:
        _in_background(due=True)
    logger.info("User applied blocklist feed selections")
    flash("Saved feed selections for future scans.", "success")
    return redirect(url_for("blocklists_view", refreshing=1 if first_download else None, _anchor="feed-catalog"))


@app.route("/blocklists/<source_id>/auth", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_auth(source_id):
    row = _source_or_404(source_id)
    auth_header = request.form.get("auth_header", "").strip() or "Auth-Key"
    auth_key = request.form.get("auth_key", "").strip()
    url = request.form.get("url", "").strip() or row["url"]
    errors = _auth_errors(auth_header, auth_key)
    errors += _url_errors(url, source_id)
    if errors:
        for error in errors:
            flash(error, "danger")
        return redirect(url_for("blocklists_view"))
    key = "" if request.form.get("clear_auth_key") == "1" else auth_key or None
    changed_url = url != row["url"]
    if changed_url and row["auth_key"] and key is None:
        try:
            same_origin = (netcheck.https_origin(netcheck.require_https(row["url"], userinfo=True))
                           == netcheck.https_origin(netcheck.require_https(url, userinfo=True)))
        except ValueError:
            same_origin = False
        if not same_origin:
            flash("Enter or remove the saved key when changing the feed host or port.", "danger")
            return redirect(url_for("blocklists_view", _anchor="feed-catalog"))
    try:
        download = blocklists.preview(dict(row, url=url, auth_header=auth_header), key) if changed_url else None
        saved = set_blocklist_source_auth(source_id, auth_header, key, url if changed_url else None,
                                          expected=row, download=download)
    except (blocklists.FetchError, ValueError) as e:
        flash("Could not validate the replacement feed. The previous source is still configured. %s" % e, "danger")
        return redirect(url_for("blocklists_view", _anchor="feed-catalog"))
    except RuntimeError:
        flash(KEY_MISSING_MESSAGE, "danger")
        return redirect(url_for("blocklists_view"))
    if not saved:
        flash("'%s' changed while this form was being saved. Review its current settings and try again." % row["name"],
              "warning")
        return redirect(url_for("blocklists_view", _anchor="feed-catalog"))
    blocklists.clear_retry(source_id)
    if changed_url:
        blocklists.write_maps()
    current = get_blocklist_source(source_id)
    verifying = current and current["enabled"] and current["last_status"] == "pending verification" and not blocklists.needs_key(current)
    if verifying:
        _in_background(source_id)
    logger.info("User saved settings for blocklist feed '%s'", row["name"])
    flash("Saved settings for '%s'." % row["name"], "success")
    return redirect(url_for("blocklists_view", refreshing=1 if verifying else None, _anchor="feed-catalog"))


@app.route("/blocklists/<source_id>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def blocklists_delete(source_id):
    row = get_blocklist_source(source_id)
    if row is not None and row["built_in"]:
        flash("Built-in feeds cannot be deleted. Disable it instead.", "danger")
    elif row is not None and delete_blocklist_source(source_id):
        blocklists.clear_retry(source_id)
        blocklists.write_maps()
        logger.info("User deleted blocklist feed '%s'", row["name"])
        flash("Deleted '%s'." % row["name"], "success")
    return redirect(url_for("blocklists_view", _anchor="feed-catalog"))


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
