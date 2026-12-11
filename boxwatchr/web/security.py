import hashlib
from flask import abort, flash, redirect, render_template, request, session, url_for
from boxwatchr import config, oauth2, oidc, sessions, totp
from boxwatchr.database import bulk_set_config, get_all_accounts, get_config, set_config
from boxwatchr.web.app import app, _require_auth, _require_csrf, _hash_password, _check_password, logger
from boxwatchr.web.login import _count_attempt, _forget_attempt
from boxwatchr.web.settings import GROUPS

_SCOPE_LABELS = {
    "report": "report: POST /api/report for one account",
    "read": "read: stats and search",
    "admin": "admin: /api/stats, /api/search and /api/report",
}


def _session_key(row_id):
    # The page never shows a stored id, only a short hash of it.
    return hashlib.sha256(row_id.encode("utf-8")).hexdigest()[:16]


def _oidc_redirect_uri():
    for rule in app.url_map.iter_rules():
        if "oidc" in rule.rule and "callback" in rule.rule:
            return request.host_url.rstrip("/") + rule.rule
    return ""


def render_security(code=200, **extra):
    current = sessions.key(session.get("sid") or "")
    rows = []
    for row in sessions.list():
        row["key"] = _session_key(row["id"])
        row["current"] = row["id"] == current
        del row["id"]
        rows.append(row)
    accounts = {a["id"]: a["name"] for a in get_all_accounts()}
    tokens = sessions.list_tokens()
    for token in tokens:
        token["account_name"] = accounts.get(token["account_id"], "") if token["account_id"] else ""
    context = {
        "groups": GROUPS,
        "group": "security",
        "has_password": bool(config.WEB_PASSWORD),
        "totp_enabled": totp.enabled(),
        "totp_broken": totp.secret_unreadable(),
        "recovery_left": totp.recovery_codes_left() if totp.enabled() else 0,
        "oidc": {key: config.get("oidc_" + key) for key in ("issuer", "client_id", "allowed_emails")},
        "oidc_secret_saved": bool(get_config("oidc_client_secret", "")),
        "oidc_redirect_uri": _oidc_redirect_uri(),
        "oauth_apps": {provider: {"label": metadata["label"], "client_id": config.get("oauth_%s_client_id" % provider),
                                  "secret_saved": bool(get_config("oauth_%s_client_secret" % provider, ""))}
                       for provider, metadata in oauth2.PROVIDERS.items()},
        "oauth_tenant": config.get("oauth_microsoft_tenant"),
        "oauth_redirect_uri": request.host_url.rstrip("/") + "/oauth2/callback",
        "sessions": rows,
        "tokens": tokens,
        "scopes": _SCOPE_LABELS,
        "accounts": accounts,
    }
    context.update(extra)
    return render_template("security.html", **context), code


@app.route("/settings/security")
@_require_auth
def settings_security():
    return render_security()


def change_password(form, back_url):
    """Apply a password change from form. Returns the response to send when
    the change was refused or ended this session, None when the caller can go on."""
    old_hash = config.WEB_PASSWORD
    disable = form.get("disable_password") == "1"
    new_password = form.get("web_password", "")
    if not (disable or new_password):
        flash("Enter a new password.", "warning")
        return redirect(back_url)
    if old_hash:
        # Same limiter as the login form, or this is a second guessing oracle.
        attempt = _count_attempt()
        if attempt is None:
            logger.warning("Password change rate limit exceeded for %s", request.remote_addr)
            flash("Too many failed attempts. Try again in a minute. Nothing was saved.", "danger")
            return render_security(429)
        if not _check_password(form.get("current_password", ""), old_hash):
            flash("Current password is incorrect. Nothing was saved.", "danger")
            return redirect(back_url)
        _forget_attempt(attempt)
    stored = "" if disable else _hash_password(new_password)
    set_config("web_password", stored)
    if disable:
        totp.disable()
    config.reload()
    # A new password ends every session, this one included.
    for row in sessions.list():
        sessions.revoke_id(row["id"])
    session.clear()
    logger.info("Web password %s", "removed" if disable else "changed")
    if stored:
        return redirect(url_for("login"))
    return None


@app.route("/settings/security/password", methods=["POST"])
@_require_auth
@_require_csrf
def settings_security_password():
    back = url_for("settings_security")
    response = change_password(request.form, back)
    if response is not None:
        return response
    flash("Password protection removed.", "success")
    return redirect(back)


def _totp_setup(code=200):
    secret = session.get("totp_pending")
    if not secret:
        return redirect(url_for("settings_security"))
    uri = totp.provision_uri(secret)
    return render_security(code, totp_secret=secret, totp_qr=totp.qr_svg(uri))


@app.route("/settings/security/totp/start", methods=["POST"])
@_require_auth
@_require_csrf
def settings_totp_start():
    if not config.WEB_PASSWORD:
        flash("Set a web password first; two-factor login is a second step after it.", "warning")
        return redirect(url_for("settings_security"))
    if totp.enabled():
        flash("Two-factor login is already on.", "info")
        return redirect(url_for("settings_security"))
    session["totp_pending"] = totp.new_secret()
    return _totp_setup()


@app.route("/settings/security/totp/enable", methods=["POST"])
@_require_auth
@_require_csrf
def settings_totp_enable():
    secret = session.get("totp_pending")
    if not secret:
        flash("Start the setup again.", "warning")
        return redirect(url_for("settings_security"))
    codes = totp.enable(secret, request.form.get("code", ""))
    if codes is None:
        flash("That code did not match. Check the clock on your phone and try the next code.", "danger")
        return _totp_setup(400)
    session.pop("totp_pending", None)
    logger.info("Two-factor login enabled")
    flash("Two-factor login is on. Store the recovery codes now; they are shown only once.", "success")
    return render_security(recovery_codes=codes)


@app.route("/settings/security/totp/<action>", methods=["POST"])
@_require_auth
@_require_csrf
def settings_totp_change(action):
    if action not in ("disable", "recovery"):
        abort(404)
    if not totp.enabled():
        return redirect(url_for("settings_security"))
    if not totp.verify(request.form.get("code", "")):
        flash("That code did not match. Nothing was changed.", "danger")
        return render_security(400)
    if action == "disable":
        totp.disable()
        logger.info("Two-factor login disabled")
        flash("Two-factor login is off.", "success")
        return redirect(url_for("settings_security"))
    logger.info("New TOTP recovery codes generated")
    return render_security(recovery_codes=totp.new_recovery_codes())


@app.route("/settings/security/oidc", methods=["POST"])
@_require_auth
@_require_csrf
def settings_oidc():
    form = request.form
    if form.get("remove") == "1":
        bulk_set_config({"oidc_issuer": "", "oidc_client_id": "", "oidc_client_secret": "", "oidc_allowed_emails": ""})
        flash("Single sign-on removed.", "success")
        return redirect(url_for("settings_security"))
    issuer = form.get("issuer", "").strip()
    client_id = form.get("client_id", "").strip()
    allowed = ", ".join(e.strip().lower() for e in form.get("allowed_emails", "").replace("\n", ",").split(",")
                        if e.strip())
    errors = []
    try:
        parts = oidc.issuer_url(issuer)
    except ValueError as e:
        errors.append(str(e))
    if not client_id:
        errors.append("The client ID is required.")
    if not allowed:
        errors.append("List at least one allowed address or @domain.")
    if errors:
        for error in errors:
            flash(error, "danger")
        return render_security(400)
    issuer = issuer.rstrip("/")
    secret = form.get("client_secret", "").strip()
    provider_changed = (issuer, client_id) != (config.get("oidc_issuer").rstrip("/"), config.get("oidc_client_id"))
    config.save({"oidc_issuer": issuer, "oidc_client_id": client_id, "oidc_allowed_emails": allowed,
                 "oidc_client_secret": secret}, clear_secrets=("oidc_client_secret",) if provider_changed and not secret else ())
    logger.info("Single sign-on settings saved for %s", parts.hostname)
    flash("Single sign-on saved. Try it in a private window before you log out.", "success")
    return redirect(url_for("settings_security"))


@app.route("/settings/security/oauth", methods=["POST"])
@_require_auth
@_require_csrf
def settings_oauth_apps():
    """The OAuth2 app registrations IMAP accounts use when their own form
    leaves the client id blank. A blank secret keeps the saved one."""
    form = request.form
    tenant = form.get("microsoft_tenant", "").strip() or "common"
    if not oauth2.TENANT_RE.fullmatch(tenant):
        flash("The tenant is common, organizations, consumers, a tenant id or a domain.", "danger")
        return render_security(400)
    values = {"oauth_microsoft_tenant": tenant}
    clear_secrets = set()
    for provider in oauth2.PROVIDERS:
        values["oauth_%s_client_id" % provider] = form.get("%s_client_id" % provider, "").strip()[:200]
        values["oauth_%s_client_secret" % provider] = form.get("%s_client_secret" % provider, "").strip()
        if form.get("%s_clear_secret" % provider) == "1":
            clear_secrets.add("oauth_%s_client_secret" % provider)
    config.save(values, clear_secrets=clear_secrets)
    logger.info("OAuth2 app registrations saved")
    flash("OAuth2 apps saved.", "success")
    return redirect(url_for("settings_security"))


@app.route("/settings/security/sessions/<key>/revoke", methods=["POST"])
@_require_auth
@_require_csrf
def settings_session_revoke(key):
    match = [row["id"] for row in sessions.list() if _session_key(row["id"]) == key]
    if not match:
        abort(404)
    sessions.revoke_id(match[0])
    if match[0] == sessions.key(session.get("sid") or ""):
        session.clear()
        return redirect(url_for("login"))
    flash("Session signed out.", "success")
    return redirect(url_for("settings_security"))


@app.route("/settings/security/tokens", methods=["POST"])
@_require_auth
@_require_csrf
def settings_token_create():
    name = request.form.get("name", "").strip()[:100]
    scope = request.form.get("scope", "")
    account_id = request.form.get("token_account", "") or None
    if scope not in _SCOPE_LABELS:
        flash("Pick a scope.", "danger")
        return render_security(400)
    if account_id and account_id not in {a["id"] for a in get_all_accounts()}:
        abort(404)
    if scope == "report" and not account_id:
        flash("A report token belongs to one account; pick it.", "danger")
        return render_security(400)
    token_id, token = sessions.create_token(name or scope, scope, account_id)
    logger.info("API token %s created with scope %s", token_id, scope)
    return render_security(new_token=token)


@app.route("/settings/security/tokens/<token_id>/revoke", methods=["POST"])
@_require_auth
@_require_csrf
def settings_token_revoke(token_id):
    if token_id not in {t["id"] for t in sessions.list_tokens()}:
        abort(404)
    sessions.revoke_token(token_id)
    logger.info("API token %s revoked", token_id)
    flash("Token revoked.", "success")
    return redirect(url_for("settings_security"))
