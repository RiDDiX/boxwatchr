"""OAuth2 sign-in of IMAP accounts. The callback uses single-use state
and does not require the browser's session cookie."""

import secrets
from flask import abort, flash, redirect, render_template, request, url_for
from boxwatchr import oauth2, watchers
from boxwatchr.database import get_account
from boxwatchr.web.app import app, _require_auth, _require_csrf, logger


def redirect_uri():
    return url_for("oauth2_callback", _external=True)


@app.route("/oauth2/<provider>/start", methods=["POST"])
@_require_auth
@_require_csrf
def oauth2_start(provider):
    if provider not in oauth2.PROVIDERS:
        abort(404)
    row = get_account(request.form.get("account_id", ""))
    if row is None:
        abort(404)
    if row["auth_type"] != "oauth2" or row["oauth_provider"] != provider:
        flash("Save the account with %s as the OAuth2 provider first." % provider, "warning")
        return redirect(url_for("account_edit", account_id=row["id"]) + "#sign-in")
    return start_sign_in(row)


def start_sign_in(row):
    try:
        url = oauth2.authorize_url(dict(row), redirect_uri(), secrets.token_urlsafe(32))
    except oauth2.OAuth2Error as e:
        flash("Could not start the sign-in: %s" % e, "danger")
        return redirect(url_for("account_edit", account_id=row["id"]) + "#sign-in")
    logger.info("User started the OAuth2 sign-in of account %s", row["id"])
    return redirect(url, code=303)


def _result(ok, message, account_id=None):
    target = url_for("account_edit", account_id=account_id) + "#sign-in" if account_id else url_for("accounts_list")
    return render_template("_oauth_result.html", ok=ok, message=message, target=target), 200 if ok else 400, {
        "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    }


@app.route("/oauth2/callback")
def oauth2_callback():
    entry = oauth2.pop_state(request.args.get("state", ""))
    if entry is None:
        return _result(False, "This sign-in link expired or was already used. Start it again from the account page.")
    account_id = entry["account_id"]
    if request.args.get("error"):
        if request.args["error"] == "access_denied":
            return _result(False, "Sign-in was canceled. You can try again from the account page.", account_id)
        return _result(False, "The provider could not complete sign-in. Try again from the account page.", account_id)
    try:
        oauth2.exchange(entry, request.args.get("code", ""))
    except oauth2.OAuth2Error as e:
        logger.warning("OAuth2 sign-in of account %s failed: %s", account_id, e)
        return _result(False, "The sign-in failed: %s" % e, account_id)
    row = get_account(account_id)
    if row is None:
        return _result(False, "The account no longer exists.")
    if row["enabled"]:
        try:
            watchers.restart(account_id)
        except Exception:
            logger.error("Could not restart the watcher of account %s after the OAuth2 sign-in", account_id)
    return _result(True, "Account '%s' is connected." % row["name"], account_id)
