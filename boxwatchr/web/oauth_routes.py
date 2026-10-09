"""OAuth2 sign-in of IMAP accounts (Microsoft 365, Gmail).

The session cookie is SameSite=Strict, so the browser does not send it
when the provider redirects back. The callback therefore trusts only the
single-use state from oauth2.authorize_url (unguessable, bound to the
account, ten minutes), never touches the session (a new cookie would log
the user out) and hands over to a same-site page.
"""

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
    if row["oauth_provider"] != provider:
        flash("Save the account with %s as the OAuth2 provider first." % provider, "warning")
        return redirect(url_for("account_edit", account_id=row["id"]) + "#sign-in")
    try:
        url = oauth2.authorize_url(dict(row), redirect_uri(), secrets.token_urlsafe(32))
    except oauth2.OAuth2Error as e:
        flash("Could not start the sign-in: %s" % e, "danger")
        return redirect(url_for("account_edit", account_id=row["id"]) + "#sign-in")
    logger.info("User started the OAuth2 sign-in of account '%s' at %s", row["name"], provider)
    return redirect(url)


def _result(ok, message, account_id=None):
    target = url_for("account_edit", account_id=account_id) + "#sign-in" if account_id else url_for("accounts_list")
    return render_template("_oauth_result.html", ok=ok, message=message, target=target), 200 if ok else 400


@app.route("/oauth2/callback")
def oauth2_callback():
    entry = oauth2.pop_state(request.args.get("state", ""))
    if entry is None:
        return _result(False, "This sign-in link expired or was already used. Start it again from the account page.")
    account_id = entry["account_id"]
    row = get_account(account_id)
    if row is None:
        return _result(False, "The account no longer exists.")
    if request.args.get("error"):
        detail = request.args.get("error_description") or request.args.get("error")
        logger.warning("OAuth2 sign-in of account '%s' refused by the provider: %s", row["name"], detail)
        return _result(False, "The provider refused the sign-in: %s" % detail[:300], account_id)
    try:
        oauth2.exchange(dict(row), request.args.get("code", ""), entry["redirect_uri"], entry["verifier"])
    except oauth2.OAuth2Error as e:
        logger.warning("OAuth2 sign-in of account '%s' failed: %s", row["name"], e)
        return _result(False, "The sign-in failed: %s" % e, account_id)
    if row["enabled"]:
        try:
            watchers.restart(account_id)
        except Exception as e:
            logger.error("Could not restart the watcher of '%s' after the OAuth2 sign-in: %s", row["name"], e)
    return _result(True, "Account '%s' is connected." % row["name"], account_id)
