import hashlib
import threading
import time
from flask import jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge
from boxwatchr import database, reports, sessions
from boxwatchr.web.app import app, logger

MAX_REPORT_BYTES = 25 * 1024 * 1024
_RATE_WINDOW = 60.0
_RATE_MAX = 60
_hits = {}
_hits_lock = threading.Lock()


def _bearer_token():
    auth = request.headers.get("Authorization", "")
    scheme, _, token = auth.partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _rate_limited(token):
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _hits_lock:
        for k in [k for k, v in _hits.items() if not v or now - v[-1] >= _RATE_WINDOW]:
            del _hits[k]
        recent = [t for t in _hits.get(key, []) if now - t < _RATE_WINDOW]
        if len(recent) >= _RATE_MAX:
            _hits[key] = recent
            return True
        recent.append(now)
        _hits[key] = recent
        return False


# No session and no CSRF token: the bearer token is the only credential.
@app.route("/api/report", methods=["POST"])
def api_report():
    token = _bearer_token()
    row = sessions.check(token, "report") if token else None
    if row is None:
        return jsonify({"ok": False, "error": "Missing or invalid API token."}), 401
    # A report token belongs to one account; an admin token names it.
    account_id = row["account_id"] or request.args.get("account", "")
    account = database.get_account(account_id) if account_id else None
    if account is None:
        return jsonify({"ok": False, "error": "Unknown account. Pass ?account=<id> with an admin token."}), 400
    if not account["enabled"]:
        return jsonify({"ok": False, "error": "This account is disabled."}), 403
    if _rate_limited(token):
        return jsonify({"ok": False, "error": "Too many reports. Try again in a minute."}), 429
    kind = request.args.get("kind", "")
    if kind not in ("spam", "ham"):
        return jsonify({"ok": False, "error": "kind must be spam or ham."}), 400
    request.max_content_length = MAX_REPORT_BYTES
    try:
        raw = request.get_data(cache=False)
    except RequestEntityTooLarge:
        return jsonify({"ok": False, "error": "The message is larger than 25 MB."}), 413
    if not raw.strip():
        return jsonify({"ok": False, "error": "The request body must be the raw message."}), 400
    try:
        result = reports.report_raw(account["id"], raw, kind)
    except Exception as e:
        logger.error("API report (%s) for account %s failed: %s", kind, account["id"], e)
        return jsonify({"ok": False, "error": "The report failed. Check the boxwatchr logs."}), 500
    logger.info("Message reported as %s through the API for account '%s'", kind, account["name"])
    return jsonify(dict({"ok": True, "kind": kind}, **(result if isinstance(result, dict) else {})))
