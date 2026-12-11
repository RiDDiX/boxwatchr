import threading
import requests
from boxwatchr import config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.spam")

_password_warned = False

def rspamd_request(method, path, *, timeout, controller=False, headers=None, data=None):
    port = config.RSPAMD_CONTROLLER_PORT if controller else config.RSPAMD_PORT
    headers = dict(headers or {})
    if controller:
        headers["Password"] = config.RSPAMD_PASSWORD
    with requests.Session() as session:
        session.trust_env = False
        return session.request(method, "https://%s:%s%s" % (config.RSPAMD_HOST, port, path),
                               data=data, headers=headers, timeout=timeout,
                               verify=config.RSPAMD_TLS_CERT, allow_redirects=False)

def warn_if_no_password():
    global _password_warned
    if not config.RSPAMD_PASSWORD and not _password_warned:
        _password_warned = True
        logger.warning("RSPAMD_PASSWORD is not set; the rspamd controller is not password protected")
    return bool(config.RSPAMD_PASSWORD)

def _error(kind, detail, email_id):
    # Transient failures are retried by the caller; only permanent ones are errors.
    log = logger.error if kind == "permanent" else logger.warning
    log("rspamd check failed (%s): %s", kind, detail, extra={"email_id": email_id})
    return {"error": kind, "detail": detail}

def _envelope_value(value):
    # Header-safe addresses only: ASCII, no line breaks, and no commas since
    # rspamd splits Rcpt on them.
    value = (value or "").strip()
    if value and value.isascii() and not any(c in value for c in "\r\n,"):
        return value
    return None

def check_message(raw_message, email_id=None, sender=None, recipients=None, *, scan_only=False):
    """POST the raw message to rspamd /checkv2 and return the parsed result.

    sender and recipients are passed as the SMTP envelope (From / Rcpt
    request headers), which mail fetched over IMAP otherwise lacks, so
    envelope-based checks such as multimap type = "from" see the sender.
    rspamd reads a comma separated Rcpt header the same as repeated ones.

    Returns a dict with keys: score (float), action (str or None),
    symbols (list of symbol names). On error returns
    {"error": "transient" | "permanent", "detail": str}: transient covers
    connection problems, timeouts and 5xx (worth retrying), permanent
    covers 4xx (rspamd rejected this message).
    """
    logger.debug("Submitting message to rspamd /checkv2", extra={"email_id": email_id})

    headers = {"Content-Type": "text/plain"}
    if scan_only:
        from boxwatchr import rspamd_admin
        if rspamd_admin.configtest_available() and not rspamd_admin.runtime_state().get("scan_guard"):
            return _error("transient", "rspamd scan-only protection is unavailable", email_id)
        headers["Boxwatchr-Scan-Only"] = "1"
        headers["Flags"] = "no_stat,no_log"
    elif queue_id := _envelope_value(email_id):
        headers["Queue-Id"] = queue_id
    if _envelope_value(sender):
        headers["From"] = _envelope_value(sender)
    rcpts = [r for r in (_envelope_value(r) for r in (recipients or [])) if r]
    if rcpts:
        headers["Rcpt"] = ", ".join(rcpts)

    try:
        response = rspamd_request("POST", "/checkv2", data=raw_message, headers=headers, timeout=10)
    except requests.exceptions.Timeout:
        return _error("transient", "request timed out", email_id)
    except requests.exceptions.ConnectionError:
        return _error("transient", "could not connect to rspamd over HTTPS", email_id)
    except Exception as e:
        return _error("transient", "unexpected error: %s" % e, email_id)

    if response.status_code != 200:
        kind = "permanent" if 400 <= response.status_code < 500 else "transient"
        return _error(kind, "status %s: %s" % (response.status_code, response.text.strip()[:200]), email_id)

    try:
        result = response.json()
        score = float(result.get("score", 0.0))
        action = result.get("action")
        symbols_raw = result.get("symbols") or {}
        symbol_names = sorted(symbols_raw.keys())
    except (ValueError, TypeError, AttributeError) as e:
        return _error("transient", "unreadable response: %s" % e, email_id)

    logger.debug(
        "rspamd score=%.2f action=%s symbols=%s",
        score, action, len(symbol_names),
        extra={"email_id": email_id}
    )

    for sym, details in symbols_raw.items():
        logger.debug(
            "rspamd symbol %s score=%.2f",
            sym,
            float(details.get("score", 0.0)) if isinstance(details, dict) else 0.0,
            extra={"email_id": email_id}
        )

    return {"score": score, "action": action, "symbols": symbol_names}

def learn_spam(raw_message, email_id=None):
    return _learn(raw_message, "spam", email_id)

def learn_ham(raw_message, email_id=None):
    return _learn(raw_message, "ham", email_id)

# Per thread, so concurrent training jobs and watchers don't mix them up.
_learn_state = threading.local()

def last_learn_error():
    """Why the last learn call on this thread failed, or None."""
    return getattr(_learn_state, "error", None)

def _learn(raw_message, learn_type, email_id=None):
    """Returns "learned", "already" (rspamd had learned it before) or False.
    On False, last_learn_error() says why."""
    _learn_state.error = None
    logger.debug("Submitting message to rspamd for %s learning", learn_type, extra={"email_id": email_id})

    try:
        response = rspamd_request("POST", "/learn%s" % learn_type, data=raw_message,
                                  headers={"Content-Type": "text/plain"}, timeout=10, controller=True)

        if response.status_code == 208:
            logger.info("rspamd had already learned this message as %s", learn_type, extra={"email_id": email_id})
            return "already"

        if response.status_code != 200:
            logger.warning(
                "rspamd learning returned status %s: %s",
                response.status_code,
                response.text,
                extra={"email_id": email_id}
            )
            try:
                detail = response.json()["error"]
            except (ValueError, KeyError, TypeError):
                detail = response.text.strip()
            _learn_state.error = "rspamd returned status %s: %s" % (response.status_code, detail)
            return False

        logger.info(
            "rspamd %s learning response: %s",
            learn_type,
            response.text.strip(),
            extra={"email_id": email_id}
        )
        return "learned"

    except requests.exceptions.Timeout:
        logger.error("rspamd learning request timed out", extra={"email_id": email_id})
        _learn_state.error = "rspamd learning request timed out"
        return False

    except requests.exceptions.ConnectionError:
        logger.error("Could not connect to rspamd over HTTPS", extra={"email_id": email_id})
        _learn_state.error = "could not connect to rspamd"
        return False

    except Exception as e:
        logger.error("Unexpected error during rspamd learning: %s", e, extra={"email_id": email_id})
        _learn_state.error = str(e)
        return False

def get_stat():
    """GET the controller /stat endpoint. Returns the parsed JSON or None."""
    try:
        response = rspamd_request("GET", "/stat", timeout=5, controller=True)
        if response.status_code != 200:
            logger.warning("rspamd /stat returned status %s", response.status_code)
            return None
        return response.json()
    except (OSError, ValueError) as e:
        logger.warning("Could not read rspamd stats: %s", e)
        return None

def get_version():
    stat = get_stat()
    if isinstance(stat, dict):
        return stat.get("version")
    return None

def bayes_learns(stat):
    """{"spam": n, "ham": n} learned messages per Bayes class from a /stat
    result, or None when the stat is missing or has no Bayes statfiles."""
    if not isinstance(stat, dict) or not isinstance(stat.get("statfiles"), list):
        return None
    counts = {"spam": 0, "ham": 0}
    found = set()
    for statfile in stat["statfiles"]:
        if not isinstance(statfile, dict):
            continue
        symbol = statfile.get("symbol")
        key = {"BAYES_SPAM": "spam", "BAYES_HAM": "ham"}.get(symbol)
        if key is None:
            continue
        try:
            counts[key] += int(statfile.get("revision"))
        except (TypeError, ValueError):
            continue
        found.add(key)
    return counts if found == counts.keys() else None
