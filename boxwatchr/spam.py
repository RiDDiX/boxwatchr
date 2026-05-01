import requests
from boxwatchr import config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.spam")

def check_message(raw_message, email_id=None):
    """POST the raw message to rspamd /checkv2 and return the parsed result.

    Returns a dict with keys: score (float), action (str or None),
    symbols (list of symbol names). On error returns None.
    """
    url = "http://%s:%s/checkv2" % (config.RSPAMD_HOST, config.RSPAMD_PORT)
    logger.debug("Submitting message to rspamd at %s", url, extra={"email_id": email_id})

    try:
        response = requests.post(
            url,
            data=raw_message,
            headers={"Content-Type": "text/plain"},
            timeout=10
        )

        if response.status_code != 200:
            logger.error(
                "rspamd returned status %s: %s",
                response.status_code,
                response.text,
                extra={"email_id": email_id}
            )
            return None

        result = response.json()
        score = float(result.get("score", 0.0))
        action = result.get("action")
        symbols_raw = result.get("symbols") or {}
        symbol_names = sorted(symbols_raw.keys())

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

    except requests.exceptions.Timeout:
        logger.error("rspamd request timed out", extra={"email_id": email_id})
        return None

    except requests.exceptions.ConnectionError:
        logger.error("Could not connect to rspamd at %s", url, extra={"email_id": email_id})
        return None

    except Exception as e:
        logger.error("Unexpected error during rspamd check: %s", e, extra={"email_id": email_id})
        return None

def get_rspamd_score(raw_message, email_id=None):
    # Kept for callers that only want the score. Returns None on error.
    result = check_message(raw_message, email_id=email_id)
    if result is None:
        return None
    return result["score"]

def learn_spam(raw_message, email_id=None):
    return _learn(raw_message, "spam", email_id)

def learn_ham(raw_message, email_id=None):
    return _learn(raw_message, "ham", email_id)

def _learn(raw_message, learn_type, email_id=None):
    url = "http://%s:%s/learn%s" % (config.RSPAMD_HOST, config.RSPAMD_CONTROLLER_PORT, learn_type)
    logger.debug("Submitting message to rspamd for %s learning at %s", learn_type, url, extra={"email_id": email_id})

    try:
        response = requests.post(
            url,
            data=raw_message,
            headers={
                "Content-Type": "text/plain",
                "Password": config.RSPAMD_PASSWORD
            },
            timeout=10
        )

        if response.status_code != 200:
            logger.warning(
                "rspamd learning returned status %s: %s",
                response.status_code,
                response.text,
                extra={"email_id": email_id}
            )
            return False

        logger.info(
            "rspamd %s learning response: %s",
            learn_type,
            response.text.strip(),
            extra={"email_id": email_id}
        )
        return True

    except requests.exceptions.Timeout:
        logger.error("rspamd learning request timed out", extra={"email_id": email_id})
        return False

    except requests.exceptions.ConnectionError:
        logger.error("Could not connect to rspamd at %s", url, extra={"email_id": email_id})
        return False

    except Exception as e:
        logger.error("Unexpected error during rspamd learning: %s", e, extra={"email_id": email_id})
        return False
