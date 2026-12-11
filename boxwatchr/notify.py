"""Notifications to webhooks, ntfy, Telegram, Matrix (through apprise) and
e-mail (SMTP settings from the config table).

emit() only queues; one sender thread delivers, retries failed channels
and holds back repeats of the same event and account (RATE_LIMITS) to send
them together with a count. The same thread sends the daily or weekly
digest when digest_cadence asks for one.
"""

import json
import logging
import queue
import re
import smtplib
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import apprise

from boxwatchr import config, database
from boxwatchr.crypto import decrypt_password, encrypt_password
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.notify")
# Apprise includes service URLs and payloads in some log messages.
logging.getLogger("apprise").disabled = True

EVENTS = {
    "watcher_down": "A mailbox watcher stopped",
    "watcher_auth_failed": "IMAP login failed",
    "feed_failed": "A blocklist feed failed to update",
    "bayes_low": "Bayes has too few learned messages",
    "high_score_kept": "High-scoring mail was left in place",
    "move_limit": "The move limit stopped a run",
    "quarantined": "Mail was quarantined",
    "job_done": "A background job finished",
    "digest": "Daily or weekly digest",
}

# Settings per channel kind, in form order.
KINDS = {
    "webhook": ("url",),
    "ntfy": ("server", "topic", "token"),
    "telegram": ("bot_token", "chat_id"),
    "matrix": ("homeserver", "room", "user", "password", "token"),
    "email": ("to",),
}
SECRET_FIELDS = {"url", "token", "bot_token", "password"}
SMTP_TLS_MODES = ("starttls", "ssl")
_TELEGRAM_TOKEN = re.compile(r"(?:bot)?[0-9]+:[A-Za-z0-9_-]+", re.IGNORECASE | re.ASCII)

# Seconds between two messages for the same event and account.
RATE_LIMITS = {
    "quarantined": 300,
    "high_score_kept": 300,
    "watcher_down": 3600,
    "watcher_auth_failed": 3600,
    "feed_failed": 3600,
    "move_limit": 3600,
    "bayes_low": 86400,
}
ATTEMPTS = 3
RETRY_DELAYS = (5, 30)
SMTP_TIMEOUT = 20
DIGEST_PERIODS = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}
DIGEST_CHECK_INTERVAL = 60

_queue = queue.Queue(maxsize=1000)
_stop = threading.Event()
_thread = None
_thread_lock = threading.Lock()
# Only the sender thread touches these. _held is {(event, account_id): [first HELD_MAX payloads, count]}.
HELD_MAX = 10
_held = {}
_next_allowed = {}


class NotifyError(Exception):
    pass


def _now():
    return datetime.now(timezone.utc)


def _ts(at):
    return at.strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Channels
# ---------------------------------------------------------------------------

def _decrypt_config(raw):
    cfg = json.loads(raw or "{}")
    return {k: decrypt_password(v) if k in SECRET_FIELDS else v for k, v in cfg.items()}


def channels():
    """Every channel; secret settings are left out and named in secrets_set."""
    with database.db_connection() as conn:
        rows = conn.execute("SELECT * FROM notifications ORDER BY name").fetchall()
    result = []
    for row in rows:
        cfg = json.loads(row["config"] or "{}")
        item = dict(row)
        item["config"] = {k: v for k, v in cfg.items() if k not in SECRET_FIELDS}
        item["secrets_set"] = sorted(k for k, v in cfg.items() if k in SECRET_FIELDS and v)
        item["events"] = json.loads(row["events"] or "[]")
        item["enabled"] = bool(row["enabled"])
        result.append(item)
    return result


def _url_error(url):
    from boxwatchr.blocklists import check_url
    return check_url(url, userinfo=True)


def check_channel(kind, cfg):
    """Error message for settings that cannot work, or None."""
    if kind not in KINDS:
        return "Unknown channel type."
    if kind == "webhook":
        return _url_error(cfg.get("url", "")) if cfg.get("url") else "Enter the webhook URL."
    if kind == "ntfy":
        if not cfg.get("topic"):
            return "Enter the ntfy topic."
        return _url_error(cfg.get("server") or "https://ntfy.sh")
    if kind == "telegram":
        return (None if _TELEGRAM_TOKEN.fullmatch(cfg.get("bot_token") or "") and cfg.get("chat_id")
                else "Enter a valid Telegram bot token and the chat ID.")
    if kind == "matrix":
        if not cfg.get("homeserver") or not cfg.get("room"):
            return "Enter the homeserver and the room."
        if not cfg.get("token") and not (cfg.get("user") and cfg.get("password")):
            return "Enter an access token, or a user and password."
        server = cfg["homeserver"] if "://" in cfg["homeserver"] else "https://" + cfg["homeserver"]
        error = _url_error(server)
        if error:
            return error
        if "@" in urlsplit(server).netloc:
            return "Use the separate Matrix user and password or access token fields."
    if kind == "email":
        return None if cfg.get("to") or config.get("digest_to") else "Enter the address to send to."
    return None


def save_channel(channel_id, kind, name, cfg, events, enabled=True):
    """Create (channel_id None) or update a channel; returns its id. A blank
    secret keeps the stored one. Raises ValueError with a message for the form."""
    events = [e for e in events if e in EVENTS]
    cfg = {k: (cfg.get(k) or "").strip() for k in KINDS.get(kind, ())}
    stored = {}
    if channel_id:
        with database.db_connection() as conn:
            row = conn.execute("SELECT kind, config FROM notifications WHERE id = ?", (channel_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown channel.")
        if row["kind"] == kind:
            stored = _decrypt_config(row["config"])
    for key in SECRET_FIELDS:
        if key in cfg and not cfg[key] and stored.get(key):
            cfg[key] = stored[key]
    error = check_channel(kind, cfg)
    if error:
        raise ValueError(error)
    encrypted = {k: encrypt_password(v) if k in SECRET_FIELDS and v else v for k, v in cfg.items()}
    with database.db_connection() as conn:
        if channel_id:
            conn.execute(
                "UPDATE notifications SET kind = ?, name = ?, config = ?, events = ?, enabled = ? WHERE id = ?",
                (kind, name, json.dumps(encrypted), json.dumps(events), int(bool(enabled)), channel_id),
            )
        else:
            channel_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO notifications (id, kind, name, config, events, enabled) VALUES (?, ?, ?, ?, ?, ?)",
                (channel_id, kind, name, json.dumps(encrypted), json.dumps(events), int(bool(enabled))),
            )
        conn.commit()
    return channel_id


def delete_channel(channel_id):
    with database.db_connection() as conn:
        conn.execute("DELETE FROM notifications WHERE id = ?", (channel_id,))
        conn.commit()


def _apprise_url(kind, cfg, event=None, account_id=None):
    if kind == "webhook":
        parts = urlsplit(cfg["url"])
        # apprise reads plain query arguments as its own options; "-" passes
        # them through to the URL, ":" adds fields to the JSON body.
        query = [("-" + k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        if event:
            query += [(":event", event), (":account_id", account_id or "")]
        return "jsons://%s%s?%s" % (parts.netloc, parts.path or "/", urlencode(query))
    if kind == "ntfy":
        parts = urlsplit(cfg.get("server") or "https://ntfy.sh")
        url = "ntfys://%s/%s" % (parts.netloc, quote(cfg["topic"], safe=""))
        return url + ("?" + urlencode({"token": cfg["token"]}) if cfg.get("token") else "")
    if kind == "telegram":
        return "tgram://%s/%s" % (cfg["bot_token"], quote(cfg["chat_id"], safe="-@"))
    if kind == "matrix":
        server = cfg["homeserver"]
        host = urlsplit(server if "://" in server else "https://" + server).netloc
        if cfg.get("token"):
            auth = quote(cfg["token"], safe="")
        else:
            auth = "%s:%s" % (quote(cfg["user"], safe=""), quote(cfg["password"], safe=""))
        return "matrixs://%s@%s/%s?discovery=no" % (auth, host, quote(cfg["room"], safe=""))
    raise NotifyError("Unknown notification channel type.")


def _send(kind, cfg, title, body, event=None, account_id=None):
    if kind == "email":
        send_mail(cfg.get("to") or config.get("digest_to"), title, body)
        return
    error = check_channel(kind, cfg)
    if error:
        raise NotifyError(error)
    url = _apprise_url(kind, cfg, event, account_id)
    # check_channel only saw the configured host; a redirect could lead anywhere.
    url += ("&" if "?" in url else "?") + "verify=yes&redirect=no"
    sender = apprise.Apprise()
    if not sender.add([url]):
        raise NotifyError("the channel settings are not valid")
    if not sender.notify(title=title, body=body):
        raise NotifyError("Delivery failed. Check the HTTPS endpoint, its certificate and channel credentials.")


def _record(channel_id, error):
    with database.db_connection() as conn:
        if error:
            conn.execute("UPDATE notifications SET last_error = ? WHERE id = ?", (error[:500], channel_id))
        else:
            conn.execute(
                "UPDATE notifications SET last_sent_at = ?, last_error = NULL WHERE id = ?", (_ts(_now()), channel_id))
        conn.commit()


def _deliver_to(row, title, body, event=None, account_id=None, retry=True):
    """Send to one channel row with retries. Returns the error or None."""
    error = None
    attempts = ATTEMPTS if retry else 1
    for attempt in range(attempts):
        try:
            _send(row["kind"], _decrypt_config(row["config"]), title, body, event, account_id)
            error = None
            break
        except NotifyError as e:
            error = str(e)
        except Exception as e:
            error = "Notification delivery failed (%s)." % type(e).__name__
        if attempt + 1 < attempts and _stop.wait(RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)]):
            break
    if error:
        logger.warning("Notification to %s failed: %s", row["name"], error)
    _record(row["id"], error)
    return error


def _deliver(event, title, body, account_id=None):
    """Send to every enabled channel subscribed to event. Returns (how many
    there were, how many took it)."""
    with database.db_connection() as conn:
        rows = conn.execute("SELECT * FROM notifications WHERE enabled = 1").fetchall()
    sent = delivered = 0
    for row in rows:
        if event in json.loads(row["events"] or "[]"):
            delivered += _deliver_to(row, title, body, event, account_id) is None
            sent += 1
    return sent, delivered


def test(channel_id):
    """Send a test message right away. Returns (ok, error)."""
    with database.db_connection() as conn:
        row = conn.execute("SELECT * FROM notifications WHERE id = ?", (channel_id,)).fetchone()
    if row is None:
        return False, "Unknown channel."
    error = _deliver_to(row, "boxwatchr test", "This is a test notification from boxwatchr.", retry=False)
    return error is None, error


def send_mail(to, subject, body):
    """Send a plain text mail with the SMTP settings. Raises NotifyError."""
    host = config.get("smtp_host")
    sender = config.get("smtp_from") or config.get("smtp_user")
    if not host or not sender:
        raise NotifyError("SMTP is not configured")
    if not to:
        raise NotifyError("no recipient")
    tls = config.get("smtp_tls")
    if tls not in SMTP_TLS_MODES:
        raise NotifyError("Select STARTTLS or SSL in SMTP settings to send mail.")
    try:
        # Header values with a line break raise ValueError here.
        message = EmailMessage()
        message["From"] = sender
        message["To"] = to
        message["Subject"] = subject
        message.set_content(body)
        port = int(config.get("smtp_port") or 0) or (465 if tls == "ssl" else 587)
        context = ssl.create_default_context()
        if tls == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=context)
        else:
            smtp = smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT)
        with smtp:
            if tls == "starttls":
                smtp.starttls(context=context)
            if config.get("smtp_user"):
                smtp.login(config.get("smtp_user"), config.get("smtp_password"))
            smtp.send_message(message)
    except ssl.SSLCertVerificationError:
        raise NotifyError("SMTP certificate verification failed. Check the server name and certificate.") from None
    except smtplib.SMTPNotSupportedError:
        raise NotifyError("The SMTP server does not support the required STARTTLS or authentication.") from None
    except smtplib.SMTPAuthenticationError:
        raise NotifyError("SMTP authentication failed. Check the credentials.") from None
    except (OSError, smtplib.SMTPException, ValueError) as e:
        raise NotifyError("SMTP delivery failed (%s). Check the server and port." % type(e).__name__) from None


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

def emit(event, account_id=None, payload=None):
    """Queue an event. payload may carry "message" (one line) and details
    such as sender, subject, folder, rule, score."""
    if event not in EVENTS:
        raise ValueError("unknown event %r" % event)
    try:
        _queue.put_nowait((event, account_id, dict(payload or {})))
    except queue.Full:
        logger.warning("Notification queue is full, dropping %s", event)


def _account_name(account_id):
    if not account_id:
        return ""
    with database.db_connection() as conn:
        row = conn.execute("SELECT name FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return row["name"] if row else account_id


def _line(payload):
    if payload.get("message"):
        return str(payload["message"])
    parts = ["%s: %s" % (key, payload[key]) for key in ("sender", "subject", "folder", "rule", "score", "error")
             if payload.get(key) not in (None, "")]
    return ", ".join(parts) or json.dumps(payload, default=str)[:300]


def render(event, account_id, payloads, count=None):
    """(title, body) for count (default: all payloads) queued events of the
    same kind, of which payloads are the first."""
    count = len(payloads) if count is None else count
    name = _account_name(account_id)
    title = EVENTS[event] + (" (%s)" % name if name else "")
    if count > 1:
        title = "%s: %d times" % (title, count)
    lines = [_line(p) for p in payloads[:HELD_MAX]]
    if count > len(lines):
        lines.append("... and %d more" % (count - len(lines)))
    return title, "\n".join(lines)


def _hold(event, account_id, payload):
    held = _held.setdefault((event, account_id), [[], 0])
    if len(held[0]) < HELD_MAX:
        held[0].append(payload)
    held[1] += 1


def _flush_due(now=None):
    """Send what is held and no longer rate-limited."""
    now = time.monotonic() if now is None else now
    for key in list(_held):
        if now < _next_allowed.get(key, 0):
            continue
        event, account_id = key
        payloads, count = _held.pop(key)
        try:
            title, body = render(event, account_id, payloads, count)
            sent, _delivered = _deliver(event, title, body, account_id)
        except Exception as e:
            logger.error("Could not send %s notification: %s", event, e)
            sent = 1
        # No channel wanted it: a channel added later gets the next one at once.
        if sent:
            _next_allowed[key] = now + RATE_LIMITS.get(event, 0)


# ---------------------------------------------------------------------------
# Digest
# ---------------------------------------------------------------------------

def digest_stats(since):
    since = _ts(since)
    with database.db_connection() as conn:
        counts = conn.execute(
            "SELECT COALESCE(SUM(processed_at >= :s), 0) AS processed,"
            " COALESCE(SUM(quarantined_at >= :s), 0) AS moved,"
            " COALESCE(SUM(released_at >= :s), 0) AS released,"
            " COALESCE(SUM(reported_at >= :s), 0) AS reported,"
            " COALESCE(SUM(shadow = 1 AND processed_at >= :s), 0) AS shadow"
            " FROM emails",
            {"s": since},
        ).fetchone()
        senders = conn.execute(
            "SELECT sender, COUNT(*) AS n FROM emails WHERE quarantined_at >= ?"
            " GROUP BY sender ORDER BY n DESC, sender LIMIT 5", (since,)
        ).fetchall()
        actions = conn.execute(
            "SELECT action, COUNT(*) AS n FROM audit WHERE at >= ? GROUP BY action ORDER BY n DESC, action",
            (since,),
        ).fetchall()
    stats = dict(counts)
    stats["top_senders"] = [(row["sender"], row["n"]) for row in senders]
    stats["actions"] = [(row["action"], row["n"]) for row in actions]
    return stats


def build_digest(cadence, now=None):
    """(title, body) of the digest for the last day or week."""
    now = now or _now()
    stats = digest_stats(now - DIGEST_PERIODS[cadence])
    lines = [
        "Processed: %d" % stats["processed"],
        "Moved: %d" % stats["moved"],
        "Released: %d" % stats["released"],
        "Reported: %d" % stats["reported"],
    ]
    if stats["shadow"]:
        lines.append("Shadow mode, not executed: %d" % stats["shadow"])
    if stats["top_senders"]:
        lines.append("")
        lines.append("Top moved senders:")
        lines += ["  %s (%d)" % (sender or "(unknown)", n) for sender, n in stats["top_senders"]]
    if stats["actions"]:
        lines.append("")
        lines.append("Actions:")
        lines += ["  %s: %d" % (action, n) for action, n in stats["actions"]]
    period = "day" if cadence == "daily" else "week"
    return "boxwatchr digest for the last %s" % period, "\n".join(lines)


def send_digest(cadence=None):
    """Build and send the digest now, to the digest channels and digest_to."""
    cadence = cadence or config.get("digest_cadence")
    if cadence not in DIGEST_PERIODS:
        cadence = "daily"
    title, body = build_digest(cadence)
    sent, delivered = _deliver("digest", title, body)
    to = config.get("digest_to")
    if to:
        sent += 1
        try:
            send_mail(to, title, body)
            delivered += 1
        except NotifyError as e:
            logger.warning("Could not mail the digest to %s: %s", to, e)
    if sent and not delivered:
        logger.error("Digest for %s not delivered to any channel", cadence)
    database.set_config("digest_last_sent", _ts(_now()))


def _digest_due(now=None):
    cadence = config.get("digest_cadence")
    if cadence not in DIGEST_PERIODS:
        return False
    now = now or _now()
    last = database.get_config("digest_last_sent", "")
    if not last:
        # The first digest goes out one period after it was turned on.
        database.set_config("digest_last_sent", _ts(now))
        return False
    try:
        last_at = datetime.strptime(last, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return now - last_at >= DIGEST_PERIODS[cadence]


# ---------------------------------------------------------------------------
# Thread
# ---------------------------------------------------------------------------

def _loop():
    next_digest_check = 0.0
    while not _stop.is_set():
        try:
            _hold(*_queue.get(timeout=1))
            while True:
                _hold(*_queue.get_nowait())
        except queue.Empty:
            pass
        _flush_due()
        if time.monotonic() >= next_digest_check:
            next_digest_check = time.monotonic() + DIGEST_CHECK_INTERVAL
            try:
                if _digest_due():
                    send_digest()
            except Exception as e:
                logger.error("Digest failed: %s", e)


def start():
    global _thread
    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            return
        _stop.clear()
        _thread = threading.Thread(target=_loop, name="notify", daemon=True)
        _thread.start()


def stop():
    global _thread
    with _thread_lock:
        _stop.set()
        if _thread is not None:
            _thread.join(timeout=5)
        _thread = None
