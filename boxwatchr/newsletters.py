"""Newsletters: detection, the newsletter_senders overview, unsubscribing
(RFC 8058 one-click, else mailto through the SMTP settings), blocking and
the cleanup job that moves old issues to the Trash folder.

A newsletter is keyed by (list_id, sender); list_id is the part of List-Id
in angle brackets, or "" for bulk mail without one.
"""

import json
import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parseaddr
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

import requests

from boxwatchr import __version__, audit, blocklists, config, database, imap, netcheck, notify, rules
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.newsletters")

ONE_CLICK_VALUE = "List-Unsubscribe=One-Click"
TIMEOUT = 15
MAX_REDIRECTS = 3
BATCH = 200
REFRESH_SECONDS = 300

_refreshed = {}  # {account_id: monotonic time of the last unread recount}
_refresh_lock = threading.Lock()

# Headers bulk mail services add to campaign mail (not to receipts).
ESP_HEADERS = (
    "x-campaign", "x-campaignid", "x-campaign-id", "x-mc-user", "x-mailjet-campaign",
    "x-mailin-campaign", "x-rpcampaign", "x-csa-complaints", "x-newsletter",
)


def _headers(headers):
    if isinstance(headers, str):
        return rules.parse_headers(headers)
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def classify(headers):
    """Newsletter facts of a message from its headers (a dict as returned by
    rules.parse_headers, or the raw header block)."""
    h = _headers(headers)
    list_header = h.get("list-id", "").split("\n")[0]
    match = re.search(r"<([^>]+)>", list_header)
    list_id = (match.group(1) if match else list_header).strip().lower()
    name, sender = parseaddr(h.get("from", "").split("\n")[0])
    if match:
        name = list_header[:match.start()].strip().strip('"') or name

    unsubscribe_http = unsubscribe_mailto = ""
    for target in re.findall(r"<([^>]+)>", h.get("list-unsubscribe", "")):
        target = target.strip()
        scheme = target.split(":", 1)[0].lower()
        if scheme in ("http", "https") and (not unsubscribe_http or unsubscribe_http.lower().startswith("http:")):
            unsubscribe_http = target
        elif scheme == "mailto" and not unsubscribe_mailto:
            unsubscribe_mailto = target
    one_click = (unsubscribe_http.lower().startswith("https://")
                 and ONE_CLICK_VALUE.lower() in h.get("list-unsubscribe-post", "").lower())

    precedence = h.get("precedence", "").strip().lower()
    is_newsletter = bool(
        list_id or unsubscribe_http or unsubscribe_mailto
        or precedence in ("bulk", "list", "junk")
        or any(header in h for header in ESP_HEADERS)
    )
    return {
        "list_id": list_id,
        "sender": sender.strip().lower(),
        "name": name.strip(),
        "unsubscribe_http": unsubscribe_http,
        "unsubscribe_mailto": unsubscribe_mailto,
        "one_click": one_click,
        "is_newsletter": is_newsletter,
    }


def _field(row, key, default=None):
    try:
        value = row[key]
    except (KeyError, IndexError):
        return default
    return default if value is None else value


def _now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def upsert(email_row, flags=None):
    """Count a processed message for its newsletter. flags are its IMAP flags
    when known; a message without \\Seen counts as unread. Returns the
    classify() result, or None when the message is no newsletter."""
    info = classify(_field(email_row, "raw_headers", ""))
    if not info["is_newsletter"]:
        return None
    sender = (_field(email_row, "sender", "") or info["sender"]).lower()
    unread = 0
    if flags is not None:
        names = {f.decode("ascii", "replace") if isinstance(f, bytes) else str(f) for f in flags}
        unread = int("\\seen" not in {n.lower() for n in names})
    with database.db_connection() as conn:
        conn.execute(
            "INSERT INTO newsletter_senders (account_id, list_id, sender, name, count, unread, last_seen,"
            " unsubscribe_http, unsubscribe_mailto, one_click, status)"
            " VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 'active')"
            " ON CONFLICT(account_id, list_id, sender) DO UPDATE SET"
            " name = COALESCE(NULLIF(excluded.name, ''), name),"
            " count = count + 1, unread = unread + excluded.unread,"
            " last_seen = MAX(COALESCE(last_seen, ''), excluded.last_seen),"
            " unsubscribe_http = COALESCE(NULLIF(excluded.unsubscribe_http, ''), unsubscribe_http),"
            " unsubscribe_mailto = COALESCE(NULLIF(excluded.unsubscribe_mailto, ''), unsubscribe_mailto),"
            " one_click = MAX(one_click, excluded.one_click)",
            (
                email_row["account_id"], info["list_id"], sender, info["name"], unread,
                _field(email_row, "processed_at", "") or _now_ts(),
                info["unsubscribe_http"], info["unsubscribe_mailto"], int(info["one_click"]),
            ),
        )
        conn.commit()
    return info


def list_senders(account_id):
    with database.db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM newsletter_senders WHERE account_id = ? ORDER BY count DESC, sender", (account_id,)
        ).fetchall()
    return [dict(row) for row in rows]


def _get(account_id, list_id, sender):
    with database.db_connection() as conn:
        return conn.execute(
            "SELECT * FROM newsletter_senders WHERE account_id = ? AND list_id = ? AND sender = ?",
            (account_id, list_id or "", sender),
        ).fetchone()


def _set_status(account_id, list_id, sender, status):
    with database.db_connection() as conn:
        conn.execute(
            "UPDATE newsletter_senders SET status = ? WHERE account_id = ? AND list_id = ? AND sender = ?",
            (status, account_id, list_id or "", sender),
        )
        conn.commit()


def one_click(url):
    """POST the RFC 8058 one-click request. Returns None on success, else
    the error. Redirects are followed a few times. The URL comes from the
    mail, so every hop has to be a public address."""
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "boxwatchr/%s" % __version__,
    }
    for _ in range(MAX_REDIRECTS + 1):
        error = blocklists.check_url(url, public=True)
        if error:
            return error
        try:
            response = requests.post(url, data=ONE_CLICK_VALUE, headers=headers, timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException as e:
            return netcheck.request_error(e)
        if response.is_redirect:
            try:
                url = urljoin(url, response.headers["Location"])
            except ValueError:
                return "The unsubscribe server returned an invalid redirect."
            continue
        if 200 <= response.status_code < 300:
            return None
        return "HTTP status %s" % response.status_code
    return "too many redirects"


def _one_line(value):
    return re.sub(r"[\r\n]+", " ", value or "").strip()


def _mailto(target):
    """Send the unsubscribe mail of a mailto: URL: one recipient, the
    subject and body from the URL, nothing else."""
    parts = urlsplit(target)
    to = unquote(parts.path).strip()
    params = {k.lower(): v for k, v in parse_qsl(parts.query)}
    addresses = getaddresses([to])
    if "\n" in to or "\r" in to or len(addresses) != 1 or "@" not in addresses[0][1] or "," in to or ";" in to:
        raise notify.NotifyError("The unsubscribe address is invalid.")
    notify.send_mail(addresses[0][1], _one_line(params.get("subject")) or "unsubscribe",
                     params.get("body") or "unsubscribe")


def unsubscribe(account_id, list_id, sender):
    """Unsubscribe one newsletter. Returns (ok, message); the outcome is
    stored in newsletter_senders.status."""
    row = _get(account_id, list_id, sender)
    if row is None:
        return False, "Unknown newsletter."
    error = None
    if row["one_click"] and row["unsubscribe_http"]:
        try:
            error = one_click(row["unsubscribe_http"])
        except Exception as e:
            error = "The one-click unsubscribe request failed (%s)." % type(e).__name__
        if error is None:
            _set_status(account_id, list_id, sender, "unsubscribed")
            logger.info("Unsubscribed from %s (%s) with one click", sender, list_id or "no list id")
            return True, "Unsubscribed."
        logger.warning("One-click unsubscribe from %s failed: %s", sender, error)
    if row["unsubscribe_mailto"]:
        try:
            _mailto(row["unsubscribe_mailto"])
        except notify.NotifyError as e:
            error = str(e)
        except Exception as e:
            error = "The unsubscribe email could not be sent (%s)." % type(e).__name__
        else:
            _set_status(account_id, list_id, sender, "requested")
            logger.info("Sent an unsubscribe mail for %s (%s)", sender, list_id or "no list id")
            return True, "Unsubscribe mail sent."
    if error is None:
        if row["unsubscribe_http"]:
            return False, "This sender only offers an unsubscribe page; open it in your browser."
        return False, "This sender offers no way to unsubscribe."
    _set_status(account_id, list_id, sender, "failed")
    return False, "Unsubscribing failed: %s" % error


def block(account_id, sender, rule_folder=None):
    """Put sender on the account's block list and, with rule_folder, add a
    rule moving its mail there. Returns the new rule id or None."""
    database.add_account_list_entry(account_id, "block_sender", sender)
    rule_id = None
    if rule_folder:
        rule_id = database.insert_rule(
            account_id, "Newsletter: %s" % sender, "all",
            json.dumps([{"field": "sender", "operator": "equals", "value": sender}]),
            json.dumps([{"type": "move", "destination": rule_folder}]),
        )
    with database.db_connection() as conn:
        conn.execute(
            "UPDATE newsletter_senders SET status = 'blocked' WHERE account_id = ? AND sender = ?",
            (account_id, sender.lower()),
        )
        conn.commit()
    return rule_id


def _newsletter_rows(account_id, exclude_folder=None):
    """Newsletter emails rows of an account, newest first, grouped by (list_id, sender)."""
    with database.db_connection() as conn:
        rows = conn.execute(
            "SELECT id, uid, folder, uidvalidity, sender, raw_headers, message_size,"
            " COALESCE(NULLIF(date_received, ''), processed_at) AS seen_at"
            " FROM emails WHERE account_id = ? AND is_newsletter = 1 AND folder != ?"
            " ORDER BY seen_at DESC",
            (account_id, exclude_folder or ""),
        ).fetchall()
    groups = defaultdict(list)
    for row in rows:
        info = classify(row["raw_headers"] or "")
        groups[(info["list_id"], (row["sender"] or info["sender"]).lower())].append(row)
    return groups


def _uidvalidity(response):
    value = response.get(b"UIDVALIDITY") if isinstance(response, dict) else None
    return int(value) if value is not None else None


def refresh_unread(account_id, client):
    """Recount unread newsletter mail from the \\Seen flags on the server."""
    unread = defaultdict(int)
    by_folder = defaultdict(list)
    groups = _newsletter_rows(account_id)
    for key, rows in groups.items():
        for row in rows:
            by_folder[row["folder"]].append((key, row))
    for folder, items in by_folder.items():
        try:
            uidvalidity = _uidvalidity(client.select_folder(folder, readonly=True))
        except Exception as e:
            logger.warning("Newsletter unread count for account %s: cannot open %s, skipping it: %s", account_id, folder, e)
            continue
        # Parked rows (negative UIDs) point at no message.
        keys = {int(row["uid"]): key for key, row in items if int(row["uid"]) > 0
                and (uidvalidity is None or row["uidvalidity"] in (None, uidvalidity))}
        uids = sorted(keys)
        for start in range(0, len(uids), BATCH):
            for uid, data in client.fetch(uids[start:start + BATCH], ["FLAGS"]).items():
                if b"\\Seen" not in data.get(b"FLAGS", ()):
                    unread[keys[uid]] += 1
    with database.db_connection() as conn:
        for list_id, sender in groups:
            conn.execute(
                "UPDATE newsletter_senders SET unread = ? WHERE account_id = ? AND list_id = ? AND sender = ?",
                (unread[(list_id, sender)], account_id, list_id, sender),
            )
        conn.commit()
    return dict(unread)


def refresh_unread_soon(account_id):
    """Recount the unread mail of an account in the background, at most once
    every REFRESH_SECONDS. Returns True when a recount was started."""
    now = time.monotonic()
    with _refresh_lock:
        last = _refreshed.get(account_id)
        if last is not None and now - last < REFRESH_SECONDS:
            return False
        _refreshed[account_id] = now
    threading.Thread(target=_refresh_account, args=(account_id,), daemon=True,
                     name="newsletter-unread").start()
    return True


def _refresh_account(account_id):
    row = database.get_account(account_id)
    if row is None or not row["enabled"]:
        return
    try:
        client = imap.connect(account=config.account_dict(row))
        try:
            refresh_unread(account_id, client)
        finally:
            try:
                client.logout()
            except Exception:
                pass
    except Exception as e:
        logger.warning("Could not recount the unread newsletters of account %s: %s", account_id, e)


def _shadow(account_id):
    try:
        if database.get_config("shadow_mode_global", "false") == "true":
            return True
        return bool(database.account_options(account_id)["shadow"])
    except Exception:
        return False


def _record_moves(account_id, folder, rows, trash):
    """The emails rows of messages the cleanup moved: in the Trash folder
    now, on a parked UID (the new one is not known), with history and audit."""
    at = _now_ts()
    with database.db_connection() as conn:
        # Same parking as after a UIDVALIDITY change: -rowid never matches a server UID.
        conn.executemany("UPDATE emails SET folder = ?, uid = CAST(-rowid AS TEXT), uidvalidity = NULL WHERE id = ?",
                         [(trash, row["id"]) for row in rows])
        conn.commit()
    for row in rows:
        full = database.get_email(row["id"])
        if full is None:
            continue
        try:
            history = json.loads(full["history"] or "[]")
        except ValueError:
            history = []
        history = history if isinstance(history, list) else []
        history.append({"at": at, "by": "boxwatchr", "action": "move", "destination": trash})
        database.update_email_fields(row["id"], history=history)
        audit.record(account_id, row["id"], "job", "move", "newsletter cleanup",
                     {"folder": folder, "destination": trash})


def _trash_folder(client, account_id):
    with database.db_connection() as conn:
        row = conn.execute("SELECT trash_folder FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if row is not None and row["trash_folder"]:
        return row["trash_folder"]
    folder = imap.special_use_folders(client).get("\\Trash")
    if not folder:
        raise ValueError("no Trash folder found; choose one in the account settings")
    return folder


def cleanup(client, account_id, older_than_days=30, keep_latest_n=0, dry_run=True, only=None, trash_folder=None):
    """Move newsletter issues older than older_than_days to the Trash folder,
    keeping the newest keep_latest_n of each newsletter. only limits it to
    some (list_id, sender) keys. Nothing is expunged. Returns counts and a
    per-newsletter breakdown; with dry_run (or dry run or shadow mode) nothing
    is moved."""
    shadow = not dry_run and _shadow(account_id)
    dry_run = dry_run or config.DRYRUN or shadow
    trash = trash_folder or _trash_folder(client, account_id)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).strftime("%Y-%m-%d %H:%M:%S")
    only = {(list_id or "", sender.lower()) for list_id, sender in only} if only else None

    by_folder = defaultdict(list)
    for key, rows in _newsletter_rows(account_id, exclude_folder=trash).items():
        if only is not None and key not in only:
            continue
        for row in rows[max(keep_latest_n, 0):]:
            if (row["seen_at"] or "") < cutoff:
                by_folder[row["folder"]].append((key, row))

    result = {"candidates": sum(len(v) for v in by_folder.values()), "matched": 0, "moved": 0, "bytes": 0,
              "dry_run": dry_run, "trash_folder": trash}
    if shadow:
        result["shadow"] = True
    breakdown = defaultdict(lambda: {"count": 0, "bytes": 0})
    for folder, items in by_folder.items():
        try:
            uidvalidity = _uidvalidity(client.select_folder(folder, readonly=dry_run))
        except Exception as e:
            logger.warning("Newsletter cleanup for account %s: cannot open %s, skipping it: %s", account_id, folder, e)
            continue
        # Parked rows (negative UIDs) point at no message.
        current = [(key, row) for key, row in items if int(row["uid"]) > 0
                   and (uidvalidity is None or row["uidvalidity"] in (None, uidvalidity))]
        keys = {int(row["uid"]): key for key, row in current}
        rows_by_uid = {int(row["uid"]): row for _key, row in current}
        uids = sorted(keys)
        for start in range(0, len(uids), BATCH):
            # FETCH answers only for messages still there; moved rows point at Trash, so a rerun skips them.
            sizes = client.fetch(uids[start:start + BATCH], ["RFC822.SIZE"])
            present = sorted(sizes)
            for uid in present:
                size = int(sizes[uid].get(b"RFC822.SIZE", 0))
                result["bytes"] += size
                breakdown[keys[uid]]["count"] += 1
                breakdown[keys[uid]]["bytes"] += size
            result["matched"] += len(present)
            if dry_run or not present:
                continue
            if client.has_capability("MOVE"):
                client.move(present, trash)
            else:
                client.copy(present, trash)
                client.add_flags(present, [b"\\Deleted"])
            result["moved"] += len(present)
            _record_moves(account_id, folder, [rows_by_uid[uid] for uid in present], trash)
    result["newsletters"] = [
        {"list_id": list_id, "sender": sender, **counts} for (list_id, sender), counts in sorted(breakdown.items())
    ]
    logger.info(
        "Newsletter cleanup for account %s: %d of %d message(s) %s %s (%d bytes)%s",
        account_id, result["moved"] if not dry_run else result["matched"], result["candidates"],
        "would move to" if dry_run else "moved to", trash, result["bytes"], " (shadow mode)" if shadow else "",
    )
    return result
