"""Spam and ham reports from the user.

Two ways in: report folders, which one thread per account polls over its
own IMAP connection (drag a message into the folder to report it), and the
/api/report endpoint (report_raw), used by the Thunderbird add-on. A report
teaches rspamd, puts the sender on the account's block or allow list and
moves the message: spam to the spam folder, ham back to the watched folder.
The emails row of the message is marked as reported, so the watcher knows a
message moved back into the watched folder and does not run the rules on it
again.

Only mail that arrives in a report folder after its first poll is a report,
and never a message boxwatchr moved there itself. When the spam folder is
the spam report folder, only messages boxwatchr saw in the watched folder
count: the rest was filed there by the provider.

Keywords are the third way (accounts.keyword_reports). Mail clients set
them on their own too (Thunderbird's junk filter marks mail NonJunk), so
only a change away from what boxwatchr already knows counts:
- $Junk, Junk or $Phishing on a message in the watched folder that
  boxwatchr processed without it, or on one the user moved to the spam
  folder, reports it as spam;
- $NotJunk or NonJunk reports it as not spam only on the way back from
  spam: it carried a spam keyword before, boxwatchr quarantined it, or it
  is in the spam folder.
A message boxwatchr moved to the spam folder that the user moves back is not
spam either. Keyword reports teach rspamd and move the message; they never
put the sender on a list. The watcher passes the flag changes it sees while
idling and remembers the keywords a message arrived with; the report thread
searches both folders on every poll. Moves to the Trash folder never count.
Gmail has no such keywords: there, moving a message boxwatchr saw to the
spam folder is the report.
"""

import imaplib
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from email import message_from_string
from email.utils import parseaddr

from boxwatchr import audit, config, database, imap, presets, rules, spam
from boxwatchr.detect.common import domain_of, own_domains
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.reports")

KINDS = ("spam", "ham")
POLL_SECONDS = 60
BACKOFF_MIN = 5
BACKOFF_MAX = 300
STOP_TIMEOUT = 5.0

SPAM_KEYWORDS = ("$Junk", "Junk", "$Phishing")
HAM_KEYWORDS = ("$NotJunk", "NonJunk")
GMAIL_HOSTS = ("imap.gmail.com", "imap.googlemail.com")

# Changing any of these needs a new thread.
_RESTART_KEYS = ("host", "port", "username", "password", "tls_mode", "folder",
                 "report_spam_folder", "report_ham_folder", "report_blocklist", "keyword_reports", "auth_type")
# The connection is gone or the database is busy: retry the message later.
# A NO or BAD from the server is about that one message and is not retried.
_RETRY_ERRORS = (imaplib.IMAP4.abort, OSError, sqlite3.OperationalError)

_lock = threading.Lock()  # guards _watchers and _account_locks
_watchers = {}  # {account_id: ReportWatcher}
_account_locks = {}  # one poll or API report per account at a time
# UIDs that had no emails row at the last poll, {(account_id, folder): {uid}}.
_postponed = {}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _account_lock(account_id):
    with _lock:
        return _account_locks.setdefault(account_id, threading.Lock())


def _poll_seconds():
    try:
        return max(10, int(database.get_config("report_poll_seconds", str(POLL_SECONDS))))
    except (ValueError, sqlite3.Error):
        return POLL_SECONDS


def _spam_folder(client, folder_names):
    return presets.pick_spam_folder(folder_names, imap.special_use_folders(client)) or presets.DEFAULT_SPAM_FOLDER


def spam_folder_of(account_id):
    """The account's spam folder as last detected on the server."""
    return database.get_config(database.ACCOUNT_SPAM_FOLDER_KEY % account_id) or presets.DEFAULT_SPAM_FOLDER


def trash_folder_of(account_id, options=None):
    """The account's Trash folder: its setting, else the server's \\Trash
    folder as last seen by the watcher, else None."""
    options = options or database.account_options(account_id)
    return options.get("trash_folder") or database.get_config(database.ACCOUNT_TRASH_FOLDER_KEY % account_id) or None


def is_gmail(account):
    return (account.get("host") or "").strip().lower() in GMAIL_HOSTS


def _own_address(account, sender):
    """True for the account's login or an address in its saved own domains.
    Spam often forges them, and they must never go on a list. The login's
    domain does not count: it may be gmail.com."""
    if sender == str(account.get("username") or "").strip().lower():
        return True
    if "own_domains" in account:
        saved = account["own_domains"]
    else:
        row = database.get_account(account["id"]) if account.get("id") else None
        saved = row["own_domains"] if row is not None else None
    return domain_of(sender) in own_domains({"own_domains": saved})


def keyword_reports_on(account):
    if "keyword_reports" in account:
        return bool(account["keyword_reports"])
    row = database.get_account(account["id"]) if account.get("id") else None
    return bool(row is not None and row["keyword_reports"])


# ---------------------------------------------------------------------------
# One report
# ---------------------------------------------------------------------------

def _details(raw, envelope=None):
    """What the emails row needs. With the ENVELOPE the fields match the ones
    the watcher records, so its dedup finds the row."""
    raw_headers = rules.header_block(raw)
    headers = rules.parse_headers(raw_headers)
    if envelope is not None:
        sender, subject, date_received, recipients = rules.envelope_fields(envelope)
    else:
        sender, subject, date_received, recipients = parseaddr(headers.get("from", ""))[1], headers.get("subject", ""), "", []
    return {
        "raw_headers": raw_headers,
        # Unsafe to search for: learned and listed, never looked up or moved.
        "message_id": imap.clean_message_id(message_from_string(raw_headers).get("Message-ID")),
        "sender": sender,
        "subject": subject,
        "date_received": date_received,
        "recipients": recipients,
    }


def report(account, raw, kind, source="folder", details=None):
    """Teach rspamd and update the account's lists for one reported message.
    Moving it is up to the caller. Returns a summary: learned ("learned",
    "already" or False), list (the list the sender went on, or None), sender."""
    if kind not in KINDS:
        raise ValueError("kind must be spam or ham")
    details = details or _details(raw)
    sender = (details["sender"] or "").strip().lower()
    if config.DRYRUN:
        logger.info("[%s] DRYRUN: would learn a %s report (%s) from %s", account["name"], kind, source, sender or "?")
        return {"learned": False, "list": None, "sender": sender, "dry_run": True}
    learned = (spam.learn_spam if kind == "spam" else spam.learn_ham)(raw)
    if not learned:
        logger.warning("[%s] rspamd did not learn the %s report: %s",
                       account["name"], kind, spam.last_learn_error() or "unknown error")
    listed = None
    # Keywords can come from a client's own filter, so only folder and API reports change the lists.
    if account.get("report_blocklist", True) and "@" in sender and source != "keyword" \
            and not _own_address(account, sender):
        listed, other = ("block_sender", "allow_sender") if kind == "spam" else ("allow_sender", "block_sender")
        # A report overrules an earlier report the other way.
        database.add_account_list_entry(account["id"], listed, sender)
        database.remove_account_list_entry(account["id"], other, sender)
    return {"learned": learned or False, "list": listed, "sender": sender}


def _tracked_row(account_id, details):
    if details["message_id"]:
        rows = database.get_emails_by_message_id(details["message_id"], account_id=account_id)
        return rows[-1] if rows else None
    content_hash = database.compute_content_hash(
        details["sender"], details["subject"], details["date_received"], details["recipients"])
    return database.get_email_by_content_hash(content_hash, account_id=account_id)


def row_history(row):
    try:
        history = json.loads(row["history"] or "[]")
    except (TypeError, ValueError):
        return []
    return [entry for entry in history if isinstance(entry, dict)] if isinstance(history, list) else []


def _moved_by_boxwatchr(row, folder):
    """True when boxwatchr's own move put the message in folder: that move
    is the last thing that happened to it."""
    history = row_history(row)
    last = history[-1] if history else {}
    return last.get("by") == "boxwatchr" and last.get("action") == "move" and last.get("destination") == folder


def _last_report(row):
    """report_spam or report_ham, whichever the user did last, or None."""
    return next((e["action"] for e in reversed(row_history(row)) if e.get("action") in ("report_spam", "report_ham")),
                None)


def _record(account, kind, source, details, raw, folder=None, uid=None, uidvalidity=None):
    """Mark the message's emails row as reported, or add a row for it when
    it has none and its folder and UID are known. Written right away, so
    the watcher has it before the message reaches the watched folder. A row
    whose last report was the same kind gets no second note."""
    at = _now()
    note = "Reported as %s by user (%s)." % (kind, source)
    entry = {"at": at, "by": "user", "action": "report_" + kind}
    row = _tracked_row(account["id"], details)
    email_id = row["id"] if row is not None else None
    if row is not None:
        if _last_report(row) == entry["action"]:
            return email_id
        try:
            actions = json.loads(row["actions"] or "[]")
        except (TypeError, ValueError):
            actions = []
        database.enqueue_email_update(
            row["id"], row["rule_matched"], actions, processed=1, processed_at=at,
            processed_notes=" ".join(filter(None, [row["processed_notes"], note])),
            history=row_history(row) + [entry],
        )
    elif uid is not None:
        email_id = uuid.uuid4().hex[:12]
        database.enqueue_email(
            uid=str(uid), folder=folder, sender=details["sender"], recipients=",".join(details["recipients"]),
            subject=details["subject"], date_received=details["date_received"], message_size=len(raw),
            spam_score=None, rule_matched=None, actions=[], raw_headers=details["raw_headers"], attachments=[],
            processed=1, processed_at=at, processed_notes=note, email_id=email_id, history=[entry],
            message_id=details["message_id"] or None, account_id=account["id"], uidvalidity=uidvalidity,
            content_hash=database.compute_dedup_hash(details["message_id"], details["sender"], details["subject"],
                                                     details["date_received"], details["recipients"]),
        )
    database.flush()
    if email_id is not None:
        database.update_email_fields(email_id, reported_at=at)
    audit.record(account["id"], email_id, "api" if source == "api" else "user", entry["action"], source,
                 {"sender": details["sender"], "message_id": details["message_id"] or None, "folder": folder})
    return email_id


def _mark_moved(account, email_id, kind, target):
    """Quarantine fields after a report moved the message: spam is in
    quarantine now, not-spam is out of it."""
    if email_id is None:
        return
    if kind == "spam":
        database.update_email_fields(email_id, quarantined_at=_now(), quarantine_folder=target,
                                     origin_folder=account["folder"], released_at=None, is_spam=1)
    else:
        database.update_email_fields(email_id, quarantined_at=None, quarantine_folder=None, released_at=_now(),
                                     is_spam=0)


def _summary(result, moved_to):
    parts = ["learned" if result["learned"] else "not learned"]
    if result["list"]:
        parts.append("%s on %s" % (result["sender"], result["list"]))
    if moved_to:
        parts.append("moved to %s" % moved_to)
    return ", ".join(parts)


def _report_uid(client, account, folder, kind, spam_folder, uid, uidvalidity, seen_before=False):
    """Report one message of a report folder. Returns "reported", "skipped",
    or "postponed" when it has no emails row yet and was not seen before:
    the watcher may be about to write the row of a message it moved here."""
    data = client.fetch([uid], ["BODY.PEEK[]", "ENVELOPE"]).get(uid)
    if not data:
        return "skipped"
    raw = data.get(b"BODY[]", b"")
    details = _details(raw, data.get(b"ENVELOPE"))
    database.flush()
    row = _tracked_row(account["id"], details)
    if row is None:
        if not seen_before:
            return "postponed"
        if folder == spam_folder:
            # Never in the watched folder: the provider filed it there.
            logger.debug("[%s] UID %s in %s was not seen by boxwatchr, not a report", account["name"], uid, folder)
            return "skipped"
    elif _moved_by_boxwatchr(row, folder):
        logger.debug("[%s] UID %s in %s was moved there by boxwatchr, not a report", account["name"], uid, folder)
        return "skipped"
    return _report_message(client, account, folder, uid, kind, spam_folder, uidvalidity, "folder", raw, details, row)


def _report_message(client, account, folder, uid, kind, spam_folder, uidvalidity, source, raw, details, row):
    """Report one fetched message and move it where its kind belongs:
    spam to the spam folder, not-spam to the watched folder."""
    target = spam_folder if kind == "spam" else account["folder"]
    if row is not None and _last_report(row) == "report_" + kind:
        # Already reported (through the API, or a move that failed): only move it.
        if target != folder and _move_reported(client, account, folder, uid, target):
            _mark_moved(account, row["id"], kind, target)
        return "skipped"
    result = report(account, raw, kind, source, details)
    if result.get("dry_run"):
        return "skipped"
    email_id = _record(account, kind, source, details, raw, folder, uid, uidvalidity)
    moved_to = None
    if target == folder:
        # Already where it belongs (a user's move); the row follows.
        _mark_moved(account, email_id, kind, target)
    elif _move_reported(client, account, folder, uid, target):
        moved_to = target
        _mark_moved(account, email_id, kind, target)
    logger.info("[%s] UID %s in %s reported as %s (%s): %s", account["name"], uid, folder, kind, source,
                _summary(result, moved_to))
    return "reported"


def _move_reported(client, account, folder, uid, target):
    """Move a reported message. A refused move is logged and not retried;
    a lost connection is raised so the poll is tried again."""
    try:
        imap.move_message(client, uid, target)
        return True
    except _RETRY_ERRORS:
        raise
    except imaplib.IMAP4.error as e:
        logger.error("[%s] UID %s in %s was reported but could not be moved to %s: %s",
                     account["name"], uid, folder, target, e)
        return False


def poll_folder(client, account, folder, kind, spam_folder, stop_event=None):
    """Report the messages that arrived in a report folder since the last
    poll. Returns how many were reported."""
    if kind == "ham" and folder == spam_folder:
        logger.warning("[%s] The not-spam report folder %s is the spam folder, not checking it",
                       account["name"], folder)
        return 0
    info = imap.select_folder(client, folder)
    uidvalidity = info.get(b"UIDVALIDITY")
    state = database.get_report_state(account["id"], folder)
    postponed = _postponed.setdefault((account["id"], folder), set())
    if state is None or state[0] != uidvalidity:
        # Whatever is in the folder at this point was never reported; only later arrivals are.
        if state is not None:
            logger.warning("[%s] UIDVALIDITY of report folder %s changed, starting after the messages in it",
                           account["name"], folder)
        postponed.clear()
        database.set_report_state(account["id"], folder, uidvalidity, max(client.search(["ALL", "UNDELETED"]), default=0))
        return 0
    last_uid = state[1]
    # "n:*" always returns the highest UID, even when it is below n.
    uids = sorted(u for u in client.search(["UID", "%d:*" % (last_uid + 1), "UNDELETED"]) if u > last_uid)
    reported = 0
    waiting = False
    for uid in uids:
        if stop_event is not None and stop_event.is_set():
            break
        try:
            outcome = _report_uid(client, account, folder, kind, spam_folder, uid, uidvalidity, uid in postponed)
        except _RETRY_ERRORS:
            raise
        except Exception as e:
            logger.error("[%s] Could not handle UID %s in report folder %s, skipping it: %s",
                         account["name"], uid, folder, e)
            outcome = "skipped"
        if outcome == "postponed":
            postponed.add(uid)
            waiting = True
            continue
        postponed.discard(uid)
        reported += outcome == "reported"
        # The first postponed UID holds last_uid back until the next poll.
        if not waiting:
            database.set_report_state(account["id"], folder, uidvalidity, uid)
    return reported


def report_raw(account_id, raw_bytes, kind):
    """Report a message uploaded through the API: learn it, update the
    lists and, when the message is found by its Message-ID, move it (spam
    from the watched folder to the spam folder, ham from the spam folder to
    the watched folder). Returns a summary for the JSON reply."""
    if kind not in KINDS:
        raise ValueError("kind must be spam or ham")
    row = database.get_account(account_id)
    if row is None:
        raise ValueError("unknown account %s" % account_id)
    if not row["enabled"]:
        raise ValueError("account %s is disabled" % account_id)
    account = config.account_dict(row)
    details = _details(raw_bytes)
    with _account_lock(account_id):
        result = report(account, raw_bytes, kind, "api", details)
        result.update(message_id=details["message_id"] or None, found=False, moved_to=None)
        if result.get("dry_run") or not details["message_id"]:
            return result
        client = None
        try:
            client = imap.connect(account=account)
            spam_folder = _spam_folder(client, imap.list_folder_names(client))
            source, target = (account["folder"], spam_folder) if kind == "spam" else (spam_folder, account["folder"])
            info = imap.select_folder(client, source)
            uids = imap.search_message_id(client, details["message_id"])
            if uids:
                uid = max(uids)
                envelope = (client.fetch([uid], ["ENVELOPE"]).get(uid) or {}).get(b"ENVELOPE")
                email_id = _record(account, kind, "api", _details(raw_bytes, envelope), raw_bytes, source, uid,
                                   info.get(b"UIDVALIDITY"))
                imap.move_message(client, uid, target)
                _mark_moved(account, email_id, kind, target)
                result.update(found=True, moved_to=target)
            else:
                _record(account, kind, "api", details, raw_bytes)
        except Exception as e:
            logger.warning("[%s] The %s report was learned but the message could not be moved: %s",
                           account["name"], kind, e)
            result["error"] = "The message was learned but could not be moved: %s" % e
        finally:
            if client is not None:
                try:
                    client.logout()
                except Exception:
                    pass
    logger.info("[%s] Message %s reported as %s (api): %s",
                account["name"], details["message_id"], kind, _summary(result, result["moved_to"]))
    return result


# ---------------------------------------------------------------------------
# Keywords
# ---------------------------------------------------------------------------

_KEYWORD_NAMES = {k.lower(): k for k in SPAM_KEYWORDS + HAM_KEYWORDS}


def _keywords(flags):
    """The report keywords among an IMAP flag list, spelled as above."""
    found = set()
    for flag in flags or ():
        flag = flag.decode("ascii", errors="replace") if isinstance(flag, bytes) else str(flag)
        if flag.lower() in _KEYWORD_NAMES:
            found.add(_KEYWORD_NAMES[flag.lower()])
    return found


def _search_keywords(client):
    found = {}
    for keyword in SPAM_KEYWORDS + HAM_KEYWORDS:
        for uid in client.search(["KEYWORD", keyword, "UNDELETED"]):
            found.setdefault(uid, set()).add(keyword)
    return found


def _keyword_kind(added, now):
    if added & set(SPAM_KEYWORDS) and not now & set(HAM_KEYWORDS):
        return "spam"
    if added & set(HAM_KEYWORDS) and not now & set(SPAM_KEYWORDS):
        return "ham"
    return None


def remember_keywords(account_id, folder, uid, flags):
    """The report keywords a message had when the watcher processed it. They
    were set before the user saw it (a server filter), so they are no report."""
    found = _keywords(flags)
    if account_id and found:
        database.set_keyword_state(account_id, folder, {uid: " ".join(sorted(found))})


def _keyword_counts(account, folder, uid, kind, spam_folder, row, before):
    """Whether a keyword just set on a message is the user's report."""
    if kind == "ham":
        # Not junk is only news on the way back from spam.
        # Quarantined means moved as spam (is_spam), not sorted into Newsletters or an archive.
        return bool(before & set(SPAM_KEYWORDS)) or folder == spam_folder or (
            row is not None and (row["is_spam"] == 1 or _moved_by_boxwatchr(row, spam_folder)))
    if row is None:
        # Not seen by boxwatchr: filed by the provider or not processed yet.
        return False
    if folder == spam_folder:
        # Moved there by the user, not by boxwatchr.
        return not _moved_by_boxwatchr(row, folder)
    # Processed without it: the watcher may have just remembered it arriving with the keyword.
    fresh = set(database.get_keyword_state(account["id"], folder).get(uid, "").split())
    return folder == account["folder"] and not fresh & set(SPAM_KEYWORDS)


def _keyword_report(client, account, folder, uid, kind, spam_folder, uidvalidity, before=frozenset()):
    data = client.fetch([uid], ["BODY.PEEK[]", "ENVELOPE"]).get(uid)
    if not data:
        return "skipped"
    raw = data.get(b"BODY[]", b"")
    details = _details(raw, data.get(b"ENVELOPE"))
    database.flush()
    row = _tracked_row(account["id"], details)
    if not _keyword_counts(account, folder, uid, kind, spam_folder, row, before):
        logger.debug("[%s] UID %s in %s has a %s keyword that is not a report", account["name"], uid, folder, kind)
        return "skipped"
    return _report_message(client, account, folder, uid, kind, spam_folder, uidvalidity, "keyword", raw, details, row)


def check_keywords(client, account, folder, spam_folder, uidvalidity, uids=None, uidnext=None):
    """Report the messages of folder (selected read-write on client) whose
    spam or not-spam keyword was set since the last check. uids limits the
    check to those messages (IDLE said their flags changed); without it the
    whole folder is searched. uidnext (from SELECT) moves the mark of the
    first check past mail that is still arriving. Returns how many were
    reported."""
    account_id = account["id"]
    if folder == trash_folder_of(account_id):
        return 0
    state = database.get_keyword_state(account_id, folder)
    mark = (state.pop(0, "") or "").split()
    if not mark or mark[0] != str(uidvalidity):
        # First check of the folder or it was renumbered: only later changes count.
        current = _search_keywords(client)
        high = max([uidnext - 1 if uidnext else 0] + list(current))
        rows = {uid: " ".join(sorted(k)) for uid, k in current.items()}
        rows[0] = "%s %s" % (uidvalidity, high)
        database.set_keyword_state(account_id, folder, rows, replace=True)
        return 0
    high = int(mark[1]) if len(mark) > 1 else 0
    if uids is None:
        current = _search_keywords(client)
        check = sorted(current)
    else:
        fetched = client.fetch(sorted(uids), ["FLAGS"]) if uids else {}
        current = {uid: _keywords(data.get(b"FLAGS")) for uid, data in fetched.items()}
        check = sorted(set(uids) & set(fetched))
    changes = {}
    reported = 0
    try:
        for uid in check:
            now = current.get(uid, set())
            before = set(state.get(uid, "").split())
            if now != before:
                changes[uid] = " ".join(sorted(now))
            kind = _keyword_kind(now - before, now)
            if kind is None:
                continue
            try:
                outcome = _keyword_report(client, account, folder, uid, kind, spam_folder, uidvalidity, before)
            except _RETRY_ERRORS:
                changes.pop(uid, None)
                raise
            except Exception as e:
                logger.error("[%s] Could not report UID %s in %s from its keywords: %s", account["name"], uid, folder, e)
                outcome = "skipped"
            reported += outcome == "reported"
    finally:
        if uids is None:
            changes.update({uid: "" for uid in state if uid not in current})
            changes[0] = "%s %s" % (uidvalidity, max([high, uidnext - 1 if uidnext else 0] + list(current)))
        database.set_keyword_state(account_id, folder, changes)
    return reported


def keyword_changes(client, account, uids, uidvalidity):
    """IDLE told the watcher the flags of these UIDs in its folder changed."""
    if not keyword_reports_on(account) or is_gmail(account):
        return 0
    with _account_lock(account["id"]):
        return check_keywords(client, account, account["folder"], spam_folder_of(account["id"]), uidvalidity, uids=uids)


def moved_back(account, row, raw):
    """A message boxwatchr moved to the spam folder is back in the watched
    folder: the user moved it, so it is not spam. Returns True when this
    was reported. Coming back from the Trash folder is not a report."""
    if not keyword_reports_on(account):
        return False
    spam_folder = spam_folder_of(account["id"])
    history = row_history(row)
    last = history[-1] if history else {}
    from_spam = last.get("by") == "boxwatchr" and last.get("action") == "move" and last.get("destination") == spam_folder
    if not from_spam or spam_folder == trash_folder_of(account["id"]):
        return False
    with _account_lock(account["id"]):
        details = _details(raw)
        details.update(sender=row["sender"] or details["sender"], subject=row["subject"] or "",
                       date_received=row["date_received"] or "",
                       recipients=[r for r in (row["recipients"] or "").split(",") if r])
        result = report(account, raw, "ham", "keyword", details)
        if result.get("dry_run"):
            return False
        email_id = _record(account, "ham", "keyword", details, raw)
        _mark_moved(account, email_id or row["id"], "ham", account["folder"])
    logger.info("[%s] Message %s was moved out of %s by the user, reported as not spam: %s",
                account["name"], row["message_id"] or row["id"], spam_folder, _summary(result, None))
    return True


# ---------------------------------------------------------------------------
# Report folder threads
# ---------------------------------------------------------------------------

class ReportWatcher:
    """Polls one account's report folders in its own thread."""

    def __init__(self, account):
        self.account = account
        self.account_id = account["id"]
        self.account_name = account["name"]
        self._stop_event = threading.Event()
        self._thread = None
        self.state = "starting"
        self.last_error = None
        self.last_poll_at = None
        self.reported_count = 0

    def folders(self):
        """(kind, folder) for each report folder that is set. The watched
        folder never counts: every message in it would be a report."""
        pairs = [(kind, self.account.get("report_%s_folder" % kind)) for kind in KINDS]
        return [(kind, folder) for kind, folder in pairs if folder and folder != self.account.get("folder")]

    def start(self):
        self._thread = threading.Thread(target=self._main, daemon=True, name="reports-%s" % self.account_name)
        self._thread.start()
        watched = ["%s: %s" % pair for pair in self.folders()]
        if keyword_reports_on(self.account):
            watched.append("keywords")
        logger.info("[%s] Report watcher started (%s)", self.account_name, ", ".join(watched))

    def stop(self):
        self._stop_event.set()

    def join(self, timeout):
        if self._thread is not None:
            self._thread.join(timeout)

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def _poll(self, client):
        folder_names = imap.list_folder_names(client)
        spam_folder = _spam_folder(client, folder_names)
        with _account_lock(self.account_id):
            for kind, folder in self.folders():
                if self._stop_event.is_set():
                    return
                if folder not in folder_names:
                    self.last_error = "report folder %r not found on the server" % folder
                    logger.warning("[%s] Report folder %r does not exist on the server", self.account_name, folder)
                    continue
                if kind == "ham" and folder == spam_folder:
                    self.last_error = "the not-spam report folder %r is the spam folder" % folder
                self.reported_count += poll_folder(client, self.account, folder, kind, spam_folder,
                                                   self._stop_event)
            if keyword_reports_on(self.account) and not self._stop_event.is_set():
                self._poll_keywords(client, folder_names, spam_folder)
        self.last_poll_at = _now()

    def _poll_keywords(self, client, folder_names, spam_folder):
        if is_gmail(self.account):
            if spam_folder in folder_names and spam_folder not in dict(self.folders()).values():
                self.reported_count += poll_folder(client, self.account, spam_folder, "spam", spam_folder,
                                                   self._stop_event)
            return
        for folder in dict.fromkeys((self.account["folder"], spam_folder)):
            if self._stop_event.is_set() or folder not in folder_names:
                continue
            info = imap.select_folder(client, folder)
            self.reported_count += check_keywords(client, self.account, folder, spam_folder,
                                                  info.get(b"UIDVALIDITY"), uidnext=info.get(b"UIDNEXT"))

    def _main(self):
        backoff = BACKOFF_MIN
        while not self._stop_event.is_set():
            client = None
            try:
                self.state = "connecting"
                client = imap.connect(account=self.account)
                while not self._stop_event.is_set():
                    self.state = "polling"
                    self.last_error = None
                    self._poll(client)
                    backoff = BACKOFF_MIN
                    self.state = "idle"
                    if self._stop_event.wait(_poll_seconds()):
                        break
            except Exception as e:
                if self._stop_event.is_set():
                    break
                self.state = "reconnecting"
                self.last_error = str(e)
                logger.warning("[%s] Report folder check failed: %s - retrying in %ss", self.account_name, e, backoff)
                self._stop_event.wait(backoff)
                backoff = min(backoff * 2, BACKOFF_MAX)
            finally:
                if client is not None:
                    try:
                        client.logout()
                    except Exception:
                        pass
        self.state = "stopped"
        logger.info("[%s] Report folder watcher stopped", self.account_name)


def _wanted():
    return {a["id"]: a for a in config.get_all_account_dicts()
            if a.get("report_spam_folder") or a.get("report_ham_folder") or keyword_reports_on(a)}


def sync():
    """Start, stop and restart the report threads to match the accounts:
    one per enabled account with a report folder or keyword reports. Called with
    watchers.sync. Returns {"started": [...], "stopped": [...]}."""
    actions = {"started": [], "stopped": []}
    with _lock:
        wanted = _wanted()
        for account_id, watcher in list(_watchers.items()):
            account = wanted.get(account_id)
            if account is None or any(watcher.account.get(k) != account.get(k) for k in _RESTART_KEYS):
                # A replacement waits for the account lock, so the two never poll at once.
                watcher.stop()
                del _watchers[account_id]
                actions["stopped"].append(account_id)
        for account_id, account in wanted.items():
            if account_id not in _watchers:
                watcher = ReportWatcher(account)
                _watchers[account_id] = watcher
                watcher.start()
                actions["started"].append(account_id)
    return actions


start_all = sync


def stop_all(timeout=STOP_TIMEOUT):
    with _lock:
        current = list(_watchers.values())
        _watchers.clear()
    for watcher in current:
        watcher.stop()
    deadline = time.monotonic() + timeout
    for watcher in current:
        watcher.join(max(0.0, deadline - time.monotonic()))


def status():
    with _lock:
        rows = [{
            "account_id": w.account_id,
            "name": w.account_name,
            "alive": w.is_alive(),
            "state": w.state,
            "folders": dict((kind, folder) for kind, folder in w.folders()),
            "keywords": keyword_reports_on(w.account),
            "last_error": w.last_error,
            "last_poll_at": w.last_poll_at,
            "reported_count": w.reported_count,
        } for w in _watchers.values()]
    return sorted(rows, key=lambda r: r["name"].lower())
