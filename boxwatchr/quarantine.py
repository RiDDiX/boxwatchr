"""Quarantine: mail a rule, a report or a campaign moved away from where it
arrived. Every such move sets quarantined_at, quarantine_folder and
origin_folder on the emails row; release() moves the message back,
delete() sends it to the Trash folder, undo() reverts a move made in the
last UNDO_MINUTES. Rows go with the e-mail retention (email_prune_days).

A message moved back gets a "release" or "undo" history entry, so the
watcher knows it when it shows up again and does not run the rules on it.
"""

import re
from datetime import datetime, timedelta, timezone

from boxwatchr import audit, config, database, imap, reports, spam
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.quarantine")

UNDO_MINUTES = 10

# A CR or LF in a SEARCH value would end the command; a trailing {n} would open a literal.
_UNSAFE_SEARCH = re.compile(r"[\x00-\x1f\x7f]|\{\d+\+?\}\Z")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def list(account_id=None, filters=None):
    """Quarantined mail as dicts, newest first. filters: folder, sender, q
    (subject or sender text), since, before (keyset), limit."""
    f = dict(filters or {})
    rows = database.get_quarantined(account_id, folder=f.get("folder"), sender=f.get("sender"), query=f.get("q"),
                                    since=f.get("since"), before=f.get("before"), limit=int(f.get("limit") or 100))
    return [dict(row) for row in rows]


def _row(email_id):
    row = database.get_email(email_id)
    if row is None:
        raise LookupError("no such message: %s" % email_id)
    return row


def _account(row):
    account = database.get_account(row["account_id"]) if row["account_id"] else None
    if account is None:
        raise LookupError("the account of message %s is gone" % row["id"])
    return config.account_dict(account)


def find_uid(client, row, folder):
    """UID of the row's message in the selected folder, or None. A stored
    Message-ID that clean_message_id rejects is never searched for; such a
    message is found like one without a Message-ID."""
    message_id = imap.clean_message_id(row["message_id"])
    if message_id:
        uids = imap.search_message_id(client, message_id)
        return max(uids) if uids else None
    if folder == row["folder"]:
        try:
            uid = int(row["uid"])
        except (TypeError, ValueError):
            uid = 0
        if uid > 0 and imap.uid_exists(client, uid):
            return uid
    return _search_headers(client, row)


def _search_headers(client, row):
    """Without a usable Message-ID: the one message whose Subject, From and
    Date match the row. None when none or several do, or when a value is not
    safe to send inline."""
    criteria = []
    if row["subject"]:
        criteria += ["SUBJECT", row["subject"]]
    if row["sender"]:
        criteria += ["FROM", row["sender"]]
    if row["date_received"]:
        try:
            criteria += ["SENTON", datetime.strptime(row["date_received"][:10], "%Y-%m-%d").date()]
        except ValueError:
            pass
    if not criteria or any(isinstance(c, str) and _UNSAFE_SEARCH.search(c) for c in criteria):
        return None
    text = "".join(c for c in criteria if isinstance(c, str))
    uids = client.search(criteria) if text.isascii() else client.search(criteria, "UTF-8")
    return uids[0] if len(uids) == 1 else None


def _move(account, row, source, target, client=None, fetch=False):
    """Move the row's message from source to target. Returns the raw message
    when fetch is set. Raises LookupError when it is not in source."""
    own = client is None
    client = client or imap.connect(account=account)
    try:
        imap.select_folder(client, source)
        uid = find_uid(client, row, source)
        if uid is None:
            raise LookupError("the message is no longer in %s" % source)
        raw = None
        if fetch:
            raw = (client.fetch([uid], ["BODY.PEEK[]"]).get(uid) or {}).get(b"BODY[]")
        if target is None:
            client.delete_messages([uid])
            if client.has_capability("UIDPLUS"):
                client.expunge([uid])
        else:
            if config.enabled("create_missing_folders"):
                imap.ensure_folder(client, target)
            imap.move_message(client, uid, target, email_id=row["id"])
        return raw
    finally:
        if own:
            try:
                client.logout()
            except Exception:
                pass


def _settle(row, action, actor, reason, details, entry=None, **fields):
    if entry is None:
        entry = {"at": _now(), "by": "user" if actor in ("user", "api") else "boxwatchr", "action": action}
        if details.get("destination"):
            entry["destination"] = details["destination"]
    database.flush()
    fresh = database.get_email(row["id"]) or row
    database.update_email_fields(row["id"], history=reports.row_history(fresh) + [entry], **fields)
    audit.record(row["account_id"], row["id"], actor, action, reason, details)


def _dry_run(action, row):
    logger.info("DRYRUN: would %s message %s", action, row["id"], extra={"email_id": row["id"]})
    return {"email_id": row["id"], "dry_run": True}


def release(email_id, allow=False, actor="user", learn=False, client=None):
    """Move a quarantined message back where it came from. learn teaches
    rspamd it is ham, allow puts the sender on the account's allow list.
    client is an open connection to reuse (bulk jobs)."""
    row = _row(email_id)
    if not row["quarantined_at"]:
        raise ValueError("message %s is not in quarantine" % email_id)
    if config.DRYRUN:
        return _dry_run("release", row)
    account = _account(row)
    target = row["origin_folder"] or account["folder"]
    raw = _move(account, row, row["quarantine_folder"], target, client=client, fetch=learn)
    learned = None
    if learn and raw:
        learned = spam.learn_ham(raw, email_id=email_id) or False
    sender = (row["sender"] or "").lower()
    if allow and "@" in sender:
        database.add_account_list_entry(row["account_id"], "allow_sender", sender)
        database.remove_account_list_entry(row["account_id"], "block_sender", sender)
    _settle(row, "release", actor, "released", {"destination": target, "folder": row["quarantine_folder"],
                                                "learned": learned, "allowed": bool(allow and "@" in sender)},
            quarantined_at=None, quarantine_folder=None, released_at=_now(), is_spam=0)
    logger.info("[%s] Message %s released from %s to %s", account["name"], email_id, row["quarantine_folder"], target,
                extra={"email_id": email_id})
    return {"email_id": email_id, "moved_to": target, "learned": learned, "allowed": bool(allow and "@" in sender)}


def learn(email_id, kind, actor="user", client=None):
    """Teach rspamd one stored message as spam or ham, fetched from where it
    is now. Returns (ok, message)."""
    if kind not in ("spam", "ham"):
        raise ValueError("kind must be spam or ham")
    row = _row(email_id)
    if config.DRYRUN:
        return True, "dry run: would learn it as %s" % kind
    account = _account(row)
    folder = row["quarantine_folder"] if row["quarantined_at"] else row["folder"]
    own = client is None
    client = client or imap.connect(account=account)
    try:
        imap.select_folder(client, folder, readonly=True)
        uid = find_uid(client, row, folder)
        data = client.fetch([uid], ["BODY.PEEK[]"]).get(uid) if uid is not None else None
    finally:
        if own:
            try:
                client.logout()
            except Exception:
                pass
    if not data:
        return False, "the message is no longer in %s" % folder
    learned = (spam.learn_spam if kind == "spam" else spam.learn_ham)(data.get(b"BODY[]", b""), email_id=email_id)
    if not learned:
        return False, spam.last_learn_error() or "rspamd did not learn it"
    database.update_email_fields(email_id, rspamd_learned=kind)
    audit.record(row["account_id"], email_id, actor, "learn_" + kind, "learned", {"result": learned})
    return True, "learned as %s" % kind if learned == "learned" else "rspamd had learned it already"


def delete(email_id, actor="user"):
    """Move a quarantined message to the Trash folder; without a known
    Trash folder it is marked deleted (and expunged where UIDPLUS allows)."""
    row = _row(email_id)
    if not row["quarantined_at"]:
        raise ValueError("message %s is not in quarantine" % email_id)
    if config.DRYRUN:
        return _dry_run("delete", row)
    account = _account(row)
    trash = reports.trash_folder_of(account["id"])
    source = row["quarantine_folder"]
    target = trash if trash and trash != source else None
    _move(account, row, source, target)
    _settle(row, "delete", actor, "deleted", {"destination": target, "folder": source},
            quarantined_at=None, quarantine_folder=None)
    logger.info("[%s] Message %s deleted from %s", account["name"], email_id, source, extra={"email_id": email_id})
    return {"email_id": email_id, "moved_to": target}


def undo(email_id, actor="user"):
    """Move a message back that a rule, report or quarantine moved less than
    UNDO_MINUTES ago."""
    row = _row(email_id)
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=UNDO_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    moves = [e for e in audit.entries(email_id=email_id) if e["action"] in ("move", "quarantine", "report_spam")]
    if not row["quarantined_at"] or not moves or moves[-1]["at"] < cutoff:
        raise ValueError("Nothing to undo: only moves of the last %s minutes can be undone." % UNDO_MINUTES)
    if config.DRYRUN:
        return _dry_run("undo", row)
    account = _account(row)
    target = row["origin_folder"] or account["folder"]
    _move(account, row, row["quarantine_folder"], target)
    _settle(row, "undo", actor, "undone", {"destination": target, "folder": row["quarantine_folder"],
                                           "undid": moves[-1]["id"]},
            quarantined_at=None, quarantine_folder=None, released_at=_now(), is_spam=0)
    logger.info("[%s] Move of message %s undone, back in %s", account["name"], email_id, target,
                extra={"email_id": email_id})
    return {"email_id": email_id, "moved_to": target}


def quarantine(email_id, actor="user", client=None, reason=""):
    """Move a message from its folder to the account's spam folder. client
    is an open connection to reuse (the campaign job)."""
    row = _row(email_id)
    if row["quarantined_at"]:
        return {"email_id": email_id, "moved_to": row["quarantine_folder"], "already": True}
    if config.DRYRUN:
        return _dry_run("quarantine", row)
    account = _account(row)
    target = reports.spam_folder_of(account["id"])
    source = row["folder"]
    _move(account, row, source, target, client=client)
    at = _now()
    # In the history as boxwatchr's move, so the report checks of the spam folder leave it alone.
    _settle(row, "quarantine", actor, reason or "quarantined", {"destination": target, "folder": source},
            entry={"at": at, "by": "boxwatchr", "action": "move", "destination": target},
            quarantined_at=at, quarantine_folder=target, origin_folder=source, released_at=None, is_spam=1)
    logger.info("[%s] Message %s quarantined in %s (%s)", account["name"], email_id, target, reason or actor,
                extra={"email_id": email_id})
    return {"email_id": email_id, "moved_to": target}
