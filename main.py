import sys
import json
import uuid
import time
import signal as _signal
import threading
from datetime import datetime, timedelta, timezone
from email import message_from_bytes, message_from_string
from boxwatchr import config, imap, spam, rules, health, watchers, database, blocklists, rspamd_admin, netcheck, __version__
from boxwatchr.notes import action_sentence, failed_action_sentence, skipped_learn_sentence, build_notes_opener
from boxwatchr.database import set_processing, clear_email_id_from_logs, enqueue_email, enqueue_email_update, get_known_uids, get_unprocessed_emails, get_email_by_content_hash, get_emails_by_message_id, get_email_by_uid, update_email_uid, compute_content_hash, compute_dedup_hash
from boxwatchr.rules import TERMINAL_ACTIONS
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.main")

_BANNER = r"""
     ____ _________ ____ ____ ____ ____ ____ ____ ____ ____ ____
    ||> |||       |||b |||o |||x |||w |||a |||t |||c |||h |||r ||
    ||__|||_______|||__|||__|||__|||__|||__|||__|||__|||__|||__||
    |/__\|/_______\|/__\|/__\|/__\|/__\|/__\|/__\|/__\|/__\|/__\|
"""

_LEARN_ACTIONS = {"learn_spam", "learn_ham"}
MAX_RETRIES = 5

_decode = rules.decode_header_value
_parse_headers = rules.parse_headers
_resolve_list_flags = rules.build_list_flags

def _handle_sigterm(signum, frame):
    health.request_shutdown()

def _print_banner():
    lines = _BANNER.split("\n")
    width = max(len(line) for line in lines)
    print(_BANNER, flush=True)
    print(__version__.center(width), flush=True)
    print(flush=True)

def _print_startup_checks(accounts, all_rules):
    divider = "=" * 35
    print(divider, flush=True)
    print("boxwatchr checks", flush=True)
    print(divider, flush=True)
    print("RSPAMD password %s" % ("configured" if config.RSPAMD_PASSWORD else "NOT set"), flush=True)
    print("Accounts configured: %d" % len(accounts), flush=True)
    for acct in accounts:
        print("  [%s] %s:%s -> %s" % (acct["name"], acct["host"], acct["port"], acct["folder"]), flush=True)
    print("Dry run: %s" % ("enabled" if config.DRYRUN else "disabled"), flush=True)
    total_rules = sum(len(r) for r in all_rules.values())
    print("Rules loaded: %d" % total_rules, flush=True)
    print(flush=True)

def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

def _envelope_fields(envelope):
    """Return (sender, subject, date_received, recipients) from an ENVELOPE."""
    if envelope is None:
        return "", "", "", []

    sender = ""
    if envelope.from_:
        addr = envelope.from_[0]
        mailbox = _decode(addr.mailbox) if addr.mailbox else ""
        host = _decode(addr.host) if addr.host else ""
        sender = "%s@%s" % (mailbox, host) if host else mailbox

    subject = _decode(envelope.subject)

    date_received = ""
    if envelope.date:
        date_received = envelope.date.strftime("%Y-%m-%d %H:%M:%S")

    recipients = []
    for addr_list in (envelope.to, envelope.cc):
        if addr_list:
            for addr in addr_list:
                mailbox = _decode(addr.mailbox) if addr.mailbox else ""
                host = _decode(addr.host) if addr.host else ""
                if mailbox and host:
                    recipients.append("%s@%s" % (mailbox, host))
    return sender, subject, date_received, recipients

def _header_block(raw_message):
    """Header block as text, cut on the raw bytes. Decoding the whole block
    joins its lines; parse_headers decodes each value on its own."""
    if isinstance(raw_message, str):
        raw_message = raw_message.encode("utf-8", errors="replace")
    ends = [i for i in (raw_message.find(b"\r\n\r\n"), raw_message.find(b"\n\n")) if i >= 0]
    block = raw_message[:min(ends)] if ends else raw_message
    return block.decode("utf-8", errors="replace")

def _message_id(raw_headers):
    return (message_from_string(raw_headers).get("Message-ID") or "").strip()

def _parse_attachments(raw_message):
    if not raw_message:
        return []
    attachments = []
    try:
        if isinstance(raw_message, bytes):
            msg = message_from_bytes(raw_message)
        else:
            msg = message_from_string(raw_message)
        for part in msg.walk():
            if part.get_content_disposition() == "inline":
                continue
            filename = part.get_filename()
            if not filename:
                continue
            content_type = part.get_content_type() or ""
            if ";" in content_type:
                content_type = content_type.split(";")[0].strip()
            ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            attachments.append({
                "name": filename,
                "extension": ext,
                "content_type": content_type.lower(),
            })
    except Exception as e:
        logger.warning("Could not parse attachments: %s", e)
    return attachments

def _run_actions(client, uid, actions, raw_message, email_id, account_name):
    """Run the merged actions in order. One failing action does not stop
    the others. Returns (executed, all_ok, rspamd_learned) where executed
    is a list of (action, "ok" | "failed" | "skipped") and all_ok is False
    when an IMAP action failed."""
    executed = []
    all_ok = True
    rspamd_learned = None
    for action in actions:
        action_type = action["type"]
        if action_type in _LEARN_ACTIONS:
            label = "spam" if action_type == "learn_spam" else "ham"
            if config.DRYRUN:
                logger.info("DRYRUN: would submit UID %s to rspamd as %s", uid, label, extra={"email_id": email_id})
                executed.append((action, "ok"))
            elif not raw_message:
                logger.info(
                    "Skipping %s action for UID %s: raw message not available",
                    action_type, uid, extra={"email_id": email_id}
                )
                executed.append((action, "skipped"))
            else:
                learn = spam.learn_spam if action_type == "learn_spam" else spam.learn_ham
                if learn(raw_message, email_id=email_id):
                    rspamd_learned = label
                    executed.append((action, "ok"))
                else:
                    executed.append((action, "failed"))
            continue

        logger.debug(
            "[%s] Executing action %s (destination=%s) for UID %s",
            account_name, action_type, action.get("destination") or "none", uid,
            extra={"email_id": email_id}
        )
        try:
            imap.execute_action(client, action, uid, email_id=email_id)
            executed.append((action, "ok"))
        except Exception as e:
            logger.error(
                "[%s] Failed to execute action %s on UID %s: %s",
                account_name, action_type, uid, e,
                extra={"email_id": email_id}
            )
            executed.append((action, "failed"))
            all_ok = False
        if action_type in TERMINAL_ACTIONS:
            break
    return executed, all_ok, rspamd_learned

def _build_notes(matched_rules, executed, extra=None):
    parts = [build_notes_opener(matched_rules, config.DRYRUN)]
    if extra:
        parts.append(extra)
    if executed:
        for action, state in executed:
            if state == "skipped":
                parts.append(skipped_learn_sentence(action))
            elif state == "failed":
                parts.append(failed_action_sentence(action))
            else:
                parts.append(action_sentence(action, config.DRYRUN))
    else:
        parts.append("No action taken.")
    return " ".join(parts)

def _history_entries(executed, processed_at):
    if config.DRYRUN:
        return []
    entries = []
    for action, state in executed:
        # keep does nothing to the message, so there is nothing to record.
        if state != "ok" or action["type"] in _LEARN_ACTIONS or action["type"] == "keep":
            continue
        entry = {"at": processed_at, "by": "boxwatchr", "action": action["type"]}
        if "destination" in action:
            entry["destination"] = action["destination"]
        entries.append(entry)
    return entries

def _rule_matched_json(matched_rules):
    summary = rules.summarize_matches(matched_rules)
    return json.dumps(summary) if summary else None

def _stopping(stop_event):
    return stop_event is not None and stop_event.is_set()

def _record_baseline(client, account, uids, uidvalidity, note, stop_event=None):
    """Record messages as already handled without scoring them or running
    any rule. Only headers are fetched, one batch at a time, and each batch
    is written before the next is fetched."""
    uids = sorted(uids)
    count = 0
    for start in range(0, len(uids), imap.HEADER_FETCH_BATCH):
        if _stopping(stop_event):
            break
        batch = uids[start:start + imap.HEADER_FETCH_BATCH]
        count += _record_baseline_batch(client, account, batch, uidvalidity, note)
        database.flush()
    return count

def _record_baseline_batch(client, account, uids, uidvalidity, note):
    fetched = imap.fetch_headers(client, uids)
    processed_at = _now()
    count = 0
    for uid in uids:
        msg_data = fetched.get(uid)
        if not msg_data:
            continue
        raw_headers = _header_block(msg_data.get(b"BODY[HEADER]", b""))
        sender, subject, date_received, recipients = _envelope_fields(msg_data.get(b"ENVELOPE"))
        message_id = _message_id(raw_headers)
        enqueue_email(
            uid=str(uid),
            folder=account["folder"],
            sender=sender,
            recipients=",".join(recipients),
            subject=subject,
            date_received=date_received,
            message_size=msg_data.get(b"RFC822.SIZE", 0),
            spam_score=None,
            rule_matched=None,
            actions=[],
            raw_headers=raw_headers,
            attachments=[],
            processed=1,
            processed_at=processed_at,
            processed_notes=note,
            email_id=uuid.uuid4().hex[:12],
            history=[],
            message_id=message_id or None,
            account_id=account["id"],
            content_hash=compute_dedup_hash(message_id, sender, subject, date_received, recipients),
            uidvalidity=uidvalidity,
        )
        count += 1
    return count

def startup_scan(client, account, uidvalidity=None, stop_event=None):
    account_id = account["id"]
    folder = account["folder"]
    logger.info("[%s] Scanning %s for untracked emails", account["name"], folder)

    # Rows queued by the watch loop must be in the database before we
    # decide what is untracked, or a just-processed message runs twice.
    database.flush()
    current_uids = imap.get_existing_uids(client)
    # A long write elsewhere (the hourly prune) can hold the database for a
    # while; retry here instead of dropping the IMAP connection.
    known_uids = database.retry_locked(get_known_uids, folder, account_id=account_id)
    untracked = current_uids - known_uids
    first_scan = not database.retry_locked(database.baseline_done, account_id, folder)

    # The first scan of a folder would otherwise run rspamd and every rule
    # over the whole mailbox. Only the first one: mail arriving later is
    # processed, also when the first scan found an empty folder.
    if first_scan and config.BASELINE_NEW_ACCOUNTS and untracked:
        count = _record_baseline(
            client, account, untracked, uidvalidity, "Recorded as baseline, no action taken.", stop_event
        )
        if _stopping(stop_event):
            return current_uids
        database.retry_locked(database.mark_baseline_done, account_id, folder)
        logger.info(
            "[%s] First scan of %s: baselined %s existing email(s) without taking action",
            account["name"], folder, count
        )
        return current_uids
    if first_scan:
        database.retry_locked(database.mark_baseline_done, account_id, folder)

    if not untracked:
        logger.debug("[%s] No untracked emails found in %s", account["name"], folder)
        return current_uids

    # Pruned records come back as untracked, so record them and skip rules.
    email_days = config.EMAIL_PRUNE_DAYS
    if email_days > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=email_days)).date()
        old = untracked - imap.search_since(client, cutoff)
        if old:
            count = _record_baseline(
                client, account, old, uidvalidity,
                "Older than the %s day retention window, no action taken." % email_days,
                stop_event,
            )
            logger.info("[%s] Recorded %s untracked email(s) older than %s days without taking action", account["name"], count, email_days)
            if _stopping(stop_event):
                return current_uids
            untracked -= old

    logger.info("[%s] Found %s untracked email(s) in %s, processing now", account["name"], len(untracked), folder)

    for uid in sorted(untracked, reverse=True):
        if _stopping(stop_event):
            logger.info("[%s] Watcher stopping, the rest of the scan runs on the next start", account["name"])
            break
        logger.debug("[%s] Startup scan: processing untracked UID %s", account["name"], uid)
        try:
            message = imap.fetch_message(client, uid)
            if message is None:
                logger.info("[%s] UID %s disappeared before it could be fetched, skipping", account["name"], uid)
                continue
            process_email(client, uid, message, account=account, current_uids=current_uids, uidvalidity=uidvalidity)
        except Exception as e:
            logger.error("[%s] Failed to process email UID %s during startup scan: %s", account["name"], uid, e)

    logger.debug("[%s] Startup scan complete", account["name"])
    return current_uids

def _retry_or_give_up(retry_count, notes):
    """Count a failed retry. Returns (processed, retry_count, notes)."""
    retry_count += 1
    if retry_count >= MAX_RETRIES:
        return 1, retry_count, "%s Gave up after %s attempts." % (notes, MAX_RETRIES)
    return 0, retry_count, "%s Will retry." % notes

def reprocess_pending_emails(client, current_uids, account, stop_event=None):
    pending = database.retry_locked(get_unprocessed_emails, account_id=account["id"], folder=account["folder"])
    if not pending:
        logger.debug("[%s] No pending emails to reprocess", account["name"])
        return

    logger.info("[%s] Found %s pending email(s) to reprocess", account["name"], len(pending))

    for row in pending:
        if _stopping(stop_event):
            break
        try:
            _reprocess_one(client, current_uids, account, row)
        except Exception as e:
            # One bad row must not keep the watcher from reaching its watch loop.
            logger.error(
                "[%s] Failed to reprocess pending email %s: %s",
                account["name"], row["id"], e, extra={"email_id": row["id"]}
            )

    logger.debug("[%s] Pending email reprocessing complete", account["name"])

def _reprocess_one(client, current_uids, account, row):
    account_id = account["id"]
    email_id = row["id"]
    uid = int(row["uid"])
    spam_score = row["spam_score"]
    retry_count = row["retry_count"] or 0
    processed_at = _now()

    logger.debug(
        "[%s] Reprocessing pending email %s (UID %s, spam_score=%s, retries=%s)",
        account["name"], email_id, uid, spam_score, retry_count,
        extra={"email_id": email_id}
    )

    if uid not in current_uids:
        logger.info(
            "[%s] Pending email UID %s no longer in folder, marking processed",
            account["name"], uid,
            extra={"email_id": email_id}
        )
        enqueue_email_update(
            email_id,
            row["rule_matched"],
            json.loads(row["actions"] or "[]"),
            processed=1,
            processed_at=processed_at,
            processed_notes="Email no longer in folder since last run. No action taken.",
            history=None,
        )
        return

    try:
        stored_symbols = json.loads(row["rspamd_symbols"] or "[]")
    except (TypeError, ValueError):
        stored_symbols = []
    stored_action = row["rspamd_action"]

    # No score means rspamd was down when it arrived: fetch and score it now.
    raw_message = None
    rescored = False
    extra_note = None
    if spam_score is None:
        message = imap.fetch_message(client, uid)
        if message is None:
            enqueue_email_update(
                email_id, row["rule_matched"], json.loads(row["actions"] or "[]"),
                processed=1, processed_at=processed_at,
                processed_notes="Email no longer in folder since last run. No action taken.",
            )
            return
        raw_message = message[uid].get(b"BODY[]", b"")
        result = spam.check_message(
            raw_message, email_id=email_id, sender=row["sender"] or "",
            recipients=[r for r in (row["recipients"] or "").split(",") if r],
        )
        if result is None or result.get("error") == "transient":
            retry_count += 1
            if retry_count < MAX_RETRIES:
                logger.warning(
                    "[%s] rspamd still unavailable for pending UID %s (attempt %s of %s)",
                    account["name"], uid, retry_count, MAX_RETRIES, extra={"email_id": email_id}
                )
                enqueue_email_update(
                    email_id, row["rule_matched"], json.loads(row["actions"] or "[]"),
                    processed=0, processed_at=processed_at, processed_notes="rspamd unavailable. Will retry.",
                    retry_count=retry_count,
                )
                return
            # Last attempt: run the rules without a score rather than leave
            # the message unfiltered.
            logger.warning(
                "[%s] rspamd still unavailable for pending UID %s after %s attempts, evaluating rules without a score",
                account["name"], uid, retry_count, extra={"email_id": email_id}
            )
            extra_note = "rspamd unavailable, rules evaluated without a score."
        elif "error" in result:
            extra_note = "rspamd could not score this message (%s)." % result.get("detail")
        else:
            spam_score = result["score"]
            stored_action = result["action"]
            stored_symbols = result["symbols"]
            rescored = True

    email_data = {
        "sender": row["sender"] or "",
        "subject": row["subject"] or "",
        "recipients": [r for r in row["recipients"].split(",") if r] if row["recipients"] else [],
        "raw_headers": row["raw_headers"] or "",
        "attachments": json.loads(row["attachments"] or "[]"),
        "headers": _parse_headers(row["raw_headers"] or ""),
    }

    matched_rules = rules.evaluate(
        email_data,
        spam_score=spam_score,
        rspamd_action=stored_action,
        rspamd_symbols=stored_symbols,
        list_flags=_resolve_list_flags(account_id, row["sender"] or ""),
        email_id=email_id,
        account_id=account_id,
    )
    actions = rules.merge_actions(matched_rules)
    rule_name = ", ".join(r["name"] for r in matched_rules) or "none"
    logger.info(
        "[%s] Pending email UID %s re-evaluated: rule=%s, %s action(s): %s",
        account["name"], uid, rule_name, len(actions), [a["type"] for a in actions],
        extra={"email_id": email_id}
    )

    if raw_message is None and not config.DRYRUN and any(a["type"] in _LEARN_ACTIONS for a in actions):
        message = imap.fetch_message(client, uid)
        if message is not None:
            raw_message = message[uid].get(b"BODY[]", b"")

    executed, all_ok, rspamd_learned = _run_actions(client, uid, actions, raw_message, email_id, account["name"])
    processed_notes = _build_notes(matched_rules, executed, extra_note)

    if config.DRYRUN:
        processed = 0
    elif all_ok:
        processed = 1
    else:
        processed, retry_count, processed_notes = _retry_or_give_up(retry_count, processed_notes)

    current_history = json.loads(row["history"] or "[]")
    enqueue_email_update(
        email_id,
        _rule_matched_json(matched_rules),
        actions,
        processed=processed,
        processed_at=processed_at,
        processed_notes=processed_notes,
        history=current_history + _history_entries(executed, processed_at),
        rspamd_learned=rspamd_learned,
        spam_score=spam_score if rescored else None,
        rspamd_action=stored_action if rescored else None,
        rspamd_symbols=stored_symbols if rescored else None,
        retry_count=retry_count,
    )
    logger.debug("[%s] Enqueued update for pending email %s", account["name"], email_id, extra={"email_id": email_id})

def _stored_legacy_hash(row):
    recipients = [r for r in (row["recipients"] or "").split(",") if r]
    return compute_content_hash(row["sender"], row["subject"], row["date_received"], recipients)

def _find_existing(account_id, message_id, legacy_hash):
    """The tracked row this message is the same message as, or None. A
    Message-ID match only counts when sender, subject, date and recipients
    match too, so a reused Message-ID can't make another message skip the
    rules."""
    if message_id:
        rows = get_emails_by_message_id(message_id, account_id=account_id)
        for row in rows:
            if _stored_legacy_hash(row) == legacy_hash:
                return row
        if rows:
            logger.info(
                "Message-ID %s is already tracked for a message with a different sender, subject, "
                "date or recipients; treating this one as a new message", message_id
            )
    # Rows without a Message-ID, and rows from before 2.2, carry this hash.
    existing = get_email_by_content_hash(legacy_hash, account_id=account_id)
    if existing is not None and message_id and existing["message_id"] and existing["message_id"] != message_id:
        return None
    return existing

def _move_destination(existing):
    """The folder boxwatchr moved this row's message to, or None."""
    try:
        history = json.loads(existing["history"] or "[]")
        actions = json.loads(existing["actions"] or "[]")
    except (TypeError, ValueError):
        return None
    for entry in reversed(history):
        if entry.get("by") == "boxwatchr" and entry.get("action") == "move":
            return entry.get("destination")
    for action in actions:
        if action.get("type") == "move":
            return action.get("destination")
    return None

def _message_id_in_folder(client, destination, message_id, folder):
    """True when a message with this Message-ID is in destination. folder
    is selected read-write again afterwards, also when the lookup fails."""
    try:
        imap.select_folder(client, destination, readonly=True)
        return bool(client.search(["HEADER", "Message-ID", message_id]))
    except Exception as e:
        logger.warning("Could not look for %s in %s: %s", message_id, destination, e)
        return False
    finally:
        imap.select_folder(client, folder)

def _is_separate_copy(client, existing, folder, current_uids, message_id):
    """Decide whether a new UID that dedup matched to an existing row is a
    second copy of the message (True) or the same message under a new UID,
    e.g. moved back by the user or renumbered after a UIDVALIDITY change
    (False). Returns (separate, reason) for the log line."""
    if existing["folder"] != folder:
        return False, "tracked in %s" % existing["folder"]
    try:
        existing_uid = int(existing["uid"])
    except (TypeError, ValueError):
        return False, "no usable previous UID"
    if existing_uid <= 0:
        return False, "renumbered after a UIDVALIDITY change"
    if current_uids is not None:
        present = existing_uid in current_uids
    else:
        present = imap.uid_exists(client, existing_uid)
    if present:
        return True, "UID %s is still in the folder" % existing_uid
    if not message_id:
        return False, "UID %s is gone and there is no Message-ID to look for" % existing_uid
    destination = _move_destination(existing)
    if not destination:
        return True, "UID %s is gone and was not moved by boxwatchr" % existing_uid
    if _message_id_in_folder(client, destination, message_id, folder):
        return True, "UID %s was moved to %s and is still there" % (existing_uid, destination)
    return False, "UID %s was moved to %s and is no longer there, so it was moved back" % (existing_uid, destination)

def process_email(client, uid, message, account=None, current_uids=None, uidvalidity=None):
    # Use account dict if provided, fall back to config globals
    account_id = account["id"] if account else config.ACCOUNT_ID
    account_name = account["name"] if account else config.ACCOUNT_NAME
    folder = account["folder"] if account else config.IMAP_FOLDER

    # An empty string would still get inserted into emails.account_id and
    # then hit the FK as soon as the flusher runs. Treat it as missing.
    if not account_id:
        account_id = None

    if not message or not message.get(uid):
        logger.info("[%s] UID %s was not returned by the server, skipping", account_name, uid)
        return

    # The IDLE path only knows what the server reported, so a UID a rescan
    # already handled can show up here again.
    if get_email_by_uid(account_id, folder, uid) is not None:
        logger.debug("[%s] Email UID %s is already tracked, skipping", account_name, uid)
        return

    email_id = None
    email_enqueued = False
    set_processing(True)
    try:
        msg_data = message[uid]
        raw_message = msg_data.get(b"BODY[]", b"")
        message_size = msg_data.get(b"RFC822.SIZE", 0)
        sender, subject, date_received, recipients = _envelope_fields(msg_data.get(b"ENVELOPE"))
        raw_headers = _header_block(raw_message)
        message_id = _message_id(raw_headers)

        legacy_hash = compute_content_hash(sender, subject, date_received, recipients)
        content_hash = compute_dedup_hash(message_id, sender, subject, date_received, recipients)

        email_id = uuid.uuid4().hex[:12]

        logger.debug(
            "[%s] Email UID %s: sender=%s, subject=%r, recipients=%s",
            account_name, uid, sender, subject, recipients,
            extra={"email_id": email_id}
        )
        logger.debug(
            "[%s] Email UID %s: size=%s bytes, date=%s, email_id=%s, content_hash=%s",
            account_name, uid, message_size, date_received, email_id, content_hash,
            extra={"email_id": email_id}
        )

        existing = _find_existing(account_id, message_id, legacy_hash)
        if existing is not None:
            separate, reason = _is_separate_copy(client, existing, folder, current_uids, message_id)
            if separate:
                logger.info(
                    "[%s] Email UID %s matches tracked email %s (%s); processing it as a separate copy",
                    account_name, uid, existing["id"], reason,
                    extra={"email_id": email_id}
                )
            else:
                clear_email_id_from_logs(email_id)
                logger.info(
                    "[%s] Email UID %s already tracked (id=%s, %s), updating UID",
                    account_name, uid, existing["id"], reason,
                    extra={"email_id": existing["id"]}
                )
                email_id = existing["id"]
                update_email_uid(email_id, str(uid), account_id=account_id, folder=folder, uidvalidity=uidvalidity)
                email_enqueued = True
                return

        attachments = _parse_attachments(raw_message)
        logger.debug(
            "[%s] Email UID %s: %s attachment(s): %s",
            account_name, uid, len(attachments), [a["name"] for a in attachments],
            extra={"email_id": email_id}
        )

        email_data = {
            "sender": sender,
            "subject": subject,
            "recipients": recipients,
            "raw_headers": raw_headers,
            "attachments": attachments,
            "headers": _parse_headers(raw_headers),
        }
        row = {
            "uid": str(uid),
            "folder": folder,
            "sender": sender,
            "recipients": ",".join(recipients),
            "subject": subject,
            "date_received": date_received,
            "message_size": message_size,
            "raw_headers": raw_headers,
            "attachments": attachments,
            "email_id": email_id,
            "message_id": message_id or None,
            "account_id": account_id,
            "content_hash": content_hash,
            "uidvalidity": uidvalidity,
        }

        logger.info("[%s] Processing email UID %s from %s", account_name, uid, sender, extra={"email_id": email_id})

        rspamd_result = spam.check_message(raw_message, email_id=email_id, sender=sender, recipients=recipients)
        if rspamd_result is None or rspamd_result.get("error") == "transient":
            # Keep the row pending; reprocess_pending_emails scores it later.
            logger.warning(
                "[%s] rspamd unavailable for UID %s, will retry",
                account_name, uid, extra={"email_id": email_id}
            )
            enqueue_email(
                spam_score=None, rule_matched=None, actions=[], processed=0,
                processed_at=_now(), processed_notes="rspamd unavailable, will retry.",
                history=[], **row
            )
            email_enqueued = True
            return

        extra_note = None
        if "error" in rspamd_result:
            logger.warning(
                "[%s] rspamd could not score UID %s (%s), continuing without a score",
                account_name, uid, rspamd_result.get("detail"), extra={"email_id": email_id}
            )
            extra_note = "rspamd could not score this message (%s)." % rspamd_result.get("detail")
            spam_score = None
            rspamd_action = None
            rspamd_symbols = []
        else:
            spam_score = rspamd_result["score"]
            rspamd_action = rspamd_result["action"]
            rspamd_symbols = rspamd_result["symbols"]

        matched_rules = rules.evaluate(
            email_data,
            spam_score=spam_score,
            rspamd_action=rspamd_action,
            rspamd_symbols=rspamd_symbols,
            list_flags=_resolve_list_flags(account_id, sender),
            email_id=email_id,
            account_id=account_id,
        )
        actions = rules.merge_actions(matched_rules)
        rule_name = ", ".join(r["name"] for r in matched_rules) or "none"

        logger.debug(
            "[%s] Email UID %s: spam_score=%s, rule=%s, %s action(s): %s",
            account_name, uid, spam_score, rule_name, len(actions), [a["type"] for a in actions],
            extra={"email_id": email_id}
        )

        executed, all_ok, rspamd_learned = _run_actions(client, uid, actions, raw_message, email_id, account_name)
        processed_at = _now()
        processed_notes = _build_notes(matched_rules, executed, extra_note)
        if not all_ok and not config.DRYRUN:
            processed_notes += " Will retry."

        enqueue_email(
            spam_score=spam_score,
            rule_matched=_rule_matched_json(matched_rules),
            actions=actions,
            processed=0 if (config.DRYRUN or not all_ok) else 1,
            processed_at=processed_at,
            processed_notes=processed_notes,
            history=_history_entries(executed, processed_at),
            rspamd_learned=rspamd_learned,
            rspamd_action=rspamd_action,
            rspamd_symbols=rspamd_symbols,
            **row
        )

        email_enqueued = True
        logger.info(
            "[%s] Email UID %s processed: actions=[%s], rule=%s, spam_score=%s%s",
            account_name, uid, ", ".join(a["type"] for a in actions) if actions else "none", rule_name, spam_score,
            "" if all_ok else " (some actions failed, will retry)",
            extra={"email_id": email_id}
        )

    except Exception as e:
        logger.error("[%s] Failed to process email UID %s: %s", account_name if account else "default", uid, e)
        raise
    finally:
        if email_id is not None and not email_enqueued:
            clear_email_id_from_logs(email_id)
        set_processing(False)

watchers.set_pipeline(startup_scan, reprocess_pending_emails, process_email)

def _wait_for_shutdown():
    # Polls instead of Event.wait() so the SIGTERM handler never contends
    # for the event's internal lock with the main thread.
    while not health.shutdown_event.is_set():
        time.sleep(0.5)

def _probe_dns():
    # Warn only: rspamd still scores without its DNS lists and maps.
    if netcheck.dns_works():
        logger.info("DNS through unbound works (%s)", netcheck.DNS_PROBE_NAME)
    else:
        logger.warning(
            "DNS through unbound failed (%s): rspamd blocklists and maps will not work. "
            "Set DNS_FORWARDERS in your .env to a resolver this container can reach.",
            netcheck.DNS_PROBE_NAME
        )

def _start():
    _print_banner()

    logger.info("boxwatchr starting up")

    health.initialize_database()
    config.load()

    # Imported here so the pipeline functions can be used without the web app.
    from boxwatchr.web.app import start_dashboard
    start_dashboard()
    health.start_services_sequentially()
    if health.shutdown_event.is_set():
        return
    threading.Thread(target=_probe_dns, daemon=True, name="dns-probe").start()
    spam.warn_if_no_password()
    rspamd_admin.restore_managed_files()
    health.start_monitor()
    blocklists.start_refresher()

    if not config.SETUP_COMPLETE:
        logger.info("First-run setup required. Open the web dashboard to complete setup; monitoring starts as soon as it is saved.")
        return

    accounts = config.get_all_account_dicts()
    if not accounts:
        logger.error("No accounts configured. Open the web dashboard to add an account.")

    all_rules = {}
    for acct in accounts:
        try:
            loaded = rules.load_rules(acct["id"])
        except Exception:
            loaded = []
        all_rules[acct["id"]] = loaded
        logger.info("[%s] Loaded %s rule(s)", acct["name"], len(loaded))

    for acct in accounts:
        health.start_imap_for_account(acct)

    _print_startup_checks(accounts, all_rules)

    started = watchers.start_all()
    logger.info("boxwatchr is running (%s account watcher(s) started)", len(started))

def main():
    _signal.signal(_signal.SIGTERM, _handle_sigterm)
    try:
        _start()
        _wait_for_shutdown()
        logger.info("Shutting down")
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
        blocklists.stop_refresher()
        # Write what is queued before the watchers get up to 15 s to stop.
        database.flush()
        watchers.stop_all(timeout=15)
        logger.info("Shutdown complete")
        database.flush()
    sys.exit(health.exit_code)

if __name__ == "__main__":
    main()
