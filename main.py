import sys
import json
import re
import uuid
import time
import hashlib
import signal as _signal
import threading
from datetime import datetime, timedelta, timezone
from email import message_from_bytes, message_from_string
from boxwatchr import config, imap, spam, rules, health, watchers, database, blocklists, rspamd_admin, netcheck, presets, reports, rescan, audit, __version__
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
MAX_URL_HOSTS = 200
# rspamd actions that mean the score is over a spam threshold.
_SPAM_ACTIONS = {"reject", "soft reject", "add header", "rewrite subject"}
_URL_RE = re.compile(r"""https?://([^\s/?#"'<>\\)\]&;,]+)""", re.IGNORECASE)
_warned = set()

_decode = rules.decode_header_value
_parse_headers = rules.parse_headers
_resolve_list_flags = rules.build_list_flags
_envelope_fields = rules.envelope_fields
_header_block = rules.header_block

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

def _message_id(raw_headers):
    # A Message-ID that is unsafe to search for counts as none.
    return imap.clean_message_id(message_from_string(raw_headers).get("Message-ID"))

def _warn_once(key, message, *args):
    if key not in _warned:
        _warned.add(key)
        logger.warning(message, *args)

def url_hosts(text):
    """The hosts of the http(s) links in a text, lowercased, in order."""
    hosts = []
    for match in _URL_RE.finditer(text or ""):
        host = match.group(1).rsplit("@", 1)[-1]
        # An IPv6 literal keeps its colons; anything else loses the port.
        host = host[1:] if host.startswith("[") else host.split(":", 1)[0]
        host = host.strip(".").lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts

def _part_text(part):
    payload = part.get_payload(decode=True) or b""
    try:
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")

def analyze_message(raw_message):
    """What the body tells: the attachments as the rules see them, every
    part that is not body text with its SHA-256 (for detect) and the link
    hosts of the text and HTML parts."""
    result = {"attachments": [], "parts": [], "url_hosts": [], "attachment_hashes": []}
    if not raw_message:
        return result
    try:
        if isinstance(raw_message, bytes):
            msg = message_from_bytes(raw_message)
        else:
            msg = message_from_string(raw_message)
        hosts = []
        for part in msg.walk():
            filename = part.get_filename()
            content_type = (part.get_content_type() or "").lower()
            ext = filename.rsplit(".", 1)[-1].lower() if filename and "." in filename else ""
            disposition = part.get_content_disposition()
            if filename and disposition != "inline":
                result["attachments"].append({"name": filename, "extension": ext, "content_type": content_type})
            if part.is_multipart():
                continue
            if not filename and disposition != "attachment" and content_type in ("text/plain", "text/html"):
                hosts.extend(url_hosts(_part_text(part)))
                continue
            payload = part.get_payload(decode=True) or b""
            digest = hashlib.sha256(payload).hexdigest()
            result["parts"].append({"name": filename or "", "extension": ext, "content_type": content_type,
                                    "sha256": digest, "size": len(payload), "payload": payload})
            if digest not in result["attachment_hashes"]:
                result["attachment_hashes"].append(digest)
        result["url_hosts"] = list(dict.fromkeys(hosts))[:MAX_URL_HOSTS]
    except Exception as e:
        logger.warning("Could not parse attachments: %s", e)
    return result

def _parse_attachments(raw_message):
    return analyze_message(raw_message)["attachments"]

def list_info(headers):
    """(list_id, is_newsletter) from the parsed headers."""
    try:
        from boxwatchr import newsletters
        info = newsletters.classify(headers)
        return info["list_id"][:255] or None, bool(info["is_newsletter"])
    except Exception as e:
        _warn_once("newsletters", "Newsletter detection is not available: %s", e)
        return None, False

def _count_newsletter(row, flags):
    try:
        from boxwatchr import newsletters
        newsletters.upsert(row, flags)
    except Exception as e:
        logger.warning("Could not count the newsletter of %s: %s", row.get("sender"), e,
                       extra={"email_id": row.get("email_id")})

def _sending_ip(raw_headers, authserv_id=""):
    """The first public IP in the Received headers, as the geo check finds it, or ""."""
    try:
        from boxwatchr.detect import geo
        received = [str(h) for h in message_from_string(raw_headers or "").get_all("Received") or []]
        ip = geo.sending_ip(received, authserv_id)
    except Exception:
        return ""
    return str(ip) if ip is not None else ""

def _record_sender(account_id, email_data, spam_flag, email_id, authserv_id=""):
    # After enrich, so sender_is_new described this message.
    try:
        from boxwatchr.detect import senders
        senders.record(account_id, email_data["sender"], email_data["sender_display_name"] or "",
                       _sending_ip(email_data["raw_headers"], authserv_id), spam_flag)
    except Exception as e:
        _warn_once("senders", "Could not update the sender history: %s", e)

def enrich_message(account, raw_message, headers, email_data, analysis, spam_score, rspamd_symbols):
    """detect.enrich for one message: the detection fields the rules can
    match. {} when the detection package is missing or fails."""
    try:
        from boxwatchr import detect
        options = database.account_options(account.get("id"))
        ctx = {
            "account": {k: v for k, v in dict(options, **account).items() if k != "password"},
            "raw_message": raw_message if isinstance(raw_message, bytes) else (raw_message or "").encode(),
            "headers": headers,
            "sender": email_data["sender"],
            "sender_display_name": email_data["sender_display_name"],
            "recipients": list(email_data["recipients"]),
            "attachments": analysis["parts"],
            "url_hosts": analysis["url_hosts"],
            "rspamd_symbols": list(rspamd_symbols or []),
            "spam_score": spam_score,
        }
        result = detect.enrich(ctx)
        return json.loads(json.dumps(result if isinstance(result, dict) else {}, default=str))
    except Exception as e:
        _warn_once("detect", "Detection is not available, continuing without it: %s", e)
        return {}

def _run_actions(client, uid, actions, raw_message, email_id, account_name):
    """Run the merged actions in order. One failing action does not stop
    the others. Returns (executed, all_ok, rspamd_learned) where executed
    is a list of (action, "ok" | "failed" | "skipped" | "gone") and all_ok is
    False when an IMAP action failed. A gone message ends the run and counts
    as settled."""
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
        except imap.MessageGone as e:
            logger.info(
                "[%s] UID %s is gone, skipping the remaining actions: %s",
                account_name, uid, e, extra={"email_id": email_id}
            )
            executed.append((action, "gone"))
            break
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
            if state == "gone":
                parts.append("Message was moved or deleted elsewhere before the actions ran.")
            elif state == "skipped":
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

def _rule_matched_json(matched_rules, shadow=False):
    summary = rules.summarize_matches(matched_rules)
    if summary and shadow:
        summary["shadow"] = True
    return json.dumps(summary) if summary else None

def _shadow_everything(options):
    if options["shadow"]:
        return True
    try:
        return database.get_config("shadow_mode_global", "false") == "true"
    except Exception:
        return False

def _trash_first(actions, account_id, options):
    """With trash_first a move to the spam folder goes to the Trash folder
    instead, when the Trash folder is known."""
    if not options["trash_first"]:
        return actions
    trash = reports.trash_folder_of(account_id, options)
    spam_folder = reports.spam_folder_of(account_id)
    if not trash:
        return actions
    return [dict(a, destination=trash) if a["type"] == "move" and a["destination"] == spam_folder else a
            for a in actions]

def _rule_for(action, matched_rules):
    """The matched rule an action came from: the last one that has it."""
    for rule in reversed(matched_rules):
        if any(a["type"] == action["type"] for a in rule["actions"]):
            return rule
    return matched_rules[-1] if matched_rules else None

def _rule_details(rule, **extra):
    if rule is None:
        return extra
    return dict(extra, rule=rule["name"], rule_id=rule.get("id"),
                conditions=[c["field"] for c in rule["conditions"]])

def _shadow_note(would):
    sentences = []
    for action in would:
        text = action_sentence(action, True)
        sentences.append("Shadow: %s%s" % (text[:1].lower(), text[1:]))
    return " ".join(sentences)

def _run_message(client, uid, account, folder, email_id, email_data, raw_message, scores, enrich,
                 budget=None, preview=False, extra_note=None, count_sender=False, done=None):
    """Evaluate the rules for one message and run their actions. With
    preview, in shadow mode (account or global) and for rules in shadow mode
    the actions are only worked out and noted. done lists actions that were
    already carried out on the message (a rescan): they are not run again.
    Returns (fields, info): fields are the emails columns that follow from
    it, info holds what ran ("executed", "all_ok") and what would have
    ("would")."""
    spam_score, rspamd_action, rspamd_symbols = scores
    account_id = account.get("id") or None
    options = database.account_options(account_id)
    kwargs = dict(spam_score=spam_score, rspamd_action=rspamd_action, rspamd_symbols=rspamd_symbols,
                  list_flags=_resolve_list_flags(account_id, email_data["sender"]), email_id=email_id,
                  account_id=account_id, extra_fields=enrich)
    matched = rules.evaluate(email_data, **kwargs)
    if preview or _shadow_everything(options):
        live = []
    elif any(r.get("shadow") for r in matched):
        # As if the shadow rules were not there; they only add notes.
        live = rules.evaluate(email_data, skip_shadow=True, **kwargs)
    else:
        live = matched

    def prepared(matched_rules):
        merged = _trash_first(rules.merge_actions(matched_rules), account_id, options)
        # Moving a message to the folder it is in does nothing.
        return [a for a in merged if not (a["type"] == "move" and a["destination"] == folder)
                and a not in (done or ())]

    actions = prepared(live)
    would = [a for a in prepared(matched) if a not in actions] if matched is not live else []

    if budget is not None and not config.DRYRUN and any(a["type"] == "move" for a in actions):
        budget.take()
    if raw_message is None and client is not None and not config.DRYRUN and any(a["type"] in _LEARN_ACTIONS for a in actions):
        message = imap.fetch_message(client, uid)
        if message is not None:
            raw_message = message[uid].get(b"BODY[]", b"")

    executed, all_ok, rspamd_learned = _run_actions(client, uid, actions, raw_message, email_id, account.get("name"))
    processed_at = _now()
    notes = _build_notes(live or matched, executed, extra_note)
    if would:
        notes += " " + _shadow_note(would)
    fields = {
        "rule_matched": _rule_matched_json(live or matched, shadow=not live),
        "actions": actions,
        "processed_at": processed_at,
        "processed_notes": notes,
        "history": _history_entries(executed, processed_at),
        "rspamd_learned": rspamd_learned,
        "shadow": 1 if would else 0,
        "enrich": enrich,
    }
    moved = next((a for a, state in executed if a["type"] == "move" and state == "ok"), None)
    spam_folder = reports.spam_folder_of(account_id)
    if moved and not config.DRYRUN:
        # Only the spam folder and the Trash count as spam; sorting moves (Newsletters, Archive) do not.
        fields.update(quarantined_at=processed_at, quarantine_folder=moved["destination"], origin_folder=folder,
                      is_spam=int(moved["destination"] in (spam_folder, reports.trash_folder_of(account_id, options))))

    if not preview and not config.DRYRUN:
        for action, state in executed:
            if state == "ok" and action["type"] != "keep":
                rule = _rule_for(action, live)
                audit.record(account_id, email_id, "rule", action["type"], "rule '%s'" % rule["name"] if rule else "",
                             _rule_details(rule, destination=action.get("destination"), folder=folder,
                                           score=spam_score))
        if would:
            first = next((a for a in would if a["type"] == "move"), would[0])
            audit.record(account_id, email_id, "rule", "shadow",
                         "would: %s" % ", ".join(a["type"] for a in would),
                         _rule_details(_rule_for(first, matched), actions=would, folder=folder, score=spam_score))
        payload = {"email_id": email_id, "sender": email_data["sender"], "subject": email_data["subject"],
                   "score": spam_score, "account": account.get("name")}
        if moved and moved["destination"] in (spam_folder, reports.trash_folder_of(account_id, options)):
            audit.notify("quarantined", account_id, dict(payload, folder=moved["destination"]))
        elif not moved and rspamd_action in _SPAM_ACTIONS:
            audit.notify("high_score_kept", account_id, dict(payload, action=rspamd_action))
        if count_sender and account_id:
            _record_sender(account_id, email_data,
                           bool(moved and moved["destination"] == spam_folder) or rspamd_learned == "spam", email_id,
                           options.get("authserv_id") or "")
    return fields, {"matched": matched, "live": live, "would": would, "executed": executed, "all_ok": all_ok}

def _email_data(sender, subject, recipients, raw_headers, attachments, headers):
    return {
        "sender": sender,
        "sender_display_name": rules.sender_display_name(raw_headers),
        "subject": subject,
        "recipients": recipients,
        "raw_headers": raw_headers,
        "attachments": attachments,
        "headers": headers,
    }

def scan_message(client, uid, msg_data, account, folder, email_id, uidvalidity=None, budget=None, preview=False,
                 count_sender=False, done=None, historical=False):
    """Score, enrich and evaluate one fetched message, then run its actions
    (preview: only work out what they would be). Returns (row, info): row
    holds everything enqueue_email takes, info is what _run_message reports
    plus "pending", set when rspamd was unavailable and nothing ran."""
    account_name = account.get("name")
    raw_message = msg_data.get(b"BODY[]", b"")
    sender, subject, date_received, recipients = _envelope_fields(msg_data.get(b"ENVELOPE"))
    raw_headers = _header_block(raw_message)
    message_id = _message_id(raw_headers)
    analysis = analyze_message(raw_message)
    logger.debug(
        "[%s] Email UID %s: %s attachment(s): %s",
        account_name, uid, len(analysis["attachments"]), [a["name"] for a in analysis["attachments"]],
        extra={"email_id": email_id}
    )
    headers = _parse_headers(raw_headers)
    email_data = _email_data(sender, subject, recipients, raw_headers, analysis["attachments"], headers)
    list_id, is_newsletter = list_info(headers)
    row = {
        "uid": str(uid),
        "folder": folder,
        "sender": sender,
        "recipients": ",".join(recipients),
        "subject": subject,
        "date_received": date_received,
        "message_size": msg_data.get(b"RFC822.SIZE", 0),
        "raw_headers": raw_headers,
        "attachments": analysis["attachments"],
        "email_id": email_id,
        "message_id": message_id or None,
        "account_id": account.get("id") or None,
        "content_hash": compute_dedup_hash(message_id, sender, subject, date_received, recipients),
        "uidvalidity": uidvalidity,
        "url_hosts": analysis["url_hosts"],
        "attachment_hashes": analysis["attachment_hashes"],
        "list_id": list_id,
        "is_newsletter": is_newsletter,
    }

    scan_only = historical or preview or config.DRYRUN or _shadow_everything(database.account_options(row["account_id"]))
    rspamd_result = spam.check_message(raw_message, email_id=email_id, sender=sender, recipients=recipients,
                                       scan_only=scan_only)
    if rspamd_result is None or rspamd_result.get("error") == "transient":
        # Keep the row pending; reprocess_pending_emails scores it later.
        logger.warning(
            "[%s] rspamd unavailable for UID %s, will retry",
            account_name, uid, extra={"email_id": email_id}
        )
        row.update(spam_score=None, rule_matched=None, actions=[], processed=0, processed_at=_now(),
                   processed_notes="rspamd unavailable, will retry.", history=[])
        return row, {"pending": True, "matched": [], "live": [], "would": [], "executed": [], "all_ok": True}

    extra_note = None
    if "error" in rspamd_result:
        logger.warning(
            "[%s] rspamd could not score UID %s (%s), continuing without a score",
            account_name, uid, rspamd_result.get("detail"), extra={"email_id": email_id}
        )
        extra_note = "rspamd could not score this message (%s)." % rspamd_result.get("detail")
        scores = (None, None, [])
    else:
        scores = (rspamd_result["score"], rspamd_result["action"], rspamd_result["symbols"])
    row.update(spam_score=scores[0], rspamd_action=scores[1], rspamd_symbols=scores[2])

    enrich = enrich_message(account, raw_message, headers, email_data, analysis, scores[0], scores[2])
    fields, info = _run_message(client, uid, account, folder, email_id, email_data, raw_message, scores, enrich,
                                budget=budget, preview=preview, extra_note=extra_note, count_sender=count_sender,
                                done=done)
    row.update(fields)
    row["processed"] = 0 if (config.DRYRUN or not info["all_ok"]) else 1
    if not info["all_ok"] and not config.DRYRUN:
        row["processed_notes"] += " Will retry."
    info["pending"] = False
    return row, info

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

    budget = rescan.MoveBudget(database.account_options(account_id)["max_moves_per_run"])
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
            process_email(client, uid, message, account=account, current_uids=current_uids, uidvalidity=uidvalidity,
                          budget=budget)
        except rescan.MoveLimitReached:
            rescan.move_limit_reached(account, "scan of %s" % folder, budget)
            break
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

    budget = rescan.MoveBudget(database.account_options(account["id"])["max_moves_per_run"])
    for row in pending:
        if _stopping(stop_event):
            break
        try:
            _reprocess_one(client, current_uids, account, row, budget)
        except rescan.MoveLimitReached:
            rescan.move_limit_reached(account, "retry of pending mail", budget)
            break
        except Exception as e:
            # One bad row must not keep the watcher from reaching its watch loop.
            logger.error(
                "[%s] Failed to reprocess pending email %s: %s",
                account["name"], row["id"], e, extra={"email_id": row["id"]}
            )

    logger.debug("[%s] Pending email reprocessing complete", account["name"])

def _reprocess_one(client, current_uids, account, row, budget=None):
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
            scan_only=config.DRYRUN or _shadow_everything(database.account_options(account["id"])),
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

    headers = _parse_headers(row["raw_headers"] or "")
    email_data = _email_data(
        row["sender"] or "", row["subject"] or "",
        [r for r in row["recipients"].split(",") if r] if row["recipients"] else [],
        row["raw_headers"] or "", json.loads(row["attachments"] or "[]"), headers,
    )
    if raw_message is not None:
        enrich = enrich_message(account, raw_message, headers, email_data, analyze_message(raw_message),
                                spam_score, stored_symbols)
    else:
        try:
            enrich = json.loads(row["enrich"] or "{}")
        except (TypeError, ValueError):
            enrich = {}

    fields, info = _run_message(
        client, uid, account, account["folder"], email_id, email_data, raw_message,
        (spam_score, stored_action, stored_symbols), enrich, budget=budget, extra_note=extra_note,
        # A row without a score was never evaluated, so its sender is not counted yet.
        count_sender=row["spam_score"] is None,
    )
    actions = fields["actions"]
    rule_name = ", ".join(r["name"] for r in info["live"]) or "none"
    logger.info(
        "[%s] Pending email UID %s re-evaluated: rule=%s, %s action(s): %s",
        account["name"], uid, rule_name, len(actions), [a["type"] for a in actions],
        extra={"email_id": email_id}
    )
    processed_notes = fields["processed_notes"]

    if config.DRYRUN:
        processed = 0
    elif info["all_ok"]:
        processed = 1
    else:
        processed, retry_count, processed_notes = _retry_or_give_up(retry_count, processed_notes)

    current_history = json.loads(row["history"] or "[]")
    enqueue_email_update(
        email_id,
        fields["rule_matched"],
        actions,
        processed=processed,
        processed_at=fields["processed_at"],
        processed_notes=processed_notes,
        history=current_history + fields["history"],
        rspamd_learned=fields["rspamd_learned"],
        spam_score=spam_score if rescored else None,
        rspamd_action=stored_action if rescored else None,
        rspamd_symbols=stored_symbols if rescored else None,
        retry_count=retry_count,
        shadow=fields["shadow"],
        enrich=enrich if raw_message is not None else None,
        quarantined_at=fields.get("quarantined_at"),
        quarantine_folder=fields.get("quarantine_folder"),
        origin_folder=fields.get("origin_folder"),
        is_spam=fields.get("is_spam"),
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
        actions = json.loads(existing["actions"] or "[]")
    except (TypeError, ValueError):
        return None
    for entry in reversed(reports.row_history(existing)):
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
        return bool(imap.search_message_id(client, message_id))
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
    history = reports.row_history(existing)
    if history and history[-1].get("action") == "report_ham":
        return False, "reported as not spam and moved back"
    if history and history[-1].get("action") in ("release", "undo"):
        return False, "released from quarantine and moved back"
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

def process_email(client, uid, message, account=None, current_uids=None, uidvalidity=None, budget=None):
    # Use account dict if provided, fall back to config globals
    if account is None:
        account = {"id": config.ACCOUNT_ID, "name": config.ACCOUNT_NAME, "folder": config.IMAP_FOLDER}
    account_name = account["name"]
    folder = account["folder"]

    # An empty string would still get inserted into emails.account_id and
    # then hit the FK as soon as the flusher runs. Treat it as missing.
    account_id = account["id"] or None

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
                if account_id:
                    try:
                        reports.moved_back(account, existing, raw_message)
                    except Exception as e:
                        logger.error("[%s] Could not report UID %s as not spam after it was moved back: %s",
                                     account_name, uid, e, extra={"email_id": email_id})
                return

        logger.info("[%s] Processing email UID %s from %s", account_name, uid, sender, extra={"email_id": email_id})
        if account_id:
            try:
                reports.remember_keywords(account_id, folder, uid, msg_data.get(b"FLAGS"))
            except Exception as e:
                logger.warning("[%s] Could not note the keywords of UID %s: %s", account_name, uid, e,
                               extra={"email_id": email_id})

        row, info = scan_message(client, uid, msg_data, account, folder, email_id, uidvalidity=uidvalidity,
                                 budget=budget, count_sender=True)
        enqueue_email(**row)
        email_enqueued = True
        if row["is_newsletter"] and account_id:
            _count_newsletter(row, msg_data.get(b"FLAGS"))
        if info["pending"]:
            return

        actions = row["actions"]
        rule_name = ", ".join(r["name"] for r in info["live"]) or "none"
        logger.debug(
            "[%s] Email UID %s: spam_score=%s, rule=%s, %s action(s): %s",
            account_name, uid, row["spam_score"], rule_name, len(actions), [a["type"] for a in actions],
            extra={"email_id": email_id}
        )
        logger.info(
            "[%s] Email UID %s processed: actions=[%s], rule=%s, spam_score=%s%s%s",
            account_name, uid, ", ".join(a["type"] for a in actions) if actions else "none", rule_name,
            row["spam_score"], "" if info["all_ok"] else " (some actions failed, will retry)",
            " (shadow: %s)" % ", ".join(a["type"] for a in info["would"]) if info["would"] else "",
            extra={"email_id": email_id}
        )

    except rescan.MoveLimitReached:
        raise
    except Exception as e:
        logger.error("[%s] Failed to process email UID %s: %s", account_name, uid, e)
        raise
    finally:
        if email_id is not None and not email_enqueued:
            clear_email_id_from_logs(email_id)
        set_processing(False)

watchers.set_pipeline(startup_scan, reprocess_pending_emails, process_email)
rescan.set_pipeline(scan_message)

def _notify(call):
    try:
        from boxwatchr import notify
        getattr(notify, call)()
    except Exception as e:
        logger.error("Could not %s the notifications: %s", call, e)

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
    try:
        presets.refresh_builtins()
    except Exception as e:
        logger.error("Could not update the built-in presets: %s", e)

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
    _notify("start")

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
    reports.start_all()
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
        _notify("stop")
        reports.stop_all()
        # Write what is queued before the watchers get up to 15 s to stop.
        database.flush()
        watchers.stop_all(timeout=15)
        logger.info("Shutdown complete")
        database.flush()
    sys.exit(health.exit_code)

if __name__ == "__main__":
    main()
