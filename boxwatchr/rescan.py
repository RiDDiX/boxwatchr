"""Background jobs: rescans of whole folders, retro scans after a feed
update, campaign searches across accounts, and the jobs of the other
modules (Sent folder scan, CardDAV import, newsletter cleanup, backup).

Jobs wait in the jobs table and run in a small pool of worker threads,
each job with its own IMAP connection and never two at once for the same
account. A rescan remembers the last UID it finished per folder, so a job
that was cut off (restart, cancel) carries on where it stopped. Moves count
against the account's max_moves_per_run; reaching it stops the job.
"""

import glob
import imaplib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from boxwatchr import audit, config, crypto, database, imap, reports, rules
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.rescan")

KINDS = ("rescan", "retro_scan", "campaign", "bulk", "newsletter_cleanup", "sent_scan", "carddav_import", "backup")
BULK_ACTIONS = ("junk", "release", "learn_spam", "learn_ham", "block", "allow", "rerun")
MODES = ("dry_run", "apply")
WORKERS = 2
BATCH = 100
IDLE_WAIT = 2.0
FEED_CHECK_SECONDS = 60.0
SAVE_SECONDS = 2.0
RESULT_ROWS = 500  # per list in a job result; the counts keep going
# The campaign page shows and quarantines the same matches.
CAMPAIGN_LIMIT = 500
# Never rescanned unless asked for by name.
SKIP_SPECIAL_USE = ("\\Trash", "\\Sent", "\\Drafts", "\\All", "\\Important", "\\Flagged")
_FEED_MARK_KEY = "retro_scan_feed_mark"
BAYES_CHECK_SECONDS = 3600.0
HOUSEKEEPING_SECONDS = 3600.0

_pipeline = None  # main.scan_message
_lock = threading.Lock()  # guards _running, _workers and the _last_* timers
_running = {}  # {job_id: Job}
_workers = []
_stop = threading.Event()
_last_feed_check = 0.0
_last_bayes_check = 0.0
_last_housekeeping = 0.0


def set_pipeline(scan_message):
    global _pipeline
    _pipeline = scan_message


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Move limit
# ---------------------------------------------------------------------------

class MoveLimitReached(Exception):
    pass


class MoveBudget:
    """Moves left in one run. A limit of 0 or less means no limit."""

    def __init__(self, limit):
        self.limit = int(limit or 0)
        self.used = 0

    def take(self):
        if self.limit > 0 and self.used >= self.limit:
            raise MoveLimitReached("the move limit of %s per run was reached" % self.limit)
        self.used += 1


def move_limit_reached(account, where, budget):
    logger.warning("[%s] Stopped the %s after %s move(s), the account's limit per run; the rest waits for the next run",
                   account["name"], where, budget.used)
    audit.record(account["id"], None, "system", "move_limit", where, {"limit": budget.limit})
    audit.notify("move_limit", account["id"], {
        "message": "Stopped the %s after %s move(s)." % (where, budget.used), "limit": budget.limit})


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

class JobCancelled(Exception):
    pass


class Job:
    """A claimed job as its handler sees it: params, a result dict to fill
    in, progress(done, total) and cancelled()."""

    def __init__(self, row):
        self.id = row["id"]
        self.kind = row["kind"]
        self.account_id = row["account_id"]
        self.params = _loads(row["params"], {})
        self.result = _loads(row["result"], {})
        self.done = row["progress"] or 0
        self.total = row["total"] or 0
        self._cancel = threading.Event()
        self._saved = 0.0

    def progress(self, done=None, total=None):
        if done is not None:
            self.done = done
        if total is not None:
            self.total = total
        if time.monotonic() - self._saved >= SAVE_SECONDS:
            self.save()

    def step(self):
        self.progress(self.done + 1)

    def cancelled(self):
        return self._cancel.is_set() or _stop.is_set()

    def check(self):
        if self.cancelled():
            raise JobCancelled()

    def save(self):
        self._saved = time.monotonic()
        database.retry_locked(database.update_job, self.id, progress=self.done, total=self.total, result=self.result)

    def add(self, key, entry):
        """Count an entry under key and keep the first RESULT_ROWS of them."""
        counts = self.result.setdefault("counts", {})
        counts[key] = counts.get(key, 0) + 1
        rows = self.result.setdefault(key, [])
        if len(rows) < RESULT_ROWS:
            rows.append(entry)


def _loads(value, default):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return default
    return default if parsed is None else parsed


def submit(kind, account_id=None, params=None):
    """Queue a job. Returns its id. A "password" in params is stored
    encrypted and dropped once the job has run."""
    if kind not in KINDS:
        raise ValueError("unknown job kind %r" % kind)
    params = dict(params or {})
    if kind in ("rescan", "retro_scan") and params.get("mode", "dry_run") not in MODES:
        raise ValueError("mode must be dry_run or apply")
    if kind not in ("campaign", "backup") and not account_id:
        raise ValueError("%s needs an account" % kind)
    if params.get("password"):
        params["password"] = crypto.encrypt_password(params["password"])
    job_id = database.insert_job(kind, account_id, params)
    logger.info("Queued %s job %s%s", kind, job_id, " for account %s" % account_id if account_id else "")
    return job_id


def cancel(job_id):
    """Cancel a queued job, or ask a running one to stop. False when it has
    already ended."""
    with _lock:
        job = _running.get(job_id)
        if job is not None:
            job._cancel.set()
            database.update_job(job_id, status="cancelling")
            return True
    row = database.get_job(job_id)
    if row is None or row["status"] != "queued":
        return False
    database.update_job(job_id, status="cancelled", finished_at=_now())
    return True


def _job_dict(row):
    job = dict(row)
    job["params"] = {k: v for k, v in _loads(job["params"], {}).items() if k != "password"}
    job["result"] = _loads(job["result"], {})
    return job


def get(job_id):
    row = database.get_job(job_id)
    return _job_dict(row) if row is not None else None


def status(limit=20, account_id=None, kind=None):
    """The latest jobs, newest first, for the UI."""
    return [_job_dict(row) for row in database.get_jobs(limit=limit, account_id=account_id, kind=kind)]


def _claim():
    """The oldest queued job whose account has nothing running, marked running."""
    with _lock:
        busy = {job.account_id for job in _running.values() if job.account_id}
        for row in reversed(database.get_jobs(limit=200, statuses=["queued"])):
            if row["account_id"] and row["account_id"] in busy:
                continue
            database.update_job(row["id"], status="running", started_at=row["started_at"] or _now(), error=None)
            job = Job(row)
            _running[job.id] = job
            return job
    return None


def _run(job):
    error = None
    logger.info("Starting %s job %s", job.kind, job.id)
    try:
        handler = _HANDLERS.get(job.kind)
        if handler is None:
            raise ValueError("unknown job kind %r" % job.kind)
        result = handler(job)
        if isinstance(result, dict):
            job.result = result
        state = "cancelled" if job._cancel.is_set() else "done"
    except JobCancelled:
        state = "cancelled" if job._cancel.is_set() else "queued"  # stopping: resume on the next start
    except MoveLimitReached as e:
        state, error = "stopped", str(e)
    except Exception as e:
        logger.error("%s job %s failed: %s", job.kind, job.id, e)
        state, error = "failed", str(e) or e.__class__.__name__
    fields = dict(status=state, progress=job.done, total=job.total, result=job.result, error=error,
                  finished_at=None if state == "queued" else _now())
    if state != "queued":
        # A job waiting to resume still needs its password; one that ran does not.
        fields["params"] = {k: v for k, v in job.params.items() if k != "password"}
    try:
        database.retry_locked(database.update_job, job.id, **fields)
    finally:
        with _lock:
            _running.pop(job.id, None)
    if state == "queued":
        return
    logger.info("%s job %s %s%s", job.kind, job.id, state, ": %s" % error if error else "")
    audit.record(job.account_id, None, "job", job.kind, state, {"job_id": job.id, "error": error,
                                                                 "counts": job.result.get("counts")})
    audit.notify("job_done", job.account_id, {"message": "%s job %s" % (job.kind.replace("_", " "), state),
                                              "job_id": job.id, "kind": job.kind, "status": state, "error": error})


def _worker():
    while not _stop.is_set():
        job = None
        try:
            _maybe_retro_scan()
            _maybe_check_bayes()
            _maybe_housekeeping()
            job = _claim()
        except Exception as e:
            logger.warning("Job queue check failed: %s", e)
        if job is None:
            _stop.wait(IDLE_WAIT)
            continue
        try:
            _run(job)
        except Exception as e:
            # The worker outlives any job; the row is retried by requeue_interrupted_jobs at the next start.
            logger.error("%s job %s could not be finished: %s", job.kind, job.id, e)
            _stop.wait(IDLE_WAIT)


def start_workers(count=WORKERS):
    with _lock:
        _workers[:] = [t for t in _workers if t.is_alive()]
        if _workers:
            return
        _stop.clear()
        try:
            database.requeue_interrupted_jobs()
        except Exception as e:
            logger.warning("Could not requeue interrupted jobs: %s", e)
        for n in range(count):
            thread = threading.Thread(target=_worker, daemon=True, name="jobs-%d" % (n + 1))
            _workers.append(thread)
            thread.start()


def stop_workers():
    _stop.set()


def join_workers(timeout=10.0):
    deadline = time.monotonic() + timeout
    with _lock:
        workers = list(_workers)
    for thread in workers:
        thread.join(max(0.0, deadline - time.monotonic()))
    with _lock:
        _workers[:] = [t for t in _workers if t.is_alive()]


# ---------------------------------------------------------------------------
# Rescan and retro scan
# ---------------------------------------------------------------------------

def _account(account_id):
    row = database.get_account(account_id)
    if row is None:
        raise ValueError("account %s not found" % account_id)
    if not row["enabled"]:
        raise ValueError("account %s is disabled" % account_id)
    return config.account_dict(row)


def _connect(account):
    return imap.connect(account=account)


def _logout(client):
    try:
        client.logout()
    except Exception:
        pass


def default_folders(client, account_id):
    """Every selectable folder but Trash, Sent, Drafts and All Mail."""
    options = database.account_options(account_id)
    skip = {options["trash_folder"], options["sent_folder"]}
    folders = []
    for flags, _delim, name in client.list_folders():
        flags = {(f.decode("ascii", "replace") if isinstance(f, bytes) else str(f)).lower() for f in flags or ()}
        if "\\noselect" in flags or flags & {f.lower() for f in SKIP_SPECIAL_USE} or name in skip:
            continue
        folders.append(name)
    return folders


def _user_override(row):
    """Why a tracked message must stay where the user put it, or None."""
    if row["released_at"]:
        return "released by the user"
    last = next((e.get("action") for e in reversed(reports.row_history(row))
                 if e.get("action") in ("report_spam", "report_ham", "release", "undo")), None)
    if last in ("report_ham", "release", "undo"):
        return "put back by the user"
    return None


def _summary(row, info, folder, uid):
    return {
        "email_id": row["email_id"], "folder": folder, "uid": uid, "sender": row["sender"],
        "subject": row["subject"], "score": row.get("spam_score"),
        "rules": [r["name"] for r in info["matched"]],
        "actions": info["would"] if not info["executed"] else [a for a, state in info["executed"] if state == "ok"],
    }


def _done_actions(row):
    """The actions recorded on an emails row as carried out."""
    if row is None or not row["processed"]:
        return []
    actions = _loads(row["actions"], [])
    return [a for a in actions if isinstance(a, dict)] if isinstance(actions, list) else []


def _record(existing, row, info):
    """Write what an applied rescan did to the emails row. A row that was
    processed before keeps its processed_at and gets rescanned_at; its
    actions are the earlier ones plus what ran now."""
    if existing is None:
        database.enqueue_email(**row)
        return
    history = reports.row_history(existing) + row["history"]
    notes = existing["processed_notes"]
    if any(state == "ok" for _a, state in info["executed"]) or not existing["processed"]:
        notes = " ".join(filter(None, [notes, "Rescan: " + row["processed_notes"]]))
    done = _done_actions(existing)
    actions = done + [a for a in row["actions"] if a not in done]
    database.enqueue_email_update(
        existing["id"], row["rule_matched"], actions, processed=row["processed"],
        processed_at=existing["processed_at"] if existing["processed"] else row["processed_at"],
        processed_notes=notes, history=history, rescanned_at=row["processed_at"],
        rspamd_learned=row.get("rspamd_learned"), spam_score=row["spam_score"], rspamd_action=row.get("rspamd_action"),
        rspamd_symbols=row.get("rspamd_symbols"), shadow=row.get("shadow"), enrich=row.get("enrich"),
        url_hosts=row["url_hosts"], attachment_hashes=row["attachment_hashes"], list_id=row["list_id"],
        is_newsletter=row["is_newsletter"], quarantined_at=row.get("quarantined_at"),
        quarantine_folder=row.get("quarantine_folder"), origin_folder=row.get("origin_folder"),
        is_spam=row.get("is_spam"),
    )


def _rescan_one(job, client, account, folder, uid, uidvalidity, data, apply, budget, tracked_only):
    existing = database.get_email_by_uid(account["id"], folder, uid)
    if existing is not None and uidvalidity is not None and existing["uidvalidity"] not in (None, uidvalidity):
        existing = None
    if existing is None and tracked_only:
        return
    if existing is not None and apply:
        reason = _user_override(existing)
        if reason:
            job.add("skipped", {"email_id": existing["id"], "folder": folder, "uid": uid, "reason": reason})
            return
    email_id = existing["id"] if existing is not None else uuid.uuid4().hex[:12]
    database.set_processing(True)
    try:
        # What ran on the message before is not run again; only new decisions are.
        row, info = _pipeline(client, uid, data, account, folder, email_id, uidvalidity=uidvalidity,
                              budget=budget if apply else None, preview=not apply, done=_done_actions(existing))
        if info["pending"]:
            job.add("errors", {"folder": folder, "uid": uid, "error": "rspamd unavailable"})
            return
        if apply:
            _record(existing, row, info)
    finally:
        database.set_processing(False)
    if apply and any(state == "ok" for _a, state in info["executed"]):
        job.add("applied", _summary(row, info, folder, uid))
    elif not apply and info["would"]:
        job.add("would", _summary(row, info, folder, uid))


def _scan_folder(job, client, account, folder, since, apply, budget, tracked_only):
    info = imap.select_folder(client, folder, readonly=not apply)
    uidvalidity = info.get(b"UIDVALIDITY")
    state = job.result.setdefault("folders", {})
    done = state.get(folder)
    last = done[1] if done and done[0] == uidvalidity else 0
    criteria = ["SINCE", since, "UNDELETED"] if since else ["ALL", "UNDELETED"]
    uids = sorted(u for u in client.search(criteria) if u > last)
    job.progress(total=job.total + len(uids))
    failed = False
    for start in range(0, len(uids), BATCH):
        job.check()
        batch = uids[start:start + BATCH]
        fetched = client.fetch(batch, ["BODY.PEEK[]", "RFC822.SIZE", "ENVELOPE"])
        for uid in batch:
            job.check()
            data = fetched.get(uid)
            errors = job.result.get("counts", {}).get("errors", 0)
            if data:
                try:
                    _rescan_one(job, client, account, folder, uid, uidvalidity, data, apply, budget, tracked_only)
                except (MoveLimitReached, JobCancelled, OSError, imaplib.IMAP4.abort):
                    raise
                except Exception as e:
                    logger.error("[%s] Rescan of UID %s in %s failed: %s", account["name"], uid, folder, e)
                    job.add("errors", {"folder": folder, "uid": uid, "error": str(e)})
            # The checkpoint stops at the first failure, so a resumed job tries that UID again.
            failed = failed or job.result.get("counts", {}).get("errors", 0) > errors
            if not failed:
                state[folder] = [uidvalidity, uid]
            job.step()
        database.flush()
        job.save()


def _since(params):
    value = params.get("since")
    if not value:
        return None
    return datetime.strptime(str(value)[:10], "%Y-%m-%d").date()


def _run_rescan(job, tracked_only=False):
    if _pipeline is None:
        raise RuntimeError("the mail pipeline is not loaded")
    account = _account(job.account_id)
    apply = job.params.get("mode", "dry_run") == "apply"
    since = _since(job.params)
    budget = MoveBudget(database.account_options(account["id"])["max_moves_per_run"])
    rules.load_rules(account["id"])
    client = _connect(account)
    try:
        folders = job.params.get("folders") or default_folders(client, account["id"])
        job.result["mode"] = "apply" if apply else "dry_run"
        for folder in folders:
            job.check()
            try:
                _scan_folder(job, client, account, folder, since, apply, budget, tracked_only)
            except MoveLimitReached:
                move_limit_reached(account, "%s job" % job.kind.replace("_", " "), budget)
                raise
    finally:
        database.flush()
        _logout(client)
    return job.result


def _run_retro(job):
    return _run_rescan(job, tracked_only=True)


def retro_scan(account_id=None, days=None):
    """Queue a retro scan of the watched folder for one account or all
    enabled ones: the processed mail of the last retro_scan_days days is
    evaluated again with the current feeds, rules and detection. Accounts
    that already have one waiting are skipped. Returns the job ids."""
    if days is None:
        try:
            days = int(database.get_config("retro_scan_days", "7"))
        except ValueError:
            days = 7
    if days <= 0:
        return []
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    accounts = [database.get_account(account_id)] if account_id else database.get_enabled_accounts()
    waiting = {row["account_id"] for row in database.get_jobs(limit=200, kind="retro_scan",
                                                                statuses=["queued", "running"])}
    jobs = []
    for row in accounts:
        if row is None or not row["enabled"] or row["id"] in waiting:
            continue
        jobs.append(submit("retro_scan", row["id"], {"mode": "apply", "folders": [row["folder"]], "since": since}))
    return jobs


def _maybe_retro_scan():
    """Queue retro scans once a blocklist feed download changed its entries.
    A 304 or an identical download leaves the mark alone."""
    global _last_feed_check
    with _lock:
        if time.monotonic() - _last_feed_check < FEED_CHECK_SECONDS:
            return
        _last_feed_check = time.monotonic()
    mark = database.get_config(database.BLOCKLIST_CHANGE_KEY)
    if not mark:
        return
    previous = database.get_config(_FEED_MARK_KEY)
    if previous == mark:
        return
    database.set_config(_FEED_MARK_KEY, mark)
    if previous is not None:
        queued = retro_scan()
        if queued:
            logger.info("Blocklist feeds got new entries, queued %s retro scan(s)", len(queued))


def _maybe_housekeeping():
    """Once an hour: drop dashboard sessions unused for their maximum age."""
    global _last_housekeeping
    with _lock:
        if time.monotonic() - _last_housekeeping < HOUSEKEEPING_SECONDS:
            return
        _last_housekeeping = time.monotonic()
    from boxwatchr import sessions
    removed = sessions.cleanup()
    if removed:
        logger.info("Removed %s expired dashboard session(s)", removed)


def _maybe_check_bayes():
    """Tell the notification channels while Bayes has learned too little to
    be used (fewer spam or ham messages than min_learns)."""
    global _last_bayes_check
    with _lock:
        if time.monotonic() - _last_bayes_check < BAYES_CHECK_SECONDS:
            return
        _last_bayes_check = time.monotonic()
    from boxwatchr import rspamd_admin, spam
    learns = spam.bayes_learns(spam.get_stat())
    if learns is None:
        return
    try:
        min_learns = int(rspamd_admin.load_settings().get("min_learns") or 200)
    except (TypeError, ValueError):
        min_learns = 200
    if min(learns["spam"], learns["ham"]) < min_learns:
        audit.notify("bayes_low", None, dict(learns, min_learns=min_learns, message=(
            "Bayes has learned %s spam and %s ham messages; it is used from %s of each."
            % (learns["spam"], learns["ham"], min_learns))))


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

CAMPAIGN_FIELDS = ("sender", "domain", "url_host", "sha256", "subject")


def campaign_search(account_id=None, limit=CAMPAIGN_LIMIT, **criteria):
    """Mail of every account (or one) that matches all the given criteria:
    sender, domain (subdomains too), url_host, sha256 (an attachment),
    subject (a substring). Returns dicts, newest first."""
    unknown = set(criteria) - set(CAMPAIGN_FIELDS)
    if unknown:
        raise ValueError("unknown search field(s): %s" % ", ".join(sorted(unknown)))
    wanted = {k: v.strip() for k, v in criteria.items() if isinstance(v, str) and v.strip()}
    if not wanted:
        return []
    rows = database.find_campaign_emails(account_id=account_id, limit=limit, **wanted)
    return [{
        "email_id": row["id"], "account_id": row["account_id"], "folder": row["folder"], "uid": row["uid"],
        "sender": row["sender"], "subject": row["subject"], "processed_at": row["processed_at"],
        "spam_score": row["spam_score"], "quarantined_at": row["quarantined_at"],
        "quarantine_folder": row["quarantine_folder"], "released_at": row["released_at"],
        "override": _user_override(row),
    } for row in rows]


def start_campaign(criteria, apply=False, account_id=None):
    """Queue a campaign job: search, and with apply quarantine every match."""
    params = {k: v for k, v in criteria.items() if k in CAMPAIGN_FIELDS and v}
    if not params:
        raise ValueError("give at least one search field")
    params["apply"] = bool(apply)
    if account_id:
        params["account_id"] = account_id
    return submit("campaign", None, params)


def _run_campaign(job):
    from boxwatchr import quarantine
    criteria = {k: job.params[k] for k in CAMPAIGN_FIELDS if job.params.get(k)}
    matches = campaign_search(account_id=job.params.get("account_id"), **criteria)
    job.result["matches"] = matches[:RESULT_ROWS]
    job.result["counts"] = {"matches": len(matches)}
    job.progress(0, len(matches) if job.params.get("apply") else 0)
    if not job.params.get("apply"):
        return job.result
    by_account = {}
    for match in matches:
        if match["override"]:
            # Released, reported as not spam or moved back: the user's call stands.
            job.add("skipped", dict(match, reason=match["override"]))
        elif not match["quarantined_at"]:
            by_account.setdefault(match["account_id"], []).append(match)
    for account_id, items in by_account.items():
        account = _account(account_id)
        budget = MoveBudget(database.account_options(account_id)["max_moves_per_run"])
        client = _connect(account)
        try:
            for match in items:
                job.check()
                try:
                    budget.take()
                except MoveLimitReached:
                    move_limit_reached(account, "campaign job", budget)
                    raise
                try:
                    quarantine.quarantine(match["email_id"], actor="job", client=client, reason="campaign")
                    job.add("quarantined", match)
                except Exception as e:
                    job.add("errors", dict(match, error=str(e)))
                job.step()
        finally:
            _logout(client)
    return job.result


# ---------------------------------------------------------------------------
# Bulk actions on selected messages
# ---------------------------------------------------------------------------

def enqueue_bulk(account_id, action, email_ids, actor="user"):
    """Queue one action for many messages of one account. Each message gets
    its own item in the job result: email_id, sender, subject, ok, message."""
    if action not in BULK_ACTIONS:
        raise ValueError("unknown bulk action %r" % action)
    return submit("bulk", account_id, {"action": action, "ids": [str(i) for i in email_ids], "actor": actor})


def _rerun(client, account, row, budget):
    """The rules once more on a message where it is, as a rescan would."""
    if row["quarantined_at"]:
        raise ValueError("it is in quarantine; release it first")
    from boxwatchr import quarantine
    folder = row["folder"]
    uidvalidity = imap.select_folder(client, folder).get(b"UIDVALIDITY")
    uid = quarantine.find_uid(client, row, folder)
    data = client.fetch([uid], ["BODY.PEEK[]", "RFC822.SIZE", "ENVELOPE"]).get(uid) if uid is not None else None
    if not data:
        raise LookupError("the message is no longer in %s" % folder)
    database.set_processing(True)
    try:
        new, info = _pipeline(client, uid, data, account, folder, row["id"], uidvalidity=uidvalidity, budget=budget)
        if info["pending"]:
            raise RuntimeError("rspamd is not available")
        _record(row, new, info)
    finally:
        database.set_processing(False)
    database.flush()
    return new["processed_notes"]


def _bulk_one(action, row, account, client, actor, budget):
    """(ok, message) for one message."""
    from boxwatchr import quarantine
    if action in ("learn_spam", "learn_ham"):
        return quarantine.learn(row["id"], action[6:], actor=actor, client=client)
    if action in ("block", "allow"):
        sender = (row["sender"] or "").lower()
        if "@" not in sender:
            return False, "no sender address"
        listed, other = ("block_sender", "allow_sender") if action == "block" else ("allow_sender", "block_sender")
        database.add_account_list_entry(account["id"], listed, sender)
        database.remove_account_list_entry(account["id"], other, sender)
        audit.record(account["id"], row["id"], actor, listed, "bulk", {"sender": sender})
        return True, "%s is on %s" % (sender, listed)
    if action == "rerun":
        return True, _rerun(client, account, row, budget)
    if action == "junk" and row["quarantined_at"]:
        return True, "already in %s" % row["quarantine_folder"]
    if action == "release" and not row["quarantined_at"]:
        return False, "not in quarantine"
    if not config.DRYRUN:
        budget.take()
    if action == "junk":
        result = quarantine.quarantine(row["id"], actor=actor, client=client, reason="bulk")
    else:
        result = quarantine.release(row["id"], actor=actor, client=client)
    return True, "dry run, nothing moved" if result.get("dry_run") else "moved to %s" % result["moved_to"]


def _run_bulk(job):
    action, actor = job.params.get("action"), job.params.get("actor", "user")
    if action not in BULK_ACTIONS:
        raise ValueError("unknown bulk action %r" % action)
    ids = job.params.get("ids") or []
    account = _account(job.account_id)
    items = job.result.setdefault("items", [])
    counts = job.result.setdefault("counts", {"ok": 0, "failed": 0})
    handled = {item["email_id"] for item in items}
    job.progress(len(handled), len(ids))
    budget = MoveBudget(database.account_options(account["id"])["max_moves_per_run"])
    if action == "rerun":
        rules.load_rules(account["id"])
    client = None if action in ("block", "allow") else _connect(account)
    try:
        for email_id in ids:
            if email_id in handled:
                continue
            job.check()
            row = database.get_email(email_id)
            item = {"email_id": email_id, "sender": row["sender"] if row else None,
                    "subject": row["subject"] if row else None}
            try:
                if row is None or row["account_id"] != account["id"]:
                    ok, message = False, "no such message in this account"
                else:
                    ok, message = _bulk_one(action, row, account, client, actor, budget)
            except MoveLimitReached:
                move_limit_reached(account, "bulk %s" % action, budget)
                raise
            except (JobCancelled, OSError, imaplib.IMAP4.abort):
                raise
            except Exception as e:
                ok, message = False, str(e)
            items.append(dict(item, ok=ok, message=message))
            counts["ok" if ok else "failed"] += 1
            job.step()
    finally:
        if client is not None:
            _logout(client)
    return job.result


# ---------------------------------------------------------------------------
# Jobs of the other modules
# ---------------------------------------------------------------------------

def _with_client(job, call):
    account = _account(job.account_id)
    client = _connect(account)
    try:
        return call(account, client)
    finally:
        _logout(client)


def _run_sent_scan(job):
    from boxwatchr.detect import senders
    result = _with_client(job, lambda account, client: senders.scan_sent_folder(account, client, job))
    return result if isinstance(result, dict) else {"result": result}


def _run_carddav(job):
    from boxwatchr.detect import senders
    account = _account(job.account_id)
    password = crypto.decrypt_password(job.params.get("password") or "")
    result = senders.import_carddav(account, job.params.get("url"), job.params.get("user"), password, job)
    return result if isinstance(result, dict) else {"result": result}


def _run_newsletter_cleanup(job):
    from boxwatchr import newsletters
    p = job.params
    only = [tuple(key) for key in p["only"]] if p.get("only") else None

    def run(account, client):
        result = newsletters.cleanup(
            client, account["id"], int(p.get("older_than_days", 30)), int(p.get("keep_latest_n", 0)),
            bool(p.get("dry_run", True)), only, p.get("trash_folder") or reports.trash_folder_of(account["id"]))
        newsletters.refresh_unread(account["id"], client)
        return result
    return _with_client(job, run)


def _run_backup(job):
    from boxwatchr import backup
    # Always under the data directory: job params come from the web pages.
    path = os.path.join(config.DATA_DIR, "backups",
                        "boxwatchr-%s.tar.gz" % datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    # A dead run leaves its .partial behind; one still being written has a fresh mtime.
    for leftover in glob.glob(os.path.join(folder, "boxwatchr-*.tar.gz.partial")):
        try:
            if time.time() - os.path.getmtime(leftover) > 3600:
                os.unlink(leftover)
        except OSError:
            pass
    manifest = backup.create(path, include_bayes=bool(job.params.get("include_bayes", True)),
                             include_key=bool(job.params.get("include_key")))
    return {"path": path, "manifest": manifest}


_HANDLERS = {
    "rescan": _run_rescan,
    "retro_scan": _run_retro,
    "campaign": _run_campaign,
    "bulk": _run_bulk,
    "sent_scan": _run_sent_scan,
    "carddav_import": _run_carddav,
    "newsletter_cleanup": _run_newsletter_cleanup,
    "backup": _run_backup,
}
