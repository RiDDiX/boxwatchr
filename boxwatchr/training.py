"""Bulk submit messages from an IMAP folder to rspamd as spam or ham.

A fresh IMAP connection is opened per job so the long-running idle
connection in AccountWatcher is not disturbed. Jobs run in a daemon
thread and write status into _jobs so the dashboard can poll progress.
"""

import threading
import time
import uuid
from boxwatchr import imap, spam, config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.training")

_jobs = {}
_jobs_lock = threading.Lock()
_FETCH_BATCH = 50
_MAX_JOB_HISTORY = 20


def list_jobs():
    with _jobs_lock:
        return sorted(_jobs.values(), key=lambda j: j["started_at"], reverse=True)


def _record_job(job):
    with _jobs_lock:
        _jobs[job["id"]] = job
        if len(_jobs) > _MAX_JOB_HISTORY:
            stale = sorted(_jobs.values(), key=lambda j: j["started_at"])[:len(_jobs) - _MAX_JOB_HISTORY]
            for s in stale:
                _jobs.pop(s["id"], None)


def _set_status(job_id, **fields):
    with _jobs_lock:
        if job_id in _jobs:
            _jobs[job_id].update(fields)


def start_job(account_dict, folder, learn_type):
    """Kick off a background training job and return its id immediately."""
    if learn_type not in ("spam", "ham"):
        raise ValueError("learn_type must be 'spam' or 'ham'")
    job = {
        "id": uuid.uuid4().hex[:12],
        "account_id": account_dict["id"],
        "account_name": account_dict["name"],
        "folder": folder,
        "learn_type": learn_type,
        "status": "running",
        "submitted": 0,
        "failed": 0,
        "total": 0,
        "started_at": time.time(),
        "finished_at": None,
        "error": None,
    }
    _record_job(job)
    t = threading.Thread(
        target=_run_job,
        args=(job["id"], account_dict, folder, learn_type),
        daemon=True,
        name="training-%s" % job["id"],
    )
    t.start()
    return job["id"]


def _run_job(job_id, account_dict, folder, learn_type):
    try:
        if config.DRYRUN:
            logger.info(
                "[%s] DRYRUN: would train folder %s as %s",
                account_dict["name"], folder, learn_type
            )
            _set_status(job_id, status="done", total=0, submitted=0, finished_at=time.time())
            return

        client = imap.connect(account=account_dict)
        try:
            imap.select_folder(client, folder)
            uids = client.search(["ALL"])
            total = len(uids)
            _set_status(job_id, total=total)
            logger.info(
                "[%s] Training: %s message(s) in %s as %s",
                account_dict["name"], total, folder, learn_type
            )

            submitted = 0
            failed = 0
            for batch_start in range(0, len(uids), _FETCH_BATCH):
                batch = uids[batch_start:batch_start + _FETCH_BATCH]
                fetched = client.fetch(batch, ["BODY[]"])
                for uid in batch:
                    raw = fetched.get(uid, {}).get(b"BODY[]", b"")
                    if not raw:
                        failed += 1
                        continue
                    if learn_type == "spam":
                        ok = spam.learn_spam(raw)
                    else:
                        ok = spam.learn_ham(raw)
                    if ok:
                        submitted += 1
                    else:
                        failed += 1
                _set_status(job_id, submitted=submitted, failed=failed)
        finally:
            try:
                client.logout()
            except Exception:
                pass

        _set_status(job_id, status="done", finished_at=time.time())
        logger.info(
            "[%s] Training done: %s submitted, %s failed (%s)",
            account_dict["name"], submitted, failed, learn_type
        )
    except Exception as e:
        logger.error(
            "[%s] Training failed for folder %s: %s",
            account_dict["name"], folder, e
        )
        _set_status(job_id, status="failed", error=str(e), finished_at=time.time())
