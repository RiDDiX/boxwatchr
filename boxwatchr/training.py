"""Bulk submit messages from an IMAP folder to rspamd as spam or ham.

A fresh IMAP connection is opened per job so the long-running idle
connection in the account watcher is not disturbed. Jobs run in a daemon
thread and write status into _jobs so the dashboard can poll progress.
The folder is opened read-only and bodies are fetched with BODY.PEEK[],
so training never changes flags on the messages.
"""

import threading
import time
import uuid
from datetime import datetime, timezone
from boxwatchr import imap, spam, config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.training")

_jobs = {}
_jobs_lock = threading.Lock()
_FETCH_BATCH = 50
# Each failed learn waits for its timeout when rspamd is down.
MAX_FAILURES_IN_A_ROW = 10
_MAX_JOB_HISTORY = 20
MAX_CONCURRENT_JOBS = 2


class TrainingBusy(RuntimeError):
    """Raised by start_job when the job can't start right now."""


def _utc(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def list_jobs():
    with _jobs_lock:
        jobs = [dict(j) for j in _jobs.values()]
    for job in jobs:
        job["started_at_utc"] = _utc(job["started_at"])
        job["finished_at_utc"] = _utc(job["finished_at"])
    return sorted(jobs, key=lambda j: j["started_at"], reverse=True)


def _trim_history():
    # Caller holds _jobs_lock. Running jobs are never dropped.
    finished = sorted(
        (j for j in _jobs.values() if j["status"] != "running"),
        key=lambda j: j["started_at"],
    )
    while len(_jobs) > _MAX_JOB_HISTORY and finished:
        _jobs.pop(finished.pop(0)["id"], None)


def _set_status(job_id, **fields):
    with _jobs_lock:
        if job_id in _jobs:
            _jobs[job_id].update(fields)


def _cancel_requested(job_id):
    with _jobs_lock:
        job = _jobs.get(job_id)
        return bool(job and job["cancel_requested"])


def cancel(job_id):
    """Ask a running job to stop after the current batch. Returns False if
    there is no such running job."""
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job or job["status"] != "running":
            return False
        job["cancel_requested"] = True
    logger.info("Training job %s: cancel requested", job_id)
    return True


def start_job(account_dict, folder, learn_type):
    """Kick off a background training job and return its id immediately.

    Raises TrainingBusy if a job for the same folder is already running or
    MAX_CONCURRENT_JOBS are running.
    """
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
        "already": 0,
        "failed": 0,
        "last_error": None,
        "total": 0,
        "started_at": time.time(),
        "finished_at": None,
        "error": None,
        "cancel_requested": False,
    }
    with _jobs_lock:
        running = [j for j in _jobs.values() if j["status"] == "running"]
        if any(j["account_id"] == job["account_id"] and j["folder"] == folder for j in running):
            raise TrainingBusy("A training job is already running for %s / %s" % (account_dict["name"], folder))
        if len(running) >= MAX_CONCURRENT_JOBS:
            raise TrainingBusy("%s training jobs are already running, try again when one finishes" % len(running))
        _jobs[job["id"]] = job
        _trim_history()
    t = threading.Thread(
        target=_run_job,
        args=(job["id"], account_dict, folder, learn_type),
        daemon=True,
        name="training-%s" % job["id"],
    )
    t.start()
    return job["id"]


def _run_job(job_id, account_dict, folder, learn_type):
    name = account_dict["name"]
    logger.info("[%s] Training job %s started: %s as %s", name, job_id, folder, learn_type)
    try:
        if config.DRYRUN:
            logger.info("[%s] DRYRUN: would train folder %s as %s", name, folder, learn_type)
            _set_status(job_id, status="done", total=0, submitted=0, finished_at=time.time())
            return

        submitted = 0
        already = 0
        failed = 0
        in_a_row = 0
        last_error = None
        cancelled = False
        client = imap.connect(account=account_dict)
        try:
            imap.select_folder(client, folder, readonly=True)
            uids = client.search(["ALL", "UNDELETED"])
            total = len(uids)
            _set_status(job_id, total=total)
            logger.info("[%s] Training: %s message(s) in %s as %s", name, total, folder, learn_type)

            for batch_start in range(0, len(uids), _FETCH_BATCH):
                if _cancel_requested(job_id):
                    cancelled = True
                    break
                batch = uids[batch_start:batch_start + _FETCH_BATCH]
                fetched = client.fetch(batch, ["BODY.PEEK[]"])
                for uid in batch:
                    raw = fetched.get(uid, {}).get(b"BODY[]", b"")
                    if not raw:
                        failed += 1
                        last_error = "UID %s could not be fetched" % uid
                        continue
                    if learn_type == "spam":
                        result = spam.learn_spam(raw)
                    else:
                        result = spam.learn_ham(raw)
                    if result == "already":
                        already += 1
                    elif result:
                        submitted += 1
                    else:
                        failed += 1
                        last_error = spam.last_learn_error() or "rspamd did not learn the message"
                    # An answer from rspamd, even a refusal, means it is up.
                    unreachable = not result and not last_error.startswith("rspamd returned status")
                    in_a_row = in_a_row + 1 if unreachable else 0
                    if in_a_row >= MAX_FAILURES_IN_A_ROW:
                        _set_status(job_id, submitted=submitted, already=already, failed=failed, last_error=last_error)
                        raise RuntimeError("stopped after %s failed messages in a row, is rspamd running? (%s)"
                                           % (in_a_row, last_error))
                _set_status(job_id, submitted=submitted, already=already, failed=failed, last_error=last_error)
        finally:
            try:
                client.logout()
            except Exception:
                pass

        _set_status(job_id, status="cancelled" if cancelled else "done", finished_at=time.time())
        logger.info(
            "[%s] Training job %s %s: %s submitted, %s already known, %s failed (%s)%s",
            name, job_id, "cancelled" if cancelled else "finished", submitted, already, failed, learn_type,
            "; last error: %s" % last_error if last_error else ""
        )
    except Exception as e:
        logger.error("[%s] Training job %s failed for folder %s: %s", name, job_id, folder, e)
        _set_status(job_id, status="failed", error=str(e), finished_at=time.time())
