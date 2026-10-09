"""One IMAP watcher thread per enabled account, plus the bookkeeping to
start, stop and restart them while the process runs.

The mail pipeline itself (scan, reprocess, process) lives in main.py and
is handed over with set_pipeline() so this module does not import main.
The background jobs (rescan.py) start and stop with the watchers.
"""

import imaplib
import threading
import time
from datetime import datetime, timezone
from boxwatchr import audit, config, crypto, database, imap, presets, reports, rescan, rules
from boxwatchr.imap import FatalImapError
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.watchers")

BACKOFF_MIN = 5
BACKOFF_MAX = 120
AUTH_RETRY_INTERVAL = 900  # retry auth / config failures every 15 minutes
STABLE_AFTER = 60  # a watch loop that ran this long resets the backoff
SYNC_JOIN_TIMEOUT = 60.0  # a replacement never starts while the old thread still runs

# IMAP connection is gone. OSError covers socket, ssl and timeout.
_CONNECTION_ERRORS = (imaplib.IMAP4.error, OSError)

# Changing any of these needs a new connection.
_RESTART_KEYS = ("host", "port", "username", "password", "folder", "tls_mode", "poll_interval", "auth_type")

_lock = threading.Lock()  # guards _watchers and every watcher's status fields
_ops_lock = threading.Lock()  # serializes start/stop/sync so joins don't race each other
_watchers = {}  # {account_id: AccountWatcher}
_pipeline = None  # (startup_scan, reprocess_pending_emails, process_email)


def set_pipeline(scan, reprocess, process):
    global _pipeline
    _pipeline = (scan, reprocess, process)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class AccountWatcher:
    """Runs the IMAP watch loop for a single account in its own thread."""

    def __init__(self, account, backoff=BACKOFF_MIN):
        self.account = account
        self.account_id = account["id"]
        self.account_name = account["name"]
        self._stop_event = threading.Event()
        self._thread = None
        self.backoff = backoff
        self.state = "starting"
        self.last_error = None
        self.last_error_at = None
        self.last_ok_at = None
        self.processed_count = 0
        # Set for problems the user has to fix (watched folder missing).
        # Retried on the same slow schedule as auth failures.
        self.config_error = False
        self.ended_at = None  # monotonic time the thread exited
        # Stopped for a restart but still busy; ensure_alive() starts the
        # replacement once the thread has ended.
        self.restart_pending = False
        self.missing_destinations = []

    def _set(self, **fields):
        with _lock:
            for name, value in fields.items():
                setattr(self, name, value)

    def _fail(self, state, message, config_error=False):
        self._set(state=state, last_error=message, last_error_at=_now(), config_error=config_error)
        if state in ("auth_failed", "stopped"):
            audit.notify("watcher_auth_failed" if state == "auth_failed" else "watcher_down", self.account_id,
                         {"message": "[%s] %s" % (self.account_name, message), "account": self.account_name})

    def start(self):
        self._thread = threading.Thread(
            target=self._main, daemon=True, name="watcher-%s" % self.account_name
        )
        self._thread.start()
        logger.info("[%s] Account watcher started", self.account_name)

    def stop(self):
        self._stop_event.set()

    def stop_requested(self):
        return self._stop_event.is_set()

    def join(self, timeout):
        if self._thread is not None:
            self._thread.join(timeout)

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def _main(self):
        try:
            self._run()
        except Exception as e:
            logger.error("[%s] Account watcher crashed: %s", self.account_name, e)
            self._fail("stopped", "watcher crashed: %s" % e)
        finally:
            with _lock:
                self.ended_at = time.monotonic()
                if self.state != "auth_failed":
                    self.state = "stopped"
            logger.info("[%s] Account watcher stopped", self.account_name)

    def _process(self, process, client, uid, message, uidvalidity):
        self._set(state="processing")
        try:
            process(client, uid, message, account=self.account, uidvalidity=uidvalidity)
        finally:
            with _lock:
                self.processed_count += 1
                self.state = "idle"
                self.last_ok_at = _now()

    def _refresh_destinations(self, client, folder_names):
        folder_names = imap.create_missing_destinations(client, self.account_id, folder_names)
        missing = rules.refresh_missing_destinations(self.account_id, folder_names)
        if missing and missing != self.missing_destinations:
            logger.warning(
                "[%s] Rule destination folder(s) not found on the server: %s. "
                "Rules that move mail there are skipped until the folders exist.",
                self.account_name, ", ".join(missing)
            )
        elif self.missing_destinations and not missing:
            logger.info("[%s] All rule destination folders exist again", self.account_name)
        self.missing_destinations = missing

    def _remember_trash(self, client):
        # quarantine, trash_first and the keyword reports need the Trash folder
        # without a server connection of their own.
        trash = imap.special_use_folders(client).get("\\Trash")
        key = database.ACCOUNT_TRASH_FOLDER_KEY % self.account_id
        if trash and database.get_config(key) != trash:
            database.set_config(key, trash)

    def _flags_changed(self, client, uids, uidvalidity):
        try:
            reports.keyword_changes(client, self.account, uids, uidvalidity)
        except _CONNECTION_ERRORS:
            raise
        except Exception as e:
            logger.warning("[%s] Could not check the keywords of UID(s) %s: %s",
                           self.account_name, ", ".join(map(str, sorted(uids))), e)

    def _preset_folders(self, client, folder_names):
        try:
            return presets.ensure_preset_folders(self.account_id, client, folder_names)
        except Exception as e:
            logger.warning("[%s] Could not create a folder a preset moves mail to: %s", self.account_name, e)
            return folder_names

    def _rescan(self, scan, reprocess, client, uidvalidity):
        self._set(state="scanning")
        try:
            # Folders created or rules changed since the connect.
            self._refresh_destinations(client, self._preset_folders(client, imap.list_folder_names(client)))
            current_uids = scan(client, self.account, uidvalidity=uidvalidity, stop_event=self._stop_event)
            # Retry failed actions / rspamd outages between reconnects too.
            # Dry-run rows stay pending on purpose, so skip them there.
            if not config.DRYRUN:
                reprocess(client, current_uids, self.account, stop_event=self._stop_event)
            return current_uids
        finally:
            self._set(state="idle", last_ok_at=_now())

    def _run(self):
        scan, reprocess, process = _pipeline
        account = self.account
        folder = account["folder"]
        first = True
        while not self._stop_event.is_set():
            client = None
            watch_started = None
            try:
                if not account["password"] and crypto.key_missing():
                    logger.error("[%s] Encryption key missing, can't read the IMAP password. Watcher stopping.", self.account_name)
                    self._fail("auth_failed", "encryption key missing")
                    return
                self._set(state="starting" if first else "reconnecting")
                first = False
                logger.debug("[%s] Starting connection cycle", self.account_name)

                rules.load_rules(self.account_id)
                client = imap.connect(account=account)
                folder_names = imap.list_folder_names(client)
                try:
                    presets.check_spam_folder(account, client, folder_names)
                except Exception as e:
                    logger.warning("[%s] Could not check the spam folder for the presets: %s", self.account_name, e)
                try:
                    self._remember_trash(client)
                except Exception as e:
                    logger.warning("[%s] Could not look up the Trash folder: %s", self.account_name, e)
                folder_names = self._preset_folders(client, folder_names)
                if folder not in folder_names:
                    logger.error("[%s] Watched folder %r does not exist on the server. Watcher stopping.", self.account_name, folder)
                    self._fail("stopped", "watched folder %r not found on the server" % folder, config_error=True)
                    return
                self.missing_destinations = []
                self._refresh_destinations(client, folder_names)

                info = imap.select_folder(client, folder)
                uidvalidity = info.get(b"UIDVALIDITY")
                if uidvalidity is not None:
                    # Queued rows still carry the old UIDs; write them before
                    # a UIDVALIDITY change retires those.
                    database.flush()
                    previous = database.retry_locked(database.record_uidvalidity, self.account_id, folder, uidvalidity)
                    if previous is not None:
                        logger.warning(
                            "[%s] UIDVALIDITY of %s changed from %s to %s. Known UIDs were reset; "
                            "existing records are matched by Message-ID or content from now on.",
                            self.account_name, folder, previous, uidvalidity
                        )

                self._set(state="scanning")
                current_uids = scan(client, account, uidvalidity=uidvalidity, stop_event=self._stop_event)
                reprocess(client, current_uids, account, stop_event=self._stop_event)
                if self._stop_event.is_set():
                    break

                self._set(state="idle", last_ok_at=_now())
                watch_started = time.monotonic()
                logger.debug("[%s] Entering IMAP watch loop", self.account_name)
                imap.watch(
                    client,
                    current_uids,
                    lambda c, uid, msg, uv=uidvalidity: self._process(process, c, uid, msg, uv),
                    account,
                    self._stop_event,
                    rescan_callback=lambda c, uv=uidvalidity: self._rescan(scan, reprocess, c, uv),
                    flags_callback=lambda c, uids, uv=uidvalidity: self._flags_changed(c, uids, uv),
                )

            except FatalImapError as e:
                logger.error(
                    "[%s] %s - watcher stopping, retrying in %s minutes or when the account settings change",
                    self.account_name, e, AUTH_RETRY_INTERVAL // 60
                )
                self._fail("auth_failed", str(e))
                return
            except Exception as e:
                if self._stop_event.is_set():
                    break
                if watch_started is not None and time.monotonic() - watch_started >= STABLE_AFTER:
                    self._set(backoff=BACKOFF_MIN)
                self._fail("reconnecting", str(e))
                kind = "IMAP connection dropped" if isinstance(e, _CONNECTION_ERRORS) else "watcher error"
                logger.warning("[%s] %s: %s - reconnecting in %ss", self.account_name, kind, e, self.backoff)
                self._stop_event.wait(self.backoff)
                self._set(backoff=min(self.backoff * 2, BACKOFF_MAX))
            finally:
                if client is not None:
                    try:
                        client.logout()
                    except Exception:
                        pass


def _enabled_accounts():
    return {a["id"]: a for a in config.get_all_account_dicts()}


def _snapshot():
    with _lock:
        return dict(_watchers)


def _start(account, backoff=BACKOFF_MIN):
    # Caller holds _ops_lock.
    watcher = AccountWatcher(account, backoff=backoff)
    with _lock:
        _watchers[account["id"]] = watcher
    watcher.start()
    return watcher


def _stop(watchers, timeout):
    # Caller holds _ops_lock but not _lock: the threads need _lock to finish.
    for w in watchers:
        w.stop()
    deadline = time.monotonic() + timeout
    for w in watchers:
        w.join(max(0.0, deadline - time.monotonic()))
        if w.is_alive():
            logger.warning("[%s] Account watcher did not stop within %ss", w.account_name, timeout)


def start_all():
    """Start a watcher for every enabled account that doesn't have one yet,
    and the job workers. Returns the started account ids."""
    rescan.start_workers()
    started = []
    with _ops_lock:
        current = _snapshot()
        for account_id, account in _enabled_accounts().items():
            if account_id not in current:
                _start(account)
                started.append(account_id)
    return started


def mark_failed(account, state, error, config_error=False):
    """Record an account that failed its startup check without starting a
    thread. ensure_alive() retries it after AUTH_RETRY_INTERVAL. Does
    nothing while a watcher for the account is running."""
    watcher = AccountWatcher(account)
    watcher._fail(state, error, config_error=config_error)
    watcher.ended_at = time.monotonic()
    with _ops_lock:
        with _lock:
            current = _watchers.get(account["id"])
            if current is not None and current.is_alive():
                return
            _watchers[account["id"]] = watcher


def _start_unless_running(old, account):
    # Caller holds _ops_lock. Two threads must never work the same folder,
    # so an old watcher that did not stop in time keeps its slot and
    # ensure_alive() starts the new one after it has ended.
    if old is not None and old.is_alive():
        logger.error(
            "[%s] Account watcher did not stop within %ss; the new one starts once it has",
            old.account_name, SYNC_JOIN_TIMEOUT
        )
        with _lock:
            old.restart_pending = True
            _watchers[old.account_id] = old
        return False
    _start(account)
    return True


def sync():
    """Reconcile the running watchers with the accounts in the database, and
    start the job workers if they are not running yet (after the first-run
    setup they are not). Returns {"started": [...], "stopped": [...],
    "restarted": [...]}."""
    rescan.start_workers()
    actions = {"started": [], "stopped": [], "restarted": []}
    with _ops_lock:
        accounts = _enabled_accounts()
        current = _snapshot()
        to_stop = []
        to_start = []
        for account_id, watcher in current.items():
            account = accounts.get(account_id)
            if account is None:
                with _lock:
                    _watchers.pop(account_id, None)
                to_stop.append(watcher)
                actions["stopped"].append(account_id)
            elif any(watcher.account.get(k) != account.get(k) for k in _RESTART_KEYS):
                to_stop.append(watcher)
                to_start.append(account)
                actions["restarted"].append(account_id)
            elif watcher.account_name != account["name"]:
                with _lock:
                    watcher.account["name"] = account["name"]
                    watcher.account_name = account["name"]
        for account_id, account in accounts.items():
            if account_id not in current:
                to_start.append(account)
                actions["started"].append(account_id)

        # Old watchers are fully stopped first so two threads never work the
        # same folder at once.
        _stop(to_stop, SYNC_JOIN_TIMEOUT)
        for account in to_start:
            _start_unless_running(current.get(account["id"]), account)

    if any(actions.values()):
        logger.info(
            "Watchers synced: %s started, %s stopped, %s restarted",
            len(actions["started"]), len(actions["stopped"]), len(actions["restarted"])
        )
    _sync_reports()
    return actions


def _sync_reports():
    # Report folders hang off the same account settings.
    try:
        reports.sync()
    except Exception as e:
        logger.error("Could not sync the report folder watchers: %s", e)


def restart(account_id):
    """Restart one account's watcher with fresh settings from the database.
    Returns False when the account is gone or disabled."""
    with _ops_lock:
        account = _enabled_accounts().get(account_id)
        with _lock:
            old = _watchers.pop(account_id, None)
        if old is not None:
            _stop([old], SYNC_JOIN_TIMEOUT)
        if account is not None:
            _start_unless_running(old, account)
    _sync_reports()
    return account is not None


def stop_all(timeout=10.0):
    deadline = time.monotonic() + timeout
    rescan.stop_workers()
    with _ops_lock:
        with _lock:
            current = list(_watchers.values())
            _watchers.clear()
        _stop(current, timeout)
    rescan.join_workers(max(0.0, deadline - time.monotonic()))


def ensure_alive():
    """Restart watchers whose thread ended without being asked to. Auth and
    config failures are retried every AUTH_RETRY_INTERVAL, crashes with a
    growing backoff. Returns the restarted account ids."""
    restarted = []
    with _ops_lock:
        accounts = None
        now = time.monotonic()
        for account_id, watcher in _snapshot().items():
            if watcher.is_alive():
                continue
            with _lock:
                state = watcher.state
                config_error = watcher.config_error
                ended_at = watcher.ended_at
                backoff = watcher.backoff
                restart_pending = watcher.restart_pending
            if watcher.stop_requested() and not restart_pending:
                continue
            if ended_at is None:
                continue
            if restart_pending:
                new_backoff = BACKOFF_MIN
            elif state == "auth_failed" or config_error:
                if now - ended_at < AUTH_RETRY_INTERVAL:
                    continue
                new_backoff = BACKOFF_MIN
            else:
                if now - ended_at < backoff:
                    continue
                new_backoff = min(backoff * 2, BACKOFF_MAX)
            if accounts is None:
                accounts = _enabled_accounts()
            account = accounts.get(account_id)
            if account is None:
                with _lock:
                    _watchers.pop(account_id, None)
                continue
            logger.info("[%s] Restarting account watcher (was %s: %s)", account["name"], state, watcher.last_error)
            _start(account, backoff=new_backoff)
            restarted.append(account_id)
    return restarted


def status():
    with _lock:
        rows = [
            {
                "account_id": w.account_id,
                "name": w.account_name,
                "alive": w.is_alive(),
                "state": w.state,
                "last_error": w.last_error,
                "last_error_at": w.last_error_at,
                "last_ok_at": w.last_ok_at,
                "backoff": w.backoff,
                "processed_count": w.processed_count,
            }
            for w in _watchers.values()
        ]
    return sorted(rows, key=lambda r: r["name"].lower())
