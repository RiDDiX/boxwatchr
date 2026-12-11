import sys
import time
import socket
import ssl
import threading
import collections
from boxwatchr import config, crypto, rules, spam, watchers
from boxwatchr.database import initialize as db_initialize, start_flusher as db_start_flusher, verify as db_verify, DB_PATH as _db_path
from boxwatchr import imap as _imap
from boxwatchr.logger import get_logger

_CheckResult = collections.namedtuple("_CheckResult", ["ok", "reason", "fatal"])

logger = get_logger("boxwatchr.health")

_MONITOR_INTERVAL = 60
_MAX_FAILURES = 10
_STARTUP_CHECK_INTERVAL = 5
_STARTUP_PER_SERVICE_TIMEOUT = 90
_DIVIDER = "=" * 35

# Set when the process should stop. The main thread polls it and does the
# actual shutdown (stop watchers, flush, exit with exit_code).
shutdown_event = threading.Event()
exit_code = 0

def _tcp_check(host, port):
    logger.debug("TCP check: connecting to %s:%s", host, port)
    try:
        s = socket.create_connection((host, port), timeout=2)
        s.close()
        logger.debug("TCP check: %s:%s is reachable", host, port)
        return _CheckResult(True, "", False)
    except OSError as e:
        logger.debug("TCP check: %s:%s unreachable: %s", host, port, e)
        return _CheckResult(False, str(e), False)

def _check_rspamd():
    try:
        response = spam.rspamd_request("GET", "/ping", timeout=2)
        if response.status_code == 200 and response.text.strip() == "pong":
            logger.debug("rspamd health check: OK")
            return _CheckResult(True, "", False)
        logger.debug("rspamd health check: unexpected response: %s", response.text.strip())
        return _CheckResult(False, "unexpected response: %s" % response.text.strip(), False)
    except OSError as e:
        logger.debug("rspamd health check: failed: %s", e)
        return _CheckResult(False, str(e), False)

def _check_redis():
    return _tcp_check("127.0.0.1", 6379)

def _check_unbound():
    return _tcp_check("127.0.0.1", 5335)

def _check_web():
    try:
        context = ssl.create_default_context(cafile=config.WEB_TLS_CA)
        with socket.create_connection(("127.0.0.1", config.WEB_PORT), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=config.WEB_TLS_NAME):
                return _CheckResult(True, "", False)
    except (OSError, ValueError) as e:
        return _CheckResult(False, str(e), False)

def initialize_database():
    print(_DIVIDER, flush=True)
    print("Initializing database...", flush=True)
    print(_DIVIDER, flush=True)

    logger.info("Initializing database at %s", _db_path)

    try:
        db_initialize()
        db_start_flusher()
        db_verify()
    except Exception as e:
        logger.error("Fatal: database initialization failed: %s\n\nShutting down.", e)
        fatal_shutdown(1)

    logger.info("Database ready.")
    print(flush=True)

def request_shutdown():
    # Safe for a signal handler: only sets the event.
    shutdown_event.set()

def fatal_shutdown(code=1):
    """Stop the process with exit code `code`. Works from any thread: it
    records the code and wakes the main thread, which stops the watchers,
    flushes the database and exits. Called on the main thread it raises
    SystemExit right away so startup stops where it is."""
    global exit_code
    exit_code = code
    shutdown_event.set()
    if threading.current_thread() is threading.main_thread():
        sys.exit(code)

_STARTUP_SERVICES = [
    ("Unbound", _check_unbound),
    ("Redis", _check_redis),
    ("rspamd", _check_rspamd),
]

def start_services_sequentially():
    for name, check_fn in _STARTUP_SERVICES:
        print(_DIVIDER, flush=True)
        print("Starting: %s service..." % name, flush=True)
        print(_DIVIDER, flush=True)

        deadline = time.monotonic() + _STARTUP_PER_SERVICE_TIMEOUT
        ready = False
        last_reason = ""

        while time.monotonic() < deadline:
            if shutdown_event.is_set():
                return
            result = check_fn()
            if result.ok:
                ready = True
                break
            if result.fatal:
                logger.error(
                    "Fatal: %s service failed to start: %s\n\nShutting down.",
                    name, result.reason
                )
                fatal_shutdown(1)
            last_reason = result.reason
            logger.debug("Waiting for %s to be ready...", name)
            time.sleep(_STARTUP_CHECK_INTERVAL)

        if not ready:
            if last_reason:
                logger.error(
                    "Fatal: %s service did not start within %ds: %s\n\nShutting down.",
                    name, _STARTUP_PER_SERVICE_TIMEOUT, last_reason
                )
            else:
                logger.error(
                    "Fatal: %s service did not start within %ds.\n\nShutting down.",
                    name, _STARTUP_PER_SERVICE_TIMEOUT
                )
            fatal_shutdown(1)

        logger.info("%s service is up and ready.", name)
        print(flush=True)

def start_imap_for_account(account):
    """Check IMAP login and folders for one account before its watcher
    starts. Returns False when the watcher should not start; the failure
    is recorded in the watcher status and retried later. Problems that
    can go away on their own only log a warning, the watcher retries
    those with backoff."""
    acct_name = account["name"]
    print(_DIVIDER, flush=True)
    print("Starting: IMAP for [%s]..." % acct_name, flush=True)
    print(_DIVIDER, flush=True)

    if not account["password"] and crypto.key_missing():
        logger.error("[%s] The encryption key is missing, so the IMAP password can't be read. Skipping this account.", acct_name)
        watchers.mark_failed(account, "auth_failed", "encryption key missing")
        print(flush=True)
        return False

    logger.debug("[%s] Attempting IMAP connection to %s:%s", acct_name, account["host"], account["port"])
    try:
        client = _imap.connect(account=account)
    except _imap.FatalImapError as e:
        logger.error(
            "[%s] IMAP authentication failed: %s. Skipping this account until its settings change "
            "(or retrying every %s minutes).", acct_name, e, watchers.AUTH_RETRY_INTERVAL // 60
        )
        watchers.mark_failed(account, "auth_failed", str(e))
        print(flush=True)
        return False
    except Exception as e:
        logger.warning("[%s] Could not connect to IMAP yet (%s); the watcher will keep retrying", acct_name, e)
        print(flush=True)
        return True

    logger.info("[%s] Connected to %s:%s as %s", acct_name, account["host"], account["port"], account["username"])

    try:
        folder_names = _imap.list_folder_names(client)
        folder_list = "\n".join("- %s" % f for f in folder_names)
        logger.debug("[%s] Found %s IMAP folder(s)", acct_name, len(folder_names))

        if account["folder"] not in folder_names:
            logger.error(
                "[%s] Watched folder %r does not exist on the server. We found these folders:\n%s\n\nSkipping this account.",
                acct_name, account["folder"], folder_list
            )
            watchers.mark_failed(
                account, "stopped", "watched folder %r not found on the server" % account["folder"], config_error=True
            )
            return False

        missing = rules.refresh_missing_destinations(account["id"], folder_names)
        if missing:
            logger.warning(
                "[%s] Rule destination folder(s) not found: %s\n\nWe found these folders:\n%s\n\n"
                "Rules that move mail there are skipped until the folders exist.",
                acct_name, ", ".join(missing), folder_list
            )
        else:
            logger.info("[%s] All IMAP folders verified on server", acct_name)
    except Exception as e:
        logger.warning("[%s] Could not check IMAP folders (%s); the watcher will retry", acct_name, e)
    finally:
        try:
            client.logout()
        except Exception:
            pass

    logger.info("[%s] IMAP service is up and ready.", acct_name)
    print(flush=True)
    return True

# Only these count towards a shutdown. The web check is informational.
_CORE_SERVICES = ("rspamd", "redis", "unbound")

def service_check():
    logger.debug("Running service health check")
    checks = {
        "rspamd": _check_rspamd,
        "redis": _check_redis,
        "unbound": _check_unbound,
        "web": _check_web,
    }
    failed = []
    for name, fn in checks.items():
        result = fn()
        if not result.ok:
            failed.append(name)
    if failed:
        logger.warning("Service check failed: %s", ", ".join(failed))
    else:
        logger.debug("All services healthy")
    return failed

def _monitor_loop():
    consecutive_failures = 0
    while not shutdown_event.wait(_MONITOR_INTERVAL):
        logger.debug("Health monitor: running periodic service check")
        try:
            watchers.ensure_alive()
        except Exception as e:
            logger.error("Health monitor: could not check account watchers: %s", e)
        failed = [name for name in service_check() if name in _CORE_SERVICES]
        if not failed:
            if consecutive_failures > 0:
                logger.info("All services recovered after %s failure(s)", consecutive_failures)
            consecutive_failures = 0
            continue
        consecutive_failures += 1
        logger.warning(
            "Services not yet available, retrying (%s/%s)",
            consecutive_failures, _MAX_FAILURES
        )
        if consecutive_failures >= _MAX_FAILURES:
            logger.error(
                "Services have been unavailable for too long. Still failing: %s. Shutting down.",
                ", ".join(failed)
            )
            fatal_shutdown(1)
            return

def start_monitor():
    t = threading.Thread(target=_monitor_loop, daemon=True, name="health-monitor")
    t.start()
    logger.debug("Health monitor started, checking every %s seconds", _MONITOR_INTERVAL)
