import os
import sqlite3
import logging

# Infrastructure settings - read from environment, needed before the DB is available.
# These are Docker/container-level concerns, not app config.
RSPAMD_HOST = "127.0.0.1"
RSPAMD_PORT = 11333
RSPAMD_CONTROLLER_PORT = 11334
RSPAMD_PASSWORD = os.environ.get("RSPAMD_PASSWORD", "")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

WEB_PORT = int(os.environ.get("WEB_PORT", "8143"))
SECURE_COOKIES = os.environ.get("SECURE_COOKIES", "false").lower() == "true"
TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").lower() == "true"

RSPAMD_LOCAL_D = "/app/config/rspamd/local.d"
RSPAMD_MAPS_DIR = "/app/config/rspamd/maps"
SUPERVISOR_CONF = "/etc/supervisor/conf.d/supervisord.conf"
SUPERVISOR_PASSWORD = os.environ.get("SUPERVISOR_PASSWORD", "")

# App settings - defaults only. Overridden by load() after database.initialize().
SETUP_COMPLETE = False

ACCOUNT_ID = ""
ACCOUNT_NAME = ""

IMAP_HOST = ""
IMAP_PORT = 993
IMAP_USERNAME = ""
IMAP_PASSWORD = ""
IMAP_FOLDER = "INBOX"
IMAP_POLL_INTERVAL = 60
IMAP_TLS_MODE = "ssl"

LOG_LEVEL = "INFO"
DRYRUN = False
WEB_PASSWORD = ""
DB_PRUNE_DAYS = 0
EMAIL_PRUNE_DAYS = 0
CHECK_FOR_UPDATES = True
BASELINE_NEW_ACCOUNTS = True

def load():
    """Load app settings from the database. Call after database.initialize().

    If the database can't be read the previous values are kept.
    """
    from boxwatchr.database import get_config, get_first_account
    from boxwatchr.crypto import decrypt_password
    global SETUP_COMPLETE
    global ACCOUNT_ID, ACCOUNT_NAME
    global IMAP_HOST, IMAP_PORT, IMAP_USERNAME, IMAP_PASSWORD
    global IMAP_FOLDER, IMAP_POLL_INTERVAL, IMAP_TLS_MODE
    global LOG_LEVEL, DRYRUN, WEB_PASSWORD, DB_PRUNE_DAYS, EMAIL_PRUNE_DAYS, CHECK_FOR_UPDATES, BASELINE_NEW_ACCOUNTS

    try:
        setup_complete = get_config("setup_complete", "false") == "true"
        account = get_first_account()
        log_level = get_config("log_level", LOG_LEVEL).upper()
        dry_run = get_config("dry_run", "false") == "true"
        web_password = get_config("web_password", "")
        prune_days = int(get_config("db_prune_days", "0"))
        email_prune_days = int(get_config("email_prune_days", "0"))
        check_updates = get_config("check_for_updates", "true") == "true"
        baseline = get_config("baseline_new_accounts", "true") == "true"
    except (sqlite3.Error, ValueError) as e:
        from boxwatchr.logger import get_logger
        get_logger("boxwatchr.config").error("Could not load settings, keeping previous values: %s", e)
        return

    SETUP_COMPLETE = setup_complete
    if account:
        ACCOUNT_ID = account["id"]
        ACCOUNT_NAME = account["name"]
        IMAP_HOST = account["host"]
        IMAP_PORT = int(account["port"])
        IMAP_USERNAME = account["username"]
        IMAP_PASSWORD = decrypt_password(account["password"])
        IMAP_FOLDER = account["folder"]
        IMAP_POLL_INTERVAL = int(account["poll_interval"])
        IMAP_TLS_MODE = account["tls_mode"]

    LOG_LEVEL = log_level
    DRYRUN = dry_run
    WEB_PASSWORD = web_password
    DB_PRUNE_DAYS = prune_days
    EMAIL_PRUNE_DAYS = email_prune_days
    CHECK_FOR_UPDATES = check_updates
    BASELINE_NEW_ACCOUNTS = baseline

    _update_log_level()

def reload():
    load()

def account_dict(row):
    """One accounts row as a plain dict with the decrypted password."""
    from boxwatchr.crypto import decrypt_password
    return {
        "id": row["id"],
        "name": row["name"],
        "host": row["host"],
        "port": int(row["port"]),
        "username": row["username"],
        "password": decrypt_password(row["password"]),
        "folder": row["folder"],
        "poll_interval": int(row["poll_interval"]),
        "tls_mode": row["tls_mode"],
        "enabled": row["enabled"],
        "report_spam_folder": row["report_spam_folder"] or "",
        "report_ham_folder": row["report_ham_folder"] or "",
        "report_blocklist": bool(row["report_blocklist"]),
    }

def get_all_account_dicts():
    """Return all enabled accounts as plain dicts with decrypted passwords."""
    from boxwatchr.database import get_enabled_accounts
    return [account_dict(row) for row in get_enabled_accounts()]

def _update_log_level():
    global LOG_LEVEL
    from boxwatchr.logger import DatabaseHandler
    if LOG_LEVEL not in logging.getLevelNamesMapping():
        from boxwatchr.logger import get_logger
        get_logger("boxwatchr.config").warning("Unknown log level %r, using INFO", LOG_LEVEL)
        LOG_LEVEL = "INFO"
    for name in logging.Logger.manager.loggerDict:
        log = logging.getLogger(name)
        for handler in getattr(log, "handlers", []):
            if isinstance(handler, DatabaseHandler):
                handler.setLevel(LOG_LEVEL)
            elif isinstance(handler, logging.StreamHandler) and not isinstance(handler, logging.FileHandler):
                handler.setLevel(LOG_LEVEL)
