import os
import sqlite3
import logging

# Infrastructure settings - read from environment, needed before the DB is available.
# These are Docker/container-level concerns, not app config.
RSPAMD_HOST = "127.0.0.1"
RSPAMD_PORT = 11333
RSPAMD_CONTROLLER_PORT = 11334
RSPAMD_PASSWORD = os.environ.get("RSPAMD_PASSWORD", "")
LLM_CA_BUNDLE = os.environ.get("LLM_CA_BUNDLE", "")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
RSPAMD_TLS_CERT = os.path.join(DATA_DIR, "rspamd-tls", "cert.pem")

WEB_PORT = int(os.environ.get("WEB_PORT", "8143"))
_WEB_TLS_LOCAL = os.path.join(DATA_DIR, "web-tls")
WEB_TLS_CERT = os.environ.get("WEB_TLS_CERT") or os.path.join(_WEB_TLS_LOCAL, "cert.pem")
WEB_TLS_KEY = os.environ.get("WEB_TLS_KEY") or os.path.join(_WEB_TLS_LOCAL, "key.pem")
WEB_TLS_NAME = os.environ.get("WEB_TLS_NAME") or "127.0.0.1"
WEB_TLS_CA = os.environ.get("WEB_TLS_CA") or (
    os.path.join(_WEB_TLS_LOCAL, "cert.pem") if not os.environ.get("WEB_TLS_CERT") else None
)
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
SHADOW_MODE_GLOBAL = False
RETRO_SCAN_DAYS = 7
OCR_ENABLED = False
GEO_ENABLED = False
NRD_ENABLED = False
HASH_LOOKUP_ENABLED = False
LLM_ENABLED = False

# Settings read on demand through get(). Values are strings, as stored in
# the config table; the keys in SECRET_KEYS are stored Fernet-encrypted.
DEFAULTS = {
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_tls": "starttls",  # starttls or ssl
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "digest_cadence": "off",  # off, daily or weekly
    "digest_to": "",
    "shadow_mode_global": "false",
    "create_missing_folders": "true",
    "retro_scan_days": "7",
    "llm_enabled": "false",
    "llm_url": "",
    "llm_model": "",
    "ocr_enabled": "false",
    "geo_enabled": "false",
    "nrd_enabled": "false",
    "hash_lookup_enabled": "false",
    "hash_vt_key": "",
    "hash_mb_key": "",
    "totp_enabled": "false",
    "totp_secret": "",
    "oidc_issuer": "",
    "oidc_client_id": "",
    "oidc_client_secret": "",
    "oidc_allowed_emails": "",
    "oauth_microsoft_client_id": "",
    "oauth_microsoft_client_secret": "",
    "oauth_microsoft_tenant": "common",
    "oauth_google_client_id": "",
    "oauth_google_client_secret": "",
}
SECRET_KEYS = {
    "smtp_password", "hash_vt_key", "hash_mb_key", "totp_secret", "oidc_client_secret",
    "oauth_microsoft_client_secret", "oauth_google_client_secret",
}

def get(key):
    """A setting from DEFAULTS as stored, or its default. Secrets come back decrypted."""
    from boxwatchr.database import get_config
    value = get_config(key, DEFAULTS[key])
    if key in SECRET_KEYS:
        from boxwatchr.crypto import decrypt_password
        return decrypt_password(value)
    return value

def enabled(key):
    return get(key) == "true"

def save(items, *, clear_secrets=()):
    """Write settings, encrypting the secret ones. A blank secret keeps the stored value."""
    from boxwatchr.database import bulk_set_config
    from boxwatchr.crypto import encrypt_password
    values = {}
    for key, value in items.items():
        if key not in DEFAULTS:
            raise KeyError(key)
        value = "" if value is None else str(value)
        if key in SECRET_KEYS:
            if not value:
                continue
            value = encrypt_password(value)
        values[key] = value
    for key in clear_secrets:
        if key not in SECRET_KEYS:
            raise KeyError(key)
        values[key] = ""
    bulk_set_config(values)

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
    global SHADOW_MODE_GLOBAL, RETRO_SCAN_DAYS, OCR_ENABLED, GEO_ENABLED, NRD_ENABLED, HASH_LOOKUP_ENABLED, LLM_ENABLED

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
        flags = {key: get_config(key, DEFAULTS[key]) == "true" for key in (
            "shadow_mode_global", "ocr_enabled", "geo_enabled", "nrd_enabled", "hash_lookup_enabled", "llm_enabled")}
        retro_scan_days = int(get_config("retro_scan_days", DEFAULTS["retro_scan_days"]))
    except (sqlite3.Error, ValueError) as e:
        from boxwatchr.logger import get_logger
        get_logger("boxwatchr.config").error("Could not load settings, keeping previous values: %s", e)
        return
    if log_level not in logging.getLevelNamesMapping():
        from boxwatchr.logger import get_logger
        get_logger("boxwatchr.config").warning("Unknown log level %r, keeping %s", log_level, LOG_LEVEL)
        log_level = LOG_LEVEL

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
    else:
        ACCOUNT_ID = ACCOUNT_NAME = IMAP_HOST = IMAP_USERNAME = IMAP_PASSWORD = ""
        IMAP_PORT, IMAP_FOLDER, IMAP_POLL_INTERVAL, IMAP_TLS_MODE = 993, "INBOX", 60, "ssl"

    LOG_LEVEL = log_level
    DRYRUN = dry_run
    WEB_PASSWORD = web_password
    DB_PRUNE_DAYS = prune_days
    EMAIL_PRUNE_DAYS = email_prune_days
    CHECK_FOR_UPDATES = check_updates
    BASELINE_NEW_ACCOUNTS = baseline
    SHADOW_MODE_GLOBAL = flags["shadow_mode_global"]
    RETRO_SCAN_DAYS = retro_scan_days
    OCR_ENABLED = flags["ocr_enabled"]
    GEO_ENABLED = flags["geo_enabled"]
    NRD_ENABLED = flags["nrd_enabled"]
    HASH_LOOKUP_ENABLED = flags["hash_lookup_enabled"]
    LLM_ENABLED = flags["llm_enabled"]
    # Open the dashboard only after its authentication settings are in place.
    SETUP_COMPLETE = setup_complete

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
        "auth_type": row["auth_type"],
        "oauth_provider": row["oauth_provider"],
        "report_spam_folder": row["report_spam_folder"] or "",
        "report_ham_folder": row["report_ham_folder"] or "",
        "report_blocklist": bool(row["report_blocklist"]),
    }

def get_all_account_dicts():
    """Return all enabled accounts as plain dicts with decrypted passwords."""
    from boxwatchr.database import get_enabled_accounts
    return [account_dict(row) for row in get_enabled_accounts()]

def _update_log_level():
    from boxwatchr.logger import DatabaseHandler
    for name in logging.Logger.manager.loggerDict:
        log = logging.getLogger(name)
        for handler in getattr(log, "handlers", []):
            if isinstance(handler, DatabaseHandler):
                handler.setLevel(LOG_LEVEL)
            elif isinstance(handler, logging.StreamHandler) and not isinstance(handler, logging.FileHandler):
                handler.setLevel(LOG_LEVEL)
