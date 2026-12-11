import hashlib
import random
import sqlite3
import os
import uuid
import time
import json
import threading
import collections
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from boxwatchr import config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.database")

DB_PATH = os.path.join(config.DATA_DIR, "boxwatchr.db")

CURRENT_VERSION = 12

# config key that remembers an account's detected spam folder for the presets.
ACCOUNT_SPAM_FOLDER_KEY = "spam_folder:%s"
# The same for the server's \\Trash folder, remembered by the watcher.
ACCOUNT_TRASH_FOLDER_KEY = "trash_folder:%s"

_log_queue = collections.deque()
_email_queue = collections.deque()
_email_update_queue = collections.deque()
_queue_lock = threading.Lock()
_flusher_lock = threading.Lock()
_flush_run_lock = threading.Lock()
_flusher_started = False
_FORCE_FLUSH_INTERVAL = 5.0
_last_prune_time = 0.0
_PRUNE_INTERVAL = 3600.0
# Rows per prune transaction, so writers from the watchers get the lock in between.
_PRUNE_BATCH = 500
_PRUNE_PAUSE = 0.1
_CACHE_KEEP_DAYS = 30
_LOCK_RETRIES = 5
_LOCK_RETRY_DELAY = (1.0, 2.0)
_processing_count = 0
_processing_lock = threading.Lock()
_flush_failures = 0
_MAX_FLUSH_FAILURES = 20

def set_processing(active):
    # Refcounted because multiple account watcher threads can be inside
    # process_email at the same time. A plain bool let one thread reset
    # the flag while another was still mid-process, which let the flusher
    # snapshot a half-built batch and trip a foreign-key error on the logs.
    global _processing_count
    with _processing_lock:
        if active:
            _processing_count += 1
        elif _processing_count > 0:
            _processing_count -= 1

def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def retry_locked(fn, *args, **kwargs):
    """Retry fn while a long write holds the database, so the IMAP connection stays up."""
    for attempt in range(_LOCK_RETRIES + 1):
        try:
            return fn(*args, **kwargs)
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or attempt == _LOCK_RETRIES:
                raise
            logger.warning(
                "Database is locked, retrying %s (%s/%s)",
                getattr(fn, "__name__", "query"), attempt + 1, _LOCK_RETRIES
            )
            time.sleep(random.uniform(*_LOCK_RETRY_DELAY))  # noqa: S311 - jitter, not crypto

@contextmanager
def _db():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()

db_connection = _db

def _get_version(conn):
    return conn.execute("PRAGMA user_version").fetchone()[0]

def _set_version(conn, version):
    conn.execute(f"PRAGMA user_version = {version}")

@contextmanager
def _transaction(conn):
    # IMMEDIATE takes the write lock up front, so the busy timeout applies.
    # A deferred BEGIN that reads first and writes later gets "database is
    # locked" at once when another connection is writing meanwhile.
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.rollback()
        raise
    conn.commit()

def _add_column(conn, table, column, declaration):
    # ALTER TABLE has no IF NOT EXISTS, so check first to keep migrations
    # safe to re-run after a partial failure.
    cols = {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table).fetchall()}
    if column not in cols:
        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, declaration))

def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

def compute_content_hash(sender, subject, date_received, recipients):
    parts = "|".join([
        (sender or "").lower(),
        subject or "",
        date_received or "",
        ",".join(sorted(r.lower() for r in (recipients or []))),
    ])
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()

def compute_dedup_hash(message_id, sender, subject, date_received, recipients):
    # Stored rows keep the hash they were written with.
    if message_id:
        return hashlib.sha256(message_id.encode("utf-8")).hexdigest()
    return compute_content_hash(sender, subject, date_received, recipients)

def _migrate_v1_to_v2(conn):
    logger.info("Migrating database schema from v1 to v2 (adding content_hash)")
    _add_column(conn, "emails", "content_hash", "TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_emails_content_hash ON emails (content_hash)")
    rows = conn.execute(
        "SELECT id, sender, subject, date_received, recipients FROM emails WHERE content_hash IS NULL"
    ).fetchall()
    for row in rows:
        recipient_list = [r for r in (row["recipients"] or "").split(",") if r]
        h = compute_content_hash(row["sender"], row["subject"], row["date_received"], recipient_list)
        conn.execute("UPDATE emails SET content_hash = ? WHERE id = ?", (h, row["id"]))
    logger.info("Migration v1 to v2 complete: backfilled content_hash for %s existing record(s)", len(rows))

def _migrate_v2_to_v3(conn):
    logger.info("Migrating database schema from v2 to v3 (multi-account + presets)")
    _add_column(conn, "accounts", "enabled", "INTEGER NOT NULL DEFAULT 1")
    _add_column(conn, "rules", "enabled", "INTEGER NOT NULL DEFAULT 1")
    _add_column(conn, "rules", "preset_id", "TEXT")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS presets (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            description  TEXT NOT NULL DEFAULT '',
            category     TEXT NOT NULL DEFAULT 'spam',
            patterns     TEXT NOT NULL DEFAULT '[]',
            default_actions TEXT NOT NULL DEFAULT '[]',
            built_in     INTEGER NOT NULL DEFAULT 0,
            version      INTEGER NOT NULL DEFAULT 1
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS account_presets (
            account_id   TEXT NOT NULL REFERENCES accounts(id),
            preset_id    TEXT NOT NULL REFERENCES presets(id),
            enabled      INTEGER NOT NULL DEFAULT 1,
            actions_override TEXT,
            PRIMARY KEY (account_id, preset_id)
        )
    """)
    # The built-in presets are written by presets.refresh_builtins at startup.
    logger.info("Migration v2 to v3 complete")

def _migrate_v3_to_v4(conn):
    logger.info("Migrating database schema from v3 to v4 (rspamd action and symbols, account lists)")
    _add_column(conn, "emails", "rspamd_action", "TEXT")
    _add_column(conn, "emails", "rspamd_symbols", "TEXT NOT NULL DEFAULT '[]'")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS account_lists (
            account_id TEXT NOT NULL REFERENCES accounts(id),
            kind       TEXT NOT NULL,
            value      TEXT NOT NULL,
            PRIMARY KEY (account_id, kind, value)
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_account_lists_kind ON account_lists (account_id, kind)")
    logger.info("Migration v3 to v4 complete")

_BLOCKLIST_SOURCES_SQL = """
    CREATE TABLE IF NOT EXISTS blocklist_sources (
        id              TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        url             TEXT NOT NULL,
        kind            TEXT NOT NULL CHECK(kind IN ('domain','sender','url_host')),
        format          TEXT NOT NULL DEFAULT 'plain',
        enabled         INTEGER NOT NULL DEFAULT 1,
        refresh_hours   INTEGER NOT NULL DEFAULT 24,
        last_fetched_at TEXT,
        last_status     TEXT,
        entry_count     INTEGER NOT NULL DEFAULT 0,
        built_in        INTEGER NOT NULL DEFAULT 0
    )
"""
_BLOCKLIST_ENTRIES_SQL = """
    CREATE TABLE IF NOT EXISTS blocklist_entries (
        source_id TEXT NOT NULL REFERENCES blocklist_sources(id) ON DELETE CASCADE,
        value     TEXT NOT NULL,
        PRIMARY KEY (source_id, value)
    )
"""
_BLOCKLIST_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_blocklist_entries_value ON blocklist_entries (value)"

# Shared by _create_schema and the v4 -> v5 migration so both end up with
# the same shape.
_V5_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS folder_state (
        account_id  TEXT NOT NULL REFERENCES accounts(id),
        folder      TEXT NOT NULL,
        uidvalidity INTEGER,
        PRIMARY KEY (account_id, folder)
    )
    """,
    _BLOCKLIST_SOURCES_SQL,
    _BLOCKLIST_ENTRIES_SQL,
    _BLOCKLIST_INDEX_SQL,
    "CREATE INDEX IF NOT EXISTS idx_emails_account_folder ON emails (account_id, folder)",
    "CREATE INDEX IF NOT EXISTS idx_emails_account_processed ON emails (account_id, processed)",
    "CREATE INDEX IF NOT EXISTS idx_logs_email_id ON logs (email_id)",
    "CREATE INDEX IF NOT EXISTS idx_logs_logged_at ON logs (logged_at)",
]

def _migrate_v4_to_v5(conn):
    logger.info("Migrating database schema from v4 to v5 (indexes, UIDVALIDITY, retry count, blocklists)")
    _add_column(conn, "emails", "uidvalidity", "INTEGER")
    _add_column(conn, "emails", "retry_count", "INTEGER NOT NULL DEFAULT 0")
    for statement in _V5_STATEMENTS:
        conn.execute(statement)
    logger.info("Migration v4 to v5 complete")

def _apply_v6(conn):
    # Conditional GET state and the last error per feed. The built-in feeds
    # are seeded by _apply_v8, once the table takes every kind.
    _add_column(conn, "blocklist_sources", "etag", "TEXT")
    _add_column(conn, "blocklist_sources", "last_modified", "TEXT")
    _add_column(conn, "blocklist_sources", "last_error", "TEXT")

def _migrate_v5_to_v6(conn):
    logger.info("Migrating database schema from v5 to v6 (blocklist feed state, built-in feeds)")
    _apply_v6(conn)
    logger.info("Migration v5 to v6 complete")

def _apply_v7(conn):
    # Set once the first scan of a folder is done, so the new-account
    # baseline never runs twice.
    _add_column(conn, "folder_state", "baseline_done", "INTEGER NOT NULL DEFAULT 0")

def _migrate_v6_to_v7(conn):
    logger.info("Migrating database schema from v6 to v7 (baseline flag per folder)")
    _apply_v7(conn)
    # Every folder already stored is past its first scan.
    conn.execute("UPDATE folder_state SET baseline_done = 1")
    conn.execute(
        "INSERT INTO folder_state (account_id, folder, baseline_done)"
        " SELECT DISTINCT account_id, folder, 1 FROM emails WHERE account_id IN (SELECT id FROM accounts)"
        " ON CONFLICT(account_id, folder) DO UPDATE SET baseline_done = 1"
    )
    logger.info("Migration v6 to v7 complete")

def _widen_blocklist_kinds(conn):
    # SQLite can't change a CHECK constraint, so a blocklist_sources table
    # that predates url_host is rebuilt to accept it. Renaming the parent
    # first points the old entries at the old table, so dropping both
    # never cascades into the new ones.
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'blocklist_sources'"
    ).fetchone()[0]
    if "url_host" in sql:
        return
    conn.execute("ALTER TABLE blocklist_entries RENAME TO blocklist_entries_old")
    conn.execute("ALTER TABLE blocklist_sources RENAME TO blocklist_sources_old")
    conn.execute(_BLOCKLIST_SOURCES_SQL)
    _apply_v6(conn)
    conn.execute(_BLOCKLIST_ENTRIES_SQL)
    columns = ", ".join(row[1] for row in conn.execute("PRAGMA table_info(blocklist_sources_old)"))
    conn.execute("INSERT INTO blocklist_sources (%s) SELECT %s FROM blocklist_sources_old"  # noqa: S608 - our own column names
                 % (columns, columns))
    conn.execute("INSERT INTO blocklist_entries (source_id, value) SELECT source_id, value FROM blocklist_entries_old")
    conn.execute("DROP TABLE blocklist_entries_old")
    conn.execute("DROP TABLE blocklist_sources_old")
    conn.execute(_BLOCKLIST_INDEX_SQL)

def _apply_v8(conn):
    _add_column(conn, "presets", "rules", "TEXT NOT NULL DEFAULT '[]'")
    _add_column(conn, "presets", "risk", "TEXT NOT NULL DEFAULT 'medium'")
    _add_column(conn, "presets", "notes", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "presets", "requires", "TEXT NOT NULL DEFAULT '[]'")
    _add_column(conn, "accounts", "report_spam_folder", "TEXT")
    _add_column(conn, "accounts", "report_ham_folder", "TEXT")
    _add_column(conn, "accounts", "report_blocklist", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "accounts", "api_token_hash", "TEXT")
    _add_column(conn, "accounts", "api_token_hint", "TEXT")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS report_state (
            account_id  TEXT NOT NULL REFERENCES accounts(id),
            folder      TEXT NOT NULL,
            uidvalidity INTEGER,
            last_uid    INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (account_id, folder)
        )
    """)
    _widen_blocklist_kinds(conn)
    from boxwatchr.blocklists import seed_builtin_sources
    seed_builtin_sources(conn)
    _convert_preset_overrides(conn)

def _convert_preset_overrides(conn):
    # Old overrides are action lists; turn them into {"destination", "mode"}.
    # One that neither moved nor flagged did nothing and is dropped.
    from boxwatchr.presets import override_json, parse_override
    rows = conn.execute(
        "SELECT ap.account_id, ap.preset_id, ap.actions_override, p.name FROM account_presets ap"
        " LEFT JOIN presets p ON p.id = ap.preset_id WHERE ap.actions_override IS NOT NULL"
    ).fetchall()
    for row in rows:
        try:
            if isinstance(json.loads(row["actions_override"]), dict):
                continue
        except ValueError:
            pass
        parsed = parse_override(row["actions_override"], "preset '%s' on account %s"
                                % (row["name"] or row["preset_id"], row["account_id"]))
        conn.execute(
            "UPDATE account_presets SET actions_override = ? WHERE account_id = ? AND preset_id = ?",
            (override_json(parsed["destination"], parsed["mode"]) if parsed else None,
             row["account_id"], row["preset_id"])
        )

def _migrate_v7_to_v8(conn):
    logger.info("Migrating database schema from v7 to v8 (preset rules, report folders, API tokens, link host feeds)")
    _apply_v8(conn)
    # Each preset's patterns and default actions become its one rule. The
    # old columns stay but are not read.
    from boxwatchr.presets import preset_rules
    rows = conn.execute("SELECT id, name, patterns, default_actions FROM presets WHERE rules = '[]'").fetchall()
    for row in rows:
        converted = preset_rules({k: row[k] for k in row.keys()})
        if converted:
            conn.execute("UPDATE presets SET rules = ? WHERE id = ?", (json.dumps(converted), row["id"]))
    logger.info("Migration v7 to v8 complete")

# Columns and tables of v9, shared by _create_schema and the v8 -> v9
# migration so both end up with the same shape.
_V9_COLUMNS = [
    ("emails", "reported_at", "TEXT"),
    ("emails", "released_at", "TEXT"),
    ("emails", "quarantined_at", "TEXT"),
    ("emails", "quarantine_folder", "TEXT"),
    ("emails", "origin_folder", "TEXT"),
    ("emails", "shadow", "INTEGER NOT NULL DEFAULT 0"),
    ("emails", "enrich", "TEXT"),
    ("emails", "url_hosts", "TEXT"),
    ("emails", "attachment_hashes", "TEXT"),
    ("emails", "list_id", "TEXT"),
    ("emails", "is_newsletter", "INTEGER NOT NULL DEFAULT 0"),
    ("emails", "is_spam", "INTEGER"),
    ("emails", "rescanned_at", "TEXT"),
    ("rules", "shadow", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "shadow", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "max_moves_per_run", "INTEGER NOT NULL DEFAULT 200"),
    ("accounts", "trash_first", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "auth_type", "TEXT NOT NULL DEFAULT 'password'"),
    ("accounts", "oauth_provider", "TEXT"),
    ("accounts", "oauth_tokens", "TEXT"),
    ("accounts", "sent_folder", "TEXT"),
    ("accounts", "trash_folder", "TEXT"),
    ("accounts", "keyword_reports", "INTEGER NOT NULL DEFAULT 1"),
    ("accounts", "own_domains", "TEXT"),
    ("accounts", "authserv_id", "TEXT"),
]

_V9_STATEMENTS = [
    "CREATE INDEX IF NOT EXISTS idx_emails_processed_at ON emails (processed_at)",
    "CREATE INDEX IF NOT EXISTS idx_emails_account_processed_at ON emails (account_id, processed_at)",
    "CREATE INDEX IF NOT EXISTS idx_emails_quarantined ON emails (account_id, quarantined_at)",
    "CREATE INDEX IF NOT EXISTS idx_emails_list_id ON emails (account_id, list_id)",
    """
    CREATE TABLE IF NOT EXISTS audit (
        id         INTEGER PRIMARY KEY,
        at         TEXT NOT NULL,
        account_id TEXT,
        email_id   TEXT,
        actor      TEXT NOT NULL,
        action     TEXT NOT NULL,
        reason     TEXT,
        details    TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_account_at ON audit (account_id, at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_email ON audit (email_id)",
    """
    CREATE TABLE IF NOT EXISTS senders (
        account_id    TEXT NOT NULL,
        address       TEXT NOT NULL,
        domain        TEXT,
        display_names TEXT NOT NULL DEFAULT '[]',
        first_seen    TEXT,
        last_seen     TEXT,
        count         INTEGER NOT NULL DEFAULT 0,
        spam_count    INTEGER NOT NULL DEFAULT 0,
        last_ip       TEXT,
        PRIMARY KEY (account_id, address)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_senders_domain ON senders (account_id, domain)",
    """
    CREATE TABLE IF NOT EXISTS trusted_senders (
        account_id   TEXT NOT NULL,
        address      TEXT NOT NULL,
        domain       TEXT,
        display_name TEXT,
        source       TEXT NOT NULL CHECK(source IN ('sent','carddav','manual')),
        added_at     TEXT,
        PRIMARY KEY (account_id, address)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sent_index (
        account_id TEXT NOT NULL,
        message_id TEXT NOT NULL,
        sent_at    TEXT,
        recipients TEXT,
        PRIMARY KEY (account_id, message_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS domain_age (
        domain        TEXT PRIMARY KEY,
        registered_at TEXT,
        checked_at    TEXT,
        source        TEXT,
        error         TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS hash_lookups (
        sha256     TEXT PRIMARY KEY,
        verdict    TEXT,
        source     TEXT,
        detail     TEXT,
        checked_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS jobs (
        id          TEXT PRIMARY KEY,
        kind        TEXT NOT NULL,
        account_id  TEXT,
        params      TEXT NOT NULL DEFAULT '{}',
        status      TEXT NOT NULL DEFAULT 'queued',
        progress    INTEGER NOT NULL DEFAULT 0,
        total       INTEGER NOT NULL DEFAULT 0,
        result      TEXT,
        error       TEXT,
        created_at  TEXT NOT NULL,
        started_at  TEXT,
        finished_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status, created_at)",
    """
    CREATE TABLE IF NOT EXISTS notifications (
        id           TEXT PRIMARY KEY,
        kind         TEXT NOT NULL CHECK(kind IN ('webhook','ntfy','telegram','matrix','email')),
        name         TEXT NOT NULL DEFAULT '',
        config       TEXT NOT NULL DEFAULT '{}',
        events       TEXT NOT NULL DEFAULT '[]',
        enabled      INTEGER NOT NULL DEFAULT 1,
        last_sent_at TEXT,
        last_error   TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        id           TEXT PRIMARY KEY,
        created_at   TEXT NOT NULL,
        last_seen_at TEXT,
        ip           TEXT,
        user_agent   TEXT,
        revoked      INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_tokens (
        id           TEXT PRIMARY KEY,
        account_id   TEXT,
        name         TEXT NOT NULL DEFAULT '',
        scope        TEXT NOT NULL CHECK(scope IN ('report','read','admin')),
        token_hash   TEXT NOT NULL,
        hint         TEXT,
        created_at   TEXT NOT NULL,
        last_used_at TEXT,
        revoked      INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_api_tokens_account ON api_tokens (account_id)",
    """
    CREATE TABLE IF NOT EXISTS newsletter_senders (
        account_id         TEXT NOT NULL,
        list_id            TEXT NOT NULL DEFAULT '',
        sender             TEXT NOT NULL,
        name               TEXT,
        count              INTEGER NOT NULL DEFAULT 0,
        unread             INTEGER NOT NULL DEFAULT 0,
        last_seen          TEXT,
        unsubscribe_http   TEXT,
        unsubscribe_mailto TEXT,
        one_click          INTEGER NOT NULL DEFAULT 0,
        status             TEXT,
        PRIMARY KEY (account_id, list_id, sender)
    )
    """,
    # uid 0 holds "<uidvalidity> <highest uid>" of the last full check.
    """
    CREATE TABLE IF NOT EXISTS keyword_state (
        account_id TEXT NOT NULL,
        folder     TEXT NOT NULL,
        uid        INTEGER NOT NULL,
        keywords   TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (account_id, folder, uid)
    )
    """,
]

# Tables that hold one account's data; delete_account clears them.
_V9_ACCOUNT_TABLES = ("keyword_state", "senders", "trusted_senders", "sent_index", "newsletter_senders",
                      "api_tokens", "jobs")

def _apply_v9(conn):
    for table, column, declaration in _V9_COLUMNS:
        _add_column(conn, table, column, declaration)
    for statement in _V9_STATEMENTS:
        conn.execute(statement)
    _migrate_api_tokens(conn)

def _migrate_api_tokens(conn):
    # The one token per account of v8 becomes a report token. The account
    # columns stay and keep the hint for the account page.
    rows = conn.execute(
        "SELECT id, api_token_hash, api_token_hint FROM accounts WHERE api_token_hash IS NOT NULL"
        " AND api_token_hash NOT IN (SELECT token_hash FROM api_tokens)"
    ).fetchall()
    for row in rows:
        conn.execute(
            "INSERT INTO api_tokens (id, account_id, name, scope, token_hash, hint, created_at)"
            " VALUES (?, ?, 'Report token', 'report', ?, ?, ?)",
            (uuid.uuid4().hex, row[0], row[1], row[2], _now())
        )
    return len(rows)

def _migrate_v8_to_v9(conn):
    logger.info("Migrating database schema from v8 to v9 (quarantine, shadow mode, audit, jobs, sender history,"
                " notifications, sessions, scoped API tokens)")
    _apply_v9(conn)
    # New accounts learn from the junk keywords; upgraded ones opt in on the account page.
    conn.execute("UPDATE accounts SET keyword_reports = 0")
    logger.info("Migration v8 to v9 complete")

def _apply_v10(conn):
    # auth_key is stored encrypted; NULL or empty means no key.
    _add_column(conn, "blocklist_sources", "auth_header", "TEXT NOT NULL DEFAULT 'Auth-Key'")
    _add_column(conn, "blocklist_sources", "auth_key", "TEXT")

def _migrate_v9_to_v10(conn):
    logger.info("Migrating database schema from v9 to v10 (blocklist feed auth keys)")
    _apply_v10(conn)
    logger.info("Migration v9 to v10 complete")

# abuse.ch retired the keyless downloads (HTTP 410); the exports take the key in the path.
_V11_URLS = (
    ("builtin-urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/",
     "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt"),
    ("builtin-threatfox", "https://threatfox.abuse.ch/downloads/hostfile/",
     "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt"),
)

def _apply_v11(conn):
    for source_id, old, new in _V11_URLS:
        conn.execute(
            "UPDATE blocklist_sources SET url = ?, etag = NULL, last_modified = NULL, last_error = NULL"
            " WHERE id = ? AND url = ?",
            (new, source_id, old)
        )

def _migrate_v10_to_v11(conn):
    logger.info("Migrating database schema from v10 to v11 (new abuse.ch feed URLs)")
    _apply_v11(conn)
    logger.info("Migration v10 to v11 complete")

def _migrate_v11_to_v12(conn):
    # Older jobs did not record whether the operator or a feed update started the scan.
    cancelled = conn.execute(
        "UPDATE jobs SET status = 'cancelled', finished_at = ?, error = ?"
        " WHERE kind = 'retro_scan' AND status IN ('queued', 'running', 'cancelling')",
        (_now(), "Pending retro-scan cancelled during upgrade. Start a new retro-scan to recheck past mail.")
    ).rowcount
    logger.info("Migration v11 to v12 complete (%s pending retro scans cancelled)", cancelled)

_MIGRATIONS = [
    (2, _migrate_v1_to_v2),
    (3, _migrate_v2_to_v3),
    (4, _migrate_v3_to_v4),
    (5, _migrate_v4_to_v5),
    (6, _migrate_v5_to_v6),
    (7, _migrate_v6_to_v7),
    (8, _migrate_v7_to_v8),
    (9, _migrate_v8_to_v9),
    (10, _migrate_v9_to_v10),
    (11, _migrate_v10_to_v11),
    (12, _migrate_v11_to_v12),
]

def _create_schema(conn):
    logger.info("Creating database schema (v%s)", CURRENT_VERSION)

    conn.execute("""
        CREATE TABLE accounts (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            host         TEXT NOT NULL,
            port         INTEGER NOT NULL DEFAULT 993,
            username     TEXT NOT NULL,
            password     TEXT NOT NULL DEFAULT '',
            folder       TEXT NOT NULL DEFAULT 'INBOX',
            poll_interval INTEGER NOT NULL DEFAULT 60,
            tls_mode     TEXT NOT NULL DEFAULT 'ssl',
            created_at   TEXT NOT NULL,
            enabled      INTEGER NOT NULL DEFAULT 1
        )
    """)
    logger.debug("Accounts table created")

    conn.execute("""
        CREATE TABLE rules (
            id                  TEXT PRIMARY KEY,
            account_id          TEXT NOT NULL REFERENCES accounts(id),
            position            INTEGER NOT NULL,
            name                TEXT NOT NULL,
            match               TEXT NOT NULL DEFAULT 'all',
            conditions          TEXT NOT NULL DEFAULT '[]',
            actions             TEXT NOT NULL DEFAULT '[]',
            continue_processing INTEGER NOT NULL DEFAULT 0,
            enabled             INTEGER NOT NULL DEFAULT 1,
            preset_id           TEXT
        )
    """)
    conn.execute("CREATE INDEX idx_rules_account_position ON rules (account_id, position)")
    logger.debug("Rules table created")

    conn.execute("""
        CREATE TABLE emails (
            id TEXT PRIMARY KEY,
            account_id TEXT REFERENCES accounts(id),
            uid TEXT NOT NULL,
            folder TEXT NOT NULL DEFAULT '',
            sender TEXT,
            recipients TEXT,
            subject TEXT,
            date_received TEXT,
            message_size INTEGER,
            spam_score REAL,
            rspamd_action TEXT,
            rspamd_symbols TEXT NOT NULL DEFAULT '[]',
            rule_matched TEXT,
            actions TEXT NOT NULL DEFAULT '[]',
            history TEXT NOT NULL DEFAULT '[]',
            raw_headers TEXT,
            attachments TEXT,
            processed INTEGER NOT NULL DEFAULT 0,
            processed_at TEXT NOT NULL,
            processed_notes TEXT,
            message_id TEXT,
            rspamd_learned TEXT,
            content_hash TEXT,
            uidvalidity INTEGER,
            retry_count INTEGER NOT NULL DEFAULT 0,
            UNIQUE(uid, folder, account_id)
        )
    """)
    conn.execute("CREATE INDEX idx_emails_message_id ON emails (message_id)")
    conn.execute("CREATE INDEX idx_emails_content_hash ON emails (content_hash)")
    logger.debug("Emails table created")

    conn.execute("""
        CREATE TABLE logs (
            id TEXT PRIMARY KEY,
            level TEXT NOT NULL,
            logger_name TEXT NOT NULL,
            message TEXT NOT NULL,
            logged_at TEXT NOT NULL,
            email_id TEXT DEFAULT NULL,
            FOREIGN KEY (email_id) REFERENCES emails (id)
        )
    """)
    logger.debug("Logs table created")

    conn.execute("""
        CREATE TABLE config (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    logger.debug("Config table created")

    conn.execute("""
        CREATE TABLE presets (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            description  TEXT NOT NULL DEFAULT '',
            category     TEXT NOT NULL DEFAULT 'spam',
            patterns     TEXT NOT NULL DEFAULT '[]',
            default_actions TEXT NOT NULL DEFAULT '[]',
            built_in     INTEGER NOT NULL DEFAULT 0,
            version      INTEGER NOT NULL DEFAULT 1
        )
    """)
    logger.debug("Presets table created")

    conn.execute("""
        CREATE TABLE account_presets (
            account_id   TEXT NOT NULL REFERENCES accounts(id),
            preset_id    TEXT NOT NULL REFERENCES presets(id),
            enabled      INTEGER NOT NULL DEFAULT 1,
            actions_override TEXT,
            PRIMARY KEY (account_id, preset_id)
        )
    """)
    logger.debug("Account presets table created")

    conn.execute("""
        CREATE TABLE account_lists (
            account_id TEXT NOT NULL REFERENCES accounts(id),
            kind       TEXT NOT NULL,
            value      TEXT NOT NULL,
            PRIMARY KEY (account_id, kind, value)
        )
    """)
    conn.execute("CREATE INDEX idx_account_lists_kind ON account_lists (account_id, kind)")
    logger.debug("Account lists table created")

    for statement in _V5_STATEMENTS:
        conn.execute(statement)
    _apply_v6(conn)
    _apply_v7(conn)
    _apply_v8(conn)
    _apply_v9(conn)
    _apply_v10(conn)
    _apply_v11(conn)
    logger.debug("Folder state, blocklist, report, audit and job tables created")

    from boxwatchr.presets import seed_presets
    seed_presets(conn)

    logger.info("Database schema v%s created", CURRENT_VERSION)

def initialize():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    try:
        with _db() as conn:
            current_version = _get_version(conn)

            if current_version == CURRENT_VERSION:
                return

            if current_version > CURRENT_VERSION:
                logger.error(
                    "Database version %s is newer than the application expects (%s). "
                    "Please update boxwatchr.",
                    current_version, CURRENT_VERSION
                )
                raise RuntimeError("Database version is newer than the application supports")

            if current_version == 0:
                with _transaction(conn):
                    _create_schema(conn)
                    _set_version(conn, CURRENT_VERSION)
                logger.info("Database initialized at version %s", CURRENT_VERSION)
                return

            # One transaction per step, so a failed step rolls back cleanly
            # and the earlier steps stay applied.
            for version, migrate in _MIGRATIONS:
                if current_version < version:
                    with _transaction(conn):
                        migrate(conn)
                        _set_version(conn, version)

            logger.info("Database migrated to version %s", CURRENT_VERSION)

    except sqlite3.Error as e:
        logger.error("Failed to initialize database: %s", e)
        raise

def get_config(key, default=None):
    try:
        with _db() as conn:
            row = conn.execute("SELECT value FROM config WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default
    except sqlite3.Error as e:
        logger.error("Failed to read config key %r: %s", key, e)
        raise

def set_config(key, value):
    try:
        with _db() as conn:
            conn.execute(
                "INSERT INTO config (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value))
            )
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to write config key %r: %s", key, e)
        raise

def bulk_set_config(items_dict, *, conn=None):
    try:
        if conn is None:
            with _db() as connection, _transaction(connection):
                bulk_set_config(items_dict, conn=connection)
            return
        conn.executemany(
            "INSERT INTO config (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ((key, str(value)) for key, value in items_dict.items()),
        )
    except sqlite3.Error as e:
        logger.error("Failed to bulk-write config: %s", e)
        raise

def get_first_account():
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM accounts ORDER BY created_at, rowid LIMIT 1").fetchone()
    except sqlite3.Error as e:
        logger.error("Failed to fetch account: %s", e)
        return None

def upsert_account(account_id, name, host, port, username, password, folder, poll_interval, tls_mode):
    try:
        with _db() as conn:
            write_account(conn, account_id, name, host, port, username, password, folder, poll_interval, tls_mode)
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to upsert account: %s", e)
        raise


def write_account(conn, account_id, name, host, port, username, password, folder, poll_interval, tls_mode):
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""
        INSERT INTO accounts (id, name, host, port, username, password, folder, poll_interval, tls_mode, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            host = excluded.host,
            port = excluded.port,
            username = excluded.username,
            password = excluded.password,
            folder = excluded.folder,
            poll_interval = excluded.poll_interval,
            tls_mode = excluded.tls_mode
    """, (account_id, name, host, port, username, password, folder, poll_interval, tls_mode, created_at))

def get_rules(account_id):
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT * FROM rules WHERE account_id = ? ORDER BY position ASC",
                (account_id,)
            ).fetchall()
            return rows
    except sqlite3.Error as e:
        logger.error("Failed to fetch rules for account %s: %s", account_id, e)
        raise

def get_rule(rule_id):
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
    except sqlite3.Error as e:
        logger.error("Failed to fetch rule %s: %s", rule_id, e)
        return None

def insert_rule(account_id, name, match, conditions_json, actions_json, continue_processing=0, enabled=1, preset_id=None,
                shadow=0):
    rule_id = str(uuid.uuid4())
    try:
        with _db() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(position), 0) + 1 AS next_pos FROM rules WHERE account_id = ?",
                (account_id,)
            ).fetchone()
            position = row["next_pos"]
            conn.execute("""
                INSERT INTO rules (id, account_id, position, name, match, conditions, actions, continue_processing, enabled, preset_id,
                                   shadow)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (rule_id, account_id, position, name, match, conditions_json, actions_json, int(continue_processing), int(enabled), preset_id,
                  int(bool(shadow))))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to insert rule: %s", e)
        raise
    return rule_id

def update_rule(rule_id, name, match, conditions_json, actions_json, continue_processing=0, enabled=1, shadow=None):
    # shadow=None keeps the rule's shadow setting.
    try:
        with _db() as conn:
            conn.execute("""
                UPDATE rules SET name = ?, match = ?, conditions = ?, actions = ?, continue_processing = ?, enabled = ?,
                    shadow = COALESCE(?, shadow)
                WHERE id = ?
            """, (name, match, conditions_json, actions_json, int(continue_processing), int(enabled),
                  None if shadow is None else int(bool(shadow)), rule_id))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to update rule %s: %s", rule_id, e)
        raise

def delete_rule(rule_id, account_id):
    try:
        with _db() as conn:
            with _transaction(conn):
                row = conn.execute("SELECT preset_id FROM rules WHERE id = ? AND account_id = ?",
                                   (rule_id, account_id)).fetchone()
                if row and row["preset_id"]:
                    args = (account_id, row["preset_id"])
                    if conn.execute("SELECT 1 FROM rules WHERE account_id = ? AND preset_id = ? AND id != ?",
                                    (*args, rule_id)).fetchone():
                        raise ValueError("Disable this rule individually or disable its whole preset.")
                    conn.execute("UPDATE account_presets SET enabled = 0 WHERE account_id = ? AND preset_id = ?", args)
                conn.execute("DELETE FROM rules WHERE id = ? AND account_id = ?", (rule_id, account_id))
                _renumber_rule_positions(conn, account_id)
    except sqlite3.Error as e:
        logger.error("Failed to delete rule %s: %s", rule_id, e)
        raise

def move_rule_up(rule_id, account_id):
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT id, position FROM rules WHERE account_id = ? ORDER BY position ASC",
                (account_id,)
            ).fetchall()
            ids = [r["id"] for r in rows]
            if rule_id not in ids:
                return
            idx = ids.index(rule_id)
            if idx == 0:
                return
            id_above = ids[idx - 1]
            pos_current = rows[idx]["position"]
            pos_above = rows[idx - 1]["position"]
            conn.execute("UPDATE rules SET position = ? WHERE id = ?", (pos_above, rule_id))
            conn.execute("UPDATE rules SET position = ? WHERE id = ?", (pos_current, id_above))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to move rule %s up: %s", rule_id, e)
        raise

def move_rule_down(rule_id, account_id):
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT id, position FROM rules WHERE account_id = ? ORDER BY position ASC",
                (account_id,)
            ).fetchall()
            ids = [r["id"] for r in rows]
            if rule_id not in ids:
                return
            idx = ids.index(rule_id)
            if idx == len(ids) - 1:
                return
            id_below = ids[idx + 1]
            pos_current = rows[idx]["position"]
            pos_below = rows[idx + 1]["position"]
            conn.execute("UPDATE rules SET position = ? WHERE id = ?", (pos_below, rule_id))
            conn.execute("UPDATE rules SET position = ? WHERE id = ?", (pos_current, id_below))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to move rule %s down: %s", rule_id, e)
        raise

def _renumber_rule_positions(conn, account_id):
    rows = conn.execute(
        "SELECT id FROM rules WHERE account_id = ? ORDER BY position ASC",
        (account_id,)
    ).fetchall()
    for i, row in enumerate(rows, start=1):
        conn.execute("UPDATE rules SET position = ? WHERE id = ?", (i, row["id"]))

def start_flusher():
    global _flusher_started
    with _flusher_lock:
        if _flusher_started:
            return
        _flusher_started = True
    t = threading.Thread(target=_flush_loop, daemon=True, name="db-flusher")
    t.start()
    logger.debug("Database flusher thread started (interval=0.25s)")

def _flush_loop():
    last_flush = time.monotonic()
    while True:
        time.sleep(0.25)
        # Busy multi-account setups can keep the processing gate closed
        # for a long time, so force a flush every few seconds anyway.
        force = time.monotonic() - last_flush >= _FORCE_FLUSH_INTERVAL
        if _flush(force=force):
            last_flush = time.monotonic()
        _maybe_prune()
        if _flush_failures >= _MAX_FLUSH_FAILURES:
            logger.error(
                "Database flush has failed %s times in a row. Shutting down.",
                _flush_failures
            )
            from boxwatchr import health
            health.fatal_shutdown(1)
            return

def _cutoff(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")

def _delete_in_batches(conn, statements, params):
    """One transaction per batch. The last statement's rowcount ends it."""
    total = 0
    while True:
        with _transaction(conn):
            for sql in statements:
                deleted = conn.execute(sql, params + (_PRUNE_BATCH,)).rowcount
        total += deleted
        if deleted < _PRUNE_BATCH:
            return total
        time.sleep(_PRUNE_PAUSE)

def _maybe_prune():
    # Short transactions, so a delete does not time out the watchers' writes.
    global _last_prune_time
    log_days, email_days = config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS
    now = time.time()
    if now - _last_prune_time < _PRUNE_INTERVAL:
        return
    with _processing_lock:
        if _processing_count > 0:
            return
    _last_prune_time = now
    pruned = []
    try:
        with _db() as conn:
            if log_days > 0:
                count = _delete_in_batches(conn, [
                    "DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE logged_at < ? LIMIT ?)",
                ], (_cutoff(log_days),))
                if count:
                    pruned.append("%s log entries older than %s days" % (count, log_days))
                count = _delete_in_batches(conn, [
                    "DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE at < ? LIMIT ?)",
                ], (_cutoff(log_days),))
                if count:
                    pruned.append("%s audit entries older than %s days" % (count, log_days))
            if email_days > 0:
                # Same rowid-ordered selection in both statements, so the logs
                # of exactly the emails about to be deleted go first.
                count = _delete_in_batches(conn, [
                    "DELETE FROM logs WHERE email_id IN"
                    " (SELECT id FROM emails WHERE processed_at < ? ORDER BY rowid LIMIT ?)",
                    "DELETE FROM emails WHERE id IN"
                    " (SELECT id FROM emails WHERE processed_at < ? ORDER BY rowid LIMIT ?)",
                ], (_cutoff(email_days),))
                if count:
                    pruned.append("%s email record(s) older than %s days" % (count, email_days))
            # Lookup caches expire on read after at most 30 days; drop what is past that.
            for table, sql in (
                ("domain_age", "DELETE FROM domain_age WHERE rowid IN"
                               " (SELECT rowid FROM domain_age WHERE checked_at < ? LIMIT ?)"),
                ("hash_lookups", "DELETE FROM hash_lookups WHERE rowid IN"
                                 " (SELECT rowid FROM hash_lookups WHERE checked_at < ? LIMIT ?)"),
            ):
                count = _delete_in_batches(conn, [sql], (_cutoff(_CACHE_KEEP_DAYS),))
                if count:
                    pruned.append("%s %s row(s) older than %s days" % (count, table, _CACHE_KEEP_DAYS))
    except sqlite3.Error as e:
        logger.error("Failed to prune old records: %s", e)
    if pruned:
        logger.info("Pruned %s", " and ".join(pruned))

_INSERT_EMAIL_SQL = """
    INSERT INTO emails (
        id, account_id, uid, folder, sender, recipients, subject, date_received, message_size,
        spam_score, rspamd_action, rspamd_symbols, rule_matched, actions, history, raw_headers, attachments,
        processed, processed_at, processed_notes, message_id, rspamd_learned, content_hash,
        uidvalidity, retry_count, shadow, enrich, url_hosts, attachment_hashes, list_id, is_newsletter,
        quarantined_at, quarantine_folder, origin_folder, is_spam
    ) VALUES (
        :id, :account_id, :uid, :folder, :sender, :recipients, :subject, :date_received, :message_size,
        :spam_score, :rspamd_action, :rspamd_symbols, :rule_matched, :actions, :history, :raw_headers, :attachments,
        :processed, :processed_at, :processed_notes, :message_id, :rspamd_learned, :content_hash,
        :uidvalidity, :retry_count, :shadow, :enrich, :url_hosts, :attachment_hashes, :list_id, :is_newsletter,
        :quarantined_at, :quarantine_folder, :origin_folder, :is_spam
    )
    ON CONFLICT(uid, folder, account_id) DO UPDATE SET
        sender = excluded.sender,
        recipients = excluded.recipients,
        subject = excluded.subject,
        date_received = excluded.date_received,
        message_size = excluded.message_size,
        spam_score = excluded.spam_score,
        rspamd_action = excluded.rspamd_action,
        rspamd_symbols = excluded.rspamd_symbols,
        rule_matched = excluded.rule_matched,
        actions = excluded.actions,
        history = excluded.history,
        raw_headers = excluded.raw_headers,
        attachments = excluded.attachments,
        processed = excluded.processed,
        processed_at = excluded.processed_at,
        processed_notes = excluded.processed_notes,
        message_id = excluded.message_id,
        rspamd_learned = excluded.rspamd_learned,
        content_hash = excluded.content_hash,
        uidvalidity = excluded.uidvalidity,
        retry_count = excluded.retry_count,
        shadow = excluded.shadow,
        enrich = excluded.enrich,
        url_hosts = excluded.url_hosts,
        attachment_hashes = excluded.attachment_hashes,
        list_id = excluded.list_id,
        is_newsletter = excluded.is_newsletter,
        quarantined_at = excluded.quarantined_at,
        quarantine_folder = excluded.quarantine_folder,
        origin_folder = excluded.origin_folder,
        is_spam = excluded.is_spam
"""

# history and the rspamd / retry fields are optional: COALESCE keeps the
# stored value when the queued one is None.
_UPDATE_EMAIL_SQL = """
    UPDATE emails SET
        rule_matched = :rule_matched,
        actions = :actions,
        processed = :processed,
        processed_at = :processed_at,
        processed_notes = :processed_notes,
        history = COALESCE(:history, history),
        rspamd_learned = COALESCE(:rspamd_learned, rspamd_learned),
        spam_score = COALESCE(:spam_score, spam_score),
        rspamd_action = COALESCE(:rspamd_action, rspamd_action),
        rspamd_symbols = COALESCE(:rspamd_symbols, rspamd_symbols),
        retry_count = COALESCE(:retry_count, retry_count),
        shadow = COALESCE(:shadow, shadow),
        enrich = COALESCE(:enrich, enrich),
        url_hosts = COALESCE(:url_hosts, url_hosts),
        attachment_hashes = COALESCE(:attachment_hashes, attachment_hashes),
        list_id = COALESCE(:list_id, list_id),
        is_newsletter = COALESCE(:is_newsletter, is_newsletter),
        quarantined_at = COALESCE(:quarantined_at, quarantined_at),
        quarantine_folder = COALESCE(:quarantine_folder, quarantine_folder),
        origin_folder = COALESCE(:origin_folder, origin_folder),
        is_spam = COALESCE(:is_spam, is_spam),
        rescanned_at = COALESCE(:rescanned_at, rescanned_at)
    WHERE id = :id
"""

def _requeue(emails_batch, logs_batch, updates_batch):
    with _queue_lock:
        for item in reversed(emails_batch):
            _email_queue.appendleft(item)
        for item in reversed(logs_batch):
            _log_queue.appendleft(item)
        for item in reversed(updates_batch):
            _email_update_queue.appendleft(item)

def _flush(force=False):
    """Write the queued rows. Returns False when skipped because an email
    is being processed and force is not set."""
    global _flush_failures
    with _flush_run_lock:
        # Take the snapshot while holding the processing lock, so a thread
        # that starts processing right after the check can't get logs for
        # an email row it hasn't queued yet into this batch.
        with _processing_lock:
            busy = _processing_count > 0
            if busy and not force:
                return False
            with _queue_lock:
                if not _log_queue and not _email_queue and not _email_update_queue:
                    return True
                emails_batch = list(_email_queue)
                logs_batch = list(_log_queue)
                updates_batch = list(_email_update_queue)
                _email_queue.clear()
                _log_queue.clear()
                _email_update_queue.clear()

        if emails_batch or updates_batch:
            logger.debug(
                "Flushing DB queues: %s email(s), %s update(s), %s log(s)",
                len(emails_batch), len(updates_batch), len(logs_batch)
            )

        try:
            conn = get_connection()
        except sqlite3.Error as e:
            _flush_failures += 1
            logger.error(
                "Failed to open database connection for flush: %s (%s/%s consecutive failures)",
                e, _flush_failures, _MAX_FLUSH_FAILURES
            )
            _requeue(emails_batch, logs_batch, updates_batch)
            return True

        skipped_emails = 0
        skipped_updates = 0
        detached_logs = 0
        deferred_logs = []

        try:
            # One transaction, so a later failure rolls back the whole batch.
            conn.execute("BEGIN IMMEDIATE")
            for item in emails_batch:
                try:
                    conn.execute("SAVEPOINT email_row")
                    conn.execute(_INSERT_EMAIL_SQL, item)
                    conn.execute("RELEASE email_row")
                except sqlite3.IntegrityError as ie:
                    conn.execute("ROLLBACK TO email_row")
                    conn.execute("RELEASE email_row")
                    skipped_emails += 1
                    logger.warning(
                        "Dropped queued email (id=%s, account_id=%s): %s",
                        item.get("id"), item.get("account_id"), ie
                    )

            for item in updates_batch:
                params = dict(item)
                if item["history"] is not None:
                    params["history"] = json.dumps(item["history"])
                try:
                    conn.execute("SAVEPOINT update_row")
                    conn.execute(_UPDATE_EMAIL_SQL, params)
                    conn.execute("RELEASE update_row")
                except sqlite3.IntegrityError as ie:
                    conn.execute("ROLLBACK TO update_row")
                    conn.execute("RELEASE update_row")
                    skipped_updates += 1
                    logger.warning("Dropped queued email update (id=%s): %s", item.get("id"), ie)

            for item in logs_batch:
                # During a forced flush another thread may still be building
                # the email row these logs belong to. Hold them back for the
                # next flush instead of detaching them.
                if busy and item["email_id"] is not None and conn.execute(
                    "SELECT 1 FROM emails WHERE id = ?", (item["email_id"],)
                ).fetchone() is None:
                    deferred_logs.append(item)
                    continue
                try:
                    conn.execute("SAVEPOINT log_row")
                    conn.execute(
                        "INSERT INTO logs (id, level, logger_name, message, logged_at, email_id)"
                        " VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            item["id"], item["level"], item["logger_name"],
                            item["message"], item["logged_at"], item["email_id"]
                        )
                    )
                    conn.execute("RELEASE log_row")
                except sqlite3.IntegrityError:
                    # Log refers to an email_id that never made it to the DB
                    # (e.g. dedup skip, or processing aborted before the email
                    # row was queued). Keep the log message, drop the FK.
                    conn.execute("ROLLBACK TO log_row")
                    conn.execute("RELEASE log_row")
                    try:
                        conn.execute(
                            "INSERT INTO logs (id, level, logger_name, message, logged_at, email_id)"
                            " VALUES (?, ?, ?, ?, ?, NULL)",
                            (
                                item["id"], item["level"], item["logger_name"],
                                item["message"], item["logged_at"]
                            )
                        )
                        detached_logs += 1
                    except sqlite3.Error as e:
                        logger.error("Failed to insert log without email_id: %s", e)

            conn.commit()

        except sqlite3.Error as e:
            _flush_failures += 1
            logger.error(
                "Failed to flush queued items to database: %s (%s/%s consecutive failures)",
                e, _flush_failures, _MAX_FLUSH_FAILURES
            )
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            _requeue(emails_batch, logs_batch, updates_batch)

        else:
            _flush_failures = 0
            if deferred_logs:
                _requeue([], deferred_logs, [])
            if skipped_emails or skipped_updates or detached_logs:
                logger.warning(
                    "Flush had integrity issues: %s email(s) dropped, %s update(s) dropped, %s log(s) detached",
                    skipped_emails, skipped_updates, detached_logs
                )
            if emails_batch or updates_batch:
                logger.debug(
                    "Flush complete: wrote %s email(s), %s update(s), %s log(s)",
                    len(emails_batch) - skipped_emails,
                    len(updates_batch) - skipped_updates,
                    len(logs_batch) - len(deferred_logs)
                )

        finally:
            conn.close()

    return True

def flush():
    _flush(force=True)

def enqueue_log(level, logger_name, message, logged_at, email_id=None):
    with _queue_lock:
        _log_queue.append({
            "id": str(uuid.uuid4()),
            "level": level,
            "logger_name": logger_name,
            "message": message,
            "logged_at": logged_at,
            "email_id": email_id,
        })

def clear_email_id_from_logs(email_id):
    with _queue_lock:
        for entry in _log_queue:
            if entry.get("email_id") == email_id:
                entry["email_id"] = None

def get_email_by_content_hash(content_hash, account_id=None):
    # Dedup is per-account: the same message arriving on two accounts
    # (shared IMAP host, mailing list, alias forwarding) should produce
    # one record per account, not get collapsed into one.
    if not content_hash:
        return None
    try:
        with _db() as conn:
            if account_id:
                return conn.execute(
                    "SELECT * FROM emails WHERE content_hash = ? AND account_id = ?",
                    (content_hash, account_id)
                ).fetchone()
            return conn.execute(
                "SELECT * FROM emails WHERE content_hash = ?",
                (content_hash,)
            ).fetchone()
    except sqlite3.Error as e:
        logger.error("Failed to query email by content_hash: %s", e)
        return None

def get_email_by_uid(account_id, folder, uid):
    with _db() as conn:
        return conn.execute(
            "SELECT * FROM emails WHERE account_id IS ? AND folder = ? AND uid = ?",
            (account_id, folder, str(uid))
        ).fetchone()

def get_emails_by_message_id(message_id, account_id=None):
    if not message_id:
        return []
    try:
        with _db() as conn:
            if account_id:
                return conn.execute(
                    "SELECT * FROM emails WHERE message_id = ? AND account_id = ? ORDER BY rowid",
                    (message_id, account_id)
                ).fetchall()
            return conn.execute(
                "SELECT * FROM emails WHERE message_id = ? ORDER BY rowid",
                (message_id,)
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to query email by message_id: %s", e)
        return []

def update_email_uid(email_id, uid, account_id=None, folder=None, uidvalidity=None):
    # folder, uidvalidity and the account filter only apply when given.
    account_id = account_id or None
    try:
        with _db() as conn:
            conn.execute(
                "UPDATE emails SET uid = ?, folder = COALESCE(?, folder), uidvalidity = COALESCE(?, uidvalidity)"
                " WHERE id = ? AND (? IS NULL OR account_id = ?)",
                (uid, folder, uidvalidity, email_id, account_id, account_id)
            )
            conn.commit()
            logger.debug("Updated UID to %s for email %s", uid, email_id)
    except sqlite3.Error as e:
        logger.error("Failed to update UID for email %s: %s", email_id, e)
        raise

def _json_or_none(value):
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value)

def enqueue_email(uid, folder, sender, recipients, subject, date_received, message_size,
                  spam_score, rule_matched, actions, raw_headers, attachments, processed,
                  processed_at, processed_notes, email_id=None, history=None,
                  message_id=None, rspamd_learned=None, account_id=None, content_hash=None,
                  rspamd_action=None, rspamd_symbols=None, uidvalidity=None, retry_count=0,
                  shadow=0, enrich=None, url_hosts=None, attachment_hashes=None, list_id=None, is_newsletter=0,
                  quarantined_at=None, quarantine_folder=None, origin_folder=None, is_spam=None):
    with _queue_lock:
        _email_queue.append({
            "id": email_id,
            "account_id": account_id,
            "uid": uid,
            "folder": folder,
            "sender": sender.lower() if sender else "",
            "recipients": recipients.lower() if recipients else "",
            "subject": subject,
            "date_received": date_received,
            "message_size": message_size,
            "spam_score": spam_score,
            "rspamd_action": rspamd_action,
            "rspamd_symbols": json.dumps(rspamd_symbols) if rspamd_symbols is not None else "[]",
            "rule_matched": rule_matched,
            "actions": json.dumps(actions),
            "history": json.dumps(history or []),
            "raw_headers": raw_headers,
            "attachments": json.dumps(attachments) if attachments is not None else None,
            "processed": processed,
            "processed_at": processed_at,
            "processed_notes": processed_notes,
            "message_id": message_id,
            "rspamd_learned": rspamd_learned,
            "content_hash": content_hash,
            "uidvalidity": uidvalidity,
            "retry_count": retry_count,
            "shadow": int(bool(shadow)),
            "enrich": _json_or_none(enrich),
            "url_hosts": _json_or_none(url_hosts),
            "attachment_hashes": _json_or_none(attachment_hashes),
            "list_id": list_id,
            "is_newsletter": int(bool(is_newsletter)),
            "quarantined_at": quarantined_at,
            "quarantine_folder": quarantine_folder,
            "origin_folder": origin_folder,
            "is_spam": is_spam,
        })
        queue_size = len(_email_queue)
    logger.debug("Enqueued email uid=%s id=%s (email queue size: %s)", uid, email_id, queue_size)
    return email_id

def enqueue_email_update(email_id, rule_matched, actions, processed, processed_at, processed_notes,
                         history=None, rspamd_learned=None, spam_score=None, rspamd_action=None,
                         rspamd_symbols=None, retry_count=None, shadow=None, enrich=None, url_hosts=None,
                         attachment_hashes=None, list_id=None, is_newsletter=None, quarantined_at=None,
                         quarantine_folder=None, origin_folder=None, is_spam=None, rescanned_at=None):
    with _queue_lock:
        _email_update_queue.append({
            "id": email_id,
            "rule_matched": rule_matched,
            "actions": json.dumps(actions),
            "processed": processed,
            "processed_at": processed_at,
            "processed_notes": processed_notes,
            "history": history,
            "rspamd_learned": rspamd_learned,
            "spam_score": spam_score,
            "rspamd_action": rspamd_action,
            "rspamd_symbols": json.dumps(rspamd_symbols) if rspamd_symbols is not None else None,
            "retry_count": retry_count,
            "shadow": None if shadow is None else int(bool(shadow)),
            "enrich": _json_or_none(enrich),
            "url_hosts": _json_or_none(url_hosts),
            "attachment_hashes": _json_or_none(attachment_hashes),
            "list_id": list_id,
            "is_newsletter": None if is_newsletter is None else int(bool(is_newsletter)),
            "quarantined_at": quarantined_at,
            "quarantine_folder": quarantine_folder,
            "origin_folder": origin_folder,
            "is_spam": is_spam,
            "rescanned_at": rescanned_at,
        })
        queue_size = len(_email_update_queue)
    logger.debug("Enqueued email update id=%s processed=%s (update queue size: %s)", email_id, processed, queue_size)

def verify():
    if not os.path.exists(DB_PATH):
        raise RuntimeError(f"Database file not found at {DB_PATH}")

    try:
        with _db() as conn:
            version = _get_version(conn)

            if version != CURRENT_VERSION:
                raise RuntimeError(f"Database version mismatch: expected {CURRENT_VERSION}, got {version}")

            expected_tables = {
                "accounts", "rules", "emails", "logs", "config", "presets", "account_presets",
                "account_lists", "folder_state", "blocklist_sources", "blocklist_entries", "report_state",
                "audit", "senders", "trusted_senders", "sent_index", "domain_age", "hash_lookups", "jobs",
                "notifications", "sessions", "api_tokens", "newsletter_senders", "keyword_state",
            }
            rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            found_tables = {row["name"] for row in rows}
            missing = expected_tables - found_tables

            if missing:
                raise RuntimeError(f"Database missing expected tables: {missing}")

    except sqlite3.Error as e:
        logger.error("Database verification failed: %s", e)
        raise

def get_known_uids(folder, account_id=None):
    logger.debug("Fetching known UIDs for folder %s", folder)

    try:
        with _db() as conn:
            if account_id is not None:
                rows = conn.execute(
                    "SELECT uid FROM emails WHERE folder = ? AND account_id = ?",
                    (folder, account_id)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT uid FROM emails WHERE folder = ?",
                    (folder,)
                ).fetchall()
            known = {int(row["uid"]) for row in rows}
            logger.debug("Found %s known UID(s) in %s", len(known), folder)
            return known

    except sqlite3.Error as e:
        logger.error("Failed to fetch known UIDs for folder %s: %s", folder, e)
        raise

def get_unprocessed_emails(account_id=None, folder=None):
    logger.debug("Fetching unprocessed email records")

    sql = "SELECT * FROM emails WHERE processed = 0"
    params = []
    if account_id is not None:
        sql += " AND account_id = ?"
        params.append(account_id)
    if folder is not None:
        sql += " AND folder = ?"
        params.append(folder)
    try:
        with _db() as conn:
            rows = conn.execute(sql, params).fetchall()
            logger.debug("Found %s unprocessed email record(s)", len(rows))
            return rows

    except sqlite3.Error as e:
        logger.error("Failed to fetch unprocessed email records: %s", e)
        raise

def count_encrypted_passwords(prefix):
    """Stored values encrypted with the key: IMAP passwords, OAuth2 tokens,
    secret settings (SMTP, OIDC, TOTP, OAuth2 apps, lookup API keys),
    notification channel secrets, the passwords of queued jobs and feed
    auth keys."""
    start, inside = prefix + "%", "%" + prefix + "%"
    with _db() as conn:
        return conn.execute(
            "SELECT (SELECT COUNT(*) FROM accounts WHERE password LIKE ? OR oauth_tokens LIKE ?)"
            " + (SELECT COUNT(*) FROM config WHERE value LIKE ?)"
            " + (SELECT COUNT(*) FROM notifications WHERE config LIKE ?)"
            " + (SELECT COUNT(*) FROM jobs WHERE params LIKE ?)"
            " + (SELECT COUNT(*) FROM blocklist_sources WHERE auth_key LIKE ?)",
            (start, start, start, inside, inside, start)
        ).fetchone()[0]

def baseline_done(account_id, folder):
    with _db() as conn:
        row = conn.execute(
            "SELECT baseline_done FROM folder_state WHERE account_id = ? AND folder = ?",
            (account_id, folder)
        ).fetchone()
    return bool(row and row["baseline_done"])

def mark_baseline_done(account_id, folder):
    with _db() as conn:
        conn.execute(
            "INSERT INTO folder_state (account_id, folder, baseline_done) VALUES (?, ?, 1)"
            " ON CONFLICT(account_id, folder) DO UPDATE SET baseline_done = 1",
            (account_id, folder)
        )
        conn.commit()

def record_uidvalidity(account_id, folder, uidvalidity):
    """Store the folder's UIDVALIDITY. Returns the previous value when it
    changed, otherwise None."""
    with _db() as conn:
        with _transaction(conn):
            row = conn.execute(
                "SELECT uidvalidity FROM folder_state WHERE account_id = ? AND folder = ?",
                (account_id, folder)
            ).fetchone()
            previous = row["uidvalidity"] if row else None
            changed = previous is not None and previous != uidvalidity
            if changed:
                processed_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "UPDATE emails SET processed = 1, processed_at = ?,"
                    " processed_notes = TRIM(COALESCE(processed_notes, '') || ' Folder UIDVALIDITY changed, no further action taken.')"
                    " WHERE processed = 0 AND account_id = ? AND folder = ? AND (uidvalidity IS NULL OR uidvalidity != ?)",
                    (processed_at, account_id, folder, uidvalidity)
                )
                # The old UIDs are meaningless. Park them on -rowid, which is
                # unique and never matches a server UID, so they stop counting
                # as known and free their slot in UNIQUE(uid, folder, account_id).
                # Message-ID / content hash dedup still finds these rows.
                conn.execute(
                    "UPDATE emails SET uid = CAST(-rowid AS TEXT) WHERE CAST(uid AS INTEGER) > 0"
                    " AND account_id = ? AND folder = ? AND (uidvalidity IS NULL OR uidvalidity != ?)",
                    (account_id, folder, uidvalidity)
                )
            else:
                # First time we see this folder: rows from before v5 belong to
                # the current UIDVALIDITY.
                conn.execute(
                    "UPDATE emails SET uidvalidity = ? WHERE account_id = ? AND folder = ? AND uidvalidity IS NULL",
                    (uidvalidity, account_id, folder)
                )
            conn.execute(
                "INSERT INTO folder_state (account_id, folder, uidvalidity) VALUES (?, ?, ?)"
                " ON CONFLICT(account_id, folder) DO UPDATE SET uidvalidity = excluded.uidvalidity",
                (account_id, folder, uidvalidity)
            )
    return previous if changed else None

def get_blocklist_hits(domain_candidates, sender):
    """Return {"domain": [source names], "sender": [source names]} for the
    enabled blocklists containing one of the domains or the sender address."""
    hits = {"domain": [], "sender": []}
    domains = [d for d in (domain_candidates or []) if d]
    if not domains and not sender:
        return hits
    with _db() as conn:
        rows = conn.execute(
            "SELECT DISTINCT s.name, s.kind FROM blocklist_entries e"
            " JOIN blocklist_sources s ON s.id = e.source_id"
            " WHERE s.enabled = 1 AND ("
            "(s.kind = 'domain' AND e.value IN (SELECT value FROM json_each(?)))"
            " OR (s.kind = 'sender' AND e.value = ?)"
            ") ORDER BY s.name",
            (json.dumps(domains), sender or "")
        ).fetchall()
    for row in rows:
        hits[row["kind"]].append(row["name"])
    return hits

# ---------------------------------------------------------------------------
# Blocklist feed helpers
# ---------------------------------------------------------------------------

def get_blocklist_sources():
    with _db() as conn:
        return conn.execute("SELECT * FROM blocklist_sources ORDER BY built_in DESC, name").fetchall()

def get_blocklist_source(source_id):
    with _db() as conn:
        return conn.execute("SELECT * FROM blocklist_sources WHERE id = ?", (source_id,)).fetchone()

def _encrypt(plaintext):
    from boxwatchr.crypto import encrypt_password
    return encrypt_password(plaintext)

def add_blocklist_source(name, url, kind, refresh_hours=24, fmt="auto", enabled=True,
                         auth_header="Auth-Key", auth_key=None, download=None):
    source_id = str(uuid.uuid4())
    encrypted_key = _encrypt(auth_key) if auth_key else None
    with _db() as conn:
        with _transaction(conn):
            if download is not None:
                _check_blocklist_url(conn, url, source_id)
            conn.execute(
                "INSERT INTO blocklist_sources (id, name, url, kind, format, enabled, refresh_hours, built_in,"
                " auth_header, auth_key) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                (source_id, name, url, kind, fmt, int(enabled), int(refresh_hours),
                 auth_header or "Auth-Key", encrypted_key)
            )
            if download is not None:
                _replace_blocklist_entries(conn, source_id, *download)
    return source_id

def set_blocklist_source_enabled(source_id, enabled):
    set_blocklist_sources_enabled({source_id: enabled})

def set_blocklist_sources_enabled(desired):
    """Apply the submitted states together, leaving sources outside the form alone."""
    with _db() as conn:
        with _transaction(conn):
            conn.executemany("UPDATE blocklist_sources SET enabled = ? WHERE id = ? AND enabled != ?",
                             ((int(enabled), source_id, int(enabled)) for source_id, enabled in desired.items()))

def _check_blocklist_url(conn, url, source_id):
    if conn.execute("SELECT 1 FROM blocklist_sources WHERE url = ? AND id != ?", (url, source_id)).fetchone():
        raise ValueError("A feed with this URL already exists.")

def _blocklist_source_matches(conn, source_id, expected):
    if expected is None:
        return True
    row = conn.execute("SELECT * FROM blocklist_sources WHERE id = ?", (source_id,)).fetchone()
    return row is not None and dict(row) == dict(expected)

def set_blocklist_source_auth(source_id, auth_header, auth_key=None, url=None, *, expected=None, download=None):
    """auth_key None keeps the saved key, "" clears it. url None keeps the
    URL. When supplied, the validated download replaces the entries atomically."""
    encrypted_key = _encrypt(auth_key) if auth_key else None
    with _db() as conn:
        with _transaction(conn):
            if not _blocklist_source_matches(conn, source_id, expected):
                return False
            conn.execute(
                "UPDATE blocklist_sources SET last_status = 'pending verification', last_error = NULL,"
                " etag = NULL, last_modified = NULL WHERE id = ? AND (auth_header != ? OR ?)",
                (source_id, auth_header or "Auth-Key", auth_key is not None)
            )
            conn.execute("UPDATE blocklist_sources SET auth_header = ? WHERE id = ?",
                         (auth_header or "Auth-Key", source_id))
            if url is not None:
                _check_blocklist_url(conn, url, source_id)
                conn.execute("UPDATE blocklist_sources SET url = ?, etag = NULL, last_modified = NULL, last_error = NULL"
                             " WHERE id = ? AND url != ?", (url, source_id, url))
            if auth_key is not None:
                conn.execute("UPDATE blocklist_sources SET auth_key = ? WHERE id = ?", (encrypted_key, source_id))
            if download is not None:
                _replace_blocklist_entries(conn, source_id, *download)
    return True

def invalidate_shared_blocklist_auth(sources):
    with _db() as conn:
        with _transaction(conn):
            conn.executemany(
                "UPDATE blocklist_sources SET last_status = 'pending verification', last_error = NULL,"
                " etag = NULL, last_modified = NULL WHERE id = ? AND url = ? AND COALESCE(auth_key, '') = ''",
                sources
            )

def delete_blocklist_source(source_id):
    # Entries go with it through ON DELETE CASCADE.
    with _db() as conn:
        deleted = conn.execute("DELETE FROM blocklist_sources WHERE id = ? AND built_in = 0", (source_id,)).rowcount
        conn.commit()
    return bool(deleted)

def replace_blocklist_entries(source_id, values, fetched_at, status="ok", etag=None, last_modified=None, *, expected=None):
    """Swap entries for the source that was fetched, if its settings still match."""
    with _db() as conn:
        with _transaction(conn):
            if _blocklist_source_matches(conn, source_id, expected):
                return _replace_blocklist_entries(conn, source_id, values, fetched_at, status, etag, last_modified)

def _replace_blocklist_entries(conn, source_id, values, fetched_at, status, etag, last_modified):
    conn.execute("DELETE FROM blocklist_entries WHERE source_id = ?", (source_id,))
    conn.executemany(
        "INSERT OR IGNORE INTO blocklist_entries (source_id, value) VALUES (?, ?)",
        ((source_id, v) for v in values)
    )
    count = conn.execute("SELECT COUNT(*) FROM blocklist_entries WHERE source_id = ?", (source_id,)).fetchone()[0]
    conn.execute(
        "UPDATE blocklist_sources SET entry_count = ?, last_fetched_at = ?, last_status = ?,"
        " last_error = NULL, etag = ?, last_modified = ? WHERE id = ?",
        (count, fetched_at, status, etag, last_modified, source_id)
    )
    return count

def record_blocklist_not_modified(source_id, fetched_at, *, expected=None):
    with _db() as conn:
        with _transaction(conn):
            if not _blocklist_source_matches(conn, source_id, expected):
                return False
            return bool(conn.execute(
                "UPDATE blocklist_sources SET last_fetched_at = ?, last_status = 'not modified', last_error = NULL"
                " WHERE id = ?", (fetched_at, source_id)
            ).rowcount)

def record_blocklist_error(source_id, error, *, expected=None):
    # last_fetched_at stays at the last good fetch; the entries are kept.
    with _db() as conn:
        with _transaction(conn):
            if not _blocklist_source_matches(conn, source_id, expected):
                return False
            return bool(conn.execute(
                "UPDATE blocklist_sources SET last_status = 'error', last_error = ? WHERE id = ?", (error, source_id)
            ).rowcount)

def count_entries(source_id=None):
    with _db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM blocklist_entries WHERE (? IS NULL OR source_id = ?)",
            (source_id, source_id)
        ).fetchone()[0]

def get_enabled_blocklist_values(kind):
    """Distinct entries of all enabled sources of one kind, sorted."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT DISTINCT e.value FROM blocklist_entries e"
            " JOIN blocklist_sources s ON s.id = e.source_id"
            " WHERE s.enabled = 1 AND s.kind = ? ORDER BY e.value",
            (kind,)
        ).fetchall()
    return [row[0] for row in rows]


# ---------------------------------------------------------------------------
# Multi-account helpers
# ---------------------------------------------------------------------------

def get_all_accounts():
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM accounts ORDER BY created_at ASC").fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to fetch accounts: %s", e)
        return []

def get_enabled_accounts():
    try:
        with _db() as conn:
            return conn.execute(
                "SELECT * FROM accounts WHERE enabled = 1 ORDER BY created_at ASC"
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to fetch enabled accounts: %s", e)
        return []

def get_account(account_id):
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    except sqlite3.Error as e:
        logger.error("Failed to fetch account %s: %s", account_id, e)
        return None

# v9 account settings and their defaults, for code that only has an account
# dict that may predate them.
ACCOUNT_OPTION_DEFAULTS = {
    "shadow": 0, "max_moves_per_run": 200, "trash_first": 0, "auth_type": "password", "oauth_provider": None,
    "oauth_tokens": None, "sent_folder": None, "trash_folder": None, "keyword_reports": 1, "own_domains": None,
    "authserv_id": None,
}

def account_options(account_id):
    """The v9 settings of an account, read fresh from its row; the defaults
    when there is no such row."""
    row = get_account(account_id) if account_id else None
    return {key: (row[key] if row is not None else default) for key, default in ACCOUNT_OPTION_DEFAULTS.items()}

def update_account_enabled(account_id, enabled):
    try:
        with _db() as conn:
            conn.execute("UPDATE accounts SET enabled = ? WHERE id = ?", (int(enabled), account_id))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to update account enabled state %s: %s", account_id, e)
        raise

def delete_account(account_id):
    # Drop in-memory queue entries for this account first. Otherwise the
    # next flush would try to insert emails whose account row we are about
    # to delete, and FK enforcement would reject them. Updates carry the
    # email row id, not the account id; if any are left pointing at
    # already-deleted rows after the cascade, the flusher drops them per
    # row instead of failing the whole batch.
    with _queue_lock:
        kept = [item for item in _email_queue if item.get("account_id") != account_id]
        _email_queue.clear()
        _email_queue.extend(kept)

    try:
        with _db() as conn:
            conn.execute("DELETE FROM account_lists WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM folder_state WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM report_state WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM config WHERE key IN (?, ?)",
                         (ACCOUNT_SPAM_FOLDER_KEY % account_id, ACCOUNT_TRASH_FOLDER_KEY % account_id))
            for table in _V9_ACCOUNT_TABLES:
                conn.execute("DELETE FROM %s WHERE account_id = ?" % table, (account_id,))  # noqa: S608 - fixed table names
            conn.execute("DELETE FROM account_presets WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM rules WHERE account_id = ?", (account_id,))
            conn.execute("UPDATE logs SET email_id = NULL WHERE email_id IN (SELECT id FROM emails WHERE account_id = ?)", (account_id,))
            conn.execute("DELETE FROM emails WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to delete account %s: %s", account_id, e)
        raise


# ---------------------------------------------------------------------------
# Per-account allow/block list helpers
# ---------------------------------------------------------------------------

# kind values must match what the multimap config and the rule engine expect.
ACCOUNT_LIST_KINDS = (
    "allow_sender",
    "block_sender",
    "allow_domain",
    "block_domain",
)

def get_account_list(account_id, kind):
    if kind not in ACCOUNT_LIST_KINDS:
        raise ValueError("unknown list kind: %r" % kind)
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT value FROM account_lists WHERE account_id = ? AND kind = ? ORDER BY value",
                (account_id, kind),
            ).fetchall()
            return [row["value"] for row in rows]
    except sqlite3.Error as e:
        logger.error("Failed to fetch %s list for account %s: %s", kind, account_id, e)
        return []

def get_account_lists(account_id):
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT kind, value FROM account_lists WHERE account_id = ? ORDER BY kind, value",
                (account_id,),
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to fetch lists for account %s: %s", account_id, e)
        return {k: [] for k in ACCOUNT_LIST_KINDS}
    grouped = {k: [] for k in ACCOUNT_LIST_KINDS}
    for row in rows:
        if row["kind"] in grouped:
            grouped[row["kind"]].append(row["value"])
    return grouped

def add_account_list_entry(account_id, kind, value):
    if kind not in ACCOUNT_LIST_KINDS:
        raise ValueError("unknown list kind: %r" % kind)
    value = (value or "").strip().lower()
    if not value:
        return False
    try:
        with _db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO account_lists (account_id, kind, value) VALUES (?, ?, ?)",
                (account_id, kind, value),
            )
            conn.commit()
        return True
    except sqlite3.Error as e:
        logger.error("Failed to add %s entry %r for account %s: %s", kind, value, account_id, e)
        raise

def remove_account_list_entry(account_id, kind, value):
    if kind not in ACCOUNT_LIST_KINDS:
        raise ValueError("unknown list kind: %r" % kind)
    value = (value or "").strip().lower()
    try:
        with _db() as conn:
            conn.execute(
                "DELETE FROM account_lists WHERE account_id = ? AND kind = ? AND value = ?",
                (account_id, kind, value),
            )
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to remove %s entry %r for account %s: %s", kind, value, account_id, e)
        raise

def get_all_list_entries():
    try:
        with _db() as conn:
            rows = conn.execute(
                "SELECT account_id, kind, value FROM account_lists ORDER BY kind, account_id, value"
            ).fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error as e:
        logger.error("Failed to fetch all account lists: %s", e)
        return []


# ---------------------------------------------------------------------------
# Preset helpers
# ---------------------------------------------------------------------------

def get_presets():
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM presets ORDER BY category, name").fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to fetch presets: %s", e)
        return []

def get_preset(preset_id):
    try:
        with _db() as conn:
            return conn.execute("SELECT * FROM presets WHERE id = ?", (preset_id,)).fetchone()
    except sqlite3.Error as e:
        logger.error("Failed to fetch preset %s: %s", preset_id, e)
        return None

def _json_text(value, default="[]"):
    if value is None:
        return default
    return value if isinstance(value, str) else json.dumps(value)

def upsert_preset(preset_id, name, description, category, patterns_json, default_actions_json, built_in=0, version=1):
    # Old call shape: one rule made of patterns and default actions.
    from boxwatchr.presets import preset_rules
    rules_json = json.dumps(preset_rules({
        "name": name, "patterns": patterns_json, "default_actions": default_actions_json,
    }))
    try:
        with _db() as conn:
            conn.execute("""
                INSERT INTO presets (id, name, description, category, patterns, default_actions, built_in, version, rules)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    category = excluded.category,
                    patterns = excluded.patterns,
                    default_actions = excluded.default_actions,
                    built_in = excluded.built_in,
                    version = excluded.version,
                    rules = excluded.rules
            """, (preset_id, name, description, category, patterns_json, default_actions_json, int(built_in), version,
                  rules_json))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to upsert preset %s: %s", preset_id, e)
        raise

def insert_preset(name, description="", category="custom", rules=None, risk="medium", notes="", requires=None):
    """Create a user preset. rules and requires are lists or JSON. Returns the new id."""
    preset_id = str(uuid.uuid4())
    try:
        with _db() as conn:
            conn.execute(
                "INSERT INTO presets (id, name, description, category, rules, risk, notes, requires, built_in, version)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1)",
                (preset_id, name, description or "", category or "custom", _json_text(rules), risk or "medium",
                 notes or "", _json_text(requires))
            )
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to insert preset %s: %s", name, e)
        raise
    return preset_id

def update_preset(preset_id, name=None, description=None, category=None, rules=None, risk=None, notes=None,
                  requires=None):
    """Save a definition and rebuild it on all selected accounts in one transaction."""
    try:
        with _db() as conn, _transaction(conn):
            conn.execute("""
                UPDATE presets SET
                    name = COALESCE(?, name),
                    description = COALESCE(?, description),
                    category = COALESCE(?, category),
                    rules = COALESCE(?, rules),
                    risk = COALESCE(?, risk),
                    notes = COALESCE(?, notes),
                    requires = COALESCE(?, requires)
                WHERE id = ?
            """, (name, description, category, None if rules is None else _json_text(rules), risk, notes,
                  None if requires is None else _json_text(requires), preset_id))
            return _resync_selected_preset(conn, preset_id, {})
    except sqlite3.Error as e:
        logger.error("Failed to update preset %s: %s", preset_id, e)
        raise

def delete_preset(preset_id):
    try:
        with _db() as conn:
            conn.execute("DELETE FROM rules WHERE preset_id = ?", (preset_id,))
            conn.execute("DELETE FROM account_presets WHERE preset_id = ?", (preset_id,))
            conn.execute("DELETE FROM presets WHERE id = ?", (preset_id,))
            conn.commit()
    except sqlite3.Error as e:
        logger.error("Failed to delete preset %s: %s", preset_id, e)
        raise

def get_account_presets(account_id):
    try:
        with _db() as conn:
            return conn.execute("""
                SELECT p.*, ap.enabled AS ap_enabled, ap.actions_override
                FROM presets p
                LEFT JOIN account_presets ap ON ap.preset_id = p.id AND ap.account_id = ?
                ORDER BY p.category, p.name
            """, (account_id,)).fetchall()
    except sqlite3.Error as e:
        logger.error("Failed to fetch account presets for %s: %s", account_id, e)
        return []

def _store_account_preset(conn, account_id, preset_id, enabled, actions_override):
    conn.execute("""
        INSERT INTO account_presets (account_id, preset_id, enabled, actions_override)
        VALUES (?, ?, ?, ?) ON CONFLICT(account_id, preset_id) DO UPDATE SET
            enabled = excluded.enabled, actions_override = excluded.actions_override
    """, (account_id, preset_id, int(enabled), actions_override))


def set_account_preset(account_id, preset_id, enabled, actions_override=None):
    """Update an account's selection and its generated rules together."""
    ctx = {}
    if enabled:
        from boxwatchr.presets import account_context
        account = get_account(account_id)
        if account is not None:
            ctx = account_context(account)
    apply_account_presets(account_id, [preset_id], ctx, enabled=enabled, actions_override=actions_override)


def apply_account_presets(account_id, preset_ids, account_ctx, *, enabled=None, actions_override=...):
    """Update selection, overrides and generated rules together. Omitted values
    retain the current database state, including changes by another request."""
    skipped = []
    with _db() as conn, _transaction(conn):
        for preset_id in preset_ids:
            row = conn.execute("""
                SELECT p.*, ap.enabled AS selected, ap.actions_override FROM presets p
                LEFT JOIN account_presets ap ON ap.preset_id = p.id AND ap.account_id = ?
                WHERE p.id = ?
            """, (account_id, preset_id)).fetchone()
            if row is None:
                raise ValueError("Preset no longer exists: %s" % preset_id)
            desired = bool(row["selected"]) if enabled is None else enabled
            override = row["actions_override"] if actions_override is ... else actions_override
            _store_account_preset(conn, account_id, preset_id, desired, override)
            skipped.extend(_sync_preset_rules(conn, account_id, dict(row), desired, override, account_ctx))
    return skipped


def _sync_preset_rules(conn, account_id, preset, enabled, actions_override, account_ctx):
    from boxwatchr.presets import expand_preset
    existing = conn.execute(
        "SELECT id, name, position FROM rules WHERE account_id = ? AND preset_id = ? ORDER BY position ASC",
        (account_id, preset["id"])
    ).fetchall()
    wanted, skipped = expand_preset(preset, actions_override, account_ctx, account_id) if enabled else ([], [])

    # A rule with the same name keeps its row, then the rest are reused in
    # order. Reused rows keep their id, position and the user's enabled /
    # continue choices.
    by_name = {}
    for row in existing:
        by_name.setdefault(row["name"], row)
    pairs = []
    used = set()
    for rule in wanted:
        row = by_name.get(rule["name"])
        if row is not None and row["id"] not in used:
            used.add(row["id"])
            pairs.append([rule, row])
        else:
            pairs.append([rule, None])
    spare = [row for row in existing if row["id"] not in used]
    for pair in pairs:
        if pair[1] is None and spare:
            pair[1] = spare.pop(0)

    new = []
    for rule, row in pairs:
        values = (rule["name"], rule["match"], json.dumps(rule["conditions"]), json.dumps(rule["actions"]))
        if row is None:
            new.append((rule, values))
        else:
            conn.execute("UPDATE rules SET name = ?, match = ?, conditions = ?, actions = ? WHERE id = ?",
                         values + (row["id"],))
    if spare:
        conn.executemany("DELETE FROM rules WHERE id = ?", [(row["id"],) for row in spare])
        _renumber_rule_positions(conn, account_id)
    if new:
        kept = [row["position"] for _rule, row in pairs if row is not None]
        if kept:
            # Right after the preset's other rules, so the preset stays in one block.
            after = max(kept)
            conn.execute("UPDATE rules SET position = position + ? WHERE account_id = ? AND position > ?",
                         (len(new), account_id, after))
        else:
            after = conn.execute(
                "SELECT COALESCE(MAX(position), 0) FROM rules WHERE account_id = ?", (account_id,)
            ).fetchone()[0]
        for offset, (rule, values) in enumerate(new, start=1):
            conn.execute(
                "INSERT INTO rules (id, account_id, position, name, match, conditions, actions, continue_processing,"
                " preset_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), account_id, after + offset) + values
                + (int(rule["continue_processing"]), preset["id"])
            )
    return skipped

def sync_preset_rules(account_id, preset_row, enabled, actions_override=None, account_ctx=None):
    """Create, update or remove the rules generated from a preset for one
    account. Existing rules are updated in place, so they keep their
    position and the user's enabled / continue choices instead of jumping
    to the end. account_ctx holds the placeholder values (presets.
    account_context); without it the remembered spam folder is used.
    Returns a message per rule skipped for a missing placeholder value."""
    if enabled and account_ctx is None:
        from boxwatchr.presets import account_context
        account = get_account(account_id)
        account_ctx = account_context(account) if account is not None else {}
    return apply_account_presets(account_id, [preset_row["id"]], account_ctx,
                                 enabled=enabled, actions_override=actions_override)


def _resync_selected_preset(conn, preset_id, contexts):
    from boxwatchr.presets import account_context
    selected = conn.execute(
        "SELECT account_id, actions_override FROM account_presets WHERE preset_id = ? AND enabled = 1",
        (preset_id,)).fetchall()
    synced, skipped = [], []
    if selected:
        preset = dict(conn.execute("SELECT * FROM presets WHERE id = ?", (preset_id,)).fetchone())
        for row in selected:
            account_id = row["account_id"]
            ctx = contexts.get(account_id)
            if ctx is None:
                account = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
                ctx = account_context(account, remember=False) if account is not None else {}
            skipped.extend(_sync_preset_rules(conn, account_id, preset, True, row["actions_override"], ctx))
            synced.append(account_id)
    return synced, skipped


def refresh_builtin_presets(contexts):
    """Write new or newer built-in presets and re-sync the accounts where
    one of them is on, in one transaction. contexts maps account ids to
    their placeholder values. Returns (changed preset ids, re-synced account ids)."""
    from boxwatchr.presets import seed_presets
    synced = set()
    try:
        with _db() as conn:
            with _transaction(conn):
                changed = seed_presets(conn)
                for preset_id in changed:
                    accounts, _ = _resync_selected_preset(conn, preset_id, contexts)
                    synced.update(accounts)
    except sqlite3.Error as e:
        logger.error("Failed to refresh the built-in presets: %s", e)
        raise
    return changed, sorted(synced)


# ---------------------------------------------------------------------------
# Reporting: report folders, API tokens, folder positions
# ---------------------------------------------------------------------------

def set_account_report_settings(account_id, spam_folder, ham_folder, blocklist=True, *, conn=None):
    """Report folders of an account ("" turns one off, NULL means never
    set) and whether reported senders go on its block / allow list."""
    if conn is None:
        with _db() as connection, _transaction(connection):
            set_account_report_settings(account_id, spam_folder, ham_folder, blocklist, conn=connection)
        return
    conn.execute(
        "UPDATE accounts SET report_spam_folder = ?, report_ham_folder = ?, report_blocklist = ? WHERE id = ?",
        (spam_folder, ham_folder, int(bool(blocklist)), account_id)
    )

update_account_report_settings = set_account_report_settings

def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def set_api_token(account_id, token):
    """Replace the account's report token. Only the SHA-256 of a token and
    its last four characters are stored; None revokes the token."""
    with _db() as conn:
        with _transaction(conn):
            # Only the token of the account page; report tokens made on the security page stay.
            conn.execute("UPDATE api_tokens SET revoked = 1 WHERE account_id = ? AND scope = 'report'"
                         " AND name = 'Report token'", (account_id,))
            if token:
                conn.execute(
                    "INSERT INTO api_tokens (id, account_id, name, scope, token_hash, hint, created_at)"
                    " VALUES (?, ?, 'Report token', 'report', ?, ?, ?)",
                    (uuid.uuid4().hex, account_id, _token_hash(token), token[-4:], _now())
                )
            conn.execute(
                "UPDATE accounts SET api_token_hash = ?, api_token_hint = ? WHERE id = ?",
                (_token_hash(token) if token else None, token[-4:] if token else None, account_id)
            )

def get_report_state(account_id, folder):
    """(uidvalidity, last_uid) of a report folder, or None before the first poll."""
    with _db() as conn:
        row = conn.execute(
            "SELECT uidvalidity, last_uid FROM report_state WHERE account_id = ? AND folder = ?",
            (account_id, folder)
        ).fetchone()
    return (row["uidvalidity"], row["last_uid"]) if row else None

def set_report_state(account_id, folder, uidvalidity, last_uid):
    with _db() as conn:
        conn.execute(
            "INSERT INTO report_state (account_id, folder, uidvalidity, last_uid) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(account_id, folder) DO UPDATE SET uidvalidity = excluded.uidvalidity,"
            " last_uid = excluded.last_uid",
            (account_id, folder, uidvalidity, last_uid)
        )
        conn.commit()


# ---------------------------------------------------------------------------
# v9: e-mail fields, keyword state, audit, jobs, senders
# ---------------------------------------------------------------------------

_EMAIL_FIELDS = {
    "reported_at", "released_at", "quarantined_at", "quarantine_folder", "origin_folder", "shadow",
    "processed_notes", "history", "folder", "uid", "rspamd_learned", "processed_at", "is_spam", "rescanned_at",
}

def get_email(email_id):
    with _db() as conn:
        return conn.execute("SELECT * FROM emails WHERE id = ?", (email_id,)).fetchone()

def update_email_fields(email_id, **fields):
    """Write some columns of one emails row right away. None clears a column;
    lists and dicts are stored as JSON."""
    unknown = set(fields) - _EMAIL_FIELDS
    if unknown:
        raise ValueError("unknown emails column(s): %s" % ", ".join(sorted(unknown)))
    if not fields:
        return
    names = sorted(fields)
    values = [json.dumps(fields[n]) if isinstance(fields[n], (list, dict)) else fields[n] for n in names]
    with _db() as conn:
        conn.execute(
            "UPDATE emails SET %s WHERE id = ?" % ", ".join("%s = ?" % n for n in names),  # noqa: S608 - whitelisted names
            values + [email_id]
        )
        conn.commit()

def get_quarantined(account_id=None, folder=None, sender=None, query=None, since=None, limit=100, before=None):
    """Quarantined mail, newest first. before is the quarantined_at of the
    last row of the previous page."""
    sql = ["SELECT * FROM emails WHERE quarantined_at IS NOT NULL"]
    params = []
    for clause, value in (("account_id = ?", account_id), ("quarantine_folder = ?", folder),
                          ("sender = ?", (sender or "").lower() or None), ("quarantined_at >= ?", since),
                          ("quarantined_at < ?", before)):
        if value:
            sql.append("AND " + clause)
            params.append(value)
    if query:
        sql.append("AND (instr(lower(subject), ?) > 0 OR instr(sender, ?) > 0)")
        params += [query.lower(), query.lower()]
    sql.append("ORDER BY quarantined_at DESC, rowid DESC LIMIT ?")
    params.append(int(limit))
    with _db() as conn:
        return conn.execute(" ".join(sql), params).fetchall()

def find_campaign_emails(sender=None, domain=None, url_host=None, sha256=None, subject=None, account_id=None,
                         limit=1000):
    """Mail of all accounts (or one) matching every criterion given. domain
    covers subdomains; subject is a substring."""
    sql = ["SELECT * FROM emails WHERE 1 = 1"]
    params = []
    if account_id:
        sql.append("AND account_id = ?")
        params.append(account_id)
    if sender:
        sql.append("AND sender = ?")
        params.append(sender.strip().lower())
    if domain:
        domain = domain.strip().lower().lstrip("@")
        # Ends in @domain or .domain, so a subdomain counts and notdomain does not.
        sql.append("AND (substr(sender, -length(?)) = ? OR substr(sender, -length(?)) = ?)")
        params += ["@" + domain, "@" + domain, "." + domain, "." + domain]
    if url_host:
        sql.append("AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(url_hosts) THEN url_hosts ELSE '[]' END)"
                   " WHERE value = ?)")
        params.append(url_host.strip().lower())
    if sha256:
        sql.append("AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(attachment_hashes)"
                   " THEN attachment_hashes ELSE '[]' END) WHERE value = ?)")
        params.append(sha256.strip().lower())
    if subject:
        sql.append("AND instr(lower(subject), ?) > 0")
        params.append(subject.lower())
    if len(params) == (1 if account_id else 0):
        return []
    sql.append("ORDER BY processed_at DESC LIMIT ?")
    params.append(int(limit))
    with _db() as conn:
        return conn.execute(" ".join(sql), params).fetchall()

def get_keyword_state(account_id, folder):
    """{uid: keywords} of a folder, uid 0 included."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT uid, keywords FROM keyword_state WHERE account_id = ? AND folder = ?", (account_id, folder)
        ).fetchall()
    return {row["uid"]: row["keywords"] for row in rows}

def set_keyword_state(account_id, folder, changes, replace=False):
    """Write {uid: keywords}; "" removes a uid. replace drops the folder's
    other rows first."""
    with _db() as conn:
        with _transaction(conn):
            if replace:
                conn.execute("DELETE FROM keyword_state WHERE account_id = ? AND folder = ?", (account_id, folder))
            for uid, keywords in changes.items():
                if keywords:
                    conn.execute(
                        "INSERT INTO keyword_state (account_id, folder, uid, keywords) VALUES (?, ?, ?, ?)"
                        " ON CONFLICT(account_id, folder, uid) DO UPDATE SET keywords = excluded.keywords",
                        (account_id, folder, int(uid), keywords)
                    )
                else:
                    conn.execute("DELETE FROM keyword_state WHERE account_id = ? AND folder = ? AND uid = ?",
                                 (account_id, folder, int(uid)))

def insert_audit(account_id, email_id, actor, action, reason="", details=None, at=None):
    with _db() as conn:
        cur = conn.execute(
            "INSERT INTO audit (at, account_id, email_id, actor, action, reason, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (at or _now(), account_id, email_id, actor, action, reason or "", json.dumps(details or {}))
        )
        conn.commit()
        return cur.lastrowid

def get_audit(email_id=None, account_id=None, since=None, limit=200):
    """Audit entries, oldest first."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM audit WHERE (? IS NULL OR email_id = ?) AND (? IS NULL OR account_id = ?)"
            " AND (? IS NULL OR at >= ?) ORDER BY id DESC LIMIT ?",
            (email_id, email_id, account_id, account_id, since, since, int(limit))
        ).fetchall()
    return rows[::-1]

_JOB_FIELDS = {"status", "progress", "total", "result", "error", "started_at", "finished_at", "params"}

def insert_job(kind, account_id=None, params=None):
    job_id = uuid.uuid4().hex[:16]
    with _db() as conn:
        conn.execute(
            "INSERT INTO jobs (id, kind, account_id, params, created_at) VALUES (?, ?, ?, ?, ?)",
            (job_id, kind, account_id, json.dumps(params or {}), _now())
        )
        conn.commit()
    return job_id

def update_job(job_id, **fields):
    unknown = set(fields) - _JOB_FIELDS
    if unknown:
        raise ValueError("unknown jobs column(s): %s" % ", ".join(sorted(unknown)))
    names = sorted(fields)
    values = [json.dumps(fields[n]) if isinstance(fields[n], (list, dict)) else fields[n] for n in names]
    with _db() as conn:
        conn.execute("UPDATE jobs SET %s WHERE id = ?" % ", ".join("%s = ?" % n for n in names),  # noqa: S608 - whitelisted names
                     values + [job_id])
        conn.commit()

def get_job(job_id):
    with _db() as conn:
        return conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()

def get_jobs(limit=50, account_id=None, kind=None, statuses=None):
    """Newest first."""
    sql = "SELECT * FROM jobs WHERE (? IS NULL OR account_id = ?) AND (? IS NULL OR kind = ?)"
    params = [account_id, account_id, kind, kind]
    if statuses:
        sql += " AND status IN (%s)" % ",".join("?" * len(statuses))
        params += list(statuses)
    with _db() as conn:
        return conn.execute(sql + " ORDER BY created_at DESC, rowid DESC LIMIT ?", params + [int(limit)]).fetchall()

def requeue_interrupted_jobs():
    """Jobs that were running when the process stopped go back in the queue."""
    with _db() as conn:
        count = conn.execute("UPDATE jobs SET status = 'queued' WHERE status = 'running'").rowcount
        conn.execute("UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE status = 'cancelling'", (_now(),))
        conn.commit()
    return count
