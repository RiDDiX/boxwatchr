import json
import os
import sqlite3
import unittest
import uuid
from datetime import datetime, timedelta, timezone

import support
from boxwatchr import config, database

# v1 schema, frozen so the migration chain can be checked.
V1_SCHEMA = [
    """CREATE TABLE accounts (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL,
        port INTEGER NOT NULL DEFAULT 993, username TEXT NOT NULL,
        password TEXT NOT NULL DEFAULT '', folder TEXT NOT NULL DEFAULT 'INBOX',
        poll_interval INTEGER NOT NULL DEFAULT 60, tls_mode TEXT NOT NULL DEFAULT 'ssl',
        created_at TEXT NOT NULL)""",
    """CREATE TABLE rules (
        id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id),
        position INTEGER NOT NULL, name TEXT NOT NULL, match TEXT NOT NULL DEFAULT 'all',
        conditions TEXT NOT NULL DEFAULT '[]', actions TEXT NOT NULL DEFAULT '[]',
        continue_processing INTEGER NOT NULL DEFAULT 0)""",
    "CREATE INDEX idx_rules_account_position ON rules (account_id, position)",
    """CREATE TABLE emails (
        id TEXT PRIMARY KEY, account_id TEXT REFERENCES accounts(id), uid TEXT NOT NULL,
        folder TEXT NOT NULL DEFAULT '', sender TEXT, recipients TEXT, subject TEXT,
        date_received TEXT, message_size INTEGER, spam_score REAL, rule_matched TEXT,
        actions TEXT NOT NULL DEFAULT '[]', history TEXT NOT NULL DEFAULT '[]',
        raw_headers TEXT, attachments TEXT, processed INTEGER NOT NULL DEFAULT 0,
        processed_at TEXT NOT NULL, processed_notes TEXT, message_id TEXT, rspamd_learned TEXT,
        UNIQUE(uid, folder, account_id))""",
    "CREATE INDEX idx_emails_message_id ON emails (message_id)",
    """CREATE TABLE logs (
        id TEXT PRIMARY KEY, level TEXT NOT NULL, logger_name TEXT NOT NULL,
        message TEXT NOT NULL, logged_at TEXT NOT NULL, email_id TEXT DEFAULT NULL,
        FOREIGN KEY (email_id) REFERENCES emails (id))""",
    "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
]


def schema_of(path):
    conn = sqlite3.connect(path)
    try:
        names = {(r[0], r[1]) for r in conn.execute("SELECT type, name FROM sqlite_master")}
        columns = {}
        for kind, name in names:
            if kind == "table":
                columns[name] = {
                    r[1]: (r[2].upper(), r[3], r[4], r[5])
                    for r in conn.execute("PRAGMA table_info(%s)" % name)
                }
        indexes = {}
        for kind, name in names:
            if kind == "index" and not name.startswith("sqlite_autoindex"):
                indexes[name] = [r[2] for r in conn.execute("PRAGMA index_info(%s)" % name)]
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        return names, columns, indexes, version
    finally:
        conn.close()


def queue_email(account_id, uid, **overrides):
    fields = dict(
        uid=str(uid), folder="INBOX", sender="a@b.c", recipients="me@x.y", subject="s",
        date_received=support.now(), message_size=10, spam_score=1.0, rule_matched=None,
        actions=[], raw_headers="", attachments=[], processed=1, processed_at=support.now(),
        processed_notes="first", email_id=uuid.uuid4().hex[:12], history=[], account_id=account_id,
        content_hash="h-%s" % uid,
    )
    fields.update(overrides)
    database.enqueue_email(**fields)
    return fields["email_id"]


class MigrationTests(unittest.TestCase):
    def make_v1(self):
        path = os.path.join(support.TMP_DIR, "v1-%s.db" % uuid.uuid4().hex[:6])
        conn = sqlite3.connect(path)
        for statement in V1_SCHEMA:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO accounts VALUES ('a1', 'A', 'h', 993, 'u', '', 'INBOX', 60, 'ssl', '2024-01-01 00:00:00')"
        )
        conn.execute(
            "INSERT INTO emails (id, account_id, uid, folder, sender, subject, date_received, recipients, processed_at)"
            " VALUES ('e1', 'a1', '7', 'INBOX', 'x@y.z', 'hi', '2024-01-01 00:00:00', 'me@x.y', '2024-01-01 00:00:00')"
        )
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()
        return path

    def test_migrated_matches_fresh(self):
        fresh_path = support.fresh_db()
        migrated_path = self.make_v1()
        database.DB_PATH = migrated_path
        database.initialize()
        database.verify()

        fresh = schema_of(fresh_path)
        migrated = schema_of(migrated_path)
        self.assertEqual(fresh[3], 12)
        self.assertEqual(migrated[3], 12)
        self.assertEqual(fresh[0], migrated[0])
        self.assertEqual(fresh[1], migrated[1])
        self.assertEqual(fresh[2], migrated[2])

        self.assertEqual(fresh[2]["idx_emails_account_folder"], ["account_id", "folder"])
        self.assertEqual(fresh[2]["idx_emails_account_processed"], ["account_id", "processed"])
        self.assertEqual(fresh[2]["idx_logs_email_id"], ["email_id"])
        self.assertEqual(fresh[2]["idx_logs_logged_at"], ["logged_at"])
        self.assertEqual(fresh[2]["idx_blocklist_entries_value"], ["value"])
        for column in ("uidvalidity", "retry_count", "content_hash", "rspamd_action", "rspamd_symbols"):
            self.assertIn(column, fresh[1]["emails"])
        for column in ("etag", "last_modified", "last_error"):
            self.assertIn(column, fresh[1]["blocklist_sources"])
        self.assertIn("baseline_done", fresh[1]["folder_state"])
        for column in ("rules", "risk", "notes", "requires"):
            self.assertIn(column, fresh[1]["presets"])
        for column in ("report_spam_folder", "report_ham_folder", "report_blocklist", "api_token_hash", "api_token_hint"):
            self.assertIn(column, fresh[1]["accounts"])
        self.assertEqual(set(fresh[1]["report_state"]), {"account_id", "folder", "uidvalidity", "last_uid"})
        for column in ("reported_at", "released_at", "quarantined_at", "quarantine_folder", "origin_folder", "shadow",
                       "enrich", "url_hosts", "attachment_hashes", "list_id", "is_newsletter", "is_spam", "rescanned_at"):
            self.assertIn(column, fresh[1]["emails"])
        self.assertIn("shadow", fresh[1]["rules"])
        for column in ("shadow", "max_moves_per_run", "trash_first", "auth_type", "oauth_provider", "oauth_tokens",
                       "sent_folder", "trash_folder", "keyword_reports", "own_domains", "authserv_id"):
            self.assertIn(column, fresh[1]["accounts"])
        self.assertEqual(fresh[1]["accounts"]["max_moves_per_run"][2], "200")
        self.assertEqual(fresh[1]["accounts"]["auth_type"][2], "'password'")
        self.assertEqual(fresh[1]["accounts"]["keyword_reports"][2], "1")
        # New accounts learn from junk keywords; accounts from before 2.4.0 opt in.
        conn = sqlite3.connect(migrated_path)
        try:
            self.assertEqual(conn.execute("SELECT keyword_reports FROM accounts WHERE id = 'a1'").fetchone()[0], 0)
        finally:
            conn.close()
        database.DB_PATH = fresh_path
        support.add_account("new")
        self.assertEqual(database.get_account("new")["keyword_reports"], 1)
        database.DB_PATH = migrated_path
        expected = {
            "audit": {"id", "at", "account_id", "email_id", "actor", "action", "reason", "details"},
            "senders": {"account_id", "address", "domain", "display_names", "first_seen", "last_seen", "count",
                        "spam_count", "last_ip"},
            "trusted_senders": {"account_id", "address", "domain", "display_name", "source", "added_at"},
            "sent_index": {"account_id", "message_id", "sent_at", "recipients"},
            "domain_age": {"domain", "registered_at", "checked_at", "source", "error"},
            "hash_lookups": {"sha256", "verdict", "source", "detail", "checked_at"},
            "jobs": {"id", "kind", "account_id", "params", "status", "progress", "total", "result", "error",
                     "created_at", "started_at", "finished_at"},
            "notifications": {"id", "kind", "name", "config", "events", "enabled", "last_sent_at", "last_error"},
            "sessions": {"id", "created_at", "last_seen_at", "ip", "user_agent", "revoked"},
            "api_tokens": {"id", "account_id", "name", "scope", "token_hash", "hint", "created_at", "last_used_at",
                           "revoked"},
            "newsletter_senders": {"account_id", "list_id", "sender", "name", "count", "unread", "last_seen",
                                   "unsubscribe_http", "unsubscribe_mailto", "one_click", "status"},
            "keyword_state": {"account_id", "folder", "uid", "keywords"},
        }
        for table, columns in expected.items():
            self.assertEqual(set(fresh[1][table]), columns, table)
        self.assertEqual(fresh[2]["idx_emails_processed_at"], ["processed_at"])
        self.assertEqual(fresh[2]["idx_emails_account_processed_at"], ["account_id", "processed_at"])
        self.assertEqual(fresh[2]["idx_emails_quarantined"], ["account_id", "quarantined_at"])
        self.assertEqual(fresh[2]["idx_emails_list_id"], ["account_id", "list_id"])
        self.assertEqual(fresh[2]["idx_audit_account_at"], ["account_id", "at"])
        self.assertEqual(fresh[2]["idx_senders_domain"], ["account_id", "domain"])

        def builtin_rows(path):
            conn = sqlite3.connect(path)
            try:
                return conn.execute(
                    "SELECT id, name, url, kind, format, enabled, refresh_hours, built_in"
                    " FROM blocklist_sources ORDER BY id"
                ).fetchall()
            finally:
                conn.close()

        seeded = builtin_rows(fresh_path)
        self.assertEqual(seeded, builtin_rows(migrated_path))
        self.assertEqual({r[0] for r in seeded}, {
            "builtin-disposable", "builtin-sfs-toxic", "builtin-burner", "builtin-disposable-extended",
            "builtin-urlhaus", "builtin-phishing-army", "builtin-threatfox"})
        self.assertFalse(any(r[5] for r in seeded))
        self.assertEqual({(r[0], r[6]) for r in seeded if r[3] == "url_host"}, {
            ("builtin-urlhaus", 6), ("builtin-phishing-army", 24), ("builtin-threatfox", 24)})

        with database._db() as conn:
            row = conn.execute("SELECT content_hash, retry_count FROM emails WHERE id = 'e1'").fetchone()
        self.assertTrue(row["content_hash"])
        self.assertEqual(row["retry_count"], 0)

    def test_v5_migration_is_idempotent(self):
        support.fresh_db()
        with database._db() as conn:
            with database._transaction(conn):
                database._migrate_v4_to_v5(conn)

    def test_v6_migration_is_idempotent_and_keeps_choices(self):
        support.fresh_db()
        database.set_blocklist_source_enabled("builtin-disposable", False)
        with database._db() as conn:
            with database._transaction(conn):
                database._migrate_v5_to_v6(conn)
        row = database.get_blocklist_source("builtin-disposable")
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(len(database.get_blocklist_sources()), 7)

    def test_v10_adds_feed_auth_columns(self):
        support.fresh_db()
        database.set_blocklist_source_auth("builtin-urlhaus", "Auth-Key", "secret")
        with database._db() as conn:
            with database._transaction(conn):
                database._migrate_v9_to_v10(conn)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(blocklist_sources)")}
        self.assertTrue({"auth_header", "auth_key"} <= columns)
        row = database.get_blocklist_source("builtin-urlhaus")
        from boxwatchr import crypto
        self.assertEqual(crypto.decrypt_password(row["auth_key"]), "secret")
        self.assertEqual(database.get_blocklist_source("builtin-disposable")["auth_header"], "Auth-Key")
        database.set_blocklist_source_auth("builtin-urlhaus", "X-Key")
        row = database.get_blocklist_source("builtin-urlhaus")
        self.assertEqual((row["auth_header"], crypto.decrypt_password(row["auth_key"])), ("X-Key", "secret"))
        database.set_blocklist_source_auth("builtin-urlhaus", "X-Key", "")
        self.assertIsNone(database.get_blocklist_source("builtin-urlhaus")["auth_key"])

    def test_v11_moves_the_abuse_ch_feeds_to_the_exports(self):
        support.fresh_db()
        with database._db() as conn:
            conn.execute("UPDATE blocklist_sources SET url = 'https://urlhaus.abuse.ch/downloads/hostfile/',"
                         " etag = 'e', last_error = 'HTTP status 410' WHERE id = 'builtin-urlhaus'")
            conn.execute("UPDATE blocklist_sources SET url = 'https://example.org/own.txt', last_error = 'x'"
                         " WHERE id = 'builtin-threatfox'")
            conn.commit()
            with database._transaction(conn):
                database._migrate_v10_to_v11(conn)
        row = database.get_blocklist_source("builtin-urlhaus")
        self.assertEqual((row["url"], row["etag"], row["last_error"]),
                         ("https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt", None, None))
        row = database.get_blocklist_source("builtin-threatfox")
        self.assertEqual((row["url"], row["last_error"]), ("https://example.org/own.txt", "x"))

    def test_v12_keeps_feed_choices_and_stops_pending_legacy_retro_scans(self):
        support.fresh_db()
        with database._db() as conn:
            conn.execute("PRAGMA user_version = 11")
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind, enabled, built_in)"
                         " VALUES ('builtin-blackbook', 'Blackbook', 'https://example.org/legacy', 'domain', 1, 1)")
            conn.commit()
        database.set_blocklist_source_enabled("builtin-disposable", True)
        database.replace_blocklist_entries("builtin-blackbook", ["legacy.example"], support.now())
        queued = database.insert_job("retro_scan", "acct", {"mode": "apply"})
        running = database.insert_job("retro_scan", "acct", {"mode": "apply"})
        completed = database.insert_job("retro_scan", "acct", {"mode": "apply"})
        manual = database.insert_job("rescan", "acct", {"mode": "apply"})
        database.update_job(running, status="running")
        database.update_job(completed, status="done")

        database.initialize()
        self.assertTrue(database.get_blocklist_source("builtin-disposable")["enabled"])
        self.assertTrue(database.get_blocklist_source("builtin-blackbook")["enabled"])
        self.assertEqual(database.get_enabled_blocklist_values("domain"), ["legacy.example"])
        database.requeue_interrupted_jobs()
        for job_id in (queued, running):
            job = database.get_job(job_id)
            self.assertEqual(job["status"], "cancelled")
            self.assertIn("Start a new retro-scan", job["error"])
        self.assertEqual(database.get_job(completed)["status"], "done")
        self.assertEqual(database.get_job(manual)["status"], "queued")
        explicit = database.insert_job("retro_scan", "acct", {"mode": "apply"})
        database.initialize()
        self.assertEqual(database.get_job(explicit)["status"], "queued")

    def test_v8_takes_link_host_feeds_and_keeps_entries(self):
        support.fresh_db()
        with database._db() as conn:
            # Old table that only took domain and sender feeds.
            conn.execute("DROP TABLE blocklist_entries")
            conn.execute("DROP TABLE blocklist_sources")
            conn.execute(database._BLOCKLIST_SOURCES_SQL.replace(",'url_host'", ""))
            database._apply_v6(conn)
            conn.execute(database._BLOCKLIST_ENTRIES_SQL)
            conn.execute(database._BLOCKLIST_INDEX_SQL)
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind, enabled, etag) VALUES"
                         " ('builtin-disposable', 'D', 'u', 'domain', 0, 'e1')")
            conn.execute("INSERT INTO blocklist_entries VALUES ('builtin-disposable', 'bad.example')")
            conn.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO blocklist_sources (id, name, url, kind) VALUES ('x', 'X', 'u', 'url_host')")
            conn.rollback()
            with database._transaction(conn):
                database._migrate_v7_to_v8(conn)
                database._migrate_v7_to_v8(conn)
                database._apply_v10(conn)
        row = database.get_blocklist_source("builtin-disposable")
        self.assertEqual((row["enabled"], row["etag"]), (0, "e1"))
        self.assertEqual(database.count_entries("builtin-disposable"), 1)
        self.assertEqual(database.get_blocklist_source("builtin-urlhaus")["kind"], "url_host")
        database.add_blocklist_source("Links", "https://example.org/hosts", "url_host")
        _, _, indexes, _ = schema_of(database.DB_PATH)
        self.assertEqual(indexes["idx_blocklist_entries_value"], ["value"])
        # Cascade must hit the new table.
        database.delete_blocklist_source("builtin-disposable")
        self.assertEqual(database.count_entries("builtin-disposable"), 0)

    def test_v8_turns_patterns_into_one_rule(self):
        support.fresh_db()
        patterns = [{"field": "subject", "operator": "contains", "value": "deal"}]
        actions = [{"type": "move", "destination": "Promo"}]
        with database._db() as conn:
            conn.execute(
                "INSERT INTO presets (id, name, patterns, default_actions) VALUES ('mine', 'Mine', ?, ?)",
                (json.dumps(patterns), json.dumps(actions)))
            conn.commit()
            with database._transaction(conn):
                database._migrate_v7_to_v8(conn)
                database._migrate_v7_to_v8(conn)
        rules = json.loads(database.get_preset("mine")["rules"])
        self.assertEqual(rules, [{"name": "Mine", "match": "any", "conditions": patterns, "actions": actions,
                                  "continue_processing": False}])

    def test_v7_marks_scanned_folders_as_baselined(self):
        support.fresh_db()
        support.add_account("a1")
        support.add_account("a2")
        queue_email("a1", 1)
        database._flush(force=True)
        with database._db() as conn:
            conn.execute("INSERT INTO folder_state (account_id, folder, uidvalidity) VALUES ('a2', 'Spam', 5)")
            conn.commit()
            with database._transaction(conn):
                database._migrate_v6_to_v7(conn)
                database._migrate_v6_to_v7(conn)
        # Folders with mail or a stored UIDVALIDITY had their first scan.
        self.assertTrue(database.baseline_done("a1", "INBOX"))
        self.assertTrue(database.baseline_done("a2", "Spam"))
        self.assertFalse(database.baseline_done("a2", "INBOX"))
        database.mark_baseline_done("a2", "INBOX")
        self.assertTrue(database.baseline_done("a2", "INBOX"))

    def test_v9_moves_report_tokens_into_api_tokens(self):
        path = self.make_v1()
        database.DB_PATH = path
        with database._db() as conn:
            for version, migrate in database._MIGRATIONS:
                if version <= 8:
                    with database._transaction(conn):
                        migrate(conn)
                        database._set_version(conn, version)
            conn.execute("UPDATE accounts SET api_token_hash = ?, api_token_hint = 'abcd' WHERE id = 'a1'",
                         (database._token_hash("old-token-abcd"),))
            conn.commit()
        database.initialize()
        with database._db() as conn:
            rows = conn.execute("SELECT * FROM api_tokens").fetchall()
            # A second run adds nothing.
            with database._transaction(conn):
                self.assertEqual(database._migrate_api_tokens(conn), 0)
                database._apply_v9(conn)
        [row] = rows
        self.assertEqual((row["account_id"], row["scope"], row["hint"], row["revoked"]), ("a1", "report", "abcd", 0))
        from boxwatchr import sessions
        self.assertEqual(sessions.check("old-token-abcd", "report")["account_id"], "a1")

    def test_failed_step_rolls_back(self):
        path = self.make_v1()
        database.DB_PATH = path
        original = database._MIGRATIONS

        def broken(conn):
            conn.execute("ALTER TABLE emails ADD COLUMN half_done TEXT")
            raise sqlite3.OperationalError("boom")

        database._MIGRATIONS = original[:1] + [(3, broken)]
        try:
            with self.assertRaises(sqlite3.Error):
                database.initialize()
        finally:
            database._MIGRATIONS = original
        _, columns, _, version = schema_of(path)
        self.assertEqual(version, 2)
        self.assertNotIn("half_done", columns["emails"])
        self.assertIn("content_hash", columns["emails"])


class FlushTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")

    def test_insert_conflict_updates_content(self):
        first_id = queue_email("acct", 5, subject="old", spam_score=1.0, processed=0, uidvalidity=1)
        database._flush()
        queue_email("acct", 5, subject="new", spam_score=9.5, processed=1, processed_notes="second",
                    message_id="<m@x>", content_hash="h-new", uidvalidity=2, rule_matched='{"name": "R"}')
        database._flush()
        with database._db() as conn:
            rows = conn.execute("SELECT * FROM emails WHERE account_id = 'acct'").fetchall()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], first_id)
        self.assertEqual(row["subject"], "new")
        self.assertEqual(row["spam_score"], 9.5)
        self.assertEqual(row["processed"], 1)
        self.assertEqual(row["processed_notes"], "second")
        self.assertEqual(row["message_id"], "<m@x>")
        self.assertEqual(row["content_hash"], "h-new")
        self.assertEqual(row["uidvalidity"], 2)
        self.assertEqual(row["rule_matched"], '{"name": "R"}')

    def test_forced_flush_keeps_log_link(self):
        support.drain_logs()
        email_id = uuid.uuid4().hex[:12]
        database.set_processing(True)
        try:
            database.enqueue_log("INFO", "t", "about the email", support.now(), email_id=email_id)
            self.assertFalse(database._flush())
            self.assertTrue(database._flush(force=True))
            with database._db() as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM logs WHERE message = 'about the email'").fetchone())
            queue_email("acct", 9, email_id=email_id)
        finally:
            database.set_processing(False)
        database._flush()
        with database._db() as conn:
            row = conn.execute("SELECT email_id FROM logs WHERE message = 'about the email'").fetchone()
        self.assertEqual(row["email_id"], email_id)

    def test_update_writes_optional_fields(self):
        email_id = queue_email("acct", 3, spam_score=None, processed=0)
        database._flush()
        database.enqueue_email_update(email_id, None, [], processed=0, processed_at=support.now(),
                                      processed_notes="retry", spam_score=4.0, rspamd_action="no action",
                                      rspamd_symbols=["A"], retry_count=2)
        database._flush()
        with database._db() as conn:
            row = conn.execute("SELECT * FROM emails WHERE id = ?", (email_id,)).fetchone()
        self.assertEqual((row["spam_score"], row["rspamd_action"], row["retry_count"]), (4.0, "no action", 2))
        self.assertEqual(json.loads(row["rspamd_symbols"]), ["A"])


class _FailingConnection:
    """Raises on the nth email insert, everything else goes to the real connection."""

    def __init__(self, conn, fail_at):
        self._conn, self._fail_at, self._inserts = conn, fail_at, 0

    def execute(self, sql, *args):
        if sql is database._INSERT_EMAIL_SQL:
            self._inserts += 1
            if self._inserts == self._fail_at:
                raise sqlite3.OperationalError("disk I/O error")
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class FlushRollbackTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self._saved = (database.get_connection, database._flush_failures)

    def tearDown(self):
        database.get_connection, database._flush_failures = self._saved

    def test_failed_row_rolls_back_whole_batch(self):
        ids = [queue_email("acct", uid) for uid in (1, 2, 3)]
        real = database.get_connection
        database.get_connection = lambda: _FailingConnection(real(), 2)
        with self.assertLogs("boxwatchr.database", "ERROR"):
            database._flush()
        database.get_connection = real
        with database._db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM emails").fetchone()[0], 0)
        self.assertEqual([item["id"] for item in database._email_queue], ids)
        database._flush()
        with database._db() as conn:
            self.assertEqual({r["id"] for r in conn.execute("SELECT id FROM emails")}, set(ids))


class PruneTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self._saved = (config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS, database._PRUNE_BATCH, database._PRUNE_PAUSE)
        database._PRUNE_PAUSE = 0
        database._last_prune_time = 0.0
        self.old = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%d %H:%M:%S")

    def tearDown(self):
        (config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS,
         database._PRUNE_BATCH, database._PRUNE_PAUSE) = self._saved
        database.set_processing(False)

    def add_log(self, log_id, logged_at, email_id):
        with database._db() as conn:
            conn.execute("INSERT INTO logs VALUES (?, 'INFO', 't', 'msg', ?, ?)", (log_id, logged_at, email_id))
            conn.commit()

    def state(self):
        with database._db() as conn:
            ids = {r["id"] for r in conn.execute("SELECT id FROM emails")}
            logs = {r["id"]: r["email_id"] for r in conn.execute("SELECT id, email_id FROM logs WHERE id LIKE 'l_'")}
        return ids, logs

    def test_log_retention_keeps_email_records(self):
        old_id = queue_email("acct", 1, processed_at=self.old)
        new_id = queue_email("acct", 2)
        database._flush()
        self.add_log("l1", self.old, old_id)
        self.add_log("l2", support.now(), old_id)
        self.add_log("l3", support.now(), new_id)

        config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = 30, 0
        database._maybe_prune()
        ids, logs = self.state()
        self.assertEqual(ids, {old_id, new_id})
        self.assertEqual(logs, {"l2": old_id, "l3": new_id})

    def test_email_retention_deletes_in_batches(self):
        old_ids = [queue_email("acct", uid, processed_at=self.old) for uid in range(1, 6)]
        new_id = queue_email("acct", 9)
        database._flush()
        self.add_log("l1", support.now(), old_ids[0])
        self.add_log("l2", support.now(), old_ids[4])
        self.add_log("l3", support.now(), new_id)

        config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = 0, 30
        database._PRUNE_BATCH = 2
        transactions = []
        original = database._transaction

        def counting(conn):
            transactions.append(1)
            return original(conn)

        database._transaction = counting
        try:
            with self.assertLogs("boxwatchr.database", "INFO") as cm:
                database._maybe_prune()
        finally:
            database._transaction = original
        ids, logs = self.state()
        self.assertEqual(ids, {new_id})
        self.assertEqual(logs, {"l3": new_id})
        self.assertEqual(len(transactions), 3 + 2)  # plus one per lookup cache
        pruned = [m for m in cm.output if "Pruned" in m]
        self.assertEqual(len(pruned), 1)
        self.assertIn("5 email record(s) older than 30 days", pruned[0])

        # At most once per interval.
        queue_email("acct", 10, processed_at=self.old)
        database._flush()
        database._maybe_prune()
        self.assertEqual(len(self.state()[0]), 2)

    def test_lookup_caches_expire(self):
        config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = 0, 0
        with database._db() as conn:
            for key, at in (("old", self.old), ("new", support.now())):
                conn.execute("INSERT INTO domain_age (domain, checked_at) VALUES (?, ?)", (key, at))
                conn.execute("INSERT INTO hash_lookups (sha256, checked_at) VALUES (?, ?)", (key, at))
            conn.commit()
        database._maybe_prune()
        with database._db() as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT domain FROM domain_age")], ["new"])
            self.assertEqual([r[0] for r in conn.execute("SELECT sha256 FROM hash_lookups")], ["new"])

    def test_prune_waits_while_processing(self):
        queue_email("acct", 1, processed_at=self.old)
        database._flush()
        config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS = 30, 30
        database.set_processing(True)
        database._maybe_prune()
        self.assertEqual(len(self.state()[0]), 1)
        self.assertEqual(database._last_prune_time, 0.0)
        database.set_processing(False)
        database._maybe_prune()
        self.assertEqual(self.state()[0], set())

    def test_retry_locked(self):
        delay = database._LOCK_RETRY_DELAY
        database._LOCK_RETRY_DELAY = (0, 0)
        calls = []

        def flaky(fail):
            calls.append(1)
            if len(calls) <= fail:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        try:
            self.assertEqual(database.retry_locked(flaky, 2), "ok")
            self.assertEqual(len(calls), 3)
            calls.clear()
            with self.assertRaises(sqlite3.OperationalError):
                database.retry_locked(flaky, 99)
            self.assertEqual(len(calls), database._LOCK_RETRIES + 1)

            def broken():
                calls.append(1)
                raise sqlite3.OperationalError("no such table: x")

            calls.clear()
            with self.assertRaises(sqlite3.OperationalError):
                database.retry_locked(broken)
            self.assertEqual(len(calls), 1)
        finally:
            database._LOCK_RETRY_DELAY = delay

    def test_connection_waits_for_locks(self):
        with database._db() as conn:
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 30000)


class QueryTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")

    def test_unprocessed_filtered_by_folder(self):
        queue_email("acct", 1, processed=0, folder="INBOX")
        queue_email("acct", 2, processed=0, folder="Other")
        queue_email("acct", 3, processed=1, folder="INBOX")
        database._flush()
        rows = database.get_unprocessed_emails(account_id="acct", folder="INBOX")
        self.assertEqual([r["uid"] for r in rows], ["1"])
        self.assertEqual(len(database.get_unprocessed_emails(account_id="acct")), 2)

    def test_blocklist_hits(self):
        with database._db() as conn:
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind) VALUES ('d', 'Domains', 'u', 'domain')")
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind) VALUES ('s', 'Senders', 'u', 'sender')")
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind, enabled) VALUES ('off', 'Off', 'u', 'domain', 0)")
            conn.executemany("INSERT INTO blocklist_entries VALUES (?, ?)", [
                ("d", "example.com"), ("s", "bob@example.com"), ("off", "example.com"),
                # A sender-kind entry that looks like a domain must not count as a domain hit.
                ("s", "example.org"),
            ])
            conn.commit()
        hits = database.get_blocklist_hits(["a.example.com", "example.com", "com"], "bob@example.com")
        self.assertEqual(hits, {"domain": ["Domains"], "sender": ["Senders"]})
        self.assertEqual(database.get_blocklist_hits(["example.org", "org"], "x@example.org"), {"domain": [], "sender": []})
        self.assertEqual(database.get_blocklist_hits([], ""), {"domain": [], "sender": []})

        with database._db() as conn:
            conn.execute("DELETE FROM blocklist_sources WHERE id = 'd'")
            conn.commit()
            left = conn.execute("SELECT COUNT(*) FROM blocklist_entries WHERE source_id = 'd'").fetchone()[0]
        self.assertEqual(left, 0)

    def test_blocklist_source_crud(self):
        source_id = database.add_blocklist_source("Mine", "https://example.org/x.txt", "sender", 12)
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["kind"], row["refresh_hours"], row["built_in"], row["enabled"]), ("sender", 12, 0, 1))

        count = database.replace_blocklist_entries(
            source_id, ["a@x.example", "b@x.example"], support.now(), etag='"e1"', last_modified="lm")
        self.assertEqual(count, 2)
        database.record_blocklist_error(source_id, "boom")
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["entry_count"], row["etag"], row["last_status"], row["last_error"]),
                         (2, '"e1"', "error", "boom"))
        database.replace_blocklist_entries(source_id, ["c@x.example"], support.now())
        self.assertEqual(database.count_entries(source_id), 1)
        self.assertIsNone(database.get_blocklist_source(source_id)["last_error"])
        self.assertEqual(database.get_enabled_blocklist_values("sender"), ["c@x.example"])

        database.set_blocklist_source_enabled(source_id, False)
        self.assertEqual(database.get_enabled_blocklist_values("sender"), [])
        database.record_blocklist_not_modified(source_id, support.now())
        self.assertEqual(database.get_blocklist_source(source_id)["last_status"], "not modified")

        database.delete_blocklist_source(source_id)
        self.assertIsNone(database.get_blocklist_source(source_id))
        self.assertEqual(database.count_entries(source_id), 0)

    def test_update_email_uid_optional_fields(self):
        email_id = queue_email("acct", 4, uidvalidity=7)
        database._flush()
        database.update_email_uid(email_id, "9", account_id="other")
        self.assertEqual(database.get_email_by_uid("acct", "INBOX", 4)["id"], email_id)
        database.update_email_uid(email_id, "9", account_id="acct")
        row = database.get_email_by_uid("acct", "INBOX", 9)
        self.assertEqual((row["folder"], row["uidvalidity"]), ("INBOX", 7))
        database.update_email_uid(email_id, "10", folder="Junk", uidvalidity=8)
        row = database.get_email_by_uid("acct", "Junk", 10)
        self.assertEqual(row["uidvalidity"], 8)

    def test_sync_preset_rules_in_place(self):
        preset = database.get_preset("auth-spf-dkim")
        database.insert_rule("acct", "first", "all", "[]", "[]")
        self.assertEqual(database.sync_preset_rules("acct", preset, True), [])
        database.insert_rule("acct", "last", "all", "[]", "[]")
        rows = database.get_rules("acct")
        self.assertEqual([r["name"] for r in rows], [
            "first", "[Preset] SPF and DKIM both fail: Both fail, high score",
            "[Preset] SPF and DKIM both fail: Both fail", "last"])
        self.assertEqual([r["position"] for r in rows], [1, 2, 3, 4])
        self.assertEqual(json.loads(rows[1]["actions"]), [{"type": "move", "destination": "Junk"}])
        self.assertEqual((rows[1]["continue_processing"], rows[2]["continue_processing"]), (0, 1))
        mover = rows[1]
        database.update_rule(mover["id"], mover["name"], mover["match"], mover["conditions"], mover["actions"],
                             continue_processing=1, enabled=0)

        # The override only changes where moves go; the rest stays as the preset defines it.
        override = [{"type": "learn_spam"}, {"type": "move", "destination": "Spam"}]
        database.sync_preset_rules("acct", preset, True, json.dumps(override))
        rows = database.get_rules("acct")
        synced = rows[1]
        self.assertEqual((synced["id"], synced["continue_processing"], synced["enabled"]), (mover["id"], 1, 0))
        self.assertEqual(json.loads(synced["actions"]), [{"type": "move", "destination": "Spam"}])
        self.assertEqual(json.loads(rows[2]["actions"]), [{"type": "flag"}])
        # An old override that flags without moving means flag only.
        database.sync_preset_rules("acct", preset, True, json.dumps([{"type": "flag"}]))
        self.assertEqual(json.loads(database.get_rules("acct")[1]["actions"]), [{"type": "flag"}])
        # One that neither moves nor flags changes nothing.
        with self.assertLogs("boxwatchr.presets", "WARNING"):
            database.sync_preset_rules("acct", preset, True, json.dumps([{"type": "keep"}]))
        self.assertEqual(json.loads(database.get_rules("acct")[1]["actions"]), [{"type": "move", "destination": "Junk"}])

        database.sync_preset_rules("acct", preset, False)
        rows = database.get_rules("acct")
        self.assertEqual([(r["name"], r["position"]) for r in rows], [("first", 1), ("last", 2)])

    def test_api_token_and_report_settings(self):
        database.set_api_token("acct", "secret-token-1234")
        row = database.get_account("acct")
        self.assertEqual(row["api_token_hint"], "1234")
        self.assertNotIn("secret-token", row["api_token_hash"])
        from boxwatchr import sessions
        self.assertEqual(sessions.check("secret-token-1234", "report")["account_id"], "acct")
        self.assertIsNone(sessions.check("secret-token-123", "report"))
        self.assertIsNone(sessions.check("", "report"))
        # A report token made on the security page survives a new one from the account page.
        other_id, other = sessions.create_token("Thunderbird", "report", account_id="acct")
        database.set_api_token("acct", None)
        self.assertIsNone(sessions.check("secret-token-1234", "report"))
        self.assertIsNone(database.get_account("acct")["api_token_hint"])
        self.assertEqual(sessions.check(other, "report")["id"], other_id)

        self.assertIsNone(config.account_dict(database.get_account("acct"))["report_spam_folder"] or None)
        database.set_account_report_settings("acct", "Report", "", False)
        account = config.account_dict(database.get_account("acct"))
        self.assertEqual((account["report_spam_folder"], account["report_ham_folder"], account["report_blocklist"]),
                         ("Report", "", False))

        self.assertIsNone(database.get_report_state("acct", "Report"))
        database.set_report_state("acct", "Report", 5, 10)
        database.set_report_state("acct", "Report", 5, 12)
        self.assertEqual(database.get_report_state("acct", "Report"), (5, 12))
        database.delete_account("acct")
        self.assertIsNone(database.get_report_state("acct", "Report"))

    def test_v9_helpers(self):
        email_id = queue_email("acct", 1, sender="Bob@Bad.example", subject="Win a prize", enrich={"sender_is_new": True},
                               url_hosts=["evil.example"], attachment_hashes=["ab" * 32], list_id="news.example",
                               is_newsletter=1, quarantined_at=support.now(), quarantine_folder="Junk",
                               origin_folder="INBOX", shadow=1)
        database._flush()
        row = database.get_email(email_id)
        self.assertEqual(json.loads(row["enrich"]), {"sender_is_new": True})
        self.assertEqual((row["list_id"], row["is_newsletter"], row["shadow"]), ("news.example", 1, 1))
        self.assertEqual([r["id"] for r in database.get_quarantined("acct", query="PRIZE")], [email_id])
        self.assertEqual(database.get_quarantined("acct", folder="Spam"), [])
        for criteria in ({"domain": "bad.example"}, {"domain": "@BAD.example"}, {"url_host": "evil.example"},
                         {"sha256": "AB" * 32}, {"subject": "prize", "sender": "bob@bad.example"}):
            self.assertEqual([r["id"] for r in database.find_campaign_emails(**criteria)], [email_id], criteria)
        self.assertEqual(database.find_campaign_emails(domain="ad.example"), [])
        self.assertEqual(database.find_campaign_emails(), [])

        database.update_email_fields(email_id, quarantined_at=None, released_at="2026-01-01 00:00:00",
                                     history=[{"action": "release"}])
        row = database.get_email(email_id)
        self.assertIsNone(row["quarantined_at"])
        self.assertEqual(json.loads(row["history"]), [{"action": "release"}])
        with self.assertRaises(ValueError):
            database.update_email_fields(email_id, sender="x")

        database.set_keyword_state("acct", "INBOX", {0: "7 10", 3: "$Junk"})
        database.set_keyword_state("acct", "INBOX", {3: "", 4: "$NotJunk"})
        self.assertEqual(database.get_keyword_state("acct", "INBOX"), {0: "7 10", 4: "$NotJunk"})
        database.set_keyword_state("acct", "INBOX", {0: "8 1"}, replace=True)
        self.assertEqual(database.get_keyword_state("acct", "INBOX"), {0: "8 1"})

        job_id = database.insert_job("rescan", "acct", {"mode": "dry_run"})
        database.update_job(job_id, status="running", result={"would": []})
        self.assertEqual(database.requeue_interrupted_jobs(), 1)
        self.assertEqual(database.get_job(job_id)["status"], "queued")
        self.assertEqual([j["id"] for j in database.get_jobs(statuses=["queued"])], [job_id])

        database.delete_account("acct")
        self.assertEqual(database.get_keyword_state("acct", "INBOX"), {})
        self.assertIsNone(database.get_job(job_id))

    def test_delete_account_clears_folder_state(self):
        database.record_uidvalidity("acct", "INBOX", 42)
        database.delete_account("acct")
        with database._db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM folder_state").fetchone()[0], 0)

    def test_get_config_raises_on_error(self):
        database.DB_PATH = os.path.join(support.TMP_DIR, "missing-dir", "nope.db")
        with self.assertRaises(sqlite3.Error):
            database.get_config("anything", "x")



class CryptoTests(unittest.TestCase):
    def setUp(self):
        from boxwatchr import crypto
        self.crypto = crypto
        support.fresh_db()
        crypto._KEY_PATH = os.path.join(support.TMP_DIR, "key-%s" % uuid.uuid4().hex[:6])
        crypto._fernet = None
        crypto._key_missing = False

    def test_key_created_private_and_round_trips(self):
        token = self.crypto.encrypt_password("hunter2")
        self.assertEqual(os.stat(self.crypto._KEY_PATH).st_mode & 0o777, 0o600)
        self.assertEqual(self.crypto.decrypt_password(token), "hunter2")
        # Legacy plaintext still works until the next save.
        self.assertEqual(self.crypto.decrypt_password("plain-old"), "plain-old")

    def test_empty_key_file_names_the_file(self):
        open(self.crypto._KEY_PATH, "wb").close()
        with self.assertRaisesRegex(ValueError, self.crypto._KEY_PATH):
            self.crypto.encrypt_password("x")
        self.assertEqual([f for f in os.listdir(support.TMP_DIR) if f.startswith(".secret-")], [])

    def test_missing_key_with_stored_passwords_is_not_regenerated(self):
        token = self.crypto.encrypt_password("hunter2")
        support.add_account("acct", password=token)
        os.remove(self.crypto._KEY_PATH)
        self.crypto._fernet = None
        self.assertEqual(self.crypto.decrypt_password(token), "")
        self.assertTrue(self.crypto.key_missing())
        self.assertFalse(os.path.exists(self.crypto._KEY_PATH))
        with self.assertRaises(RuntimeError):
            self.crypto.encrypt_password("new")

    def test_any_stored_secret_keeps_the_key(self):
        from boxwatchr import config

        def execute(sql, params):
            with database.db_connection() as conn:
                conn.execute(sql, params)
                conn.commit()

        def oauth(token):
            support.add_account("o")
            execute("UPDATE accounts SET oauth_tokens = ? WHERE id = 'o'", (token,))

        cases = {
            "setting": lambda token: database.set_config("smtp_password", token),
            "oauth": oauth,
            "channel": lambda token: execute("INSERT INTO notifications (id, kind, config) VALUES ('n', 'ntfy', ?)",
                                             (json.dumps({"token": token}),)),
            "job": lambda token: database.insert_job("carddav_import", "acct", {"password": token}),
            "feed": lambda token: execute("UPDATE blocklist_sources SET auth_key = ? WHERE id = 'builtin-urlhaus'",
                                          (token,)),
        }
        for label, store in cases.items():
            with self.subTest(label):
                support.fresh_db()
                self.crypto._fernet = None
                store(self.crypto.encrypt_password("hunter2"))
                os.remove(self.crypto._KEY_PATH)
                self.crypto._fernet = None
                with self.assertRaises(RuntimeError):
                    self.crypto.encrypt_password("new")
                self.assertFalse(os.path.exists(self.crypto._KEY_PATH))
                self.crypto._key_missing = False
        self.assertEqual(config.get("smtp_password"), "")

    def test_token_from_another_key_is_not_used_as_password(self):
        token = self.crypto.encrypt_password("hunter2")
        os.remove(self.crypto._KEY_PATH)
        self.crypto._fernet = None
        self.crypto.encrypt_password("x")  # no stored passwords, so a new key is fine
        self.assertEqual(self.crypto.decrypt_password(token), "")


if __name__ == "__main__":
    unittest.main()
