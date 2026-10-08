"""Shared setup for the tests: a private temp data dir and database.

Import this before any boxwatchr module so config.DATA_DIR (and with it
the DB path, key path and tldextract cache) points at the temp dir.
"""

import atexit
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

TMP_DIR = tempfile.mkdtemp(prefix="boxwatchr-test-")
atexit.register(shutil.rmtree, TMP_DIR, ignore_errors=True)

from boxwatchr import config  # noqa: E402

config.DATA_DIR = TMP_DIR
config.LOG_LEVEL = "CRITICAL"

from boxwatchr import database  # noqa: E402

database.DB_PATH = os.path.join(TMP_DIR, "boxwatchr.db")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def fresh_db():
    """Point the database at a new file with the current schema and empty queues."""
    database.DB_PATH = os.path.join(TMP_DIR, "db-%s.db" % uuid.uuid4().hex[:8])
    database.initialize()
    with database._queue_lock:
        database._email_queue.clear()
        database._log_queue.clear()
        database._email_update_queue.clear()
    with database._processing_lock:
        database._processing_count = 0
    database._flush_failures = 0
    return database.DB_PATH


def add_account(account_id, name=None, folder="INBOX", password=""):
    with database._db() as conn:
        conn.execute(
            "INSERT INTO accounts (id, name, host, port, username, password, folder, poll_interval, tls_mode, created_at, enabled)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
            (account_id, name or account_id, "imap.example", 993, "user", password, folder, 60, "ssl", now()),
        )
        conn.commit()


def account_dict(account_id, name=None, folder="INBOX", password="secret"):  # noqa: S107 - test fixture
    return {
        "id": account_id,
        "name": name or account_id,
        "host": "imap.example",
        "port": 993,
        "username": "user",
        "password": password,
        "folder": folder,
        "poll_interval": 60,
        "tls_mode": "ssl",
        "enabled": 1,
    }


def drain_logs():
    # Logs pile up in the queue during tests; they only matter where a test
    # checks them explicitly.
    with database._queue_lock:
        database._log_queue.clear()
