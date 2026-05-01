"""Smoke test for the multi-account flusher fixes.

Run from the project root:
    python3 tests/smoke_flusher_fix.py

Covers:
1) set_processing is refcounted across threads
2) get_email_by_content_hash is scoped by account_id
3) The flusher tolerates per-row FK violations and keeps healthy rows
"""

import os
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

# Use a private temp dir for the test DB
_tmp_dir = tempfile.mkdtemp(prefix="boxwatchr-smoke-")
_db_path = os.path.join(_tmp_dir, "boxwatchr.db")

# Patch DB_PATH before any module touches it
from boxwatchr import database
database.DB_PATH = _db_path

failed = []

def assert_eq(actual, expected, label):
    if actual != expected:
        failed.append("%s: expected %r, got %r" % (label, expected, actual))
        print("FAIL", label, "expected", expected, "got", actual)
    else:
        print("OK  ", label)

def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# Set up schema
database.initialize()

# Two accounts
acct_a = "acct-aaaa"
acct_b = "acct-bbbb"
created = now()
with database._db() as conn:
    conn.execute(
        "INSERT INTO accounts (id, name, host, port, username, password, folder, poll_interval, tls_mode, created_at, enabled)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
        (acct_a, "A", "imap.example", 993, "a@example", "", "INBOX", 60, "ssl", created),
    )
    conn.execute(
        "INSERT INTO accounts (id, name, host, port, username, password, folder, poll_interval, tls_mode, created_at, enabled)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
        (acct_b, "B", "imap.example", 993, "b@example", "", "INBOX", 60, "ssl", created),
    )
    conn.commit()


# ----- Test 1: refcount in set_processing -----
print("\n[1] set_processing refcount")
database.set_processing(True)
database.set_processing(True)
database.set_processing(False)
with database._processing_lock:
    assert_eq(database._processing_count, 1, "two ups one down -> count=1")
database.set_processing(False)
with database._processing_lock:
    assert_eq(database._processing_count, 0, "balanced -> count=0")
# Underflow guard
database.set_processing(False)
with database._processing_lock:
    assert_eq(database._processing_count, 0, "underflow stays at 0")


# ----- Test 2: per-account dedup scoping -----
print("\n[2] dedup scope")
content_hash = "shared-hash-xxx"
processed_at = now()

with database._db() as conn:
    conn.execute(
        "INSERT INTO emails (id, account_id, uid, folder, sender, recipients, subject, date_received,"
        " message_size, spam_score, rule_matched, actions, history, raw_headers, attachments, processed,"
        " processed_at, processed_notes, message_id, rspamd_learned, content_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("email-A", acct_a, "100", "INBOX", "x@y", "z@y", "subj", processed_at,
         100, 0.0, None, "[]", "[]", "", "", 1, processed_at, "", None, None, content_hash),
    )
    conn.execute(
        "INSERT INTO emails (id, account_id, uid, folder, sender, recipients, subject, date_received,"
        " message_size, spam_score, rule_matched, actions, history, raw_headers, attachments, processed,"
        " processed_at, processed_notes, message_id, rspamd_learned, content_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("email-B", acct_b, "200", "INBOX", "x@y", "z@y", "subj", processed_at,
         100, 0.0, None, "[]", "[]", "", "", 1, processed_at, "", None, None, content_hash),
    )
    conn.commit()

scoped_a = database.get_email_by_content_hash(content_hash, account_id=acct_a)
scoped_b = database.get_email_by_content_hash(content_hash, account_id=acct_b)
unscoped = database.get_email_by_content_hash(content_hash)
assert_eq(scoped_a["id"], "email-A", "scoped query A returns A")
assert_eq(scoped_b["id"], "email-B", "scoped query B returns B")
assert unscoped is not None, "unscoped query still returns something"

# update_email_uid scoped should not touch the wrong row
database.update_email_uid("email-A", "999", account_id=acct_b)
with database._db() as conn:
    row = conn.execute("SELECT uid FROM emails WHERE id = ?", ("email-A",)).fetchone()
    assert_eq(row["uid"], "100", "scoped UID update on wrong account is a no-op")

database.update_email_uid("email-A", "555", account_id=acct_a)
with database._db() as conn:
    row = conn.execute("SELECT uid FROM emails WHERE id = ?", ("email-A",)).fetchone()
    assert_eq(row["uid"], "555", "scoped UID update on right account works")


# ----- Test 3: flusher tolerates FK violations -----
print("\n[3] flusher per-row FK tolerance")
ghost_account_id = "acct-does-not-exist"

# Queue: one healthy email (acct_a), one bad email (ghost account)
healthy_email_id = "email-healthy-" + uuid.uuid4().hex[:6]
bad_email_id = "email-bad-" + uuid.uuid4().hex[:6]

database.enqueue_email(
    uid="300",
    folder="INBOX",
    sender="ok@x",
    recipients="rcpt@x",
    subject="ok",
    date_received=now(),
    message_size=10,
    spam_score=0.0,
    rule_matched=None,
    actions="[]",
    raw_headers="",
    attachments="",
    processed=1,
    processed_at=now(),
    processed_notes="",
    email_id=healthy_email_id,
    history=[],
    message_id=None,
    rspamd_learned=None,
    account_id=acct_a,
    content_hash="hash-ok",
)
database.enqueue_email(
    uid="400",
    folder="INBOX",
    sender="bad@x",
    recipients="rcpt@x",
    subject="bad",
    date_received=now(),
    message_size=10,
    spam_score=0.0,
    rule_matched=None,
    actions="[]",
    raw_headers="",
    attachments="",
    processed=1,
    processed_at=now(),
    processed_notes="",
    email_id=bad_email_id,
    history=[],
    message_id=None,
    rspamd_learned=None,
    account_id=ghost_account_id,
    content_hash="hash-bad",
)

# Queue a log referencing a ghost email_id
database.enqueue_log("INFO", "smoke", "log without owner", now(), email_id="ghost-email-id")

# Drive one flush cycle directly (no thread)
database._flush()

with database._db() as conn:
    row_ok = conn.execute("SELECT id FROM emails WHERE id = ?", (healthy_email_id,)).fetchone()
    row_bad = conn.execute("SELECT id FROM emails WHERE id = ?", (bad_email_id,)).fetchone()
    log_row = conn.execute(
        "SELECT email_id FROM logs WHERE message = ?",
        ("log without owner",)
    ).fetchone()

assert_eq(row_ok is not None, True, "healthy email is committed")
assert_eq(row_bad is None, True, "bad email is dropped (FK violation)")
assert_eq(log_row is not None, True, "log row was inserted")
assert_eq(log_row["email_id"], None, "log email_id was detached on FK violation")
assert_eq(database._flush_failures, 0, "flush did not increment failure counter")


# ----- Result -----
print("\n=== SUMMARY ===")
if failed:
    print("FAILED:")
    for f in failed:
        print("  -", f)
    sys.exit(1)
print("All checks passed.")
