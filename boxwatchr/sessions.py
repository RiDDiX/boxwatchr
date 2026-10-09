"""Server-side dashboard sessions and API tokens.

The Flask session only carries the session id (sid); the sessions table
says whether it is still valid, so a session can be revoked from the
security page. The table keeps only the SHA-256 of each sid, so a copy of
the database (a backup) holds nothing that signs anyone in. API tokens
are stored as SHA-256 hashes with a scope:
report covers /api/report, read the stats and search APIs, admin
everything under /api/.
"""

import hashlib
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from boxwatchr import database
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.sessions")

MAX_AGE = timedelta(days=30)
# last_seen_at is written at most this often per session.
TOUCH_INTERVAL = timedelta(minutes=1)
SCOPES = ("report", "read", "admin")


def _ts(at):
    return at.strftime("%Y-%m-%d %H:%M:%S")


def _now():
    return datetime.now(timezone.utc)


def key(sid):
    """The sessions.id of a session id."""
    return _hash(sid)


def create(request):
    """New session row for a Flask request; returns the sid for the cookie."""
    sid = secrets.token_urlsafe(32)
    now = _ts(_now())
    with database.db_connection() as conn:
        conn.execute(
            "INSERT INTO sessions (id, created_at, last_seen_at, ip, user_agent, revoked) VALUES (?, ?, ?, ?, ?, 0)",
            (key(sid), now, now, request.remote_addr or "", (request.headers.get("User-Agent") or "")[:300]),
        )
        conn.execute("DELETE FROM sessions WHERE last_seen_at < ?", (_ts(_now() - MAX_AGE),))
        conn.commit()
    return sid


def is_valid(sid):
    if not sid:
        return False
    with database.db_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM sessions WHERE id = ? AND revoked = 0 AND last_seen_at >= ?",
            (key(sid), _ts(_now() - MAX_AGE)),
        ).fetchone()
    return row is not None


def touch(sid):
    if not sid:
        return
    now = _now()
    try:
        with database.db_connection() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?",
                (_ts(now), key(sid), _ts(now - TOUCH_INTERVAL)),
            )
            conn.commit()
    except sqlite3.OperationalError as e:
        # A busy database must not fail the page.
        logger.debug("Could not update a session: %s", e)


def revoke(sid):
    revoke_id(key(sid))


def revoke_id(row_id):
    """Revoke by the sessions.id of a row from list()."""
    with database.db_connection() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (row_id,))
        conn.commit()


def list():
    """Active sessions, most recently used first. id is the stored hash."""
    with database.db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM sessions WHERE revoked = 0 AND last_seen_at >= ? ORDER BY last_seen_at DESC",
            (_ts(_now() - MAX_AGE),),
        ).fetchall()
    return [dict(row) for row in rows]


def cleanup():
    """Drop sessions unused for MAX_AGE. Returns the number removed."""
    with database.db_connection() as conn:
        count = conn.execute("DELETE FROM sessions WHERE last_seen_at < ?", (_ts(_now() - MAX_AGE),)).rowcount
        conn.commit()
    return count


# ---------------------------------------------------------------------------
# API tokens
# ---------------------------------------------------------------------------

def _hash(token):
    # same hash as the old per-account tokens, so migrated rows match
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token(name, scope, account_id=None):
    """Store a new token and return (id, token). The token is shown once."""
    if scope not in SCOPES:
        raise ValueError("unknown scope: %r" % scope)
    token = secrets.token_urlsafe(32)
    token_id = str(uuid.uuid4())
    with database.db_connection() as conn:
        conn.execute(
            "INSERT INTO api_tokens (id, account_id, name, scope, token_hash, hint, created_at, last_used_at, revoked)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0)",
            (token_id, account_id, (name or "").strip()[:100], scope, _hash(token), token[-4:], _ts(_now())),
        )
        conn.commit()
    return token_id, token


def list_tokens(account_id=None):
    """Tokens that are not revoked, all of them or those of one account."""
    sql = "SELECT id, account_id, name, scope, hint, created_at, last_used_at FROM api_tokens WHERE revoked = 0"
    params = ()
    if account_id is not None:
        sql += " AND account_id = ?"
        params = (account_id,)
    with database.db_connection() as conn:
        rows = conn.execute(sql + " ORDER BY created_at", params).fetchall()
    return [dict(row) for row in rows]


def revoke_token(token_id):
    with database.db_connection() as conn:
        conn.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ?", (token_id,))
        conn.commit()


def delete_token(token_id):
    with database.db_connection() as conn:
        conn.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
        conn.commit()


def check(token, scope):
    """The token row (as a dict) when token is valid for scope, else None.
    An admin token passes every scope."""
    if not token or scope not in SCOPES:
        return None
    with database.db_connection() as conn:
        row = conn.execute(
            "SELECT * FROM api_tokens WHERE token_hash = ? AND revoked = 0", (_hash(token),)
        ).fetchone()
        if row is None or row["scope"] not in (scope, "admin"):
            return None
        try:
            conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (_ts(_now()), row["id"]))
            conn.commit()
        except sqlite3.OperationalError as e:
            logger.debug("Could not update last use of token %s: %s", row["id"], e)
    return dict(row)
