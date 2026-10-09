import hashlib
import unittest
from datetime import datetime, timedelta, timezone

import support
from boxwatchr import database, sessions

V9_TABLES = [
    """CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_seen_at TEXT, ip TEXT, user_agent TEXT,
        revoked INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY, account_id TEXT, name TEXT NOT NULL DEFAULT '',
        scope TEXT NOT NULL CHECK(scope IN ('report','read','admin')), token_hash TEXT NOT NULL, hint TEXT,
        created_at TEXT NOT NULL, last_used_at TEXT, revoked INTEGER NOT NULL DEFAULT 0)""",
]


class FakeRequest:
    remote_addr = "192.0.2.7"
    headers = {"User-Agent": "Firefox/140"}


def ago(**kwargs):
    return (datetime.now(timezone.utc) - timedelta(**kwargs)).strftime("%Y-%m-%d %H:%M:%S")


def set_last_seen(sid, value):
    with database.db_connection() as conn:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (value, sessions.key(sid)))
        conn.commit()


def last_seen(sid):
    with database.db_connection() as conn:
        return conn.execute("SELECT last_seen_at FROM sessions WHERE id = ?", (sessions.key(sid),)).fetchone()[0]


class SessionTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        with database.db_connection() as conn:
            for statement in V9_TABLES:
                conn.execute(statement)
            conn.commit()

    def test_create_valid_revoke(self):
        sid = sessions.create(FakeRequest())
        self.assertTrue(sessions.is_valid(sid))
        self.assertFalse(sessions.is_valid("unknown"))
        self.assertFalse(sessions.is_valid(None))
        listed = sessions.list()
        # Only the hash is stored: a copy of the table signs nobody in.
        self.assertEqual([s["id"] for s in listed], [hashlib.sha256(sid.encode()).hexdigest()])
        with database.db_connection() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone())
        self.assertEqual(listed[0]["ip"], "192.0.2.7")
        self.assertEqual(listed[0]["user_agent"], "Firefox/140")
        sessions.revoke(sid)
        self.assertFalse(sessions.is_valid(sid))
        self.assertEqual(sessions.list(), [])

    def test_expiry_and_cleanup(self):
        old = sessions.create(FakeRequest())
        fresh = sessions.create(FakeRequest())
        set_last_seen(old, ago(days=31))
        self.assertFalse(sessions.is_valid(old))
        self.assertTrue(sessions.is_valid(fresh))
        self.assertEqual(sessions.cleanup(), 1)
        self.assertEqual(sessions.cleanup(), 0)

    def test_create_drops_expired_rows(self):
        old = sessions.create(FakeRequest())
        set_last_seen(old, ago(days=40))
        sessions.create(FakeRequest())
        with database.db_connection() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sessions.key(old),)).fetchone())

    def test_touch_is_throttled(self):
        sid = sessions.create(FakeRequest())
        recent = ago(seconds=10)
        set_last_seen(sid, recent)
        sessions.touch(sid)
        self.assertEqual(last_seen(sid), recent)
        set_last_seen(sid, ago(minutes=5))
        sessions.touch(sid)
        self.assertGreater(last_seen(sid), ago(seconds=30))
        sessions.touch(None)


class TokenTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        with database.db_connection() as conn:
            for statement in V9_TABLES:
                conn.execute(statement)
            conn.commit()

    def test_scopes(self):
        _rid, report = sessions.create_token("Thunderbird", "report", account_id="acc1")
        _did, read = sessions.create_token("Grafana", "read")
        _aid, admin = sessions.create_token("Script", "admin")
        self.assertEqual(sessions.check(report, "report")["account_id"], "acc1")
        self.assertIsNone(sessions.check(report, "read"))
        self.assertIsNone(sessions.check(read, "report"))
        self.assertIsNotNone(sessions.check(read, "read"))
        for scope in sessions.SCOPES:
            self.assertIsNotNone(sessions.check(admin, scope))
        self.assertIsNone(sessions.check(admin, "everything"))
        self.assertIsNone(sessions.check("wrong", "read"))
        self.assertIsNone(sessions.check("", "read"))
        with self.assertRaises(ValueError):
            sessions.create_token("x", "root")

    def test_list_revoke_delete_and_storage(self):
        token_id, token = sessions.create_token("Thunderbird", "report", account_id="acc1")
        other_id, _other = sessions.create_token("Global", "read")
        with database.db_connection() as conn:
            row = conn.execute("SELECT token_hash, hint FROM api_tokens WHERE id = ?", (token_id,)).fetchone()
        self.assertNotEqual(row["token_hash"], token)
        # Tokens migrated from the v8 account columns keep matching.
        self.assertEqual(row["token_hash"], database._token_hash(token))
        self.assertEqual(row["hint"], token[-4:])

        self.assertEqual([t["id"] for t in sessions.list_tokens("acc1")], [token_id])
        self.assertEqual(len(sessions.list_tokens()), 2)
        self.assertNotIn("token_hash", sessions.list_tokens()[0])

        self.assertIsNone(sessions.list_tokens("acc1")[0]["last_used_at"])
        sessions.check(token, "report")
        self.assertIsNotNone(sessions.list_tokens("acc1")[0]["last_used_at"])

        sessions.revoke_token(token_id)
        self.assertIsNone(sessions.check(token, "report"))
        self.assertEqual(sessions.list_tokens("acc1"), [])
        sessions.delete_token(other_id)
        self.assertEqual(sessions.list_tokens(), [])


if __name__ == "__main__":
    unittest.main()
