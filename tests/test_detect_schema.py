"""The tables of the detection package, as the schema defines them.

make_db() gives the other detect tests a database that has them whatever
schema version database.py is at; the test checks the real schema has
every column the package reads or writes.
"""

import sqlite3
import unittest

import support
from boxwatchr import database

DDL = (
    "CREATE TABLE IF NOT EXISTS senders (account_id TEXT NOT NULL, address TEXT NOT NULL, domain TEXT,"
    " display_names TEXT NOT NULL DEFAULT '[]', first_seen TEXT, last_seen TEXT,"
    " count INTEGER NOT NULL DEFAULT 0, spam_count INTEGER NOT NULL DEFAULT 0, last_ip TEXT,"
    " PRIMARY KEY (account_id, address))",
    "CREATE TABLE IF NOT EXISTS trusted_senders (account_id TEXT NOT NULL, address TEXT NOT NULL, domain TEXT,"
    " display_name TEXT, source TEXT NOT NULL CHECK(source IN ('sent','carddav','manual')), added_at TEXT,"
    " PRIMARY KEY (account_id, address))",
    "CREATE TABLE IF NOT EXISTS sent_index (account_id TEXT NOT NULL, message_id TEXT NOT NULL, sent_at TEXT,"
    " recipients TEXT, PRIMARY KEY (account_id, message_id))",
    "CREATE TABLE IF NOT EXISTS domain_age (domain TEXT PRIMARY KEY, registered_at TEXT, checked_at TEXT,"
    " source TEXT, error TEXT)",
    "CREATE TABLE IF NOT EXISTS hash_lookups (sha256 TEXT PRIMARY KEY, verdict TEXT, source TEXT, detail TEXT,"
    " checked_at TEXT)",
)

USED_COLUMNS = {
    "senders": {"account_id", "address", "domain", "display_names", "first_seen", "last_seen", "count",
                "spam_count", "last_ip"},
    "trusted_senders": {"account_id", "address", "domain", "display_name", "source", "added_at"},
    "sent_index": {"account_id", "message_id", "sent_at", "recipients"},
    "domain_age": {"domain", "registered_at", "checked_at", "source", "error"},
    "hash_lookups": {"sha256", "verdict", "source", "detail", "checked_at"},
    "emails": {"account_id", "message_id"},
}


def make_db():
    path = support.fresh_db()
    with database.db_connection() as conn:
        for statement in DDL:
            conn.execute(statement)
        conn.commit()
    support.drain_logs()
    return path


class SchemaTests(unittest.TestCase):
    def test_tables_have_the_columns_detect_uses(self):
        make_db()
        with database.db_connection() as conn:
            for table, columns in USED_COLUMNS.items():
                found = {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)}
                self.assertTrue(columns <= found, "%s lacks %s" % (table, columns - found))

    def test_trusted_source_is_checked(self):
        make_db()
        with database.db_connection() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO trusted_senders (account_id, address, source) VALUES ('a', 'x@y.z', 'web')")


if __name__ == "__main__":
    unittest.main()
