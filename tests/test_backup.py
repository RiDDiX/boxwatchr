import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import types
import unittest
from unittest import mock

import support
from boxwatchr import backup, config, crypto, database, sessions


def make_archive(path, manifest, members=None):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in [("manifest.json", json.dumps(manifest).encode())] + list((members or {}).items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


class BackupTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        self.tmp = tempfile.mkdtemp(dir=support.TMP_DIR)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.local_d = os.path.join(self.tmp, "rspamd", "local.d")
        self.maps = os.path.join(self.tmp, "rspamd", "maps")
        os.makedirs(self.local_d)
        os.makedirs(self.maps)
        with open(os.path.join(self.local_d, "actions.conf"), "w") as f:
            f.write("reject = 15;\n")
        with open(os.path.join(self.maps, "allow.map"), "w") as f:
            f.write("example.org\n")
        self.redis_dir = os.path.join(support.TMP_DIR, "redis")
        os.makedirs(self.redis_dir, exist_ok=True)
        with open(os.path.join(self.redis_dir, "dump.rdb"), "wb") as f:
            f.write(b"REDIS0011 original")
        crypto.encrypt_password("make sure the key exists")
        patches = [
            mock.patch.object(config, "RSPAMD_LOCAL_D", self.local_d),
            mock.patch.object(config, "RSPAMD_MAPS_DIR", self.maps),
            # No redis-cli here: the dump.rdb copy is used.
            mock.patch("boxwatchr.backup.shutil.which", lambda name: None),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        database.set_config("marker", "before")

    def archive(self, **kwargs):
        path = os.path.join(self.tmp, "backup.tar.gz")
        manifest = backup.create(path, **kwargs)
        with tarfile.open(path) as tar:
            names = tar.getnames()
        return path, manifest, names

    def test_create(self):
        path, manifest, names = self.archive()
        self.assertEqual(names[0], "manifest.json")
        self.assertIn("boxwatchr.db", names)
        self.assertIn("redis/dump.rdb", names)
        self.assertIn("rspamd/local.d/actions.conf", names)
        self.assertIn("rspamd/maps/allow.map", names)
        self.assertNotIn("secret.key", names)
        self.assertEqual(manifest["schema_version"], database.CURRENT_VERSION)
        self.assertEqual(manifest["bayes"], "copy")
        self.assertFalse(manifest["key_included"])
        self.assertFalse(os.path.exists(path + ".partial"))

        _path, manifest, names = self.archive(include_bayes=False, include_key=True)
        self.assertIn("secret.key", names)
        self.assertNotIn("redis/dump.rdb", names)
        self.assertTrue(manifest["key_included"])

    def test_round_trip(self):
        path, _manifest, _names = self.archive()
        database.set_config("marker", "after")
        with open(os.path.join(self.local_d, "actions.conf"), "w") as f:
            f.write("reject = 99;\n")
        with open(os.path.join(self.redis_dir, "dump.rdb"), "wb") as f:
            f.write(b"REDIS0011 changed")

        result = backup.restore(path)
        self.assertTrue(result["restart_required"])
        self.assertEqual(result["restored"], ["rspamd local.d", "rspamd maps", "database", "Bayes data"])
        self.assertEqual(database.get_config("marker"), "before")
        with open(os.path.join(self.local_d, "actions.conf")) as f:
            self.assertEqual(f.read(), "reject = 15;\n")
        with open(os.path.join(self.local_d + ".pre-restore", "actions.conf")) as f:
            self.assertEqual(f.read(), "reject = 99;\n")
        with open(os.path.join(self.redis_dir, "dump.rdb"), "rb") as f:
            self.assertEqual(f.read(), b"REDIS0011 original")
        with open(os.path.join(self.redis_dir, "dump.rdb.pre-restore"), "rb") as f:
            self.assertEqual(f.read(), b"REDIS0011 changed")
        # The database before the restore is kept.
        conn = database.sqlite3.connect(database.DB_PATH + ".pre-restore")
        try:
            self.assertEqual(conn.execute("SELECT value FROM config WHERE key = 'marker'").fetchone()[0], "after")
        finally:
            conn.close()
        self.assertTrue(any("encryption key" in note for note in result["notes"]))

    def test_archive_signs_nobody_in(self):
        database.set_config("session_secret", "s" * 64)
        database.set_config("setup_token", "t" * 32)
        sessions.create(types.SimpleNamespace(remote_addr="192.0.2.1", headers={}))
        path, _manifest, _names = self.archive()
        with tarfile.open(path) as tar:
            data = tar.extractfile("boxwatchr.db").read()
        copy = os.path.join(self.tmp, "copy.db")
        with open(copy, "wb") as f:
            f.write(data)
        conn = database.sqlite3.connect(copy)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
            values = dict(conn.execute("SELECT key, value FROM config WHERE key IN ('session_secret', 'setup_token')"))
        finally:
            conn.close()
        self.assertEqual(values, {"session_secret": "", "setup_token": ""})
        self.assertNotIn(b"s" * 64, data)
        # The live database keeps them.
        self.assertEqual(len(sessions.list()), 1)
        self.assertEqual(database.get_config("session_secret"), "s" * 64)

        # A restore starts a new session secret, so every old cookie is void after the restart.
        backup.restore(path)
        secret = database.get_config("session_secret")
        self.assertEqual(len(secret), 64)
        self.assertNotEqual(secret, "s" * 64)
        self.assertEqual(sessions.list(), [])

    def test_restore_checks_sizes_and_names_first(self):
        copy = os.path.join(self.tmp, "copy.db")
        backup._copy_db(database.DB_PATH, copy)
        with open(copy, "rb") as f:
            db_bytes = f.read()
        manifest = {"app": "boxwatchr", "format": 1, "schema_version": database.CURRENT_VERSION}
        path = os.path.join(self.tmp, "big.tar.gz")
        make_archive(path, manifest, {"boxwatchr.db": db_bytes})
        with mock.patch.object(backup, "MAX_UNPACKED", len(db_bytes) // 2):
            with self.assertRaises(backup.BackupError):
                backup.restore(path)
        make_archive(path, manifest, {"boxwatchr.db": db_bytes, "rspamd/maps/sub/x.map": b"x"})
        with self.assertRaises(backup.BackupError):
            backup.restore(path)
        self.assertEqual(database.get_config("marker"), "before")
        self.assertFalse(os.path.exists(database.DB_PATH + ".pre-restore"))

    def test_restore_key(self):
        path, _manifest, _names = self.archive(include_key=True)
        with open(crypto._KEY_PATH, "rb") as f:
            key = f.read()
        result = backup.restore(path)
        self.assertIn("encryption key", result["restored"])
        with open(crypto._KEY_PATH, "rb") as f:
            self.assertEqual(f.read(), key)
        self.assertEqual(os.stat(crypto._KEY_PATH).st_mode & 0o777, 0o600)
        self.assertTrue(os.path.exists(crypto._KEY_PATH + ".pre-restore"))

    def test_rejects_bad_archives(self):
        copy = os.path.join(self.tmp, "copy.db")
        backup._copy_db(database.DB_PATH, copy)
        with open(copy, "rb") as f:
            db_bytes = f.read()
        good = {"app": "boxwatchr", "format": 1, "schema_version": database.CURRENT_VERSION}
        cases = {
            "newer": (dict(good, schema_version=database.CURRENT_VERSION + 1), {"boxwatchr.db": db_bytes}),
            "foreign": (dict(good, app="other"), {"boxwatchr.db": db_bytes}),
            "no db": (good, {}),
            "broken db": (good, {"boxwatchr.db": b"not a database" * 100}),
            "mismatch": (dict(good, schema_version=1), {"boxwatchr.db": db_bytes}),
            "traversal": (good, {"../escape.txt": b"x", "boxwatchr.db": db_bytes}),
        }
        database.set_config("marker", "untouched")
        for label, (manifest, members) in cases.items():
            with self.subTest(label):
                path = os.path.join(self.tmp, "bad.tar.gz")
                make_archive(path, manifest, members)
                with self.assertRaises(backup.BackupError):
                    backup.restore(path)
        garbage = os.path.join(self.tmp, "garbage.tar.gz")
        with open(garbage, "wb") as f:
            f.write(b"no tar")
        with self.assertRaises(backup.BackupError):
            backup.restore(garbage)
        self.assertEqual(database.get_config("marker"), "untouched")
        self.assertFalse(os.path.exists(database.DB_PATH + ".pre-restore"))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.tmp), "escape.txt")))

    def test_failed_file_step_leaves_the_old_state(self):
        path, _manifest, _names = self.archive(include_key=True)
        database.set_config("marker", "after")
        with open(crypto._KEY_PATH, "rb") as f:
            key = f.read()
        with open(os.path.join(self.local_d, "actions.conf"), "w") as f:
            f.write("reject = 99;\n")
        with open(database.DB_PATH, "rb") as f:
            db_bytes = f.read()

        original = shutil.copyfile

        def fail_maps(source, target, *args, **kwargs):
            if target.startswith(self.maps):
                raise OSError(28, "No space left on device")
            return original(source, target, *args, **kwargs)

        with mock.patch("boxwatchr.backup.shutil.copyfile", fail_maps), self.assertRaises(backup.BackupError):
            backup.restore(path)
        with open(database.DB_PATH, "rb") as f:
            self.assertEqual(f.read(), db_bytes)
        self.assertEqual(database.get_config("marker"), "after")
        with open(os.path.join(self.local_d, "actions.conf")) as f:
            self.assertEqual(f.read(), "reject = 99;\n")
        with open(crypto._KEY_PATH, "rb") as f:
            self.assertEqual(f.read(), key)

        copy_db = backup._copy_db

        def fail_db(source, target):
            copy_db(source, target)
            if target == database.DB_PATH and not source.endswith(".pre-restore"):
                raise sqlite3.OperationalError("disk I/O error")

        with mock.patch("boxwatchr.backup._copy_db", fail_db), \
                self.assertRaisesRegex(backup.BackupError, "nothing was changed"):
            backup.restore(path)
        self.assertEqual(database.get_config("marker"), "after")
        with open(crypto._KEY_PATH, "rb") as f:
            self.assertEqual(f.read(), key)

    @unittest.skipIf(os.name != "posix", "POSIX file modes")
    def test_backup_files_are_private(self):
        path, _manifest, _names = self.archive(include_key=True)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        from boxwatchr import rescan
        folder = os.path.join(config.DATA_DIR, "backups")
        os.makedirs(folder, exist_ok=True)
        stale = os.path.join(folder, "boxwatchr-20200101-000000.tar.gz.partial")
        with open(stale, "w") as f:
            f.write("half")
        os.utime(stale, (0, 0))
        result = rescan._run_backup(types.SimpleNamespace(params={}))
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(result["path"]).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(stale))

    def test_redis_not_writable_is_staged(self):
        path, _manifest, _names = self.archive()

        def refuse(source, target, mode=None):
            if target.endswith("dump.rdb"):
                raise PermissionError(13, "Permission denied")
            return original(source, target, mode)

        original = backup._replace_file
        with mock.patch.object(backup, "_replace_file", refuse):
            result = backup.restore(path)
        self.assertNotIn("Bayes data", result["restored"])
        self.assertTrue(os.path.exists(os.path.join(support.TMP_DIR, "restore", "dump.rdb")))
        self.assertTrue(any("data/restore/dump.rdb" in note for note in result["notes"]))


if __name__ == "__main__":
    unittest.main()
