"""Backup and restore of the boxwatchr state as one .tar.gz.

The archive holds boxwatchr.db (a consistent copy through the sqlite
backup API), redis/dump.rdb with the Bayes data, config/rspamd local.d
and maps as rspamd/local.d and rspamd/maps, manifest.json, and
secret.key only when asked for: with the key, the archive opens every
stored password. The copy has no dashboard sessions, session secret or
setup token, so the archive alone signs nobody in.

restore() keeps a .pre-restore copy of everything it replaces and starts
a new session secret. The running process still holds the old state, so
boxwatchr has to be restarted afterwards (supervisor.restart("boxwatchr")).
"""

import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone

from boxwatchr import __version__, config, crypto, database
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.backup")

FORMAT = 1
REDIS_TIMEOUT = 120
PRE_RESTORE = ".pre-restore"
MAX_UNPACKED = 2 * 1024 ** 3
_MEMBER_RE = re.compile(r"(manifest\.json|boxwatchr\.db|secret\.key|redis/dump\.rdb|rspamd/(local\.d|maps)/[^/]+)")
_DIRS = {"redis", "rspamd", "rspamd/local.d", "rspamd/maps"}


class BackupError(Exception):
    pass


def _rspamd_dirs():
    return {"local.d": config.RSPAMD_LOCAL_D, "maps": config.RSPAMD_MAPS_DIR}


def _redis_dir():
    return os.path.join(config.DATA_DIR, "redis")


def _copy_db(source, target):
    src = sqlite3.connect(source)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _scrub(path):
    """Drop what lets a copy of the database sign in to the dashboard."""
    conn = sqlite3.connect(path)
    try:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sessions'").fetchone():
            conn.execute("DELETE FROM sessions")
        conn.execute("UPDATE config SET value = '' WHERE key IN ('session_secret', 'setup_token')")
        conn.commit()
        # Deleted rows stay in free pages until VACUUM.
        conn.execute("VACUUM")
    finally:
        conn.close()


def _schema_version(path):
    conn = sqlite3.connect(path)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def _redis_dump(target):
    """Write the Bayes data to target. Returns how ("redis-cli" or "copy"), or None."""
    if shutil.which("redis-cli"):
        try:
            proc = subprocess.run(
                ["redis-cli", "-h", "127.0.0.1", "-p", "6379", "--rdb", target],
                capture_output=True, text=True, timeout=REDIS_TIMEOUT,
            )
            if proc.returncode == 0 and os.path.getsize(target) > 0:
                return "redis-cli"
            logger.warning("redis-cli --rdb failed: %s", (proc.stderr or proc.stdout).strip()[-300:])
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.warning("redis-cli --rdb failed: %s", e)
    # Without redis-cli the last snapshot redis saved (save 60 1) has to do.
    try:
        shutil.copyfile(os.path.join(_redis_dir(), "dump.rdb"), target)
        return "copy"
    except OSError as e:
        logger.warning("The backup has no Bayes data: %s", e)
        return None


def create(path, include_bayes=True, include_key=False):
    """Write a backup archive to path. Returns its manifest."""
    with tempfile.TemporaryDirectory(prefix="boxwatchr-backup-") as tmp:
        db_copy = os.path.join(tmp, "boxwatchr.db")
        _copy_db(database.DB_PATH, db_copy)
        _scrub(db_copy)
        files = {"boxwatchr.db": db_copy}

        bayes = None
        if include_bayes:
            rdb = os.path.join(tmp, "dump.rdb")
            bayes = _redis_dump(rdb)
            if bayes:
                files["redis/dump.rdb"] = rdb
        if include_key and os.path.isfile(crypto._KEY_PATH):
            files["secret.key"] = crypto._KEY_PATH
        for name, directory in _rspamd_dirs().items():
            if os.path.isdir(directory):
                for entry in sorted(os.listdir(directory)):
                    full = os.path.join(directory, entry)
                    if os.path.isfile(full) and not os.path.islink(full):
                        files["rspamd/%s/%s" % (name, entry)] = full

        manifest = {
            "app": "boxwatchr",
            "format": FORMAT,
            "version": __version__,
            "schema_version": _schema_version(db_copy),
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "bayes": bayes,
            "key_included": "secret.key" in files,
            "sqlite_version": sqlite3.sqlite_version,
            "python_version": platform.python_version(),
            "files": sorted(files),
        }
        manifest_path = os.path.join(tmp, "manifest.json")
        with open(manifest_path, "w") as f:
            json.dump(manifest, f, indent=2)

        partial = path + ".partial"
        with tarfile.open(partial, "w:gz") as tar:
            tar.add(manifest_path, arcname="manifest.json")
            for arcname, source in sorted(files.items()):
                tar.add(source, arcname=arcname, recursive=False)
        os.chmod(partial, 0o600)
        os.replace(partial, path)
    logger.info("Backup written to %s (%d file(s), schema v%s)", path, len(files), manifest["schema_version"])
    return manifest


def _read(path, tmp):
    try:
        with tarfile.open(path, "r:gz") as tar:
            members = tar.getmembers()
            if sum(max(m.size, 0) for m in members) > MAX_UNPACKED:
                raise BackupError("The backup unpacks to more than %s GB." % (MAX_UNPACKED // 1024 ** 3))
            # Only the files a backup has, checked before anything is
            # written; the data filter also refuses links leaving tmp.
            wanted = []
            for member in members:
                name = member.name.rstrip("/")
                if member.isdir() and name in _DIRS:
                    continue
                if not (member.isfile() and _MEMBER_RE.fullmatch(name)):
                    raise BackupError("This is not a boxwatchr backup: unexpected entry %r." % member.name[:200])
                wanted.append(member)
            tar.extractall(tmp, members=wanted, filter="data")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise BackupError("This is not a boxwatchr backup: %s" % e) from e
    try:
        with open(os.path.join(tmp, "manifest.json")) as f:
            manifest = json.load(f)
    except (OSError, ValueError) as e:
        raise BackupError("The backup has no readable manifest.json.") from e
    if not isinstance(manifest, dict) or manifest.get("app") != "boxwatchr" or manifest.get("format") != FORMAT:
        raise BackupError("This is not a boxwatchr backup, or one of an unknown format.")
    schema = manifest.get("schema_version")
    if not isinstance(schema, int) or schema < 1:
        raise BackupError("The backup manifest has no schema version.")
    if schema > database.CURRENT_VERSION:
        raise BackupError(
            "The backup is from a newer boxwatchr (schema v%s, this one supports v%s). Update first."
            % (schema, database.CURRENT_VERSION))
    db = os.path.join(tmp, "boxwatchr.db")
    if not os.path.isfile(db):
        raise BackupError("The backup has no database.")
    try:
        conn = sqlite3.connect(db)
        try:
            check = conn.execute("PRAGMA quick_check").fetchone()[0]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error as e:
        raise BackupError("The database in the backup cannot be read: %s" % e) from e
    if check != "ok" or version != schema:
        raise BackupError("The database in the backup is damaged or does not match its manifest.")
    return manifest


def _replace_file(source, target, mode=None):
    if os.path.exists(target):
        shutil.copy2(target, target + PRE_RESTORE)
    partial = target + ".partial"
    shutil.copyfile(source, partial)
    if mode is not None:
        os.chmod(partial, mode)
    os.replace(partial, target)


def _restore_redis(source, notes):
    target = os.path.join(_redis_dir(), "dump.rdb")
    try:
        _replace_file(source, target)
    except OSError as e:
        staged_dir = os.path.join(config.DATA_DIR, "restore")
        os.makedirs(staged_dir, exist_ok=True)
        shutil.copyfile(source, os.path.join(staged_dir, "dump.rdb"))
        logger.warning("Could not write %s: %s", target, e)
        notes.append(
            "The Bayes data could not be written to data/redis (%s). It is saved as data/restore/dump.rdb "
            "and loaded at the next container start: restart the container." % e.strerror)
        return False
    # Redis writes its own data over dump.rdb when it shuts down normally;
    # NOSAVE keeps the restored file, and supervisord starts redis again.
    if shutil.which("redis-cli"):
        try:
            subprocess.run(["redis-cli", "-h", "127.0.0.1", "-p", "6379", "SHUTDOWN", "NOSAVE"],
                           capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            notes.append("Restart redis to load the restored Bayes data (%s)." % e)
    else:
        notes.append("Restart the container to load the restored Bayes data.")
    return True


def restore(path):
    """Restore a backup archive. Raises BackupError when the archive is not
    usable, before anything is changed, or when writing it fails (the files
    written so far are put back). Returns {"manifest", "restored",
    "notes", "restart_required"}."""
    notes = []
    restored = []
    with tempfile.TemporaryDirectory(prefix="boxwatchr-restore-") as tmp:
        manifest = _read(path, tmp)

        # Older backups still carry sessions and the session secret: drop
        # them and sign everyone out with a new secret after the restart.
        restored_db = os.path.join(tmp, "boxwatchr.db")
        _scrub(restored_db)
        conn = sqlite3.connect(restored_db)
        try:
            conn.execute("INSERT INTO config (key, value) VALUES ('session_secret', ?)"
                         " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (secrets.token_hex(32),))
            conn.commit()
        finally:
            conn.close()

        # On failure every file written so far is put back from its .pre-restore copy.
        written = []  # (target, its .pre-restore copy or None when it is new)
        try:
            db_existed = os.path.exists(database.DB_PATH)
            if db_existed:
                _copy_db(database.DB_PATH, database.DB_PATH + PRE_RESTORE)

            key = os.path.join(tmp, "secret.key")
            if os.path.isfile(key):
                existed = os.path.exists(crypto._KEY_PATH)
                _replace_file(key, crypto._KEY_PATH, mode=0o600)
                written.append((crypto._KEY_PATH, crypto._KEY_PATH + PRE_RESTORE if existed else None))
                restored.append("encryption key")
            elif manifest.get("key_included") is False:
                notes.append("The backup has no encryption key. Stored passwords only work if this "
                             "installation has the key the backup was made with; otherwise enter them again.")

            for name, directory in _rspamd_dirs().items():
                source_dir = os.path.join(tmp, "rspamd", name)
                if not os.path.isdir(source_dir):
                    continue
                if os.path.isdir(directory):
                    shutil.rmtree(directory + PRE_RESTORE, ignore_errors=True)
                    shutil.copytree(directory, directory + PRE_RESTORE, symlinks=True)
                os.makedirs(directory, exist_ok=True)
                for entry in sorted(os.listdir(source_dir)):
                    source = os.path.join(source_dir, entry)
                    if os.path.isfile(source) and not os.path.islink(source):
                        target = os.path.join(directory, entry)
                        written.append((target, os.path.join(directory + PRE_RESTORE, entry)
                                        if os.path.exists(target) else None))
                        shutil.copyfile(source, target)
                restored.append("rspamd %s" % name)

            written.append((database.DB_PATH, database.DB_PATH + PRE_RESTORE if db_existed else None))
            # Through the backup API, so open connections stay consistent until the restart.
            _copy_db(restored_db, database.DB_PATH)
        except (OSError, sqlite3.Error) as e:
            stuck = []
            for target, saved in reversed(written):
                try:
                    if saved:
                        (_copy_db if target == database.DB_PATH else shutil.copy2)(saved, target)
                    elif os.path.exists(target):
                        os.unlink(target)
                except (OSError, sqlite3.Error) as undo:
                    logger.error("Could not put %s back after a failed restore: %s", target, undo)
                    stuck.append(target)
            if stuck:
                raise BackupError("The restore failed and these files could not be put back: %s (%s)"
                                  % (", ".join(stuck), e)) from e
            raise BackupError("The restore failed and nothing was changed: %s" % e) from e
        restored.append("database")
        if any(item.startswith("rspamd ") for item in restored):
            notes.append("Restart rspamd on the rspamd page to use the restored rspamd settings.")

        rdb = os.path.join(tmp, "redis", "dump.rdb")
        if os.path.isfile(rdb) and _restore_redis(rdb, notes):
            restored.append("Bayes data")

    logger.warning("Restored %s from a backup of %s (boxwatchr %s); restart required",
                   ", ".join(restored), manifest.get("created_at"), manifest.get("version"))
    return {"manifest": manifest, "restored": restored, "notes": notes, "restart_required": True}
