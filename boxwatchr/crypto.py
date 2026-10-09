import os
import threading
from boxwatchr import config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.crypto")

_KEY_PATH = os.path.join(config.DATA_DIR, "secret.key")

# Fernet tokens always start with this prefix (version byte 0x80 + timestamp).
_TOKEN_PREFIX = "gAAAAA"

_fernet = None
_key_missing = False
_fernet_lock = threading.Lock()

def _encrypted_passwords_exist():
    # IMAP passwords, OAuth2 tokens, secret settings, channel secrets and
    # queued job passwords: a new key would make all of them unreadable.
    from boxwatchr.database import count_encrypted_passwords
    try:
        return count_encrypted_passwords(_TOKEN_PREFIX) > 0
    except Exception as e:
        # Can't tell, so assume the worst rather than overwrite anything.
        logger.error("Could not check stored passwords: %s", e)
        return True

def _get_fernet():
    """Return the Fernet instance, or None when the key file is gone but
    stored passwords were encrypted with it. A new key is only generated
    when nothing depends on the old one."""
    global _fernet, _key_missing
    with _fernet_lock:
        if _fernet is not None:
            return _fernet
        from cryptography.fernet import Fernet
        if not os.path.exists(_KEY_PATH):
            if _encrypted_passwords_exist():
                if not _key_missing:
                    logger.error(
                        "Encryption key %s is missing but encrypted passwords and secrets are stored. "
                        "Restore the key file or re-enter the passwords and secrets.", _KEY_PATH
                    )
                _key_missing = True
                return None
            os.makedirs(os.path.dirname(_KEY_PATH), exist_ok=True)
            try:
                fd = os.open(_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as f:
                    f.write(Fernet.generate_key())
                logger.info("Generated new encryption key at %s", _KEY_PATH)
        with open(_KEY_PATH, "rb") as f:
            key = f.read().strip()
        _fernet = Fernet(key)
        _key_missing = False
        return _fernet

def key_missing():
    return _key_missing

def encrypt_password(plaintext):
    if not plaintext:
        return ""
    f = _get_fernet()
    if f is None:
        raise RuntimeError("encryption key missing")
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")

def decrypt_password(ciphertext):
    if not ciphertext:
        return ""
    from cryptography.fernet import InvalidToken
    f = _get_fernet()
    if f is None:
        return ""
    try:
        return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        if ciphertext.startswith(_TOKEN_PREFIX):
            logger.error("Stored IMAP password could not be decrypted with the current key")
            return ""
        logger.warning("IMAP password is not encrypted; treating as plaintext until next config save")
        return ciphertext
