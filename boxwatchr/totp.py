"""Time-based one-time passwords (RFC 6238) for the dashboard login.

The secret lives in the config table (totp_secret, encrypted), the hashes
of the unused recovery codes in totp_recovery, and the last accepted time
step in totp_last_counter so a code cannot be used twice.
"""

import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from urllib.parse import quote, urlencode

from boxwatchr import config, database
from boxwatchr.crypto import encrypt_password
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.totp")

STEP = 30
DIGITS = 6
WINDOW = 1
RECOVERY_CODES = 10
ISSUER = "boxwatchr"

_lock = threading.Lock()


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _key(secret):
    secret = secret.replace(" ", "").upper()
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def hotp(key, counter, digits=DIGITS, digest="sha1"):
    """RFC 4226 code for counter, key as bytes."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def counter_at(now=None):
    return int((time.time() if now is None else now) // STEP)


def match(secret, code, now=None, last_counter=-1):
    """The time step code belongs to (within ±WINDOW steps of now and after
    last_counter), or None."""
    code = (code or "").replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    key = _key(secret)
    current = counter_at(now)
    for counter in range(current - WINDOW, current + WINDOW + 1):
        if counter > last_counter and hmac.compare_digest(hotp(key, counter), code):
            return counter
    return None


def provision_uri(secret, account="admin", issuer=ISSUER):
    label = quote("%s:%s" % (issuer, account))
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return "otpauth://totp/%s?%s" % (label, query)


def qr_svg(uri):
    """The URI as an inline SVG QR code."""
    import qrcode
    import qrcode.image.svg
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    return image.to_string(encoding="unicode")


def _hash_code(code):
    return hashlib.sha256(code.replace("-", "").replace(" ", "").lower().encode("ascii", "ignore")).hexdigest()


def new_recovery_codes():
    """Store RECOVERY_CODES fresh codes (hashed) and return them in clear text, once."""
    codes = ["%s-%s" % (secrets.token_hex(5), secrets.token_hex(5)) for _ in range(RECOVERY_CODES)]
    database.set_config("totp_recovery", json.dumps([_hash_code(c) for c in codes]))
    return codes


def recovery_codes_left():
    return len(json.loads(database.get_config("totp_recovery", "[]") or "[]"))


def enabled():
    return config.enabled("totp_enabled") and bool(database.get_config("totp_secret", ""))


def secret_unreadable():
    """TOTP is on but its secret does not decrypt (the key file changed).
    Only the recovery codes work then."""
    return enabled() and not config.get("totp_secret")


def enable(secret, code):
    """Turn TOTP on once code proves the authenticator app has secret.
    Returns the recovery codes, or None when the code is wrong."""
    counter = match(secret, code)
    if counter is None:
        return None
    with _lock:
        database.bulk_set_config({
            "totp_secret": encrypt_password(secret),
            "totp_last_counter": str(counter),
            "totp_enabled": "true",
        })
        return new_recovery_codes()


def disable():
    with _lock:
        database.bulk_set_config({"totp_enabled": "false", "totp_secret": "", "totp_recovery": "[]", "totp_last_counter": "-1"})


def verify(code, now=None):
    """True for a current TOTP code that was not used before, or for an
    unused recovery code (which is then spent)."""
    if not enabled():
        return False
    code = (code or "").strip()
    with _lock:
        digits = code.replace(" ", "")
        if len(digits) == DIGITS and digits.isdigit():
            secret = config.get("totp_secret")
            if not secret:
                # An empty key would accept codes anyone can compute.
                logger.error("The TOTP secret cannot be decrypted (was data/secret.key replaced?); "
                             "only recovery codes work until two-factor login is set up again")
                return False
            last = int(database.get_config("totp_last_counter", "-1") or "-1")
            counter = match(secret, code, now=now, last_counter=last)
            if counter is None:
                return False
            database.set_config("totp_last_counter", str(counter))
            return True
        hashes = json.loads(database.get_config("totp_recovery", "[]") or "[]")
        wanted = _hash_code(code)
        for stored in hashes:
            if hmac.compare_digest(stored, wanted):
                hashes.remove(stored)
                database.set_config("totp_recovery", json.dumps(hashes))
                return True
        return False
