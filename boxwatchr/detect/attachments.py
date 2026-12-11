"""Attachment checks.

- HTML smuggling: script that builds a file in the browser, in HTML or SVG
  attachments or in the HTML body.
- QR codes in images (pyzbar; off when libzbar is missing).
- Encrypted zip, 7z and rar archives, and a password for them in the text.
  With that password the archive is opened in memory (50 MB, ratio guard)
  and its files go to ClamAV when the rspamd settings enable it. rspamd's
  own scan already covers archives that are not encrypted.
- Hash reputation (opt-in: hash_lookup_enabled): CIRCL hashlookup
  (known-good files), MalwareBazaar and, with a key, VirusTotal.
"""

import hashlib
import io
import re
import socket
import struct
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import requests

from boxwatchr import config, database, netcheck
from boxwatchr.detect.common import (MAX_PIXELS, enabled, now_text, parse_time, source_down, source_failed, source_ok,
                                     time_left, warn_once)

SMUGGLING_RE = re.compile(
    r"\batob\s*\(|\bblob\s*\(|mssaveoropenblob|data:application/octet-stream;base64|\.createobjecturl\s*\(",
    re.IGNORECASE,
)
_HTML_EXTENSIONS = {"html", "htm", "shtml", "xhtml", "svg"}
_HTML_TYPES = {"text/html", "image/svg+xml", "application/xhtml+xml"}
_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "bmp", "webp", "tif", "tiff"}
QR_MAX_BYTES = 5 * 1024 * 1024
QR_MAX_IMAGES = 10
_URL_RE = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)

EXTRACT_LIMIT = 50 * 1024 * 1024
MAX_RATIO = 100
_RATIO_FLOOR = 1024 * 1024
MAX_MEMBERS = 200
PASSWORD_RE = re.compile(
    r"(?:password|passwort|kennwort|pwd|mot de passe|contrase(?:ñ|n)a|senha|wachtwoord|has[łl]o|parola)"
    r"[^\S\n]{0,8}(?:is|ist|lautet|est|es)?[^\S\n]{0,8}[:=\-]?[^\S\n]{0,8}[\"'«„“]?([^\s\"'»“”<>]{3,64})",
    re.IGNORECASE,
)
_MAX_PASSWORDS = 5
_PASSWORD_TEXT = 20000
MAX_ARCHIVES = 3
CLAMAV_TIMEOUT = 30
_CHUNK = 65536

HASH_TIMEOUT = 10
MAX_HASHES = 10
CIRCL_URL = "https://hashlookup.circl.lu/lookup/sha256/%s"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files/%s"
VT_MIN_ENGINES = 3
_KEEP = timedelta(days=7)
_KEEP_UNKNOWN = timedelta(days=1)
_KEEP_ERROR = timedelta(hours=1)

_zbar = None


# ---- HTML smuggling ----

def html_smuggling(parts, html_bodies):
    for part in parts:
        if part.attachment and (part.extension in _HTML_EXTENSIONS or part.content_type in _HTML_TYPES):
            if SMUGGLING_RE.search(part.payload.decode("utf-8", errors="replace")):
                return True
    return any(SMUGGLING_RE.search(html) for html in html_bodies)


# ---- QR codes ----

def _decoder():
    global _zbar
    if _zbar is None:
        try:
            from pyzbar.pyzbar import decode
            _zbar = decode
        except Exception as e:  # ImportError when libzbar0 is not installed
            warn_once("zbar", "QR codes in images are not decoded: %s", e)
            _zbar = False
    return _zbar or None


def _is_image(part):
    return part.content_type.startswith("image/") or part.extension in _IMAGE_EXTENSIONS


def qr_urls(images):
    """URLs found in QR codes of the given image payloads."""
    decode = _decoder()
    if decode is None or not images:
        return []
    from PIL import Image
    urls = []
    for payload in images[:QR_MAX_IMAGES]:
        try:
            with Image.open(io.BytesIO(payload)) as image:
                if image.width * image.height > MAX_PIXELS:
                    continue
                for symbol in decode(image.convert("L")):
                    text = symbol.data.decode("utf-8", errors="replace").strip()
                    if _URL_RE.match(text):
                        urls.append(text)
        except Exception:  # noqa: S112 - an image that does not decode has no QR code to read
            continue
    return urls


def url_host(url):
    try:
        return urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""


# ---- archives ----

def archive_kind(data):
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    return ""


def _zip_encrypted(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(info.flag_bits & 0x1 for info in archive.infolist())
    except Exception:
        return False


def _7z_encrypted(data):
    try:
        import py7zr
    except ImportError:
        return False
    try:
        with py7zr.SevenZipFile(io.BytesIO(data)) as archive:
            return archive.needs_password()
    except py7zr.exceptions.PasswordRequired:
        return True
    except Exception:
        return False


def _vint(data, pos):
    value = shift = 0
    while pos < len(data) and shift < 64:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("truncated")


def _rar5_encrypted(data):
    # Header: CRC32, size, type, flags, [extra size], [data size], ..., extra area.
    pos = 8
    for _ in range(64):
        if pos + 5 > len(data):
            return False
        size, body = _vint(data, pos + 4)
        end = body + size
        kind, cursor = _vint(data, body)
        flags, cursor = _vint(data, cursor)
        extra = data_size = 0
        if flags & 0x1:
            extra, cursor = _vint(data, cursor)
        if flags & 0x2:
            data_size, cursor = _vint(data, cursor)
        if kind == 4:  # archive encryption header: the headers themselves are encrypted
            return True
        if kind == 2 and extra:
            record = end - extra
            while record < end:
                record_size, record_body = _vint(data, record)
                record_type, _ = _vint(data, record_body)
                if record_type == 0x01:  # file encryption record
                    return True
                record = record_body + max(record_size, 1)
        if kind == 5 or size == 0:
            return False
        pos = end + data_size
    return False


def _rar4_encrypted(data):
    pos = 7
    for _ in range(64):
        if pos + 7 > len(data):
            return False
        _crc, kind, flags, size = struct.unpack_from("<HBHH", data, pos)
        if kind == 0x73 and flags & 0x0080:  # main header: encrypted headers
            return True
        if kind == 0x74:  # file header: encrypted file
            if flags & 0x0004:
                return True
        if size < 7:
            return False
        add = struct.unpack_from("<I", data, pos + 7)[0] if flags & 0x8000 and pos + 11 <= len(data) else 0
        pos += size + add
    return False


def _rar_encrypted(data):
    try:
        if data.startswith(b"Rar!\x1a\x07\x01\x00"):
            return _rar5_encrypted(data)
        return _rar4_encrypted(data)
    except (ValueError, struct.error):
        return False


def is_encrypted(kind, data):
    return {"zip": _zip_encrypted, "7z": _7z_encrypted, "rar": _rar_encrypted}[kind](data)


def password_candidates(text):
    found = []
    for match in PASSWORD_RE.finditer((text or "")[:_PASSWORD_TEXT]):
        for candidate in (match.group(1), match.group(1).rstrip(".,;:!)")):
            if len(candidate) >= 3 and candidate not in found:
                found.append(candidate)
        if len(found) >= _MAX_PASSWORDS:
            break
    return found


def _too_big(sizes, packed):
    """sizes is [(uncompressed, compressed)]; packed is the archive size."""
    total = sum(size for size, _ in sizes)
    if total > EXTRACT_LIMIT:
        return True
    if total > _RATIO_FLOOR and total / max(packed, 1) > MAX_RATIO:
        return True
    return any(size > _RATIO_FLOOR and compressed and size / compressed > MAX_RATIO for size, compressed in sizes)


def _extract_zip(data, password):
    import pyzipper
    files = []
    with pyzipper.AESZipFile(io.BytesIO(data)) as archive:
        archive.setpassword(password.encode("utf-8"))
        infos = [info for info in archive.infolist() if not info.is_dir()][:MAX_MEMBERS]
        if _too_big([(i.file_size, i.compress_size) for i in infos], len(data)):
            return None
        budget = EXTRACT_LIMIT
        for info in infos:
            with archive.open(info) as handle:
                content = handle.read(budget + 1)
            budget -= len(content)
            if budget < 0:
                return None
            files.append((info.filename, content))
    return files


def _extract_7z(data, password):
    import py7zr
    from py7zr.io import BytesIOFactory
    with py7zr.SevenZipFile(io.BytesIO(data), password=password) as archive:
        infos = [info for info in archive.list() if not info.is_directory][:MAX_MEMBERS]
        if _too_big([(i.uncompressed or 0, i.compressed or 0) for i in infos], len(data)):
            return None
        factory = BytesIOFactory(EXTRACT_LIMIT)
        archive.extract(targets=[i.filename for i in infos], factory=factory)
    files = []
    for name, product in factory.products.items():
        product.seek(0)
        files.append((name, product.read()))
    return files


def extract(kind, data, password):
    """[(name, bytes)] of an encrypted archive, or None when it does not
    open with password, is too large or is no zip or 7z."""
    try:
        if kind == "zip":
            return _extract_zip(data, password)
        if kind == "7z":
            return _extract_7z(data, password)
    except Exception:
        return None
    return None


def _clamav_server():
    try:
        from boxwatchr import rspamd_admin
        clamav = rspamd_admin.load_settings()["antivirus"]["clamav"]
    except Exception:
        return None
    if not clamav.get("enabled"):
        return None
    server = str(clamav.get("servers") or "").split(",")[0].strip()
    return server if server.startswith("/") else None


def clamav_scan(server, data, timeout=CLAMAV_TIMEOUT):
    """clean, infected or unknown for data, sent to clamd with INSTREAM."""
    if not isinstance(server, str) or not server.startswith("/"):
        return "unknown"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(server)
            sock.sendall(b"zINSTREAM\0")
            for start in range(0, len(data), _CHUNK):
                chunk = data[start:start + _CHUNK]
                sock.sendall(struct.pack(">I", len(chunk)) + chunk)
            sock.sendall(struct.pack(">I", 0))
            reply = b""
            while not reply.endswith(b"\0") and len(reply) < 4096:
                received = sock.recv(4096)
                if not received:
                    break
                reply += received
    except OSError as e:
        warn_once("clamav", "ClamAV scan of an archive failed: %s", e)
        return "unknown"
    reply = reply.rstrip(b"\0").decode("utf-8", errors="replace").strip()
    if reply.endswith("FOUND"):
        return "infected"
    return "clean" if reply.endswith("OK") else "unknown"


def scan_encrypted(archives, passwords):
    """Open the first MAX_ARCHIVES (kind, payload) with the first password
    that works and let ClamAV scan what is inside, while the message's
    deadline lasts."""
    server = _clamav_server()
    if server is None:
        return "unknown"
    results = []
    for kind, payload in archives[:MAX_ARCHIVES]:
        if time_left(CLAMAV_TIMEOUT) <= 0:
            return "unknown"
        files = next((f for f in (extract(kind, payload, p) for p in passwords) if f is not None), None)
        if files is None:
            results.append("unknown")
            continue
        for _name, content in files:
            timeout = time_left(CLAMAV_TIMEOUT)
            if timeout <= 0:
                return "unknown"
            results.append(clamav_scan(server, content, timeout))
            if results[-1] == "infected":
                return "infected"
    return "clean" if results and all(r == "clean" for r in results) else "unknown"


# ---- hash reputation ----

def _key(name):
    try:
        return config.get(name) or ""
    except Exception:
        return ""


def _cached_verdict(sha256):
    with database.db_connection() as conn:
        row = conn.execute("SELECT verdict, source, checked_at FROM hash_lookups WHERE sha256 = ?",
                           (sha256,)).fetchone()
    if row is None:
        return None
    checked = parse_time(row["checked_at"])
    if row["verdict"] in ("clean", "malicious"):
        keep = _KEEP
    else:
        keep = _KEEP_ERROR if row["source"] == "error" else _KEEP_UNKNOWN
    if checked is None or datetime.now(timezone.utc) - checked > keep:
        return None
    return row["verdict"]


def _store_verdict(sha256, verdict, source, detail):
    with database.db_connection() as conn:
        conn.execute(
            "INSERT INTO hash_lookups (sha256, verdict, source, detail, checked_at) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(sha256) DO UPDATE SET verdict = excluded.verdict, source = excluded.source,"
            " detail = excluded.detail, checked_at = excluded.checked_at",
            (sha256, verdict, source, detail[:500], now_text()),
        )
        conn.commit()


def _circl(sha256, timeout=HASH_TIMEOUT):
    response = netcheck.https_lookup(requests.get, CIRCL_URL % sha256, cross_origin=True, timeout=timeout,
                                    headers={"Accept": "application/json"})
    if response.status_code == 404:
        return "unknown", ""
    response.raise_for_status()
    data = response.json()
    if isinstance(data, dict) and data.get("KnownMalicious"):
        return "malicious", str(data.get("KnownMalicious"))
    return "clean", str(data.get("FileName", "") if isinstance(data, dict) else "")


def _malwarebazaar(sha256, timeout=HASH_TIMEOUT):
    key = _key("hash_mb_key")
    response = netcheck.https_lookup(requests.post, MALWAREBAZAAR_URL, data={"query": "get_info", "hash": sha256},
                                    timeout=timeout, headers={"Auth-Key": key} if key else {})
    response.raise_for_status()
    data = response.json()
    status = data.get("query_status") if isinstance(data, dict) else None
    if status == "ok":
        entries = data.get("data") or [{}]
        return "malicious", str(entries[0].get("signature") or "") if isinstance(entries[0], dict) else ""
    if status in ("hash_not_found", "no_results"):
        return "unknown", ""
    raise ValueError("MalwareBazaar returned an unexpected response.")


def _virustotal(sha256, timeout=HASH_TIMEOUT):
    key = _key("hash_vt_key")
    if not key:
        return None
    response = netcheck.https_lookup(requests.get, VIRUSTOTAL_URL % sha256, timeout=timeout, headers={"x-apikey": key})
    if response.status_code == 404:
        return "unknown", ""
    response.raise_for_status()
    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious") or 0)
    # Zero detections does not make a file known-good, so VirusTotal never says clean.
    return ("malicious" if malicious >= VT_MIN_ENGINES else "unknown"), "%s engines" % malicious


_SOURCES = (("circl", _circl), ("malwarebazaar", _malwarebazaar), ("virustotal", _virustotal))


def hash_verdict(sha256):
    """clean, malicious or unknown for one SHA-256. When every source that
    was asked failed, that is remembered for an hour."""
    cached = _cached_verdict(sha256)
    if cached is not None:
        return cached
    answered = failed = False
    for source, lookup in _SOURCES:
        timeout = time_left(HASH_TIMEOUT)
        if timeout <= 0:
            return "unknown"
        if source_down("hash-" + source):
            continue
        try:
            result = lookup(sha256, timeout)
        except (requests.RequestException, ValueError, AttributeError, TypeError) as e:
            warn_once("hash-" + source, "Hash lookup at %s failed (%s).", source, type(e).__name__)
            source_failed("hash-" + source)
            failed = True
            continue
        if result is None:
            continue
        source_ok("hash-" + source)
        answered = True
        verdict, detail = result
        if verdict != "unknown":
            _store_verdict(sha256, verdict, source, detail)
            return verdict
    if answered:
        _store_verdict(sha256, "unknown", "", "")
    elif failed:
        _store_verdict(sha256, "unknown", "error", "")
    return "unknown"


def hash_verdicts(payloads):
    verdicts = [hash_verdict(hashlib.sha256(p).hexdigest()) for p in payloads[:MAX_HASHES]]
    if "malicious" in verdicts:
        return "malicious"
    return "clean" if verdicts and all(v == "clean" for v in verdicts) else "unknown"


def enrich(ctx, mail):
    parts = mail.parts
    result = {"html_smuggling": html_smuggling(parts, mail.html)}
    images = [p.payload for p in parts if _is_image(p) and 0 < len(p.payload) <= QR_MAX_BYTES]
    urls = qr_urls(images) if images else []
    if urls:
        result["qr_code_url"] = urls[0]
        result["qr_code_host"] = url_host(urls[0])
    files = [p for p in parts if p.attachment and p.payload]
    archives = [(kind, p.payload) for p in files if (kind := archive_kind(p.payload))]
    encrypted = [(kind, payload) for kind, payload in archives if is_encrypted(kind, payload)]
    if encrypted:
        passwords = password_candidates(mail.subject + "\n" + mail.text)
        result["encrypted_archive"] = True
        result["archive_password_in_body"] = bool(passwords)
        if passwords:
            result["archive_scan_result"] = scan_encrypted(encrypted, passwords)
    if files and enabled("hash_lookup_enabled"):
        result["attachment_hash_verdict"] = hash_verdicts([p.payload for p in files])
    return result
