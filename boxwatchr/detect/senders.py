"""Sender history and trusted contacts.

senders keeps one row per address an account received mail from.
trusted_senders holds the people the account owner writes to (Sent folder
scan), imported address book entries (CardDAV) and manual additions.
"""

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - DOCTYPE and entities are refused before parsing
from datetime import timezone
from email import message_from_bytes
from email.utils import getaddresses, parsedate_to_datetime
from urllib.parse import urljoin

import requests

from boxwatchr import database, netcheck
from boxwatchr.detect.common import (MESSAGE_ID_RE, TIME_FORMAT, days_since, decode_words, domain_of, field,
                                     logger, now_text, warn_once)

SOURCES = ("sent", "carddav", "manual")
SENT_FALLBACKS = ("Sent", "INBOX.Sent", "Sent Items", "Sent Messages")
_SENT_ITEM = b"BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE TO CC BCC)]"
_BATCH = 200
_MAX_NAMES = 10
_CARDDAV_TIMEOUT = 15
_CARDDAV_LIMIT = 20 * 1024 * 1024
_DAV = "{DAV:}"
_CARD = "{urn:ietf:params:xml:ns:carddav}"
_REPORT_BODY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
    "<D:prop><D:getetag/><C:address-data/></D:prop></C:addressbook-query>"
)
_PROPFIND_BODY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)


def _address(value):
    value = (value or "").strip().lower()
    return value if "@" in value and " " not in value else ""


# ---- history ----

def record(account_id, address, display_name="", ip="", spam=False):
    """Count one processed message from address. Call it after enrich, so
    sender_is_new still describes the message being processed."""
    address = _address(address)
    if not account_id or not address:
        return
    name = (display_name or "").strip()
    now = now_text()
    with database.db_connection() as conn:
        # One writer per row at a time: the display name list is read, merged and written.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT display_names FROM senders WHERE account_id = ? AND address = ?",
                           (account_id, address)).fetchone()
        names = _names(row["display_names"] if row else None)
        if name and name not in names:
            names = (names + [name])[-_MAX_NAMES:]
        conn.execute(
            "INSERT INTO senders (account_id, address, domain, display_names, first_seen, last_seen, count,"
            " spam_count, last_ip) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)"
            " ON CONFLICT(account_id, address) DO UPDATE SET display_names = excluded.display_names,"
            " last_seen = excluded.last_seen, count = count + 1, spam_count = spam_count + excluded.spam_count,"
            " last_ip = COALESCE(NULLIF(excluded.last_ip, ''), last_ip)",
            (account_id, address, domain_of(address), json.dumps(names), now, now, 1 if spam else 0, ip or ""),
        )
        conn.commit()


def _names(value):
    try:
        names = json.loads(value) if value else []
    except ValueError:
        return []
    return [str(n) for n in names] if isinstance(names, list) else []


def history(account_id, address):
    """The senders row as a dict, or None for an address never seen."""
    address = _address(address)
    if not account_id or not address:
        return None
    with database.db_connection() as conn:
        row = conn.execute("SELECT * FROM senders WHERE account_id = ? AND address = ?",
                           (account_id, address)).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["display_names"] = _names(result.get("display_names"))
    return result


def enrich(ctx, mail):
    if not mail.account_id or not mail.sender:
        return {}
    row = history(mail.account_id, mail.sender)
    return {
        "sender_first_seen_days": days_since(row["first_seen"]) if row else 0,
        "sender_message_count": int(row["count"] or 0) if row else 0,
        "sender_is_new": row is None,
        "sender_in_contacts": mail.sender in mail.contacts,
    }


# ---- trusted contacts ----

def contacts(account_id):
    """{address: display name} of the account's trusted senders."""
    if not account_id:
        return {}
    with database.db_connection() as conn:
        rows = conn.execute("SELECT address, display_name FROM trusted_senders WHERE account_id = ?",
                            (account_id,)).fetchall()
    return {row["address"]: row["display_name"] or "" for row in rows}


def trusted(account_id):
    return set(contacts(account_id))


def list_trusted(account_id):
    with database.db_connection() as conn:
        rows = conn.execute("SELECT * FROM trusted_senders WHERE account_id = ? ORDER BY address",
                            (account_id,)).fetchall()
    return [dict(row) for row in rows]


# A manual entry wins; otherwise the first name that was found stays.
_UPSERT_TRUSTED = (
    "INSERT INTO trusted_senders (account_id, address, domain, display_name, source, added_at)"
    " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(account_id, address) DO UPDATE SET"
    " display_name = CASE WHEN excluded.display_name != '' AND (excluded.source = 'manual'"
    " OR COALESCE(display_name, '') = '') THEN excluded.display_name ELSE display_name END,"
    " source = CASE WHEN excluded.source = 'manual' THEN 'manual' ELSE source END"
)


def _store_trusted(conn, account_id, entries, source):
    now = now_text()
    rows = [(account_id, address, domain_of(address), name or "", source, now) for address, name in entries.items()]
    conn.executemany(_UPSERT_TRUSTED, rows)
    return len(rows)


def add_trusted(account_id, address, display_name="", source="manual"):
    address = _address(address)
    if not account_id or not address or source not in SOURCES:
        raise ValueError("Enter an e-mail address.")
    with database.db_connection() as conn:
        _store_trusted(conn, account_id, {address: (display_name or "").strip()}, source)
        conn.commit()


def remove_trusted(account_id, address):
    with database.db_connection() as conn:
        conn.execute("DELETE FROM trusted_senders WHERE account_id = ? AND address = ?",
                     (account_id, _address(address)))
        conn.commit()


# ---- jobs ----

def _progress(job, done, total):
    report = getattr(job, "progress", None)
    if callable(report):
        report(done, total)


def _cancelled(job):
    check = getattr(job, "cancelled", None)
    return bool(check()) if callable(check) else False


# ---- Sent folder ----

def _text(value):
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value or "")


def find_sent_folder(account, client):
    """The account's chosen Sent folder, else the \\Sent special-use folder,
    else a folder with a common Sent name. None when there is none."""
    configured = str(field(account, "sent_folder", "") or "").strip()
    if configured:
        return configured
    names = []
    for flags, _delimiter, name in client.list_folders():
        name = _text(name)
        if any(_text(flag).lower() == "\\sent" for flag in flags or ()):
            return name
        names.append(name)
    return next((name for name in SENT_FALLBACKS if name in names), None)


def _sent_time(value):
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime(TIME_FORMAT)


def parse_sent_headers(block, own=()):
    """(message id, sent at, {recipient: name}) from a Sent message's header block."""
    msg = message_from_bytes(block if isinstance(block, bytes) else _text(block).encode("utf-8"))
    ids = MESSAGE_ID_RE.findall(str(msg.get("Message-ID") or ""))
    recipients = {}
    values = [str(v) for header in ("To", "Cc", "Bcc") for v in msg.get_all(header) or []]
    for name, address in getaddresses(values):
        address = _address(address)
        if address and address not in own and address not in recipients:
            recipients[address] = decode_words(name).strip().strip('"')
    return (ids[0] if ids else ""), _sent_time(msg.get("Date")), recipients


def scan_sent_folder(account, client, job=None):
    """Index the account's Sent folder: sent_index gets every Message-ID
    (for backscatter and thread checks), trusted_senders every recipient.
    client is a logged-in IMAPClient the caller owns. job may offer
    progress(done, total) and cancelled(); both are optional."""
    account_id = str(field(account, "id", "") or "")
    folder = find_sent_folder(account, client)
    if not account_id or not folder:
        return {"folder": None, "messages": 0, "contacts": 0}
    own = {_address(field(account, "username", ""))}
    client.select_folder(folder, readonly=True)
    uids = sorted(client.search(["ALL", "UNDELETED"]))
    total, done, found = len(uids), 0, {}
    _progress(job, 0, total)
    for start in range(0, total, _BATCH):
        if _cancelled(job):
            break
        batch = uids[start:start + _BATCH]
        sent = []
        for item in client.fetch(batch, [_SENT_ITEM]).values():
            block = next((v for k, v in item.items() if _text(k).upper().startswith("BODY[HEADER")), b"")
            message_id, sent_at, recipients = parse_sent_headers(block, own)
            for address, name in recipients.items():
                if name or address not in found:
                    found[address] = name or found.get(address, "")
            if message_id:
                sent.append((account_id, message_id, sent_at, json.dumps(sorted(recipients))))
        with database.db_connection() as conn:
            conn.executemany(
                "INSERT INTO sent_index (account_id, message_id, sent_at, recipients) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(account_id, message_id) DO NOTHING", sent)
            conn.commit()
        done += len(batch)
        _progress(job, done, total)
    with database.db_connection() as conn:
        stored = _store_trusted(conn, account_id, found, "sent")
        conn.commit()
    logger.info("Sent folder scan of %s: %s message(s), %s contact(s)", folder, done, stored)
    return {"folder": folder, "messages": done, "contacts": stored}


# ---- CardDAV ----

def check_carddav_url(url):
    origin = netcheck.https_origin(netcheck.require_https(url))
    if netcheck.is_local_target(*origin):
        raise ValueError("The CardDAV address points at this container.")
    return origin


def _request(method, url, user, password, body, depth):
    check_carddav_url(url)
    response = requests.request(
        method, url, data=body.encode("utf-8"), auth=(user, password) if user else None,
        headers={"Depth": depth, "Content-Type": "application/xml; charset=utf-8"},
        timeout=_CARDDAV_TIMEOUT, allow_redirects=False, stream=True,
    )
    with response:
        if response.status_code != 207:
            raise ValueError("The CardDAV server answered HTTP %s." % response.status_code)
        content = bytearray()
        for chunk in response.iter_content(65536):
            content += chunk
            if len(content) > _CARDDAV_LIMIT:
                raise ValueError("The address book is larger than 20 MB.")
    return bytes(content)


def _multistatus(content):
    # Only UTF-8: in UTF-16 or UTF-32 (a BOM, or NUL bytes) the checks below would not see a DOCTYPE.
    head = content.removeprefix(b"\xef\xbb\xbf").lstrip()[:4096].lower()
    if not head.startswith(b"<") or b"\0" in head or b"<!doctype" in head or b"<!entity" in content.lower():
        raise ValueError("The CardDAV answer is not plain XML.")
    try:
        return ET.fromstring(content)  # noqa: S314 - no DOCTYPE, so no entity expansion
    except ET.ParseError as e:
        raise ValueError("The CardDAV answer is not valid XML: %s" % e) from None


def parse_vcards(text):
    """{address: full name} from one or more vCards."""
    text = re.sub(r"\r?\n[ \t]", "", text or "")
    found, name, emails = {}, "", []
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        prop = key.split(";", 1)[0].rsplit(".", 1)[-1].upper()
        if prop == "BEGIN":
            name, emails = "", []
        elif prop == "FN":
            name = re.sub(r"\\(.)", r"\1", value).strip()
        elif prop == "EMAIL":
            address = _address(value.removeprefix("mailto:"))
            if address:
                emails.append(address)
        elif prop == "END":
            for address in emails:
                found.setdefault(address, name)
    return found


def _cards(content):
    root = _multistatus(content)
    return "\n".join(node.text or "" for node in root.iter(_CARD + "address-data"))


def _address_books(url, user, password, origin):
    """Child collections of url that are address books (url is a home set)."""
    root = _multistatus(_request("PROPFIND", url, user, password, _PROPFIND_BODY, "1"))
    books = []
    for response in root.iter(_DAV + "response"):
        href = response.findtext(_DAV + "href") or ""
        if response.find(".//%sresourcetype/%saddressbook" % (_DAV, _CARD)) is not None and href:
            try:
                book = urljoin(url, href)
            except ValueError:
                raise ValueError("The CardDAV server returned an invalid address book URL.") from None
            if netcheck.https_origin(netcheck.require_https(book)) != origin:
                raise ValueError("Use the direct address book URL. The CardDAV server listed a different origin.")
            books.append(book)
    return books


def import_carddav(account, url, user, password, job=None):
    """Import every contact with an e-mail address from a CardDAV address
    book (or from each address book below an address book home) into
    trusted_senders. Raises ValueError with a message for the user."""
    account_id = str(field(account, "id", "") or "")
    if not account_id:
        raise ValueError("Pick an account.")
    url = (url or "").strip()
    origin = check_carddav_url(url)
    found = {}
    try:
        try:
            found.update(parse_vcards(_cards(_request("REPORT", url, user, password, _REPORT_BODY, "1"))))
        except ValueError:
            pass  # not an address book itself; look for the ones below it
        books = [] if found else _address_books(url, user, password, origin)
        _progress(job, 0, len(books))
        for done, book in enumerate(books, 1):
            if _cancelled(job):
                break
            found.update(parse_vcards(_cards(_request("REPORT", book, user, password, _REPORT_BODY, "1"))))
            _progress(job, done, len(books))
    except requests.RequestException as e:
        error = netcheck.request_error(e)
        warn_once("carddav", "CardDAV import failed: %s", error)
        raise ValueError(error) from None
    with database.db_connection() as conn:
        stored = _store_trusted(conn, account_id, found, "carddav")
        conn.commit()
    logger.info("CardDAV import: %s contact(s)", stored)
    return {"contacts": stored}
