import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from functools import cached_property, lru_cache
from html.parser import HTMLParser

import tldextract

from boxwatchr import config, database
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.detect")

# Real mailboxes at these are never lookalikes of anything.
MAILBOX_PROVIDERS = frozenset((
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com",
    "mail.com", "gmx.de", "gmx.net", "web.de", "t-online.de", "posteo.de", "posteo.net", "proton.me",
    "protonmail.com", "aol.com", "fastmail.com", "zoho.com", "yandex.com",
))

# Same setup as rules.py: the bundled suffix list, never a network fetch.
_tldextract = tldextract.TLDExtract(
    cache_dir=os.path.join(config.DATA_DIR, "tldextract"),
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
TEXT_LIMIT = 200_000
MAX_PIXELS = 25_000_000  # images larger than this are not decoded (QR codes, OCR)
_WARN_EVERY = 3600.0
_warned = {}
_warn_lock = threading.Lock()
_FOLD_RE = re.compile(r"\r?\n[ \t]+")
MESSAGE_ID_RE = re.compile(r"<[^<>\s]+>")


def warn_once(source, message, *args):
    """Log a warning for source at most once an hour, so a dead service
    does not write one line per message."""
    now = time.monotonic()
    with _warn_lock:
        last = _warned.get(source)
        if last is not None and now - last < _WARN_EVERY:
            return
        _warned[source] = now
    logger.warning(message, *args)


# Network lookups: a source that failed BREAKER_FAILURES times in a row is
# skipped for BREAKER_SECONDS, and the checks of one message stop starting
# new lookups after DEADLINE seconds (their fields stay unknown).
BREAKER_FAILURES = 3
BREAKER_SECONDS = 1800.0
DEADLINE = 10.0
_breakers = {}  # {source: [failures in a row, skipped until (monotonic)]}
_breaker_lock = threading.Lock()
_local = threading.local()


def source_down(source):
    """True while source is skipped after failing again and again."""
    with _breaker_lock:
        state = _breakers.get(source)
        return state is not None and state[1] > time.monotonic()


def source_failed(source):
    with _breaker_lock:
        state = _breakers.setdefault(source, [0, 0.0])
        state[0] += 1
        if state[0] < BREAKER_FAILURES:
            return
        state[0], state[1] = 0, time.monotonic() + BREAKER_SECONDS
    logger.warning("%s failed %s times in a row, skipping it for %s minutes",
                   source, BREAKER_FAILURES, int(BREAKER_SECONDS // 60))


def source_ok(source):
    with _breaker_lock:
        _breakers.pop(source, None)


def set_deadline(at):
    """The monotonic time this thread's message stops starting lookups, or None."""
    _local.deadline = at


def time_left(limit):
    """The timeout for one lookup: limit, or what is left of the message's
    deadline when that is less. 0 once the deadline has passed."""
    deadline = getattr(_local, "deadline", None)
    if deadline is None:
        return limit
    return max(0.0, min(limit, deadline - time.monotonic()))


def enabled(key):
    try:
        return str(database.get_config(key, "false") or "").strip().lower() in ("1", "true", "yes", "on")
    except Exception:
        return False


def setting(key, default=""):
    try:
        return database.get_config(key, default) or default
    except Exception:
        return default


def field(row, key, default=None):
    """row[key] for a dict or sqlite3.Row, default when it is missing."""
    try:
        value = row[key]
    except (KeyError, IndexError, TypeError):
        return default
    return default if value is None else value


def now_text():
    return datetime.now(timezone.utc).strftime(TIME_FORMAT)


def parse_time(value):
    """A stored UTC timestamp or an ISO 8601 date as an aware datetime, else None."""
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace(" ", "T", 1))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def days_since(value):
    parsed = parse_time(value)
    if parsed is None:
        return -1
    return max(0, (datetime.now(timezone.utc) - parsed).days)


@lru_cache(maxsize=8192)
def registrable(domain):
    """example.co.uk for mail.example.co.uk; the domain itself when the
    suffix list does not know it."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return ""
    extracted = _tldextract(domain)
    if extracted.domain and extracted.suffix:
        return "%s.%s" % (extracted.domain, extracted.suffix)
    return domain


def domain_of(address):
    address = (address or "").strip().lower()
    return address.rpartition("@")[2] if "@" in address else ""


def decode_words(value):
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return str(value)


def own_domains(account):
    """Domains the account owns: the saved list plus the domain of its login."""
    domains = set()
    raw = field(account, "own_domains", "")
    try:
        listed = json.loads(raw) if isinstance(raw, str) and raw.strip() else raw or []
    except ValueError:
        listed = [part for part in re.split(r"[\s,]+", raw) if part]
    if isinstance(listed, (list, tuple, set)):
        domains.update(str(d).strip().lower().lstrip("@") for d in listed if str(d).strip())
    login = domain_of(field(account, "username", ""))
    if login:
        domains.add(login)
    return domains


class _TextParser(HTMLParser):
    """The text of an HTML document without script and style content."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self._skip = False
        self._skipped = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip = True

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = False
            self._skipped = []

    def handle_data(self, data):
        if self._skip:
            self._skipped.append(data)
        else:
            self.parts.append(data)

    def close(self):
        super().close()
        # An unclosed script or style would otherwise hide the rest of the mail.
        if self._skip:
            self.parts.extend(self._skipped)


def html_to_text(html):
    parser = _TextParser()
    parser.feed(html)
    parser.close()
    return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()


def decode_part(part):
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return ""
    try:
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


class Part:
    __slots__ = ("name", "extension", "content_type", "payload", "attachment")

    def __init__(self, name, content_type, payload, attachment):
        self.name = name or ""
        self.extension = self.name.rsplit(".", 1)[-1].lower() if "." in self.name else ""
        self.content_type = (content_type or "").lower()
        self.payload = payload or b""
        self.attachment = attachment


class Mail:
    """One message as the detectors see it. Everything is parsed at most
    once, on first use, and only for this call, so threads share nothing."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.account = ctx.get("account") or {}
        self.account_id = str(field(self.account, "id", "") or "")
        self.sender = str(ctx.get("sender") or "").strip().lower()
        self.sender_domain = domain_of(self.sender)
        self.display_name = str(ctx.get("sender_display_name") or "").strip()
        raw = ctx.get("raw_message") or b""
        if isinstance(raw, str):
            raw = raw.encode("utf-8", errors="replace")
        self.raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
        self.msg = message_from_bytes(self.raw) if self.raw else None
        self.headers = ctx.get("headers") or {}

    def header_all(self, name):
        """Every value of a header, top first, unfolded."""
        if self.msg is not None:
            values = [str(v) for v in self.msg.get_all(name) or []]
        else:
            joined = str(self.headers.get(name.lower(), "") or "")
            values = re.split(r"\n(?![ \t])", joined) if joined else []
        return [_FOLD_RE.sub(" ", v).strip() for v in values if v and v.strip()]

    def header(self, name):
        values = self.header_all(name)
        return values[0] if values else ""

    @cached_property
    def subject(self):
        return decode_words(self.header("Subject"))

    @cached_property
    def parts(self):
        if self.msg is None:
            return [Part(a.get("name"), a.get("content_type"), a.get("payload"), True)
                    for a in self.ctx.get("attachments") or [] if isinstance(a, dict)]
        parts = []
        for part in self.msg.walk():
            if part.is_multipart() or part.get_content_maintype() == "message":
                continue
            name = decode_words(part.get_filename() or "")
            attachment = bool(name) or part.get_content_disposition() == "attachment"
            payload = part.get_payload(decode=True)
            parts.append(Part(name, part.get_content_type(), payload if isinstance(payload, bytes) else b"",
                              attachment))
        return parts

    @cached_property
    def html(self):
        """HTML bodies, not attachments."""
        if self.msg is None:
            return []
        return [decode_part(p)[:TEXT_LIMIT] for p in self.msg.walk()
                if p.get_content_type() == "text/html" and not p.get_filename()
                and p.get_content_disposition() != "attachment"]

    @cached_property
    def text(self):
        """Plain text of the body: the text/plain parts, else the HTML without tags."""
        if self.msg is None:
            return ""
        plain = [decode_part(p) for p in self.msg.walk()
                 if p.get_content_type() == "text/plain" and not p.get_filename()
                 and p.get_content_disposition() != "attachment"]
        text = "\n".join(plain).strip() or " ".join(html_to_text(h) for h in self.html)
        return text[:TEXT_LIMIT]

    @cached_property
    def contacts(self):
        from boxwatchr.detect import senders
        return senders.contacts(self.account_id) if self.account_id else {}

    @cached_property
    def own_domains(self):
        return own_domains(self.account)
