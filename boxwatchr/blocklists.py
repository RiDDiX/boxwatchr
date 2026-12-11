"""Remote blocklist feeds.

Sources live in the blocklist_sources table, their entries in
blocklist_entries. The rule engine reads the domain and sender entries
through database.get_blocklist_hits (sender_in_blocklist /
sender_domain_in_blocklist), and write_maps() publishes the enabled feeds to
rspamd as multimap files so rspamd scores them as BW_BLOCKLIST_* symbols.
Link host feeds (url_host) only go to rspamd, which checks the hosts of the
links in the body against them.
"""

import ipaddress
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urljoin, urlsplit

import requests
import urllib3

from boxwatchr import __version__, config, crypto, database, netcheck, rspamd_admin, rules
from boxwatchr.detect.common import MAILBOX_PROVIDERS
from boxwatchr.logger import get_logger
from boxwatchr.rspamd_admin import MANAGED_HEADER, write_atomic

logger = get_logger("boxwatchr.blocklists")

KINDS = ("domain", "sender", "url_host")
MAX_ENTRIES = 300000
MAX_BYTES = 20 * 1024 * 1024
FETCH_TIMEOUT = 60
MAX_REDIRECTS = 5
CHECK_INTERVAL = 600
STARTUP_DELAY = 10
RETRY_AFTER_ERROR = timedelta(hours=1)

DOMAIN_MAP = "blocklist_domains.map"
SENDER_MAP = "blocklist_senders.map"
URLHOST_MAP = "blocklist_urlhosts.map"
MULTIMAP_FILE = "multimap.conf"


def _builtin(source_id, name, url, kind="domain", refresh_hours=24, note=""):
    return {"id": source_id, "name": name, "url": url, "kind": kind, "refresh_hours": refresh_hours, "note": note}


LEGACY_IDS = {"builtin-blackbook", "builtin-blp-scam"}
RECOMMENDED_ID = "builtin-urlhaus"
BUILT_IN_SOURCES = (
    _builtin("builtin-disposable", "Disposable email domains",
             "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf"),
    _builtin("builtin-sfs-toxic", "StopForumSpam toxic domains",
             "https://www.stopforumspam.com/downloads/toxic_domains_whole.txt"),
    _builtin("builtin-burner", "Burner email providers (wesbos)",
             "https://raw.githubusercontent.com/wesbos/burner-email-providers/master/emails.txt"),
    _builtin("builtin-disposable-extended",
             "Disposable email domains, extended (disposable/disposable-email-domains)",
             "https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains.txt"),
    _builtin("builtin-urlhaus", "URLhaus malware link hosts (abuse.ch)",
             "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt", kind="url_host", refresh_hours=6),
    _builtin("builtin-phishing-army", "Phishing Army link hosts",
             "https://www.phishing.army/download/phishing-army-domains.txt", kind="url_host",
             note="Organizations must review the terms of each upstream source and obtain permission where required."),
    _builtin("builtin-threatfox", "ThreatFox malware link hosts (abuse.ch)",
             "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt", kind="url_host"),
)

# Shared hosting and cloud domains: a feed listing one of these (or a host
# under it) would block everybody who uses that service, so those entries
# are dropped. Bare TLDs and IP addresses are never entries either.
SKIP_SUFFIXES = (
    "github.io", "amazonaws.com", "blogspot.com", "web.app", "000webhostapp.com", "cloudfront.net",
    "googleusercontent.com", "sharepoint.com", "windows.net", "azurewebsites.net", "herokuapp.com",
    "wixsite.com", "weebly.com", "godaddysites.com", "pages.dev", "netlify.app", "vercel.app",
    "firebaseapp.com", "appspot.com", "web.core.windows.net",
)

_MAP_HEADER = MANAGED_HEADER + " from the enabled blocklist feeds. Changes here are overwritten.\n"

_MULTIMAP_TEMPLATE = MANAGED_HEADER + """ for the blocklist feeds. Changes here are overwritten.
BW_BLOCKLIST_URL {
  type = "url";
  map = "file://%(urlhosts)s";
  score = 6.0;
  description = "Link host is on a boxwatchr blocklist feed";
}
BW_BLOCKLIST_DOMAIN {
  type = "from";
  extract_from = "both";
  filter = "email:domain";
  map = "file://%(domains)s";
  score = 8.0;
  one_shot = true;
  description = "Sender domain is on a boxwatchr blocklist feed";
}
BW_BLOCKLIST_FROM_HDR {
  type = "header";
  header = "From";
  filter = "email:domain";
  map = "file://%(domains)s";
  score = 0.0;
  description = "From header domain is on a boxwatchr blocklist feed";
}
BW_BLOCKLIST_SENDER {
  type = "from";
  filter = "email:addr";
  map = "file://%(senders)s";
  score = 8.0;
  description = "Sender address is on a boxwatchr blocklist feed";
}
"""

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$")
_LOCAL_RE = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$")
_ADBLOCK_END_RE = re.compile(r"[\^/$|]")
_URL_RE = re.compile(r"https?://[^\s\"',]+")

_refresh_lock = threading.Lock()  # one refresh run at a time
_maps_lock = threading.Lock()
_state_lock = threading.Lock()  # guards _running, _failed_at and _thread
_running = set()
_failed_at = {}  # {source_id: datetime of the last failed fetch}
_stop = threading.Event()
_thread = None
_multimap_created = threading.Event()  # rspamd needs one restart to load it


class FetchError(Exception):
    pass


def _now():
    return datetime.now(timezone.utc)


def _stamp(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def seed_builtin_sources(conn):
    """Add the built-in feeds that are not there yet. Existing rows keep the
    user's enabled choice."""
    for source in BUILT_IN_SOURCES:
        conn.execute(
            "INSERT OR IGNORE INTO blocklist_sources (id, name, url, kind, format, enabled, refresh_hours, built_in)"
            " VALUES (?, ?, ?, ?, 'plain', 0, ?, 1)",
            (source["id"], source["name"], source["url"], source["kind"], source["refresh_hours"])
        )


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_line(line):
    """The domain or address on one feed line, lowercased, or None.

    Understands plain lists (one domain or address per line), hosts files
    ("0.0.0.0 example.com"), adblock rules ("||example.com^") and URLs
    (the hostname is used). "*.example.com" becomes example.com, which
    covers the subdomains anyway.
    """
    line = line.strip()
    if not line or line[0] in "#!;[@":
        return None
    if "##" in line or "#@#" in line or "#?#" in line:
        return None  # adblock element hiding, not a domain rule
    line = line.split("#", 1)[0].strip()
    if not line:
        return None
    if line.startswith("||"):
        value = _ADBLOCK_END_RE.split(line[2:], maxsplit=1)[0]
    elif "://" in line:
        # Also finds the URL in a quoted CSV line such as URLhaus recent.csv.
        match = _URL_RE.search(line)
        try:
            value = urlsplit(match.group(0) if match else line.split()[0]).hostname or ""
        except ValueError:
            return None
    else:
        parts = line.split()
        value = parts[1] if len(parts) > 1 and _is_ip(parts[0]) else parts[0]
        if "@" not in value:
            value = value.split("/", 1)[0]
    value = value.lower()
    if value.startswith("*."):
        value = value[2:]
    value = value.strip(".")
    if "@" in value:
        local, _, domain = value.rpartition("@")
        if len(value) <= 254 and _LOCAL_RE.match(local) and _DOMAIN_RE.match(domain):
            return value
        return None
    return value if _DOMAIN_RE.match(value) else None


def skipped(value):
    """True for entries no feed may block: shared hosting domains and the
    hosts under them, the big mailbox providers (an address there may still
    be listed), and bare public suffixes such as "com" or "co.uk"."""
    host = value.rsplit("@", 1)[-1]
    if any(host == s or host.endswith("." + s) for s in SKIP_SUFFIXES):
        return True
    if "@" not in value and any(host == s or host.endswith("." + s) for s in MAILBOX_PROVIDERS):
        return True
    return not rules._tldextract(host).domain


def parse(text, kind):
    """Entries for one source: domains for "domain" and "url_host" sources,
    addresses for "sender" sources. Returns (sorted values, truncated) where
    truncated is True when the feed had more than MAX_ENTRIES entries."""
    want_address = kind == "sender"
    values = set()
    truncated = False
    for line in text.splitlines():
        value = parse_line(line)
        if value is None or ("@" in value) != want_address or value in values or skipped(value):
            continue
        if len(values) >= MAX_ENTRIES:
            truncated = True
            break
        values.add(value)
    return sorted(values), truncated


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

def check_url(url, public=False, *, userinfo=False):
    """Error message for a feed URL boxwatchr will not fetch, or None.
    public: every address of the host must be a public one (URLs from mail)."""
    try:
        parts = netcheck.require_https(url, userinfo=userinfo)
    except ValueError as e:
        return str(e)
    host, port = netcheck.https_origin(parts)
    if public:
        if not netcheck.is_public_target(host, port):
            return "The URL does not resolve to a public address."
    elif netcheck.is_local_target(host, port):
        return "The URL points at this machine or a link-local address."
    return None


def fetch(url, etag=None, last_modified=None, headers=None):
    """Download a feed. Returns (text, etag, last_modified), or None when the
    server answers 304 Not Modified. Raises FetchError or a requests error.
    headers (an auth key) are only sent to the origin of the feed URL, never
    to another host a redirect points at."""
    extra = dict(headers or {})
    origin = None
    headers = {"User-Agent": "boxwatchr/%s" % __version__}
    if etag:
        extra["If-None-Match"] = etag
    if last_modified:
        extra["If-Modified-Since"] = last_modified
    deadline = time.monotonic() + FETCH_TIMEOUT
    too_slow = "the download took longer than %s seconds" % FETCH_TIMEOUT
    for _ in range(MAX_REDIRECTS + 1):
        # Checked on every hop so a redirect cannot lead to a local address.
        error = check_url(url, userinfo=True)
        if error:
            raise FetchError(error)
        parts = urlsplit(url)
        current = netcheck.https_origin(parts)
        if origin is None:
            origin = current
        elif current != origin and parts.username is not None:
            raise FetchError("The feed redirected to a different origin with credentials in the URL.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError(too_slow)
        sent = dict(headers, **extra) if current == origin else headers
        with requests.get(url, headers=sent, timeout=remaining, stream=True, allow_redirects=False) as response:
            if response.is_redirect:
                try:
                    url = urljoin(url, response.headers["Location"])
                except ValueError:
                    raise FetchError("The feed returned an invalid redirect.") from None
                continue
            if response.status_code == 304:
                return None
            if response.status_code != 200:
                raise FetchError("HTTP status %s" % response.status_code)
            chunks = []
            size = 0
            # read1 returns whatever has arrived, so the deadline is checked
            # on every read and a server dripping a few bytes at a time
            # cannot stretch the download.
            while True:
                if time.monotonic() > deadline:
                    raise FetchError(too_slow)
                try:
                    chunk = response.raw.read1(65536, decode_content=True)
                except urllib3.exceptions.HTTPError as e:
                    raise FetchError("The feed download was interrupted (%s)." % type(e).__name__) from None
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BYTES:
                    raise FetchError("the download is larger than %s MB" % (MAX_BYTES // (1024 * 1024)))
                chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8-sig", errors="replace")
            return text, response.headers.get("ETag"), response.headers.get("Last-Modified")
    raise FetchError("too many redirects")


_SHRUNK = "the download had "


def _record_failure(row, error):
    try:
        if not database.record_blocklist_error(row["id"], error[:500], expected=row):
            return
    except sqlite3.Error as e:
        logger.error("Could not record the blocklist error for '%s': %s", row["name"], e)
        return
    with _state_lock:
        _failed_at[row["id"]] = _now()
    logger.warning("Blocklist '%s' could not be refreshed: %s", row["name"], error)
    try:
        from boxwatchr import notify
        notify.emit("feed_failed", None, {"message": "Blocklist '%s' could not be refreshed: %s" % (row["name"], error),
                                          "feed": row["name"], "error": error})
    except Exception as e:
        logger.debug("Could not queue the feed_failed notification: %s", e)


NEEDS_KEY = ("the feed needs an auth key (Auth key below the feed, or the abuse.ch Auth-Key under"
             " Settings > Processing)")


def feed_auth(row, key=None):
    """The key of a feed (its own, else the abuse.ch one for abuse.ch hosts)
    and the headers that carry it."""
    if key is None:
        try:
            key = crypto.decrypt_password(row["auth_key"] or "")
        except Exception:
            key = ""
    if not key and _uses_shared_auth(row["url"]):
        # abuse.ch takes the same Auth-Key for all its services.
        key = config.get("hash_mb_key") or ""
    return key, ({row["auth_header"] or "Auth-Key": key} if key else {})


def _uses_shared_auth(url):
    try:
        host = netcheck.require_https(url, userinfo=True).hostname
    except ValueError:
        return False
    return host == "abuse.ch" or host.endswith(".abuse.ch")


def shared_auth_changed():
    sources = [(row["id"], row["url"]) for row in database.get_blocklist_sources()
               if not row["auth_key"] and _uses_shared_auth(row["url"])]
    database.invalidate_shared_blocklist_auth(sources)
    for source_id, _ in sources:
        clear_retry(source_id)


def needs_key(row):
    return "{auth_key}" in row["url"] and not feed_auth(row)[0]


def _download(row, key=None, *, conditional=False):
    key, headers = feed_auth(row, key)
    url = row["url"]
    if "{auth_key}" in url:
        if not key:
            raise FetchError(NEEDS_KEY)
        url = url.replace("{auth_key}", quote(key, safe=""))
    try:
        result = fetch(url, row["etag"] if conditional else None, row["last_modified"] if conditional else None, headers)
    except requests.RequestException as e:
        raise FetchError(netcheck.request_error(e)) from None
    if result is None:
        if conditional and (row["etag"] or row["last_modified"]):
            return None
        raise FetchError("the server returned no feed contents")
    text, etag, last_modified = result
    values, truncated = parse(text, row["kind"])
    if not values:
        raise FetchError("the download contained no valid %s entries" % row["kind"])
    return values, _stamp(_now()), "truncated" if truncated else "ok", etag, last_modified


def preview(row, key=None):
    """Fetch and parse the current contents using the same parser as refresh."""
    return _download(row, key)


def refresh_source(row):
    """Fetch, parse and store one source. Returns True when its entries were
    replaced. Never raises; failures end up in last_error."""
    source_id = row["id"]
    with _state_lock:
        _running.add(source_id)
    try:
        try:
            result = _download(row, conditional=True)
        except (FetchError, ValueError) as e:
            _record_failure(row, str(e))
            return False
        if result is None:
            if database.record_blocklist_not_modified(source_id, _stamp(_now()), expected=row):
                logger.info("Blocklist '%s' has not changed since the last download", row["name"])
                clear_retry(source_id)
            return False
        values, _, status, _, _ = result
        stored = row["entry_count"] or 0
        if stored >= 100 and len(values) < stored / 10:
            # A feed that shrinks this much is more likely broken than cleaned up, unless it stays that small.
            if not (row["last_error"] or "").startswith(_SHRUNK):
                _record_failure(row, _SHRUNK + "%s entries instead of about %s, keeping the old ones"
                                % (len(values), stored))
                return False
            logger.warning("Blocklist '%s' shrank from about %s to %s entries on two downloads in a row, accepting it",
                           row["name"], stored, len(values))
        if status == "truncated":
            logger.warning("Blocklist '%s' has more than %s entries, keeping the first %s",
                           row["name"], MAX_ENTRIES, MAX_ENTRIES)
        count = database.replace_blocklist_entries(source_id, *result, expected=row)
        if count is None:
            return False
        clear_retry(source_id)
        logger.info("Blocklist '%s' updated: %s entries", row["name"], count)
        return True
    except Exception as e:
        _record_failure(row, "Unexpected feed error (%s)." % type(e).__name__)
        return False
    finally:
        with _state_lock:
            _running.discard(source_id)


def is_due(row, now=None):
    """True when an enabled source has never been fetched or its last good
    fetch is older than refresh_hours. A failed source waits at least an
    hour (or its refresh interval, when shorter) before the next try."""
    if not row["enabled"] or needs_key(row):
        return False
    now = now or _now()
    interval = timedelta(hours=row["refresh_hours"] or 24)
    with _state_lock:
        failed = _failed_at.get(row["id"])
    if failed is not None and now - failed < min(RETRY_AFTER_ERROR, interval):
        return False
    if not row["last_fetched_at"] or row["last_status"] == "pending verification":
        return True
    try:
        fetched = datetime.strptime(row["last_fetched_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return now - fetched >= interval


def refresh_due(force_maps=False):
    """Refresh the sources that are due, then rewrite the rspamd maps when
    anything changed (or force_maps is set)."""
    with _refresh_lock:
        changed = False
        for row in database.get_blocklist_sources():
            if _stop.is_set():
                break
            if is_due(row):
                changed = refresh_source(row) or changed
        if changed or force_maps:
            write_maps()
        return changed


def refresh_now(source_id=None):
    """Refresh one source (even a disabled one) or every enabled source right
    away, in the caller's thread. Returns the number of sources updated."""
    with _refresh_lock:
        rows = database.get_blocklist_sources()
        if source_id:
            rows = [r for r in rows if r["id"] == source_id]
        else:
            rows = [r for r in rows if r["enabled"]]
        updated = sum(1 for row in rows if refresh_source(row))
        write_maps()
    return updated


def busy():
    """True while a refresh runs or waits for another one to finish."""
    with _state_lock:
        running = bool(_running)
    return running or _refresh_lock.locked()


def running_ids():
    with _state_lock:
        return set(_running)


def clear_retry(source_id):
    with _state_lock:
        _failed_at.pop(source_id, None)


# ---------------------------------------------------------------------------
# rspamd maps
# ---------------------------------------------------------------------------

def multimap_conf():
    return _MULTIMAP_TEMPLATE % {
        "domains": os.path.join(config.RSPAMD_MAPS_DIR, DOMAIN_MAP),
        "senders": os.path.join(config.RSPAMD_MAPS_DIR, SENDER_MAP),
        "urlhosts": os.path.join(config.RSPAMD_MAPS_DIR, URLHOST_MAP),
    }


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _write_if_changed(path, content):
    existing = _read(path)
    if existing == content:
        return False
    write_atomic(path, content)
    return True


def write_maps():
    """Publish the enabled feeds to rspamd: the domain, sender and link host
    map files and multimap.conf. Only changed files are rewritten. rspamd picks up map
    changes on its own within a minute; a new or changed multimap.conf needs
    one rspamd restart. Returns True when multimap.conf was written."""
    if not os.path.isdir(config.RSPAMD_MAPS_DIR) or not os.path.isdir(config.RSPAMD_LOCAL_D):
        logger.debug("rspamd config directories not found, not writing the blocklist maps")
        return False
    with _maps_lock:
        try:
            for kind, filename in (("domain", DOMAIN_MAP), ("sender", SENDER_MAP), ("url_host", URLHOST_MAP)):
                values = database.get_enabled_blocklist_values(kind)
                path = os.path.join(config.RSPAMD_MAPS_DIR, filename)
                if _write_if_changed(path, _MAP_HEADER + "".join(v + "\n" for v in values)):
                    logger.info("Wrote %s with %s entries", path, len(values))
            path = os.path.join(config.RSPAMD_LOCAL_D, MULTIMAP_FILE)
            existing = _read(path)
            if existing is not None and not existing.startswith(MANAGED_HEADER):
                logger.warning("%s was not written by boxwatchr, leaving it alone. "
                               "rspamd will not score the blocklist feeds until it is removed.", path)
                return False
            if _write_if_changed(path, multimap_conf()):
                # The earlier header map scored independently and could double-count a domain.
                legacy_header = existing and existing.partition("BW_BLOCKLIST_FROM_HDR {")[2].partition("}")[0]
                if existing is None or (legacy_header and "score = 6.0;" in legacy_header):
                    # Restarted from the refresher thread, never from a web request.
                    _multimap_created.set()
                    logger.info("Wrote %s. rspamd is restarted once to load it.", path)
                else:
                    logger.info("Wrote %s. Restart rspamd once (rspamd page, Apply) to load it.", path)
                return True
        except (OSError, sqlite3.Error) as e:
            logger.error("Could not write the rspamd blocklist maps: %s", e)
    return False


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------

def lookup(value, account_id=None):
    """Which enabled feeds list an address or domain, and (for an account)
    which of its own allow / block list flags would be set."""
    value = (value or "").strip().lower()
    sender = value if "@" in value else ""
    domain = value.rsplit("@", 1)[-1].strip(".")
    candidates = rules.domain_candidates(domain) if domain else []
    hits = database.get_blocklist_hits(candidates, sender)
    return {
        "value": value,
        "domain_sources": hits["domain"],
        "sender_sources": hits["sender"],
        "account": rules.account_list_flags(account_id, sender, candidates) if account_id else None,
    }


# ---------------------------------------------------------------------------
# Background refresher
# ---------------------------------------------------------------------------

def apply_new_multimap():
    """Restart rspamd once after creating multimap.conf or upgrading sender scoring. Runs in the
    refresher thread: a restart takes seconds and must not hold up a web
    request."""
    if not _multimap_created.is_set():
        return
    _multimap_created.clear()
    if not rspamd_admin.can_restart():
        logger.info("Restart rspamd once (rspamd page, Apply) to load %s.", MULTIMAP_FILE)
        return
    ok, output = rspamd_admin.apply()
    if ok:
        logger.info("Restarted rspamd to load the new %s", MULTIMAP_FILE)
    else:
        logger.warning("Could not restart rspamd to load %s: %s", MULTIMAP_FILE, output)


def _refresher_loop():
    first = True
    while not _stop.wait(STARTUP_DELAY if first else CHECK_INTERVAL):
        try:
            # The first pass also writes the maps, so rspamd has them after a
            # fresh config volume even when no feed is due.
            refresh_due(force_maps=first)
            apply_new_multimap()
        except Exception as e:
            logger.error("Blocklist refresh failed: %s", e)
        first = False


def start_refresher():
    global _thread
    with _state_lock:
        if _thread is not None and _thread.is_alive():
            return
        _stop.clear()
        _thread = threading.Thread(target=_refresher_loop, daemon=True, name="blocklist-refresher")
        _thread.start()
    logger.debug("Blocklist refresher started (every %s s)", CHECK_INTERVAL)


def stop_refresher():
    _stop.set()
