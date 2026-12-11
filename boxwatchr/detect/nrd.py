"""Domain age from RDAP (opt-in: config nrd_enabled).

rdap.org redirects to the registry's RDAP server. Answers are kept in
domain_age for 30 days, failures for a day, and threads asking for the
same domain at once share one request.
"""

import threading
from datetime import datetime, timedelta, timezone

import requests

from boxwatchr import database, netcheck
from boxwatchr.detect.common import (TIME_FORMAT, days_since, enabled, now_text, parse_time, registrable,
                                     source_down, source_failed, source_ok, time_left, warn_once)

RDAP_URL = "https://rdap.org/domain/%s"
TIMEOUT = 10
NEW_DAYS = 30
_KEEP = timedelta(days=30)
_KEEP_ERROR = timedelta(days=1)
_inflight = {}
_inflight_lock = threading.Lock()


def _cached(domain):
    with database.db_connection() as conn:
        row = conn.execute("SELECT registered_at, checked_at, error FROM domain_age WHERE domain = ?",
                           (domain,)).fetchone()
    if row is None:
        return None
    checked = parse_time(row["checked_at"])
    keep = _KEEP_ERROR if row["error"] and row["error"] != "not found" else _KEEP
    if checked is None or datetime.now(timezone.utc) - checked > keep:
        return None
    return row


def _store(domain, registered_at, error):
    with database.db_connection() as conn:
        conn.execute(
            "INSERT INTO domain_age (domain, registered_at, checked_at, source, error) VALUES (?, ?, ?, 'rdap', ?)"
            " ON CONFLICT(domain) DO UPDATE SET registered_at = excluded.registered_at,"
            " checked_at = excluded.checked_at, source = excluded.source, error = excluded.error",
            (domain, registered_at, now_text(), error),
        )
        conn.commit()


def registration_date(data):
    """The registration event of an RDAP domain answer, as stored text, or ""."""
    events = data.get("events") if isinstance(data, dict) else None
    for event in events if isinstance(events, list) else []:
        if isinstance(event, dict) and str(event.get("eventAction", "")).lower() == "registration":
            parsed = parse_time(str(event.get("eventDate", "")).replace("Z", "+00:00"))
            if parsed is not None:
                return parsed.astimezone(timezone.utc).strftime(TIME_FORMAT)
    return ""


def _fetch(domain):
    try:
        response = netcheck.https_lookup(requests.get, RDAP_URL % domain, cross_origin=True, timeout=time_left(TIMEOUT),
                                         headers={"Accept": "application/rdap+json, application/json"})
    except (requests.RequestException, ValueError) as e:
        error = netcheck.request_error(e) if isinstance(e, requests.RequestException) else str(e)
        warn_once("rdap", "RDAP lookup failed: %s", error)
        source_failed("rdap")
        return "", "unreachable"
    source_ok("rdap")
    if response.status_code == 404:
        # No RDAP for this TLD or no such domain; asking again soon will not change that.
        return "", "not found"
    if response.status_code != 200:
        warn_once("rdap", "RDAP lookup for %s answered %s", domain, response.status_code)
        return "", "http %s" % response.status_code
    try:
        registered = registration_date(response.json())
    except ValueError:
        return "", "bad answer"
    return registered, "" if registered else "no registration date"


def lookup(domain):
    """Registration time of the registrable part of domain as stored text, or ""."""
    domain = registrable(domain)
    if not domain or "." not in domain:
        return ""
    row = _cached(domain)
    if row is not None:
        return row["registered_at"] or ""
    if source_down("rdap") or time_left(TIMEOUT) <= 0:
        return ""
    with _inflight_lock:
        event = _inflight.get(domain)
        owner = event is None
        if owner:
            event = _inflight[domain] = threading.Event()
    if not owner:
        event.wait(TIMEOUT + 2)
        row = _cached(domain)
        return (row["registered_at"] or "") if row is not None else ""
    try:
        registered, error = _fetch(domain)
        _store(domain, registered, error)
        return registered
    finally:
        with _inflight_lock:
            _inflight.pop(domain, None)
        event.set()


def age_days(domain):
    """Days since registration, -1 when unknown."""
    registered = lookup(domain)
    return days_since(registered) if registered else -1


def enrich(ctx, mail):
    if not mail.sender_domain or not enabled("nrd_enabled"):
        return {}
    days = age_days(mail.sender_domain)
    return {"domain_age_days": days, "domain_is_new": 0 <= days < NEW_DAYS}
