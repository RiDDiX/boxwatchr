"""Sending country and AS (opt-in: config geo_enabled).

The sending IP is the first public address in the Received headers,
counted from the top. When the account has an authserv-id, hops whose
"from" is inside that domain are the own servers and are skipped. Team
Cymru's DNS service maps the IP to its AS and country:
<reversed ip>.origin.asn.cymru.com TXT "AS | prefix | CC | registry | date".
Answers are kept a day, failed lookups an hour.
"""

import ipaddress
import os
import re
import socket
import struct
import threading
import time

from boxwatchr.detect.common import enabled, field, registrable, source_down, source_failed, source_ok, time_left, warn_once

RESOLV_CONF = "/etc/resolv.conf"
DNS_TIMEOUT = 3
_CACHE_SECONDS = 86400
_ERROR_SECONDS = 3600
_CACHE_SIZE = 4096
_cache = {}
_cache_lock = threading.Lock()
_FROM_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]")
_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_FROM_RE = re.compile(r"^\s*from\s+([^\s;()]+)", re.IGNORECASE)


def resolver():
    """(host, 53) of the first nameserver in /etc/resolv.conf."""
    try:
        with open(RESOLV_CONF, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1].split("%", 1)[0], 53
    except OSError:
        pass
    return "127.0.0.1", 53


def _query(name, query_id):
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    return header + qname + struct.pack(">HH", 16, 1)  # TXT, IN


def _skip_name(reply, pos):
    while True:
        length = reply[pos]
        if length & 0xC0 == 0xC0:  # compression pointer
            return pos + 2
        pos += 1
        if length == 0:
            return pos
        pos += length


def parse_txt(reply, query_id):
    """TXT strings of a DNS answer, [] for anything else."""
    reply_id, flags, questions, answers = struct.unpack(">HHHH", reply[:8])
    if reply_id != query_id or flags & 0x000F:
        return []
    pos = 12
    for _ in range(questions):
        pos = _skip_name(reply, pos) + 4
    texts = []
    for _ in range(answers):
        pos = _skip_name(reply, pos)
        rtype, _rclass, _ttl, length = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        data, pos = reply[pos:pos + length], pos + length
        if rtype != 16:
            continue
        chunks, cursor = [], 0
        while cursor < len(data):
            size = data[cursor]
            chunks.append(data[cursor + 1:cursor + 1 + size].decode("utf-8", errors="replace"))
            cursor += 1 + size
        texts.append("".join(chunks))
    return texts


def txt(name, server=None):
    """TXT records of name, [] when there are none, None when DNS fails."""
    query_id = int.from_bytes(os.urandom(2), "big")
    server = server or resolver()
    family = socket.AF_INET6 if ":" in server[0] else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(time_left(DNS_TIMEOUT) or DNS_TIMEOUT)
            sock.connect(server)
            sock.send(_query(name, query_id))
            reply = sock.recv(4096)
        return parse_txt(reply, query_id)
    except (OSError, struct.error, IndexError) as e:
        warn_once("cymru", "Team Cymru DNS lookup failed: %s", e)
        return None


def _public(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip if ip.is_global else None


def sending_ip(received, authserv_id=""):
    """First public IP in the "from" part of the Received headers, top first.
    Hops from inside the authserv-id's domain are skipped."""
    own = registrable(authserv_id.split()[0]) if authserv_id and authserv_id.split() else ""
    for header in received:
        from_part = re.split(r"\bby\s", header, maxsplit=1, flags=re.IGNORECASE)[0]
        if own:
            host = _FROM_RE.match(from_part)
            if host and registrable(host.group(1).rstrip(".")) == own:
                continue
        for candidate in _FROM_IP_RE.findall(from_part):
            ip = _public(candidate)
            if ip is not None:
                return ip
    return None


def _origin_name(ip):
    if ip.version == 4:
        return ".".join(reversed(str(ip).split("."))) + ".origin.asn.cymru.com"
    nibbles = ip.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def lookup(ip):
    """(country, "AS<n>") for ip, ("", "") when unknown."""
    key = str(ip)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1]
    result = ("", "")
    if source_down("cymru") or time_left(DNS_TIMEOUT) <= 0:
        return result
    answers = txt(_origin_name(ip))
    if answers is None:
        source_failed("cymru")
        with _cache_lock:
            _cache[key] = (now + _ERROR_SECONDS, result)
        return result
    source_ok("cymru")
    if answers:
        fields = [f.strip() for f in answers[0].split("|")]
        asn = fields[0].split()[0] if fields and fields[0] else ""
        country = fields[2].upper() if len(fields) > 2 else ""
        if asn and not country:
            more = txt("AS%s.asn.cymru.com" % asn)
            parts = [f.strip() for f in more[0].split("|")] if more else []
            country = parts[1].upper() if len(parts) > 1 else ""
        result = (country if re.fullmatch(r"[A-Z]{2}", country) else "", "AS" + asn if asn.isdigit() else "")
    if answers:
        with _cache_lock:
            if len(_cache) >= _CACHE_SIZE:
                _cache.clear()
            _cache[key] = (now + _CACHE_SECONDS, result)
    return result


def enrich(ctx, mail):
    received = mail.header_all("Received")
    if not received or not enabled("geo_enabled"):
        return {}
    ip = sending_ip(received, str(field(mail.account, "authserv_id", "") or ""))
    if ip is None:
        return {}
    country, asn = lookup(ip)
    return {"sending_country": country, "sending_asn": asn}
