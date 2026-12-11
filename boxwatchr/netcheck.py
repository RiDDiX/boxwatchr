import ipaddress
import os
import socket
import struct
import threading
import time
from urllib.parse import urljoin, urlsplit

import requests


def require_https(url, *, userinfo=False):
    """Return a parsed HTTPS URL, or raise a message safe to display."""
    if not isinstance(url, str):
        raise ValueError("Enter a valid HTTPS URL.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except (TypeError, ValueError):
        raise ValueError("Enter a valid HTTPS URL.") from None
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("Use an https:// URL with a trusted certificate.")
    if port == 0 or "\\" in url or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("Enter a valid HTTPS URL.")
    if not userinfo and "@" in parts.netloc:
        raise ValueError("Remove credentials from the HTTPS URL.")
    return parts


def https_origin(parts):
    return parts.hostname, parts.port or 443


def https_lookup(request, url, *, timeout, cross_origin=False, **kwargs):
    """Follow HTTPS redirects for a lookup. Only public, unauthenticated GETs may change origin."""
    origin = https_origin(require_https(url))
    for _ in range(4):
        response = request(url, timeout=timeout, allow_redirects=False, **kwargs)
        if not (300 <= response.status_code < 400):
            return response
        location = response.headers.get("Location") if response.is_redirect else None
        response.close()
        if not location:
            break
        try:
            url = urljoin(url, location)
        except ValueError:
            raise ValueError("The lookup server returned an invalid redirect.") from None
        target = https_origin(require_https(url))
        if target != origin:
            if not cross_origin or not is_public_target(*target):
                raise ValueError("The lookup redirected outside its allowed HTTPS origin.")
            request = requests.get
            accept = kwargs.get("headers", {}).get("Accept")
            kwargs = {"headers": {"Accept": accept}} if accept else {}
        if response.status_code in (301, 302, 303) and "data" in kwargs:
            request = requests.get
            kwargs.pop("data")
    raise ValueError("The lookup returned an unsupported redirect or too many redirects.")


def request_error(error):
    if isinstance(error, requests.exceptions.SSLError):
        return "TLS verification failed. Check the server certificate."
    if isinstance(error, requests.exceptions.Timeout):
        return "The HTTPS request timed out."
    return "The HTTPS request failed (%s)." % type(error).__name__


def is_local_target(host, port):
    """True when host resolves to a loopback, link-local or unspecified
    address. Used to keep user-supplied hosts (IMAP test, blocklist feeds)
    from reaching services inside the container or cloud metadata
    endpoints. Private LAN ranges stay allowed. A name that does not
    resolve is not local; the connection itself will fail."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, ValueError):
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            return True
    return False


def is_public_target(host, port):
    """True when host resolves and every address it resolves to is a
    global (public) one. For URLs that come from mail, which may not
    reach the LAN either."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, ValueError):
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            return False
    return bool(infos)


DNS_PROBE_NAME = "maps.rspamd.com"
UNBOUND = ("127.0.0.1", 5335)
_DNS_CACHE_SECONDS = 60
_dns_cache = {"at": None, "ok": None}
_dns_lock = threading.Lock()


def _dns_query(name, query_id):
    # Header: id, flags (recursion desired), one question; then QNAME, type A, class IN.
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    return header + qname + struct.pack(">HH", 1, 1)


def dns_a_records(name, server=UNBOUND, timeout=2):
    """Return (DNS response code, A records), or (None, set()) on a failed query."""
    query_id = int.from_bytes(os.urandom(2), "big")
    query = _dns_query(name, query_id)
    addresses = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect(server)
            sock.send(query)
            reply = sock.recv(4096)
        reply_id, flags, questions, answers = struct.unpack_from(">HHHH", reply)
        if (reply_id != query_id or not flags & 0x8000 or flags & 0x0200 or questions != 1
                or reply[12:len(query)].lower() != query[12:].lower()):
            return None, set()
        offset = len(query)
        for _ in range(answers):
            while True:
                size = reply[offset]
                offset += 1
                if size & 0xC0 == 0xC0:
                    offset += 1
                    break
                if size == 0:
                    break
                if size > 63:
                    return None, set()
                offset += size
            kind, record_class, _ttl, size = struct.unpack_from(">HHIH", reply, offset)
            offset += 10
            if offset + size > len(reply):
                return None, set()
            if (kind, record_class, size) == (1, 1, 4):
                addresses.add(socket.inet_ntoa(reply[offset:offset + size]))
            offset += size
    except (OSError, struct.error, IndexError):
        return None, set()
    return flags & 0x000F, addresses


def dns_works(name=DNS_PROBE_NAME, server=UNBOUND, timeout=5, attempts=3):
    """True when the resolver at server answers an A query for name with
    at least one record."""
    for _ in range(attempts):
        query_id = int.from_bytes(os.urandom(2), "big")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                # Connected, so a resolver that is not running fails at once.
                sock.connect(server)
                sock.send(_dns_query(name, query_id))
                reply = sock.recv(1500)
        except OSError:
            continue
        if len(reply) < 12:
            continue
        reply_id, flags, _qd, answers = struct.unpack(">HHHH", reply[:8])
        if reply_id == query_id and flags & 0x000F == 0 and answers > 0:
            return True
    return False


def dns_status():
    """One attempt, cached, so a page does not wait out the probe."""
    with _dns_lock:
        at, ok = _dns_cache["at"], _dns_cache["ok"]
        if at is not None and time.monotonic() - at < _DNS_CACHE_SECONDS:
            return ok
        ok = dns_works(attempts=1)
        _dns_cache.update(at=time.monotonic(), ok=ok)
        return ok
