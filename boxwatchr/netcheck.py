import ipaddress
import os
import socket
import struct
import threading
import time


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
