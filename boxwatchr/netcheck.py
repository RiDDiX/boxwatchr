import ipaddress
import socket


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
