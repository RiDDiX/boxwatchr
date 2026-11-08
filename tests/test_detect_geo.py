import ipaddress
import os
import socket
import struct
import threading
import time
import unittest

import support
from boxwatchr import database
from boxwatchr.detect import common, geo
from boxwatchr.detect.common import Mail


def txt_reply(query, texts, rcode=0):
    """A DNS answer to query with one TXT record per text; names compressed."""
    query_id = struct.unpack(">H", query[:2])[0]
    question = query[12:]
    header = struct.pack(">HHHHHH", query_id, 0x8180 | rcode, 1, len(texts), 0, 0)
    answers = b""
    for text in texts:
        data = text.encode("utf-8")
        rdata = bytes([len(data)]) + data
        answers += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
    return header + question + answers


class FakeDns:
    def __init__(self, answers):
        self.answers = answers
        self.names = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                query, peer = self.sock.recvfrom(1500)
            except OSError:
                return
            labels, pos = [], 12
            while query[pos]:
                labels.append(query[pos + 1:pos + 1 + query[pos]].decode())
                pos += 1 + query[pos]
            name = ".".join(labels)
            self.names.append(name)
            self.sock.sendto(txt_reply(query, self.answers.get(name, [])), peer)

    def close(self):
        self.sock.close()


class DnsTests(unittest.TestCase):
    def test_txt_over_udp(self):
        server = FakeDns({"8.8.8.8.origin.asn.cymru.com": ["15169 | 8.8.8.0/24 | US | arin | 2014-03-14"]})
        try:
            self.assertEqual(geo.txt("8.8.8.8.origin.asn.cymru.com", server.address),
                             ["15169 | 8.8.8.0/24 | US | arin | 2014-03-14"])
            self.assertEqual(geo.txt("nothing.example", server.address), [])
        finally:
            server.close()

    def test_parse_txt_checks_id_and_rcode(self):
        query = geo._query("x.example", 77)
        reply = txt_reply(query, ["a", "b"])
        self.assertEqual(geo.parse_txt(reply, 77), ["a", "b"])
        self.assertEqual(geo.parse_txt(reply, 78), [])
        self.assertEqual(geo.parse_txt(txt_reply(query, [], rcode=3), 77), [])

    def test_unreachable_resolver(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        address = sock.getsockname()
        sock.close()
        orig = geo.DNS_TIMEOUT
        geo.DNS_TIMEOUT = 0.2
        try:
            self.assertIsNone(geo.txt("x.example", address))
        finally:
            geo.DNS_TIMEOUT = orig
            support.drain_logs()

    def test_resolver_from_resolv_conf(self):
        path = os.path.join(support.TMP_DIR, "resolv.conf")
        with open(path, "w") as handle:
            handle.write("# comment\nsearch lan\nnameserver 10.0.0.53\nnameserver 1.1.1.1\n")
        orig = geo.RESOLV_CONF
        try:
            geo.RESOLV_CONF = path
            self.assertEqual(geo.resolver(), ("10.0.0.53", 53))
            geo.RESOLV_CONF = path + ".missing"
            self.assertEqual(geo.resolver(), ("127.0.0.1", 53))
        finally:
            geo.RESOLV_CONF = orig


class SendingIpTests(unittest.TestCase):
    RECEIVED = [
        "from localhost (localhost [127.0.0.1]) by imap.example.com with LMTP",
        "from mx1.example.com (mx1.example.com [81.169.145.10]) by store.example.com with ESMTPS",
        "from mail.sender.example (mail.sender.example [91.198.174.192]) by mx1.example.com with ESMTPS",
        "from [192.168.1.20] (helo) by mail.sender.example",
    ]

    def test_first_public_ip(self):
        self.assertEqual(geo.sending_ip(self.RECEIVED), ipaddress.ip_address("81.169.145.10"))

    def test_own_hops_are_skipped_with_authserv_id(self):
        self.assertEqual(geo.sending_ip(self.RECEIVED, "mx1.example.com"), ipaddress.ip_address("91.198.174.192"))
        # Documentation and private ranges never count as the sender.
        self.assertIsNone(geo.sending_ip(["from a (a [203.0.113.5]) by b"]))

    def test_ipv6_and_no_ip(self):
        self.assertEqual(geo.sending_ip(["from x ([IPv6:2001:4860:4860::8888]) by y"]),
                         ipaddress.ip_address("2001:4860:4860::8888"))
        self.assertIsNone(geo.sending_ip(["by mx.example.com with LMTP", "from a (a [10.1.2.3]) by b"]))
        self.assertIsNone(geo.sending_ip([]))


class LookupTests(unittest.TestCase):
    def setUp(self):
        self._txt = geo.txt
        self.names = []
        geo._cache.clear()

    def tearDown(self):
        geo.txt = self._txt
        database.set_config("geo_enabled", "false")

    def answer(self, answers):
        def txt(name, server=None):
            self.names.append(name)
            return answers.get(name, [])
        geo.txt = txt

    def test_origin_answer(self):
        self.answer({"5.113.0.203.origin.asn.cymru.com": ["64500 | 203.0.113.0/24 | de | ripencc | 2001-01-01"]})
        ip = ipaddress.ip_address("203.0.113.5")
        self.assertEqual(geo.lookup(ip), ("DE", "AS64500"))
        self.assertEqual(geo.lookup(ip), ("DE", "AS64500"))
        self.assertEqual(len(self.names), 1)

    def test_country_from_the_as_when_missing(self):
        self.answer({"5.113.0.203.origin.asn.cymru.com": ["64500 | 203.0.113.0/24 |  | ripencc |"],
                     "AS64500.asn.cymru.com": ["64500 | NL | ripencc | 2001-01-01 | EXAMPLE-AS, NL"]})
        self.assertEqual(geo.lookup(ipaddress.ip_address("203.0.113.5")), ("NL", "AS64500"))

    def test_failures_are_cached_an_hour_and_break_the_circuit(self):
        common._breakers.clear()
        self.addCleanup(common._breakers.clear)

        def broken(name, server=None):
            self.names.append(name)
        geo.txt = broken
        ip = ipaddress.ip_address("203.0.113.5")
        self.assertEqual(geo.lookup(ip), ("", ""))
        self.assertEqual(geo.lookup(ip), ("", ""))
        self.assertEqual(len(self.names), 1)
        for n in range(2, 5):
            geo.lookup(ipaddress.ip_address("203.0.113.%d" % n))
        # Three failures in a row: Team Cymru is left alone for a while.
        self.assertEqual(len(self.names), 3)
        self.assertTrue(common.source_down("cymru"))

    def test_ipv6_name_and_no_answer(self):
        self.answer({})
        self.assertEqual(geo.lookup(ipaddress.ip_address("2001:db8::1")), ("", ""))
        self.assertTrue(self.names[0].endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com"))
        self.assertEqual(geo.lookup(ipaddress.ip_address("2001:db8::1")), ("", ""))
        self.assertEqual(len(self.names), 1)
        self.assertLess(geo._cache["2001:db8::1"][0] - time.monotonic(), geo._ERROR_SECONDS + 1)
        original = geo._CACHE_SIZE
        geo._CACHE_SIZE = 2
        try:
            for n in range(5):
                geo.lookup(ipaddress.ip_address("203.0.113.%d" % n))
        finally:
            geo._CACHE_SIZE = original
        self.assertLessEqual(len(geo._cache), 2)

    def test_enrich_is_opt_in(self):
        self.answer({"192.174.198.91.origin.asn.cymru.com": ["64500 | 91.198.174.0/24 | US | arin | 2001-01-01"]})
        mail = Mail({"raw_message": b"Received: from a (a [91.198.174.192]) by mx.example.com\r\nSubject: x\r\n\r\n"})
        self.assertEqual(geo.enrich({}, mail), {})
        database.set_config("geo_enabled", "true")
        self.assertEqual(geo.enrich({}, mail), {"sending_country": "US", "sending_asn": "AS64500"})


if __name__ == "__main__":
    support.fresh_db()
    unittest.main()
