import time
import unittest

import support  # noqa: F401 - sets up the temp data dir before boxwatchr is imported
from boxwatchr.detect import authres
from boxwatchr.detect.common import Mail


class ParseTests(unittest.TestCase):
    def test_parse_rfc8601(self):
        value = ("mx.example.com 1; spf=pass (sender IP is 203.0.113.5) smtp.mailfrom=a.example;"
                 " dkim=fail (bad sig) header.d=a.example; dkim=pass header.d=b.example;\r\n\t"
                 ' dmarc=fail reason="p=reject; aligned" header.from=a.example')
        self.assertEqual(authres.parse(value), ("mx.example.com", {"spf": "pass", "dkim": "pass", "dmarc": "fail"}))

    def test_parse_none_and_odd_values(self):
        self.assertEqual(authres.parse("mx.example.com; none"), ("mx.example.com", {}))
        self.assertEqual(authres.parse("MX.Example.com; spf=softfail; dkim=temperror; dmarc=bogus"),
                         ("mx.example.com", {"spf": "fail", "dkim": "unknown", "dmarc": "unknown"}))
        self.assertEqual(authres.parse("x (comment (nested)); spf/1=neutral"), ("x", {"spf": "none"}))
        self.assertEqual(authres.parse(""), ("", {}))
        started = time.monotonic()
        self.assertEqual(authres.parse("mx.example.com; spf=pass " + "(" * 20000 + ")" * 20000), ("", {}))
        self.assertLess(time.monotonic() - started, 5)

    def test_from_headers_trusts_only_the_account_server(self):
        values = [
            "mx.example.com; spf=fail; dkim=none; dmarc=fail",
            "mx.example.com; spf=pass; dkim=pass; dmarc=pass",
            "forged.example; spf=pass; dkim=pass; dmarc=pass",
        ]
        self.assertEqual(authres.from_headers(values, "MX.example.com"),
                         {"spf": "fail", "dkim": "none", "dmarc": "fail"})
        self.assertIsNone(authres.from_headers(values, ""))
        self.assertIsNone(authres.from_headers(values, "other.example"))

    def test_from_symbols(self):
        self.assertEqual(authres.from_symbols(["R_SPF_ALLOW", "R_DKIM_REJECT", "DMARC_POLICY_REJECT"]),
                         {"spf": "pass", "dkim": "fail", "dmarc": "fail"})
        self.assertEqual(authres.from_symbols({"R_SPF_NA": 0.0, "DMARC_NA": 0.0}),
                         {"spf": "none", "dkim": "unknown", "dmarc": "none"})
        self.assertEqual(authres.from_symbols([{"name": "R_DKIM_ALLOW"}, {"name": "R_DKIM_REJECT"}])["dkim"],
                         "fail")
        self.assertEqual(authres.from_symbols(None), {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"})

    def test_own_domain_unauthenticated(self):
        own = {"example.com"}

        def check(domain, spf, dkim, dmarc):
            return authres.own_domain_unauthenticated(domain, own, {"spf": spf, "dkim": dkim, "dmarc": dmarc})
        self.assertTrue(check("example.com", "pass", "pass", "fail"))
        self.assertTrue(check("mail.example.com", "fail", "none", "none"))
        self.assertFalse(check("example.com", "pass", "none", "none"))
        self.assertFalse(check("example.com", "fail", "fail", "pass"))
        self.assertFalse(check("example.com", "unknown", "unknown", "unknown"))
        self.assertFalse(check("other.example", "fail", "fail", "fail"))


class EnrichTests(unittest.TestCase):
    RAW = (b"Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=example.com;\r\n"
           b" dkim=none; dmarc=fail header.from=example.com\r\nFrom: ceo@example.com\r\nSubject: x\r\n\r\nbody")

    def mail(self, authserv_id):
        return Mail({"account": {"id": "a", "username": "me@example.com", "authserv_id": authserv_id},
                     "raw_message": self.RAW, "sender": "ceo@example.com"})

    def test_header_of_the_account_server(self):
        result = authres.enrich({"rspamd_symbols": ["R_SPF_ALLOW"]}, self.mail("mx.example.com"))
        self.assertEqual(result, {"auth_spf": "fail", "auth_dkim": "none", "auth_dmarc": "fail",
                                  "own_domain_unauthenticated": True})

    def test_symbols_without_authserv_id(self):
        result = authres.enrich({"rspamd_symbols": ["R_SPF_ALLOW", "R_DKIM_ALLOW", "DMARC_POLICY_ALLOW"]},
                                self.mail(None))
        self.assertEqual(result, {"auth_spf": "pass", "auth_dkim": "pass", "auth_dmarc": "pass",
                                  "own_domain_unauthenticated": False})

    def test_headers_dict_without_raw_message(self):
        mail = Mail({"account": {"authserv_id": "mx.example.com"}, "sender": "a@b.example",
                     "headers": {"authentication-results": "other; spf=fail\nmx.example.com; spf=pass;\n dkim=pass"}})
        self.assertEqual(authres.enrich({}, mail)["auth_dkim"], "pass")


if __name__ == "__main__":
    unittest.main()
