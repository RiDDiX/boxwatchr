import threading
import time
import unittest
from unittest import mock

import requests
import support
from boxwatchr import database
from boxwatchr.detect import nrd
from boxwatchr.detect.common import Mail
from test_detect_schema import make_db


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code = status
        self.data = data

    def json(self):
        if self.data is None:
            raise ValueError("no json")
        return self.data


def rdap(date):
    return {"events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": date}]}


class NrdTests(unittest.TestCase):
    def setUp(self):
        make_db()
        self._get = nrd.requests.get
        self.urls = []
        self.answer = FakeResponse(200, rdap("2001-02-03T04:05:06Z"))

        def get(url, **kwargs):
            self.urls.append(url)
            self.assertEqual(kwargs["timeout"], nrd.TIMEOUT)
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer
        nrd.requests.get = get

    def tearDown(self):
        nrd.requests.get = self._get
        database.set_config("nrd_enabled", "false")
        support.drain_logs()

    def test_registration_date(self):
        self.assertEqual(nrd.registration_date(rdap("2020-05-01T10:00:00+02:00")), "2020-05-01 08:00:00")
        self.assertEqual(nrd.registration_date({"events": []}), "")
        self.assertEqual(nrd.registration_date({"events": "x"}), "")
        self.assertEqual(nrd.registration_date([]), "")

    def test_lookup_is_cached(self):
        self.assertEqual(nrd.lookup("mail.example.co.uk"), "2001-02-03 04:05:06")
        self.assertEqual(nrd.lookup("www.example.co.uk"), "2001-02-03 04:05:06")
        self.assertEqual(self.urls, ["https://rdap.org/domain/example.co.uk"])
        self.assertGreater(nrd.age_days("example.co.uk"), 9000)

    def test_rdap_follows_public_https_redirects_only(self):
        redirect = requests.Response()
        redirect.status_code = 302
        redirect._content_consumed = True
        redirect.headers["Location"] = "https://registry.example/domain/example.org"
        result = FakeResponse(200, rdap("2001-02-03T04:05:06Z"))
        with mock.patch.object(nrd.netcheck, "is_public_target", return_value=True), \
                mock.patch.object(nrd.requests, "get", side_effect=[redirect, result]) as get:
            self.assertEqual(nrd._fetch("example.org"), ("2001-02-03 04:05:06", ""))
            self.assertEqual(get.call_count, 2)
            self.assertEqual(get.call_args.args[0], redirect.headers["Location"])
            self.assertFalse(get.call_args.kwargs["allow_redirects"])
        redirect.headers["Location"] = "http://registry.example/domain/example.org"
        with mock.patch.object(nrd.requests, "get", return_value=redirect) as get:
            self.assertEqual(nrd._fetch("example.org"), ("", "unreachable"))
            self.assertEqual(get.call_count, 1)

    def test_not_found_is_cached_a_month_errors_a_day(self):
        self.answer = FakeResponse(404)
        self.assertEqual(nrd.age_days("example.de"), -1)
        self.answer = requests.ConnectionError("down")
        self.assertEqual(nrd.age_days("example.org"), -1)
        nrd.age_days("example.de")
        nrd.age_days("example.org")
        self.assertEqual(len(self.urls), 2)
        with database.db_connection() as conn:
            conn.execute("UPDATE domain_age SET checked_at = datetime('now', '-2 days')")
            conn.commit()
        nrd.age_days("example.de")
        nrd.age_days("example.org")
        self.assertEqual(self.urls[2:], ["https://rdap.org/domain/example.org"])
        with database.db_connection() as conn:
            errors = dict(conn.execute("SELECT domain, error FROM domain_age").fetchall())
        self.assertEqual(errors, {"example.de": "not found", "example.org": "unreachable"})

    def test_bad_answers(self):
        self.answer = FakeResponse(500)
        self.assertEqual(nrd.lookup("a.example"), "")
        self.answer = FakeResponse(200)
        self.assertEqual(nrd.lookup("b.example"), "")
        self.assertEqual(nrd.lookup("localhost"), "")

    def test_threads_share_one_request(self):
        def slow(url, **kwargs):
            self.urls.append(url)
            time.sleep(0.2)
            return FakeResponse(200, rdap("2026-10-01T00:00:00Z"))
        nrd.requests.get = slow
        results = []
        threads = [threading.Thread(target=lambda: results.append(nrd.lookup("new.example"))) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, ["2026-10-01 00:00:00"] * 5)
        self.assertEqual(len(self.urls), 1)

    def test_enrich_is_opt_in(self):
        mail = Mail({"sender": "a@fresh.example"})
        self.assertEqual(nrd.enrich({}, mail), {})
        self.assertEqual(self.urls, [])
        database.set_config("nrd_enabled", "true")
        self.answer = FakeResponse(200, rdap(time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.time() - 3 * 86400))))
        self.assertEqual(nrd.enrich({}, mail), {"domain_age_days": 3, "domain_is_new": True})


if __name__ == "__main__":
    unittest.main()
