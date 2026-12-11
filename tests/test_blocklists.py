import http.server
import os
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import support
from boxwatchr import blocklists, config, database, netcheck, notify, rspamd_admin


class Handler(http.server.BaseHTTPRequestHandler):
    files = {}
    requests = []
    auth = []

    def do_GET(self):
        Handler.requests.append((self.path, self.headers.get("If-None-Match")))
        Handler.auth.append((self.path, self.headers.get("Auth-Key")))
        if self.path == "/drip":
            # Never finishes, but each piece comes well within the read timeout.
            self.send_response(200)
            self.send_header("Content-Length", "1000000")
            self.end_headers()
            try:
                for _ in range(30):
                    self.wfile.write(b"a.example\n")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/list.txt")
            self.end_headers()
            return
        if self.path in ("/away", "/downgrade"):
            scheme = "https" if self.path == "/away" else "http"
            self.send_response(302)
            self.send_header("Location", "%s://localhost:%s/list.txt" % (scheme, self.server.server_address[1]))
            self.end_headers()
            return
        body = Handler.files.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        etag = '"%s"' % len(body)
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def add_source(source_id, name, kind="domain", enabled=1, entries=(), last_fetched_at=None, refresh_hours=24):
    with database._db() as conn:
        conn.execute(
            "INSERT INTO blocklist_sources (id, name, url, kind, enabled, refresh_hours, last_fetched_at)"
            " VALUES (?, ?, 'https://example.org/x', ?, ?, ?, ?)",
            (source_id, name, kind, enabled, refresh_hours, last_fetched_at)
        )
        conn.executemany("INSERT INTO blocklist_entries VALUES (?, ?)", [(source_id, e) for e in entries])
        conn.commit()


def clear_sources():
    with database._db() as conn:
        conn.execute("DELETE FROM blocklist_sources")
        conn.commit()


class ParseTests(unittest.TestCase):
    def test_formats(self):
        cases = {
            "example.com": "example.com",
            "  Example.COM.  ": "example.com",
            "0.0.0.0 ads.example.org": "ads.example.org",
            "127.0.0.1\ttrack.example.net # comment": "track.example.net",
            "||Tracker.Example.NET^$third-party": "tracker.example.net",
            "https://evil.example/path?x=1": "evil.example",
            "http://user@phish.example:8080/": "phish.example",
            "*.wild.example": "wild.example",
            "spam.example/landing": "spam.example",
            "Bob@Spam.Example": "bob@spam.example",
            "# comment": None,
            "! adblock comment": None,
            "[Adblock Plus 2.0]": None,
            "@@||allowed.example^": None,
            "example.com##.banner": None,
            "localhost": None,
            "127.0.0.1 localhost": None,
            "1.2.3.44": None,
            "not a domain": None,
            "-bad-.example": None,
            '"123","2026-10-26 10:00:00","http://Evil.example/x.exe","online","malware_download"': "evil.example",
            '"id","dateadded","url","url_status","threat"': None,
            "": None,
        }
        for line, expected in cases.items():
            self.assertEqual(blocklists.parse_line(line), expected, line)

    def test_link_hosts_and_skip_list(self):
        text = "\n".join([
            "# URLhaus hostfile", "127.0.0.1\tevil.example", "127.0.0.1\tPhish.Example.co.uk",
            "127.0.0.1\tfoo.github.io", "github.io", "x.web.core.windows.net", "a.sharepoint.com",
            "co.uk", "1.2.3.4", "notgithub.io",
        ])
        self.assertEqual(blocklists.parse(text, "url_host"),
                         (["evil.example", "notgithub.io", "phish.example.co.uk"], False))
        self.assertEqual(blocklists.parse("x@foo.blogspot.com\ny@ok.example\n", "sender"), (["y@ok.example"], False))
        self.assertTrue(blocklists.skipped("cloudfront.net"))
        self.assertFalse(blocklists.skipped("example.com"))
        self.assertTrue(blocklists.skipped("gmail.com"))
        self.assertTrue(blocklists.skipped("mx.outlook.com"))
        self.assertFalse(blocklists.skipped("spammer@gmail.com"))

    def test_parse_filters_kind_and_dedupes(self):
        text = "b.example\na.example\nB.example\nx@a.example\n# c\n"
        self.assertEqual(blocklists.parse(text, "domain"), (["a.example", "b.example"], False))
        self.assertEqual(blocklists.parse(text, "sender"), (["x@a.example"], False))

    def test_cap(self):
        original = blocklists.MAX_ENTRIES
        blocklists.MAX_ENTRIES = 3
        try:
            values, truncated = blocklists.parse("e.example\nd.example\nd.example\nc.example\nb.example\n", "domain")
        finally:
            blocklists.MAX_ENTRIES = original
        self.assertTrue(truncated)
        self.assertEqual(values, ["c.example", "d.example", "e.example"])


class LookupTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        clear_sources()
        support.add_account("acct")
        add_source("d", "Domains", entries=["example.com"])
        add_source("s", "Senders", kind="sender", entries=["bob@other.example"])
        add_source("off", "Off", enabled=0, entries=["example.com", "other.example"])

    def test_parent_domain_and_address(self):
        result = blocklists.lookup("Someone@Mail.Example.com")
        self.assertEqual((result["value"], result["domain_sources"], result["sender_sources"]),
                         ("someone@mail.example.com", ["Domains"], []))
        self.assertIsNone(result["account"])
        self.assertEqual(blocklists.lookup("example.com")["domain_sources"], ["Domains"])
        self.assertEqual(blocklists.lookup("notexample.com")["domain_sources"], [])
        result = blocklists.lookup("bob@other.example")
        self.assertEqual((result["domain_sources"], result["sender_sources"]), ([], ["Senders"]))

    def test_account_lists(self):
        database.add_account_list_entry("acct", "block_domain", "example.com")
        database.add_account_list_entry("acct", "allow_sender", "ok@example.com")
        flags = blocklists.lookup("ok@sub.example.com", "acct")["account"]
        self.assertEqual(flags, {
            "sender_in_allowlist": False, "sender_in_blocklist": False,
            "sender_domain_in_allowlist": False, "sender_domain_in_blocklist": True,
        })
        self.assertTrue(blocklists.lookup("ok@example.com", "acct")["account"]["sender_in_allowlist"])
        self.assertFalse(blocklists.lookup("example.com", "acct")["account"]["sender_in_allowlist"])


class MapTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        clear_sources()
        self.dir = tempfile.mkdtemp(dir=support.TMP_DIR)
        self._dirs = (config.RSPAMD_LOCAL_D, config.RSPAMD_MAPS_DIR)
        config.RSPAMD_LOCAL_D = os.path.join(self.dir, "local.d")
        config.RSPAMD_MAPS_DIR = os.path.join(self.dir, "maps")
        os.mkdir(config.RSPAMD_LOCAL_D)
        os.mkdir(config.RSPAMD_MAPS_DIR)

    def tearDown(self):
        config.RSPAMD_LOCAL_D, config.RSPAMD_MAPS_DIR = self._dirs

    def read(self, *parts):
        with open(os.path.join(self.dir, *parts)) as f:
            return f.read()

    def test_union_of_enabled_sources(self):
        add_source("a", "A", entries=["b.example", "a.example"])
        add_source("b", "B", entries=["a.example", "c.example"])
        add_source("off", "Off", enabled=0, entries=["off.example"])
        add_source("s", "S", kind="sender", entries=["x@y.example"])
        add_source("u", "U", kind="url_host", entries=["evil.example"])

        self.assertTrue(blocklists.write_maps())
        header = "# Managed by boxwatchr from the enabled blocklist feeds. Changes here are overwritten.\n"
        self.assertEqual(self.read("maps", "blocklist_domains.map"), header + "a.example\nb.example\nc.example\n")
        self.assertEqual(self.read("maps", "blocklist_senders.map"), header + "x@y.example\n")
        self.assertEqual(self.read("maps", "blocklist_urlhosts.map"), header + "evil.example\n")
        multimap = self.read("local.d", "multimap.conf")
        self.assertTrue(multimap.startswith("# Managed by boxwatchr"))
        self.assertIn('map = "file://%s/blocklist_domains.map";' % config.RSPAMD_MAPS_DIR, multimap)
        self.assertIn('map = "file://%s/blocklist_senders.map";' % config.RSPAMD_MAPS_DIR, multimap)
        for symbol in ("BW_BLOCKLIST_DOMAIN {", "BW_BLOCKLIST_SENDER {"):
            self.assertIn(symbol, multimap)
        self.assertIn('extract_from = "both";', multimap)
        self.assertIn('one_shot = true;', multimap)
        self.assertIn('score = 0.0;', multimap.split("BW_BLOCKLIST_FROM_HDR {")[1].split("}")[0])
        self.assertIn(
            'BW_BLOCKLIST_URL {\n  type = "url";\n  map = "file://%s/blocklist_urlhosts.map";\n  score = 6.0;\n'
            '  description = "Link host is on a boxwatchr blocklist feed";\n}\n' % config.RSPAMD_MAPS_DIR, multimap)
        # Link hosts never count as a sender domain for the rules.
        self.assertEqual(database.get_blocklist_hits(["evil.example"], ""), {"domain": [], "sender": []})
        self.assertNotIn("multimap {", multimap)
        mode = os.stat(os.path.join(config.RSPAMD_MAPS_DIR, "blocklist_domains.map")).st_mode & 0o777
        self.assertEqual(mode, 0o644)

        mtime = os.stat(os.path.join(config.RSPAMD_MAPS_DIR, "blocklist_domains.map")).st_mtime_ns
        self.assertFalse(blocklists.write_maps())
        self.assertEqual(os.stat(os.path.join(config.RSPAMD_MAPS_DIR, "blocklist_domains.map")).st_mtime_ns, mtime)

        database.set_blocklist_source_enabled("b", False)
        blocklists.write_maps()
        self.assertEqual(self.read("maps", "blocklist_domains.map"), header + "a.example\nb.example\n")

    def test_new_multimap_restarts_rspamd_once(self):
        applied = []
        saved = (rspamd_admin.can_restart, rspamd_admin.apply)
        rspamd_admin.can_restart = lambda: True
        rspamd_admin.apply = lambda: (applied.append(1), (True, "ok"))[1]
        blocklists._multimap_created.clear()
        try:
            self.assertTrue(blocklists.write_maps())
            blocklists.apply_new_multimap()
            blocklists.apply_new_multimap()
            self.assertEqual(applied, [1])
            # A rewrite of an existing file waits for the user's Apply.
            with open(os.path.join(config.RSPAMD_LOCAL_D, "multimap.conf"), "a") as f:
                f.write("# edited\n")
            self.assertTrue(blocklists.write_maps())
            blocklists.apply_new_multimap()
            self.assertEqual(applied, [1])
            with open(os.path.join(config.RSPAMD_LOCAL_D, "multimap.conf"), "w") as f:
                f.write(blocklists.multimap_conf().replace("score = 0.0;", "score = 6.0;"))
            self.assertTrue(blocklists.write_maps())
            blocklists.apply_new_multimap()
            blocklists.apply_new_multimap()
            self.assertEqual(applied, [1, 1])
        finally:
            rspamd_admin.can_restart, rspamd_admin.apply = saved

    def test_foreign_multimap_left_alone(self):
        with open(os.path.join(config.RSPAMD_LOCAL_D, "multimap.conf"), "w") as f:
            f.write("MY_RULE { }\n")
        self.assertFalse(blocklists.write_maps())
        self.assertEqual(self.read("local.d", "multimap.conf"), "MY_RULE { }\n")

    def test_missing_directories_are_skipped(self):
        config.RSPAMD_MAPS_DIR = os.path.join(self.dir, "nope")
        self.assertFalse(blocklists.write_maps())
        self.assertFalse(os.path.exists(config.RSPAMD_MAPS_DIR))


class DueTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        clear_sources()
        blocklists._failed_at.clear()

    def test_is_due(self):
        now = datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)
        stamp = lambda delta: (now - delta).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
        add_source("never", "Never")
        add_source("fresh", "Fresh", last_fetched_at=stamp(timedelta(hours=1)))
        add_source("old", "Old", last_fetched_at=stamp(timedelta(hours=25)))
        add_source("short", "Short", last_fetched_at=stamp(timedelta(hours=2)), refresh_hours=1)
        add_source("off", "Off", enabled=0)
        add_source("failed", "Failed")
        blocklists._failed_at["failed"] = now - timedelta(minutes=5)
        due = {row["id"] for row in database.get_blocklist_sources() if blocklists.is_due(row, now)}
        self.assertEqual(due, {"never", "old", "short"})

    def test_refresh_due_only_touches_due_sources(self):
        add_source("never", "Never")
        add_source("fresh", "Fresh", last_fetched_at=support.now())
        calls = []
        original = (blocklists.refresh_source, blocklists.write_maps)
        blocklists.refresh_source = lambda row: calls.append(row["id"]) or True
        blocklists.write_maps = lambda: calls.append("maps")
        try:
            self.assertTrue(blocklists.refresh_due())
        finally:
            blocklists.refresh_source, blocklists.write_maps = original
        self.assertEqual(calls, ["never", "maps"])


class FetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert = os.path.join(support.TMP_DIR, "feeds.pem")
        key = os.path.join(support.TMP_DIR, "feeds.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-keyout", key, "-out", cls.cert], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.base = "https://127.0.0.1:%s" % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        bundle = mock.patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": self.cert})
        bundle.start()
        self.addCleanup(bundle.stop)
        support.fresh_db()
        clear_sources()
        blocklists._failed_at.clear()
        Handler.files = {"/list.txt": b"# feed\nspam.example\n0.0.0.0 ads.example\nnot valid\n",
                         "/empty.txt": b"<html>oops</html>\n"}
        Handler.requests = []
        Handler.auth = []
        self._local = netcheck.is_local_target
        self._dirs = (config.RSPAMD_LOCAL_D, config.RSPAMD_MAPS_DIR)
        config.RSPAMD_LOCAL_D = config.RSPAMD_MAPS_DIR = os.path.join(support.TMP_DIR, "missing")
        self.events = []
        self._emit = notify.emit
        notify.emit = lambda event, account_id=None, payload=None: self.events.append((event, account_id, payload))

    def tearDown(self):
        notify.emit = self._emit
        netcheck.is_local_target = self._local
        config.RSPAMD_LOCAL_D, config.RSPAMD_MAPS_DIR = self._dirs

    def allow_loopback(self):
        netcheck.is_local_target = lambda host, port: False

    def test_loopback_is_refused(self):
        source_id = database.add_blocklist_source("Local", self.base + "/list.txt", "domain")
        self.assertEqual(blocklists.refresh_now(source_id), 0)
        row = database.get_blocklist_source(source_id)
        self.assertEqual(row["last_status"], "error")
        self.assertIn("points at this machine", row["last_error"])
        self.assertEqual(Handler.requests, [])
        self.assertIn("https://", blocklists.check_url("ftp://example.org/x"))

    def test_requires_https_and_a_trusted_certificate(self):
        self.allow_loopback()
        with self.assertRaisesRegex(blocklists.FetchError, "https://"):
            blocklists.fetch("http://feeds.example/list.txt", headers={"Auth-Key": "secret"})
        with self.assertRaisesRegex(blocklists.FetchError, "https://"):
            blocklists.fetch(self.base + "/downgrade", headers={"Auth-Key": "secret"})
        self.assertEqual(Handler.auth, [("/downgrade", "secret")])
        source_id = database.add_blocklist_source("Untrusted", self.base + "/list.txt", "domain")
        with mock.patch.dict(os.environ, {"REQUESTS_CA_BUNDLE": "", "CURL_CA_BUNDLE": ""}):
            self.assertEqual(blocklists.refresh_now(source_id), 0)
        self.assertIn("certificate", database.get_blocklist_source(source_id)["last_error"])
        self.assertEqual(Handler.auth, [("/downgrade", "secret")])

    def test_fetch_redirect_and_conditional_get(self):
        self.allow_loopback()
        source_id = database.add_blocklist_source("Local", self.base + "/redirect", "domain")
        self.assertEqual(blocklists.refresh_now(source_id), 1)
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["entry_count"], row["last_status"], row["etag"]), (2, "ok", '"%s"' % len(Handler.files["/list.txt"])))
        self.assertEqual(database.get_enabled_blocklist_values("domain"), ["ads.example", "spam.example"])

        self.assertEqual(blocklists.refresh_now(source_id), 0)
        self.assertEqual(database.get_blocklist_source(source_id)["last_status"], "not modified")
        self.assertEqual(Handler.requests[-1], ("/list.txt", row["etag"]))
        self.assertEqual(database.count_entries(source_id), 2)

    def test_auth_header_stays_on_the_feed_host(self):
        self.allow_loopback()
        key = {"Auth-Key": "secret"}
        blocklists.fetch(self.base + "/redirect", headers=key)
        self.assertEqual(Handler.auth, [("/redirect", "secret"), ("/list.txt", "secret")])
        Handler.auth = []
        blocklists.fetch(self.base + "/away", headers=key)
        self.assertEqual(Handler.auth, [("/away", "secret"), ("/list.txt", None)])

    def test_refresh_source_sends_the_feed_key(self):
        sent = []
        original = blocklists.fetch
        blocklists.fetch = lambda url, etag=None, last_modified=None, headers=None: sent.append(headers)
        try:
            own = database.add_blocklist_source("Own", "https://feeds.example/x", "domain",
                                                auth_header="X-Key", auth_key="feedkey")
            abuse = database.add_blocklist_source("URLhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", "url_host")
            plain = database.add_blocklist_source("Plain", "https://feeds.example/y", "domain")
            for source_id in (own, abuse, plain):
                blocklists.refresh_source(database.get_blocklist_source(source_id))
            self.assertEqual(sent, [{"X-Key": "feedkey"}, {}, {}])
            config.save({"hash_mb_key": "mbkey"})
            sent.clear()
            for source_id in (own, abuse, plain):
                blocklists.refresh_source(database.get_blocklist_source(source_id))
            self.assertEqual(sent, [{"X-Key": "feedkey"}, {"Auth-Key": "mbkey"}, {}])
        finally:
            blocklists.fetch = original

    def test_auth_key_placeholder_in_the_url(self):
        self.allow_loopback()
        Handler.files["/exports/k%2Fy/list.txt"] = Handler.files["/list.txt"]
        source_id = database.add_blocklist_source("Export", self.base + "/exports/{auth_key}/list.txt", "domain",
                                                  auth_key="k/y")
        self.assertEqual(blocklists.refresh_now(source_id), 1)
        self.assertEqual(Handler.auth, [("/exports/k%2Fy/list.txt", "k/y")])
        self.assertEqual(database.get_blocklist_source(source_id)["url"], self.base + "/exports/{auth_key}/list.txt")

    def test_auth_key_placeholder_without_a_key(self):
        self.allow_loopback()
        source_id = database.add_blocklist_source("Export", self.base + "/exports/{auth_key}/list.txt", "domain")
        self.assertEqual(blocklists.refresh_now(source_id), 0)
        self.assertEqual(Handler.requests, [])
        self.assertIn("needs an auth key", database.get_blocklist_source(source_id)["last_error"])

    def test_in_flight_refresh_cannot_update_disabled_deleted_or_replaced_feed(self):
        events = (
            lambda source_id: database.set_blocklist_source_enabled(source_id, False),
            database.delete_blocklist_source,
            lambda source_id: database.set_blocklist_source_auth(
                source_id, "Auth-Key", url="https://example.org/replacement",
                download=(["new.example"], support.now(), "ok", None, None)),
        )
        for change in events:
            with self.subTest(change=change):
                source_id = database.add_blocklist_source("Local", self.base + "/list.txt", "domain")
                row = database.get_blocklist_source(source_id)

                def fetch_and_change(*_, change=change, source_id=source_id):
                    change(source_id)
                    return "stale.example", None, None

                with mock.patch.object(blocklists, "fetch", side_effect=fetch_and_change):
                    self.assertFalse(blocklists.refresh_source(row))
                self.assertNotIn("stale.example", database.get_enabled_blocklist_values("domain"))
                stored = database.get_blocklist_source(source_id)
                if stored is not None:
                    self.assertEqual(stored["entry_count"], int(stored["enabled"]))

    def test_auth_key_is_masked_in_errors(self):
        original = blocklists.fetch

        def fail(url, etag=None, last_modified=None, headers=None):
            raise blocklists.requests.exceptions.ConnectionError("Max retries exceeded with url: %s" % url)
        blocklists.fetch = fail
        try:
            source_id = database.add_blocklist_source(
                "Export", "https://feeds.example/exports/{auth_key}/list.txt", "domain", auth_key="topsecret")
            blocklists.refresh_source(database.get_blocklist_source(source_id))
        finally:
            blocklists.fetch = original
        error = database.get_blocklist_source(source_id)["last_error"]
        self.assertIn("HTTPS request failed", error)
        self.assertNotIn("/exports/", error)
        self.assertNotIn("topsecret", error)
        self.assertNotIn("topsecret", self.events[-1][2]["message"])

    def test_bad_downloads_keep_old_entries(self):
        self.allow_loopback()
        source_id = database.add_blocklist_source("Local", self.base + "/empty.txt", "domain")
        database.replace_blocklist_entries(source_id, ["keep.example"], support.now())
        blocklists.refresh_now(source_id)
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["last_status"], row["entry_count"]), ("error", 1))
        self.assertIn("no valid domain entries", row["last_error"])
        [(event, account_id, payload)] = [e for e in self.events if e[0] == "feed_failed"]
        self.assertIsNone(account_id)
        self.assertEqual(payload["feed"], "Local")
        self.assertIn("no valid domain entries", payload["message"])

        original = blocklists.MAX_BYTES
        blocklists.MAX_BYTES = 10
        try:
            with self.assertRaises(blocklists.FetchError):
                blocklists.fetch(self.base + "/list.txt")
        finally:
            blocklists.MAX_BYTES = original
        with self.assertRaises(blocklists.FetchError):
            blocklists.fetch(self.base + "/nothing")

    def test_shrunk_download_keeps_old_entries(self):
        self.allow_loopback()
        source_id = database.add_blocklist_source("Local", self.base + "/list.txt", "domain")
        database.replace_blocklist_entries(source_id, ["d%s.example" % i for i in range(100)], support.now())
        self.assertEqual(blocklists.refresh_now(source_id), 0)
        row = database.get_blocklist_source(source_id)
        self.assertEqual((row["last_status"], row["entry_count"]), ("error", 100))
        self.assertIn("instead of about 100", row["last_error"])
        with self.assertLogs("boxwatchr.blocklists", "WARNING") as cm:
            self.assertEqual(blocklists.refresh_now(source_id), 1)
        self.assertEqual(database.get_blocklist_source(source_id)["entry_count"], 2)
        self.assertTrue(any("two downloads in a row" in m for m in cm.output))
        database.replace_blocklist_entries(source_id, ["d%s.example" % i for i in range(99)], support.now())
        self.assertEqual(blocklists.refresh_now(source_id), 1)
        self.assertEqual(database.get_blocklist_source(source_id)["entry_count"], 2)

    def test_slow_download_hits_the_total_deadline(self):
        self.allow_loopback()
        original = blocklists.FETCH_TIMEOUT
        blocklists.FETCH_TIMEOUT = 0.5
        started = time.monotonic()
        try:
            with self.assertRaises(blocklists.FetchError) as cm:
                blocklists.fetch(self.base + "/drip")
        finally:
            blocklists.FETCH_TIMEOUT = original
        self.assertIn("took longer", str(cm.exception))
        self.assertLess(time.monotonic() - started, 2)


if __name__ == "__main__":
    unittest.main()
