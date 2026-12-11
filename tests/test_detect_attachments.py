import base64
import hashlib
import io
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from email.mime.application import MIMEApplication
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import py7zr
import pyzipper
import requests
import support
from boxwatchr import database, rspamd_admin
from boxwatchr.detect import attachments as att, common
from boxwatchr.detect.common import Mail, Part
from PIL import Image
from test_detect_schema import make_db


def encrypted_zip(files, password="s3cret"):
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(password.encode())
        for name, content in files.items():
            archive.writestr(name, content)
    return buf.getvalue()


def encrypted_7z(files, password="s3cret"):
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", password=password) as archive:
        for name, content in files.items():
            archive.writestr(content, name)
    return buf.getvalue()


def png():
    buf = io.BytesIO()
    Image.new("RGB", (20, 20), "white").save(buf, "PNG")
    return buf.getvalue()


def rar4(file_flags=0x8000, main_flags=0):
    main = struct.pack("<HBHH", 0, 0x73, main_flags, 13) + b"\0" * 6
    file_header = struct.pack("<HBHH", 0, 0x74, file_flags, 32) + struct.pack("<I", 0) + b"\0" * 21
    return b"Rar!\x1a\x07\x00" + main + file_header


def rar5(encrypted_file=False, encrypted_headers=False):
    def header(body, data=b""):
        return b"\0\0\0\0" + bytes([len(body)]) + body + data
    out = b"Rar!\x1a\x07\x01\x00"
    if encrypted_headers:
        return out + header(bytes([4, 0]) + b"\0" * 20)
    out += header(bytes([1, 0, 0]))
    record_body = bytes([1 if encrypted_file else 2]) + b"\0" * 10
    record = bytes([len(record_body)]) + record_body
    out += header(bytes([2, 3, len(record), 5]) + b"\0" * 6 + record, b"DATA!")
    return out + header(bytes([5, 0, 0]))


class FakeClamd:
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory()
        self.address = os.path.join(self.directory.name, "clamd.sock")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(self.address)
        self.sock.listen(5)
        self.scanned = []
        threading.Thread(target=self.serve, daemon=True).start()

    def recv_exact(self, conn, size):
        data = b""
        while len(data) < size:
            chunk = conn.recv(size - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                self.recv_exact(conn, 10)  # zINSTREAM\0
                data = b""
                while True:
                    size = struct.unpack(">I", self.recv_exact(conn, 4))[0]
                    if not size:
                        break
                    data += self.recv_exact(conn, size)
                self.scanned.append(data)
                conn.sendall(b"stream: Eicar-Test-Signature FOUND\0" if b"EICAR" in data else b"stream: OK\0")

    def close(self):
        self.sock.close()
        self.directory.cleanup()


class SmugglingTests(unittest.TestCase):
    def test_html_attachment_and_body(self):
        script = b"<script>var b = new Blob([atob(x)]); a.href = URL.createObjectURL(b);</script>"
        self.assertTrue(att.html_smuggling([Part("invoice.html", "application/octet-stream", script, True)], []))
        self.assertTrue(att.html_smuggling([Part("x.svg", "image/svg+xml", script, True)], []))
        self.assertTrue(att.html_smuggling([], ['<a href="data:application/octet-stream;base64,AAA">']))
        self.assertTrue(att.html_smuggling([], ["navigator.msSaveOrOpenBlob(b)"]))
        self.assertFalse(att.html_smuggling([Part("notes.txt", "text/plain", script, True)], []))
        self.assertFalse(att.html_smuggling([], ["<p>The blob of paint dried.</p>"]))


class QrTests(unittest.TestCase):
    def setUp(self):
        self._zbar = att._zbar

    def tearDown(self):
        att._zbar = self._zbar

    def test_urls_from_decoded_symbols(self):
        class Symbol:
            def __init__(self, data):
                self.data = data
        seen = []

        def decode(image):
            seen.append(image.mode)
            return [Symbol(b"WIFI:S:x;;"), Symbol(b"https://evil.example/login?x=1")]
        att._zbar = decode
        self.assertEqual(att.qr_urls([png(), b"not an image"]), ["https://evil.example/login?x=1"])
        self.assertEqual(seen, ["L"])
        self.assertEqual(att.url_host("https://Evil.Example:8443/x"), "evil.example")
        self.assertEqual(att.url_host("www.evil.example/x"), "www.evil.example")

    def test_missing_zbar_means_no_urls(self):
        att._zbar = False
        self.assertEqual(att.qr_urls([png()]), [])

    def test_real_qr_code(self):
        att._zbar = None
        if att._decoder() is None:
            support.drain_logs()
            self.skipTest("libzbar is not installed")
        import qrcode
        buf = io.BytesIO()
        qrcode.make("https://qr.example/pay").save(buf)
        self.assertEqual(att.qr_urls([buf.getvalue()]), ["https://qr.example/pay"])


class ArchiveTests(unittest.TestCase):
    def test_kinds_and_encryption(self):
        self.assertTrue(att.is_encrypted("zip", encrypted_zip({"a.txt": b"x"})))
        plain = io.BytesIO()
        with pyzipper.ZipFile(plain, "w") as archive:
            archive.writestr("a.txt", b"x")
        self.assertEqual(att.archive_kind(plain.getvalue()), "zip")
        self.assertFalse(att.is_encrypted("zip", plain.getvalue()))
        self.assertEqual(att.archive_kind(encrypted_7z({"a.txt": b"x"})), "7z")
        self.assertTrue(att.is_encrypted("7z", encrypted_7z({"a.txt": b"x"})))
        self.assertFalse(att.is_encrypted("zip", b"PK\x03\x04broken"))
        self.assertFalse(att.is_encrypted("7z", b"7z\xbc\xaf\x27\x1cbroken"))
        self.assertEqual(att.archive_kind(b"%PDF-1.7"), "")

    def test_rar_headers(self):
        self.assertEqual(att.archive_kind(rar4()), "rar")
        self.assertFalse(att.is_encrypted("rar", rar4()))
        self.assertTrue(att.is_encrypted("rar", rar4(file_flags=0x8004)))
        self.assertTrue(att.is_encrypted("rar", rar4(main_flags=0x0080)))
        self.assertFalse(att.is_encrypted("rar", rar5()))
        self.assertTrue(att.is_encrypted("rar", rar5(encrypted_file=True)))
        self.assertTrue(att.is_encrypted("rar", rar5(encrypted_headers=True)))
        self.assertFalse(att.is_encrypted("rar", b"Rar!\x1a\x07\x01\x00\0\0\0\0\xff"))

    def test_password_candidates(self):
        text = "Hallo,\nanbei die Rechnung. Passwort: Inv-2026!\nThe password is 'x7Kq9z'.\nPWD=abc"
        self.assertEqual(att.password_candidates(text), ["Inv-2026!", "Inv-2026", "x7Kq9z", "abc"])
        self.assertEqual(att.password_candidates("Reset your password on our site"), [])
        started = time.monotonic()
        self.assertEqual(att.password_candidates("password" + " " * 5000), [])
        self.assertLess(time.monotonic() - started, 5)

    def test_extract(self):
        data = encrypted_zip({"a.txt": b"alpha", "dir/b.txt": b"beta"})
        self.assertEqual(sorted(att.extract("zip", data, "s3cret")), [("a.txt", b"alpha"), ("dir/b.txt", b"beta")])
        self.assertIsNone(att.extract("zip", data, "wrong"))
        self.assertEqual(att.extract("7z", encrypted_7z({"c.txt": b"gamma"}), "s3cret"), [("c.txt", b"gamma")])
        self.assertIsNone(att.extract("7z", encrypted_7z({"c.txt": b"gamma"}), "wrong"))
        self.assertIsNone(att.extract("rar", rar4(), "s3cret"))

    def test_extract_guards(self):
        bomb = encrypted_zip({"zeros.bin": b"\0" * (3 * 1024 * 1024)})
        self.assertIsNone(att.extract("zip", bomb, "s3cret"))
        self.assertIsNone(att.extract("7z", encrypted_7z({"zeros.bin": b"\0" * (3 * 1024 * 1024)}), "s3cret"))
        orig = att.EXTRACT_LIMIT
        try:
            att.EXTRACT_LIMIT = 10
            self.assertIsNone(att.extract("zip", encrypted_zip({"a.txt": b"x" * 11}), "s3cret"))
        finally:
            att.EXTRACT_LIMIT = orig


class ClamavTests(unittest.TestCase):
    def setUp(self):
        self.clamd = FakeClamd()
        self._load = rspamd_admin.load_settings

    def tearDown(self):
        self.clamd.close()
        rspamd_admin.load_settings = self._load
        support.drain_logs()

    def settings(self, enabled, servers):
        rspamd_admin.load_settings = lambda: {"antivirus": {"clamav": {"enabled": enabled, "servers": servers}}}

    def test_instream(self):
        self.assertEqual(att.clamav_scan(self.clamd.address, b"x" * 200000), "clean")
        self.assertEqual(self.clamd.scanned[0], b"x" * 200000)
        self.assertEqual(att.clamav_scan(self.clamd.address, b"EICAR"), "infected")
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(att.clamav_scan(("127.0.0.1", port), b"x"), "unknown")
        self.assertEqual(att.clamav_scan(self.clamd.address + ".missing", b"x"), "unknown")

    def test_server_from_rspamd_settings(self):
        self.settings(False, "clamav:3310")
        self.assertIsNone(att._clamav_server())
        self.settings(True, "clamav:3310, other:3310")
        self.assertIsNone(att._clamav_server())
        self.settings(True, "[::1]:3310")
        self.assertIsNone(att._clamav_server())
        self.settings(True, "/run/clamav/clamd.sock, /run/other.sock")
        self.assertEqual(att._clamav_server(), "/run/clamav/clamd.sock")

    def test_scan_encrypted(self):
        self.settings(True, self.clamd.address)
        clean = encrypted_zip({"a.txt": b"fine"})
        bad = encrypted_7z({"evil.exe": b"EICAR"})
        self.assertEqual(att.scan_encrypted([("zip", clean)], ["nope", "s3cret"]), "clean")
        self.assertEqual(att.scan_encrypted([("zip", clean), ("7z", bad)], ["s3cret"]), "infected")
        self.assertEqual(att.scan_encrypted([("zip", clean)], ["nope"]), "unknown")
        self.settings(False, self.clamd.address)
        self.assertEqual(att.scan_encrypted([("zip", clean)], ["s3cret"]), "unknown")

    def test_scan_encrypted_limits(self):
        self.settings(True, self.clamd.address)
        clean = encrypted_zip({"a.txt": b"fine"})
        bad = encrypted_zip({"evil.exe": b"EICAR"})
        self.assertEqual(att.scan_encrypted([("zip", clean)] * att.MAX_ARCHIVES + [("zip", bad)], ["s3cret"]), "clean")
        self.assertEqual(len(self.clamd.scanned), att.MAX_ARCHIVES)
        common.set_deadline(time.monotonic() - 1)
        try:
            self.assertEqual(att.scan_encrypted([("zip", bad)], ["s3cret"]), "unknown")
        finally:
            common.set_deadline(None)
        self.assertEqual(len(self.clamd.scanned), att.MAX_ARCHIVES)


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code = status
        self.data = data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return self.data


class HashTests(unittest.TestCase):
    def setUp(self):
        make_db()
        common._breakers.clear()
        self.addCleanup(common._breakers.clear)
        self._orig = (att.requests.get, att.requests.post)
        self.calls = []
        self.circl = FakeResponse(404)
        self.bazaar = FakeResponse(200, {"query_status": "hash_not_found"})
        self.vt = FakeResponse(404)

        def get(url, **kwargs):
            self.calls.append(url.split("/")[2])
            answer = self.circl if "circl" in url else self.vt
            if isinstance(answer, Exception):
                raise answer
            return answer

        def post(url, **kwargs):
            self.calls.append(url.split("/")[2])
            self.post_kwargs = kwargs
            return self.bazaar
        att.requests.get, att.requests.post = get, post

    def tearDown(self):
        att.requests.get, att.requests.post = self._orig
        support.drain_logs()

    def test_circl_known_good_is_clean_and_cached(self):
        self.circl = FakeResponse(200, {"FileName": "setup.exe"})
        self.assertEqual(att.hash_verdict("aa"), "clean")
        self.assertEqual(att.hash_verdict("aa"), "clean")
        self.assertEqual(self.calls, ["hashlookup.circl.lu"])

    def test_malwarebazaar_hit(self):
        self.bazaar = FakeResponse(200, {"query_status": "ok", "data": [{"signature": "AgentTesla"}]})
        self.assertEqual(att.hash_verdict("bb"), "malicious")
        self.assertEqual(self.post_kwargs["data"], {"query": "get_info", "hash": "bb"})
        with database.db_connection() as conn:
            row = conn.execute("SELECT * FROM hash_lookups WHERE sha256 = 'bb'").fetchone()
        self.assertEqual((row["verdict"], row["source"], row["detail"]), ("malicious", "malwarebazaar", "AgentTesla"))

    def test_virustotal_with_key(self):
        database.set_config("hash_vt_key", "vtkey")
        database.set_config("hash_mb_key", "mbkey")
        self.vt = FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 12}}}})
        self.assertEqual(att.hash_verdict("cc"), "malicious")
        self.assertEqual(self.post_kwargs["headers"], {"Auth-Key": "mbkey"})
        self.vt = FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}})
        self.assertEqual(att.hash_verdict("dd"), "unknown")
        self.assertEqual(self.calls.count("www.virustotal.com"), 2)

    def test_api_keys_stay_on_the_lookup_origin(self):
        redirect = requests.Response()
        redirect.status_code = 307
        redirect._content_consumed = True
        redirect.headers["Location"] = "https://elsewhere.example/api"
        self.bazaar = self.vt = redirect
        database.set_config("hash_mb_key", "mbkey")
        database.set_config("hash_vt_key", "vtkey")

        for lookup in (att._malwarebazaar, att._virustotal):
            with self.subTest(lookup=lookup.__name__), self.assertRaisesRegex(ValueError, "allowed HTTPS origin"):
                lookup("abcd")
        self.assertEqual(self.calls, ["mb-api.abuse.ch", "www.virustotal.com"])

    def test_unknown_is_cached_for_a_day_errors_an_hour(self):
        self.assertEqual(att.hash_verdict("ee"), "unknown")
        self.assertEqual(att.hash_verdict("ee"), "unknown")
        self.assertEqual(len(self.calls), 2)
        with database.db_connection() as conn:
            conn.execute("UPDATE hash_lookups SET checked_at = datetime('now', '-2 days')")
            conn.commit()
        att.hash_verdict("ee")
        self.assertEqual(len(self.calls), 4)
        self.circl = requests.ConnectionError("down")
        self.bazaar = FakeResponse(200, {"query_status": "unknown_auth_key"})
        self.assertEqual(att.hash_verdict("ff"), "unknown")
        calls = len(self.calls)
        self.assertEqual(att.hash_verdict("ff"), "unknown")
        self.assertEqual(len(self.calls), calls)
        with database.db_connection() as conn:
            conn.execute("UPDATE hash_lookups SET checked_at = datetime('now', '-2 hours') WHERE sha256 = 'ff'")
            conn.commit()
        att.hash_verdict("ff")
        self.assertGreater(len(self.calls), calls)

    def test_breaker_and_deadline(self):
        self.circl = requests.ConnectionError("down")
        for n in range(common.BREAKER_FAILURES):
            att.hash_verdict("f%d" % n)
        self.assertTrue(common.source_down("hash-circl"))
        before = self.calls.count("hashlookup.circl.lu")
        att.hash_verdict("f9")
        self.assertEqual(self.calls.count("hashlookup.circl.lu"), before)
        common.set_deadline(time.monotonic() - 1)
        try:
            calls = len(self.calls)
            self.assertEqual(att.hash_verdict("f10"), "unknown")
            self.assertEqual(len(self.calls), calls)
        finally:
            common.set_deadline(None)
        with database.db_connection() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM hash_lookups WHERE sha256 = 'f10'").fetchone())

    def test_combined_verdict(self):
        good = hashlib.sha256(b"good").hexdigest()

        def get(url, **kwargs):
            return FakeResponse(200, {}) if good in url else FakeResponse(404)
        att.requests.get = get
        self.assertEqual(att.hash_verdicts([b"good"]), "clean")
        self.assertEqual(att.hash_verdicts([b"good", b"other"]), "unknown")
        self.assertEqual(att.hash_verdicts([]), "unknown")


def build_mail(body, *attachments, html=None):
    message = MIMEMultipart()
    message["From"] = "a@example.org"
    message["Subject"] = "Invoice"
    message.attach(MIMEText(body))
    if html:
        message.attach(MIMEText(html, "html"))
    for part in attachments:
        message.attach(part)
    return Mail({"raw_message": message.as_bytes(), "sender": "a@example.org", "account": {"id": "acc"}})


def attachment(data, name):
    part = MIMEApplication(data)
    part.add_header("Content-Disposition", "attachment", filename=name)
    return part


class EnrichTests(unittest.TestCase):
    def setUp(self):
        make_db()
        self._orig = (att._zbar, rspamd_admin.load_settings, att.requests.get, att.requests.post)
        att._zbar = False

    def tearDown(self):
        att._zbar, rspamd_admin.load_settings, att.requests.get, att.requests.post = self._orig
        support.drain_logs()

    def test_plain_mail(self):
        self.assertEqual(att.enrich({}, build_mail("Hello")), {"html_smuggling": False})

    def test_encrypted_archive_with_password(self):
        mail = build_mail("Please find the invoice. Password: s3cret", attachment(encrypted_zip({"a.js": b"x"}),
                                                                                   "invoice.zip"))
        rspamd_admin.load_settings = lambda: {"antivirus": {"clamav": {"enabled": False, "servers": ""}}}
        self.assertEqual(att.enrich({}, mail), {"html_smuggling": False, "encrypted_archive": True,
                                                "archive_password_in_body": True, "archive_scan_result": "unknown"})

    def test_encrypted_archive_scanned(self):
        clamd = FakeClamd()
        try:
            rspamd_admin.load_settings = lambda: {"antivirus": {"clamav": {"enabled": True,
                                                                           "servers": clamd.address}}}
            mail = build_mail("Kennwort lautet: s3cret", attachment(encrypted_7z({"x.exe": b"EICAR"}), "doc.7z"))
            self.assertEqual(att.enrich({}, mail)["archive_scan_result"], "infected")
        finally:
            clamd.close()

    def test_smuggling_qr_and_hashes(self):
        calls = []

        def get(url, **kwargs):
            calls.append(url)
            return FakeResponse(200, {})
        att.requests.get = get
        att._zbar = lambda image: [type("S", (), {"data": b"https://qr.example/x"})()]
        image = MIMEImage(png(), "png")
        mail = build_mail("hi", image, attachment(b"%PDF-1.7", "a.pdf"),
                          html="<script>location=URL.createObjectURL(new Blob([atob(d)]))</script>")
        result = att.enrich({}, mail)
        self.assertEqual(result, {"html_smuggling": True, "qr_code_url": "https://qr.example/x",
                                  "qr_code_host": "qr.example"})
        self.assertEqual(calls, [])
        database.set_config("hash_lookup_enabled", "true")
        self.assertEqual(att.enrich({}, mail)["attachment_hash_verdict"], "clean")
        self.assertIn(hashlib.sha256(b"%PDF-1.7").hexdigest(), calls[0])
        database.set_config("hash_lookup_enabled", "false")

    def test_attachment_list_without_raw_message(self):
        payload = base64.b64decode(base64.b64encode(encrypted_zip({"a": b"b"})))
        mail = Mail({"attachments": [{"name": "a.zip", "content_type": "application/zip", "payload": payload}]})
        self.assertTrue(att.enrich({}, mail)["encrypted_archive"])


if __name__ == "__main__":
    unittest.main()
