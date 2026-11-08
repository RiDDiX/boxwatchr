import base64
import time
import unittest
from unittest import mock

import support
from boxwatchr import database, totp

# RFC 6238 appendix B: (time, SHA1, SHA256, SHA512) with 8 digits.
RFC_VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]
RFC_KEYS = {
    "sha1": b"12345678901234567890",
    "sha256": b"12345678901234567890123456789012",
    "sha512": b"1234567890123456789012345678901234567890123456789012345678901234",
}


def code_at(secret, at):
    return totp.hotp(totp._key(secret), totp.counter_at(at))


class TotpTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()

    def test_rfc6238_vectors(self):
        for at, sha1, sha256, sha512 in RFC_VECTORS:
            counter = totp.counter_at(at)
            self.assertEqual(totp.hotp(RFC_KEYS["sha1"], counter, 8, "sha1"), sha1)
            self.assertEqual(totp.hotp(RFC_KEYS["sha256"], counter, 8, "sha256"), sha256)
            self.assertEqual(totp.hotp(RFC_KEYS["sha512"], counter, 8, "sha512"), sha512)

    def test_base32_secret_matches_raw_key(self):
        secret = base64.b32encode(RFC_KEYS["sha1"]).decode().rstrip("=").lower()
        self.assertEqual(totp.hotp(totp._key(secret), totp.counter_at(59), 8), "94287082")

    def test_window_and_last_counter(self):
        secret = totp.new_secret()
        now = 1_700_000_000
        for offset in (-30, 0, 30):
            self.assertIsNotNone(totp.match(secret, code_at(secret, now + offset), now=now))
        self.assertIsNone(totp.match(secret, code_at(secret, now - 90), now=now))
        self.assertIsNone(totp.match(secret, code_at(secret, now + 90), now=now))
        counter = totp.counter_at(now)
        self.assertIsNone(totp.match(secret, code_at(secret, now), now=now, last_counter=counter))
        self.assertIsNone(totp.match(secret, "12345", now=now))
        self.assertIsNone(totp.match(secret, "abcdef", now=now))

    def test_provision_uri_and_qr(self):
        uri = totp.provision_uri("JBSWY3DPEHPK3PXP", account="admin")
        self.assertTrue(uri.startswith("otpauth://totp/boxwatchr%3Aadmin?"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("issuer=boxwatchr", uri)
        svg = totp.qr_svg(uri)
        self.assertIn("<svg", svg)
        self.assertIn("<path", svg)

    def test_enable_verify_replay_and_recovery(self):
        secret = totp.new_secret()
        wrong = str((int(code_at(secret, None)) + 1) % 10**6).zfill(6)
        self.assertIsNone(totp.enable(secret, wrong))
        self.assertFalse(totp.enabled())

        codes = totp.enable(secret, code_at(secret, None))
        self.assertEqual(len(codes), totp.RECOVERY_CODES)
        self.assertRegex(codes[0], r"^[0-9a-f]{10}-[0-9a-f]{10}$")
        self.assertTrue(totp.enabled())
        self.assertNotIn(secret, database.get_config("totp_secret"))
        self.assertEqual(totp.recovery_codes_left(), 10)
        stored = database.get_config("totp_recovery")
        self.assertNotIn(codes[0], stored)

        # A later code works once; the same code again is a replay.
        later = time.time() + 600
        code = code_at(secret, later)
        self.assertTrue(totp.verify(code, now=later))
        self.assertFalse(totp.verify(code, now=later))
        self.assertEqual(database.get_config("totp_last_counter"), str(totp.counter_at(later)))

        self.assertTrue(totp.verify(codes[3]))
        self.assertFalse(totp.verify(codes[3]))
        self.assertTrue(totp.verify(codes[4].replace("-", "").upper()))
        self.assertEqual(totp.recovery_codes_left(), 8)
        self.assertFalse(totp.verify("nope"))

        totp.disable()
        self.assertFalse(totp.enabled())
        self.assertFalse(totp.verify(code_at(secret, later + 60), now=later + 60))

    def test_unreadable_secret_fails_closed(self):
        secret = totp.new_secret()
        codes = totp.enable(secret, code_at(secret, None))
        # The key file was replaced: the secret decrypts to "".
        with mock.patch.object(totp.config, "get", lambda key: "" if key == "totp_secret" else "true"):
            self.assertTrue(totp.secret_unreadable())
            self.assertFalse(totp.verify(totp.hotp(b"", totp.counter_at() + 1)))
            self.assertFalse(totp.verify(code_at(secret, None)))
            self.assertTrue(totp.verify(codes[0]))
        self.assertFalse(totp.secret_unreadable())


if __name__ == "__main__":
    unittest.main()
