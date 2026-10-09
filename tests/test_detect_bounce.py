import unittest

import support
from boxwatchr import database
from boxwatchr.detect import bounce
from boxwatchr.detect.common import Mail
from test_detect_schema import make_db

ACCOUNT = {"id": "acc", "username": "me@example.com"}

DSN = (b"From: MAILER-DAEMON@mx.example.net\r\nTo: me@example.com\r\nSubject: Undelivered Mail Returned to Sender\r\n"
       b"Message-ID: <dsn1@mx.example.net>\r\nMIME-Version: 1.0\r\n"
       b"Content-Type: multipart/report; report-type=delivery-status; boundary=\"B\"\r\n\r\n"
       b"--B\r\nContent-Type: text/plain\r\n\r\nYour message could not be delivered.\r\n"
       b"--B\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.example.net\r\n\r\n"
       b"Final-Recipient: rfc822; x@example.org\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n"
       b"--B\r\nContent-Type: message/rfc822\r\n\r\nFrom: me@example.com\r\nTo: x@example.org\r\n"
       b"Message-ID: <orig42@example.com>\r\nSubject: hi\r\n\r\nhello\r\n--B--\r\n")


def mail(raw, sender=None):
    return Mail({"account": ACCOUNT, "raw_message": raw, "sender": sender or "someone@example.org"})


def message(subject, extra=b""):
    return b"From: a@example.org\r\nSubject: " + subject + b"\r\nMessage-ID: <new@example.org>\r\n" + extra + \
        b"\r\nbody"


class BounceTests(unittest.TestCase):
    def setUp(self):
        make_db()

    def add_sent(self, *ids):
        with database.db_connection() as conn:
            conn.executemany("INSERT INTO sent_index (account_id, message_id) VALUES ('acc', ?)", [(i,) for i in ids])
            conn.commit()

    def add_received(self, message_id):
        support.add_account("acc")
        with database.db_connection() as conn:
            conn.execute("INSERT INTO emails (id, account_id, uid, processed_at, message_id)"
                         " VALUES ('e1', 'acc', '1', ?, ?)", (support.now(), message_id))
            conn.commit()

    def test_dsn_is_a_bounce(self):
        m = mail(DSN, "mailer-daemon@mx.example.net")
        self.assertTrue(bounce.is_bounce(m))
        self.assertEqual(bounce.bounced_message_ids(m), ["<orig42@example.com>"])

    def test_daemon_by_subject(self):
        raw = b"From: postmaster@x.example\r\nSubject: Mail delivery failed\r\n\r\nOriginal-Message-ID: <o@x>\r\n"
        m = mail(raw, "postmaster@x.example")
        self.assertTrue(bounce.is_bounce(m))
        self.assertEqual(bounce.bounced_message_ids(m), ["<o@x>"])
        self.assertFalse(bounce.is_bounce(mail(raw, "news@x.example")))

    def test_backscatter_needs_a_sent_index(self):
        m = mail(DSN, "mailer-daemon@mx.example.net")
        self.assertEqual(bounce.enrich({}, m), {"is_bounce": True, "backscatter": False, "thread_hijack": False})
        self.add_sent("<other@example.com>")
        self.assertTrue(bounce.enrich({}, m)["backscatter"])
        self.add_sent("<orig42@example.com>")
        self.assertFalse(bounce.enrich({}, m)["backscatter"])

    def test_thread_hijack(self):
        self.assertTrue(bounce.enrich({}, mail(message(b"Re: invoice")))["thread_hijack"])
        self.assertTrue(bounce.enrich({}, mail(message(b"AW: Rechnung")))["thread_hijack"])
        self.assertTrue(bounce.enrich({}, mail(message(b"Fwd: payment")))["thread_hijack"])
        self.assertEqual(bounce.enrich({}, mail(message(b"invoice"))), {"is_bounce": False})
        replied = message(b"RE: invoice", b"In-Reply-To: <a@example.com>\r\nReferences: <z@example.com>\r\n")
        # Without a Sent index an unknown reference is not held against the mail.
        self.assertFalse(bounce.enrich({}, mail(replied))["thread_hijack"])
        self.add_sent("<other@example.com>")
        self.assertTrue(bounce.enrich({}, mail(replied))["thread_hijack"])
        self.add_sent("<z@example.com>")
        self.assertFalse(bounce.enrich({}, mail(replied))["thread_hijack"])

    def test_reference_to_received_mail_is_known(self):
        self.add_sent("<other@example.com>")
        self.add_received("<got@example.org>")
        replied = message(b"Re: hi", b"References: <got@example.org>\r\n")
        self.assertFalse(bounce.enrich({}, mail(replied))["thread_hijack"])


if __name__ == "__main__":
    unittest.main()
