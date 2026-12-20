import json
import unittest
from datetime import date
from unittest import mock

import support
from boxwatchr import audit, config, database, imap, quarantine, rules, spam
from test_rescan import FakeClient, message

import main


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self.account = support.account_dict("acct")
        self.scores = []
        self.learned = []
        self._saved = (imap.connect, spam.check_message, spam.learn_ham, config.DRYRUN)
        config.DRYRUN = False
        spam.check_message = lambda raw, **kw: self.scores.append(1) or {"score": 9.0, "action": "add header",
                                                                        "symbols": ["A", "B"]}
        spam.learn_ham = lambda raw, email_id=None: self.learned.append(raw) or "learned"
        self.client = FakeClient({"INBOX": {1: message("Cheap stuff", "<c1@x>"), 2: message("Hello", "<h1@x>")},
                                  "Junk": {}, "Trash": {}})
        imap.connect = lambda account=None, tls_mode=None: self.client
        database.insert_rule("acct", "Cheap", "all",
                             json.dumps([{"field": "subject", "operator": "contains", "value": "cheap"}]),
                             json.dumps([{"type": "move", "destination": "Junk"}]))
        rules.load_rules("acct")

    def tearDown(self):
        imap.connect, spam.check_message, spam.learn_ham, config.DRYRUN = self._saved
        with rules._rules_lock:
            rules._rules.clear()

    def process(self, uid):
        self.client.select_folder("INBOX")
        main.process_email(self.client, uid, self.client.fetch([uid], ["BODY.PEEK[]"]), account=self.account)
        database.flush()

    def row(self, message_id="<c1@x>"):
        database.flush()
        return database.get_emails_by_message_id(message_id, account_id="acct")[-1]

    def test_manual_quarantine_creates_the_spam_folder(self):
        del self.client.folders["Junk"]
        del self.client.next_uid["Junk"]
        self.process(2)
        row = self.row("<h1@x>")
        result = quarantine.quarantine(row["id"])
        self.assertEqual(result["moved_to"], "Junk")
        self.assertEqual(self.client.created, ["Junk"])
        self.assertEqual(self.client.moves[-1], ("INBOX", 2, "Junk"))

    def test_release_puts_it_back_for_good(self):
        self.process(1)
        [listed] = quarantine.list("acct")
        self.assertEqual((listed["quarantine_folder"], listed["origin_folder"]), ("Junk", "INBOX"))
        self.assertEqual(quarantine.list("acct", {"q": "nothing"}), [])
        self.assertEqual(len(quarantine.list(None, {"folder": "Junk", "sender": "BOB@bad.example"})), 1)

        result = quarantine.release(listed["id"], allow=True, learn=True)
        self.assertEqual(result, {"email_id": listed["id"], "moved_to": "INBOX", "learned": "learned", "allowed": True})
        self.assertEqual(self.client.moves[-1], ("Junk", 1, "INBOX"))
        self.assertEqual(len(self.learned), 1)
        self.assertEqual(database.get_account_lists("acct")["allow_sender"], ["bob@bad.example"])
        row = self.row()
        self.assertIsNone(row["quarantined_at"])
        self.assertTrue(row["released_at"])
        self.assertEqual([h["action"] for h in json.loads(row["history"])], ["move", "release"])
        self.assertEqual(quarantine.list("acct"), [])
        with self.assertRaises(ValueError):
            quarantine.release(listed["id"])

        # Back in the inbox the watcher knows it and leaves it there.
        new_uid = max(self.client.folders["INBOX"])
        self.process(new_uid)
        self.assertEqual(len(self.scores), 1)
        self.assertIn(new_uid, self.client.folders["INBOX"])
        self.assertEqual(self.row()["uid"], str(new_uid))

    def test_undo_only_shortly_after_the_move(self):
        self.process(1)
        email_id = self.row()["id"]
        self.assertEqual(quarantine.undo(email_id)["moved_to"], "INBOX")
        self.assertEqual([e["action"] for e in audit.entries(email_id=email_id)], ["move", "undo"])
        with self.assertRaises(ValueError):
            quarantine.undo(email_id)

        row = self.row()
        self.assertTrue(row["released_at"])
        self.assertEqual(row["is_spam"], 0)
        quarantine.quarantine(email_id, actor="user", reason="by hand")
        self.assertEqual(self.client.moves[-1][2], "Junk")
        # In quarantine again: no longer released.
        row = self.row()
        self.assertEqual((row["released_at"], row["is_spam"]), (None, 1))
        with database._db() as conn:
            conn.execute("UPDATE audit SET at = '2020-01-01 00:00:00'")
            conn.commit()
        with self.assertRaises(ValueError):
            quarantine.undo(email_id)
        with self.assertRaises(LookupError):
            quarantine.undo("missing")

    def test_quarantine_and_delete(self):
        self.process(2)
        email_id = self.row("<h1@x>")["id"]
        self.assertEqual(quarantine.quarantine(email_id, reason="campaign")["moved_to"], "Junk")
        self.assertTrue(quarantine.quarantine(email_id)["already"])
        row = self.row("<h1@x>")
        self.assertEqual((row["quarantine_folder"], row["origin_folder"]), ("Junk", "INBOX"))
        self.assertEqual(json.loads(row["history"])[-1]["by"], "boxwatchr")

        with database._db() as conn:
            conn.execute("UPDATE accounts SET trash_folder = 'Trash'")
            conn.commit()
        self.assertEqual(quarantine.delete(email_id)["moved_to"], "Trash")
        self.assertIn(1, self.client.folders["Trash"])
        self.assertIsNone(self.row("<h1@x>")["quarantined_at"])
        self.assertEqual([e["action"] for e in audit.entries(email_id=email_id)], ["quarantine", "delete"])

    def test_gone_message_and_dry_run(self):
        self.process(1)
        email_id = self.row()["id"]
        config.DRYRUN = True
        self.assertTrue(quarantine.release(email_id)["dry_run"])
        config.DRYRUN = False
        self.client.folders["Junk"].clear()
        with self.assertRaises(LookupError):
            quarantine.release(email_id)
        self.assertIsNotNone(self.row()["quarantined_at"])


class FindUidTests(unittest.TestCase):
    ROW = {"message_id": "", "folder": "INBOX", "uid": "4", "subject": "Hello", "sender": "bob@bad.example",
           "date_received": "2026-01-02 10:00:00"}

    def test_without_message_id_one_header_match_is_used(self):
        client = mock.Mock()
        client.search.return_value = [12]
        self.assertEqual(quarantine.find_uid(client, self.ROW, "Junk"), 12)
        client.search.assert_called_once_with(["SUBJECT", "Hello", "FROM", "bob@bad.example",
                                               "SENTON", date(2026, 1, 2)])

    def test_without_message_id_an_ambiguous_match_is_never_used(self):
        client = mock.Mock()
        client.search.return_value = [12, 13]
        self.assertIsNone(quarantine.find_uid(client, self.ROW, "Junk"))
        client.search.return_value = []
        self.assertIsNone(quarantine.find_uid(client, self.ROW, "Junk"))
        self.assertIsNone(quarantine.find_uid(client, dict(self.ROW, subject="", sender="", date_received=""), "Junk"))

    def test_an_unusable_message_id_falls_back_and_is_never_searched(self):
        for message_id in ("<a b@x>", "<{5}@x>"):
            client = mock.Mock()
            client.search.return_value = [4]
            row = dict(self.ROW, message_id=message_id)
            self.assertEqual(quarantine.find_uid(client, row, "INBOX"), 4)
            client.search.assert_called_once_with(["UID", "4", "UNDELETED"])

            client = mock.Mock()
            client.search.return_value = [12]
            self.assertEqual(quarantine.find_uid(client, row, "Junk"), 12)
            client.search.assert_called_once_with(["SUBJECT", "Hello", "FROM", "bob@bad.example",
                                                   "SENTON", date(2026, 1, 2)])

    def test_a_header_that_could_break_the_search_command_is_never_sent(self):
        client = mock.Mock()
        for row in (dict(self.ROW, subject="Hi\r\nA1 EXPUNGE"), dict(self.ROW, sender="bob@x{5}", date_received="")):
            self.assertIsNone(quarantine.find_uid(client, row, "Junk"))
        client.search.assert_not_called()


if __name__ == "__main__":
    unittest.main()
