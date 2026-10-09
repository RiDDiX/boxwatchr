import json
import unittest
from unittest import mock

import support
from boxwatchr import audit, database


def add_email(email_id, **fields):
    row = dict(uid=email_id, folder="INBOX", sender="bob@bad.example", recipients="me@example.org", subject="s",
               date_received="", message_size=1, spam_score=9.4, rspamd_action="add header",
               rspamd_symbols=["A", "B", "C", "D", "E", "F", "G"], rule_matched=None, actions=[], raw_headers="",
               attachments=[], processed=1, processed_at=support.now(), processed_notes="", email_id=email_id,
               account_id="acct")
    row.update(fields)
    database.enqueue_email(**row)
    database.flush()
    return database.get_email(email_id)


class ExplainTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")

    def test_moved_by_a_rule_then_released(self):
        rule_id = database.insert_rule("acct", "X", "all", json.dumps(
            [{"field": "sender_domain_in_blocklist", "operator": "equals", "value": "true"}]), "[]")
        row = add_email("e1", actions=[{"type": "move", "destination": "Junk"}],
                        rule_matched=json.dumps({"name": "X", "id": rule_id, "matched": ["X"]}))
        self.assertEqual(audit.explain(row),
                         "Moved to Junk by rule 'X' (matched sender_domain_in_blocklist) after rspamd scored 9.4 "
                         "(add header; symbols A, B, C, D, E and 2 more); shadow: no.")
        audit.record("acct", "e1", "rule", "move", "rule 'X'", {"conditions": ["sender", "subject"]})
        entry_id = audit.record("acct", "e1", "user", "release", "released", {"destination": "INBOX"})
        self.assertIsNotNone(entry_id)
        text = audit.explain(row)
        self.assertTrue(text.startswith("Moved to Junk by rule 'X' (matched sender, subject) after"), text)
        self.assertRegex(text, r"Released by the user to INBOX at \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.$")

    def test_shadow_and_nothing(self):
        row = add_email("e2", shadow=1, rule_matched=json.dumps({"name": "Try", "id": None, "matched": ["Try"],
                                                                  "shadow": True}))
        audit.record("acct", "e2", "rule", "shadow", "would: move",
                     {"actions": [{"type": "move", "destination": "Junk"}], "conditions": ["auth_dmarc"]})
        self.assertEqual(audit.explain(row), "Would have moved to Junk by rule 'Try' (matched auth_dmarc) after "
                                             "rspamd scored 9.4 (add header; symbols A, B, C, D, E and 2 more); shadow: yes.")
        row = add_email("e3", spam_score=None, rspamd_symbols=[])
        self.assertEqual(audit.explain(row), "Left in INBOX without an rspamd score; shadow: no.")
        row = add_email("e4", spam_score=0.5, rspamd_action="no action", rspamd_symbols=[],
                        actions=[{"type": "flag"}, {"type": "mark_read"}],
                        rule_matched=json.dumps({"name": "F", "id": "gone", "matched": ["F"]}))
        self.assertEqual(audit.explain(row), "Flagged and marked as read by rule 'F' after rspamd scored 0.5 "
                                             "(no action); shadow: no.")

    def test_record_checks_the_actor_and_survives_a_broken_database(self):
        with self.assertRaises(ValueError):
            audit.record("acct", None, "robot", "move")
        with mock.patch.object(database, "insert_audit", side_effect=database.sqlite3.OperationalError("locked")), \
                self.assertLogs(audit.logger, "WARNING"):
            self.assertIsNone(audit.record("acct", None, "system", "move_limit"))
        audit.record("acct", None, "job", "rescan", "done", {"job_id": "j1"})
        [entry] = audit.entries(account_id="acct")
        self.assertEqual((entry["actor"], entry["details"]), ("job", {"job_id": "j1"}))

    def test_notify_without_the_module_does_not_raise(self):
        with mock.patch.dict("sys.modules", {"boxwatchr.notify": None}):
            audit._warned.discard("notify")
            with self.assertLogs(audit.logger, "WARNING"):
                audit.notify("job_done", None, {})
        from boxwatchr import notify
        with mock.patch.object(notify, "emit") as emit:
            audit.notify("quarantined", "acct", {"message": "x"})
        emit.assert_called_once_with("quarantined", "acct", {"message": "x"})


if __name__ == "__main__":
    unittest.main()
