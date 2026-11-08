import json
import unittest
from unittest import mock

import support
from boxwatchr import database, notes, rules


def make_rule(name, conditions, actions, cont=False, rule_id=None):
    rule = rules.validate_rule({
        "name": name,
        "match": "all",
        "conditions": conditions,
        "actions": actions,
        "continue_processing": cont,
    })
    assert rule is not None, name
    rule["id"] = rule_id or name.lower()
    rule["preset_id"] = None
    return rule


EMAIL = {
    "sender": "alice@mail.example.com",
    "subject": "Hello there",
    "recipients": ["me@x.com", "other@y.org"],
    "raw_headers": "",
    "attachments": [{"name": "a.pdf", "extension": "pdf", "content_type": "application/pdf"},
                    {"name": "b.exe", "extension": "exe", "content_type": "application/octet-stream"}],
    "headers": {},
}

SUBJECT_HELLO = [{"field": "subject", "operator": "contains", "value": "hello"}]


class EvaluateTests(unittest.TestCase):
    def tearDown(self):
        with rules._rules_lock:
            rules._rules.clear()
            rules._missing_destinations.clear()

    def test_continue_processing_merges_actions(self):
        r1 = make_rule("R1", SUBJECT_HELLO, [{"type": "mark_read"}, {"type": "move", "destination": "Junk"}], cont=True)
        r2 = make_rule("R2", SUBJECT_HELLO, [{"type": "flag"}, {"type": "move", "destination": "Archive"}], cont=True)
        r3 = make_rule("R3", SUBJECT_HELLO, [{"type": "mark_unread"}])
        r4 = make_rule("R4", SUBJECT_HELLO, [{"type": "learn_spam"}])
        rules._rules["acct"] = [r1, r2, r3, r4]

        matched = rules.evaluate(EMAIL, account_id="acct")
        self.assertEqual([r["name"] for r in matched], ["R1", "R2", "R3"])

        merged = rules.merge_actions(matched)
        self.assertEqual(merged, [
            {"type": "flag"},
            {"type": "mark_unread"},
            {"type": "move", "destination": "Archive"},
        ])

        summary = rules.summarize_matches(matched)
        self.assertEqual(summary, {"name": "R2", "id": "r2", "matched": ["R1", "R2", "R3"]})

    def test_no_match_and_unknown_account(self):
        rules._rules["acct"] = [make_rule("R1", [{"field": "subject", "operator": "contains", "value": "nope"}], [{"type": "flag"}])]
        self.assertEqual(rules.evaluate(EMAIL, account_id="acct"), [])
        self.assertIsNone(rules.summarize_matches([]))
        self.assertEqual(rules.merge_actions([]), [])
        # Rules of other accounts must never be used.
        self.assertEqual(rules.evaluate(EMAIL, account_id="other"), [])

    def test_missing_destination_leaves_the_message_in_place(self):
        mover = make_rule("Mover", SUBJECT_HELLO, [{"type": "move", "destination": "Gone"}])
        flagger = make_rule("Flagger", SUBJECT_HELLO, [{"type": "flag"}])
        rules._rules["acct"] = [mover, flagger]
        self.assertEqual(rules.refresh_missing_destinations("acct", ["INBOX", "Junk"]), ["Gone"])
        self.assertEqual(rules.evaluate(EMAIL, account_id="acct"), [])
        other = make_rule("Other", [{"field": "subject", "operator": "contains", "value": "nope"}],
                          [{"type": "move", "destination": "Gone"}])
        rules._rules["acct"] = [other, flagger]
        self.assertEqual([r["name"] for r in rules.evaluate(EMAIL, account_id="acct")], ["Flagger"])
        marker = make_rule("Marker", SUBJECT_HELLO, [{"type": "mark_read"}], cont=True)
        rules._rules["acct"] = [marker, mover, flagger]
        self.assertEqual([r["name"] for r in rules.evaluate(EMAIL, account_id="acct")], ["Marker"])
        rules._rules["acct"] = [mover, flagger]
        rules.refresh_missing_destinations("acct", ["INBOX", "Gone"])
        self.assertEqual([r["name"] for r in rules.evaluate(EMAIL, account_id="acct")], ["Mover"])


    def test_short_subject_items_match_at_word_edges(self):
        def hit(subject, item):
            return rules._apply_operator("contains_any", subject, item, "subject", "r")
        self.assertTrue(hit("re:hello", "re:"))
        self.assertTrue(hit("win $$$now", "$$$"))
        self.assertFalse(hit("backups", "ups"))
        self.assertTrue(hit("ups: delivery", "ups"))


class KeepTests(unittest.TestCase):
    def tearDown(self):
        with rules._rules_lock:
            rules._rules.clear()

    def test_validation(self):
        rule = make_rule("K", SUBJECT_HELLO, [{"type": "flag"}, {"type": "keep"}])
        self.assertEqual(rule["actions"], [{"type": "flag"}, {"type": "keep"}])
        self.assertIsNone(rules.validate_rule({
            "name": "Both", "conditions": SUBJECT_HELLO,
            "actions": [{"type": "keep"}, {"type": "move", "destination": "Junk"}],
        }))

    def test_last_matched_rule_wins_between_move_and_keep(self):
        mover = make_rule("Mover", SUBJECT_HELLO, [{"type": "move", "destination": "Junk"}, {"type": "flag"}], cont=True)
        keeper = make_rule("Keeper", SUBJECT_HELLO, [{"type": "keep"}, {"type": "mark_read"}], cont=True)
        self.assertEqual(rules.merge_actions([mover, keeper]),
                         [{"type": "flag"}, {"type": "mark_read"}, {"type": "keep"}])
        self.assertEqual(rules.merge_actions([keeper, mover]),
                         [{"type": "mark_read"}, {"type": "flag"}, {"type": "move", "destination": "Junk"}])
        self.assertEqual(rules.summarize_matches([mover, keeper])["name"], "Keeper")

    def test_keep_rule_stops_evaluation(self):
        keeper = make_rule("Keeper", SUBJECT_HELLO, [{"type": "keep"}])
        mover = make_rule("Mover", SUBJECT_HELLO, [{"type": "move", "destination": "Junk"}])
        rules._rules["acct"] = [keeper, mover]
        matched = rules.evaluate(EMAIL, account_id="acct")
        self.assertEqual([r["name"] for r in matched], ["Keeper"])
        self.assertEqual(rules.merge_actions(matched), [{"type": "keep"}])

    def test_notes(self):
        self.assertEqual(notes.action_sentence({"type": "keep"}, False), "Kept in place.")
        self.assertEqual(notes.action_sentence({"type": "keep"}, True), "Would have kept in place.")


class ConditionTests(unittest.TestCase):
    def check(self, field, operator, value, email=EMAIL, **kw):
        rule = make_rule("T", [{"field": field, "operator": operator, "value": value}], [{"type": "flag"}])
        return rules.check_rule(rule, email, **kw)

    def test_recipient_negation_uses_all(self):
        self.assertTrue(self.check("recipient_domain", "contains", "x.com"))
        self.assertFalse(self.check("recipient_domain", "not_contains", "x.com"))
        self.assertTrue(self.check("recipient_domain", "not_contains", "z.net"))
        self.assertFalse(self.check("recipient_domain", "not_equals", "y.org"))
        self.assertTrue(self.check("recipient_domain", "equals", "y.org"))

    def test_attachment_negation_uses_all(self):
        self.assertTrue(self.check("attachment_extension", "equals", "exe"))
        self.assertFalse(self.check("attachment_extension", "not_equals", "exe"))
        self.assertTrue(self.check("attachment_extension", "not_equals", "zip"))
        self.assertFalse(self.check("attachment_name", "not_contains", "b"))

    def test_is_empty_unchanged(self):
        no_attachments = dict(EMAIL, attachments=[])
        self.assertTrue(self.check("attachment_name", "is_empty", "true", email=no_attachments))
        self.assertFalse(self.check("attachment_name", "is_empty", "true"))

    def test_contains_any(self):
        self.assertTrue(self.check("subject", "contains_any", "nope| THERE |x"))
        self.assertFalse(self.check("subject", "contains_any", "nope|x"))
        self.assertTrue(self.check("subject", "not_contains_any", "nope|x"))
        self.assertFalse(self.check("subject", "not_contains_any", "x|hello"))
        # Symbols and extensions are whole items: "js" is not a .json file.
        symbols = ["DMARC_POLICY_REJECT", "R_SPF_FAIL"]
        self.assertTrue(self.check("rspamd_symbol", "contains_any", "arc_allow|dmarc_policy_reject", rspamd_symbols=symbols))
        self.assertFalse(self.check("rspamd_symbol", "contains_any", "DMARC_POLICY", rspamd_symbols=symbols))
        self.assertTrue(self.check("rspamd_symbol", "not_contains_any", "ARC_ALLOW|MAILLIST", rspamd_symbols=symbols))
        self.assertFalse(self.check("rspamd_symbol", "not_contains_any", "MAILLIST|R_SPF_FAIL", rspamd_symbols=symbols))
        json_only = dict(EMAIL, attachments=[{"name": "a.json", "extension": "json", "content_type": "application/json"}])
        self.assertFalse(self.check("attachment_extension", "contains_any", "js|exe", email=json_only))
        self.assertTrue(self.check("attachment_extension", "contains_any", "js|exe"))
        self.assertTrue(self.check("attachment_extension", "not_contains_any", "zip|iso"))
        self.assertFalse(self.check("attachment_extension", "not_contains_any", "zip|exe"))
        self.assertTrue(self.check("attachment_name", "not_contains_any", "zip", email=dict(EMAIL, attachments=[])))
        # Negated: no recipient may match any item.
        self.assertTrue(self.check("recipient_domain", "contains_any", "z.net|y.org"))
        self.assertFalse(self.check("recipient_domain", "not_contains_any", "z.net|y.org"))
        self.assertTrue(self.check("sender_domain_root", "contains_any", "ex-ample|other"))
        self.assertTrue(self.check("rspamd_action", "contains_any", "reject|add header", rspamd_action="add header"))
        self.assertFalse(self.check("rspamd_action", "contains_any", "reject", rspamd_action="no action"))

    def test_sender_display_name(self):
        self.assertTrue(self.check("sender_display_name", "contains", "alice",
                                   email=dict(EMAIL, sender_display_name="Alice Example")))
        # Without the key it comes from the raw From header.
        raw = "From: =?utf-8?q?Al=C3=AFce?= <alice@mail.example.com>"
        self.assertTrue(self.check("sender_display_name", "equals", "alïce", email=dict(EMAIL, raw_headers=raw)))
        self.assertTrue(self.check("sender_display_name", "is_empty", "true"))

    def test_display_name_is_split_off_before_decoding(self):
        cases = {
            "From: =?utf-8?q?M=C3=BCller=2C_Hans?= <x@y.com>": "Müller, Hans",
            "From: Müller, Hans <x@y.com>": "Müller, Hans",
            'From: "Müller, Hans" <x@y.com>': "Müller, Hans",
            "From: =?utf-8?b?Ym9zc0BleGFtcGxlLm9yZw==?= <evil@evil.com>": "boss@example.org",
            "From: =?utf-8?q?boss=40example=2Eorg?= <evil@evil.com>": "boss@example.org",
            "From: boss@example.org <evil@evil.com>": "boss@example.org",
            "From: =?utf-8?q?CEO_=3Cceo=40example=2Eorg=3E?= <evil@evil.com>": "CEO <ceo@example.org>",
            "From: a@b.c (Alice)": "Alice",
            "From: Alice <a@b.c>\r\nFrom: Bob <b@c.d>": "Alice",
            "From: <a@b.c>": "",
            "Subject: no sender": "",
            "": "",
        }
        for raw, name in cases.items():
            self.assertEqual(rules.sender_display_name(raw), name, raw)

    def test_rspamd_action_items_are_whole_values(self):
        self.assertFalse(self.check("rspamd_action", "contains_any", "reject", rspamd_action="soft reject"))
        self.assertTrue(self.check("rspamd_action", "contains_any", "soft reject|add header", rspamd_action="soft reject"))

    def test_rspamd_symbol_case_insensitive(self):
        self.assertTrue(self.check("rspamd_symbol", "contains", "dmarc_policy_reject", rspamd_symbols=["DMARC_POLICY_REJECT"]))
        self.assertTrue(self.check("rspamd_symbol", "equals", "DMARC_POLICY_REJECT", rspamd_symbols=["dmarc_policy_reject"]))
        self.assertFalse(self.check("rspamd_symbol", "contains", "dmarc_policy_reject", rspamd_symbols=["MIME_GOOD"]))
        self.assertTrue(self.check("rspamd_symbol", "not_contains", "dmarc_policy_reject", rspamd_symbols=["MIME_GOOD"]))


class ValidateTests(unittest.TestCase):
    def rule(self, **overrides):
        base = {
            "name": "V",
            "match": "all",
            "conditions": [{"field": "subject", "operator": "contains", "value": "x"}],
            "actions": [{"type": "flag"}],
        }
        base.update(overrides)
        return rules.validate_rule(base)

    def test_normalized_field_rejects_empty_value(self):
        for field in ("sender_local", "sender_domain_root", "recipient_domain_name"):
            self.assertIsNone(self.rule(conditions=[{"field": field, "operator": "equals", "value": "."}]), field)
            self.assertIsNone(self.rule(conditions=[{"field": field, "operator": "contains", "value": "-_"}]), field)
        self.assertIsNotNone(self.rule(conditions=[{"field": "sender_local", "operator": "equals", "value": "a.b"}]))
        # Not a normalized field, so punctuation is a fine value there.
        self.assertIsNotNone(self.rule(conditions=[{"field": "subject", "operator": "contains", "value": "!"}]))

    def test_list_operators_need_items(self):
        for value in ("|", " | ", ""):
            self.assertIsNone(self.rule(conditions=[{"field": "subject", "operator": "contains_any", "value": value}]))
        self.assertIsNone(self.rule(conditions=[{"field": "sender_local", "operator": "contains_any", "value": "ok|.."}]))
        self.assertIsNotNone(self.rule(conditions=[{"field": "rspamd_symbol", "operator": "not_contains_any", "value": "A|B"}]))
        self.assertIsNotNone(self.rule(conditions=[{"field": "sender_display_name", "operator": "contains", "value": "x"}]))
        self.assertEqual(rules.split_items(" A | |b "), ["a", "b"])
        self.assertIn("contains_any", rules.TEXT_OPERATORS)
        self.assertEqual(rules.LIST_OPERATORS, ("contains_any", "not_contains_any"))

    def test_bad_types_are_rejected_not_raised(self):
        self.assertIsNone(rules.validate_rule("not a dict"))
        self.assertIsNone(self.rule(name=5))
        self.assertIsNone(self.rule(conditions="subject"))
        self.assertIsNone(self.rule(conditions=["subject"]))
        self.assertIsNone(self.rule(conditions=[{"field": 1, "operator": "equals", "value": "x"}]))
        self.assertIsNone(self.rule(conditions=[{"field": "subject", "operator": "equals", "value": ["x"]}]))
        self.assertIsNone(self.rule(actions=["flag"]))
        self.assertIsNone(self.rule(actions=[{"type": "move", "destination": 3}]))

    def test_scalar_values_are_coerced(self):
        r = self.rule(conditions=[{"field": "rspamd_score", "operator": "greater_than", "value": 5}])
        self.assertEqual(r["conditions"][0]["value"], "5")
        r = self.rule(conditions=[{"field": "sender_in_blocklist", "operator": "equals", "value": True}])
        self.assertEqual(r["conditions"][0]["value"], "true")


class LoadRulesTests(unittest.TestCase):
    def setUp(self):
        self._orig = database.get_rules

    def tearDown(self):
        database.get_rules = self._orig
        with rules._rules_lock:
            rules._rules.clear()

    def row(self, rule_id, name, conditions, actions, enabled=1):
        return {
            "id": rule_id, "name": name, "match": "all", "enabled": enabled,
            "conditions": conditions, "actions": actions,
            "continue_processing": 0, "preset_id": None,
        }

    def test_bad_rows_are_skipped(self):
        good_conditions = json.dumps([{"field": "subject", "operator": "contains", "value": "x"}])
        rows = [
            self.row("1", "Broken JSON", "{not json", json.dumps([{"type": "flag"}])),
            self.row("2", "Wrong shape", json.dumps({"field": "subject"}), json.dumps([{"type": "flag"}])),
            self.row("3", "Not objects", json.dumps(["subject"]), json.dumps([{"type": "flag"}])),
            self.row("4", "Good", good_conditions, json.dumps([{"type": "flag"}])),
            self.row("5", "Disabled", good_conditions, json.dumps([{"type": "flag"}]), enabled=0),
        ]
        database.get_rules = lambda account_id: rows
        loaded = rules.load_rules("acct")
        self.assertEqual([r["name"] for r in loaded], ["Good"])

    def test_db_error_keeps_previous_rules(self):
        good = self.row("4", "Good", json.dumps([{"field": "subject", "operator": "contains", "value": "x"}]), json.dumps([{"type": "flag"}]))
        database.get_rules = lambda account_id: [good]
        rules.load_rules("acct")

        def boom(account_id):
            raise database.sqlite3.OperationalError("database is locked")
        database.get_rules = boom
        with self.assertRaises(database.sqlite3.Error):
            rules.load_rules("acct")
        self.assertEqual([r["name"] for r in rules.get_rules("acct")], ["Good"])


class ListFlagTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        with database._db() as conn:
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind) VALUES ('s1', 'Feed One', 'http://x', 'domain')")
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind) VALUES ('s2', 'Feed Two', 'http://y', 'sender')")
            conn.execute("INSERT INTO blocklist_sources (id, name, url, kind, enabled) VALUES ('s3', 'Off', 'http://z', 'domain', 0)")
            conn.executemany("INSERT INTO blocklist_entries (source_id, value) VALUES (?, ?)", [
                ("s1", "bad.example"), ("s2", "spam@ok.example"), ("s3", "off.example"),
            ])
            conn.commit()

    def test_parent_domains_match_account_lists(self):
        database.add_account_list_entry("acct", "block_domain", "example.com")
        database.add_account_list_entry("acct", "allow_sender", "alice@a.b.example.com")
        flags = rules.build_list_flags("acct", "Alice@A.B.Example.com")
        self.assertTrue(flags["sender_domain_in_blocklist"])
        self.assertTrue(flags["sender_in_allowlist"])
        self.assertFalse(flags["sender_domain_in_allowlist"])
        self.assertEqual(flags["blocklist_sources_hit"], [])
        # A longer domain that merely ends with the same text is not a subdomain.
        self.assertFalse(rules.build_list_flags("acct", "x@notexample.com")["sender_domain_in_blocklist"])

    def test_blocklist_feeds(self):
        flags = rules.build_list_flags("acct", "x@mail.bad.example")
        self.assertTrue(flags["sender_domain_in_blocklist"])
        self.assertFalse(flags["sender_in_blocklist"])
        self.assertEqual(flags["blocklist_sources_hit"], ["Feed One"])

        flags = rules.build_list_flags("acct", "spam@ok.example")
        self.assertTrue(flags["sender_in_blocklist"])
        self.assertEqual(flags["blocklist_sources_hit"], ["Feed Two"])

        flags = rules.build_list_flags("acct", "x@off.example")
        self.assertFalse(flags["sender_domain_in_blocklist"])

    def test_allow_and_block_both_set(self):
        database.add_account_list_entry("acct", "allow_domain", "bad.example")
        flags = rules.build_list_flags("acct", "x@bad.example")
        self.assertTrue(flags["sender_domain_in_allowlist"])
        self.assertTrue(flags["sender_domain_in_blocklist"])


class DetectFieldTests(unittest.TestCase):
    def tearDown(self):
        rules._detect_fields = None
        with rules._rules_lock:
            rules._rules.clear()

    def rule(self, field, operator, value, shadow=False):
        rule = rules.validate_rule({"name": field, "conditions": [{"field": field, "operator": operator, "value": value}],
                                    "actions": [{"type": "flag"}]})
        if rule is not None:
            rule["shadow"] = shadow
        return rule

    def test_fields_are_registered_by_kind(self):
        fields = rules.detect_fields()
        self.assertEqual(fields["sender_is_new"][0], "bool")
        self.assertEqual(fields["domain_age_days"][0], "number")
        self.assertEqual(fields["auth_dmarc"][0], "text")
        self.assertIsNotNone(self.rule("sender_is_new", "equals", True))
        self.assertIsNone(self.rule("sender_is_new", "contains", "true"))
        self.assertIsNotNone(self.rule("domain_age_days", "less_than", 30))
        self.assertIsNone(self.rule("domain_age_days", "equals", "30"))
        self.assertIsNone(self.rule("domain_age_days", "less_than", "soon"))
        self.assertIsNotNone(self.rule("auth_dmarc", "contains_any", "fail|none"))
        self.assertIsNone(self.rule("no_such_field", "equals", "x"))

    def test_fallback_list_without_the_package(self):
        rules._detect_fields = None
        from boxwatchr import detect
        with mock.patch.object(detect, "rule_fields", side_effect=RuntimeError("half done")), \
                self.assertLogs(rules.logger, "WARNING"):
            fields = rules.detect_fields()
        self.assertEqual(set(fields), {name for name, _kind, _label in rules.DETECT_FIELDS_FALLBACK})
        self.assertEqual(rules._field_map([{"name": "x", "kind": "bool"}, ("y", "nope"), ("z", "text", "Zed")]),
                         {"x": ("bool", "x"), "z": ("text", "Zed")})

    def test_matching_extra_fields(self):
        extra = {"sender_is_new": True, "domain_age_days": 3, "sender_first_seen_days": -1,
                 "auth_dmarc": "FAIL", "qr_code_host": ["a.example", "b.example"]}
        check = lambda *args: rules.check_rule(self.rule(*args), EMAIL, extra_fields=extra)  # noqa: E731
        self.assertTrue(check("sender_is_new", "equals", "true"))
        self.assertFalse(check("domain_is_new", "equals", "true"))
        self.assertTrue(check("domain_is_new", "equals", "false"))
        self.assertTrue(check("domain_age_days", "less_than", "30"))
        self.assertFalse(check("domain_age_days", "greater_than", "30"))
        # -1 is unknown, missing is unknown: neither matches a number.
        self.assertFalse(check("sender_first_seen_days", "less_than", "5"))
        self.assertFalse(check("sender_message_count", "less_than", "5"))
        self.assertTrue(check("auth_dmarc", "equals", "fail"))
        self.assertTrue(check("auth_spf", "is_empty", "true"))
        self.assertTrue(check("qr_code_host", "equals", "b.example"))
        self.assertFalse(check("qr_code_host", "not_contains", "b.ex"))
        self.assertFalse(rules.check_rule(self.rule("sender_is_new", "equals", "true"), EMAIL))

    def test_shadow_rules_are_skipped_on_request(self):
        shadow = make_rule("Shadow", SUBJECT_HELLO, [{"type": "move", "destination": "Junk"}])
        shadow["shadow"] = True
        live = make_rule("Live", SUBJECT_HELLO, [{"type": "flag"}])
        rules._rules["acct"] = [shadow, live]
        self.assertEqual([r["name"] for r in rules.evaluate(EMAIL, account_id="acct")], ["Shadow"])
        self.assertEqual([r["name"] for r in rules.evaluate(EMAIL, account_id="acct", skip_shadow=True)], ["Live"])

    def test_load_rules_reads_shadow(self):
        support.fresh_db()
        support.add_account("acct")
        conditions = json.dumps([{"field": "sender_is_new", "operator": "equals", "value": "true"}])
        rule_id = database.insert_rule("acct", "New", "all", conditions, json.dumps([{"type": "flag"}]), shadow=1)
        [rule] = rules.load_rules("acct")
        self.assertTrue(rule["shadow"])
        database.update_rule(rule_id, "New", "all", conditions, json.dumps([{"type": "flag"}]))
        self.assertTrue(rules.load_rules("acct")[0]["shadow"])
        database.update_rule(rule_id, "New", "all", conditions, json.dumps([{"type": "flag"}]), shadow=False)
        self.assertFalse(rules.load_rules("acct")[0]["shadow"])


class HeaderTests(unittest.TestCase):
    def test_parse_headers(self):
        headers = rules.parse_headers("Subject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\nReceived: a\r\nReceived: b")
        self.assertEqual(headers["subject"], "Grüße")
        self.assertEqual(headers["received"], "a\nb")
        self.assertEqual(rules.parse_headers(""), {})


if __name__ == "__main__":
    unittest.main()
