import copy
import json
import unittest

import support
from boxwatchr import database, imap, presets, rules

CONTEXT = {"spam_folder": "Spam", "newsletters_folder": "Newsletters",
           "own_address": "me@example.org", "own_domain": "example.org"}

BUILT_IN_IDS = {
    "auth-dmarc", "auth-spf-dkim", "phishing", "spoof-display-name", "bec-replyto", "dangerous-attachments",
    "macros-encrypted-archives", "suspicious-links", "extortion", "advance-fee-419", "crypto-scams",
    "fake-invoice-parcel", "newsletters", "reputation", "malware-av", "pharmacy", "adult",
}


def set_username(account_id, username):
    with database._db() as conn:
        conn.execute("UPDATE accounts SET username = ? WHERE id = ?", (username, account_id))
        conn.commit()


class BuiltInTests(unittest.TestCase):
    def test_every_pack_is_valid(self):
        self.assertEqual({p["id"] for p in presets.BUILT_IN_PRESETS}, BUILT_IN_IDS)
        self.assertEqual(len(presets.BUILT_IN_PRESETS), 17)
        for preset in presets.BUILT_IN_PRESETS:
            self.assertIn(preset["risk"], presets.RISKS, preset["id"])
            self.assertTrue(preset["rules"], preset["id"])
            expanded, skipped = presets.expand_preset(preset, account_ctx=CONTEXT)
            self.assertEqual((len(expanded), skipped), (len(preset["rules"]), []), preset["id"])
            for rule in expanded:
                checked = rules.validate_rule(rule)
                self.assertIsNotNone(checked, rule["name"])
                self.assertEqual(len(checked["conditions"]), len(rule["conditions"]), rule["name"])
                self.assertEqual(len(checked["actions"]), len(rule["actions"]), rule["name"])
                self.assertNotRegex(json.dumps(rule), r"\{[a-z_]+\}", rule["name"])
                moves = any(a["type"] == "move" for a in rule["actions"])
                self.assertEqual(rule["continue_processing"], not moves, rule["name"])
        by_id = {p["id"]: p for p in presets.BUILT_IN_PRESETS}
        self.assertEqual(by_id["spoof-display-name"]["requires"], ["own_address"])
        self.assertEqual(by_id["malware-av"]["requires"], ["antivirus"])
        newsletters, _ = presets.expand_preset(by_id["newsletters"], account_ctx=CONTEXT)
        self.assertEqual(newsletters[0]["actions"], [{"type": "move", "destination": "Newsletters"}])

    def test_packs_match(self):
        by_id = {p["id"]: p for p in presets.BUILT_IN_PRESETS}

        def matched(preset_id, email, **kw):
            expanded, _ = presets.expand_preset(by_id[preset_id], account_ctx=CONTEXT)
            rules._rules["t"] = [dict(rules.validate_rule(r), id=r["name"]) for r in expanded]
            try:
                return [r["name"].split(": ", 1)[1] for r in rules.evaluate(email, account_id="t", **kw)]
            finally:
                rules._rules.pop("t")

        base = {"sender": "x@other.example", "subject": "Hi", "recipients": [], "attachments": [], "headers": {}}
        self.assertEqual(matched("auth-dmarc", base, rspamd_symbols=["DMARC_POLICY_REJECT"]), ["DMARC reject"])
        self.assertEqual(matched("auth-dmarc", base, rspamd_symbols=["DMARC_POLICY_REJECT", "ARC_ALLOW"]), [])
        listed = dict(base, headers={"List-Id": "<list.example>"})
        self.assertEqual(matched("auth-dmarc", listed, rspamd_symbols=["DMARC_POLICY_REJECT"]), [])

        both = ["R_SPF_FAIL", "R_DKIM_REJECT"]
        self.assertEqual(matched("auth-spf-dkim", base, spam_score=5, rspamd_symbols=both), ["Both fail, high score"])
        self.assertEqual(matched("auth-spf-dkim", base, spam_score=1, rspamd_symbols=both), ["Both fail"])

        spoof = dict(base, sender_display_name="Me@Example.org")
        self.assertEqual(matched("spoof-display-name", spoof), ["Your address as the name"])
        own = dict(spoof, sender="me@example.org")
        self.assertEqual(matched("spoof-display-name", own), [])

        exe = dict(base, attachments=[{"name": "a.json", "extension": "json", "content_type": "application/json"}])
        self.assertEqual(matched("dangerous-attachments", exe), [])
        exe["attachments"].append({"name": "b.js", "extension": "js", "content_type": "text/javascript"})
        self.assertEqual(matched("dangerous-attachments", exe), ["Risky file types"])

        zipped = dict(base, attachments=[{"name": "a.zip", "extension": "zip", "content_type": "application/zip"}])
        self.assertEqual(matched("fake-invoice-parcel", dict(zipped, subject="Weekly backups")), [])
        self.assertEqual(matched("fake-invoice-parcel", dict(zipped, subject="Your DHL parcel")), ["Risky attachment"])
        self.assertEqual(matched("fake-invoice-parcel", dict(zipped, subject="UPS: delivery")), ["Risky attachment"])

        news = dict(base, subject="Our weekly deals", headers={"List-Unsubscribe": "<mailto:u@x>"})
        self.assertEqual(matched("newsletters", news, spam_score=1), ["Newsletters"])
        self.assertEqual(matched("newsletters", dict(news, subject="Your receipt"), spam_score=1), [])

        self.assertEqual(matched("reputation", base, rspamd_action="add header"), ["rspamd action"])


class PlaceholderTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")

    def test_resolve(self):
        rule = {"name": "R", "match": "all",
                "conditions": [{"field": "sender_display_name", "operator": "contains", "value": "{own_address}"}],
                "actions": [{"type": "move", "destination": "{spam_folder}"}]}
        resolved = presets.resolve_placeholders(rule, CONTEXT)
        self.assertEqual(resolved["conditions"][0]["value"], "me@example.org")
        self.assertEqual(resolved["actions"][0]["destination"], "Spam")
        self.assertEqual(rule["actions"][0]["destination"], "{spam_folder}")
        self.assertIsNone(presets.resolve_placeholders(rule, dict(CONTEXT, own_address=None)))
        # Without a context the folders fall back to the defaults.
        self.assertEqual(presets.resolve_placeholders(dict(rule, conditions=[]), None)["actions"][0]["destination"], "Junk")

    def test_rules_without_own_address_are_skipped(self):
        preset = database.get_preset("spoof-display-name")
        skipped = database.sync_preset_rules("acct", preset, True)
        self.assertEqual(len(skipped), 2)
        self.assertIn("e-mail address", skipped[0])
        self.assertEqual([r["name"] for r in database.get_rules("acct")],
                         ["[Preset] Display-name spoofing of your own address: rspamd spoofing symbols"])

        set_username("acct", "Me@Example.org")
        self.assertEqual(database.sync_preset_rules("acct", preset, True), [])
        rows = database.get_rules("acct")
        self.assertEqual(len(rows), 3)
        self.assertEqual(json.loads(rows[1]["conditions"])[1]["value"], "example.org")

    def test_account_context_detects_and_remembers_the_spam_folder(self):
        account = database.get_account("acct")
        self.assertEqual(presets.account_context(account)["spam_folder"], "Junk")
        ctx = presets.account_context(account, ["INBOX", "Junk", "Bulk"], {"\\Junk": "Bulk"})
        self.assertEqual(ctx["spam_folder"], "Bulk")
        self.assertIsNone(ctx["own_address"])
        self.assertEqual(presets.account_context(account)["spam_folder"], "Bulk")
        self.assertEqual(presets.pick_spam_folder(["INBOX", "spam"]), "spam")
        self.assertEqual(presets.pick_spam_folder(["INBOX", "Junk"], {"\\Junk": "Gone"}), "Junk")
        # A guess from the folder names never replaces what the watcher saw flagged \\Junk.
        self.assertEqual(presets.account_context(account, ["INBOX", "Junk", "Bulk"])["spam_folder"], "Bulk")

    def test_page_views_never_store_the_spam_folder(self):
        account = database.get_account("acct")
        key = database.ACCOUNT_SPAM_FOLDER_KEY % "acct"
        self.assertEqual(presets.account_context(account, ["INBOX", "Spam"], remember=False)["spam_folder"], "Spam")
        self.assertIsNone(database.get_config(key))
        self.assertEqual(presets.account_context(account, ["INBOX", "Spam"])["spam_folder"], "Spam")
        self.assertEqual(database.get_config(key), "Spam")

    def test_watcher_resyncs_when_the_spam_folder_differs(self):
        class Client:
            def list_folders(self):
                return [((b"\\HasNoChildren",), b"/", "INBOX"), ((b"\\Junk",), b"/", "Spam")]

        preset = database.get_preset("phishing")
        database.set_account_preset("acct", "phishing", True)
        database.sync_preset_rules("acct", preset, True)
        account = support.account_dict("acct")
        self.assertTrue(presets.check_spam_folder(account, Client(), ["INBOX", "Spam"]))
        moves = {a["destination"] for r in database.get_rules("acct") for a in json.loads(r["actions"])
                 if a["type"] == "move"}
        self.assertEqual(moves, {"Spam"})
        self.assertFalse(presets.check_spam_folder(account, Client(), ["INBOX", "Spam"]))
        rules._rules.pop("acct", None)


class OverrideTests(unittest.TestCase):
    PRESET = {"id": "p", "name": "P", "rules": [
        {"name": "r1", "match": "any", "conditions": [{"field": "subject", "operator": "contains", "value": "x"}],
         "actions": [{"type": "learn_spam"}, {"type": "move", "destination": "{spam_folder}"}]},
        {"name": "r2", "match": "any", "conditions": [{"field": "subject", "operator": "contains", "value": "y"}],
         "actions": [{"type": "flag"}, {"type": "mark_read"}], "continue_processing": True},
    ]}

    def actions(self, override):
        return [r["actions"] for r in presets.expand_preset(self.PRESET, override, CONTEXT, "acct")[0]]

    def test_destination_and_flag_only(self):
        self.assertEqual(self.actions(None)[0], [{"type": "learn_spam"}, {"type": "move", "destination": "Spam"}])
        self.assertEqual(self.actions(presets.override_json("Bulk"))[0],
                         [{"type": "learn_spam"}, {"type": "move", "destination": "Bulk"}])
        flag_only = self.actions(presets.override_json("Bulk", "flag_only"))
        self.assertEqual(flag_only, [[{"type": "flag"}], [{"type": "flag"}, {"type": "mark_read"}]])
        self.assertIsNone(presets.override_json("", "full"))
        self.assertEqual(json.loads(presets.override_json("", "flag_only")), {"destination": "", "mode": "flag_only"})
        self.assertEqual(presets.parse_override('{"destination": " Bulk ", "mode": "odd"}'),
                         {"destination": "Bulk", "mode": "full"})

    def test_old_list_overrides(self):
        old = json.dumps([{"type": "learn_spam"}, {"type": "move", "destination": "Bulk"}])
        self.assertEqual(presets.parse_override(old), {"destination": "Bulk", "mode": "full"})
        self.assertEqual(presets.parse_override('[{"type": "flag"}]'), {"destination": "", "mode": "flag_only"})
        self.assertEqual(self.actions('[{"type": "flag"}]')[0], [{"type": "flag"}])
        with self.assertLogs("boxwatchr.presets", "WARNING") as logs:
            self.assertEqual(self.actions('[{"type": "keep"}]')[0],
                             [{"type": "learn_spam"}, {"type": "move", "destination": "Spam"}])
            self.actions('[{"type": "keep"}]')
            self.assertIsNone(presets.parse_override("not json", "somewhere"))
        self.assertEqual(len(logs.output), 2)
        self.assertIn("preset 'P' on account acct", logs.output[0])

    def test_migration_converts_list_overrides(self):
        support.fresh_db()
        support.add_account("acct")
        rows = {"phishing": json.dumps([{"type": "learn_spam"}, {"type": "move", "destination": "Bulk"}]),
                "extortion": '[{"type": "flag"}]', "adult": '[{"type": "keep"}]',
                "pharmacy": json.dumps({"destination": "X", "mode": "full"})}
        for preset_id, override in rows.items():
            database.set_account_preset("acct", preset_id, True, override)
        with database._db() as conn:
            for _ in range(2):
                with database._transaction(conn):
                    database._apply_v8(conn)
        stored = {r["id"]: r["actions_override"] for r in database.get_account_presets("acct") if r["id"] in rows}
        self.assertEqual(stored, {"phishing": json.dumps({"destination": "Bulk", "mode": "full"}),
                                  "extortion": json.dumps({"destination": "", "mode": "flag_only"}),
                                  "adult": None, "pharmacy": rows["pharmacy"]})


class FolderClient:
    def __init__(self, names, race=False, special_use=False, refuse_use=False):
        self.names = list(names)
        self.race = race
        self.special_use = special_use
        self.refuse_use = refuse_use
        self.created = []
        self.raw = []
        self.subscribed = []

    def has_capability(self, cap):
        return cap == "CREATE-SPECIAL-USE" and self.special_use

    def _normalise_folder(self, name):
        return ('"%s"' % name).encode()

    def _raw_command(self, command, args, uid=True):
        self.raw.append((command, args, uid))
        if self.refuse_use:
            return "NO", [b"[USEATTR] Junk already has it"]
        self.names.append(args[0].decode().strip('"'))
        return "OK", [b"Completed"]

    def subscribe_folder(self, name):
        self.subscribed.append(name)

    def list_folders(self):
        return [((b"\\HasNoChildren", b"\\Junk") if n == "Spam" else (b"\\HasNoChildren",), b"/", n)
                for n in self.names] + [((b"\\TRASH",), b"/", "Bin")]

    def folder_exists(self, name):
        return name in self.names

    def create_folder(self, name):
        if self.race:
            self.names.append(name)
            raise imap.IMAPClient.Error("ALREADYEXISTS")
        self.created.append(name)
        self.names.append(name)


class FolderTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")

    def test_created_folders_get_their_role_and_a_subscription(self):
        self.assertEqual(imap.special_use_for("INBOX/Junk"), b"\\Junk")
        self.assertEqual(imap.special_use_for("INBOX.Deleted Items"), b"\\Trash")
        self.assertIsNone(imap.special_use_for("Newsletters"))
        plain = FolderClient(["INBOX"])
        self.assertTrue(imap.ensure_folder(plain, "Junk"))
        self.assertEqual((plain.created, plain.raw, plain.subscribed), (["Junk"], [], ["Junk"]))
        able = FolderClient(["INBOX"], special_use=True)
        self.assertTrue(imap.ensure_folder(able, "Junk"))
        self.assertEqual(able.raw, [(b"CREATE", [b'"Junk"', b"(USE (\\Junk))"], False)])
        self.assertEqual((able.created, able.subscribed), ([], ["Junk"]))
        self.assertTrue(imap.ensure_folder(able, "Newsletters"))
        self.assertEqual(able.created, ["Newsletters"])
        refused = FolderClient(["INBOX"], special_use=True, refuse_use=True)
        self.assertTrue(imap.ensure_folder(refused, "Spam"))
        self.assertEqual((len(refused.raw), refused.created), (1, ["Spam"]))

    def test_special_use_and_ensure_folder(self):
        client = FolderClient(["INBOX", "Spam"])
        self.assertEqual(imap.special_use_folders(client), {"\\Junk": "Spam", "\\Trash": "Bin"})
        self.assertTrue(imap.ensure_folder(client, "Newsletters"))
        self.assertFalse(imap.ensure_folder(client, "Newsletters"))
        self.assertEqual(client.created, ["Newsletters"])
        self.assertFalse(imap.ensure_folder(FolderClient(["INBOX"], race=True), "Newsletters"))

    def test_newsletters_folder_is_created_when_the_preset_is_on(self):
        client = FolderClient(["INBOX"])
        self.assertEqual(presets.ensure_preset_folders("acct", client, ["INBOX"]), ["INBOX"])
        database.set_account_preset("acct", "newsletters", True)
        self.assertEqual(presets.ensure_preset_folders("acct", client, ["INBOX"]), ["INBOX", "Newsletters"])
        self.assertEqual(client.created, ["Newsletters"])
        # A chosen destination or flag only needs no Newsletters folder.
        for override in (presets.override_json("Bulk"), presets.override_json("", "flag_only"),
                         json.dumps([{"type": "move", "destination": "Bulk"}])):
            database.set_account_preset("acct", "newsletters", True, override)
            self.assertEqual(presets.ensure_preset_folders("acct", FolderClient(["INBOX"]), ["INBOX"]), ["INBOX"])


class RefreshTests(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        support.add_account("acct")
        self._built_in = copy.deepcopy(presets.BUILT_IN_PRESETS)

    def tearDown(self):
        presets.BUILT_IN_PRESETS[:] = self._built_in
        rules._rules.pop("acct", None)

    def test_old_rows_are_migrated(self):
        old_patterns = [{"field": "subject", "operator": "contains", "value": "bitcoin profit"}]
        old_actions = [{"type": "learn_spam"}, {"type": "move", "destination": "Junk"}]
        override = [{"type": "learn_spam"}, {"type": "move", "destination": "Spam"}]
        database.insert_rule("acct", "first", "all", "[]", "[]")
        with database._db() as conn:
            for preset_id, name in (("crypto-investment-scams", "Crypto & Investment Scams"),
                                    ("lottery-prize-scams", "Lottery & Prize Scams")):
                conn.execute(
                    "INSERT INTO presets (id, name, patterns, default_actions, built_in, version) VALUES (?, ?, ?, ?, 1, 1)",
                    (preset_id, name, json.dumps(old_patterns), json.dumps(old_actions)))
            conn.execute(
                "INSERT INTO presets (id, name, patterns, default_actions) VALUES ('mine', 'Mine', ?, ?)",
                (json.dumps(old_patterns), json.dumps(old_actions)))
            conn.execute("INSERT INTO account_presets VALUES ('acct', 'crypto-investment-scams', 1, ?)",
                         (json.dumps(override),))
            conn.execute("INSERT INTO account_presets VALUES ('acct', 'mine', 1, NULL)")
            conn.execute(
                "INSERT INTO rules (id, account_id, position, name, conditions, actions, enabled, preset_id)"
                " VALUES ('old-rule', 'acct', 2, '[Preset] Crypto & Investment Scams', ?, ?, 0, 'crypto-investment-scams')",
                (json.dumps(old_patterns), json.dumps(old_actions)))
            conn.commit()
            with database._transaction(conn):
                database._migrate_v7_to_v8(conn)
        database.insert_rule("acct", "last", "all", "[]", "[]")

        changed = presets.refresh_builtins()
        self.assertEqual(set(changed), {"crypto-scams", "advance-fee-419"})
        self.assertIsNone(database.get_preset("crypto-investment-scams"))
        self.assertIsNone(database.get_preset("lottery-prize-scams"))
        states = {(r["id"], r["ap_enabled"], r["actions_override"]) for r in database.get_account_presets("acct")
                  if r["ap_enabled"] is not None}
        self.assertEqual(states, {("crypto-scams", 1, json.dumps({"destination": "Spam", "mode": "full"})),
                                  ("mine", 1, None)})

        rows = database.get_rules("acct")
        self.assertEqual([(r["id"], r["position"]) for r in rows][:2], [(rows[0]["id"], 1), ("old-rule", 2)])
        self.assertEqual(rows[1]["name"], "[Preset] Crypto and investment scams: Investment keywords")
        self.assertEqual((rows[1]["enabled"], rows[1]["preset_id"]), (0, "crypto-scams"))
        self.assertEqual(json.loads(rows[1]["actions"]), [{"type": "learn_spam"}, {"type": "move", "destination": "Spam"}])
        self.assertEqual(rows[2]["name"], "last")

        mine = database.get_preset("mine")
        self.assertEqual((mine["built_in"], len(json.loads(mine["rules"]))), (0, 1))
        self.assertEqual(presets.refresh_builtins(), [])

    def test_newer_built_in_is_resynced_and_user_presets_kept(self):
        database.insert_rule("acct", "first", "all", "[]", "[]")
        preset = database.get_preset("auth-spf-dkim")
        override = json.dumps([{"type": "move", "destination": "Spam"}])
        database.set_account_preset("acct", "auth-spf-dkim", True, override)
        database.sync_preset_rules("acct", preset, True, override)
        database.insert_rule("acct", "last", "all", "[]", "[]")
        mine = database.insert_preset("Mine", rules=[{"name": "R", "match": "any", "conditions": [], "actions": []}])
        database.update_preset(mine, notes="kept")
        before = {r["name"]: r["id"] for r in database.get_rules("acct")}

        bumped = next(p for p in presets.BUILT_IN_PRESETS if p["id"] == "auth-spf-dkim")
        bumped["version"] += 1
        bumped["rules"].append(presets._rule("Score only", "all", [presets._symbols("R_SPF_FAIL")],
                                             {"type": "flag"}))
        self.assertEqual(presets.refresh_builtins(), ["auth-spf-dkim"])

        rows = database.get_rules("acct")
        self.assertEqual([r["name"] for r in rows], [
            "first", "[Preset] SPF and DKIM both fail: Both fail, high score",
            "[Preset] SPF and DKIM both fail: Both fail", "[Preset] SPF and DKIM both fail: Score only", "last"])
        self.assertEqual([r["position"] for r in rows], [1, 2, 3, 4, 5])
        self.assertEqual(rows[1]["id"], before[rows[1]["name"]])
        self.assertEqual(json.loads(rows[1]["actions"]), [{"type": "move", "destination": "Spam"}])
        self.assertEqual(json.loads(rows[2]["actions"]), [{"type": "flag"}])
        self.assertEqual(database.get_preset("auth-spf-dkim")["version"], bumped["version"])
        self.assertEqual(database.get_preset(mine)["notes"], "kept")
        self.assertEqual(presets.refresh_builtins(), [])


if __name__ == "__main__":
    unittest.main()
