import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

import support
from boxwatchr import config, database, netcheck, rspamd_admin, spam

HEADER = "# Managed by boxwatchr. Edit these values on the rspamd page; changes here are overwritten.\n"


def form(**overrides):
    raw = {
        "reject": "15", "add_header": "6", "greylist": "4", "min_learns": "200",
        "spam_threshold": "6", "ham_threshold": "-0.5", "autolearn": False, "check_balance": True,
        "disabled_rbls": [],
    }
    raw.update(overrides)
    return raw


def script(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, 0o700)
    return path


class AdminTestCase(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        self.dir = tempfile.mkdtemp(dir=support.TMP_DIR)
        self._saved = (config.RSPAMD_LOCAL_D, rspamd_admin.ENTRYPOINT, rspamd_admin.SUPERVISORCTL,
                       config.SUPERVISOR_PASSWORD, config.CHECK_FOR_UPDATES)
        config.RSPAMD_LOCAL_D = os.path.join(self.dir, "local.d")
        os.mkdir(config.RSPAMD_LOCAL_D)
        self.use_configtest(0)

    def tearDown(self):
        (config.RSPAMD_LOCAL_D, rspamd_admin.ENTRYPOINT, rspamd_admin.SUPERVISORCTL,
         config.SUPERVISOR_PASSWORD, config.CHECK_FOR_UPDATES) = self._saved

    def use_configtest(self, code):
        rspamd_admin.ENTRYPOINT = script(
            self.dir, "entrypoint-%s" % code,
            'echo "cannot open /var/lib/rspamd/stats.ucl: Permission denied"\n'
            'echo "syntax %s"\nexit %s' % ("OK" if code == 0 else "BAD", code))

    def read(self, name):
        with open(os.path.join(config.RSPAMD_LOCAL_D, name)) as f:
            return f.read()


class SettingsTests(AdminTestCase):
    def test_validation(self):
        settings, errors = rspamd_admin.validate_settings(form())
        self.assertEqual(errors, [])
        self.assertEqual(settings, rspamd_admin.DEFAULT_SETTINGS)

        cases = [
            (form(add_header="15"), "lower than the reject"),
            (form(greylist="7"), "not be higher than the add header"),
            (form(ham_threshold="6"), "ham threshold must be lower"),
            (form(min_learns="0"), "min_learns"),
            (form(min_learns="2.5"), "min_learns"),
            (form(reject="abc"), "Reject threshold must be a number"),
            (form(reject="nan"), "between -1000 and 1000"),
            (form(reject="1e9"), "between -1000 and 1000"),
            (form(disabled_rbls=["spamhaus", "nope"]), "Unknown RBL"),
            (form(disabled_rbls="spamhaus"), "Unknown RBL"),
        ]
        for raw, message in cases:
            _settings, errors = rspamd_admin.validate_settings(raw)
            self.assertTrue(any(message in e for e in errors), (raw, errors))

        settings, errors = rspamd_admin.validate_settings(form(greylist="6", autolearn="on", check_balance=""))
        self.assertEqual(errors, [])
        self.assertEqual((settings["greylist"], settings["autolearn"], settings["check_balance"]), (6.0, True, False))

    def test_render_defaults_match_entrypoint(self):
        files = rspamd_admin.render_files(rspamd_admin.load_settings())
        self.assertEqual(files["actions.conf"], HEADER + "reject = 15.0;\nadd_header = 6.0;\ngreylist = 4.0;\n")
        self.assertEqual(files["classifier-bayes.conf"], HEADER + (
            'backend = "redis";\n'
            "new_schema = true;\n"
            "min_tokens = 11;\n"
            "min_learns = 200;\n"
            "autolearn = false;\n"
        ))
        self.assertIsNone(files["rbl.conf"])

    def test_existing_learning_and_dbl_choices(self):
        with mock.patch.object(rspamd_admin, "_legacy_defaults", return_value=True):
            settings = rspamd_admin.load_settings()
            self.assertTrue(settings["autolearn"])
            self.assertEqual(settings["dbl_mode"], "preserve")
            self.assertIn("min_balance = 0.9", rspamd_admin.render_files(settings)["classifier-bayes.conf"])
            self.assertTrue(rspamd_admin.save_settings(form(dbl_mode="off"))[0])
            self.assertFalse(rspamd_admin.load_settings()["autolearn"])
            self.assertIn("DBL { enabled = false; }", self.read("rbl.conf"))

    def test_dbl_preserves_manual_provider_configuration(self):
        manual = 'rbls { DBL { rbl = "key.dbl.dq.spamhaus.net"; } }\n'
        with open(os.path.join(config.RSPAMD_LOCAL_D, "rbl.conf"), "w") as f:
            f.write(manual)
        self.assertTrue(rspamd_admin.save_settings(form(dbl_mode="public"))[0])
        self.assertEqual(self.read("rbl.conf"), manual)

    def test_render_custom(self):
        settings, errors = rspamd_admin.validate_settings(form(
            reject="20.125", add_header="7.5", min_learns="50", autolearn=False,
            disabled_rbls=["SURBL_MULTI", "spamhaus"]))
        self.assertEqual(errors, [])
        files = rspamd_admin.render_files(settings)
        self.assertEqual(files["actions.conf"], HEADER + "reject = 20.12;\nadd_header = 7.5;\ngreylist = 4.0;\n")
        self.assertTrue(files["classifier-bayes.conf"].endswith("min_learns = 50;\nautolearn = false;\n"))
        self.assertEqual(files["rbl.conf"], HEADER + (
            "rbls {\n"
            "  spamhaus { enabled = false; }\n"
            "  SURBL_MULTI { enabled = false; }\n"
            "}\n"
        ))

    def test_save_writes_files_and_stores_settings(self):
        ok, errors, output = rspamd_admin.save_settings(form(disabled_rbls=["dnswl"]))
        self.assertTrue(ok, errors)
        self.assertEqual(output, "syntax OK")
        self.assertIn("dnswl { enabled = false; }", self.read("rbl.conf"))
        self.assertTrue(self.read("actions.conf").startswith(HEADER))
        self.assertEqual(os.stat(os.path.join(config.RSPAMD_LOCAL_D, "actions.conf")).st_mode & 0o777, 0o644)
        self.assertEqual(json.loads(database.get_config("rspamd_settings"))["disabled_rbls"], ["dnswl"])
        self.assertEqual(rspamd_admin.load_settings()["disabled_rbls"], ["dnswl"])

        # Turning every RBL back on removes rbl.conf.
        ok, _errors, _output = rspamd_admin.save_settings(form())
        self.assertTrue(ok)
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "rbl.conf")))

    def test_failed_configtest_restores_previous_files(self):
        with open(os.path.join(config.RSPAMD_LOCAL_D, "actions.conf"), "w") as f:
            f.write("reject = 99;\n")
        self.use_configtest(1)
        ok, errors, output = rspamd_admin.save_settings(form(reject="30"))
        self.assertFalse(ok)
        self.assertIn("previous files were put back", errors[0])
        self.assertEqual(output, "syntax BAD")
        self.assertEqual(self.read("actions.conf"), "reject = 99;\n")
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "classifier-bayes.conf")))
        self.assertIsNone(database.get_config("rspamd_settings"))

        # A hand-written managed file is kept as .bak when a save replaces it.
        self.use_configtest(0)
        self.assertTrue(rspamd_admin.save_settings(form())[0])
        self.assertEqual(self.read("actions.conf.bak"), "reject = 99;\n")
        self.assertTrue(self.read("actions.conf").startswith(HEADER))

    def test_invalid_settings_write_nothing(self):
        ok, errors, _output = rspamd_admin.save_settings(form(add_header="20"))
        self.assertFalse(ok)
        self.assertTrue(errors)
        self.assertEqual(os.listdir(config.RSPAMD_LOCAL_D), [])

    def test_missing_entrypoint_saves_unchecked(self):
        rspamd_admin.ENTRYPOINT = os.path.join(self.dir, "absent")
        ok, _errors, output = rspamd_admin.save_settings(form())
        self.assertTrue(ok)
        self.assertIn("not checked", output)
        self.assertEqual(rspamd_admin.configtest()[0], None)


class AntivirusTests(AdminTestCase):
    KEY = "0123456789abcdef" * 4

    def av(self, **scanners):
        return form(antivirus=scanners)

    def test_defaults_write_disabled_files(self):
        files = rspamd_admin.render_files(rspamd_admin.load_settings())
        self.assertEqual(files["antivirus.conf"], HEADER + "enabled = false;\n")
        self.assertEqual(files["external_services.conf"], HEADER + "enabled = false;\n")
        self.assertEqual(rspamd_admin.load_settings()["antivirus"], rspamd_admin.ANTIVIRUS_DEFAULTS)
        self.assertEqual([p[0] for p in rspamd_admin.ICAP_PRODUCTS][-1], "custom")

    def test_render_every_scanner(self):
        settings, errors = rspamd_admin.validate_settings(self.av(
            clamav={"enabled": True, "servers": "/run/clamav/clamd.sock"},
            icap={"enabled": True, "product": "eset", "servers": "10.0.0.5:1344", "scheme": ""},
            kaspersky_se={"enabled": "on", "servers": "kse.lan:9999", "use_https": "on", "auth_string": "dXNlcjpwdw=="},
            virustotal={"enabled": True, "apikey": self.KEY, "minimum_engines": "5"},
            metadefender={"enabled": True, "apikey": "abc123"},
            oletools={"enabled": True, "servers": "/run/olefy/olefy.sock"},
        ))
        self.assertEqual(errors, [])
        files = rspamd_admin.render_files(settings)
        self.assertEqual(files["antivirus.conf"], HEADER + (
            'clamav {\n  type = "clamav";\n  servers = "/run/clamav/clamd.sock";\n  symbol = "CLAM_VIRUS";\n'
            "  scan_mime_parts = true;\n  max_size = 20000000;\n}\n"
            'icap {\n  type = "icap";\n  scheme = "scan";\n  servers = "10.0.0.5:1344";\n  ssl = true;\n  no_ssl_verify = false;\n  symbol = "ICAP_VIRUS";\n}\n'
            'kaspersky_se {\n  type = "kaspersky_se";\n  servers = "kse.lan:9999";\n  use_https = true;\n'
            '  symbol = "KASPERSKY_VIRUS";\n  auth_string = "dXNlcjpwdw==";\n}\n'
            'virustotal {\n  type = "virustotal";\n  apikey = "%s";\n  minimum_engines = 5;\n}\n'
            'metadefender {\n  type = "metadefender";\n  apikey = "abc123";\n}\n' % self.KEY
        ))
        self.assertEqual(files["external_services.conf"], HEADER + (
            'oletools {\n  type = "oletools";\n  servers = "/run/olefy/olefy.sock";\n  scan_mime_parts = true;\n'
            '  timeout = 5.0;\n}\n'))
        self.assertNotIn("action", files["antivirus.conf"])

    def test_validation(self):
        cases = [
            (dict(clamav={"enabled": True, "servers": ""}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": "clamav"}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": "clamav:99999"}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": "clamav:\u00b3"}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": "clamav:\u0663\u0663\u0661\u0660"}), "ClamAV servers"),
            (dict(clamav={"enabled": True, "servers": "clamav:0"}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": "clamav:003310"}), "ClamAV servers must be absolute Unix socket paths"),
            (dict(clamav={"enabled": True, "servers": 'clamav:3310"; .include "/x'}), "ClamAV servers"),
            (dict(oletools={"enabled": True, "servers": "olefy:10050"}), "oletools servers must be absolute Unix socket paths"),
            (dict(virustotal={"enabled": True, "apikey": ""}), "VirusTotal needs an API key."),
            (dict(metadefender={"enabled": True, "apikey": 'k"; x'}), "contains characters that are not allowed"),
            (dict(virustotal={"enabled": True, "apikey": KEY_WITH_DOLLAR}), "contains characters that are not allowed"),
            (dict(virustotal={"enabled": True, "apikey": "k", "minimum_engines": "0"}), "minimum engines"),
            (dict(icap={"enabled": True, "servers": "icap:1344", "product": "nope"}), "Pick an ICAP product."),
            (dict(icap={"enabled": True, "servers": "icap:1344", "product": "custom", "scheme": ""}), "ICAP scheme"),
            (dict(icap={"enabled": True, "servers": "icap:1344", "scheme": "av respmod;"}), "ICAP scheme"),
        ]
        for scanners, message in cases:
            _settings, errors = rspamd_admin.validate_settings(self.av(**scanners))
            self.assertTrue(any(message in e for e in errors), (scanners, errors))
            self.assertFalse(any("k\"; x" in e or "$" in e for e in errors), errors)

        # Disabled and empty is fine; the product fills in its scheme.
        settings, errors = rspamd_admin.validate_settings(self.av(
            virustotal={"enabled": False, "apikey": "", "minimum_engines": "many"},
            icap={"enabled": True, "servers": "192.168.1.2:1344", "product": "c-icap"},
        ))
        self.assertEqual(errors, [])
        self.assertEqual(settings["antivirus"]["icap"]["scheme"], "squidclamav")
        self.assertEqual(settings["antivirus"]["virustotal"]["minimum_engines"], 3)

    def test_scanner_files_only_when_used_or_managed(self):
        # Nothing enabled and no file yet: none is created.
        self.assertTrue(rspamd_admin.save_settings(form())[0])
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf")))
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "external_services.conf")))
        clamav = {"enabled": True, "servers": "/run/clamav/clamd.sock"}
        self.assertTrue(rspamd_admin.save_settings(self.av(clamav=clamav))[0])
        self.assertIn("clamav {", self.read("antivirus.conf"))
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "external_services.conf")))
        # A managed file is switched off again.
        self.assertTrue(rspamd_admin.save_settings(form())[0])
        self.assertEqual(self.read("antivirus.conf"), HEADER + "enabled = false;\n")

        # The user's own file is left alone, with a warning.
        mine = 'clamav { servers = "10.0.0.9:3310"; }\n'
        with open(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf"), "w") as f:
            f.write(mine)
        with self.assertLogs("boxwatchr.rspamd_admin", "WARNING") as cm:
            self.assertTrue(rspamd_admin.save_settings(self.av(clamav=clamav))[0])
        self.assertTrue(any("leaving it alone" in m for m in cm.output))
        self.assertEqual(self.read("antivirus.conf"), mine)
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf.bak")))
        self.assertEqual(rspamd_admin.foreign_scanner_files(), ["antivirus.conf"])
        os.remove(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf"))
        self.assertEqual(rspamd_admin.restore_managed_files(), ["antivirus.conf"])
        self.assertIn("clamav {", self.read("antivirus.conf"))

    def test_scanner_transport_blocks_legacy_network_settings(self):
        unsafe_options = (
            {"clamav": {"servers": "clamav:3310"}},
            {"clamav": {"servers": "clamav:3310", "enabled": False}},
            {"custom": {"type": "oletools", "servers": "olefy:10050"}},
            {"icap": {"servers": "icap:1344"}},
            {"icap": {"servers": "icap:1344", "ssl": True, "no_ssl_verify": True}},
            {"kaspersky_se": {"servers": "scan:9999", "use_https": False}},
            {"virustotal": {"url": "http://scan.example"}},
        )
        for options in unsafe_options:
            with self.subTest(options=options):
                self.assertTrue(rspamd_admin.scanner_transport_error(options))
        self.assertFalse(rspamd_admin.scanner_transport_error({
            "clamav": {"servers": "/run/clamav/clamd.sock"},
            "oletools": {"servers": "/run/olefy/olefy.sock"},
            "icap": {"servers": "icap:1344", "ssl": True},
            "kaspersky_se": {"servers": "scan:9999", "use_https": True},
        }))

    def test_save_writes_scanners_and_never_logs_keys(self):
        with self.assertLogs("boxwatchr.rspamd_admin", "INFO") as cm:
            ok, errors, _output = rspamd_admin.save_settings(self.av(
                virustotal={"enabled": True, "apikey": self.KEY}, oletools={"enabled": True, "servers": "/run/olefy/olefy.sock"}))
        self.assertTrue(ok, errors)
        self.assertIn(self.KEY, self.read("antivirus.conf"))
        self.assertIn("oletools {", self.read("external_services.conf"))
        self.assertNotIn(self.KEY, "\n".join(cm.output))
        self.assertTrue(any("scanners: virustotal, oletools" in m for m in cm.output))
        self.assertEqual(rspamd_admin.load_settings()["antivirus"]["virustotal"]["apikey"], self.KEY)

    def test_secrets_are_stored_encrypted(self):
        ok, errors, _output = rspamd_admin.save_settings(self.av(
            virustotal={"enabled": True, "apikey": self.KEY},
            kaspersky_se={"enabled": True, "servers": "kse.lan:9999", "auth_string": "dXNlcjpwdw=="}))
        self.assertTrue(ok, errors)
        stored = database.get_config("rspamd_settings")
        self.assertNotIn(self.KEY, stored)
        self.assertNotIn("dXNlcjpwdw==", stored)
        self.assertEqual(os.stat(os.path.join(config.RSPAMD_LOCAL_D, "antivirus.conf")).st_mode & 0o777, 0o640)
        av = rspamd_admin.load_settings()["antivirus"]
        self.assertEqual((av["virustotal"]["apikey"], av["kaspersky_se"]["auth_string"]), (self.KEY, "dXNlcjpwdw=="))

        # Saved before the secrets were encrypted: read as plaintext, encrypted on the next save.
        legacy = json.loads(stored)
        legacy["antivirus"]["virustotal"]["apikey"] = "plainkey"
        database.set_config("rspamd_settings", json.dumps(legacy))
        settings = rspamd_admin.load_settings()
        self.assertEqual(settings["antivirus"]["virustotal"]["apikey"], "plainkey")
        self.assertTrue(rspamd_admin.save_settings(settings)[0])
        self.assertNotIn("plainkey", database.get_config("rspamd_settings"))
        self.assertEqual(rspamd_admin.load_settings()["antivirus"]["virustotal"]["apikey"], "plainkey")

    def test_lost_secret_keeps_the_other_settings(self):
        settings = self.av(virustotal={"enabled": True, "apikey": self.KEY})
        settings["reject"] = 30
        self.assertTrue(rspamd_admin.save_settings(settings)[0])
        stored = json.loads(database.get_config("rspamd_settings"))
        stored["antivirus"]["virustotal"]["apikey"] = "gAAAAAnot-a-token"
        database.set_config("rspamd_settings", json.dumps(stored))
        with self.assertLogs("boxwatchr.rspamd_admin", "WARNING") as cm:
            loaded = rspamd_admin.load_settings()
        self.assertEqual(loaded["reject"], 30)
        self.assertEqual(loaded["antivirus"]["virustotal"]["apikey"], "")
        self.assertFalse(loaded["antivirus"]["virustotal"]["enabled"])
        self.assertTrue(any("virustotal apikey" in m for m in cm.output))


KEY_WITH_DOLLAR = "abc$HOME"


class CustomFileTests(AdminTestCase):
    def test_names(self):
        for name in ("phishing.conf", "my_rule-2.inc", "a.b.conf"):
            self.assertIsNone(rspamd_admin.check_custom_name(name), name)
        for name in ("../x.conf", "x/y.conf", "x.txt", ".hidden.conf", "conf", "a" * 65 + ".conf", "", None,
                     "x.conf\n"):
            self.assertIsNotNone(rspamd_admin.check_custom_name(name), name)
        for name in rspamd_admin.MANAGED_FILES:
            self.assertIn("written by boxwatchr", rspamd_admin.check_custom_name(name))
            with self.assertRaises(ValueError):
                rspamd_admin.write_custom_file(name, "x = 1;")

    def test_write_read_list_delete(self):
        ok, output = rspamd_admin.write_custom_file("mine.conf", "a = 1;\r\nb = 2;")
        self.assertTrue(ok)
        self.assertEqual(rspamd_admin.read_custom_file("mine.conf"), "a = 1;\nb = 2;\n")
        with open(os.path.join(config.RSPAMD_LOCAL_D, "actions.conf"), "w") as f:
            f.write("reject = 99;\n")
        with open(os.path.join(config.RSPAMD_LOCAL_D, "notes.txt"), "w") as f:
            f.write("ignored\n")
        listed = {f["name"]: f for f in rspamd_admin.list_custom_files()}
        self.assertEqual(set(listed), {"mine.conf", "actions.conf"})
        self.assertEqual((listed["mine.conf"]["size"], listed["mine.conf"]["managed"]), (14, False))
        self.assertTrue(listed["actions.conf"]["managed"] and listed["actions.conf"]["foreign"])

        rspamd_admin.delete_custom_file("mine.conf")
        self.assertIsNone(rspamd_admin.read_custom_file("mine.conf"))

        with self.assertRaises(ValueError):
            rspamd_admin.write_custom_file("big.conf", "x" * (rspamd_admin.MAX_CUSTOM_FILE + 1))

    def test_rejected_file_is_rolled_back(self):
        rspamd_admin.write_custom_file("mine.conf", "old = 1;\n")
        self.use_configtest(1)
        ok, output = rspamd_admin.write_custom_file("mine.conf", "broken {")
        self.assertFalse(ok)
        self.assertEqual(rspamd_admin.read_custom_file("mine.conf"), "old = 1;\n")
        ok, _output = rspamd_admin.write_custom_file("new.conf", "broken {")
        self.assertFalse(ok)
        self.assertFalse(os.path.exists(os.path.join(config.RSPAMD_LOCAL_D, "new.conf")))


class CommandTests(AdminTestCase):
    def test_configtest_drops_permission_noise(self):
        self.assertEqual(rspamd_admin.configtest(), (True, "syntax OK"))
        self.use_configtest(1)
        self.assertEqual(rspamd_admin.configtest(), (False, "syntax BAD"))

    def test_restart(self):
        config.SUPERVISOR_PASSWORD = ""
        ok, output = rspamd_admin.restart()
        self.assertFalse(ok)
        self.assertIn("SUPERVISOR_PASSWORD", output)

        config.SUPERVISOR_PASSWORD = "pw"
        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-ok", 'echo "$*"; echo "rspamd: started"')
        ok, output = rspamd_admin.restart()
        self.assertTrue(ok)
        # No credentials on argv: supervisorctl reads them from its config section.
        self.assertEqual(output, "-c %s restart rspamd\nrspamd: started" % config.SUPERVISOR_CONF)

        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-stopped",
                                            'echo "rspamd: ERROR (not running)"; echo "rspamd: started"; exit 1')
        self.assertTrue(rspamd_admin.restart()[0])
        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-err", 'echo "rspamd: ERROR (spawn error)"')
        self.assertFalse(rspamd_admin.restart()[0])
        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-abnormal",
                                            'echo "rspamd: started"; echo "rspamd: ERROR (abnormal termination)"')
        self.assertFalse(rspamd_admin.restart()[0])
        rspamd_admin.SUPERVISORCTL = os.path.join(self.dir, "missing-ctl")
        self.assertFalse(rspamd_admin.restart()[0])

    def test_apply_skips_restart_when_config_is_bad(self):
        config.SUPERVISOR_PASSWORD = "pw"
        marker = os.path.join(self.dir, "restarted")
        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-mark", 'touch "%s"; echo "rspamd: started"' % marker)
        self.use_configtest(1)
        self.assertEqual(rspamd_admin.apply(), (False, "syntax BAD"))
        self.assertFalse(os.path.exists(marker))
        self.use_configtest(0)
        self.assertEqual(rspamd_admin.apply(), (True, "syntax OK\nrspamd: started"))
        self.assertTrue(os.path.exists(marker))

    def test_timeout(self):
        original = rspamd_admin.CONFIGTEST_TIMEOUT
        rspamd_admin.CONFIGTEST_TIMEOUT = 0.2
        rspamd_admin.ENTRYPOINT = script(self.dir, "slow", "exec sleep 5")
        try:
            ok, output = rspamd_admin.configtest()
        finally:
            rspamd_admin.CONFIGTEST_TIMEOUT = original
        self.assertFalse(ok)
        self.assertIn("did not finish", output)

    def test_timeout_kills_the_process_group_and_its_tmpdir(self):
        original = rspamd_admin.CONFIGTEST_TIMEOUT
        rspamd_admin.CONFIGTEST_TIMEOUT = 0.5
        seen = os.path.join(self.dir, "tmpdir")
        # The child keeps the output pipe open; only killing the group ends it.
        rspamd_admin.ENTRYPOINT = script(
            self.dir, "slow-child", 'echo "$TMPDIR" > "%s"; touch "$TMPDIR/left"; sleep 5 & wait' % seen)
        started = time.monotonic()
        try:
            ok, output = rspamd_admin.configtest()
        finally:
            rspamd_admin.CONFIGTEST_TIMEOUT = original
        self.assertFalse(ok)
        self.assertLess(time.monotonic() - started, 3)
        with open(seen) as f:
            tmpdir = f.read().strip()
        self.assertTrue(tmpdir)
        self.assertFalse(os.path.exists(tmpdir))

    def test_missing_managed_files_are_restored(self):
        self.assertEqual(rspamd_admin.restore_managed_files(), [])
        self.assertTrue(rspamd_admin.save_settings(form(disabled_rbls=["dnswl"]))[0])
        os.remove(os.path.join(config.RSPAMD_LOCAL_D, "rbl.conf"))
        with open(os.path.join(config.RSPAMD_LOCAL_D, "actions.conf"), "w") as f:
            f.write("reject = 99;\n")
        config.SUPERVISOR_PASSWORD = "pw"
        marker = os.path.join(self.dir, "restarted")
        rspamd_admin.SUPERVISORCTL = script(self.dir, "ctl-restore", 'touch "%s"; echo "rspamd: started"' % marker)
        self.assertEqual(rspamd_admin.restore_managed_files(), ["rbl.conf"])
        self.assertIn("dnswl { enabled = false; }", self.read("rbl.conf"))
        # An existing file, even a hand-written one, is left alone.
        self.assertEqual(self.read("actions.conf"), "reject = 99;\n")
        self.assertTrue(os.path.exists(marker))
        os.remove(marker)
        self.assertEqual(rspamd_admin.restore_managed_files(), [])
        self.assertFalse(os.path.exists(marker))


class StatusTests(unittest.TestCase):
    def test_version_parsing(self):
        self.assertEqual(rspamd_admin._version_tuple("4.2.1-1~b7a16ae~trixie"), (4, 2, 1))
        self.assertEqual(rspamd_admin._version_tuple("v4.10"), (4, 10, 0))
        self.assertIsNone(rspamd_admin._version_tuple("unknown"))
        self.assertEqual(rspamd_admin._duration(90061), "1d 1h 1m")

    def test_no_release_check_when_disabled(self):
        saved = config.CHECK_FOR_UPDATES
        config.CHECK_FOR_UPDATES = False
        try:
            self.assertIsNone(rspamd_admin.latest_release())
            self.assertFalse(rspamd_admin._release["fetching"])
        finally:
            config.CHECK_FOR_UPDATES = saved

    def test_check_message_sends_envelope(self):
        sent = {}

        class Response:
            status_code = 200

            def json(self):
                return {"score": 1.0, "action": "no action", "symbols": {"BW_BLOCKLIST_DOMAIN": {}}}

        def request(session, method, url, *, data, headers, timeout, verify, allow_redirects):
            self.assertEqual(method, "POST")
            self.assertEqual(url, "https://127.0.0.1:11333/checkv2")
            self.assertEqual(verify, config.RSPAMD_TLS_CERT)
            self.assertFalse(allow_redirects)
            self.assertFalse(session.trust_env)
            sent.update(headers)
            return Response()

        original = spam.requests.Session.request
        spam.requests.Session.request = request
        try:
            result = spam.check_message(b"x", sender="a@b.example",
                                        recipients=["c@d.example", "bad\r\nx@y", "e@f.example", "\u00fc@g.example"])
            self.assertEqual(sent, {"Content-Type": "text/plain", "From": "a@b.example",
                                    "Rcpt": "c@d.example, e@f.example"})
            self.assertEqual(result["symbols"], ["BW_BLOCKLIST_DOMAIN"])
            sent.clear()
            spam.check_message(b"x")
            self.assertEqual(sent, {"Content-Type": "text/plain"})
            sent.clear()
            spam.check_message(b"x", email_id="live-message")
            self.assertEqual(sent["Queue-Id"], "live-message")
            sent.clear()
            spam.check_message(b"x", email_id="historical-message", scan_only=True)
            self.assertEqual(sent, {"Content-Type": "text/plain", "Boxwatchr-Scan-Only": "1",
                                    "Flags": "no_stat,no_log"})
        finally:
            spam.requests.Session.request = original

    def test_bayes_learns(self):
        stat = {"statfiles": [
            {"symbol": "BAYES_SPAM", "revision": 12},
            {"symbol": "BAYES_HAM", "revision": 5},
            {"symbol": "BAYES_HAM", "revision": "3"},
            {"symbol": "OTHER", "revision": 99},
        ]}
        self.assertEqual(spam.bayes_learns(stat), {"spam": 12, "ham": 8})
        self.assertIsNone(spam.bayes_learns(None))
        self.assertIsNone(spam.bayes_learns({"statfiles": []}))

    def test_bayes_threshold_is_reported_by_running_classifier(self):
        stat = {"statfiles": [
            {"symbol": "BAYES_SPAM", "revision": 200, "classifier": {"min_learns": 200}},
            {"symbol": "BAYES_HAM", "revision": 199, "classifier": {"min_learns": 200}},
        ]}
        self.assertFalse(rspamd_admin.bayes_status(stat)["ready"])
        stat["statfiles"][1]["revision"] += 1
        self.assertTrue(rspamd_admin.bayes_status(stat)["ready"])
        self.assertIsNone(rspamd_admin.bayes_status(None)["ready"])

    def test_dbl_resolver_requires_positive_and_negative_controls(self):
        for responses, expected in (
            ([(0, {"127.0.1.2"}), (3, set())], None),
            ([(0, {"127.0.1.2"}), (0, {"127.0.1.2"})], "unlisted test"),
            ([(0, {"127.255.255.254"})], "refused the public resolver"),
            ([(0, {"127.0.1.2", "127.255.255.255"})], "usage limit"),
            ([(2, set())], "DNS error"),
            ([(None, set())], "usable DBL answer"),
        ):
            with self.subTest(responses=responses):
                with mock.patch.object(netcheck, "dns_a_records", side_effect=responses) as query:
                    error = rspamd_admin._dbl_resolver_error()
                self.assertEqual(query.call_args_list[0].args, ("dbltest.com.dbl.spamhaus.org",))
                if expected is None:
                    self.assertIsNone(error)
                    self.assertEqual(query.call_args_list[1].args, ("example.com.dbl.spamhaus.org",))
                else:
                    self.assertIn(expected, error)


class DnsProbeTests(unittest.TestCase):
    def serve(self, reply=None):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)

        def run():
            try:
                query, addr = sock.recvfrom(512)
            except OSError:
                return
            sock.sendto(reply(query), addr)

        if reply is not None:
            threading.Thread(target=run, daemon=True).start()
        return sock.getsockname()

    def test_reads_compressed_a_answer(self):
        def reply(query):
            header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x7f\x00\x01\x02"
            return header + query[12:] + answer

        self.assertEqual(netcheck.dns_a_records("dbltest.com.dbl.spamhaus.org", server=self.serve(reply)),
                         (0, {"127.0.1.2"}))

    def test_query_format(self):
        query = netcheck._dns_query("maps.rspamd.com", 0x1234)
        self.assertEqual(query[:4], b"\x12\x34\x01\x00")
        self.assertEqual(query[12:], b"\x04maps\x06rspamd\x03com\x00\x00\x01\x00\x01")

    def test_answer_counts_as_working(self):
        def answer(query):
            record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
            return query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + query[12:] + record
        self.assertTrue(netcheck.dns_works(server=self.serve(answer), timeout=2, attempts=1))

    def test_servfail_and_silence_fail(self):
        def servfail(query):
            return query[:2] + b"\x81\x82\x00\x01\x00\x00\x00\x00\x00\x00" + query[12:]
        self.assertFalse(netcheck.dns_works(server=self.serve(servfail), timeout=2, attempts=1))
        self.assertFalse(netcheck.dns_works(server=self.serve(), timeout=0.2, attempts=2))


if __name__ == "__main__":
    unittest.main()
