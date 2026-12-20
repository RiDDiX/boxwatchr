import email
import io
import json
import os
import re
import tarfile
import types
import unittest
from unittest import mock

import support
from boxwatchr import blocklists, config, crypto, database, imap, netcheck, sessions, spam, totp, watchers

crypto._KEY_PATH = os.path.join(support.TMP_DIR, "secret.key")
support.fresh_db()

from boxwatchr.web import app as web_app  # noqa: E402
from boxwatchr.web.app import app, init_app  # noqa: E402

init_app()

from boxwatchr import newsletters as newsletters_core  # noqa: E402
from boxwatchr.detect import senders as detect_senders  # noqa: E402
from boxwatchr.web import login as login_web, maintenance, quarantine as quarantine_web, report_api  # noqa: E402
from boxwatchr.web import security as security_web, training as training_web  # noqa: E402
from boxwatchr.web import email_detail as email_detail_web  # noqa: E402
from test_rescan import FakeClient, message  # noqa: E402

app.config["TESTING"] = True
web_app._PBKDF2_ITERATIONS = 1000

A1, A2 = "acct-one", "acct-two"
FOLDERS = ["INBOX", "Junk", "Archive"]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# No network and no threads.
imap.get_folder_list = lambda account: list(FOLDERS)
training_web._folders = lambda account: list(FOLDERS)
watchers.sync = lambda: None
watchers.status = lambda: []
watchers.restart = lambda account_id: True
blocklists.refresh_now = lambda source_id=None: None
spam.get_stat = lambda: None
netcheck.dns_status = lambda: True
newsletters_core.refresh_unread_soon = lambda account_id: False


def csrf(client, path="/settings/general"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def add_email(email_id, account_id=A1, **fields):
    row = {"id": email_id, "account_id": account_id, "uid": str(abs(hash(email_id)) % 100000), "folder": "INBOX",
           "sender": "spam@bad.example", "subject": "Win now", "processed_at": support.now(), "processed": 1}
    row.update(fields)
    names = sorted(row)
    with database.db_connection() as conn:
        conn.execute("INSERT INTO emails (%s) VALUES (%s)" % (", ".join(names), ", ".join("?" * len(names))),  # noqa: S608 - test column names
                     [row[n] for n in names])
        conn.commit()


class Base(unittest.TestCase):
    def setUp(self):
        support.fresh_db()
        database.set_config("setup_complete", "true")
        database.set_config("check_for_updates", "false")
        for account_id, name in ((A1, "One"), (A2, "Two")):
            database.upsert_account(account_id, name, "192.0.2.10", 993, "u@example.com",
                                    crypto.encrypt_password("stored-pw"), "INBOX", 60, "ssl")
        config.reload()
        login_web._login_failures.clear()
        self.c = app.test_client()
        self.tok = csrf(self.c)

    def post(self, path, **data):
        data.setdefault("_csrf_token", self.tok)
        return self.c.post(path, data=data)

    def select(self, account_id):
        self.assertEqual(self.post("/accounts/select/%s" % account_id).status_code, 302)

    def page(self, path):
        r = self.c.get(path)
        self.assertEqual(r.status_code, 200, path)
        return r.get_data(as_text=True)

    def patch(self, target, attribute, **kwargs):
        patcher = mock.patch.object(target, attribute, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()


from boxwatchr import quarantine as quarantine_core, rescan as rescan_core  # noqa: E402

GET_ROUTES = ["/quarantine", "/rescan", "/campaigns", "/campaigns?field=domain&q=bad.example", "/newsletters",
              "/senders", "/settings/general", "/settings/processing", "/settings/protection",
              "/settings/notifications", "/settings/notifications?new=ntfy", "/settings/security",
              "/settings/maintenance", "/settings/about", "/presets", "/lists", "/blocklists", "/training", "/rspamd",
              "/logs"]
POST_ROUTES = ["/quarantine/bulk", "/quarantine/x/release", "/rescan/start", "/rescan/retro", "/rescan/jobs/x/cancel",
               "/campaigns/quarantine", "/newsletters/unsubscribe", "/newsletters/cleanup", "/senders/trusted",
               "/senders/sent-scan", "/senders/carddav", "/settings/general", "/settings/processing",
               "/settings/notifications/channels", "/settings/notifications/channels/x/test",
               "/settings/notifications/digest", "/settings/notifications/smtp", "/settings/security/password",
               "/settings/security/totp/start", "/settings/security/totp/enable", "/settings/security/totp/disable",
               "/settings/security/oidc", "/settings/security/sessions/x/revoke", "/settings/security/tokens",
               "/settings/security/tokens/x/revoke", "/settings/maintenance/backup", "/settings/maintenance/restore",
               "/settings/maintenance/restart", "/settings/maintenance/vacuum", "/settings/maintenance/log-levels",
               "/settings/maintenance/update-check"]


class RouteTests(Base):
    def test_pages_render_for_one_and_all_accounts(self):
        for path in GET_ROUTES:
            self.page(path)
        self.select(A1)
        for path in GET_ROUTES:
            self.page(path)

    def test_redirects_and_404(self):
        for path, target in (("/config", "/settings/general"), ("/settings", "/settings/general"),
                             ("/about", "/settings/about")):
            r = self.c.get(path)
            self.assertEqual(r.status_code, 302, path)
            self.assertTrue(r.headers["Location"].endswith(target), path)
        for path in ("/settings/nope", "/quarantine/missing", "/quarantine/missing/preview", "/emails/missing/preview",
                     "/rescan/jobs/x.json",
                     "/rescan?job=missing", "/settings/notifications?edit=missing"):
            self.assertEqual(self.c.get(path).status_code, 404, path)

    def test_post_routes_need_csrf(self):
        for path in POST_ROUTES:
            self.assertEqual(self.c.post(path, data={}).status_code, 403, path)

    def test_routes_need_login(self):
        database.set_config("web_password", web_app._hash_password("pw"))
        config.reload()
        anon = app.test_client()
        for path in GET_ROUTES + ["/rescan/jobs/x.json", "/quarantine/x/preview", "/emails/x/preview"]:
            r = anon.get(path)
            self.assertEqual(r.status_code, 302, path)
            self.assertIn("/login", r.headers["Location"], path)
        for path in POST_ROUTES:
            self.assertIn(anon.post(path, data={}).status_code, (302, 403), path)

    def test_per_account_pages_offer_a_chooser(self):
        for path in ("/rescan", "/newsletters", "/senders"):
            self.assertIn("Choose an account", self.page(path), path)
        r = self.post("/senders/trusted", address="a@example.org")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/accounts"))

    def test_account_mismatch_is_refused(self):
        self.select(A1)
        for path, data in (("/senders/trusted", {"address": "a@example.org"}),
                           ("/newsletters/unsubscribe", {"list_id": "", "sender": "x@example.org"}),
                           ("/rescan/start", {"mode": "dry_run"}), ("/quarantine/bulk", {"action": "release"})):
            self.assertEqual(self.post(path, account_id=A2, **data).status_code, 409, path)
        self.assertEqual(detect_senders.list_trusted(A1), [])


class SanitizerTests(unittest.TestCase):
    def test_allowlist(self):
        html, blocked = quarantine_web.sanitize_html(
            '<html><head><title>T</title><style>p{}</style><meta http-equiv="refresh" content="0;url=x"></head>'
            '<body onload="x()"><p class="c" style="color:red" onclick="x()">Hi <a href="https://evil.example/p">here</a>'
            '<img src="https://track.example/p.gif"><img src="cid:logo"><img src="data:image/png;base64,AAAA">'
            '<script>alert(1)</script><form action="https://evil.example"><input name="pw"></form>'
            '<select><option>a<option>b</select> after</p><div style="background:url(https://x.example/i.png)">s</div>'
            '<svg><script>x</script></svg><iframe src="https://evil.example"></iframe><b>open')
        self.assertEqual(blocked, 2)
        for bad in ("<script", "onclick", "onload", "https://track.example", "cid:", "<form", "<input", "<iframe",
                    "<svg", "<meta", "<title", "url(", "href=", "<style"):
            self.assertNotIn(bad, html.lower(), bad)
        self.assertIn('<a title="https://evil.example/p">here</a>', html)
        self.assertIn('<p style="color:red">', html)
        self.assertIn('src="data:image/png;base64,AAAA"', html)
        self.assertIn("ab after</p>", html)
        self.assertTrue(html.endswith("<b>open</b>"))
        self.assertEqual(quarantine_web.sanitize_html('<p>&lt;script&gt; &amp; "x"</p></div>')[0],
                         '<p>&lt;script&gt; &amp; "x"</p>')
        self.assertNotIn("javascript", quarantine_web.sanitize_html('<img src="javascript:alert(1)">')[0])

    def test_message_preview(self):
        raw = (b"From: a@example.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
               b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
               b"<p>Hello <script>evil()</script>world</p>\r\n--b\r\nContent-Type: application/pdf\r\n"
               b"Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\nJVBERi0=\r\n--b--\r\n")
        body, blocked, attachments = quarantine_web.message_preview(raw)
        self.assertEqual(body, "<p>Hello world</p>")
        self.assertEqual(attachments, ["invoice.pdf"])
        body, _, _ = quarantine_web.message_preview(b"Subject: x\r\n\r\n<b>plain</b> text\r\n")
        self.assertTrue(body.startswith("<pre>&lt;b&gt;plain&lt;/b&gt; text"))

    def test_hostile_snippets(self):
        for snippet, expected in (
            ('<div style="position:fixed;inset:0;z-index:99;color:red">x</div>', '<div style="color:red">x</div>'),
            ('<p style="z-index:2147483647">x</p>', "<p>x</p>"),
            ('<p style="color:red;background-color:url(https://t.example/a)">x</p>', '<p style="color:red">x</p>'),
            ('<p style="width:expression(alert(1))">x</p>', "<p>x</p>"),
            ('<p style="font-family:\\61 x">x</p>', "<p>x</p>"),
            ('<img src="data:image/svg+xml;base64,PHN2Zy8+">', '<span class="blocked">[image blocked]</span>'),
            ("<p>a<script>alert(1)</script>b</p>", "<p>ab</p>"),
            ('<p onmouseover="alert(1)">x</p>', "<p>x</p>"),
            ('<td style="COLOR:#333; padding:4px;border:1px solid #ccc; Font-Size:12px">x</td>',
             '<td style="COLOR:#333; padding:4px; border:1px solid #ccc; Font-Size:12px">x</td>'),
            ('<p style="height:1px /*; width:2px */ position:fixed">x</p>', "<p>x</p>"),
            ('<p style="color:red}p{position:fixed;color:blue">x</p>', '<p style="color:blue">x</p>'),
            ("<p style=\"border-image-source:src('http://x')\">x</p>", "<p>x</p>"),
            ("<p style=\"background-color:image('a.png');color:red\">x</p>", '<p style="color:red">x</p>'),
        ):
            self.assertEqual(quarantine_web.sanitize_html(snippet)[0], expected, snippet)


class QuarantineTests(Base):
    def setUp(self):
        super().setUp()
        add_email("q1", quarantined_at=support.now(), quarantine_folder="Junk", origin_folder="INBOX", spam_score=12.5,
                  message_id="<q1@bad.example>")
        add_email("q2", sender="news@shop.example", subject="Sale", origin_folder="INBOX", released_at=support.now())
        add_email("q3", account_id=A2, quarantined_at=support.now(), quarantine_folder="Spam")
        add_email("plain")
        self.calls = []
        for name in ("release", "delete", "undo"):
            self.patch(quarantine_core, name, side_effect=lambda *a, _n=name, **k: self.calls.append((_n, a, k)))

    def test_list_and_filters(self):
        html = self.page("/quarantine")
        self.assertIn("/quarantine/q1", html)
        self.assertIn("/quarantine/q3", html)
        self.assertNotIn("/quarantine/q2", html)  # released
        self.assertNotIn("/quarantine/plain", html)
        self.assertIn("/quarantine/q2", self.page("/quarantine?status=released"))
        self.assertNotIn("/quarantine/q1", self.page("/quarantine?status=all&q=shop"))
        self.assertIn("/quarantine/q1", self.page("/quarantine?status=all"))
        self.assertIn("<dt>Released</dt>", self.page("/quarantine/q2"))
        self.assertNotIn("/quarantine/q2/release", self.page("/quarantine/q2"))
        self.assertNotIn("/quarantine/q3", self.page("/quarantine?folder=Junk"))
        self.assertNotIn("/quarantine/q3", self.page("/quarantine?min_score=10"))
        self.select(A1)
        self.assertNotIn("/quarantine/q3", self.page("/quarantine"))
        self.assertEqual(self.c.get("/quarantine/q3").status_code, 404)

    def test_detail_and_preview(self):
        html = self.page("/quarantine/q1")
        self.assertIn('sandbox=""', html)
        self.assertIn('src="/quarantine/q1/preview"', html)
        raw = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p onclick=x()>Hi<img src=http://t.example/a></p>"
        with mock.patch.object(quarantine_web, "_fetch_raw", return_value=raw):
            r = self.c.get("/quarantine/q1/preview")
        body = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertIn("1 image(s) blocked", body)
        self.assertNotIn("onclick", body)
        self.assertNotIn("t.example", body)
        with mock.patch.object(quarantine_web, "_fetch_raw", side_effect=OSError("down")):
            self.assertIn("could not be fetched", self.c.get("/quarantine/q1/preview").get_data(as_text=True))

    def test_every_message_has_a_preview(self):
        for path in ("/emails/plain", "/emails/plain?embed=1"):
            html = self.page(path)
            self.assertIn('src="/emails/plain/preview"', html, path)
            self.assertIn('sandbox=""', html, path)
        with mock.patch.object(email_detail_web, "timeline", side_effect=ValueError("bad history")):
            self.page("/emails/plain")
        raw = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p style=\"position:fixed\">Hi</p>"
        with mock.patch.object(quarantine_web, "_fetch_raw", return_value=raw):
            r = self.c.get("/emails/plain/preview")
        self.assertEqual(r.status_code, 200)
        self.assertIn("<p>Hi</p>", r.get_data(as_text=True))
        csp = r.headers["Content-Security-Policy"]
        for part in ("default-src 'none'", "sandbox", "base-uri 'none'", "form-action 'none'"):
            self.assertIn(part, csp)
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        nested = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i) for i in range(3000))
        for result, text in ((None, "could not be fetched"), (quarantine_web.TOO_LARGE, "too large to preview"),
                             (nested + b"\r\nx", "could not be rendered")):
            with mock.patch.object(quarantine_web, "_fetch_raw", return_value=result):
                r = self.c.get("/emails/plain/preview")
            self.assertEqual(r.status_code, 200, text)
            self.assertIn(text, r.get_data(as_text=True))

    def test_release_paths(self):
        r = self.post("/quarantine/q1/release")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/quarantine/q1"))
        self.assertEqual(self.post("/quarantine/q1/release_allow", next="list").headers["Location"], "/quarantine")
        self.post("/quarantine/q1/undo")
        self.post("/quarantine/q1/delete")
        self.assertEqual([c[0] for c in self.calls], ["release", "release", "undo", "delete"])
        self.assertEqual(self.calls[0][1][0], "q1")
        self.assertEqual((self.calls[0][2]["allow"], self.calls[0][2]["actor"]), (False, "user"))
        self.assertTrue(self.calls[1][2]["allow"])
        self.assertEqual(self.post("/quarantine/q1/explode").status_code, 404)
        self.assertEqual(self.post("/quarantine/plain/release").status_code, 404)

    def test_learn(self):
        raw = b"Subject: x\r\n\r\nbody\r\n"
        with mock.patch.object(quarantine_web, "_fetch_raw", return_value=raw), \
                mock.patch.object(spam, "learn_spam", return_value="learned") as learn:
            self.post("/quarantine/q1/learn_spam")
        learn.assert_called_once_with(raw, email_id="q1")
        self.assertEqual(database.get_email("q1")["rspamd_learned"], "spam")
        self.assertEqual(database.get_audit(email_id="q1")[-1]["action"], "learn_spam")
        with mock.patch.object(quarantine_web, "_fetch_raw", return_value=None):
            self.post("/quarantine/q1/learn_ham")
        self.assertIn("could not be found on the server", self.page("/quarantine/q1"))
        with mock.patch.object(quarantine_web, "_fetch_raw", return_value=quarantine_web.TOO_LARGE):
            self.post("/quarantine/q1/learn_ham")
        self.assertIn("larger than 10 MiB", self.page("/quarantine/q1"))

    def test_failure_and_dry_run_are_flashed(self):
        quarantine_core.release.side_effect = ValueError("folder gone")
        self.post("/quarantine/q1/release")
        self.assertIn("folder gone", self.page("/quarantine/q1"))
        quarantine_core.release.side_effect = None
        quarantine_core.release.return_value = {"email_id": "q1", "dry_run": True}
        self.post("/quarantine/q1/release")
        self.assertIn("dry run, nothing was changed", self.page("/quarantine/q1"))

    def test_bulk_release_shares_one_connection_per_account(self):
        add_email("q4", quarantined_at=support.now(), quarantine_folder="Junk")
        client = mock.Mock()
        with mock.patch.object(quarantine_web.imap, "connect", return_value=client) as connect:
            self.post("/quarantine/bulk", action="release", ids=["q1", "q4"])
        connect.assert_called_once()
        self.assertEqual([c[2]["client"] for c in self.calls], [client, client])
        client.logout.assert_called_once()

    def test_bulk(self):
        self.patch(quarantine_web.imap, "connect", return_value=mock.Mock())
        r = self.post("/quarantine/bulk", action="release", ids=["q1", "q3", "plain", "nope"])
        self.assertEqual(r.status_code, 302)
        self.assertEqual(sorted(c[1][0] for c in self.calls), ["q1", "q3"])
        self.select(A1)
        self.calls.clear()
        self.post("/quarantine/bulk", action="delete", ids=["q1", "q3"], account_id=A1)
        self.assertEqual([c[1][0] for c in self.calls], ["q1"])
        self.calls.clear()
        self.post("/quarantine/bulk", action="undo", ids=["q1"], account_id=A1)
        self.post("/quarantine/bulk", action="release", account_id=A1)
        self.assertEqual(self.calls, [])


class SearchingClient(FakeClient):
    """FakeClient whose SUBJECT and FROM search matches substrings, as IMAP does."""

    def __init__(self, folders, broken=()):
        super().__init__(folders)
        self.broken = broken
        self.logouts = 0

    def search(self, criteria, charset=None):
        if self.selected in self.broken:
            raise OSError("SEARCH failed")
        if criteria[0] not in ("SUBJECT", "FROM"):
            return super().search(criteria)
        wanted = [(k, v) for k, v in zip(criteria[::2], criteria[1::2], strict=True) if k in ("SUBJECT", "FROM")]
        return sorted(uid for uid, (raw, _e) in self.folders[self.selected].items()
                      if all(v.lower() in str(email.message_from_bytes(raw)[k]).lower() for k, v in wanted))

    def logout(self):
        self.logouts += 1


class FetchRawTests(Base):
    def fetch(self, folders, email_id, broken=(), **fields):
        self.client = SearchingClient(folders, broken)
        self.patch(quarantine_web.imap, "connect", return_value=self.client)
        add_email(email_id, **fields)
        return quarantine_web._fetch_raw(database.get_email(email_id))

    def test_found_where_the_last_move_put_it(self):
        msg = message("Win now", "<m1@x>")
        history = json.dumps([{"action": "move", "destination": "Junk"}, {"action": "move", "destination": "Archive"}])
        self.assertEqual(self.fetch({"INBOX": {}, "Junk": {}, "Archive": {4: msg}}, "m1", message_id="<m1@x>",
                                    history=history), msg[0])

    def test_a_missing_folder_does_not_stop_the_search(self):
        msg = message("Win now", "<m2@x>")
        self.assertEqual(self.fetch({"INBOX": {7: msg}}, "m2", message_id="<m2@x>", quarantine_folder="Gone"), msg[0])

    def test_stored_uid_only_with_the_same_uidvalidity(self):
        folders = {"INBOX": {3: message("Win now", "<a@x>"), 4: message("Other", "<b@x>")}}
        self.assertEqual(self.fetch(folders, "u1", uid="3", uidvalidity=1), folders["INBOX"][3][0])
        self.assertIsNone(self.fetch(folders, "u2", account_id=A2, uid="3", uidvalidity=7))
        self.assertIsNone(self.fetch(folders, "u3", uid="-3", uidvalidity=1))

    def test_too_large(self):
        with mock.patch.object(quarantine_web, "_FETCH_MAX", 10):
            result = self.fetch({"INBOX": {1: message("Win now", "<big@x>")}}, "big", message_id="<big@x>")
        self.assertIs(result, quarantine_web.TOO_LARGE)
        self.assertEqual(self.client.fetches, [[1], [1]])  # Message-ID check, then RFC822.SIZE; no body

    def test_header_search_never_picks_one_of_several(self):
        inbox = {1: message("Win now", "<a@x>"), 2: message("Win now or never", "<b@x>"),
                 3: message("Win now", "<c@x>", sender="eve@other.example")}
        self.assertIsNone(self.fetch({"INBOX": inbox}, "h1", sender="bob@bad.example"))
        del inbox[2]
        self.assertEqual(self.fetch({"INBOX": inbox}, "h2", sender="bob@bad.example"), inbox[1][0])

    def test_quarantine_folder_then_last_move_then_origin(self):
        order = ["Junk", "Archive", "INBOX"]
        copies = {name: message("Win now in " + name, "<p@x>") for name in order}
        history = json.dumps([{"action": "move", "destination": "Archive"}])
        for i, name in enumerate(order):
            folders = {f: ({1: copies[f]} if j >= i else {}) for j, f in enumerate(order)}
            self.assertEqual(self.fetch(folders, "p%d" % i, message_id="<p@x>", quarantine_folder="Junk",
                                        history=history), copies[name][0], name)

    def test_logout_on_every_path(self):
        msg = message("Win now", "<l@x>")
        self.fetch({"INBOX": {1: msg}}, "l1", message_id="<l@x>")
        self.assertEqual(self.client.logouts, 1)
        self.assertIsNone(self.fetch({"INBOX": {}}, "l2", message_id="<l@x>"))
        self.assertEqual(self.client.logouts, 1)
        with mock.patch.object(quarantine_web.imap, "fetch_message", side_effect=OSError("down")), \
                self.assertRaises(OSError):
            self.fetch({"INBOX": {1: msg}}, "l3", message_id="<l@x>")
        self.assertEqual(self.client.logouts, 1)

    def test_a_failing_search_does_not_stop_the_search(self):
        msg = message("Win now", "<f@x>")
        with self.assertLogs(quarantine_web.logger, "WARNING") as logs:
            result = self.fetch({"Junk": {1: msg}, "INBOX": {2: msg}}, "f1", broken=("Junk",), message_id="<f@x>",
                                quarantine_folder="Junk")
        self.assertEqual(result, msg[0])
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn("Win now", logs.output[0])

    def test_no_sign_in_for_a_disabled_or_failed_account(self):
        connect = self.patch(quarantine_web.imap, "connect")
        add_email("d1", message_id="<d@x>")
        add_email("d2", account_id=A2, message_id="<d@x>")
        database.update_account_enabled(A1, False)
        with self.assertRaisesRegex(ValueError, "disabled"):
            quarantine_web._fetch_raw(database.get_email("d1"))
        self.assertIn("could not be fetched", self.page("/emails/d1/preview"))
        self.patch(watchers, "status", return_value=[{"account_id": A2, "state": "auth_failed"}])
        with self.assertRaisesRegex(ValueError, "sign-in"):
            quarantine_web._fetch_raw(database.get_email("d2"))
        connect.assert_not_called()


class RescanTests(Base):
    def setUp(self):
        super().setUp()
        self.select(A1)
        self.submit = self.patch(rescan_core, "submit", return_value="job1")
        self.cancel = self.patch(rescan_core, "cancel", return_value=True)

    def test_start_and_validate(self):
        r = self.post("/rescan/start", account_id=A1, folders=["INBOX", "Archive"], mode="dry_run", since="2026-01-31")
        self.assertTrue(r.headers["Location"].endswith("/rescan?job=job1"))
        self.submit.assert_called_once_with("rescan", A1, {"folders": ["INBOX", "Archive"], "mode": "dry_run",
                                                           "since": "2026-01-31"})
        self.assertEqual(self.post("/rescan/start", account_id=A1, mode="wipe").status_code, 400)
        self.post("/rescan/start", account_id=A1, mode="apply", since="31.01.2026")
        self.assertEqual(self.submit.call_count, 1)
        self.submit.side_effect = ValueError("rescan needs an account")
        self.post("/rescan/start", account_id=A1, mode="apply")
        self.assertIn("rescan needs an account", self.page("/rescan"))
        with mock.patch.object(rescan_core, "retro_scan", return_value=["job7"]) as retro:
            r = self.post("/rescan/retro", account_id=A1)
        retro.assert_called_once_with(A1)
        self.assertTrue(r.headers["Location"].endswith("/rescan?job=job7"))
        with mock.patch.object(rescan_core, "retro_scan", return_value=[]):
            self.post("/rescan/retro", account_id=A1)
        self.assertIn("No retro-scan queued", self.page("/rescan"))

    def test_progress_results_and_cancel(self):
        job_id = database.insert_job("rescan", A1, {"mode": "dry_run", "folders": []})
        database.update_job(job_id, status="running", progress=50, total=200)
        data = self.c.get("/rescan/jobs/%s.json" % job_id).get_json()
        self.assertEqual((data["status"], data["percent"], data["active"]), ("running", 25, True))
        html = self.page("/rescan?job=%s" % job_id)
        self.assertIn('data-job-poll="%s" data-job-active="1"' % job_id, html)
        self.assertIn("scripts/jobs.js", html)
        self.post("/rescan/jobs/%s/cancel" % job_id)
        self.cancel.assert_called_once_with(job_id)
        database.update_job(job_id, status="done", progress=200, result={
            "mode": "dry_run", "counts": {"would": 1, "errors": 1}, "folders": {"INBOX": [1, 200]},
            "would": [{"email_id": "e1", "sender": "spam@bad.example", "subject": "<b>Win</b>",
                       "rules": ["Block"], "actions": ["move to Junk", "learn spam"]}],
            "errors": [{"folder": "INBOX", "uid": 7, "error": "rspamd unavailable"}]})
        html = self.page("/rescan?job=%s" % job_id)
        self.assertIn("Would do", html)
        self.assertIn("&lt;b&gt;Win&lt;/b&gt;", html)
        self.assertIn("move to Junk, learn spam", html)
        self.assertIn('href="/emails/e1"', html)
        self.assertIn("rspamd unavailable", html)
        self.assertIn('data-job-active="0"', html)
        self.post("/rescan/jobs/%s/cancel" % job_id)
        self.assertEqual(self.cancel.call_count, 1)
        other = database.insert_job("rescan", A2, {})
        self.assertEqual(self.c.get("/rescan/jobs/%s.json" % other).status_code, 404)
        campaign = database.insert_job("campaign", None, {"domain": "bad.example", "apply": True})
        self.assertEqual(self.c.get("/rescan/jobs/%s.json" % campaign).status_code, 200)
        self.post("/accounts/select/all")
        self.assertIn("campaign", self.page("/rescan?job=%s" % campaign))


class CampaignTests(Base):
    def setUp(self):
        super().setUp()
        add_email("c1", sender="billing@paypa1.example", url_hosts=json.dumps(["login.paypa1.example"]),
                  attachment_hashes=json.dumps(["ab" * 32]), subject="Your account is locked")
        add_email("c2", account_id=A2, sender="noreply@mail.paypa1.example", subject="Locked account")
        add_email("c3", sender="friend@good.example", subject="Lunch")
        self.start = self.patch(rescan_core, "start_campaign", return_value="job9")

    def test_search_fields(self):
        for field, q, expected in (("sender", "billing@paypa1.example", {"c1"}), ("domain", "paypa1.example", {"c1", "c2"}),
                                   ("url_host", "login.paypa1.example", {"c1"}), ("hash", "AB" * 32, {"c1"}),
                                   ("subject", "locked", {"c1", "c2"})):
            html = self.page("/campaigns?field=%s&q=%s" % (field, q))
            found = set(re.findall(r'href="/emails/(c\d)"', html))
            self.assertEqual(found, expected, field)
        self.select(A1)  # still every account
        self.assertIn("/emails/c2", self.page("/campaigns?field=domain&q=paypa1.example"))

    def test_short_subject_is_refused(self):
        r = self.post("/campaigns/quarantine", field="subject", q="ab", confirm="QUARANTINE")
        self.assertEqual(r.status_code, 400)
        self.start.assert_not_called()
        self.post("/campaigns/quarantine", field="subject", q="locked", confirm="QUARANTINE")
        self.start.assert_called_once()

    def test_quarantine_all_needs_the_typed_word(self):
        r = self.post("/campaigns/quarantine", field="domain", q="paypa1.example", confirm="yes")
        self.assertEqual(r.status_code, 400)
        self.start.assert_not_called()
        r = self.post("/campaigns/quarantine", field="domain", q="paypa1.example", confirm="QUARANTINE")
        self.assertEqual(r.status_code, 302)
        self.start.assert_called_once_with({"domain": "paypa1.example"}, apply=True)
        entry = database.get_audit()[-1]
        self.assertEqual((entry["actor"], entry["action"]), ("user", "campaign_quarantine"))
        self.assertIn("job9", entry["details"])


class NewsletterTests(Base):
    def setUp(self):
        super().setUp()
        self.select(A1)
        with database.db_connection() as conn:
            conn.executemany(
                "INSERT INTO newsletter_senders (account_id, list_id, sender, name, count, unread, last_seen,"
                " unsubscribe_http, unsubscribe_mailto, one_click, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(A1, "deals.shop.example", "news@shop.example", "Shop", 12, 3, support.now(),
                  "https://93.184.215.14/unsub?u=1", "", 1, "active"),
                 (A1, "", "info@club.example", "", 2, 0, support.now(), "", "", 0, "active")])
            conn.commit()

    def test_page_and_one_click(self):
        html = self.page("/newsletters")
        self.assertIn("news@shop.example", html)
        self.assertIn("1-click", html)
        response = mock.Mock(status_code=200, is_redirect=False)
        with mock.patch.object(newsletters_core.requests, "post", return_value=response) as post:
            r = self.post("/newsletters/unsubscribe", account_id=A1, list_id="deals.shop.example",
                          sender="news@shop.example")
        self.assertEqual(r.status_code, 302)
        post.assert_called_once()
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://93.184.215.14/unsub?u=1")
        self.assertEqual(kwargs["data"], "List-Unsubscribe=One-Click")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(newsletters_core._get(A1, "deals.shop.example", "news@shop.example")["status"], "unsubscribed")

    def test_unsubscribe_and_block(self):
        with mock.patch.object(newsletters_core.requests, "post") as post:
            self.post("/newsletters/unsubscribe", account_id=A1, list_id="", sender="info@club.example", block="1")
        post.assert_not_called()
        self.assertEqual(database.get_account_list(A1, "block_sender"), ["info@club.example"])
        self.assertIn("blocked", self.page("/newsletters?status=blocked"))

    def test_cleanup_wizard(self):
        preview = {"candidates": 4, "matched": 4, "moved": 0, "bytes": 3 * 1048576, "dry_run": True,
                   "trash_folder": "Trash", "newsletters": [{"list_id": "deals.shop.example",
                                                             "sender": "news@shop.example", "count": 4, "bytes": 1}]}
        client = mock.Mock()
        with mock.patch.object(imap, "connect", return_value=client), \
                mock.patch.object(newsletters_core, "cleanup", return_value=preview) as cleanup:
            r = self.post("/newsletters/cleanup", account_id=A1, mode="preview", older_than_days="60",
                          keep_latest_n="2", only="deals.shop.example\tnews@shop.example")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(cleanup.call_args[0][1:4], (A1, 60, 2))
        self.assertTrue(cleanup.call_args[1]["dry_run"])
        self.assertEqual(cleanup.call_args[1]["only"], [("deals.shop.example", "news@shop.example")])
        self.assertIn("would move to <code>Trash</code>", r.get_data(as_text=True))
        client.logout.assert_called_once()
        self.assertEqual(self.post("/newsletters/cleanup", account_id=A1, mode="apply").status_code, 400)
        r = self.post("/newsletters/cleanup", account_id=A1, mode="apply", confirm="1", older_than_days="60")
        job = database.get_job(r.headers["Location"].rsplit("=", 1)[1])
        self.assertEqual((job["kind"], job["account_id"], job["status"]), ("newsletter_cleanup", A1, "queued"))
        self.assertEqual(json.loads(job["params"]), {"older_than_days": 60, "keep_latest_n": 3, "only": [],
                                                     "dry_run": False})


class SenderTests(Base):
    def setUp(self):
        super().setUp()
        self.select(A1)

    def test_trusted_history_and_lookalikes(self):
        self.post("/senders/trusted", account_id=A1, address="Boss@Company.example", display_name="The Boss")
        self.assertEqual([t["address"] for t in detect_senders.list_trusted(A1)], ["boss@company.example"])
        self.post("/senders/trusted", account_id=A1, address="not an address")
        detect_senders.record(A1, "boss@company.example", "The Boss")
        add_email("l1", sender="boss@cornpany.example",
                  enrich=json.dumps({"sender_lookalike_of_contact": "boss@company.example"}))
        add_email("l2", sender="x@other.example", enrich="not json")
        html = self.page("/senders")
        self.assertIn("Lookalike warnings", html)
        self.assertIn("boss@cornpany.example", html)
        self.assertIn("The Boss", html)
        self.assertNotIn("x@other.example", html)
        self.post("/senders/trusted", account_id=A1, address="boss@company.example", remove="1")
        self.assertEqual(detect_senders.list_trusted(A1), [])

    def test_jobs(self):
        self.post("/senders/sent-scan", account_id=A1)
        self.post("/senders/carddav", account_id=A1, url="https://192.0.2.30/dav/", user="me", password="dav-secret")
        self.post("/senders/carddav", account_id=A1, url="")
        jobs = {row["kind"]: row for row in database.get_jobs(account_id=A1)}
        self.assertEqual(sorted(jobs), ["carddav_import", "sent_scan"])
        params = json.loads(jobs["carddav_import"]["params"])
        self.assertEqual((params["url"], params["user"]), ("https://192.0.2.30/dav/", "me"))
        self.assertEqual(crypto.decrypt_password(params["password"]), "dav-secret")
        html = self.page("/senders")
        self.assertIn("carddav_import", html)
        self.assertNotIn("dav-secret", html)


class SettingsTests(Base):
    def test_general(self):
        r = self.post("/settings/general", log_level="ERROR", dry_run="true", db_prune_days="7", email_prune_days="-3",
                      check_for_updates="false", baseline_new_accounts="false")
        self.assertEqual(r.status_code, 302)
        self.assertEqual((config.LOG_LEVEL, config.DRYRUN, config.DB_PRUNE_DAYS, config.EMAIL_PRUNE_DAYS,
                          config.BASELINE_NEW_ACCOUNTS), ("ERROR", True, 7, 0, False))
        self.assertIn('name="email_prune_days" class="form-control" value="0"', self.page("/settings/general"))
        self.post("/settings/general", log_level="INFO", dry_run="false", db_prune_days="0", email_prune_days="90")
        self.assertEqual((config.LOG_LEVEL, config.EMAIL_PRUNE_DAYS), ("INFO", 90))

    def test_processing(self):
        r = self.post("/settings/processing", shadow_mode_global="1", nrd_enabled="1", retro_scan_days="14",
                      hash_vt_key="vt-secret-key", hash_mb_key="mb-secret-key")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(config.SHADOW_MODE_GLOBAL and config.NRD_ENABLED)
        self.assertFalse(config.GEO_ENABLED)
        self.assertEqual(config.RETRO_SCAN_DAYS, 14)
        self.assertEqual((config.get("hash_vt_key"), config.get("hash_mb_key")), ("vt-secret-key", "mb-secret-key"))
        self.assertNotIn("vt-secret-key", database.get_config("hash_vt_key"))
        html = self.page("/settings/processing")
        self.assertNotIn("secret-key", html)
        self.assertEqual(html.count("saved, leave blank to keep"), 2)
        self.post("/settings/processing", retro_scan_days="14")
        self.assertEqual(config.get("hash_vt_key"), "vt-secret-key")
        self.post("/settings/processing", retro_scan_days="14", clear_hash_vt_key="1")
        self.assertEqual(database.get_config("hash_vt_key"), "")
        self.assertEqual(config.get("hash_mb_key"), "mb-secret-key")
        for bad in ({"retro_scan_days": "x"}, {"retro_scan_days": "7", "llm_url": "ftp://x"},
                    {"retro_scan_days": "7", "llm_enabled": "1"},
                    {"retro_scan_days": "7", "llm_model": "bad model;"}):
            self.assertEqual(self.post("/settings/processing", **bad).status_code, 400, bad)
        self.assertTrue(config.SHADOW_MODE_GLOBAL is False)

    def test_about_lists_versions_and_licenses(self):
        html = self.page("/settings/about")
        for text in ("GNU General Public License", "Chart.js", "Bootstrap Icons", "Flask", "SQLite"):
            self.assertIn(text, html)

    def test_module_log_levels(self):
        self.post("/settings/maintenance/log-levels", **{"level:boxwatchr.web": "WARNING", "level:nope": "DEBUG",
                                                          "level:boxwatchr.spam": "LOUD"})
        self.assertEqual(maintenance.module_levels(), {"boxwatchr.web": "WARNING"})
        import logging
        self.assertEqual(logging.getLogger("boxwatchr.web").level, logging.WARNING)
        self.post("/settings/maintenance/log-levels")
        self.assertEqual(maintenance.module_levels(), {})
        self.assertEqual(logging.getLogger("boxwatchr.web").level, logging.DEBUG)


class NotificationTests(Base):
    def test_channel_crud_and_test(self):
        r = self.post("/settings/notifications/channels", kind="webhook", name="Hook", cfg_url="https://192.0.2.40/hook",
                      events=["quarantined", "nope"], enabled="1")
        self.assertEqual(r.status_code, 302)
        from boxwatchr import notify
        channel = notify.channels()[0]
        self.assertEqual((channel["name"], channel["events"], channel["secrets_set"]), ("Hook", ["quarantined"], ["url"]))
        html = self.page("/settings/notifications?edit=%s" % channel["id"])
        self.assertNotIn("192.0.2.40", html)
        self.assertIn("saved, leave blank to keep", html)
        self.post("/settings/notifications/channels", channel_id=channel["id"], kind="webhook", name="Hook 2", cfg_url="")
        self.assertEqual(notify.channels()[0]["name"], "Hook 2")
        r = self.post("/settings/notifications/channels", kind="webhook", name="Local", cfg_url="http://127.0.0.1/x")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.post("/settings/notifications/channels", kind="pager").status_code, 400)
        with mock.patch.object(notify, "test", return_value=(False, "HTTP 500")) as test:
            self.post("/settings/notifications/channels/%s/test" % channel["id"])
        test.assert_called_once_with(channel["id"])
        self.assertIn("HTTP 500", self.page("/settings/notifications"))
        self.post("/settings/notifications/channels/%s/delete" % channel["id"])
        self.assertEqual(notify.channels(), [])

    def test_digest_and_smtp(self):
        from boxwatchr import notify
        self.assertEqual(self.post("/settings/notifications/digest", digest_cadence="hourly").status_code, 400)
        self.post("/settings/notifications/digest", digest_cadence="weekly", digest_to="me@example.org")
        self.assertEqual((config.get("digest_cadence"), config.get("digest_to")), ("weekly", "me@example.org"))
        with mock.patch.object(notify, "send_digest") as send:
            self.post("/settings/notifications/digest", digest_cadence="daily", digest_to="", send_now="1")
        send.assert_called_once_with("daily")
        self.assertEqual(self.post("/settings/notifications/smtp", smtp_port="99999").status_code, 400)
        with mock.patch.object(notify, "send_mail") as mail:
            self.post("/settings/notifications/smtp", smtp_host="mail.example.org", smtp_port="465", smtp_tls="ssl",
                      smtp_user="u", smtp_password="smtp-pw", smtp_from="bw@example.org", test_to="me@example.org")
        mail.assert_called_once()
        self.assertEqual(config.get("smtp_password"), "smtp-pw")
        self.assertNotIn("smtp-pw", self.page("/settings/notifications"))
        self.post("/settings/notifications/smtp", smtp_host="mail.example.org", smtp_tls="ssl", smtp_password="")
        self.assertEqual(config.get("smtp_password"), "smtp-pw")


class SecurityTests(Base):
    def login(self, password="pw"):
        database.set_config("web_password", web_app._hash_password(password))
        config.reload()
        token = csrf(self.c, "/login")
        self.assertEqual(self.c.post("/login", data={"_csrf_token": token, "password": password}).status_code, 302)
        self.tok = csrf(self.c)

    def test_password_change(self):
        self.login()
        stored = config.WEB_PASSWORD
        self.post("/settings/security/password", web_password="new", current_password="wrong")
        self.assertEqual(config.WEB_PASSWORD, stored)
        for _ in range(4):
            self.post("/settings/security/password", web_password="new", current_password="wrong")
        r = self.post("/settings/security/password", web_password="new", current_password="pw")
        self.assertEqual(r.status_code, 429)
        login_web._login_failures.clear()
        r = self.post("/settings/security/password", web_password="new", current_password="pw")
        self.assertTrue(r.headers["Location"].endswith("/login"))
        self.assertNotEqual(config.WEB_PASSWORD, stored)
        self.assertEqual(sessions.list(), [])

    def test_totp_enable_flow(self):
        self.assertIn("Set a web password first", self.page("/settings/security"))
        self.login()
        r = self.post("/settings/security/totp/start")
        html = r.get_data(as_text=True)
        secret = re.search(r'<code class="d-block mb-3 text-break">([A-Z2-7]+)</code>', html).group(1)
        self.assertIn("<svg", html)
        self.assertEqual(self.post("/settings/security/totp/enable", code="000000").status_code, 400)
        self.assertFalse(totp.enabled())
        code = totp.hotp(totp._key(secret), totp.counter_at())
        r = self.post("/settings/security/totp/enable", code=code)
        self.assertEqual(r.status_code, 200)
        codes = re.search(r'<pre class="mb-0 recovery-codes">(.*?)</pre>', r.get_data(as_text=True), re.S).group(1).split()
        self.assertEqual(len(codes), 10)
        self.assertTrue(totp.enabled())
        html = self.page("/settings/security")
        self.assertIn("10 unused recovery code(s) left", html)
        self.assertNotIn(secret, html)
        self.assertNotIn("cannot be decrypted", html)
        with mock.patch.object(totp, "secret_unreadable", return_value=True):
            self.assertIn("cannot be decrypted with the current encryption key", self.page("/settings/security"))
        self.assertEqual(self.post("/settings/security/totp/disable", code="123456").status_code, 400)
        self.assertEqual(self.post("/settings/security/totp/disable", code=codes[0]).status_code, 302)
        self.assertFalse(totp.enabled())

    def test_oidc_and_sessions(self):
        self.assertEqual(self.post("/settings/security/oidc", issuer="http://auth.example", client_id="x",
                                   allowed_emails="me@example.org").status_code, 400)
        self.post("/settings/security/oidc", issuer="https://auth.example/app/", client_id="bw", client_secret="s3cret",
                  allowed_emails="Me@example.org\n@example.net")
        self.assertEqual(config.get("oidc_issuer"), "https://auth.example/app")
        self.assertEqual(config.get("oidc_allowed_emails"), "me@example.org, @example.net")
        self.assertNotIn("s3cret", self.page("/settings/security"))
        self.post("/settings/security/oidc", remove="1")
        self.assertEqual(config.get("oidc_issuer"), "")

        self.login()
        other = sessions.create(types.SimpleNamespace(remote_addr="192.0.2.9", headers={"User-Agent": "Phone"}))
        html = self.page("/settings/security")
        self.assertIn("Phone", html)
        self.assertNotIn(other, html)
        keys = re.findall(r"/settings/security/sessions/([0-9a-f]{16})/revoke", html)
        self.assertEqual(len(keys), 2)
        self.assertEqual(self.post("/settings/security/sessions/0000000000000000/revoke").status_code, 404)
        other_key = security_web._session_key(sessions.key(other))
        r = self.post("/settings/security/sessions/%s/revoke" % other_key)
        self.assertTrue(r.headers["Location"].endswith("/settings/security"))
        self.assertFalse(sessions.is_valid(other))
        (own,) = [k for k in keys if k != other_key]
        self.assertTrue(self.post("/settings/security/sessions/%s/revoke" % own).headers["Location"].endswith("/login"))
        self.assertEqual(sessions.list(), [])

    def test_tokens_and_scopes(self):
        self.assertEqual(self.post("/settings/security/tokens", scope="report").status_code, 400)
        self.assertEqual(self.post("/settings/security/tokens", scope="root").status_code, 400)
        tokens = {}
        for scope, account in (("report", A1), ("read", ""), ("admin", "")):
            html = self.post("/settings/security/tokens", name=scope, scope=scope, token_account=account).get_data(as_text=True)
            tokens[scope] = re.search(r'value="([A-Za-z0-9_-]{40,})" readonly', html).group(1)
        html = self.page("/settings/security")
        for token in tokens.values():
            self.assertNotIn(token, html)
            self.assertIn("<code>%s</code>" % token[-4:], html)

        api = app.test_client()
        reports = self.patch(report_api, "reports")
        reports.report_raw.return_value = {}
        report_api._hits.clear()

        def report(token, query=""):
            return api.post("/api/report?kind=spam" + query, data=b"Subject: x\r\n\r\nbody",
                            headers={"Authorization": "Bearer " + token}).status_code

        self.assertEqual(report(tokens["report"]), 200)
        self.assertEqual(reports.report_raw.call_args[0][0], A1)
        self.assertEqual(report(tokens["read"]), 401)
        self.assertEqual(report(tokens["admin"]), 400)
        self.assertEqual(report(tokens["admin"], "&account=" + A2), 200)
        self.assertEqual(reports.report_raw.call_args[0][0], A2)
        row = sessions.check(tokens["report"], "report")
        self.post("/settings/security/tokens/%s/revoke" % row["id"])
        self.assertEqual(report(tokens["report"]), 401)
        self.assertEqual(self.post("/settings/security/tokens/%s/revoke" % row["id"]).status_code, 404)


class MaintenanceTests(Base):
    def test_backup_download(self):
        r = self.post("/settings/maintenance/backup")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/gzip")
        self.assertIn("attachment; filename=boxwatchr-backup-", r.headers["Content-Disposition"])
        with tarfile.open(fileobj=io.BytesIO(r.get_data()), mode="r:gz") as tar:
            names = tar.getnames()
            manifest = json.load(tar.extractfile("manifest.json"))
        r.close()
        self.assertIn("boxwatchr.db", names)
        self.assertNotIn("secret.key", names)
        self.assertEqual(manifest["app"], "boxwatchr")
        self.assertEqual([n for n in os.listdir(config.DATA_DIR) if n.startswith("backup-")], [])

    def test_restore_needs_the_typed_word(self):
        from boxwatchr import backup
        result = {"manifest": {"created_at": "2026-10-01T00:00:00Z", "version": "2.4.0"}, "restored": ["database"],
                  "notes": ["A note."], "restart_required": True}
        with mock.patch.object(backup, "restore", return_value=result) as restore:
            r = self.c.post("/settings/maintenance/restore", data={
                "_csrf_token": self.tok, "confirm": "yes", "backup": (io.BytesIO(b"x"), "b.tar.gz")})
            self.assertEqual(r.status_code, 400)
            restore.assert_not_called()
            big = io.BytesIO(b"x" * (3 * 1024 * 1024))  # over the 2 MB form limit
            r = self.c.post("/settings/maintenance/restore", data={
                "_csrf_token": self.tok, "confirm": "RESTORE", "backup": (big, "b.tar.gz")})
        self.assertEqual(r.status_code, 200)
        restore.assert_called_once()
        self.assertFalse(os.path.exists(restore.call_args[0][0]))
        html = r.get_data(as_text=True)
        self.assertIn("Restored database", html)
        self.assertIn("A note.", html)
        with mock.patch.object(backup, "restore", side_effect=backup.BackupError("not a boxwatchr backup")):
            r = self.c.post("/settings/maintenance/restore", data={
                "_csrf_token": self.tok, "confirm": "RESTORE", "backup": (io.BytesIO(b"x"), "b.tar.gz")})
        self.assertEqual(r.status_code, 400)
        self.assertIn("not a boxwatchr backup", r.get_data(as_text=True))

    def test_vacuum_restart_update_check(self):
        self.assertEqual(self.post("/settings/maintenance/vacuum").status_code, 302)
        self.assertIn("Database compacted", self.page("/settings/maintenance"))
        from boxwatchr import supervisor
        with mock.patch.object(supervisor, "restart") as restart:
            self.post("/settings/maintenance/restart")
            restart.assert_not_called()
            with mock.patch.object(config, "SUPERVISOR_PASSWORD", "x"), \
                    mock.patch.object(maintenance.threading, "Timer") as timer:
                self.post("/settings/maintenance/restart")
            timer.assert_called_once_with(1.0, restart, ("boxwatchr",))
        with mock.patch.object(maintenance.version, "_latest") as latest:
            self.post("/settings/maintenance/update-check")
        latest.assert_called_once()


class TemplateHygieneTests(unittest.TestCase):
    def test_no_inline_scripts_or_handlers(self):
        folder = os.path.join(ROOT, "boxwatchr", "web", "templates")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name)) as f:
                text = f.read()
            self.assertNotRegex(text, r"<[^>]*\son[a-z]+\s*=", name)
            self.assertNotRegex(text, r"<script(?![^>]*\ssrc=)[^>]*>", name)
            self.assertNotIn("javascript:", text, name)


if __name__ == "__main__":
    unittest.main()
