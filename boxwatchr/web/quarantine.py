import email
import json
import email.policy
import html
from html.parser import HTMLParser
from flask import abort, flash, make_response, redirect, render_template, request, url_for
from boxwatchr import audit, database, imap, reports, spam, watchers
from boxwatchr.database import db_connection, get_all_accounts
from boxwatchr.web.emails import like_pattern
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, resolve_account_id, check_form_account, get_account_dict, logger,
)

_PAGE_SIZE = 50
_BULK_MAX = 200
_PREVIEW_MAX = 1024 * 1024
_FETCH_MAX = 10 * 1024 * 1024
# What _fetch_raw returns for a message larger than _FETCH_MAX.
TOO_LARGE = object()

# The preview is a separate document in a sandboxed iframe. Nothing in it
# may load from anywhere: no scripts, no remote images, no fonts.
_PREVIEW_CSP = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox; "
                "base-uri 'none'; form-action 'none'")

_ALLOWED_TAGS = {
    "a", "abbr", "address", "b", "blockquote", "br", "caption", "center", "code", "col", "colgroup", "dd", "del",
    "div", "dl", "dt", "em", "font", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "li", "ol", "p",
    "pre", "s", "small", "span", "strike", "strong", "sub", "sup", "table", "tbody", "td", "tfoot", "th", "thead",
    "tr", "u", "ul",
}
_VOID_TAGS = {"br", "col", "hr", "img"}
# Dropped together with everything inside them. Only elements that always
# have an end tag: an unclosed <option> must not swallow the rest.
_DROP_CONTENT = {
    "applet", "iframe", "math", "noembed", "noframes", "noscript", "object", "script", "style", "svg", "template",
    "textarea", "title",
}
_ALLOWED_ATTRS = {
    "align", "alt", "bgcolor", "border", "cellpadding", "cellspacing", "color", "colspan", "dir", "height", "lang",
    "rowspan", "style", "title", "valign", "width",
}
_SAFE_IMAGE_PREFIXES = ("data:image/png;", "data:image/gif;", "data:image/jpeg;", "data:image/webp;")
# Comments and braces would let the browser split declarations differently than this filter does.
_UNSAFE_CSS = ("url(", "src(", "image(", "image-set", "cross-fade(", "element(", "expression", "@import", "behavior",
               "javascript:", "\\", "-moz-binding", "/*", "*/", "{", "}")
# Inline style keeps only these properties, so nothing can be positioned
# over the preview. font-*, margin-*, padding-* and border-* count as their family.
_CSS_PROPERTIES = {
    "color", "background-color", "text-align", "text-decoration", "line-height", "width", "height", "max-width",
    "vertical-align", "white-space", "display",
}
_CSS_FAMILIES = {"font", "margin", "padding", "border"}


def _clean_style(value):
    kept = []
    for declaration in value.split(";"):
        prop, colon, _rest = declaration.partition(":")
        prop = prop.strip().lower()
        if not colon or not (prop in _CSS_PROPERTIES or prop.split("-")[0] in _CSS_FAMILIES):
            continue
        if not any(bad in declaration.lower() for bad in _UNSAFE_CSS):
            kept.append(declaration.strip())
    return "; ".join(kept)


class _Sanitizer(HTMLParser):
    """Allowlist HTML cleaner for the quarantine preview.

    Links keep their text but lose the href (the target goes into the
    title, so hovering shows where it leads). Remote and cid: images become
    a placeholder; only inline data: images of common raster types stay.
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.stack = []
        self.skip_tag = None
        self.skip = 0
        self.blocked_images = 0

    def _attrs(self, tag, attrs):
        kept = []
        for name, value in attrs:
            name = (name or "").lower()
            value = value or ""
            if name == "style":
                value = _clean_style(value)
                if not value:
                    continue
            elif name not in _ALLOWED_ATTRS:
                continue
            kept.append((name, value))
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href:
                kept = [(n, v) for n, v in kept if n != "title"] + [("title", href)]
        return "".join(' %s="%s"' % (n, html.escape(v, quote=True)) for n, v in kept)

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if self.skip_tag:
            self.skip += tag == self.skip_tag
            return
        if tag in _DROP_CONTENT:
            self.skip_tag, self.skip = tag, 1
            return
        if tag not in _ALLOWED_TAGS:
            return
        if tag == "img":
            src = (dict(attrs).get("src") or "").strip()
            if not src.lower().startswith(_SAFE_IMAGE_PREFIXES):
                self.blocked_images += 1
                self.out.append('<span class="blocked">[image blocked]</span>')
                return
            self.out.append('<img src="%s"%s>' % (html.escape(src, quote=True), self._attrs(tag, attrs)))
            return
        self.out.append("<%s%s>" % (tag, self._attrs(tag, attrs)))
        if tag not in _VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in _VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self.skip_tag:
            if tag == self.skip_tag:
                self.skip -= 1
                if not self.skip:
                    self.skip_tag = None
            return
        if tag not in self.stack:
            return
        while self.stack:
            open_tag = self.stack.pop()
            self.out.append("</%s>" % open_tag)
            if open_tag == tag:
                break

    def handle_data(self, data):
        if not self.skip_tag:
            self.out.append(html.escape(data, quote=False))

    def close(self):
        super().close()
        while self.stack:
            self.out.append("</%s>" % self.stack.pop())


def sanitize_html(text):
    """(clean html, number of blocked images)."""
    parser = _Sanitizer()
    parser.feed(text[:_PREVIEW_MAX])
    parser.close()
    return "".join(parser.out), parser.blocked_images


def message_preview(raw):
    """Sanitized body of a raw message: (html, blocked images, has attachments)."""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    attachments = [part.get_filename() or "unnamed" for part in msg.iter_attachments()]
    body = msg.get_body(preferencelist=("html", "plain"))
    if body is None:
        return "<p><em>This message has no readable body.</em></p>", 0, attachments
    try:
        content = body.get_content()
    except (LookupError, ValueError):
        content = body.get_payload(decode=True).decode("utf-8", "replace")
    if body.get_content_subtype() == "html":
        clean, blocked = sanitize_html(content)
        return clean, blocked, attachments
    return "<pre>%s</pre>" % html.escape(content[:_PREVIEW_MAX], quote=False), 0, attachments


def _fetch_raw(row):
    """The raw message, None when it is gone or TOO_LARGE above _FETCH_MAX.
    Looks in the quarantine folder, the folder of the last move, then the
    folder it was recorded in."""
    from boxwatchr import quarantine
    account = get_account_dict(row["account_id"])
    if account is None:
        return None
    # The watcher does not sign in for these either.
    if not account["enabled"]:
        raise ValueError("account %s is disabled" % account["name"])
    if any(w["account_id"] == account["id"] and w["state"] == "auth_failed" for w in watchers.status()):
        raise ValueError("sign-in to account %s failed, check its settings" % account["name"])
    moves = [e.get("destination") for e in reports.row_history(row) if e.get("action") == "move"]
    folders = [f for f in (row["quarantine_folder"], moves[-1] if moves else None, row["folder"]) if f]
    # A page request waits on this login, so not the default 60 s.
    client = imap.connect(account=account, timeout=15)
    try:
        for folder in dict.fromkeys(folders):
            try:
                info = imap.select_folder(client, folder, readonly=True)
            except Exception:  # noqa: S112 - select_folder logs it; the next folder may still hold the message
                continue
            # The stored UID only names this message while UIDVALIDITY is unchanged.
            stale = row["uidvalidity"] is None or info.get(b"UIDVALIDITY") != row["uidvalidity"]
            try:
                uid = quarantine.find_uid(client, dict(row, uid="") if stale else row, folder)
                if uid is None:
                    continue
                size = (client.fetch([uid], ["RFC822.SIZE"]).get(uid) or {}).get(b"RFC822.SIZE") or 0
            except Exception as e:
                logger.warning("Could not search %s for message %s: %s", folder, row["id"], e)
                continue
            if size > _FETCH_MAX:
                return TOO_LARGE
            response = imap.fetch_message(client, uid)
            return response[uid].get(b"BODY[]") if response else None
        return None
    finally:
        try:
            client.logout()
        except Exception:
            pass


def _filters():
    args = request.args
    return {
        "q": args.get("q", "").strip()[:200],
        "status": args.get("status", "held") if args.get("status") in ("held", "released", "all") else "held",
        "folder": args.get("folder", "").strip()[:200],
        "min_score": args.get("min_score", "").strip()[:10],
    }


# Released and undone rows lose quarantined_at and get released_at.
_STATUS_SQL = {
    "held": "e.quarantined_at IS NOT NULL",
    "released": "e.quarantined_at IS NULL AND e.released_at IS NOT NULL",
    "all": "(e.quarantined_at IS NOT NULL OR e.released_at IS NOT NULL)",
}


def _query(account_id, filters, page):
    where = [_STATUS_SQL[filters["status"]]]
    params = []
    if account_id:
        where.append("e.account_id = ?")
        params.append(account_id)
    if filters["q"]:
        where.append("(e.sender LIKE ? ESCAPE '\\' OR e.subject LIKE ? ESCAPE '\\')")
        like = like_pattern(filters["q"])
        params += [like, like]
    if filters["folder"]:
        where.append("e.quarantine_folder = ?")
        params.append(filters["folder"])
    try:
        min_score = float(filters["min_score"]) if filters["min_score"] else None
    except ValueError:
        min_score = None
    if min_score is not None:
        where.append("e.spam_score >= ?")
        params.append(min_score)
    sql = " FROM emails e LEFT JOIN accounts a ON a.id = e.account_id WHERE " + " AND ".join(where)
    with db_connection() as conn:
        total = conn.execute("SELECT COUNT(*)" + sql, params).fetchone()[0]
        rows = conn.execute(
            "SELECT e.id, e.account_id, a.name AS account_name, a.folder AS account_folder, e.sender, e.subject, e.spam_score, e.quarantined_at,"
            " e.quarantine_folder, e.origin_folder, e.released_at, e.message_size" + sql +
            " ORDER BY COALESCE(e.quarantined_at, e.released_at) DESC LIMIT ? OFFSET ?",
            params + [_PAGE_SIZE, (page - 1) * _PAGE_SIZE],
        ).fetchall()
        folders = [r[0] for r in conn.execute(
            "SELECT DISTINCT quarantine_folder FROM emails WHERE quarantined_at IS NOT NULL"
            " AND quarantine_folder IS NOT NULL AND (? = '' OR account_id = ?) ORDER BY 1",
            (account_id or "", account_id or ""))]
    return total, [dict(r) for r in rows], folders


def _row(email_id):
    with db_connection() as conn:
        row = conn.execute(
            "SELECT e.*, a.name AS account_name, a.folder AS account_folder FROM emails e LEFT JOIN accounts a ON a.id = e.account_id"
            " WHERE e.id = ? AND (e.quarantined_at IS NOT NULL OR e.released_at IS NOT NULL)", (email_id,)).fetchone()
    selected = resolve_account_id()
    if row is None or (selected and row["account_id"] != selected):
        abort(404)
    return row


@app.route("/quarantine")
@_require_auth
def quarantine_view():
    account_id = resolve_account_id()
    filters = _filters()
    try:
        page = min(max(1, int(request.args.get("page", 1))), 100000)
    except ValueError:
        page = 1
    total, rows, folders = _query(account_id, filters, page)
    return render_template(
        "quarantine.html",
        rows=rows,
        total=total,
        page=page,
        total_pages=max(1, (total + _PAGE_SIZE - 1) // _PAGE_SIZE),
        filters=filters,
        folders=folders,
        multi_account=not account_id and len(get_all_accounts()) > 1,
    )


@app.route("/quarantine/<email_id>")
@_require_auth
def quarantine_detail(email_id):
    row = _row(email_id)
    return render_template("quarantine_detail.html", row=dict(row), explain=audit.explain(row))


@app.route("/quarantine/<email_id>/preview")
@_require_auth
def quarantine_preview(email_id):
    return preview_response(_row(email_id))


def preview_response(row):
    """The sanitized preview document of the row's message, fetched live from the server."""
    try:
        raw = _fetch_raw(row)
    except Exception as e:
        logger.warning("Could not fetch message %s for the preview: %s", row["id"], e)
        raw = None
    blocked, attachments = 0, []
    if raw is None:
        body = "<p><em>The message could not be fetched from the server.</em></p>"
    elif raw is TOO_LARGE:
        body = "<p><em>The message is larger than 10 MiB, too large to preview.</em></p>"
    else:
        try:
            body, blocked, attachments = message_preview(raw)
        except Exception as e:
            logger.warning("Could not render message %s for the preview: %s", row["id"], e)
            body = "<p><em>The message could not be rendered.</em></p>"
    note = ""
    if blocked:
        note = "<p class=\"note\">%d image(s) blocked.</p>" % blocked
    if attachments:
        note += "<p class=\"note\">Attachments (not opened): %s</p>" % html.escape(", ".join(attachments))
    page = (
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>"
        "body{font:14px/1.45 system-ui,sans-serif;margin:12px;color:#111;background:#fff;word-wrap:break-word}"
        ".note{font-size:12px;color:#555;border-bottom:1px solid #ddd;padding-bottom:6px}"
        ".blocked{font-size:11px;color:#888;border:1px dashed #bbb;padding:0 4px}"
        "a{color:#0645ad;text-decoration:underline;cursor:help}img{max-width:100%%}"
        "</style></head><body>%s%s</body></html>" % (note, body)
    )
    response = make_response(page)
    response.headers["Content-Security-Policy"] = _PREVIEW_CSP
    response.headers["Cache-Control"] = "no-store"
    return response


def _learn(row, kind):
    raw = _fetch_raw(row)
    if raw is TOO_LARGE:
        raise ValueError("the message is larger than 10 MiB")
    if raw is None:
        raise ValueError("the message could not be found on the server")
    learned = (spam.learn_spam if kind == "spam" else spam.learn_ham)(raw, email_id=row["id"])
    if not learned:
        raise ValueError(spam.last_learn_error() or "rspamd did not learn it")
    database.update_email_fields(row["id"], rspamd_learned=kind)
    audit.record(row["account_id"], row["id"], "user", "learn_" + kind, "learned from the quarantine",
                 {"result": learned})
    return {}


def _act(action, row, client=None):
    """Run one quarantine action; returns (ok, note or error). client is an
    open connection a release can reuse."""
    from boxwatchr import quarantine
    try:
        if action in ("release", "release_allow"):
            result = quarantine.release(row["id"], allow=action == "release_allow", actor="user", client=client)
        elif action == "delete":
            result = quarantine.delete(row["id"], actor="user")
        elif action == "undo":
            result = quarantine.undo(row["id"], actor="user")
        else:
            result = _learn(row, action[6:])
    except Exception as e:
        logger.warning("Quarantine %s of %s failed: %s", action, row["id"], e)
        return False, str(e) or e.__class__.__name__
    return True, " (dry run, nothing was changed)" if isinstance(result, dict) and result.get("dry_run") else ""


def _bulk_client(clients, action, row):
    """One shared IMAP connection per account for a bulk release, None otherwise."""
    if action not in ("release", "release_allow"):
        return None
    if row["account_id"] not in clients:
        account = get_account_dict(row["account_id"])
        try:
            clients[row["account_id"]] = imap.connect(account=account) if account else None
        except Exception as e:
            logger.warning("Bulk %s: could not connect for account %s: %s", action, row["account_id"], e)
            clients[row["account_id"]] = None
    return clients[row["account_id"]]


_DONE = {
    "release": "Released.",
    "release_allow": "Released and the sender allowed.",
    "delete": "Deleted.",
    "learn_spam": "Learned as spam.",
    "learn_ham": "Learned as ham.",
    "undo": "Undone.",
}


@app.route("/quarantine/<email_id>/<action>", methods=["POST"])
@_require_auth
@_require_csrf
def quarantine_action(email_id, action):
    if action not in _DONE:
        abort(404)
    check_form_account(resolve_account_id(), quarantine_view)
    row = _row(email_id)
    ok, note = _act(action, row)
    if ok:
        flash(_DONE[action] + note, "success")
    else:
        flash("Could not %s this message: %s" % (action.replace("_", " "), note), "danger")
    if action == "delete" and ok:
        return redirect(url_for("quarantine_view"))
    if request.form.get("next") == "list":
        return redirect(url_for("quarantine_view"))
    return redirect(url_for("quarantine_detail", email_id=row["id"]))


@app.route("/quarantine/bulk", methods=["POST"])
@_require_auth
@_require_csrf
def quarantine_bulk():
    account_id = resolve_account_id()
    check_form_account(account_id, quarantine_view)
    action = request.form.get("action", "")
    ids = request.form.getlist("ids")
    if action not in _DONE or action == "undo":
        flash("Pick an action.", "warning")
        return redirect(url_for("quarantine_view"))
    if not ids:
        flash("Select at least one message.", "warning")
        return redirect(url_for("quarantine_view"))
    if len(ids) > _BULK_MAX:
        flash("At most %d messages at once." % _BULK_MAX, "warning")
        return redirect(url_for("quarantine_view"))
    with db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM emails WHERE quarantined_at IS NOT NULL AND (? = '' OR account_id = ?)"
            " AND id IN (SELECT value FROM json_each(?))",
            (account_id or "", account_id or "", json.dumps(ids))).fetchall()
    clients = {}
    try:
        failed = [row["id"] for row in rows if not _act(action, row, _bulk_client(clients, action, row))[0]]
    finally:
        for client in clients.values():
            if client is not None:
                try:
                    client.logout()
                except Exception:
                    pass
    done = len(rows) - len(failed)
    flash("%s %d message(s)." % (_DONE[action].rstrip("."), done) + (
        " %d failed, see the logs." % len(failed) if failed else ""), "warning" if failed else "success")
    return redirect(url_for("quarantine_view"))
