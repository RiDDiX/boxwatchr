"""Bounces, backscatter and hijacked threads.

A bounce is an RFC 3464 delivery status notification, or mail from the
mailer daemon about a failed delivery. It is backscatter when the bounced
Message-ID is not one this account sent (sent_index, filled by the Sent
folder scan). A thread is hijacked when a reply ("Re:", "AW:", "Fwd:" ...)
refers to nothing, or only to messages this account never sent nor got.
"""

import re

from boxwatchr import database
from boxwatchr.detect.common import MESSAGE_ID_RE

_REPLY_RE = re.compile(r"^\s*(?:re|aw|antw|sv|vs|odp|ynt|fwd?|wg|tr|rv|enc|doorst)\s*(?:\[\d+\])?\s*:",
                       re.IGNORECASE)
_DAEMON_RE = re.compile(r"^(?:mailer-daemon|postmaster|mail-daemon|mailerdaemon)@", re.IGNORECASE)
_BOUNCE_SUBJECT_RE = re.compile(
    r"undeliver|delivery (?:status|failure|has failed)|returned mail|failure notice|mail delivery failed"
    r"|nicht zustellbar|unzustellbar|non remis|no entregado",
    re.IGNORECASE,
)
_ORIGINAL_ID_RE = re.compile(r"^(?:original-)?message-id:\s*(<[^<>\s]+>)", re.IGNORECASE | re.MULTILINE)


def is_bounce(mail):
    msg = mail.msg
    if msg is not None:
        if msg.get_content_type() == "multipart/report" and \
                (msg.get_param("report-type") or "").lower() == "delivery-status":
            return True
        if any(part.get_content_type() == "message/delivery-status" for part in msg.walk()):
            return True
    return bool(_DAEMON_RE.match(mail.sender) and _BOUNCE_SUBJECT_RE.search(mail.subject))


def bounced_message_ids(mail):
    """Message-IDs of the message that bounced: from the returned headers
    (message/rfc822 or text/rfc822-headers part), else from the text."""
    msg = mail.msg
    ids = []
    if msg is not None:
        for part in msg.walk():
            if part.get_content_type() == "message/rfc822":
                for inner in part.get_payload() or []:
                    ids += MESSAGE_ID_RE.findall(str(inner.get("Message-ID") or ""))
            elif part.get_content_type() == "text/rfc822-headers":
                payload = part.get_payload(decode=True) or b""
                ids += _ORIGINAL_ID_RE.findall(payload.decode("utf-8", errors="replace"))
    if not ids:
        ids = _ORIGINAL_ID_RE.findall(mail.text)
    own = set(MESSAGE_ID_RE.findall(mail.header("Message-ID")))
    return [i for i in dict.fromkeys(ids) if i not in own]


def _sent_known(conn, account_id, ids):
    marks = ",".join("?" * len(ids))
    return conn.execute("SELECT 1 FROM sent_index WHERE account_id = ? AND message_id IN (%s) LIMIT 1"  # noqa: S608 - only "?" marks
                        % marks,
                        (account_id, *ids)).fetchone() is not None


def _has_sent_index(conn, account_id):
    return conn.execute("SELECT 1 FROM sent_index WHERE account_id = ? LIMIT 1", (account_id,)).fetchone() is not None


def _received_known(conn, account_id, ids):
    marks = ",".join("?" * len(ids))
    return conn.execute("SELECT 1 FROM emails WHERE account_id = ? AND message_id IN (%s) LIMIT 1"  # noqa: S608 - only "?" marks
                        % marks,
                        (account_id, *ids)).fetchone() is not None


def backscatter(mail, conn):
    """Only judged once the Sent folder was scanned; before that every
    bounce would look foreign."""
    ids = bounced_message_ids(mail)[:20]
    if not ids or not mail.account_id or not _has_sent_index(conn, mail.account_id):
        return False
    return not _sent_known(conn, mail.account_id, ids)


def thread_hijack(mail, conn):
    if not _REPLY_RE.match(mail.subject):
        return False
    refs = MESSAGE_ID_RE.findall(" ".join(mail.header_all("In-Reply-To") + mail.header_all("References")))
    if not refs:
        return True
    if not mail.account_id or not _has_sent_index(conn, mail.account_id):
        return False
    refs = list(dict.fromkeys(refs))[-50:]
    return not (_sent_known(conn, mail.account_id, refs) or _received_known(conn, mail.account_id, refs))


def enrich(ctx, mail):
    bounce = is_bounce(mail)
    if not bounce and not _REPLY_RE.match(mail.subject):
        return {"is_bounce": False}
    with database.db_connection() as conn:
        return {
            "is_bounce": bounce,
            "backscatter": bounce and backscatter(mail, conn),
            "thread_hijack": not bounce and thread_hijack(mail, conn),
        }
