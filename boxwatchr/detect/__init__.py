"""Extra facts about a message for the rules: sender history and trusted
contacts, lookalikes, authentication results, domain age, attachment
checks, origin, language, bounces and the optional OCR and LLM checks.

enrich(ctx) returns every field of FIELDS, with a neutral default where a
check is off or failed. It never raises, and the little it caches is
locked, so watcher threads can call it at the same time. The network
lookups of one message get common.DEADLINE seconds together.
"""

import time

from boxwatchr.detect import attachments, authres, bounce, common, geo, impersonation, lang, llm, nrd, ocr, senders
from boxwatchr.detect.common import Mail, warn_once

# (name, kind, label); kind is text, bool or number.
FIELDS = [
    ("sender_first_seen_days", "number", "Days since the sender was first seen"),
    ("sender_message_count", "number", "Messages seen from the sender"),
    ("sender_is_new", "bool", "Sender is new"),
    ("sender_in_contacts", "bool", "Sender is a trusted contact"),
    ("sender_lookalike_of_contact", "text", "Sender looks like contact"),
    ("display_name_impersonates_contact", "text", "Display name imitates contact"),
    ("display_name_impersonates_own", "bool", "Display name imitates own domain"),
    ("domain_lookalike_of_own", "bool", "Sender domain looks like own domain"),
    ("domain_age_days", "number", "Sender domain age in days"),
    ("domain_is_new", "bool", "Sender domain is new (under 30 days)"),
    ("auth_spf", "text", "SPF result"),
    ("auth_dkim", "text", "DKIM result"),
    ("auth_dmarc", "text", "DMARC result"),
    ("own_domain_unauthenticated", "bool", "Own domain without authentication"),
    ("sending_country", "text", "Sending country"),
    ("sending_asn", "text", "Sending AS"),
    ("language", "text", "Language"),
    ("html_smuggling", "bool", "HTML smuggling"),
    ("qr_code_url", "text", "QR code URL"),
    ("qr_code_host", "text", "QR code host"),
    ("encrypted_archive", "bool", "Encrypted archive attached"),
    ("archive_password_in_body", "bool", "Archive password in the text"),
    ("archive_scan_result", "text", "Archive scan result"),
    ("attachment_hash_verdict", "text", "Attachment hash verdict"),
    ("is_bounce", "bool", "Is a bounce"),
    ("backscatter", "bool", "Backscatter"),
    ("thread_hijack", "bool", "Reply to an unknown thread"),
    ("ocr_text_hit", "text", "Scam text in images"),
    ("llm_verdict", "text", "LLM verdict"),
    ("llm_reason", "text", "LLM reason"),
]

DEFAULTS = {
    "sender_first_seen_days": -1, "sender_message_count": 0, "sender_is_new": False, "sender_in_contacts": False,
    "sender_lookalike_of_contact": "", "display_name_impersonates_contact": "",
    "display_name_impersonates_own": False, "domain_lookalike_of_own": False,
    "domain_age_days": -1, "domain_is_new": False,
    "auth_spf": "unknown", "auth_dkim": "unknown", "auth_dmarc": "unknown", "own_domain_unauthenticated": False,
    "sending_country": "", "sending_asn": "", "language": "",
    "html_smuggling": False, "qr_code_url": "", "qr_code_host": "", "encrypted_archive": False,
    "archive_password_in_body": False, "archive_scan_result": "unknown", "attachment_hash_verdict": "unknown",
    "is_bounce": False, "backscatter": False, "thread_hijack": False,
    "ocr_text_hit": "", "llm_verdict": "", "llm_reason": "",
}

# Cheap local checks first; the ones that may wait on the network last.
_STEPS = (
    ("senders", senders.enrich),
    ("impersonation", impersonation.enrich),
    ("authres", authres.enrich),
    ("lang", lang.enrich),
    ("bounce", bounce.enrich),
    ("attachments", attachments.enrich),
    ("geo", geo.enrich),
    ("nrd", nrd.enrich),
    ("ocr", ocr.enrich),
    ("llm", llm.enrich),
)
_KINDS = {"text": str, "bool": bool, "number": int}
_KIND_OF = {name: kind for name, kind, _label in FIELDS}


def rule_fields():
    """[(name, kind, label)] of every field enrich returns."""
    return list(FIELDS)


def enrich(ctx):
    result = dict(DEFAULTS)
    ctx = ctx if isinstance(ctx, dict) else {}
    try:
        mail = Mail(ctx)
    except Exception as e:
        warn_once("parse", "Could not read the message for the detection checks: %s", e)
        return result
    common.set_deadline(time.monotonic() + common.DEADLINE)
    try:
        for name, step in _STEPS:
            try:
                for key, value in step(ctx, mail).items():
                    if key in result:
                        result[key] = _KINDS[_KIND_OF[key]](value)
            except Exception as e:
                warn_once(name, "Detection check %s failed: %s", name, e)
    finally:
        common.set_deadline(None)
    return result

