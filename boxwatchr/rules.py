import os
import re
import json
import threading
from email import message_from_string
from email.header import decode_header, make_header
from email.utils import parseaddr
import tldextract
from boxwatchr import config, database
from boxwatchr.logger import get_logger

# Bundled suffix list only: no network fetch, ever.
_tldextract = tldextract.TLDExtract(
    cache_dir=os.path.join(config.DATA_DIR, "tldextract"),
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)

logger = get_logger("boxwatchr.rules")

_rules = {}  # {account_id: [rule_dicts]}
_missing_destinations = {}  # {account_id: set of move destinations not on the server}
_rules_lock = threading.Lock()
_reload_lock = threading.Lock()

# "keep" leaves the message where it is and ends the actions, like a move.
TERMINAL_ACTIONS = {"move", "keep"}

_OPPOSITE_ACTIONS = {
    "mark_read": "mark_unread", "mark_unread": "mark_read",
    "flag": "unflag", "unflag": "flag",
    "learn_spam": "learn_ham", "learn_ham": "learn_spam",
    "move": "keep", "keep": "move",
}

# In the order the rule form lists them.
TEXT_OPERATORS = ("equals", "not_equals", "contains", "not_contains", "contains_any", "not_contains_any", "is_empty")
# The value of these is a list: "a|b|c".
LIST_OPERATORS = ("contains_any", "not_contains_any")
NUMERIC_OPERATORS = ("greater_than", "less_than", "greater_than_or_equal", "less_than_or_equal")

_TEXT_OPERATORS = set(TEXT_OPERATORS)
_NEGATED_OPERATORS = {"not_equals", "not_contains", "not_contains_any"}
_NORMALIZED_FIELDS = {
    "sender_local", "sender_domain_name", "sender_domain_root",
    "recipient_local", "recipient_domain_name", "recipient_domain_root"
}
_NUMERIC_OPERATORS = set(NUMERIC_OPERATORS)
# List items are whole values here, so "js" does not match a .json attachment.
_EXACT_ITEM_FIELDS = {"rspamd_symbol", "attachment_extension", "rspamd_action"}

# Fixed header shortcuts users get in the UI dropdown. The arbitrary
# header:<Name> form is also accepted so power users can target any header.
_HEADER_SHORTCUTS = {
    "header_from": "from",
    "header_reply_to": "reply-to",
    "header_list_id": "list-id",
    "header_list_unsubscribe": "list-unsubscribe",
    "header_return_path": "return-path",
    "header_authentication_results": "authentication-results",
    "header_received": "received",
}

_HEADER_NAME_RE = re.compile(r"^header:[A-Za-z0-9_-]+$")

# The fields boxwatchr.detect adds, used when that package can't be loaded.
DETECT_FIELDS_FALLBACK = (
    ("sender_first_seen_days", "number", "Days since the sender was first seen"),
    ("sender_message_count", "number", "Messages seen from the sender"),
    ("sender_is_new", "bool", "Sender is new"),
    ("sender_in_contacts", "bool", "Sender is a contact"),
    ("sender_lookalike_of_contact", "text", "Sender looks like contact"),
    ("display_name_impersonates_contact", "text", "Display name impersonates contact"),
    ("display_name_impersonates_own", "bool", "Display name impersonates you"),
    ("domain_lookalike_of_own", "bool", "Domain looks like your own"),
    ("domain_age_days", "number", "Domain age in days"),
    ("domain_is_new", "bool", "Domain is newly registered"),
    ("auth_spf", "text", "SPF result"),
    ("auth_dkim", "text", "DKIM result"),
    ("auth_dmarc", "text", "DMARC result"),
    ("own_domain_unauthenticated", "bool", "Own domain without authentication"),
    ("sending_country", "text", "Sending country"),
    ("sending_asn", "text", "Sending network (ASN)"),
    ("language", "text", "Language"),
    ("html_smuggling", "bool", "HTML smuggling"),
    ("qr_code_url", "text", "QR code link"),
    ("qr_code_host", "text", "QR code link host"),
    ("encrypted_archive", "bool", "Encrypted archive attached"),
    ("archive_password_in_body", "bool", "Archive password in the body"),
    ("archive_scan_result", "text", "Archive scan result"),
    ("attachment_hash_verdict", "text", "Attachment hash verdict"),
    ("is_bounce", "bool", "Is a bounce"),
    ("backscatter", "bool", "Is backscatter"),
    ("thread_hijack", "bool", "Looks like a hijacked thread"),
    ("ocr_text_hit", "text", "Text found in images"),
    ("llm_verdict", "text", "LLM verdict"),
    ("llm_reason", "text", "LLM reason"),
)
FIELD_KINDS = ("text", "bool", "number")
_detect_fields = None
_detect_lock = threading.Lock()


def _field_map(fields):
    """{name: (kind, label)} from (name, kind, label) tuples or dicts."""
    result = {}
    for entry in fields or ():
        if isinstance(entry, dict):
            name, kind, label = entry.get("name"), entry.get("kind"), entry.get("label")
        else:
            name, kind, label = (tuple(entry) + (None, None))[:3]
        if isinstance(name, str) and kind in FIELD_KINDS:
            result[name] = (kind, label or name)
    return result


def detect_fields():
    """{name: (kind, label)} of the rule fields the detection package fills
    in. Loaded once; the fallback list when the package is missing or broken."""
    global _detect_fields
    with _detect_lock:
        if _detect_fields is None:
            fields = None
            try:
                from boxwatchr import detect
                fields = _field_map(detect.rule_fields())
            except Exception as e:
                logger.warning("Detection fields not available (%s), using the built-in list", e)
            _detect_fields = fields or _field_map(DETECT_FIELDS_FALLBACK)
        return _detect_fields

def _is_header_field(field):
    return field in _HEADER_SHORTCUTS or _HEADER_NAME_RE.match(field) is not None

def _header_lookup_name(field):
    if field in _HEADER_SHORTCUTS:
        return _HEADER_SHORTCUTS[field]
    return field.split(":", 1)[1].lower()

def split_items(value):
    """The items of a contains_any / not_contains_any value, trimmed and lowercased."""
    return [item.strip().lower() for item in str(value or "").split("|") if item.strip()]

def load_rules(account_id=None):
    # A slow earlier reload must never publish over a later committed change.
    with _reload_lock:
        return _load_rules(account_id)

def _load_rules(account_id):
    if account_id is None:
        account_id = config.ACCOUNT_ID

    try:
        rows = database.get_rules(account_id)
    except Exception as e:
        logger.error("Could not load rules for account %s, keeping the previous set: %s", account_id, e)
        raise

    validated = []
    for row in rows:
        if not row["enabled"]:
            continue
        try:
            conditions = json.loads(row["conditions"] or "[]")
            actions = json.loads(row["actions"] or "[]")
        except (TypeError, ValueError) as e:
            logger.warning("Rule '%s' has unreadable conditions or actions and will be skipped: %s", row["name"], e)
            continue
        rule_dict = {
            "name": row["name"],
            "match": row["match"],
            "conditions": conditions,
            "actions": actions,
            "continue_processing": bool(row["continue_processing"]),
        }
        result = validate_rule(rule_dict)
        if result:
            result["id"] = row["id"]
            result["preset_id"] = row["preset_id"]
            result["shadow"] = bool(row["shadow"]) if "shadow" in row.keys() else False
            validated.append(result)

    with _rules_lock:
        _rules[account_id] = validated

    return validated

def get_rules(account_id):
    with _rules_lock:
        return list(_rules.get(account_id, []))

def set_missing_destinations(account_id, destinations):
    with _rules_lock:
        _missing_destinations[account_id] = set(destinations)

def refresh_missing_destinations(account_id, folder_names):
    """Work out which move destinations of the loaded rules don't exist on
    the server. Rules moving there are skipped until the folder shows up."""
    folder_set = set(folder_names)
    missing = sorted({
        action["destination"]
        for rule in get_rules(account_id)
        for action in rule["actions"]
        if action["type"] == "move" and action["destination"] not in folder_set
    })
    set_missing_destinations(account_id, missing)
    return missing

def validate_rule(rule):
    if not isinstance(rule, dict):
        logger.warning("A rule is not an object and will be skipped")
        return None

    name = rule.get("name", "")
    if not isinstance(name, str) or not name.strip():
        logger.warning("A rule is missing a name and will be skipped")
        return None
    name = name.strip()

    if not isinstance(rule.get("conditions"), list) or not rule["conditions"]:
        logger.warning("Rule '%s' has no conditions and will be skipped", name)
        return None

    if not isinstance(rule.get("actions"), list) or not rule["actions"]:
        logger.warning("Rule '%s' has no actions and will be skipped", name)
        return None

    match = rule.get("match", "all")
    match = match.lower().strip() if isinstance(match, str) else ""
    if match not in ("all", "any"):
        logger.warning("Rule '%s' has invalid match value '%s', defaulting to 'all'", name, match)
        match = "all"

    valid_fields = {
        "sender", "sender_local", "sender_domain", "sender_domain_name",
        "sender_domain_root", "sender_domain_tld",
        "recipient", "recipient_local", "recipient_domain", "recipient_domain_name",
        "recipient_domain_root", "recipient_domain_tld",
        "sender_display_name", "subject", "raw_headers",
        "attachment_name", "attachment_extension", "attachment_content_type",
        "rspamd_score", "rspamd_action", "rspamd_symbol",
        "sender_in_allowlist", "sender_in_blocklist",
        "sender_domain_in_allowlist", "sender_domain_in_blocklist",
    }
    valid_fields.update(_HEADER_SHORTCUTS.keys())
    bool_fields = {
        "sender_in_allowlist", "sender_in_blocklist",
        "sender_domain_in_allowlist", "sender_domain_in_blocklist",
    }
    extra = detect_fields()
    valid_fields.update(extra)
    bool_fields.update(name for name, (kind, _label) in extra.items() if kind == "bool")
    number_fields = {"rspamd_score"} | {name for name, (kind, _label) in extra.items() if kind == "number"}

    valid_actions = {"move", "keep", "mark_read", "mark_unread", "flag", "unflag", "learn_spam", "learn_ham"}
    contradictory_pairs = [{"mark_read", "mark_unread"}, {"flag", "unflag"}, {"learn_spam", "learn_ham"}]

    validated_conditions = []
    for i, condition in enumerate(rule["conditions"]):
        if not isinstance(condition, dict):
            logger.warning("Rule '%s' condition %s is not an object and will be skipped", name, i + 1)
            return None
        field = condition.get("field", "")
        operator = condition.get("operator", "")
        field = field.strip() if isinstance(field, str) else ""
        operator = operator.strip() if isinstance(operator, str) else ""
        value = condition.get("value", "")
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif isinstance(value, (int, float)):
            value = str(value)
        elif value is None:
            value = ""
        elif not isinstance(value, str):
            logger.warning("Rule '%s' condition %s has a value of an unsupported type and will be skipped", name, i + 1)
            return None

        if not field:
            logger.warning("Rule '%s' condition %s is missing a field and will be skipped", name, i + 1)
            return None

        if not operator:
            logger.warning("Rule '%s' condition %s is missing an operator and will be skipped", name, i + 1)
            return None

        if field not in valid_fields and not _is_header_field(field):
            logger.warning("Rule '%s' condition %s has unknown field '%s' and will be skipped", name, i + 1, field)
            return None

        if field in number_fields:
            if operator not in _NUMERIC_OPERATORS:
                logger.warning(
                    "Rule '%s' condition %s: %s requires a numeric operator (got '%s') and will be skipped",
                    name, i + 1, field, operator
                )
                return None
            try:
                float(value)
            except (ValueError, TypeError):
                logger.warning(
                    "Rule '%s' condition %s: %s value must be a number (got %r) and will be skipped",
                    name, i + 1, field, value
                )
                return None
        elif field in bool_fields:
            if operator != "equals":
                logger.warning(
                    "Rule '%s' condition %s: %s requires the equals operator and will be skipped",
                    name, i + 1, field
                )
                return None
            if str(value).lower() not in ("true", "false"):
                logger.warning(
                    "Rule '%s' condition %s: %s value must be true or false and will be skipped",
                    name, i + 1, field
                )
                return None
        else:
            if operator not in _TEXT_OPERATORS:
                logger.warning(
                    "Rule '%s' condition %s has unknown operator '%s' and will be skipped",
                    name, i + 1, operator
                )
                return None

            if value == "" or value is None:
                logger.warning("Rule '%s' condition %s is missing a value and will be skipped", name, i + 1)
                return None

            if operator == "is_empty" and str(value).lower() not in ("true", "false"):
                logger.warning(
                    "Rule '%s' condition %s uses is_empty but value must be true or false and will be skipped",
                    name, i + 1
                )
                return None

            items = split_items(value) if operator in LIST_OPERATORS else [value]
            if not items:
                logger.warning(
                    "Rule '%s' condition %s: %s needs at least one item (a|b|c) and will be skipped",
                    name, i + 1, operator
                )
                return None

            # These fields are compared with punctuation stripped, so a value
            # like "." would match everything (or nothing).
            if field in _NORMALIZED_FIELDS and operator != "is_empty" and not all(_normalize(item) for item in items):
                logger.warning(
                    "Rule '%s' condition %s: value %r has no letters or digits to compare against %s and will be skipped",
                    name, i + 1, value, field
                )
                return None

        validated_conditions.append({
            "field": field,
            "operator": operator,
            "value": str(value)
        })

    validated_actions = []
    for i, action in enumerate(rule["actions"]):
        if not isinstance(action, dict):
            logger.warning("Rule '%s' action %s is not an object and will be skipped", name, i + 1)
            continue
        action_type = action.get("type", "")
        action_type = action_type.strip() if isinstance(action_type, str) else ""

        if not action_type:
            logger.warning("Rule '%s' action %s is missing a type and will be skipped", name, i + 1)
            continue

        if action_type not in valid_actions:
            logger.warning("Rule '%s' action %s has unknown type '%s' and will be skipped", name, i + 1, action_type)
            continue

        if action_type == "move":
            destination = action.get("destination", "")
            destination = destination.strip() if isinstance(destination, str) else ""
            if not destination:
                logger.warning("Rule '%s' action %s is a move but has no destination and will be skipped", name, i + 1)
                continue
            validated_actions.append({"type": "move", "destination": destination})
            continue

        validated_actions.append({"type": action_type})

    if not validated_actions:
        logger.warning("Rule '%s' has no valid actions after validation and will be skipped", name)
        return None

    seen_types = set()
    for action in validated_actions:
        action_type = action["type"]
        if action_type in seen_types:
            logger.warning("Rule '%s' has duplicate action type '%s' and will be skipped", name, action_type)
            return None
        seen_types.add(action_type)

    terminal_count = sum(1 for a in validated_actions if a["type"] in TERMINAL_ACTIONS)
    if terminal_count > 1:
        logger.warning(
            "Rule '%s' has more than one terminal action (%s) and will be skipped",
            name, "/".join(sorted(TERMINAL_ACTIONS))
        )
        return None

    action_types = {a["type"] for a in validated_actions}
    for pair in contradictory_pairs:
        if pair.issubset(action_types):
            logger.warning(
                "Rule '%s' has contradictory actions %s and will be skipped",
                name, " and ".join(sorted(pair))
            )
            return None

    return {
        "name": name,
        "match": match,
        "conditions": validated_conditions,
        "actions": validated_actions,
        "continue_processing": bool(rule.get("continue_processing", False)),
    }

def _extract_fields(email):
    def strip_display_name(address):
        address = address.strip()
        if "<" in address and ">" in address:
            start = address.index("<") + 1
            end = address.index(">")
            return address[start:end].strip()
        return address

    def split_address(address):
        address = strip_display_name(address).lower()
        if "@" not in address:
            return {
                "full": address,
                "local": address,
                "domain": "",
                "domain_name": "",
                "domain_root": "",
                "tld": ""
            }
        local, domain = address.split("@", 1)
        extracted = _tldextract(domain)
        domain_root = extracted.domain
        tld = extracted.suffix
        domain_name = "%s.%s" % (extracted.subdomain, extracted.domain) if extracted.subdomain else extracted.domain

        return {
            "full": address,
            "local": local,
            "domain": domain,
            "domain_name": domain_name,
            "domain_root": domain_root,
            "tld": tld
        }

    sender = email.get("sender", "")
    subject = email.get("subject", "")
    recipients = email.get("recipients", [])
    raw_headers = email.get("raw_headers", "")
    raw_attachments = email.get("attachments", [])

    sender_parts = split_address(sender)
    recipient_parts = [split_address(r) for r in recipients]
    attachment_parts = [
        {
            "name": a.get("name", "").lower(),
            "extension": a.get("extension", "").lower(),
            "content_type": a.get("content_type", "").lower(),
        }
        for a in raw_attachments
    ]

    raw_headers_map = email.get("headers") or {}
    headers_map = {k.lower(): (v or "").lower() for k, v in raw_headers_map.items()}
    display_name = email.get("sender_display_name")
    if display_name is None:
        display_name = sender_display_name(raw_headers)

    return {
        "sender": sender_parts["full"],
        "sender_display_name": display_name.lower(),
        "sender_local": sender_parts["local"],
        "sender_domain": sender_parts["domain"],
        "sender_domain_name": sender_parts["domain_name"],
        "sender_domain_root": sender_parts["domain_root"],
        "sender_domain_tld": sender_parts["tld"],
        "recipients": recipient_parts,
        "subject": subject.lower(),
        "raw_headers": raw_headers.lower(),
        "attachments": attachment_parts,
        "headers": headers_map,
    }

def _match_condition(condition, fields, rule_name):
    field = condition["field"]
    operator = condition["operator"]
    value = condition["value"]

    if field in ("sender_in_allowlist", "sender_in_blocklist",
                 "sender_domain_in_allowlist", "sender_domain_in_blocklist"):
        match_flags = fields.get("list_flags") or {}
        present = bool(match_flags.get(field))
        want = str(value).lower() == "true"
        result = present == want
        logger.debug(
            "Rule '%s': condition field=%s value=%r present=%s => %s",
            rule_name, field, value, present, result
        )
        return result

    if field == "rspamd_action":
        action = (fields.get("rspamd_action") or "").lower()
        result = _apply_operator(operator, action, value.lower(), field, rule_name)
        logger.debug(
            "Rule '%s': condition field=rspamd_action operator=%s value=%r action=%r => %s",
            rule_name, operator, value, action, result
        )
        return result

    if field == "rspamd_symbol":
        symbols = [str(s).upper() for s in (fields.get("rspamd_symbols") or [])]
        target = value.strip().upper()
        present = target in symbols
        if operator in ("equals", "contains"):
            result = present
        elif operator in ("not_equals", "not_contains"):
            result = not present
        elif operator in LIST_OPERATORS:
            hit = any(item.upper() in symbols for item in split_items(value))
            result = hit if operator == "contains_any" else not hit
        elif operator == "is_empty":
            empty = len(symbols) == 0
            result = empty if value.lower() == "true" else not empty
        else:
            logger.warning(
                "Rule '%s': rspamd_symbol does not support operator '%s', skipping",
                rule_name, operator
            )
            return False
        logger.debug(
            "Rule '%s': condition field=rspamd_symbol operator=%s value=%r symbols=%s => %s",
            rule_name, operator, value, symbols, result
        )
        return result

    if field in detect_fields():
        return _match_extra(condition, detect_fields()[field][0], (fields.get("extra") or {}).get(field), rule_name)

    if _is_header_field(field):
        header_name = _header_lookup_name(field)
        header_value = (fields.get("headers") or {}).get(header_name, "")
        result = _apply_operator(operator, header_value, value.lower(), field, rule_name)
        logger.debug(
            "Rule '%s': condition field=%s (%s) operator=%s value=%r header=%r => %s",
            rule_name, field, header_name, operator, value, header_value, result
        )
        return result

    if field == "rspamd_score":
        score = fields.get("rspamd_score")
        if score is None:
            logger.debug(
                "Rule '%s': rspamd_score condition skipped, score not available",
                rule_name
            )
            return False
        try:
            threshold = float(value)
            score_float = float(score)
        except (ValueError, TypeError):
            return False
        result = _compare(operator, score_float, threshold)
        logger.debug(
            "Rule '%s': condition field=rspamd_score operator=%s value=%s score=%.2f => %s",
            rule_name, operator, threshold, score_float, result
        )
        return result

    value = value.lower()

    if field.startswith("recipient"):
        recipient_key = {
            "recipient": "full",
            "recipient_local": "local",
            "recipient_domain": "domain",
            "recipient_domain_name": "domain_name",
            "recipient_domain_root": "domain_root",
            "recipient_domain_tld": "tld"
        }.get(field)

        if not fields["recipients"]:
            result = _apply_operator(operator, "", value, field, rule_name)
            logger.debug("Rule '%s': condition field=%s operator=%s value=%r => %s (no recipients)", rule_name, field, operator, value, result)
            return result

        # "not_contains x" means no recipient contains x, so negated
        # operators must hold for every recipient, positive ones for any.
        check = all if operator in _NEGATED_OPERATORS else any
        result = check(
            _apply_operator(operator, r.get(recipient_key, ""), value, field, rule_name)
            for r in fields["recipients"]
        )
        logger.debug("Rule '%s': condition field=%s operator=%s value=%r => %s (checked %s recipient(s))", rule_name, field, operator, value, result, len(fields["recipients"]))
        return result

    if field.startswith("attachment"):
        attachment_key = {
            "attachment_name": "name",
            "attachment_extension": "extension",
            "attachment_content_type": "content_type",
        }.get(field)

        if not fields["attachments"]:
            result = _apply_operator(operator, "", value, field, rule_name)
            logger.debug("Rule '%s': condition field=%s operator=%s value=%r => %s (no attachments)", rule_name, field, operator, value, result)
            return result

        check = all if operator in _NEGATED_OPERATORS else any
        result = check(
            _apply_operator(operator, a.get(attachment_key, ""), value, field, rule_name)
            for a in fields["attachments"]
        )
        logger.debug("Rule '%s': condition field=%s operator=%s value=%r => %s (checked %s attachment(s))", rule_name, field, operator, value, result, len(fields["attachments"]))
        return result

    field_value = fields.get(field, "")
    result = _apply_operator(operator, field_value, value, field, rule_name)
    logger.debug("Rule '%s': condition field=%s operator=%s value=%r field_value=%r => %s", rule_name, field, operator, value, field_value, result)
    return result

def _compare(operator, number, threshold):
    if operator == "greater_than":
        return number > threshold
    if operator == "less_than":
        return number < threshold
    if operator == "greater_than_or_equal":
        return number >= threshold
    if operator == "less_than_or_equal":
        return number <= threshold
    return False

def _match_extra(condition, kind, found, rule_name):
    """A condition on a detection field. A missing value never matches a
    number and counts as false or "" otherwise; negative numbers mean the
    value is unknown."""
    field, operator, value = condition["field"], condition["operator"], condition["value"]
    if kind == "bool":
        result = (bool(found) and str(found).lower() not in ("false", "0")) == (value.lower() == "true")
    elif kind == "number":
        try:
            number = float(found)
            result = number >= 0 and _compare(operator, number, float(value))
        except (TypeError, ValueError):
            result = False
    elif isinstance(found, (list, tuple)):
        items = [str(item).lower() for item in found]
        check = all if operator in _NEGATED_OPERATORS else any
        result = check(_apply_operator(operator, item, value.lower(), field, rule_name) for item in items) \
            if items else _apply_operator(operator, "", value.lower(), field, rule_name)
    else:
        text = "" if found is None else str(found).lower()
        result = _apply_operator(operator, text, value.lower(), field, rule_name)
    logger.debug("Rule '%s': condition field=%s operator=%s value=%r found=%r => %s",
                 rule_name, field, operator, value, found, result)
    return result

def _normalize(value):
    return re.sub(r"[^a-z0-9]", "", value.lower())

def _short_item_re(item):
    """Bounds only at the word characters, so "re:" still hits "re:hello"."""
    return re.compile("%s%s%s" % (r"(?<!\w)" if re.match(r"\w", item) else "", re.escape(item),
                                  r"(?!\w)" if re.search(r"\w$", item) else ""))

def _apply_operator(operator, field_value, value, field_name, rule_name):
    if operator == "is_empty":
        is_empty = field_value == ""
        return is_empty if value == "true" else not is_empty

    if operator in LIST_OPERATORS:
        items = split_items(value)
        if field_name in _EXACT_ITEM_FIELDS:
            hit = field_value in items
        elif field_name in _NORMALIZED_FIELDS:
            normalized_field = _normalize(field_value)
            hit = any(_normalize(item) in normalized_field for item in items)
        elif field_name == "subject":
            # Short subject words match whole words only, so "ups" does not hit "Backups".
            hit = any(_short_item_re(item).search(field_value) if len(item) <= 4
                      else item in field_value for item in items)
        else:
            hit = any(item in field_value for item in items)
        return hit if operator == "contains_any" else not hit

    if field_name in _NORMALIZED_FIELDS:
        normalized_field = _normalize(field_value)
        normalized_value = _normalize(value)

        if operator == "equals":
            result = normalized_field == normalized_value
            if result and normalized_field != field_value.lower():
                logger.debug(
                    "Rule matched because '%s' normalized to '%s' matches '%s'",
                    field_value, normalized_field, value
                )
            return result

        if operator == "not_equals":
            return normalized_field != normalized_value

        if operator == "contains":
            result = normalized_value in normalized_field
            if result and normalized_field != field_value.lower():
                logger.debug(
                    "Rule matched because '%s' normalized to '%s' contains '%s'",
                    field_value, normalized_field, value
                )
            return result

        if operator == "not_contains":
            return normalized_value not in normalized_field

    if operator == "equals":
        return field_value == value
    if operator == "not_equals":
        return field_value != value
    if operator == "contains":
        return value in field_value
    if operator == "not_contains":
        return value not in field_value

    logger.warning("Unknown operator %r in rule '%s' field %s - condition will not match", operator, rule_name, field_name)
    return False

def check_rule(rule, email_data, spam_score=None, rspamd_action=None, rspamd_symbols=None,
               list_flags=None, email_id=None, extra_fields=None):
    extra = {"email_id": email_id}
    fields = _extract_fields(email_data)
    fields["rspamd_score"] = spam_score
    fields["rspamd_action"] = rspamd_action
    fields["rspamd_symbols"] = list(rspamd_symbols or [])
    fields["list_flags"] = dict(list_flags or {})
    fields["extra"] = dict(extra_fields or {})
    conditions = rule["conditions"]
    results = [_match_condition(c, fields, rule["name"]) for c in conditions]
    logger.debug(
        "check_rule '%s' (match=%s): condition results=%s => %s",
        rule["name"], rule["match"], results,
        any(results) if rule["match"] == "any" else all(results),
        extra=extra
    )
    if rule["match"] == "any":
        return any(results)
    return all(results)

def evaluate(email, spam_score=None, rspamd_action=None, rspamd_symbols=None,
             list_flags=None, email_id=None, account_id=None, extra_fields=None, skip_shadow=False):
    """Return the matched rules in order. Evaluation stops at the first
    match without continue_processing. Empty list when nothing matched.
    extra_fields holds the detection fields (detect.enrich); skip_shadow
    leaves out the rules in shadow mode, as if they did not exist."""
    extra = {"email_id": email_id}
    with _rules_lock:
        if account_id not in _rules:
            logger.warning("No rules loaded for account %s, skipping rule evaluation", account_id, extra=extra)
            return []
        rules = list(_rules[account_id])
        missing = set(_missing_destinations.get(account_id, ()))

    fields = _extract_fields(email)
    fields["rspamd_score"] = spam_score
    fields["rspamd_action"] = rspamd_action
    fields["rspamd_symbols"] = list(rspamd_symbols or [])
    fields["list_flags"] = dict(list_flags or {})
    fields["extra"] = dict(extra_fields or {})
    logger.debug(
        "Evaluating rules for email from %s (subject=%r)",
        fields.get("sender", "unknown"), email.get("subject", ""),
        extra=extra
    )
    logger.debug("Checking %s rule(s)", len(rules), extra=extra)

    matched = []
    for rule in rules:
        if skip_shadow and rule.get("shadow"):
            continue
        conditions = rule["conditions"]
        match_type = rule["match"]

        results = [_match_condition(c, fields, rule["name"]) for c in conditions]

        is_match = False
        if match_type == "all" and all(results):
            is_match = True
        elif match_type == "any" and any(results):
            is_match = True

        if is_match:
            logger.info("Email matched rule '%s' (match=%s, %s/%s conditions met)", rule["name"], match_type, sum(results), len(results), extra=extra)
            gone = next((a["destination"] for a in rule["actions"] if a["type"] == "move" and a["destination"] in missing), None)
            if gone is not None:
                # Skipping the rule would let a later catch-all act on mail this rule meant to file elsewhere.
                logger.warning("Rule '%s' matched but its move destination '%s' is missing on the server; leaving the message in place",
                               rule["name"], gone, extra=extra)
                break
            matched.append(rule)
            if not rule.get("continue_processing", False):
                break
            logger.debug("Rule '%s' has continue_processing=True, continuing evaluation", rule["name"], extra=extra)
        else:
            logger.debug("Rule '%s' did not match (match=%s, results=%s)", rule["name"], match_type, results, extra=extra)

    if not matched:
        logger.debug("Email did not match any rules", extra=extra)
    return matched

def merge_actions(matched_rules):
    """Combine the actions of all matched rules. Later rules win: a later
    move or keep replaces an earlier move or keep, a later mark_read cancels
    an earlier mark_unread, and so on. Non-terminal actions come first."""
    merged = {}
    for rule in matched_rules or []:
        for action in rule["actions"]:
            merged.pop(_OPPOSITE_ACTIONS.get(action["type"]), None)
            merged[action["type"]] = dict(action)
    actions = list(merged.values())
    return [a for a in actions if a["type"] not in TERMINAL_ACTIONS] + \
           [a for a in actions if a["type"] in TERMINAL_ACTIONS]

def summarize_matches(matched_rules):
    """Shape stored in emails.rule_matched. "name"/"id" point at the rule
    whose move was used (or the last match), "matched" lists every match."""
    if not matched_rules:
        return None
    primary = matched_rules[-1]
    for rule in reversed(matched_rules):
        if any(a["type"] in TERMINAL_ACTIONS for a in rule["actions"]):
            primary = rule
            break
    return {
        "name": primary["name"],
        "id": primary.get("id"),
        "matched": [r["name"] for r in matched_rules],
    }

def decode_header_value(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value

def header_block(raw_message):
    """Header block as text, cut on the raw bytes. Decoding the whole block
    joins its lines; parse_headers decodes each value on its own."""
    if isinstance(raw_message, str):
        raw_message = raw_message.encode("utf-8", errors="replace")
    ends = [i for i in (raw_message.find(b"\r\n\r\n"), raw_message.find(b"\n\n")) if i >= 0]
    block = raw_message[:min(ends)] if ends else raw_message
    return block.decode("utf-8", errors="replace")

def sender_display_name(raw_headers):
    """Display name of the first From header of a raw header block, or "".
    The address is split off before the name is decoded, so an encoded name
    such as "boss@example.org" or "Mueller, Hans" stays the name. When the
    header does not parse, the text before the last "<" is the name."""
    try:
        value = message_from_string(raw_headers or "").get("From")
    except Exception:
        return ""
    value = str(value or "").strip()
    name = parseaddr(value)[0]
    if not name and "<" in value:
        name = value[:value.rindex("<")].strip().strip('"').strip()
    return decode_header_value(name).strip()

def envelope_fields(envelope):
    """Return (sender, subject, date_received, recipients) from an IMAP ENVELOPE."""
    if envelope is None:
        return "", "", "", []

    sender = ""
    if envelope.from_:
        addr = envelope.from_[0]
        mailbox = decode_header_value(addr.mailbox) if addr.mailbox else ""
        host = decode_header_value(addr.host) if addr.host else ""
        sender = "%s@%s" % (mailbox, host) if host else mailbox

    subject = decode_header_value(envelope.subject)

    date_received = ""
    if envelope.date:
        date_received = envelope.date.strftime("%Y-%m-%d %H:%M:%S")

    recipients = []
    for addr_list in (envelope.to, envelope.cc):
        if addr_list:
            for addr in addr_list:
                mailbox = decode_header_value(addr.mailbox) if addr.mailbox else ""
                host = decode_header_value(addr.host) if addr.host else ""
                if mailbox and host:
                    recipients.append("%s@%s" % (mailbox, host))
    return sender, subject, date_received, recipients

def parse_headers(raw_headers):
    # Names are case-insensitive. Repeated headers are joined with newlines
    # so one condition can match any of them.
    if not raw_headers:
        return {}
    headers = {}
    try:
        msg = message_from_string(raw_headers)
        for name, value in msg.items():
            decoded = decode_header_value(value)
            key = name.lower()
            if key in headers:
                headers[key] = headers[key] + "\n" + decoded
            else:
                headers[key] = decoded
    except Exception as e:
        logger.warning("Could not parse headers: %s", e)
    return headers

def domain_candidates(domain):
    # a.b.example.com -> a.b.example.com, b.example.com, example.com, com
    parts = [p for p in domain.split(".") if p]
    return [".".join(parts[i:]) for i in range(len(parts))]

def account_list_flags(account_id, sender_lc, candidates):
    """The four allow / block flags from one account's own lists."""
    flags = {
        "sender_in_allowlist": False,
        "sender_in_blocklist": False,
        "sender_domain_in_allowlist": False,
        "sender_domain_in_blocklist": False,
    }
    try:
        lists = database.get_account_lists(account_id)
    except Exception as e:
        logger.warning("Could not load lists for account %s: %s", account_id, e)
        return flags
    if sender_lc:
        flags["sender_in_allowlist"] = sender_lc in set(lists.get("allow_sender", []))
        flags["sender_in_blocklist"] = sender_lc in set(lists.get("block_sender", []))
    allow_domains = set(lists.get("allow_domain", []))
    block_domains = set(lists.get("block_domain", []))
    flags["sender_domain_in_allowlist"] = any(c in allow_domains for c in candidates)
    flags["sender_domain_in_blocklist"] = any(c in block_domains for c in candidates)
    return flags

def build_list_flags(account_id, sender):
    """Match the sender against the per-account allow / block lists and the
    enabled blocklist feeds. Domain entries also cover subdomains. Allow and
    block flags are set independently; the rules decide what wins."""
    flags = {
        "sender_in_allowlist": False,
        "sender_in_blocklist": False,
        "sender_domain_in_allowlist": False,
        "sender_domain_in_blocklist": False,
        "blocklist_sources_hit": [],
    }
    sender_lc = (sender or "").strip().lower()
    if not sender_lc:
        return flags
    domain = sender_lc.rsplit("@", 1)[-1] if "@" in sender_lc else ""
    candidates = domain_candidates(domain) if domain else []

    if account_id:
        flags.update(account_list_flags(account_id, sender_lc, candidates))

    try:
        hits = database.get_blocklist_hits(candidates, sender_lc)
    except Exception as e:
        logger.warning("Could not check blocklists for %s: %s", sender_lc, e)
    else:
        if hits["domain"]:
            flags["sender_domain_in_blocklist"] = True
        if hits["sender"]:
            flags["sender_in_blocklist"] = True
        flags["blocklist_sources_hit"] = sorted(set(hits["domain"]) | set(hits["sender"]))
    return flags
