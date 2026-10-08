"""Preset packs: ready-made rule sets an account can switch on.

A preset holds one or more rules. Condition values and move destinations
may use placeholders that are filled in per account when the preset is
synced into the account's rules: {spam_folder}, {newsletters_folder},
{own_address} and {own_domain}.
"""

import json
import re
from boxwatchr import database, imap, rules
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.presets")

# Common spam folder names, in the order we prefer them.
DEFAULT_SPAM_FOLDER_CANDIDATES = ["Junk", "Spam", "INBOX.Junk", "INBOX.Spam", "[Gmail]/Spam"]
DEFAULT_SPAM_FOLDER = "Junk"
NEWSLETTERS_FOLDER = "Newsletters"
RISKS = ("low", "medium", "high")
OVERRIDE_MODES = ("full", "flag_only")
_MOVE_AND_LEARN = ("move", "learn_spam", "learn_ham")
_warned_overrides = set()

_PLACEHOLDER_RE = re.compile(r"\{(spam_folder|newsletters_folder|own_address|own_domain)\}")
_ADDRESS_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def pick_spam_folder(folder_names, special_use=None):
    """The account's spam folder, or None. The folder the server flags
    \\Junk wins (special_use from imap.special_use_folders); otherwise the
    first candidate that exists. Exact names win over a case-insensitive
    match, which is returned with the server's spelling."""
    names = list(folder_names or [])
    junk = (special_use or {}).get("\\Junk")
    if junk and (not names or junk in names):
        return junk
    for candidate in DEFAULT_SPAM_FOLDER_CANDIDATES:
        if candidate in names:
            return candidate
    by_lower = {n.lower(): n for n in names}
    for candidate in DEFAULT_SPAM_FOLDER_CANDIDATES:
        if candidate.lower() in by_lower:
            return by_lower[candidate.lower()]
    return None


# ---------------------------------------------------------------------------
# Built-in packs
# ---------------------------------------------------------------------------

_MOVE_SPAM = {"type": "move", "destination": "{spam_folder}"}
_LEARN = {"type": "learn_spam"}
_FLAG = {"type": "flag"}


def _when(field, operator, value):
    return {"field": field, "operator": operator, "value": value}


def _symbols(*names):
    return _when("rspamd_symbol", "contains_any", "|".join(names))


def _rule(name, match, conditions, *actions):
    # A rule that only flags lets evaluation go on, so a later rule can still move the message.
    return {
        "name": name,
        "match": match,
        "conditions": list(conditions),
        "actions": [dict(a) for a in actions],
        "continue_processing": not any(a["type"] in rules.TERMINAL_ACTIONS for a in actions),
    }


def _preset(preset_id, name, category, risk, description, preset_rules, notes="", requires=()):
    return {
        "id": preset_id,
        "name": name,
        "description": description,
        "category": category,
        "risk": risk,
        "notes": notes,
        "version": 2,
        "requires": list(requires),
        "rules": preset_rules,
    }


_AUTH_FAILURES = ("R_SPF_FAIL", "R_SPF_SOFTFAIL", "R_DKIM_REJECT", "DMARC_POLICY_REJECT",
                  "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL", "FORGED_SENDER")
_INVOICE_SUBJECTS = ("invoice|rechnung|payment overdue|zahlung|parcel|paket|dhl|ups|dpd|fedex|gls|hermes|"
                     "your package|shipment|delivery failed|zustellung")

BUILT_IN_PRESETS = [
    _preset(
        "auth-dmarc", "DMARC failure (sender policy says reject/quarantine)", "authentication", "medium",
        "Mail that fails DMARC for a domain whose owner asks receivers to reject or quarantine it.",
        [_rule("DMARC reject", "all", [
            _symbols("DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE"),
            _when("header_list_id", "is_empty", "true"),
            _when("rspamd_symbol", "not_contains_any", "ARC_ALLOW|MAILLIST"),
        ], _MOVE_SPAM)],
        notes="Forwarded mail and mailing lists are excluded via List-Id and ARC.",
    ),
    _preset(
        "auth-spf-dkim", "SPF and DKIM both fail", "authentication", "medium",
        "The sending server is not allowed by SPF and the DKIM signature is broken.",
        [
            _rule("Both fail, high score", "all", [
                _symbols("R_SPF_FAIL"), _symbols("R_DKIM_REJECT"),
                _when("rspamd_score", "greater_than_or_equal", "4"),
            ], _MOVE_SPAM),
            _rule("Both fail", "all", [_symbols("R_SPF_FAIL"), _symbols("R_DKIM_REJECT")], _FLAG),
        ],
        notes="Moved when rspamd scores the message 4 or higher, otherwise only flagged.",
    ),
    _preset(
        "phishing", "Phishing links and fake account alerts", "phishing", "low",
        "Links on phishing lists, and account alerts from senders that fail authentication.",
        [
            _rule("Phishing links", "any", [_symbols(
                "PHISHED_OPENPHISH", "PHISHED_PHISHTANK", "PHISHING", "URIBL_BLACK", "PH_SURBL_MULTI",
                "HACKED_WP_PHISHING", "FUZZY_HTML_PHISHING", "BW_BLOCKLIST_URL")], _LEARN, _MOVE_SPAM),
            _rule("Fake account alerts", "all", [
                _when("subject", "contains_any",
                      "verify your account|account suspended|unusual sign-in|confirm your identity|"
                      "your account has been limited|update your payment|password will expire|"
                      "action required: account"),
                _symbols(*_AUTH_FAILURES, "FREEMAIL_REPLYTO_NEQ_FROM_DOM"),
            ], _MOVE_SPAM),
        ],
        notes="The keyword rule only fires when the sender also fails SPF, DKIM or DMARC.",
    ),
    _preset(
        "spoof-display-name", "Display-name spoofing of your own address", "authentication", "medium",
        "Mail that shows your own address or domain as the sender name but comes from elsewhere.",
        [
            _rule("rspamd spoofing symbols", "any", [_symbols("SPOOF_DISPLAY_NAME", "FROM_NEQ_DISPLAY_NAME")],
                  _FLAG, _MOVE_SPAM),
            _rule("Your address as the name", "all", [
                _when("sender_display_name", "contains", "{own_address}"),
                _when("sender_domain", "not_equals", "{own_domain}"),
            ], _FLAG, _MOVE_SPAM),
            _rule("Your domain in the name", "all", [
                _when("sender_display_name", "contains", "{own_domain}"),
                _when("sender_domain", "not_equals", "{own_domain}"),
            ], _FLAG),
        ],
        notes="Needs the account user name to be an e-mail address; without one only the rspamd rule is used.",
        requires=["own_address"],
    ),
    _preset(
        "bec-replyto", "Reply-To mismatch (business e-mail compromise pattern)", "authentication", "high",
        "Replies would go to a free-mail or spoofed address instead of the sender.",
        [_rule("Reply-To mismatch", "any", [_symbols("FREEMAIL_REPLYTO_NEQ_FROM_DOM", "SPOOF_REPLYTO")], _FLAG)],
        notes="Only flags. Ticket systems and some newsletters set a different Reply-To on purpose.",
    ),
    _preset(
        "dangerous-attachments", "Executable and script attachments", "malware", "medium",
        "Programs, scripts, disk images and shortcuts, also hidden in archives.",
        [
            _rule("rspamd attachment symbols", "any", [_symbols(
                "MIME_BAD_EXTENSION", "MIME_DOUBLE_BAD_EXTENSION", "MIME_ARCHIVE_IN_ARCHIVE",
                "MIME_EXE_IN_GEN_SPLIT_RAR", "MIME_BAD_ATTACHMENT", "EXE_IN_ARCHIVE", "SINGLE_FILE_ARCHIVE_WITH_EXE",
                "EXE_ARCHIVE_CLICKBAIT_FILENAME", "EXE_ARCHIVE_CLICKBAIT_SUBJECT", "UDF_COMPRESSION_500PLUS",
            )], _FLAG, _MOVE_SPAM),
            _rule("Risky file types", "any", [_when(
                "attachment_extension", "contains_any",
                "exe|scr|js|jse|vbs|vbe|hta|iso|img|lnk|one|cmd|bat|ps1|jar|msi|com|pif|wsf|wsh|cpl|chm|reg|vhd|vhdx",
            )], _FLAG, _MOVE_SPAM),
        ],
        notes="Check the list if you exchange scripts or disk images by mail.",
    ),
    _preset(
        "macros-encrypted-archives", "Macro documents and encrypted archives", "malware", "medium",
        "Office files with macros or remote content, suspicious PDFs and password-protected archives.",
        [
            _rule("Suspicious document content", "any", [_symbols(
                "OOXML_MACROS", "OOXML_REMOTE_TEMPLATE", "OOXML_EXTERNAL_DATA", "OOXML_OLE_OBJECT", "OLETOOLS",
                "PDF_SUSPICIOUS", "PDF_JAVASCRIPT", "MIME_OBFUSCATED_ARCHIVE")], _FLAG),
            _rule("Macro file types", "any", [_when(
                "attachment_extension", "contains_any", "docm|xlsm|xlsb|pptm|dotm|xltm|potm")], _FLAG),
            _rule("Encrypted archive, high score", "all", [
                _symbols("MIME_ENCRYPTED_ARCHIVE"), _when("rspamd_score", "greater_than_or_equal", "4"),
            ], _MOVE_SPAM),
            _rule("Encrypted archive", "all", [_symbols("MIME_ENCRYPTED_ARCHIVE")], _FLAG),
        ],
        notes="Macro documents are only flagged. Encrypted archives move when rspamd scores them 4 or higher.",
    ),
    _preset(
        "suspicious-links", "Suspicious links and HTML-only mail", "phishing", "medium",
        "Disguised, numeric or look-alike links, and HTML-only mail with a raised score.",
        [
            _rule("Disguised links", "any", [_symbols(
                "R_SUSPICIOUS_URL", "ZERO_WIDTH_SPACE_URL", "OMOGRAPH_URL", "URL_HOMOGRAPH_ATTACK",
                "URL_RTL_OVERRIDE", "URL_ZERO_WIDTH_SPACES", "R_MIXED_CHARSET_URL", "URL_NUMERIC_IP_USER",
                "URL_MULTIPLE_AT_SIGNS", "HTTP_TO_IP", "URL_IN_SUBJECT")], _MOVE_SPAM),
            _rule("HTML only, raised score", "all", [
                _symbols("MIME_HTML_ONLY"),
                _when("rspamd_score", "greater_than_or_equal", "3"),
                _when("header_list_unsubscribe", "is_empty", "true"),
            ], _FLAG),
        ],
    ),
    _preset(
        "extortion", "Sextortion and extortion", "scams", "low",
        "Claims of hacked accounts or recordings with a demand for Bitcoin.",
        [
            _rule("Leaked password scam", "any", [_symbols("LEAKED_PASSWORD_SCAM_RE", "LEAKED_PASSWORD_SCAM")],
                  _LEARN, _MOVE_SPAM),
            _rule("Bitcoin address, raised score", "all", [
                _symbols("BITCOIN_ADDR"), _when("rspamd_score", "greater_than_or_equal", "3"),
            ], _MOVE_SPAM),
            _rule("Bitcoin address and threat", "all", [
                _symbols("BITCOIN_ADDR"),
                _when("subject", "contains_any", "password|webcam|recorded|hacked|video of you|last warning"),
            ], _LEARN, _MOVE_SPAM),
        ],
    ),
    _preset(
        "advance-fee-419", "Advance-fee, lottery and inheritance fraud", "scams", "low",
        "Lottery wins, inheritances, dormant accounts and fund transfers that need a fee first.",
        [_rule("Fraud keywords", "any", [_when(
            "subject", "contains_any",
            "next of kin|unclaimed funds|lottery winner|you have won|prize claim|atm card|barrister|"
            "beneficiary of|transfer of usd|million united states dollars|dormant account|fund transfer|"
            "compensation payment|congratulations you have been selected|claim your prize|winning notification",
        )], _LEARN, _MOVE_SPAM)],
    ),
    _preset(
        "crypto-scams", "Crypto and investment scams", "scams", "medium",
        "Trading signals, guaranteed returns, airdrops and wallet recovery offers.",
        [_rule("Investment keywords", "any", [_when(
            "subject", "contains_any",
            "bitcoin profit|crypto investment|trading signal|guaranteed returns|double your bitcoin|"
            "crypto opportunity|investment opportunity|forex trading|binary options|passive income daily|"
            "airdrop|usdt|wallet recovery|your wallet has been",
        )], _LEARN, _MOVE_SPAM)],
    ),
    _preset(
        "fake-invoice-parcel", "Fake invoices, payments and parcel notices", "phishing", "medium",
        "Invoice and delivery subjects from senders that fail authentication or with risky attachments.",
        [
            _rule("Unauthenticated sender", "all", [
                _when("subject", "contains_any", _INVOICE_SUBJECTS), _symbols(*_AUTH_FAILURES),
            ], _MOVE_SPAM),
            _rule("Risky attachment", "all", [
                _when("subject", "contains_any", _INVOICE_SUBJECTS),
                _when("attachment_extension", "contains_any", "html|htm|iso|img|zip|js|lnk|one"),
            ], _FLAG, _MOVE_SPAM),
        ],
        notes="Subject keywords alone never match; the sender check or the attachment has to fail too.",
    ),
    _preset(
        "newsletters", "Newsletters and bulk mail to a folder", "bulk", "medium",
        "Mail with an unsubscribe header goes to a Newsletters folder.",
        [_rule("Newsletters", "all", [
            _when("header_list_unsubscribe", "is_empty", "false"),
            _when("rspamd_score", "less_than", "5"),
            _when("subject", "not_contains_any",
                  "verification code|order confirmation|password reset|your receipt|invoice|security alert|"
                  "new sign-in|two-factor|2fa"),
        ], {"type": "move", "destination": "{newsletters_folder}"})],
        notes="Never switched on automatically. The Newsletters folder is created when it is missing. "
              "Codes, receipts and security alerts stay where they are.",
    ),
    _preset(
        "reputation", "rspamd verdict, Bayes and blocklists", "spam", "low",
        "Trust rspamd's Bayes filter, the blocklists and rspamd's own action.",
        [
            _rule("Bayes spam", "all", [
                _symbols("BAYES_SPAM"), _when("rspamd_score", "greater_than_or_equal", "6"),
            ], _LEARN, _MOVE_SPAM),
            _rule("Blocklisted sender", "any", [
                _when("sender_in_blocklist", "equals", "true"),
                _when("sender_domain_in_blocklist", "equals", "true"),
            ], _LEARN, _MOVE_SPAM),
            _rule("rspamd action", "all", [
                _when("rspamd_action", "contains_any", "reject|add header|rewrite subject"),
            ], _MOVE_SPAM),
        ],
    ),
    _preset(
        "malware-av", "Malware found by an antivirus scanner", "malware", "low",
        "Any virus found by a scanner set up on the rspamd page.",
        [_rule("Virus found", "any", [_symbols(
            "CLAM_VIRUS", "ICAP_VIRUS", "KASPERSKY_VIRUS", "KAS_VIRUS", "VIRUSTOTAL_HIGH", "VIRUSTOTAL_MEDIUM",
            "METADEFENDER_HIGH", "METADEFENDER_MEDIUM", "SOPHOS_VIRUS", "SAVAPI_VIRUS", "FPROT_VIRUS",
            "AVAST_VIRUS", "OLETOOLS", "VADE_MALWARE",
        )], _FLAG, _MOVE_SPAM)],
        notes="Needs a scanner under rspamd, Antivirus and content scanners.",
        requires=["antivirus"],
    ),
    _preset(
        "pharmacy", "Pharmacy and health spam", "spam", "medium",
        "Unsolicited pharmaceutical and health product advertising.",
        [_rule("Pharmacy keywords", "any", [_when(
            "subject", "contains_any",
            "online pharmacy|buy viagra|cheap medication|weight loss pill|diet supplement|miracle cure|"
            "canadian pharmacy|prescription without|discount medication",
        )], _LEARN, _MOVE_SPAM)],
    ),
    _preset(
        "adult", "Adult content and dating spam", "spam", "medium",
        "Unsolicited adult content and dating spam.",
        [_rule("Adult keywords", "any", [_when(
            "subject", "contains_any",
            "adult dating|singles in your area|hookup tonight|hot singles|lonely housewives|discreet affair",
        )], _LEARN, _MOVE_SPAM)],
    ),
]

# Old built-in ids and the pack that replaced each.
RETIRED_PRESETS = {
    "crypto-investment-scams": "crypto-scams",
    "pharmacy-health-spam": "pharmacy",
    "adult-content-spam": "adult",
    "lottery-prize-scams": "advance-fee-419",
    "advance-fee-fraud": "advance-fee-419",
    "phishing-account-alerts": "phishing",
}


def _loads(value, default):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return default if value is None else value


def preset_rules(preset):
    """The rules of a preset row or dict. An old row without
    rules gets one rule from its patterns and default actions."""
    preset = dict(preset)
    found = _loads(preset.get("rules"), [])
    if isinstance(found, list) and found:
        return found
    patterns = _loads(preset.get("patterns"), [])
    if not isinstance(patterns, list) or not patterns:
        return []
    return [{
        "name": preset.get("name") or "Rule",
        "match": "any",
        "conditions": patterns,
        "actions": _loads(preset.get("default_actions"), []),
        "continue_processing": False,
    }]


def seed_presets(conn):
    """Write the built-in presets that are missing or older than
    BUILT_IN_PRESETS, and move accounts and their rules from the retired
    ids to the packs that replaced them. Runs in the caller's transaction.
    User presets are never touched. Returns the ids written or merged into."""
    stored = dict(conn.execute("SELECT id, version FROM presets WHERE built_in = 1").fetchall())
    changed = []
    for preset in BUILT_IN_PRESETS:
        if stored.get(preset["id"], 0) >= preset["version"]:
            continue
        conn.execute("""
            INSERT INTO presets (id, name, description, category, patterns, default_actions,
                                 built_in, version, rules, risk, notes, requires)
            VALUES (?, ?, ?, ?, '[]', '[]', 1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                category = excluded.category,
                patterns = '[]',
                default_actions = '[]',
                built_in = 1,
                version = excluded.version,
                rules = excluded.rules,
                risk = excluded.risk,
                notes = excluded.notes,
                requires = excluded.requires
        """, (
            preset["id"], preset["name"], preset["description"], preset["category"], preset["version"],
            json.dumps(preset["rules"]), preset["risk"], preset["notes"], json.dumps(preset["requires"]),
        ))
        changed.append(preset["id"])
    for old_id, new_id in RETIRED_PRESETS.items():
        if old_id not in stored:
            continue
        # An account with two merged packs keeps it on when either was on.
        conn.execute("""
            INSERT INTO account_presets (account_id, preset_id, enabled, actions_override)
            SELECT account_id, ?, enabled, actions_override FROM account_presets WHERE preset_id = ?
            ON CONFLICT(account_id, preset_id) DO UPDATE SET
                enabled = MAX(enabled, excluded.enabled),
                actions_override = COALESCE(actions_override, excluded.actions_override)
        """, (new_id, old_id))
        conn.execute("DELETE FROM account_presets WHERE preset_id = ?", (old_id,))
        conn.execute("UPDATE rules SET preset_id = ? WHERE preset_id = ?", (new_id, old_id))
        conn.execute("DELETE FROM presets WHERE id = ?", (old_id,))
        if new_id not in changed:
            changed.append(new_id)
    return changed


# ---------------------------------------------------------------------------
# Per-account expansion
# ---------------------------------------------------------------------------

def account_context(account, folders=None, special_use=None, remember=True):
    """Placeholder values for one account (a row or dict). The spam folder
    is the one remembered for the account. With special_use (the watcher)
    it is detected from the server's \\Junk flag and remembered; from the
    folder names alone it is only guessed when nothing is remembered yet.
    remember=False never stores anything (page views)."""
    username = (account["username"] or "").strip().lower()
    own = username if _ADDRESS_RE.match(username) else None
    key = database.ACCOUNT_SPAM_FOLDER_KEY % account["id"]
    stored = database.get_config(key)
    spam_folder = None
    if folders and (special_use is not None or not stored):
        spam_folder = pick_spam_folder(folders, special_use)
    if spam_folder:
        if remember and spam_folder != stored:
            database.set_config(key, spam_folder)
    else:
        spam_folder = stored or DEFAULT_SPAM_FOLDER
    return {
        "spam_folder": spam_folder,
        "newsletters_folder": NEWSLETTERS_FOLDER,
        "own_address": own,
        "own_domain": own.rsplit("@", 1)[1] if own else None,
    }


def resolve_placeholders(rule, account_ctx):
    """A copy of rule with the placeholders in condition values and move
    destinations filled in from account_ctx (see account_context). None when
    one of them has no value for this account (no own address)."""
    values = {"spam_folder": DEFAULT_SPAM_FOLDER, "newsletters_folder": NEWSLETTERS_FOLDER}
    values.update({k: v for k, v in (account_ctx or {}).items() if v})
    missing = []

    def fill(text):
        if not isinstance(text, str):
            return text

        def sub(match):
            if match.group(1) not in values:
                missing.append(match.group(1))
                return match.group(0)
            return values[match.group(1)]

        return _PLACEHOLDER_RE.sub(sub, text)

    resolved = dict(rule)
    resolved["conditions"] = [dict(c, value=fill(c.get("value"))) if isinstance(c, dict) else c
                              for c in rule.get("conditions") or []]
    resolved["actions"] = [dict(a, destination=fill(a["destination"])) if isinstance(a, dict) and "destination" in a
                           else a for a in rule.get("actions") or []]
    return None if missing else resolved


def rule_name(preset, rule):
    """"[Preset] <preset name>: <rule name>", or "[Preset] <preset name>" for
    a rule named like its preset (the one rule of an old preset)."""
    name = "[Preset] %s" % preset["name"]
    own = (rule.get("name") or "").strip()
    return name + ": " + own if own and own != preset["name"] else name


def parse_override(actions_override, where=None):
    """An account's preset override as {"destination": folder or "", "mode":
    "full" | "flag_only"}, or None. The old stored list of actions is
    read too: a move gives the destination, a flag without a move means
    flag_only. Anything else is ignored, with one warning naming where."""
    if not actions_override:
        return None
    value = _loads(actions_override, None)
    if isinstance(value, dict):
        destination = value.get("destination")
        return {"destination": destination.strip() if isinstance(destination, str) else "",
                "mode": value.get("mode") if value.get("mode") in OVERRIDE_MODES else "full"}
    actions = [a for a in value if isinstance(a, dict)] if isinstance(value, list) else []
    for action in actions:
        if action.get("type") == "move" and isinstance(action.get("destination"), str) and action["destination"].strip():
            return {"destination": action["destination"].strip(), "mode": "full"}
    if any(a.get("type") == "flag" for a in actions):
        return {"destination": "", "mode": "flag_only"}
    key = (where, actions_override if isinstance(actions_override, str) else json.dumps(value))
    if key not in _warned_overrides:
        _warned_overrides.add(key)
        logger.warning("Ignoring the preset override of %s: it neither moves nor flags (%s)",
                       where or "an account", key[1][:200])
    return None


def override_json(destination, mode="full"):
    """What set_account_preset stores for a destination and mode; None when
    there is nothing to override."""
    destination = (destination or "").strip()
    if not destination and mode != "flag_only":
        return None
    return json.dumps({"destination": destination, "mode": mode if mode in OVERRIDE_MODES else "full"})


def expand_preset(preset, actions_override=None, account_ctx=None, account_id=None):
    """The rules one account gets from a preset: (rules, skipped).

    The override (see parse_override) picks the destination of every move
    in the preset; in flag_only mode every rule drops its moves and learns
    and flags instead. Everything else is used as the preset defines it.
    skipped holds a message for every rule left out because a placeholder
    has no value here."""
    preset = dict(preset)
    override = parse_override(actions_override, "preset '%s' on account %s" % (preset.get("name"), account_id))
    override = override or {"destination": "", "mode": "full"}
    expanded, skipped = [], []
    for rule in preset_rules(preset):
        if not isinstance(rule, dict):
            continue
        actions = rule.get("actions") or []
        if override["mode"] == "flag_only":
            actions = [a for a in actions if not (isinstance(a, dict) and a.get("type") in _MOVE_AND_LEARN)]
            if not any(isinstance(a, dict) and a.get("type") == "flag" for a in actions):
                actions.append({"type": "flag"})
        elif override["destination"]:
            actions = [dict(a, destination=override["destination"]) if isinstance(a, dict) and a.get("type") == "move"
                       else a for a in actions]
        name = rule_name(preset, rule)
        resolved = resolve_placeholders(dict(rule, actions=actions), account_ctx)
        if resolved is None:
            skipped.append("'%s' was skipped: it needs the account user name to be an e-mail address." % name)
            continue
        expanded.append({
            "name": name,
            "match": resolved.get("match") or "all",
            "conditions": resolved["conditions"],
            "actions": resolved["actions"],
            "continue_processing": bool(rule.get("continue_processing")),
        })
    return expanded, skipped


def expand_preset_to_rule(preset, actions_override=None):
    """The first rule of a preset, for callers that expect one rule."""
    expanded, _skipped = expand_preset(preset, actions_override)
    return expanded[0] if expanded else None


# ---------------------------------------------------------------------------
# Keeping accounts in sync
# ---------------------------------------------------------------------------

def _reload(account_ids):
    for account_id in account_ids:
        try:
            rules.load_rules(account_id)
        except Exception as e:
            logger.error("Could not reload the rules of account %s: %s", account_id, e)


def refresh_builtins():
    """Bring the built-in presets up to date and re-sync them on every
    account where they are on. Called at startup; only presets whose
    built-in version is newer than the stored one change. Returns their ids."""
    contexts = {row["id"]: account_context(row) for row in database.get_all_accounts()}
    changed, synced = database.refresh_builtin_presets(contexts)
    if changed:
        logger.info("Updated %s built-in preset(s) (%s), re-synced %s account(s)",
                    len(changed), ", ".join(changed), len(synced))
    _reload(synced)
    return changed


def resync_account(account_id, account_ctx=None):
    """Re-sync every preset that is on for one account. Returns the skip messages."""
    skipped = []
    for row in database.get_account_presets(account_id):
        if row["ap_enabled"]:
            skipped += database.sync_preset_rules(account_id, row, True, row["actions_override"], account_ctx)
    return skipped


def check_spam_folder(account, client, folder_names):
    """Re-sync the account's presets when its spam folder on the server is
    not the one they were last built with (startup syncs have no server
    connection and use the remembered or default folder). Returns True when
    the rules were rebuilt."""
    special_use = imap.special_use_folders(client)
    detected = pick_spam_folder(folder_names, special_use)
    previous = database.get_config(database.ACCOUNT_SPAM_FOLDER_KEY % account["id"]) or DEFAULT_SPAM_FOLDER
    if not detected or detected == previous:
        return False
    logger.info("[%s] Spam folder is %s (was %s), re-syncing the presets", account["name"], detected, previous)
    resync_account(account["id"], account_context(account, folder_names, special_use))
    _reload([account["id"]])
    return True


def ensure_preset_folders(account_id, client, folder_names):
    """Create the Newsletters folder when a preset that is on for the
    account moves mail there. Returns the folder names, with the folder
    added when it was created."""
    if NEWSLETTERS_FOLDER in folder_names:
        return folder_names
    needed = False
    for row in database.get_account_presets(account_id):
        if not row["ap_enabled"] or "{newsletters_folder}" not in (row["rules"] or ""):
            continue
        override = parse_override(row["actions_override"], "preset '%s' on account %s" % (row["name"], account_id))
        if not override or (not override["destination"] and override["mode"] == "full"):
            needed = True
            break
    if needed and imap.ensure_folder(client, NEWSLETTERS_FOLDER):
        return list(folder_names) + [NEWSLETTERS_FOLDER]
    return folder_names
