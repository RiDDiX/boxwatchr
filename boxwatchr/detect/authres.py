"""SPF, DKIM and DMARC results.

Read from the topmost Authentication-Results header (RFC 8601) whose
authserv-id is the one set on the account, since only the account's own
server is trusted to have written it. Without that id, or without such a
header, rspamd's symbols decide.
"""

import re

from boxwatchr.detect.common import field, registrable

METHODS = ("spf", "dkim", "dmarc")
_RESULTS = {
    "pass": "pass",
    "fail": "fail", "softfail": "fail", "hardfail": "fail", "permerror": "fail", "policy": "fail",
    "none": "none", "neutral": "none",
    "temperror": "unknown",
}
_SYMBOLS = {
    "spf": {"R_SPF_ALLOW": "pass", "R_SPF_FAIL": "fail", "R_SPF_SOFTFAIL": "fail", "R_SPF_PERMFAIL": "fail",
            "R_SPF_NEUTRAL": "none", "R_SPF_NA": "none", "R_SPF_DNSFAIL": "unknown"},
    "dkim": {"R_DKIM_ALLOW": "pass", "R_DKIM_REJECT": "fail", "R_DKIM_PERMFAIL": "fail", "R_DKIM_NA": "none",
             "R_DKIM_TEMPFAIL": "unknown"},
    "dmarc": {"DMARC_POLICY_ALLOW": "pass", "DMARC_POLICY_ALLOW_WITH_FAILURES": "pass",
              "DMARC_POLICY_REJECT": "fail", "DMARC_POLICY_QUARANTINE": "fail", "DMARC_POLICY_SOFTFAIL": "fail",
              "DMARC_BAD_POLICY": "fail", "DMARC_NA": "none", "DMARC_DNSFAIL": "unknown"},
}
_COMMENT_RE = re.compile(r"\([^()]*\)")
MAX_VALUE = 8192  # the comment loop below is one pass per nesting level
_RESULT_RE = re.compile(r"^([a-z0-9_-]+)(?:/[0-9]+)?\s*=\s*([a-z]+)", re.IGNORECASE)


def _split(value):
    """Split on ";" outside quoted strings."""
    parts, current, quoted = [], [], False
    for char in value:
        if char == '"':
            quoted = not quoted
        if char == ";" and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return [p.strip() for p in parts]


def parse(value):
    """(authserv-id, {method: result}) of one Authentication-Results value.
    Of several results for one method (two DKIM signatures) a pass wins.
    A value over MAX_VALUE has no results."""
    if len(value or "") > MAX_VALUE:
        return "", {}
    value = " ".join((value or "").split())
    while True:
        stripped = _COMMENT_RE.sub(" ", value)
        if stripped == value:
            break
        value = stripped
    parts = _split(value)
    authserv_id = parts[0].split()[0].lower() if parts and parts[0].split() else ""
    results = {}
    for part in parts[1:]:
        match = _RESULT_RE.match(part)
        if not match:
            continue
        method, result = match.group(1).lower(), _RESULTS.get(match.group(2).lower(), "unknown")
        if method in METHODS and results.get(method) != "pass":
            results[method] = result
    return authserv_id, results


def from_headers(values, authserv_id):
    """Results of the topmost header written by authserv_id, else None."""
    authserv_id = (authserv_id or "").strip().lower()
    if not authserv_id:
        return None
    for value in values:
        found_id, results = parse(value)
        if found_id == authserv_id:
            return {method: results.get(method, "none") for method in METHODS}
    return None


def symbol_names(symbols):
    """Names from a list of names, a {name: score} dict or a list of {"name": ...} dicts."""
    if isinstance(symbols, dict):
        return {str(name) for name in symbols}
    return {str(s.get("name")) if isinstance(s, dict) else str(s) for s in symbols or ()}


def from_symbols(symbols):
    names = symbol_names(symbols)
    results = {}
    for method in METHODS:
        hits = [result for symbol, result in _SYMBOLS[method].items() if symbol in names]
        results[method] = next((r for r in ("fail", "pass", "none", "unknown") if r in hits), "unknown")
    return results


def own_domain_unauthenticated(sender_domain, own_domains, results):
    """A From in one of the own domains that did not authenticate. Without
    any result (all unknown) nothing is claimed."""
    if not sender_domain or registrable(sender_domain) not in {registrable(d) for d in own_domains}:
        return False
    if results["dmarc"] == "fail":
        return True
    return (results["dmarc"] != "pass" and results["spf"] in ("fail", "none")
            and results["dkim"] in ("fail", "none"))


def enrich(ctx, mail):
    results = from_headers(mail.header_all("Authentication-Results"), field(mail.account, "authserv_id", ""))
    if results is None:
        results = from_symbols(ctx.get("rspamd_symbols"))
    return {
        "auth_spf": results["spf"],
        "auth_dkim": results["dkim"],
        "auth_dmarc": results["dmarc"],
        "own_domain_unauthenticated": own_domain_unauthenticated(mail.sender_domain, mail.own_domains, results),
    }
