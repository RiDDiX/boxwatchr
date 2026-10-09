"""Lookalike domains and display names.

skeleton() follows the idea of the UTS #39 confusables skeleton with a
small hand-picked table: Cyrillic and Greek letters that look like Latin
ones, digits that pass for letters, and a few letter pairs ("rn" -> "m").
An exact match is never a lookalike, nor is a domain of a big mailbox
provider (mail.com is not imitating gmail.com) or the same name under
another TLD (posteo.de and posteo.net).
"""

import re
import unicodedata
from difflib import SequenceMatcher
from functools import lru_cache

from boxwatchr.detect.common import registrable

CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l",
    "м": "m", "н": "h", "о": "o", "р": "p", "ԛ": "q", "с": "c", "ѕ": "s", "т": "t", "у": "y", "ԝ": "w",
    "х": "x", "ԁ": "d", "ү": "y", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "Н": "H", "І": "l", "Ј": "J", "К": "K", "М": "M", "О": "O", "Р": "P",
    "С": "C", "Ѕ": "S", "Т": "T", "У": "Y", "Х": "X", "Ү": "Y", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w", "ϲ": "c", "ϳ": "j",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "l", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "Ϲ": "C",
    # Latin and digits
    "ı": "i", "ȷ": "j", "ɩ": "i", "ℓ": "l", "0": "o", "1": "l", "I": "l", "|": "l",
}
_TABLE = str.maketrans(CONFUSABLES)
_PAIRS = (("rn", "m"), ("vv", "w"))
_RATIO = 0.85
_DISTANCE = 2
_MIN_NAME = 4
# Real mailboxes at these are never lookalikes of anything.
MAILBOX_PROVIDERS = frozenset((
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com",
    "mail.com", "gmx.de", "gmx.net", "web.de", "t-online.de", "posteo.de", "posteo.net", "proton.me",
    "protonmail.com", "aol.com", "fastmail.com", "zoho.com", "yandex.com",
))
_ADDRESS_RE = re.compile(r"[^\s<>\"'(),;:]+@[^\s<>\"'(),;:]+\.[a-z]{2,}", re.IGNORECASE)


@lru_cache(maxsize=16384)
def skeleton(text):
    text = unicodedata.normalize("NFKC", text or "").translate(_TABLE).casefold()
    for pair, single in _PAIRS:
        text = text.replace(pair, single)
    text = "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))
    return " ".join(text.split())


def _unicode_domain(domain):
    domain = (domain or "").strip().lower().rstrip(".")
    if "xn--" not in domain:
        return domain
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain


def within_distance(a, b, limit=_DISTANCE):
    """Levenshtein distance of a and b is at most limit. Only the band of
    cells that can stay within the limit is computed."""
    if abs(len(a) - len(b)) > limit:
        return False
    big = limit + 1
    prev = [j if j <= limit else big for j in range(len(b) + 1)]
    for i in range(1, len(a) + 1):
        cur = [big] * (len(b) + 1)
        if i <= limit:
            cur[0] = i
        for j in range(max(1, i - limit), min(len(b), i + limit) + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] != b[j - 1]), big)
        if min(cur) > limit:
            return False
        prev = cur
    return prev[-1] <= limit


def domain_lookalike(domain, target):
    """True when the registrable domain of domain imitates the one of target
    without being it."""
    a, b = registrable(_unicode_domain(domain)), registrable(_unicode_domain(target))
    if not a or not b or a == b or a in MAILBOX_PROVIDERS or a.split(".")[0] == b.split(".")[0]:
        return False
    a, b = skeleton(a), skeleton(b)
    if a == b:
        return True
    matcher = SequenceMatcher(None, a, b)
    if matcher.real_quick_ratio() >= _RATIO and matcher.quick_ratio() >= _RATIO and matcher.ratio() >= _RATIO:
        return True
    # Short names are too close to each other for an edit distance to mean anything.
    return min(len(a.split(".")[0]), len(b.split(".")[0])) >= 4 and within_distance(a, b)


def lookalike_contact(sender, contacts):
    """The contact address sender imitates, or "". Another domain counts
    when its registrable part looks like the contact's; on the contact's
    own domain only a homoglyph local part counts."""
    if not sender or "@" not in sender or sender in contacts:
        return ""
    local, _, domain = sender.partition("@")
    domain = _unicode_domain(domain)
    reg = registrable(domain)
    by_domain = {}
    for address in contacts:
        by_domain.setdefault(registrable(_unicode_domain(address.rpartition("@")[2])), address)
    if reg in by_domain:
        key = skeleton(local)
        for address in contacts:
            other_local, _, other_domain = address.partition("@")
            if registrable(_unicode_domain(other_domain)) == reg and other_local != local \
                    and skeleton(other_local) == key:
                return address
        return ""
    for contact_reg, address in by_domain.items():
        if domain_lookalike(reg, contact_reg):
            return address
    return ""


def name_impersonates_contact(display_name, sender, contacts):
    """The contact whose name (or address) the display name carries while
    the mail comes from another, untrusted address; else ""."""
    if not display_name or sender in contacts:
        return ""
    for address in _ADDRESS_RE.findall(display_name):
        address = address.lower()
        if address != sender and address in contacts:
            return address
    key = skeleton(display_name.strip("\"' "))
    if len(key) < _MIN_NAME:
        return ""
    for address, name in contacts.items():
        if name and address != sender and skeleton(name.strip("\"' ")) == key:
            return address
    return ""


def name_impersonates_own(display_name, sender_domain, own_domains):
    """True when a sender outside the own domains puts an own domain (or
    its name, from four letters on) into the display name."""
    if not display_name or not own_domains or not sender_domain:
        return False
    own = {registrable(d) for d in own_domains}
    if registrable(sender_domain) in own:
        return False
    key = skeleton(display_name)
    for reg in own:
        label = skeleton(reg.split(".")[0])
        if skeleton(reg) in key or (len(label) >= 4 and re.search(r"(?<!\w)%s(?!\w)" % re.escape(label), key)):
            return True
    return False


def enrich(ctx, mail):
    if not mail.sender:
        return {}
    contacts = mail.contacts
    own = mail.own_domains
    sender_reg = registrable(mail.sender_domain)
    own_regs = {registrable(d) for d in own}
    return {
        "sender_lookalike_of_contact": lookalike_contact(mail.sender, contacts),
        "display_name_impersonates_contact": name_impersonates_contact(mail.display_name, mail.sender, contacts),
        "display_name_impersonates_own": name_impersonates_own(mail.display_name, mail.sender_domain, own),
        "domain_lookalike_of_own": bool(sender_reg) and sender_reg not in own_regs
        and any(domain_lookalike(sender_reg, reg) for reg in own_regs),
    }
