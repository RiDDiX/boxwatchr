"""rspamd status, and the rspamd settings boxwatchr manages.

The entrypoint copies the *.conf and *.inc files from config.RSPAMD_LOCAL_D
into /etc/rspamd/local.d every time rspamd starts, so files written here
take effect on the next restart. configtest() checks them against a scratch
copy of the config first, without touching the running rspamd.
"""

import copy
import ipaddress
import json
import math
import os
import re
import signal
import subprocess
import tempfile
import threading
import time

import requests

from boxwatchr import config, crypto, netcheck, spam
from boxwatchr.database import get_config, set_config
from boxwatchr.logger import get_logger

logger = get_logger("boxwatchr.rspamd_admin")

ENTRYPOINT = "/docker-entrypoint.sh"
SUPERVISORCTL = "supervisorctl"
RSPAMD_VERSION_FILE = "/app/RSPAMD_VERSION"
RSPAMD_STATE_FILE = "/run/boxwatchr/rspamd-state.json"
_SCAN_GUARD = "return function(task) return not task:get_request_header('Boxwatchr-Scan-Only') end"
_DBL_PUBLIC_ZONE = "dbl.spamhaus.org"
_DBL_MODES = ("off", "public", "preserve")
_DBL_MODE_LINE = "# Spamhaus DBL mode: "
RELEASES_URL = "https://api.github.com/repos/rspamd/rspamd/releases/latest"
UPDATE_NOTE = (
    "rspamd ships inside the boxwatchr image. To update, pull or rebuild the image; "
    "the Dockerfile tracks rspamd 4.x."
)

CONFIGTEST_TIMEOUT = 30
RESTART_TIMEOUT = 60
MAX_CUSTOM_FILE = 64 * 1024
OUTPUT_LINES = 40

# First line of every file boxwatchr writes into local.d.
MANAGED_HEADER = "# Managed by boxwatchr"
_HEADER_LINE = MANAGED_HEADER + ". Edit these values on the rspamd page; changes here are overwritten.\n"
SCANNER_FILES = ("antivirus.conf", "external_services.conf")
_SCANNERS_OFF = "enabled = false;\n"
MANAGED_FILES = ("actions.conf", "classifier-bayes.conf", "rbl.conf", "multimap.conf",
                 "antivirus.conf", "external_services.conf")
_CUSTOM_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\.(conf|inc)$")

# RBLs rspamd 4.2 enables by default (senderscore is off upstream already).
RBL_NAMES = (
    "spamhaus", "mailspike", "sem", "semIPv6", "dnswl", "dnswl_dwl", "virusfree", "blocklistde",
    "RSPAMD_EMAILBL", "MSBL_EBL", "SURBL_MULTI", "SURBL_HASHBL", "URIBL_MULTI", "RSPAMD_URIBL",
    "DBL", "SPAMHAUS_ZEN_URIBL", "SEM_URIBL_UNKNOWN", "SEM_URIBL_FRESH15_UNKNOWN",
)

# (key, label, ICAP scheme) for the ICAP product picker; "custom" takes the
# scheme from the user.
ICAP_PRODUCTS = (
    ("kaspersky", "Kaspersky Scan Engine", "av/respmod"),
    ("eset", "ESET", "scan"),
    ("sophos", "Sophos", "respmod"),
    ("mcafee", "McAfee Web Gateway", "respmod"),
    ("fsecure", "F-Secure", "respmod"),
    ("symantec", "Symantec Protection Engine", "avscan"),
    ("trendmicro", "Trend Micro IWSVA", "avscan"),
    ("c-icap", "C-ICAP / ClamAV", "squidclamav"),
    ("custom", "Custom", ""),
)
_ICAP_SCHEMES = {key: scheme for key, _label, scheme in ICAP_PRODUCTS}

ANTIVIRUS_LABELS = {
    "clamav": "ClamAV", "icap": "ICAP", "kaspersky_se": "Kaspersky Scan Engine",
    "virustotal": "VirusTotal", "metadefender": "MetaDefender", "oletools": "oletools",
}
ANTIVIRUS_DEFAULTS = {
    "clamav": {"enabled": False, "servers": "/run/clamav/clamd.sock"},
    "icap": {"enabled": False, "product": "kaspersky", "servers": "", "scheme": "av/respmod"},
    "kaspersky_se": {"enabled": False, "servers": "", "use_https": True, "auth_string": ""},
    "virustotal": {"enabled": False, "apikey": "", "minimum_engines": 3},
    "metadefender": {"enabled": False, "apikey": ""},
    "oletools": {"enabled": False, "servers": "/run/olefy/olefy.sock"},
}
_SECRETS = ("apikey", "auth_string")
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_SCHEME_RE = re.compile(r"^[A-Za-z0-9_./-]{1,64}$")
_SOCKET_RE = re.compile(r"/[A-Za-z0-9_./-]+")
# Written inside quoted strings in the rspamd config, where quotes, "\" and
# "$" (variable expansion) would change the meaning.
_SECRET_RE = re.compile(r"^[A-Za-z0-9._~+/=:-]{1,512}$")

# Same values the entrypoint generates, and rspamd's own action thresholds.
DEFAULT_SETTINGS = {
    "reject": 15.0,
    "add_header": 6.0,
    "greylist": 4.0,
    "min_learns": 200,
    "autolearn": False,
    "spam_threshold": 6.0,
    "ham_threshold": -0.5,
    "check_balance": True,
    "disabled_rbls": [],
    "dbl_mode": "off",
    "antivirus": ANTIVIRUS_DEFAULTS,
}

_lock = threading.Lock()  # one writer / configtest / restart at a time
_release_lock = threading.Lock()
_release = {"value": None, "expires": 0.0, "fetching": False}
_RELEASE_TTL = 6 * 3600
_RELEASE_FAILURE_TTL = 600


def write_atomic(path, content, mode=0o644):
    """Write text through a temp file in the same directory, so rspamd never
    reads a half-written file. The temp name starts with a dot and has no
    .conf / .inc suffix, so the entrypoint never copies it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _local_path(name):
    return os.path.join(config.RSPAMD_LOCAL_D, name)


def _legacy_defaults():
    return (_read(os.path.join(config.DATA_DIR, ".rspamd-install")) or "").strip() == "legacy"


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def _controller_get(path):
    try:
        response = spam.rspamd_request("GET", path, timeout=5, controller=True)
    except OSError as e:
        logger.debug("rspamd %s failed: %s", path, e)
        return None
    if response.status_code != 200:
        logger.debug("rspamd %s returned status %s", path, response.status_code)
        return None
    return response


def _version_tuple(version):
    match = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?", (version or "").strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def _duration(seconds):
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    return "%dm" % minutes


def boxwatchr_maps():
    """rspamd's view of the map files in RSPAMD_MAPS_DIR, or None when rspamd is unreachable."""
    response = _controller_get("/maps")
    if response is None:
        return None
    try:
        entries = response.json()
    except ValueError:
        return None
    maps = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        uri = str(entry.get("uri") or entry.get("map") or "")
        if config.RSPAMD_MAPS_DIR not in uri:
            continue
        maps.append({
            "uri": uri,
            "description": str(entry.get("description") or ""),
            "loaded": bool(entry.get("loaded")),
        })
    return maps


def get_status():
    """Everything the status card shows. Values are None when unknown."""
    stat = spam.get_stat()
    stat = stat if isinstance(stat, dict) else None
    ping = _controller_get("/ping")
    version = (stat or {}).get("version")
    if version and stat.get("dev"):
        version += "-dev"
    installed = (_read(RSPAMD_VERSION_FILE) or "").strip() or None
    latest = latest_release()
    installed_tuple = _version_tuple(version or installed)
    latest_tuple = _version_tuple(latest)
    actions = (stat or {}).get("actions")
    return {
        "reachable": stat is not None,
        "ping": ping is not None and "pong" in ping.text,
        "version": version,
        "installed_version": installed,
        "uptime": _duration((stat or {}).get("uptime")),
        "scanned": (stat or {}).get("scanned"),
        "learned": (stat or {}).get("learned"),
        "learns": spam.bayes_learns(stat),
        "bayes": bayes_status(stat),
        "runtime": runtime_state() if stat is not None else {},
        "actions": sorted(actions.items()) if isinstance(actions, dict) else [],
        "maps": boxwatchr_maps(),
        "latest": latest,
        "check_for_updates": config.CHECK_FOR_UPDATES,
        "update_available": bool(installed_tuple and latest_tuple and latest_tuple > installed_tuple),
        "update_note": UPDATE_NOTE,
    }


def runtime_state():
    try:
        state = json.loads(_read(RSPAMD_STATE_FILE) or "{}")
    except ValueError:
        return {}
    return state if isinstance(state, dict) else {}


def bayes_status(stat):
    """Report the threshold of the active classifier and its Redis learn counts."""
    stat = stat if isinstance(stat, dict) else {}
    state = runtime_state() if stat else {}
    learns = spam.bayes_learns(stat)
    classifiers = [
        entry["classifier"]
        for entry in (stat or {}).get("statfiles") or []
        if isinstance(entry, dict) and entry.get("symbol") in ("BAYES_SPAM", "BAYES_HAM")
        and isinstance(entry.get("classifier"), dict)
    ]
    thresholds = {entry["min_learns"] for entry in classifiers if isinstance(entry.get("min_learns"), int)}
    min_learns = next(iter(thresholds)) if len(thresholds) == 1 else None
    if not thresholds:
        min_learns = state.get("min_learns")
    ready = None
    if learns is not None and min_learns is not None and not any(entry.get("per_user") for entry in classifiers):
        ready = min(learns.values()) >= min_learns
    return {
        "min_learns": min_learns,
        "learns": learns,
        "ready": ready,
        "mode": state.get("autolearn"),
    }


def _dbl_resolver_error():
    """Probe the published DBL listed and unlisted names through Rspamd's resolver."""
    for domain, expected in (("dbltest.com", (0, {"127.0.1.2"})), ("example.com", (3, set()))):
        response, records = netcheck.dns_a_records(domain + "." + _DBL_PUBLIC_ZONE)
        if (response, records) == expected:
            continue
        if "127.255.255.254" in records:
            return "Spamhaus refused the public resolver."
        if "127.255.255.255" in records:
            return "Spamhaus refused queries because its usage limit was exceeded."
        if any(addr.startswith("127.255.255.") for addr in records):
            return "Spamhaus returned a provider error."
        if response is None:
            return "The resolver did not return a usable DBL answer."
        if response not in (0, 3):
            return "The resolver returned a DNS error during the DBL test."
        return "The resolver returned an unexpected answer for the DBL %s test." % (
            "listed" if domain == "dbltest.com" else "unlisted")
    return None


def _effective_config(section):
    code, output = _run(["rspamadm", "configdump", "-j", section], CONFIGTEST_TIMEOUT)
    if code == 0:
        # Warnings may precede the JSON. They may also contain credentials from custom overrides.
        start = output.find("\n{")
        try:
            value = json.loads(output[start + 1:] if start >= 0 else output)
            if isinstance(value, dict):
                return value
        except ValueError:
            pass
    return {}


def _runtime_dbl(local_d, fallback):
    path = os.path.join(local_d, "rbl.conf")
    local = _read(path) or ""
    mode = next((line[len(_DBL_MODE_LINE):] for line in local.splitlines() if line.startswith(_DBL_MODE_LINE)), None)
    rbl = _effective_config("rbl")
    dbl = (rbl.get("rbls") or {}).get("DBL") or {}
    if rbl.get("enabled") is False or dbl.get("enabled") is False:
        return "off", None
    if not dbl:
        return "unknown", None
    if dbl.get("rbl") != _DBL_PUBLIC_ZONE:
        return "custom", None
    if mode == "public" or mode == "preserve" or (mode is None and _legacy_defaults() and not fallback):
        error = _dbl_resolver_error()
        if error is None:
            return "public", None
    else:
        error = None
    gate = os.path.join(local_d, ".boxwatchr-dbl-gate")
    write_atomic(gate, "rbls { DBL { enabled = false; } }\n")
    write_atomic(path, local + '\n.include(priority=2,duplicate=merge) "%s"\n' % gate)
    return ("blocked", error) if error else ("off", None)


def prepare_runtime(fallback):
    """Record the effective configuration prepared for the next worker."""
    dbl, dbl_error = _runtime_dbl("/etc/rspamd/local.d", fallback)
    classifiers = _effective_config("classifier")
    bayes = classifiers.get("bayes") or {}
    scan_guard = bool(classifiers)
    for entries in classifiers.values():
        for entry in entries if isinstance(entries, list) else [entries]:
            conditions = entry.get("learn_condition", []) if isinstance(entry, dict) else []
            scan_guard &= _SCAN_GUARD in (conditions if isinstance(conditions, list) else [conditions])
    autolearn = bayes.get("autolearn", False) if isinstance(bayes, dict) and bayes else None
    min_learns = bayes.get("min_learns") if isinstance(bayes, dict) else None
    write_atomic(RSPAMD_STATE_FILE, json.dumps({
        "fallback": fallback, "dbl": dbl, "dbl_error": dbl_error, "scan_guard": scan_guard,
        "min_learns": min_learns, "autolearn": bool(autolearn) if autolearn is not None else None,
    }))
    if dbl_error:
        logger.warning("Spamhaus DBL disabled: %s", dbl_error)


def latest_release():
    """Latest rspamd release from GitHub, cached for 6 hours. Never blocks:
    when the cache is stale a background fetch starts and the old value (or
    None) is returned. Makes no outbound call when update checks are off."""
    if not config.CHECK_FOR_UPDATES:
        return None
    with _release_lock:
        value = _release["value"]
        if _release["fetching"] or time.monotonic() < _release["expires"]:
            return value
        _release["fetching"] = True
    threading.Thread(target=_fetch_release, daemon=True, name="rspamd-release-check").start()
    return value


def _fetch_release():
    value = None
    try:
        response = netcheck.https_lookup(requests.get, RELEASES_URL, headers={"Accept": "application/vnd.github+json"},
                                        timeout=10)
        response.raise_for_status()
        value = str(response.json()["tag_name"]).strip().lstrip("v")
    except Exception as e:
        logger.debug("Could not check the latest rspamd release (%s).", type(e).__name__)
    with _release_lock:
        if value:
            _release["value"] = value
        _release["expires"] = time.monotonic() + (_RELEASE_TTL if value else _RELEASE_FAILURE_TTL)
        _release["fetching"] = False


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def _flag(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "on", "yes")


def _valid_servers(value):
    """True for "host:port", several separated by commas, with a host name
    or an IP address ([...] for IPv6) as host."""
    parts = [part.strip() for part in value.split(",")]
    if not value.strip() or not all(parts):
        return False
    for part in parts:
        host, _sep, port = part.rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535 or not host:
            return False
        if host.startswith("[") and host.endswith("]"):
            try:
                ipaddress.IPv6Address(host[1:-1])
            except ValueError:
                return False
        elif not _HOST_RE.match(host):
            return False
    return True


def _socket_servers(value):
    return bool(value) and all(_SOCKET_RE.fullmatch(part.strip()) for part in value.split(","))


def scanner_transport_error(options):
    if options.get("enabled") is False:
        return False
    for name, entry in options.items():
        if not isinstance(entry, dict):
            continue
        scanner = entry.get("type") or name
        servers = entry.get("servers") or entry.get("socket")
        if scanner in ("clamav", "oletools") and servers:
            if not isinstance(servers, str) or not _socket_servers(servers):
                return True
        elif scanner == "icap" and servers:
            if entry.get("ssl") is not True or entry.get("no_ssl_verify"):
                return True
        elif scanner == "kaspersky_se" and servers:
            if entry.get("use_https") is not True:
                return True
        elif scanner in ("virustotal", "metadefender"):
            url = entry.get("url")
            if url is not None and (not isinstance(url, str) or not url.startswith("https://")):
                return True
        elif servers or entry.get("url"):
            return True
    return False


def _validate_antivirus(raw, legacy=False):
    """(antivirus settings, errors). Fields of a disabled scanner are only
    checked when they are filled in, so a half-filled disabled one never
    blocks a save. Error messages never contain the API keys."""
    raw = raw if isinstance(raw, dict) else {}
    result, errors = {}, []
    for scanner, defaults in ANTIVIRUS_DEFAULTS.items():
        given = raw.get(scanner) if isinstance(raw.get(scanner), dict) else {}
        label = ANTIVIRUS_LABELS[scanner]
        entry = {}
        for key, default in defaults.items():
            # A missing scheme comes from the product below.
            value = given.get(key, "" if key == "scheme" else default)
            if isinstance(default, bool):
                entry[key] = _flag(value)
            elif key == "minimum_engines":
                try:
                    entry[key] = int(str(value).strip())
                except ValueError:
                    entry[key] = 0
            else:
                entry[key] = str("" if value is None else value).strip()
        result[scanner] = entry
        if "minimum_engines" in entry and not 1 <= entry["minimum_engines"] <= 100:
            if entry["enabled"]:
                errors.append("%s minimum engines must be a whole number from 1 to 100." % label)
            entry["minimum_engines"] = defaults["minimum_engines"]
        if scanner == "icap":
            if entry["product"] not in _ICAP_SCHEMES:
                if entry["enabled"]:
                    errors.append("Pick an ICAP product.")
                entry["product"] = defaults["product"]
            if not entry["scheme"]:
                entry["scheme"] = _ICAP_SCHEMES[entry["product"]]
        enabled = entry["enabled"]
        if scanner in ("clamav", "oletools"):
            if not _socket_servers(entry["servers"]):
                if enabled and not legacy:
                    errors.append("%s servers must be absolute Unix socket paths." % label)
                elif enabled:
                    logger.warning("%s disabled until its Unix socket is configured", label)
                entry.update(enabled=False, servers=defaults["servers"])
        elif "servers" in entry and (enabled or entry["servers"]) and not _valid_servers(entry["servers"]):
            errors.append("%s servers must be host:port (a host name or IP address), "
                          "several separated by commas." % label)
        if scanner == "kaspersky_se" and not entry["use_https"]:
            if enabled and not legacy:
                errors.append("Kaspersky Scan Engine requires HTTPS.")
            elif enabled:
                logger.warning("Kaspersky Scan Engine disabled until HTTPS is configured")
            entry.update(enabled=False, use_https=True)
        if scanner == "icap" and (enabled or entry["scheme"]) and not _SCHEME_RE.match(entry["scheme"]):
            errors.append("The ICAP scheme is required and may only contain letters, digits and . _ / -")
        for key in _SECRETS:
            if key not in entry:
                continue
            value = entry[key]
            if key == "apikey" and enabled and not value:
                errors.append("%s needs an API key." % label)
            elif value and not _SECRET_RE.match(value):
                errors.append("The %s %s contains characters that are not allowed." % (label, key.replace("_", " ")))
    return result, errors


def validate_settings(raw, *, legacy=False):
    """Check settings from the form (strings) or from stored JSON. Returns
    (settings, errors)."""
    errors = []
    settings = {}

    def number(key, label):
        try:
            value = round(float(raw.get(key, "")), 2)
        except (TypeError, ValueError, OverflowError):
            errors.append("%s must be a number." % label)
            return
        if not math.isfinite(value) or not -1000 <= value <= 1000:
            errors.append("%s must be between -1000 and 1000." % label)
            return
        settings[key] = value

    number("reject", "Reject threshold")
    number("add_header", "Add header threshold")
    number("greylist", "Greylist threshold")
    number("spam_threshold", "Autolearn spam threshold")
    number("ham_threshold", "Autolearn ham threshold")

    try:
        min_learns = int(str(raw.get("min_learns", "")).strip())
    except ValueError:
        min_learns = None
    if min_learns is None or not 1 <= min_learns <= 10000:
        errors.append("Bayes min_learns must be a whole number from 1 to 10000.")
    else:
        settings["min_learns"] = min_learns

    settings["autolearn"] = _flag(raw.get("autolearn"))
    settings["check_balance"] = _flag(raw.get("check_balance"))

    disabled = raw.get("disabled_rbls") or []
    unknown = [str(n) for n in disabled if n not in RBL_NAMES] if isinstance(disabled, (list, tuple)) else [str(disabled)]
    if unknown:
        errors.append("Unknown RBL name(s): %s" % ", ".join(unknown))
    else:
        settings["disabled_rbls"] = [n for n in RBL_NAMES if n in disabled]
    dbl_mode = raw.get("dbl_mode", DEFAULT_SETTINGS["dbl_mode"])
    if dbl_mode not in _DBL_MODES:
        errors.append("Pick a Spamhaus DBL access option.")
    else:
        settings["dbl_mode"] = "off" if "DBL" in (settings.get("disabled_rbls") or []) else dbl_mode

    if {"reject", "add_header"} <= settings.keys() and settings["add_header"] >= settings["reject"]:
        errors.append("The add header threshold must be lower than the reject threshold.")
    if {"greylist", "add_header"} <= settings.keys() and settings["greylist"] > settings["add_header"]:
        errors.append("The greylist threshold must not be higher than the add header threshold.")
    if {"spam_threshold", "ham_threshold"} <= settings.keys() and settings["ham_threshold"] >= settings["spam_threshold"]:
        errors.append("The autolearn ham threshold must be lower than the spam threshold.")
    settings["antivirus"], av_errors = _validate_antivirus(raw.get("antivirus"), legacy=legacy)
    errors += av_errors
    return settings, errors


def _with_secrets(settings, convert):
    """A copy of settings with every scanner secret passed through convert."""
    settings = copy.deepcopy(settings)
    for name, entry in (settings.get("antivirus") or {}).items():
        for key in _SECRETS:
            if isinstance(entry, dict) and entry.get(key):
                entry[key] = convert(str(entry[key]), "%s %s" % (name, key))
                if not entry[key]:
                    entry["enabled"] = False
    return settings


def _decrypt(value, where):
    if not crypto.is_encrypted(value):
        return value  # plaintext from before encryption, until the next save
    try:
        plain = crypto.decrypt_password(value)
    except Exception:
        plain = ""
    if not plain:
        logger.warning("Could not decrypt the saved %s; the scanner stays off until it is entered again", where)
    return plain


def load_settings():
    """Saved settings, or the defaults when nothing valid is saved."""
    defaults = copy.deepcopy(DEFAULT_SETTINGS)
    if _legacy_defaults():
        defaults.update(autolearn=True, dbl_mode="preserve")
    try:
        stored = _with_secrets(json.loads(get_config("rspamd_settings", "") or "{}"), _decrypt)
    except Exception as e:
        logger.warning("Could not read the saved rspamd settings, using defaults: %s", e)
        stored = {}
    if not isinstance(stored, dict) or not stored:
        return defaults
    stored.setdefault("dbl_mode", "preserve")
    settings, errors = validate_settings(dict(defaults, **stored), legacy=True)
    if errors:
        logger.warning("Saved rspamd settings are invalid, using defaults: %s", " ".join(errors))
        return defaults
    return settings


def _num(value):
    return repr(round(float(value), 2))


def _ucl(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    return '"%s"' % value


def _block(name, **items):
    return "%s {\n%s}\n" % (name, "".join("  %s = %s;\n" % (key, _ucl(value)) for key, value in items.items()))


def render_antivirus(antivirus):
    """(antivirus.conf, external_services.conf) bodies for the enabled
    scanners. The scanners only add their symbols, which score 0 in rspamd
    4.2; the malware preset is what moves an infected message."""
    av = antivirus or ANTIVIRUS_DEFAULTS
    blocks = []
    if av["clamav"]["enabled"]:
        blocks.append(_block("clamav", type="clamav", servers=av["clamav"]["servers"], symbol="CLAM_VIRUS",
                             scan_mime_parts=True, max_size=20000000))
    if av["icap"]["enabled"]:
        blocks.append(_block("icap", type="icap", scheme=av["icap"]["scheme"], servers=av["icap"]["servers"],
                             ssl=True, no_ssl_verify=False, symbol="ICAP_VIRUS"))
    kse = av["kaspersky_se"]
    if kse["enabled"]:
        extra = {"auth_string": kse["auth_string"]} if kse["auth_string"] else {}
        blocks.append(_block("kaspersky_se", type="kaspersky_se", servers=kse["servers"], use_https=kse["use_https"],
                             symbol="KASPERSKY_VIRUS", **extra))
    if av["virustotal"]["enabled"]:
        blocks.append(_block("virustotal", type="virustotal", apikey=av["virustotal"]["apikey"],
                             minimum_engines=av["virustotal"]["minimum_engines"]))
    if av["metadefender"]["enabled"]:
        blocks.append(_block("metadefender", type="metadefender", apikey=av["metadefender"]["apikey"]))
    external = []
    if av["oletools"]["enabled"]:
        external.append(_block("oletools", type="oletools", servers=av["oletools"]["servers"], scan_mime_parts=True,
                               timeout=5.0))
    return ("".join(blocks) or "enabled = false;\n"), ("".join(external) or "enabled = false;\n")


def render_files(settings):
    """{file name: content} for the files the settings own. None means the
    file should not exist (no RBL is disabled)."""
    header = _HEADER_LINE
    actions = header + "reject = %s;\nadd_header = %s;\ngreylist = %s;\n" % (
        _num(settings["reject"]), _num(settings["add_header"]), _num(settings["greylist"]))
    if settings["autolearn"]:
        autolearn = (
            "autolearn {\n"
            "    spam_threshold = %s;\n"
            "    ham_threshold = %s;\n"
            "    check_balance = %s;\n"
            "    min_balance = 0.9;\n"
            "}\n"
        ) % (_num(settings["spam_threshold"]), _num(settings["ham_threshold"]),
             "true" if settings["check_balance"] else "false")
    else:
        autolearn = "autolearn = false;\n"
    bayes = header + (
        'backend = "redis";\n'
        "new_schema = true;\n"
        "min_tokens = 11;\n"
        "min_learns = %d;\n"
    ) % settings["min_learns"] + autolearn
    rbl = None
    disabled = list(settings["disabled_rbls"])
    mode = settings["dbl_mode"]
    default_mode = "preserve" if _legacy_defaults() else "off"
    if mode == "off" and mode != default_mode and "DBL" not in disabled:
        disabled.append("DBL")
    if mode != default_mode:
        rbl = header + _DBL_MODE_LINE + mode + "\n"
    if disabled:
        rbl = (rbl or header) + "rbls {\n" + "".join(
            "  %s { enabled = false; }\n" % name for name in disabled) + "}\n"
    antivirus, external = render_antivirus(settings.get("antivirus"))
    return {"actions.conf": actions, "classifier-bayes.conf": bayes, "rbl.conf": rbl,
            "antivirus.conf": header + antivirus, "external_services.conf": header + external}


def _put(name, content):
    path = _local_path(name)
    if content is None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    else:
        write_atomic(path, content, 0o640 if name == "antivirus.conf" else 0o644)


def _write_files(files):
    """Write (or remove, for None) each file. Returns the previous contents.
    On a write error the files already written are put back."""
    previous = {name: _read(_local_path(name)) for name in files}
    try:
        for name, content in files.items():
            _put(name, content)
    except OSError:
        _restore(previous)
        raise
    return previous


def _restore(previous):
    for name, content in previous.items():
        try:
            _put(name, content)
        except OSError as e:
            logger.error("Could not restore %s: %s", name, e)


def _backup_foreign(files):
    # A managed name the user wrote by hand gets a .bak copy (never loaded
    # by rspamd) before boxwatchr replaces it.
    for name in files:
        path = _local_path(name)
        existing = _read(path)
        if existing is not None and not existing.startswith(MANAGED_HEADER):
            write_atomic(path + ".bak", existing)
            logger.warning("%s was not written by boxwatchr; kept a copy as %s.bak", path, name)


def foreign_scanner_files():
    """The scanner files in local.d that the user wrote (no managed header)."""
    return [name for name in SCANNER_FILES
            if not (_read(_local_path(name)) or MANAGED_HEADER).startswith(MANAGED_HEADER)]


def foreign_rbl_file():
    return not (_read(_local_path("rbl.conf")) or MANAGED_HEADER).startswith(MANAGED_HEADER)


def _leave_scanner_files(files):
    """Take out of files the scanner files boxwatchr must not write: one the
    user wrote stays as it is, like multimap.conf, and one that would only
    switch its scanners off is not created when it does not exist yet."""
    for name in foreign_scanner_files():
        files.pop(name, None)
        logger.warning("%s was not written by boxwatchr, leaving it alone. The scanners on the rspamd page "
                       "are not used until it is removed.", _local_path(name))
    for name in SCANNER_FILES:
        if files.get(name) == _HEADER_LINE + _SCANNERS_OFF and _read(_local_path(name)) is None:
            del files[name]
    if foreign_rbl_file():
        files.pop("rbl.conf", None)
    return files


def restore_managed_files():
    """Write the files of the saved settings that are missing on disk (a
    new config volume, a deleted file) and restart rspamd so it uses them.
    Called once at startup. Returns the names written."""
    if not get_config("rspamd_settings", "") or not os.path.isdir(config.RSPAMD_LOCAL_D):
        return []
    files = _leave_scanner_files(render_files(load_settings()))
    missing = {name: content for name, content in files.items()
               if content is not None and not os.path.exists(_local_path(name))}
    if not missing:
        return []
    try:
        with _lock:
            _write_files(missing)
    except OSError as e:
        logger.error("Could not restore the rspamd settings files %s: %s", ", ".join(sorted(missing)), e)
        return []
    if can_restart():
        ok, output = apply()
        logger.info("Restored rspamd settings file(s) %s from the saved settings, rspamd restart %s%s",
                    ", ".join(sorted(missing)), "done" if ok else "failed", "" if ok else ": " + output)
    else:
        logger.info("Restored rspamd settings file(s) %s from the saved settings; they apply on the next rspamd restart",
                    ", ".join(sorted(missing)))
    return sorted(missing)


def save_settings(raw):
    """Validate, write the managed files and check them with rspamd.

    Returns (ok, errors, output). When the config check fails the previous
    files are put back and the settings are not stored. Outside the
    container there is no config check; the files are written unchecked.
    """
    settings, errors = validate_settings(raw)
    if errors:
        return False, errors, ""
    if settings["dbl_mode"] == "preserve" and load_settings()["dbl_mode"] != "preserve":
        return False, ["Confirm eligibility before enabling the Spamhaus public DBL."], ""
    try:
        stored = json.dumps(_with_secrets(settings, lambda value, _where: crypto.encrypt_password(value)))
    except RuntimeError as e:
        return False, ["Could not encrypt the scanner secrets: %s" % e], ""
    with _lock:
        try:
            files = _leave_scanner_files(render_files(settings))
            _backup_foreign(files)
            previous = _write_files(files)
        except OSError as e:
            logger.error("Could not write the rspamd settings to %s: %s", config.RSPAMD_LOCAL_D, e)
            return False, ["Could not write to %s: %s" % (config.RSPAMD_LOCAL_D, e)], ""
        ok, output = _configtest()
        if ok is False:
            _restore(previous)
            logger.warning("rspamd rejected the new settings, previous files restored")
            return False, ["rspamd rejected the new settings, so the previous files were put back."], output
        set_config("rspamd_settings", stored)
    scanners = [name for name, entry in settings["antivirus"].items() if entry["enabled"]]
    logger.info(
        "Saved rspamd settings: reject=%s add_header=%s greylist=%s min_learns=%s autolearn=%s, %s RBL(s) off, "
        "scanners: %s",
        settings["reject"], settings["add_header"], settings["greylist"], settings["min_learns"],
        settings["autolearn"], len(settings["disabled_rbls"]), ", ".join(scanners) or "none"
    )
    return True, [], output


# ---------------------------------------------------------------------------
# Config test and restart
# ---------------------------------------------------------------------------

def _run(argv, timeout):
    """(returncode, output); returncode None when the program is missing.

    The program gets its own session and TMPDIR. On a timeout the whole
    process group is killed (rspamadm included, not just the shell), and
    the TMPDIR goes away with whatever the killed programs left in it."""
    with tempfile.TemporaryDirectory(prefix="bw-run-") as tmp:
        try:
            proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                env=dict(os.environ, TMPDIR=tmp), start_new_session=True,
            )
        except FileNotFoundError:
            return None, "%s was not found." % argv[0]
        except OSError as e:
            return -1, str(e)
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.communicate()
            return -1, "%s did not finish within %s seconds." % (os.path.basename(argv[0]), timeout)
    return proc.returncode, output or ""


def _tail(output):
    # Run as PUID the check complains about /var/lib/rspamd; it does not matter.
    lines = [line for line in output.splitlines()
             if not ("Permission denied" in line and "/var/lib/rspamd" in line)]
    return "\n".join(lines[-OUTPUT_LINES:])


def configtest_available():
    return os.path.exists(ENTRYPOINT)


def _configtest():
    if not configtest_available():
        return None, "The config check only runs inside the boxwatchr container; the files were not checked."
    code, output = _run([ENTRYPOINT, "rspamd-configtest"], CONFIGTEST_TIMEOUT)
    ok = code == 0
    logger.info("rspamd config test: %s (exit code %s)", "OK" if ok else "BAD", code)
    return ok, _tail(output)


def configtest():
    """Check the files in RSPAMD_LOCAL_D against a scratch copy of the config.
    Returns (ok, output); ok is None when the check is not available."""
    with _lock:
        return _configtest()


def can_restart():
    return bool(config.SUPERVISOR_PASSWORD)


def _restart():
    if not can_restart():
        return False, "rspamd can only be restarted inside the boxwatchr container (SUPERVISOR_PASSWORD is not set)."
    # The [supervisorctl] section of the config has the credentials, read
    # from SUPERVISOR_PASSWORD in the environment; keeps them off argv.
    code, output = _run([SUPERVISORCTL, "-c", config.SUPERVISOR_CONF, "restart", "rspamd"], RESTART_TIMEOUT)
    # Restarting a stopped program prints "rspamd: ERROR (not running)" before "rspamd: started".
    lines = output.splitlines()
    ok = any(line.rstrip().endswith(": started") for line in lines) \
        and not any("spawn error" in line or "abnormal termination" in line for line in lines)
    if ok and runtime_state().get("fallback"):
        ok = False
        output += "\nrspamd started using built-in configuration after rejecting the local overrides."
    logger.info("rspamd restart: %s (exit code %s)", "done" if ok else "failed", code)
    return ok, _tail(output)


def restart():
    """Restart rspamd through supervisord. Returns (ok, output)."""
    with _lock:
        return _restart()


def apply():
    """Config test, then restart when the test did not fail. Returns (ok, output)."""
    with _lock:
        ok, output = _configtest()
        if ok is False:
            logger.warning("Not restarting rspamd: the config test failed")
            return False, output
        restarted, restart_output = _restart()
        return restarted, "\n".join(part for part in (output, restart_output) if part)


# ---------------------------------------------------------------------------
# Custom files
# ---------------------------------------------------------------------------

def check_custom_name(name):
    """Error message when the raw editor may not use this file name, else None."""
    if not isinstance(name, str) or name.startswith(".") or not _CUSTOM_NAME_RE.fullmatch(name):
        return ("File names may use letters, digits, '.', '_' and '-' (up to 64 characters) "
                "and must end in .conf or .inc.")
    if name in MANAGED_FILES:
        return "%s is written by boxwatchr. Change it through the settings on this page." % name
    return None


def list_custom_files():
    """The *.conf / *.inc files in RSPAMD_LOCAL_D. managed marks the files
    boxwatchr owns; foreign marks a managed name that boxwatchr did not
    write (the user's own copy, which a save would replace)."""
    try:
        names = sorted(os.listdir(config.RSPAMD_LOCAL_D))
    except OSError:
        return []
    files = []
    for name in names:
        path = _local_path(name)
        if name.startswith(".") or not name.endswith((".conf", ".inc")) or not os.path.isfile(path):
            continue
        managed = name in MANAGED_FILES
        files.append({
            "name": name,
            "size": os.path.getsize(path),
            "managed": managed,
            "foreign": managed and not (_read(path) or "").startswith(MANAGED_HEADER),
        })
    return files


def read_custom_file(name):
    """Content of a custom file, or None when it does not exist. Raises
    ValueError for names the editor may not use."""
    error = check_custom_name(name)
    if error:
        raise ValueError(error)
    return _read(_local_path(name))


def write_custom_file(name, content):
    """Write a custom file and run the config check. Returns (ok, output);
    when the check fails the previous version is put back. Raises ValueError
    for a bad name or size and OSError when the file cannot be written."""
    error = check_custom_name(name)
    if error:
        raise ValueError(error)
    content = (content or "").replace("\r\n", "\n")
    if content and not content.endswith("\n"):
        content += "\n"
    if len(content.encode("utf-8")) > MAX_CUSTOM_FILE:
        raise ValueError("Files are limited to %s KB." % (MAX_CUSTOM_FILE // 1024))
    with _lock:
        previous = _write_files({name: content})
        ok, output = _configtest()
        if ok is False:
            _restore(previous)
            logger.warning("rspamd rejected %s, previous version restored", name)
            return False, output
    logger.info("Saved custom rspamd file %s (%s bytes)", name, len(content))
    return True, output


def delete_custom_file(name):
    error = check_custom_name(name)
    if error:
        raise ValueError(error)
    with _lock:
        os.remove(_local_path(name))
    logger.info("Deleted custom rspamd file %s", name)
