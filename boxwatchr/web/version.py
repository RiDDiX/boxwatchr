import json
import threading
import time
import urllib.request
from flask import jsonify
from boxwatchr import config
from boxwatchr.web.app import app, _require_auth, APP_VERSION

_cache_lock = threading.Lock()
_cache = {"value": None, "expires": 0.0, "fetching": False}
_CACHE_TTL = 3600
_FAILURE_TTL = 600

_GITHUB_RELEASES_URL = "https://api.github.com/repos/RiDDiX/boxwatchr/releases/latest"

def _refresh():
    try:
        req = urllib.request.Request(_GITHUB_RELEASES_URL, headers={"Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        value = (str(data["tag_name"]).lstrip("v"), str(data.get("body") or ""))
        ttl = _CACHE_TTL
    except Exception:
        value, ttl = None, _FAILURE_TTL
    with _cache_lock:
        _cache["value"] = value
        _cache["expires"] = time.monotonic() + ttl
        _cache["fetching"] = False

def _latest():
    """Cached (version, notes); never blocks. Starts a background refresh when stale."""
    with _cache_lock:
        value = _cache["value"]
        if _cache["fetching"] or time.monotonic() < _cache["expires"]:
            return value
        _cache["fetching"] = True
    threading.Thread(target=_refresh, daemon=True, name="version-check").start()
    return value

@app.route("/api/version/check")
@_require_auth
def version_check():
    result = _latest() if config.CHECK_FOR_UPDATES else None
    if result is None:
        return jsonify({"current": APP_VERSION, "latest": None, "update_available": False, "release_notes": ""})
    latest, release_notes = result
    try:
        current_parts = tuple(int(x) for x in APP_VERSION.split("."))
        latest_parts = tuple(int(x) for x in latest.split("."))
        update_available = latest_parts > current_parts
    except ValueError:
        update_available = False
    return jsonify({"current": APP_VERSION, "latest": latest, "update_available": update_available, "release_notes": release_notes})
