from flask import render_template, request
from boxwatchr.web import api_stats
from boxwatchr.web.app import app, _require_auth, get_selected_account_id

_ACTIVITY_ICONS = {
    "warning": ("bi-exclamation-triangle", "warn"),
    "error": ("bi-x-octagon", "err"),
}
_AUDIT_ICONS = {
    "move": "bi-folder-symlink", "quarantine": "bi-shield-lock", "release": "bi-box-arrow-up-right",
    "report": "bi-flag", "learn": "bi-mortarboard", "flag": "bi-flag", "job": "bi-arrow-repeat",
    "delete": "bi-trash", "undo": "bi-arrow-counterclockwise",
}


def activity_view(rows):
    """Icon and tone for each activity row (audit entries and warnings)."""
    out = []
    for row in rows:
        entry = dict(row)
        if row["kind"] in _ACTIVITY_ICONS:
            entry["icon"], entry["tone"] = _ACTIVITY_ICONS[row["kind"]]
        else:
            action = (row["title"] or "").split("_")[0]
            entry["icon"] = _AUDIT_ICONS.get(action, "bi-dot")
            entry["tone"] = "ok" if action in ("release", "undo") else "acc"
        out.append(entry)
    return out


def _spark(series):
    if not series:
        return []
    top = max(series) or 1
    return [max(round(v * 100 / top), 3 if v else 0) for v in series]


@app.route("/dashboard")
@_require_auth
def dashboard():
    range_key = request.args.get("range", api_stats.DEFAULT_RANGE)
    if range_key not in api_stats.RANGES:
        range_key = api_stats.DEFAULT_RANGE
    account_id = get_selected_account_id() or None
    stats = api_stats.get_stats(range_key, account_id)
    score_top = max((s["count"] for s in stats["scores"]), default=0) or 1
    return render_template(
        "dashboard.html",
        stats=stats,
        ranges=list(api_stats.RANGES),
        range_key=range_key,
        sparks={k["key"]: _spark(k["series"]) for k in stats["kpis"]},
        score_top=score_top,
        activity=activity_view(stats["activity"]),
        stats_url="/api/stats?range=%s&account=%s" % (range_key, account_id or "all"),
    )


@app.route("/activity")
@_require_auth
def activity():
    account_id = get_selected_account_id() or None
    return render_template("activity.html", activity=activity_view(api_stats.activity(account_id, 300)))
