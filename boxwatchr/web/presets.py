import json
import re
from flask import render_template, request, redirect, url_for, abort, flash
from boxwatchr import config, rspamd_admin
from boxwatchr.database import (
    get_preset, get_account_presets, set_account_preset, get_all_accounts, get_account, insert_preset, update_preset,
    delete_preset as db_delete_preset, sync_preset_rules,
)
from boxwatchr.presets import BUILT_IN_PRESETS, RISKS, account_context, override_json, parse_override, preset_rules
from boxwatchr.rules import load_rules, validate_rule
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _check_csrf, _account_name, resolve_account_id,
    _select_account_first, account_chooser, check_form_account, get_account_folders, logger, refresh_destinations,
)
from boxwatchr.web.rules import _ACTION_LABELS

RISK_BADGES = {"low": "text-bg-success", "medium": "text-bg-warning", "high": "text-bg-danger"}
RISK_HINTS = {
    "low": "Rarely catches wanted mail.",
    "medium": "Can catch wanted mail now and then. Watch the spam folder for a while.",
    "high": "Catches wanted mail often, so it only flags.",
}
# Ids of the "Enable recommended set" button besides every low-risk built-in pack.
RECOMMENDED_EXTRA = ("dangerous-attachments", "auth-dmarc")
NEVER_AUTO = ("newsletters",)
_PLACEHOLDER_RE = re.compile(r"\{(spam_folder|newsletters_folder|own_address|own_domain)\}")
_OWN_PLACEHOLDERS = ("{own_address}", "{own_domain}")
_MAX_RULES = 50


def _loads(value, default):
    if value is None:
        return default
    try:
        return json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return default


def _preset_dict(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "category": row["category"],
        "risk": row["risk"] or "medium",
        "notes": row["notes"] or "",
        "requires": _loads(row["requires"], []),
        "version": row["version"] or 1,
        "built_in": bool(row["built_in"]),
        "rules": preset_rules(row),
    }


def _main_actions(rules):
    """Actions of the first rule that moves or trains."""
    for rule in rules:
        actions = rule.get("actions") or []
        if any(a.get("type") in ("move", "learn_spam", "learn_ham") for a in actions):
            return actions
    return []


def _default_destination(rules):
    return next((a.get("destination", "") for a in _main_actions(rules) if a.get("type") == "move"), "")


def _uses_own_address(rules):
    text = json.dumps(rules)
    return any(p in text for p in _OWN_PLACEHOLDERS)


def _requirements(preset, account, ctx, antivirus_on):
    """[(text, met)] for the preset's requirements on this account."""
    needs = list(preset["requires"])
    if _uses_own_address(preset["rules"]) and "own_address" not in needs:
        needs.append("own_address")
    result = []
    for need in needs:
        if need == "own_address":
            if ctx["own_address"]:
                result.append(("Uses your address %s." % ctx["own_address"], True))
            else:
                result.append(("Needs the account username to be an e-mail address; rules that use it are "
                               "skipped for '%s'." % account["username"], False))
        elif need == "antivirus":
            result.append(("Needs an antivirus scanner on the rspamd page." if not antivirus_on
                           else "An antivirus scanner is set up.", antivirus_on))
        else:
            result.append(("Needs %s." % need, True))
    return result


def _antivirus_on():
    av = rspamd_admin.load_settings().get("antivirus") or {}
    return any(isinstance(s, dict) and s.get("enabled") for s in av.values())


def _destination_label(destination, ctx):
    if destination == "{spam_folder}":
        return "spam folder (%s)" % ctx["spam_folder"]
    if destination == "{newsletters_folder}":
        return ctx["newsletters_folder"]
    return destination


def _preset_state(account_id, preset_id):
    for ap in get_account_presets(account_id):
        if ap["id"] == preset_id:
            return bool(ap["ap_enabled"]), ap["actions_override"]
    return False, None


def _sync(account_id, row, enabled, override, folders=None, ctx=None):
    """Store the preset state for one account and rebuild its rules. Flashes
    the rules that were left out (a placeholder without a value here)."""
    set_account_preset(account_id, row["id"], enabled, override)
    ctx = ctx or account_context(get_account(account_id), folders)
    for message in sync_preset_rules(account_id, row, enabled, override, ctx) or []:
        flash(message, "warning")
    load_rules(account_id)
    if folders:
        refresh_destinations(account_id, folders)


def validate_preset_rules(rules):
    """(clean rules, error). Every rule must pass rules.validate_rule without
    losing a condition or an action. Placeholders such as {spam_folder} are
    plain strings here and resolved per account when the preset is synced."""
    if not isinstance(rules, list) or not rules:
        return None, "Rules must be a non-empty JSON array of rule objects."
    if len(rules) > _MAX_RULES:
        return None, "A preset can have at most %s rules." % _MAX_RULES
    clean = []
    for i, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            return None, "Rule %s is not an object." % i
        label = "Rule %s (%s)" % (i, rule.get("name")) if rule.get("name") else "Rule %s" % i
        if not isinstance(rule.get("name"), str) or not rule["name"].strip():
            return None, "%s needs a name." % label
        validated = validate_rule(rule)
        if (validated is None or len(validated["conditions"]) != len(rule.get("conditions") or [])
                or len(validated["actions"]) != len(rule.get("actions") or [])):
            return None, ("%s is invalid. It needs conditions with a known field, operator and value "
                          "(a|b|c for contains any of) and actions with a known type; a move needs a "
                          "destination." % label)
        unknown = [m for m in re.findall(r"\{[a-z_]+\}", json.dumps(rule)) if not _PLACEHOLDER_RE.fullmatch(m)]
        if unknown:
            return None, "%s uses unknown placeholder %s." % (label, unknown[0])
        clean.append({key: validated[key] for key in ("name", "match", "conditions", "actions", "continue_processing")})
    return clean, None


def _render_list(account_id):
    account = get_account(account_id)
    folders = get_account_folders(account_id)
    ctx = account_context(account, folders, remember=False)
    antivirus_on = _antivirus_on()
    shipped = {p["id"]: p.get("version", 1) for p in BUILT_IN_PRESETS}
    categories = {}
    for row in get_account_presets(account_id):
        preset = _preset_dict(row)
        override = parse_override(row["actions_override"]) or {}
        default_dest = _default_destination(preset["rules"])
        preset.update(
            enabled=bool(row["ap_enabled"]),
            flag_only=override.get("mode") == "flag_only",
            default_destination=default_dest,
            default_destination_label=_destination_label(default_dest, ctx),
            destination=override.get("destination", ""),
            requirements=_requirements(preset, account, ctx, antivirus_on),
            update_available=preset["built_in"] and shipped.get(preset["id"], 0) > (preset["version"] or 0),
        )
        categories.setdefault(preset["category"] or "other", []).append(preset)
    return render_template(
        "presets.html",
        categories=categories,
        folders=folders,
        risk_badges=RISK_BADGES,
        risk_hints=RISK_HINTS,
        action_labels=_ACTION_LABELS,
        account_name=_account_name(account_id),
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/presets")
@_require_auth
def presets_list():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Presets", "bi-shield-fill")
    return _render_list(account_id)


def _account_for_post():
    account_id = resolve_account_id(require=True)
    if account_id is not None:
        check_form_account(account_id, presets_list)
    return account_id


@app.route("/presets/recommended", methods=["POST"])
@_require_auth
@_require_csrf
def presets_recommended():
    account_id = _account_for_post()
    if account_id is None:
        return _select_account_first()
    enabled = []
    ctx = account_context(get_account(account_id))
    for row in get_account_presets(account_id):
        preset = _preset_dict(row)
        wanted = preset["built_in"] and preset["id"] not in NEVER_AUTO and (
            preset["risk"] == "low" or preset["id"] in RECOMMENDED_EXTRA)
        if wanted and not row["ap_enabled"]:
            _sync(account_id, row, True, row["actions_override"], ctx=ctx)
            enabled.append(preset["name"])
    logger.info("User enabled the recommended preset set for account %s: %s", account_id, ", ".join(enabled) or "none")
    if enabled:
        flash("Enabled %s preset(s): %s." % (len(enabled), ", ".join(enabled)), "success")
    else:
        flash("All recommended presets were already enabled.", "info")
    return redirect(url_for("presets_list"))


@app.route("/presets/new", methods=["GET", "POST"])
@_require_auth
def preset_new():
    return _preset_form(None)


@app.route("/presets/<preset_id>")
@_require_auth
def preset_detail(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)
    return render_template(
        "preset_detail.html",
        preset=_preset_dict(row),
        risk_badges=RISK_BADGES,
        risk_hints=RISK_HINTS,
        action_labels=_ACTION_LABELS,
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/presets/<preset_id>/toggle", methods=["POST"])
@_require_auth
@_require_csrf
def preset_toggle(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)
    account_id = _account_for_post()
    if account_id is None:
        return _select_account_first()

    current_enabled, override = _preset_state(account_id, preset_id)
    new_enabled = not current_enabled
    _sync(account_id, row, new_enabled, override)

    label = "enabled" if new_enabled else "disabled"
    logger.info("User %s preset '%s' for account %s", label, row["name"], account_id)
    flash("Preset '%s' %s." % (row["name"], label), "success")
    return redirect(url_for("presets_list"))


@app.route("/presets/<preset_id>/destination", methods=["POST"])
@_require_auth
@_require_csrf
def preset_destination(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)
    account_id = _account_for_post()
    if account_id is None:
        return _select_account_first()

    destination = request.form.get("destination", "").strip()
    actions = _main_actions(_preset_dict(row)["rules"])
    folders = get_account_folders(account_id)
    if destination and not any(a.get("type") == "move" for a in actions):
        flash("'%s' does not move mail, so it has no destination." % row["name"], "danger")
        return redirect(url_for("presets_list"))
    if destination and destination not in folders and not config.enabled("create_missing_folders"):
        flash("Folder '%s' does not exist on the server." % destination, "danger")
        return redirect(url_for("presets_list"))

    enabled, old = _preset_state(account_id, preset_id)
    override = override_json(destination, (parse_override(old) or {}).get("mode"))
    if enabled:
        _sync(account_id, row, True, override, folders)
    else:
        set_account_preset(account_id, preset_id, False, override)
    logger.info("User set the destination of preset '%s' on account %s to %s", row["name"], account_id,
                destination or "the default")
    flash("'%s' now moves to %s." % (row["name"], destination or "its default folder"), "success")
    return redirect(url_for("presets_list"))


@app.route("/presets/<preset_id>/actions", methods=["GET", "POST"])
@_require_auth
def preset_actions_override(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)

    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()

    current_enabled, current_override = _preset_state(account_id, preset_id)
    rules = _preset_dict(row)["rules"]
    default_destination = _default_destination(rules)
    folders = get_account_folders(account_id)
    current = parse_override(current_override) or {"destination": "", "mode": "full"}

    error = None
    if request.method == "POST":
        _check_csrf()
        check_form_account(account_id, presets_list)
        new_override = None
        if request.form.get("clear", "") != "1":
            destination = request.form.get("destination", "").strip()
            mode = "flag_only" if request.form.get("flag_only") == "1" else "full"
            if destination and not default_destination:
                error = "'%s' does not move mail, so it has no destination." % row["name"]
            elif destination and folders and destination not in folders and not config.enabled("create_missing_folders"):
                error = "Folder '%s' does not exist on the server." % destination
            current = {"destination": destination, "mode": mode}
            new_override = override_json(destination, mode)

        if error is None:
            if current_enabled:
                _sync(account_id, row, True, new_override, folders)
            else:
                set_account_preset(account_id, preset_id, False, new_override)
            logger.info("User set the override of preset '%s' on account %s to %s", row["name"], account_id,
                        new_override or "the default")
            flash("Saved the actions of '%s'." % row["name"], "success")
            return redirect(url_for("presets_list"))

    ctx = account_context(get_account(account_id), folders, remember=False)
    destinations = list(folders)
    if current["destination"] and current["destination"] not in destinations:
        destinations.append(current["destination"])
    return render_template(
        "preset_actions.html",
        preset={"id": row["id"], "name": row["name"], "description": row["description"]},
        rules=rules,
        action_labels=_ACTION_LABELS,
        default_destination=default_destination,
        default_destination_label=_destination_label(default_destination, ctx),
        destinations=destinations,
        folders=folders,
        current=current,
        has_override=current_override is not None,
        account_name=_account_name(account_id),
        error=error,
        show_logout=bool(config.WEB_PASSWORD),
    ), (400 if error else 200)


def _preset_form(preset_id):
    row = get_preset(preset_id) if preset_id else None
    if preset_id and row is None:
        abort(404)
    preset = _preset_dict(row) if row else {
        "id": None, "name": "", "description": "", "category": "custom", "risk": "medium", "notes": "",
        "requires": [], "version": 1, "built_in": False,
        "rules": [{"name": "Rule 1", "match": "any",
                   "conditions": [{"field": "subject", "operator": "contains_any", "value": "first phrase|second phrase"}],
                   "actions": [{"type": "move", "destination": "{spam_folder}"}], "continue_processing": False}],
    }
    rules_text = json.dumps(preset["rules"], indent=2)
    error = None

    if request.method == "POST":
        _check_csrf()
        form = {
            "name": request.form.get("name", "").strip()[:120],
            "description": request.form.get("description", "").strip()[:500],
            "category": request.form.get("category", "").strip().lower()[:40] or "custom",
            "risk": request.form.get("risk", ""),
            "notes": request.form.get("notes", "").strip()[:2000],
        }
        rules_text = request.form.get("rules_json", "").strip()
        preset.update(form)
        rules = None
        if not form["name"]:
            error = "Name is required."
        elif form["risk"] not in RISKS:
            error = "Pick a risk."
        else:
            try:
                rules, error = validate_preset_rules(json.loads(rules_text))
            except (ValueError, RecursionError) as e:
                error = "Invalid JSON: %s" % e

        if error is None:
            if preset_id:
                update_preset(preset_id, rules=rules, **form)
                updated = get_preset(preset_id)
                for acct in get_all_accounts():
                    enabled, override = _preset_state(acct["id"], preset_id)
                    if enabled:
                        _sync(acct["id"], updated, True, override)
            else:
                insert_preset(rules=rules, **form)
            logger.info("User %s preset '%s'", "updated" if preset_id else "created", form["name"])
            flash("Preset '%s' %s." % (form["name"], "updated" if preset_id else "created"), "success")
            return redirect(url_for("presets_list"))

    return render_template(
        "preset_edit.html",
        preset=preset,
        rules_json=rules_text,
        risks=RISKS,
        form_action=url_for("preset_edit", preset_id=preset_id) if preset_id else url_for("preset_new"),
        error=error,
        show_logout=bool(config.WEB_PASSWORD),
    ), (400 if error else 200)


@app.route("/presets/<preset_id>/edit", methods=["GET", "POST"])
@_require_auth
def preset_edit(preset_id):
    return _preset_form(preset_id)


@app.route("/presets/<preset_id>/delete", methods=["POST"])
@_require_auth
@_require_csrf
def preset_delete(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)
    if row["built_in"]:
        flash("Built-in presets cannot be deleted.", "danger")
        return redirect(url_for("presets_list"))

    name = row["name"]
    db_delete_preset(preset_id)
    for acct in get_all_accounts():
        load_rules(acct["id"])
    logger.info("User deleted preset '%s'", name)
    flash("Preset '%s' deleted." % name, "success")
    return redirect(url_for("presets_list"))
