import json
from flask import render_template, request, redirect, url_for, abort, flash
from boxwatchr import config
from boxwatchr.database import (
    get_preset, get_account_presets, set_account_preset, get_all_accounts, upsert_preset,
    delete_preset as db_delete_preset, sync_preset_rules,
)
from boxwatchr.presets import pick_spam_folder
from boxwatchr.rules import load_rules, validate_rule, refresh_missing_destinations
from boxwatchr.web.app import (
    app, _require_auth, _require_csrf, _check_csrf, _account_name, resolve_account_id,
    _select_account_first, account_chooser, check_form_account, get_account_folders, logger,
)


def _loads(value):
    return json.loads(value) if isinstance(value, str) else value


def _preset_state(account_id, preset_id):
    for ap in get_account_presets(account_id):
        if ap["id"] == preset_id:
            return bool(ap["ap_enabled"]), ap["actions_override"]
    return False, None


def _validate_preset(name, patterns, actions):
    """Return an error message, or None when patterns and actions are a valid rule."""
    if not isinstance(patterns, list) or not isinstance(actions, list):
        return "Patterns and actions must both be JSON arrays."
    validated = validate_rule({"name": name or "preset", "match": "any", "conditions": patterns, "actions": actions})
    if validated is None or len(validated["actions"]) != len(actions):
        return ("Patterns or actions are invalid. Each pattern needs a known field, operator and value; "
                "each action a known type, and move actions a destination.")
    return None


def _spam_folder_override(account_id, preset_row):
    """Override that points the preset's move actions at this account's spam folder.

    Returns (override_json_or_None, folder_or_None, folders_reachable).
    """
    folders = get_account_folders(account_id)
    target = pick_spam_folder(folders) if folders else None
    actions = _loads(preset_row["default_actions"])
    if not target or not any(a.get("type") == "move" and a.get("destination") != target for a in actions):
        return None, target, bool(folders)
    override = [dict(a, destination=target) if a.get("type") == "move" else a for a in actions]
    return json.dumps(override), target, True


@app.route("/presets")
@_require_auth
def presets_list():
    account_id = resolve_account_id(require=True)
    if account_id is None:
        return account_chooser("Presets", "bi-shield-fill")

    presets = []
    for row in get_account_presets(account_id):
        presets.append({
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "category": row["category"],
            "patterns": _loads(row["patterns"]),
            "default_actions": _loads(row["default_actions"]),
            "built_in": row["built_in"],
            "enabled": bool(row["ap_enabled"]),
        })

    return render_template(
        "presets.html",
        presets=presets,
        account_name=_account_name(account_id),
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/presets/<preset_id>")
@_require_auth
def preset_detail(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)

    preset = {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "category": row["category"],
        "patterns": _loads(row["patterns"]),
        "default_actions": _loads(row["default_actions"]),
        "built_in": row["built_in"],
    }

    return render_template(
        "preset_detail.html",
        preset=preset,
        show_logout=bool(config.WEB_PASSWORD),
    )


@app.route("/presets/<preset_id>/toggle", methods=["POST"])
@_require_auth
@_require_csrf
def preset_toggle(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)

    account_id = resolve_account_id(require=True)
    if account_id is None:
        return _select_account_first()
    check_form_account(account_id, presets_list)

    current_enabled, override = _preset_state(account_id, preset_id)
    new_enabled = not current_enabled
    notice = None
    if new_enabled and override is None:
        override, folder, reachable = _spam_folder_override(account_id, row)
        if override:
            notice = "Matches move to '%s'." % folder
        elif not reachable:
            notice = "Could not read the folder list, so the default destination is used. Check it under Actions."

    set_account_preset(account_id, preset_id, new_enabled, override)
    sync_preset_rules(account_id, row, new_enabled, override)
    load_rules(account_id)

    label = "enabled" if new_enabled else "disabled"
    logger.info("User %s preset '%s' for account %s", label, row["name"], account_id)
    flash(" ".join(filter(None, ["Preset '%s' %s." % (row["name"], label), notice])), "success")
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
    default_actions = _loads(row["default_actions"])
    folders = get_account_folders(account_id)

    error = None
    actions_text = None
    if request.method == "POST":
        _check_csrf()
        check_form_account(account_id, presets_list)
        new_override = None
        if request.form.get("clear", "") != "1":
            actions_text = request.form.get("actions_json", "").strip()
            destination = request.form.get("destination", "").strip()
            try:
                parsed = json.loads(actions_text)
            except (ValueError, RecursionError) as e:
                error = "Could not parse actions JSON: %s" % e
                parsed = None
            if error is None and destination:
                if folders and destination not in folders:
                    error = "Folder '%s' does not exist on the server." % destination
                elif isinstance(parsed, list):
                    parsed = [dict(a, destination=destination) if isinstance(a, dict) and a.get("type") == "move" else a
                              for a in parsed]
            if error is None:
                error = _validate_preset(row["name"], _loads(row["patterns"]), parsed)
            if error is None:
                new_override = json.dumps(parsed)

        if error is None:
            set_account_preset(account_id, preset_id, current_enabled, new_override)
            if current_enabled:
                sync_preset_rules(account_id, row, True, new_override)
                load_rules(account_id)
                if folders:
                    refresh_missing_destinations(account_id, folders)
            logger.info("User updated actions_override for preset '%s' on account %s", row["name"], account_id)
            flash("Saved actions for '%s'." % row["name"], "success")
            return redirect(url_for("presets_list"))

    override_view = default_actions
    if current_override:
        try:
            override_view = json.loads(current_override)
        except ValueError:
            override_view = []
    if actions_text is None:
        actions_text = json.dumps(override_view, indent=2)
    current_destination = next(
        (a.get("destination") for a in override_view if isinstance(a, dict) and a.get("type") == "move"), ""
    )

    return render_template(
        "preset_actions.html",
        preset={
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
        },
        default_actions_json=json.dumps(default_actions, indent=2),
        actions_json=actions_text,
        has_override=current_override is not None,
        folders=folders,
        current_destination=current_destination,
        account_name=_account_name(account_id),
        error=error,
        show_logout=bool(config.WEB_PASSWORD),
    ), (400 if error else 200)


@app.route("/presets/<preset_id>/edit", methods=["GET", "POST"])
@_require_auth
def preset_edit(preset_id):
    row = get_preset(preset_id)
    if row is None:
        abort(404)

    error = None
    preset = {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "category": row["category"],
        "built_in": row["built_in"],
    }
    patterns_text = json.dumps(_loads(row["patterns"]), indent=2)
    actions_text = json.dumps(_loads(row["default_actions"]), indent=2)

    if request.method == "POST":
        _check_csrf()

        preset["name"] = request.form.get("name", "").strip()
        preset["description"] = request.form.get("description", "").strip()
        patterns_text = request.form.get("patterns_json", "").strip()
        actions_text = request.form.get("actions_json", "").strip()

        new_patterns = new_actions = None
        if not preset["name"]:
            error = "Name is required."
        else:
            try:
                new_patterns = json.loads(patterns_text)
                new_actions = json.loads(actions_text)
            except (ValueError, RecursionError) as e:
                error = "Invalid JSON: %s" % e
        if error is None:
            error = _validate_preset(preset["name"], new_patterns, new_actions)

        if error is None:
            upsert_preset(
                preset_id=preset_id,
                name=preset["name"],
                description=preset["description"],
                category=preset["category"],
                patterns_json=json.dumps(new_patterns),
                default_actions_json=json.dumps(new_actions),
                built_in=preset["built_in"],
            )
            updated = get_preset(preset_id)
            for acct in get_all_accounts():
                enabled, override = _preset_state(acct["id"], preset_id)
                if enabled:
                    sync_preset_rules(acct["id"], updated, True, override)
                    load_rules(acct["id"])

            logger.info("User updated preset '%s'", preset["name"])
            flash("Preset '%s' updated." % preset["name"], "success")
            return redirect(url_for("presets_list"))

    return render_template(
        "preset_edit.html",
        preset=preset,
        patterns_json=patterns_text,
        actions_json=actions_text,
        error=error,
        show_logout=bool(config.WEB_PASSWORD),
    ), (400 if error else 200)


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
