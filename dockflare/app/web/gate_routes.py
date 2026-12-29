# DockFlare: Automates Cloudflare Tunnel ingress from Docker labels.
# Copyright (C) 2025 ChrispyBacon-Dev <https://github.com/ChrispyBacon-dev/DockFlare>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# dockflare/app/web/gate_routes.py
"""Routes behind the dashboard's gate view.

Three routes: one reads the overview, one moves a service to another door,
and one shares a container with the account's own devices or stops sharing
it. Editing what a door asks stays in the Access Policies page.
"""
import copy
import logging
import socket

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
from flask_wtf.csrf import generate_csrf

import app as app_module
from app import config, cloudflared_agent_state, publish_state_event, tunnel_state
from app.core import access_log, account_inventory, device_door, private_access, warp_status
from app.core.access_manager import handle_access_policy_from_labels
from app.core.access_policy_rules import effective_access_policies
from app.core.gate_overview import build_overview
from app.core.state_manager import (
    access_groups,
    identity_providers,
    list_agents,
    managed_rules,
    save_state,
    state_lock,
)

gate_bp = Blueprint('gate', __name__)

UNSHARED_NAMES_SHOWN = 6


def tunnel_summary():
    """Say in one word how the tunnel is doing, for the top bar."""
    name = tunnel_state.get("name") or config.TUNNEL_NAME or ""
    if config.USE_EXTERNAL_CLOUDFLARED:
        return {"state": "external", "name": name}
    if tunnel_state.get("error"):
        return {"state": "error", "name": name}
    container = cloudflared_agent_state.get("container_status")
    if tunnel_state.get("id") and container == "running":
        return {"state": "running", "name": name}
    if container in ("exited", "dead", "not_found", "docker_unavailable"):
        return {"state": "stopped", "name": name}
    return {"state": "starting", "name": name}


@gate_bp.app_context_processor
def inject_tunnel_summary():
    if not getattr(current_user, "is_authenticated", False):
        return {"shell_tunnel": None}
    return {"shell_tunnel": tunnel_summary()}


def _docker_inventory(rules, containers, private_names=()):
    """Return container names by id, and the running containers nothing points at.

    containers is one Docker listing (None when Docker did not answer).
    private_names are the containers shared with the account's devices: they
    have a row in the gate, so they are not listed as unshared.
    """
    if containers is None:
        return {}, None

    used = {rule.get("container_id") for rule in rules.values() if rule.get("container_id")}
    own_id = socket.gethostname()
    tunnel_container = getattr(config, "CLOUDFLARED_CONTAINER_NAME", None)
    names, unshared = {}, []
    for container in containers:
        try:
            attrs = getattr(container, "attrs", None) or {}
            raw_names = attrs.get("Names") or []
            name = str(raw_names[0] if raw_names else getattr(container, "name", "") or "").lstrip("/")
            container_id = container.id
            names[container_id] = name
            running = container.status == "running"
        except Exception:  # pylint: disable=broad-except
            continue
        if not running or container_id in used or not name or name in private_names:
            continue
        if name == tunnel_container or (len(own_id) >= 12 and container_id.startswith(own_id)):
            continue
        unshared.append(name)
    unshared.sort(key=str.lower)
    return names, {"names": unshared[:UNSHARED_NAMES_SHOWN], "total": len(unshared)}


def build_gate_payload(live=True, tz_offset_minutes=0):
    """Collect state and build the overview.

    With live=False nothing is asked of Cloudflare; cached answers are used
    where there are any. The dashboard page renders with that, so it never
    waits for Cloudflare, and then fetches the live version.
    """
    device_door.keep_built_in()
    with state_lock:
        rules = copy.deepcopy(dict(managed_rules))
        groups = copy.deepcopy(dict(access_groups))
        idps = copy.deepcopy(dict(identity_providers))
    agents = list_agents()

    # One Docker listing serves the names, the unshared strip and private access.
    containers = private_access.list_containers()
    private = private_access.snapshot(containers)
    container_names, unshared = _docker_inventory(
        rules, containers, {entry.get("name") for entry in private["entries"]})

    zone_defaults = {}
    for rule in rules.values():
        zone = str(rule.get("zone_name") or "").strip().lower()
        if zone and zone not in zone_defaults and not rule.get("access_policy_type") and not rule.get("access_app_id"):
            zone_defaults[zone] = access_log.zone_has_default_policy(zone, cached_only=not live)

    sign_ins = access_log.get_sign_ins(cached_only=not live)

    overview = build_overview(
        rules, groups, agents=agents, idps=idps, container_names=container_names,
        sign_ins=sign_ins, zone_defaults=zone_defaults, tz_offset_minutes=tz_offset_minutes,
        warp=warp_status.get_status(cached_only=not live), private=private,
        account=account_inventory.get_inventory(cached_only=not live),
    )
    overview["unshared"] = unshared
    overview["tunnel"] = tunnel_summary()
    return overview


@gate_bp.route('/ui/gate/overview')
@login_required
def gate_overview():
    try:
        tz_offset = int(request.args.get('tz', 0))
    except (TypeError, ValueError):
        tz_offset = 0
    payload = build_gate_payload(live=True, tz_offset_minutes=tz_offset)
    # The dashboard stays open for hours; this keeps its token for the door switch fresh.
    payload["csrf"] = generate_csrf()
    response = jsonify(payload)
    response.headers['Cache-Control'] = 'no-store'
    return response


def _door_is(rule, group_id):
    """True when the rule's recorded access matches the wanted door."""
    current = rule.get("access_group_id")
    current = [current] if isinstance(current, str) else list(current or [])
    if not group_id:
        return not rule.get("access_app_id") and not rule.get("access_policy_type") and not current
    return rule.get("access_policy_type") == "group" and current == [group_id] and bool(rule.get("access_app_id"))


@gate_bp.route('/ui/gate/access', methods=['POST'])
@login_required
def set_service_door():
    """Move one service behind another door: an access group, or none.

    The Cloudflare work is done by the same function that applies Docker
    labels. This route only decides whether to call it and checks afterwards
    that the rule really ended up behind the wanted door; if it did not,
    nothing is recorded as changed.
    """
    data = request.get_json(silent=True) or {}
    rule_key = str(data.get("rule_key") or "")
    group_id = str(data.get("group_id") or "")

    with state_lock:
        rule = managed_rules.get(rule_key)
        if not rule:
            return jsonify({"success": False, "error": "not_found"}), 404
        if rule.get("status") != "active":
            return jsonify({"success": False, "error": "stopped"}), 409
        make_device_door = group_id == device_door.GROUP_ID and group_id not in access_groups
    if make_device_door:
        # The door "Only my devices" is made the first time it is asked for.
        made = device_door.ensure_group()
        if not made["success"]:
            logging.warning("Gate view: the door 'Only my devices' could not be made (%s).", made["error"])
            status = 409 if made["error"] in ("check_forbidden", "unconfigured") else 502
            return jsonify({"success": False, "error": made["error"]}), status
        warp_status.forget_cached()

    with state_lock:
        rule = managed_rules.get(rule_key)
        if not rule:
            return jsonify({"success": False, "error": "not_found"}), 404
        if rule.get("status") != "active":
            return jsonify({"success": False, "error": "stopped"}), 409
        if group_id:
            group = access_groups.get(group_id)
            if not isinstance(group, dict):
                return jsonify({"success": False, "error": "unknown_group"}), 404
            # A group without rules would make the label path remove the Access app.
            if not effective_access_policies(group):
                return jsonify({"success": False, "error": "empty_group"}), 409
        hostname = rule.get("hostname")
        path = rule.get("path")
        had_override = bool(rule.get("access_policy_ui_override"))
        if _door_is(rule, group_id):
            return jsonify({"success": True, "changed": False})
        # Keep label reconciliation away from this rule's access while it is being changed.
        rule["access_policy_ui_override"] = True
        if group_id and not rule.get("access_app_id"):
            # A recorded fingerprint without an Access app describes nothing; with it
            # in place the same door would look applied and never be sent to Cloudflare.
            rule["access_app_config_hash"] = None

    try:
        handle_access_policy_from_labels(
            rule_key,
            {"hostname": hostname, "path": path, "access_group": [group_id] if group_id else None,
             "access_policy_type": None},
            ignore_ui_override=True,
        )
    except Exception:  # pylint: disable=broad-except
        logging.exception("Gate view: changing access for %s failed", rule_key)

    with state_lock:
        rule = managed_rules.get(rule_key)
        applied = bool(rule) and _door_is(rule, group_id)
        if rule:
            rule["access_policy_ui_override"] = True if applied else had_override
        save_state()

    publish_state_event('snapshot_refresh')
    if not applied:
        logging.warning("Gate view: access for %s was not changed; Cloudflare did not confirm it.", rule_key)
        return jsonify({"success": False, "error": "cloudflare"}), 502
    logging.info("Gate view: %s now uses %s.", rule_key, group_id or "no access policy")
    return jsonify({"success": True, "changed": True})


@gate_bp.route('/ui/gate/private', methods=['POST'])
@login_required
def set_private_access():
    """Share one container with the account's own devices, or stop sharing it.

    Expects {"container": name, "share": true|false}. The work, and what can
    go wrong, is in private_access.enable and private_access.disable.
    """
    data = request.get_json(silent=True) or {}
    name = str(data.get("container") or "").strip()
    share = data.get("share")
    if not name or not isinstance(share, bool):
        return jsonify({"success": False, "error": "bad_request"}), 400

    result = private_access.enable(name) if share else private_access.disable(name)
    if not result["success"]:
        error = result["error"]
        logging.warning("Gate view: private access for %r was not changed (%s).", name[:80], error)
        if error == "closing":
            # Stopped, but not gone at Cloudflare yet: the gate shows it as being closed.
            publish_state_event('snapshot_refresh')
        status = 502 if error in ("cloudflare", "persistence", "closing") else 409
        return jsonify({"success": False, "error": error}), status
    if result.get("changed"):
        publish_state_event('snapshot_refresh')
    return jsonify({"success": True, "changed": bool(result.get("changed"))})
