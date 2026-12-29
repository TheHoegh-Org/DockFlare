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
# dockflare/app/core/device_door.py
"""The door "Only my devices" for a published address.

The address stays on the internet, but Cloudflare Access only lets a visitor
in when the request comes from a device that runs the Cloudflare One client
(WARP) and is enrolled in the account's Zero Trust organisation. Access calls
that a device posture check of the type "gateway".

The door is an ordinary DockFlare access group with one rule:

    allow, include everyone, require {"device_posture": {"integration_uid": <check id>}}

so it is put in front of an address the same way as any other group. The
check itself is a rule at Cloudflare (GET/POST /accounts/{id}/devices/posture).
One that is already there is used; otherwise DockFlare creates one, which the
API token has to be allowed to do.

The group is kept as a built-in one. DockFlare's group editor builds a group's
rules from e-mail addresses, sign-in methods, IP ranges and countries, and
would save this group without its device check.
"""
import copy
import logging

import requests

from app import config
from app.core import cloudflare_api, state_manager

GROUP_ID = "only-my-devices"
GROUP_NAME = "Only my devices"
POLICY_NAME = "DockFlare-AccessGroup-" + GROUP_ID
CHECK_NAME = "DockFlare: enrolled device"
CHECK_TYPE = "gateway"


def posture_ids(policies):
    """The ids of the device checks a list of Access policies asks for."""
    found = []
    for policy in policies or []:
        if not isinstance(policy, dict):
            continue
        for part in ("include", "require"):
            rules = policy.get(part)
            for rule in rules if isinstance(rules, list) else []:
                if isinstance(rule, dict) and isinstance(rule.get("device_posture"), dict):
                    check_id = str(rule["device_posture"].get("integration_uid") or "")
                    if check_id and check_id not in found:
                        found.append(check_id)
    return found


def _call(method, endpoint, body=None):
    """One request. Returns (status, result) with status ok, forbidden or error."""
    try:
        payload = cloudflare_api.cf_api_request(method, endpoint, json_data=body, log_errors=False)
    except requests.exceptions.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        if code in (401, 403) or getattr(exc, "cf_error_code", None) == 10000:
            return "forbidden", None
        logging.warning("Device door: %s device check failed: %s", method, type(exc).__name__)
        return "error", None
    except Exception:  # pylint: disable=broad-except
        logging.exception("Device door: %s device check failed unexpectedly", method)
        return "error", None
    return "ok", payload.get("result") if isinstance(payload, dict) else None


def _device_check():
    """Find a "gateway" device check at Cloudflare, or create one. Returns (status, id)."""
    endpoint = "/accounts/%s/devices/posture" % config.CF_ACCOUNT_ID
    status, rows = _call("GET", endpoint)
    if status == "error":
        return "cloudflare", None
    if status == "ok":
        checks = [row for row in rows if isinstance(row, dict) and row.get("id") and row.get("type") == CHECK_TYPE] \
            if isinstance(rows, list) else []
        checks.sort(key=lambda row: row.get("name") != CHECK_NAME)
        if checks:
            return "ok", str(checks[0]["id"])
    # None is there, or the list may not be read: creating one says which.
    status, row = _call("POST", endpoint, {
        "name": CHECK_NAME, "type": CHECK_TYPE,
        "description": "The device is enrolled in this Zero Trust organisation and connected through the Cloudflare One client.",
    })
    if status == "ok" and isinstance(row, dict) and row.get("id"):
        return "ok", str(row["id"])
    return ("check_forbidden" if status == "forbidden" else "cloudflare"), None


def keep_built_in():
    """Mark the door as built-in if it has lost the mark. Returns True when it changed.

    After the state file was lost, DockFlare reads the door back from
    Cloudflare as an ordinary group. Left like that, editing it would save it
    without its device check.
    """
    with state_manager.state_lock:
        group = state_manager.access_groups.get(GROUP_ID)
        if not isinstance(group, dict) or group.get("system_policy") or not posture_ids(group.get("policies")):
            return False
        marked = copy.deepcopy(group)
        marked.update(system_policy=True, deletable=False)
        state_manager.access_groups[GROUP_ID] = marked
        state_manager.save_state()
    return True


def ensure_group():
    """Make sure the door exists. Returns {"success": True, "created": bool} or {"success": False, "error": code}.

    Codes: unconfigured; check_forbidden (the API token may neither find nor
    create the device check); cloudflare; persistence.
    """
    with state_manager.state_lock:
        if isinstance(state_manager.access_groups.get(GROUP_ID), dict):
            return {"success": True, "created": False}
    if not config.CF_ACCOUNT_ID or not config.CF_API_TOKEN:
        return {"success": False, "error": "unconfigured"}

    status, check_id = _device_check()
    if status != "ok":
        return {"success": False, "error": status}

    group = {
        "id": GROUP_ID,
        "display_name": GROUP_NAME,
        "session_duration": "24h",
        "app_launcher_visible": False,
        "auto_redirect_to_identity": False,
        "public_mode": False,
        "allowed_idps": [],
        "policies": [{
            "name": POLICY_NAME,
            "decision": "allow",
            "include": [{"everyone": {}}],
            "require": [{"device_posture": {"integration_uid": check_id}}],
        }],
        "system_policy": True,
        "deletable": False,
    }
    with state_manager.state_lock:
        if isinstance(state_manager.access_groups.get(GROUP_ID), dict):
            return {"success": True, "created": False}
        state_manager.access_groups[GROUP_ID] = group
        if not state_manager.save_state():
            state_manager.access_groups.pop(GROUP_ID, None)
            return {"success": False, "error": "persistence"}

    if config.USE_REUSABLE_POLICIES:
        # As for any group: the reusable policy at Cloudflare is made now, so the first address finds it.
        from app.core import reusable_policies
        try:
            reusable_policies.sync_access_group_to_reusable_policy(GROUP_ID)
        except Exception:  # pylint: disable=broad-except
            logging.exception("Device door: the reusable policy could not be written yet")
    logging.info("Device door: created the access group '%s' with device check %s.", GROUP_ID, check_id)
    return {"success": True, "created": True}
