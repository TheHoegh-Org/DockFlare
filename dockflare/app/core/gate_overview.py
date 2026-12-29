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
# dockflare/app/core/gate_overview.py
"""Build the dashboard's gate overview.

The gate view draws every published address, the door it stands behind and
what that door asks of a visitor. This module turns DockFlare's state into
that picture. It is pure: state goes in, a JSON-ready dict comes out. It does
not call Cloudflare or Docker and it does not change anything.

Words used here:
  service  one managed rule, i.e. one published address
  door     what decides who reaches a service: nothing ("open"), one or more
           access groups ("public" or "auth"), the zone-wide policy ("zone"), a
           policy DockFlare cannot read ("custom"), or an access group that is
           gone or has no rules ("broken")
  check    one question a door asks: where are you, who are you, are you on the list

The devices side (WARP, the Cloudflare One client) adds two things. A door can
ask for a device check on top of its other questions: then its visitors come
from the account's own devices. And a container can be shared privately: it
has no address on the internet, only a route for enrolled devices. Those are
services of the kind "private", behind the one door of the kind "devices".
"""
import datetime

from app.core.access_policy_rules import effective_access_policies, is_system_access_group
from app.core.device_door import GROUP_ID as DEVICE_GROUP_ID, GROUP_NAME as DEVICE_GROUP_NAME
from app.core.private_access import split_needs

RECENT_LIMIT = 20
DEVICES_SHOWN = 12
CONTAINERS_SHOWN = 60
PRIVATE_DOOR_ID = "devices"

# Rule types the checks below understand. Anything else in a policy is counted
# and named, so the picture never claims to show the whole policy when it does not.
_KNOWN_RULE_TYPES = {"email", "email_domain", "everyone", "login_method", "geo", "ip", "device_posture"}


def _as_list(value):
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [item for item in value if item]
    return [value]


def _iso(value):
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str) and value:
        return value
    return None


def _clean_path(path):
    text = str(path or "").strip()
    if not text or text == "/":
        return ""
    return "/" + text.strip("/")


def parse_target(service):
    """Split a rule's service string into scheme, host and port."""
    text = str(service or "").strip()
    if text.startswith("http_status:"):
        return {"scheme": "http_status", "host": "", "port": "", "text": text, "code": text.split(":", 1)[1]}
    if "://" not in text:
        return {"scheme": text, "host": "", "port": "", "text": text}
    scheme, rest = text.split("://", 1)
    host_port = rest.split("/", 1)[0]
    host, port = host_port, ""
    if host_port.startswith("["):
        end = host_port.find("]")
        if end != -1:
            host = host_port[: end + 1]
            port = host_port[end + 2:] if host_port[end + 1: end + 2] == ":" else ""
    elif host_port.count(":") == 1:
        host, port = host_port.split(":", 1)
    return {"scheme": scheme, "host": host, "port": port, "text": text}


def _rule_types(rules):
    return [next(iter(rule), None) for rule in rules if isinstance(rule, dict) and rule]


def describe_policies(policies, idps_by_id=None, sign_in_methods=None):
    """Read a list of Access policies as the three questions the gate asks.

    Returns public (True when everyone is let through without signing in) and
    checks: where (a country rule), who (how one signs in), list (who is
    let in) and device (the device checks every way in asks for). A check that
    the policies do not contain is None.

    sign_in_methods are the ids of the methods the door accepts, when the
    caller knows them; without it the policies' own sign-in rules are used.
    """
    idps_by_id = idps_by_id or {}
    policies = [policy for policy in (policies or []) if isinstance(policy, dict)]
    allow = [p for p in policies if p.get("decision") == "allow"]
    bypass = [p for p in policies if p.get("decision") == "bypass"]
    other_decisions = [p for p in policies if p.get("decision") not in ("allow", "bypass")]

    def has_everyone(policy):
        return any("everyone" in rule for rule in _as_list(policy.get("include")) if isinstance(rule, dict))

    open_bypass = [p for p in bypass if has_everyone(p)]
    public = bool(open_bypass)
    deciding = open_bypass if public else allow

    ip_bypass = []
    for policy in bypass:
        for rule in _as_list(policy.get("include")):
            ip = (rule.get("ip") or {}).get("ip") if isinstance(rule, dict) else None
            if ip and ip not in ip_bypass:
                ip_bypass.append(ip)

    emails, domains, method_ids, other_rules = [], [], [], []
    everyone = False
    blocked_sets, only_sets, device_sets = [], [], []
    for policy in deciding:
        include = [r for r in _as_list(policy.get("include")) if isinstance(r, dict)]
        require = [r for r in _as_list(policy.get("require")) if isinstance(r, dict)]
        exclude = [r for r in _as_list(policy.get("exclude")) if isinstance(r, dict)]
        for rule in include + require:
            if "email" in rule:
                value = str((rule["email"] or {}).get("email") or "").strip().lower()
                if value and value not in emails:
                    emails.append(value)
            elif "email_domain" in rule:
                value = str((rule["email_domain"] or {}).get("domain") or "").strip().lower().lstrip("@")
                if value and value not in domains:
                    domains.append(value)
            elif "login_method" in rule:
                value = (rule["login_method"] or {}).get("id")
                if value and value not in method_ids:
                    method_ids.append(value)
        if any("everyone" in rule for rule in include):
            everyone = True
        # A device check that must pass: one the policy requires, or the only thing it includes.
        asked = [rule for rule in require if "device_posture" in rule]
        if not asked and include and all("device_posture" in rule for rule in include):
            asked = include
            everyone = True
        device_sets.append({
            str((rule["device_posture"] or {}).get("integration_uid") or "") for rule in asked
        } - {""})
        blocked_sets.append({
            str((rule["geo"] or {}).get("country_code") or "").upper()
            for rule in exclude if "geo" in rule
        } - {""})
        only_sets.append({
            str((rule["geo"] or {}).get("country_code") or "").upper()
            for rule in require + include if "geo" in rule
        } - {""})
        for rule_type in _rule_types(include + require + exclude):
            if rule_type and rule_type not in _KNOWN_RULE_TYPES and rule_type not in other_rules:
                other_rules.append(rule_type)

    where = None
    if deciding:
        # A country only counts as blocked when every deciding policy blocks it.
        blocked = set.intersection(*blocked_sets) if blocked_sets else set()
        only = set.union(*only_sets) if only_sets and all(only_sets) else set()
        if only:
            where = {"mode": "only", "countries": sorted(only)}
        elif blocked:
            where = {"mode": "block", "countries": sorted(blocked)}

    who = None
    people = None
    device = None
    if not public and device_sets and all(device_sets):
        # Only when every deciding policy asks for one: otherwise there is a way in without it.
        device = {"ids": sorted(set.union(*device_sets))}
    if not public:
        ids = method_ids if sign_in_methods is None else [idp for idp in _as_list(sign_in_methods) if idp]
        methods = []
        for idp_id in ids:
            known = idps_by_id.get(idp_id) or {}
            methods.append({
                "id": idp_id,
                "type": str(known.get("type") or ""),
                "name": str(known.get("name") or ""),
            })
        who = {"methods": methods, "any": not methods}
        people = {"emails": emails, "domains": domains, "everyone": everyone}

    return {
        "public": public,
        "checks": {"where": where, "who": who, "list": people, "device": device},
        "ip_bypass": ip_bypass,
        "other_rules": other_rules,
        "extra_policies": len(other_decisions),
        "empty": not policies,
    }


def _on_list(email, people):
    if not people:
        return True
    if people.get("everyone"):
        return True
    if not email:
        return False
    email = str(email).strip().lower()
    if email in people.get("emails", []):
        return True
    return email.rsplit("@", 1)[-1] in people.get("domains", [])


def infer_stop_reason(event, door):
    """Guess which check stopped a refused sign-in.

    Cloudflare's log says that a sign-in was refused, not why. A refused
    visitor has signed in, so what stopped them is the door's own rules:
    someone who is not on the list was stopped there; someone who is on it can
    only have met the country rule or the device check. With both of those in
    place the log cannot tell them apart, and anything else stays "other" too.
    """
    checks = door.get("checks") or {}
    people = checks.get("list")
    if people is not None and not people.get("everyone") and not _on_list(event.get("email"), people):
        return "list" if event.get("email") else "other"
    if checks.get("where") and checks.get("device"):
        return "other"
    if checks.get("where"):
        return "where"
    if checks.get("device"):
        return "device"
    return "other"


def _door_for_rule(rule, groups, zone_defaults):
    """Return (door id, kind, details) for one rule."""
    policy_type = rule.get("access_policy_type") or None
    group_ids = [str(g) for g in _as_list(rule.get("access_group_id"))]
    zone = str(rule.get("zone_name") or "").strip().lower()

    if policy_type == "group" and group_ids:
        return "g:" + "+".join(sorted(group_ids)), "group", {"group_ids": group_ids}
    if policy_type == "default_tld":
        return "zone:" + zone, "zone", {"zone": zone}
    if policy_type in (None, "none", "public_no_policy") or (policy_type == "group" and not group_ids):
        if rule.get("access_app_id"):
            return "custom:unknown", "custom", {"policy_type": "unknown"}
        if zone and zone_defaults.get(zone):
            return "zone:" + zone, "zone", {"zone": zone}
        return "open", "open", {}
    return "custom:" + str(policy_type), "custom", {"policy_type": str(policy_type)}


def _service_entry(rule_key, rule, agents, container_names):
    hostname = str(rule.get("hostname") or rule_key.split("|", 1)[0])
    path = _clean_path(rule.get("path"))
    address = hostname + path
    target = parse_target(rule.get("service"))
    source = str(rule.get("source") or "docker")

    agent_id = rule.get("agent_id")
    agent = agents.get(agent_id) if agent_id else None
    machine = ""
    if agent_id:
        machine = str((agent or {}).get("display_name") or str(agent_id)[:8])

    container_id = rule.get("container_id")
    tag = ""
    if container_id:
        tag = container_names.get(container_id, "")
        if not tag and agent:
            for item in _as_list(agent.get("last_complete_containers")):
                if isinstance(item, dict) and item.get("id") == container_id:
                    tag = str(item.get("name") or "")
                    break
    if not tag:
        tag = target["host"].strip("[]") or hostname.lstrip("*.").split(".", 1)[0]
    tag = tag.lstrip("/")

    stopped = rule.get("status") == "pending_deletion"
    return {
        "id": rule_key,
        "kind": "public",
        "tag": tag,
        "hostname": hostname,
        "path": path,
        "address": address,
        "url": None if hostname.startswith("*") else "https://" + address,
        "target": target["text"],
        "target_host": target["host"],
        "target_port": target["port"],
        "machine": machine,
        "source": source,
        "status": "stopped" if stopped else "running",
        "delete_at": _iso(rule.get("delete_at")) if stopped else None,
        "zone": str(rule.get("zone_name") or ""),
        "tunnel": str(rule.get("tunnel_name") or ""),
        "access_override": bool(rule.get("access_policy_ui_override")),
        # State names a group but no Access app was recorded: Cloudflare may not enforce it.
        "unconfirmed": rule.get("access_policy_type") == "group" and bool(_as_list(rule.get("access_group_id")))
                       and not rule.get("access_app_id"),
        "app_id": str(rule.get("access_app_id") or ""),
        "counted": False,
        "allowed": 0,
        "denied": 0,
        "reasons": {},
    }


def _group_sign_in_methods(group):
    """The ids of the sign-in methods one access group accepts; empty means any.

    These are the methods its allow rules name, or else the ones the group is
    limited to. DockFlare offers the visitor the methods of all groups on an
    address together, so a door with several groups accepts the union.
    """
    ids = []
    for policy in effective_access_policies(group):
        if not isinstance(policy, dict) or policy.get("decision") != "allow":
            continue
        for rule in _as_list(policy.get("include")) + _as_list(policy.get("require")):
            if isinstance(rule, dict) and "login_method" in rule:
                value = (rule["login_method"] or {}).get("id")
                if value and value not in ids:
                    ids.append(value)
    return ids or [idp for idp in _as_list(group.get("allowed_idps")) if idp]


def _build_door(door_id, kind, details, groups, idps_by_id):
    door = {
        "id": door_id,
        "kind": kind,
        "name": "",
        "group_ids": details.get("group_ids", []),
        "zone": details.get("zone", ""),
        "policy_type": details.get("policy_type", ""),
        "missing_groups": [],
        # Why a "broken" door is broken: "missing" or "empty".
        "broken": "",
        "editable": False,
        "system": False,
        "session": "",
        "checks": {"where": None, "who": None, "list": None, "device": None},
        "ip_bypass": [],
        "other_rules": [],
        "extra_policies": 0,
        "services": [],
        "allowed": 0,
        "denied": 0,
        "reasons": {},
    }
    if kind != "group":
        return door

    policies, names, methods = [], [], []
    for group_id in door["group_ids"]:
        group = groups.get(group_id)
        if not isinstance(group, dict):
            door["missing_groups"].append(group_id)
            names.append(group_id)
            continue
        names.append(str(group.get("display_name") or group_id))
        policies.extend(effective_access_policies(group))
        for idp in _group_sign_in_methods(group):
            if idp not in methods:
                methods.append(idp)
        if not door["session"]:
            door["session"] = str(group.get("session_duration") or "")
    door["name"] = " + ".join(names)

    described = describe_policies(policies, idps_by_id, methods)
    if described["empty"]:
        # Nothing says what this door asks, so the picture must not pretend to know.
        door["kind"] = "broken"
        door["broken"] = "missing" if door["missing_groups"] else "empty"
        door["session"] = ""
        return door

    door["kind"] = "public" if described["public"] else "auth"
    door["checks"] = described["checks"]
    door["ip_bypass"] = described["ip_bypass"]
    door["other_rules"] = described["other_rules"]
    door["extra_policies"] = described["extra_policies"]

    if len(door["group_ids"]) == 1 and not door["missing_groups"]:
        group_id = door["group_ids"][0]
        group = groups[group_id]
        door["system"] = is_system_access_group(group_id, group)
        door["editable"] = not door["system"] and not group.get("external_policy")
    return door


_DOOR_ORDER = {"open": 0, "public": 1, "auth": 2, "zone": 3, "custom": 4, "broken": 5, "devices": 6}


def _private_entry(entry):
    """One privately shared container, in the shape of a service."""
    name = str(entry.get("name") or "")
    ip = str(entry.get("ip") or "")
    host = str(entry.get("hostname") or "") if entry.get("name_state") == "ok" else ""
    ports = [port for port in _as_list(entry.get("ports")) if isinstance(port, int)]
    state = str(entry.get("state") or "error")
    return {
        "id": "private:" + name,
        "kind": "private",
        "tag": name,
        "hostname": host,
        "path": "",
        # The name when Cloudflare took it, else the address; neither while the container is away.
        "address": host or ip,
        "url": None,
        "target": name,
        "target_host": name,
        "target_port": str(ports[0]) if len(ports) == 1 else "",
        "machine": "",
        "source": "private",
        "status": "running" if state == "active" else "stopped",
        "delete_at": None,
        "zone": "",
        "tunnel": "",
        "access_override": False,
        "unconfirmed": False,
        "zone_default": False,
        "app_id": "",
        "counted": False,
        "allowed": 0,
        "denied": 0,
        "reasons": {},
        "door": PRIVATE_DOOR_ID,
        "private": {
            "name": name,
            "ip": ip,
            "host": host,
            "ports": ports,
            # active, waiting (the container is not running) or error (Cloudflare did not take the route)
            "state": state,
            "error": str(entry.get("error") or ""),
            # ok, off (not a host name), or why Cloudflare did not take the name
            "name_state": str(entry.get("name_state") or "off"),
            "since": _iso(entry.get("since")),
        },
    }


def _devices_block(warp, private, rules):
    """What the gate shows about the account's own devices and what they can be given."""
    warp = warp or {}
    private = private or {}
    devices = [device for device in _as_list(warp.get("devices")) if isinstance(device, dict)]
    shared = {str(entry.get("name") or "") for entry in _as_list(private.get("entries")) if isinstance(entry, dict)}
    published = {rule.get("container_id") for rule in rules.values()
                 if isinstance(rule, dict) and rule.get("container_id")}
    containers = []
    for info in _as_list(private.get("containers")):
        if not isinstance(info, dict) or not info.get("name") or info["name"] in shared:
            continue
        containers.append({
            "name": str(info["name"]),
            # False: the container is not on the Docker network the tunnel can reach.
            "reachable": bool(info.get("ip")),
            "ports": [port for port in _as_list(info.get("ports")) if isinstance(port, int)],
            "published": info.get("id") in published,
        })
    containers.sort(key=lambda item: item["name"].lower())
    subnet = str(private.get("subnet") or "")
    names_subnet = str((warp.get("names") or {}).get("subnet") or "")
    return {
        # How the device list could be read: ok, forbidden, missing, error, unconfigured or loading.
        "status": str(warp.get("status") or "loading"),
        "count": len(devices),
        "truncated": bool(warp.get("truncated")),
        "devices": [{
            "name": str(device.get("name") or ""),
            "kind": str(device.get("kind") or ""),
            "user": str(device.get("user") or ""),
            "last_seen": _iso(device.get("last_seen")),
        } for device in devices[:DEVICES_SHOWN]],
        "team": str((warp.get("team") or {}).get("name") or ""),
        # None where Cloudflare could not be asked.
        "proxy": warp.get("proxy") if isinstance(warp.get("proxy"), dict) else None,
        # What the default device profile's Split Tunnels need before the Docker
        # network's addresses are carried; None while that network is not known.
        "split": split_needs(warp.get("split"), subnet) if subnet else None,
        # The same for the range a private name is answered from; None where it could not be read.
        "names": split_needs(warp.get("split"), names_subnet) if names_subnet else None,
        "private": {
            "available": bool(private.get("available")),
            "reason": str(private.get("reason") or ""),
            "network": str(private.get("network") or ""),
            "subnet": subnet,
        },
        "containers": containers[:CONTAINERS_SHOWN],
        "containers_total": len(containers),
    }


def _bucket_index(at, now, offset_minutes):
    shift = offset_minutes * 60
    current = int((now.timestamp() + shift) // 3600)
    return current - int((at.timestamp() + shift) // 3600)


def build_overview(rules, groups, agents=None, idps=None, container_names=None,
                   sign_ins=None, zone_defaults=None, now=None, tz_offset_minutes=0,
                   warp=None, private=None):
    """Assemble the gate overview.

    rules, groups, agents and idps are snapshots of DockFlare's state.
    container_names maps container ids to names. sign_ins is the answer of
    access_log.get_sign_ins() or None. zone_defaults maps a zone name to True
    when a zone-wide Access policy covers it. warp is the answer of
    warp_status.get_status() and private that of private_access.snapshot();
    without them the overview holds nothing about devices.
    """
    rules = rules or {}
    groups = groups or {}
    agents = agents or {}
    container_names = container_names or {}
    zone_defaults = zone_defaults or {}
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        tz_offset_minutes = max(-840, min(840, int(tz_offset_minutes)))
    except (TypeError, ValueError):
        tz_offset_minutes = 0

    idps_by_id = {}
    for value in (idps or {}).values():
        if isinstance(value, dict) and value.get("cloudflare_id"):
            idps_by_id[value["cloudflare_id"]] = value

    doors = {}
    services = []
    for rule_key in sorted(rules):
        rule = rules[rule_key]
        if not isinstance(rule, dict):
            continue
        service = _service_entry(rule_key, rule, agents, container_names)
        # With a zone-wide policy, an address without a door of its own is not open.
        service["zone_default"] = bool(zone_defaults.get(service["zone"].strip().lower()))
        door_id, kind, details = _door_for_rule(rule, groups, zone_defaults)
        if door_id not in doors:
            doors[door_id] = _build_door(door_id, kind, details, groups, idps_by_id)
        service["door"] = door_id
        services.append(service)

    services.sort(key=lambda s: (s["status"] != "running", s["tag"].lower(), s["address"].lower()))
    for service in services:
        doors[service["door"]]["services"].append(service["id"])

    # Sign-ins: Cloudflare only logs them where a door makes people sign in.
    status = (sign_ins or {}).get("status") or "loading"
    events = (sign_ins or {}).get("events") or []
    hours = [{"allowed": 0, "denied": 0} for _ in range(24)]
    recent = []
    matched = unmatched = allowed_total = denied_total = 0

    by_id = {service["id"]: service for service in services}
    by_app = {service["app_id"]: service for service in services if service["app_id"]}
    by_domain = {service["address"].lower(): service for service in services}
    for service in services:
        service["counted"] = (status == "ok" and doors[service["door"]]["kind"] == "auth"
                              and not service["unconfirmed"])

    if status == "ok":
        for event in events:
            # Counted is what the 24 hour bars show: this clock hour and the 23 before it.
            index = _bucket_index(event["at"], now, tz_offset_minutes)
            if not 0 <= index < 24:
                continue
            # A door made by hand can cover one path of an address.
            domain = event.get("app_domain") or ""
            service = (by_app.get(event.get("app_uid")) or by_domain.get(domain)
                       or by_domain.get(domain.split("/", 1)[0]))
            if service is None:
                unmatched += 1
                continue
            door = doors[service["door"]]
            matched += 1
            reason = ""
            if event.get("allowed"):
                service["allowed"] += 1
                door["allowed"] += 1
                allowed_total += 1
            else:
                reason = infer_stop_reason(event, door)
                service["denied"] += 1
                service["reasons"][reason] = service["reasons"].get(reason, 0) + 1
                door["denied"] += 1
                door["reasons"][reason] = door["reasons"].get(reason, 0) + 1
                denied_total += 1
            hours[23 - index]["allowed" if event.get("allowed") else "denied"] += 1
            if len(recent) < RECENT_LIMIT:
                email = event.get("email") or ""
                recent.append({
                    "key": event.get("ray_id") or "|".join([_iso(event["at"]), email, service["id"]]),
                    "at": _iso(event["at"]),
                    "who": email or event.get("ip") or "",
                    "allowed": bool(event.get("allowed")),
                    "service": service["id"],
                    "door": door["id"],
                    "reason": reason,
                    "can_add": reason == "list" and door["editable"] and "@" in email,
                })

        # A door DockFlare cannot read may ask for a sign-in too. Where the log
        # holds sign-ins for such an address, they are drawn like the others.
        for service in services:
            if service["allowed"] or service["denied"]:
                service["counted"] = True

    door_list = sorted(doors.values(), key=lambda d: (_DOOR_ORDER.get(d["kind"], 9), d["name"].lower(), d["id"]))

    # What kind of device check a door asks for, where Cloudflare could be asked.
    posture = (warp or {}).get("posture")
    for door in door_list:
        device = door["checks"].get("device")
        if not device:
            continue
        known = [posture.get(check_id) or {} for check_id in device["ids"]] if isinstance(posture, dict) else []
        kinds = [str(check.get("type") or "") for check in known]
        device["kind"] = ("gateway" if "gateway" in kinds else "warp" if "warp" in kinds
                          else "other" if any(kinds) else "unknown")
        device["names"] = [str(check.get("name") or "") for check in known if check.get("name")]

    options = [{"id": "", "kind": "open", "name": "", "system": False, "empty": False, "device": False}]
    for group_id in sorted(groups, key=lambda g: str((groups[g] or {}).get("display_name") or g).lower()):
        group = groups[group_id]
        if not isinstance(group, dict) or group.get("hide_from_ui"):
            continue
        described = describe_policies(effective_access_policies(group))
        options.append({
            "id": group_id,
            "kind": "public" if described["public"] else "auth",
            "name": str(group.get("display_name") or group_id),
            "system": is_system_access_group(group_id, group),
            # A door without rules cannot be put in front of anything.
            "empty": described["empty"],
            "device": bool(described["checks"].get("device")),
        })
    if warp is not None and not isinstance(groups.get(DEVICE_GROUP_ID), dict):
        # Offered before it exists: choosing it creates the group and its device check.
        options.append({"id": DEVICE_GROUP_ID, "kind": "auth", "name": DEVICE_GROUP_NAME, "system": True,
                        "empty": False, "device": True, "new": True})
    options.sort(key=lambda o: (_DOOR_ORDER.get(o["kind"], 9), o["name"].lower()))

    for service in services:
        del service["app_id"]

    def reach(service):
        kind = doors[service["door"]]["kind"]
        if kind in ("open", "public"):
            return "open"
        if kind == "auth" and not service["unconfirmed"]:
            return "asking"
        return "unknown"

    reaches = [reach(service) for service in services]
    running = sum(1 for s in services if s["status"] == "running")
    public_count = len(services)

    # Privately shared containers stand behind one door of their own. They are
    # added last: the totals and the sign-in log are about published addresses.
    private_services = [_private_entry(entry) for entry in _as_list((private or {}).get("entries"))
                        if isinstance(entry, dict) and entry.get("name")]
    private_services.sort(key=lambda s: (s["status"] != "running", s["tag"].lower()))
    if private_services:
        door = _build_door(PRIVATE_DOOR_ID, "devices", {}, groups, idps_by_id)
        door["system"] = True
        door["checks"]["device"] = {"ids": [], "kind": "enrolled", "names": []}
        door["services"] = [service["id"] for service in private_services]
        door_list.append(door)
        for service in private_services:
            del service["app_id"]
        services.extend(private_services)

    devices = _devices_block(warp, private, rules) if (warp is not None or private is not None) else None
    return {
        "generated_at": _iso(now),
        "doors": door_list,
        "services": services,
        "options": options,
        "totals": {
            "services": public_count,
            "running": running,
            "stopped": public_count - running,
            # Reached without a sign-in, after a sign-in, or not known from here:
            # the door is kept at Cloudflare, cannot be read, or was never confirmed.
            "open": reaches.count("open"),
            "asking": reaches.count("asking"),
            "unknown": reaches.count("unknown"),
            "private": len(private_services),
        },
        # None when the caller did not ask about devices.
        "warp": devices,
        "sign_ins": {
            "status": status,
            # False when every address is open: then there is nothing for the log to hold.
            "expected": any(door["kind"] not in ("open", "public", "devices") for door in door_list),
            "window_hours": (sign_ins or {}).get("window_hours") or 24,
            "truncated": bool((sign_ins or {}).get("truncated")),
            "fetched_at": _iso((sign_ins or {}).get("fetched_at")),
            "total": matched,
            "allowed": allowed_total,
            "denied": denied_total,
            "unmatched": unmatched,
            "hours": hours,
            "recent": recent,
        },
    }
