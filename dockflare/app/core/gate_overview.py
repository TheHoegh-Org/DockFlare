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

With the account inventory (account_inventory) the picture covers the whole
Cloudflare account, not only what DockFlare made: every name that leads to a
tunnel, a Worker or an address behind Cloudflare is a service with the source
"cloudflare", and the Access application in front of it is read into a door.
Such a door is "public", "auth", "networks" (no sign-in, only chosen networks
get through) or "closed" (no rule lets a person in).

The devices side (WARP, the Cloudflare One client) adds two things. A door can
ask for a device check on top of its other questions: then its visitors come
from the account's own devices. And a container can be shared privately: it
has no address on the internet, only a route for enrolled devices. Those are
services of the kind "private", behind the one door of the kind "devices".
"""
import datetime

from app.core import account_gate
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


def _networks(rules):
    """The address ranges a list of rules names."""
    found = []
    for rule in rules:
        if isinstance(rule, dict) and "ip" in rule:
            value = str((rule["ip"] or {}).get("ip") or "").strip()
            if value and value not in found:
                found.append(value)
    return found


# Rules that ask where a visitor comes from or what they sit at, not who they are.
_PLACE_RULES = {"geo", "ip", "device_posture"}


def describe_policies(policies, idps_by_id=None, sign_in_methods=None):
    """Read a list of Access policies as the three questions the gate asks.

    Returns public (True when everyone is let through without signing in) and
    checks: where (a country rule or the networks a visitor must come from),
    who (how one signs in), list (who is let in) and device (the device checks
    every way in asks for). A check that the policies do not contain is None.

    limited is True when nobody signs in and only chosen networks or countries
    are let through. varies is True when the policies do not all ask the same,
    so the checks are the short version and not the whole truth.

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
    # Without a rule that lets people sign in, what skips the gate is the only way in.
    limited = not public and not allow and bool(bypass)
    deciding = open_bypass if public else bypass if limited else allow

    ip_bypass = []
    if not limited:
        for policy in bypass:
            for ip in _networks(_as_list(policy.get("include"))):
                if ip not in ip_bypass:
                    ip_bypass.append(ip)

    emails, domains, method_ids, other_rules = [], [], [], []
    everyone = False
    varies = False
    blocked_sets, only_sets, device_sets, network_sets = [], [], [], []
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
        included = set(_rule_types(include))
        places = included & _PLACE_RULES
        if places and included - places and not limited:
            # "This person, or anyone from that network": more get in than the list shows.
            varies = True
        if include and not included - {"geo", "ip"}:
            # Only a place is named: everyone who signs in from there.
            everyone = True
        # A device check that must pass: one the policy requires, or the only thing it includes.
        asked = [rule for rule in require if "device_posture" in rule]
        if not asked and include and all("device_posture" in rule for rule in include):
            asked = include
            everyone = True
        device_sets.append({
            str((rule["device_posture"] or {}).get("integration_uid") or "") for rule in asked
        } - {""})
        # The networks a visitor must come from: required ones, or the only thing the policy includes.
        networks = _networks(require)
        if not networks and include and (limited or included == {"ip"}):
            networks = _networks(include)
        network_sets.append(set(networks))
        blocked_sets.append({
            str((rule["geo"] or {}).get("country_code") or "").upper()
            for rule in exclude if "geo" in rule
        } - {""})
        only_sets.append({
            str((rule["geo"] or {}).get("country_code") or "").upper()
            for rule in require + include if "geo" in rule
        } - {""})
        if any(rule_type != "geo" for rule_type in _rule_types(exclude)):
            # "Everyone but ...": fewer get in than the list shows.
            varies = True
        for rule_type in _rule_types(include + require + exclude):
            if rule_type and rule_type not in _KNOWN_RULE_TYPES and rule_type not in other_rules:
                other_rules.append(rule_type)

    def uneven(sets):
        return any(sets) and not all(sets)

    where = None
    if deciding:
        # A country only counts as blocked when every deciding policy blocks it.
        blocked = set.intersection(*blocked_sets) if blocked_sets else set()
        only = set.union(*only_sets) if only_sets and all(only_sets) else set()
        networks = set.union(*network_sets) if network_sets and all(network_sets) else set()
        if only:
            where = {"mode": "only", "countries": sorted(only)}
        elif blocked:
            where = {"mode": "block", "countries": sorted(blocked)}
        if networks:
            where = where or {"mode": "networks", "countries": []}
            where["networks"] = sorted(networks)
        if (uneven(device_sets) or uneven(network_sets) or uneven(only_sets)
                or set.union(*blocked_sets) != blocked):
            varies = True

    who = None
    people = None
    device = None
    if not public and not limited and device_sets and all(device_sets):
        # Only when every deciding policy asks for one: otherwise there is a way in without it.
        device = {"ids": sorted(set.union(*device_sets))}
    if not public and not limited:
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
        "limited": limited,
        "checks": {"where": where, "who": who, "list": people, "device": device},
        "ip_bypass": ip_bypass,
        "other_rules": other_rules,
        "extra_policies": len(other_decisions),
        "varies": varies,
        "empty": not policies,
    }


def _terms(rules, idps_by_id, posture, tokens):
    """One side of a policy as a list of plain terms, for the page to put into words."""
    terms = []
    for rule in _as_list(rules):
        if not isinstance(rule, dict) or not rule:
            continue
        kind = next(iter(rule))
        body = rule[kind] if isinstance(rule[kind], dict) else {}
        if kind == "email":
            terms.append({"t": "email", "v": str(body.get("email") or "").strip().lower()})
        elif kind == "email_domain":
            terms.append({"t": "domain", "v": str(body.get("domain") or "").strip().lower().lstrip("@")})
        elif kind == "everyone":
            terms.append({"t": "everyone", "v": ""})
        elif kind == "login_method":
            known = idps_by_id.get(body.get("id")) or {}
            terms.append({"t": "pin" if known.get("type") == "onetimepin" else "method",
                          "v": str(known.get("name") or known.get("type") or "")})
        elif kind == "geo":
            terms.append({"t": "country", "v": str(body.get("country_code") or "").upper()})
        elif kind == "ip":
            terms.append({"t": "network", "v": str(body.get("ip") or "")})
        elif kind == "device_posture":
            known = (posture or {}).get(str(body.get("integration_uid") or "")) or {}
            terms.append({"t": "device", "v": str(known.get("name") or "")})
        elif kind == "service_token":
            known = (tokens or {}).get(str(body.get("token_id") or "")) or {}
            terms.append({"t": "token", "v": str(known.get("name") or "")})
        elif kind == "any_valid_service_token":
            terms.append({"t": "any_token", "v": ""})
        else:
            terms.append({"t": "other", "v": str(kind)})
    return terms


def policy_lines(policies, idps_by_id=None, posture=None, tokens=None):
    """Every policy in the order Cloudflare tries them: who it names, what it requires, who it leaves out."""
    lines = []
    for policy in policies or []:
        if not isinstance(policy, dict):
            continue
        lines.append({
            "name": str(policy.get("name") or ""),
            # allow, bypass (no sign-in), deny (block) or non_identity (a program with a key)
            "decision": str(policy.get("decision") or ""),
            "include": _terms(policy.get("include"), idps_by_id or {}, posture, tokens),
            "require": _terms(policy.get("require"), idps_by_id or {}, posture, tokens),
            "exclude": _terms(policy.get("exclude"), idps_by_id or {}, posture, tokens),
            # True: the policy is a shared one that other applications may use too.
            "shared": bool(policy.get("reusable")),
        })
    return lines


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
    where = checks.get("where")
    if where and checks.get("device"):
        return "other"
    if where:
        if where.get("networks"):
            # Country and network together cannot be told apart either.
            return "other" if where.get("countries") else "network"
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


_DOOR_ORDER = {"open": 0, "public": 1, "networks": 2, "auth": 3, "zone": 4, "custom": 5, "closed": 6,
               "broken": 7, "devices": 8}


def _account_door(door_id, info, idps_by_id):
    """A door that was made at Cloudflare, outside DockFlare, read from its policies."""
    door = _build_door(door_id, "custom", {}, {}, idps_by_id)
    door["source"] = "cloudflare"
    if info is None:
        # The Access applications could not be read, so it is not known what is asked.
        door["policy_type"] = "unread"
        return door
    described = describe_policies(info["policies"], idps_by_id, info["methods"])
    # The name its makers gave it, where every application behind it uses the same one.
    distinct = {tuple(names) for names in info["names"]}
    only = next(iter(distinct)) if len(distinct) == 1 else ()
    door["name"] = only[0] if len(only) == 1 else ""
    door["apps"] = sorted(info["apps"], key=str.lower)
    lets_people_in = any(policy.get("decision") == "allow" for policy in info["policies"])
    if described["public"]:
        door["kind"] = "public"
    elif described["limited"] and described["checks"]["where"]:
        door["kind"] = "networks"
    elif lets_people_in:
        door["kind"] = "auth"
    else:
        # Nothing lets a person in: only programs with a key, or nobody at all.
        door["kind"] = "closed"
        described["checks"].update(who=None, list=None, device=None)
    door["checks"] = described["checks"]
    door["ip_bypass"] = described["ip_bypass"]
    door["other_rules"] = described["other_rules"]
    door["extra_policies"] = described["extra_policies"]
    # True: the checks are the short version; the rules of each address say the rest.
    door["varies"] = described["varies"]
    # How another address made at Cloudflare can be put behind this door: "own" (it gets a copy of
    # the rules), "reusable" (it links to the shared rules the door is made of) or "" (it cannot).
    door["copy"] = info.get("form", "")
    return door


def _network_entry(route):
    """One private network the account's devices are carried to, in the shape of a service."""
    return {
        "id": "net:" + route["id"],
        "kind": "network",
        "tag": route["name"],
        "hostname": "",
        "path": "",
        "address": route["network"],
        "url": None,
        "target": route["via"],
        "target_host": "",
        "target_port": "",
        "machine": "",
        "source": "cloudflare",
        "status": "running" if route["up"] else "stopped",
        "delete_at": None,
        "zone": "",
        "tunnel": route["via"],
        "access_override": False,
        "unconfirmed": False,
        "zone_default": False,
        "app_id": "",
        "counted": False,
        "allowed": 0,
        "denied": 0,
        "reasons": {},
        "door": PRIVATE_DOOR_ID,
        "route": {key: route[key] for key in ("network", "via", "via_kind", "via_state", "routing_off",
                                              "network_name", "profiles")},
    }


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
                   warp=None, private=None, account=None):
    """Assemble the gate overview.

    rules, groups, agents and idps are snapshots of DockFlare's state.
    container_names maps container ids to names. sign_ins is the answer of
    access_log.get_sign_ins() or None. zone_defaults maps a zone name to True
    when a zone-wide Access policy covers it. warp is the answer of
    warp_status.get_status() and private that of private_access.snapshot();
    without them the overview holds nothing about devices. account is the
    answer of account_inventory.get_inventory(); with it the overview also
    holds what was made at Cloudflare outside DockFlare.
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

    # What was made at Cloudflare outside DockFlare. An address DockFlare manages is drawn from its own state.
    found = None
    posture = (warp or {}).get("posture")
    # Without the list of tunnels nothing can be said about where a name leads: then only DockFlare's own is drawn.
    if account is not None and account.get("status") == "ok":
        for idp_id, known in (account.get("idps") or {}).items():
            idps_by_id.setdefault(idp_id, known)
        found = account_gate.read(account, describe_policies, now=now,
                                  skip_hosts=[service["hostname"] for service in services])
        apps_by_id = {app.get("id"): app for app in account.get("apps") or []}
        # The shared rules DockFlare keeps for its own Access Groups: their lists are changed in the group.
        kept = account_gate.kept_rules(groups)
        for service in found["services"]:
            door_id = service["door"]
            if door_id not in doors:
                if door_id == "open":
                    doors[door_id] = _build_door("open", "open", {}, groups, idps_by_id)
                else:
                    doors[door_id] = _account_door(door_id, found["doors"].get(door_id), idps_by_id)
            # Every policy of its application, in the order Cloudflare tries them.
            policies = [policy for policy in service.pop("policies") if isinstance(policy, dict)]
            service["rules"] = policy_lines(policies, idps_by_id, posture, account.get("tokens"))
            behind = set((found["doors"].get(door_id) or {}).get("app_ids") or [])
            for place, (policy, line) in enumerate(zip(policies, service["rules"])):
                # The place of the rule, which a change of its list names it by.
                line["i"] = place
                # The name of DockFlare's own Access Group, where the rule is the one DockFlare keeps for it.
                line["kept"] = kept.get(policy.get("id"), "") if policy.get("reusable") else ""
                # True: the rule names people, and the gate can add to its list or take away from it.
                line["people"] = bool(service["control"]["lists"] and policy.get("id") and not line["kept"]
                                      and account_gate.names_people(policy))
                # For a shared rule: how many applications use it. A change of it changes them all.
                line["used"] = found["shared"].get(policy.get("id"), 0) if policy.get("reusable") else 0
                # The other rules behind the same door that read exactly the same: a change "for the whole
                # door" writes them too. Counted the way account_control.edit_list picks them.
                twins = account_gate.same_rules(found["doors"].get(door_id), apps_by_id, policy, kept) \
                    if line["people"] else []
                line["twins"] = len(twins)
                # Where one of those is a shared rule: the applications behind other doors that use it as well.
                reached = set()
                for _app_id, twin in twins:
                    if twin.get("reusable"):
                        reached.update(found["users"].get(twin.get("id")) or [])
                line["twins_out"] = len(reached - behind)
            del service["real_path"]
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

    # An application can stand in front of several addresses; then the address says which one was asked for.
    by_app, by_domain = {}, {}
    for service in services:
        if service["app_id"]:
            by_app.setdefault(service["app_id"], []).append(service)
        for address in service.get("match") or [service["address"].lower()]:
            by_domain.setdefault(address, service)
    keys = (found or {}).get("keys") or {}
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
            owners = by_app.get(event.get("app_uid")) or []
            service = owners[0] if len(owners) == 1 else None
            if service is None:
                # The log of a wildcard application does not say which address was asked for.
                fallback = owners[0] if owners and "*" not in domain else None
                service = by_domain.get(domain) or fallback or by_domain.get(domain.split("/", 1)[0])
            if service is None:
                unmatched += 1
                continue
            door = doors[service["door"]]
            matched += 1
            reason = ""
            # A program that came with a key: the log names the key where a person's e-mail would be.
            machine = event.get("connection") == "nonidentity" or (event.get("email") or "") in keys
            if event.get("allowed"):
                service["allowed"] += 1
                door["allowed"] += 1
                allowed_total += 1
            else:
                reason = "other" if machine else infer_stop_reason(event, door)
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
                    "who": (keys.get(email, "") if machine else email) or event.get("ip") or "",
                    # True: not a person, a program that came with a key (a service token).
                    "machine": machine,
                    "allowed": bool(event.get("allowed")),
                    "service": service["id"],
                    "door": door["id"],
                    "reason": reason,
                    # True: the page can put this person on the list. For a door made at Cloudflare
                    # that takes an address with exactly one rule that names people.
                    "can_add": reason == "list" and "@" in email and (
                        door["editable"] or sum(1 for line in service.get("rules") or [] if line.get("people")) == 1),
                })

        # A door DockFlare cannot read may ask for a sign-in too. Where the log
        # holds sign-ins for such an address, they are drawn like the others.
        for service in services:
            if service["allowed"] or service["denied"]:
                service["counted"] = True

    # DockFlare's own doors first, by name; then the ones made at Cloudflare, the busiest first.
    door_list = sorted(doors.values(), key=lambda d: (
        _DOOR_ORDER.get(d["kind"], 9), d.get("source") == "cloudflare",
        -len(d["services"]) if d.get("source") == "cloudflare" else 0, d["name"].lower(), d["id"]))

    # What kind of device check a door asks for, where Cloudflare could be asked.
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
        service.pop("match", None)

    def reach(service):
        kind = doors[service["door"]]["kind"]
        if kind in ("open", "public"):
            return "open"
        if kind == "auth" and not service["unconfirmed"]:
            return "asking"
        if kind in ("networks", "closed"):
            return kind
        return "unknown"

    reaches = [reach(service) for service in services]
    running = sum(1 for s in services if s["status"] == "running")
    public_count = len(services)

    # Privately shared containers stand behind one door of their own. They are
    # added last: the totals and the sign-in log are about published addresses.
    private_services = [_private_entry(entry) for entry in _as_list((private or {}).get("entries"))
                        if isinstance(entry, dict) and entry.get("name")]
    private_services.sort(key=lambda s: (s["status"] != "running", s["tag"].lower()))
    # Private networks stand behind the same door: only enrolled devices are carried to them.
    networks = [_network_entry(route) for route in (found or {}).get("routes") or []]
    if private_services or networks:
        door = _build_door(PRIVATE_DOOR_ID, "devices", {}, groups, idps_by_id)
        door["system"] = True
        door["checks"]["device"] = {"ids": [], "kind": "enrolled", "names": []}
        door["services"] = [service["id"] for service in private_services + networks]
        door_list.append(door)
        for service in private_services + networks:
            del service["app_id"]
        services.extend(private_services + networks)

    devices = _devices_block(warp, private, rules) if (warp is not None or private is not None) else None
    if devices is not None and found is not None:
        # Who may enrol a device, where the account says so.
        devices["enrol"] = found["enrol"]
    whole = None
    if account is not None:
        whole = {
            # How the tunnel list could be read: ok, forbidden, missing, error, unconfigured or loading.
            "status": str(account.get("status") or "loading"),
            # The same for every part, so the page can say what it could not see.
            "parts": dict(account.get("parts") or {}),
            "truncated": bool(account.get("truncated")),
            "fetched_at": _iso(account.get("fetched_at")),
            "tunnels": (found or {}).get("tunnels") or [],
            # Names in DNS that do not pass Cloudflare: its doors do not apply to them.
            "outside": (found or {}).get("outside") or [],
            "notes": (found or {}).get("notes") or [],
        }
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
            # No sign-in, but only chosen networks get through; and doors no person gets through.
            "limited": reaches.count("networks"),
            "closed": reaches.count("closed"),
            "private": len(private_services),
            "networks": len(networks),
        },
        # None when the caller did not ask about devices.
        "warp": devices,
        # None when the caller did not ask about the whole account.
        "account": whole,
        "sign_ins": {
            "status": status,
            # False when every address is open: then there is nothing for the log to hold.
            "expected": any(door["kind"] not in ("open", "public", "networks", "devices") for door in door_list),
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
