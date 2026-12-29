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
# dockflare/app/core/account_gate.py
"""Read the account inventory as ways in.

account_inventory says what the account holds: tunnels, names in DNS, Access
applications, routes. This module works out what that means for a visitor:
which addresses lead somewhere, through which tunnel, to what, and which
Access application decides who gets in. It is pure: the inventory goes in, a
JSON-ready dict comes out, and nothing is asked of Cloudflare.

How an address is followed, the way Cloudflare does it:

  1. The name in DNS says where a visitor is sent: to a tunnel (a CNAME to
     <tunnel>.cfargotunnel.com), to a Worker, to an address behind Cloudflare
     (proxied), or straight to an address without passing Cloudflare at all.
  2. Before the tunnel, Access looks for an application for the address. The
     most exact one wins: the address with a path, then the bare name, then a
     wildcard such as *.example.com. Without one, nobody is asked anything.
  3. The tunnel's own list of public hostnames is tried from the top; the
     first rule that fits the name and the path says which service answers.
"""
import datetime
import fnmatch
import hashlib
import json
import re

from app.core.access_log import parse_time
from app.core.private_access import COMMENT_PREFIX, split_needs

UP = ("healthy", "degraded")
# The door of every address when the Access applications could not be read.
UNREAD_DOOR = "cf:unread"

# Applications that are not a door in front of an address.
_NOT_A_DOOR = ("warp", "app_launcher", "dash_sso", "saas", "bookmark", "biso", "infrastructure")

_SECRET_PART = re.compile(r"^[A-Za-z0-9_\-]{20,}$")


def _as_list(value):
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [item for item in value if item]
    return [value]


def split_address(address):
    """Split an Access application's address into name and path ("" for none)."""
    host, _, path = str(address or "").strip().partition("/")
    path = "/" + path.strip("/") if path.strip("/") else ""
    return host.lower().rstrip("."), path


def mask_path(path):
    """Hide the parts of a path that look like a key, so the page never shows one."""
    parts = []
    for part in str(path or "").split("/"):
        if _SECRET_PART.match(part) and re.search(r"[0-9]", part) and re.search(r"[A-Za-z]", part):
            part = "\u2026"
        parts.append(part)
    return "/".join(parts)


def host_fits(pattern, host):
    """True when an Access application's name pattern covers the name.

    A * stands for part of one label and never for a dot: *.example.com covers
    a.example.com, but neither example.com nor a.b.example.com.
    """
    pattern, host = str(pattern or "").lower(), str(host or "").lower()
    if not pattern or not host:
        return False
    if "*" not in pattern:
        return pattern == host
    return re.fullmatch("[^.]+".join(re.escape(piece) for piece in pattern.split("*")), host) is not None


def rule_fits(pattern, host):
    """True when a tunnel's public hostname covers the name, the way the connector matches it.

    There a leading *. stands for everything below the domain, however deep.
    """
    pattern, host = str(pattern or "").lower(), str(host or "").lower()
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and len(host) > len(pattern) - 1
    return pattern == host


def route_fits(pattern, host):
    """True when a Worker route's name pattern covers the name: there a * stands for anything."""
    pattern, host = str(pattern or "").lower(), str(host or "").lower()
    return bool(pattern and host) and fnmatch.fnmatchcase(host, pattern)


def path_fits(pattern, path):
    """True when an application's path covers the asked path. Both start with / or are empty."""
    if not pattern:
        return True
    path = path or "/"
    if "*" in pattern:
        return fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(path, pattern.rstrip("/") + "/*")
    return path == pattern or path.startswith(pattern.rstrip("/") + "/")


def pick_rule(rules, host, path):
    """The tunnel rule that answers host and path: the first that fits, as the connector does it."""
    for rule in rules:
        if not rule_fits(rule["hostname"], host):
            continue
        if not rule["path"]:
            return rule
        try:
            if re.search(rule["path"], path or "/"):
                return rule
        except re.error:
            continue
    return None


def landing_rule(rules, host):
    """The rule a visitor of the name meets, and whether only some paths lead in.

    The front page decides. Where the front page is answered with an error and
    another rule for the same name leads to a service, that rule is the one to
    show: the name is in use, for some paths only.
    """
    front = pick_rule(rules, host, "/")
    if front is not None and not front["service"].startswith("http_status:"):
        return front, False
    for rule in rules:
        if rule_fits(rule["hostname"], host) and not rule["service"].startswith("http_status:"):
            return rule, True
    return front, False


def label_of(host, zones=()):
    """A short name for an address: its first label, or the domain's for a bare domain."""
    host = str(host or "")
    name = host[2:] if host.startswith("*.") else host
    for zone in zones:
        if name == zone:
            return zone.split(".", 1)[0]
    return name.split(".", 1)[0] or host


def zone_of(host, zones):
    name = host[2:] if host.startswith("*.") else host
    best = ""
    for zone in zones:
        if (name == zone or name.endswith("." + zone)) and len(zone) > len(best):
            best = zone
    return best


def app_for(apps, host, path):
    """The Access application that decides for host and path, with how it was found.

    Returns (app, address, exact). exact is False when only a wildcard covers
    the name. The most exact one wins: a named host before a wildcard, and a
    longer path before a shorter one.
    """
    best, best_key = None, None
    for app in apps:
        for address in app["domains"]:
            app_host, app_path = split_address(address)
            if not host_fits(app_host, host) or not path_fits(app_path, path):
                continue
            key = ("*" not in app_host, len(app_host.replace("*", "")), len(app_path))
            if best_key is None or key > best_key:
                best, best_key = (app, address, "*" not in app_host), key
    return best or (None, "", False)


def machines_of(policies, tokens, now):
    """The service tokens an application lets in without a sign-in."""
    found, seen, any_token = [], set(), False
    for policy in policies:
        if not isinstance(policy, dict) or policy.get("decision") != "non_identity":
            continue
        for rule in _as_list(policy.get("include")):
            if not isinstance(rule, dict):
                continue
            if "any_valid_service_token" in rule:
                any_token = True
            token_id = str((rule.get("service_token") or {}).get("token_id") or "")
            if not token_id or token_id in seen:
                continue
            seen.add(token_id)
            known = tokens.get(token_id) or {}
            expires = parse_time(known.get("expires_at"))
            found.append({
                "name": str(known.get("name") or ""),
                "expires_at": known.get("expires_at"),
                "expired": bool(expires and expires <= now),
                "last_seen": known.get("last_seen"),
                # False: the policy names a token that is no longer in the account.
                "known": bool(known),
            })
    found.sort(key=lambda item: item["name"].lower())
    return found, any_token


def people_policies(policies):
    """The policies that decide for people: everything but the service-token ones."""
    return [policy for policy in policies if isinstance(policy, dict) and policy.get("decision") != "non_identity"]


def sign_in_methods(policies, app_idps):
    """The ids of the sign-in methods an application accepts; empty means any.

    A policy can require a method. Where none does, the application's own
    choice of methods counts.
    """
    ids = []
    for policy in policies:
        if policy.get("decision") != "allow":
            continue
        for rule in _as_list(policy.get("include")) + _as_list(policy.get("require")):
            if isinstance(rule, dict) and "login_method" in rule:
                value = (rule["login_method"] or {}).get("id")
                if value and value not in ids:
                    ids.append(value)
    return ids or [idp for idp in app_idps if idp]


def door_key(policies, described, methods):
    """One id for every application that asks the same of a visitor.

    Applications whose checks read the same share a door, whatever their
    policies are called. Where the checks are only the short version, the
    policies have to be the same rule for rule.
    """
    checks = described["checks"]
    people = checks.get("list") or {}
    shape = {
        "public": described["public"],
        "limited": described["limited"],
        "where": checks.get("where"),
        "who": None if checks.get("who") is None else sorted(methods),
        "emails": sorted(people.get("emails") or []),
        "domains": sorted(people.get("domains") or []),
        "everyone": bool(people.get("everyone")),
        "listed": checks.get("list") is not None,
        "device": sorted((checks.get("device") or {}).get("ids") or []),
        "ip": sorted(described.get("ip_bypass") or []),
    }
    if described["varies"] or described["other_rules"] or described["extra_policies"]:
        def side(rules):
            return sorted(json.dumps(rule, sort_keys=True) for rule in _as_list(rules) if isinstance(rule, dict))
        shape["rules"] = [[str(p.get("decision") or ""), side(p.get("include")), side(p.get("require")),
                           side(p.get("exclude"))] for p in policies]
    digest = hashlib.sha1(json.dumps(shape, sort_keys=True).encode("utf-8")).hexdigest()
    return "cf:" + digest[:12]


def _versions(tunnel):
    """The cloudflared versions a tunnel's connectors run. A WARP Connector reports none."""
    return sorted({c["version"] for c in tunnel["connectors"] if c["version"] and c["version"].lower() != "n/a"})


def _via_tunnel(tunnel):
    since = sorted(c["since"] for c in tunnel["connectors"] if c["since"])
    return {
        "kind": "tunnel",
        "name": tunnel["name"],
        "state": tunnel["state"],
        "connections": tunnel["connections"],
        "colos": tunnel["colos"],
        "versions": _versions(tunnel),
        "ips": sorted({c["ip"] for c in tunnel["connectors"] if c["ip"]}),
        "since": since[0] if since else None,
        "last_seen": tunnel.get("last_disconnected"),
    }


def read(inventory, describe, skip_hosts=(), now=None):
    """Work out the account's ways in.

    describe is gate_overview.describe_policies; it is passed in so that this
    module and the overview read a policy the same way. skip_hosts are the
    addresses DockFlare manages itself: they are drawn from DockFlare's own
    state. Returns a dict with:

      services  one per address that is meant to lead somewhere, in the shape
                gate_overview uses, with "source": "cloudflare"
      doors     door id -> what is needed to build the door
      routes    private networks the account's devices are carried to
      outside   names in DNS that do not pass Cloudflare at all
      notes     things that look wrong, each {"kind", ...}
      tunnels   every tunnel in short form
      enrol     who may enrol a device, where an application of the kind "warp" says so
      keys      what the sign-in log calls each service token -> its name
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    inventory = inventory or {}
    skip = {str(host).lower() for host in skip_hosts}
    tunnels = {t["id"]: t for t in inventory.get("tunnels") or []}
    deleted = inventory.get("deleted_tunnels") or {}
    tokens = inventory.get("tokens") or {}
    zones = [zone["name"] for zone in inventory.get("zones") or []]
    apps = [app for app in inventory.get("apps") or [] if app.get("type") not in _NOT_A_DOOR]
    workers = inventory.get("worker_routes") or []
    parts = inventory.get("parts") or {}
    # Where a part could not be read, nothing is concluded from its absence.
    dns_known = parts.get("dns", "ok") == "ok" and parts.get("zones", "ok") == "ok"
    apps_known = parts.get("apps", "ok") == "ok"

    # Every name that is meant to lead somewhere: from DNS and from the tunnels.
    hosts = {}

    def host_entry(name):
        return hosts.setdefault(name, {"dns": None, "rules": [], "app_paths": []})

    for record in inventory.get("dns") or []:
        if record["name"].startswith("_") or "._" in record["name"]:
            continue  # a record for a service or a proof of ownership, not a name people visit
        entry = host_entry(record["name"])
        # Several records for one name: the one that points at a tunnel says most.
        if entry["dns"] is None or (record["tunnel_id"] and not entry["dns"]["tunnel_id"]):
            entry["dns"] = record
    for tunnel in tunnels.values():
        for rule in tunnel["ingress"]:
            entry = host_entry(rule["hostname"])
            entry["rules"].append((tunnel, rule))
            if not dns_known and entry["dns"] is None:
                # DNS could not be read: take the tunnel's word for it that the name leads here.
                entry["dns"] = {"zone": "", "name": rule["hostname"], "type": "CNAME", "content": "",
                                "proxied": True, "tunnel_id": tunnel["id"]}
    known_names = set(hosts)
    for app in apps:
        for address in app["domains"]:
            app_host, app_path = split_address(address)
            if "*" in app_host or app_host not in hosts:
                continue
            if app_path and app_path not in hosts[app_host]["app_paths"]:
                hosts[app_host]["app_paths"].append(app_path)

    services, doors, outside, notes, taken = [], {}, [], [], set()

    def door_for(app):
        """Find or make the door of one application; returns its id."""
        if not apps_known:
            return UNREAD_DOOR
        if app is None:
            return "open"
        policies = people_policies(app["policies"])
        methods = sign_in_methods(policies, app["idps"])
        described = describe(policies, None, methods)
        door_id = door_key(policies, described, methods)
        door = doors.setdefault(door_id, {"policies": policies, "methods": methods, "apps": [], "names": []})
        if app["name"] and app["name"] not in door["apps"]:
            door["apps"].append(app["name"])
        wanted = "bypass" if described["public"] or described["limited"] else "allow"
        deciding = [p for p in policies if p.get("decision") == wanted]
        # What the people who made the rules called them, one entry per application.
        # A rule that is only named after a domain says nothing about what it asks.
        door["names"].append(sorted({str(p.get("name") or "").strip() for p in deciding or policies}
                                    - {""} - set(zones) - {"*." + zone for zone in zones}))
        return door_id

    def add_service(host, path, landing):
        app, address, exact = app_for(apps, host, path or "/")
        machines, any_token = machines_of(app["policies"], tokens, now) if app else ([], False)
        rule = landing.get("rule")
        shown = mask_path(path)
        service_id = "cf:" + host + shown
        while service_id in taken:
            service_id += "'"
        taken.add(service_id)
        via = landing.get("via")
        app_host, app_path = split_address(address)
        services.append({
            "id": service_id,
            "kind": "public",
            "tag": label_of(host, zones),
            "hostname": host,
            "path": shown,
            "address": host + shown,
            # A path with a wildcard or a hidden part cannot be opened as it stands.
            "url": None if host.startswith("*") or "*" in path or shown != path else "https://" + host + path,
            "target": landing.get("target") or (rule["service"] if rule else ""),
            "target_host": "",
            "target_port": "",
            "machine": "",
            "source": "cloudflare",
            "status": "running" if landing["state"] in ("ok", "origin", "worker") else "stopped",
            # ok, down (the tunnel is not connected), gone (the tunnel was deleted), no_rule (the tunnel
            # has no public hostname for this name), origin (through Cloudflare to an address) or worker
            "state": landing["state"],
            "delete_at": None,
            "zone": zone_of(host, zones),
            "tunnel": via["name"] if via and via["kind"] == "tunnel" else "",
            "via": via,
            # True: the name is only answered for some paths; the rest get an error page.
            "partial": bool(landing.get("partial")),
            "access_override": False,
            "unconfirmed": False,
            "zone_default": False,
            "app_id": app["id"] if app else "",
            # What the sign-in log calls this address.
            "match": [(host + path).lower()],
            "app": {"name": app["name"], "wildcard": not exact, "address": app_host + mask_path(app_path)} if app else None,
            "session": app["session"] if app else "",
            "policies": app["policies"] if app else [],
            "machines": machines,
            "any_token": any_token,
            # The connector checks Access' own stamp on every request: nothing gets past Access.
            "guarded": bool(rule and rule["guarded"]),
            "paths": [],
            "counted": False,
            "allowed": 0,
            "denied": 0,
            "reasons": {},
            "door": door_for(app),
        })
        return services[-1]

    for host in sorted(hosts):
        entry = hosts[host]
        record = entry["dns"]
        if host in skip:
            continue
        if record is None:
            # A public hostname in a tunnel that no name in DNS leads to.
            for tunnel_name in sorted({tunnel["name"] for tunnel, _ in entry["rules"]}):
                notes.append({"kind": "no_dns", "address": host, "tunnel": tunnel_name})
            continue
        for tunnel_name in sorted({tunnel["name"] for tunnel, _ in entry["rules"]
                                   if tunnel["id"] != record["tunnel_id"]}):
            # The tunnel has a public hostname for the name, but the name does not point at it.
            notes.append({"kind": "unused_rule", "address": host, "tunnel": tunnel_name})
        if not record["proxied"] and not record["tunnel_id"]:
            covered = sorted({app["name"] for app in apps
                              if any(split_address(a)[0] == host for a in app["domains"])})
            outside.append({"name": host, "to": record["content"], "apps": covered})
            continue

        landing = {"state": "origin", "via": {"kind": "origin", "name": record["content"]},
                   "target": record["content"]}
        tunnel = None
        if record["tunnel_id"]:
            tunnel = tunnels.get(record["tunnel_id"])
            if tunnel is None:
                landing = {"state": "gone", "target": "",
                           "via": {"kind": "tunnel", "name": deleted.get(record["tunnel_id"], ""), "state": "deleted"}}
            else:
                rule, partial = landing_rule(tunnel["ingress"], host)
                state = "ok" if tunnel["state"] in UP else "down"
                if state == "ok" and rule is None and tunnel["config"] == "ok":
                    state = "no_rule"
                landing = {"state": state, "via": _via_tunnel(tunnel), "rule": rule, "partial": partial,
                           "target": "" if rule else tunnel["catch_all"]}
        else:
            for route in workers:
                if route_fits(route["pattern"].partition("/")[0], host):
                    landing = {"state": "worker", "via": {"kind": "worker", "name": route["script"]},
                               "target": route["script"]}
                    break

        main = add_service(host, "", landing)
        # A path with an Access application of its own is a way in of its own.
        for path in sorted(entry["app_paths"]):
            sub = dict(landing, partial=False)
            if tunnel is not None:
                rule = pick_rule(tunnel["ingress"], host, path)
                sub["rule"] = rule
                sub["target"] = "" if rule else tunnel["catch_all"]
            child = add_service(host, path, sub)
            main["paths"].append({"path": child["path"], "door": child["door"], "id": child["id"]})

    # Names an Access application stands in front of, but that are not in DNS.
    for app in apps if dns_known else []:
        for address in app["domains"]:
            app_host, app_path = split_address(address)
            if "*" in app_host or not app_host or app_host in known_names or app_host in skip:
                continue
            if zone_of(app_host, zones):
                notes.append({"kind": "app_without_name", "address": app_host + mask_path(app_path),
                              "app": app["name"]})

    # Service tokens that ran out but are still named by a policy.
    expired = {}
    for service in services:
        for machine in service["machines"]:
            if machine["expired"]:
                expired.setdefault(machine["name"], []).append(service["address"])
    for name in sorted(expired):
        notes.append({"kind": "token_expired", "token": name, "addresses": sorted(set(expired[name]))})

    enrol = None
    for app in inventory.get("apps") or []:
        if app.get("type") == "warp":
            described = describe(people_policies(app["policies"]))
            people = described["checks"].get("list") or {}
            enrol = {"emails": people.get("emails") or [], "domains": people.get("domains") or [],
                     "everyone": bool(people.get("everyone"))}
            break

    routes = _routes(inventory, tunnels)
    carried = {}
    for route in inventory.get("routes") or []:
        carried[route["tunnel_id"]] = carried.get(route["tunnel_id"], 0) + 1
    listed = sorted(list(tunnels.values()) + list(inventory.get("connectors") or []),
                    key=lambda tunnel: tunnel["name"].lower())
    return {
        "services": services,
        "doors": doors,
        "routes": routes,
        "outside": sorted(outside, key=lambda item: item["name"]),
        "notes": notes,
        "tunnels": [{
            "name": t["name"],
            "state": t["state"],
            # cfd_tunnel (cloudflared) or warp_connector
            "kind": t["kind"],
            "connections": t["connections"],
            "addresses": len({rule["hostname"] for rule in t["ingress"]}),
            "routes": carried.get(t["id"], 0),
            "versions": _versions(t),
            "last_seen": t.get("last_disconnected"),
        } for t in listed],
        "enrol": enrol,
        "keys": {token["client_id"]: token["name"] for token in tokens.values()
                 if token.get("client_id") and token.get("name")},
    }


def _routes(inventory, tunnels):
    """The private networks the account's devices are carried to, and which profiles carry them."""
    connectors = {c["id"]: c for c in inventory.get("connectors") or []}
    profiles = [p for p in inventory.get("profiles") or [] if p.get("enabled")]
    found = []
    for route in inventory.get("routes") or []:
        if route["comment"].startswith(COMMENT_PREFIX):
            continue  # a container DockFlare shares itself; it has a row of its own
        via = tunnels.get(route["tunnel_id"]) or connectors.get(route["tunnel_id"])
        state = via["state"] if via else "deleted"
        # A tunnel only carries private traffic when that is switched on in its configuration.
        routing_off = bool(via) and route["kind"] == "cfd_tunnel" and via.get("warp_routing") is False
        carried, matches = [], set()
        for profile in profiles:
            needs = split_needs(profile["split"], route["network"])
            carried.append({
                "name": profile["name"],
                "default": profile["default"],
                # ok: this profile sends the network through the client; change: it does not;
                # off: the profile does not carry private traffic at all.
                "state": "off" if profile["mode"] != "warp" else needs["state"],
                "mode": needs["mode"],
                "remove": needs["remove"],
                "add": needs["add"],
                # True: an earlier profile is chosen by the same rule, so this one is never used.
                "shadowed": bool(profile["match"]) and profile["match"] in matches,
            })
            if profile["match"]:
                matches.add(profile["match"])
        found.append({
            "id": route["id"] or route["network"],
            "network": route["network"],
            "name": route["comment"] or route["tunnel_name"] or route["network"],
            "via": route["tunnel_name"] or (via["name"] if via else ""),
            # cfd_tunnel (a tunnel with private routing) or warp_connector
            "via_kind": route["kind"],
            "via_state": state,
            "routing_off": routing_off,
            "network_name": route["network_name"],
            "up": state in UP and not routing_off,
            "profiles": carried,
        })
    found.sort(key=lambda item: (not item["up"], item["name"].lower(), item["network"]))
    return found
