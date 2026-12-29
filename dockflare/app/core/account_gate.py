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
# What the id of a rule at Cloudflare looks like.
_RULE_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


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


def stamp(app):
    """A short mark of what one application asks, to tell whether it changed since it was drawn.

    app is an application as account_inventory gives it, or None for an
    address that no application stands in front of.
    """
    if not app:
        return "none"
    shape = {
        "id": app.get("id"),
        "domains": sorted(app.get("domains") or []),
        "idps": sorted(app.get("idps") or []),
        "rules": [[policy.get("id"), policy.get("decision"), policy.get("include"), policy.get("require"),
                   policy.get("exclude")] for policy in app.get("policies") or []],
    }
    return hashlib.sha1(json.dumps(shape, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def rule_mark(policy):
    """One mark for every rule that reads the same, whatever it is called."""
    def side(rules):
        return sorted(json.dumps(rule, sort_keys=True) for rule in _as_list(rules) if isinstance(rule, dict))
    return json.dumps([str(policy.get("decision") or ""), side(policy.get("include")), side(policy.get("require")),
                       side(policy.get("exclude"))])


def door_of(app, describe):
    """The id of the door an application's rules for people make."""
    policies = people_policies(app["policies"])
    methods = sign_in_methods(policies, app["idps"])
    return door_key(policies, describe(policies, None, methods), methods)


def rules_form(policies):
    """How a set of rules is kept at Cloudflare.

    own: every rule belongs to one application. reusable: every rule is a
    shared one that applications link to. mixed: both. none: there are no rules.
    """
    kinds = {bool(policy.get("reusable")) for policy in policies if isinstance(policy, dict)}
    if not kinds:
        return "none"
    if len(kinds) > 1:
        return "mixed"
    return "reusable" if True in kinds else "own"


def names_people(policy):
    """True when a rule lets people in by naming them, so that its list can be added to."""
    if not isinstance(policy, dict) or policy.get("decision") != "allow":
        return False
    return any(isinstance(rule, dict) and ("email" in rule or "email_domain" in rule)
               for rule in _as_list(policy.get("include")))


def kept_rules(groups):
    """The shared rules at Cloudflare that DockFlare keeps for its own Access Groups: rule id -> the group's name.

    DockFlare writes such a rule again from the group whenever the group is
    saved or synced, so a change made to the rule itself would not last.
    """
    found = {}
    for group_id, group in (groups or {}).items():
        if not isinstance(group, dict):
            continue
        for key in ("cloudflare_policy_id", "cf_policy_id", "id"):
            value = str(group.get(key) or "")
            if _RULE_ID.match(value) and value != str(group_id):
                found[value] = str(group.get("display_name") or group_id)
                break
    return found


def same_rules(door, apps, chosen, kept=()):
    """The other rules behind a door that read the same as one of its rules: [(application id, rule)].

    These are the rules a change of a list "for the whole door" writes as
    well. door is one entry of read()'s doors and apps the applications by
    id. A shared rule that several applications link to comes once. Left out
    are the rules of applications the gate does not change, and the shared
    rules DockFlare keeps for its own Access Groups (kept).
    """
    mark = rule_mark(chosen)
    found, seen = [], {chosen.get("id")}
    for app_id in (door or {}).get("app_ids") or []:
        app = apps.get(app_id)
        if app is None or app.get("type") != "self_hosted" or app.get("extra"):
            continue
        for policy in people_policies(app["policies"]):
            rule_id = policy.get("id")
            if not rule_id or rule_id in seen or rule_mark(policy) != mark:
                continue
            if policy.get("reusable") and rule_id in kept:
                continue
            seen.add(rule_id)
            found.append((app_id, policy))
    return found


def control_of(app, exact, host, known=True, path=""):
    """What the gate can do about the door of one address.

    app is the application that decides for the address and exact says whether
    it names the address itself; path is the part after the name, if any.
    Returns a dict:

      mode   "own": the application is the address's own and is changed in place;
             "new": the address has none of its own, so one is made for it;
             "": the door cannot be changed from here, and why says why not
      why    unread (the applications could not be read), wildcard (the address
             is a pattern), path (a part of a name without an application of
             its own: only a whole name gets one made), kind (not a self-hosted
             application), settings (the application has settings the gate does
             not know), mixed (it has both shared rules and rules of its own),
             blocks (one of its rules blocks someone), or over_kind,
             over_settings and over_blocks: the application that decides for
             the name through a wildcard is of a kind, or has settings, the
             gate does not know, or it blocks someone, so that no application
             is made after it
      form   for "own": how its rules are kept, own or reusable
      lists  True when the lists of its rules can be changed
    """
    lists = bool(known and app and app.get("type") == "self_hosted" and not app.get("extra"))
    if not known:
        return {"mode": "", "why": "unread", "form": "", "lists": False}
    if "*" in host:
        return {"mode": "", "why": "wildcard", "form": "", "lists": lists}
    if app is None or not exact:
        if path:
            return {"mode": "", "why": "path", "form": "", "lists": lists}
        # The new application takes over the settings of the one that decided until now.
        if app is not None and app.get("type") != "self_hosted":
            return {"mode": "", "why": "over_kind", "form": "", "lists": False}
        if app is not None and app.get("extra"):
            return {"mode": "", "why": "over_settings", "form": "", "lists": False}
        if app is not None and any(str(policy.get("decision")) in ("deny", "block") for policy in app["policies"]):
            # Whoever is blocked there would no longer be blocked for this one name.
            return {"mode": "", "why": "over_blocks", "form": "", "lists": lists}
        return {"mode": "new", "why": "", "form": "", "lists": lists}
    if app.get("type") != "self_hosted":
        return {"mode": "", "why": "kind", "form": "", "lists": False}
    if app.get("extra"):
        return {"mode": "", "why": "settings", "form": "", "lists": False}
    form = rules_form(app["policies"])
    if form == "mixed":
        return {"mode": "", "why": "mixed", "form": form, "lists": lists}
    if any(str(policy.get("decision")) in ("deny", "block") for policy in app["policies"]):
        return {"mode": "", "why": "blocks", "form": form, "lists": lists}
    return {"mode": "own", "why": "", "form": "own" if form == "none" else form, "lists": lists}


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
      doors     door id -> what is needed to build the door: its rules for
                people, the applications behind it, and the one whose rules
                are copied when another address is put behind the door
      routes    private networks the account's devices are carried to
      outside   names in DNS that do not pass Cloudflare at all
      notes     things that look wrong, each {"kind", ...}
      tunnels   every tunnel in short form
      enrol     who may enrol a device, where an application of the kind "warp" says so
      keys      what the sign-in log calls each service token -> its name
      shared    the id of every reusable rule -> how many applications use it
      users     the id of every reusable rule -> the ids of the applications that use it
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
        door = doors.setdefault(door_id, {"policies": policies, "methods": methods, "apps": [], "names": [],
                                          "app_ids": [], "members": [], "marks": {}})
        if app["id"] in door["app_ids"]:
            return door_id
        door["app_ids"].append(app["id"])
        door["members"].append(app)
        for policy in policies:
            # Every rule behind the door that reads the same, whichever application holds it.
            found = door["marks"].setdefault(rule_mark(policy), [])
            if policy.get("id") and policy["id"] not in found:
                found.append(policy["id"])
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
            # The path as it is written at Cloudflare; never sent to the page.
            "real_path": path,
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
            # What the gate can change here, and the mark a change has to carry.
            "control": dict(control_of(app, exact, host, apps_known, path), stamp=stamp(app) if apps_known else "",
                            # The other addresses the same application stands in front of: they change with it.
                            shares=sorted({split_address(other)[0] + mask_path(split_address(other)[1])
                                           for other in app["domains"] if other != address}) if app and exact else []),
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

    for door in doors.values():
        # One application speaks for the door: its rules are the ones another address gets a copy of.
        model = min(door.pop("members"), key=lambda member: (member["name"].lower(), member["id"]))
        door["model"] = model["id"]
        people = people_policies(model["policies"])
        lets_in = any(policy.get("decision") in ("allow", "bypass") for policy in people)
        # How another address gets this door: by linking the shared rules it is made of ("reusable"), with
        # a copy of its rules ("own"), or not at all (""): then nobody gets in, or it cannot be read in full.
        door["form"] = ("" if not lets_in or model.get("extra") or model.get("type") != "self_hosted"
                        else "reusable" if rules_form(people) == "reusable" else "own")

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
        "shared": {rule_id: len(users) for rule_id, users in _users(inventory.get("apps") or []).items()},
        "users": _users(inventory.get("apps") or []),
    }


def _users(apps):
    """The applications that use each reusable rule."""
    used = {}
    for app in apps:
        for policy in app.get("policies") or []:
            if isinstance(policy, dict) and policy.get("reusable") and policy.get("id"):
                users = used.setdefault(policy["id"], [])
                if app.get("id") not in users:
                    users.append(app.get("id"))
    return used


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
