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
# dockflare/dev/sample.py
"""A DockFlare that exists only in memory.

The preview (preview.py) and the route tests run DockFlare's real web
application on top of this: sample addresses, doors and sign-ins, a stand-in
for Docker and one for Cloudflare. Nothing leaves the machine. Every request
made with the `requests` library is answered here, and the files DockFlare
writes go to a temporary folder that is removed again.

    world = sample.install()   # once per process, before anything imports `app`
    world.load("full")         # as often as needed, with any scenario
"""
import atexit
import copy
import datetime
import json
import logging
import os
import random
import shutil
import sys
import tempfile

DOCKFLARE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SCENARIOS = {
    "full": "seven addresses behind the common kinds of door, with a day of sign-ins",
    "doors": "one address for every kind of door and every remark the gate can show",
    "nolog": "like full, but the API token may not read the sign-in log",
    "empty": "nothing is published yet",
    "big": "like full, with fourteen more addresses",
    "hostile": "like full, with names and addresses that try to inject markup",
    "login": "like full, with the sign-in page in front",
    "setup": "a fresh install: the setup wizard",
}

# The sign-in page of the "login" scenario accepts these.
LOGIN_USERNAME = "admin"
LOGIN_PASSWORD = "preview"

UTC = datetime.timezone.utc
ACCOUNT = "acc0123456789abcdef"
ZONE = "zone0123456789abcdef"
ZONE_ORG = "zone0123456789abcdee"
TUNNEL = "11111111-2222-3333-4444-555555555555"
IDP_PIN = "idp-otp-0001"
IDP_GOOGLE = "idp-google-0002"
AGENT_ID = "agent-nas-01-aaaaaaaaaaaaaaaaaaaaaaaa"

# Markup that must never run, or even become an element, wherever it is shown.
HOSTILE = '"><img src=x onerror="window.__injected=(window.__injected||0)+1">'

_world = None
_cloudflare = None


def container_id(number):
    return ("%02x" % number) * 32


class Cloudflare:
    """Answers what DockFlare asks api.cloudflare.com.

    It keeps the two things the gate view changes, Access applications and
    reusable Access policies, so a change can be read back the way it can at
    Cloudflare. Everything else gets a fixed answer.
    """

    def __init__(self):
        self.seen = []            # (method, url, params) of every request
        self.fail_writes = False  # answer every change with an error
        self.log_refused = False  # the token may not read the sign-in log
        self.sign_ins = []        # rows of the sign-in log, newest first
        self.log_page = 1000      # the most rows one answer from the sign-in log holds
        self.apps = {}            # Access applications by id
        self.policies = {}        # reusable Access policies by id

    def changes(self):
        """The changes DockFlare asked for so far: (method, path below the account)."""
        return [(method, url.split("/accounts/" + ACCOUNT, 1)[-1]) for method, url, _params in self.seen
                if method != "GET"]

    def answer(self, method, url, params=None, body=None):
        """Return (HTTP status, JSON body) for one request."""
        params = params or {}
        self.seen.append((method, url, dict(params)))
        if "api.cloudflare.com" not in url:
            return 404, {"message": "The sample world is offline."}
        path = url.split("/client/v4", 1)[-1].split("?", 1)[0].rstrip("/")

        if method != "GET" and self.fail_writes:
            return 500, _failure(1000, "simulated failure")
        for name, kept in (("apps", self.apps), ("policies", self.policies)):
            collection = "/accounts/%s/access/%s" % (ACCOUNT, name)
            if path == collection or path.startswith(collection + "/"):
                return self._kept(kept, method, path[len(collection) + 1:], params, body)
        if method != "GET":
            return 200, _success({"id": "fake-%08x" % random.getrandbits(32)})

        if path.startswith("/zones"):
            zones = [
                {"id": ZONE, "name": "example.com", "status": "active", "account": {"id": ACCOUNT}},
                {"id": ZONE_ORG, "name": "example.org", "status": "active", "account": {"id": ACCOUNT}},
            ]
            if path == "/zones":
                return 200, _success(zones, result_info=_one_page(len(zones)))
            if "/dns_records" in path:
                return 200, _success([], result_info=_one_page(0))
            wanted = path.split("/")[2]
            return 200, _success(next((zone for zone in zones if zone["id"] == wanted), zones[0]))

        if path.endswith("/access/logs/access_requests"):
            if self.log_refused:
                return 403, _failure(10000, "Authentication error")
            since, until = params.get("since"), params.get("until")
            rows = [row for row in self.sign_ins
                    if (not since or row["created_at"] >= since) and (not until or row["created_at"] <= until)]
            if params.get("direction") == "asc":
                rows = rows[::-1]
            # However many rows are asked for, one answer never holds more than a page.
            return 200, _success(rows[: min(int(params.get("limit") or 25), self.log_page)])

        if "/cfd_tunnel" in path:
            tunnel = {"id": TUNNEL, "name": "dockflare-tunnel", "status": "healthy",
                      "created_at": "2025-01-01T00:00:00Z", "deleted_at": None}
            if path.endswith("/cfd_tunnel"):
                return 200, _success([tunnel], result_info=_one_page(1))
            if path.endswith("/connections"):
                return 200, _success([])
            if path.endswith("/configurations"):
                return 200, _success({"config": {"ingress": []}})
            return 200, _success(tunnel)

        return 200, _success([], result_info=_one_page(0))

    @staticmethod
    def _kept(kept, method, item_id, params, body):
        """Read or change one of the kept collections."""
        if not item_id:
            if method == "POST":
                item_id = "fake-%08x" % random.getrandbits(32)
                kept[item_id] = dict(body or {}, id=item_id)
                return 201, _success(kept[item_id])
            found = [item for item in kept.values()
                     if not params.get("domain") or item.get("domain") == params["domain"]]
            return 200, _success(found, result_info=_one_page(len(found)))
        if item_id not in kept:
            return 404, _failure(12130, "not found")
        if method == "PUT":
            kept[item_id] = dict(body or {}, id=item_id)
        elif method == "DELETE":
            del kept[item_id]
            return 202, _success({"id": item_id})
        return 200, _success(kept[item_id])


def _success(result, **extra):
    body = {"success": True, "errors": [], "messages": [], "result": result}
    body.update(extra)
    return body


def _failure(code, message):
    return {"success": False, "errors": [{"code": code, "message": message}], "messages": [], "result": None}


def _one_page(count):
    return {"page": 1, "per_page": 50, "total_pages": 1, "count": count, "total_count": count}


class Container:
    def __init__(self, number, name, status="running"):
        self.id = container_id(number)
        self.name = name
        self.status = status
        self.labels = {}
        self.attrs = {"Names": ["/" + name]}


class Docker:
    """Stands in for the Docker client: a fixed list of containers."""

    def __init__(self, containers):
        self.containers = self
        self._items = list(containers)

    def list(self, all=False, **_filters):  # pylint: disable=redefined-builtin
        return [item for item in self._items if all or item.status == "running"]

    def get(self, wanted):
        for item in self._items:
            if wanted in (item.id, item.name):
                return item
        raise KeyError(wanted)

    def ping(self):
        return True


def rule(hostname, service, container=None, path=None, groups=None, app_id=None, policy_type=None,
         status="active", source="docker", zone="example.com", delete_at=None, agent_id=None):
    """One managed rule, shaped like the ones DockFlare keeps in its state."""
    if groups and policy_type is None:
        policy_type = "group"
    data = {
        "hostname": hostname, "path": path, "service": service, "container_id": container, "status": status,
        "delete_at": delete_at, "zone_id": ZONE_ORG if zone == "example.org" else ZONE, "zone_name": zone,
        "zone_resolution_source": "matched", "no_tls_verify": False, "origin_server_name": None,
        "http_host_header": None, "http2_origin": False, "disable_chunked_encoding": False,
        "match_sni_to_host": False, "access_app_id": app_id, "access_policy_type": policy_type,
        "access_app_config_hash": "hash" if groups and app_id else None, "access_policy_ui_override": False,
        "rule_ui_override": False, "source": source, "access_group_id": groups, "tunnel_id": TUNNEL,
        "tunnel_name": "dockflare-tunnel", "source_rule_key": hostname + ("|" + path if path else ""),
        "tunnel_sync_pending": False, "tunnel_sync_last_attempt_at": None, "tunnel_sync_attempts": 0,
        "lifecycle_generation": 1,
    }
    if agent_id:
        data["agent_id"] = agent_id
    return data


def people(*entries):
    """Access rules for e-mail addresses; an entry that starts with @ is a whole domain."""
    return [{"email_domain": {"domain": entry[1:]}} if entry.startswith("@") else {"email": {"email": entry}}
            for entry in entries]


def countries(*codes):
    return [{"geo": {"country_code": code}} for code in codes]


DENY_THE_REST = {"name": "Default Deny", "decision": "deny", "include": [{"everyone": {}}]}


def _identity_providers():
    return {
        "onetimepin": {"cloudflare_id": IDP_PIN, "name": "One-time PIN login", "type": "onetimepin", "system_managed": True},
        "google": {"cloudflare_id": IDP_GOOGLE, "name": "Google", "type": "google", "system_managed": False},
    }


def _groups():
    def group(group_id, name, policies, session="24h", public=False, idps=(), **extra):
        data = {"id": group_id, "display_name": name, "session_duration": session, "app_launcher_visible": False,
                "auto_redirect_to_identity": False, "public_mode": public, "allowed_idps": list(idps),
                "policies": policies, "cloudflare_policy_id": "pol-" + group_id}
        data.update(extra)
        return data

    built_in = {"system_policy": True, "deletable": False}
    return {
        "public-default-bypass": group(
            "public-default-bypass", "Public Access (Bypass)", public=True, **built_in,
            policies=[{"name": "DockFlare-Default-Public-Access-Bypass", "decision": "bypass", "include": [{"everyone": {}}]}]),
        "authenticated-default": group(
            "authenticated-default", "Authenticated Access", idps=[IDP_PIN], **built_in,
            policies=[{"name": "DockFlare-Default-Authenticated-Access", "decision": "allow",
                       "include": people("mig@example.com"), "require": [{"login_method": {"id": IDP_PIN}}]}]),
        "team": group(
            "team", "My team", idps=[IDP_GOOGLE], auto_redirect_to_identity=True,
            policies=[{"name": "Allow defined users", "decision": "allow",
                       "include": people("anna@example.com", "jonas@example.org", "mig@example.com"),
                       "require": [{"login_method": {"id": IDP_GOOGLE}}], "exclude": countries("RU", "CN")},
                      DENY_THE_REST]),
        "family": group(
            "family", "Family", session="720h",
            policies=[{"name": "Allow defined users", "decision": "allow",
                       "include": people("jonas@example.org", "familie@example.com", "@example.dk")},
                      DENY_THE_REST]),
        "public-eu": group(
            "public-eu", "Public, not from RU/CN", public=True,
            policies=[{"name": "Public Access (Bypass) with geo-blocking", "decision": "bypass",
                       "include": [{"everyone": {}}], "exclude": countries("RU", "CN")}]),
    }


def _more_groups():
    """Doors that show the less common things an access group can hold."""
    groups = _groups()
    template = groups["family"]

    def group(group_id, name, policies, **extra):
        data = dict(template, id=group_id, display_name=name, policies=policies,
                    cloudflare_policy_id="pol-" + group_id, session_duration="8h")
        data.update(extra)
        return data

    groups.update({
        # Everyone who signs in with Google, but only from two countries.
        "office": group("office", "Office", allowed_idps=[IDP_GOOGLE], policies=[
            {"name": "Allow the office", "decision": "allow", "include": [{"everyone": {}}],
             "require": [{"login_method": {"id": IDP_GOOGLE}}] + countries("DK", "SE")},
            DENY_THE_REST]),
        # An address range that skips the gate, a rule type the gate cannot read, and a deny rule of its own.
        "partners": group("partners", "Partners", policies=[
            {"name": "Bypass for defined IPs", "decision": "bypass", "include": [{"ip": {"ip": "192.0.2.0/24"}}]},
            {"name": "Allow partners", "decision": "allow",
             "include": people("@partner.example") + [{"github-organization": {"name": "partner-org"}}]},
            {"name": "Never from this address", "decision": "deny", "include": [{"ip": {"ip": "198.51.100.9/32"}}]},
            DENY_THE_REST]),
        # Read from Cloudflare, so it cannot be edited here.
        "cf-admins": group("cf-admins", "Admins (from Cloudflare)", external_policy=True, policies=[
            {"name": "Admins", "decision": "allow", "include": people("mig@example.com")}]),
        # A door without rules cannot be put in front of anything.
        "unfinished": group("unfinished", "Unfinished", policies=[]),
    })
    return groups


def _agents(container_name="nextcloud", display_name="nas-01"):
    return {AGENT_ID: {
        "id": AGENT_ID, "display_name": display_name, "version": "1.0.4", "status": "online",
        "last_seen": datetime.datetime.now(UTC).isoformat(), "assigned_tunnel_id": TUNNEL,
        "assigned_tunnel_name": "dockflare-tunnel",
        "last_complete_containers": [{"id": container_id(20), "name": container_name, "labels": {
            "dockflare.enable": "true", "dockflare.hostname": "filer.example.com", "dockflare.service": "http://nextcloud:80"}}],
    }}


def _full_rules(now):
    return {
        "app.example.com": rule("app.example.com", "http://webapp:8080", container_id(1)),
        "docs.example.com": rule("docs.example.com", "http://docs:8000", container_id(7), groups=["public-eu"], app_id="app-docs"),
        "grafana.example.com": rule("grafana.example.com", "http://grafana:3000", container_id(2), groups=["team"], app_id="app-grafana"),
        "api.example.com|/v2": rule("api.example.com", "http://api:9000", container_id(3), path="/v2", groups=["team"], app_id="app-api"),
        "filer.example.com": rule("filer.example.com", "http://nextcloud:80", container_id(20), source="agent",
                                  agent_id=AGENT_ID, groups=["family"], app_id="app-filer"),
        "vault.example.com": rule("vault.example.com", "http://vaultwarden:8222", source="manual",
                                  groups=["authenticated-default"], app_id="app-vault"),
        "test.example.com": rule("test.example.com", "http://staging:4000", container_id(5), status="pending_deletion",
                                 delete_at=now + datetime.timedelta(minutes=23)),
    }


def _door_rules(now):
    return {
        "open.example.com": rule("open.example.com", "http://webapp:8080", container_id(1)),
        "docs.example.com": rule("docs.example.com", "http://docs:8000", container_id(7), groups=["public-eu"], app_id="app-docs"),
        "grafana.example.com": rule("grafana.example.com", "http://grafana:3000", container_id(2), groups=["team"], app_id="app-grafana"),
        "wiki.example.com": rule("wiki.example.com", "http://wiki:3001", container_id(8), groups=["office"], app_id="app-wiki"),
        "partners.example.com": rule("partners.example.com", "http://portal:8443", container_id(10), groups=["partners"], app_id="app-partners"),
        # two access groups on one address
        "nas.example.com": rule("nas.example.com", "http://nextcloud:80", container_id(20), source="agent",
                                agent_id=AGENT_ID, groups=["team", "family"], app_id="app-nas"),
        # the zone-wide policy, chosen with a label
        "shop.example.org": rule("shop.example.org", "http://shop:8081", container_id(11), zone="example.org", policy_type="default_tld"),
        # no door of its own, in a zone that has a zone-wide policy
        "blog.example.org": rule("blog.example.org", "http://blog:2368", container_id(12), zone="example.org"),
        # a policy type from an older DockFlare
        "old.example.com": rule("old.example.com", "http://legacy:8090", container_id(13), policy_type="authenticate_email", app_id="app-old"),
        # an Access application that DockFlare did not set up
        "byhand.example.com": rule("byhand.example.com", "http://internal:7000", source="manual", app_id="app-byhand"),
        # names an access group that no longer exists
        "ghost.example.com": rule("ghost.example.com", "http://ghost:2369", container_id(14), groups=["removed-group"], app_id="app-ghost"),
        # names a group, but no Access application was recorded for it
        "loose.example.com": rule("loose.example.com", "http://loose:8088", container_id(15), groups=["family"]),
        "admin.example.com": rule("admin.example.com", "http://admin:9443", container_id(16), groups=["cf-admins"], app_id="app-admin"),
        "test.example.com": rule("test.example.com", "http://staging:4000", container_id(5), groups=["team"], app_id="app-test",
                                 status="pending_deletion", delete_at=now + datetime.timedelta(minutes=23)),
    }


def _containers():
    names = {1: "webapp", 2: "grafana", 3: "api", 7: "docs", 8: "wiki", 9: "jellyfin", 10: "portal", 11: "shop",
             12: "blog", 13: "legacy", 14: "ghost", 15: "loose", 16: "admin"}
    items = [Container(number, name) for number, name in sorted(names.items())]
    items.append(Container(5, "staging", status="exited"))
    items.extend(Container(40 + i, "service-%d" % i) for i in range(14))
    return items


def _sign_in_row(now, minutes_ago, app_uid, domain, email, allowed, connection, rnd):
    when = now - datetime.timedelta(minutes=minutes_ago)
    return {
        "action": "login", "allowed": allowed, "app_domain": domain, "app_uid": app_uid, "connection": connection,
        "created_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "ip_address": "203.0.113.%d" % rnd.randint(2, 250),
        "ray_id": "%016x" % rnd.getrandbits(64), "user_email": email,
    }


def sign_in_log(now, apps, recent):
    """A day of sign-ins, newest first, shaped like Cloudflare's log.

    apps: (app id, address, people on the list, sign-in method, let in,
    strangers stopped, people on the list stopped). The last number only makes
    sense for a door with a country rule: that is what stops someone on the list.
    recent: (minutes ago, app id, address, e-mail, let in, sign-in method), so
    the list of who is knocking has something from the last few minutes.
    """
    rnd = random.Random(7)
    strangers = ["peter@example.net", "ukendt@example.org", "test@example.net"]
    # More sign-ins in the working hours than at night; index 0 is the current hour.
    by_hour_ago = [0, 1, 3, 7, 6, 7, 6, 6, 5, 4, 6, 7, 6, 6, 8, 5, 2, 1, 0, 0, 0, 0, 0, 0]

    def some_time_today():
        hours_ago = rnd.choices(range(24), weights=by_hour_ago)[0]
        return hours_ago * 60 + rnd.randint(0, 59)

    rows = []
    for app_uid, domain, listed, connection, let_in, strangers_stopped, listed_stopped in apps:
        visits = ([(rnd.choice(listed), True) for _ in range(let_in)]
                  + [(rnd.choice(strangers), False) for _ in range(strangers_stopped)]
                  + [(rnd.choice(listed), False) for _ in range(listed_stopped)])
        for email, allowed in visits:
            rows.append(_sign_in_row(now, some_time_today(), app_uid, domain, email, allowed, connection, rnd))
    for minutes_ago, app_uid, domain, email, allowed, connection in recent:
        rows.append(_sign_in_row(now, minutes_ago, app_uid, domain, email, allowed, connection, rnd))
    rows.sort(key=lambda row: row["created_at"], reverse=True)
    return rows


def _full_sign_ins(now):
    team = ["anna@example.com", "jonas@example.org", "mig@example.com"]
    return sign_in_log(now, [
        ("app-grafana", "grafana.example.com", team, "google", 28, 3, 1),
        ("app-api", "api.example.com/v2", team, "google", 17, 1, 2),
        ("app-filer", "filer.example.com", ["jonas@example.org", "familie@example.com"], "onetimepin", 18, 2, 0),
        ("app-vault", "vault.example.com", ["mig@example.com"], "onetimepin", 9, 0, 0),
    ], [
        (3, "app-grafana", "grafana.example.com", "anna@example.com", True, "google"),
        (4, "app-grafana", "grafana.example.com", "peter@example.net", False, "google"),
        (8, "app-filer", "filer.example.com", "jonas@example.org", True, "onetimepin"),
        (15, "app-api", "api.example.com/v2", "anna@example.com", False, "google"),
    ])


def _door_sign_ins(now):
    team = ["anna@example.com", "jonas@example.org", "mig@example.com"]
    return sign_in_log(now, [
        ("app-grafana", "grafana.example.com", team, "google", 21, 3, 1),
        ("app-wiki", "wiki.example.com", ["anna@example.com", "ole@example.com"], "google", 14, 0, 3),
        ("app-partners", "partners.example.com", ["kim@partner.example"], "onetimepin", 6, 2, 0),
        ("app-nas", "nas.example.com", ["jonas@example.org", "familie@example.com"], "onetimepin", 11, 1, 0),
        ("app-admin", "admin.example.com", ["mig@example.com"], "onetimepin", 3, 0, 0),
    ], [
        (2, "app-wiki", "wiki.example.com", "ole@example.com", True, "google"),
        (5, "app-partners", "partners.example.com", "nysgerrig@example.net", False, "onetimepin"),
        (9, "app-grafana", "grafana.example.com", "peter@example.net", False, "google"),
    ])


def _apps_at_cloudflare(rules, zone_wide):
    """The Access applications Cloudflare holds: one per address with a door of its own."""
    apps = {app_id: {"id": app_id, "type": "self_hosted", "name": "Everything on " + zone, "domain": "*." + zone,
                     "self_hosted_domains": ["*." + zone]}
            for zone, app_id in zone_wide.items()}
    for item in rules.values():
        if item["access_app_id"]:
            domain = item["hostname"] + (item["path"] or "")
            apps[item["access_app_id"]] = {"id": item["access_app_id"], "type": "self_hosted",
                                           "name": "DockFlare-" + item["hostname"], "domain": domain,
                                           "self_hosted_domains": [domain]}
    return apps


def _policies_at_cloudflare(groups):
    """The reusable policies Cloudflare holds: one per access group that is a single rule."""
    from app.core.access_policy_rules import effective_access_policies, normalize_managed_access_group

    policies = {}
    for group_id, group in groups.items():
        effective = effective_access_policies(normalize_managed_access_group(copy.deepcopy(group))[0])
        if len(effective) != 1 or not group.get("cloudflare_policy_id"):
            continue
        only = effective[0]
        name = only.get("name") if group.get("system_policy") else "DockFlare-AccessGroup-" + group_id
        policies[group["cloudflare_policy_id"]] = {
            "id": group["cloudflare_policy_id"], "name": name, "decision": only.get("decision", "allow"),
            "include": only.get("include", []), "exclude": only.get("exclude") or [],
            "require": only.get("require") or []}
    return policies


class World:
    """The running sample: DockFlare's Flask app with the stand-ins behind it."""

    def __init__(self, app, cloudflare, data_dir):
        self.app = app
        self.cloudflare = cloudflare
        self.data_dir = data_dir
        self.scenario = None
        self.now = None

    def load(self, scenario="full"):
        """Throw away the current sample state and build the named scenario."""
        if scenario not in SCENARIOS:
            raise ValueError("Unknown scenario %r. Known: %s" % (scenario, ", ".join(SCENARIOS)))
        import app as app_package
        from app import cloudflared_agent_state, tunnel_state
        from app.core import access_log, state_manager
        from app.web import config_loader, routes

        now = datetime.datetime.now(UTC)
        self.scenario, self.now = scenario, now
        cloudflare = self.cloudflare
        cloudflare.seen.clear()
        cloudflare.fail_writes = False
        cloudflare.log_refused = scenario == "nolog"
        cloudflare.log_page = 1000
        cloudflare.sign_ins = _door_sign_ins(now) if scenario == "doors" else _full_sign_ins(now)

        for name in ("dockflare_config.dat", "dockflare.key"):
            leftover = os.path.join(self.data_dir, name)
            if os.path.exists(leftover):
                os.remove(leftover)

        settings = {
            "cf_api_token": "sample-token", "cf_account_id": ACCOUNT, "tunnel_name": "dockflare-tunnel",
            "cf_zone_id": ZONE, "username": LOGIN_USERNAME, "password": "password sign-in is off",
            "auth_settings": {"password_login_enabled": False}, "master_api_key": "sample-master-key",
            "grace_period_seconds": 1800,
        }
        if scenario == "login":
            from werkzeug.security import generate_password_hash
            settings["password"] = generate_password_hash(LOGIN_PASSWORD)
            settings["auth_settings"] = {"password_login_enabled": True}
        config_loader.apply_config_to_app(self.app, settings)
        if scenario == "setup":
            # What a fresh install looks like to the app: no account, nothing stored.
            self.app.config["DOCKFLARE_PASSWORD_HASH"] = None
            self.app.config["DISABLE_PASSWORD_LOGIN"] = False
            self.app.is_configured = False
        else:
            # An install that is set up keeps its settings encrypted on disk, and
            # the settings pages read them from there. The wizard writes them the same way.
            from cryptography.fernet import Fernet
            key = Fernet.generate_key()
            with open(config_loader.key_file_path(), "wb") as handle:
                handle.write(key)
            if not config_loader.save_encrypted_config(settings, Fernet(key)):
                raise RuntimeError("The sample settings could not be stored in %s" % self.data_dir)

        rules, groups, agents = {}, _groups(), _agents()
        if scenario == "doors":
            rules, groups = _door_rules(now), _more_groups()
        elif scenario not in ("empty", "setup"):
            rules = _full_rules(now)
        if scenario == "big":
            doors = [None, ["team"], ["family"], ["public-default-bypass"]]
            for i in range(14):
                wanted = doors[i % 4]
                rules["svc%d.example.com" % i] = rule(
                    "svc%d.example.com" % i, "http://service-%d:%d" % (i, 8000 + i), container_id(40 + i),
                    groups=wanted, app_id="app-svc%d" % i if wanted else None)
        if scenario == "hostile":
            groups["team"]["display_name"] = "Team " + HOSTILE
            agents = _agents(container_name="nc " + HOSTILE, display_name="nas " + HOSTILE)
            rules["bad.example.com"] = rule("bad" + HOSTILE + ".example.com", "http://x" + HOSTILE + ":80",
                                            source="manual", groups=["team"], app_id="app-bad",
                                            zone="zone" + HOSTILE)
            rnd = random.Random(1)
            cloudflare.sign_ins.insert(0, dict(
                _sign_in_row(now, 1, "app-grafana", "grafana.example.com", "evil" + HOSTILE + "@example.net", False, "x", rnd),
                ray_id="ray" + HOSTILE))

        cloudflare.apps = _apps_at_cloudflare(rules, {"example.org": "app-zone-org"} if scenario == "doors" else {})
        cloudflare.policies = _policies_at_cloudflare(groups)

        with state_manager.state_lock:
            for store, content in ((state_manager.managed_rules, rules), (state_manager.access_groups, groups),
                                   (state_manager.identity_providers, _identity_providers()),
                                   (state_manager.agents, agents)):
                store.clear()
                store.update(content)
        access_log.forget_cached()

        tunnel_state.update({"id": TUNNEL, "name": "dockflare-tunnel", "token": "x" * 40,
                             "status_message": "Tunnel ready", "error": None})
        cloudflared_agent_state.update({"container_status": "running", "last_action_status": None})
        docker = Docker(_containers())
        app_package.docker_client = docker
        routes.docker_client = docker
        return self


def _answer_with_cloudflare(_session, method, url, params=None, **rest):
    import requests

    status, body = _cloudflare.answer(str(method).upper(), str(url), params, rest.get("json"))
    response = requests.Response()
    response.status_code = status
    response.url = str(url)
    response.encoding = "utf-8"
    response.headers["Content-Type"] = "application/json"
    response._content = json.dumps(body).encode("utf-8")  # pylint: disable=protected-access
    return response


def install(quiet=False):
    """Put the stand-ins in place and return the world. Call it before anything imports `app`.

    With quiet, DockFlare's own log lines stay off the screen: a test run is read for its result.
    """
    global _world, _cloudflare  # pylint: disable=global-statement
    if _world is not None:
        return _world
    if "app" in sys.modules:
        raise RuntimeError("sample.install() must run before DockFlare's `app` package is imported.")
    if quiet:
        # A logger that already has a handler does not get Python's default one.
        logging.getLogger().addHandler(logging.NullHandler())

    data_dir = tempfile.mkdtemp(prefix="dockflare-sample-")
    atexit.register(shutil.rmtree, data_dir, True)
    os.environ["STATE_FILE_PATH"] = os.path.join(data_dir, "state.json")
    os.environ["DOCKFLARE_API_KEY"] = "sample-master-key"
    os.environ.setdefault("LOG_LEVEL", "WARNING")
    if DOCKFLARE_DIR not in sys.path:
        sys.path.insert(0, DOCKFLARE_DIR)

    import docker
    import requests
    _cloudflare = Cloudflare()
    requests.sessions.Session.request = _answer_with_cloudflare
    # DockFlare connects to Docker while it is imported; it gets the stand-in, never a real daemon.
    docker.from_env = lambda *_args, **_kwargs: Docker(_containers())

    from app import app
    if quiet:
        root = logging.getLogger()
        for handler in [handler for handler in root.handlers if type(handler) is logging.StreamHandler]:  # pylint: disable=unidiomatic-typecheck
            root.removeHandler(handler)
    # The preview stays open for as long as someone looks at it.
    app.config["WTF_CSRF_TIME_LIMIT"] = None
    _world = World(app, _cloudflare, data_dir)
    return _world
