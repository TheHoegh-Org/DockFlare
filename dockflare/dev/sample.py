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
import ipaddress
import json
import logging
import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sample_account  # noqa: E402  pylint: disable=wrong-import-position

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
    "warp": "like full, with your own devices: an address only they can open and two containers shared privately",
    "nodevices": "like warp, but the API token may not read devices, their settings or device checks",
    "account": "like warp, with a Cloudflare account full of things that were made outside DockFlare",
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
# The Docker network of DockFlare's own cloudflared, and the device check behind "Only my devices".
NETWORK = "cloudflare-net"
SUBNET = "172.18.0.0/16"
DEVICE_CHECK = "chk-gateway-0001"
TEAM = "hjemme"
# The range the sample account answers private names from. This is the one
# older accounts have: it lies inside what a new device profile leaves outside
# the client, so the gate has something to ask for. Newer accounts answer from
# a public range (172.64.128.0/20) that no profile leaves out.
NAMES_SUBNET = "100.80.0.0/16"

# What a new device profile leaves outside the client, as Cloudflare lists it.
SPLIT_EXCLUDE = ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
                 "192.168.0.0/16", "224.0.0.0/24", "240.0.0.0/4", "255.255.255.255/32", "fe80::/10"]

# Markup that must never run, or even become an element, wherever it is shown.
HOSTILE = '"><img src=x onerror="window.__injected=(window.__injected||0)+1">'

_world = None
_cloudflare = None


def container_id(number):
    return ("%02x" % number) * 32


class Cloudflare:
    """Answers what DockFlare asks api.cloudflare.com.

    It keeps the things the gate view changes: Access applications, reusable
    Access policies, device checks and the routes of privately shared
    containers, so a change can be read back the way it can at Cloudflare.
    An application's rules are kept the way they were sent: the id of a
    reusable rule, or a rule of the application's own. They are listed the way
    Cloudflare lists them: every rule in full, with its place in the order.
    It also holds what the gate reads of the whole account: tunnels and their
    public hostnames, DNS records, Worker routes, service tokens and device
    profiles. Everything else gets a fixed answer.
    """

    def __init__(self):
        self.seen = []            # (method, url, params) of every request
        self.sent = []            # (method, path below the account, body) of every change, as it was asked
        self.fail_writes = False  # answer every change with an error
        self.read_only = False    # the token may read, but every change is refused
        self.writes_left = None   # when a number: that many changes are taken, the ones after get an error
        self.answers_lost = 0     # that many changes are carried out, but the answer to each never arrives
        self.rule_page = None     # when a number: the most rules one answer about an application's rules holds
        self.log_refused = False  # the token may not read the sign-in log
        self.sign_ins = []        # rows of the sign-in log, newest first
        self.log_page = 1000      # the most rows one answer from the sign-in log holds
        self.apps = {}            # Access applications by id
        self.policies = {}        # reusable Access policies by id
        self.devices = []         # enrolled devices, as the device list gives them
        self.device_page = 100    # the most devices one answer holds
        self.devices_refused = False  # the token may not read devices, their settings or device checks
        self.proxy = {"tcp": False, "udp": False}  # whether Gateway carries the devices' traffic
        self.split_exclude = list(SPLIT_EXCLUDE)   # the default profile's Split Tunnels, in Exclude mode
        self.split_include = []   # when filled, the profile is in Include mode
        self.checks = {}          # device checks by id
        self.routes = {}          # address routes by id
        self.name_routes = {}     # name routes by id
        self.names_refused = False  # name routes are not taken
        self.tunnels = []         # every tunnel of the account, DockFlare's own included
        self.deleted_tunnels = []  # tunnels that were deleted
        self.connectors = []      # WARP Connectors
        self.configs = {}         # what each tunnel keeps at Cloudflare, by tunnel id; None when it keeps nothing there
        self.dns = {}             # DNS records by zone id
        self.worker_routes = {}   # Worker routes by zone id
        self.worker_domains = []  # names a Worker answers directly
        self.tokens = []          # service tokens, without their secrets
        self.idps = []            # sign-in methods, as the account lists them
        self.profiles = []        # device profiles besides the default one
        self.refused = set()      # parts of the account the token may not read: see sample_account.PARTS

    def changes(self):
        """The changes DockFlare asked for so far: (method, path below the account)."""
        return [(method, url.split("/accounts/" + ACCOUNT, 1)[-1]) for method, url, _params in self.seen
                if method != "GET"]

    def answer(self, method, url, params=None, body=None):
        """Return (HTTP status, JSON body) for one request."""
        status, answer = self._answer(method, url, params, body)
        if method != "GET" and status < 400 and self.answers_lost > 0:
            # Carried out, but whoever asked never hears of it: the way a timeout looks from the outside.
            self.answers_lost -= 1
            return 504, _failure(1000, "the answer was lost on the way")
        return status, answer

    def _answer(self, method, url, params=None, body=None):
        params = params or {}
        self.seen.append((method, url, dict(params)))
        if method != "GET":
            self.sent.append((method, url.split("/accounts/" + ACCOUNT, 1)[-1], copy.deepcopy(body)))
        if "api.cloudflare.com" not in url:
            return 404, {"message": "The sample world is offline."}
        path = url.split("/client/v4", 1)[-1].split("?", 1)[0].rstrip("/")

        if method != "GET" and self.fail_writes:
            return 500, _failure(1000, "simulated failure")
        if method != "GET" and self.read_only:
            return 403, _failure(10000, "Authentication error")
        if method != "GET" and self.writes_left is not None:
            if self.writes_left <= 0:
                return 500, _failure(1000, "simulated failure")
            self.writes_left -= 1
        if method == "GET" and self._refused(path):
            return 403, _failure(10000, "Authentication error")
        for name in ("apps", "policies"):
            collection = "/accounts/%s/access/%s" % (ACCOUNT, name)
            if path == collection or path.startswith(collection + "/"):
                rest = path[len(collection) + 1:]
                if name == "apps":
                    return self._access_apps(method, rest, params, body)
                return self._access_policies(method, rest, params, body)
        account = "/accounts/" + ACCOUNT
        if path.startswith(account + "/"):
            answer = self._zero_trust(method, path[len(account):], params, body)
            if answer is not None:
                return answer
        if method != "GET":
            return 200, _success({"id": "fake-%08x" % random.getrandbits(32)})

        if path.startswith("/zones"):
            zones = [
                {"id": ZONE, "name": "example.com", "status": "active", "account": {"id": ACCOUNT}},
                {"id": ZONE_ORG, "name": "example.org", "status": "active", "account": {"id": ACCOUNT}},
            ]
            if path == "/zones":
                return 200, _success(zones, result_info=_one_page(len(zones)))
            wanted = path.split("/")[2]
            if path.endswith("/dns_records"):
                records = [dict(row, zone_id=wanted) for row in self.dns.get(wanted, [])
                           if (not params.get("name") or row["name"] == str(params["name"]).lower())
                           and (not params.get("type") or row["type"] == params["type"])]
                return 200, _success(records, result_info=_one_page(len(records)))
            if "/dns_records" in path:
                return 200, _success([], result_info=_one_page(0))
            if path.endswith("/workers/routes"):
                return 200, _success(self.worker_routes.get(wanted, []))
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
            if path.endswith("/cfd_tunnel"):
                rows = self.deleted_tunnels if str(params.get("is_deleted")).lower() == "true" else self.tunnels
                if params.get("name"):
                    rows = [row for row in rows if row["name"] == params["name"]]
                return 200, _success(rows, result_info=_one_page(len(rows)))
            wanted = path.split("/cfd_tunnel/", 1)[1].split("/")[0]
            tunnel = next((row for row in self.tunnels if row["id"] == wanted), None)
            if tunnel is None:
                return 404, _failure(1003, "Tunnel not found")
            if path.endswith("/connections"):
                return 200, _success([])
            if path.endswith("/configurations"):
                # A tunnel that is run from a file on its own machine has nothing stored here.
                kept = self.configs.get(wanted, {"config": {"ingress": []}})
                return 200, _success(dict(kept, tunnel_id=wanted) if kept else {"tunnel_id": wanted, "config": None})
            return 200, _success(tunnel)
        if path.endswith("/warp_connector"):
            return 200, _success(self.connectors, result_info=_one_page(len(self.connectors)))
        if path.endswith("/workers/domains"):
            return 200, _success(self.worker_domains)
        if path.endswith("/access/service_tokens"):
            return 200, _success(self.tokens, result_info=_one_page(len(self.tokens)))
        if path.endswith("/access/identity_providers"):
            return 200, _success(self.idps, result_info=_one_page(len(self.idps)))

        return 200, _success([], result_info=_one_page(0))

    def _refused(self, path):
        """True when this read is of a part the token is not allowed to see."""
        endings = {"tunnels": ("/cfd_tunnel",), "connectors": ("/warp_connector",), "dns": ("/dns_records",),
                   "workers": ("/workers/routes", "/workers/domains"), "apps": ("/access/apps",),
                   "tokens": ("/access/service_tokens",), "idps": ("/access/identity_providers",),
                   "routes": ("/teamnet/routes",), "profiles": ("/devices/policy", "/devices/policies")}
        return any(path.endswith(ending) for part in self.refused for ending in endings.get(part, ()))

    def _zero_trust(self, method, path, params, body):
        """Devices, their settings, device checks and private routes. None for any other path."""
        if path == "/access/organizations":
            return 200, _success({"name": TEAM, "auth_domain": TEAM + ".cloudflareaccess.com",
                                  "allow_authenticate_via_warp": False})
        if path.startswith("/devices"):
            if self.devices_refused:
                return 403, _failure(10000, "Authentication error")
            if path == "/devices/physical-devices":
                start = int(params.get("cursor") or 0)
                size = min(int(params.get("per_page") or 50), self.device_page)
                more = start + size < len(self.devices)
                return 200, _success(self.devices[start:start + size],
                                     result_info={"cursor": str(start + size) if more else "", "per_page": size})
            if path == "/devices/settings":
                return 200, _success({"gateway_proxy_enabled": self.proxy["tcp"],
                                      "gateway_udp_proxy_enabled": self.proxy["udp"], "use_zt_virtual_ip": False})
            if path == "/devices/policy":
                return 200, _success(sample_account.default_profile(self.split_exclude, self.split_include))
            if path == "/devices/policies":
                return 200, _success(self.profiles, result_info=_one_page(len(self.profiles)))
            if path == "/devices/policy/include":
                return 200, _success([{"address": item, "description": ""} for item in self.split_include])
            if path == "/devices/policy/exclude":
                return 200, _success([] if self.split_include
                                     else [{"address": item, "description": ""} for item in self.split_exclude])
            if path == "/devices/posture" or path.startswith("/devices/posture/"):
                return self._kept(self.checks, method, path[len("/devices/posture") + 1:], params, body)
            return None
        if path == "/zerotrust/subnets/initial_resolved_ip/v4":
            if self.devices_refused:
                return 403, _failure(10000, "Authentication error")
            return 200, _success({"id": "subnet-names-v4", "network": NAMES_SUBNET, "subnet_type": "initial_resolved_ip",
                                  "is_default_network": True, "name": "", "comment": ""})
        if path == "/teamnet/routes" or path.startswith("/teamnet/routes/"):
            return self._route(self.routes, "network", method, path[len("/teamnet/routes") + 1:], params, body)
        names = "/zerotrust/routes/hostname"
        if path == names or path.startswith(names + "/"):
            if self.names_refused and method == "POST":
                return 400, _failure(1004, "This hostname is not accepted.")
            return self._route(self.name_routes, "hostname", method, path[len(names) + 1:], params, body)
        return None

    # --- Access applications and their rules ----------------------------------

    # What Cloudflare sets itself. Sent back in a change, these are refused here,
    # so that a change never passes the tests by echoing an answer unread.
    _APP_READ_ONLY = ("id", "uid", "aud", "created_at", "updated_at")
    _RULE_READ_ONLY = ("id", "uid", "created_at", "updated_at", "reusable", "app_count", "app_id")
    _STAMP = "2026-01-01T00:00:00Z"

    @staticmethod
    def _is_link(entry):
        """True for the id of a reusable rule, bare or with its place in the order."""
        return isinstance(entry, str) or (isinstance(entry, dict) and "decision" not in entry)

    def _rule_view(self, entry, place):
        """One rule of an application the way Cloudflare lists it, or None when it is gone."""
        if self._is_link(entry):
            rule_id = entry if isinstance(entry, str) else entry.get("id")
            kept = self.policies.get(rule_id)
            if kept is None:
                return None
            return dict(kept, id=rule_id, uid=rule_id, reusable=True, precedence=place,
                        created_at=self._STAMP, updated_at=self._STAMP)
        return dict(entry, uid=entry["id"], reusable=False, precedence=entry.get("precedence") or place,
                    created_at=self._STAMP, updated_at=self._STAMP)

    def _app_view(self, app):
        view = dict(app, uid=app["id"], aud="aud-" + app["id"], created_at=self._STAMP, updated_at=self._STAMP)
        rules = [self._rule_view(entry, place) for place, entry in enumerate(app.get("policies") or [], 1)]
        view["policies"] = [rule for rule in rules if rule is not None]
        return view

    def _rule_problem(self, body, own):
        """Why a rule would not be taken, or None."""
        if not isinstance(body, dict):
            return "a rule has to be an object"
        for key in self._RULE_READ_ONLY:
            if key in body:
                return "the field %s cannot be set" % key
        if not own and "precedence" in body:
            return "a reusable rule has no place in an order"
        if not body.get("name") or not body.get("decision") or not isinstance(body.get("include"), list):
            return "a rule needs name, decision and include"
        if not body["include"]:
            return "a rule has to include someone"
        return None

    def _taken_rules(self, entries):
        """The rules of an application as they are kept, or the reason they are refused."""
        if not isinstance(entries, list):
            return None, "policies has to be a list"
        links = [entry for entry in entries if self._is_link(entry)]
        if links and len(links) != len(entries):
            return None, "reusable and inline policies are mutually exclusive"
        kept = []
        for place, entry in enumerate(entries, 1):
            if self._is_link(entry):
                rule_id = entry if isinstance(entry, str) else entry.get("id")
                if rule_id not in self.policies:
                    return None, "unknown policy %s" % rule_id
                kept.append(rule_id)
                continue
            problem = self._rule_problem(entry, True)
            if problem:
                return None, problem
            # Rules that are sent with the application stand in the order they were sent.
            kept.append(dict(entry, id="pol-%08x" % random.getrandbits(32), precedence=place))
        return kept, None

    def _access_apps(self, method, rest, params, body):
        """Access applications: /apps, /apps/<id>, /apps/<id>/policies and /apps/<id>/policies/<rule>."""
        app_id, _, below = rest.partition("/")
        if not app_id:
            if method == "POST":
                return self._write_app(None, body)
            found = [self._app_view(app) for app in self.apps.values()
                     if not params.get("domain") or app.get("domain") == params["domain"]]
            return 200, _success(found, result_info=_one_page(len(found)))
        app = self.apps.get(app_id)
        if app is None:
            return 404, _failure(12130, "not found")
        if below == "policies" and method == "GET" and self.rule_page:
            # The list of its rules, a page at a time.
            _status, whole = self._app_rules(app, "GET", "", None)
            rules, size = whole["result"], self.rule_page
            page = max(int(params.get("page") or 1), 1)
            info = {"page": page, "per_page": size, "count": len(rules[(page - 1) * size:page * size]),
                    "total_count": len(rules), "total_pages": max(-(-len(rules) // size), 1)}
            return 200, _success(rules[(page - 1) * size:page * size], result_info=info)
        if below:
            return self._app_rules(app, method, below[len("policies") + 1:] if below.startswith("policies") else None, body)
        if method == "PUT":
            return self._write_app(app_id, body)
        if method == "DELETE":
            del self.apps[app_id]
            return 202, _success({"id": app_id})
        return 200, _success(self._app_view(app))

    def _write_app(self, app_id, body):
        body = dict(body or {})
        for key in self._APP_READ_ONLY:
            if key in body:
                return 400, _failure(12130, "the field %s cannot be set" % key)
        if "policies" in body:
            body["policies"], problem = self._taken_rules(body["policies"])
            if problem:
                return 400, _failure(12130, problem)
        elif app_id:
            # Not sent: the rules stay as they are.
            body["policies"] = list(self.apps[app_id].get("policies") or [])
        made = app_id is None
        app_id = app_id or "fake-%08x" % random.getrandbits(32)
        self.apps[app_id] = dict(body, id=app_id)
        return (201 if made else 200), _success(self._app_view(self.apps[app_id]))

    @staticmethod
    def _places(entries, but=None):
        """The places in the order that the rules of an application hold, except the rule named."""
        return {entry.get("precedence") or place for place, entry in enumerate(entries, 1)
                if isinstance(entry, dict) and entry.get("id") != but}

    def _app_rules(self, app, method, rule_id, body):
        """The rules of one application's own. They are listed in the order of their precedence."""
        if rule_id is None:
            return 404, _failure(12130, "not found")
        entries = app.setdefault("policies", [])

        def keep(entry):
            """Put a rule in its place; returns the answer."""
            for place, other in enumerate(entries, 1):
                if isinstance(other, dict):
                    other.setdefault("precedence", place)
            rest = [other for other in entries if not (isinstance(other, dict) and other.get("id") == entry["id"])]
            entries[:] = sorted(rest + [entry], key=lambda item: item.get("precedence") if isinstance(item, dict) else 0)
            return self._rule_view(entry, entries.index(entry) + 1)

        if not rule_id:
            if method == "POST":
                problem = self._rule_problem(body, True)
                if problem:
                    return 400, _failure(12130, problem)
                if any(self._is_link(entry) for entry in entries):
                    return 400, _failure(12130, "reusable and inline policies are mutually exclusive")
                taken = self._places(entries)
                place = body.get("precedence") or max(taken or {0}) + 1
                if place in taken:
                    return 400, _failure(12130, "precedence %s is in use" % place)
                return 201, _success(keep(dict(body, id="pol-%08x" % random.getrandbits(32), precedence=place)))
            rules = [self._rule_view(entry, place) for place, entry in enumerate(entries, 1)]
            return 200, _success([rule for rule in rules if rule is not None])
        for place, entry in enumerate(entries, 1):
            if (entry if isinstance(entry, str) else entry.get("id")) != rule_id:
                continue
            if method == "DELETE":
                entries.pop(place - 1)
                return 200, _success({"id": rule_id})
            if method == "PUT":
                if self._is_link(entry):
                    return 400, _failure(12130, "a reusable policy is changed through /access/policies")
                problem = self._rule_problem(body, True)
                if problem:
                    return 400, _failure(12130, problem)
                wanted = body.get("precedence") or entry.get("precedence") or place
                if wanted in self._places(entries, but=rule_id):
                    return 400, _failure(12130, "precedence %s is in use" % wanted)
                return 200, _success(keep(dict(body, id=rule_id, precedence=wanted)))
            return 200, _success(self._rule_view(entry, place))
        return 404, _failure(12130, "not found")

    def _access_policies(self, method, rule_id, params, body):
        """Reusable rules. A rule of an application's own can be read here too, but not changed."""
        def view(rule):
            used = sum(1 for app in self.apps.values() for entry in app.get("policies") or []
                       if self._is_link(entry) and (entry if isinstance(entry, str) else entry.get("id")) == rule["id"])
            return dict(rule, uid=rule["id"], reusable=True, app_count=used, created_at=self._STAMP, updated_at=self._STAMP)

        if not rule_id:
            if method == "POST":
                problem = self._rule_problem(body, False)
                if problem:
                    return 400, _failure(12130, problem)
                rule_id = "fake-%08x" % random.getrandbits(32)
                self.policies[rule_id] = dict(body, id=rule_id)
                return 201, _success(view(self.policies[rule_id]))
            found = [view(rule) for rule in self.policies.values()]
            return 200, _success(found, result_info=_one_page(len(found)))
        if rule_id not in self.policies:
            for app in self.apps.values():
                for entry in app.get("policies") or []:
                    if isinstance(entry, dict) and "decision" in entry and entry.get("id") == rule_id:
                        if method != "GET":
                            return 400, _failure(12130, "this policy belongs to one application")
                        return 200, _success(dict(entry, uid=rule_id, reusable=False, app_count=1, app_id=app["id"],
                                                  created_at=self._STAMP, updated_at=self._STAMP))
            return 404, _failure(12130, "not found")
        if method == "PUT":
            problem = self._rule_problem(body, False)
            if problem:
                return 400, _failure(12130, problem)
            self.policies[rule_id] = dict(body, id=rule_id)
        elif method == "DELETE":
            del self.policies[rule_id]
            return 202, _success({"id": rule_id})
        return 200, _success(view(self.policies[rule_id]))

    @staticmethod
    def _route(kept, key, method, item_id, params, body):
        """Routes: each address or name once, and lists that can be filtered and come in pages."""
        if item_id:
            if item_id not in kept:
                return 404, _failure(1003, "not found")
            if method == "DELETE":
                return 200, _success(dict(kept.pop(item_id), deleted_at="2026-01-01T00:00:00Z"))
            return 200, _success(kept[item_id])
        if method == "POST":
            value = str((body or {}).get(key) or "").lower()
            if not value or not (body or {}).get("tunnel_id"):
                return 400, _failure(1002, "bad request")
            if any(row[key] == value for row in kept.values()):
                return 409, _failure(1004, "This route already exists.")
            route_id = "route-%08x" % random.getrandbits(32)
            kept[route_id] = {"id": route_id, key: value, "tunnel_id": body["tunnel_id"],
                              "tunnel_name": "dockflare-tunnel" if body["tunnel_id"] == TUNNEL else "another-tunnel",
                              "comment": str(body.get("comment") or ""), "tun_type": "cfd_tunnel",
                              "created_at": "2026-01-01T00:00:00Z", "deleted_at": None}
            return 200, _success(kept[route_id])
        rows = list(kept.values())
        if params.get("tunnel_id"):
            rows = [row for row in rows if row["tunnel_id"] == params["tunnel_id"]]
        if params.get("hostname"):
            rows = [row for row in rows if str(params["hostname"]).lower() in row.get("hostname", "")]
        if params.get("network_subset"):   # routes that lie inside this range
            wanted = ipaddress.ip_network(params["network_subset"], strict=False)
            rows = [row for row in rows if _inside(ipaddress.ip_network(row["network"]), wanted)]
        if params.get("network_superset"):  # routes that hold this range
            wanted = ipaddress.ip_network(params["network_superset"], strict=False)
            rows = [row for row in rows if _inside(wanted, ipaddress.ip_network(row["network"]))]
        size = int(params.get("per_page") or 20)
        start = (int(params.get("page") or 1) - 1) * size
        return 200, _success(rows[start:start + size], result_info=_one_page(len(rows)))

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


def _inside(network, other):
    """True when network lies inside other, or is the same range."""
    return network.version == other.version and network.subnet_of(other)


def container_ip(number):
    """The address a sample container has on the tunnel's Docker network."""
    return "172.18.0.%d" % (number + 10)


class Container:
    """One container, with the fields of Docker's container listing that DockFlare reads."""

    def __init__(self, number, name, status="running", ports=(), on_network=True):
        self.id = container_id(number)
        self.name = name
        self.status = status
        self.labels = {}
        network = ({NETWORK: {"IPAddress": container_ip(number) if status == "running" else "", "IPPrefixLen": 16}}
                   if on_network else {"bridge": {"IPAddress": "172.17.0.%d" % (number + 10), "IPPrefixLen": 16}})
        self.attrs = {"Names": ["/" + name], "State": status,
                      "Ports": [{"PrivatePort": port, "Type": "tcp"} for port in ports],
                      "NetworkSettings": {"Networks": network}}

    def stop(self):
        """Stop, the way Docker shows it: not running, and without an address."""
        self.status = self.attrs["State"] = "exited"
        for endpoint in self.attrs["NetworkSettings"]["Networks"].values():
            endpoint["IPAddress"] = ""

    def start(self, address):
        """Start on the tunnel's network with the address Docker hands out this time."""
        self.status = self.attrs["State"] = "running"
        self.attrs["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] = address


class Docker:
    """Stands in for the Docker client: a fixed list of containers."""

    def __init__(self, containers):
        self.containers = self
        self._items = list(containers)
        self.waiting_events = []   # what the event stream reports next, oldest first

    def list(self, all=False, **_filters):  # pylint: disable=redefined-builtin
        return [item for item in self._items if all or item.status == "running"]

    def events(self, **_options):
        """Report the waiting events, then end the way a stream that broke does."""
        while self.waiting_events:
            yield self.waiting_events.pop(0)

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


def _containers(devices_side=False):
    names = {1: "webapp", 2: "grafana", 3: "api", 7: "docs", 8: "wiki", 9: "jellyfin", 10: "portal", 11: "shop",
             12: "blog", 13: "legacy", 14: "ghost", 15: "loose", 16: "admin"}
    ports = {1: [8080], 2: [3000], 3: [9000], 7: [8000], 8: [3001], 9: [8096]}
    items = [Container(number, name, ports=ports.get(number, ())) for number, name in sorted(names.items())]
    items.append(Container(5, "staging", status="exited"))
    items.extend(Container(40 + i, "service-%d" % i) for i in range(14))
    if devices_side:
        items.extend([
            Container(30, "postgres", ports=[5432]),
            Container(31, "homeassistant", ports=[8123]),
            Container(32, "portainer", ports=[8000, 9443]),
            # Running, but on another Docker network: the tunnel cannot reach it.
            Container(33, "backup", on_network=False),
        ])
    return items


def _devices(now):
    """Three enrolled devices, shaped like Cloudflare's device list."""
    def device(number, name, kind, model, email, minutes_ago):
        seen = (now - datetime.timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"id": "device-%04d" % number, "name": name, "device_type": kind, "model": model,
                "os_version": "18.2", "client_version": "2026.1.150.0", "active_registrations": 1,
                "last_seen_at": seen, "last_seen_user": {"email": email, "name": email.split("@")[0]},
                "created_at": "2025-06-01T08:00:00Z", "updated_at": seen, "deleted_at": None}
    return [
        device(1, "MacBook", "mac", "MacBookPro18,3", "mig@example.com", 2),
        device(2, "iPhone", "ios", "iPhone16,1", "mig@example.com", 9),
        device(3, "iPad", "ios", "iPad14,3", "familie@example.com", 60 * 26),
    ]


def _device_group():
    """The access group "Only my devices", as DockFlare creates it."""
    return {"id": "only-my-devices", "display_name": "Only my devices", "session_duration": "24h",
            "app_launcher_visible": False, "auto_redirect_to_identity": False, "public_mode": False,
            "allowed_idps": [], "system_policy": True, "deletable": False,
            "cloudflare_policy_id": "pol-only-my-devices", "cf_policy_id": "pol-only-my-devices",
            "policies": [{"name": "DockFlare-AccessGroup-only-my-devices", "decision": "allow",
                          "include": [{"everyone": {}}],
                          "require": [{"device_posture": {"integration_uid": DEVICE_CHECK}}]}]}


def private_entry(number, name, ports, hostname=True, state="active"):
    """One privately shared container, as DockFlare keeps it in its state."""
    active = state == "active"
    return {"name": name, "container_id": container_id(number), "network": NETWORK, "tunnel_id": TUNNEL,
            "ip": container_ip(number) if active else "", "subnet": SUBNET, "ports": list(ports),
            "route_id": "route-ip-%d" % number if active else None, "route_owned": True,
            "hostname": "%s.%s" % (name, NETWORK) if hostname else "",
            "hostname_route_id": "route-name-%d" % number if hostname else None, "hostname_owned": True,
            "name_state": "ok" if hostname else "refused", "state": state, "error": "",
            "since": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z"}


def _routes_at_cloudflare(entries):
    """The routes Cloudflare holds for the privately shared containers."""
    def route(route_id, key, value, name):
        return {"id": route_id, key: value, "tunnel_id": TUNNEL, "tunnel_name": "dockflare-tunnel",
                "comment": "DockFlare private access: " + name, "tun_type": "cfd_tunnel",
                "created_at": "2026-01-01T00:00:00Z", "deleted_at": None}
    addresses, names = {}, {}
    for entry in entries.values():
        if entry["route_id"]:
            addresses[entry["route_id"]] = route(entry["route_id"], "network", entry["ip"] + "/32", entry["name"])
        if entry["hostname_route_id"]:
            names[entry["hostname_route_id"]] = route(entry["hostname_route_id"], "hostname", entry["hostname"], entry["name"])
    return addresses, names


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
        self.docker = None

    def load(self, scenario="full"):
        """Throw away the current sample state and build the named scenario."""
        if scenario not in SCENARIOS:
            raise ValueError("Unknown scenario %r. Known: %s" % (scenario, ", ".join(SCENARIOS)))
        import app as app_package
        from app import cloudflared_agent_state, tunnel_state
        from app.core import (access_log, account_control, account_inventory, private_access, state_manager,
                              warp_status)
        from app.web import config_loader, routes

        now = datetime.datetime.now(UTC)
        self.scenario, self.now = scenario, now
        cloudflare = self.cloudflare
        cloudflare.seen.clear()
        cloudflare.sent.clear()
        cloudflare.fail_writes, cloudflare.read_only, cloudflare.writes_left = False, False, None
        cloudflare.answers_lost, cloudflare.rule_page = 0, None
        cloudflare.log_refused = scenario == "nolog"
        cloudflare.log_page = 1000
        cloudflare.sign_ins = _door_sign_ins(now) if scenario == "doors" else _full_sign_ins(now)
        # Unless the scenario is about them: an account without devices, with Cloudflare's defaults.
        devices_side = scenario in ("warp", "nodevices", "account")
        cloudflare.devices = _devices(now) if devices_side else []
        cloudflare.device_page = 100
        cloudflare.devices_refused = scenario == "nodevices"
        cloudflare.proxy = {"tcp": devices_side, "udp": False}
        cloudflare.split_exclude, cloudflare.split_include = list(SPLIT_EXCLUDE), []
        cloudflare.checks = ({DEVICE_CHECK: {"id": DEVICE_CHECK, "name": "DockFlare: enrolled device", "type": "gateway"}}
                             if devices_side else {})
        cloudflare.names_refused = False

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
        shared = {}
        if devices_side:
            # One address that only the account's own devices open, and two containers without any address.
            groups["only-my-devices"] = _device_group()
            rules["ha.example.com"] = rule("ha.example.com", "http://homeassistant:8123", container_id(31),
                                           groups=["only-my-devices"], app_id="app-ha")
            rnd = random.Random(3)
            for minutes_ago, email, allowed in ((6, "mig@example.com", True), (41, "familie@example.com", True),
                                                (75, "mig@example.com", False), (190, "mig@example.com", True)):
                cloudflare.sign_ins.append(_sign_in_row(now, minutes_ago, "app-ha", "ha.example.com", email, allowed,
                                                        "onetimepin", rnd))
            cloudflare.sign_ins.sort(key=lambda row: row["created_at"], reverse=True)
            shared = {"postgres": private_entry(30, "postgres", [5432]),
                      "portainer": private_entry(32, "portainer", [8000, 9443])}

        cloudflare.apps = _apps_at_cloudflare(rules, {"example.org": "app-zone-org"} if scenario == "doors" else {})
        cloudflare.policies = _policies_at_cloudflare(groups)
        cloudflare.routes, cloudflare.name_routes = _routes_at_cloudflare(shared)

        # What the account holds as a whole. DockFlare's own tunnel, its public
        # hostnames and their DNS records are there in every scenario.
        cloudflare.refused = set()
        cloudflare.tunnels = [sample_account.tunnel_row(TUNNEL, "dockflare-tunnel", now)]
        cloudflare.deleted_tunnels, cloudflare.connectors = [], []
        cloudflare.configs = {TUNNEL: sample_account.own_tunnel_config(rules, private_routing=bool(shared))}
        cloudflare.dns = sample_account.own_dns(rules, TUNNEL)
        cloudflare.worker_routes, cloudflare.worker_domains = {}, []
        cloudflare.tokens, cloudflare.idps, cloudflare.profiles = [], [], []
        if scenario == "account":
            account = sample_account.build(now, ZONE_ORG, IDP_GOOGLE, IDP_PIN, DEVICE_CHECK, SPLIT_EXCLUDE)
            cloudflare.tunnels += account["tunnels"]
            cloudflare.deleted_tunnels, cloudflare.connectors = account["deleted"], account["connectors"]
            cloudflare.configs.update(account["configs"])
            for zone_id, records in account["dns"].items():
                cloudflare.dns.setdefault(zone_id, []).extend(records)
            cloudflare.worker_routes, cloudflare.worker_domains = account["worker_routes"], account["worker_domains"]
            cloudflare.apps.update(account["apps"])
            cloudflare.policies.update(account["policies"])
            cloudflare.routes.update(account["routes"])
            cloudflare.tokens, cloudflare.idps, cloudflare.profiles = account["tokens"], account["idps"], account["profiles"]
            rnd = random.Random(5)
            for minutes_ago, app_uid, domain, who, allowed, connection in account["sign_ins"]:
                cloudflare.sign_ins.append(_sign_in_row(now, minutes_ago, app_uid, domain, who, allowed, connection, rnd))
            cloudflare.sign_ins.sort(key=lambda row: row["created_at"], reverse=True)

        with state_manager.state_lock:
            state_manager.state_extensions.pop(private_access.STATE_KEY, None)
            state_manager.state_extensions.pop(account_control.STATE_KEY, None)
            if shared:
                state_manager.state_extensions[private_access.STATE_KEY] = {"entries": shared}
            for store, content in ((state_manager.managed_rules, rules), (state_manager.access_groups, groups),
                                   (state_manager.identity_providers, _identity_providers()),
                                   (state_manager.agents, agents)):
                store.clear()
                store.update(content)
        access_log.forget_cached()
        warp_status.forget_cached()
        account_inventory.forget_cached()
        private_access.forget_retries()

        tunnel_state.update({"id": TUNNEL, "name": "dockflare-tunnel", "token": "x" * 40,
                             "status_message": "Tunnel ready", "error": None})
        cloudflared_agent_state.update({"container_status": "running", "last_action_status": None})
        docker = Docker(_containers(devices_side))
        app_package.docker_client = docker
        routes.docker_client = docker
        self.docker = docker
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
