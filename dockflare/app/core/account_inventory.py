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
# dockflare/app/core/account_inventory.py
"""Read-only inventory of what carries traffic in the whole Cloudflare account.

DockFlare's own state only knows what DockFlare made. An account usually holds
more: tunnels that were set up by hand or by other tools, the names in DNS
that point at them, the Access applications in front of them, and the routes
that carry the account's own devices to a private network. The gate view
draws all of it, so it has to be read. Everything here only reads: every
request is a GET, and nothing is changed at Cloudflare.

What is asked for (the paths were checked against a live account):

  tunnels     GET /accounts/{id}/cfd_tunnel?is_deleted=false     every tunnel, with its connections
  configs     GET /accounts/{id}/cfd_tunnel/{tunnel}/configurations
                                                                 one per tunnel: its public hostnames
  deleted     GET /accounts/{id}/cfd_tunnel?is_deleted=true      names of deleted tunnels, for DNS
                                                                 names that still point at one
  connectors  GET /accounts/{id}/warp_connector?is_deleted=false WARP Connectors
  zones       GET /zones?account.id={id}                         the account's domains
  dns         GET /zones/{zone}/dns_records                      per zone; A, AAAA and CNAME are kept
  workers     GET /zones/{zone}/workers/routes                   per zone: names answered by a Worker
              GET /accounts/{id}/workers/domains                 names given to a Worker directly
  apps        GET /accounts/{id}/access/apps                     Access applications, with their policies
  tokens      GET /accounts/{id}/access/service_tokens           names and expiry, never a secret
  idps        GET /accounts/{id}/access/identity_providers       names and types only
  routes      GET /accounts/{id}/teamnet/routes?is_deleted=false private networks and where they go
  profiles    GET /accounts/{id}/devices/policy                  the default device profile
              GET /accounts/{id}/devices/policies                the other device profiles

A token may be allowed some of these and not others, so each part carries its
own status ("ok", "forbidden", "missing" or "error") and the parts that could
be read are used. Answers are cached, only one refresh runs at a time, and a
failure becomes a status instead of an exception.
"""
import concurrent.futures
import datetime
import hashlib
import json
import logging
import re
import threading
import time

import requests

from app import config
from app.core import cloudflare_api
from app.core.access_log import parse_time

# How long one answer is reused, by what the tunnel list said. One refresh is
# some thirty requests, so a good answer is kept for two minutes.
CACHE_SECONDS = {"ok": 120, "error": 45, "missing": 300, "forbidden": 600}

PAGE_SIZE = 100
MAX_PAGES = 10
DNS_PAGE_SIZE = 1000
# Configurations are read for at most this many tunnels in one refresh.
MAX_TUNNELS = 150
MAX_ZONES = 25
WORKERS = 8

_TUNNEL_TARGET = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.cfargotunnel\.com\.?$")

_lock = threading.Lock()
# "changes" counts the changes the gate made to applications; a refresh that was
# under way while one was made holds an older answer and is not kept as fresh.
_cache = {"account": None, "at": 0.0, "value": None, "busy": False, "changes": 0}


def _status_of(exc):
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None)


def _get(endpoint, params=None):
    """Ask once. Returns (status, payload); payload is None unless status is "ok"."""
    try:
        payload = cloudflare_api.cf_api_request("GET", endpoint, params=params, log_errors=False)
    except requests.exceptions.RequestException as exc:
        status = _status_of(exc)
        if status in (401, 403) or getattr(exc, "cf_error_code", None) == 10000:
            return "forbidden", None
        if status == 404:
            return "missing", None
        if status == 400:
            return "rejected", None
        logging.warning("Account inventory: %s failed: %s", endpoint.rsplit("/", 1)[-1], type(exc).__name__)
        return "error", None
    except Exception:  # pylint: disable=broad-except
        logging.exception("Account inventory: %s: unexpected failure", endpoint.rsplit("/", 1)[-1])
        return "error", None
    return "ok", payload if isinstance(payload, dict) else {}


def _rows(payload):
    rows = payload.get("result") if isinstance(payload, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _list(endpoint, params=None, per_page=PAGE_SIZE, max_pages=MAX_PAGES):
    """Read a list, page by page. Returns (status, rows, truncated)."""
    params = dict(params or {})
    status, payload = _get(endpoint, dict(params, per_page=per_page, page=1))
    if status == "rejected":
        # Not every list takes page sizes; ask again and take Cloudflare's own.
        status, payload = _get(endpoint, params)
        if status != "ok":
            return ("error" if status == "rejected" else status), [], False
        return "ok", _rows(payload), False
    if status != "ok":
        return status, [], False
    rows = _rows(payload)
    truncated = False
    for page in range(2, max_pages + 2):
        info = payload.get("result_info") if isinstance(payload, dict) else None
        info = info if isinstance(info, dict) else {}
        total_pages = info.get("total_pages")
        total = info.get("total_count")
        more = (isinstance(total_pages, int) and page <= total_pages) or (
            not isinstance(total_pages, int) and isinstance(total, int) and len(rows) < total and _rows(payload))
        if not more:
            break
        if page > max_pages:
            truncated = True
            break
        status, payload = _get(endpoint, dict(params, per_page=per_page, page=page))
        if status != "ok":
            truncated = True  # what came is kept, and marked as possibly not everything
            break
        rows.extend(_rows(payload))
    return "ok", rows, truncated


def _text(value):
    return str(value or "").strip()


def _iso(value):
    moment = parse_time(value)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


# --- one row of each kind, reduced to what the gate view uses -----------------

def normalise_ingress(config_row):
    """The public hostnames of one tunnel configuration, in order.

    Returns (rules, catch_all, warp_routing). A rule without a hostname is the
    tunnel's last one; its service is what every other name is answered with.
    """
    body = config_row.get("config") if isinstance(config_row, dict) else None
    body = body if isinstance(body, dict) else {}
    rules, catch_all = [], ""
    for row in body.get("ingress") or []:
        if not isinstance(row, dict):
            continue
        hostname = _text(row.get("hostname")).lower().rstrip(".")
        service = _text(row.get("service"))
        if not hostname:
            catch_all = service
            continue
        origin = row.get("originRequest") if isinstance(row.get("originRequest"), dict) else {}
        access = origin.get("access") if isinstance(origin.get("access"), dict) else {}
        rules.append({
            "hostname": hostname,
            "path": _text(row.get("path")),
            "service": service,
            # The connector itself refuses a request that Access has not let through.
            "guarded": bool(access.get("required")),
        })
    routing = body.get("warp-routing")
    warp_routing = bool(routing.get("enabled")) if isinstance(routing, dict) else None
    return rules, catch_all, warp_routing


def normalise_tunnel(row):
    """One tunnel and the connectors that hold it up."""
    connectors = {}
    colos = []
    for conn in row.get("connections") or []:
        if not isinstance(conn, dict) or conn.get("is_pending_reconnect"):
            continue
        colo = _text(conn.get("colo_name")).lower()
        if colo and colo not in colos:
            colos.append(colo)
        client = _text(conn.get("client_id")) or "?"
        item = connectors.setdefault(client, {
            "id": client, "version": _text(conn.get("client_version")), "ip": _text(conn.get("origin_ip")),
            "since": None, "connections": 0})
        item["connections"] += 1
        opened = _iso(conn.get("opened_at"))
        if opened and (item["since"] is None or opened < item["since"]):
            item["since"] = opened
    state = _text(row.get("status")).lower() or ("healthy" if connectors else "down")
    return {
        "id": _text(row.get("id")),
        "name": _text(row.get("name")),
        # healthy, degraded, down (no connector is connected) or inactive (never connected)
        "state": state,
        "kind": _text(row.get("tun_type")) or "cfd_tunnel",
        "created_at": _iso(row.get("created_at")),
        "last_connected": _iso(row.get("conns_active_at")),
        "last_disconnected": _iso(row.get("conns_inactive_at")),
        "connections": sum(item["connections"] for item in connectors.values()),
        "colos": sorted(colos),
        "connectors": sorted(connectors.values(), key=lambda item: item["id"]),
        "ingress": [],
        "catch_all": "",
        "warp_routing": None,
        # How the configuration could be read: ok, forbidden, missing, error, or "local"
        # where the tunnel keeps its hostnames in a file on its own machine.
        "config": "missing",
    }


def normalise_dns(row, zone_name):
    """One DNS record that can carry a visitor somewhere, or None."""
    kind = _text(row.get("type")).upper()
    if kind not in ("A", "AAAA", "CNAME"):
        return None
    name = _text(row.get("name")).lower().rstrip(".")
    content = _text(row.get("content")).lower()
    if not name:
        return None
    match = _TUNNEL_TARGET.match(content) if kind == "CNAME" else None
    return {
        "zone": zone_name,
        "name": name,
        "type": kind,
        "content": content,
        # Proxied: visitors meet Cloudflare first. Not proxied: they go straight to the address.
        "proxied": bool(row.get("proxied")),
        "tunnel_id": match.group(1) if match else "",
    }


_POLICY_KEYS = ("id", "name", "decision", "include", "exclude", "require", "reusable")

# What Cloudflare sets itself on an application and on a rule; never sent back in a change.
APP_READ_ONLY = ("id", "uid", "aud", "created_at", "updated_at")
RULE_READ_ONLY = ("id", "uid", "created_at", "updated_at", "reusable", "app_count", "app_id")
# The settings of a self-hosted application that a change may send back as they were read.
APP_SETTINGS = (
    "domain", "type", "name", "allow_authenticate_via_warp", "allow_iframe", "allowed_idps", "app_launcher_visible",
    "auto_redirect_to_identity", "cors_headers", "custom_deny_message", "custom_deny_url",
    "custom_non_identity_deny_url", "custom_pages", "destinations", "eager_redirect_cookie_setting",
    "enable_binding_cookie", "http_only_cookie_attribute", "logo_url", "mfa_config", "options_preflight_bypass",
    "path_cookie_attribute", "read_service_tokens_from_header", "same_site_cookie_attribute", "self_hosted_domains",
    "service_auth_401_redirect", "session_duration", "skip_interstitial", "tags",
    "use_clientless_isolation_app_launcher_url",
)
# The settings of a rule that a change may send back as they were read.
RULE_SETTINGS = (
    "name", "decision", "include", "exclude", "require", "precedence", "session_duration", "approval_groups",
    "approval_required", "connection_rules", "isolation_required", "mfa_config", "purpose_justification_prompt",
    "purpose_justification_required",
)


# What Cloudflare counts or stamps by itself: it differs without anyone having changed the application.
_COUNTED = ("updated_at", "app_count")


def _steady(value):
    if isinstance(value, dict):
        return {key: _steady(item) for key, item in value.items() if key not in _COUNTED}
    if isinstance(value, list):
        return [_steady(item) for item in value]
    return value


def row_mark(row):
    """A mark of everything Cloudflare holds of one application, its rules included.

    Two reads give the same mark as long as nothing at all was changed about
    the application in between: not a rule, not its name, not a setting.
    """
    text = json.dumps(_steady(row), sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:24]


def _unknown(row, known):
    """The fields of a row that hold something and that a change could not send back unchanged."""
    return sorted(key for key, value in row.items() if key not in known and value not in (None, "", [], {}))


def _address(value):
    """An application's address: the name in lower case, the path as it was written."""
    text = _text(value)
    if "://" in text:
        text = text.split("://", 1)[1]
    host, slash, path = text.partition("/")
    return (host.lower().rstrip(".") + slash + path).rstrip("/")


def normalise_app(row):
    """One Access application: the addresses it stands in front of and its policies, in order."""
    kind = _text(row.get("type")).lower()
    domains = []
    for value in [row.get("domain")] + list(row.get("self_hosted_domains") or []):
        address = _address(value)
        if address and address not in domains:
            domains.append(address)
    private = []
    for item in row.get("destinations") or []:
        if not isinstance(item, dict):
            continue
        if _text(item.get("type")).lower() == "public":
            address = _address(item.get("uri"))
            if address and address not in domains:
                domains.append(address)
        elif _text(item.get("type")).lower() == "private":
            private.append({
                "hostname": _text(item.get("hostname")).lower(),
                "cidr": _text(item.get("cidr")),
                "ports": _text(item.get("port_range")),
                "protocol": _text(item.get("l4_protocol")).lower(),
            })
    policies = []
    extra = _unknown(row, APP_SETTINGS + APP_READ_ONLY + ("policies",))
    for policy in row.get("policies") or []:
        if isinstance(policy, dict):
            policies.append({key: policy.get(key) for key in _POLICY_KEYS if policy.get(key) is not None})
            extra.extend("policies." + key for key in _unknown(policy, RULE_SETTINGS + RULE_READ_ONLY))
    return {
        "id": _text(row.get("id") or row.get("uid")),
        "name": _text(row.get("name")),
        # self_hosted, warp (who may enrol a device), app_launcher, saas, ssh, vnc, infrastructure ...
        "type": kind,
        "domains": domains,
        "private": private,
        "policies": policies,
        "session": _text(row.get("session_duration")),
        "idps": [_text(idp) for idp in row.get("allowed_idps") or [] if _text(idp)],
        # Settings the gate does not know. An application that has any is shown, but never changed from here.
        "extra": sorted(set(extra)),
        # Differs as soon as anything about the application differs. A change is only taken back while it is the same.
        "mark": row_mark(row),
    }


def normalise_profile(row, default=False):
    """One device profile: who gets it, and what its Split Tunnels carry."""
    include = [item for item in row.get("include") or [] if isinstance(item, dict)]
    exclude = [item for item in row.get("exclude") or [] if isinstance(item, dict)]
    listed = include if include else exclude
    entries = []
    for item in listed:
        address = _text(item.get("address"))
        if address and address not in entries:
            entries.append(address)
    mode = row.get("service_mode_v2") if isinstance(row.get("service_mode_v2"), dict) else {}
    return {
        "id": _text(row.get("policy_id")),
        "name": _text(row.get("name")),
        "default": bool(default or row.get("default")),
        "enabled": row.get("enabled") is not False,
        # The rule that decides which devices get this profile; empty for the default one.
        "match": _text(row.get("match")),
        "precedence": row.get("precedence") if isinstance(row.get("precedence"), (int, float)) else None,
        # Include: only what is listed goes through the client. Exclude: everything but what is listed.
        "split": {"mode": "include" if include else "exclude", "entries": entries},
        # warp, proxy, doh, posture_only ...: only "warp" carries private traffic.
        "mode": _text(mode.get("mode")).lower() or "warp",
    }


# --- reading -------------------------------------------------------------------

def _fetch_tunnels(account_id):
    status, rows, truncated = _list(f"/accounts/{account_id}/cfd_tunnel", {"is_deleted": "false"})
    if status != "ok":
        return status, [], False
    tunnels = [normalise_tunnel(row) for row in rows if row.get("id") and not row.get("deleted_at")]
    tunnels.sort(key=lambda tunnel: tunnel["name"].lower())
    return "ok", tunnels, truncated


def _fetch_config(account_id, tunnel):
    status, payload = _get(f"/accounts/{account_id}/cfd_tunnel/{tunnel['id']}/configurations")
    if status != "ok":
        tunnel["config"] = "error" if status == "rejected" else status
        return
    row = payload.get("result")
    if not isinstance(row, dict) or not isinstance(row.get("config"), dict):
        # A tunnel that is run from a configuration file has nothing stored at Cloudflare.
        tunnel["config"] = "local"
        return
    tunnel["ingress"], tunnel["catch_all"], tunnel["warp_routing"] = normalise_ingress(row)
    tunnel["config"] = "ok"


def _fetch_deleted(account_id):
    status, rows, _ = _list(f"/accounts/{account_id}/cfd_tunnel", {"is_deleted": "true"}, max_pages=3)
    if status != "ok":
        return status, {}
    return "ok", {_text(row.get("id")): _text(row.get("name")) for row in rows if row.get("id")}


def _fetch_connectors(account_id):
    status, rows, _ = _list(f"/accounts/{account_id}/warp_connector", {"is_deleted": "false"})
    if status != "ok":
        return status, []
    return "ok", [normalise_tunnel(row) for row in rows if row.get("id") and not row.get("deleted_at")]


def _fetch_zones(account_id):
    status, rows, truncated = _list("/zones", {"account.id": account_id}, per_page=50, max_pages=2)
    if status != "ok":
        return status, [], False
    zones = [{"id": _text(row.get("id")), "name": _text(row.get("name")).lower()} for row in rows if row.get("id")]
    return "ok", zones[:MAX_ZONES], truncated or len(zones) > MAX_ZONES


def _fetch_dns(zone):
    status, rows, truncated = _list(f"/zones/{zone['id']}/dns_records", per_page=DNS_PAGE_SIZE, max_pages=5)
    if status != "ok":
        return status, [], False
    records = [record for record in (normalise_dns(row, zone["name"]) for row in rows) if record]
    return "ok", records, truncated


def _fetch_worker_routes(zone):
    status, payload = _get(f"/zones/{zone['id']}/workers/routes")
    if status != "ok":
        return ("error" if status == "rejected" else status), []
    routes = []
    for row in _rows(payload):
        pattern = _text(row.get("pattern")).lower()
        if pattern and row.get("script"):
            routes.append({"zone": zone["name"], "pattern": pattern, "script": _text(row.get("script"))})
    return "ok", routes


def _fetch_worker_domains(account_id):
    """Names that are answered by a Worker directly, as a custom domain."""
    status, payload = _get(f"/accounts/{account_id}/workers/domains")
    if status != "ok":
        return ("error" if status == "rejected" else status), []
    routes = []
    for row in _rows(payload):
        hostname = _text(row.get("hostname")).lower()
        if hostname and row.get("service"):
            routes.append({"zone": _text(row.get("zone_name")).lower(), "pattern": hostname + "/*",
                           "script": _text(row.get("service"))})
    return "ok", routes


def read_apps(account_id):
    """Every Access application as Cloudflare gives it, asked now. Returns (status, rows, truncated).

    This is what a change is worked out from: the rows hold every setting, so
    that what is sent back leaves the rest of an application as it was.
    """
    status, rows, truncated = _list(f"/accounts/{account_id}/access/apps")
    if status != "ok":
        return status, [], False
    return "ok", [row for row in rows if _text(row.get("id") or row.get("uid"))], truncated


def read_app_rules(account_id, app_id):
    """The rules one application holds right now, every page of them. Returns (status, rows, truncated)."""
    return _list(f"/accounts/{account_id}/access/apps/{app_id}/policies")


def read_rule(account_id, rule_id):
    """One shared (reusable) rule as Cloudflare holds it right now; None when it cannot be read."""
    status, payload = _get(f"/accounts/{account_id}/access/policies/{rule_id}")
    row = payload.get("result") if status == "ok" and isinstance(payload, dict) else None
    return row if isinstance(row, dict) and row.get("id") else None


def _fetch_apps(account_id):
    status, rows, truncated = read_apps(account_id)
    if status != "ok":
        return status, [], False
    return "ok", [normalise_app(row) for row in rows], truncated


def _fetch_tokens(account_id):
    status, rows, _ = _list(f"/accounts/{account_id}/access/service_tokens")
    if status != "ok":
        return status, {}
    tokens = {}
    for row in rows:
        if row.get("id"):
            tokens[_text(row["id"])] = {
                "name": _text(row.get("name")),
                # What the sign-in log calls the token. It is a name, not the secret.
                "client_id": _text(row.get("client_id")).lower(),
                "expires_at": _iso(row.get("expires_at")),
                "last_seen": _iso(row.get("last_seen_at")),
            }
    return "ok", tokens


def _fetch_idps(account_id):
    status, rows, _ = _list(f"/accounts/{account_id}/access/identity_providers")
    if status != "ok":
        return status, {}
    # Only the name and the type: a provider's settings hold its secrets.
    return "ok", {_text(row["id"]): {"name": _text(row.get("name")), "type": _text(row.get("type")).lower()}
                  for row in rows if row.get("id")}


def _fetch_routes(account_id):
    status, rows, truncated = _list(f"/accounts/{account_id}/teamnet/routes", {"is_deleted": "false"})
    if status != "ok":
        return status, [], False
    routes = []
    for row in rows:
        network = _text(row.get("network"))
        if not network or row.get("deleted_at"):
            continue
        routes.append({
            "id": _text(row.get("id")),
            "network": network,
            "tunnel_id": _text(row.get("tunnel_id")),
            "tunnel_name": _text(row.get("tunnel_name")),
            # cfd_tunnel (a tunnel with private routing) or warp_connector
            "kind": _text(row.get("tun_type")) or "cfd_tunnel",
            "network_name": _text(row.get("virtual_network_name")),
            "comment": _text(row.get("comment")),
        })
    return "ok", routes, truncated


def _fetch_profiles(account_id):
    status, payload = _get(f"/accounts/{account_id}/devices/policy")
    if status != "ok":
        return ("error" if status == "rejected" else status), []
    row = payload.get("result")
    profiles = [normalise_profile(row, default=True)] if isinstance(row, dict) else []
    status, rows, _ = _list(f"/accounts/{account_id}/devices/policies")
    if status == "ok":
        for row in rows:
            # The list can repeat the default profile; it is already there.
            if row.get("default") or not row.get("policy_id"):
                continue
            profiles.append(normalise_profile(row))
    # The order Cloudflare tries them in: lowest precedence first, the default last.
    profiles.sort(key=lambda p: (p["default"], p["precedence"] if p["precedence"] is not None else 10 ** 9))
    return "ok", profiles


def _safe(job, *args):
    try:
        return job(*args)
    except Exception:  # pylint: disable=broad-except
        logging.exception("Account inventory: %s: unexpected failure", getattr(job, "__name__", "lookup"))
        return None


def _fetch(account_id):
    firsts = {
        "tunnels": _fetch_tunnels, "deleted": _fetch_deleted, "connectors": _fetch_connectors,
        "zones": _fetch_zones, "apps": _fetch_apps, "tokens": _fetch_tokens, "idps": _fetch_idps,
        "routes": _fetch_routes, "profiles": _fetch_profiles, "worker_domains": _fetch_worker_domains,
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="AccountInventory") as pool:
        futures = {name: pool.submit(_safe, job, account_id) for name, job in firsts.items()}
        got = {name: future.result() for name, future in futures.items()}

        def part(name, blank):
            answer = got.get(name)
            return answer if answer is not None else ("error",) + blank

        t_status, tunnels, t_truncated = part("tunnels", ([], False))
        d_status, deleted = part("deleted", ({},))
        c_status, connectors = part("connectors", ([],))
        z_status, zones, z_truncated = part("zones", ([], False))
        a_status, apps, a_truncated = part("apps", ([], False))
        k_status, tokens = part("tokens", ({},))
        i_status, idps = part("idps", ({},))
        r_status, routes, r_truncated = part("routes", ([], False))
        p_status, profiles = part("profiles", ([],))
        _, worker_domains = part("worker_domains", ([],))

        # Second round: what hangs on the first answers.
        jobs = [pool.submit(_safe, _fetch_config, account_id, tunnel) for tunnel in tunnels[:MAX_TUNNELS]]
        dns_jobs = {zone["name"]: pool.submit(_safe, _fetch_dns, zone) for zone in zones}
        worker_jobs = {zone["name"]: pool.submit(_safe, _fetch_worker_routes, zone) for zone in zones}
        for job in jobs:
            job.result()
        dns, worker_routes = [], list(worker_domains)
        dns_status, dns_truncated = ("ok" if zones else z_status), False
        for name, job in dns_jobs.items():
            answer = job.result() or ("error", [], False)
            if answer[0] != "ok":
                dns_status = answer[0]
            dns.extend(answer[1])
            dns_truncated = dns_truncated or answer[2]
        w_status = "ok" if zones else z_status
        for name, job in worker_jobs.items():
            answer = job.result() or ("error", [])
            if answer[0] != "ok":
                w_status = answer[0]
            worker_routes.extend(answer[1])

    return {
        "status": t_status,
        "tunnels": tunnels,
        "deleted_tunnels": deleted,
        "connectors": connectors,
        "zones": zones,
        "dns": dns,
        "worker_routes": worker_routes,
        "apps": apps,
        "tokens": tokens,
        "idps": idps,
        "routes": routes,
        "profiles": profiles,
        "truncated": bool(t_truncated or z_truncated or a_truncated or r_truncated or dns_truncated
                          or len(tunnels) > MAX_TUNNELS),
        "parts": {
            "tunnels": t_status, "deleted": d_status, "connectors": c_status, "zones": z_status,
            "dns": dns_status, "workers": w_status, "apps": a_status, "tokens": k_status, "idps": i_status,
            "routes": r_status, "profiles": p_status,
        },
    }


def _blank(status, now):
    return {"status": status, "tunnels": [], "deleted_tunnels": {}, "connectors": [], "zones": [], "dns": [],
            "worker_routes": [], "apps": [], "tokens": {}, "idps": {}, "routes": [], "profiles": [],
            "truncated": False, "parts": {}, "fetched_at": now}


def _refresh(account_id, now):
    result = None
    with _lock:
        changes = _cache["changes"]
    try:
        result = _fetch(account_id)
        result["fetched_at"] = now
    except Exception:  # pylint: disable=broad-except
        logging.exception("Account inventory: refresh failed")
    finally:
        with _lock:
            _cache["busy"] = False
            if result is not None and _cache["changes"] == changes:
                _cache.update({"account": account_id, "at": time.monotonic(), "value": result})
            elif result is not None and _cache["value"] is not None and _cache["account"] == account_id:
                # An application was changed while this was read: what is kept is newer.
                result = _cache["value"]
    return result


def get_inventory(account_id=None, now=None, cached_only=False):
    """Return what the account holds, as described at the top of this module.

    status is that of the tunnel list: "ok", "forbidden", "missing", "error",
    "unconfigured" or "loading". With cached_only nothing is asked of
    Cloudflare: the answer is the cached one, or "loading" when there is none.

    Only the first read waits for Cloudflare. After that an answer that has
    grown old is still returned at once, and a new one is fetched in the
    background for the next caller. Only one refresh runs at a time.
    """
    account_id = account_id or config.CF_ACCOUNT_ID
    now = now or datetime.datetime.now(datetime.timezone.utc)

    if not account_id or not config.CF_API_TOKEN:
        return _blank("unconfigured", now)

    with _lock:
        cached = _cache["value"] if _cache["account"] == account_id else None
        fresh = (cached is not None
                 and time.monotonic() - _cache["at"] < CACHE_SECONDS.get(cached["status"], 60))
        if fresh:
            return cached
        if cached_only or _cache["busy"]:
            return cached if cached is not None else _blank("loading", now)
        _cache["busy"] = True

    if cached is not None:
        threading.Thread(target=_refresh, args=(account_id, now), name="AccountInventoryRefresh", daemon=True).start()
        return cached
    result = _refresh(account_id, now)
    return result if result is not None else _blank("error", now)


def forget_cached():
    """Drop the cached answer, so the next read asks Cloudflare again."""
    with _lock:
        _cache.update({"account": None, "at": 0.0, "value": None})
        _cache["changes"] += 1


def put_apps(account_id, apps):
    """Put a list of applications that was just read into the cached answer.

    After the gate changed an application the picture shows it at once this
    way, without reading the whole account again. The rest of the answer is
    kept: a change of an application moves no tunnel and no name. Returns
    False when there is no answer to put them into.
    """
    with _lock:
        _cache["changes"] += 1
        cached = _cache["value"] if _cache["account"] == account_id else None
        if cached is None or cached.get("status") != "ok":
            return False
        _cache["value"] = dict(cached, apps=list(apps), parts=dict(cached.get("parts") or {}, apps="ok"))
        return True
