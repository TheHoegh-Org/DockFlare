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
# dockflare/app/core/private_access.py
"""Private access: let your own devices reach a container that is not published.

A published address is on the internet and a door decides who gets in. A
private way in has no address on the internet at all. It is a route in
Cloudflare Zero Trust that sends traffic for one container through DockFlare's
tunnel, and only devices that run the Cloudflare One client (WARP) and are
enrolled in the account's Zero Trust organisation are carried by it.

For a container that is shared this way, DockFlare keeps two things at
Cloudflare, both on its own tunnel:

  an address route   POST /accounts/{id}/teamnet/routes
                     for the container's own address on the tunnel's Docker
                     network, as one address (/32 or /128), never a range
  a name route       POST /accounts/{id}/zerotrust/routes/hostname
                     for "<container>.<network>", the name Docker's own DNS
                     answers on that network, so there is an address that
                     stays the same when the container gets a new IP

The address route is what makes it work and uses the permission DockFlare
already needs for its tunnel. The name route is tried, and when Cloudflare
does not accept it the way in works by address only.

Docker hands a stopped container's address to the next one that starts. So the
address route follows the container: `sync_once` withdraws it when the
container is not running and writes it again, for the address the container
then has, when it is back. `sync_loop` runs a round as soon as Docker reports
that a container started, stopped or changed network, and every SYNC_SECONDS
besides. Until that round has been to Cloudflare, a route can point at an
address its container has just left: normally a second or two, and at most
SYNC_SECONDS plus the time Cloudflare takes when an event was missed.

To stop sharing is never undone behind the user's back: an entry whose routes
could not all be removed stays listed as "closing", and every round tries
again until they are gone.

What is shared is kept in state.json under the key "private_access", through
state_manager.state_extensions, so nothing about the existing state changes.
Only containers on the Docker network of the cloudflared container DockFlare
runs itself can be shared: that is the only network its tunnel can reach.
"""
import copy
import datetime
import ipaddress
import logging
import re
import socket
import threading
import time

import requests

import app as app_module
from app import config
from app.core import cloudflare_api, state_manager

STATE_KEY = "private_access"
COMMENT_PREFIX = "DockFlare private access: "

SYNC_SECONDS = 20
# How often the routes are compared with what Cloudflare really holds.
VERIFY_SECONDS = 600
# A route that could not be written is tried again after this long, doubling up to the limit.
RETRY_SECONDS = 30
RETRY_LIMIT_SECONDS = 600

MAX_PORTS = 6
ROUTE_PAGE_SIZE = 100
MAX_ROUTE_PAGES = 10

# One label of a host name, the way Cloudflare and DNS take it.
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_op_lock = threading.Lock()
_loop_lock = threading.Lock()
_loop_running = False
_retry = {}          # container name -> (monotonic time of the next try, tries so far)
_verified_at = None  # monotonic time of the last comparison with Cloudflare; None before the first
_wake = threading.Event()   # set when Docker reports a change, to run a round at once

# Docker events after which a shared container may have another address, or none.
_CONTAINER_ACTIONS = {"start", "die", "stop", "kill", "destroy", "pause", "unpause", "rename", "restart"}
_NETWORK_ACTIONS = {"connect", "disconnect"}


def _now_text():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- what is shared, as kept in state.json ---------------------------------

def _entries():
    """The shared containers by name. Call with state_lock held."""
    store = state_manager.state_extensions.get(STATE_KEY)
    if not isinstance(store, dict):
        store = state_manager.state_extensions[STATE_KEY] = {}
    entries = store.get("entries")
    if not isinstance(entries, dict):
        entries = store["entries"] = {}
    return entries


def entries_snapshot():
    """A copy of what is shared, sorted by container name."""
    with state_manager.state_lock:
        found = [copy.deepcopy(entry) for entry in _entries().values() if isinstance(entry, dict)]
    found.sort(key=lambda entry: str(entry.get("name") or "").lower())
    return found


def _store(name, entry):
    with state_manager.state_lock:
        if entry is None:
            _entries().pop(name, None)
        else:
            _entries()[name] = entry
        return bool(state_manager.save_state())


# --- where DockFlare's tunnel can reach -------------------------------------

def availability():
    """Say whether containers can be shared privately from this install, and if not, why."""
    blank = {"available": False, "reason": "", "network": "", "tunnel_id": ""}
    network = getattr(config, "CLOUDFLARED_NETWORK_NAME", None)
    if config.USE_EXTERNAL_CLOUDFLARED or not network:
        # With a cloudflared that someone else runs, DockFlare cannot know which network it is on.
        return dict(blank, reason="external")
    if not config.CF_ACCOUNT_ID or not config.CF_API_TOKEN:
        return dict(blank, reason="unconfigured", network=network)
    if not app_module.docker_client:
        return dict(blank, reason="no_docker", network=network)
    tunnel_id = app_module.tunnel_state.get("id")
    if not tunnel_id:
        return dict(blank, reason="no_tunnel", network=network)
    return {"available": True, "reason": "", "network": network, "tunnel_id": str(tunnel_id)}


def list_containers(client=None):
    """Every container Docker knows, from one listing. None when Docker does not answer."""
    client = client or app_module.docker_client
    if not client:
        return None
    try:
        return client.containers.list(all=True, sparse=True)
    except TypeError:
        try:
            return client.containers.list(all=True)
        except Exception:  # pylint: disable=broad-except
            logging.debug("Private access: container list unavailable", exc_info=True)
            return None
    except Exception:  # pylint: disable=broad-except
        logging.debug("Private access: container list unavailable", exc_info=True)
        return None


def _ports(attrs):
    """The TCP ports a container listens on, as far as Docker knows them."""
    found = set()
    listed = attrs.get("Ports")
    for item in listed if isinstance(listed, list) else []:  # the form of a container listing
        if isinstance(item, dict) and str(item.get("Type") or "tcp") == "tcp":
            try:
                found.add(int(item.get("PrivatePort")))
            except (TypeError, ValueError):
                pass
    for source in ((attrs.get("NetworkSettings") or {}).get("Ports"), (attrs.get("Config") or {}).get("ExposedPorts")):
        for key in source if isinstance(source, dict) else []:  # the form of an inspect: "3000/tcp"
            port, _, protocol = str(key).partition("/")
            if protocol in ("", "tcp") and port.isdigit():
                found.add(int(port))
    return sorted(port for port in found if 0 < port < 65536)[:MAX_PORTS]


def describe_container(container, network):
    """Reduce one container to what private access needs.

    ip is "" when the container is not on `network` (or has no address there).
    """
    attrs = getattr(container, "attrs", None) or {}
    raw_names = attrs.get("Names") or []
    name = str(raw_names[0] if raw_names else attrs.get("Name") or getattr(container, "name", "") or "").lstrip("/")
    try:
        running = container.status == "running"
    except Exception:  # pylint: disable=broad-except
        running = False

    endpoint = ((attrs.get("NetworkSettings") or {}).get("Networks") or {}).get(network) if network else None
    endpoint = endpoint if isinstance(endpoint, dict) else {}
    ip, subnet = "", ""
    for address_key, prefix_key in (("IPAddress", "IPPrefixLen"), ("GlobalIPv6Address", "GlobalIPv6PrefixLen")):
        text = str(endpoint.get(address_key) or "").strip()
        if not text:
            continue
        try:
            ip = str(ipaddress.ip_address(text))
        except ValueError:
            continue
        try:
            subnet = str(ipaddress.ip_network("%s/%d" % (ip, int(endpoint.get(prefix_key))), strict=False))
        except (TypeError, ValueError):
            subnet = ""
        break
    return {
        "id": str(getattr(container, "id", "") or ""),
        "name": name,
        "running": running,
        "ip": ip,
        "subnet": subnet,
        "ports": _ports(attrs),
    }


def is_infrastructure(info):
    """True for the two containers that are never shared: the tunnel's own and DockFlare itself."""
    tunnel_container = getattr(config, "CLOUDFLARED_CONTAINER_NAME", None)
    own_id = socket.gethostname()
    return (info["name"] == tunnel_container
            or (len(own_id) >= 12 and info["id"].startswith(own_id)))


def private_name(name, network):
    """The name Docker's DNS answers for a container on a network, or "" when it is not a host name."""
    name, network = str(name or ""), str(network or "")
    if not _LABEL.match(name) or not _LABEL.match(network):
        return ""
    return "%s.%s" % (name, network)


def host_route(ip):
    """The route for exactly one address."""
    address = ipaddress.ip_address(ip)
    return "%s/%d" % (address, address.max_prefixlen)


# --- Split Tunnels ----------------------------------------------------------

def _networks(texts, version):
    found = []
    for text in texts or []:
        try:
            network = ipaddress.ip_network(str(text).strip(), strict=False)
        except ValueError:
            continue
        if network.version == version:
            found.append(network)
    return found


def split_needs(split, subnet):
    """Say what the device profile's Split Tunnels must look like for `subnet` to be carried.

    split is warp_status' answer: {"mode": "exclude"|"include", "entries": [...]}
    or None when it could not be read. Returns state ("ok", "change" or
    "unknown"), mode, subnet, and the entries to remove and to add.

    In Exclude mode everything is carried except the listed ranges, and a new
    profile lists every private range. A range that covers the subnet has to
    go, and the parts of it that are not the subnet come back as entries of
    their own, so nothing else changes for the devices.
    """
    result = {"state": "unknown", "mode": "", "subnet": str(subnet or ""), "remove": [], "add": []}
    try:
        wanted = ipaddress.ip_network(str(subnet), strict=False)
    except ValueError:
        return result
    if not isinstance(split, dict) or split.get("mode") not in ("exclude", "include"):
        return result
    result["mode"] = split["mode"]
    listed = _networks(split.get("entries"), wanted.version)

    if split["mode"] == "include":
        if any(wanted.subnet_of(entry) for entry in listed):
            result["state"] = "ok"
        else:
            result.update(state="change", add=[str(wanted)])
        return result

    in_the_way = [entry for entry in listed if entry.overlaps(wanted)]
    if not in_the_way:
        result["state"] = "ok"
        return result
    keep = []
    for entry in in_the_way:
        if wanted.subnet_of(entry) and entry != wanted:
            keep.extend(entry.address_exclude(wanted))
    result.update(state="change", remove=[str(entry) for entry in in_the_way],
                  add=[str(entry) for entry in sorted(keep)])
    return result


# --- Cloudflare -------------------------------------------------------------

def _call(method, endpoint, params=None, body=None):
    """One request. Returns (status, result) with status ok, forbidden, missing, refused or error."""
    try:
        payload = cloudflare_api.cf_api_request(method, endpoint, json_data=body, params=params, log_errors=False)
    except requests.exceptions.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        if code in (401, 403) or getattr(exc, "cf_error_code", None) == 10000:
            return "forbidden", None
        if code == 404:
            return "missing", None
        if code in (400, 409, 422):
            return "refused", None
        logging.warning("Private access: %s %s failed: %s", method, endpoint.split("/accounts/", 1)[-1].split("/", 1)[-1],
                        type(exc).__name__)
        return "error", None
    except Exception:  # pylint: disable=broad-except
        logging.exception("Private access: %s failed unexpectedly", method)
        return "error", None
    return "ok", payload.get("result") if isinstance(payload, dict) else None


def _list(endpoint, params):
    """Read every page of a route list. Returns (status, rows, complete)."""
    rows = []
    for page in range(1, MAX_ROUTE_PAGES + 1):
        status, result = _call("GET", endpoint, params=dict(params, page=page, per_page=ROUTE_PAGE_SIZE))
        if status != "ok":
            return status, rows, False
        batch = [row for row in result if isinstance(row, dict)] if isinstance(result, list) else []
        rows.extend(batch)
        if len(batch) < ROUTE_PAGE_SIZE:
            return "ok", rows, True
    return "ok", rows, False


def _ours(row):
    return str(row.get("comment") or "").startswith(COMMENT_PREFIX)


def _ensure_address_route(account, tunnel_id, network, comment):
    """Make sure `network` is routed to the tunnel. Returns (status, details).

    status: ok (details: id, owned), taken (another tunnel has it; details:
    tunnel), or what the request said. A route that is already there on this
    tunnel is used as it is, and is only "owned" when DockFlare wrote it.
    """
    endpoint = "/accounts/%s/teamnet/routes" % account
    status, result = _call("POST", endpoint, body={"network": network, "tunnel_id": tunnel_id, "comment": comment})
    if status == "ok" and isinstance(result, dict) and result.get("id"):
        return "ok", {"id": str(result["id"]), "owned": True}
    if status in ("refused", "error", "ok"):
        # Cloudflare holds every range once. See whether this one is there already.
        found, rows, _complete = _list(endpoint, {"is_deleted": "false", "network_subset": network,
                                                  "network_superset": network})
        if found == "ok":
            for row in rows:
                if str(row.get("network") or "") != network or row.get("deleted_at") or not row.get("id"):
                    continue
                if str(row.get("tunnel_id") or "") == tunnel_id:
                    return "ok", {"id": str(row["id"]), "owned": _ours(row)}
                return "taken", {"tunnel": str(row.get("tunnel_name") or "")}
    return ("error" if status == "ok" else status), None


def _ensure_name_route(account, tunnel_id, hostname, comment):
    """Make sure `hostname` is routed to the tunnel. Returns (state, details); state as in an entry's name_state."""
    endpoint = "/accounts/%s/zerotrust/routes/hostname" % account
    status, result = _call("POST", endpoint, body={"hostname": hostname, "tunnel_id": tunnel_id, "comment": comment})
    if status == "ok" and isinstance(result, dict) and result.get("id"):
        return "ok", {"id": str(result["id"]), "owned": True}
    if status == "forbidden":
        return "forbidden", None
    if status == "missing":
        return "unavailable", None
    found, rows, _complete = _list(endpoint, {"is_deleted": "false", "hostname": hostname})
    if found == "ok":
        for row in rows:
            if str(row.get("hostname") or "").lower() != hostname or row.get("deleted_at") or not row.get("id"):
                continue
            if str(row.get("tunnel_id") or "") == tunnel_id:
                return "ok", {"id": str(row["id"]), "owned": _ours(row)}
            return "taken", {"tunnel": str(row.get("tunnel_name") or "")}
    return ("refused" if status == "refused" else "error"), None


def _remove(endpoint):
    """Delete one route. True when it is gone afterwards."""
    status, _result = _call("DELETE", endpoint)
    return status in ("ok", "missing")


def _remove_address_route(account, entry):
    """Take the entry's address route away. True when none is left that DockFlare wrote."""
    route_id = entry.get("route_id")
    if route_id and entry.get("route_owned", True):
        if not _remove("/accounts/%s/teamnet/routes/%s" % (account, route_id)):
            return False
    entry["route_id"] = None
    return True


def _remove_name_route(account, entry):
    route_id = entry.get("hostname_route_id")
    if route_id and entry.get("hostname_owned", True):
        if not _remove("/accounts/%s/zerotrust/routes/hostname/%s" % (account, route_id)):
            return False
    entry["hostname_route_id"] = None
    return True


# --- one container ----------------------------------------------------------

def _new_entry(name):
    return {
        "name": name, "container_id": "", "network": "", "tunnel_id": "",
        "ip": "", "subnet": "", "ports": [],
        "route_id": None, "route_owned": True,
        "hostname": "", "hostname_route_id": None, "hostname_owned": True, "name_state": "off",
        # active: the way in is open. waiting: the container is not running, so
        # no address is routed. error: Cloudflare did not take the route.
        # closing: sharing was stopped, and a route is still to be removed.
        "state": "error", "error": "", "since": _now_text(), "updated": _now_text(),
    }


def _apply(entry, info, where):
    """Write the routes one running container needs and return the entry as it then is."""
    account, tunnel_id = config.CF_ACCOUNT_ID, where["tunnel_id"]
    entry = dict(entry)
    moved_tunnel = bool(entry.get("tunnel_id")) and entry.get("tunnel_id") != tunnel_id
    comment = (COMMENT_PREFIX + entry["name"])[:100]

    if entry.get("route_id") and (entry.get("ip") != info["ip"] or moved_tunnel):
        if not _remove_address_route(account, entry):
            # The old address must not stay routed; try again before anything else is written.
            return dict(entry, state="error", error="cloudflare", updated=_now_text())

    if not entry.get("route_id"):
        status, details = _ensure_address_route(account, tunnel_id, host_route(info["ip"]), comment)
        if status != "ok":
            return dict(entry, ip="", state="error", updated=_now_text(),
                        error={"forbidden": "forbidden", "taken": "route_taken"}.get(status, "cloudflare"))
        entry.update(route_id=details["id"], route_owned=details["owned"])

    hostname = private_name(entry["name"], where["network"])
    if entry.get("hostname_route_id") and (entry.get("hostname") != hostname or moved_tunnel):
        if _remove_name_route(account, entry):
            entry["name_state"] = "off"
    if not hostname:
        entry.update(hostname="", name_state="off")
    elif not entry.get("hostname_route_id"):
        state, details = _ensure_name_route(account, tunnel_id, hostname, comment)
        entry.update(hostname=hostname, name_state=state,
                     hostname_route_id=details["id"] if details and state == "ok" else None,
                     hostname_owned=details["owned"] if details and state == "ok" else True)

    entry.update(container_id=info["id"], network=where["network"], tunnel_id=tunnel_id, ip=info["ip"],
                 subnet=info["subnet"], ports=info["ports"], state="active", error="", updated=_now_text())
    return entry


def _find(containers, name, network):
    for container in containers:
        info = describe_container(container, network)
        if info["name"] == name:
            return info
    return None


def enable(name):
    """Share one running container with the account's devices.

    Returns {"success": True, "changed": bool, "entry": {...}} or
    {"success": False, "error": code}. Codes: external, unconfigured,
    no_docker, no_tunnel (see availability), not_running, not_on_network,
    not_allowed, forbidden (the token may not write routes), route_taken
    (another tunnel already has this address), cloudflare, persistence.
    """
    name = str(name or "").strip()
    where = availability()
    if not where["available"]:
        return {"success": False, "error": where["reason"]}
    containers = list_containers()
    if containers is None:
        return {"success": False, "error": "no_docker"}
    info = _find(containers, name, where["network"])
    if not name or info is None or not info["running"]:
        return {"success": False, "error": "not_running"}
    if is_infrastructure(info):
        return {"success": False, "error": "not_allowed"}
    if not info["ip"]:
        return {"success": False, "error": "not_on_network"}

    with _op_lock:
        with state_manager.state_lock:
            before = copy.deepcopy(_entries().get(name))
        if (before and before.get("state") == "active" and before.get("ip") == info["ip"]
                and before.get("tunnel_id") == where["tunnel_id"] and before.get("route_id")):
            return {"success": True, "changed": False, "entry": before}
        _retry.pop(name, None)

        entry = _apply(before or _new_entry(name), info, where)
        if entry["state"] != "active":
            if before:
                _store(name, entry)
            return {"success": False, "error": entry["error"] or "cloudflare"}
        if not _store(name, entry):
            # Nothing may stay open at Cloudflare that DockFlare does not remember.
            _remove_address_route(config.CF_ACCOUNT_ID, entry)
            _remove_name_route(config.CF_ACCOUNT_ID, entry)
            with state_manager.state_lock:
                if before:
                    _entries()[name] = before
                else:
                    _entries().pop(name, None)
            return {"success": False, "error": "persistence"}
        _retry.pop(name, None)
    logging.info("Private access: %s is now reachable from the account's devices at %s.", name, entry["ip"])
    return {"success": True, "changed": True, "entry": entry}


def _close(entry):
    """Take away what an entry still has at Cloudflare. True when nothing is left."""
    account = config.CF_ACCOUNT_ID
    address_gone = _remove_address_route(account, entry)
    name_gone = _remove_name_route(account, entry)
    if address_gone:
        entry["ip"] = ""
    return address_gone and name_gone


def disable(name):
    """Stop sharing one container: take its routes away and forget it.

    Returns {"success": True, "changed": bool}, or {"success": False, "error":
    "closing"} when Cloudflare did not confirm that every route is gone. The
    container then stays listed as closing and sync_once keeps trying; it is
    never shared again unless enable is called for it.
    """
    name = str(name or "").strip()
    with _op_lock:
        with state_manager.state_lock:
            entry = copy.deepcopy(_entries().get(name))
        if not entry:
            return {"success": True, "changed": False}
        # Remembered first: whatever happens next, this container is on its way out.
        entry.update(state="closing", error="", updated=_now_text())
        _store(name, entry)
        if not _close(entry):
            entry["updated"] = _now_text()
            _store(name, entry)
            _note_try(name, False)
            return {"success": False, "error": "closing"}
        _store(name, None)
        _retry.pop(name, None)
    logging.info("Private access: %s is no longer shared with the account's devices.", name)
    return {"success": True, "changed": True}


# --- keeping the routes in line with the containers -------------------------

def forget_retries():
    """Forget which routes are waiting to be tried again and when Cloudflare was last compared."""
    global _verified_at  # pylint: disable=global-statement
    _retry.clear()
    _verified_at = None


def _may_try(name):
    due = _retry.get(name)
    return due is None or time.monotonic() >= due[0]


def _note_try(name, worked):
    if worked:
        _retry.pop(name, None)
        return
    tries = _retry.get(name, (0, 0))[1] + 1
    _retry[name] = (time.monotonic() + min(RETRY_SECONDS * 2 ** (tries - 1), RETRY_LIMIT_SECONDS), tries)


def _verify(where):
    """Compare with what Cloudflare holds: forget routes that are gone, remove ones nobody remembers.

    Returns True when an entry changed.
    """
    account, tunnel_id = config.CF_ACCOUNT_ID, where["tunnel_id"]
    changed = False
    for endpoint, id_key, owned_key in (
            ("/accounts/%s/teamnet/routes" % account, "route_id", "route_owned"),
            ("/accounts/%s/zerotrust/routes/hostname" % account, "hostname_route_id", "hostname_owned")):
        status, rows, complete = _list(endpoint, {"is_deleted": "false", "tunnel_id": tunnel_id})
        if status != "ok" or not complete:
            continue
        held = {str(row.get("id")): row for row in rows if row.get("id") and not row.get("deleted_at")}
        with state_manager.state_lock:
            entries = copy.deepcopy(_entries())
        known = set()
        for name, entry in entries.items():
            route_id = entry.get(id_key)
            if not route_id or entry.get("tunnel_id") != tunnel_id:
                continue
            known.add(str(route_id))
            if str(route_id) in held:
                continue
            # Someone removed it at Cloudflare. Forget it; the next round writes it again,
            # unless sharing was stopped: then it is simply one route less to remove.
            entry[id_key] = None
            if entry.get("state") == "closing":
                pass
            elif id_key == "route_id":
                entry.update(state="error", error="cloudflare", ip="")
            else:
                entry["name_state"] = "error"
            entry["updated"] = _now_text()
            with state_manager.state_lock:
                if name in _entries():
                    _entries()[name] = entry
            changed = True
        for route_id, row in held.items():
            if route_id not in known and _ours(row):
                # A route DockFlare wrote and no longer remembers must not stay open.
                logging.warning("Private access: removing a leftover route (%s).", row.get("comment"))
                _remove("%s/%s" % (endpoint, route_id))
    return changed


def sync_once(verify=False):
    """Bring the routes in line with the containers. Returns True when anything changed.

    When Docker or the tunnel cannot be asked, nothing is touched: a hiccup
    must not close every way in.
    """
    global _verified_at  # pylint: disable=global-statement
    with state_manager.state_lock:
        names = sorted(_entries())
    where = availability()
    if not where["available"]:
        return False
    changed = False
    with _op_lock:
        if names:
            containers = list_containers()
            if containers is None:
                return False
            by_name = {}
            for container in containers:
                info = describe_container(container, where["network"])
                if info["name"] and (info["name"] not in by_name or info["running"]):
                    by_name[info["name"]] = info
            for name in names:
                with state_manager.state_lock:
                    entry = copy.deepcopy(_entries().get(name))
                if not entry:
                    continue
                if entry.get("state") == "closing":
                    # Sharing was stopped. Only the removal is finished, whatever the container does.
                    if not _may_try(name):
                        continue
                    done = _close(entry)
                    _note_try(name, done)
                    with state_manager.state_lock:
                        if done:
                            _entries().pop(name, None)
                        elif name in _entries():
                            _entries()[name] = dict(entry, updated=_now_text())
                    changed = True
                    continue
                info = by_name.get(name)
                alive = bool(info and info["running"] and info["ip"])
                if not alive:
                    if entry.get("state") == "waiting" and not entry.get("route_id"):
                        continue
                    # Docker may hand this address to another container: nothing may stay routed to it.
                    if _remove_address_route(config.CF_ACCOUNT_ID, entry):
                        entry.update(ip="", state="waiting", error="", updated=_now_text())
                    else:
                        entry.update(state="error", error="cloudflare", updated=_now_text())
                elif (entry.get("state") == "active" and entry.get("route_id") and entry.get("ip") == info["ip"]
                      and entry.get("tunnel_id") == where["tunnel_id"]):
                    if entry.get("name_state") == "error" and _may_try(name):
                        # The address works; the name was lost on the way and is tried again.
                        entry = _apply(entry, info, where)
                        _note_try(name, entry.get("name_state") != "error")
                    elif entry.get("container_id") == info["id"] and entry.get("ports") == info["ports"]:
                        continue
                    else:
                        entry.update(container_id=info["id"], ports=info["ports"])
                else:
                    if not _may_try(name):
                        continue
                    entry = _apply(entry, info, where)
                    _note_try(name, entry["state"] == "active")
                with state_manager.state_lock:
                    if name in _entries():
                        _entries()[name] = entry
                        changed = True
        if verify or (names and (_verified_at is None or time.monotonic() - _verified_at >= VERIFY_SECONDS)):
            _verified_at = time.monotonic()
            changed = _verify(where) or changed
        if changed:
            with state_manager.state_lock:
                state_manager.save_state()
    if changed:
        try:
            app_module.publish_state_event('snapshot_refresh')
        except Exception:  # pylint: disable=broad-except
            logging.debug("Private access: could not announce the change", exc_info=True)
    return changed


def watch_events(stop_event, client=None):
    """Wake sync_loop whenever Docker reports that a container started, stopped or changed network.

    Without this a route would follow its container only at the next round.
    The stream is opened again when it breaks; rounds go on meanwhile.
    """
    client = client or app_module.docker_client
    if not client:
        return
    wait = 2
    while not stop_event.is_set():
        try:
            for event in client.events(decode=True, filters={"type": ["container", "network"]}):
                if stop_event.is_set():
                    return
                wait = 2
                kind, action = event.get("Type"), str(event.get("Action") or "").split(":", 1)[0]
                if ((kind == "container" and action in _CONTAINER_ACTIONS)
                        or (kind == "network" and action in _NETWORK_ACTIONS)):
                    _wake.set()
        except Exception:  # pylint: disable=broad-except
            logging.debug("Private access: the Docker event stream broke; opening it again", exc_info=True)
        stop_event.wait(wait)
        wait = min(wait * 2, 60)


def _pause(stop_event, seconds):
    """Wait for the next round: `seconds`, or less when Docker reported a change."""
    deadline = time.monotonic() + seconds
    while not stop_event.is_set() and time.monotonic() < deadline:
        if _wake.wait(min(0.5, max(0.0, deadline - time.monotonic()))):
            return


def sync_loop(stop_event, watch=True):
    """Run sync_once every SYNC_SECONDS, and at once after a Docker event, until stop_event is set.

    Only one loop runs per process.
    """
    global _loop_running  # pylint: disable=global-statement
    with _loop_lock:
        if _loop_running:
            return
        _loop_running = True
    logging.info("Private access: watching the shared containers.")
    if watch:
        threading.Thread(target=watch_events, args=(stop_event,), name="PrivateAccessEvents", daemon=True).start()
    first = True
    try:
        while not stop_event.is_set():
            _wake.clear()
            try:
                # The first round after a start also clears out what an earlier run left behind.
                sync_once(verify=first)
                first = False
            except Exception:  # pylint: disable=broad-except
                logging.exception("Private access: a sync round failed")
            _pause(stop_event, SYNC_SECONDS)
    finally:
        with _loop_lock:
            _loop_running = False


# --- for the gate view ------------------------------------------------------

def snapshot(containers=None):
    """What the gate view shows: whether sharing is possible, what is shared, and what could be.

    containers is a Docker listing the caller already has; without it nothing
    is asked of Docker and only what is shared is returned.
    """
    where = availability()
    result = {"available": where["available"], "reason": where["reason"], "network": where["network"],
              "subnet": "", "entries": entries_snapshot(), "containers": []}
    if not where["network"]:
        return result
    for container in containers or []:
        try:
            info = describe_container(container, where["network"])
        except Exception:  # pylint: disable=broad-except
            continue
        if info["subnet"] and not result["subnet"]:
            result["subnet"] = info["subnet"]
        if info["name"] and info["running"] and not is_infrastructure(info):
            result["containers"].append(info)
    if not result["subnet"]:
        result["subnet"] = next((entry["subnet"] for entry in result["entries"] if entry.get("subnet")), "")
    return result
