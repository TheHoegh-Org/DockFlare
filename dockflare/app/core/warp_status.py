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
# dockflare/app/core/warp_status.py
"""Read-only lookups about the devices side of Cloudflare Zero Trust.

"Your devices" are the phones and computers that run the Cloudflare One
client (WARP) and are enrolled in the account's Zero Trust organisation. The
gate view shows them, and says what they still need before they can reach a
container privately. Everything here only reads; nothing is changed at
Cloudflare.

Six things are asked for, each from Cloudflare's published API description (as
generated into its `cloudflare` Python package 5.11.0):

  devices  GET /accounts/{id}/devices/physical-devices   the enrolled devices
  team     GET /accounts/{id}/access/organizations       the team name used to enrol
  proxy    GET /accounts/{id}/devices/settings           whether Gateway proxies TCP and UDP
  split    GET /accounts/{id}/devices/policy/include     the default profile's Split Tunnels:
           GET /accounts/{id}/devices/policy/exclude     what it carries, or what it leaves out
  posture  GET /accounts/{id}/devices/posture            device checks, by id
  names    GET /accounts/{id}/zerotrust/subnets/initial_resolved_ip/v4
                                                         the range a private name is answered from

A token may be allowed some of these and not others, so each part carries its
own status ("ok", "forbidden", "missing" or "error") and the parts that could
be read are used. As in access_log, answers are cached, only one refresh runs
at a time, and a failure becomes a status instead of an exception.
"""
import concurrent.futures
import datetime
import logging
import threading
import time

import requests

from app import config
from app.core import cloudflare_api
from app.core.access_log import parse_time

# How long one answer is reused, by what the device list said. A refusal is
# kept longer: the token does not gain a permission by being asked again.
CACHE_SECONDS = {"ok": 120, "error": 60, "missing": 300, "forbidden": 600}

# One refresh reads at most this many pages of devices.
MAX_DEVICE_PAGES = 5
DEVICE_PAGE_SIZE = 100

TEAM_SUFFIX = ".cloudflareaccess.com"

_lock = threading.Lock()
_cache = {"account": None, "at": 0.0, "value": None, "busy": False}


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
        logging.warning("Zero Trust lookup %s failed: %s", endpoint.rsplit("/", 1)[-1], type(exc).__name__)
        return "error", None
    except Exception:  # pylint: disable=broad-except
        logging.exception("Zero Trust lookup %s: unexpected failure", endpoint.rsplit("/", 1)[-1])
        return "error", None
    return "ok", payload if isinstance(payload, dict) else {}


def normalise_device(row):
    """Reduce one device row to the fields the gate view uses, or None to skip it."""
    if not isinstance(row, dict):
        return None
    if row.get("deleted") or row.get("deleted_at") or row.get("revoked_at"):
        return None
    user = row.get("last_seen_user") or row.get("user") or {}
    if not isinstance(user, dict):
        user = {}
    return {
        "id": str(row.get("id") or ""),
        "name": str(row.get("name") or "").strip(),
        "kind": str(row.get("device_type") or "").strip().lower(),
        "model": str(row.get("model") or "").strip(),
        "os": str(row.get("os_version") or "").strip(),
        "user": str(user.get("email") or "").strip().lower(),
        "last_seen": parse_time(row.get("last_seen_at") or row.get("last_seen")),
        "client": str(row.get("client_version") or row.get("version") or "").strip(),
    }


def _rows(payload):
    rows = payload.get("result") if isinstance(payload, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _fetch_devices(account_id):
    """Return (status, devices, truncated). Devices are newest seen first."""
    endpoint = f"/accounts/{account_id}/devices/physical-devices"
    params = {"per_page": DEVICE_PAGE_SIZE}
    rows, truncated = [], False
    status, payload = _get(endpoint, params)
    if status == "rejected":
        # The description gives no page sizes; ask again and take Cloudflare's own.
        params = {}
        status, payload = _get(endpoint, params)
    if status == "missing":
        # An account that does not have the newer endpoint still has the older list.
        status, payload = _get(f"/accounts/{account_id}/devices")
        if status != "ok":
            return ("error" if status == "rejected" else status), [], False
        rows = _rows(payload)
    elif status != "ok":
        return ("error" if status == "rejected" else status), [], False
    else:
        for page in range(MAX_DEVICE_PAGES):
            rows.extend(_rows(payload))
            cursor = ((payload.get("result_info") or {}).get("cursor") or "") if isinstance(payload, dict) else ""
            if not cursor or not _rows(payload):
                break
            if page == MAX_DEVICE_PAGES - 1:
                truncated = True
                break
            status, payload = _get(endpoint, dict(params, cursor=cursor))
            if status != "ok":
                truncated = True  # what came is kept, and marked as possibly not everything
                break

    devices, seen = [], set()
    for device in map(normalise_device, rows):
        if device and device["id"] not in seen:
            seen.add(device["id"])
            devices.append(device)
    oldest = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    devices.sort(key=lambda device: (device["last_seen"] or oldest, device["name"].lower()), reverse=True)
    return "ok", devices, truncated


def _fetch_team(account_id):
    status, payload = _get(f"/accounts/{account_id}/access/organizations")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    row = payload.get("result")
    if not isinstance(row, dict):
        return "missing", None
    domain = str(row.get("auth_domain") or "").strip().lower()
    name = domain[: -len(TEAM_SUFFIX)] if domain.endswith(TEAM_SUFFIX) else ""
    return "ok", {"name": name, "domain": domain}


def _fetch_proxy(account_id):
    status, payload = _get(f"/accounts/{account_id}/devices/settings")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    row = payload.get("result")
    if not isinstance(row, dict):
        return "missing", None
    return "ok", {"tcp": bool(row.get("gateway_proxy_enabled")), "udp": bool(row.get("gateway_udp_proxy_enabled"))}


def _addresses(items):
    found = []
    for item in items:
        address = str(item.get("address") or "").strip()
        if address and address not in found:
            found.append(address)
    return found


def _fetch_split(account_id):
    """The Split Tunnels of the default device profile: which mode, and its address entries.

    A profile either carries only what it lists (Include) or everything but
    what it lists (Exclude). It is in Include mode when that list holds
    anything, a domain as much as an address.
    """
    status, payload = _get(f"/accounts/{account_id}/devices/policy/include")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    included = _rows(payload)
    if included:
        return "ok", {"mode": "include", "entries": _addresses(included)}
    status, payload = _get(f"/accounts/{account_id}/devices/policy/exclude")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    return "ok", {"mode": "exclude", "entries": _addresses(_rows(payload))}


def _fetch_posture(account_id):
    status, payload = _get(f"/accounts/{account_id}/devices/posture")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    rules = {}
    for row in _rows(payload):
        if row.get("id"):
            rules[str(row["id"])] = {"type": str(row.get("type") or ""), "name": str(row.get("name") or "")}
    return "ok", rules


def _fetch_names(account_id):
    """The range Cloudflare answers a private name from, before it carries the traffic to the tunnel."""
    status, payload = _get(f"/accounts/{account_id}/zerotrust/subnets/initial_resolved_ip/v4")
    if status != "ok":
        return ("error" if status == "rejected" else status), None
    row = payload.get("result")
    network = str(row.get("network") or "").strip() if isinstance(row, dict) else ""
    if not network:
        return "missing", None
    return "ok", {"subnet": network}


def _fetch(account_id):
    jobs = {
        "devices": _fetch_devices, "team": _fetch_team, "proxy": _fetch_proxy,
        "split": _fetch_split, "posture": _fetch_posture, "names": _fetch_names,
    }
    answers = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="ZeroTrustLookup") as pool:
        futures = {name: pool.submit(job, account_id) for name, job in jobs.items()}
        for name, future in futures.items():
            try:
                answers[name] = future.result()
            except Exception:  # pylint: disable=broad-except
                logging.exception("Zero Trust lookup %s: unexpected failure", name)
                answers[name] = ("error", [], False) if name == "devices" else ("error", None)

    status, devices, truncated = answers["devices"]
    return {
        "status": status,
        "devices": devices,
        "truncated": truncated,
        "team": answers["team"][1],
        "proxy": answers["proxy"][1],
        "split": answers["split"][1],
        "posture": answers["posture"][1],
        "names": answers["names"][1],
        "parts": {name: answers[name][0] for name in jobs},
    }


def _blank(status, now):
    return {"status": status, "devices": [], "truncated": False, "team": None, "proxy": None, "split": None,
            "posture": None, "names": None, "parts": {}, "fetched_at": now}


def get_status(account_id=None, now=None, cached_only=False):
    """Return what Cloudflare says about the account's devices.

    The result is a dict: status ("ok", "forbidden", "missing", "error",
    "unconfigured" or "loading") for the device list, devices (newest seen
    first), truncated, and team, proxy, split, posture and names, each None
    when it could not be read; parts holds the status of every lookup.

    With cached_only nothing is asked of Cloudflare: the answer is the cached
    one, or "loading" when there is none. Only one refresh is in flight at a
    time; callers that arrive meanwhile get the previous answer.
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

    result = None
    try:
        result = _fetch(account_id)
        result["fetched_at"] = now
    finally:
        with _lock:
            _cache["busy"] = False
            if result is not None:
                _cache.update({"account": account_id, "at": time.monotonic(), "value": result})
    return result


def forget_cached():
    """Drop the cached answer, so the next read asks Cloudflare again."""
    with _lock:
        _cache.update({"account": None, "at": 0.0, "value": None})
