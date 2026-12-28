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
# dockflare/app/core/access_log.py
"""Read-only access to Cloudflare's Access sign-in log.

The dashboard's gate view shows who signed in to the protected addresses. That
comes from one Cloudflare endpoint, and this module is the only place that calls
it. Nothing here changes anything at Cloudflare.

Two rules keep it cheap and quiet:
  * results are cached in memory, so an open dashboard is one request per
    cache period no matter how many browsers poll it;
  * every failure becomes a status ("forbidden", "error", ...) instead of an
    exception, because a missing token permission is an expected state here.
"""
import datetime
import logging
import re
import threading
import time

import requests

from app import config
from app.core import cloudflare_api

WINDOW_HOURS = 24

# How long one answer is reused. A refusal is kept longer: the token will not
# gain a permission by being asked again a few seconds later.
CACHE_SECONDS = {"ok": 45, "error": 60, "forbidden": 300, "unconfigured": 300}

# Page sizes tried in order. Cloudflare rejects a size it does not accept with
# HTTP 400, and the next smaller one is tried.
PAGE_SIZES = (1000, 100, 25)

ZONE_DEFAULT_CACHE_SECONDS = 600

_lock = threading.Lock()
_cache = {"account": None, "at": 0.0, "value": None, "busy": False}
_zone_cache = {}

_FRACTION = re.compile(r"\.(\d+)")


def parse_time(value):
    """Parse a Cloudflare timestamp into an aware UTC datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # Cloudflare sends five fraction digits; keep at most the six Python reads.
    text = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def normalise_event(row):
    """Reduce one log row to the fields the gate view uses, or None to skip it."""
    if not isinstance(row, dict):
        return None
    if str(row.get("action") or "login").strip().lower() == "logout":
        return None
    at = parse_time(row.get("created_at"))
    if at is None:
        return None
    return {
        "at": at,
        "allowed": bool(row.get("allowed")),
        "email": str(row.get("user_email") or "").strip().lower(),
        "ip": str(row.get("ip_address") or "").strip(),
        "app_uid": str(row.get("app_uid") or "").strip(),
        "app_domain": str(row.get("app_domain") or "").strip().lower().rstrip("/"),
        "connection": str(row.get("connection") or "").strip(),
        "ray_id": str(row.get("ray_id") or "").strip(),
    }


def _status_of(exc):
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None)


def _fetch(account_id, since):
    endpoint = f"/accounts/{account_id}/access/logs/access_requests"
    since_text = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    for size in PAGE_SIZES:
        params = {"direction": "desc", "since": since_text, "limit": size}
        try:
            payload = cloudflare_api.cf_api_request("GET", endpoint, params=params, log_errors=False)
        except requests.exceptions.RequestException as exc:
            status = _status_of(exc)
            if status in (401, 403) or getattr(exc, "cf_error_code", None) == 10000:
                return {"status": "forbidden", "events": [], "truncated": False}
            if status == 400:
                continue
            logging.warning("Access sign-in log could not be read: %s", type(exc).__name__)
            return {"status": "error", "events": [], "truncated": False}
        except Exception:  # pylint: disable=broad-except
            logging.exception("Access sign-in log: unexpected failure")
            return {"status": "error", "events": [], "truncated": False}

        rows = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            rows = []
        events = [event for event in (normalise_event(row) for row in rows) if event]
        events = [event for event in events if event["at"] >= since]
        events.sort(key=lambda event: event["at"], reverse=True)
        return {"status": "ok", "events": events, "truncated": len(rows) >= size}

    logging.warning("Access sign-in log: Cloudflare rejected every page size tried.")
    return {"status": "error", "events": [], "truncated": False}


def _loading(now):
    return {"status": "loading", "events": [], "truncated": False,
            "fetched_at": now, "window_hours": WINDOW_HOURS}


def get_sign_ins(account_id=None, now=None, cached_only=False):
    """Return the sign-in events of the last WINDOW_HOURS hours.

    The result is a dict: status ("ok", "forbidden", "error", "unconfigured" or
    "loading"), events (newest first), truncated (True when the page was full,
    so older events in the window are missing), fetched_at and window_hours.

    With cached_only nothing is asked of Cloudflare: the answer is the cached
    one, or "loading" when there is none. Only one request is in flight at a
    time; callers that arrive meanwhile get the previous answer instead of
    waiting, so a slow Cloudflare cannot tie up the web server's threads.
    """
    account_id = account_id or config.CF_ACCOUNT_ID
    now = now or datetime.datetime.now(datetime.timezone.utc)

    if not account_id or not config.CF_API_TOKEN:
        return {"status": "unconfigured", "events": [], "truncated": False,
                "fetched_at": now, "window_hours": WINDOW_HOURS}

    with _lock:
        cached = _cache["value"] if _cache["account"] == account_id else None
        fresh = (cached is not None
                 and time.monotonic() - _cache["at"] < CACHE_SECONDS.get(cached["status"], 60))
        if fresh:
            return cached
        if cached_only or _cache["busy"]:
            return cached if cached is not None else _loading(now)
        _cache["busy"] = True

    result = None
    try:
        result = _fetch(account_id, now - datetime.timedelta(hours=WINDOW_HOURS))
        result["fetched_at"] = now
        result["window_hours"] = WINDOW_HOURS
    finally:
        with _lock:
            _cache["busy"] = False
            if result is not None:
                _cache.update({"account": account_id, "at": time.monotonic(), "value": result})
    return result


def zone_has_default_policy(zone_name, cached_only=False):
    """Tell whether a zone-wide "*.zone" Access app covers the zone.

    Returns True or False, or None when it is not known: Cloudflare could not
    be asked, or cached_only was set and nothing is cached. An address without
    its own Access app is only open to everyone if this is False.
    """
    if not zone_name:
        return None
    key = str(zone_name).strip().lower()
    hit = _zone_cache.get(key)
    if hit and time.monotonic() - hit[0] < ZONE_DEFAULT_CACHE_SECONDS:
        return hit[1]
    if cached_only:
        return hit[1] if hit else None

    from app.core.access_manager import check_for_tld_access_policy
    try:
        found = check_for_tld_access_policy(key)
    except Exception:  # pylint: disable=broad-except
        logging.exception("Zone default policy check failed for %s", key)
        found = False
    # check_for_tld_access_policy answers False when the lookup itself failed.
    answer = None if found is False else bool(found)
    _zone_cache[key] = (time.monotonic(), answer)
    return answer


def forget_cached():
    """Drop cached answers, so the next read asks Cloudflare again."""
    with _lock:
        _cache.update({"account": None, "at": 0.0, "value": None})
    _zone_cache.clear()
