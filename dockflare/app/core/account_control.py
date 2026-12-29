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
# dockflare/app/core/account_control.py
"""Change the doors of addresses that were made at Cloudflare, outside DockFlare.

The gate view draws every address of the account. For the ones DockFlare did
not make, this module carries out the two changes the gate offers:

  switch_door  put an address behind another door: the rules for people of its
               Access application become those of the other door
  edit_list    add people to the list of one rule, or take people off it

and undo takes the last of those changes back.

These are things somebody made by hand, so every change follows the same rules:

  1. It starts from a fresh read. The page sends the mark of what it drew;
     when Cloudflare holds something else by now, nothing is changed.
  2. It changes as little as it can. A rule is changed through the rule's own
     address at Cloudflare, so the application around it is not sent at all.
     Where an application itself has to change, every setting Cloudflare gave
     is sent back as it was read and only the one that changes differs.
  3. An application with settings the gate does not know is left alone, and so
     is one whose rules block somebody: replacing those one by one could let
     the blocked in for a moment.
  4. Nothing DockFlare did not make is ever deleted, and no rule is left
     without anyone in it.
  5. Afterwards the applications are read again, and the answer says whether
     Cloudflare now holds what was meant.
  6. What was there before is kept in DockFlare's state, so that the last
     change can be taken back. It is only taken back while the applications
     it touched are exactly as the change left them: anything changed at
     Cloudflare since would be undone with it.
  7. A request without an answer is not counted as refused. Cloudflare is
     asked what it holds, and the change goes on, stops, or says that it
     does not know.

How the rules of an application are written depends on how they are kept. Most
applications hold rules of their own: those are changed, added and removed
one at a time, in an order that never lets in anyone who is on neither the
old list nor the new one. Where the door also asks for other ways to sign
in, that is sent before the rules when it narrows and after them when it
widens, so that the two together never open wider than the old door or the
new one. An application that links to shared (reusable) rules gets another
set of links in one request; it can only stand behind a door that is itself
made of shared rules. An address without an application of its own gets a
new application, which is the one thing undo deletes; where a wildcard
application decided for the name until then, the new one takes over that
one's settings and its keys for machines.
"""
import contextlib
import copy
import datetime
import logging
import re
import secrets
import threading
import time

import requests

from app import config
from app.core import account_gate, account_inventory, cloudflare_api, state_manager
from app.core.gate_overview import describe_policies

STATE_KEY = "account_changes"
# The most people one request may add to a list or take off it.
MAX_PEOPLE = 20
# How long to wait before the applications are asked for a second time after a change.
READ_AGAIN_PAUSE = 1.0

_busy = threading.Lock()

_EMAIL = re.compile(r"^[^@\s,;<>()\"']+@[a-z0-9](?:[a-z0-9.\-]*[a-z0-9])?\.[a-z]{2,}$")
_DOMAIN = re.compile(r"^@[a-z0-9](?:[a-z0-9.\-]*[a-z0-9])?\.[a-z]{2,}$")


class Refused(Exception):
    """A change that was not made, or not made in full.

    code is a short word the page has a text for; details go to the page with it.
    """

    def __init__(self, code, **details):
        super().__init__(code)
        self.code = code
        self.details = details


class _Failed(Exception):
    """Cloudflare did not take one request, or it is not known whether it did.

    status     the HTTP status of the answer; None when there was none
    undo       what takes back the part of the step that was done
    put_back   True when the request itself was taken and the rules it dropped stand again
    renamed    for such rules: the id each one had -> the id it has now
    owed       steps that make the rules again that could not be put back
    sent       False when nothing was sent at all
    known      True when it is known what the request did, although it did not end well
    undecided  True when it could not be found out whether the request was carried out
    """

    def __init__(self, status=None, undo=None, put_back=False, sent=True, known=False):
        super().__init__(str(status))
        self.status = status
        self.undo = undo
        self.put_back = put_back
        self.sent = sent
        self.known = known
        self.renamed = {}
        self.owed = []
        self.undecided = False

    @property
    def unknown(self):
        """True when the request may have been carried out all the same.

        That is so when no answer came, when Cloudflare answered with a fault
        of its own, and when it answered "done" in a way that could not be read.
        """
        if not self.sent or self.put_back or self.known:
            return False
        return self.status is None or self.status >= 500 or 200 <= self.status < 300


def _now_text():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextlib.contextmanager
def _one_at_a_time():
    if not _busy.acquire(blocking=False):
        raise Refused("busy")
    try:
        yield
    finally:
        _busy.release()


# --- what is kept in state.json ------------------------------------------------

def _store():
    """What this module keeps. Call with state_lock held."""
    store = state_manager.state_extensions.get(STATE_KEY)
    if not isinstance(store, dict):
        store = state_manager.state_extensions[STATE_KEY] = {}
    return store


def _keep(record, made=None):
    with state_manager.state_lock:
        store = _store()
        store["last"] = record
        if made:
            known = store.get("made") if isinstance(store.get("made"), list) else []
            store["made"] = (known + [made])[-200:]
        state_manager.save_state()


def last_change(apps=None):
    """The last change that can still be taken back, the way the page gets it; None for none.

    apps are the applications as the picture holds them. With them the answer
    says whether one of those the change touched has been changed since
    ("stale"): then it is no longer taken back from here.
    """
    with state_manager.state_lock:
        last = copy.deepcopy(_store().get("last"))
    if not isinstance(last, dict) or last.get("undone") or not last.get("undo"):
        return None
    shown = {key: last.get(key) for key in
             ("id", "at", "kind", "address", "service", "door", "added", "removed", "rules", "partial", "made")}
    marks = last.get("after")
    # True: the applications could not be read after the change, so nothing tells whether they changed since.
    shown["unchecked"] = not isinstance(marks, dict)
    shown["stale"] = False
    if isinstance(marks, dict) and apps is not None:
        now = {app.get("id"): app.get("mark") for app in apps if isinstance(app, dict)}
        shown["stale"] = any(now.get(app_id) != mark for app_id, mark in marks.items())
    return shown


def kept_rules():
    """The shared rules DockFlare keeps for its own Access Groups: rule id -> the group's name."""
    with state_manager.state_lock:
        groups = copy.deepcopy(dict(state_manager.access_groups))
    return account_gate.kept_rules(groups)


# --- reading -------------------------------------------------------------------

def _managed_hosts():
    """The names DockFlare manages itself: those are never changed from here."""
    with state_manager.state_lock:
        return [str(rule.get("hostname") or key.split("|", 1)[0])
                for key, rule in state_manager.managed_rules.items() if isinstance(rule, dict)]


def _picture():
    """The account as it is now: what was last read of it, with the applications read afresh.

    Returns (account id, application rows by id, applications by id, what
    account_gate reads from them). The rows are Cloudflare's own, with every setting.
    """
    account_id = config.CF_ACCOUNT_ID
    inventory = account_inventory.get_inventory(cached_only=True)
    if not account_id or not isinstance(inventory, dict) or inventory.get("status") != "ok":
        raise Refused("not_ready")
    status, rows, truncated = account_inventory.read_apps(account_id)
    if status != "ok" or truncated:
        raise Refused("forbidden" if status == "forbidden" else "unreadable")
    raw = {str(row.get("id") or row.get("uid")): row for row in rows}
    apps = [account_inventory.normalise_app(row) for row in rows]
    # The page gets what was just read: after "it has changed at Cloudflare", the picture is the new one.
    account_inventory.put_apps(account_id, apps)
    fresh = dict(inventory, apps=apps, parts=dict(inventory.get("parts") or {}, apps="ok"))
    found = account_gate.read(fresh, describe_policies, skip_hosts=_managed_hosts())
    return account_id, raw, {app["id"]: app for app in apps}, found


def _service(found, service_id, stamp):
    service = next((item for item in found["services"] if item["id"] == service_id), None)
    if service is None:
        raise Refused("not_found")
    if not stamp or service["control"]["stamp"] != stamp:
        # Somebody changed it at Cloudflare since the page drew it.
        raise Refused("changed")
    return service


def _shape(app):
    """What an application asks, without the ids of its rules.

    It reads the same before a change and after the change was taken back,
    even where a rule had to be made anew.
    """
    if not app:
        return None
    return {"idps": sorted(app["idps"]),
            "rules": [account_gate.rule_mark(policy) for policy in app["policies"]]}


# --- what is sent ----------------------------------------------------------------

def _rule_body(rule, own):
    """One rule as it is sent to Cloudflare: everything it holds that can be set."""
    body = {key: copy.deepcopy(rule[key]) for key in account_inventory.RULE_SETTINGS if rule.get(key) is not None}
    for side in ("include", "exclude", "require"):
        body.setdefault(side, [])
    if not own:
        # A shared rule has no place in an order; each application that links to it gives it one.
        body.pop("precedence", None)
    return body


def _copy_of(rule):
    """The content of a rule, to be written as a rule of another application."""
    body = _rule_body(rule, True)
    body.pop("precedence", None)
    return body


def _app_body(row):
    """An application as it is sent back to Cloudflare: every setting as it was read."""
    return {key: copy.deepcopy(row[key]) for key in account_inventory.APP_SETTINGS if row.get(key) is not None}


def _rules_of(row):
    return [rule for rule in (row or {}).get("policies") or [] if isinstance(rule, dict)]


def _people_rules(row):
    return [rule for rule in _rules_of(row) if rule.get("decision") != "non_identity"]


def _idps(row):
    return [str(idp) for idp in (row or {}).get("allowed_idps") or [] if idp]


def _named_methods(rules):
    """The sign-in methods the allow rules themselves ask for."""
    found = []
    for rule in rules:
        if rule.get("decision") != "allow":
            continue
        for item in (rule.get("include") or []) + (rule.get("require") or []):
            if isinstance(item, dict) and "login_method" in item:
                value = (item["login_method"] or {}).get("id")
                if value and value not in found:
                    found.append(value)
    return found


def _asks_sign_in(rules):
    """True when a door makes people sign in: somebody is let in by name, and not everyone is let past."""
    lets_all_past = any(rule.get("decision") == "bypass" and any(
        isinstance(item, dict) and "everyone" in item for item in rule.get("include") or []) for rule in rules)
    return not lets_all_past and any(rule.get("decision") == "allow" for rule in rules)


def _wanted_idps(target_row, model_row):
    """The sign-in methods the target application has to offer, or None to leave its own choice.

    A door that asks nobody to sign in says nothing about methods. Where the
    rules of the door name their methods, the application only has to offer
    them. Where they do not, the application's own choice is part of the door,
    and it has to be the same as that of the application the door is copied from.
    """
    people = _people_rules(model_row)
    if not _asks_sign_in(people):
        return None
    mine, theirs = _idps(target_row), _idps(model_row)
    named = _named_methods(people)
    if named:
        return None if not mine or set(named) <= set(mine) else theirs
    return None if set(mine) == set(theirs) else theirs


def _within(inner, outer):
    """True when every sign-in method of one choice is in the other. An empty choice stands for every method."""
    if not outer:
        return True
    return bool(inner) and set(inner) <= set(outer)


def _only_named(rules):
    """True when the rules let in nobody but the people they name: by e-mail address, or by its domain."""
    allow = [rule for rule in rules if rule.get("decision") == "allow"]
    return bool(allow) and all(
        rule.get("include") and all(isinstance(item, dict) and ("email" in item or "email_domain" in item)
                                    for item in rule["include"])
        for rule in allow)


def _keys(row):
    """The rules of an application that let machines in with a service token."""
    return [rule for rule in _rules_of(row) if rule.get("decision") == "non_identity"]


def _new_app(service, model_row, decider_row):
    """The application that is made for a name that has none of its own.

    Where a wildcard application decided for the name until now (decider_row),
    the new one is that one over again for this one name: the same settings
    and the same keys for machines, with the rules for people of the door.
    Without one it gets the plain settings DockFlare gives its own applications.
    """
    host = service["hostname"]
    new = _people_rules(model_row)
    keys = _keys(decider_row)
    if decider_row is None:
        idps = _idps(model_row) if _asks_sign_in(new) else []
        redirect = bool(model_row.get("auto_redirect_to_identity")) and len(idps) == 1
        body = {
            "type": "self_hosted",
            "session_duration": str(model_row.get("session_duration") or "24h"),
            "app_launcher_visible": bool(model_row.get("app_launcher_visible")),
        }
    else:
        body = _app_body(decider_row)
        idps = _wanted_idps(decider_row, model_row)
        if idps is None:
            idps, redirect = _idps(decider_row), bool(decider_row.get("auto_redirect_to_identity"))
        else:
            # Going straight to the sign-in method only works where there is exactly one.
            redirect = bool(model_row.get("auto_redirect_to_identity")) and len(idps) == 1
    for key in ("destinations", "allowed_idps"):
        body.pop(key, None)
    body.update({"name": host, "domain": host, "self_hosted_domains": [host], "auto_redirect_to_identity": redirect})
    if idps:
        body["allowed_idps"] = idps
    if all(rule.get("reusable") for rule in new + keys):
        body["policies"] = [rule["id"] for rule in new + keys]
    else:
        # Links and rules of its own are not mixed in one application: then all of them are written as its own.
        body["policies"] = [_copy_of(rule) for rule in new + keys]
    return body


def plan_switch(service, target_row, model_row, decider_row=None):
    """The requests that put one address behind the door of another application.

    service is the address as account_gate.read gives it. target_row is the
    row of its own application (None when it has none), model_row that of
    the application the door is copied from, and decider_row that of the
    wildcard application that decides for a name without one of its own.
    Returns a list of steps; nothing is sent. Raises Refused when the two do
    not go together.
    """
    control = service["control"]
    new = _people_rules(model_row)
    if not new:
        raise Refused("door_fixed")
    linked = all(rule.get("reusable") for rule in new)

    if control["mode"] == "new":
        if service.get("real_path"):
            raise Refused("fixed", why="path")
        return [{"do": "app_post", "body": _new_app(service, model_row, decider_row)}]

    if control["mode"] != "own" or target_row is None:
        raise Refused("fixed", why=control.get("why") or "")

    app_id = str(target_row.get("id") or target_row.get("uid"))
    current = _rules_of(target_row)
    old = _people_rules(target_row)
    idps = _wanted_idps(target_row, model_row)

    def settings(methods, redirect):
        """The application as it is, offering these sign-in methods."""
        body = _app_body(target_row)
        body["allowed_idps"] = list(methods)
        body["auto_redirect_to_identity"] = bool(redirect) and len(methods) == 1
        return body

    if control["form"] == "reusable":
        if not linked:
            # Its rules are links to shared ones: it can only take a door made of shared rules.
            raise Refused("shared_only")
        kept = [rule["id"] for rule in current if rule.get("decision") == "non_identity"]
        body = _app_body(target_row) if idps is None else settings(idps, model_row.get("auto_redirect_to_identity"))
        body["policies"] = [rule["id"] for rule in new] + kept
        before = dict(_app_body(target_row), policies=[rule["id"] for rule in current])
        # One request carries the rules and the sign-in methods together.
        return [{"do": "app_put", "app": app_id, "body": body, "before": before}]

    steps = []
    highest = max([rule.get("precedence") or 0 for rule in current] or [0])
    for place, rule in enumerate(new):
        if place < len(old):
            # The rule that stands there becomes the new one: one request, and never a moment without a rule.
            was = old[place]
            body = dict(_copy_of(rule), precedence=was.get("precedence") or place + 1)
            if body != _rule_body(was, True):
                steps.append({"do": "rule_put", "app": app_id, "rule": was["id"], "body": body,
                              "before": _rule_body(was, True)})
        else:
            highest += 1
            steps.append({"do": "rule_post", "app": app_id, "body": dict(_copy_of(rule), precedence=highest)})
    for was in old[len(new):]:
        steps.append({"do": "rule_delete", "app": app_id, "rule": was["id"], "before": _rule_body(was, True)})
    if idps is None:
        return steps

    # The door also asks for other ways to sign in. The application is sent for that without its
    # rules, which leaves them alone. When it is sent decides who gets in between two requests:
    # the old rules with the new methods, or the new rules with the old methods.
    start = _app_body(target_row)
    final = settings(idps, model_row.get("auto_redirect_to_identity"))

    def offer(body, before):
        return {"do": "app_put", "app": app_id, "body": body, "before": before}

    mine = _idps(target_row)
    if not steps or not _asks_sign_in(old) or _within(idps, mine):
        # Fewer ways to sign in (or rules that do not change, or an old door nobody signed in at):
        # first the methods, so that the old rules never meet a method they were not made for.
        return [offer(final, start)] + steps
    if _within(mine, idps):
        # More ways to sign in: last, when the new rules stand.
        return steps + [offer(final, start)]
    both = [idp for idp in mine if idp in idps]
    if both:
        # Some of each: narrow to what the two share, change the rules, then widen to the new choice.
        middle = settings(both, target_row.get("auto_redirect_to_identity"))
        return [offer(middle, start)] + steps + [offer(final, middle)]
    # Nothing in common. Whichever goes first, people of one door meet the methods of the other for a
    # moment. That is only done where those people are named one by one: then nobody new gets in.
    if _only_named(new):
        return steps + [offer(final, start)]
    if _only_named(old):
        return [offer(final, start)] + steps
    raise Refused("methods")


def person(text):
    """One entry for a list: ("email", address) or ("domain", name). Raises Refused for anything else."""
    text = str(text or "").strip().lower()
    if not text or len(text) > 254:
        raise Refused("bad_person")
    if _DOMAIN.match(text):
        return "domain", text[1:]
    if _EMAIL.match(text):
        return "email", text
    raise Refused("bad_person")


def _names(item):
    """What one entry of a rule names: ("email", address), ("domain", name) or None."""
    if not isinstance(item, dict):
        return None
    if "email" in item:
        return "email", str((item["email"] or {}).get("email") or "").strip().lower()
    if "email_domain" in item:
        return "domain", str((item["email_domain"] or {}).get("domain") or "").strip().lower().lstrip("@")
    return None


def edited(include, add, remove):
    """The include side of a rule with people added and taken off. The rest stays in its order."""
    result = [copy.deepcopy(item) for item in include or [] if _names(item) not in remove]
    present = {_names(item) for item in result}
    for kind, value in add:
        if (kind, value) in present:
            continue
        present.add((kind, value))
        result.append({"email": {"email": value}} if kind == "email" else {"email_domain": {"domain": value}})
    return result


# --- sending ---------------------------------------------------------------------

def _send(method, endpoint, body=None):
    try:
        answer = cloudflare_api.cf_api_request(method, endpoint, json_data=body, log_errors=False)
    except requests.exceptions.RequestException as exc:
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
        logging.warning("Gate: Cloudflare did not take %s %s (%s)", method, endpoint.rsplit("/access/", 1)[-1], status)
        raise _Failed(status) from exc
    return answer.get("result") if isinstance(answer, dict) else None


def _do(account_id, step):
    """Carry out one step. Returns the step that takes it back, or None when nothing does."""
    apps = f"/accounts/{account_id}/access/apps"
    kind = step["do"]
    if kind == "app_post":
        result = _send("POST", apps, step["body"])
        new_id = str((result or {}).get("id") or "")
        if not new_id:
            raise _Failed()
        return {"do": "app_delete", "app": new_id}
    if kind == "app_put":
        guard = None
        if "policies" not in step["body"]:
            # Sent without its rules, which leaves them alone. What it holds right now is read first,
            # so that it can be seen afterwards that every rule is still there. Without that read
            # the request is not sent.
            guard = _own_rules(account_id, step["app"])
            if guard is None:
                raise _Failed(sent=False)
        back = {"do": "app_put", "app": step["app"], "body": step["before"]} if step.get("before") else None
        try:
            _send("PUT", f"{apps}/{step['app']}", step["body"])
        except _Failed as failure:
            if failure.unknown and guard:
                # Not known whether it was taken. Should it have been, its rules have to be there still.
                _still_there(account_id, step["app"], guard, back)
            raise
        if guard:
            _still_there(account_id, step["app"], guard, back)
        return back
    if kind == "app_delete":
        _send("DELETE", f"{apps}/{step['app']}")
        return None

    own = bool(step.get("app"))
    rules = f"{apps}/{step['app']}/policies" if own else f"/accounts/{account_id}/access/policies"
    back = {"app": step["app"]} if own else {}
    if kind == "rule_put":
        _send("PUT", f"{rules}/{step['rule']}", step["body"])
        return dict(back, do="rule_put", rule=step["rule"], body=step["before"]) if step.get("before") else None
    if kind == "rule_post":
        result = _send("POST", rules, step["body"])
        new_id = str((result or {}).get("id") or "")
        if not new_id:
            raise _Failed()
        return dict(back, do="rule_delete", rule=new_id)
    if kind == "rule_delete":
        _send("DELETE", f"{rules}/{step['rule']}")
        return dict(back, do="rule_post", body=step["before"]) if step.get("before") else None
    raise ValueError("unknown step %r" % kind)


def _own_rules(account_id, app_id):
    """The rules of its own that an application holds right now, every page of them; None when they cannot be read."""
    status, rows, truncated = account_inventory.read_app_rules(account_id, app_id)
    if status != "ok" or truncated:
        return None
    return [rule for rule in rows if rule.get("id") and not rule.get("reusable")]


def _still_there(account_id, app_id, rules, back):
    """Make sure an application still holds its own rules after it was sent without them.

    Sending an application without rules leaves its rules alone. Should
    Cloudflare have dropped them all the same, they are put back at once with
    what they held. They have new ids then, which the failure carries, so that
    the steps around this one can name them by those.
    """
    held = _own_rules(account_id, app_id)
    if held is None:
        logging.warning("Gate: the rules of an application could not be read after its settings were sent.")
        return
    there = {str(rule.get("id")) for rule in held}
    lost = [rule for rule in rules if str(rule.get("id")) not in there]
    if not lost:
        return
    logging.error("Gate: an application lost %d of its rules when its settings were sent; putting them back.", len(lost))
    failure = _Failed(undo=back, put_back=True, known=True)
    for rule in lost:
        try:
            made = _send("POST", f"/accounts/{account_id}/access/apps/{app_id}/policies", _rule_body(rule, True))
            new_id = str((made or {}).get("id") or "")
        except _Failed:
            new_id = ""
        if new_id:
            failure.renamed[str(rule.get("id"))] = new_id
        else:
            failure.put_back = False
            failure.owed.append({"do": "rule_post", "app": app_id, "body": _rule_body(rule, True)})
            logging.error("Gate: a rule could not be put back.")
    raise failure


def _landed(account_id, step, raw, back):
    """Find out whether a request that got no answer was carried out all the same.

    raw holds the applications as they were before the first step, and back
    what the steps so far are taken back with. Returns (True, the step that
    takes it back or None) when Cloudflare holds what the request asked for,
    (False, None) when it holds what was there before, and None when that
    cannot be told.
    """
    status, rows, truncated = account_inventory.read_apps(account_id)
    if status != "ok" or truncated:
        return None
    now = {str(row.get("id") or row.get("uid")): row for row in rows}
    kind = step["do"]
    if kind == "app_post":
        host = str(step["body"].get("domain") or "").lower()
        made = [app_id for app_id, row in now.items()
                if app_id not in raw and account_inventory.normalise_app(row)["domains"] == [host]]
        if len(made) > 1:
            return None
        return (True, {"do": "app_delete", "app": made[0]}) if made else (False, None)
    if kind == "app_delete":
        return step["app"] not in now, None

    if kind == "app_put":
        row = now.get(step["app"])
        if row is None:
            return None
        body, was = step["body"], step.get("before")
        links = [rule.get("id") for rule in _rules_of(row)]
        if was is None:
            # A step that puts something back: done when Cloudflare holds what it sends.
            same = all(row.get(key) == value for key, value in body.items() if key != "policies")
            return same and ("policies" not in body or links == list(body["policies"])), None
        moved = any(row.get(key) != was.get(key) for key in body
                    if key != "policies" and body[key] != was.get(key))
        if "policies" in body and list(body["policies"]) != list(was.get("policies") or []):
            moved = moved or links != list(was.get("policies") or [])
        return (True, {"do": "app_put", "app": step["app"], "body": was}) if moved else (False, None)

    own = bool(step.get("app"))
    if own:
        if step["app"] not in now:
            return None
        held = {str(rule.get("id")): rule for rule in _rules_of(now[step["app"]]) if not rule.get("reusable")}
    else:
        held = {str(rule.get("id")): rule for row in now.values() for rule in _rules_of(row) if rule.get("reusable")}
    ticket = {"app": step["app"]} if own else {}
    if kind == "rule_put":
        rule = held.get(step["rule"])
        if rule is None:
            return None
        content = _rule_body(rule, own)
        if step.get("before") is None:
            return content == step["body"], None
        if content == step["before"]:
            return False, None
        return True, dict(ticket, do="rule_put", rule=step["rule"], body=step["before"])
    if kind == "rule_delete":
        if step["rule"] in held:
            return False, None
        return True, (dict(ticket, do="rule_post", body=step["before"]) if step.get("before") else None)
    if kind == "rule_post" and own:
        before = {str(rule.get("id")) for rule in _rules_of(raw.get(step["app"]))}
        mine = {item["rule"] for item in back if item["do"] == "rule_delete" and item.get("app") == step["app"]}
        made = [rule_id for rule_id in held if rule_id not in before and rule_id not in mine]
        if len(made) > 1:
            return None
        return (True, dict(ticket, do="rule_delete", rule=made[0])) if made else (False, None)
    return None


def _renamed(steps, app_id, renamed):
    """The same steps, naming the rules of one application by the ids they have now."""
    return [dict(step, rule=renamed[step["rule"]])
            if step.get("app") == app_id and step.get("rule") in renamed else step for step in steps]


def _run(account_id, steps, raw, prepare=None, gone_is_done=False):
    """Carry out the steps in order.

    raw holds the applications as they were read before the first step.
    prepare, when given, gets each step right before it is sent and returns
    the step to send. With gone_is_done a request to remove something that is
    not there counts as done. Returns (back, failure, done): what takes back
    the steps that were carried out, the failure that stopped it or None,
    and how many steps were carried out. Where rules got new ids on the way,
    the steps that were not reached are changed in place to name them so.
    """
    back, done = [], 0
    for place in range(len(steps)):
        step = steps[place]
        try:
            if prepare is not None:
                step = prepare(step)
            undo = _do(account_id, step)
        except _Failed as failure:
            if failure.renamed:
                # Rules were dropped and put back: what was done and what is still to do names them by their new ids.
                back[:] = _renamed(back, step.get("app"), failure.renamed)
                steps[place + 1:] = _renamed(steps[place + 1:], step.get("app"), failure.renamed)
            if failure.undo:
                back.append(failure.undo)
            back.extend(failure.owed)
            if failure.put_back:
                # The request was taken, and what it dropped stands again: the step is done.
                done += 1
                continue
            if gone_is_done and failure.status == 404 and step["do"] in ("rule_delete", "app_delete"):
                done += 1
                continue
            if failure.unknown:
                # No answer says nothing about whether the request was carried out: Cloudflare is asked.
                verdict = _landed(account_id, step, raw, back)
                if verdict is None:
                    failure.undecided = True
                elif verdict[0]:
                    logging.warning("Gate: a request got no answer, but Cloudflare holds what it asked for.")
                    if verdict[1]:
                        back.append(verdict[1])
                    done += 1
                    continue
            return back, failure, done
        except Exception:  # pylint: disable=broad-except
            # A fault of the gate's own. What was done so far is kept, so that it can be taken back.
            logging.exception("Gate: a step of a change failed in an unexpected way.")
            failure = _Failed()
            failure.undecided = True
            return back, failure, done
        if undo:
            back.append(undo)
        done += 1
    return back, None, done


def _code(failure):
    """The word for why a change stopped."""
    if failure.undecided:
        return "unanswered"
    if not failure.sent:
        return "unreadable"
    return "forbidden" if failure.status in (401, 403) else "cloudflare"


def _read_again(account_id):
    """The picture after a change. It is asked for twice before it is given up; None when it cannot be read."""
    for attempt in range(2):
        try:
            account_id, raw, apps, found = _picture()
        except Refused:
            if attempt == 0:
                time.sleep(READ_AGAIN_PAUSE)
            continue
        return raw, apps, found
    account_inventory.forget_cached()
    return None


def _settings_changed(before, after, meant=()):
    """The settings of an application that differ although the change was not about them."""
    quiet = set(meant) | {"policies", "updated_at"}
    return sorted(key for key in set(before or {}) | set(after or {})
                  if key not in quiet and (before or {}).get(key) != (after or {}).get(key))


# --- the changes -----------------------------------------------------------------

def switch_door(service_id, stamp, door_id):
    """Put one address behind another door that was made at Cloudflare.

    Returns a dict for the page: the door the address stands behind now,
    whether Cloudflare holds what was meant, and whether an application was
    made. Raises Refused when nothing was changed, or when Cloudflare stopped
    the change part of the way; then details["partial"] is True and what was
    done can be taken back.
    """
    with _one_at_a_time():
        account_id, raw, apps, found = _picture()
        service = _service(found, service_id, stamp)
        control = service["control"]
        if not control["mode"]:
            raise Refused("fixed", why=control["why"])
        if service["door"] == door_id:
            raise Refused("same")
        door = found["doors"].get(door_id)
        if door is None or not door.get("form"):
            # The door is gone, or it cannot be copied.
            raise Refused("door_gone" if door is None else "door_fixed")
        model_row = raw.get(door["model"])
        own = control["mode"] == "own"
        target_id = service["app_id"] if own else ""
        target_row = raw.get(target_id) if target_id else None
        # For a name without an application of its own: the wildcard one that decides for it, if any.
        decider_row = raw.get(service["app_id"]) if not own and service["app_id"] else None
        steps = plan_switch(service, target_row, model_row, decider_row)
        if not steps:
            raise Refused("same")

        back, failure, done = _run(account_id, steps, raw)
        made = next((step["app"] for step in back if step["do"] == "app_delete"), "")
        touched = [made or target_id] if (made or target_id) else []
        after = _read_again(account_id)
        record = _record("door", service, back, touched, apps, after, partial=failure is not None)
        record["made"] = bool(made)
        now = None
        if after is not None:
            now = next((item for item in after[2]["services"] if item["id"] == service_id), None)
            record["door"] = now["door"] if now else ""
        if back:
            _keep(record, made=made or None)
        if failure is not None:
            raise Refused(_code(failure), partial=bool(back), done=done, of=len(steps),
                          change=record["id"] if back else "")

        meant = [key for step in steps if step["do"] == "app_put"
                 for key in ("allowed_idps", "auto_redirect_to_identity")]
        return {
            "change": record["id"],
            "door": record.get("door") or "",
            # False: Cloudflare took the requests, but the address does not stand behind the door that was meant.
            "verified": bool(now and now["door"] == door_id),
            "made": bool(made),
            # Settings of the application that changed although nothing asked for it.
            "side": _settings_changed(target_row, after[0].get(target_id), meant) if after and target_id else [],
            "steps": len(steps),
        }


def edit_list(service_id, stamp, index, add=(), remove=(), scope="address"):
    """Add people to the list of one rule of an address, or take people off it.

    index is the place of the rule among the rules of the address, as the page
    got them. add and remove hold e-mail addresses, or @domain for everyone at
    a domain. With scope "door" every rule behind the same door that reads the
    same is changed too. A shared rule changes for every application that uses
    it, whatever the scope. Returns a dict for the page.
    """
    add = [person(item) for item in add or []]
    remove = [person(item) for item in remove or []]
    if not add and not remove:
        raise Refused("nothing")
    if len(add) + len(remove) > MAX_PEOPLE:
        raise Refused("too_many")

    with _one_at_a_time():
        account_id, raw, apps, found = _picture()
        service = _service(found, service_id, stamp)
        app = apps.get(service["app_id"])
        if app is None or not service["control"]["lists"]:
            raise Refused("fixed", why=service["control"].get("why") or "")
        policies = app["policies"]
        if not isinstance(index, int) or not 0 <= index < len(policies) or not policies[index].get("id") \
                or not account_gate.names_people(policies[index]):
            raise Refused("no_list")
        chosen = policies[index]
        kept = kept_rules()
        if chosen.get("reusable") and chosen["id"] in kept:
            # DockFlare writes that rule again from its own Access Group: a change of the rule would not last.
            raise Refused("kept")

        # (application, rule id) for every rule to change; a rule that several applications link to is written once.
        targets = [(app["id"], chosen["id"])]
        if scope == "door":
            targets += [(other_id, rule["id"]) for other_id, rule in
                        account_gate.same_rules(found["doors"].get(service["door"]), apps, chosen, kept)]

        steps = []
        for app_id, rule_id in targets:
            rule = next((item for item in _rules_of(raw.get(app_id)) if item.get("id") == rule_id), None)
            if rule is None:
                continue
            own = not rule.get("reusable")
            if not own:
                # A shared rule is written through its own address: it is read there first, so that
                # what is sent back holds everything the rule holds.
                rule = account_inventory.read_rule(account_id, rule_id)
                if rule is None:
                    raise Refused("unreadable")
            include = edited(rule.get("include"), add, remove)
            if include == (rule.get("include") or []):
                continue
            if not include:
                # A rule has to name someone. The last one is not taken off.
                raise Refused("last_one")
            step = {"do": "rule_put", "rule": rule_id, "body": dict(_rule_body(rule, own), include=include),
                    "before": _rule_body(rule, own)}
            if own:
                step["app"] = app_id
            steps.append(step)
        if not steps:
            raise Refused("nothing")

        written = {step["rule"]: step["body"]["include"] for step in steps}
        touched = [app_id for app_id, row in raw.items()
                   if any(rule.get("id") in written for rule in _rules_of(row))]
        back, failure, done = _run(account_id, steps, raw)
        after = _read_again(account_id)
        record = _record("list", service, back, touched, apps, after, partial=failure is not None)
        record["added"] = [("@" if kind == "domain" else "") + value for kind, value in add]
        record["removed"] = [("@" if kind == "domain" else "") + value for kind, value in remove]
        record["rules"] = len(back)
        if back:
            _keep(record)
        if failure is not None:
            raise Refused(_code(failure), partial=bool(back), done=done, of=len(steps),
                          change=record["id"] if back else "")

        verified = after is not None
        if verified:
            now = {rule.get("id"): rule.get("include") or [] for row in after[0].values() for rule in _rules_of(row)}
            verified = all(now.get(rule_id) == include for rule_id, include in written.items())
        return {"change": record["id"], "verified": verified, "rules": len(steps), "apps": len(touched)}


def _marks(after, app_ids):
    """The mark of each of these applications as they were just read; None when they could not be read."""
    if after is None:
        return None
    return {app_id: (after[1].get(app_id) or {}).get("mark") for app_id in app_ids}


def _record(kind, service, back, touched, apps_before, after, partial=False):
    """What is kept of one change, so that it can be shown and taken back."""
    return {
        "id": secrets.token_hex(8),
        "at": _now_text(),
        "kind": kind,
        "address": service["address"],
        "service": service["id"],
        "partial": partial,
        # Taking the change back: these steps, last one first.
        "undo": back,
        # A mark of everything the applications held afterwards. The change is only taken back while
        # they hold exactly that: anything changed at Cloudflare since would be undone with it.
        # None when they could not be read again.
        "after": _marks(after, touched),
        # What they asked before: after taking back, they should ask the same again.
        "before": {app_id: _shape(apps_before.get(app_id)) for app_id in touched},
    }


def undo(change_id):
    """Take the last change back. Returns a dict for the page; raises Refused when it cannot be done."""
    with _one_at_a_time():
        with state_manager.state_lock:
            store = _store()
            last = copy.deepcopy(store.get("last"))
            made = list(store.get("made") or []) if isinstance(store.get("made"), list) else []
        if not isinstance(last, dict) or last.get("undone") or not last.get("undo") or last.get("id") != change_id:
            raise Refused("nothing")

        account_id, raw, apps, _found = _picture()
        if isinstance(last.get("after"), dict):
            for app_id, mark in last["after"].items():
                if (apps.get(app_id) or {}).get("mark") != mark:
                    # Changed at Cloudflare since: putting the old back would undo that as well.
                    raise Refused("changed")
        steps = list(reversed(last["undo"]))
        if any(step["do"] == "app_delete" and step["app"] not in made for step in steps):
            raise Refused("nothing")

        # The places in the order that the rules of each application hold right now.
        places = {app_id: {rule.get("id"): rule.get("precedence") for rule in _rules_of(row)}
                  for app_id, row in raw.items()}
        count = [0]

        def placed(step):
            held = places.get(step.get("app"), {})
            if step["do"] == "rule_post" and step.get("app"):
                # A rule that was removed comes back in its old place, or last when that place is taken by now.
                if step["body"].get("precedence") in held.values():
                    step = dict(step, body=dict(step["body"], precedence=max(
                        [place for place in held.values() if isinstance(place, int)] or [0]) + 1))
                count[0] += 1
                held["(back %d)" % count[0]] = step["body"].get("precedence")
            elif step["do"] == "rule_delete":
                held.pop(step.get("rule"), None)
            return step

        _back, failure, done = _run(account_id, steps, raw, prepare=placed, gone_is_done=True)
        after = _read_again(account_id)
        # What is left to take back, should Cloudflare have stopped part of the way.
        last["undo"] = list(reversed(steps[done:]))
        last["undone"] = failure is None
        if failure is not None and done:
            last["after"] = _marks(after, list(last["after"])) if isinstance(last.get("after"), dict) else None
        with state_manager.state_lock:
            _store()["last"] = last
            state_manager.save_state()
        if failure is not None:
            raise Refused(_code(failure), partial=bool(done), done=done, of=len(steps), change=last["id"])

        verified = after is not None
        if verified:
            for app_id, shape in (last.get("before") or {}).items():
                if _shape(after[1].get(app_id)) != shape:
                    verified = False
        return {"change": last["id"], "verified": verified, "kind": last.get("kind"), "address": last.get("address")}
