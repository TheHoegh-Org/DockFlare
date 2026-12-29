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
# dockflare/dev/test_gate.py
"""Tests for what the gate view shows: the overview model and the sign-in log reader.

    python -m unittest discover -s dockflare/dev

Nothing here talks to Docker or Cloudflare; see sample.py.
"""
import contextlib
import datetime as dt
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position

sample.install(quiet=True)

import requests  # noqa: E402  pylint: disable=wrong-import-position
from app import config  # noqa: E402  pylint: disable=wrong-import-position
from app.core import access_log  # noqa: E402  pylint: disable=wrong-import-position
from app.core import gate_overview as gate  # noqa: E402  pylint: disable=wrong-import-position

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 28, 17, 30, tzinfo=UTC)
GOOGLE = {"idp-g": {"type": "google", "name": "Google"}}

# One allow rule with all three checks: a country rule, a sign-in method and a list.
TEAM = [{"decision": "allow",
         "include": [{"email": {"email": "Anna@Example.com"}}, {"email_domain": {"domain": "@example.dk"}}],
         "require": [{"login_method": {"id": "idp-g"}}],
         "exclude": [{"geo": {"country_code": "ru"}}, {"geo": {"country_code": "CN"}}]}]


def allow(*emails, **extra):
    return dict({"decision": "allow", "include": [{"email": {"email": email}} for email in emails]}, **extra)


class DescribePoliciesTest(unittest.TestCase):
    def test_a_sign_in_door_gives_all_three_checks(self):
        described = gate.describe_policies(TEAM, GOOGLE)
        self.assertFalse(described["public"])
        self.assertEqual(described["checks"]["where"], {"mode": "block", "countries": ["CN", "RU"]})
        self.assertEqual(described["checks"]["who"],
                         {"methods": [{"id": "idp-g", "type": "google", "name": "Google"}], "any": False})
        self.assertEqual(described["checks"]["list"],
                         {"emails": ["anna@example.com"], "domains": ["example.dk"], "everyone": False})

    def test_a_public_door_asks_for_no_sign_in_but_keeps_its_country_rule(self):
        described = gate.describe_policies([{"decision": "bypass", "include": [{"everyone": {}}],
                                             "exclude": [{"geo": {"country_code": "RU"}}]}])
        self.assertTrue(described["public"])
        self.assertIsNone(described["checks"]["who"])
        self.assertIsNone(described["checks"]["list"])
        self.assertEqual(described["checks"]["where"], {"mode": "block", "countries": ["RU"]})

    def test_an_address_range_that_skips_the_gate_does_not_make_the_door_public(self):
        described = gate.describe_policies([
            {"decision": "bypass", "include": [{"ip": {"ip": "10.0.0.0/8"}}]},
            {"decision": "allow", "include": [{"everyone": {}}]},
            {"decision": "deny", "include": [{"everyone": {}}]}])
        self.assertEqual(described["ip_bypass"], ["10.0.0.0/8"])
        self.assertFalse(described["public"])
        self.assertTrue(described["checks"]["list"]["everyone"])
        self.assertTrue(described["checks"]["who"]["any"])
        self.assertEqual(described["extra_policies"], 1)

    def test_no_policies_is_reported_as_empty(self):
        self.assertTrue(gate.describe_policies([])["empty"])
        self.assertTrue(gate.describe_policies(None)["empty"])
        self.assertFalse(gate.describe_policies(TEAM)["empty"])

    def test_rule_types_the_gate_cannot_read_are_named(self):
        described = gate.describe_policies([{"decision": "allow", "include": [{"github-organization": {"name": "x"}}]}])
        self.assertEqual(described["other_rules"], ["github-organization"])

    def test_a_required_country_is_an_only_from_rule(self):
        described = gate.describe_policies([allow("a@b.c", require=[{"geo": {"country_code": "dk"}}])])
        self.assertEqual(described["checks"]["where"], {"mode": "only", "countries": ["DK"]})

    def test_a_country_is_only_blocked_when_every_allow_rule_blocks_it(self):
        described = gate.describe_policies([allow("a@b.c", exclude=[{"geo": {"country_code": "RU"}}]), allow("d@e.f")])
        self.assertIsNone(described["checks"]["where"])

    def test_the_sign_in_methods_come_from_the_rules_unless_the_caller_knows_them(self):
        pin = {"i1": {"type": "onetimepin", "name": "PIN"}}
        from_rules = gate.describe_policies(TEAM, GOOGLE)
        self.assertEqual([m["id"] for m in from_rules["checks"]["who"]["methods"]], ["idp-g"])
        given = gate.describe_policies([allow("a@b.c")], pin, sign_in_methods=["i1"])
        self.assertEqual(given["checks"]["who"]["methods"][0]["type"], "onetimepin")
        self.assertTrue(gate.describe_policies(TEAM, GOOGLE, sign_in_methods=[])["checks"]["who"]["any"])


class DoorTest(unittest.TestCase):
    def door(self, rule, zone_defaults=None):
        return gate._door_for_rule(rule, {}, zone_defaults or {})  # pylint: disable=protected-access

    def test_access_groups_make_one_door_whatever_their_order(self):
        self.assertEqual(self.door({"access_policy_type": "group", "access_group_id": ["b", "a"]})[:2], ("g:a+b", "group"))
        self.assertEqual(self.door({"access_policy_type": "group", "access_group_id": "team"})[0], "g:team")

    def test_the_zone_wide_policy_is_a_door_of_its_own(self):
        chosen = self.door({"access_policy_type": "default_tld", "zone_name": "Example.com"})
        self.assertEqual(chosen[:2], ("zone:example.com", "zone"))

    def test_no_policy_is_open_unless_the_zone_has_a_zone_wide_policy(self):
        rule = {"zone_name": "example.com"}
        self.assertEqual(self.door(rule)[0], "open")
        self.assertEqual(self.door(rule, {"example.com": True})[1], "zone")
        self.assertEqual(self.door(rule, {"example.com": None})[0], "open")

    def test_what_dockflare_did_not_set_up_is_custom(self):
        self.assertEqual(self.door({"access_app_id": "x"})[1], "custom")
        self.assertEqual(self.door({"access_policy_type": "authenticate_email"})[0], "custom:authenticate_email")


class StopReasonTest(unittest.TestCase):
    def setUp(self):
        self.door = {"checks": gate.describe_policies(TEAM, GOOGLE)["checks"]}

    def test_a_stranger_was_stopped_by_the_list(self):
        self.assertEqual(gate.infer_stop_reason({"email": "x@other.net"}, self.door), "list")

    def test_someone_on_the_list_can_only_have_met_the_country_rule(self):
        self.assertEqual(gate.infer_stop_reason({"email": "ANNA@example.com"}, self.door), "where")
        self.assertEqual(gate.infer_stop_reason({"email": "per@example.dk"}, self.door), "where")

    def test_without_an_explanation_no_reason_is_claimed(self):
        self.assertEqual(gate.infer_stop_reason({"email": ""}, self.door), "other")
        no_country_rule = {"checks": {"where": None, "who": {"methods": [], "any": True},
                                      "list": {"emails": ["a@b.c"], "domains": [], "everyone": False}}}
        self.assertEqual(gate.infer_stop_reason({"email": "a@b.c"}, no_country_rule), "other")
        unreadable = {"checks": {"where": None, "who": None, "list": None}}
        self.assertEqual(gate.infer_stop_reason({"email": "x@other.net"}, unreadable), "other")


class TargetTest(unittest.TestCase):
    def test_host_and_port(self):
        target = gate.parse_target("http://web:8080")
        self.assertEqual((target["scheme"], target["host"], target["port"]), ("http", "web", "8080"))

    def test_an_ipv6_host_keeps_its_brackets(self):
        target = gate.parse_target("https://[::1]:8443/path")
        self.assertEqual((target["host"], target["port"]), ("[::1]", "8443"))

    def test_targets_that_are_not_addresses_do_not_break(self):
        self.assertEqual(gate.parse_target("http_status:404")["code"], "404")
        self.assertEqual(gate.parse_target(None)["text"], "")


GROUPS = {
    "team": {"display_name": "My team", "session_duration": "24h", "policies": TEAM},
    "pub": {"display_name": "Public", "public_mode": True,
            "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}]},
    "empty": {"display_name": "Empty one", "policies": []},
    "hidden": {"display_name": "Hidden", "hide_from_ui": True, "policies": TEAM},
    "authenticated-default": {"display_name": "Authenticated Access", "system_policy": True,
                              "policies": [allow("me@example.com")]},
}
HOSTILE_NAME = "<img src=x onerror=alert(1)>.example.com"
RULES = {
    "a.example.com": {"hostname": "a.example.com", "service": "http://a:80", "status": "active", "source": "docker",
                      "container_id": "c1", "zone_name": "example.com", "access_policy_type": "group",
                      "access_group_id": ["team"], "access_app_id": "app-a"},
    "b.example.com|/x": {"hostname": "b.example.com", "path": "/x", "service": "http://b:81", "status": "active",
                         "source": "manual", "zone_name": "example.com"},
    "c.example.com": {"hostname": "c.example.com", "service": "http://c:82", "status": "pending_deletion",
                      "delete_at": NOW + dt.timedelta(minutes=10), "source": "docker", "container_id": "c3",
                      "zone_name": "example.com", "access_policy_type": "group", "access_group_id": ["pub"],
                      "access_app_id": "app-c"},
    # names a group, but no Access application was recorded
    "d.example.com": {"hostname": "d.example.com", "service": "http://d:83", "status": "active", "source": "agent",
                      "agent_id": "ag1", "container_id": "c4", "zone_name": "other.org",
                      "access_policy_type": "group", "access_group_id": ["team"]},
    "e.other.org": {"hostname": "e.other.org", "service": "http://e:84", "status": "active", "zone_name": "other.org"},
    HOSTILE_NAME: {"hostname": HOSTILE_NAME, "service": "http://x:1", "status": "active", "zone_name": "example.com"},
}
AGENTS = {"ag1": {"display_name": "nas-01", "last_complete_containers": [{"id": "c4", "name": "/nextcloud"}]}}


def event(minutes, allowed, email, app=None, domain=None, ray=None):
    return {"at": NOW - dt.timedelta(minutes=minutes), "allowed": allowed, "email": email, "ip": "203.0.113.5",
            "app_uid": app, "app_domain": domain, "connection": "", "ray_id": ray}


def log(events, status="ok"):
    return {"status": status, "events": events, "truncated": False, "fetched_at": NOW, "window_hours": 24}


def overview(rules=None, groups=None, sign_ins=None, **extra):
    extra.setdefault("now", NOW)
    return gate.build_overview(RULES if rules is None else rules, GROUPS if groups is None else groups,
                               sign_ins=sign_ins, **extra)


class OverviewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        events = [event(1, True, "anna@example.com", app="app-a", ray="r1"),
                  event(2, False, "evil@nowhere.net", app="app-a", ray="r2"),
                  event(65, False, "anna@example.com", app="app-a", ray="r3"),
                  event(70, True, "per@example.dk", domain="d.example.com", ray="r4"),
                  event(30, True, "who@else.com", app="app-unknown", domain="zzz.example.com", ray="r5"),
                  event(23 * 60 + 10, True, "anna@example.com", app="app-a", ray="r6"),
                  # before the first hour bar: not counted anywhere
                  event(23 * 60 + 50, True, "anna@example.com", app="app-a", ray="r7")]
        events += [event(100 + i, True, "anna@example.com", app="app-a", ray="x%d" % i) for i in range(30)]
        cls.model = overview(
            sign_ins=log(events), agents=AGENTS, container_names={"c1": "alpha", "c3": "/gamma"},
            idps={"g": {"cloudflare_id": "idp-g", "type": "google", "name": "Google"}},
            zone_defaults={"other.org": True, "example.com": False}, tz_offset_minutes=60)
        cls.services = {service["id"]: service for service in cls.model["services"]}
        cls.doors = {door["id"]: door for door in cls.model["doors"]}
        cls.recent = {visit["key"]: visit for visit in cls.model["sign_ins"]["recent"]}

    def test_every_rule_is_a_service(self):
        totals = self.model["totals"]
        self.assertEqual((totals["services"], totals["running"], totals["stopped"]), (6, 5, 1))
        self.assertEqual(self.model["services"][-1]["status"], "stopped")
        self.assertTrue(self.services["c.example.com"]["delete_at"].startswith("2026-12-28T17:40"))

    def test_names_come_from_docker_then_the_agent(self):
        self.assertEqual(self.services["a.example.com"]["tag"], "alpha")
        self.assertEqual(self.services["c.example.com"]["tag"], "gamma")
        self.assertEqual(self.services["d.example.com"]["tag"], "nextcloud")
        self.assertEqual(self.services["d.example.com"]["machine"], "nas-01")

    def test_a_path_is_part_of_the_address(self):
        service = self.services["b.example.com|/x"]
        self.assertEqual((service["address"], service["url"]), ("b.example.com/x", "https://b.example.com/x"))

    def test_door_kinds(self):
        kinds = {door_id: door["kind"] for door_id, door in self.doors.items()}
        self.assertEqual(kinds, {"g:team": "auth", "g:pub": "public", "open": "open", "zone:other.org": "zone"})
        self.assertTrue(self.doors["g:team"]["editable"])
        self.assertEqual(self.doors["g:team"]["session"], "24h")

    def test_the_zone_wide_policy_is_told_per_service(self):
        self.assertTrue(self.services["e.other.org"]["zone_default"])
        self.assertFalse(self.services["a.example.com"]["zone_default"])

    def test_a_group_without_a_recorded_access_application_is_unconfirmed(self):
        self.assertTrue(self.services["d.example.com"]["unconfirmed"])
        self.assertFalse(self.services["a.example.com"]["unconfirmed"])

    def test_addresses_are_split_by_how_they_are_reached(self):
        totals = self.model["totals"]
        # open: b, c (public) and the hostile one; asking: a; unknown: d (unconfirmed) and e (zone door)
        self.assertEqual((totals["open"], totals["asking"], totals["unknown"]), (3, 1, 2))

    def test_sign_ins_are_counted_per_service(self):
        service = self.services["a.example.com"]
        self.assertEqual((service["allowed"], service["denied"]), (32, 2))
        self.assertEqual(service["reasons"], {"list": 1, "where": 1})

    def test_a_sign_in_is_matched_by_address_when_the_application_is_unknown(self):
        service = self.services["d.example.com"]
        self.assertEqual(service["allowed"], 1)
        # Not counted as long as nothing is logged, counted once the log has sign-ins for it.
        self.assertTrue(service["counted"])

    def test_only_doors_that_ask_for_a_sign_in_are_counted(self):
        self.assertTrue(self.services["a.example.com"]["counted"])
        self.assertFalse(self.services["b.example.com|/x"]["counted"])
        self.assertFalse(self.services["c.example.com"]["counted"])
        self.assertTrue(self.model["sign_ins"]["expected"])

    def test_sign_ins_for_other_addresses_are_counted_apart(self):
        sign_ins = self.model["sign_ins"]
        self.assertEqual((sign_ins["unmatched"], sign_ins["total"]), (1, 35))
        self.assertEqual(sign_ins["total"], sign_ins["allowed"] + sign_ins["denied"])

    def test_the_hour_bars_hold_exactly_what_is_counted(self):
        hours = self.model["sign_ins"]["hours"]
        self.assertEqual(len(hours), 24)
        self.assertEqual(sum(hour["allowed"] + hour["denied"] for hour in hours), 35)
        self.assertEqual(hours[23], {"allowed": 1, "denied": 1})
        self.assertEqual(hours[0]["allowed"], 1)

    def test_the_newest_sign_ins_are_listed_first(self):
        recent = self.model["sign_ins"]["recent"]
        self.assertEqual(len(recent), gate.RECENT_LIMIT)
        self.assertEqual(recent[0]["key"], "r1")
        self.assertEqual((self.recent["r2"]["reason"], self.recent["r3"]["reason"]), ("list", "where"))

    def test_only_a_stranger_at_an_editable_door_can_be_let_in_from_now_on(self):
        self.assertTrue(self.recent["r2"]["can_add"])
        self.assertFalse(self.recent["r3"]["can_add"])
        self.assertFalse(self.recent["r1"]["can_add"])

    def test_no_access_application_ids_leave_the_server(self):
        self.assertTrue(all("app_id" not in service for service in self.model["services"]))

    def test_the_doors_to_choose_from(self):
        options = {option["id"]: option for option in self.model["options"]}
        self.assertEqual(set(options), {"", "team", "pub", "empty", "authenticated-default"})
        self.assertTrue(options["empty"]["empty"])
        self.assertFalse(options["team"]["empty"])
        self.assertTrue(options["authenticated-default"]["system"])

    def test_hostile_names_stay_data(self):
        self.assertTrue(self.services[HOSTILE_NAME]["address"].startswith("<img"))


class OverviewEdgesTest(unittest.TestCase):
    def test_without_the_log_nothing_is_counted(self):
        model = overview(sign_ins=log([], status="forbidden"))
        self.assertEqual(model["sign_ins"]["status"], "forbidden")
        self.assertEqual(model["sign_ins"]["total"], 0)
        self.assertFalse(any(service["counted"] for service in model["services"]))
        # There would be sign-ins to show, so the view explains why it shows none.
        self.assertTrue(model["sign_ins"]["expected"])

    def test_an_empty_overview(self):
        model = overview({}, {})
        self.assertEqual((model["services"], model["doors"]), ([], []))
        self.assertEqual(model["sign_ins"]["status"], "loading")
        self.assertFalse(model["sign_ins"]["expected"])
        self.assertEqual(model["options"][0]["id"], "")

    def test_open_addresses_alone_give_the_log_nothing_to_hold(self):
        model = overview({"b": RULES["b.example.com|/x"], "c": RULES["c.example.com"]}, sign_ins=log([]))
        self.assertFalse(model["sign_ins"]["expected"])

    def test_a_door_whose_group_is_gone_is_broken_not_empty_handed(self):
        rules = {"x": "not a dict",
                 "y.example.com": {"hostname": "y.example.com", "access_policy_type": "group",
                                   "access_group_id": ["gone"], "access_app_id": "a"}}
        model = overview(rules, {})
        self.assertEqual(len(model["services"]), 1)
        door = model["doors"][0]
        self.assertEqual((door["kind"], door["broken"], door["missing_groups"]), ("broken", "missing", ["gone"]))
        self.assertEqual(door["checks"], {"where": None, "who": None, "list": None, "device": None})
        self.assertEqual(model["totals"]["unknown"], 1)

    def test_a_door_whose_group_has_no_rules_is_broken_too(self):
        rules = {"y.example.com": {"hostname": "y.example.com", "access_policy_type": "group",
                                   "access_group_id": ["empty"], "access_app_id": "a"}}
        door = overview(rules)["doors"][0]
        self.assertEqual((door["kind"], door["broken"], door["name"]), ("broken", "empty", "Empty one"))

    def test_a_door_keeps_what_is_known_when_one_of_its_groups_is_gone(self):
        rules = {"y.example.com": {"hostname": "y.example.com", "access_policy_type": "group",
                                   "access_group_id": ["team", "gone"], "access_app_id": "a"}}
        door = overview(rules)["doors"][0]
        self.assertEqual((door["kind"], door["broken"], door["missing_groups"]), ("auth", "", ["gone"]))
        self.assertFalse(door["editable"])

    def test_several_groups_on_one_address_accept_the_sign_in_methods_of_all(self):
        idps = {"g": {"cloudflare_id": "idp-g", "type": "google", "name": "Google"},
                "p": {"cloudflare_id": "idp-p", "type": "onetimepin", "name": "PIN"}}
        groups = {
            # limited to Google, without a rule that says so
            "limited": {"display_name": "Limited", "allowed_idps": ["idp-g"], "policies": [allow("a@b.c")]},
            "pin": {"display_name": "Pin", "policies": [allow("d@e.f", require=[{"login_method": {"id": "idp-p"}}])]},
            "any": {"display_name": "Any", "policies": [allow("g@h.i")]},
        }

        def methods(*group_ids):
            rules = {"y.example.com": {"hostname": "y.example.com", "access_policy_type": "group",
                                       "access_group_id": list(group_ids), "access_app_id": "a"}}
            who = overview(rules, groups, idps=idps)["doors"][0]["checks"]["who"]
            return [method["type"] for method in who["methods"]], who["any"]

        self.assertEqual(methods("limited", "pin"), (["google", "onetimepin"], False))
        self.assertEqual(methods("any"), ([], True))
        # DockFlare offers the visitor the methods of all groups together, so "any" does not widen them.
        self.assertEqual(methods("any", "pin"), (["onetimepin"], False))

    def test_an_unconfirmed_address_is_not_drawn_as_counted(self):
        model = overview({"d": RULES["d.example.com"]}, sign_ins=log([]))
        self.assertFalse(model["services"][0]["counted"])
        self.assertEqual((model["totals"]["asking"], model["totals"]["unknown"]), (0, 1))

    def test_a_door_that_cannot_be_read_is_counted_once_the_log_has_sign_ins_for_it(self):
        rules = {"z.example.com": {"hostname": "z.example.com", "access_app_id": "app-z", "zone_name": "example.com"}}
        quiet = overview(rules, sign_ins=log([]))
        self.assertEqual(quiet["doors"][0]["kind"], "custom")
        self.assertFalse(quiet["services"][0]["counted"])
        busy = overview(rules, sign_ins=log([event(5, False, "x@y.z", app="app-z", ray="r")]))
        self.assertTrue(busy["services"][0]["counted"])
        self.assertEqual(busy["services"][0]["reasons"], {"other": 1})

    def test_a_door_for_one_path_is_counted_at_its_address(self):
        rules = {"z.example.com": {"hostname": "z.example.com", "access_policy_type": "authenticate_email",
                                   "zone_name": "example.com"}}
        events = [event(5, True, "x@y.z", app="made-by-hand", domain="z.example.com/admin", ray="r1"),
                  event(6, True, "x@y.z", app="another", domain="elsewhere.example.com/admin", ray="r2")]
        model = overview(rules, sign_ins=log(events))
        self.assertEqual(model["services"][0]["allowed"], 1)
        self.assertEqual((model["sign_ins"]["total"], model["sign_ins"]["unmatched"]), (1, 1))

    def test_a_time_zone_that_makes_no_sense_is_ignored(self):
        self.assertEqual(len(overview({}, {}, tz_offset_minutes="abc")["sign_ins"]["hours"]), 24)

    def test_half_hour_time_zones_fill_their_own_clock_hours(self):
        model = overview(sign_ins=log([event(20, True, "anna@example.com", app="app-a")]), tz_offset_minutes=330)
        hours = model["sign_ins"]["hours"]
        self.assertEqual((hours[23]["allowed"], hours[22]["allowed"]), (0, 1))


ROW = {"action": "login", "allowed": True, "app_domain": "A.Example.com", "app_uid": "u1",
       "created_at": "2026-12-28T17:00:00Z", "ip_address": "198.51.100.7", "ray_id": "ray",
       "user_email": "Anna@Example.com", "connection": "google"}


def rows_back_from(first_minute, count, **fields):
    """Log rows one minute apart, newest first; the newest is first_minute minutes before 17:00."""
    rows = []
    for minute in range(first_minute, first_minute + count):
        at = dt.datetime(2026, 12, 28, 17, 0, tzinfo=UTC) - dt.timedelta(minutes=minute)
        rows.append(dict(ROW, created_at=at.strftime("%Y-%m-%dT%H:%M:%S.12345Z"), ray_id="ray-%d" % minute, **fields))
    return rows


def http_error(status=None, code=None):
    error = requests.exceptions.HTTPError("boom")
    error.response = mock.Mock(status_code=status) if status else None
    if code:
        error.cf_error_code = code
    return error


class AccessLogParsingTest(unittest.TestCase):
    def test_times(self):
        five_pm = dt.datetime(2026, 12, 28, 17, 0, tzinfo=UTC)
        self.assertEqual(access_log.parse_time("2026-12-28T17:00:00Z"), five_pm)
        self.assertEqual(access_log.parse_time("2026-12-28T18:00:00+01:00"), five_pm)
        self.assertEqual(access_log.parse_time("2026-12-28T17:00:00.123456789Z").second, 0)
        self.assertIsNone(access_log.parse_time("nope"))
        self.assertIsNone(access_log.parse_time(None))

    def test_a_row_is_reduced_to_what_the_gate_uses(self):
        row = access_log.normalise_event(ROW)
        self.assertEqual((row["email"], row["app_domain"], row["allowed"], row["app_uid"]),
                         ("anna@example.com", "a.example.com", True, "u1"))

    def test_an_application_is_known_by_its_address(self):
        self.assertEqual(access_log.app_address("https://Wiki.Example.com/"), "wiki.example.com")
        self.assertEqual(access_log.app_address("nas.example.com/Admin"), "nas.example.com/admin")
        self.assertEqual(access_log.app_address(None), "")

    def test_rows_that_are_not_sign_ins_are_skipped(self):
        self.assertIsNone(access_log.normalise_event(dict(ROW, action="logout")))
        self.assertIsNone(access_log.normalise_event({"action": "login"}))
        self.assertIsNone(access_log.normalise_event("x"))


class AccessLogFetchTest(unittest.TestCase):
    """What the reader asks Cloudflare, and what it makes of each kind of answer."""

    def setUp(self):
        self.calls = []
        self.since = NOW - dt.timedelta(hours=24)
        access_log.forget_cached()
        self.addCleanup(access_log.forget_cached)

    def answer_with(self, *script):
        """Let Cloudflare answer the next requests with these, in order."""
        script = list(script)

        def run(method, endpoint, json_data=None, params=None, log_errors=True):  # pylint: disable=unused-argument
            self.calls.append((method, endpoint, dict(params or {})))
            step = script.pop(0)
            if isinstance(step, Exception):
                raise step
            return step

        patcher = mock.patch.object(access_log.cloudflare_api, "cf_api_request", run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fetch(self):
        return access_log._fetch("acc", self.since)  # pylint: disable=protected-access

    def test_it_asks_for_the_last_day_newest_first(self):
        self.answer_with({"result": [ROW, dict(ROW, action="logout"), dict(ROW, created_at="2026-12-20T00:00:00Z")]})
        result = self.fetch()
        self.assertEqual((result["status"], len(result["events"]), result["truncated"]), ("ok", 1, False))
        method, endpoint, params = self.calls[0]
        self.assertEqual((method, endpoint), ("GET", "/accounts/acc/access/logs/access_requests"))
        self.assertEqual((params["direction"], params["limit"]), ("desc", 1000))
        self.assertTrue(params["since"].endswith("Z"))

    def test_a_refusal_is_told_apart_from_a_failure(self):
        for answer, status in ((http_error(403), "forbidden"), (http_error(401), "forbidden"),
                               (http_error(None, 10000), "forbidden"), (http_error(500), "error"),
                               (RuntimeError("x"), "error")):
            self.answer_with(answer)
            with self.assertLogs(level="WARNING") if status == "error" else contextlib.nullcontext():
                self.assertEqual(self.fetch()["status"], status)

    def test_a_page_size_cloudflare_rejects_is_retried_smaller(self):
        self.answer_with(http_error(400), {"result": rows_back_from(0, 5)})
        result = self.fetch()
        self.assertEqual([call[2]["limit"] for call in self.calls], [1000, 100])
        self.assertEqual((result["status"], len(result["events"]), result["truncated"]), ("ok", 5, False))

    def test_a_short_answer_is_the_whole_day(self):
        self.answer_with({"result": rows_back_from(0, access_log.SMALLEST_PAGE - 1)})
        result = self.fetch()
        self.assertEqual((len(result["events"]), result["truncated"], len(self.calls)), (19, False, 1))

    def test_a_long_answer_is_followed_by_a_request_for_what_is_older(self):
        # Cloudflare is asked for 1000 rows and answers with 25: the rest has to be asked for.
        first = rows_back_from(0, 25)
        self.answer_with({"result": first}, {"result": first[-1:] + rows_back_from(25, 3)})
        result = self.fetch()
        self.assertEqual((len(result["events"]), result["truncated"]), (28, False))
        self.assertEqual([event["ray_id"] for event in result["events"]], ["ray-%d" % n for n in range(28)])
        (_, _, asked_first), (_, _, asked_next) = self.calls
        self.assertNotIn("until", asked_first)
        # The oldest row was from 16:36:00.12345; its whole second is asked for again.
        self.assertEqual(asked_next["until"], "2026-12-28T16:36:01Z")
        self.assertEqual((asked_next["since"], asked_next["direction"]), (asked_first["since"], "desc"))

    def test_an_answer_with_nothing_older_ends_the_day(self):
        self.answer_with({"result": rows_back_from(0, 25)}, {"result": []})
        result = self.fetch()
        self.assertEqual((len(result["events"]), result["truncated"], len(self.calls)), (25, False, 2))

    def test_rows_that_are_not_sign_ins_still_lead_further_back(self):
        signed_out = rows_back_from(0, 25, action="logout")
        self.answer_with({"result": signed_out}, {"result": signed_out[-1:] + rows_back_from(25, 2)})
        result = self.fetch()
        self.assertEqual(([event["ray_id"] for event in result["events"]], result["truncated"]),
                         (["ray-25", "ray-26"], False))

    def test_a_day_longer_than_the_requests_allowed_says_so(self):
        pages = [{"result": rows_back_from(25 * n, 25)} for n in range(access_log.MAX_REQUESTS + 2)]
        self.answer_with(*pages)
        result = self.fetch()
        self.assertEqual(len(self.calls), access_log.MAX_REQUESTS)
        self.assertEqual((len(result["events"]), result["truncated"]), (25 * access_log.MAX_REQUESTS, True))

    def test_a_full_answer_that_only_repeats_rows_is_not_taken_as_the_end(self):
        first = rows_back_from(0, 25)
        self.answer_with({"result": first}, {"result": first})
        result = self.fetch()
        self.assertEqual((len(result["events"]), result["truncated"], len(self.calls)), (25, True, 2))

    def test_a_failure_later_on_keeps_what_came(self):
        for failure, requests_made in ((http_error(500), 2), (http_error(400), 4)):
            self.calls.clear()
            self.answer_with({"result": rows_back_from(0, 25)}, failure, http_error(400), http_error(400))
            with self.assertLogs(level="WARNING"):
                result = self.fetch()
            self.assertEqual((result["status"], len(result["events"]), result["truncated"]), ("ok", 25, True))
            self.assertEqual(len(self.calls), requests_made)

    def test_rows_older_than_the_day_end_it(self):
        rows = rows_back_from(0, 24) + [dict(ROW, created_at="2026-12-20T00:00:00Z", ray_id="old")]
        self.answer_with({"result": rows})
        result = self.fetch()
        self.assertEqual((len(result["events"]), result["truncated"], len(self.calls)), (24, False, 1))

    def test_when_every_page_size_is_rejected_it_is_an_error(self):
        self.answer_with(http_error(400), http_error(400), http_error(400))
        with self.assertLogs(level="WARNING"):
            self.assertEqual(self.fetch()["status"], "error")

    def test_an_empty_answer_is_fine(self):
        self.answer_with({"result": None})
        self.assertEqual(self.fetch(), {"status": "ok", "events": [], "truncated": False})

    def test_without_an_account_nothing_is_asked(self):
        with mock.patch.object(config, "CF_ACCOUNT_ID", ""), mock.patch.object(config, "CF_API_TOKEN", ""):
            self.answer_with()
            self.assertEqual(access_log.get_sign_ins()["status"], "unconfigured")
        self.assertEqual(self.calls, [])

    def test_answers_are_reused_and_only_one_request_runs_at_a_time(self):
        cache = access_log._cache  # pylint: disable=protected-access
        with mock.patch.object(config, "CF_ACCOUNT_ID", "acc"), mock.patch.object(config, "CF_API_TOKEN", "tok"):
            self.assertEqual(access_log.get_sign_ins(cached_only=True)["status"], "loading")
            self.answer_with({"result": [ROW]}, http_error(500))

            first = access_log.get_sign_ins(now=dt.datetime(2026, 12, 28, 17, 5, tzinfo=UTC))
            self.assertEqual(first["status"], "ok")
            self.assertIs(access_log.get_sign_ins(), first)
            self.assertIs(access_log.get_sign_ins(cached_only=True), first)
            self.assertEqual(len(self.calls), 1)

            # The answer is old, but a request is on its way: the old answer is returned meanwhile.
            cache["at"] -= 1000
            cache["busy"] = True
            self.assertIs(access_log.get_sign_ins(), first)
            self.assertEqual(len(self.calls), 1)

            cache["busy"] = False
            with self.assertLogs(level="WARNING"):
                refreshed = access_log.get_sign_ins()
            self.assertEqual(refreshed["status"], "error")
            self.assertIs(access_log.get_sign_ins(), refreshed)


class ZoneDefaultTest(unittest.TestCase):
    def setUp(self):
        access_log.forget_cached()
        self.addCleanup(access_log.forget_cached)

    def found(self, answer):
        return mock.patch("app.core.access_manager.check_for_tld_access_policy", lambda zone: answer)

    def test_yes_no_and_not_known(self):
        with self.found("app-id"):
            self.assertIs(access_log.zone_has_default_policy("Example.com"), True)
        with self.found(None):
            # asked a moment ago: the answer is reused
            self.assertIs(access_log.zone_has_default_policy("example.com"), True)
            self.assertIs(access_log.zone_has_default_policy("none.org"), False)
        with self.found(False):
            # False means the lookup itself failed
            self.assertIsNone(access_log.zone_has_default_policy("fail.org"))

    def test_nothing_is_asked_when_only_cached_answers_are_wanted(self):
        with self.found("app-id"):
            self.assertIsNone(access_log.zone_has_default_policy("never.org", cached_only=True))
        self.assertIsNone(access_log.zone_has_default_policy(""))


if __name__ == "__main__":
    unittest.main()
