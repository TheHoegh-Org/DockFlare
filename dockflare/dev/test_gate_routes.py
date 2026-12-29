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
# dockflare/dev/test_gate_routes.py
"""Tests for the gate view's two routes and the pages around it.

They run DockFlare's real web application on the sample world (sample.py):
the requests go through the same code as in production, and only Docker and
Cloudflare are stand-ins.

    python -m unittest discover -s dockflare/dev
"""
import json
import os
import re
import sys
import unittest
from html import unescape as html_unescape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position

WORLD = sample.install(quiet=True)

from app.core import state_manager  # noqa: E402  pylint: disable=wrong-import-position



def stored(rule_key):
    """What DockFlare has recorded about one address's door."""
    with state_manager.state_lock:
        rule = state_manager.managed_rules[rule_key]
        return {name: rule.get(name) for name in
                ("access_policy_type", "access_group_id", "access_app_id", "access_policy_ui_override")}


class SampleWorldCase(unittest.TestCase):
    scenario = "doors"

    def setUp(self):
        WORLD.load(self.scenario)
        self.client = WORLD.app.test_client()

    def overview(self, query=""):
        response = self.client.get("/ui/gate/overview" + query)
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def asked(self, path_end):
        """The parameters of every request to Cloudflare whose path ends like this."""
        return [params for _method, url, params in WORLD.cloudflare.seen if url.endswith(path_end)]


class OverviewRouteTest(SampleWorldCase):
    def test_it_answers_with_the_whole_picture_and_is_never_cached(self):
        response = self.client.get("/ui/gate/overview?tz=60")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        model = response.get_json()
        self.assertEqual(model["totals"], {"services": 14, "running": 13, "stopped": 1,
                                           "open": 2, "asking": 6, "unknown": 6, "private": 0,
                                           "limited": 0, "closed": 0, "networks": 0})
        self.assertEqual(model["tunnel"], {"state": "running", "name": "dockflare-tunnel"})
        self.assertTrue(model["csrf"])
        self.assertEqual(model["unshared"]["total"], 16)
        self.assertEqual(len(model["unshared"]["names"]), 6)

    def test_every_kind_of_door_is_in_the_sample(self):
        kinds = {door["id"]: door["kind"] for door in self.overview()["doors"]}
        self.assertEqual(kinds, {
            "open": "open", "g:public-eu": "public",
            "g:team": "auth", "g:family": "auth", "g:office": "auth", "g:partners": "auth",
            "g:cf-admins": "auth", "g:family+team": "auth",
            "zone:example.org": "zone", "custom:authenticate_email": "custom", "custom:unknown": "custom",
            "g:removed-group": "broken"})

    def test_the_zone_wide_policy_is_looked_up_at_cloudflare(self):
        services = {service["id"]: service for service in self.overview()["services"]}
        self.assertEqual(services["blog.example.org"]["door"], "zone:example.org")
        # Asked once per zone that has an address without a door of its own.
        # (The read of the whole account lists the applications too, without naming a domain.)
        def lookups():
            return sorted(params["domain"] for params in self.asked("/access/apps") if params.get("domain"))
        self.assertEqual(lookups(), ["*.example.com", "*.example.org"])
        self.overview()
        self.assertEqual(len(lookups()), 2)

    def test_the_sign_in_log_is_read_once_and_then_reused(self):
        first = self.overview()
        # The day's sign-ins, and then a request that finds nothing older.
        self.assertEqual(["until" in params for params in self.asked("/access/logs/access_requests")], [False, True])
        self.assertFalse(first["sign_ins"]["truncated"])
        second = self.overview()
        self.assertEqual(len(self.asked("/access/logs/access_requests")), 2)
        self.assertEqual(first["sign_ins"]["status"], "ok")
        self.assertEqual(first["sign_ins"]["total"], second["sign_ins"]["total"])
        self.assertEqual(first["sign_ins"]["total"], first["sign_ins"]["allowed"] + first["sign_ins"]["denied"])
        self.assertEqual(first["sign_ins"]["unmatched"], 0)

    def test_a_log_that_comes_in_small_pages_is_read_to_the_end(self):
        whole = self.overview()["sign_ins"]
        WORLD.load("doors")
        WORLD.cloudflare.log_page = 25
        paged = self.overview()["sign_ins"]
        self.assertGreater(len(self.asked("/access/logs/access_requests")), 2)
        self.assertEqual((paged["total"], paged["allowed"], paged["denied"], paged["truncated"]),
                         (whole["total"], whole["allowed"], whole["denied"], False))
        self.assertEqual(paged["hours"], whole["hours"])

    def test_a_time_zone_that_makes_no_sense_is_ignored(self):
        self.assertEqual(len(self.overview("?tz=abc")["sign_ins"]["hours"]), 24)


class RefusedLogTest(SampleWorldCase):
    scenario = "nolog"

    def test_a_token_that_may_not_read_the_log_is_reported_as_such(self):
        model = self.overview()
        self.assertEqual(model["sign_ins"]["status"], "forbidden")
        self.assertEqual(model["sign_ins"]["total"], 0)
        self.assertFalse(any(service["counted"] for service in model["services"]))


class DoorSwitchTest(SampleWorldCase):
    def setUp(self):
        super().setUp()
        self.token = self.overview()["csrf"]
        WORLD.cloudflare.seen.clear()

    def switch(self, rule_key, group_id, token=None):
        return self.client.post("/ui/gate/access", json={"rule_key": rule_key, "group_id": group_id},
                                headers={"X-CSRFToken": self.token if token is None else token})

    def assert_refused(self, response, status, error):
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.get_json(), {"success": False, "error": error})
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_an_address_that_is_gone(self):
        self.assert_refused(self.switch("nowhere.example.com", "team"), 404, "not_found")

    def test_an_address_whose_container_has_stopped(self):
        self.assert_refused(self.switch("test.example.com", "family"), 409, "stopped")

    def test_a_door_that_does_not_exist(self):
        self.assert_refused(self.switch("open.example.com", "removed-group"), 404, "unknown_group")

    def test_a_door_without_rules(self):
        self.assert_refused(self.switch("open.example.com", "unfinished"), 409, "empty_group")

    def test_the_door_it_already_has_changes_nothing(self):
        for rule_key, group_id in (("grafana.example.com", "team"), ("open.example.com", "")):
            before = stored(rule_key)
            response = self.switch(rule_key, group_id)
            self.assertEqual((response.status_code, response.get_json()), (200, {"success": True, "changed": False}))
            self.assertEqual(stored(rule_key), before)
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_without_the_page_token_nothing_happens(self):
        before = stored("open.example.com")
        self.assertEqual(self.switch("open.example.com", "family", token="").status_code, 400)
        self.assertEqual(self.switch("open.example.com", "family", token="made-up").status_code, 400)
        self.assertEqual(stored("open.example.com"), before)
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_an_open_address_gets_a_door(self):
        response = self.switch("open.example.com", "family")
        self.assertEqual((response.status_code, response.get_json()), (200, {"success": True, "changed": True}))
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/access/apps")])
        after = stored("open.example.com")
        self.assertEqual((after["access_policy_type"], after["access_group_id"]), ("group", ["family"]))
        created = WORLD.cloudflare.apps[after["access_app_id"]]
        self.assertEqual((created["domain"], created["policies"]), ("open.example.com", ["pol-family"]))
        # Chosen here, so the container's labels no longer decide the door.
        self.assertTrue(after["access_policy_ui_override"])
        services = {service["id"]: service for service in self.overview()["services"]}
        self.assertEqual(services["open.example.com"]["door"], "g:family")
        self.assertFalse(services["open.example.com"]["unconfirmed"])

    def test_a_door_is_swapped_for_another(self):
        response = self.switch("grafana.example.com", "family")
        self.assertEqual(response.get_json(), {"success": True, "changed": True})
        self.assertEqual(WORLD.cloudflare.changes(), [("PUT", "/access/apps/app-grafana")])
        after = stored("grafana.example.com")
        self.assertEqual((after["access_group_id"], after["access_app_id"]), (["family"], "app-grafana"))
        self.assertEqual(WORLD.cloudflare.apps["app-grafana"]["policies"], ["pol-family"])

    def test_a_door_is_taken_away(self):
        response = self.switch("grafana.example.com", "")
        self.assertEqual(response.get_json(), {"success": True, "changed": True})
        self.assertEqual(WORLD.cloudflare.changes(), [("DELETE", "/access/apps/app-grafana")])
        self.assertNotIn("app-grafana", WORLD.cloudflare.apps)
        self.assertEqual(stored("grafana.example.com"), {"access_policy_type": None, "access_group_id": None,
                                                         "access_app_id": None, "access_policy_ui_override": True})

    def test_several_doors_on_one_address_are_replaced_by_the_chosen_one(self):
        self.assertEqual(self.switch("nas.example.com", "family").get_json(), {"success": True, "changed": True})
        self.assertEqual(stored("nas.example.com")["access_group_id"], ["family"])
        self.assertEqual(WORLD.cloudflare.apps["app-nas"]["policies"], ["pol-family"])

    def test_choosing_an_unconfirmed_door_again_sends_it_to_cloudflare(self):
        self.assertIsNone(stored("loose.example.com")["access_app_id"])
        response = self.switch("loose.example.com", "family")
        self.assertEqual(response.get_json(), {"success": True, "changed": True})
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/access/apps")])
        self.assertIn(stored("loose.example.com")["access_app_id"], WORLD.cloudflare.apps)

    def test_the_zone_wide_door_can_be_left_for_a_door_of_its_own(self):
        self.assertEqual(self.switch("shop.example.org", "team").get_json(), {"success": True, "changed": True})
        after = stored("shop.example.org")
        self.assertEqual((after["access_policy_type"], after["access_group_id"]), ("group", ["team"]))
        self.assertEqual(WORLD.cloudflare.apps[after["access_app_id"]]["domain"], "shop.example.org")

    def test_when_cloudflare_fails_nothing_is_recorded_as_changed(self):
        WORLD.cloudflare.fail_writes = True
        apps_before = dict(WORLD.cloudflare.apps)
        attempts = (("open.example.com", "family", [("POST", "/access/apps")]),
                    # DockFlare follows an update that failed with an attempt to create the application.
                    ("grafana.example.com", "family", [("PUT", "/access/apps/app-grafana"), ("POST", "/access/apps")]),
                    ("grafana.example.com", "", [("DELETE", "/access/apps/app-grafana")]))
        for rule_key, group_id, tried in attempts:
            before = stored(rule_key)
            WORLD.cloudflare.seen.clear()
            with self.assertLogs(level="WARNING"):
                response = self.switch(rule_key, group_id)
            self.assertEqual((response.status_code, response.get_json()),
                             (502, {"success": False, "error": "cloudflare"}))
            self.assertEqual(stored(rule_key), before)
            self.assertEqual(WORLD.cloudflare.changes(), tried)
        self.assertEqual(WORLD.cloudflare.apps, apps_before)

    def test_a_door_with_several_rules_is_sent_as_its_rules(self):
        # "Partners" cannot be one reusable policy, so its rules travel with the application.
        self.assertEqual(self.switch("open.example.com", "partners").get_json(), {"success": True, "changed": True})
        created = WORLD.cloudflare.apps[stored("open.example.com")["access_app_id"]]
        self.assertEqual([policy["decision"] for policy in created["policies"]], ["bypass", "allow", "deny", "deny"])


class PagesTest(unittest.TestCase):
    """The pages render in every scenario, and what is shown stays text."""

    def page(self, scenario, path="/"):
        WORLD.load(scenario)
        return WORLD.app.test_client().get(path)

    def test_the_dashboard_renders_in_every_scenario(self):
        for scenario in ("full", "doors", "nolog", "empty", "big", "hostile", "warp", "nodevices"):
            with self.subTest(scenario=scenario):
                response = self.page(scenario)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn('id="gate"', html)
                self.assertIn('id="gate-initial"', html)

    def test_the_page_itself_does_not_wait_for_the_sign_in_log(self):
        html = self.page("full").get_data(as_text=True)
        self.assertFalse([url for _method, url, _params in WORLD.cloudflare.seen if "/access/logs/" in url])
        first = json.loads(html_unescape(re.search(r'id="gate-initial">(.*?)</script>', html, re.S).group(1)))
        self.assertEqual(first["sign_ins"]["status"], "loading")
        self.assertEqual(first["totals"]["services"], 7)

    def test_names_that_carry_markup_arrive_as_text(self):
        html = self.page("hostile").get_data(as_text=True)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn('onerror="window.__injected', html)
        self.assertIn("window.__injected", html)  # it is on the page, escaped

    def test_the_other_pages_still_render(self):
        for path in ("/access-policies", "/settings", "/agents"):
            with self.subTest(path=path):
                response = self.page("full", path)
                self.assertEqual(response.status_code, 200, path)

    def test_the_settings_page_finds_the_stored_settings(self):
        # The sample world keeps its settings on disk like an install that is set up.
        response = self.page("full", "/api/v2/auth/settings")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["settings"], {"password_login_enabled": False})

    def test_a_fresh_install_has_nothing_stored(self):
        from app.web import config_loader
        WORLD.load("full")
        self.assertEqual(config_loader.load_encrypted_config()["tunnel_name"], "dockflare-tunnel")
        WORLD.load("setup")
        self.assertIsNone(config_loader.load_encrypted_config())
        self.assertEqual(WORLD.app.test_client().get("/").status_code, 302)


class SignInPageTest(unittest.TestCase):
    def setUp(self):
        WORLD.load("login")
        self.client = WORLD.app.test_client()

    def form_token(self):
        html = self.client.get("/login").get_data(as_text=True)
        return re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)

    def test_nothing_is_shown_before_signing_in(self):
        for path in ("/", "/ui/gate/overview", "/access-policies"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertTrue(response.headers["Location"].endswith("/login"), path)

    def test_a_door_cannot_be_changed_before_signing_in(self):
        before = stored("grafana.example.com")
        # The sign-in page hands out a page token, so only the missing sign-in stands in the way.
        response = self.client.post("/ui/gate/access", json={"rule_key": "grafana.example.com", "group_id": ""},
                                    headers={"X-CSRFToken": self.form_token()})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/login"))
        self.assertEqual(stored("grafana.example.com"), before)
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_the_sign_in_page_renders(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for field in ('name="username"', 'name="password"', 'name="csrf_token"'):
            self.assertIn(field, html)

    def test_a_wrong_password_stays_out_and_the_right_one_gets_in(self):
        wrong = self.client.post("/login", data={"username": sample.LOGIN_USERNAME, "password": "not this",
                                                 "csrf_token": self.form_token()})
        self.assertEqual(wrong.status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 302)

        right = self.client.post("/login", data={"username": sample.LOGIN_USERNAME,
                                                 "password": sample.LOGIN_PASSWORD,
                                                 "csrf_token": self.form_token()})
        self.assertEqual(right.status_code, 302)
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/ui/gate/overview").status_code, 200)


if __name__ == "__main__":
    unittest.main()
