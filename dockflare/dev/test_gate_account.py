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
# dockflare/dev/test_gate_account.py
"""Tests for the gate's view of the whole Cloudflare account.

What was made at Cloudflare outside DockFlare is read (only read) and drawn
next to DockFlare's own: tunnels on other machines, the names that point at
them, the Access applications in front and the private networks behind a
WARP Connector. The account is the invented one of sample_account.py.

    python -m unittest discover -s dockflare/dev
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position
import sample_account  # noqa: E402  pylint: disable=wrong-import-position

WORLD = sample.install(quiet=True)

from app import config  # noqa: E402  pylint: disable=wrong-import-position
from app.core import account_gate, account_inventory, gate_overview  # noqa: E402  pylint: disable=wrong-import-position


def email(value):
    return {"email": {"email": value}}


def network(value):
    return {"ip": {"ip": value}}


class NamesAndPathsTest(unittest.TestCase):
    def test_an_application_wildcard_stands_for_one_label_only(self):
        self.assertTrue(account_gate.host_fits("*.example.org", "photos.example.org"))
        self.assertFalse(account_gate.host_fits("*.example.org", "example.org"))
        self.assertFalse(account_gate.host_fits("*.example.org", "a.b.example.org"))
        self.assertTrue(account_gate.host_fits("*.*.example.org", "a.b.example.org"))
        self.assertTrue(account_gate.host_fits("app-*.example.org", "app-1.example.org"))
        self.assertFalse(account_gate.host_fits("photos.example.org", "notes.example.org"))
        self.assertFalse(account_gate.host_fits("", "example.org"))

    def test_a_tunnel_wildcard_stands_for_everything_below_the_domain(self):
        self.assertTrue(account_gate.rule_fits("*.example.org", "a.b.example.org"))
        self.assertTrue(account_gate.rule_fits("*.example.org", "a.example.org"))
        self.assertFalse(account_gate.rule_fits("*.example.org", "example.org"))
        self.assertFalse(account_gate.rule_fits("*.example.org", "badexample.org"))
        self.assertTrue(account_gate.rule_fits("a.example.org", "A.example.org"))

    def test_an_address_is_split_into_name_and_path_and_the_path_keeps_its_case(self):
        self.assertEqual(account_gate.split_address("Books.Example.org/Hooks/Abc/"), ("books.example.org", "/Hooks/Abc"))
        self.assertEqual(account_gate.split_address("*.example.org"), ("*.example.org", ""))
        self.assertEqual(account_gate.split_address(None), ("", ""))

    def test_a_key_in_a_path_is_hidden_and_ordinary_words_are_kept(self):
        self.assertEqual(account_gate.mask_path("/hooks/%s/incoming" % sample_account.HOOK_KEY), "/hooks/\u2026/incoming")
        self.assertEqual(account_gate.mask_path("/realms/demo/protocol/openid-connect"),
                         "/realms/demo/protocol/openid-connect")
        self.assertEqual(account_gate.mask_path(""), "")

    def test_the_first_tunnel_rule_that_fits_answers(self):
        rules = [
            {"hostname": "files.example.org", "path": "^/public/.*", "service": "http://files:8080"},
            {"hostname": "files.example.org", "path": "", "service": "http_status:404"},
            {"hostname": "*.example.org", "path": "", "service": "http://rest:80"},
            {"hostname": "broken.example.org", "path": "(", "service": "http://never:80"},
        ]
        self.assertEqual(account_gate.pick_rule(rules, "files.example.org", "/public/a")["service"], "http://files:8080")
        self.assertEqual(account_gate.pick_rule(rules, "files.example.org", "/")["service"], "http_status:404")
        self.assertEqual(account_gate.pick_rule(rules, "other.example.org", "/")["service"], "http://rest:80")
        self.assertIsNone(account_gate.pick_rule(rules[:2], "other.example.org", "/"))
        # A path that is not a valid pattern never matches, and does not stop the reading.
        self.assertEqual(account_gate.pick_rule(rules[3:] + rules[2:3], "broken.example.org", "/")["service"], "http://rest:80")

    def test_a_name_whose_front_page_is_an_error_but_has_a_folder_that_leads_in_is_shown_by_that_folder(self):
        rules = [
            {"hostname": "files.example.org", "path": "^/public/.*", "service": "http://files:8080"},
            {"hostname": "files.example.org", "path": "", "service": "http_status:404"},
        ]
        rule, partial = account_gate.landing_rule(rules, "files.example.org")
        self.assertEqual((rule["service"], partial), ("http://files:8080", True))
        rule, partial = account_gate.landing_rule(rules[1:], "files.example.org")
        self.assertEqual((rule["service"], partial), ("http_status:404", False))
        self.assertEqual(account_gate.landing_rule(rules, "other.example.org"), (None, False))

    def test_the_most_exact_application_decides(self):
        apps = [
            {"id": "wild", "domains": ["*.example.org"]},
            {"id": "books", "domains": ["books.example.org"]},
            {"id": "hook", "domains": ["books.example.org/hooks/abc"]},
        ]
        def decides(host, path):
            app, address, exact = account_gate.app_for(apps, host, path)
            return (app["id"] if app else None), address, exact
        self.assertEqual(decides("books.example.org", ""), ("books", "books.example.org", True))
        self.assertEqual(decides("books.example.org", "/hooks/abc/x"), ("hook", "books.example.org/hooks/abc", True))
        self.assertEqual(decides("photos.example.org", ""), ("wild", "*.example.org", False))
        self.assertEqual(decides("example.org", ""), (None, "", False))


class DescribeTest(unittest.TestCase):
    def test_a_rule_that_lets_chosen_networks_through_without_sign_in_is_not_open(self):
        described = gate_overview.describe_policies(
            [{"decision": "bypass", "include": [network("203.0.113.0/24"), network("198.51.100.0/24")]}], {}, None)
        self.assertTrue(described["limited"])
        self.assertFalse(described["public"])
        self.assertEqual(described["checks"]["where"],
                         {"mode": "networks", "countries": [], "networks": ["198.51.100.0/24", "203.0.113.0/24"]})
        self.assertIsNone(described["checks"]["who"])
        self.assertEqual(described["ip_bypass"], [])

    def test_a_rule_that_lets_everyone_through_is_public(self):
        described = gate_overview.describe_policies([{"decision": "bypass", "include": [{"everyone": {}}]}], {}, None)
        self.assertTrue(described["public"])
        self.assertFalse(described["limited"])

    def test_rules_that_do_not_ask_the_same_are_marked_as_the_short_version(self):
        same = [{"decision": "allow", "include": [email("a@example.com")]},
                {"decision": "allow", "include": [email("b@example.com")]}]
        uneven = [{"decision": "allow", "include": [email("a@example.com")],
                   "require": [{"device_posture": {"integration_uid": "chk"}}]},
                  {"decision": "allow", "include": [{"email_domain": {"domain": "example.com"}}],
                   "require": [network("203.0.113.7/32")]}]
        self.assertFalse(gate_overview.describe_policies(same, {}, None)["varies"])
        described = gate_overview.describe_policies(uneven, {}, None)
        self.assertTrue(described["varies"])
        self.assertEqual(described["checks"]["list"], {"emails": ["a@example.com"], "domains": ["example.com"], "everyone": False})

    def test_the_where_check_names_no_networks_when_there_are_none(self):
        described = gate_overview.describe_policies(
            [{"decision": "allow", "include": [email("a@example.com")],
              "require": [{"geo": {"country_code": "DK"}}]}], {}, None)
        self.assertEqual(described["checks"]["where"], {"mode": "only", "countries": ["DK"]})

    def test_every_rule_is_put_in_words_term_by_term(self):
        lines = gate_overview.policy_lines([
            {"name": "A", "decision": "allow", "include": [email("a@example.com")],
             "require": [{"device_posture": {"integration_uid": "chk"}}], "reusable": True},
            {"decision": "non_identity", "include": [{"service_token": {"token_id": "t1"}}, {"any_valid_service_token": {}}]},
            {"decision": "bypass", "include": [network("203.0.113.0/24"), {"geo": {"country_code": "DK"}}],
             "exclude": [{"everyone": {}}]},
            {"decision": "allow", "include": [{"email_domain": {"domain": "example.com"}}, {"group": {"id": "g1"}}],
             "require": [{"login_method": {"id": "idp1"}}]},
        ], {"idp1": {"name": "Google", "type": "google"}}, {"chk": {"name": "Gateway"}}, {"t1": {"name": "backup-job"}})
        self.assertEqual(lines[0], {"name": "A", "decision": "allow", "shared": True, "exclude": [],
                                    "include": [{"t": "email", "v": "a@example.com"}],
                                    "require": [{"t": "device", "v": "Gateway"}]})
        self.assertEqual(lines[1]["include"], [{"t": "token", "v": "backup-job"}, {"t": "any_token", "v": ""}])
        self.assertEqual(lines[2]["include"], [{"t": "network", "v": "203.0.113.0/24"}, {"t": "country", "v": "DK"}])
        self.assertEqual(lines[2]["exclude"], [{"t": "everyone", "v": ""}])
        self.assertEqual(lines[3]["include"], [{"t": "domain", "v": "example.com"}, {"t": "other", "v": "group"}])
        self.assertEqual(lines[3]["require"], [{"t": "method", "v": "Google"}])

    def test_a_stop_at_a_door_that_only_asks_for_the_network_is_put_down_to_the_network(self):
        door = {"kind": "auth", "checks": {"where": {"mode": "networks", "countries": [], "networks": ["203.0.113.0/24"]},
                                           "who": {"any": True, "methods": []},
                                           "list": {"emails": ["a@example.com"], "domains": [], "everyone": False},
                                           "device": None}}
        event = {"allowed": False, "email": "a@example.com", "connection": "google", "country": ""}
        self.assertEqual(gate_overview.infer_stop_reason(event, door), "network")


class AccountCase(unittest.TestCase):
    scenario = "account"

    def setUp(self):
        WORLD.load(self.scenario)
        self.client = WORLD.app.test_client()

    def overview(self):
        response = self.client.get("/ui/gate/overview")
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def by_id(self, model=None):
        return {service["id"]: service for service in (model or self.overview())["services"]}

    def doors(self, model):
        return {door["id"]: door for door in model["doors"]}


class ReaderTest(AccountCase):
    def test_the_account_is_only_ever_read(self):
        inventory = account_inventory.get_inventory()
        self.assertEqual(inventory["status"], "ok")
        self.assertEqual(set(inventory["parts"].values()), {"ok"})
        self.assertEqual(WORLD.cloudflare.changes(), [])
        self.assertEqual({method for method, _url, _params in WORLD.cloudflare.seen}, {"GET"})

    def test_it_holds_every_tunnel_with_its_public_hostnames(self):
        tunnels = {tunnel["name"]: tunnel for tunnel in account_inventory.get_inventory()["tunnels"]}
        self.assertEqual(sorted(tunnels), ["dockflare-tunnel", "nas-tunnel", "office-tunnel", "spare-tunnel"])
        nas = tunnels["nas-tunnel"]
        self.assertEqual((nas["state"], nas["connections"], nas["colos"], nas["config"]),
                         ("healthy", 4, ["arn02", "cph01"], "ok"))
        self.assertEqual(nas["catch_all"], "http_status:404")
        self.assertEqual([rule["hostname"] for rule in nas["ingress"]][:2], ["photos.example.org", "notes.example.org"])
        self.assertTrue(next(rule for rule in nas["ingress"] if rule["hostname"] == "backup.example.org")["guarded"])
        self.assertEqual(tunnels["office-tunnel"]["state"], "down")
        # A tunnel that is run from a file on its own machine keeps nothing at Cloudflare.
        self.assertEqual(tunnels["spare-tunnel"]["config"], "local")

    def test_it_keeps_no_secret_of_a_service_token_or_a_sign_in_method(self):
        inventory = account_inventory.get_inventory()
        self.assertEqual(inventory["tokens"]["tok-backup-0001"]["name"], "backup-job")
        self.assertEqual(sorted(inventory["tokens"]["tok-backup-0001"]), ["client_id", "expires_at", "last_seen", "name"])
        self.assertEqual(inventory["idps"][sample.IDP_GOOGLE], {"name": "Google", "type": "google"})

    def test_the_answer_is_reused_until_it_is_forgotten(self):
        account_inventory.get_inventory()
        asked = len(WORLD.cloudflare.seen)
        account_inventory.get_inventory()
        self.assertEqual(len(WORLD.cloudflare.seen), asked)
        account_inventory.forget_cached()
        account_inventory.get_inventory()
        self.assertGreater(len(WORLD.cloudflare.seen), asked)

    def test_nothing_is_asked_when_only_what_is_known_already_is_wanted(self):
        self.assertEqual(account_inventory.get_inventory(cached_only=True)["status"], "loading")
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_a_token_that_may_not_read_tunnels_says_so(self):
        WORLD.cloudflare.refused = {"tunnels"}
        inventory = account_inventory.get_inventory()
        self.assertEqual(inventory["status"], "forbidden")
        model = self.overview()
        self.assertEqual(model["account"]["status"], "forbidden")
        # DockFlare's own things are still there.
        self.assertIn("grafana.example.com", self.by_id(model))
        self.assertFalse([service for service in model["services"] if service.get("source") == "cloudflare"])

    def test_each_part_that_may_not_be_read_is_named(self):
        WORLD.cloudflare.refused = {"tokens", "routes", "profiles"}
        parts = account_inventory.get_inventory()["parts"]
        self.assertEqual({part for part, status in parts.items() if status != "ok"}, {"tokens", "routes", "profiles"})
        model = self.overview()
        self.assertEqual(model["account"]["status"], "ok")
        self.assertEqual(model["account"]["parts"]["tokens"], "forbidden")
        self.assertEqual(model["totals"]["networks"], 0)
        # A key that cannot be looked up is still shown as a key, without a name.
        books = self.by_id(model)["cf:books.example.org"]
        self.assertEqual([(key["name"], key["known"]) for key in books["machines"]], [("", False)])


class AddressesTest(AccountCase):
    def test_every_name_is_followed_to_where_it_leads(self):
        services = self.by_id()
        states = {key[3:]: service["state"] for key, service in services.items() if key.startswith("cf:")}
        self.assertEqual(states, {
            "photos.example.org": "ok", "notes.example.org": "ok", "books.example.org": "ok",
            "album.example.org": "ok",
            "books.example.org/hooks/\u2026/incoming": "ok", "backup.example.org": "ok", "files.example.org": "ok",
            "intranet.example.org": "down", "lab.example.org": "gone", "example.org": "no_rule",
            "status.example.org": "worker", "shop.example.org": "origin",
        })
        photos = services["cf:photos.example.org"]
        self.assertEqual((photos["source"], photos["kind"], photos["status"], photos["tag"]),
                         ("cloudflare", "public", "running", "photos"))
        self.assertEqual((photos["target"], photos["tunnel"], photos["url"]),
                         ("http://photos:2342", "nas-tunnel", "https://photos.example.org"))
        self.assertEqual(photos["via"]["kind"], "tunnel")
        self.assertEqual((photos["via"]["state"], photos["via"]["connections"], photos["via"]["versions"]),
                         ("healthy", 4, ["2026.3.0"]))

    def test_what_does_not_answer_is_marked_as_stopped_with_the_reason(self):
        services = self.by_id()
        for key in ("cf:intranet.example.org", "cf:lab.example.org", "cf:example.org"):
            self.assertEqual(services[key]["status"], "stopped", key)
        self.assertEqual(services["cf:lab.example.org"]["via"], {"kind": "tunnel", "name": "old-lab", "state": "deleted"})
        self.assertEqual(services["cf:example.org"]["tag"], "example")
        self.assertEqual(services["cf:status.example.org"]["via"], {"kind": "worker", "name": "status-page"})
        self.assertEqual(services["cf:shop.example.org"]["target"], "198.51.100.20")

    def test_a_name_with_only_one_folder_that_leads_in_says_so(self):
        files = self.by_id()["cf:files.example.org"]
        self.assertTrue(files["partial"])
        self.assertEqual(files["target"], "http://files:8080")

    def test_dockflares_own_addresses_are_not_listed_a_second_time(self):
        services = self.by_id()
        self.assertIn("grafana.example.com", services)
        self.assertNotIn("cf:grafana.example.com", services)
        self.assertEqual(services["grafana.example.com"]["source"], "docker")

    def test_names_that_do_not_go_through_cloudflare_are_listed_apart(self):
        account = self.overview()["account"]
        self.assertEqual(account["outside"], [
            {"name": "mail.example.org", "to": "198.51.100.25", "apps": ["Webmail"]},
            {"name": "vpn.example.org", "to": "198.51.100.30", "apps": []},
        ])
        self.assertNotIn("cf:mail.example.org", self.by_id())

    def test_leftovers_are_noted(self):
        notes = self.overview()["account"]["notes"]
        self.assertEqual(notes, [
            {"kind": "unused_rule", "address": "mail.example.org", "tunnel": "office-tunnel"},
            {"kind": "no_dns", "address": "wiki-old.example.org", "tunnel": "nas-tunnel"},
            {"kind": "app_without_name", "address": "retired.example.org", "app": "Old wiki"},
            {"kind": "token_expired", "token": "old-script", "addresses": ["books.example.org"]},
        ])

    def test_every_tunnel_is_listed_with_what_it_carries(self):
        tunnels = {tunnel["name"]: tunnel for tunnel in self.overview()["account"]["tunnels"]}
        self.assertEqual(sorted(tunnels), ["dockflare-tunnel", "home-connector", "nas-tunnel", "office-tunnel", "spare-tunnel"])
        self.assertEqual((tunnels["nas-tunnel"]["state"], tunnels["nas-tunnel"]["addresses"]), ("healthy", 7))
        self.assertEqual((tunnels["home-connector"]["kind"], tunnels["home-connector"]["routes"]), ("warp_connector", 1))
        # A WARP Connector reports no cloudflared version.
        self.assertEqual(tunnels["home-connector"]["versions"], [])
        self.assertEqual(tunnels["office-tunnel"]["state"], "down")
        self.assertIsNotNone(tunnels["office-tunnel"]["last_seen"])
        self.assertEqual(tunnels["spare-tunnel"]["state"], "inactive")

    def test_a_key_in_an_address_never_reaches_the_page(self):
        raw = json.dumps(self.overview())
        self.assertNotIn(sample_account.HOOK_KEY, raw)
        self.assertNotIn(sample_account.HOOK_KEY[:12], raw)
        page = self.client.get("/").get_data(as_text=True)
        self.assertNotIn(sample_account.HOOK_KEY, page)
        hook = self.by_id()["cf:books.example.org/hooks/\u2026/incoming"]
        self.assertEqual((hook["address"], hook["path"]), ("books.example.org/hooks/\u2026/incoming", "/hooks/\u2026/incoming"))
        # An address with a hidden part has no link to open: it would not lead there.
        self.assertFalse(hook["url"])


class DoorsTest(AccountCase):
    def test_addresses_without_an_application_of_their_own_stand_behind_the_wildcard_one(self):
        model = self.overview()
        services, doors = self.by_id(model), self.doors(model)
        door = doors[services["cf:photos.example.org"]["door"]]
        self.assertEqual((door["kind"], door["source"], door["name"], door["apps"], door["editable"]),
                         ("auth", "cloudflare", "Owner only", ["Everything on example.org"], False))
        self.assertEqual(sorted(door["services"]), ["cf:lab.example.org", "cf:photos.example.org"])
        self.assertEqual(door["checks"]["list"], {"emails": ["mig@example.com"], "domains": [], "everyone": False})
        self.assertEqual(services["cf:photos.example.org"]["app"],
                         {"name": "Everything on example.org", "wildcard": True, "address": "*.example.org"})
        # The bare domain is not covered by a wildcard: nothing stands in front of it.
        self.assertEqual(services["cf:example.org"]["door"], "open")
        self.assertIsNone(services["cf:example.org"]["app"])

    def test_a_part_of_an_address_can_have_a_door_of_its_own(self):
        model = self.overview()
        services, doors = self.by_id(model), self.doors(model)
        books = services["cf:books.example.org"]
        hook = services["cf:books.example.org/hooks/\u2026/incoming"]
        self.assertEqual(books["paths"], [{"path": "/hooks/\u2026/incoming", "door": hook["door"], "id": hook["id"]}])
        self.assertNotEqual(books["door"], hook["door"])
        door = doors[hook["door"]]
        self.assertEqual((door["kind"], door["name"]), ("networks", "Webhook sender networks"))
        self.assertEqual(door["checks"]["where"]["networks"], ["198.51.100.0/24", "203.0.113.0/24"])
        self.assertEqual(model["totals"]["limited"], 1)

    def test_the_kinds_of_door_made_at_cloudflare(self):
        model = self.overview()
        services, doors = self.by_id(model), self.doors(model)
        kind = lambda key: doors[services[key]["door"]]["kind"]
        self.assertEqual(kind("cf:status.example.org"), "public")
        self.assertEqual(kind("cf:backup.example.org"), "closed")
        self.assertEqual(kind("cf:books.example.org"), "auth")
        intranet = doors[services["cf:intranet.example.org"]["door"]]
        self.assertTrue(intranet["varies"])
        self.assertEqual(intranet["name"], "")
        self.assertEqual(model["totals"]["closed"], 1)
        # DockFlare's own doors come first within a kind, then the ones made at Cloudflare.
        auth = [door.get("source") == "cloudflare" for door in model["doors"] if door["kind"] == "auth"]
        self.assertEqual(auth, sorted(auth))

    def test_the_rules_of_an_address_are_spelled_out_in_order(self):
        services = self.by_id()
        self.assertEqual(services["cf:books.example.org"]["rules"], [
            {"name": "Readers", "decision": "allow", "shared": False, "require": [], "exclude": [],
             "include": [{"t": "email", "v": "anna@example.com"}, {"t": "email", "v": "jonas@example.org"}],
             "i": 0, "people": True, "kept": "", "used": 0, "twins": 0, "twins_out": 0},
            {"name": "Import script", "decision": "non_identity", "shared": False, "require": [], "exclude": [],
             "include": [{"t": "token", "v": "old-script"}], "i": 1, "people": False, "kept": "", "used": 0,
             "twins": 0, "twins_out": 0},
        ])
        intranet = services["cf:intranet.example.org"]["rules"]
        self.assertEqual([rule["name"] for rule in intranet],
                         ["Owner on an own device", "Staff from the office", "Partner with a code"])
        self.assertEqual(intranet[0]["require"], [{"t": "device", "v": "DockFlare: enrolled device"}])
        self.assertEqual(intranet[1]["require"], [{"t": "network", "v": "203.0.113.7/32"}])
        self.assertEqual(intranet[2]["require"], [{"t": "pin", "v": "One-time PIN login"}])
        self.assertTrue(services["cf:photos.example.org"]["rules"][0]["shared"])
        self.assertNotIn("policies", services["cf:books.example.org"])

    def test_keys_that_let_a_program_in_are_named_and_a_run_out_one_is_marked(self):
        services = self.by_id()
        old = services["cf:books.example.org"]["machines"]
        self.assertEqual([(key["name"], key["expired"], key["known"]) for key in old], [("old-script", True, True)])
        good = services["cf:backup.example.org"]["machines"]
        self.assertEqual([(key["name"], key["expired"], key["known"]) for key in good], [("backup-job", False, True)])
        self.assertTrue(services["cf:backup.example.org"]["guarded"])
        self.assertFalse(services["cf:books.example.org"]["guarded"])

    def test_when_applications_cannot_be_read_the_doors_are_said_to_be_unknown(self):
        WORLD.cloudflare.refused = {"apps"}
        model = self.overview()
        services, doors = self.by_id(model), self.doors(model)
        self.assertEqual(services["cf:photos.example.org"]["door"], "cf:unread")
        self.assertEqual((doors["cf:unread"]["kind"], doors["cf:unread"]["policy_type"]), ("custom", "unread"))
        self.assertEqual(model["account"]["parts"]["apps"], "forbidden")

    def test_when_dns_cannot_be_read_the_tunnels_own_hostnames_are_shown(self):
        WORLD.cloudflare.refused = {"dns"}
        model = self.overview()
        services = self.by_id(model)
        self.assertEqual(services["cf:photos.example.org"]["state"], "ok")
        # Without DNS nothing can be said about names that point elsewhere or nowhere.
        self.assertNotIn("cf:lab.example.org", services)
        self.assertEqual([note["kind"] for note in model["account"]["notes"]], ["token_expired"])
        self.assertEqual(model["account"]["outside"], [])


class NetworksTest(AccountCase):
    def test_a_private_network_stands_behind_the_devices_door(self):
        model = self.overview()
        home = self.by_id(model)["net:" + sample_account.HOME_ROUTE]
        self.assertEqual((home["kind"], home["source"], home["door"], home["status"], home["address"]),
                         ("network", "cloudflare", "devices", "running", sample_account.HOME_NETWORK))
        self.assertEqual((home["route"]["via"], home["route"]["via_kind"], home["route"]["via_state"]),
                         ("home-connector", "warp_connector", "healthy"))
        self.assertEqual(model["totals"]["networks"], 1)
        self.assertIn(home["id"], self.doors(model)["devices"]["services"])
        # DockFlare's own routes to shared containers are not networks of the account.
        self.assertEqual([service["id"] for service in model["services"] if service["kind"] == "network"], [home["id"]])

    def test_each_device_profile_says_whether_it_carries_the_network(self):
        profiles = self.by_id()["net:" + sample_account.HOME_ROUTE]["route"]["profiles"]
        self.assertEqual([(p["name"], p["default"], p["state"], p["mode"], p["shadowed"]) for p in profiles], [
            ("Laptops", False, "ok", "exclude", False),
            ("Phones", False, "change", "include", False),
            ("Old phones", False, "change", "exclude", True),
            ("", True, "change", "exclude", False),
        ])
        self.assertEqual(profiles[1]["add"], [sample_account.HOME_NETWORK])
        self.assertEqual(profiles[3]["remove"], ["192.168.0.0/16"])
        self.assertNotIn(sample_account.HOME_NETWORK, profiles[3]["add"])

    def test_a_network_whose_connector_is_down_is_marked(self):
        WORLD.cloudflare.connectors[0].update(status="down", connections=[])
        home = self.by_id()["net:" + sample_account.HOME_ROUTE]
        self.assertEqual((home["status"], home["route"]["via_state"]), ("stopped", "down"))

    def test_who_may_enrol_a_device_is_read_from_the_enrolment_rules(self):
        self.assertEqual(self.overview()["warp"]["enrol"], {"emails": [], "domains": ["example.com"], "everyone": False})


class SignInsTest(AccountCase):
    def test_sign_ins_are_counted_on_addresses_made_at_cloudflare_too(self):
        model = self.overview()
        services = self.by_id(model)
        self.assertEqual(model["sign_ins"]["unmatched"], 0)
        self.assertEqual((services["cf:books.example.org"]["allowed"], services["cf:books.example.org"]["denied"]), (2, 1))
        # Signed in through the wildcard application, counted on the address that was asked for.
        self.assertEqual(services["cf:photos.example.org"]["allowed"], 1)
        self.assertEqual(services["cf:notes.example.org"]["allowed"], 0)

    def test_a_program_that_came_with_a_key_is_shown_by_the_name_of_the_key(self):
        model = self.overview()
        machine = [event for event in model["sign_ins"]["recent"] if event.get("machine")]
        self.assertEqual([(event["who"], event["service"], event["allowed"]) for event in machine],
                         [("backup-job", "cf:backup.example.org", True)])
        self.assertNotIn(sample_account.TOKEN_BACKUP["client_id"], json.dumps(model))


class OtherScenariosTest(unittest.TestCase):
    def test_an_account_with_only_dockflares_own_things_adds_nothing_to_the_picture(self):
        for scenario in ("full", "doors", "warp", "big"):
            WORLD.load(scenario)
            model = WORLD.app.test_client().get("/ui/gate/overview").get_json()
            self.assertEqual(model["account"]["status"], "ok", scenario)
            self.assertEqual([tunnel["name"] for tunnel in model["account"]["tunnels"]], ["dockflare-tunnel"], scenario)
            self.assertEqual((model["account"]["outside"], model["account"]["notes"]), ([], []), scenario)
            self.assertFalse([s for s in model["services"] if s.get("source") == "cloudflare"], scenario)
            self.assertEqual((model["totals"]["limited"], model["totals"]["closed"], model["totals"]["networks"]),
                             (0, 0, 0), scenario)

    def test_without_a_token_nothing_is_asked(self):
        WORLD.load("full")
        with mock.patch.object(config, "CF_API_TOKEN", None):
            self.assertEqual(account_inventory.get_inventory()["status"], "unconfigured")
        self.assertEqual(WORLD.cloudflare.seen, [])


if __name__ == "__main__":
    unittest.main()
