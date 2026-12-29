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
# dockflare/dev/test_gate_control.py
"""Tests for changing, from the gate, what was made at Cloudflare outside DockFlare.

An address can be put behind another door, people can be added to the list of
a rule or taken off it, and the last change can be taken back. The account is
the invented one of sample_account.py, and "Cloudflare" is the stand-in of
sample.py: it keeps what it is sent, and it refuses what Cloudflare refuses.

    python -m unittest discover -s dockflare/dev
"""
import copy
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position
import sample_account  # noqa: E402  pylint: disable=wrong-import-position

WORLD = sample.install(quiet=True)

from app.core import account_control, account_gate, account_inventory, state_manager  # noqa: E402  pylint: disable=wrong-import-position

APPS = "/access/apps"


def email(value):
    return {"email": {"email": value}}


class ControlCase(unittest.TestCase):
    def setUp(self):
        WORLD.load("account")
        self.client = WORLD.app.test_client()
        self.model = self.overview()
        self.token = self.model["csrf"]
        WORLD.cloudflare.seen.clear()
        WORLD.cloudflare.sent.clear()

    def overview(self):
        response = self.client.get("/ui/gate/overview")
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def service(self, service_id, model=None):
        return next(item for item in (model or self.overview())["services"] if item["id"] == service_id)

    def door(self, name, model=None):
        """The id of the door made at Cloudflare that has this name."""
        return next(door["id"] for door in (model or self.model)["doors"]
                    if door.get("source") == "cloudflare" and door["name"] == name)

    def door_of(self, service_id, model=None):
        return self.service(service_id, model)["door"]

    def post(self, path, body, token=None):
        return self.client.post(path, json=body, headers={"X-CSRFToken": self.token if token is None else token})

    def switch(self, service_id, door_id, stamp=None):
        stamp = self.service(service_id, self.model)["control"]["stamp"] if stamp is None else stamp
        return self.post("/ui/gate/account/door", {"service": service_id, "door": door_id, "stamp": stamp})

    def edit(self, service_id, rule, add=(), remove=(), scope="address", stamp=None):
        stamp = self.service(service_id, self.model)["control"]["stamp"] if stamp is None else stamp
        return self.post("/ui/gate/account/list", {"service": service_id, "stamp": stamp, "rule": rule,
                                                   "add": list(add), "remove": list(remove), "scope": scope})

    def undo(self, change=None):
        if change is None:
            change = self.overview()["account"]["change"]["id"]
        return self.post("/ui/gate/account/undo", {"change": change})

    def sent(self):
        """The changes asked of Cloudflare: (method, path below the account)."""
        return [(method, path) for method, path, _body in WORLD.cloudflare.sent]

    def body(self, place=0):
        return WORLD.cloudflare.sent[place][2]

    def app(self, app_id):
        return WORLD.cloudflare.apps[app_id]

    def assert_refused(self, response, status, error, **more):
        self.assertEqual(response.status_code, status, response.get_json())
        self.assertEqual(response.get_json(), dict({"success": False, "error": error}, **more))

    def assert_nothing_sent(self):
        self.assertEqual(self.sent(), [])


class WhatCanBeChangedTest(ControlCase):
    def test_every_address_says_what_the_gate_can_do_about_its_door(self):
        notes = self.service("cf:notes.example.org", self.model)["control"]
        self.assertEqual((notes["mode"], notes["form"], notes["why"], notes["lists"], notes["shares"]),
                         ("own", "own", "", True, []))
        self.assertTrue(notes["stamp"])
        # No application of its own: the wildcard one decides, and a change makes one for the address.
        self.assertEqual(self.service("cf:photos.example.org", self.model)["control"]["mode"], "new")
        # Nothing stands in front of the bare domain: there is no list to change.
        bare = self.service("cf:example.org", self.model)["control"]
        self.assertEqual((bare["mode"], bare["lists"]), ("new", False))
        self.assertEqual(self.service("cf:album.example.org", self.model)["control"]["form"], "reusable")
        # One application stands in front of two addresses: they change together.
        self.assertEqual(self.service("cf:files.example.org", self.model)["control"]["shares"], ["shop.example.org"])

    def test_what_dockflare_made_itself_and_private_networks_have_no_such_control(self):
        for service in self.model["services"]:
            if service.get("source") != "cloudflare" or service["kind"] != "public":
                self.assertNotIn("control", service, service["id"])

    def test_a_door_says_whether_another_address_can_be_put_behind_it(self):
        copies = {door["name"] or door["id"]: door["copy"] for door in self.model["doors"]
                  if door.get("source") == "cloudflare"}
        self.assertEqual(copies["Readers"], "own")
        self.assertEqual(copies["Owner only"], "reusable")
        self.assertEqual(copies["Household"], "reusable")
        self.assertEqual(copies["Everyone"], "own")
        # Behind this one only a program with a key gets in: there is nothing for a person to copy.
        closed = self.door_of("cf:backup.example.org", self.model)
        self.assertEqual(copies[closed], "")

    def test_a_rule_says_whether_its_list_can_be_changed_and_who_shares_it(self):
        books = self.service("cf:books.example.org", self.model)["rules"]
        self.assertEqual([(rule["i"], rule["people"]) for rule in books], [(0, True), (1, False)])
        # The same rule stands in two applications behind one door.
        self.assertEqual(self.service("cf:notes.example.org", self.model)["rules"][0]["twins"], 1)
        # A shared rule: two applications use it.
        shared = self.service("cf:photos.example.org", self.model)["rules"][0]
        self.assertEqual((shared["shared"], shared["used"], shared["people"]), (True, 2, True))
        # A rule that lets everyone in names nobody.
        self.assertFalse(self.service("cf:status.example.org", self.model)["rules"][0]["people"])

    def test_the_page_never_gets_the_path_as_it_is_written_or_the_id_of_an_application(self):
        for service in self.model["services"]:
            self.assertNotIn("real_path", service)
            self.assertNotIn("app_id", service)
            self.assertNotIn("policies", service)
        for door in self.model["doors"]:
            for key in ("model", "marks", "app_ids", "members", "policies"):
                self.assertNotIn(key, door)

    def test_when_the_gate_can_do_nothing_it_says_why(self):
        app = {"id": "a", "type": "self_hosted", "extra": [], "policies": [{"id": "p", "decision": "allow"}]}
        self.assertEqual(account_gate.control_of(app, True, "a.example.org")["mode"], "own")
        self.assertEqual(account_gate.control_of(app, True, "*.example.org")["why"], "wildcard")
        self.assertEqual(account_gate.control_of(app, True, "a.example.org", known=False)["why"], "unread")
        self.assertEqual(account_gate.control_of(dict(app, type="ssh"), True, "a.example.org")["why"], "kind")
        self.assertEqual(account_gate.control_of(dict(app, extra=["scim_config"]), True, "a.example.org")["why"],
                         "settings")
        mixed = dict(app, policies=[{"id": "p", "decision": "allow"}, {"id": "q", "decision": "allow", "reusable": True}])
        self.assertEqual(account_gate.control_of(mixed, True, "a.example.org")["why"], "mixed")
        blocks = dict(app, policies=[{"id": "p", "decision": "deny"}, {"id": "q", "decision": "allow"}])
        self.assertEqual(account_gate.control_of(blocks, True, "a.example.org")["why"], "blocks")
        # Only a wildcard covers the address, or nothing at all: an application is made for it.
        self.assertEqual(account_gate.control_of(app, False, "a.example.org")["mode"], "new")
        self.assertEqual(account_gate.control_of(None, False, "a.example.org")["mode"], "new")
        # Only a whole name gets an application made for it. A part with one of its own is changed like any other.
        part = account_gate.control_of(app, False, "a.example.org", path="/admin")
        self.assertEqual((part["mode"], part["why"], part["lists"]), ("", "path", True))
        self.assertEqual(account_gate.control_of(None, False, "a.example.org", path="/admin")["why"], "path")
        self.assertEqual(account_gate.control_of(app, True, "a.example.org", path="/admin")["mode"], "own")

    def test_settings_the_gate_does_not_know_are_noticed(self):
        row = {"id": "a", "type": "self_hosted", "domain": "a.example.org", "name": "A", "tags": [],
               "policies": [{"id": "p", "decision": "allow", "include": [email("a@example.org")], "precedence": 1}]}
        self.assertEqual(account_inventory.normalise_app(row)["extra"], [])
        self.assertEqual(account_inventory.normalise_app(dict(row, scim_config={"enabled": True}))["extra"],
                         ["scim_config"])
        # An empty setting changes nothing, so it does not count.
        self.assertEqual(account_inventory.normalise_app(dict(row, something_new=None))["extra"], [])
        odd = dict(row, policies=[dict(row["policies"][0], something_new=True)])
        self.assertEqual(account_inventory.normalise_app(odd)["extra"], ["policies.something_new"])


class SwitchDoorTest(ControlCase):
    def test_an_address_takes_the_door_of_another_with_one_request(self):
        before = copy.deepcopy(self.app("acc-notes"))
        rule_id = before["policies"][0]["id"]
        response = self.switch("cf:notes.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        self.assertEqual((answer["success"], answer["verified"], answer["made"], answer["side"], answer["steps"]),
                         (True, True, False, [], 1))
        self.assertEqual(answer["door"], self.door("Readers"))
        # The rule that stood there became the new one: nothing else was asked of Cloudflare.
        self.assertEqual(self.sent(), [("PUT", "%s/acc-notes/policies/%s" % (APPS, rule_id))])
        self.assertEqual(self.body(), {"name": "Readers", "decision": "allow", "precedence": 1, "require": [],
                                       "exclude": [],
                                       "include": [email("anna@example.com"), email("jonas@example.org")]})
        after = self.app("acc-notes")
        self.assertEqual(after["policies"][0]["id"], rule_id)
        self.assertEqual({key: value for key, value in after.items() if key != "policies"},
                         {key: value for key, value in before.items() if key != "policies"})
        model = self.overview()
        self.assertEqual(self.door_of("cf:notes.example.org", model), self.door_of("cf:books.example.org", model))
        # The application it was copied from, and the door it left, are as they were.
        self.assertEqual(self.app("acc-books")["policies"][0]["name"], "Readers")
        self.assertEqual(self.door_of("cf:shop.example.org", model), self.door("Owner"))

    def test_the_change_shows_at_once_without_reading_the_whole_account_again(self):
        self.switch("cf:notes.example.org", self.door("Readers"))
        WORLD.cloudflare.seen.clear()
        model = self.overview()
        self.assertEqual(self.door_of("cf:notes.example.org", model), self.door("Readers"))
        self.assertFalse([url for _method, url, _params in WORLD.cloudflare.seen if "cfd_tunnel" in url])

    def test_the_keys_of_programs_stay_where_they_are(self):
        machine = copy.deepcopy(self.app("acc-books")["policies"][1])
        response = self.switch("cf:books.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(len(self.sent()), 1)
        rules = self.app("acc-books")["policies"]
        self.assertEqual([rule["name"] for rule in rules], ["Owner", "Import script"])
        self.assertEqual(rules[1], machine)
        books = self.service("cf:books.example.org")
        self.assertEqual(books["door"], self.door("Owner"))
        self.assertEqual([key["name"] for key in books["machines"]], ["old-script"])

    def test_a_door_of_more_rules_adds_the_ones_that_are_missing(self):
        was = self.app("acc-notes")["policies"][0]["id"]
        response = self.switch("cf:notes.example.org", self.door_of("cf:intranet.example.org", self.model))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        # The rule that was there, then the two new ones. The door offers more ways to sign in than
        # the address did: that is sent last, when the new rules stand.
        self.assertEqual(self.sent(), [
            ("PUT", "%s/acc-notes/policies/%s" % (APPS, was)),
            ("POST", "%s/acc-notes/policies" % APPS),
            ("POST", "%s/acc-notes/policies" % APPS),
            ("PUT", "%s/acc-notes" % APPS),
        ])
        rules = self.app("acc-notes")["policies"]
        self.assertEqual([rule["name"] for rule in rules],
                         ["Owner on an own device", "Staff from the office", "Partner with a code"])
        self.assertEqual([body["precedence"] for _method, _path, body in WORLD.cloudflare.sent[:3]], [1, 2, 3])
        self.assertEqual(self.app("acc-notes")["allowed_idps"], [])
        self.assertEqual(self.door_of("cf:notes.example.org"), self.door_of("cf:intranet.example.org"))

    def test_a_door_of_fewer_rules_removes_the_ones_left_over(self):
        ids = [rule["id"] for rule in self.app("acc-intranet")["policies"]]
        response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.sent(), [
            ("PUT", "%s/acc-intranet" % APPS),
            ("PUT", "%s/acc-intranet/policies/%s" % (APPS, ids[0])),
            ("DELETE", "%s/acc-intranet/policies/%s" % (APPS, ids[1])),
            ("DELETE", "%s/acc-intranet/policies/%s" % (APPS, ids[2])),
        ])
        self.assertEqual([rule["name"] for rule in self.app("acc-intranet")["policies"]], ["Owner"])
        self.assertEqual(self.door_of("cf:intranet.example.org"), self.door("Owner"))

    def test_the_sign_in_page_is_only_changed_where_the_door_needs_it(self):
        # Same choice of sign-in methods on both sides: the application itself is not sent.
        self.switch("cf:notes.example.org", self.door("Readers"))
        self.assertNotIn(("PUT", "%s/acc-notes" % APPS), self.sent())

    def test_when_the_application_is_sent_every_setting_goes_back_as_it_was(self):
        before = copy.deepcopy(self.app("acc-shop"))
        response = self.switch("cf:shop.example.org", self.door_of("cf:intranet.example.org", self.model))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["side"], [])
        method, path, body = WORLD.cloudflare.sent[-1]
        self.assertEqual((method, path), ("PUT", "%s/acc-shop" % APPS))
        # Nothing Cloudflare sets itself is sent, and the rules are not sent with the application.
        for key in ("id", "uid", "aud", "created_at", "updated_at", "policies"):
            self.assertNotIn(key, body)
        self.assertEqual((body["allowed_idps"], body["auto_redirect_to_identity"]), ([], False))
        after = self.app("acc-shop")
        for key in ("name", "domain", "type", "self_hosted_domains", "destinations", "session_duration",
                    "custom_deny_url", "tags", "app_launcher_visible", "http_only_cookie_attribute"):
            self.assertEqual(after[key], before[key], key)
        self.assertEqual(after["custom_deny_url"], "https://example.org/no-entry")
        # Both addresses of the application moved with it.
        model = self.overview()
        self.assertEqual(self.door_of("cf:shop.example.org", model), self.door_of("cf:files.example.org", model))
        self.assertEqual(self.door_of("cf:shop.example.org", model), self.door_of("cf:intranet.example.org", model))

    def test_an_address_without_an_application_gets_one_of_its_own(self):
        wildcard = copy.deepcopy(self.app("acc-wild"))
        known = set(WORLD.cloudflare.apps)
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        self.assertEqual((answer["made"], answer["verified"]), (True, True))
        self.assertEqual(self.sent(), [("POST", APPS)])
        made = self.app((set(WORLD.cloudflare.apps) - known).pop())
        self.assertEqual((made["name"], made["domain"], made["type"], made["self_hosted_domains"]),
                         ("photos.example.org", "photos.example.org", "self_hosted", ["photos.example.org"]))
        self.assertEqual([(rule["name"], rule["include"]) for rule in made["policies"]],
                         [("Readers", [email("anna@example.com"), email("jonas@example.org")])])
        # The wildcard application is left alone, and still decides for the other name.
        self.assertEqual(self.app("acc-wild"), wildcard)
        model = self.overview()
        photos = self.service("cf:photos.example.org", model)
        self.assertEqual((photos["door"], photos["app"]["wildcard"], photos["control"]["mode"]),
                         (self.door("Readers"), False, "own"))
        self.assertEqual(self.door_of("cf:lab.example.org", model), self.door("Owner only"))

    def test_a_door_of_shared_rules_is_linked_to_not_copied(self):
        response = self.switch("cf:example.org", self.door("Owner only"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.sent(), [("POST", APPS)])
        self.assertEqual(self.body()["policies"], ["pol-owner-only"])
        bare = self.service("cf:example.org")
        self.assertEqual(bare["door"], self.door("Owner only"))
        self.assertEqual((bare["rules"][0]["shared"], bare["rules"][0]["used"]), (True, 3))

    def test_an_application_of_shared_rules_gets_other_links_in_one_request(self):
        before = copy.deepcopy(self.app("acc-album"))
        response = self.switch("cf:album.example.org", self.door("Owner only"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.sent(), [("PUT", "%s/acc-album" % APPS)])
        self.assertEqual(self.body()["policies"], ["pol-owner-only"])
        after = self.app("acc-album")
        self.assertEqual({key: value for key, value in after.items() if key != "policies"},
                         {key: value for key, value in before.items() if key != "policies"})
        self.assertEqual(self.door_of("cf:album.example.org"), self.door("Owner only"))
        # The shared rule it left is still there for whoever else uses it.
        self.assertIn("pol-household", WORLD.cloudflare.policies)

    def test_an_application_of_shared_rules_cannot_take_a_door_of_rules_that_belong_to_one_application(self):
        self.assert_refused(self.switch("cf:album.example.org", self.door("Readers")), 409, "shared_only")
        self.assert_nothing_sent()

    def test_a_copy_holds_everything_the_rule_holds(self):
        self.app("acc-books")["policies"][0]["session_duration"] = "30m"
        self.app("acc-books")["policies"][0]["purpose_justification_required"] = True
        account_inventory.forget_cached()
        self.model = self.overview()
        WORLD.cloudflare.sent.clear()
        self.switch("cf:notes.example.org", self.door("Readers"))
        self.assertEqual((self.body()["session_duration"], self.body()["purpose_justification_required"]),
                         ("30m", True))


class SwitchRefusedTest(ControlCase):
    def test_nothing_is_changed_when_cloudflare_holds_something_else_than_the_page_drew(self):
        self.app("acc-notes")["policies"][0]["include"].append(email("somebody@example.org"))
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "changed")
        self.assert_nothing_sent()

    def test_an_address_that_is_not_there_or_that_dockflare_manages_is_refused(self):
        self.assert_refused(self.switch("cf:nowhere.example.org", self.door("Readers"), stamp="x"), 404, "not_found")
        self.assert_refused(self.switch("grafana.example.com", self.door("Readers"), stamp="x"), 404, "not_found")
        self.assert_nothing_sent()

    def test_the_door_it_stands_behind_already_is_refused(self):
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Owner")), 409, "same")
        self.assert_nothing_sent()

    def test_a_door_that_is_gone_or_that_lets_no_person_in_is_refused(self):
        self.assert_refused(self.switch("cf:notes.example.org", "cf:000000000000"), 404, "door_gone")
        closed = self.door_of("cf:backup.example.org", self.model)
        self.assert_refused(self.switch("cf:notes.example.org", closed), 409, "door_fixed")
        # DockFlare's own doors are not copied to what was made at Cloudflare.
        self.assert_refused(self.switch("cf:notes.example.org", "open"), 404, "door_gone")
        self.assert_nothing_sent()

    def change_notes(self, change):
        change(self.app("acc-notes"))
        account_inventory.forget_cached()
        self.model = self.overview()
        WORLD.cloudflare.sent.clear()

    def test_an_application_with_a_rule_that_blocks_somebody_is_left_alone(self):
        self.change_notes(lambda app: app["policies"].insert(0, {
            "id": "pol-block", "name": "Not this one", "decision": "deny", "include": [email("x@example.org")],
            "require": [], "exclude": []}))
        self.assertEqual(self.service("cf:notes.example.org", self.model)["control"]["why"], "blocks")
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "fixed", why="blocks")
        self.assert_nothing_sent()

    def test_an_application_with_settings_the_gate_does_not_know_is_left_alone(self):
        self.change_notes(lambda app: app.update(scim_config={"enabled": True, "remote_uri": "https://example.org"}))
        control = self.service("cf:notes.example.org", self.model)["control"]
        self.assertEqual((control["mode"], control["why"], control["lists"]), ("", "settings", False))
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "fixed", why="settings")
        self.assert_refused(self.edit("cf:notes.example.org", 0, add=["a@example.org"]), 409, "fixed", why="settings")
        self.assert_nothing_sent()

    def test_such_an_application_is_not_copied_from_either(self):
        def odd(app):
            app["policies"][0]["something_new"] = {"on": True}
        odd(self.app("acc-books"))
        account_inventory.forget_cached()
        self.model = self.overview()
        WORLD.cloudflare.sent.clear()
        readers = self.door_of("cf:books.example.org", self.model)
        self.assertEqual(next(door for door in self.model["doors"] if door["id"] == readers)["copy"], "")
        self.assert_refused(self.switch("cf:notes.example.org", readers), 409, "door_fixed")
        self.assert_nothing_sent()

    def test_a_request_that_is_not_whole_is_refused(self):
        for body in ({}, {"service": "cf:notes.example.org"}, {"service": "cf:notes.example.org", "door": "x"},
                     {"service": "cf:notes.example.org", "stamp": "x"}, ["cf:notes.example.org"]):
            self.assert_refused(self.post("/ui/gate/account/door", body), 400, "bad_request")
        self.assert_nothing_sent()

    def test_a_request_without_the_page_token_is_refused(self):
        response = self.switch("cf:notes.example.org", self.door("Readers"), stamp=None)
        self.assertEqual(response.status_code, 200)
        WORLD.cloudflare.sent.clear()
        stamp = self.service("cf:notes.example.org")["control"]["stamp"]
        response = self.client.post("/ui/gate/account/door",
                                    json={"service": "cf:notes.example.org", "door": self.door("Owner"), "stamp": stamp})
        self.assertEqual(response.status_code, 400)
        self.assert_nothing_sent()

    def test_a_token_that_may_only_read_is_said_to_be_the_reason(self):
        WORLD.cloudflare.read_only = True
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 403, "forbidden",
                            partial=False, done=0, of=1, change="")
        self.assertIsNone(self.overview()["account"]["change"])
        self.assertEqual(self.app("acc-notes")["policies"][0]["name"], "Owner")

    def test_when_cloudflare_stops_part_of_the_way_it_is_said_and_can_be_taken_back(self):
        before = copy.deepcopy(self.app("acc-intranet"))
        WORLD.cloudflare.writes_left = 2
        response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["error"], answer["partial"], answer["done"], answer["of"]), ("cloudflare", True, 2, 4))
        # Half made: the first rule is the new one, the two others are still there.
        self.assertEqual([rule["name"] for rule in self.app("acc-intranet")["policies"]],
                         ["Owner", "Staff from the office", "Partner with a code"])
        change = self.overview()["account"]["change"]
        self.assertEqual((change["id"], change["partial"], change["kind"]), (answer["change"], True, "door"))
        WORLD.cloudflare.writes_left = None
        response = self.undo(change["id"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        self.assertEqual(self.app("acc-intranet"), before)

    def test_it_says_so_when_cloudflare_takes_a_change_but_does_not_hold_it(self):
        taken = (200, {"success": True, "errors": [], "messages": [], "result": {"id": "x"}})
        with mock.patch.object(sample.Cloudflare, "_app_rules", return_value=taken):
            response = self.switch("cf:notes.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200)
        answer = response.get_json()
        self.assertEqual((answer["success"], answer["verified"]), (True, False))
        self.assertEqual(answer["door"], self.door("Owner"))

    @staticmethod
    def dropping():
        """A Cloudflare that drops the rules of an application that is sent without them."""
        write = sample.Cloudflare._write_app  # pylint: disable=protected-access

        def drops_the_rules(cloudflare, app_id, body):
            answer = write(cloudflare, app_id, body)
            if app_id and "policies" not in (body or {}):
                cloudflare.apps[app_id]["policies"] = []
            return answer
        return mock.patch.object(sample.Cloudflare, "_write_app", drops_the_rules)

    @staticmethod
    def content(rule):
        return {key: value for key, value in rule.items() if key not in ("id", "uid")}

    def test_rules_that_went_missing_when_the_application_was_sent_are_put_back_at_once(self):
        # Sending an application without its rules leaves them alone. Should that ever not hold,
        # nobody must be left without a way in. Here the application is sent first: its three rules
        # are put back under new ids, and the change goes on with those.
        before = copy.deepcopy(self.app("acc-intranet"))
        with self.dropping():
            response = self.switch("cf:intranet.example.org", self.door("Owner"))
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(response.get_json()["verified"])
            methods = [method for method, _path in self.sent()]
            # The application, its three rules back, then the change itself: one rule changed, two removed.
            self.assertEqual(methods, ["PUT", "POST", "POST", "POST", "PUT", "DELETE", "DELETE"])
            after = self.app("acc-intranet")
            self.assertEqual([rule["name"] for rule in after["policies"]], ["Owner"])
            self.assertEqual(after["allowed_idps"], [sample.IDP_GOOGLE])
            # Taking it back sends the application without its rules once more, and ends where it began.
            response = self.undo()
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(response.get_json()["verified"])
        after = self.app("acc-intranet")
        self.assertEqual(after["allowed_idps"], before["allowed_idps"])
        self.assertEqual([self.content(rule) for rule in after["policies"]],
                         [self.content(rule) for rule in before["policies"]])

    def test_the_change_is_whole_when_the_application_is_the_last_thing_sent(self):
        before = copy.deepcopy(self.app("acc-shop"))
        with self.dropping():
            response = self.switch("cf:shop.example.org", self.door_of("cf:intranet.example.org", self.model))
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(response.get_json()["verified"])
            after = self.app("acc-shop")
            self.assertEqual(after["allowed_idps"], [])
            self.assertEqual([rule["name"] for rule in after["policies"]],
                             ["Owner on an own device", "Staff from the office", "Partner with a code"])
            response = self.undo()
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(response.get_json()["verified"])
        after = self.app("acc-shop")
        self.assertEqual(after["allowed_idps"], before["allowed_idps"])
        self.assertEqual([self.content(rule) for rule in after["policies"]],
                         [self.content(rule) for rule in before["policies"]])
        self.assertEqual(self.door_of("cf:shop.example.org"), self.door_of("cf:shop.example.org", self.model))
        self.assertIsNone(self.overview()["account"]["change"])

    def test_a_rule_that_cannot_be_put_back_stops_the_change_there(self):
        # The application was taken, its rules are gone, and Cloudflare takes nothing more.
        before = copy.deepcopy(self.app("acc-intranet"))
        WORLD.cloudflare.writes_left = 1
        with self.dropping():
            response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["error"], answer["partial"], answer["done"], answer["of"]), ("cloudflare", True, 0, 4))
        self.assertEqual(self.app("acc-intranet")["policies"], [])
        self.assertEqual(self.overview()["account"]["change"]["id"], answer["change"])
        # The rules are owed: taking the change back makes them again.
        WORLD.cloudflare.writes_left = None
        response = self.undo(answer["change"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        after = self.app("acc-intranet")
        self.assertEqual(after["allowed_idps"], before["allowed_idps"])
        self.assertEqual([self.content(rule) for rule in after["policies"]],
                         [self.content(rule) for rule in before["policies"]])

    def test_the_application_is_not_sent_when_its_rules_cannot_be_read_first(self):
        with mock.patch.object(account_inventory, "read_app_rules", return_value=("error", [], False)):
            response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assert_refused(response, 502, "unreadable", partial=False, done=0, of=4, change="")
        self.assert_nothing_sent()

    def test_every_page_of_its_rules_is_read_before_they_are_called_missing(self):
        WORLD.cloudflare.rule_page = 1
        response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 200, response.get_json())
        # Nothing was put back: all three rules were seen to be there, a page at a time.
        self.assertEqual([method for method, _path in self.sent()], ["PUT", "PUT", "DELETE", "DELETE"])
        self.assertEqual([rule["name"] for rule in self.app("acc-intranet")["policies"]], ["Owner"])

    def test_two_changes_are_never_made_at_the_same_time(self):
        with account_control._one_at_a_time():  # pylint: disable=protected-access
            self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "busy")
        self.assert_nothing_sent()

    def test_nothing_is_changed_before_the_account_has_been_read(self):
        account_inventory.forget_cached()
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "not_ready")
        self.assert_nothing_sent()


class ListTest(ControlCase):
    def test_a_person_is_added_to_the_list_of_a_rule(self):
        before = copy.deepcopy(self.app("acc-books"))
        rule_id = before["policies"][0]["id"]
        response = self.edit("cf:books.example.org", 0, add=["  Ny@Example.org "])
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        self.assertEqual((answer["success"], answer["verified"], answer["rules"], answer["apps"]), (True, True, 1, 1))
        self.assertEqual(self.sent(), [("PUT", "%s/acc-books/policies/%s" % (APPS, rule_id))])
        rule = self.app("acc-books")["policies"][0]
        self.assertEqual(rule["include"], [email("anna@example.com"), email("jonas@example.org"),
                                           email("ny@example.org")])
        # Everything else about the rule, and the key of the program next to it, is as it was.
        self.assertEqual({key: value for key, value in rule.items() if key != "include"},
                         {key: value for key, value in before["policies"][0].items() if key != "include"})
        self.assertEqual(self.app("acc-books")["policies"][1], before["policies"][1])
        shown = self.service("cf:books.example.org")["rules"][0]["include"]
        self.assertIn({"t": "email", "v": "ny@example.org"}, shown)

    def test_a_person_is_taken_off_the_list(self):
        response = self.edit("cf:books.example.org", 0, remove=["jonas@example.org"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.app("acc-books")["policies"][0]["include"], [email("anna@example.com")])

    def test_one_goes_and_one_comes_in_the_same_request(self):
        response = self.edit("cf:books.example.org", 0, add=["kim@example.org"], remove=["anna@example.com"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(len(self.sent()), 1)
        self.assertEqual(self.app("acc-books")["policies"][0]["include"],
                         [email("jonas@example.org"), email("kim@example.org")])

    def test_the_last_one_is_not_taken_off(self):
        self.assert_refused(self.edit("cf:notes.example.org", 0, remove=["mig@example.com"]), 409, "last_one")
        self.assert_nothing_sent()

    def test_everyone_at_a_domain_is_written_with_an_at_sign_in_front(self):
        response = self.edit("cf:books.example.org", 0, add=["@Example.org"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.app("acc-books")["policies"][0]["include"][-1], {"email_domain": {"domain": "example.org"}})
        response = self.edit("cf:books.example.org", 0, remove=["@example.org"],
                             stamp=self.service("cf:books.example.org")["control"]["stamp"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(len(self.app("acc-books")["policies"][0]["include"]), 2)

    def test_what_is_not_a_person_is_refused(self):
        for text in ("example.org", "not an address", "a@b", "a@@example.org", "@", "", "a b@example.org",
                     "x" * 250 + "@example.org"):
            self.assert_refused(self.edit("cf:books.example.org", 0, add=[text]), 400, "bad_person")
        self.assert_refused(self.edit("cf:books.example.org", 0, add=["p%d@example.org" % n for n in range(21)]),
                            400, "too_many")
        self.assert_nothing_sent()

    def test_a_request_that_is_not_whole_is_refused(self):
        whole = {"service": "cf:books.example.org", "stamp": "x", "rule": 0, "add": ["a@example.org"]}
        for change in ({"rule": "0"}, {"rule": True}, {"rule": None}, {"add": "a@example.org"}, {"add": [1]},
                       {"scope": "everything"}, {"service": ""}, {"stamp": ""}):
            self.assert_refused(self.post("/ui/gate/account/list", dict(whole, **change)), 400, "bad_request")
        self.assert_nothing_sent()

    def test_someone_who_is_there_already_or_was_never_there_changes_nothing(self):
        self.assert_refused(self.edit("cf:books.example.org", 0, add=["ANNA@example.com"]), 409, "nothing")
        self.assert_refused(self.edit("cf:books.example.org", 0, remove=["nobody@example.org"]), 409, "nothing")
        self.assert_refused(self.edit("cf:books.example.org", 0), 409, "nothing")
        self.assert_nothing_sent()

    def test_only_a_rule_that_names_people_has_a_list(self):
        # The key of a program, a rule that lets everyone in, and a place where no rule stands.
        self.assert_refused(self.edit("cf:books.example.org", 1, add=["a@example.org"]), 409, "no_list")
        self.assert_refused(self.edit("cf:status.example.org", 0, add=["a@example.org"]), 409, "no_list")
        self.assert_refused(self.edit("cf:books.example.org", 7, add=["a@example.org"]), 409, "no_list")
        self.assert_refused(self.edit("cf:books.example.org", -1, add=["a@example.org"]), 409, "no_list")
        # Nothing stands in front of the bare domain.
        self.assert_refused(self.edit("cf:example.org", 0, add=["a@example.org"]), 409, "fixed", why="")
        self.assert_nothing_sent()

    def test_nothing_is_changed_when_cloudflare_holds_something_else_than_the_page_drew(self):
        self.app("acc-books")["policies"][0]["include"].pop()
        self.assert_refused(self.edit("cf:books.example.org", 0, add=["a@example.org"]), 409, "changed")
        self.assert_nothing_sent()

    def test_with_only_this_address_the_others_behind_the_door_keep_their_list(self):
        response = self.edit("cf:notes.example.org", 0, add=["kim@example.org"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(len(self.sent()), 1)
        self.assertEqual(self.app("acc-shop")["policies"][0]["include"], [email("mig@example.com")])
        model = self.overview()
        self.assertNotEqual(self.door_of("cf:notes.example.org", model), self.door_of("cf:shop.example.org", model))

    def test_with_the_whole_door_every_rule_that_reads_the_same_is_changed(self):
        response = self.edit("cf:notes.example.org", 0, add=["kim@example.org"], scope="door")
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        self.assertEqual((answer["rules"], answer["apps"], answer["verified"]), (2, 2, True))
        self.assertEqual(sorted(path.split("/")[3] for _method, path in self.sent()), ["acc-notes", "acc-shop"])
        for app_id in ("acc-notes", "acc-shop"):
            self.assertEqual(self.app(app_id)["policies"][0]["include"],
                             [email("mig@example.com"), email("kim@example.org")])
        model = self.overview()
        doors = {self.door_of(service_id, model) for service_id in
                 ("cf:notes.example.org", "cf:shop.example.org", "cf:files.example.org")}
        self.assertEqual(len(doors), 1)
        # A rule behind the door that reads differently is not touched.
        self.assertEqual(self.app("acc-books")["policies"][0]["include"],
                         [email("anna@example.com"), email("jonas@example.org")])

    def test_a_shared_rule_is_changed_once_for_every_application_that_uses_it(self):
        response = self.edit("cf:photos.example.org", 0, add=["anna@example.com"])
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        # Two applications link to it: the wildcard one and one for a name that is gone.
        self.assertEqual((answer["rules"], answer["apps"], answer["verified"]), (1, 2, True))
        self.assertEqual(self.sent(), [("PUT", "/access/policies/pol-owner-only")])
        self.assertNotIn("precedence", self.body())
        self.assertEqual(self.body()["session_duration"], "24h")
        self.assertEqual(WORLD.cloudflare.policies["pol-owner-only"]["include"],
                         [email("mig@example.com"), email("anna@example.com")])
        model = self.overview()
        for service_id in ("cf:photos.example.org", "cf:lab.example.org"):
            self.assertIn({"t": "email", "v": "anna@example.com"}, self.service(service_id, model)["rules"][0]["include"])

    def test_what_else_a_rule_names_stays_in_its_place(self):
        include = [{"ip": {"ip": "203.0.113.7/32"}}, email("a@example.org"), {"email_domain": {"domain": "example.com"}}]
        self.assertEqual(account_control.edited(include, [("email", "b@example.org")], [("email", "a@example.org")]),
                         [{"ip": {"ip": "203.0.113.7/32"}}, {"email_domain": {"domain": "example.com"}},
                          email("b@example.org")])
        self.assertEqual(account_control.edited(include, [], [("domain", "example.com")]), include[:2])
        self.assertEqual(account_control.person(" Anna@Example.COM "), ("email", "anna@example.com"))
        self.assertEqual(account_control.person("@Example.com"), ("domain", "example.com"))

    def test_someone_who_was_stopped_at_such_a_door_can_be_let_in_from_the_log(self):
        stopped = [row for row in self.model["sign_ins"]["recent"]
                   if not row["allowed"] and row["service"].startswith("cf:")]
        self.assertEqual([(row["who"], row["service"], row["reason"], row["can_add"]) for row in stopped],
                         [("ukendt@example.net", "cf:books.example.org", "list", True)])
        response = self.edit("cf:books.example.org", 0, add=[stopped[0]["who"]])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertIn(email("ukendt@example.net"), self.app("acc-books")["policies"][0]["include"])

    def test_a_token_that_may_only_read_is_said_to_be_the_reason(self):
        WORLD.cloudflare.read_only = True
        self.assert_refused(self.edit("cf:books.example.org", 0, add=["a@example.org"]), 403, "forbidden",
                            partial=False, done=0, of=1, change="")

    def test_when_cloudflare_stops_part_of_the_way_what_was_done_can_be_taken_back(self):
        WORLD.cloudflare.writes_left = 1
        response = self.edit("cf:notes.example.org", 0, add=["kim@example.org"], scope="door")
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["partial"], answer["done"], answer["of"]), (True, 1, 2))
        WORLD.cloudflare.writes_left = None
        self.assertEqual(self.undo(answer["change"]).status_code, 200)
        for app_id in ("acc-notes", "acc-shop"):
            self.assertEqual(self.app(app_id)["policies"][0]["include"], [email("mig@example.com")])


class UndoTest(ControlCase):
    def test_a_door_switch_is_taken_back(self):
        before = copy.deepcopy(self.app("acc-notes"))
        answer = self.switch("cf:notes.example.org", self.door("Readers")).get_json()
        change = self.overview()["account"]["change"]
        self.assertEqual((change["id"], change["kind"], change["address"], change["service"], change["door"]),
                         (answer["change"], "door", "notes.example.org", "cf:notes.example.org", self.door("Readers")))
        WORLD.cloudflare.sent.clear()
        response = self.undo()
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual((response.get_json()["verified"], response.get_json()["kind"]), (True, "door"))
        self.assertEqual(len(self.sent()), 1)
        self.assertEqual(self.app("acc-notes"), before)
        model = self.overview()
        self.assertEqual(self.door_of("cf:notes.example.org", model), self.door("Owner"))
        # Once taken back, there is nothing left to take back.
        self.assertIsNone(model["account"]["change"])
        self.assert_refused(self.undo(answer["change"]), 409, "nothing")

    def test_what_the_page_gets_of_a_change_holds_no_rule_and_no_id_of_an_application(self):
        self.edit("cf:books.example.org", 0, add=["kim@example.org"], remove=["anna@example.com"])
        change = self.overview()["account"]["change"]
        self.assertEqual((change["kind"], change["added"], change["removed"], change["rules"], change["partial"]),
                         ("list", ["kim@example.org"], ["anna@example.com"], 1, False))
        for key in ("undo", "before", "after"):
            self.assertNotIn(key, change)
        # It is kept in DockFlare's state, so it is still there after a restart.
        kept = state_manager.state_extensions[account_control.STATE_KEY]["last"]
        self.assertEqual(kept["id"], change["id"])
        self.assertTrue(kept["undo"])

    def test_a_change_of_lists_behind_a_whole_door_is_taken_back(self):
        self.edit("cf:notes.example.org", 0, add=["kim@example.org"], scope="door")
        response = self.undo()
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        for app_id in ("acc-notes", "acc-shop"):
            self.assertEqual(self.app(app_id)["policies"][0]["include"], [email("mig@example.com")])

    def test_a_change_of_a_shared_rule_is_taken_back(self):
        before = copy.deepcopy(WORLD.cloudflare.policies["pol-owner-only"])
        self.edit("cf:photos.example.org", 0, add=["anna@example.com"])
        self.assertEqual(self.undo().status_code, 200)
        self.assertEqual(WORLD.cloudflare.policies["pol-owner-only"], before)

    def test_the_application_that_was_made_is_the_one_thing_that_is_deleted(self):
        known = set(WORLD.cloudflare.apps)
        self.switch("cf:photos.example.org", self.door("Readers"))
        made = (set(WORLD.cloudflare.apps) - known).pop()
        self.assertTrue(self.overview()["account"]["change"]["made"])
        WORLD.cloudflare.sent.clear()
        response = self.undo()
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.sent(), [("DELETE", "%s/%s" % (APPS, made))])
        self.assertEqual(set(WORLD.cloudflare.apps), known)
        self.assertEqual(self.door_of("cf:photos.example.org"), self.door("Owner only"))

    def test_an_application_dockflare_did_not_make_is_never_deleted(self):
        self.switch("cf:notes.example.org", self.door("Readers"))
        with state_manager.state_lock:
            last = state_manager.state_extensions[account_control.STATE_KEY]["last"]
            last["undo"] = [{"do": "app_delete", "app": "acc-notes"}]
        WORLD.cloudflare.sent.clear()
        self.assert_refused(self.undo(last["id"]), 409, "nothing")
        self.assert_nothing_sent()
        self.assertIn("acc-notes", WORLD.cloudflare.apps)

    def test_more_rules_come_back_in_their_order(self):
        before = self.app("acc-intranet")
        names = [rule["name"] for rule in before["policies"]]
        includes = [rule["include"] for rule in before["policies"]]
        self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(len(self.app("acc-intranet")["policies"]), 1)
        response = self.undo()
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        after = self.app("acc-intranet")
        self.assertEqual([rule["name"] for rule in after["policies"]], names)
        self.assertEqual([rule["include"] for rule in after["policies"]], includes)
        self.assertEqual(after["allowed_idps"], [])

    def test_it_is_not_taken_back_when_somebody_changed_it_at_cloudflare_since(self):
        self.switch("cf:notes.example.org", self.door("Readers"))
        self.app("acc-notes")["policies"][0]["include"].append(email("later@example.org"))
        WORLD.cloudflare.sent.clear()
        self.assert_refused(self.undo(), 409, "changed")
        self.assert_nothing_sent()

    def test_only_the_last_change_can_be_taken_back(self):
        first = self.switch("cf:notes.example.org", self.door("Readers")).get_json()["change"]
        self.model = self.overview()
        second = self.edit("cf:books.example.org", 0, add=["kim@example.org"]).get_json()["change"]
        self.assertNotEqual(first, second)
        WORLD.cloudflare.sent.clear()
        self.assert_refused(self.undo(first), 409, "nothing")
        self.assert_refused(self.undo("nothing-like-it"), 409, "nothing")
        self.assert_refused(self.post("/ui/gate/account/undo", {}), 400, "bad_request")
        self.assert_nothing_sent()
        self.assertEqual(self.undo(second).status_code, 200)

    def test_taking_back_that_stops_part_of_the_way_can_be_finished_later(self):
        before = copy.deepcopy(self.app("acc-intranet"))
        self.switch("cf:intranet.example.org", self.door("Owner"))
        WORLD.cloudflare.writes_left = 1
        response = self.undo()
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["partial"], answer["done"], answer["of"]), (True, 1, 4))
        WORLD.cloudflare.writes_left = None
        response = self.undo(answer["change"])
        self.assertEqual(response.status_code, 200, response.get_json())
        after = self.app("acc-intranet")
        self.assertEqual([rule["name"] for rule in after["policies"]], [rule["name"] for rule in before["policies"]])
        self.assertEqual(after["allowed_idps"], before["allowed_idps"])


class CarefulTest(ControlCase):
    """What an independent review of the changes found, each held in place by a test."""

    def refresh(self):
        """Read the account again after the stand-in was changed by hand."""
        account_inventory.forget_cached()
        self.model = self.overview()
        WORLD.cloudflare.seen.clear()
        WORLD.cloudflare.sent.clear()

    # --- the order of sign-in methods and rules ---------------------------------------------------

    def test_a_wider_choice_of_sign_in_methods_never_meets_the_old_rules(self):
        # The address takes Google only; the door takes any method. Stopped after the first request,
        # the address still takes Google only.
        WORLD.cloudflare.writes_left = 1
        response = self.switch("cf:shop.example.org", self.door_of("cf:intranet.example.org", self.model))
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["partial"], answer["done"], answer["of"]), (True, 1, 4))
        self.assertEqual(self.app("acc-shop")["allowed_idps"], [sample.IDP_GOOGLE])
        WORLD.cloudflare.writes_left = None
        self.assertEqual(self.undo(answer["change"]).status_code, 200)

    def test_a_door_whose_methods_cannot_be_reached_safely_is_refused(self):
        everyone = [{"everyone": {}}]
        self.app("acc-books")["policies"][0]["include"] = everyone
        self.app("acc-books")["allowed_idps"] = [sample.IDP_PIN]
        self.app("acc-notes")["policies"][0].update(include=everyone, require=[{"geo": {"country_code": "DK"}}])
        self.refresh()
        response = self.switch("cf:books.example.org", self.door_of("cf:notes.example.org", self.model))
        self.assert_refused(response, 409, "methods")
        self.assert_nothing_sent()

    # --- an application made for a name under a wildcard ------------------------------------------

    def with_a_key_on_the_wildcard(self, shared):
        token = {"service_token": {"token_id": sample_account.TOKEN_BACKUP["id"]}}
        if shared:
            WORLD.cloudflare.policies["pol-probe"] = {"id": "pol-probe", "name": "Probe", "decision": "non_identity",
                                                      "include": [token], "require": [], "exclude": []}
            self.app("acc-wild")["policies"].append("pol-probe")
        else:
            self.app("acc-wild")["policies"] = [
                {"id": "pol-w-owner", "name": "Owner", "decision": "allow", "precedence": 1,
                 "include": [email("mig@example.com")], "require": [], "exclude": []},
                {"id": "pol-w-probe", "name": "Probe", "decision": "non_identity", "precedence": 2,
                 "include": [token], "require": [], "exclude": []}]
        self.app("acc-wild").update(session_duration="6h", custom_deny_url="https://example.org/closed",
                                    cors_headers={"allow_all_origins": True})
        self.refresh()

    def made_app(self, known):
        return self.app((set(WORLD.cloudflare.apps) - known).pop())

    def test_a_new_application_keeps_the_keys_and_the_settings_of_the_one_that_decided(self):
        self.with_a_key_on_the_wildcard(shared=False)
        known = set(WORLD.cloudflare.apps)
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual((response.get_json()["made"], response.get_json()["verified"]), (True, True))
        made, wild = self.made_app(known), self.app("acc-wild")
        self.assertEqual([(rule["name"], rule["decision"]) for rule in made["policies"]],
                         [("Readers", "allow"), ("Probe", "non_identity")])
        self.assertEqual(made["policies"][1]["include"], wild["policies"][1]["include"])
        for key in ("session_duration", "custom_deny_url", "cors_headers", "tags", "http_only_cookie_attribute",
                    "enable_binding_cookie", "options_preflight_bypass", "app_launcher_visible"):
            self.assertEqual(made[key], wild[key], key)
        self.assertEqual((made["name"], made["domain"], made["self_hosted_domains"]),
                         ("photos.example.org", "photos.example.org", ["photos.example.org"]))
        self.assertNotIn("destinations", made)
        # The door asks for Google; the wildcard application took any method.
        self.assertEqual(made["allowed_idps"], [sample.IDP_GOOGLE])
        photos = self.service("cf:photos.example.org")
        self.assertEqual([key["name"] for key in photos["machines"]], ["backup-job"])
        # The wildcard application itself is as it was.
        self.assertEqual(len(wild["policies"]), 2)

    def test_where_door_and_keys_are_shared_rules_the_new_application_links_to_both(self):
        self.with_a_key_on_the_wildcard(shared=True)
        known = set(WORLD.cloudflare.apps)
        response = self.switch("cf:photos.example.org", self.door("Household"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.body()["policies"], ["pol-household", "pol-probe"])
        self.assertEqual(self.made_app(known)["policies"], ["pol-household", "pol-probe"])

    def test_shared_keys_are_copied_where_the_door_is_made_of_rules_of_its_own(self):
        self.with_a_key_on_the_wildcard(shared=True)
        known = set(WORLD.cloudflare.apps)
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        made = self.made_app(known)
        self.assertEqual([(rule["name"], rule["decision"]) for rule in made["policies"]],
                         [("Readers", "allow"), ("Probe", "non_identity")])
        self.assertTrue(all(isinstance(rule, dict) for rule in made["policies"]))

    def test_no_application_is_made_after_one_with_settings_the_gate_does_not_know(self):
        self.app("acc-wild")["a_setting_from_the_future"] = {"on": True}
        self.refresh()
        control = self.service("cf:photos.example.org", self.model)["control"]
        self.assertEqual((control["mode"], control["why"]), ("", "over_settings"))
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assert_refused(response, 409, "fixed", why="over_settings")
        self.assert_nothing_sent()

    def test_whoever_the_wildcard_application_blocks_stays_blocked(self):
        self.app("acc-wild")["policies"] = [
            {"id": "pol-w-block", "name": "Not from there", "decision": "deny", "precedence": 1,
             "include": [{"geo": {"country_code": "XX"}}], "require": [], "exclude": []},
            {"id": "pol-w-owner", "name": "Owner", "decision": "allow", "precedence": 2,
             "include": [email("mig@example.com")], "require": [], "exclude": []}]
        self.refresh()
        control = self.service("cf:photos.example.org", self.model)["control"]
        self.assertEqual((control["mode"], control["why"], control["lists"]), ("", "over_blocks", True))
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assert_refused(response, 409, "fixed", why="over_blocks")
        self.assert_nothing_sent()

    # --- lists -----------------------------------------------------------------------------------

    def album_with_a_rule_of_its_own(self):
        """Album gets a rule of its own that reads like the shared one the wildcard application links to."""
        self.app("acc-album")["policies"] = [
            {"id": "pol-album-own", "name": "Owner", "decision": "allow", "precedence": 1,
             "include": [email("mig@example.com")], "require": [], "exclude": []}]
        self.refresh()

    def test_the_whole_door_says_how_far_a_shared_rule_behind_it_reaches(self):
        self.album_with_a_rule_of_its_own()
        model = self.model
        self.assertEqual(self.door_of("cf:album.example.org", model), self.door_of("cf:photos.example.org", model))
        line = self.service("cf:album.example.org", model)["rules"][0]
        # One other rule behind the door reads the same: the shared one. An application for a name
        # that is gone uses it too, and that one stands behind no door at all.
        self.assertEqual((line["people"], line["twins"], line["twins_out"]), (True, 1, 1))
        response = self.edit("cf:album.example.org", 0, add=["kim@example.org"], scope="door")
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["rules"], 1 + line["twins"])
        self.assertEqual(sorted(self.sent()), [("PUT", "%s/acc-album/policies/pol-album-own" % APPS),
                                               ("PUT", "/access/policies/pol-owner-only")])

    def test_the_page_counts_the_rules_of_a_whole_door_the_way_they_are_changed(self):
        for service in self.model["services"]:
            for line in service.get("rules") or []:
                if not line["people"]:
                    self.assertEqual((line["twins"], line["twins_out"]), (0, 0), service["id"])
                    continue
                WORLD.load("account")
                self.model = self.overview()
                self.token = self.model["csrf"]
                response = self.edit(service["id"], line["i"], add=["counted@example.org"], scope="door")
                self.assertEqual(response.status_code, 200, (service["id"], response.get_json()))
                self.assertEqual(response.get_json()["rules"], 1 + line["twins"], service["id"])

    def test_a_rule_dockflare_keeps_for_its_own_access_group_is_changed_in_the_group(self):
        kept = "0f0e0d0c-1111-4222-8333-444455556666"
        WORLD.cloudflare.policies[kept] = {"id": kept, "name": "DockFlare-AccessGroup-kept", "decision": "allow",
                                           "include": [email("mig@example.com")], "require": [], "exclude": []}
        self.app("acc-album")["policies"] = [kept]
        with state_manager.state_lock:
            state_manager.access_groups["kept"] = {"id": "kept", "display_name": "Kept people",
                                                   "cloudflare_policy_id": kept}
        self.refresh()
        line = self.service("cf:album.example.org", self.model)["rules"][0]
        self.assertEqual((line["kept"], line["people"], line["shared"]), ("Kept people", False, True))
        self.assert_refused(self.edit("cf:album.example.org", 0, add=["kim@example.org"]), 409, "kept")
        self.assert_nothing_sent()
        # A rule elsewhere that reads the same does not drag it along either.
        self.app("acc-wild")["policies"] = [
            {"id": "pol-w-owner", "name": "Owner", "decision": "allow", "precedence": 1,
             "include": [email("mig@example.com")], "require": [], "exclude": []}]
        self.refresh()
        self.assertEqual(self.door_of("cf:album.example.org", self.model), self.door_of("cf:photos.example.org", self.model))
        self.assertEqual(self.service("cf:photos.example.org", self.model)["rules"][0]["twins"], 0)
        response = self.edit("cf:photos.example.org", 0, add=["kim@example.org"], scope="door")
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.sent(), [("PUT", "%s/acc-wild/policies/pol-w-owner" % APPS)])
        self.assertEqual(WORLD.cloudflare.policies[kept]["include"], [email("mig@example.com")])

    def test_a_shared_rule_is_read_at_its_own_address_before_it_is_written(self):
        # The copy inside the list of applications holds less than the rule itself.
        view = sample.Cloudflare._rule_view  # pylint: disable=protected-access

        def thin(cloudflare, entry, place):
            rule = view(cloudflare, entry, place)
            if rule and rule.get("reusable"):
                rule.pop("session_duration", None)
            return rule
        with mock.patch.object(sample.Cloudflare, "_rule_view", thin):
            response = self.edit("cf:photos.example.org", 0, add=["anna@example.com"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.body()["session_duration"], "24h")
        self.assertEqual(WORLD.cloudflare.policies["pol-owner-only"]["session_duration"], "24h")

    def test_a_shared_rule_that_cannot_be_read_is_not_written(self):
        with mock.patch.object(account_inventory, "read_rule", return_value=None):
            self.assert_refused(self.edit("cf:photos.example.org", 0, add=["anna@example.com"]), 502, "unreadable")
        self.assert_nothing_sent()

    # --- taking back -----------------------------------------------------------------------------

    def test_it_is_not_taken_back_when_anything_at_all_changed_about_the_application_since(self):
        self.switch("cf:notes.example.org", self.door("Readers"))
        change = self.overview()["account"]["change"]
        self.assertEqual((change["stale"], change["unchecked"]), (False, False))
        # Not a rule and not a sign-in method: only its name. Taking back would not touch the name,
        # but the same goes for a session length or a rule's name, which it would put back.
        self.app("acc-notes")["session_duration"] = "1h"
        WORLD.cloudflare.sent.clear()
        self.assert_refused(self.undo(change["id"]), 409, "changed")
        self.assert_nothing_sent()
        self.assertEqual(self.app("acc-notes")["session_duration"], "1h")
        # The page is told, so that it stops offering it.
        self.assertTrue(self.overview()["account"]["change"]["stale"])

    def test_a_rule_renamed_since_is_reason_enough(self):
        self.edit("cf:books.example.org", 0, add=["kim@example.org"])
        self.app("acc-books")["policies"][0]["name"] = "Readers and friends"
        WORLD.cloudflare.sent.clear()
        self.assert_refused(self.undo(), 409, "changed")
        self.assert_nothing_sent()

    def test_after_it_has_changed_at_cloudflare_the_page_gets_the_new_picture_at_once(self):
        self.app("acc-notes")["policies"][0]["include"].append(email("later@example.org"))
        self.assert_refused(self.switch("cf:notes.example.org", self.door("Readers")), 409, "changed")
        self.assert_nothing_sent()
        # Nothing was thrown away and nothing but the applications was read again.
        self.assertIn({"t": "email", "v": "later@example.org"},
                      self.service("cf:notes.example.org")["rules"][0]["include"])

    # --- requests without an answer ---------------------------------------------------------------

    def test_an_application_that_was_made_without_an_answer_is_found_and_can_be_taken_back(self):
        known = set(WORLD.cloudflare.apps)
        WORLD.cloudflare.answers_lost = 1
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        answer = response.get_json()
        self.assertEqual((answer["made"], answer["verified"]), (True, True))
        self.assertEqual(len(set(WORLD.cloudflare.apps) - known), 1)
        self.assertEqual(self.undo(answer["change"]).status_code, 200)
        self.assertEqual(set(WORLD.cloudflare.apps), known)

    def test_a_rule_that_was_changed_without_an_answer_counts_as_changed(self):
        before = copy.deepcopy(self.app("acc-intranet"))
        WORLD.cloudflare.answers_lost = 4
        response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        self.assertEqual(len(self.sent()), 4)
        self.assertEqual([rule["name"] for rule in self.app("acc-intranet")["policies"]], ["Owner"])
        # Taking back goes the same way: every request is carried out, and none is answered.
        WORLD.cloudflare.answers_lost = 4
        WORLD.cloudflare.sent.clear()
        response = self.undo()
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["verified"])
        self.assertEqual(len(self.sent()), 4)
        after = self.app("acc-intranet")
        self.assertEqual([rule["name"] for rule in after["policies"]], [rule["name"] for rule in before["policies"]])
        self.assertEqual(after["allowed_idps"], before["allowed_idps"])

    def test_a_list_changed_without_an_answer_counts_as_changed(self):
        WORLD.cloudflare.answers_lost = 2
        response = self.edit("cf:notes.example.org", 0, add=["kim@example.org"], scope="door")
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual((response.get_json()["rules"], response.get_json()["verified"]), (2, True))
        WORLD.cloudflare.answers_lost = 1
        response = self.edit("cf:photos.example.org", 0, add=["anna@example.com"],
                             stamp=self.service("cf:photos.example.org")["control"]["stamp"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertIn(email("anna@example.com"), WORLD.cloudflare.policies["pol-owner-only"]["include"])

    def test_a_request_cloudflare_refused_with_a_fault_of_its_own_is_seen_not_to_be_made(self):
        WORLD.cloudflare.fail_writes = True
        response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assert_refused(response, 502, "cloudflare", partial=False, done=0, of=1, change="")

    def test_it_says_so_when_it_cannot_find_out_whether_a_request_was_made(self):
        known = set(WORLD.cloudflare.apps)
        read = account_inventory.read_apps
        calls = []

        def once_then_not(account_id):
            calls.append(account_id)
            return read(account_id) if len(calls) == 1 else ("error", [], False)
        WORLD.cloudflare.answers_lost = 1
        with mock.patch.object(account_inventory, "read_apps", once_then_not), \
                mock.patch.object(account_control, "READ_AGAIN_PAUSE", 0):
            response = self.switch("cf:photos.example.org", self.door("Readers"))
        self.assert_refused(response, 502, "unanswered", partial=False, done=0, of=1, change="")
        # It was made, in fact. Nothing keeps a record of it, so nothing here will ever delete it.
        self.assertEqual(len(set(WORLD.cloudflare.apps) - known), 1)
        self.assertIsNone(self.overview()["account"]["change"])

    def test_a_change_that_could_not_be_read_afterwards_says_so_and_is_still_taken_back(self):
        before = copy.deepcopy(self.app("acc-notes"))
        read = account_inventory.read_apps
        calls = []

        def once_then_not(account_id):
            calls.append(account_id)
            return read(account_id) if len(calls) == 1 else ("error", [], False)
        with mock.patch.object(account_inventory, "read_apps", once_then_not), \
                mock.patch.object(account_control, "READ_AGAIN_PAUSE", 0):
            response = self.switch("cf:notes.example.org", self.door("Readers"))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertFalse(response.get_json()["verified"])
        change = self.overview()["account"]["change"]
        self.assertEqual((change["unchecked"], change["stale"]), (True, False))
        self.assertEqual(self.undo(change["id"]).status_code, 200)
        self.assertEqual([self.content(rule) for rule in self.app("acc-notes")["policies"]],
                         [self.content(rule) for rule in before["policies"]])

    @staticmethod
    def content(rule):
        return {key: value for key, value in rule.items() if key not in ("id", "uid")}

    # --- faults of the gate's own -----------------------------------------------------------------

    def test_a_fault_in_the_middle_of_a_change_keeps_what_was_done_so_that_it_can_be_taken_back(self):
        before = copy.deepcopy(self.app("acc-intranet"))
        do = account_control._do  # pylint: disable=protected-access
        calls = []

        def second_one_breaks(account_id, step):
            calls.append(step["do"])
            if len(calls) == 2:
                raise RuntimeError("a fault of the gate's own")
            return do(account_id, step)
        with mock.patch.object(account_control, "_do", second_one_breaks):
            response = self.switch("cf:intranet.example.org", self.door("Owner"))
        self.assertEqual(response.status_code, 502)
        answer = response.get_json()
        self.assertEqual((answer["error"], answer["partial"], answer["done"], answer["of"]), ("unanswered", True, 1, 4))
        response = self.undo(answer["change"])
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.app("acc-intranet")["allowed_idps"], before["allowed_idps"])

    def test_a_fault_outside_the_requests_is_answered_in_a_way_the_page_can_read(self):
        with mock.patch.object(account_control, "switch_door", side_effect=RuntimeError("a fault")):
            response = self.switch("cf:notes.example.org", self.door("Readers"))
        self.assert_refused(response, 500, "fault")
        with mock.patch.object(account_control, "edit_list", side_effect=RuntimeError("a fault")):
            self.assert_refused(self.edit("cf:notes.example.org", 0, add=["kim@example.org"]), 500, "fault")
        with mock.patch.object(account_control, "undo", side_effect=RuntimeError("a fault")):
            self.assert_refused(self.post("/ui/gate/account/undo", {"change": "x"}), 500, "fault")

    def test_a_rule_without_an_id_has_no_list(self):
        self.app("acc-books")["policies"][0].pop("id")
        view = sample.Cloudflare._rule_view  # pylint: disable=protected-access

        def nameless(cloudflare, entry, place):
            if isinstance(entry, dict) and "id" not in entry:
                return dict(entry, reusable=False, precedence=place)
            return view(cloudflare, entry, place)
        with mock.patch.object(sample.Cloudflare, "_rule_view", nameless):
            self.refresh()
            self.assertFalse(self.service("cf:books.example.org", self.model)["rules"][0]["people"])
            self.assert_refused(self.edit("cf:books.example.org", 0, add=["kim@example.org"]), 409, "no_list")
        self.assert_nothing_sent()


class PlanTest(unittest.TestCase):
    """What would be sent, worked out without sending anything."""

    def row(self, app_id, rules, idps=(), **more):
        row = {"id": app_id, "type": "self_hosted", "name": app_id, "domain": app_id + ".example.org",
               "self_hosted_domains": [app_id + ".example.org"], "session_duration": "24h",
               "allowed_idps": list(idps), "auto_redirect_to_identity": False, "policies": rules}
        row.update(more)
        return row

    def rule(self, rule_id, people, place=1, decision="allow", **more):
        rule = {"id": rule_id, "name": "Rule " + rule_id, "decision": decision, "precedence": place,
                "include": [email(person) for person in people], "require": [], "exclude": [], "reusable": False,
                "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z", "uid": rule_id}
        rule.update(more)
        return rule

    def service(self, mode="own", form="own", host="a.example.org", path=""):
        return {"hostname": host, "real_path": path, "control": {"mode": mode, "form": form, "why": ""}}

    def test_a_rule_that_already_reads_like_the_new_one_is_not_sent(self):
        same = self.rule("m1", ["a@example.org"])
        target = self.row("a", [dict(same, id="t1", uid="t1"), self.rule("t2", ["b@example.org"], place=2)])
        steps = account_control.plan_switch(self.service(), target, self.row("m", [same]))
        self.assertEqual([(step["do"], step.get("rule")) for step in steps], [("rule_delete", "t2")])

    def test_what_cloudflare_sets_itself_is_never_part_of_what_is_sent(self):
        target = self.row("a", [self.rule("t1", ["b@example.org"])])
        steps = account_control.plan_switch(self.service(), target, self.row("m", [self.rule("m1", ["a@example.org"])]))
        self.assertEqual(sorted(steps[0]["body"]), ["decision", "exclude", "include", "name", "precedence", "require"])
        self.assertEqual(sorted(steps[0]["before"]), ["decision", "exclude", "include", "name", "precedence", "require"])

    def test_the_sign_in_methods_follow_the_door_only_where_they_are_part_of_it(self):
        named = self.rule("m1", ["a@example.org"], require=[{"login_method": {"id": "idp-1"}}])
        plain = self.rule("m2", ["a@example.org"])

        def wanted(mine, theirs, rule):
            return account_control._wanted_idps(  # pylint: disable=protected-access
                self.row("a", [], idps=mine), self.row("m", [rule], idps=theirs))
        # The rule names its method: the application only has to offer it.
        self.assertIsNone(wanted([], ["idp-1"], named))
        self.assertIsNone(wanted(["idp-1", "idp-2"], ["idp-1"], named))
        self.assertEqual(wanted(["idp-2"], ["idp-1"], named), ["idp-1"])
        # It does not: the application's own choice is part of the door.
        self.assertIsNone(wanted(["idp-1"], ["idp-1"], plain))
        self.assertEqual(wanted([], ["idp-1"], plain), ["idp-1"])
        self.assertEqual(wanted(["idp-1"], [], plain), [])

    def test_a_door_that_asks_nobody_to_sign_in_leaves_the_sign_in_page_alone(self):
        everyone = self.rule("m1", [], decision="bypass", include=[{"everyone": {}}])
        networks = self.rule("m2", [], decision="bypass", include=[{"ip": {"ip": "198.51.100.0/24"}}])
        named = self.rule("m3", ["a@example.org"], place=2)

        def wanted(*rules):
            return account_control._wanted_idps(  # pylint: disable=protected-access
                self.row("a", [], idps=["idp-2"]), self.row("m", list(rules), idps=["idp-1"]))
        # Nobody signs in at such a door, so what its application offers for signing in is not part of it.
        self.assertIsNone(wanted(everyone))
        self.assertIsNone(wanted(networks))
        self.assertIsNone(wanted(everyone, named))
        # Somebody does at this one: networks pass, and the rest sign in.
        self.assertEqual(wanted(networks, named), ["idp-1"])

        target = self.row("a", [self.rule("t1", ["b@example.org"])], idps=["idp-2"])
        steps = account_control.plan_switch(self.service(), target, self.row("m", [everyone], idps=["idp-1"]))
        self.assertEqual([step["do"] for step in steps], ["rule_put"])

    def test_going_straight_to_the_sign_in_method_needs_exactly_one(self):
        plain = self.rule("m1", ["a@example.org"])
        model = self.row("m", [plain], idps=["idp-1"], auto_redirect_to_identity=True)
        target = self.row("a", [self.rule("t1", ["b@example.org"])], idps=["idp-2"], auto_redirect_to_identity=False)
        sent = [step for step in account_control.plan_switch(self.service(), target, model) if step["do"] == "app_put"]
        self.assertEqual([(step["body"]["allowed_idps"], step["body"]["auto_redirect_to_identity"]) for step in sent],
                         [(["idp-1"], True)])
        two = dict(model, allowed_idps=["idp-1", "idp-3"])
        sent = [step for step in account_control.plan_switch(self.service(), target, two) if step["do"] == "app_put"]
        self.assertEqual([step["body"]["auto_redirect_to_identity"] for step in sent], [False])
        made = account_control.plan_switch(self.service(mode="new", form=""), None, two)
        self.assertEqual((made[0]["do"], made[0]["body"]["auto_redirect_to_identity"], made[0]["body"]["allowed_idps"]),
                         ("app_post", False, ["idp-1", "idp-3"]))

    def test_a_part_of_an_address_never_gets_an_application_made_for_it(self):
        with self.assertRaises(account_control.Refused) as raised:
            account_control.plan_switch(self.service(mode="new", form="", path="/admin"), None,
                                        self.row("m", [self.rule("m1", ["a@example.org"])]))
        self.assertEqual((raised.exception.code, raised.exception.details), ("fixed", {"why": "path"}))

    def test_a_door_without_a_rule_for_people_is_not_copied(self):
        machine = self.rule("m1", [], decision="non_identity", include=[{"service_token": {"token_id": "t"}}])
        with self.assertRaises(account_control.Refused) as raised:
            account_control.plan_switch(self.service(), self.row("a", []), self.row("m", [machine]))
        self.assertEqual(raised.exception.code, "door_fixed")

    # --- sign-in methods and rules, in the order that never opens wider than the old door or the new one ---

    everyone = [{"everyone": {}}]

    @staticmethod
    def order(steps):
        return [step["do"] for step in steps]

    def test_fewer_ways_to_sign_in_are_sent_before_the_rules(self):
        target = self.row("a", [self.rule("t1", [], include=self.everyone)], idps=[])
        model = self.row("m", [self.rule("m1", ["a@example.org"])], idps=["idp-1"])
        steps = account_control.plan_switch(self.service(), target, model)
        self.assertEqual(self.order(steps), ["app_put", "rule_put"])
        self.assertEqual((steps[0]["body"]["allowed_idps"], steps[0]["before"]["allowed_idps"]), (["idp-1"], []))

    def test_more_ways_to_sign_in_are_sent_after_the_rules(self):
        # Everyone by one method, to one person by any method. Sent first, the wider choice of
        # methods would meet the rule that lets everyone in.
        target = self.row("a", [self.rule("t1", [], include=self.everyone)], idps=["idp-1"])
        model = self.row("m", [self.rule("m1", ["a@example.org"])], idps=[])
        steps = account_control.plan_switch(self.service(), target, model)
        self.assertEqual(self.order(steps), ["rule_put", "app_put"])
        self.assertEqual((steps[1]["body"]["allowed_idps"], steps[1]["before"]["allowed_idps"]), ([], ["idp-1"]))

    def test_a_choice_that_only_overlaps_goes_through_what_both_offer(self):
        target = self.row("a", [self.rule("t1", [], include=self.everyone)], idps=["idp-1", "idp-2"],
                          auto_redirect_to_identity=False)
        model = self.row("m", [self.rule("m1", [], include=[{"email_domain": {"domain": "example.org"}}])],
                         idps=["idp-2", "idp-3"])
        steps = account_control.plan_switch(self.service(), target, model)
        self.assertEqual(self.order(steps), ["app_put", "rule_put", "app_put"])
        self.assertEqual([step["body"]["allowed_idps"] for step in (steps[0], steps[2])], [["idp-2"], ["idp-2", "idp-3"]])
        # Each one is taken back to what stood right before it.
        self.assertEqual([step["before"]["allowed_idps"] for step in (steps[0], steps[2])], [["idp-1", "idp-2"], ["idp-2"]])

    def test_with_no_method_in_common_only_people_who_are_named_meet_the_other_methods(self):
        named_old, named_new = self.rule("t1", ["b@example.org"]), self.rule("m1", ["a@example.org"])
        wide_old, wide_new = self.rule("t1", [], include=self.everyone), self.rule(
            "m1", [], include=self.everyone, require=[{"geo": {"country_code": "DK"}}])

        def plan(old, new):
            return self.order(account_control.plan_switch(
                self.service(), self.row("a", [old], idps=["idp-2"]), self.row("m", [new], idps=["idp-1"])))
        # The new rules name their people: they come first, and those people meet the old method for a moment.
        self.assertEqual(plan(named_old, named_new), ["rule_put", "app_put"])
        self.assertEqual(plan(wide_old, named_new), ["rule_put", "app_put"])
        # Only the old rules do: the methods come first.
        self.assertEqual(plan(named_old, wide_new), ["app_put", "rule_put"])
        # Neither does. Whichever came first, people nobody named would get in by a method nobody chose for them.
        with self.assertRaises(account_control.Refused) as raised:
            plan(wide_old, wide_new)
        self.assertEqual(raised.exception.code, "methods")

    def test_an_old_door_nobody_signed_in_at_takes_the_methods_first(self):
        open_door = self.rule("t1", [], decision="bypass", include=self.everyone)
        target = self.row("a", [open_door], idps=["idp-2"])
        model = self.row("m", [self.rule("m1", [], include=self.everyone)], idps=["idp-1"])
        self.assertEqual(self.order(account_control.plan_switch(self.service(), target, model)), ["app_put", "rule_put"])

    def test_rules_that_stay_as_they_are_need_one_request_for_the_methods(self):
        target = self.row("a", [self.rule("t1", ["a@example.org"], name="Same")], idps=["idp-2"])
        model = self.row("m", [self.rule("m1", ["a@example.org"], name="Same")], idps=["idp-1"])
        self.assertEqual(self.order(account_control.plan_switch(self.service(), target, model)), ["app_put"])

    def test_one_choice_of_methods_lies_within_another(self):
        within = account_control._within  # pylint: disable=protected-access
        # An empty choice stands for every method.
        self.assertTrue(within(["a"], []))
        self.assertTrue(within([], []))
        self.assertFalse(within([], ["a"]))
        self.assertTrue(within(["a"], ["a", "b"]))
        self.assertFalse(within(["a", "c"], ["a", "b"]))

    def test_people_are_named_when_every_rule_that_lets_in_lists_addresses_or_domains(self):
        named = account_control._only_named  # pylint: disable=protected-access
        self.assertTrue(named([self.rule("a", ["a@example.org"])]))
        self.assertTrue(named([self.rule("a", [], include=[{"email_domain": {"domain": "example.org"}}])]))
        self.assertFalse(named([self.rule("a", [], include=self.everyone)]))
        self.assertFalse(named([self.rule("a", ["a@example.org"]), self.rule("b", [], include=[{"group": {"id": "g"}}])]))
        # A rule that lets networks past says nothing about who signs in.
        self.assertTrue(named([self.rule("a", ["a@example.org"]),
                               self.rule("b", [], decision="bypass", include=[{"ip": {"ip": "203.0.113.0/24"}}])]))
        self.assertFalse(named([]))

    # --- an application that is made after the wildcard one that decided for the name ---

    def test_a_new_application_is_the_deciding_one_over_again_for_one_name(self):
        key = self.rule("k1", [], place=2, decision="non_identity", include=[{"service_token": {"token_id": "t"}}])
        decider = self.row("w", [self.rule("w1", ["w@example.org"]), key], idps=["idp-9"], domain="*.example.org",
                           self_hosted_domains=["*.example.org"],
                           destinations=[{"type": "public", "uri": "*.example.org"}], session_duration="6h",
                           cors_headers={"allow_all_origins": True}, custom_deny_url="https://example.org/no",
                           app_launcher_visible=False, auto_redirect_to_identity=True)
        model = self.row("m", [self.rule("m1", ["a@example.org"])], idps=["idp-1", "idp-2"], session_duration="1h",
                         app_launcher_visible=True)
        service = self.service(mode="new", form="", host="photos.example.org")
        steps = account_control.plan_switch(service, None, model, decider)
        self.assertEqual(self.order(steps), ["app_post"])
        body = steps[0]["body"]
        self.assertEqual((body["name"], body["domain"], body["self_hosted_domains"], body["type"]),
                         ("photos.example.org", "photos.example.org", ["photos.example.org"], "self_hosted"))
        self.assertNotIn("destinations", body)
        # How it behaves comes from the application that decided until now; who signs in how, from the door.
        self.assertEqual((body["session_duration"], body["cors_headers"], body["custom_deny_url"],
                          body["app_launcher_visible"]), ("6h", {"allow_all_origins": True}, "https://example.org/no", False))
        self.assertEqual((body["allowed_idps"], body["auto_redirect_to_identity"]), (["idp-1", "idp-2"], False))
        self.assertEqual([(rule["decision"], rule["include"]) for rule in body["policies"]],
                         [("allow", [email("a@example.org")]), ("non_identity", [{"service_token": {"token_id": "t"}}])])
        for rule in body["policies"]:
            for key_name in ("id", "uid", "precedence", "reusable", "created_at", "updated_at"):
                self.assertNotIn(key_name, rule)

    def test_a_new_application_keeps_the_sign_in_page_of_the_deciding_one_where_the_door_allows(self):
        decider = self.row("w", [self.rule("w1", ["w@example.org"])], idps=["idp-1"], auto_redirect_to_identity=True)
        model = self.row("m", [self.rule("m1", ["a@example.org"])], idps=["idp-1"])
        body = account_control.plan_switch(self.service(mode="new", form=""), None, model, decider)[0]["body"]
        self.assertEqual((body["allowed_idps"], body["auto_redirect_to_identity"]), (["idp-1"], True))

    def test_links_are_only_used_where_every_rule_of_the_new_application_is_a_shared_one(self):
        shared_door = self.rule("m1", ["a@example.org"], reusable=True)
        shared_key = self.rule("k1", [], decision="non_identity", include=[{"service_token": {"token_id": "t"}}],
                               reusable=True)
        own_key = dict(shared_key, reusable=False)
        service = self.service(mode="new", form="")

        def rules(model_rule, key):
            return account_control.plan_switch(service, None, self.row("m", [model_rule]),
                                               self.row("w", [self.rule("w1", ["w@example.org"]), key]))[0]["body"]["policies"]
        self.assertEqual(rules(shared_door, shared_key), ["m1", "k1"])
        self.assertTrue(all(isinstance(rule, dict) for rule in rules(shared_door, own_key)))
        self.assertTrue(all(isinstance(rule, dict) for rule in rules(dict(shared_door, reusable=False), shared_key)))


if __name__ == "__main__":
    unittest.main()
