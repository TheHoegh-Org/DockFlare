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
# dockflare/dev/test_gate_devices.py
"""Tests for the devices side of the gate view.

Your own devices are the ones that run the Cloudflare One client (WARP) and
are enrolled in the account's Zero Trust organisation. These tests cover what
is read about them, the door "Only my devices", and containers that are
shared with them privately, without an address on the internet.

They run on the sample world (sample.py): Docker and Cloudflare are stand-ins
that keep what DockFlare writes, so a change can be read back.

    python -m unittest discover -s dockflare/dev
"""
import datetime as dt
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position

WORLD = sample.install(quiet=True)

from app import config  # noqa: E402  pylint: disable=wrong-import-position
from app.core import device_door, private_access, state_manager, warp_status  # noqa: E402  pylint: disable=wrong-import-position
from app.core import gate_overview as gate  # noqa: E402  pylint: disable=wrong-import-position

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 28, 17, 30, tzinfo=UTC)
TUNNEL, NETWORK = sample.TUNNEL, sample.NETWORK
OURS = private_access.COMMENT_PREFIX

DEVICE_RULE = {"device_posture": {"integration_uid": "chk-1"}}
ONLY_DEVICES = [{"decision": "allow", "include": [{"everyone": {}}], "require": [DEVICE_RULE]}]


def entries():
    """What DockFlare remembers as shared, by container name."""
    return {entry["name"]: entry for entry in private_access.entries_snapshot()}


def address_routes():
    """The address routes Cloudflare holds, as {range: comment}."""
    return {row["network"]: row["comment"] for row in WORLD.cloudflare.routes.values()}


def name_routes():
    return {row["hostname"]: row["comment"] for row in WORLD.cloudflare.name_routes.values()}


def container(name):
    return WORLD.docker.get(name)


# --- the model: no Docker, no Cloudflare ------------------------------------------------------------

class DeviceCheckInADoorTest(unittest.TestCase):
    def test_a_required_device_check_is_a_check_of_its_own(self):
        described = gate.describe_policies(ONLY_DEVICES)
        self.assertFalse(described["public"])
        self.assertEqual(described["checks"]["device"], {"ids": ["chk-1"]})
        # Anyone may sign in; it is the device that decides.
        self.assertTrue(described["checks"]["list"]["everyone"])
        self.assertEqual(described["other_rules"], [])

    def test_a_door_that_only_lets_checked_devices_in(self):
        described = gate.describe_policies([{"decision": "allow", "include": [DEVICE_RULE]}])
        self.assertEqual(described["checks"]["device"], {"ids": ["chk-1"]})
        self.assertTrue(described["checks"]["list"]["everyone"])

    def test_a_list_and_a_device_check_are_both_kept(self):
        described = gate.describe_policies([{"decision": "allow", "include": [{"email": {"email": "a@example.com"}}],
                                             "require": [DEVICE_RULE]}])
        self.assertEqual(described["checks"]["device"], {"ids": ["chk-1"]})
        self.assertEqual(described["checks"]["list"]["emails"], ["a@example.com"])
        self.assertFalse(described["checks"]["list"]["everyone"])

    def test_one_way_in_without_the_check_means_the_door_does_not_ask_for_it(self):
        described = gate.describe_policies(ONLY_DEVICES + [{"decision": "allow",
                                                            "include": [{"email": {"email": "a@example.com"}}]}])
        self.assertIsNone(described["checks"]["device"])

    def test_a_door_that_lets_everyone_through_has_no_device_check(self):
        described = gate.describe_policies([{"decision": "bypass", "include": [{"everyone": {}}]}])
        self.assertTrue(described["public"])
        self.assertIsNone(described["checks"]["device"])

    def test_the_ids_of_the_checks_are_found_wherever_they_stand(self):
        policies = [{"include": [DEVICE_RULE], "require": [{"device_posture": {"integration_uid": "chk-2"}}]},
                    {"require": [DEVICE_RULE, {"device_posture": {}}, "nonsense"]}, "nonsense"]
        self.assertEqual(device_door.posture_ids(policies), ["chk-1", "chk-2"])
        self.assertEqual(device_door.posture_ids(None), [])

    def test_a_refused_sign_in_at_a_device_door_was_probably_the_device(self):
        door = {"checks": gate.describe_policies(ONLY_DEVICES)["checks"]}
        self.assertEqual(gate.infer_stop_reason({"email": "a@example.com"}, door), "device")

    def test_with_a_country_rule_too_the_log_cannot_tell_which_it_was(self):
        policies = [dict(ONLY_DEVICES[0], exclude=[{"geo": {"country_code": "RU"}}])]
        door = {"checks": gate.describe_policies(policies)["checks"]}
        self.assertEqual(gate.infer_stop_reason({"email": "a@example.com"}, door), "other")

    def test_someone_who_is_not_on_the_list_was_stopped_by_the_list(self):
        policies = [{"decision": "allow", "include": [{"email": {"email": "a@example.com"}}], "require": [DEVICE_RULE]}]
        door = {"checks": gate.describe_policies(policies)["checks"]}
        self.assertEqual(gate.infer_stop_reason({"email": "b@example.com"}, door), "list")
        self.assertEqual(gate.infer_stop_reason({"email": "a@example.com"}, door), "device")


class SplitTunnelsTest(unittest.TestCase):
    DEFAULT = {"mode": "exclude", "entries": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10"]}

    def test_a_default_profile_leaves_the_docker_network_outside(self):
        needs = private_access.split_needs(self.DEFAULT, "172.18.0.0/16")
        self.assertEqual(needs["state"], "change")
        self.assertEqual(needs["mode"], "exclude")
        self.assertEqual(needs["remove"], ["172.16.0.0/12"])
        # What is added back is the removed range without the network, and nothing more.
        self.assertEqual(needs["add"], ["172.16.0.0/15", "172.19.0.0/16", "172.20.0.0/14", "172.24.0.0/13"])

    def test_the_ranges_to_add_cover_exactly_what_was_removed_minus_the_network(self):
        import ipaddress
        needs = private_access.split_needs(self.DEFAULT, "172.18.0.0/16")
        added = sum(ipaddress.ip_network(item).num_addresses for item in needs["add"])
        self.assertEqual(added, ipaddress.ip_network("172.16.0.0/12").num_addresses - 65536)
        self.assertFalse(any(ipaddress.ip_network(item).overlaps(ipaddress.ip_network("172.18.0.0/16"))
                             for item in needs["add"]))

    def test_an_entry_that_is_exactly_the_network_is_only_removed(self):
        needs = private_access.split_needs({"mode": "exclude", "entries": ["172.18.0.0/16"]}, "172.18.0.0/16")
        self.assertEqual((needs["state"], needs["remove"], needs["add"]), ("change", ["172.18.0.0/16"], []))

    def test_an_entry_inside_the_network_is_in_the_way_too(self):
        needs = private_access.split_needs({"mode": "exclude", "entries": ["172.18.5.0/24"]}, "172.18.0.0/16")
        self.assertEqual((needs["state"], needs["remove"], needs["add"]), ("change", ["172.18.5.0/24"], []))

    def test_a_range_no_profile_leaves_out_needs_no_change(self):
        # Newer accounts answer private names from public addresses of Cloudflare's own.
        needs = private_access.split_needs({"mode": "exclude", "entries": sample.SPLIT_EXCLUDE}, "172.64.128.0/20")
        self.assertEqual((needs["state"], needs["remove"], needs["add"]), ("ok", [], []))
        older = private_access.split_needs({"mode": "exclude", "entries": sample.SPLIT_EXCLUDE}, "100.80.0.0/16")
        self.assertEqual((older["state"], older["remove"]), ("change", ["100.64.0.0/10"]))
        self.assertEqual(older["add"], ["100.64.0.0/12", "100.81.0.0/16", "100.82.0.0/15", "100.84.0.0/14",
                                        "100.88.0.0/13", "100.96.0.0/11"])

    def test_nothing_in_the_way_is_fine(self):
        needs = private_access.split_needs({"mode": "exclude", "entries": ["10.0.0.0/8", "not a range"]}, "172.18.0.0/16")
        self.assertEqual((needs["state"], needs["remove"], needs["add"]), ("ok", [], []))

    def test_a_profile_that_lists_what_it_carries(self):
        carried = private_access.split_needs({"mode": "include", "entries": ["172.16.0.0/12"]}, "172.18.0.0/16")
        self.assertEqual(carried["state"], "ok")
        missing = private_access.split_needs({"mode": "include", "entries": ["10.0.0.0/8"]}, "172.18.0.0/16")
        self.assertEqual((missing["state"], missing["add"], missing["remove"]), ("change", ["172.18.0.0/16"], []))

    def test_what_could_not_be_read_is_not_guessed(self):
        for split in (None, {}, {"mode": "something else", "entries": []}):
            self.assertEqual(private_access.split_needs(split, "172.18.0.0/16")["state"], "unknown")
        self.assertEqual(private_access.split_needs(self.DEFAULT, "not a network")["state"], "unknown")

    def test_ipv6_is_compared_with_ipv6_only(self):
        split = {"mode": "exclude", "entries": ["172.16.0.0/12", "fd00::/8"]}
        needs = private_access.split_needs(split, "fd00:dead:beef::/64")
        self.assertEqual((needs["state"], needs["remove"]), ("change", ["fd00::/8"]))
        self.assertTrue(needs["add"])


class ContainerFactsTest(unittest.TestCase):
    def test_the_name_dockers_dns_answers(self):
        self.assertEqual(private_access.private_name("postgres", "cloudflare-net"), "postgres.cloudflare-net")
        self.assertEqual(private_access.private_name("my-app-1", "net"), "my-app-1.net")
        # Docker allows names that are not host names; those have no private name.
        for name, network in (("my_app", "net"), ("My-App", "net"), ("app", "my_net"), ("-app", "net"), ("", "net")):
            self.assertEqual(private_access.private_name(name, network), "", (name, network))

    def test_the_route_for_one_address(self):
        self.assertEqual(private_access.host_route("172.18.0.40"), "172.18.0.40/32")
        self.assertEqual(private_access.host_route("fd00::5"), "fd00::5/128")

    def test_a_container_from_a_listing(self):
        info = private_access.describe_container(sample.Container(30, "postgres", ports=[5432]), NETWORK)
        self.assertEqual(info, {"id": sample.container_id(30), "name": "postgres", "running": True,
                                "ip": "172.18.0.40", "subnet": "172.18.0.0/16", "ports": [5432]})

    def test_a_container_on_another_network_has_no_address_here(self):
        info = private_access.describe_container(sample.Container(33, "backup", on_network=False), NETWORK)
        self.assertEqual((info["ip"], info["subnet"], info["running"]), ("", "", True))

    def test_a_container_from_an_inspect(self):
        inspected = mock.Mock(id="abc", status="running", attrs={
            "Name": "/web", "Config": {"ExposedPorts": {"8080/tcp": {}, "53/udp": {}}},
            "NetworkSettings": {"Ports": {"443/tcp": None}, "Networks": {
                NETWORK: {"IPAddress": "", "GlobalIPv6Address": "fd00::5", "GlobalIPv6PrefixLen": 64}}}})
        info = private_access.describe_container(inspected, NETWORK)
        self.assertEqual((info["name"], info["ip"], info["subnet"], info["ports"]), ("web", "fd00::5", "fd00::/64", [443, 8080]))

    def test_the_tunnels_own_container_is_never_shared(self):
        with mock.patch.object(config, "CLOUDFLARED_CONTAINER_NAME", "cloudflared-agent"), \
                mock.patch("socket.gethostname", return_value="0123456789ab"):
            self.assertTrue(private_access.is_infrastructure({"name": "cloudflared-agent", "id": "ffff"}))
            self.assertTrue(private_access.is_infrastructure({"name": "dockflare", "id": "0123456789abcdef"}))
            self.assertFalse(private_access.is_infrastructure({"name": "postgres", "id": "ffff"}))


class DeviceRowsTest(unittest.TestCase):
    def test_a_device_row_is_reduced_to_what_is_shown(self):
        device = warp_status.normalise_device({
            "id": "d1", "name": " MacBook ", "device_type": "Mac", "model": "MacBookPro18,3", "os_version": "15.2",
            "client_version": "2026.1", "last_seen_at": "2026-12-28T17:00:00Z",
            "last_seen_user": {"email": "Mig@Example.com"}})
        self.assertEqual(device, {"id": "d1", "name": "MacBook", "kind": "mac", "model": "MacBookPro18,3", "os": "15.2",
                                  "user": "mig@example.com", "last_seen": dt.datetime(2026, 12, 28, 17, 0, tzinfo=UTC),
                                  "client": "2026.1"})

    def test_devices_that_are_gone_are_left_out(self):
        self.assertIsNone(warp_status.normalise_device({"id": "d1", "deleted_at": "2026-01-01T00:00:00Z"}))
        self.assertIsNone(warp_status.normalise_device({"id": "d1", "revoked_at": "2026-01-01T00:00:00Z"}))
        self.assertIsNone(warp_status.normalise_device("nonsense"))


class OverviewWithDevicesTest(unittest.TestCase):
    PRIVATE = {"available": True, "reason": "", "network": NETWORK, "subnet": "172.18.0.0/16",
               "entries": [sample.private_entry(30, "postgres", [5432]),
                           sample.private_entry(32, "portainer", [8000, 9443], hostname=False),
                           sample.private_entry(34, "stopped", [80], state="waiting")],
               "containers": [{"id": "c1", "name": "wiki", "running": True, "ip": "172.18.0.9", "subnet": "", "ports": [3001]},
                              {"id": "c2", "name": "backup", "running": True, "ip": "", "subnet": "", "ports": []},
                              {"id": "c3", "name": "postgres", "running": True, "ip": "172.18.0.40", "subnet": "", "ports": []}]}
    WARP = {"status": "ok", "truncated": False, "team": {"name": "hjemme", "domain": "hjemme.cloudflareaccess.com"},
            "proxy": {"tcp": True, "udp": False},
            "split": {"mode": "exclude", "entries": ["172.16.0.0/12", "100.64.0.0/10"]},
            "posture": {"chk-1": {"type": "gateway", "name": "Gateway"}},
            "names": {"subnet": "100.80.0.0/16"},
            "devices": [{"id": "d%d" % i, "name": "Device %d" % i, "kind": "mac", "user": "a@example.com",
                         "last_seen": NOW - dt.timedelta(minutes=i)} for i in range(15)]}
    GROUPS = {"devs": {"display_name": "Devices", "policies": ONLY_DEVICES}}
    RULES = {"ha.example.com": {"hostname": "ha.example.com", "service": "http://ha:8123", "status": "active",
                                "zone_name": "example.com", "container_id": "c1", "access_policy_type": "group",
                                "access_group_id": ["devs"], "access_app_id": "app-ha"}}

    def build(self, **changes):
        arguments = {"warp": self.WARP, "private": self.PRIVATE, "now": NOW}
        arguments.update(changes)
        return gate.build_overview(self.RULES, self.GROUPS, **arguments)

    def test_without_devices_the_overview_says_nothing_about_them(self):
        model = gate.build_overview(self.RULES, self.GROUPS, now=NOW)
        self.assertIsNone(model["warp"])
        self.assertEqual(model["totals"]["private"], 0)
        self.assertNotIn("only-my-devices", [option["id"] for option in model["options"]])
        self.assertTrue(all(service["kind"] == "public" for service in model["services"]))

    def test_shared_containers_stand_behind_a_door_of_their_own(self):
        model = self.build()
        door = model["doors"][-1]
        self.assertEqual((door["id"], door["kind"]), ("devices", "devices"))
        self.assertEqual(door["services"], ["private:portainer", "private:postgres", "private:stopped"])
        self.assertEqual(door["checks"]["device"], {"ids": [], "kind": "enrolled", "names": []})
        services = {service["id"]: service for service in model["services"]}
        postgres = services["private:postgres"]
        self.assertEqual((postgres["kind"], postgres["door"], postgres["address"], postgres["status"]),
                         ("private", "devices", "postgres.cloudflare-net", "running"))
        self.assertEqual(postgres["private"], {"name": "postgres", "ip": "172.18.0.40", "host": "postgres.cloudflare-net",
                                               "ports": [5432], "state": "active", "error": "", "name_state": "ok",
                                               "since": "2026-01-01T00:00:00Z"})
        # Without a name Cloudflare took, the address is the way in.
        self.assertEqual((services["private:portainer"]["address"], services["private:portainer"]["private"]["host"]),
                         ("172.18.0.42", ""))
        self.assertEqual((services["private:stopped"]["status"], services["private:stopped"]["private"]["state"]),
                         ("stopped", "waiting"))

    def test_the_totals_stay_about_published_addresses(self):
        totals = self.build()["totals"]
        self.assertEqual((totals["services"], totals["running"], totals["asking"], totals["private"]), (1, 1, 1, 3))

    def test_a_private_door_alone_is_no_reason_to_expect_sign_ins(self):
        model = gate.build_overview({}, {}, warp=self.WARP, private=self.PRIVATE, now=NOW)
        self.assertFalse(model["sign_ins"]["expected"])

    def test_the_kind_of_device_check_is_read_from_cloudflare(self):
        door = next(door for door in self.build()["doors"] if door["id"] == "g:devs")
        self.assertEqual(door["checks"]["device"], {"ids": ["chk-1"], "kind": "gateway", "names": ["Gateway"]})
        for posture, kind in (({"chk-1": {"type": "warp", "name": "WARP"}}, "warp"),
                              ({"chk-1": {"type": "os_version", "name": "macOS"}}, "other"),
                              ({}, "unknown"), (None, "unknown")):
            model = self.build(warp=dict(self.WARP, posture=posture))
            door = next(door for door in model["doors"] if door["id"] == "g:devs")
            self.assertEqual(door["checks"]["device"]["kind"], kind, posture)

    def test_the_door_only_my_devices_is_offered_before_it_exists(self):
        options = {option["id"]: option for option in self.build()["options"]}
        self.assertEqual(options["only-my-devices"], {"id": "only-my-devices", "kind": "auth", "name": "Only my devices",
                                                      "system": True, "empty": False, "device": True, "new": True})
        self.assertTrue(options["devs"]["device"])
        self.assertFalse(options[""]["device"])

    def test_once_it_exists_it_is_an_option_like_the_others(self):
        groups = dict(self.GROUPS, **{"only-my-devices": {"display_name": "Only my devices", "policies": ONLY_DEVICES,
                                                           "system_policy": True}})
        options = [option for option in gate.build_overview(self.RULES, groups, warp=self.WARP, now=NOW)["options"]
                   if option["id"] == "only-my-devices"]
        self.assertEqual(len(options), 1)
        self.assertNotIn("new", options[0])
        self.assertTrue(options[0]["system"])

    def test_what_is_told_about_the_devices(self):
        block = self.build()["warp"]
        self.assertEqual((block["status"], block["count"], block["team"], block["proxy"]),
                         ("ok", 15, "hjemme", {"tcp": True, "udp": False}))
        self.assertEqual(len(block["devices"]), gate.DEVICES_SHOWN)
        self.assertEqual(block["devices"][0], {"name": "Device 0", "kind": "mac", "user": "a@example.com",
                                               "last_seen": "2026-12-28T17:30:00Z"})
        self.assertEqual(block["private"], {"available": True, "reason": "", "network": NETWORK, "subnet": "172.18.0.0/16"})
        self.assertEqual((block["split"]["state"], block["split"]["remove"]), ("change", ["172.16.0.0/12"]))
        # The range a private name is answered from is checked the same way.
        self.assertEqual((block["names"]["state"], block["names"]["subnet"], block["names"]["remove"]),
                         ("change", "100.80.0.0/16", ["100.64.0.0/10"]))

    def test_what_could_be_shared_leaves_out_what_already_is(self):
        block = self.build()["warp"]
        self.assertEqual(block["containers"], [
            {"name": "backup", "reachable": False, "ports": [], "published": False},
            {"name": "wiki", "reachable": True, "ports": [3001], "published": True}])
        self.assertEqual(block["containers_total"], 2)

    def test_what_cloudflare_did_not_say_stays_unknown(self):
        block = self.build(warp={"status": "forbidden", "devices": []})["warp"]
        self.assertEqual((block["status"], block["count"], block["team"], block["proxy"], block["names"]),
                         ("forbidden", 0, "", None, None))
        self.assertEqual(block["split"]["state"], "unknown")
        self.assertEqual(self.build(private=dict(self.PRIVATE, subnet=""))["warp"]["split"], None)


# --- the sample world -------------------------------------------------------------------------------

class SampleCase(unittest.TestCase):
    scenario = "warp"

    def setUp(self):
        WORLD.load(self.scenario)
        self.client = WORLD.app.test_client()
        self.token = self.overview()["csrf"]
        WORLD.cloudflare.seen.clear()

    def overview(self):
        response = self.client.get("/ui/gate/overview")
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def share(self, name, share=True, token=None):
        return self.client.post("/ui/gate/private", json={"container": name, "share": share},
                                headers={"X-CSRFToken": self.token if token is None else token})

    def switch(self, rule_key, group_id):
        return self.client.post("/ui/gate/access", json={"rule_key": rule_key, "group_id": group_id},
                                headers={"X-CSRFToken": self.token})

    def asked(self, path_end):
        return [(method, url) for method, url, _params in WORLD.cloudflare.seen if url.endswith(path_end)]


class DevicesOverviewTest(SampleCase):
    def test_the_gate_shows_the_devices_and_what_only_they_reach(self):
        model = self.overview()
        self.assertEqual(model["totals"], {"services": 8, "running": 7, "stopped": 1, "open": 3, "asking": 5,
                                           "unknown": 0, "private": 2, "limited": 0, "closed": 0, "networks": 0})
        block = model["warp"]
        self.assertEqual((block["status"], block["count"], block["team"]), ("ok", 3, "hjemme"))
        self.assertEqual([device["name"] for device in block["devices"]], ["MacBook", "iPhone", "iPad"])
        self.assertEqual(block["proxy"], {"tcp": True, "udp": False})
        self.assertEqual(block["private"], {"available": True, "reason": "", "network": NETWORK, "subnet": sample.SUBNET})
        self.assertEqual((block["split"]["state"], block["split"]["remove"]), ("change", ["172.16.0.0/12"]))
        self.assertEqual((block["names"]["state"], block["names"]["remove"]), ("change", ["100.64.0.0/10"]))

        doors = {door["id"]: door for door in model["doors"]}
        self.assertEqual(doors["g:only-my-devices"]["checks"]["device"],
                         {"ids": [sample.DEVICE_CHECK], "kind": "gateway", "names": ["DockFlare: enrolled device"]})
        self.assertTrue(doors["g:only-my-devices"]["system"])
        self.assertEqual((doors["g:only-my-devices"]["allowed"], doors["g:only-my-devices"]["reasons"]), (3, {"device": 1}))
        self.assertEqual(doors["devices"]["services"], ["private:portainer", "private:postgres"])

    def test_shared_containers_are_not_listed_as_unshared_and_cannot_be_shared_twice(self):
        model = self.overview()
        self.assertNotIn("postgres", model["unshared"]["names"])
        offered = {item["name"]: item for item in model["warp"]["containers"]}
        self.assertNotIn("postgres", offered)
        self.assertNotIn("portainer", offered)
        self.assertEqual(offered["backup"], {"name": "backup", "reachable": False, "ports": [], "published": False})
        self.assertEqual(offered["homeassistant"], {"name": "homeassistant", "reachable": True, "ports": [8123],
                                                    "published": True})
        self.assertNotIn("staging", offered)   # not running

    def test_each_part_is_asked_for_once_and_then_reused(self):
        WORLD.cloudflare.seen.clear()
        warp_status.forget_cached()
        self.overview()
        self.overview()
        for path in ("/devices/physical-devices", "/devices/settings", "/devices/policy/include",
                     "/devices/policy/exclude", "/devices/posture", "/access/organizations",
                     "/zerotrust/subnets/initial_resolved_ip/v4"):
            self.assertEqual(self.asked(path), [("GET", "https://api.cloudflare.com/client/v4/accounts/%s%s"
                                                 % (sample.ACCOUNT, path))], path)

    def test_the_page_itself_does_not_wait_for_cloudflare(self):
        warp_status.forget_cached()
        WORLD.cloudflare.seen.clear()
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.asked("/devices/physical-devices"), [])
        self.assertIn('data-private-url="/ui/gate/private"', response.get_data(as_text=True))

    def test_a_long_device_list_is_read_page_by_page(self):
        WORLD.cloudflare.device_page = 1
        warp_status.forget_cached()
        self.assertEqual(self.overview()["warp"]["count"], 3)
        self.assertEqual(len(self.asked("/devices/physical-devices")), 3)

    def test_a_profile_that_lists_what_it_carries(self):
        WORLD.cloudflare.split_include = ["172.18.0.0/16"]
        warp_status.forget_cached()
        block = self.overview()["warp"]
        self.assertEqual((block["split"]["mode"], block["split"]["state"]), ("include", "ok"))
        self.assertEqual((block["names"]["state"], block["names"]["add"]), ("change", ["100.80.0.0/16"]))


class RefusedDevicesTest(SampleCase):
    scenario = "nodevices"

    def test_a_token_that_may_not_read_devices_is_reported_as_such(self):
        block = self.overview()["warp"]
        self.assertEqual((block["status"], block["count"], block["devices"], block["proxy"], block["names"]),
                         ("forbidden", 0, [], None, None))
        self.assertEqual(block["split"]["state"], "unknown")
        # The team name comes from Access, which this token may read.
        self.assertEqual(block["team"], "hjemme")
        door = next(door for door in self.overview()["doors"] if door["id"] == "g:only-my-devices")
        self.assertEqual(door["checks"]["device"]["kind"], "unknown")

    def test_what_is_shared_is_shown_all_the_same(self):
        model = self.overview()
        self.assertEqual(model["totals"]["private"], 2)
        self.assertTrue(model["warp"]["private"]["available"])

    def test_the_refusal_is_remembered_instead_of_asked_again(self):
        WORLD.cloudflare.seen.clear()
        self.overview()
        self.assertEqual(self.asked("/devices/physical-devices"), [])


class NoDevicesYetTest(SampleCase):
    scenario = "full"

    def test_an_account_without_devices(self):
        model = self.overview()
        block = model["warp"]
        self.assertEqual((block["status"], block["count"], block["proxy"]), ("ok", 0, {"tcp": False, "udp": False}))
        self.assertEqual(model["totals"]["private"], 0)
        self.assertNotIn("devices", [door["id"] for door in model["doors"]])
        self.assertTrue(next(option for option in model["options"] if option["id"] == "only-my-devices")["new"])


class ShareTest(SampleCase):
    def assert_refused(self, response, status, error):
        self.assertEqual((response.status_code, response.get_json()), (status, {"success": False, "error": error}))

    def test_a_container_is_shared_by_address_and_by_name(self):
        before_routes = dict(WORLD.cloudflare.routes)
        response = self.share("homeassistant")
        self.assertEqual((response.status_code, response.get_json()), (200, {"success": True, "changed": True}))
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/teamnet/routes"), ("POST", "/zerotrust/routes/hostname")])

        # One address, never a range, on DockFlare's own tunnel, marked as DockFlare's.
        created = [row for route_id, row in WORLD.cloudflare.routes.items() if route_id not in before_routes]
        self.assertEqual([(row["network"], row["tunnel_id"], row["comment"]) for row in created],
                         [("172.18.0.41/32", TUNNEL, OURS + "homeassistant")])
        self.assertEqual(name_routes()["homeassistant.cloudflare-net"], OURS + "homeassistant")

        entry = entries()["homeassistant"]
        self.assertEqual((entry["state"], entry["ip"], entry["hostname"], entry["name_state"], entry["ports"]),
                         ("active", "172.18.0.41", "homeassistant.cloudflare-net", "ok", [8123]))
        self.assertEqual(entry["route_id"], created[0]["id"])
        self.assertTrue(entry["route_owned"] and entry["hostname_owned"])

        services = {service["id"]: service for service in self.overview()["services"]}
        self.assertEqual(services["private:homeassistant"]["address"], "homeassistant.cloudflare-net")
        # The address on the internet it also has is untouched.
        self.assertEqual(services["ha.example.com"]["door"], "g:only-my-devices")

    def test_it_is_written_to_the_state_file(self):
        self.share("homeassistant")
        with open(os.environ["STATE_FILE_PATH"], encoding="utf-8") as handle:
            import json
            saved = json.load(handle)
        self.assertEqual(sorted(saved["private_access"]["entries"]), ["homeassistant", "portainer", "postgres"])
        # And read back from it: nothing about the existing state changed shape.
        state_manager.load_state()
        self.assertEqual(sorted(entries()), ["homeassistant", "portainer", "postgres"])
        self.assertEqual(entries()["homeassistant"]["ip"], "172.18.0.41")
        with state_manager.state_lock:
            self.assertTrue(any(key.startswith("ha.example.com") for key in state_manager.managed_rules))

    def test_sharing_what_is_shared_changes_nothing(self):
        response = self.share("postgres")
        self.assertEqual(response.get_json(), {"success": True, "changed": False})
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_what_cannot_be_shared(self):
        before = entries()
        self.assert_refused(self.share("staging"), 409, "not_running")        # stopped
        self.assert_refused(self.share("no-such-container"), 409, "not_running")
        self.assert_refused(self.share("backup"), 409, "not_on_network")      # another Docker network
        with mock.patch.object(config, "CLOUDFLARED_CONTAINER_NAME", "wiki"):
            self.assert_refused(self.share("wiki"), 409, "not_allowed")       # the tunnel's own container
        self.assertEqual(WORLD.cloudflare.changes(), [])
        self.assertEqual(entries(), before)

    def test_a_request_that_makes_no_sense(self):
        for body in ({}, {"container": "wiki"}, {"container": "", "share": True}, {"container": "wiki", "share": "yes"}):
            response = self.client.post("/ui/gate/private", json=body, headers={"X-CSRFToken": self.token})
            self.assert_refused(response, 400, "bad_request")
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_without_the_page_token_nothing_happens(self):
        self.assertEqual(self.share("wiki", token="").status_code, 400)
        self.assertEqual(self.share("wiki", token="made-up").status_code, 400)
        self.assertEqual(self.share("postgres", share=False, token="made-up").status_code, 400)
        self.assertEqual(WORLD.cloudflare.changes(), [])
        self.assertIn("postgres", entries())

    def test_when_cloudflare_does_not_take_the_name_the_address_still_works(self):
        WORLD.cloudflare.names_refused = True
        self.assertEqual(self.share("wiki").get_json(), {"success": True, "changed": True})
        entry = entries()["wiki"]
        self.assertEqual((entry["state"], entry["name_state"], entry["hostname_route_id"]), ("active", "refused", None))
        self.assertIn("172.18.0.18/32", address_routes())
        service = next(s for s in self.overview()["services"] if s["id"] == "private:wiki")
        self.assertEqual((service["address"], service["private"]["host"]), ("172.18.0.18", ""))

    def test_a_container_whose_name_is_not_a_host_name_is_shared_by_address(self):
        container("wiki").attrs["Names"] = ["/my_wiki"]
        self.assertEqual(self.share("my_wiki").get_json(), {"success": True, "changed": True})
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/teamnet/routes")])
        self.assertEqual((entries()["my_wiki"]["hostname"], entries()["my_wiki"]["name_state"]), ("", "off"))

    def test_an_address_another_tunnel_already_routes_is_left_alone(self):
        WORLD.cloudflare.routes["theirs"] = {"id": "theirs", "network": "172.18.0.18/32", "tunnel_id": "another",
                                             "tunnel_name": "another-tunnel", "comment": "", "deleted_at": None}
        with self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 409, "route_taken")
        self.assertNotIn("wiki", entries())
        self.assertEqual(WORLD.cloudflare.routes["theirs"]["tunnel_id"], "another")
        self.assertNotIn("wiki.cloudflare-net", name_routes())

    def test_a_route_that_is_already_there_on_this_tunnel_is_used_but_not_owned(self):
        WORLD.cloudflare.routes["by-hand"] = {"id": "by-hand", "network": "172.18.0.18/32", "tunnel_id": TUNNEL,
                                              "tunnel_name": "dockflare-tunnel", "comment": "made by hand",
                                              "deleted_at": None}
        self.assertEqual(self.share("wiki").get_json(), {"success": True, "changed": True})
        entry = entries()["wiki"]
        self.assertEqual((entry["route_id"], entry["route_owned"]), ("by-hand", False))
        # Stopping the sharing removes what DockFlare wrote, and leaves the route made by hand.
        self.assertEqual(self.share("wiki", share=False).get_json(), {"success": True, "changed": True})
        self.assertIn("by-hand", WORLD.cloudflare.routes)
        self.assertNotIn("wiki.cloudflare-net", name_routes())

    def test_when_cloudflare_fails_nothing_is_shared(self):
        WORLD.cloudflare.fail_writes = True
        with self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 502, "cloudflare")
        self.assertNotIn("wiki", entries())
        self.assertNotIn("172.18.0.18/32", address_routes())

    def test_a_token_that_may_not_write_routes(self):
        with mock.patch.object(WORLD.cloudflare, "_route", return_value=(403, sample._failure(10000, "Authentication error"))):  # pylint: disable=protected-access
            with self.assertLogs(level="WARNING"):
                self.assert_refused(self.share("wiki"), 409, "forbidden")
        self.assertNotIn("wiki", entries())

    def test_when_it_cannot_be_saved_nothing_stays_open_at_cloudflare(self):
        routes_before, names_before = dict(WORLD.cloudflare.routes), dict(WORLD.cloudflare.name_routes)
        with mock.patch.object(state_manager, "save_state", return_value=False), self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 502, "persistence")
        self.assertEqual((WORLD.cloudflare.routes, WORLD.cloudflare.name_routes), (routes_before, names_before))
        self.assertNotIn("wiki", entries())

    def test_where_private_sharing_is_not_possible(self):
        import app as app_package
        with mock.patch.object(config, "USE_EXTERNAL_CLOUDFLARED", True), self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 409, "external")
            block = self.overview()["warp"]["private"]
            self.assertEqual((block["available"], block["reason"]), (False, "external"))
        with mock.patch.dict(app_package.tunnel_state, {"id": None}), self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 409, "no_tunnel")
        with mock.patch.object(app_package, "docker_client", None), self.assertLogs(level="WARNING"):
            self.assert_refused(self.share("wiki"), 409, "no_docker")
        self.assertEqual(WORLD.cloudflare.changes(), [])


class UnshareTest(SampleCase):
    def test_to_stop_sharing_removes_both_routes_and_forgets_the_container(self):
        response = self.share("postgres", share=False)
        self.assertEqual((response.status_code, response.get_json()), (200, {"success": True, "changed": True}))
        self.assertEqual(sorted(WORLD.cloudflare.changes()), [("DELETE", "/teamnet/routes/route-ip-30"),
                                                               ("DELETE", "/zerotrust/routes/hostname/route-name-30")])
        self.assertNotIn("postgres", entries())
        self.assertNotIn("172.18.0.40/32", address_routes())
        self.assertNotIn("postgres.cloudflare-net", name_routes())
        # The other shared container is untouched.
        self.assertIn("172.18.0.42/32", address_routes())
        model = self.overview()
        self.assertEqual(model["totals"]["private"], 1)
        self.assertIn("postgres", [item["name"] for item in model["warp"]["containers"]])

    def test_a_container_that_was_not_shared(self):
        self.assertEqual(self.share("wiki", share=False).get_json(), {"success": True, "changed": False})
        self.assertEqual(WORLD.cloudflare.changes(), [])

    def test_routes_that_are_already_gone_at_cloudflare_are_no_obstacle(self):
        WORLD.cloudflare.routes.clear()
        WORLD.cloudflare.name_routes.clear()
        self.assertEqual(self.share("postgres", share=False).get_json(), {"success": True, "changed": True})
        self.assertNotIn("postgres", entries())

    def test_when_cloudflare_fails_the_container_stays_listed_as_closing(self):
        WORLD.cloudflare.fail_writes = True
        with self.assertLogs(level="WARNING"):
            response = self.share("postgres", share=False)
        self.assertEqual((response.status_code, response.get_json()), (502, {"success": False, "error": "closing"}))
        self.assertEqual(entries()["postgres"]["state"], "closing")
        service = next(s for s in self.overview()["services"] if s["id"] == "private:postgres")
        self.assertEqual((service["status"], service["private"]["state"]), ("stopped", "closing"))

        # It is never shared again behind the user's back, however many rounds pass.
        private_access.forget_retries()
        with self.assertLogs(level="WARNING"):
            private_access.sync_once(verify=True)
        self.assertEqual(entries()["postgres"]["state"], "closing")
        self.assertIn("172.18.0.40/32", address_routes())

        # Once Cloudflare answers again, the next round finishes the job.
        WORLD.cloudflare.fail_writes = False
        private_access.forget_retries()
        self.assertTrue(private_access.sync_once())
        self.assertNotIn("postgres", entries())
        self.assertNotIn("172.18.0.40/32", address_routes())
        self.assertNotIn("postgres.cloudflare-net", name_routes())

    def test_a_half_removed_container_is_still_on_its_way_out(self):
        # The address route goes, the name route does not: by name it could still be reached.
        real = WORLD.cloudflare._route  # pylint: disable=protected-access

        def only_addresses(kept, key, method, item_id, params, body):
            if key == "hostname" and method == "DELETE":
                return 500, sample._failure(1000, "simulated failure")  # pylint: disable=protected-access
            return real(kept, key, method, item_id, params, body)

        with mock.patch.object(WORLD.cloudflare, "_route", side_effect=only_addresses), self.assertLogs(level="WARNING"):
            self.assertEqual(self.share("postgres", share=False).get_json(), {"success": False, "error": "closing"})
            entry = entries()["postgres"]
            self.assertEqual((entry["state"], entry["route_id"], entry["ip"]), ("closing", None, ""))
            self.assertEqual(entry["hostname_route_id"], "route-name-30")
            private_access.forget_retries()
            private_access.sync_once()
            # The container runs, and still nothing is written for it.
            self.assertNotIn("172.18.0.40/32", address_routes())
            self.assertEqual(entries()["postgres"]["state"], "closing")
        private_access.forget_retries()
        private_access.sync_once()
        self.assertNotIn("postgres", entries())
        self.assertNotIn("postgres.cloudflare-net", name_routes())

    def test_a_closing_container_can_be_shared_again(self):
        WORLD.cloudflare.fail_writes = True
        with self.assertLogs(level="WARNING"):
            self.share("postgres", share=False)
        WORLD.cloudflare.fail_writes = False
        self.assertEqual(self.share("postgres").get_json(), {"success": True, "changed": True})
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["ip"], entry["name_state"]), ("active", "172.18.0.40", "ok"))
        self.assertEqual(list(address_routes()).count("172.18.0.40/32"), 1)


class FollowTheContainerTest(SampleCase):
    """The address route follows its container; nothing stays routed to an address the container has left."""

    def setUp(self):
        super().setUp()
        # The first round after a start also compares with Cloudflare. These tests are about the rounds after it.
        self.assertFalse(private_access.sync_once())
        WORLD.cloudflare.seen.clear()

    def test_a_round_with_nothing_to_do_asks_nothing_of_cloudflare(self):
        self.assertFalse(private_access.sync_once())
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_a_stopped_container_loses_its_address_route_and_keeps_its_name(self):
        container("postgres").stop()
        self.assertTrue(private_access.sync_once())
        self.assertEqual(WORLD.cloudflare.changes(), [("DELETE", "/teamnet/routes/route-ip-30")])
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["ip"], entry["route_id"]), ("waiting", "", None))
        self.assertEqual(entry["hostname_route_id"], "route-name-30")
        self.assertNotIn("172.18.0.40/32", address_routes())
        # Nothing more to do while it stays down.
        WORLD.cloudflare.seen.clear()
        self.assertFalse(private_access.sync_once())
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_a_removed_container_is_treated_like_a_stopped_one(self):
        WORLD.docker._items.remove(container("postgres"))  # pylint: disable=protected-access
        private_access.sync_once()
        self.assertEqual(entries()["postgres"]["state"], "waiting")
        self.assertNotIn("172.18.0.40/32", address_routes())

    def test_back_with_a_new_address_it_gets_a_new_route(self):
        container("postgres").stop()
        private_access.sync_once()
        container("postgres").start("172.18.0.77")
        WORLD.cloudflare.seen.clear()
        self.assertTrue(private_access.sync_once())
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/teamnet/routes")])
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["ip"], entry["name_state"]), ("active", "172.18.0.77", "ok"))
        self.assertEqual(address_routes().get("172.18.0.77/32"), OURS + "postgres")
        self.assertNotIn("172.18.0.40/32", address_routes())

    def test_an_address_that_changed_between_two_rounds(self):
        container("postgres").start("172.18.0.99")
        self.assertTrue(private_access.sync_once())
        # The old address is taken away before the new one is written.
        self.assertEqual(WORLD.cloudflare.changes(), [("DELETE", "/teamnet/routes/route-ip-30"), ("POST", "/teamnet/routes")])
        self.assertEqual(entries()["postgres"]["ip"], "172.18.0.99")
        self.assertNotIn("172.18.0.40/32", address_routes())

    def test_when_the_old_route_cannot_be_removed_no_new_one_is_written(self):
        container("postgres").start("172.18.0.99")
        WORLD.cloudflare.fail_writes = True
        with self.assertLogs(level="WARNING"):
            private_access.sync_once()
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["error"], entry["route_id"]), ("error", "cloudflare", "route-ip-30"))
        self.assertNotIn("172.18.0.99/32", address_routes())
        # Tried again later, not at every round.
        WORLD.cloudflare.fail_writes = False
        WORLD.cloudflare.seen.clear()
        private_access.sync_once()
        self.assertEqual(WORLD.cloudflare.changes(), [])
        private_access.forget_retries()
        private_access.sync_once()
        self.assertEqual((entries()["postgres"]["state"], entries()["postgres"]["ip"]), ("active", "172.18.0.99"))

    def test_a_container_that_left_the_network_is_no_longer_reached(self):
        container("postgres").attrs["NetworkSettings"]["Networks"] = {"bridge": {"IPAddress": "172.17.0.9", "IPPrefixLen": 16}}
        private_access.sync_once()
        self.assertEqual(entries()["postgres"]["state"], "waiting")
        self.assertNotIn("172.18.0.40/32", address_routes())

    def test_new_ports_are_noted_without_asking_cloudflare(self):
        container("postgres").attrs["Ports"].append({"PrivatePort": 9187, "Type": "tcp"})
        self.assertTrue(private_access.sync_once())
        self.assertEqual(entries()["postgres"]["ports"], [5432, 9187])
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_when_docker_does_not_answer_nothing_is_touched(self):
        with mock.patch.object(WORLD.docker, "list", side_effect=RuntimeError("docker is away")):
            self.assertFalse(private_access.sync_once(verify=True))
        self.assertEqual(WORLD.cloudflare.seen, [])
        self.assertEqual(entries()["postgres"]["state"], "active")

    def test_while_the_tunnel_is_not_up_nothing_is_touched(self):
        import app as app_package
        container("postgres").stop()
        with mock.patch.dict(app_package.tunnel_state, {"id": None}):
            self.assertFalse(private_access.sync_once(verify=True))
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_a_lost_name_is_tried_again(self):
        with state_manager.state_lock:
            state_manager.state_extensions["private_access"]["entries"]["postgres"].update(
                name_state="error", hostname_route_id=None)
        del WORLD.cloudflare.name_routes["route-name-30"]
        self.assertTrue(private_access.sync_once())
        self.assertEqual(WORLD.cloudflare.changes(), [("POST", "/zerotrust/routes/hostname")])
        self.assertEqual(entries()["postgres"]["name_state"], "ok")
        self.assertEqual(name_routes()["postgres.cloudflare-net"], OURS + "postgres")


class CompareWithCloudflareTest(SampleCase):
    def test_a_route_someone_removed_at_cloudflare_is_written_again(self):
        del WORLD.cloudflare.routes["route-ip-30"]
        self.assertTrue(private_access.sync_once(verify=True))
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["route_id"]), ("error", None))
        private_access.sync_once()
        entry = entries()["postgres"]
        self.assertEqual((entry["state"], entry["ip"]), ("active", "172.18.0.40"))
        self.assertEqual(address_routes()["172.18.0.40/32"], OURS + "postgres")

    def test_a_leftover_route_of_dockflares_is_removed(self):
        WORLD.cloudflare.routes["leftover"] = {"id": "leftover", "network": "172.18.0.250/32", "tunnel_id": TUNNEL,
                                               "comment": OURS + "gone", "deleted_at": None}
        WORLD.cloudflare.name_routes["leftover-name"] = {"id": "leftover-name", "hostname": "gone.cloudflare-net",
                                                         "tunnel_id": TUNNEL, "comment": OURS + "gone", "deleted_at": None}
        with self.assertLogs(level="WARNING"):
            private_access.sync_once(verify=True)
        self.assertNotIn("leftover", WORLD.cloudflare.routes)
        self.assertNotIn("leftover-name", WORLD.cloudflare.name_routes)
        # What is shared is still there.
        self.assertIn("route-ip-30", WORLD.cloudflare.routes)
        self.assertIn("route-name-32", WORLD.cloudflare.name_routes)

    def test_routes_that_are_not_dockflares_are_never_touched(self):
        WORLD.cloudflare.routes["by-hand"] = {"id": "by-hand", "network": "10.0.0.0/24", "tunnel_id": TUNNEL,
                                              "comment": "my own route", "deleted_at": None}
        WORLD.cloudflare.routes["other-tunnel"] = {"id": "other-tunnel", "network": "10.9.0.0/24", "tunnel_id": "another",
                                                   "comment": OURS + "from another install", "deleted_at": None}
        private_access.sync_once(verify=True)
        self.assertIn("by-hand", WORLD.cloudflare.routes)
        self.assertIn("other-tunnel", WORLD.cloudflare.routes)
        self.assertEqual([change for change in WORLD.cloudflare.changes() if change[0] == "DELETE"], [])

    def test_a_list_that_could_not_be_read_decides_nothing(self):
        WORLD.cloudflare.routes["leftover"] = {"id": "leftover", "network": "172.18.0.250/32", "tunnel_id": TUNNEL,
                                               "comment": OURS + "gone", "deleted_at": None}
        with mock.patch.object(private_access, "_list", return_value=("error", [], False)):
            private_access.sync_once(verify=True)
        self.assertIn("leftover", WORLD.cloudflare.routes)
        self.assertEqual(entries()["postgres"]["state"], "active")

    def test_a_route_list_longer_than_one_page_is_read_to_the_end(self):
        for i in range(250):
            WORLD.cloudflare.routes["bulk-%d" % i] = {"id": "bulk-%d" % i, "network": "10.%d.%d.0/24" % (i // 200, i % 200),
                                                      "tunnel_id": TUNNEL, "comment": "bulk", "deleted_at": None}
        status, rows, complete = private_access._list(  # pylint: disable=protected-access
            "/accounts/%s/teamnet/routes" % sample.ACCOUNT, {"tunnel_id": TUNNEL})
        self.assertEqual((status, len(rows), complete), ("ok", 252, True))

    def test_the_comparison_is_made_at_the_first_round_and_then_seldom(self):
        private_access.sync_once()
        self.assertEqual(len(self.asked("/teamnet/routes")), 1)
        self.assertEqual(len(self.asked("/zerotrust/routes/hostname")), 1)
        WORLD.cloudflare.seen.clear()
        private_access.sync_once()
        self.assertEqual(WORLD.cloudflare.seen, [])
        with mock.patch.object(private_access, "VERIFY_SECONDS", 0):
            private_access.sync_once()
        self.assertEqual(len(self.asked("/teamnet/routes")), 1)


class DockerEventsTest(SampleCase):
    def test_a_container_that_stops_wakes_the_next_round_at_once(self):
        stop = threading.Event()
        private_access._wake.clear()  # pylint: disable=protected-access
        WORLD.docker.waiting_events = [
            {"Type": "container", "Action": "exec_start: sh", "Actor": {"ID": "x"}},
            {"Type": "image", "Action": "pull"},
        ]
        with mock.patch.object(stop, "wait", side_effect=lambda _seconds: stop.set()):
            private_access.watch_events(stop, WORLD.docker)
        self.assertFalse(private_access._wake.is_set())  # pylint: disable=protected-access

        for event in ({"Type": "container", "Action": "die"}, {"Type": "container", "Action": "start"},
                      {"Type": "network", "Action": "disconnect"}):
            stop.clear()
            private_access._wake.clear()  # pylint: disable=protected-access
            WORLD.docker.waiting_events = [event]
            with mock.patch.object(stop, "wait", side_effect=lambda _seconds: stop.set()):
                private_access.watch_events(stop, WORLD.docker)
            self.assertTrue(private_access._wake.is_set(), event)  # pylint: disable=protected-access

    def test_a_stream_that_breaks_is_opened_again(self):
        stop, waits = threading.Event(), []

        def waited(seconds):
            waits.append(seconds)
            if len(waits) == 3:
                stop.set()

        with mock.patch.object(WORLD.docker, "events", side_effect=RuntimeError("stream broke")), \
                mock.patch.object(stop, "wait", side_effect=waited):
            private_access.watch_events(stop, WORLD.docker)
        self.assertEqual(waits, [2, 4, 8])

    def test_the_loop_runs_a_round_after_an_event_and_stops_when_told(self):
        stop, rounds = threading.Event(), []

        def one_round(verify=False):
            rounds.append(verify)
            if len(rounds) == 1:
                private_access._wake.set()  # pylint: disable=protected-access  # an event arrives during the round's pause
            if len(rounds) == 3:
                stop.set()

        with mock.patch.object(private_access, "sync_once", side_effect=one_round), \
                mock.patch.object(private_access, "SYNC_SECONDS", 0.05):
            worker = threading.Thread(target=private_access.sync_loop, args=(stop, False))
            worker.start()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        # The first round compares with Cloudflare; the later ones do not.
        self.assertEqual(rounds, [True, False, False])

    def test_only_one_loop_runs(self):
        stop, started, release = threading.Event(), threading.Event(), threading.Event()

        def slow_round(verify=False):  # pylint: disable=unused-argument
            started.set()
            release.wait(5)
            stop.set()

        with mock.patch.object(private_access, "sync_once", side_effect=slow_round) as rounds:
            worker = threading.Thread(target=private_access.sync_loop, args=(stop, False))
            worker.start()
            self.assertTrue(started.wait(5))
            private_access.sync_loop(stop, False)   # returns at once: a loop is running
            release.set()
            worker.join(5)
        self.assertEqual(rounds.call_count, 1)


class DeviceDoorTest(SampleCase):
    scenario = "full"

    def test_choosing_the_door_creates_it_with_its_device_check(self):
        response = self.switch("app.example.com", "only-my-devices")
        self.assertEqual((response.status_code, response.get_json()), (200, {"success": True, "changed": True}))
        changes = WORLD.cloudflare.changes()
        self.assertEqual(changes[0], ("POST", "/devices/posture"))
        self.assertIn(("POST", "/access/apps"), changes)

        check_id, check = next(iter(WORLD.cloudflare.checks.items()))
        self.assertEqual((check["type"], check["name"]), ("gateway", device_door.CHECK_NAME))
        with state_manager.state_lock:
            group = dict(state_manager.access_groups["only-my-devices"])
            rule = dict(state_manager.managed_rules["app.example.com"])
        self.assertEqual(group["policies"], [{"name": "DockFlare-AccessGroup-only-my-devices", "decision": "allow",
                                              "include": [{"everyone": {}}],
                                              "require": [{"device_posture": {"integration_uid": check_id}}]}])
        # Built in: the group editor would save it without its device check.
        self.assertTrue(group["system_policy"])
        self.assertFalse(group["deletable"])
        self.assertEqual((rule["access_policy_type"], rule["access_group_id"]), ("group", ["only-my-devices"]))

        # What Cloudflare was sent asks for the device check.
        sent = [policy for policy in WORLD.cloudflare.policies.values()
                if policy.get("name") == "DockFlare-AccessGroup-only-my-devices"]
        self.assertEqual(len(sent), 1)
        self.assertEqual((sent[0]["decision"], sent[0]["include"], sent[0]["require"]),
                         ("allow", [{"everyone": {}}], [{"device_posture": {"integration_uid": check_id}}]))
        app = WORLD.cloudflare.apps[rule["access_app_id"]]
        self.assertEqual((app["domain"], app["policies"]), ("app.example.com", [sent[0]["id"]]))

        model = self.overview()
        door = next(door for door in model["doors"] if door["id"] == "g:only-my-devices")
        self.assertEqual((door["checks"]["device"]["kind"], door["system"], door["editable"]), ("gateway", True, False))
        option = next(option for option in model["options"] if option["id"] == "only-my-devices")
        self.assertNotIn("new", option)

    def test_a_second_address_uses_the_door_that_is_there(self):
        self.switch("app.example.com", "only-my-devices")
        WORLD.cloudflare.seen.clear()
        self.assertEqual(self.switch("docs.example.com", "only-my-devices").get_json(), {"success": True, "changed": True})
        self.assertNotIn(("POST", "/devices/posture"), WORLD.cloudflare.changes())
        self.assertEqual(len(WORLD.cloudflare.checks), 1)

    def test_a_device_check_that_is_already_there_is_used(self):
        WORLD.cloudflare.checks["mine"] = {"id": "mine", "name": "Gateway", "type": "gateway"}
        WORLD.cloudflare.checks["other"] = {"id": "other", "name": "Disk encryption", "type": "disk_encryption"}
        self.assertEqual(self.switch("app.example.com", "only-my-devices").get_json(), {"success": True, "changed": True})
        self.assertNotIn(("POST", "/devices/posture"), WORLD.cloudflare.changes())
        with state_manager.state_lock:
            policy = state_manager.access_groups["only-my-devices"]["policies"][0]
        self.assertEqual(policy["require"], [{"device_posture": {"integration_uid": "mine"}}])

    def test_a_token_that_may_not_create_the_check(self):
        WORLD.cloudflare.devices_refused = True
        before = dict(WORLD.cloudflare.apps)
        with self.assertLogs(level="WARNING"):
            response = self.switch("app.example.com", "only-my-devices")
        self.assertEqual((response.status_code, response.get_json()), (409, {"success": False, "error": "check_forbidden"}))
        with state_manager.state_lock:
            self.assertNotIn("only-my-devices", state_manager.access_groups)
            self.assertFalse(state_manager.managed_rules["app.example.com"].get("access_app_id"))
        self.assertEqual(WORLD.cloudflare.apps, before)

    def test_when_cloudflare_fails_no_door_is_made(self):
        WORLD.cloudflare.fail_writes = True
        with self.assertLogs(level="WARNING"):
            response = self.switch("app.example.com", "only-my-devices")
        self.assertEqual((response.status_code, response.get_json()), (502, {"success": False, "error": "cloudflare"}))
        with state_manager.state_lock:
            self.assertNotIn("only-my-devices", state_manager.access_groups)

    def test_when_it_cannot_be_saved_no_door_is_made(self):
        with mock.patch.object(state_manager, "save_state", return_value=False):
            self.assertEqual(device_door.ensure_group(), {"success": False, "error": "persistence"})
        with state_manager.state_lock:
            self.assertNotIn("only-my-devices", state_manager.access_groups)

    def test_a_door_that_lost_its_built_in_mark_gets_it_back(self):
        self.switch("app.example.com", "only-my-devices")
        with state_manager.state_lock:
            group = state_manager.access_groups["only-my-devices"]
            group.pop("system_policy")
            group.pop("deletable")
        door = next(door for door in self.overview()["doors"] if door["id"] == "g:only-my-devices")
        self.assertTrue(door["system"])
        with state_manager.state_lock:
            self.assertTrue(state_manager.access_groups["only-my-devices"]["system_policy"])
        self.assertFalse(device_door.keep_built_in())   # nothing left to do

    def test_a_group_of_that_name_without_a_device_check_is_left_alone(self):
        with state_manager.state_lock:
            state_manager.access_groups["only-my-devices"] = {"display_name": "Mine", "policies": [
                {"decision": "allow", "include": [{"email": {"email": "a@example.com"}}]}]}
        self.assertFalse(device_door.keep_built_in())
        with state_manager.state_lock:
            self.assertNotIn("system_policy", state_manager.access_groups["only-my-devices"])


class SignedOutTest(unittest.TestCase):
    def test_nothing_is_shared_before_signing_in(self):
        import re
        WORLD.load("login")
        client = WORLD.app.test_client()
        html = client.get("/login").get_data(as_text=True)
        token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)
        response = client.post("/ui/gate/private", json={"container": "wiki", "share": True},
                               headers={"X-CSRFToken": token})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/login"))
        self.assertEqual(WORLD.cloudflare.changes(), [])
        self.assertEqual(entries(), {})


class StatusCacheTest(SampleCase):
    def test_without_an_account_nothing_is_asked(self):
        with mock.patch.object(config, "CF_API_TOKEN", ""):
            status = warp_status.get_status()
        self.assertEqual((status["status"], status["devices"]), ("unconfigured", []))
        self.assertEqual(WORLD.cloudflare.seen, [])

    def test_before_the_first_answer_the_page_gets_loading(self):
        warp_status.forget_cached()
        self.assertEqual(warp_status.get_status(cached_only=True)["status"], "loading")
        self.assertEqual(WORLD.cloudflare.seen, [])
        self.assertEqual(warp_status.get_status()["status"], "ok")
        self.assertEqual(warp_status.get_status(cached_only=True)["status"], "ok")

    def test_every_part_carries_its_own_status(self):
        warp_status.forget_cached()
        real = WORLD.cloudflare._zero_trust  # pylint: disable=protected-access

        def no_settings(method, path, params, body):
            if path == "/devices/settings":
                return 403, sample._failure(10000, "Authentication error")  # pylint: disable=protected-access
            if path == "/zerotrust/subnets/initial_resolved_ip/v4":
                return 404, sample._failure(1003, "not found")  # pylint: disable=protected-access
            return real(method, path, params, body)

        with mock.patch.object(WORLD.cloudflare, "_zero_trust", side_effect=no_settings):
            status = warp_status.get_status()
        self.assertEqual(status["parts"], {"devices": "ok", "team": "ok", "proxy": "forbidden", "split": "ok",
                                           "posture": "ok", "names": "missing"})
        self.assertEqual((status["status"], len(status["devices"]), status["proxy"], status["names"]), ("ok", 3, None, None))
        self.assertEqual(status["split"]["mode"], "exclude")
        warp_status.forget_cached()

    def test_an_account_with_only_the_older_device_list(self):
        warp_status.forget_cached()
        real = WORLD.cloudflare._zero_trust  # pylint: disable=protected-access

        def older(method, path, params, body):
            if path == "/devices/physical-devices":
                return 404, sample._failure(1003, "not found")  # pylint: disable=protected-access
            if path == "/devices":
                return 200, sample._success([{"id": "old-1", "name": "Old laptop", "device_type": "windows",  # pylint: disable=protected-access
                                              "last_seen": "2026-12-01T10:00:00Z", "user": {"email": "a@example.com"}}])
            return real(method, path, params, body)

        with mock.patch.object(WORLD.cloudflare, "_zero_trust", side_effect=older):
            status = warp_status.get_status()
        self.assertEqual([(device["name"], device["kind"], device["user"]) for device in status["devices"]],
                         [("Old laptop", "windows", "a@example.com")])
        warp_status.forget_cached()


if __name__ == "__main__":
    unittest.main()
