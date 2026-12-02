"""The Diagram tab on the Map page (diagram.py, server.diagram_view, tasks 334 to 339)."""

import json
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
from tests.helpers import add_device, request, start_api_server

import database
import diagram
import proxmox
import server
import unifi


class HelperTests(unittest.TestCase):
    def test_speed_tiers(self):
        self.assertEqual([diagram.speed_tier(v) for v in (10000, 9900, 5000, 2500, 1000, 100, 10)],
                         ["10G", "10G", "5G", "2.5G", "1G", "100M", "10M"])
        for unknown in (None, 0, -5, "1000", True):
            self.assertIsNone(diagram.speed_tier(unknown), unknown)

    def test_networks_named_by_unifi_or_by_subnet(self):
        known = [{"name": "Home", "subnet": "192.168.1.1/24", "vlan": None},
                 {"name": "IoT", "subnet": "198.51.100.1/24", "vlan": 20},
                 {"name": "Bad", "subnet": "not a subnet"}]
        out = diagram.networks({"d:1": "192.168.1.10", "d:2": "192.168.1.11", "d:3": "198.51.100.5",
                                "d:4": "203.0.113.9", "d:5": "fe80::1", "d:6": "nonsense"}, known)
        self.assertEqual(out["of"], {"d:1": "192.168.1.0/24", "d:2": "192.168.1.0/24", "d:3": "198.51.100.0/24",
                                     "d:4": "203.0.113.0/24"})
        by = {n["id"]: n for n in out["networks"]}
        self.assertEqual(out["networks"][0]["name"], "Home")       # most devices first
        self.assertEqual((by["198.51.100.0/24"]["name"], by["198.51.100.0/24"]["vlan"]), ("IoT", 20))
        # Not known to UniFi: named after its /24.
        self.assertEqual((by["203.0.113.0/24"]["name"], by["203.0.113.0/24"]["count"]), ("203.0.113.0/24", 1))

    def test_ports_in_order_with_speed_and_state(self):
        rows = {"3": {"if_index": 3, "label": "Port 3", "kind": "port", "oper": 1, "admin": 1, "speed_mbps": 2500},
                "1": {"if_index": 1, "label": "Port 1", "kind": "port", "oper": 2, "admin": 2, "speed_mbps": 1000},
                "2": {"if_index": 2, "label": "Port 2", "kind": "port", "oper": 1, "admin": 1, "speed_mbps": None},
                "9": {"if_index": 9, "label": "vlan10", "kind": "vlan", "oper": 1}}
        self.assertEqual(diagram.ports(rows), [
            {"label": "Port 1", "up": False, "speed": None, "off": True},
            {"label": "Port 2", "up": True, "speed": None, "off": False},
            {"label": "Port 3", "up": True, "speed": "2.5G", "off": False}])

    def test_guests_by_node(self):
        layout = {"nodes": [{"node": "pve", "device_id": 7, "cpu": 0.125, "mem": 2, "maxmem": 8, "disk": 1, "maxdisk": 4},
                            {"node": "other", "device_id": None}],
                  "guests": [{"vmid": 200, "name": "media", "node": "pve", "type": "lxc", "status": "running", "device_id": 9},
                             {"vmid": 101, "name": "win", "node": "pve", "type": "qemu", "status": "stopped"},
                             {"vmid": 300, "name": "elsewhere", "node": "other", "type": "lxc", "status": "running"}]}
        out = diagram.guests_by_node(layout)
        self.assertEqual(list(out), [7])
        self.assertEqual((out[7]["cpu"], out[7]["mem"], out[7]["disk"]), (12.5, 25.0, 25.0))
        self.assertEqual([(g["type"], g["vmid"], g["running"], g["device_id"]) for g in out[7]["guests"]],
                         [("VM", 101, False, None), ("CT", 200, True, 9)])
        # A layout from before this round has no load: the card simply has no tiles.
        self.assertEqual(diagram.guests_by_node({"nodes": [{"node": "pve", "device_id": 7}]})[7]["cpu"], None)

    def test_facts_only_what_is_known(self):
        f = diagram.facts({"uptime_seconds": 90000, "pihole.queries": 1234, "pihole.blocked_pct": 12.345,
                           "pihole.blocking": 0.0, "clients_total": 4, "system_temp_c": "hot"}, 22.04, None)
        self.assertEqual(f, {"cpu": 22.0, "uptime": 90000.0, "clients": 4.0, "queries": 1234.0, "blocked_pct": 12.3,
                             "blocking": False})


class SeenTests(unittest.TestCase):
    """Devices the monitor does not watch (task 342): where each is plugged in, from the switches and UniFi."""

    def test_unmonitored_devices_placed_on_their_ports(self):
        pc, a, b, guest, cam, mon, phone = ("aa:00:00:00:00:01", "aa:00:00:00:00:03", "aa:00:00:00:00:02",
                                            "aa:00:00:00:00:04", "aa:00:00:00:00:05", "aa:00:00:00:00:06", "aa:00:00:00:00:07")
        fdb = [{"device_id": 1, "row_key": m, "if_index": i} for m, i in ((pc, 5), (a, 7), (b, 7), (guest, 2), (mon, 3), (phone, 9))]
        # Every address is also learned on the uplink (port 9): the port with the fewest wins.
        fdb += [{"device_id": 1, "row_key": m, "if_index": 9} for m in (pc, a, b, guest)]
        inv = [{"mac": pc, "ip": "192.0.2.50", "name": "", "seen_name": "desktop", "vendor": "Dell", "via": "cable", "device_id": None, "last_seen": 100},
               {"mac": a, "ip": "", "name": "TV", "seen_name": "", "vendor": "", "via": "cable", "device_id": None, "last_seen": 90},
               {"mac": b, "ip": "", "name": "", "seen_name": "", "vendor": "", "via": "cable", "device_id": None, "last_seen": 95},
               {"mac": guest, "ip": "", "name": "", "seen_name": "", "vendor": "Proxmox", "via": "cable", "device_id": None, "last_seen": 80},
               {"mac": cam, "ip": "", "name": "", "seen_name": "cam", "vendor": "", "via": "cable", "device_id": None, "last_seen": 70},
               {"mac": mon, "ip": "", "name": "", "seen_name": "", "vendor": "", "via": "cable", "device_id": 4, "last_seen": 70},
               {"mac": phone, "ip": "", "name": "", "seen_name": "phone", "vendor": "", "via": "wifi", "device_id": None, "last_seen": 70}]
        labels = {1: {i: f"Port {i}" for i in range(1, 10)}, 2: {}}
        owner = {("d:1", "Port 2"): "d:3", ("d:1", "Port 9"): "d:9"}
        rates = {(1, "Port 5"): {"in": 1e6, "out": 2e6, "speed": 1000}}
        wired = [{"mac": cam, "device_id": 2, "port": 4}, {"mac": pc, "device_id": 2, "port": 1}]
        out = diagram.seen(fdb, inv, labels, owner, {"d:1", "d:2", "d:3", "d:9"}, wired, rates)
        node = {n["key"]: n for n in out["nodes"]}
        # The PC alone on port 5, with the port's traffic on its line.
        self.assertEqual((node["m:aa0000000001"]["label"], node["m:aa0000000001"]["ip"], node["m:aa0000000001"]["seen"]["port"]),
                         ("desktop", "192.0.2.50", "Port 5"))
        self.assertEqual(out["parent"]["m:aa0000000001"], "d:1")
        link = next(l for l in out["links"] if "m:aa0000000001" in (l["a"], l["b"]))
        self.assertEqual((link["a_port"], link["rate"]["at"], link["rate"]["out"]), ("Port 5", "d:1", 2e6))
        # Two behind one port (a small switch): one card, both named.
        self.assertEqual(node["m:aa0000000002"]["label"], "2 devices")
        self.assertEqual([m["name"] for m in node["m:aa0000000002"]["seen"]["members"]], ["Unknown device", "TV"])
        # On a port that already leads to a monitored host: below that host, without a port.
        self.assertEqual(out["parent"]["m:aa0000000004"], "d:3")
        self.assertEqual(node["m:aa0000000004"]["label"], "Proxmox device")
        # UniFi places what no switch table has; the switch table wins for the rest.
        self.assertEqual((out["parent"]["m:aa0000000005"], node["m:aa0000000005"]["seen"]["port"]), ("d:2", "Port 4"))
        # Monitored, on Wi-Fi, or on a switch the user may not see: no card.
        self.assertEqual(sorted(node), ["m:aa0000000001", "m:aa0000000002", "m:aa0000000004", "m:aa0000000005"])
        self.assertEqual(diagram.seen(fdb, inv, labels, owner, {"d:3"}, wired)["nodes"], [])


class StoredChoiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        start_api_server()

    def tearDown(self):
        database.delete_settings([diagram.POSITIONS_KEY, diagram.HIDDEN_KEY])

    def test_positions_merge_and_replace(self):
        diagram.save_positions({"d:1": [10, 20]})
        diagram.save_positions({"d:2": [30, 40]})
        self.assertEqual(diagram.load_positions(), {"d:1": [10, 20], "d:2": [30, 40]})
        diagram.save_positions({}, replace=True)
        self.assertEqual(diagram.load_positions(), {})
        database.set_internal_setting(diagram.POSITIONS_KEY, json.dumps({"d:1": [1, "x"], "d:2": [1, 2, 3], "d:3": [5, 6]}))
        self.assertEqual(diagram.load_positions(), {"d:3": [5, 6]})

    def test_hidden_set_and_cleared(self):
        self.assertEqual(diagram.set_hidden("d:1", True), ["d:1"])
        self.assertEqual(diagram.set_hidden("d:2", True), ["d:1", "d:2"])
        self.assertEqual(diagram.set_hidden("d:1", True), ["d:2", "d:1"])     # no duplicates
        self.assertEqual(diagram.set_hidden("d:2", False), ["d:1"])
        database.set_internal_setting(diagram.HIDDEN_KEY, "not json")
        self.assertEqual(diagram.load_hidden(), [])


class ViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        start_api_server()
        cls.gw = add_device("dgu-gw", "192.0.2.221", profile="unifi_gateway")
        cls.sw = add_device("dgu-sw", "192.0.2.222", profile="unifi_switch")
        cls.host = add_device("dgu-pve", "192.0.2.223", profile="linux_host")
        cls.guest = add_device("dgu-guest", "192.0.2.224", profile="linux_host")
        now = int(time.time())
        database.replace_device_table(cls.sw, "interfaces", {str(i): {"if_index": i, "label": f"Port {i}", "kind": "port",
                                                                      "oper": 1, "admin": 1, "speed_mbps": 1000} for i in range(1, 5)}, now)
        database.record_metrics(cls.host, {"cpu_usage_pct": 30.0, "mem_used_pct": 50.0}, now)
        database.set_internal_setting(proxmox.ENABLED_KEY, "on")
        database.set_internal_setting(proxmox.LAYOUT_KEY, json.dumps({"at": now, "nodes": [
            {"node": "dgu-pve", "status": "online", "device_id": cls.host, "cpu": 0.5, "mem": 1, "maxmem": 4}],
            "guests": [{"vmid": 100, "name": "dgu-guest", "node": "dgu-pve", "type": "lxc", "status": "running", "device_id": cls.guest},
                       {"vmid": 101, "name": "unmonitored", "node": "dgu-pve", "type": "lxc", "status": "running", "device_id": None}]}))

    @classmethod
    def tearDownClass(cls):
        database.delete_settings([proxmox.LAYOUT_KEY, proxmox.ENABLED_KEY, diagram.POSITIONS_KEY, diagram.HIDDEN_KEY])
        for d in (cls.gw, cls.sw, cls.host, cls.guest):
            database.delete_device(d)

    def test_cards_get_ports_facts_guests_and_networks(self):
        status, data, _ = request("GET", "/api/diagram")
        self.assertEqual(status, 200)
        node = {n["key"]: n for n in data["nodes"]}
        sw, host = node[f"d:{self.sw}"], node[f"d:{self.host}"]
        self.assertEqual([p["speed"] for p in sw["ports"]], ["1G"] * 4)
        self.assertNotIn("ports", host)                          # a host without ports has no strip
        # Proxmox's own figures win over SNMP's for a host it knows.
        self.assertEqual((host["facts"]["cpu"], host["facts"]["mem"]), (50.0, 25.0))
        self.assertEqual([(g["vmid"], g["key"]) for g in host["guests"]], [(100, f"d:{self.guest}"), (101, None)])
        self.assertEqual(sw["network"], "192.0.2.0/24")
        self.assertIn("192.0.2.0/24", [n["id"] for n in data["networks"]])
        self.assertEqual((data["positions"], data["hidden"]), ({}, []))

    def test_a_guest_the_user_may_not_see_stays_off_the_card(self):
        view = server.map_view()
        view["nodes"] = [n for n in view["nodes"] if n.get("device_id") != self.guest]
        host = next(n for n in server.diagram_view(view)["nodes"] if n["key"] == f"d:{self.host}")
        self.assertEqual([g["vmid"] for g in host["guests"]], [101])

    def test_positions_and_hidden_through_the_api(self):
        self.assertEqual(request("PUT", "/api/diagram/positions", {"positions": {f"d:{self.sw}": [120.4, 80]}})[0], 200)
        self.assertEqual(request("GET", "/api/diagram")[1]["positions"], {f"d:{self.sw}": [120, 80]})
        for bad in ({"positions": {"evil": [1, 2]}}, {"positions": {f"d:{self.sw}": [1]}}, {"positions": []},
                    {"positions": {f"d:{self.sw}": [1, 10 ** 9]}}):
            self.assertEqual(request("PUT", "/api/diagram/positions", bad)[0], 400, bad)
        self.assertEqual(request("PUT", "/api/diagram/positions", {"positions": {}, "replace": True})[0], 200)
        self.assertEqual(request("GET", "/api/diagram")[1]["positions"], {})
        status, res, _ = request("PUT", "/api/diagram/hidden", {"key": f"d:{self.sw}", "hidden": True})
        self.assertEqual((status, res["hidden"]), (200, [f"d:{self.sw}"]))
        self.assertEqual(request("GET", "/api/diagram")[1]["hidden"], [f"d:{self.sw}"])
        for bad in ({"key": "monitor", "hidden": True}, {"key": "x", "hidden": True}, {"key": f"d:{self.sw}", "hidden": "yes"}):
            self.assertEqual(request("PUT", "/api/diagram/hidden", bad)[0], 400, bad)
        request("PUT", "/api/diagram/hidden", {"key": f"d:{self.sw}", "hidden": False})
        self.assertEqual(request("GET", "/api/diagram")[1]["hidden"], [])


class UnifiNetworkTests(unittest.TestCase):
    def test_networks_read_from_unifi(self):
        rows = [{"name": "Default", "ip_subnet": "192.168.1.1/24", "purpose": "corporate"},
                {"name": "IoT", "ip_subnet": "192.168.20.1/24", "vlan_enabled": True, "vlan": "20"},
                {"name": "Internet", "purpose": "wan"},
                {"name": "Odd", "ip_subnet": "10.0.0.1/24", "vlan_enabled": True, "vlan": "nope"}]
        with mock.patch.object(unifi, "_get", return_value=rows):
            self.assertEqual(unifi.networks({}), [{"name": "Default", "subnet": "192.168.1.1/24", "vlan": None},
                                                  {"name": "IoT", "subnet": "192.168.20.1/24", "vlan": 20},
                                                  {"name": "Odd", "subnet": "10.0.0.1/24", "vlan": None}])
        with mock.patch.object(unifi, "_get", side_effect=unifi.UnifiError("no access")):
            self.assertEqual(unifi.networks({}), [])


if __name__ == "__main__":
    unittest.main()
