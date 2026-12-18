"""Run with:  python3 -m unittest"""

import ipaddress
import unittest
from unittest import mock

from network_monitor import (ALL_ATTACKS, ARP, ATTACKS, ROUTER_ARP,
                             WIFI_LOGIN, Connection,
                             DeviceWatcher, Monitor, SecurityChecker, parse_arp,
                             parse_lsof, parse_netstat, parse_packet,
                             protocol_name,
                             short_name, simulation_steps)


def tcp(port, app="TestApp", ip="192.0.2.1"):
    return Connection(app, "TCP", ip, port, 50000)


class ParseTests(unittest.TestCase):
    def test_reads_remote_connections_only(self):
        output = "\n".join([
            "p10", "cGoogle\\x20Chrome",
            "f1", "PTCP", "n192.168.1.5:50000->192.0.2.1:443",
            "f2", "PUDP", "n[2001:db8::1]:50001->[2001:db8::2]:443",
            "f3", "PTCP", "n127.0.0.1:50002->127.0.0.1:8080",  # local
            "f4", "PTCP", "n*:7000",                           # just waiting
        ])
        found = list(parse_lsof(output, {}).values())
        self.assertEqual(found, [
            Connection("Google Chrome", "TCP", "192.0.2.1", 443, 50000),
            Connection("Google Chrome", "UDP", "2001:db8::2", 443, 50001),
        ])
        self.assertEqual([protocol_name(c) for c in found],
                         ["HTTPS", "HTTPS (QUIC)"])


class HiddenConnectionTests(unittest.TestCase):
    def test_netstat_shows_services_and_closed_connections(self):
        text = """Proto Recv-Q Send-Q  Local Address    Foreign Address  (state)
tcp4  0  0  10.0.0.3.22     10.0.0.9.51000   ESTABLISHED
tcp4  0  0  10.0.0.3.50001  192.0.2.1.443    TIME_WAIT
tcp4  0  0  10.0.0.3.5000   *.*              LISTEN
tcp4  0  0  127.0.0.1.5001  127.0.0.1.80     ESTABLISHED
"""
        self.assertEqual(parse_netstat(text), {
            Connection("Device 10.0.0.9", "TCP", "10.0.0.9", 51000, 22),
            Connection("Unknown app", "TCP", "192.0.2.1", 443, 50001)})

    def test_packets_in_both_directions(self):
        mine = {"10.0.0.3"}
        out = "12:00:00.1 IP 10.0.0.3.50001 > 10.0.0.1.80: Flags [S]"
        into = "12:00:00.1 IP 10.0.0.9.51000 > 10.0.0.3.22: Flags [S], seq 1"
        self.assertEqual(parse_packet(out, mine),
                         Connection("Unknown app", "TCP", "10.0.0.1", 80, 50001))
        self.assertEqual(parse_packet(into, mine),
                         Connection("Device 10.0.0.9", "TCP", "10.0.0.9", 51000, 22))
        self.assertIsNone(parse_packet("listening on any", mine))


class DeviceTests(unittest.TestCase):
    def test_reads_devices_that_answered(self):
        text = ("? (10.0.0.1) at aa:b:cc:1:2:3 on en0 ifscope [ethernet]\n"
                "? (10.0.0.2) at (incomplete) on en0 ifscope [ethernet]\n"
                "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope [ethernet]\n")
        network = ipaddress.ip_network("10.0.0.0/28")
        self.assertEqual(parse_arp(text, network), {"10.0.0.1": "aa:b:cc:1:2:3"})

    def test_only_reports_devices_that_join_later(self):
        watcher = DeviceWatcher()
        router, phone = {"r": "10.0.0.1"}, {"p": "10.0.0.2"}
        both = {**router, **phone}
        self.assertEqual(watcher.new_devices("home", router, 1000), {})
        self.assertEqual(watcher.new_devices("home", both, 1020), phone)
        self.assertEqual(watcher.new_devices("home", both, 1025), {})
        # A short absence is ignored, a long one is not.
        self.assertEqual(watcher.new_devices("home", both, 1100), {})
        self.assertEqual(watcher.new_devices("home", router, 1110), {})
        self.assertEqual(watcher.new_devices("home", router, 1200), {})
        self.assertEqual(watcher.new_devices("home", both, 1290), phone)
        # A different wifi starts again.
        self.assertEqual(watcher.new_devices("cafe", both, 1300), {})


class NameTests(unittest.TestCase):
    def test_keeps_only_the_main_part(self):
        self.assertEqual(short_name("server-1.lhr.cloudfront.net"), "cloudfront.net")
        self.assertEqual(short_name("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(short_name("router"), "router")


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.checker = SecurityChecker()

    def test_normal_traffic_is_ok(self):
        self.assertIsNone(self.checker.check(tcp(443), 0))

    def test_risky_port_stays_red_but_is_only_new_once(self):
        self.assertTrue(self.checker.check(tcp(4444), 0).is_new)
        self.assertFalse(self.checker.check(tcp(4444), 1).is_new)

    def test_unencrypted_login(self):
        self.assertIn("Unencrypted", self.checker.check(tcp(21), 0).title)

    def test_fast_port_scan_is_caught(self):
        results = [self.checker.check(tcp(100 + i), i * 0.1) for i in range(8)]
        self.assertEqual(results[:7], [None] * 7)
        self.assertIn("port scan", results[7].title)

    def test_someone_scanning_this_mac(self):
        results = [self.checker.check(
            Connection("Device", "TCP", "10.0.0.9", 51000 + i, 100 + i), i * 0.1)
            for i in range(8)]
        self.assertEqual(results[:7], [None] * 7)
        self.assertEqual(results[7].title, "Someone is scanning your Mac")

    def test_slow_connections_are_not_a_scan(self):
        for i in range(20):
            self.assertIsNone(self.checker.check(tcp(100 + i), i * 5))

    def test_a_few_failed_tries_are_ok_but_many_are_not(self):
        wifi = Connection("Phone", WIFI_LOGIN, "Your wifi", 0, 0)
        results = [self.checker.check(wifi, i) for i in range(5)]
        self.assertEqual(results[:4], [None] * 4)
        self.assertTrue(results[4].is_new)

    def arp(self, device, ip, kind=ARP):
        return self.checker.check(Connection(device, kind, ip, 0, 0), 0)

    def test_another_device_claiming_the_router_is_spoofing(self):
        self.assertIsNone(self.arp("Router", "10.0.0.1", ROUTER_ARP))
        self.assertIsNone(self.arp("Laptop", "10.0.0.9"))
        alert = self.arp("Laptop", "10.0.0.1", ROUTER_ARP)
        self.assertIn("spoofing", alert.title)
        self.assertIn("10.0.0.9", alert.reasons[1])  # its other address
        self.assertFalse(self.arp("Laptop", "10.0.0.1", ROUTER_ARP).is_new)
        self.assertIsNone(self.arp("Router", "10.0.0.1", ROUTER_ARP))

    def test_other_devices_may_swap_addresses(self):
        self.arp("Phone", "10.0.0.5")
        self.assertIsNone(self.arp("Laptop", "10.0.0.5"))

    def test_slow_tries_are_ok(self):
        wifi = Connection("Phone", WIFI_LOGIN, "Your wifi", 0, 0)
        for i in range(10):
            self.assertIsNone(self.checker.check(wifi, i * 30))


class SimulationTests(unittest.TestCase):
    EXPECTED = {
        "Guessing your wifi password": "Someone is guessing your wifi password",
        "Fake router (spoofing)": "Possible fake router (spoofing)",
        "Hacking tool": "Connection to a risky port",
        "Port scan": "Possible port scan",
        "Unencrypted login": "Unencrypted login protocol",
    }

    def warnings(self, attack):
        checker, now, titles = SecurityChecker(), 0, []
        for delay, conn in simulation_steps(attack):
            now += delay
            alert = checker.check(conn, now)
            if alert and alert.is_new:
                titles.append(alert.title)
        return titles

    def test_each_attack_gives_its_own_warning(self):
        self.assertEqual(list(ATTACKS), list(self.EXPECTED))
        for attack, title in self.EXPECTED.items():
            self.assertEqual(self.warnings(attack), [title])

    def test_all_attacks_gives_every_warning(self):
        self.assertEqual(self.warnings(ALL_ATTACKS), list(self.EXPECTED.values()))


class MonitorTests(unittest.TestCase):
    """What the window is told, without scanning the real network."""

    def setUp(self):
        self.messages = []
        self.monitor = Monitor(self.messages.append)
        self.monitor.name_finder.find = lambda ip: ""

    def sent(self, kind):
        return [m for m in self.messages if m["type"] == kind]

    def test_live_lines_are_reported_once(self):
        scan = {"a": tcp(443), "b": tcp(443)}  # the same app and website
        self.monitor.handle_scan(scan)
        self.monitor.handle_scan(scan)
        self.assertEqual([m["status"] for m in self.sent("line")], ["ok"])

    def test_simulation_shows_a_marked_warning(self):
        self.monitor.obey({"do": "simulate", "attack": "Fake router (spoofing)"})
        with mock.patch("time.time", side_effect=range(10**10, 10**10 + 9999, 9)):
            for _ in range(5):
                self.monitor.run_simulation()
        lines = self.sent("line")
        self.assertEqual([m["status"] for m in lines], ["ok", "ok", "suspicious"])
        self.assertTrue(all(m["simulated"] for m in lines))
        self.assertTrue(self.sent("notify")[-1]["title"].startswith("[SIMULATION]"))
        self.monitor.report_state()
        self.assertTrue(self.sent("state")[-1]["finished"])

    def test_pause_stops_the_simulation(self):
        self.monitor.obey({"do": "simulate", "attack": "Port scan"})
        self.monitor.obey({"do": "pause"})
        self.monitor.next_step_time = 0
        self.monitor.run_simulation()
        self.assertEqual(self.sent("line"), [])

    def test_spoofed_router_is_reported_live(self):
        self.monitor.handle_devices("home", "10.0.0.1", {"10.0.0.1": "a:a:a:a:1:1"})
        self.monitor.handle_devices("home", "10.0.0.1", {
            "10.0.0.1": "b:b:b:b:2:2", "10.0.0.9": "b:b:b:b:2:2"})
        self.assertIn("spoofing", self.sent("line")[0]["title"])


if __name__ == "__main__":
    unittest.main()
