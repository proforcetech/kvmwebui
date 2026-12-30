"""The host firewall: its settings, the table it renders, counters, and lockout protection."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import app
from kvmedge import firewall
from kvmedge.applier import Desired, firewall_summary
from kvmedge.model import InvalidConfig, changes, upgrade, validate
from kvmedge.renderers import nftables
from tests.test_model import example_config


def rule(rule_id, ports="22", protocol="tcp", sources=(), name=""):
    return {"id": rule_id * 32, "name": name, "protocol": protocol, "ports": ports, "from": list(sources)}


def config(*rules, on=True):
    data = example_config()
    data["firewall"]["hostInput"] = on
    data["hostRules"] = list(rules)
    return data


def problems(data):
    try:
        validate(data)
    except InvalidConfig as error:
        return [(item["section"], item["field"], item["message"]) for item in error.errors]
    return []


class SettingsTests(unittest.TestCase):
    def test_older_configurations_get_the_firewall_off(self):
        old = example_config()
        del old["firewall"], old["hostRules"]
        upgraded = upgrade(old)
        self.assertEqual((upgraded["firewall"], upgraded["hostRules"]),
                         ({"hostInput": False, "restrictOutbound": [], "logDrops": False}, []))
        validate(upgraded)

    def test_good_rules(self):
        self.assertEqual(problems(config(rule("a", name="SSH"), rule("b", "60000-61000", "both", ["10.0.0.0/8"]),
                                         rule("c", "51820", "udp", ["203.0.113.7", "2001:db8::/48"]))), [])

    def test_ports(self):
        for ports, message in (("", "Enter a port"), ("22,80", "Enter a port"), ("0", "from 1 to 65535"),
                               ("70000", "from 1 to 65535"), ("90-80", "lower port first: 80-90"),
                               ("80-80", "That's one port. Enter 80.")):
            found = problems(config(rule("a", ports)))
            self.assertEqual(len(found), 1, ports)
            self.assertEqual(found[0][:2], ("hostRules", "ports"))
            self.assertIn(message, found[0][2])

    def test_sources(self):
        for sources, message in ((["10.0.0.1/8"], "Use 10.0.0.0/8"), (["0.0.0.0/0"], "every address"),
                                 (["::/0"], "every address"), (["example.com"], "Enter addresses"),
                                 (["10.0.0.1", "10.0.0.1"], "listed twice"), (["10.0.0.300"], "isn't an address")):
            found = problems(config(rule("a", sources=sources)))
            self.assertEqual([item[:2] for item in found], [("hostRules", "from")], sources)
            self.assertIn(message, found[0][2])
        self.assertIn("up to 32", problems(config(rule("a", sources=[f"10.0.{n}.1" for n in range(33)])))[0][2])

    def test_other_fields(self):
        self.assertEqual(problems(config(rule("a", protocol="icmp")))[0][:2], ("hostRules", "protocol"))
        self.assertEqual(problems(config(rule("a", name="bad\nname")))[0][:2], ("hostRules", "name"))
        data = config()
        data["firewall"]["hostInput"] = "yes"
        self.assertEqual(problems(data)[0], ("firewall", "hostInput", "Choose on or off."))
        found = problems(config(rule("a"), rule("b")))
        self.assertEqual([item[2] for item in found], ["Another rule already allows this."] * 2)
        self.assertEqual(problems(config(rule("a"), rule("b", sources=["10.0.0.0/8"]))), [])

    def test_changes_read_well(self):
        before = config(on=False)
        after = config(rule("a", name="SSH"), rule("b", "60000-61000", "both", ["10.0.0.0/8"]))
        self.assertEqual([item["text"] for item in changes(before, after)], [
            "Host firewall: off → on",
            "Firewall: allow TCP port 22 from anywhere (SSH)",
            "Firewall: allow TCP and UDP ports 60000-61000 from 10.0.0.0/8",
        ])


class TableTests(unittest.TestCase):
    def test_off_removes_the_table(self):
        text = nftables(config(rule("a"), on=False))
        self.assertTrue(text.endswith("# The host firewall is off.\nadd table inet kvmwebui_host\n"
                                      "delete table inet kvmwebui_host\n"))
        self.assertIn("table ip kvmwebui {", text)

    def test_rules_and_what_is_always_allowed(self):
        data = config(rule("a", name="SSH"), rule("b", "51820", "udp", ["203.0.113.7", "2001:db8::/48"]),
                      rule("c", "60000-61000", "both", ["10.0.0.0/8"]))
        data["access"].update(mode="address", address="192.0.2.10", port=8443, allowFrom=["198.51.100.0/24"])
        text = firewall.host_table(data)
        for line in (
            'iif "lo" accept',
            "ct state { established, related } accept",
            'meta l4proto { icmp, ipv6-icmp } counter accept comment "kvm-edge:icmp"',
            'iifname "virbr-kvm" udp dport { 53, 67, 547 } counter accept comment "kvm-edge:vms"',
            'iifname "virbr*" tcp dport 53 counter accept comment "kvm-edge:vms"',
            'tcp dport { 80, 443 } counter accept comment "kvm-edge:web"',
            'ip saddr 198.51.100.0/24 meta l4proto { tcp, udp } th dport 8443 counter accept comment "kvm-edge:access"',
            f'tcp dport 22 counter accept comment "kvm-edge:{"a" * 32}"',
            f'ip saddr 203.0.113.7/32 udp dport 51820 counter accept comment "kvm-edge:{"b" * 32}"',
            f'ip6 saddr 2001:db8::/48 udp dport 51820 counter accept comment "kvm-edge:{"b" * 32}"',
            f'ip saddr 10.0.0.0/8 meta l4proto {{ tcp, udp }} th dport 60000-61000 counter accept comment "kvm-edge:{"c" * 32}"',
        ):
            self.assertIn(f"    {line}\n", text)
        self.assertTrue(text.endswith('    counter drop comment "kvm-edge:dropped"\n  }\n}\n'))
        self.assertEqual([key for key, _ in firewall.always_allowed(data)],
                         ["replies", "icmp", "dhcp-client", "vms", "web", "access"])

    def test_a_bridged_networks_bridge_is_the_lan(self):
        data = config(rule("a"))
        data["networks"][0].update(type="bridged", bridge="br0", subnet="192.168.1.0/24", gateway="192.168.1.1")
        data["forwards"], data["routes"] = [], []
        data["guests"][0]["ip"] = "192.168.1.50"
        validate(data)
        text = firewall.host_table(data)
        self.assertNotIn('"br0"', text)
        self.assertNotIn("dport { 80, 443 }", text)

    def test_the_host_firewall_alone_needs_the_firewall_file(self):
        data = config(rule("a"))
        data["networks"][0]["type"] = "isolated"
        data["forwards"], data["routes"] = [], []
        desired = Desired.from_config(data)
        self.assertIn("table inet kvmwebui_host {", desired.firewall)
        self.assertIn("delete table ip kvmwebui", desired.firewall)
        self.assertEqual(firewall_summary(desired), "Load firewall rules: the host firewall (1 rule for this host's ports)")
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        host = FakeHost()
        host.forwarding = False
        self.assertNotIn("Turn on IPv4 forwarding", [step.summary for step in Applier(host, "/nft", "/caddy").plan(desired).steps])
        data["firewall"]["hostInput"] = False
        self.assertIsNone(Desired.from_config(data).firewall)
        self.assertIn("and the host firewall (1 rule", firewall_summary(Desired.from_config(config(rule("a")))))

    def test_going_back_to_an_older_file_turns_the_host_firewall_off(self):
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        host = FakeHost()
        applier = Applier(host, "/nft", "/caddy")
        old = "table ip kvmwebui {\n}\n"
        host.write_file("/nft", old)
        snapshot = applier.snapshot(Desired.from_config(config(rule("a"))))
        self.assertEqual(snapshot.firewall, old + "# The host firewall is off.\nadd table inet kvmwebui_host\n"
                                                  "delete table inet kvmwebui_host\n"
                                                  "add table ip6 kvmwebui6\ndelete table ip6 kvmwebui6\n")
        current = nftables(config(rule("a")))
        host.write_file("/nft", current)
        self.assertEqual(applier.snapshot(Desired.from_config(config(rule("a")))).firewall, current)

    def test_counters_from_nft_json(self):
        listing = json.dumps({"nftables": [
            {"metainfo": {"version": "1.1.6"}},
            {"rule": {"family": "inet", "table": "kvmwebui_host", "chain": "input", "comment": f"kvm-edge:{'b' * 32}",
                      "expr": [{"match": {}}, {"counter": {"packets": 3, "bytes": 180}}, {"accept": None}]}},
            {"rule": {"comment": f"kvm-edge:{'b' * 32}", "expr": [{"counter": {"packets": 2, "bytes": 120}}]}},
            {"rule": {"comment": "kvm-edge:dropped", "expr": [{"counter": {"packets": 40, "bytes": 2400}}]}},
            {"rule": {"expr": [{"accept": None}]}},
        ]})
        self.assertEqual(firewall.counters(listing), {"b" * 32: {"packets": 5, "bytes": 300},
                                                      "dropped": {"packets": 40, "bytes": 2400}})
        self.assertEqual(firewall.counters("not json"), {})


class AgentTests(unittest.TestCase):
    def test_counters_command(self):
        from kvmedge.agent import COMMANDS, Agent
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        self.assertEqual(COMMANDS["firewall-counters"], ())
        with tempfile.TemporaryDirectory() as folder:
            host = FakeHost()
            agent = Agent(Applier(host, "/nft", "/caddy"), Path(folder) / "ui", Path(folder) / "agent.json", 60)
            host.table = False
            self.assertEqual(agent.firewall_counters(), {"loaded": False, "vmLoaded": False, "counters": {}})
            host.table = True
            host.listings = {"kvmwebui_host": json.dumps({"nftables": [
                {"rule": {"comment": "kvm-edge:dropped", "expr": [{"counter": {"packets": 9, "bytes": 540}}]}}]})}
            self.assertEqual(agent.firewall_counters(), {"loaded": True, "vmLoaded": False,
                                                         "counters": {"dropped": {"packets": 9, "bytes": 540}}})
            host.listings["kvmwebui"] = json.dumps({"nftables": [
                {"rule": {"comment": f"kvm-edge:{'a' * 32}", "expr": [{"counter": {"packets": 4, "bytes": 240}}]}}]})
            self.assertEqual(agent.firewall_counters()["counters"][f"{'a' * 32}"], {"packets": 4, "bytes": 240})

    def test_restoring_an_old_revision_is_checked_too(self):
        old = config(rule("a", sources=["10.0.0.0/8"]))
        del old["firewall"]
        self.assertIsNone(app.firewall_lockout({"config": upgrade(deepcopy(old))}, lambda: ([22], ["198.51.100.7"])))
        old["firewall"] = {"hostInput": True}
        self.assertIn("block SSH", app.firewall_lockout({"config": old}, lambda: ([22], ["198.51.100.7"])))


class LockoutTests(unittest.TestCase):
    def test_ssh_ports_from_sshd_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sshd_config"
            self.assertEqual(firewall.ssh_ports(path), [22])
            path.write_text("# Port 2200\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
            (Path(folder) / "sshd_config.d").mkdir()
            (Path(folder) / "sshd_config.d" / "local.conf").write_text(
                "Port 2222\nListenAddress 192.0.2.10:2223\nListenAddress [2001:db8::1]:2224\nListenAddress ::\n")
            self.assertEqual(firewall.ssh_ports(path), [22, 2222, 2223, 2224])

    def test_peers_from_ss(self):
        output = ("0 0 192.0.2.10:22 198.51.100.7:51514\n"
                  "0 0 [::ffff:192.0.2.10]:22 [::ffff:203.0.113.9]:40000\n"
                  "0 36 [2001:db8::10]:22 [2001:db8::99]:50000\n"
                  "0 0 127.0.0.1:22 127.0.0.1:41000\n"
                  "0 0 192.0.2.10:443 198.51.100.8:1234\n")
        self.assertEqual(firewall.established_peers(output, [22]), ["198.51.100.7", "2001:db8::99", "203.0.113.9"])

    def test_lockout(self):
        self.assertIsNone(firewall.lockout(config(on=False), [22], ["198.51.100.7"]))
        self.assertIsNone(firewall.lockout(config(rule("a")), [22], ["198.51.100.7"]))
        self.assertIsNone(firewall.lockout(config(rule("a", sources=["198.51.100.0/24"])), [22], ["198.51.100.7"]))
        message = firewall.lockout(config(rule("a", sources=["10.0.0.0/8"])), [22], ["198.51.100.7"])
        self.assertIn("This would block SSH (TCP 22) from 198.51.100.7", message)
        self.assertIn("Add a rule allowing TCP 22 from it first.", message)
        self.assertIn("from 198.51.100.7, 2001:db8::99", firewall.lockout(config(rule("a", "2222")), [22], ["198.51.100.7", "2001:db8::99"]))
        self.assertIn("Add a rule allowing SSH (TCP 22) before turning", firewall.lockout(config(), [22], []))
        self.assertIsNone(firewall.lockout(config(rule("a", "20-30", "both", ["10.0.0.0/8"])), [22], []))

    def test_saving_refuses_a_lockout(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        self.addCleanup(server.server_close)
        app.setup(server, Path(handle.name) / "ui", Path(handle.name) / "agent.sock")
        import threading
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)
        sessions = mock.patch("app.ssh_sessions", return_value=([22], ["198.51.100.7"]))
        sessions.start()
        self.addCleanup(sessions.stop)
        from http.client import HTTPConnection
        port = server.server_port

        def put(data, revision):
            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("PUT", "/api/config", body=json.dumps({"revision": revision, "config": data}),
                               headers={"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
                                        "Content-Type": "application/json"})
            response = connection.getresponse()
            answer = json.loads(response.read())
            connection.close()
            return response.status, answer

        status, answer = put(config(rule("a", sources=["10.0.0.0/8"])), 0)
        self.assertEqual(status, 422)
        self.assertEqual(answer["errors"][0]["section"], "firewall")
        self.assertIn("block SSH (TCP 22) from 198.51.100.7", answer["error"])
        status, answer = put(config(rule("a")), 0)
        self.assertEqual((status, answer["revision"]), (200, 1))
        with mock.patch.object(app.AgentClient, "call", side_effect=app.AgentUnavailable("no agent")):
            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/api/firewall", headers={"Host": f"127.0.0.1:{port}"})
            state = json.loads(connection.getresponse().read())
            connection.close()
        self.assertEqual(state, {"sshPorts": [22], "sshClients": ["198.51.100.7"], "loaded": False, "vmLoaded": False, "counters": {},
                                 "countersError": "no agent", "pending": None})


if __name__ == "__main__":
    unittest.main()
