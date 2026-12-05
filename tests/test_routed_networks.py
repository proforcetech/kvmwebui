"""Routed networks: guests keep their own addresses, with no NAT."""

import unittest
from xml.etree import ElementTree as ET

from kvmedge.applier import Applier, Desired
from kvmedge.model import changes, upgrade, validate
from kvmedge.renderers import render
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_model import example_config, legacy
from tests.test_network_types import errors, isolated


def routed(**network):
    config = example_config()
    config["networks"][0].update(type="routed", **network)
    return config


def public_block():
    """A provider's /29 routed to the host's main address."""
    config = routed(subnet="203.0.113.8/29", gateway="203.0.113.9")
    config["guests"][0]["ip"] = "203.0.113.10"
    return config


class ValidationTests(unittest.TestCase):
    def test_older_configurations_allow_incoming_connections(self):
        config = legacy(example_config())
        del config["network"]["inbound"]
        self.assertEqual(validate(upgrade(config))["networks"][0]["inbound"], "open")

    def test_inbound_must_be_a_known_choice(self):
        config = routed(inbound="sometimes")
        self.assertIn("incoming connections", errors(config)[("networks", "inbound")])

    def test_routed_allows_a_public_block_and_port_forwards(self):
        validate(routed())
        validate(public_block())

    def test_routed_rejects_special_or_oversized_subnets(self):
        for subnet in ("169.254.0.0/16", "10.0.0.0/8", "224.0.0.0/24"):
            config = routed(subnet=subnet)
            self.assertIn("unicast IPv4 subnet", errors(config)[("networks", "subnet")], subnet)

    def test_routed_keeps_gateway_and_ingress_rules(self):
        config = public_block()
        config["networks"][0]["gateway"] = "203.0.113.20"
        self.assertIn("gateway must be a usable address", errors(config)[("networks", "gateway")])
        config = public_block()
        config["network"]["ingressAddress"] = "203.0.113.11"
        self.assertIn("outside the guest subnet", errors(config)[("network", "ingressAddress")])

    def test_nat_still_requires_a_private_subnet(self):
        config = public_block()
        config["networks"][0]["type"] = "nat"
        self.assertIn("private IPv4 subnet", errors(config)[("networks", "subnet")])

    def test_changes_mention_inbound_only_for_routed(self):
        summary = [item["text"] for item in changes(example_config(), routed(inbound="closed"))]
        self.assertIn("Network type: NAT → routed", summary)
        self.assertIn("Network incoming connections: allowed → only replies and port forwards", summary)
        summary = [item["text"] for item in changes(example_config(), {**example_config(), "network": {
            **example_config()["network"], "inbound": "closed"}})]
        self.assertEqual(summary, [])  # Ignored on a NAT network.


class RenderingTests(unittest.TestCase):
    def test_libvirt_sees_routed_like_nat(self):
        nat = ET.fromstring(render(example_config(), "kvm-edge.xml"))
        root = ET.fromstring(render(routed(), "kvm-edge.xml"))
        self.assertEqual(root.find("forward").get("mode"), "open")  # So libvirt adds no rules of its own.
        self.assertEqual(ET.tostring(root), ET.tostring(nat))

    def test_open_routed_firewall_lets_connections_in_without_masquerading(self):
        rules = render(routed(), "kvmwebui.nft")
        self.assertNotIn('oifname "eth0" ip saddr 192.168.120.0/24 counter masquerade', rules)
        # Only port forwards from one VM to another are masqueraded.
        self.assertIn('iifname "virbr-kvm" oifname "virbr-kvm" ct status dnat counter masquerade', rules)
        config = routed()
        config["forwards"] = []
        self.assertNotIn("postrouting", render(config, "kvmwebui.nft"))
        self.assertIn('iifname "eth0" oifname "virbr-kvm" ip daddr 192.168.120.0/24 counter accept\n', rules)
        self.assertIn("dnat to 192.168.120.10:22", rules)  # Port forwards still work.
        self.assertLess(rules.index("ip daddr 192.168.120.0/24 counter accept"), rules.index('oifname "virbr-kvm" counter drop'))

    def test_closed_routed_firewall_lets_in_only_replies_and_forwards(self):
        rules = render(routed(inbound="closed"), "kvmwebui.nft")
        self.assertNotIn("ip daddr 192.168.120.0/24 counter accept", rules)
        self.assertIn("ct state { established, related } counter accept", rules)
        self.assertIn("ct status dnat", rules)
        self.assertNotIn('oifname "eth0" ip saddr 192.168.120.0/24 counter masquerade', rules)

    def test_nat_firewall_unchanged(self):
        rules = render(example_config(), "kvmwebui.nft")
        self.assertIn("masquerade", rules)
        self.assertNotIn("ip daddr 192.168.120.0/24 counter accept", rules)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def plan(self, config):
        return self.applier.plan(Desired.from_config(config)).describe()

    def test_create_routed_network_with_route_note(self):
        plan = self.plan(public_block())
        summaries = [step["summary"] for step in plan["steps"]]
        self.assertIn("Create network kvm-edge: routed, on bridge virbr-kvm (203.0.113.8/29)", summaries)
        self.assertIn("Load firewall rules: routing for guests (incoming connections allowed) and 2 port forwards",
                      summaries)
        self.assertEqual(plan["notes"], ["Outside traffic reaches these VMs, and their replies get back, only if "
                                         "your router or provider routes 203.0.113.8/29 via 192.0.2.10."])
        self.applier.apply(Desired.from_config(public_block()))
        self.assertTrue(self.host.table and self.host.forwarding)

    def test_nat_to_routed_only_swaps_the_firewall(self):
        self.applier.apply(Desired.from_config(example_config()))
        self.host.interfaces["kvm-edge"] = [{"domain": "web", "mac": "52:54:00:00:00:01", "tap": "vnet3"}]
        plan = self.plan(routed(inbound="closed"))
        self.assertEqual([(step["component"], step["disruptive"]) for step in plan["steps"]],
                         [("firewall", False)])
        self.assertIn("only replies and port forwards let in", plan["steps"][0]["summary"])
        self.assertTrue(plan["notes"])
        snapshot, _ = self.applier.apply(Desired.from_config(routed(inbound="closed")))
        outbound = 'oifname "eth0" ip saddr 192.168.120.0/24 counter masquerade'
        self.assertNotIn(outbound, self.host.files[NFT])
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertIn(outbound, self.host.files[NFT])
        self.assertEqual(self.plan(example_config())["steps"], [])

    def test_no_route_note_when_nothing_on_the_host_changes(self):
        self.applier.apply(Desired.from_config(routed()))
        self.assertEqual(self.plan(routed()), {"steps": [], "blockers": [], "notes": []})

    def test_route_note_without_an_ingress_address(self):
        config = routed()
        config["network"]["ingressAddress"] = ""
        config["forwards"], config["routes"] = [], []
        self.assertIn("192.168.120.0/24 via this host's address on eth0", self.plan(config)["notes"][0])

    def test_isolated_to_routed_restarts_the_network(self):
        self.applier.apply(Desired.from_config(isolated()))
        summaries = [step["summary"] for step in self.plan(routed())["steps"]]
        self.assertTrue(any(text.startswith("Restart network kvm-edge to change its network type")
                            or text.startswith("Update network kvm-edge (network type)") for text in summaries))


if __name__ == "__main__":
    unittest.main()
