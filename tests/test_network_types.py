"""Isolated and bridged networks, from validation through to host changes."""

import unittest
from xml.etree import ElementTree as ET

from kvmedge import discovery
from kvmedge.applier import Applier, Desired
from kvmedge.host import parse_network
from kvmedge.model import InvalidConfig, changes, upgrade, validate
from kvmedge.renderers import render
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_discovery import facts
from tests.test_model import GUEST_ID, example_config, legacy


def isolated():
    config = example_config()
    config["networks"][0]["type"] = "isolated"
    config["forwards"] = []
    return config


def bridged():
    config = example_config()
    config["networks"][0].update(type="bridged", bridge="br0", subnet="192.168.1.0/24")
    config["network"].update(wanInterface="br0", ingressAddress="192.168.1.5")
    config["guests"][0]["ip"] = "192.168.1.40"
    config["forwards"] = []
    return config


def errors(config):
    with self_raises() as caught:
        validate(config)
    return {(item["section"], item["field"]): item["message"] for item in caught.exception.errors}


class self_raises:
    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        if not isinstance(value, InvalidConfig):
            raise AssertionError(f"expected InvalidConfig, got {value!r}")
        self.exception = value
        return True


class ValidationTests(unittest.TestCase):
    def test_older_configurations_become_nat(self):
        config = legacy(example_config())
        del config["network"]["type"]
        self.assertEqual(validate(upgrade(config))["networks"][0]["type"], "nat")

    def test_unknown_type_is_rejected_at_the_field(self):
        config = example_config()
        config["networks"][0]["type"] = "macvtap"
        self.assertIn("Choose a network type", errors(config)[("networks", "type")])

    def test_port_forwards_need_nat(self):
        for kind, reason in (("isolated", "can't be reached from outside"), ("bridged", "on your router")):
            config = bridged() if kind == "bridged" else isolated()
            config["forwards"] = example_config()["forwards"]
            message = errors(config)[("networks", "type")]
            self.assertIn(reason, message)
            self.assertIn("Remove the 2 port forwards", message)

    def test_isolated_keeps_nat_addressing_rules(self):
        validate(isolated())
        config = isolated()
        config["guests"][0]["ip"] = "192.168.121.9"
        self.assertIn("guest subnet", errors(config)[("guests", "ip")])

    def test_bridged_allows_lan_addressing(self):
        validate(bridged())
        config = bridged()
        config["networks"][0]["gateway"] = "10.9.9.9"  # Unused on a bridged network.
        config["networks"][0]["subnet"] = "203.0.113.0/29"  # A provider's public block.
        config["network"]["ingressAddress"] = "203.0.113.2"
        config["guests"][0]["ip"] = "203.0.113.3"
        validate(config)

    def test_bridged_rejects_guest_outside_lan_and_host_address(self):
        config = bridged()
        config["guests"][0]["ip"] = "192.168.120.10"
        self.assertIn("LAN subnet (192.168.1.0/24)", errors(config)[("guests", "ip")])
        config["guests"][0]["ip"] = "192.168.1.5"
        self.assertEqual(errors(config)[("guests", "ip")], "This is the host's own address.")

    def test_bridged_rejects_special_subnets(self):
        config = bridged()
        config["networks"][0]["subnet"] = "169.254.0.0/16"
        self.assertIn("LAN's IPv4 subnet", errors(config)[("networks", "subnet")])

    def test_changes_name_the_type_and_skip_unused_gateway(self):
        summary = [item["text"] for item in changes(example_config(), bridged())]
        self.assertIn("Network type: NAT → bridged to the LAN", summary)
        self.assertFalse(any("gateway" in text for text in summary))


class RenderingTests(unittest.TestCase):
    def test_isolated_network_has_no_forward_but_keeps_dhcp(self):
        root = ET.fromstring(render(isolated(), "kvm-edge.xml"))
        self.assertIsNone(root.find("forward"))
        self.assertEqual(root.find("ip/dhcp/host").get("ip"), "192.168.120.10")

    def test_bridged_network_uses_host_bridge_without_addressing(self):
        root = ET.fromstring(render(bridged(), "kvm-edge.xml"))
        self.assertEqual(root.find("forward").get("mode"), "bridge")
        self.assertEqual(root.find("bridge").attrib, {"name": "br0"})  # libvirt rejects stp/delay here.
        self.assertIsNone(root.find("ip"))

    def test_uuid_survives_a_type_change(self):
        uuids = {ET.fromstring(render(config, "kvm-edge.xml")).findtext("uuid")
                 for config in (example_config(), isolated(), bridged())}
        self.assertEqual(len(uuids), 1)

    def test_non_nat_firewall_file_only_removes_the_table(self):
        rules = render(bridged(), "kvmwebui.nft")
        self.assertIn("delete table ip kvmwebui", rules)
        self.assertNotIn("masquerade", rules)

    def test_websites_still_proxy_to_guest_addresses(self):
        self.assertIn("reverse_proxy 192.168.1.40:8080", render(bridged(), "Caddyfile"))
        self.assertIn("reverse_proxy 192.168.120.10:8080", render(isolated(), "Caddyfile"))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def plan(self, config):
        return self.applier.plan(Desired.from_config(config)).describe()

    def test_isolated_needs_no_firewall_or_forwarding(self):
        _, steps = self.applier.apply(Desired.from_config(isolated()))
        self.assertEqual([step.component for step in steps], ["network", "websites"])
        self.assertIn("isolated", steps[0].summary)
        self.assertFalse(self.host.table or self.host.forwarding)

    def test_switching_nat_to_isolated_removes_rules_and_restarts(self):
        self.applier.apply(Desired.from_config(example_config()))
        self.host.interfaces["kvm-edge"] = [{"domain": "web", "mac": "52:54:00:00:00:01", "tap": "vnet3"}]
        plan = self.plan(isolated())
        summaries = [step["summary"] for step in plan["steps"]]
        self.assertIn("Remove KVM Edge firewall rules", summaries)
        restart = next(step for step in plan["steps"] if step["summary"].startswith("Restart"))
        self.assertIn("network type", restart["summary"])
        self.assertNotIn("renew", restart["summary"])  # Same addresses on an isolated network.
        self.assertEqual(restart["affects"], ["web"])
        self.applier.apply(Desired.from_config(isolated()))
        self.assertFalse(self.host.table)
        self.assertNotIn(NFT, self.host.files)

    def test_bridged_creates_network_on_existing_bridge(self):
        plan = self.plan(bridged())
        self.assertEqual(plan["blockers"], [])
        self.assertIn("Create network kvm-edge: bridged to the LAN through host bridge br0",
                      [step["summary"] for step in plan["steps"]])
        self.applier.apply(Desired.from_config(bridged()))
        self.assertEqual(parse_network(self.host.networks["kvm-edge"]["xml"])["structure"]["forward"], "bridge")
        self.assertFalse(self.host.table)

    def test_bridged_blocks_when_bridge_is_missing_or_plain(self):
        config = bridged()
        config["networks"][0]["bridge"] = "br9"
        self.assertIn("no bridge named br9", self.plan(config)["blockers"][0])
        config["networks"][0]["bridge"] = "eth0"
        self.assertIn("not a bridge", self.plan(config)["blockers"][0])

    def test_nat_to_bridged_moves_running_vms_and_rolls_back(self):
        self.applier.apply(Desired.from_config(example_config()))
        self.host.interfaces["kvm-edge"] = [{"domain": "web", "mac": "52:54:00:00:00:01", "tap": "vnet3"}]
        restart = next(step for step in self.plan(bridged())["steps"] if step["summary"].startswith("Restart"))
        self.assertIn("renew their DHCP lease", restart["summary"])
        snapshot, _ = self.applier.apply(Desired.from_config(bridged()))
        self.assertIn(("vnet3", "br0"), self.host.attached)
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertEqual(self.host.attached[-1], ("vnet3", "virbr-kvm"))
        self.assertTrue(self.host.table)
        self.assertEqual(self.plan(example_config())["steps"], [])


class DiscoveryTests(unittest.TestCase):
    LINKS = [
        {"ifname": "lo", "flags": ["LOOPBACK", "UP"]},
        {"ifname": "eno1", "flags": ["UP"], "master": "br0"},
        {"ifname": "br0", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}},
        {"ifname": "virbr0", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}},
        {"ifname": "docker0", "flags": ["UP"], "linkinfo": {"info_kind": "bridge"}},
        {"ifname": "vnet0", "flags": ["UP"], "master": "br0", "linkinfo": {"info_kind": "tun"}},
    ]
    ADDRESSES = [
        {"ifname": "br0", "addr_info": [{"family": "inet", "local": "192.168.1.5", "prefixlen": 24}]},
        {"ifname": "virbr0", "addr_info": [{"family": "inet", "local": "192.168.122.1", "prefixlen": 24}]},
    ]

    def host(self):
        interfaces = discovery.parse_interfaces(self.LINKS, self.ADDRESSES)
        libvirt = {"available": True, "domains": [], "networks": [
            {"name": "default", "bridge": "virbr0", "subnet": "192.168.122.0/24", "mode": "nat"}]}
        return facts(interfaces=interfaces, libvirt=libvirt, routes=[], listening=[],
                     bridges=discovery.host_bridges(interfaces, libvirt))

    def test_lists_usable_bridges_with_physical_members_first(self):
        self.assertEqual(self.host()["bridges"], [
            {"name": "br0", "members": ["eno1"], "subnet": "192.168.1.0/24", "address": "192.168.1.5"},
            {"name": "docker0", "members": [], "subnet": None, "address": None},
        ])

    def test_bridged_warnings(self):
        host = self.host()
        config = bridged()
        self.assertEqual(discovery.warnings(config, host), [])  # No overlap warning for the LAN itself.
        config["networks"][0]["bridge"] = "br9"
        found = discovery.warnings(config, host)
        self.assertIn("no bridge named br9 (bridges found: br0, docker0)", found[0]["message"])
        config["networks"][0]["bridge"] = "docker0"
        self.assertIn("No physical interface", discovery.warnings(config, host)[0]["message"])
        config["networks"][0]["bridge"] = "eno1"
        self.assertIn("not a bridge", discovery.warnings(config, host)[0]["message"])

    def test_nat_bridge_name_already_taken_by_a_host_interface(self):
        config = example_config()
        config["networks"][0]["bridge"] = "br0"
        config["network"]["wanInterface"] = "eno1"
        found = discovery.warnings(config, self.host())
        self.assertIn("An interface named br0 already exists", next(
            item["message"] for item in found if item["field"] == "bridge"))
        config["networks"][0]["bridge"] = "virbr-kvm"  # Free, so nothing to say.
        self.assertFalse([item for item in discovery.warnings(config, self.host()) if item["field"] == "bridge"])

    def test_bridged_guest_using_a_host_address(self):
        config = bridged()
        config["network"]["ingressAddress"] = ""
        config["routes"] = []
        config["guests"][0]["ip"] = "192.168.1.5"
        found = discovery.warnings(config, self.host())
        self.assertEqual([(item["id"], item["field"]) for item in found], [(GUEST_ID, "ip")])


if __name__ == "__main__":
    unittest.main()
