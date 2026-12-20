"""Firewall rules for VM traffic: port forward sources, incoming and outgoing rules per VM,
and connections between networks."""

from copy import deepcopy
import unittest

from kvmedge.firewall import in_effect
from kvmedge.model import InvalidConfig, changes, upgrade, validate
from kvmedge.renderers import nftables
from tests.test_model import GUEST_ID, NETWORK_ID, example_config

LAB = "9" * 32
DB = "8" * 32


def two_networks():
    data = example_config()
    data["networks"].append({**deepcopy(data["networks"][0]), "id": LAB, "name": "lab", "type": "routed",
                             "inbound": "closed", "bridge": "virbr-lab", "subnet": "10.20.0.0/24",
                             "gateway": "10.20.0.1", "domain": "lab.internal"})
    data["guests"].append({"id": DB, "networkId": LAB, "name": "db", "mac": "52:54:00:00:00:09", "ip": "10.20.0.10", "ip6": ""})
    return data


def vm_rule(rule_id, guest=GUEST_ID, direction="out", protocol="tcp", ports="443", addresses=(), name=""):
    return {"id": rule_id * 32, "name": name, "guestId": guest, "direction": direction, "protocol": protocol,
            "ports": ports, "addresses": list(addresses)}


def network_rule(rule_id, source=NETWORK_ID, target=LAB, protocol="tcp", ports="5432", name=""):
    return {"id": rule_id * 32, "name": name, "fromNetworkId": source, "toNetworkId": target,
            "protocol": protocol, "ports": ports}


def problems(data):
    try:
        validate(data)
    except InvalidConfig as error:
        return [(item["section"], item["field"], item["message"]) for item in error.errors]
    return []


def forward_chain(data):
    text = nftables(data)
    return text[text.index("chain forward"):text.index("table inet")]


class SettingsTests(unittest.TestCase):
    def test_older_configurations_upgrade(self):
        old = example_config()
        del old["vmRules"], old["networkRules"], old["firewall"]["restrictOutbound"]
        for rule in old["forwards"]:
            del rule["from"]
        upgraded = upgrade(old)
        self.assertEqual((upgraded["vmRules"], upgraded["networkRules"], upgraded["firewall"]["restrictOutbound"]),
                         ([], [], []))
        self.assertEqual([rule["from"] for rule in upgraded["forwards"]], [[], []])
        validate(upgraded)
        self.assertEqual(nftables(upgraded), nftables(example_config()))

    def test_good_rules(self):
        data = two_networks()
        data["forwards"][0]["from"] = ["203.0.113.7", "198.51.100.0/24"]
        data["firewall"]["restrictOutbound"] = [GUEST_ID]
        data["vmRules"] = [vm_rule("a"), vm_rule("b", protocol="any", ports="", addresses=["192.168.1.0/24"]),
                           vm_rule("c", DB, "in", "both", "60000-61000", ["198.51.100.0/24"], "Game")]
        data["networkRules"] = [network_rule("d"), network_rule("e", LAB, NETWORK_ID, "any", "")]
        self.assertEqual(problems(data), [])

    def test_bad_rules(self):
        data = two_networks()
        data["forwards"][0]["from"] = ["2001:db8::/48"]
        data["firewall"]["restrictOutbound"] = [GUEST_ID, GUEST_ID]
        data["vmRules"] = [vm_rule("a", guest="7" * 32), vm_rule("b", direction="both"),
                           vm_rule("c", protocol="any", ports="443"), vm_rule("d", ports=""),
                           vm_rule("e", addresses=["10.0.0.1/8"]), vm_rule("f"), vm_rule("0")]
        data["networkRules"] = [network_rule("1", target=NETWORK_ID), network_rule("2", source="7" * 32),
                                network_rule("3"), network_rule("4")]
        found = problems(data)
        self.assertIn(("forwards", "from", "Port forwards are for IPv4: VMs' IPv6 addresses are reached directly. Enter IPv4 addresses or subnets."), found)
        self.assertIn(("firewall", "restrictOutbound", "Restrict outgoing traffic only for VMs that exist, each once."), found)
        self.assertIn(("vmRules", "guestId", "Choose one of your VMs."), found)
        self.assertIn(("vmRules", "ports", "Choose TCP, UDP, or both to limit the rule to some ports."), found)
        self.assertIn(("vmRules", "ports", "Enter a port, such as 22, or a range, such as 60000-61000."), found)
        self.assertIn(("vmRules", "addresses", "10.0.0.1/8 isn't the start of a subnet. Use 10.0.0.0/8."), found)
        self.assertEqual([item for item in found if item[0] == "vmRules" and item[1] == "direction"][0][0], "vmRules")
        self.assertEqual(sum(item[2] == "Another rule already allows this." for item in found if item[0] == "vmRules"), 2)
        self.assertIn(("networkRules", "toNetworkId",
                       "VMs on the same network already reach each other. Choose another network."), found)
        self.assertIn(("networkRules", "fromNetworkId", "Choose one of your networks."), found)
        self.assertEqual(sum(item[2] == "Another rule already allows this." for item in found if item[0] == "networkRules"), 2)

    def test_changes_read_well(self):
        before = two_networks()
        after = deepcopy(before)
        after["forwards"][0]["from"] = ["203.0.113.7"]
        after["firewall"]["restrictOutbound"] = [GUEST_ID]
        after["vmRules"] = [vm_rule("a", name="Updates"), vm_rule("c", DB, "in", "any", "", ["198.51.100.0/24"])]
        after["networkRules"] = [network_rule("d")]
        self.assertEqual([item["text"] for item in changes(before, after)], [
            "VM web outgoing connections: anywhere → only what its rules allow",
            "TCP 2222 → web:22 ⇒ TCP 2222 → web:22 (only from 203.0.113.7)",
            "Firewall: allow web TCP port 443 to anywhere (Updates)",
            "Firewall: allow all traffic to db from 198.51.100.0/24",
            "Firewall: allow TCP port 5432 from network kvm-edge to network lab",
        ])
        self.assertEqual(changes(after, before)[0]["text"],
                         "VM web outgoing connections: only what its rules allow → anywhere")


class TableTests(unittest.TestCase):
    def test_forward_sources(self):
        data = example_config()
        data["forwards"][0]["from"] = ["203.0.113.7", "198.51.100.0/24"]
        text = nftables(validate(data))
        self.assertIn('    iifname "eth0" ip saddr { 203.0.113.7/32, 198.51.100.0/24 } ip daddr 192.0.2.10 tcp dport 2222 '
                      f'counter dnat to 192.168.120.10:22 comment "kvm-edge:{"1" * 32}"\n', text)
        self.assertIn('    iifname "eth0" ip daddr 192.0.2.10 udp dport 2222 '
                      f'counter dnat to 192.168.120.10:53 comment "kvm-edge:{"2" * 32}"\n', text)
        # VMs and the host itself still use the forward.
        self.assertIn('    ip daddr 192.0.2.10 tcp dport 2222 counter dnat to 192.168.120.10:22\n', text)

    def test_restricted_outgoing_traffic(self):
        data = two_networks()
        data["firewall"]["restrictOutbound"] = [GUEST_ID]
        data["vmRules"] = [vm_rule("a"), vm_rule("b", protocol="any", ports="", addresses=["192.168.1.0/24"]),
                           vm_rule("c", DB, "out", "udp", "53")]
        chain = forward_chain(validate(data))
        lines = [
            'iifname "virbr-kvm" ip saddr != 192.168.120.0/24 counter drop',
            f'iifname "virbr-kvm" oifname "eth0" ether saddr 52:54:00:00:00:01 tcp dport 443 ct state new counter accept comment "kvm-edge:{"a" * 32}"',
            f'iifname "virbr-kvm" oifname "eth0" ether saddr 52:54:00:00:00:01 ip daddr 192.168.1.0/24 ct state new counter accept comment "kvm-edge:{"b" * 32}"',
            f'iifname "virbr-kvm" oifname "eth0" ether saddr 52:54:00:00:00:01 ct state new counter drop comment "kvm-edge:out-{GUEST_ID}"',
            'iifname "virbr-kvm" oifname "eth0" ip saddr 192.168.120.0/24 ct state { new, established, related } counter accept',
        ]
        positions = [chain.index(f"    {line}\n") for line in lines]
        self.assertEqual(positions, sorted(positions))
        # db isn't restricted, so its rule does nothing.
        self.assertNotIn("c" * 32, chain)
        self.assertNotIn("out-" + DB, chain)

    def test_incoming_rules_on_a_closed_routed_network(self):
        data = two_networks()
        data["vmRules"] = [vm_rule("c", DB, "in", "tcp", "5432", ["198.51.100.0/24"]),
                           vm_rule("d", DB, "in", "any", ""), vm_rule("e", GUEST_ID, "in", "tcp", "80")]
        chain = forward_chain(validate(data))
        self.assertIn('    iifname "eth0" oifname "virbr-lab" ip saddr 198.51.100.0/24 ip daddr 10.20.0.10 tcp dport 5432 '
                      f'counter accept comment "kvm-edge:{"c" * 32}"\n', chain)
        self.assertIn(f'    iifname "eth0" oifname "virbr-lab" ip daddr 10.20.0.10 counter accept comment "kvm-edge:{"d" * 32}"\n', chain)
        self.assertNotIn("e" * 32, chain)  # web is on a NAT network.
        data["networks"][1]["inbound"] = "open"
        self.assertNotIn("c" * 32, forward_chain(validate(data)))

    def test_between_networks(self):
        data = two_networks()
        before = forward_chain(validate(deepcopy(data)))
        self.assertIn("ct status dnat ct state { established, related } counter accept", before)
        data["networkRules"] = [network_rule("d"), network_rule("e", LAB, NETWORK_ID, "any", "")]
        chain = forward_chain(validate(data))
        self.assertIn('    iifname { "virbr-kvm", "virbr-lab" } oifname { "virbr-kvm", "virbr-lab" } '
                      'ct state { established, related } counter accept\n', chain)
        self.assertIn('    iifname "virbr-kvm" oifname "virbr-lab" ip saddr 192.168.120.0/24 ip daddr 10.20.0.0/24 '
                      f'tcp dport 5432 ct state new counter accept comment "kvm-edge:{"d" * 32}"\n', chain)
        self.assertIn('    iifname "virbr-lab" oifname "virbr-kvm" ip saddr 10.20.0.0/24 ip daddr 192.168.120.0/24 '
                      f'ct state new counter accept comment "kvm-edge:{"e" * 32}"\n', chain)
        self.assertLess(chain.index("e" * 32), chain.index('iifname { "virbr-kvm", "virbr-lab" } counter drop'))

    def test_why_a_rule_does_nothing(self):
        data = two_networks()
        self.assertEqual(in_effect(vm_rule("a"), data), "web can connect anywhere: its outgoing traffic isn't restricted.")
        data["firewall"]["restrictOutbound"] = [GUEST_ID]
        self.assertIsNone(in_effect(vm_rule("a"), data))
        self.assertEqual(in_effect(vm_rule("e", direction="in"), data),
                         "VMs on a NAT network are reached through port forwards, or directly over IPv6 once the "
                         "network has an IPv6 subnet and the VM an IPv6 address.")
        self.assertIsNone(in_effect(vm_rule("c", DB, "in"), data))
        data["networks"][1]["inbound"] = "open"
        self.assertEqual(in_effect(vm_rule("c", DB, "in"), data), "Network lab lets every incoming connection in.")
        self.assertIsNone(in_effect(network_rule("d"), data))
        data["networks"][1]["type"] = "isolated"
        self.assertEqual(in_effect(network_rule("d"), data), "Only NAT and routed networks pass through KVM Edge's firewall.")
        self.assertEqual(in_effect(vm_rule("c", DB, "in"), data),
                         "Only VMs on NAT and routed networks pass through KVM Edge's firewall.")


if __name__ == "__main__":
    unittest.main()
