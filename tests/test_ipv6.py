"""IPv6 for VMs: a routed /64 per network, reservations by hostname, and the IPv6 firewall table."""

from copy import deepcopy
import unittest
from unittest import mock

from kvmedge.applier import Applier, Desired
from kvmedge.firewall import in_effect
from kvmedge.host import Host
from kvmedge.model import InvalidConfig, changes, upgrade, validate
from kvmedge.renderers import libvirt_xml, nftables
from tests.fakes import FakeHost
from tests.test_model import GUEST_ID, NETWORK_ID, example_config

SUBNET6 = "2001:db8:1:2::/64"


def with_ipv6(ip6="2001:db8:1:2::10", kind="nat"):
    data = example_config()
    data["networks"][0].update(type=kind, subnet6=SUBNET6)
    data["guests"][0]["ip6"] = ip6
    return data


def problems(data):
    try:
        validate(data)
    except InvalidConfig as error:
        return [(item["section"], item["field"], item["message"]) for item in error.errors]
    return []


def table6(data):
    text = nftables(validate(data))
    return text[text.index("table ip6 kvmwebui6 {"):text.index("table inet")]


class ValidationTests(unittest.TestCase):
    def test_older_configurations_have_no_ipv6(self):
        old = example_config()
        del old["networks"][0]["subnet6"], old["guests"][0]["ip6"]
        upgraded = upgrade(old)
        self.assertEqual((upgraded["networks"][0]["subnet6"], upgraded["guests"][0]["ip6"]), ("", ""))
        self.assertEqual(nftables(validate(upgraded)), nftables(example_config()))
        self.assertNotIn("ipv6", libvirt_xml(upgraded, upgraded["networks"][0]))

    def test_good(self):
        self.assertEqual(problems(with_ipv6()), [])
        self.assertEqual(problems(with_ipv6("", "routed")), [])

    def test_subnets(self):
        for subnet, message in (
            ("2001:db8:1::/48", "Use a /64"),
            ("2001:db8:1:2::5/64", "isn't the start of a subnet. Use 2001:db8:1:2::/64."),
            ("fe80::/64", "Use a global IPv6 subnet"),
            ("ff02::/64", "Use a global IPv6 subnet"),
            ("2001:DB8:1:2::/64", "Write it as 2001:db8:1:2::/64."),
            ("192.168.1.0/24", "Enter an IPv6 subnet"),
            ("2001:db8:1:2:::/64", "isn't an IPv6 subnet"),
        ):
            data = with_ipv6("")
            data["networks"][0]["subnet6"] = subnet
            found = problems(data)
            self.assertEqual([item[:2] for item in found], [("networks", "subnet6")], subnet)
            self.assertIn(message, found[0][2])
        data = with_ipv6("")
        data["networks"][0]["type"] = "isolated"
        data["forwards"], data["routes"] = [], []
        self.assertIn("work on NAT and routed networks", problems(data)[0][2])

    def test_each_network_its_own_subnet(self):
        data = with_ipv6("")
        data["networks"].append({**deepcopy(data["networks"][0]), "id": "9" * 32, "name": "lab", "bridge": "virbr-lab",
                                 "subnet": "10.20.0.0/24", "gateway": "10.20.0.1", "domain": "lab.internal"})
        self.assertEqual([item[2] for item in problems(data)], ["Another network already uses this IPv6 subnet."] * 2)

    def test_reservations(self):
        for ip6, message in (
            ("2001:db8:1:3::10", "Use an address in kvm-edge's IPv6 subnet, 2001:db8:1:2::/64."),
            ("2001:db8:1:2::1", "This address belongs to the network itself."),
            ("2001:db8:1:2::", "This address belongs to the network itself."),
            ("2001:db8:1:2::8000", "Addresses from ::8000 to ::ffff go to VMs without a reservation."),
            ("2001:db8:1:2::ffff", "Addresses from ::8000 to ::ffff go to VMs without a reservation."),
            ("2001:db8:1:2:0:0:0:10", "Write it as 2001:db8:1:2::10."),
            ("192.168.120.10", "Enter an IPv6 address"),
        ):
            found = problems(with_ipv6(ip6))
            self.assertEqual([item[:2] for item in found], [("guests", "ip6")], ip6)
            self.assertIn(message, found[0][2])
        self.assertEqual(problems(with_ipv6("2001:db8:1:2::1:0")), [])
        data = example_config()
        data["guests"][0]["ip6"] = "2001:db8:1:2::10"
        self.assertIn("has no IPv6 subnet", problems(data)[0][2])
        data = with_ipv6()
        data["guests"].append({**data["guests"][0], "id": "5" * 32, "name": "db", "mac": "52:54:00:00:00:02",
                               "ip": "192.168.120.11"})
        self.assertEqual([item[2] for item in problems(data)], ["This IPv6 address is already reserved."] * 2)

    def test_rules_and_remote_access_take_ipv6_addresses(self):
        data = with_ipv6()
        data["vmRules"] = [{"id": "a" * 32, "name": "", "guestId": GUEST_ID, "direction": "in", "protocol": "tcp",
                            "ports": "22", "addresses": ["2001:db8:5::/48"]}]
        data["access"].update(mode="address", address="192.0.2.10", allowFrom=["2001:db8:5::/48"])
        self.assertEqual(problems(data), [])

    def test_changes_read_well(self):
        before = example_config()
        self.assertEqual([item["text"] for item in changes(before, with_ipv6())], [
            "Network IPv6 subnet: (empty) → 2001:db8:1:2::/64",
            "VM web (192.168.120.10, 52:54:00:00:00:01) ⇒ VM web (192.168.120.10, 2001:db8:1:2::10, 52:54:00:00:00:01)",
        ])


class RenderingTests(unittest.TestCase):
    def test_libvirt_advertises_the_subnet_and_reserves_by_name(self):
        xml = libvirt_xml(with_ipv6(), with_ipv6()["networks"][0])
        self.assertIn('<ip family="ipv6" address="2001:db8:1:2::1" prefix="64">', xml)
        self.assertIn('<range start="2001:db8:1:2::8000" end="2001:db8:1:2::ffff" />', xml)
        self.assertIn('<host name="web" ip="2001:db8:1:2::10" />', xml)
        # VM names answer with both addresses.
        self.assertIn('<host ip="2001:db8:1:2::10">\n      <hostname>web.internal</hostname>', xml)
        self.assertIn('<host ip="192.168.120.10">\n      <hostname>web.internal</hostname>', xml)

    def test_no_subnet_removes_the_table(self):
        text = nftables(validate(example_config()))
        self.assertIn("# No network has an IPv6 subnet.\nadd table ip6 kvmwebui6\ndelete table ip6 kvmwebui6\n", text)
        self.assertNotIn("table ip6 kvmwebui6 {", text)

    def test_a_nat_network_lets_in_only_what_rules_allow(self):
        table = table6(with_ipv6())
        for line in (
            'iifname "virbr-kvm" ip6 saddr != 2001:db8:1:2::/64 counter drop',
            'iifname "virbr-kvm" oifname "eth0" ip6 saddr 2001:db8:1:2::/64 ct state { new, established, related } counter accept',
            'iifname "eth0" oifname "virbr-kvm" ip6 daddr 2001:db8:1:2::/64 ct state { established, related } counter accept',
            'iifname "virbr-kvm" counter drop',
        ):
            self.assertIn(f"    {line}\n", table)
        self.assertIn("icmpv6 type { echo-request, destination-unreachable, packet-too-big", table)
        self.assertNotIn('ip6 daddr 2001:db8:1:2::/64 counter accept', table)

    def test_a_routed_network_follows_its_incoming_setting(self):
        open_table = table6(with_ipv6(kind="routed"))
        self.assertIn('    iifname "eth0" oifname "virbr-kvm" ip6 daddr 2001:db8:1:2::/64 counter accept\n', open_table)
        closed = with_ipv6(kind="routed")
        closed["networks"][0]["inbound"] = "closed"
        self.assertNotIn("ip6 daddr 2001:db8:1:2::/64 counter accept", table6(closed))

    def test_rules(self):
        data = with_ipv6()
        data["firewall"]["restrictOutbound"] = [GUEST_ID]
        data["vmRules"] = [
            {"id": "a" * 32, "name": "", "guestId": GUEST_ID, "direction": "in", "protocol": "tcp", "ports": "22",
             "addresses": ["2001:db8:5::/48", "198.51.100.0/24"]},
            {"id": "b" * 32, "name": "", "guestId": GUEST_ID, "direction": "out", "protocol": "tcp", "ports": "443",
             "addresses": []},
            {"id": "c" * 32, "name": "", "guestId": GUEST_ID, "direction": "out", "protocol": "any", "ports": "",
             "addresses": ["192.168.1.0/24"]},
        ]
        table = table6(data)
        self.assertIn('    iifname "eth0" oifname "virbr-kvm" ip6 saddr 2001:db8:5::/48 ip6 daddr 2001:db8:1:2::10 '
                      f'tcp dport 22 counter accept comment "kvm-edge:{"a" * 32}"\n', table)
        self.assertIn('    iifname "virbr-kvm" oifname "eth0" ether saddr 52:54:00:00:00:01 tcp dport 443 ct state new '
                      f'counter accept comment "kvm-edge:{"b" * 32}"\n', table)
        self.assertNotIn("c" * 32, table)  # Only IPv4 addresses.
        self.assertIn(f'ct state new counter drop comment "kvm-edge:out-{GUEST_ID}"', table)
        v4 = nftables(validate(data))
        v4 = v4[:v4.index("table ip6")]
        self.assertNotIn("a" * 32, v4)  # The network is NAT: IPv4 comes in through port forwards.
        self.assertIn("c" * 32, v4)

    def test_between_networks(self):
        data = with_ipv6("", "routed")
        data["networks"].append({**deepcopy(data["networks"][0]), "id": "9" * 32, "name": "lab", "bridge": "virbr-lab",
                                 "subnet": "10.20.0.0/24", "gateway": "10.20.0.1", "domain": "lab.internal",
                                 "subnet6": "2001:db8:1:3::/64"})
        data["networkRules"] = [{"id": "d" * 32, "name": "", "fromNetworkId": NETWORK_ID, "toNetworkId": "9" * 32,
                                 "protocol": "tcp", "ports": "5432"}]
        table = table6(data)
        self.assertIn('    iifname "virbr-kvm" oifname "virbr-lab" ip6 saddr 2001:db8:1:2::/64 ip6 daddr 2001:db8:1:3::/64 '
                      f'tcp dport 5432 ct state new counter accept comment "kvm-edge:{"d" * 32}"\n', table)
        self.assertIn("ct state { established, related } counter accept\n", table.split("\n")[3] + "\n")

    def test_why_an_incoming_rule_does_nothing(self):
        rule = {"id": "a" * 32, "name": "", "guestId": GUEST_ID, "direction": "in", "protocol": "tcp", "ports": "22",
                "addresses": []}
        self.assertIsNone(in_effect(rule, with_ipv6()))
        self.assertIn("directly over IPv6 once", in_effect(rule, with_ipv6("")))
        self.assertIn("On a NAT network only IPv6 connections", in_effect({**rule, "addresses": ["198.51.100.0/24"]},
                                                                         with_ipv6()))
        closed = with_ipv6("", "routed")
        closed["networks"][0]["inbound"] = "closed"
        self.assertEqual(in_effect({**rule, "addresses": ["2001:db8:5::/48"]}, closed),
                         "It lists only IPv6 addresses, and web has no IPv6 address.")


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, "/nft", "/caddy")

    def summaries(self, data):
        return [step.summary for step in self.applier.plan(Desired.from_config(data)).steps]

    def test_first_apply_forwards_ipv6_and_notes_the_route(self):
        plan = self.applier.plan(Desired.from_config(with_ipv6()))
        self.assertIn("Turn on IPv6 forwarding, still taking router advertisements on eth0",
                      [step.summary for step in plan.steps])
        self.applier.apply(Desired.from_config(with_ipv6()))
        self.assertIn(("enable_ip6_forward", "eth0"), self.host.calls)
        self.assertNotIn("Turn on IPv6 forwarding, still taking router advertisements on eth0",
                         self.summaries(with_ipv6()))
        self.assertFalse(any("IPv6 forwarding" in summary for summary in self.summaries(example_config())))

    def test_reservations_change_live(self):
        self.applier.apply(Desired.from_config(with_ipv6()))
        self.host.calls.clear()
        data = with_ipv6("2001:db8:1:2::20")
        self.assertEqual(self.summaries(data), ["Remove the IPv6 reservation for web (2001:db8:1:2::10)",
                                                "Reserve 2001:db8:1:2::20 for web",
                                                "Update internal DNS names: web.internal → 2001:db8:1:2::20"])
        self.applier.apply(Desired.from_config(data))
        self.assertIn(("update_dhcp_host", "add-last", '<host name="web" ip="2001:db8:1:2::20" />', True, 1),
                      self.host.calls)

    def test_dns_names_with_two_addresses(self):
        self.applier.apply(Desired.from_config(with_ipv6()))
        data = with_ipv6()
        data["guests"][0]["ip"] = "192.168.120.20"
        self.assertIn("Update internal DNS names: web.internal → 192.168.120.20", self.summaries(data))
        self.assertIn("Update internal DNS names: remove web.internal → 2001:db8:1:2::10",
                      self.summaries(with_ipv6("")))

    def test_adding_a_subnet_restarts_the_network(self):
        self.applier.apply(Desired.from_config(example_config()))
        self.assertTrue(any("IPv6 subnet" in summary for summary in self.summaries(with_ipv6())))


class HostTests(unittest.TestCase):
    def test_forwarding_keeps_router_advertisements(self):
        host = Host()
        written = {}
        files = {"/proc/sys/net/ipv6/conf/eth0/accept_ra": "1\n"}
        with mock.patch.object(host, "run") as run, \
                mock.patch.object(host, "read_file", side_effect=files.get), \
                mock.patch.object(host, "write_file", side_effect=lambda path, text: written.update({path: text})):
            host.enable_ip6_forward("eth0")
        self.assertEqual([call.args for call in run.call_args_list], [
            ("sysctl", "-q", "-w", "net.ipv6.conf.eth0.accept_ra=2"),
            ("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1"),
        ])
        self.assertEqual(written["/etc/sysctl.d/91-kvm-edge-ipv6.conf"].splitlines()[1:],
                         ["net.ipv6.conf.eth0.accept_ra = 2", "net.ipv6.conf.all.forwarding = 1"])
        files["/proc/sys/net/ipv6/conf/eth0/accept_ra"] = "0\n"  # Set by hand: left as it is.
        with mock.patch.object(host, "run") as run, mock.patch.object(host, "read_file", side_effect=files.get), \
                mock.patch.object(host, "write_file"):
            host.enable_ip6_forward("eth0")
        self.assertEqual(len(run.call_args_list), 1)


if __name__ == "__main__":
    unittest.main()
