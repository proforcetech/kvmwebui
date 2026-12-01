import socket
import unittest

from kvmedge import discovery, dns
from tests.test_model import GUEST_ID, example_config


LINKS = [
    {"ifname": "lo", "flags": ["LOOPBACK", "UP"]},
    {"ifname": "eth0", "flags": ["BROADCAST", "UP"]},
    {"ifname": "virbr0", "flags": ["BROADCAST", "UP"]},
    {"ifname": "virbr-kvm", "flags": ["BROADCAST", "UP"]},
]
ADDRESSES = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24}]},
    {"ifname": "virbr0", "addr_info": [{"family": "inet", "local": "192.168.122.1", "prefixlen": 24}]},
]
ROUTES = [
    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"},
    {"dst": "192.168.120.0/24", "dev": "wg0"},
]
SS = """\
tcp   LISTEN 0 128      0.0.0.0:22     0.0.0.0:*
tcp   LISTEN 0 128    127.0.0.1:631    0.0.0.0:*
udp   UNCONN 0 0   [::]:5353   [::]:*
tcp   LISTEN 0 128  192.0.2.10:8443   0.0.0.0:*
"""
NETWORK_XML = """<network><name>default</name><forward mode='nat'/>
<bridge name='virbr0'/><ip address='192.168.122.1' netmask='255.255.255.0'/></network>"""
DOMAIN_XML = """<domain type='kvm'><name>Web Server</name><devices>
<interface type='network'><mac address='52:54:00:AA:BB:CC'/><source network='default'/></interface>
<interface type='bridge'><mac address='52:54:00:00:00:01'/><source bridge='br0'/></interface>
</devices></domain>"""


def facts(**changes):
    interfaces = discovery.parse_interfaces(LINKS, ADDRESSES)
    libvirt = {"available": True, "networks": [discovery.parse_network_xml(NETWORK_XML)],
               "domains": [{**discovery.parse_domain_xml(DOMAIN_XML), "running": True}]}
    base = {
        "available": True, "interfaces": interfaces, "routes": ROUTES,
        "defaultRoute": discovery.parse_default_route(ROUTES, interfaces),
        "listening": discovery.parse_listening(SS), "libvirt": libvirt,
    }
    return {**base, **changes}


def messages(found, field):
    return [item["message"] for item in found if item["field"] == field]


class DiscoveryTests(unittest.TestCase):
    def test_parses_host_network(self):
        host = facts()
        self.assertEqual(host["defaultRoute"], {"interface": "eth0", "gateway": "192.0.2.1", "address": "192.0.2.10"})
        self.assertEqual(host["libvirt"]["networks"][0],
                         {"name": "default", "bridge": "virbr0", "subnet": "192.168.122.0/24", "mode": "nat"})
        self.assertEqual(host["libvirt"]["domains"][0]["interfaces"][0]["mac"], "52:54:00:aa:bb:cc")

    def test_listening_ignores_loopback(self):
        ports = {(item["protocol"], item["port"]) for item in facts()["listening"]}
        self.assertEqual(ports, {("tcp", 22), ("udp", 5353), ("tcp", 8443)})

    def test_suggestion_avoids_everything_in_use(self):
        host = facts()
        suggestion = discovery.suggest(host["interfaces"], host["defaultRoute"], ROUTES, host["libvirt"])
        self.assertEqual(suggestion["wanInterface"], "eth0")
        self.assertEqual(suggestion["ingressAddress"], "192.0.2.10")
        self.assertEqual(suggestion["bridge"], "virbr-kvm1")       # virbr-kvm already exists
        self.assertEqual(suggestion["subnet"], "192.168.121.0/24")  # .120 is routed via wg0
        self.assertEqual(suggestion["gateway"], "192.168.121.1")

    def test_suggestion_without_any_host_data(self):
        suggestion = discovery.suggest([], None, [], {"networks": []})
        self.assertEqual(suggestion["subnet"], "192.168.120.0/24")
        self.assertIsNone(suggestion["wanInterface"])

    def test_warns_about_shadowed_host_port(self):
        config = example_config()
        config["forwards"][0]["externalPort"] = 22
        found = discovery.warnings(config, facts())
        self.assertIn("already listens on TCP 22 (SSH)", messages(found, "externalPort")[0])

    def test_warns_about_wrong_interface_address_and_overlap(self):
        config = example_config()
        config["network"]["ingressAddress"] = "192.0.2.99"
        found = discovery.warnings(config, facts())
        self.assertIn("isn't assigned to eth0", messages(found, "ingressAddress")[0])
        self.assertIn("route via wg0", messages(found, "subnet")[0])
        config["network"]["wanInterface"] = "ens3"
        self.assertIn("no interface named ens3", messages(discovery.warnings(config, facts()), "wanInterface")[0])

    def test_warns_when_reserved_vm_is_on_another_network(self):
        config = example_config()
        config["guests"][0]["mac"] = "52:54:00:aa:bb:cc"
        found = discovery.warnings(config, facts())
        self.assertEqual([(w["id"], w["field"]) for w in found if w["section"] == "guests"], [(GUEST_ID, "mac")])
        self.assertIn("on default, not kvm-edge", messages(found, "mac")[0])

    def test_no_host_warnings_when_discovery_is_unavailable(self):
        config = example_config()
        config["network"]["wanInterface"] = "ens3"
        quiet = facts(available=False, interfaces=[], listening=[], libvirt={"networks": [], "domains": []})
        self.assertEqual(discovery.warnings(config, quiet), [])


class DnsTests(unittest.TestCase):
    PUBLIC = "93.184.215.14"

    def resolver(self, records):
        def resolve(domain, family):
            return records.get((domain, family), [])
        return resolve

    def test_classifies_records(self):
        records = {
            ("ok.example", socket.AF_INET): [self.PUBLIC],
            ("wrong.example", socket.AF_INET): ["198.51.100.1"],
            ("v6.example", socket.AF_INET): [self.PUBLIC],
            ("v6.example", socket.AF_INET6): ["2001:db8::1"],
        }
        results = dns.check(["ok.example", "wrong.example", "v6.example", "none.example"],
                            self.PUBLIC, resolver=self.resolver(records), refresh=True)
        self.assertEqual([r["status"] for r in results], ["ok", "mismatch", "partial", "missing"])
        self.assertIn("AAAA", results[2]["message"])

    def test_private_expected_address_cannot_be_verified(self):
        records = {("ok.example", socket.AF_INET): ["203.0.113.9"]}
        result = dns.check(["ok.example"], "192.168.1.10", resolver=self.resolver(records), refresh=True)[0]
        self.assertEqual(result["status"], "unverified")

    def test_expected_address_prefers_public(self):
        self.assertEqual(dns.expected_address({"publicAddress": "", "ingressAddress": "192.0.2.10"}), "192.0.2.10")
        self.assertEqual(dns.expected_address({"publicAddress": self.PUBLIC, "ingressAddress": "x"}), self.PUBLIC)


if __name__ == "__main__":
    unittest.main()
