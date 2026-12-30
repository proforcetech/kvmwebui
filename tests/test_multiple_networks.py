"""Several networks: validation across them, rendering, and creating and removing them on the host."""

from copy import deepcopy
import unittest
from xml.etree import ElementTree as ET

from kvmedge import discovery
from kvmedge.applier import Applier, Desired, docker_rules
from kvmedge.model import InvalidConfig, MAX_NETWORKS, changes, default_network, network_uuid, upgrade, validate
from kvmedge.renderers import artifacts, render
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_discovery import facts
from tests.test_model import NETWORK_ID, example_config, legacy


BACKEND_ID = "b" * 32
DB_ID = "d" * 32


def two_networks(kind="isolated"):
    """The example's NAT network, plus a second one with a database VM on it."""
    config = example_config()
    config["networks"].append({
        "id": BACKEND_ID, "name": "backend", "type": kind, "inbound": "open", "bridge": "virbr-kvm1",
        "subnet": "192.168.121.0/24", "gateway": "192.168.121.1", "domain": "backend.internal", "subnet6": "",
        "websiteNames": False,
    })
    config["guests"].append({"id": DB_ID, "networkId": BACKEND_ID, "name": "db", "mac": "52:54:00:00:00:02",
                             "ip": "192.168.121.10", "ip6": ""})
    return config


def errors(config):
    try:
        validate(config)
    except InvalidConfig as error:
        return {(item["section"], item["id"], item["field"]): item["message"] for item in error.errors}
    return {}


class ValidationTests(unittest.TestCase):
    def test_two_networks_are_valid(self):
        validate(two_networks())
        validate(two_networks("nat"))
        validate(two_networks("routed"))

    def test_names_bridges_and_domains_are_unique(self):
        for field, value, message in (("name", "kvm-edge", "already has this name"),
                                      ("bridge", "virbr-kvm", "already uses this bridge"),
                                      ("domain", "internal", "already uses this domain")):
            config = two_networks()
            config["networks"][1][field] = value
            found = errors(config)
            self.assertIn(message, found[("networks", BACKEND_ID, field)], field)
            self.assertIn(message, found[("networks", NETWORK_ID, field)], field)

    def test_subnets_cant_overlap(self):
        config = two_networks()
        config["networks"][1].update(subnet="192.168.120.0/25", gateway="192.168.120.126")
        config["guests"][1]["ip"] = "192.168.120.100"
        found = errors(config)
        self.assertIn("Overlaps network kvm-edge", found[("networks", BACKEND_ID, "subnet")])
        self.assertIn("Overlaps network backend", found[("networks", NETWORK_ID, "subnet")])

    def test_each_vm_uses_its_own_networks_addresses(self):
        config = two_networks()
        config["guests"][1]["ip"] = "192.168.120.20"
        self.assertIn("subnet of backend (192.168.121.0/24)", errors(config)[("guests", DB_ID, "ip")])
        config = two_networks()
        config["guests"][1]["ip"] = "192.168.121.1"
        self.assertIn("gateway", errors(config)[("guests", DB_ID, "ip")])
        config = two_networks()
        config["guests"][1]["networkId"] = "c" * 32
        self.assertIn("Choose a network", errors(config)[("guests", DB_ID, "networkId")])

    def test_vm_names_are_unique_per_network(self):
        config = two_networks()
        config["guests"][1]["name"] = "web"  # Another NIC of the same VM, on the other network.
        validate(config)
        config["guests"][1].update(networkId=NETWORK_ID, ip="192.168.120.11")
        self.assertEqual(errors(config)[("guests", DB_ID, "name")], "Another VM on this network already has this name.")

    def test_macs_are_unique_everywhere(self):
        config = two_networks()
        config["guests"][1]["mac"] = config["guests"][0]["mac"]
        self.assertIn("already has a reservation", errors(config)[("guests", DB_ID, "mac")])

    def test_port_forwards_follow_the_vms_network(self):
        config = two_networks()
        config["forwards"][0]["guestId"] = DB_ID
        message = errors(config)[("networks", BACKEND_ID, "type")]
        self.assertIn("Remove the 1 port forward to VMs on this network", message)
        self.assertNotIn(("networks", NETWORK_ID, "type"), errors(config))
        config["networks"][1]["type"] = "nat"
        validate(config)

    def test_websites_reach_vms_on_any_network(self):
        config = two_networks("bridged")
        config["networks"][1].update(bridge="br0", subnet="192.168.1.0/24", domain="")
        config["guests"][1]["ip"] = "192.168.1.40"
        config["routes"][0]["guestId"] = DB_ID
        validate(config)
        self.assertIn("reverse_proxy 192.168.1.40:8080", render(config, "Caddyfile"))

    def test_ingress_address_stays_outside_every_guest_subnet(self):
        config = two_networks()
        config["network"]["ingressAddress"] = "192.168.121.200"
        self.assertIn("outside the guest subnets", errors(config)[("network", None, "ingressAddress")])

    def test_dns_records_belong_to_one_network(self):
        config = two_networks()
        config["dnsRecords"] = [
            {"id": "e" * 32, "networkId": BACKEND_ID, "type": "alias", "name": "database", "value": "db"},
            {"id": "f" * 32, "networkId": NETWORK_ID, "type": "alias", "name": "database", "value": "web"},
        ]
        validate(config)  # The same name on two networks.
        config["dnsRecords"][1]["value"] = "db"
        self.assertEqual(errors(config)[("dnsRecords", "f" * 32, "value")],
                         "There's no VM or A record named db on this network.")
        config["dnsRecords"][1]["networkId"] = "c" * 32
        self.assertIn("Choose a network", errors(config)[("dnsRecords", "f" * 32, "networkId")])

    def test_at_least_one_network_and_not_too_many(self):
        config = example_config()
        config["networks"], config["guests"], config["forwards"], config["routes"] = [], [], [], []
        self.assertEqual(errors(config)[("networks", None, None)], "Add a network for your VMs.")
        config["networks"] = [default_network(f"net{index}") for index in range(MAX_NETWORKS + 1)]
        with self.assertRaisesRegex(InvalidConfig, "up to 16 networks"):
            validate(config)


class UpgradeTests(unittest.TestCase):
    def test_older_configurations_get_one_network_with_a_stable_id(self):
        old = legacy(example_config())
        old["dnsRecords"] = [{"id": "e" * 32, "type": "TXT", "name": "note", "value": "hi"}]
        first, second = upgrade(deepcopy(old)), upgrade(deepcopy(old))
        self.assertEqual(first, second)
        validate(first)
        network = first["networks"][0]
        self.assertEqual(network["id"], network_uuid("kvm-edge").hex)
        self.assertEqual(set(first["network"]), {"wanInterface", "ingressAddress", "publicAddress",
                                                 "publicAddressAuto", "upnp", "publicAddress6"})
        self.assertEqual(first["guests"][0]["networkId"], network["id"])
        self.assertEqual(first["dnsRecords"][0]["networkId"], network["id"])

    def test_upgrading_twice_changes_nothing(self):
        config = two_networks()
        self.assertEqual(upgrade(deepcopy(config)), config)


class SummaryTests(unittest.TestCase):
    def test_changes_name_the_network_when_there_are_several(self):
        before = two_networks()
        after = deepcopy(before)
        after["networks"][1]["subnet"], after["networks"][1]["gateway"] = "192.168.125.0/24", "192.168.125.1"
        after["guests"][1]["ip"] = "192.168.125.10"
        texts = [item["text"] for item in changes(before, after)]
        self.assertIn("Network backend subnet: 192.168.121.0/24 → 192.168.125.0/24", texts)
        self.assertIn("VM db (192.168.121.10, 52:54:00:00:00:02) on backend ⇒ "
                      "VM db (192.168.125.10, 52:54:00:00:00:02) on backend", texts)

    def test_added_and_removed_networks(self):
        texts = [item["text"] for item in changes(example_config(), two_networks())]
        self.assertIn("Network backend (isolated, 192.168.121.0/24, on bridge virbr-kvm1)", texts)
        removed = changes(two_networks(), example_config())
        self.assertIn({"kind": "removed", "text": "Network backend (isolated, 192.168.121.0/24, on bridge virbr-kvm1)"},
                      removed)


class RenderingTests(unittest.TestCase):
    def test_one_libvirt_file_per_network(self):
        config = two_networks()
        self.assertEqual(artifacts(config), ["kvm-edge.xml", "backend.xml", "kvmwebui.nft", "Caddyfile"])
        front, back = (ET.fromstring(render(config, name)) for name in ("kvm-edge.xml", "backend.xml"))
        self.assertEqual([host.get("name") for host in front.findall("ip/dhcp/host")], ["web"])
        self.assertEqual([host.get("name") for host in back.findall("ip/dhcp/host")], ["db"])
        self.assertEqual(back.find("domain").get("name"), "backend.internal")
        self.assertEqual([name.text for name in back.findall("dns/host/hostname")], ["db.backend.internal"])
        self.assertNotEqual(front.findtext("uuid"), back.findtext("uuid"))
        with self.assertRaises(KeyError):
            render(config, "missing.xml")

    def test_firewall_covers_nat_and_routed_networks_and_keeps_them_apart(self):
        rules = render(two_networks("nat"), "kvmwebui.nft")
        for bridge, subnet in (("virbr-kvm", "192.168.120.0/24"), ("virbr-kvm1", "192.168.121.0/24")):
            self.assertIn(f'iifname "{bridge}" oifname "eth0" ip saddr {subnet} counter masquerade', rules)
            self.assertIn(f'iifname "{bridge}" ip saddr != {subnet} counter drop', rules)
        self.assertIn('iifname { "virbr-kvm", "virbr-kvm1" } counter drop', rules)
        # Hairpin from either network, and the reply path across.
        self.assertIn('iifname { "virbr-kvm", "virbr-kvm1" } ip daddr 192.0.2.10 tcp dport 2222 counter dnat to '
                      '192.168.120.10:22', rules)
        self.assertIn('iifname "virbr-kvm1" oifname "virbr-kvm" ip daddr 192.168.120.10 tcp dport 22 ct status '
                      'dnat counter accept', rules)
        self.assertIn("ct status dnat ct state { established, related } counter accept", rules)

    def test_isolated_networks_stay_out_of_the_firewall(self):
        rules = render(two_networks("isolated"), "kvmwebui.nft")
        self.assertNotIn("virbr-kvm1", rules)
        self.assertEqual(rules, render(example_config(), "kvmwebui.nft"))

    def test_no_firewalled_network_removes_the_table(self):
        config = two_networks()
        config["networks"][0]["type"], config["forwards"] = "isolated", []
        self.assertIn("delete table ip kvmwebui", render(config, "kvmwebui.nft"))
        self.assertIsNone(Desired.from_config(config).firewall)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def plan(self, config):
        return self.applier.plan(Desired.from_config(config)).describe()

    def summaries(self, config):
        return [step["summary"] for step in self.plan(config)["steps"]]

    def test_creates_every_network(self):
        self.applier.apply(Desired.from_config(two_networks()))
        self.assertEqual(set(self.host.networks), {"kvm-edge", "backend"})
        self.assertTrue(all(net["active"] and net["autostart"] for net in self.host.networks.values()))
        self.assertEqual(self.summaries(two_networks()), [])

    def test_reservation_steps_name_their_network_when_there_are_several(self):
        self.applier.apply(Desired.from_config(two_networks()))
        config = two_networks()
        config["guests"][1]["ip"] = "192.168.121.20"
        self.assertEqual(self.summaries(config), [
            "Change the reservation for db: 192.168.121.10 → 192.168.121.20 on backend",
            "Update internal DNS names: db.backend.internal → 192.168.121.20 on backend",
        ])

    def test_removing_a_network_stops_it_and_rollback_brings_it_back(self):
        self.applier.apply(Desired.from_config(two_networks()))
        self.host.interfaces["backend"] = [{"domain": "db-vm", "mac": "52:54:00:00:00:02", "tap": "vnet4"}]
        plan = self.plan(example_config())
        stop = plan["steps"][0]
        self.assertTrue(stop["summary"].startswith("Stop network backend. Running VMs attached to it lose"))
        self.assertTrue(stop["disruptive"])
        self.assertEqual(stop["affects"], ["db-vm"])
        self.assertEqual(plan["steps"][1]["summary"], "Remove network backend")
        snapshot, _ = self.applier.apply(Desired.from_config(example_config()))
        self.assertNotIn("backend", self.host.networks)
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertTrue(self.host.networks["backend"]["active"])
        self.assertEqual(self.summaries(two_networks()), [])

    def test_rolling_back_a_new_network_removes_it(self):
        self.applier.apply(Desired.from_config(example_config()))
        snapshot, _ = self.applier.apply(Desired.from_config(two_networks()))
        self.assertIn("backend", self.host.networks)
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertEqual(set(self.host.networks), {"kvm-edge"})

    def test_renaming_removes_the_old_network_before_creating_the_new_one(self):
        self.applier.apply(Desired.from_config(two_networks()))
        config = two_networks()
        config["networks"][1]["name"] = "database"
        summaries = self.summaries(config)
        self.assertEqual(summaries[:2], ["Stop network backend", "Remove network backend"])
        self.assertTrue(summaries[2].startswith("Create network database: isolated"))
        self.applier.apply(Desired.from_config(config))
        self.assertEqual(set(self.host.networks), {"kvm-edge", "database"})

    def test_other_libvirt_networks_are_never_touched(self):
        self.host.networks["default"] = {"active": True, "autostart": True, "xml": (
            "<network><name>default</name><uuid>11111111-2222-3333-4444-555555555555</uuid>"
            "<forward mode='nat'/><bridge name='virbr0'/><ip address='192.168.122.1' prefix='24'/></network>")}
        self.applier.apply(Desired.from_config(example_config()))
        self.assertTrue(self.host.networks["default"]["active"])
        self.assertNotIn("default", " ".join(self.summaries(example_config())))

    def test_snapshots_from_before_several_networks_still_restore(self):
        _, _ = self.applier.apply(Desired.from_config(example_config()))
        state = self.host.network_state("kvm-edge")
        old = {"network_name": "kvm-edge", "network": state["xml"], "network_active": True,
               "firewall": self.host.files[NFT], "proxy": self.host.files[CADDY], "forwards": 2, "routes": 1,
               "kind": "", "inbound": "", "upstream_route": "", "remote_access": False, "docker_rules": []}
        self.applier.apply(Desired.from_config(two_networks()))
        self.assertEqual(self.applier.restore(Desired.from_dict(old)), [])
        self.assertEqual(set(self.host.networks), {"kvm-edge"})

    def test_firewall_step_names_each_network(self):
        config = two_networks("routed")
        config["networks"][1].update(subnet="203.0.113.8/29", gateway="203.0.113.9")
        config["guests"][1]["ip"] = "203.0.113.10"
        plan = self.plan(config)
        self.assertIn("Load firewall rules: NAT for kvm-edge, routing for backend (incoming connections allowed), "
                      "and 2 port forwards", [step["summary"] for step in plan["steps"]])
        self.assertEqual(plan["notes"], ["Outside traffic reaches VMs on routed networks, and their replies get "
                                         "back, only if your router or provider routes 203.0.113.8/29 via 192.0.2.10."])

    def test_docker_accepts_every_bridge(self):
        self.assertEqual(docker_rules(two_networks("nat")),
                         ["-i virbr-kvm", "-o virbr-kvm", "-i virbr-kvm1", "-o virbr-kvm1"])
        self.assertEqual(docker_rules(two_networks("isolated")), ["-i virbr-kvm", "-o virbr-kvm"])


class DiscoveryTests(unittest.TestCase):
    def test_suggestions_offer_more_than_one_network(self):
        host = facts()
        suggestion = discovery.suggest(host["interfaces"], host["defaultRoute"], host["routes"], host["libvirt"])
        candidates = suggestion["candidates"]
        self.assertEqual(candidates["names"][:2], ["kvm-edge", "kvm-edge-2"])
        self.assertEqual(candidates["bridges"][:2], ["virbr-kvm1", "virbr-kvm2"])  # virbr-kvm exists on this host.
        self.assertNotIn("192.168.120.0/24", candidates["subnets"])  # Routed through wg0.
        self.assertEqual(candidates["subnets"][0], suggestion["subnet"])

    def test_warnings_are_per_network(self):
        config = two_networks()
        config["networks"][1]["subnet"], config["networks"][1]["gateway"] = "192.168.122.0/24", "192.168.122.1"
        config["guests"][1]["ip"] = "192.168.122.10"
        found = discovery.warnings(config, facts())
        subnet = {item["id"]: item["message"] for item in found if item["field"] == "subnet"}
        self.assertIn("virbr0 (192.168.122.0/24)", subnet[BACKEND_ID])
        self.assertIn("a route via wg0", subnet[NETWORK_ID])  # The test host routes 192.168.120.0/24 elsewhere.

    def test_kvm_edge_networks_dont_count_against_each_other(self):
        # Swapping two networks' subnets in one save: the host still has the old layout.
        host = facts()
        host["libvirt"]["networks"].append({"name": "backend", "bridge": "virbr-kvm1", "subnet": "192.168.121.0/24",
                                            "mode": "isolated"})
        config = two_networks()
        config["networks"][0].update(subnet="192.168.121.0/24", gateway="192.168.121.1")
        config["networks"][1].update(subnet="192.168.124.0/24", gateway="192.168.124.1")
        config["guests"][0]["ip"], config["guests"][1]["ip"] = "192.168.121.10", "192.168.124.10"
        self.assertEqual([item for item in discovery.warnings(config, host) if item["field"] == "subnet"], [])

    def test_vm_attached_to_the_wrong_network(self):
        host = facts()
        config = two_networks()
        config["guests"][1]["mac"] = "52:54:00:aa:bb:cc"  # Attached to libvirt's default network.
        found = [item for item in discovery.warnings(config, host) if item["id"] == DB_ID]
        self.assertIn("not backend. Attach it to backend", found[0]["message"])


if __name__ == "__main__":
    unittest.main()
