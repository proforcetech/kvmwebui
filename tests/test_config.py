from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET

from app import StaleRevision, Store
from config import ARTIFACTS, DEFAULT_STATE, InvalidConfig, render, validate


GUEST_ID = "0" * 32


def example_config():
    data = deepcopy(DEFAULT_STATE)
    data["network"]["ingressAddress"] = "192.0.2.10"
    data["guests"] = [{
        "id": GUEST_ID, "name": "web", "mac": "52:54:00:00:00:01", "ip": "192.168.120.10",
    }]
    data["forwards"] = [{
        "id": "1" * 32, "guestId": GUEST_ID, "protocol": "tcp",
        "externalPort": 2222, "targetPort": 22,
    }, {
        "id": "2" * 32, "guestId": GUEST_ID, "protocol": "udp",
        "externalPort": 2222, "targetPort": 53,
    }]
    data["routes"] = [{
        "id": "3" * 32, "guestId": GUEST_ID, "domain": "app.example.com", "targetPort": 8080,
    }]
    return data


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.data = example_config()

    def test_default_can_render_all_artifacts(self):
        for artifact in ARTIFACTS:
            self.assertTrue(render(DEFAULT_STATE, artifact))

    def test_libvirt_reserves_address_and_keeps_uuid_across_changes(self):
        root = ET.fromstring(render(self.data, "network.xml"))
        self.assertEqual(root.find("forward").get("mode"), "open")
        self.assertEqual(root.find("ip/dhcp/host").attrib, {
            "mac": "52:54:00:00:00:01", "name": "web", "ip": "192.168.120.10",
        })
        self.data["guests"][0]["ip"] = "192.168.120.11"
        updated = ET.fromstring(render(self.data, "network.xml"))
        self.assertTrue(root.findtext("uuid"))
        self.assertEqual(root.findtext("uuid"), updated.findtext("uuid"))

    def test_nftables_limits_forwarding_to_interface_and_ingress_address(self):
        rules = render(self.data, "kvmwebui.nft")
        self.assertIn('iifname "eth0" ip daddr 192.0.2.10 tcp dport 2222 dnat to 192.168.120.10:22', rules)
        self.assertIn("udp dport 2222 dnat to 192.168.120.10:53", rules)
        self.assertIn("ct original ip daddr 192.0.2.10 ct original proto-dst 2222 accept", rules)
        self.assertIn('oifname "virbr-kvm" drop', rules)
        self.assertNotIn("flush ruleset", rules)

    def test_multiple_hostname_routes_share_ingress(self):
        self.data["routes"].append({
            "id": "4" * 32, "guestId": GUEST_ID, "domain": "docs.example.com", "targetPort": 9090,
        })
        caddy = render(self.data, "Caddyfile")
        self.assertEqual(caddy.count("default_bind 192.0.2.10"), 1)
        self.assertIn("app.example.com {\n\treverse_proxy 192.168.120.10:8080", caddy)
        self.assertIn("docs.example.com {\n\treverse_proxy 192.168.120.10:9090", caddy)

    def test_upstreams_follow_reservation_updates(self):
        self.data["guests"][0]["ip"] = "192.168.120.25"
        self.assertIn("dnat to 192.168.120.25:22", render(self.data, "kvmwebui.nft"))
        self.assertIn("reverse_proxy 192.168.120.25:8080", render(self.data, "Caddyfile"))

    def test_rejects_guest_deletion_while_linked(self):
        self.data["guests"].clear()
        with self.assertRaisesRegex(InvalidConfig, "existing guest"):
            validate(self.data)

    def test_rejects_guest_gateway(self):
        self.data["guests"][0]["ip"] = self.data["network"]["gateway"]
        with self.assertRaisesRegex(InvalidConfig, "gateway"):
            validate(self.data)

    def test_rejects_conflicting_public_port(self):
        self.data["forwards"][1]["protocol"] = "tcp"
        with self.assertRaisesRegex(InvalidConfig, "already have a forward"):
            validate(self.data)

    def test_rejects_caddy_port_collision(self):
        self.data["forwards"][0]["externalPort"] = 443
        with self.assertRaisesRegex(InvalidConfig, "reserved for Caddy"):
            validate(self.data)

    def test_rejects_config_injection_through_route(self):
        self.data["routes"][0]["domain"] = "app.example.com {\nrespond injected"
        with self.assertRaisesRegex(InvalidConfig, "Invalid public hostname"):
            validate(self.data)

    def test_requires_ingress_address_for_rules(self):
        self.data["network"]["ingressAddress"] = ""
        with self.assertRaisesRegex(InvalidConfig, "Set the ingress"):
            validate(self.data)

    def test_store_persists_and_prevents_stale_replacement(self):
        with tempfile.TemporaryDirectory() as handle:
            directory = Path(handle)
            store = Store(directory)
            payload = {"revision": 0, "config": self.data}
            saved = store.update(payload)
            self.assertEqual(saved["revision"], 1)
            self.assertEqual(Store(directory).get(), saved)
            with self.assertRaises(StaleRevision):
                store.update(payload)
            self.assertEqual(store.get(), saved)


if __name__ == "__main__":
    unittest.main()
