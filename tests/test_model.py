from copy import deepcopy
import unittest
from xml.etree import ElementTree as ET

from kvmedge.model import DEFAULT_STATE, InvalidConfig, changes, upgrade, validate
from kvmedge.renderers import artifacts, render


GUEST_ID = "0" * 32
NETWORK_ID = DEFAULT_STATE["networks"][0]["id"]


def example_config():
    data = deepcopy(DEFAULT_STATE)
    data["network"]["ingressAddress"] = "192.0.2.10"
    data["guests"] = [{
        "id": GUEST_ID, "networkId": NETWORK_ID, "name": "web", "mac": "52:54:00:00:00:01", "ip": "192.168.120.10",
        "ip6": "",
    }]
    data["forwards"] = [{
        "id": "1" * 32, "guestId": GUEST_ID, "protocol": "tcp",
        "externalPort": 2222, "targetPort": 22, "from": [],
    }, {
        "id": "2" * 32, "guestId": GUEST_ID, "protocol": "udp",
        "externalPort": 2222, "targetPort": 53, "from": [],
    }]
    data["routes"] = [{
        "id": "3" * 32, "guestId": GUEST_ID, "domain": "app.example.com", "targetPort": 8080,
        "upstreamHttps": False, "redirectWww": False, "basicAuth": None, "cloudflareProxy": False,
    }]
    return data


def legacy(config):
    """A configuration as saved before Phase 5c, with one network next to the ingress."""
    old = deepcopy(config)
    network = old.pop("networks")[0]
    del network["id"]
    for key in ("publicAddressAuto", "upnp"):  # Added after Phase 5c.
        old["network"].pop(key, None)
    old["network"] = {**old["network"], **network}
    for section in ("guests", "dnsRecords"):
        for entry in old[section]:
            del entry["networkId"]
    return old


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.data = example_config()

    def test_default_can_render_all_artifacts(self):
        for artifact in artifacts(DEFAULT_STATE):
            self.assertTrue(render(DEFAULT_STATE, artifact))

    def test_libvirt_reserves_address_and_keeps_uuid_across_changes(self):
        root = ET.fromstring(render(self.data, "kvm-edge.xml"))
        self.assertEqual(root.find("forward").get("mode"), "open")
        self.assertEqual(root.find("ip/dhcp/host").attrib, {
            "mac": "52:54:00:00:00:01", "name": "web", "ip": "192.168.120.10",
        })
        self.data["guests"][0]["ip"] = "192.168.120.11"
        updated = ET.fromstring(render(self.data, "kvm-edge.xml"))
        self.assertTrue(root.findtext("uuid"))
        self.assertEqual(root.findtext("uuid"), updated.findtext("uuid"))

    def test_nftables_limits_forwarding_to_interface_and_ingress_address(self):
        rules = render(self.data, "kvmwebui.nft")
        self.assertIn('iifname "eth0" ip daddr 192.0.2.10 tcp dport 2222 counter dnat to 192.168.120.10:22', rules)
        self.assertIn("udp dport 2222 counter dnat to 192.168.120.10:53", rules)
        self.assertIn("ct original ip daddr 192.0.2.10 ct original proto-dst 2222 counter accept", rules)
        self.assertIn('oifname "virbr-kvm" counter drop', rules)
        self.assertNotIn("flush ruleset", rules)

    def test_multiple_hostname_routes_share_ingress(self):
        self.data["routes"].append({
            "id": "4" * 32, "guestId": GUEST_ID, "domain": "docs.example.com", "targetPort": 9090,
            "upstreamHttps": False, "redirectWww": False, "basicAuth": None, "cloudflareProxy": False,
        })
        caddy = render(self.data, "Caddyfile")
        self.assertNotIn("default_bind", caddy)  # Global options would clash when imported.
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
        self.data["guests"][0]["ip"] = self.data["networks"][0]["gateway"]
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

    def test_a_website_can_send_to_a_service_on_this_host(self):
        self.data["routes"].append({
            "id": "4" * 32, "guestId": "host", "domain": "grafana.example.com", "targetPort": 3000,
            "upstreamHttps": False, "redirectWww": False, "basicAuth": None, "cloudflareProxy": False,
        })
        validate(self.data)
        self.assertIn("grafana.example.com {\n\treverse_proxy 127.0.0.1:3000\n}", render(self.data, "Caddyfile"))
        before = deepcopy(self.data)
        self.data["routes"][1]["targetPort"] = 3001
        self.assertIn("grafana.example.com → this host:3001", " ".join(item["text"] for item in changes(before, self.data)))
        for port in (80, 443):
            self.data["routes"][1]["targetPort"] = port
            with self.subTest(port=port), self.assertRaisesRegex(InvalidConfig, "Caddy uses ports 80 and 443"):
                validate(self.data)
        self.data["routes"][1].update(targetPort=3000, guestId="elsewhere")
        with self.assertRaisesRegex(InvalidConfig, "existing guest, or this host"):
            validate(self.data)

    def test_rejects_config_injection_through_route(self):
        self.data["routes"][0]["domain"] = "app.example.com {\nrespond injected"
        with self.assertRaisesRegex(InvalidConfig, "Invalid public hostname"):
            validate(self.data)

    def test_requires_ingress_address_for_rules(self):
        self.data["network"]["ingressAddress"] = ""
        with self.assertRaisesRegex(InvalidConfig, "Set the ingress"):
            validate(self.data)

    def problems(self):
        with self.assertRaises(InvalidConfig) as caught:
            validate(self.data)
        return caught.exception.errors

    def test_reports_every_problem_with_its_location(self):
        self.data["guests"][0]["mac"] = "not-a-mac"
        self.data["forwards"][0]["targetPort"] = 0
        self.data["networks"][0]["gateway"] = "10.0.0.1"
        found = {(p["section"], p["id"], p["field"]) for p in self.problems()}
        self.assertEqual(found, {
            ("guests", GUEST_ID, "mac"),
            ("forwards", "1" * 32, "targetPort"),
            ("networks", NETWORK_ID, "gateway"),
        })

    def test_duplicates_are_reported_on_every_record_involved(self):
        self.data["guests"].append({
            "id": "5" * 32, "networkId": NETWORK_ID, "name": "db", "mac": "52:54:00:00:00:02", "ip": "192.168.120.10", "ip6": "",
        })
        located = [(p["id"], p["field"]) for p in self.problems()]
        self.assertEqual(sorted(located), [(GUEST_ID, "ip"), ("5" * 32, "ip")])

    def test_rejects_udp_on_caddy_ports(self):
        self.data["forwards"][1]["externalPort"] = 443
        self.assertIn("reserved for Caddy", self.problems()[0]["message"])

    def test_public_address_must_be_global(self):
        self.data["network"]["publicAddress"] = "192.168.1.5"
        self.assertEqual(self.problems()[0]["field"], "publicAddress")
        self.data["network"]["publicAddress"] = "93.184.215.14"
        validate(self.data)

    def test_upgrade_adds_public_address_to_older_configurations(self):
        del self.data["network"]["publicAddress"]
        with self.assertRaises(InvalidConfig):
            validate(self.data)
        old = legacy(self.data)
        validate(upgrade(old))
        self.assertEqual(old["network"]["publicAddress"], "")

    def test_structural_errors_name_the_section(self):
        self.data["routes"][0]["extra"] = True
        problem = self.problems()[0]
        self.assertEqual((problem["section"], problem["id"]), ("routes", "3" * 32))

    def test_changes_summarise_additions_edits_and_removals(self):
        before = deepcopy(self.data)
        self.data["forwards"][0]["externalPort"] = 2200
        del self.data["routes"][0]
        self.data["networks"][0]["subnet"] = "192.168.0.0/16"
        summary = changes(before, self.data)
        self.assertIn({"kind": "changed", "text": "Network subnet: 192.168.120.0/24 → 192.168.0.0/16"}, summary)
        self.assertIn({"kind": "changed", "text": "TCP 2222 → web:22 ⇒ TCP 2200 → web:22"}, summary)
        self.assertIn({"kind": "removed", "text": "app.example.com → web:8080"}, summary)

    def test_renaming_a_guest_does_not_report_its_rules_as_changed(self):
        before = deepcopy(self.data)
        self.data["guests"][0]["name"] = "www"
        self.assertEqual([c["kind"] for c in changes(before, self.data)], ["changed"])


if __name__ == "__main__":
    unittest.main()
