"""Remote access to KVM Edge through Caddy: validation, rendering, and planning."""

import unittest

from kvmedge import discovery
from kvmedge.applier import Applier, Desired
from kvmedge.model import access_url, changes, upgrade, validate
from kvmedge.renderers import render
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_discovery import facts
from tests.test_model import example_config
from tests.test_network_types import errors


def with_access(**access):
    config = example_config()
    config["access"].update(access)
    return config


class ValidationTests(unittest.TestCase):
    def test_older_configurations_have_it_off(self):
        config = example_config()
        del config["access"]
        self.assertEqual(validate(upgrade(config))["access"]["mode"], "off")

    def test_hostname_mode(self):
        validate(with_access(mode="hostname", hostname="kvm.example.com"))
        self.assertIn("Invalid public hostname", errors(with_access(mode="hostname", hostname="not a host"))[
            ("access", "hostname")])
        self.assertIn("already one of your websites", errors(with_access(mode="hostname", hostname="app.example.com"))[
            ("access", "hostname")])
        config = with_access(mode="hostname", hostname="kvm.example.com")
        config["routes"] = []
        config["forwards"][0]["externalPort"] = 443
        self.assertIn("reserved for Caddy", errors(config)[("forwards", "externalPort")])

    def test_address_mode(self):
        validate(with_access(mode="address", address="192.168.1.5", port=8443))
        self.assertIn("this host's own addresses", errors(with_access(mode="address", address="127.0.0.1"))[
            ("access", "address")])
        self.assertIn("Caddy uses port 80", errors(with_access(mode="address", address="192.168.1.5", port=80))[
            ("access", "port")])
        self.assertIn("A port forward already uses TCP 2222",
                      errors(with_access(mode="address", address="192.168.1.5", port=2222))[("access", "port")])
        validate(with_access(mode="off", address="junk that is ignored", port=1))

    def test_url_and_change_summary(self):
        self.assertIsNone(access_url(example_config()["access"]))
        self.assertEqual(access_url({"mode": "address", "address": "192.168.1.5", "port": 443}), "https://192.168.1.5")
        summary = [item["text"] for item in changes(example_config(),
                                                    with_access(mode="address", address="192.168.1.5", port=8443))]
        self.assertEqual(summary, ["Remote access: off → https://192.168.1.5:8443"])


class RenderingTests(unittest.TestCase):
    def test_hostname_site_proxies_to_the_local_ui(self):
        caddy = render(with_access(mode="hostname", hostname="kvm.example.com"), "Caddyfile", 9090)
        self.assertIn("kvm.example.com {\n\treverse_proxy 127.0.0.1:9090\n}", caddy)
        self.assertIn("app.example.com {", caddy)

    def test_address_site_uses_caddys_own_certificate(self):
        config = with_access(mode="address", address="192.168.1.5", port=8443)
        config["routes"] = []
        caddy = render(config, "Caddyfile")
        self.assertIn("https://192.168.1.5:8443 {\n\ttls internal\n\treverse_proxy 127.0.0.1:8080\n}", caddy)
        self.assertNotIn("No websites", caddy)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def plan(self, config, port=8080):
        return self.applier.plan(Desired.from_config(config, port)).describe()

    def test_remote_access_alone_needs_caddy(self):
        config = with_access(mode="hostname", hostname="kvm.example.com")
        config["routes"] = []
        summaries = [step["summary"] for step in self.plan(config)["steps"]]
        self.assertIn("Update Caddy with remote access to KVM Edge and reload it", summaries)
        self.host.caddy = False
        self.assertIn("Remote access needs it", self.plan(config)["blockers"][0])

    def test_websites_and_remote_access(self):
        summaries = [step["summary"] for step in self.plan(with_access(mode="hostname",
                                                                         hostname="kvm.example.com"))["steps"]]
        self.assertIn("Update Caddy with 1 website and remote access to KVM Edge and reload it", summaries)

    def test_ui_port_change_shows_as_a_caddy_change(self):
        config = with_access(mode="hostname", hostname="kvm.example.com")
        self.applier.apply(Desired.from_config(config, 8080))
        self.assertEqual(self.plan(config, 8080)["steps"], [])
        self.assertEqual([step["component"] for step in self.plan(config, 9090)["steps"]], ["websites"])


class DiscoveryTests(unittest.TestCase):
    def test_address_must_belong_to_this_host(self):
        host = facts()
        config = with_access(mode="address", address="198.51.100.7", port=8443)
        found = [item for item in discovery.warnings(config, host) if item["section"] == "access"]
        self.assertEqual(len(found), 1)
        self.assertIn("isn't one of this host's addresses", found[0]["message"])
        config["access"]["address"] = "192.0.2.10"
        self.assertFalse([item for item in discovery.warnings(config, host) if item["section"] == "access"])


if __name__ == "__main__":
    unittest.main()
