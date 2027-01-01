"""Public IPv6 for websites, website names inside VM networks, DNS providers, and the remote
access policy (Phase 17f)."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET

from kvmedge import auth, dns, health, publicdns
from kvmedge.model import InvalidConfig, changes, internal_dns, upgrade, validate
from kvmedge.publicdns import ProviderError, PublicDns
from kvmedge.renderers import render
from tests.test_dns_records import TOKEN, FakeCloudflare
from tests.test_model import example_config

PUBLIC6 = "2001:db8:5::10"


def problems(data):
    try:
        validate(data)
    except InvalidConfig as error:
        return [item["message"] for item in error.errors]
    return []


class ModelTests(unittest.TestCase):
    def test_old_configurations_get_the_new_settings(self):
        config = example_config()
        del config["network"]["publicAddress6"], config["networks"][0]["websiteNames"]
        for key in ("idleMinutes", "maxHours", "viewOnly"):
            del config["access"][key]
        upgraded = upgrade(config)
        self.assertEqual((upgraded["network"]["publicAddress6"], upgraded["networks"][0]["websiteNames"]), ("", False))
        self.assertEqual((upgraded["access"]["idleMinutes"], upgraded["access"]["maxHours"], upgraded["access"]["viewOnly"]),
                         (720, 168, False))
        validate(upgraded)

    def test_the_public_ipv6_address_must_be_a_global_one(self):
        for value, ok in ((PUBLIC6, False), ("2606:4700::1", True), ("fe80::1", False), ("fd00::1", False),
                          ("192.0.2.1", False), ("2001:db8::1/64", False), ("nonsense", False)):
            config = example_config()
            config["network"]["publicAddress6"] = value
            self.assertEqual(problems(config) == [], ok, value)  # 2001:db8::/32 is documentation, not global.
        config = example_config()
        before = deepcopy(config)
        config["network"]["publicAddress6"] = "2606:4700::1"
        self.assertIn("Public IPv6 address: (empty) → 2606:4700::1", [item["text"] for item in changes(before, config)])

    def test_the_remote_policy_is_checked_and_listed(self):
        for key, value in (("idleMinutes", 4), ("idleMinutes", 721), ("maxHours", 0), ("maxHours", 169),
                           ("idleMinutes", "60"), ("viewOnly", "yes")):
            config = example_config()
            config["access"][key] = value
            self.assertTrue(problems(config), (key, value))
        before, config = example_config(), example_config()
        config["access"].update(idleMinutes=30, viewOnly=True)
        texts = [item["text"] for item in changes(before, config)]
        self.assertIn("Remote sessions sign out when idle for (minutes): 720 → 30", texts)
        self.assertIn("Remote access is view only: off → on", texts)


class WebsiteNamesTests(unittest.TestCase):
    def test_a_network_can_answer_for_websites_with_this_hosts_address(self):
        config = example_config()
        config["networks"][0]["websiteNames"] = True
        config["routes"].append({**config["routes"][0], "id": "9" * 32, "domain": "shop.example.com",
                                 "cloudflareProxy": True, "redirectWww": True})
        config["access"].update(mode="hostname", hostname="kvm.example.com")
        validate(config)
        hosts, _ = internal_dns(config, config["networks"][0])
        self.assertEqual(hosts["192.168.120.1"], ["app.example.com", "kvm.example.com"])  # Not the proxied one.
        root = ET.fromstring(render(config, "kvm-edge.xml"))
        names = [item.text for item in root.find("dns").iter("hostname")]
        self.assertIn("app.example.com", names)
        self.assertNotIn("www.shop.example.com", names)

    def test_with_ipv6_both_gateways_answer(self):
        config = example_config()
        config["networks"][0].update(websiteNames=True, subnet6="2001:db8:1:2::/64")
        hosts, _ = internal_dns(config, config["networks"][0])
        self.assertEqual(hosts["2001:db8:1:2::1"], ["app.example.com"])

    def test_off_by_default_and_needs_a_dns_server(self):
        config = example_config()
        self.assertNotIn("192.168.120.1", internal_dns(config, config["networks"][0])[0])
        config["networks"][0].update(websiteNames=True, domain="")
        self.assertTrue(any("has a DNS server here" in text for text in problems(config)))


class AaaaCheckTests(unittest.TestCase):
    def test_aaaa_records_are_checked_against_the_public_ipv6_address(self):
        cases = [
            ([], "partial", "Create an AAAA record"),
            (["2001:db8:5:0::10"], "ok", "over IPv4 and IPv6"),  # Written differently, the same address.
            (["2001:db8::99"], "mismatch", "Point the AAAA record"),
            (["2001:db8:5::10", "2001:db8::99"], "mismatch", "Remove the extra AAAA"),
        ]
        for ipv6, status, text in cases:
            found = dns.classify("app.example.com", ["1.2.3.4"], ipv6, "1.2.3.4", PUBLIC6)
            self.assertEqual(found["status"], status, ipv6)
            self.assertIn(text, found["message"])

    def test_without_one_aaaa_records_are_still_flagged(self):
        found = dns.classify("app.example.com", ["1.2.3.4"], ["2001:db8::99"], "1.2.3.4")
        self.assertEqual(found["status"], "partial")
        self.assertIn("public IPv6 address", found["message"])
        self.assertEqual(dns.expected_address6({"publicAddress6": ""}), None)


class AaaaPlanTests(unittest.TestCase):
    ZONES = [{"id": "z1", "name": "example.com"}]

    def test_aaaa_records_are_created_and_repointed(self):
        existing = {"new.example.com": [],
                    "moved.example.com": [{"id": "r1", "type": "A", "content": "1.2.3.4"},
                                          {"id": "r2", "type": "AAAA", "content": "2001:db8::99"}],
                    "fine.example.com": [{"id": "r3", "type": "A", "content": "1.2.3.4"},
                                         {"id": "r4", "type": "AAAA", "content": "2001:db8:5:0:0::10"}]}
        result = publicdns.plan(list(existing), "1.2.3.4", self.ZONES, existing, [], expected6=PUBLIC6)
        texts = [item["text"] for item in result["changes"]]
        self.assertEqual(texts, ["Create new.example.com → 1.2.3.4", f"Create new.example.com → {PUBLIC6}",
                                 f"Point moved.example.com (IPv6) at {PUBLIC6} (now 2001:db8::99)"])
        self.assertEqual([item["type"] for item in result["changes"]], ["A", "AAAA", "AAAA"])
        self.assertEqual(result["items"][2], {"name": "fine.example.com", "status": "ok",
                                              "message": f"Points to 1.2.3.4 and {PUBLIC6}."})

    def test_without_an_ipv6_address_only_its_own_aaaa_records_go(self):
        existing = {"app.example.com": [{"id": "r1", "type": "A", "content": "1.2.3.4"},
                                        {"id": "r2", "type": "AAAA", "content": "2001:db8::1"}]}
        managed = [{"id": "r2", "type": "AAAA", "name": "app.example.com", "content": "2001:db8::1", "zone": "z1"}]
        result = publicdns.plan(["app.example.com"], "1.2.3.4", self.ZONES, existing, [])
        self.assertEqual(result["changes"], [])  # Someone else's AAAA record: the DNS check points it out.
        result = publicdns.plan(["app.example.com"], "1.2.3.4", self.ZONES, existing, managed)
        self.assertEqual([item["text"] for item in result["changes"]],
                         ["Remove app.example.com → 2001:db8::1: this host has no public IPv6 address set now"])

    def test_applying_creates_aaaa_records_and_following_ignores_them(self):
        with tempfile.TemporaryDirectory() as folder:
            cloud = FakeCloudflare()
            public = PublicDns(Path(folder) / "dns.json", client=cloud.client)
            public.connect(TOKEN)
            state = public.state(["app.example.com"], "1.2.3.4", expected6=PUBLIC6)
            public.apply(["app.example.com"], "1.2.3.4", [item["key"] for item in state["changes"]], expected6=PUBLIC6)
            self.assertEqual(sorted((r["type"], r["content"]) for r in cloud.records), [("A", "1.2.3.4"), ("AAAA", PUBLIC6)])
            self.assertEqual(public.follow(["app.example.com"], "1.2.3.4", "5.6.7.8", expected6=PUBLIC6),
                             {"done": ["Pointed app.example.com at 5.6.7.8"]})
            self.assertEqual(sorted((r["type"], r["content"]) for r in cloud.records), [("A", "5.6.7.8"), ("AAAA", PUBLIC6)])


class ProviderTests(unittest.TestCase):
    def test_the_saved_provider_picks_the_client(self):
        with tempfile.TemporaryDirectory() as folder:
            cloud = FakeCloudflare()
            public = PublicDns(Path(folder) / "dns.json", providers={"cloudflare": cloud.client})
            with self.assertRaises(ProviderError) as caught:
                public.connect(TOKEN, provider="elsewhere")
            self.assertEqual(caught.exception.field, "provider")
            public.connect(TOKEN)
            self.assertEqual(public.summary()["provider"], "cloudflare")
            data = public.load()
            data["provider"] = "gone"
            public.save(data)
            self.assertIn("doesn't know the DNS provider 'gone'", public.state(["a.example.com"], "1.2.3.4")["error"])

    def test_cloudflare_is_a_provider(self):
        self.assertTrue(issubclass(publicdns.PROVIDERS["cloudflare"], publicdns.Provider))


class RemoteSessionTests(unittest.TestCase):
    def test_remote_sessions_follow_the_policy_and_local_ones_dont(self):
        now = [0.0]
        sessions = auth.Sessions(clock=lambda: now[0])
        sessions.remote_limits = lambda: (600, 3600)
        local, remote = sessions.create("full"), sessions.create("full", remote=True)
        now[0] = 601
        self.assertIsNotNone(sessions.get(local))
        self.assertIsNone(sessions.get(remote))
        remote = sessions.promote(sessions.create("password", remote=True), remote=True)
        for _ in range(7):
            now[0] += 500
            self.assertIsNotNone(sessions.get(remote))  # Active, so not idle...
        now[0] += 500
        self.assertIsNone(sessions.get(remote))  # ...but past the hour.

    def test_a_policy_never_lengthens_sessions(self):
        sessions = auth.Sessions()
        sessions.remote_limits = lambda: (10 ** 9, 10 ** 9)
        self.assertEqual(sessions.limits({"remote": True}), (auth.SESSION_IDLE, auth.SESSION_MAX))


class Ipv6HealthTests(unittest.TestCase):
    def run_check(self, interfaces):
        calls = []

        def certificate(address, domain):
            calls.append((address, domain))
            return health.result("ok", "Valid.")

        config = example_config()
        config["network"]["publicAddress6"] = "2606:4700::10"
        facts = {"available": True, "interfaces": interfaces, "domains": {}, "libvirtKnown": False}
        status = health.check(config, facts, tcp=lambda *a: "open", http=lambda *a, **k: health.result("ok", "HTTP 200"),
                              certificate=certificate, neighbors=lambda: {}, caddy=lambda: "active",
                              caddy_admin=lambda: False, clock=lambda: 0)
        return calls, status["routes"][config["routes"][0]["id"]]

    def test_websites_are_checked_at_the_ipv6_address(self):
        calls, route = self.run_check([{"name": "eth0", "addresses6": ["2606:4700::10/64"]}])
        self.assertIn(("2606:4700::10", "app.example.com"), calls)
        self.assertEqual(route["ipv6"]["message"], "Answers over IPv6 at 2606:4700::10.")

    def test_an_address_this_host_doesnt_have_is_not_asked(self):
        calls, route = self.run_check([{"name": "eth0", "addresses6": []}])
        self.assertNotIn("2606:4700::10", [address for address, _ in calls])
        self.assertEqual((route["ipv6"]["status"], route["status"]), ("warning", "warning"))


if __name__ == "__main__":
    unittest.main()
