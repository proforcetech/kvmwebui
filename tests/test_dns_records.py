"""DNS records: names inside the network (libvirt's dnsmasq), and public records at Cloudflare."""

from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET

import app
from kvmedge import publicdns
from kvmedge.applier import Applier, Desired
from kvmedge.host import parse_network
from kvmedge.model import InvalidConfig, changes, internal_dns, upgrade, validate
from kvmedge.publicdns import COMMENT, Cloudflare, ProviderError, PublicDns, Stale, plan
from kvmedge.renderers import render
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_model import GUEST_ID, NETWORK_ID, example_config, legacy

TOKEN = "t" * 40


def record(kind, name, value, number=1):
    return {"id": f"{number:032x}", "networkId": NETWORK_ID, "type": kind, "name": name, "value": value}


def with_records(*records, **network):
    config = example_config()
    config["networks"][0].update(network)
    config["dnsRecords"] = list(records)
    return config


def errors(config):
    try:
        validate(config)
    except InvalidConfig as error:
        return {(item["section"], item["field"]): item["message"] for item in error.errors}
    return {}


class InternalValidationTests(unittest.TestCase):
    def test_new_networks_name_vms_and_old_ones_are_left_alone(self):
        self.assertEqual(example_config()["networks"][0]["domain"], "internal")
        old = legacy(example_config())
        del old["network"]["domain"], old["dnsRecords"]
        upgraded = validate(upgrade(old))
        self.assertEqual((upgraded["networks"][0]["domain"], upgraded["dnsRecords"]), ("", []))
        self.assertNotIn("<domain", render(upgraded, "kvm-edge.xml"))

    def test_domain_rules(self):
        for domain in ("Lab", "lab_internal", "-x", "internal.", "10"):
            self.assertIn(("networks", "domain"), errors(with_records(domain=domain)), domain)
        validate(with_records(domain="lab.internal"))
        validate(with_records(domain=""))

    def test_domain_must_not_hide_a_public_name(self):
        message = errors(with_records(domain="example.com"))[("networks", "domain")]
        self.assertIn("couldn't look up app.example.com", message)
        self.assertIn(("networks", "domain"), errors(with_records(domain="app.example.com")))

    def test_records(self):
        validate(with_records(record("A", "nas", "192.168.1.20"), record("alias", "files", "nas", 2),
                              record("alias", "www", "web", 3), record("TXT", "_dmarc", "v=DMARC1; p=none", 4),
                              record("TXT", "nas", "some text", 5)))
        cases = [
            (record("A", "Nas", "192.168.1.20"), "name", "lowercase"),
            (record("A", "_nas", "192.168.1.20"), "name", "lowercase"),
            (record("A", "nas.internal", "192.168.1.20"), "name", "Leave out .internal"),
            (record("A", "nas", "300.1.1.1"), "value", "Invalid IPv4"),
            (record("A", "nas", "127.0.0.1"), "value", "can connect to"),
            (record("A", "web", "192.168.1.20"), "name", "A VM already has this name"),
            (record("alias", "files", "missing"), "value", "no VM or A record named missing"),
            (record("alias", "files", "files"), "value", "can't point to itself"),
            (record("TXT", "x", "a,b"), "value", "without commas"),
            (record("TXT", "x", 'say "hi"'), "value", "without commas or quotes"),
            (record("TXT", "x", "x" * 256), "value", "255 characters"),
            (record("MX", "x", "y"), "type", "record type"),
        ]
        for entry, field, message in cases:
            self.assertIn(message, errors(with_records(entry)).get(("dnsRecords", field), ""), entry)

    def test_aliases_cant_point_at_aliases(self):
        found = errors(with_records(record("alias", "a", "web"), record("alias", "b", "a", 2)))
        self.assertIn("no VM or A record named a", found[("dnsRecords", "value")])

    def test_duplicate_names(self):
        found = errors(with_records(record("A", "nas", "192.168.1.20"), record("alias", "nas", "web", 2)))
        self.assertEqual(found[("dnsRecords", "name")], "Another record already has this name.")
        found = errors(with_records(record("TXT", "x", "one"), record("TXT", "x", "two", 2)))
        self.assertEqual(found[("dnsRecords", "name")], "Another TXT record already has this name.")

    def test_records_need_a_domain_and_a_network_that_answers_dns(self):
        self.assertIn("Enter a domain", errors(with_records(record("A", "nas", "192.168.1.20"), domain=""))[
            ("networks", "domain")])
        config = with_records(record("A", "nas", "192.168.1.20"), type="bridged", subnet="192.168.1.0/24")
        config["forwards"] = []
        config["guests"][0]["ip"] = "192.168.1.10"
        self.assertIn("your router answers DNS", errors(config)[("networks", "type")])
        config["dnsRecords"] = []
        validate(config)  # A domain is simply unused on a bridged network.

    def test_change_summaries(self):
        before = example_config()
        after = with_records(record("A", "nas", "192.168.1.20"), record("alias", "files", "nas", 2),
                             record("TXT", "_x", "hello", 3))
        self.assertEqual([item["text"] for item in changes(before, after)], [
            "DNS record nas.internal → 192.168.1.20", "DNS alias files.internal → nas.internal",
            "DNS TXT record _x.internal: hello"])
        self.assertIn("Network domain for VM names: internal → lab.internal",
                      [item["text"] for item in changes(before, with_records(domain="lab.internal"))])
        old = example_config()
        del old["dnsRecords"]
        self.assertEqual(changes(old, example_config()), [])


class RenderingTests(unittest.TestCase):
    def test_names_in_the_network_definition(self):
        config = with_records(record("A", "nas", "192.168.1.20"), record("alias", "files", "nas", 2),
                              record("alias", "www", "web", 3), record("TXT", "_x", "hello", 4))
        root = ET.fromstring(render(config, "kvm-edge.xml"))
        self.assertEqual(root.find("domain").attrib, {"name": "internal", "localOnly": "yes"})
        hosts = {host.get("ip"): [name.text for name in host.findall("hostname")] for host in root.findall("dns/host")}
        self.assertEqual(hosts, {"192.168.120.10": ["web.internal", "www.internal"],
                                 "192.168.1.20": ["nas.internal", "files.internal"]})
        self.assertEqual([txt.attrib for txt in root.findall("dns/txt")], [{"name": "_x.internal", "value": "hello"}])
        parsed = parse_network(render(config, "kvm-edge.xml"))
        self.assertEqual(parsed["structure"]["domain"], "internal")
        self.assertEqual(parsed["dns"]["hosts"]["192.168.120.10"], ["web.internal", "www.internal"])

    def test_no_domain_or_bridged_means_no_names(self):
        self.assertNotIn("<dns", render(with_records(domain=""), "kvm-edge.xml"))
        config = with_records(type="bridged", subnet="192.168.1.0/24", bridge="br0")
        config["forwards"] = []
        config["guests"][0]["ip"] = "192.168.1.10"
        xml = render(config, "kvm-edge.xml")
        self.assertNotIn("<domain", xml)
        self.assertEqual(internal_dns(config, config["networks"][0]), ({}, {}))

    def test_isolated_networks_get_names_too(self):
        config = with_records(type="isolated")
        config["forwards"] = []
        self.assertIn('<domain name="internal" localOnly="yes" />', render(config, "kvm-edge.xml"))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def apply(self, config):
        return self.applier.apply(Desired.from_config(config))

    def summaries(self, config):
        return [step["summary"] for step in self.applier.plan(Desired.from_config(config)).describe()["steps"]]

    def test_records_change_live_without_a_restart(self):
        self.apply(example_config())
        config = with_records(record("A", "nas", "192.168.1.20"), record("TXT", "_x", "hello", 2))
        self.assertEqual(self.summaries(config),
                         ["Update internal DNS names: nas.internal → 192.168.1.20, TXT _x.internal"])
        self.host.calls.clear()
        snapshot, steps = self.apply(config)
        self.assertFalse(any(step.disruptive for step in steps))
        updates = [call for call in self.host.calls if call[0] == "update_network"]
        self.assertEqual([(call[1], call[2], call[4]) for call in updates],
                         [("add-last", "dns-host", True), ("add-last", "dns-txt", True)])
        self.assertEqual(self.summaries(config), [])
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertEqual(self.summaries(example_config()), [])

    def test_moving_names_between_addresses(self):
        config = with_records(record("A", "a", "192.168.1.20"), record("A", "b", "192.168.1.21", 2))
        self.apply(config)
        swapped = with_records(record("A", "a", "192.168.1.21"), record("A", "b", "192.168.1.20", 2),
                               record("TXT", "_x", "changed", 3))
        self.assertEqual(self.summaries(swapped), [
            "Update internal DNS names: a.internal → 192.168.1.21, b.internal → 192.168.1.20, TXT _x.internal"])
        self.apply(swapped)  # The fake refuses a hostname twice, as libvirt does.
        self.assertEqual(self.summaries(swapped), [])
        self.apply(example_config())
        self.assertEqual(self.summaries(example_config()), [])

    def test_changing_the_domain_restarts_the_network(self):
        self.apply(example_config())
        self.host.interfaces["kvm-edge"] = [{"domain": "web", "mac": "52:54:00:00:00:01", "tap": "vnet3"}]
        summaries = self.summaries(with_records(domain="lab.internal"))
        self.assertTrue(summaries[0].startswith("Restart network kvm-edge to change its domain for VM names."),
                        summaries)


class FakeCloudflare:
    """Just enough of Cloudflare's v4 API, called the way urllib's urlopen is."""

    def __init__(self, zones=("example.com",), token=TOKEN):
        self.token = token
        self.zones = [{"id": f"zone-{name}", "name": name} for name in zones]
        self.records = []
        self.calls = []
        self.fail = None  # (method, status, message)
        self.next_id = 1

    def add(self, kind, name, content, zone="example.com", **extra):
        self.records.append({"id": f"rec-{self.next_id}", "zone_id": f"zone-{zone}", "type": kind, "name": name,
                             "content": content, "proxied": False, "comment": None, **extra})
        self.next_id += 1

    @staticmethod
    def error(url, status, message):
        body = BytesIO(json.dumps({"success": False, "errors": [{"code": 1, "message": message}]}).encode())
        return HTTPError(url, status, message, {}, body)

    def __call__(self, request, timeout):
        url = urlsplit(request.full_url)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        method = request.get_method()
        path = url.path.removeprefix("/client/v4")
        body = json.loads(request.data) if request.data else None
        self.calls.append((method, path, query, body))
        if request.get_header("Authorization") != f"Bearer {self.token}":
            raise self.error(request.full_url, 403, "Invalid API Token")
        if self.fail and self.fail[0] == method:
            raise self.error(request.full_url, self.fail[1], self.fail[2])
        parts = path.strip("/").split("/")
        result = None
        if parts == ["zones"]:
            result = self.zones
        elif parts[0] == "zones" and parts[2] == "dns_records":
            zone = parts[1]
            if len(parts) == 3 and method == "GET":
                result = [r for r in self.records if r["zone_id"] == zone
                          and ("name" not in query or r["name"] == query["name"])
                          and ("comment.exact" not in query or r["comment"] == query["comment.exact"])]
            elif method == "POST":
                self.add(body["type"], body["name"], body["content"], zone.removeprefix("zone-"),
                         proxied=body["proxied"], comment=body["comment"])
                result = self.records[-1]
            else:
                target = next(r for r in self.records if r["id"] == parts[3])
                if method == "PATCH":
                    target.update(body)
                else:
                    self.records.remove(target)
                result = target
        page, size = int(query.get("page", 1)), int(query.get("per_page", 100))
        info = {}
        if isinstance(result, list):
            info = {"total_pages": max(1, -(-len(result) // size))}
            result = result[(page - 1) * size:page * size]
        return BytesIO(json.dumps({"success": True, "result": result, "result_info": info}).encode())

    def client(self, token):
        return Cloudflare(token, opener=self)


class PlanTests(unittest.TestCase):
    ZONES = [{"id": "z1", "name": "example.com"}, {"id": "z2", "name": "sub.example.com"}]

    def test_create_update_and_leave_alone(self):
        existing = {
            "new.example.com": [],
            "moved.example.com": [{"id": "r1", "type": "A", "content": "192.0.2.1"},
                                  {"id": "r2", "type": "A", "content": "192.0.2.2"},
                                  {"id": "r3", "type": "TXT", "content": "keep me"}],
            "fine.example.com": [{"id": "r4", "type": "A", "content": "1.2.3.4"},
                                 {"id": "r5", "type": "AAAA", "content": "2001:db8::1"}],
            "extra.example.com": [{"id": "r6", "type": "A", "content": "1.2.3.4"},
                                  {"id": "r7", "type": "A", "content": "192.0.2.9"}],
            "cdn.example.com": [{"id": "r8", "type": "A", "content": "1.2.3.4", "proxied": True}],
            "cname.sub.example.com": [{"id": "r9", "type": "CNAME", "content": "elsewhere.example.net"}],
        }
        names = [*existing, "app.other.org"]
        result = plan(names, "1.2.3.4", self.ZONES, existing, [])
        self.assertEqual([(c["action"], c["name"], c["record"]) for c in result["changes"]], [
            ("create", "new.example.com", ""), ("update", "moved.example.com", "r1"),
            ("delete", "moved.example.com", "r2"), ("delete", "extra.example.com", "r7"),
            ("delete", "cname.sub.example.com", "r9"), ("create", "cname.sub.example.com", "")])
        self.assertEqual(result["changes"][-1]["zone"], "z2")  # The most specific zone.
        status = {item["name"]: item["status"] for item in result["items"]}
        self.assertEqual(status, {"new.example.com": "change", "moved.example.com": "change",
                                  "fine.example.com": "ok", "extra.example.com": "change",
                                  "cdn.example.com": "proxyWarning", "cname.sub.example.com": "change",
                                  "app.other.org": "outside"})
        self.assertEqual(result["changes"][1]["text"], "Point moved.example.com at 1.2.3.4 (now 192.0.2.1)")

    def test_only_records_kvm_edge_made_are_removed(self):
        managed = [{"id": "m1", "zone": "z1", "type": "A", "name": "old.example.com", "content": "1.2.3.4"},
                   {"id": "m2", "zone": "z1", "type": "A", "name": "app.example.com", "content": "1.2.3.4"}]
        existing = {"app.example.com": [{"id": "m2", "type": "A", "content": "1.2.3.4"}]}
        result = plan(["app.example.com"], "1.2.3.4", self.ZONES, existing, managed)
        self.assertEqual([(c["action"], c["record"]) for c in result["changes"]], [("delete", "m1")])
        self.assertIn("no website uses it now", result["changes"][0]["text"])

    def test_blockers(self):
        self.assertIn("ingress address", publicdns.blocker(None))
        self.assertIn("private address", publicdns.blocker("192.168.1.5"))
        self.assertIsNone(publicdns.blocker("1.2.3.4"))


class PublicDnsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.cloud = FakeCloudflare(zones=("example.com", "example.org"))
        self.now = 0.0
        self.dns = PublicDns(Path(self.dir.name) / "dns-provider.json", client=self.cloud.client,
                             clock=lambda: self.now)

    def test_connect_keeps_the_token_private(self):
        self.assertEqual(self.dns.summary(), {"connected": False})
        self.assertEqual(self.dns.state(["a.example.com"], "1.2.3.4"), {"connected": False})
        with self.assertRaises(ProviderError) as caught:
            self.dns.connect("not a token")
        self.assertEqual(caught.exception.field, "token")
        with self.assertRaises(ProviderError) as caught:
            self.dns.connect("x" * 40)
        self.assertIn("didn't accept the token", str(caught.exception))
        self.assertIn("Invalid API Token", str(caught.exception))
        self.cloud.zones = []
        with self.assertRaises(ProviderError) as caught:
            self.dns.connect(TOKEN)
        self.assertIn("can't see any zones", str(caught.exception))
        self.cloud.zones = [{"id": "zone-example.com", "name": "example.com"}]
        self.dns.connect(f"  {TOKEN}\n")
        self.assertEqual(self.dns.summary(), {"connected": True, "provider": "cloudflare", "zones": ["example.com"],
                                             "follow": True})
        self.assertEqual(stat.S_IMODE(self.dns.path.stat().st_mode), 0o600)
        self.assertNotIn(TOKEN, json.dumps(self.dns.state(["a.example.com"], "1.2.3.4")))
        self.dns.disconnect()
        self.assertFalse(self.dns.path.exists())

    def test_plan_apply_and_clean_up(self):
        self.dns.connect(TOKEN)
        self.cloud.add("A", "moved.example.com", "192.0.2.1")
        self.cloud.add("CNAME", "www.example.org", "example.org", zone="example.org")
        names = ["app.example.com", "moved.example.com", "www.example.org"]
        state = self.dns.state(names, "1.2.3.4")
        keys = [item["key"] for item in state["changes"]]
        self.assertEqual(len(keys), 4)
        result = self.dns.apply(names, "1.2.3.4", keys)
        self.assertEqual(len(result["done"]), 4)
        created = [r for r in self.cloud.records if r["comment"] == COMMENT]
        self.assertEqual(sorted(r["name"] for r in created), ["app.example.com", "www.example.org"])
        self.assertTrue(all(r["proxied"] is False and r["type"] == "A" for r in created))
        moved = next(r for r in self.cloud.records if r["name"] == "moved.example.com")
        self.assertEqual((moved["content"], moved["comment"]), ("1.2.3.4", None))  # Repointed, not adopted.
        self.assertEqual(self.dns.state(names, "1.2.3.4")["changes"], [])
        # A website goes away: only the record KVM Edge created is offered for removal.
        state = self.dns.state(["www.example.org"], "1.2.3.4")
        self.assertEqual([(c["action"], c["name"]) for c in state["changes"]], [("delete", "app.example.com")])
        self.dns.apply(["www.example.org"], "1.2.3.4", [c["key"] for c in state["changes"]])
        self.assertEqual(sorted(r["name"] for r in self.cloud.records), ["moved.example.com", "www.example.org"])

    def test_stale_review_and_partial_failure(self):
        self.dns.connect(TOKEN)
        names = ["a.example.com", "b.example.com"]
        state = self.dns.state(names, "1.2.3.4")
        self.cloud.add("A", "a.example.com", "1.2.3.4")  # Someone else made one of them.
        with self.assertRaises(Stale) as caught:
            self.dns.apply(names, "1.2.3.4", [item["key"] for item in state["changes"]])
        self.assertEqual(len(caught.exception.state["changes"]), 1)
        self.cloud.fail = ("POST", 400, "Record quota exceeded")
        result = self.dns.apply(names, "1.2.3.4", [item["key"] for item in caught.exception.state["changes"]])
        self.assertEqual(result["done"], [])
        self.assertIn("Record quota exceeded", result["error"])

    def test_cache_blocker_and_errors(self):
        self.dns.connect(TOKEN)
        names = ["a.example.com"]
        self.dns.state(names, "1.2.3.4")
        before = len(self.cloud.calls)
        self.dns.state(names, "1.2.3.4")
        self.assertEqual(len(self.cloud.calls), before)  # Cached.
        self.now += publicdns.CACHE_SECONDS + 1
        self.dns.state(names, "1.2.3.4")
        self.assertGreater(len(self.cloud.calls), before)
        self.assertIn("private address", self.dns.state(names, "10.0.0.5")["blocker"])
        self.cloud.token = "revoked" * 5
        self.assertIn("didn't accept the token", self.dns.state(names, "1.2.3.4", refresh=True)["error"])

    def test_unreachable(self):
        def offline(request, timeout):
            raise OSError("Network is unreachable")
        with self.assertRaises(ProviderError) as caught:
            Cloudflare(TOKEN, opener=offline).zones()
        self.assertIn("Couldn't reach Cloudflare", str(caught.exception))

    def test_pages_through_long_lists(self):
        self.cloud.zones = [{"id": f"z{i}", "name": f"zone{i}.example"} for i in range(120)]
        self.assertEqual(len(Cloudflare(TOKEN, opener=self.cloud).zones()), 120)


class AppTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "missing.sock")
        self.cloud = FakeCloudflare()
        self.server.public_dns.providers["cloudflare"] = self.cloud.client
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)
        config = example_config()
        config["network"]["publicAddress"] = "1.2.3.4"
        self.assertEqual(self.call("PUT", "/api/config", {"revision": 0, "config": config})[0], 200)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.handle.cleanup()

    def call(self, method, path, body=None):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Host": f"127.0.0.1:{port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        return response.status, payload

    def test_connect_review_and_apply(self):
        self.assertEqual(self.call("GET", "/api/dns/public"), (200, {"connected": False}))
        status, result = self.call("POST", "/api/dns/provider", {"token": "short"})
        self.assertEqual((status, result["field"]), (422, "token"))
        status, state = self.call("POST", "/api/dns/provider", {"token": TOKEN})
        self.assertEqual(status, 200, state)
        self.assertEqual([item["text"] for item in state["changes"]], ["Create app.example.com → 1.2.3.4"])
        status, result = self.call("POST", "/api/dns/public", {"changes": ["something else"]})
        self.assertEqual(status, 409)
        self.assertEqual(len(result["state"]["changes"]), 1)
        status, result = self.call("POST", "/api/dns/public", {"changes": [state["changes"][0]["key"]]})
        self.assertEqual(status, 200, result)
        self.assertEqual(result["done"], ["Create app.example.com → 1.2.3.4"])
        self.assertEqual(result["state"]["changes"], [])
        self.assertEqual(self.call("POST", "/api/dns/provider/disconnect", {}), (200, {"connected": False}))

    def test_cloudflare_failures_are_bad_gateway(self):
        self.call("POST", "/api/dns/provider", {"token": TOKEN})
        self.cloud.token = "rotated" * 5
        status, result = self.call("POST", "/api/dns/public", {"changes": []})
        self.assertEqual(status, 502)
        self.assertIn("didn't accept the token", result["error"])
        self.assertEqual(self.call("POST", "/api/dns/public", {"changes": "all"})[0], 422)

    def test_private_address_is_refused_as_a_setting(self):
        self.call("POST", "/api/dns/provider", {"token": TOKEN})
        saved = self.call("GET", "/api/config")[1]
        saved["config"]["network"]["publicAddress"] = ""
        self.assertEqual(self.call("PUT", "/api/config", saved)[0], 200)
        status, result = self.call("POST", "/api/dns/public", {"changes": []})
        self.assertEqual((status, result["field"]), (422, "network"))
        self.assertIn("private address", result["error"])

    def test_writes_need_the_ui_origin(self):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("POST", "/api/dns/provider", body=json.dumps({"token": TOKEN}), headers={
            "Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Origin": "http://evil.example"})
        self.assertEqual(connection.getresponse().status, 403)
        connection.close()
        self.assertFalse(self.server.public_dns.path.exists())


if __name__ == "__main__":
    unittest.main()
