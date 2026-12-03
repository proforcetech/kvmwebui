"""Per-website options (HTTPS to the VM, www redirects, passwords) and hairpin NAT."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import app
from kvmedge import health
from kvmedge.model import InvalidConfig, UNHASHED, changes, take_site_passwords, upgrade, validate, www_alias
from kvmedge.renderers import render
from tests.test_health import FakeProbes, Server, facts
from tests.test_model import GUEST_ID, example_config

HASH = "$2a$14$mETfAbiKS0z809VngBZRHOkR/aUIZX5jOW.WmeHyPia2cpfzLTopW"  # From caddy hash-password.
ROUTE_ID = "3" * 32
# Optionally point this at a Caddy binary to check the rendered Caddyfile with it.
CADDY = os.environ.get("KVM_EDGE_TEST_CADDY") or shutil.which("caddy")


def website(**options):
    config = example_config()
    config["routes"][0].update(options)
    return config


def errors(config):
    try:
        validate(config)
    except InvalidConfig as error:
        return {(item["section"], item["field"]): item["message"] for item in error.errors}
    return {}


class OptionTests(unittest.TestCase):
    def test_older_routes_get_the_defaults(self):
        config = example_config()
        for key in ("upstreamHttps", "redirectWww", "basicAuth"):
            del config["routes"][0][key]
        self.assertEqual(validate(upgrade(config))["routes"][0]["basicAuth"], None)

    def test_www_alias_goes_both_ways(self):
        self.assertEqual(www_alias("example.com"), "www.example.com")
        self.assertEqual(www_alias("www.example.com"), "example.com")
        self.assertIsNone(www_alias("www.com"))
        self.assertIn("no www name", errors(website(domain="www.com", redirectWww=True))[("routes", "redirectWww")])

    def test_redirect_names_are_claimed_like_hostnames(self):
        config = website(domain="example.com", redirectWww=True)
        config["routes"].append({**config["routes"][0], "id": "4" * 32, "domain": "www.example.com",
                                 "redirectWww": False})
        found = errors(config)
        self.assertIn("www.example.com is already a website or redirect", found[("routes", "redirectWww")])
        config = website(domain="example.com", redirectWww=True)
        config["access"].update(mode="hostname", hostname="www.example.com")
        self.assertIn("already one of your websites", errors(config)[("access", "hostname")])

    def test_options_must_be_well_formed(self):
        self.assertIn(("routes", "upstreamHttps"), errors(website(upstreamHttps="yes")))
        self.assertIn(("routes", "basicAuth"), errors(website(basicAuth={"username": "alice"})))
        found = errors(website(basicAuth={"username": "has space", "passwordHash": "plain text"}))
        self.assertIn("Use letters", found[("routes", "basicAuthUser")])
        self.assertEqual(found[("routes", "basicAuthPassword")], "Enter a password.")
        validate(website(upstreamHttps=True, redirectWww=True, basicAuth={"username": "alice", "passwordHash": HASH}))

    def test_typed_passwords_are_replaced_by_hashes(self):
        config = website(basicAuth={"username": "alice", "password": "long enough"})
        hashed = []
        self.assertEqual(take_site_passwords(config, lambda password: hashed.append(password) or HASH), [])
        self.assertEqual(hashed, ["long enough"])
        self.assertEqual(config["routes"][0]["basicAuth"], {"username": "alice", "passwordHash": HASH})
        validate(config)

    def test_password_problems_are_reported_beside_the_field(self):
        for password, message in (("short", "at least 8"), ("x" * 73, "at most 72"), ("line\nbreak!", "control")):
            config = website(basicAuth={"username": "alice", "password": password})
            found = take_site_passwords(config, lambda _: self.fail("hashed a bad password"))
            self.assertEqual([(item["id"], item["field"]) for item in found], [(ROUTE_ID, "basicAuthPassword")])
            self.assertIn(message, found[0]["message"])
        config = website(basicAuth={"username": "alice", "password": "long enough"})
        self.assertEqual(take_site_passwords(config), [])  # Checking only: a placeholder, never saved.
        self.assertEqual(config["routes"][0]["basicAuth"]["passwordHash"], UNHASHED)

    def test_changes_mention_the_options(self):
        before = example_config()
        after = website(upstreamHttps=True, redirectWww=True, basicAuth={"username": "alice", "passwordHash": HASH})
        [item] = changes(before, after)
        self.assertEqual(item["text"], "app.example.com → web:8080 ⇒ app.example.com → web:8080 (HTTPS to the VM, "
                                       "redirect from www.app.example.com, password for alice)")
        again = website(upstreamHttps=True, redirectWww=True,
                        basicAuth={"username": "alice", "passwordHash": HASH.replace("cpfz", "zzzz")})
        self.assertEqual(changes(after, again)[0]["text"], "app.example.com → web:8080 (HTTPS to the VM, redirect "
                                                           "from www.app.example.com, password for alice): new password")
        older = example_config()
        del older["routes"][0]["basicAuth"]  # Saved before the option existed, and not upgraded.
        self.assertEqual(changes(older, example_config()), [])


class CaddyTests(unittest.TestCase):
    def test_plain_website_is_unchanged(self):
        self.assertIn("app.example.com {\n\treverse_proxy 192.168.120.10:8080\n}\n", render(example_config(), "Caddyfile"))

    def test_every_option(self):
        config = website(upstreamHttps=True, redirectWww=True, targetPort=443,
                         basicAuth={"username": "alice", "passwordHash": HASH})
        self.assertIn(
            "app.example.com {\n"
            "\tbasicauth {\n"
            f"\t\talice {HASH}\n"
            "\t}\n"
            "\treverse_proxy https://192.168.120.10:443 {\n"
            "\t\ttransport http {\n"
            "\t\t\ttls_insecure_skip_verify\n"
            "\t\t\ttls_server_name app.example.com\n"
            "\t\t}\n"
            "\t}\n"
            "}\n"
            "\n"
            "www.app.example.com {\n"
            "\tredir https://app.example.com{uri} permanent\n"
            "}\n", render(config, "Caddyfile"))

    @unittest.skipUnless(CADDY, "Caddy isn't installed")
    def test_caddy_accepts_it(self):
        config = website(upstreamHttps=True, redirectWww=True, basicAuth={"username": "alice", "passwordHash": HASH})
        config["access"].update(mode="address", address="192.168.1.5")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Caddyfile"
            path.write_text(render(config, "Caddyfile"))
            done = subprocess.run([CADDY, "adapt", "--config", str(path), "--adapter", "caddyfile"],
                                  capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        servers = json.dumps(json.loads(done.stdout)["apps"]["http"]["servers"])
        for expected in ('"insecure_skip_verify": true', '"server_name": "app.example.com"', '"http_basic"',
                         '"https://app.example.com{http.request.uri}"', HASH):
            self.assertIn(expected, servers)


class HairpinTests(unittest.TestCase):
    def test_vms_and_the_host_use_port_forwards_like_everyone_else(self):
        rules = render(example_config(), "kvmwebui.nft")
        self.assertIn('iifname "virbr-kvm" ip daddr 192.0.2.10 tcp dport 2222 counter dnat to 192.168.120.10:22\n', rules)
        self.assertIn("chain output {\n    type nat hook output priority dstnat; policy accept;\n"
                      "    ip daddr 192.0.2.10 tcp dport 2222 counter dnat to 192.168.120.10:22\n", rules)
        self.assertIn('iifname "virbr-kvm" oifname "virbr-kvm" ct status dnat counter masquerade\n', rules)
        self.assertLess(rules.index('oifname "virbr-kvm" counter accept'), rules.index('iifname "virbr-kvm" counter drop'))

    def test_public_address_works_from_inside_too(self):
        config = example_config()
        config["network"]["publicAddress"] = "93.184.216.34"
        rules = render(config, "kvmwebui.nft")
        self.assertIn("ip daddr { 192.0.2.10, 93.184.216.34 } tcp dport 2222 counter dnat to 192.168.120.10:22", rules)
        web = "ip daddr 93.184.216.34 meta l4proto { tcp, udp } th dport { 80, 443 } counter dnat to 192.0.2.10\n"
        self.assertIn(f'    iifname "virbr-kvm" {web}', rules)
        self.assertIn(f"    {web}", rules.split("chain output")[1])
        # The outside still only reaches forwards at the ingress address.
        self.assertIn('iifname "eth0" ip daddr 192.0.2.10 tcp dport 2222', rules)
        self.assertNotIn('iifname "eth0" ip daddr { 192.0.2.10', rules)

    def test_without_forwards_or_websites_nothing_extra(self):
        config = example_config()
        config["forwards"], config["routes"] = [], []
        config["network"]["publicAddress"] = "93.184.216.34"
        rules = render(config, "kvmwebui.nft")
        self.assertNotIn("chain output", rules)
        self.assertNotIn("ct status dnat counter masquerade", rules)
        self.assertIn('iifname "virbr-kvm" oifname "virbr-kvm" counter accept', rules)  # VM to VM, with br_netfilter.


class ProbeTests(unittest.TestCase):
    def test_https_websites_are_probed_with_https(self):
        probes = FakeProbes()
        calls = []
        probes.http = lambda ip, port, domain, https: calls.append(https) or health.result("ok", "fine")
        probes.check(website(upstreamHttps=True), facts())
        self.assertEqual(calls, [True])

    def test_plain_http_where_https_is_expected(self):
        server = Server(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        answer = health.probe_http("127.0.0.1", server.port, "app.example.com", https=True)
        server.close()
        self.assertEqual(answer["label"], "Not HTTPS")


class AppTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "missing.sock")
        self.hashed = []
        self.server.hash_password = lambda password: self.hashed.append(password) or HASH
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.root = root
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)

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

    def protected(self, password="long enough"):
        return website(basicAuth={"username": "alice", "password": password})

    def test_saved_revisions_hold_only_the_hash(self):
        status, saved = self.call("PUT", "/api/config", {"revision": 0, "config": self.protected()})
        self.assertEqual(status, 200, saved)
        self.assertEqual(self.hashed, ["long enough"])
        self.assertEqual(saved["config"]["routes"][0]["basicAuth"], {"username": "alice", "passwordHash": HASH})
        for path in self.root.rglob("*.json"):
            self.assertNotIn("long enough", path.read_text(), path)

    def test_drafts_and_invalid_saves_never_hash(self):
        status, result = self.call("POST", "/api/validate", {"config": self.protected("short")})
        self.assertEqual(status, 200)
        self.assertEqual([(e["section"], e["field"]) for e in result["errors"]], [("routes", "basicAuthPassword")])
        config = self.protected()
        config["guests"][0]["mac"] = "bad"
        status, result = self.call("PUT", "/api/config", {"revision": 0, "config": config})
        self.assertEqual(status, 422)
        self.assertEqual([(e["section"], e["field"]) for e in result["errors"]], [("guests", "mac")])
        self.assertEqual(self.hashed, [])

    def test_missing_caddy_is_reported_beside_the_password(self):
        with mock.patch("app.shutil.which", return_value=None):
            self.server.hash_password = app.caddy_hash_password
            status, result = self.call("PUT", "/api/config", {"revision": 0, "config": self.protected()})
        self.assertEqual(status, 422)
        self.assertEqual(result["errors"][0]["field"], "basicAuthPassword")
        self.assertIn("Install Caddy", result["errors"][0]["message"])

    def test_dns_checks_include_redirect_names(self):
        self.call("PUT", "/api/config", {"revision": 0, "config": website(redirectWww=True)})
        with mock.patch("kvmedge.dns.check", return_value={}) as check:
            self.call("GET", "/api/dns")
        self.assertEqual(check.call_args.args[0], ["app.example.com", "www.app.example.com"])


@unittest.skipUnless(CADDY, "Caddy isn't installed")
class CaddyHashTests(unittest.TestCase):
    def test_caddy_makes_a_usable_hash(self):
        with mock.patch("app.shutil.which", return_value=CADDY):
            hashed = app.caddy_hash_password("long enough")
        config = website(basicAuth={"username": "alice", "passwordHash": hashed})
        validate(config)


if __name__ == "__main__":
    unittest.main()
