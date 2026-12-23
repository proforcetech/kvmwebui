"""Cloudflare origin certificates for websites behind Cloudflare's proxy: which names need
them, the agent's keys and checks, Caddy's configuration, DNS records, and getting them."""

import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.error import HTTPError

from kvmedge import health, origincerts, renderers
from kvmedge.agent import Agent
from kvmedge.applier import Applier, Desired
from kvmedge.origincerts import OriginCertificates, OriginError, from_cloudflare, needs, read_info, wanted
from kvmedge.publicdns import Cloudflare, OriginIssuer, ProviderError, plan
from kvmedge.store import Store
from tests.fakes import FakeHost
from tests.test_agent import Clock
from tests.test_model import example_config

OPENSSL = shutil.which("openssl")
CADDY = os.environ.get("KVM_EDGE_TEST_CADDY") or shutil.which("caddy")


def proxied_config(redirect=False, access=False):
    config = example_config()
    config["routes"][0].update(cloudflareProxy=True, redirectWww=redirect)
    if access:
        config["access"].update(mode="hostname", hostname="kvm.example.com", cloudflareProxy=True)
    return config


class FakeOriginCA:
    """Signs certificate requests the way Cloudflare's Origin CA does, with its own CA."""

    def __init__(self, directory, subject="/O=CloudFlare, Inc./OU=CloudFlare Origin SSL ECC Certificate Authority"):
        self.directory = Path(directory)
        self.directory.mkdir(exist_ok=True)
        self.key, self.cert = self.directory / "ca.key", self.directory / "ca.crt"
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(self.key))
        run("req", "-x509", "-new", "-key", str(self.key), "-days", "30", "-out", str(self.cert),
            "-subj", subject)

    def sign(self, csr, hostnames, days=5475):
        request, extensions, leaf = (self.directory / name for name in ("leaf.csr", "leaf.ext", "leaf.crt"))
        request.write_text(csr)
        extensions.write_text("subjectAltName=" + ",".join(f"DNS:{name}" for name in hostnames) + "\n")
        run("x509", "-req", "-in", str(request), "-CA", str(self.cert), "-CAkey", str(self.key), "-CAcreateserial",
            "-days", str(days), "-extfile", str(extensions), "-out", str(leaf))
        return leaf.read_text()


def run(*arguments):
    subprocess.run(["openssl", *arguments], check=True, capture_output=True)


class WantedTests(unittest.TestCase):
    def test_websites_and_remote_access_behind_the_proxy(self):
        self.assertEqual(wanted(example_config()), [])
        self.assertEqual(wanted(proxied_config()), [("app.example.com", ["app.example.com"])])
        # The www name redirects through the same certificate.
        self.assertEqual(wanted(proxied_config(redirect=True, access=True)), [
            ("app.example.com", ["app.example.com", "www.app.example.com"]), ("kvm.example.com", ["kvm.example.com"])])
        config = proxied_config(access=True)
        config["access"]["mode"] = "address"  # Cloudflare only proxies hostnames.
        self.assertEqual([name for name, _ in wanted(config)], ["app.example.com"])

    def test_cloudflares_addresses(self):
        for address in ("173.245.48.1", "104.16.0.9", "172.71.255.254", "2606:4700::1", "2a06:98c7::1"):
            self.assertTrue(from_cloudflare(address), address)
        for address in ("203.0.113.9", "104.32.0.1", "2001:db8::1", "", "remote", None, "173.245.48.1, 1.2.3.4"):
            self.assertFalse(from_cloudflare(address), address)


@unittest.skipUnless(OPENSSL, "openssl isn't installed")
class StoreTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.ca = FakeOriginCA(self.root)
        self.now = [time.time()]
        self.certs = OriginCertificates(self.root / "certs", clock=lambda: self.now[0])
        self.names = ["app.example.com", "www.app.example.com"]

    def issue(self, names=None):
        csr = self.certs.request("app.example.com", self.names)["csr"]
        return self.ca.sign(csr, names or self.names)

    def test_a_certificate_is_installed_for_the_key_made_for_it(self):
        csr = self.certs.request("app.example.com", self.names)["csr"]
        self.assertIn("BEGIN CERTIFICATE REQUEST", csr)
        pending = self.root / "certs" / ".app.example.com.key.pending"
        self.assertEqual(pending.stat().st_mode & 0o777, 0o600)
        info = self.certs.install("app.example.com", self.names, self.ca.sign(csr, self.names))["certificate"]
        self.assertEqual((info["name"], info["domains"]), ("app.example.com", self.names))
        self.assertGreater(info["notAfter"] - self.now[0], 14 * 365 * 86400)
        self.assertEqual(len(info["fingerprint"]), 64)
        self.assertFalse(pending.exists())
        crt, key, meta = origincerts.paths("app.example.com", self.root / "certs")
        self.assertEqual(crt.stat().st_mode & 0o777, 0o644)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600 if os.geteuid() else 0o640)
        self.assertEqual(json.loads(meta.read_text())["fingerprint"], info["fingerprint"])
        self.assertEqual(read_info("app.example.com", self.root / "certs"), info)
        self.assertEqual(self.certs.installed(), [info])
        # Whether it still does.
        self.assertIsNone(needs(info, self.names, clock=lambda: self.now[0]))
        self.assertEqual(needs(info, self.names + ["other.example.com"]), "names")
        self.assertEqual(needs(info, self.names, clock=lambda: info["notAfter"] - 86400), "expiring")
        self.assertEqual(needs(None, self.names), "missing")

    def test_a_certificate_that_doesnt_match_is_refused(self):
        stale = self.issue()
        self.issue()  # A new request makes a new key: the first certificate no longer matches it.
        with self.assertRaisesRegex(OriginError, "isn't for the key made for app.example.com"):
            self.certs.install("app.example.com", self.names, stale)
        with self.assertRaisesRegex(OriginError, "doesn't cover www.app.example.com"):
            self.certs.install("app.example.com", self.names, self.issue(["app.example.com"]))
        other = FakeOriginCA(self.root / "other", "/O=Someone Else/CN=Not an Origin CA")
        csr = self.certs.request("app.example.com", self.names)["csr"]
        with self.assertRaisesRegex(OriginError, "wasn't issued by Cloudflare"):
            self.certs.install("app.example.com", self.names, other.sign(csr, self.names))
        certificate = self.issue()
        for bad, message in ((certificate + certificate, "exactly one"), ("hello", "exactly one"), (None, "isn't a")):
            with self.subTest(message=message), self.assertRaisesRegex(OriginError, message):
                self.certs.install("app.example.com", self.names, bad)
        self.certs.pending_key("app.example.com").unlink()
        with self.assertRaisesRegex(OriginError, "no certificate request waiting"):
            self.certs.install("app.example.com", self.names, certificate)
        self.assertEqual(self.certs.installed(), [])

    def test_names_are_checked(self):
        for name, names in (("../etc", ["../etc"]), ("app.example.com", ["other.example.com"]),
                            ("app.example.com", []), ("app.example.com", ["app.example.com"] * 2),
                            ("app.example.com", ["app.example.com", "bad name"])):
            with self.subTest(name=name, names=names), self.assertRaises(OriginError):
                self.certs.request(name, names)

    def test_old_requests_and_unused_certificates_are_removed(self):
        self.certs.install("app.example.com", self.names, self.issue())
        self.certs.request("kvm.example.com", ["kvm.example.com"])
        self.now[0] += 2 * 3600
        self.certs.request("new.example.com", ["new.example.com"])
        self.assertFalse(self.certs.pending_key("kvm.example.com").exists())
        self.assertTrue(self.certs.pending_key("new.example.com").exists())
        self.assertEqual(self.certs.prune({"app.example.com"}), [])
        self.assertEqual(self.certs.prune(set()), ["app.example.com"])
        self.assertEqual(sorted(path.name for path in (self.root / "certs").iterdir()), [".new.example.com.key.pending"])


class CaddyTests(unittest.TestCase):
    def test_websites_behind_the_proxy_use_their_origin_certificate(self):
        text = renderers.caddyfile(proxied_config(redirect=True))
        tls = "\ttls /etc/kvm-edge/certs/app.example.com.crt /etc/kvm-edge/certs/app.example.com.key\n"
        self.assertIn("app.example.com {\n" + tls + "\treverse_proxy 192.168.120.10:8080\n}\n", text)
        self.assertIn("www.app.example.com {\n" + tls + "\tredir https://app.example.com{uri} permanent\n}\n", text)
        self.assertNotIn("tls ", renderers.caddyfile(example_config()))

    def test_the_allow_list_lets_cloudflare_through_for_kvm_edge_to_check(self):
        config = proxied_config(access=True)
        self.assertNotIn("remote_ip", renderers.caddyfile(config))  # No list: no limit.
        config["access"]["allowFrom"] = ["198.51.100.7"]
        line = next(line for line in renderers.caddyfile(config).splitlines() if "remote_ip" in line)
        self.assertTrue(line.startswith("\t@elsewhere not remote_ip 198.51.100.7 173.245.48.0/20 "))
        self.assertIn(" 2c0f:f248::/32", line)
        config["access"]["cloudflareProxy"] = False
        self.assertIn("\t@elsewhere not remote_ip 198.51.100.7\n", renderers.caddyfile(config))

    @unittest.skipUnless(CADDY and OPENSSL, "Caddy or openssl isn't installed")
    def test_caddy_serves_the_certificate_and_the_health_check_knows_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ca = FakeOriginCA(root)
            certs = OriginCertificates(root / "certs")
            names = ["app.example.com"]
            info = certs.install("app.example.com", names,
                                 ca.sign(certs.request("app.example.com", names)["csr"], names))["certificate"]
            port, http_port = free_port(), free_port()
            with mock.patch.object(renderers, "origin_paths", lambda name: origincerts.paths(name, root / "certs")):
                tls = renderers.origin_tls("app.example.com")
            caddyfile = root / "Caddyfile"
            caddyfile.write_text(f"{{\n\tadmin off\n\thttp_port {http_port}\n\tauto_https disable_redirects\n}}\n"
                                 f"https://app.example.com:{port} {{\n{tls}\trespond \"ok\"\n}}\n")
            env = {**os.environ, "HOME": str(root), "XDG_DATA_HOME": str(root / "data"),
                   "XDG_CONFIG_HOME": str(root / "config")}
            caddy = subprocess.Popen([CADDY, "run", "--config", str(caddyfile), "--adapter", "caddyfile"], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                wait_for(port)
                served = health.probe_origin("127.0.0.1", "app.example.com", info, port=port)
                self.assertEqual((served["status"], served["label"]), ("ok", "HTTPS ready"), served)
                self.assertIn(f"valid until {info['expires']}", served["message"])
                other = {**info, "fingerprint": "0" * 64}
                self.assertEqual(health.probe_origin("127.0.0.1", "app.example.com", other, port=port)["label"],
                                 "Not applied")
            finally:
                caddy.terminate()
                caddy.communicate(timeout=10)
        self.assertEqual(health.probe_origin("127.0.0.1", "app.example.com", None)["label"], "No certificate yet")


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"Nothing listened on port {port}")


class ApplierTests(unittest.TestCase):
    def test_an_apply_waits_for_the_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            host = FakeHost()
            applier = Applier(host, "/etc/kvm-edge/kvmwebui.nft", "/etc/kvm-edge/caddy/kvm-edge.caddy",
                              origin_dir=Path(directory))
            desired = Desired.from_config(proxied_config(redirect=True))
            self.assertEqual(desired.origin, [["app.example.com", ["app.example.com", "www.app.example.com"]]])
            blockers = applier.plan(desired).blockers
            self.assertIn("There's no Cloudflare origin certificate for app.example.com, www.app.example.com yet, "
                          "which Caddy needs for a website behind Cloudflare's proxy.", blockers)
            for path in origincerts.paths("app.example.com", directory):
                path.write_text(json.dumps({"name": "app.example.com", "notAfter": time.time() + 86400 * 400,
                                            "domains": ["app.example.com", "www.app.example.com"]}))
            self.assertFalse([item for item in applier.plan(desired).blockers if "origin certificate" in item])
            self.assertEqual(Desired.from_dict(desired.to_dict()), desired)


@unittest.skipUnless(OPENSSL, "openssl isn't installed")
class AgentTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.store = Store(self.root / "ui")
        self.store.update({"revision": 0, "config": proxied_config()})
        applier = Applier(FakeHost(), "/etc/kvm-edge/kvmwebui.nft", "/etc/kvm-edge/caddy/kvm-edge.caddy",
                          origin_dir=self.root / "certs")
        self.agent = Agent(applier, self.root / "ui", self.root / "agent" / "state.json", clock=Clock())
        self.addCleanup(self.agent.stop)
        self.ca = FakeOriginCA(self.root)

    def test_keys_and_certificates_only_for_names_the_configuration_wants(self):
        reply = self.agent.handle({"command": "origin-request", "name": "other.example.com",
                                   "domains": ["other.example.com"]})
        self.assertFalse(reply["ok"])
        self.assertIn("doesn't put other.example.com behind Cloudflare's proxy", reply["error"])
        names = ["app.example.com"]
        reply = self.agent.handle({"command": "origin-request", "name": "app.example.com", "domains": names})
        self.assertTrue(reply["ok"], reply)
        reply = self.agent.handle({"command": "origin-install", "name": "app.example.com", "domains": names,
                                   "certificate": self.ca.sign(reply["csr"], names)})
        self.assertTrue(reply["ok"], reply)
        listed = self.agent.handle({"command": "origin-list"})["certificates"]
        self.assertEqual([info["name"] for info in listed], ["app.example.com"])
        # Once a configuration without it is confirmed, the certificate goes.
        config = example_config()
        self.store.update({"revision": 1, "config": config})
        self.assertTrue(self.agent.handle({"command": "apply", "revision": 2})["ok"])
        self.assertTrue(self.agent.handle({"command": "confirm", "revision": 2})["ok"])
        self.assertEqual(self.agent.handle({"command": "origin-list"})["certificates"], [])


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class CloudflareClientTests(unittest.TestCase):
    def test_an_origin_certificate_and_the_zones_ssl_mode(self):
        sent = []

        def opener(request, timeout):
            sent.append((request.get_method(), request.full_url, json.loads(request.data) if request.data else None))
            if request.full_url.endswith("/settings/ssl"):
                return Response(json.dumps({"success": True, "result": {"id": "ssl", "value": "full"}}).encode())
            return Response(json.dumps({"success": True, "result": {"certificate": "PEM"}}).encode())

        api = Cloudflare("t" * 40, opener=opener)
        self.assertEqual(api.origin_certificate("CSR", ["a.example.com"]), "PEM")
        self.assertEqual(sent[0], ("POST", "https://api.cloudflare.com/client/v4/certificates", {
            "csr": "CSR", "hostnames": ["a.example.com"], "request_type": "origin-ecc", "requested_validity": 5475}))
        self.assertEqual(api.ssl_mode("z1"), "full")

        def refused(request, timeout):
            raise HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"errors": []}'))

        with self.assertRaisesRegex(ProviderError, "SSL and Certificates → Edit"):
            Cloudflare("t" * 40, opener=refused).origin_certificate("CSR", ["a.example.com"])
        self.assertIsNone(Cloudflare("t" * 40, opener=refused).ssl_mode("z1"))

    def test_records_behind_the_proxy(self):
        zones = [{"id": "z1", "name": "example.com"}]
        existing = {"new.example.com": [],
                    "dns-only.example.com": [{"id": "r1", "type": "A", "content": "1.2.3.4", "proxied": False}],
                    "moved.example.com": [{"id": "r2", "type": "A", "content": "192.0.2.1", "proxied": False}],
                    "done.example.com": [{"id": "r3", "type": "A", "content": "1.2.3.4", "proxied": True}],
                    "theirs.example.com": [{"id": "r4", "type": "A", "content": "1.2.3.4", "proxied": True}]}
        proxied = ["new.example.com", "dns-only.example.com", "moved.example.com", "done.example.com"]
        result = plan(list(existing), "1.2.3.4", zones, existing, [], proxied, {"z1": "strict"})
        changes = {item["name"]: item for item in result["changes"]}
        self.assertEqual((changes["new.example.com"]["action"], changes["new.example.com"]["proxied"]), ("create", True))
        self.assertEqual(changes["new.example.com"]["text"], "Create new.example.com → 1.2.3.4 through Cloudflare's proxy")
        self.assertEqual(changes["dns-only.example.com"]["text"], "Turn on Cloudflare's proxy for dns-only.example.com")
        self.assertEqual((changes["dns-only.example.com"]["content"], changes["dns-only.example.com"]["proxied"]), ("", True))
        self.assertTrue(changes["moved.example.com"]["text"].endswith(", through Cloudflare's proxy"))
        items = {item["name"]: item for item in result["items"]}
        self.assertEqual(items["done.example.com"]["status"], "proxied")
        # Proxied, but not marked as behind the proxy in KVM Edge: left alone, with a warning.
        self.assertEqual(items["theirs.example.com"]["status"], "proxyWarning")
        self.assertNotIn("theirs.example.com", changes)
        for mode, status, words in (("flexible", "proxyWarning", "is Flexible"), ("full", "proxyWarning", "is Full,"),
                                    (None, "proxied", "Check that example.com's SSL/TLS mode")):
            with self.subTest(mode=mode):
                item = plan(["done.example.com"], "1.2.3.4", zones, existing, [], proxied, {"z1": mode})["items"][0]
                self.assertEqual(item["status"], status)
                self.assertIn(words, item["message"])


class FakeDns:
    def __init__(self, certificates):
        self.certificates, self.requests = certificates, []
        self.connected = True

    def load(self):
        return {"token": "t" * 40} if self.connected else None

    def client(self, token):
        outer = self

        class Client:
            def origin_certificate(self, csr, hostnames):
                outer.requests.append((csr, hostnames))
                answer = outer.certificates.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return Client()


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.installed, self.calls, self.now = {}, [], [0.0]

        def call(command, **arguments):
            self.calls.append(command)
            if command == "origin-list":
                return {"certificates": list(self.installed.values())}
            if command == "origin-request":
                return {"csr": f"CSR for {arguments['name']}"}
            info = {"name": arguments["name"], "domains": arguments["domains"], "notAfter": time.time() + 10 ** 8}
            self.installed[arguments["name"]] = info
            return {"certificate": info}

        self.dns = FakeDns(["PEM 1", ProviderError("Cloudflare refused the request: quota."), "PEM 2"])
        self.issuer = OriginIssuer(self.dns, call, clock=lambda: self.now[0])

    def test_missing_certificates_are_got_once(self):
        self.assertEqual(self.issuer.ensure(example_config()), [])
        self.assertEqual(self.calls, [])  # Nothing behind the proxy: nothing to ask.
        config = proxied_config(redirect=True)
        self.assertEqual(self.issuer.ensure(config), [])
        self.assertEqual(self.dns.requests, [("CSR for app.example.com", ["app.example.com", "www.app.example.com"])])
        self.assertEqual(self.calls, ["origin-list", "origin-request", "origin-install"])
        self.assertEqual(self.issuer.ensure(config), [])
        self.assertEqual(len(self.dns.requests), 1)

    def test_a_refusal_is_reported_and_not_repeated_at_once(self):
        self.issuer.ensure(proxied_config())
        errors = self.issuer.ensure(proxied_config(access=True))
        self.assertEqual(errors, ["Couldn't get a Cloudflare origin certificate for kvm.example.com: Cloudflare refused "
                                  "the request: quota."])
        self.assertEqual(self.issuer.ensure(proxied_config(access=True)), errors)
        self.assertEqual(len(self.dns.requests), 2)
        self.now[0] += 301
        self.assertEqual(self.issuer.ensure(proxied_config(access=True)), [])
        self.assertEqual(len(self.dns.requests), 3)

    def test_without_cloudflare_connected(self):
        self.dns.connected = False
        self.assertEqual(self.issuer.ensure(proxied_config()), [
            "Couldn't get a Cloudflare origin certificate for app.example.com: connect KVM Edge to Cloudflare first, "
            "on the Websites page, so it can get one."])


if __name__ == "__main__":
    unittest.main()
