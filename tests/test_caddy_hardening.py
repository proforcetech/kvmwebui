"""Caddy hardening: remote access limited to some addresses, the site file kept
private, the admin API off TCP, and why a certificate is missing, from Caddy's log."""

import grp
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from kvmedge import caddyadmin, certlog, health
from kvmedge.agent import Agent
from kvmedge.applier import Applier
from kvmedge.host import Host
from kvmedge.model import InvalidConfig, allowed, changes, upgrade, validate
from kvmedge.renderers import caddyfile
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_model import example_config
from tests.test_websites import CADDY as CADDY_BINARY

T0 = 1_796_488_000.0


def remote(**access):
    config = example_config()
    config["access"].update({"mode": "hostname", "hostname": "kvm.example.com", **access})
    return config


def errors(config):
    try:
        validate(config)
    except InvalidConfig as error:
        return [(item["field"], item["message"]) for item in error.errors]
    return []


class AllowFromTests(unittest.TestCase):
    def test_addresses_and_subnets(self):
        self.assertEqual(errors(remote(allowFrom=["203.0.113.7", "198.51.100.0/24", "10.0.0.0/8", "2001:db8::1",
                                                  "2001:db8:5::/48"])), [])
        cases = {
            "203.0.113.300": "203.0.113.300 isn't an address or subnet.",
            "198.51.100.5/24": "198.51.100.5/24 isn't the start of a subnet. Use 198.51.100.0/24.",
            "0.0.0.0/0": "0.0.0.0/0 is every address. Leave the list empty to allow any address.",
            "::/0": "::/0 is every address. Leave the list empty to allow any address.",
            "kvm.example.com": "Enter addresses or subnets, such as 203.0.113.7, 198.51.100.0/24, or 2001:db8::/48.",
        }
        for entry, message in cases.items():
            with self.subTest(entry):
                self.assertEqual(errors(remote(allowFrom=[entry])), [("allowFrom", message)])
        self.assertEqual(errors(remote(allowFrom=["203.0.113.7", "203.0.113.7/32"])),
                         [("allowFrom", "203.0.113.7/32 is listed twice.")])
        self.assertEqual(errors(remote(allowFrom="203.0.113.7")), [("allowFrom", "Invalid list of allowed addresses.")])
        many = [f"10.0.{n}.0/24" for n in range(33)]
        self.assertIn("List up to 32", errors(remote(allowFrom=many))[0][1])

    def test_older_configurations_allow_any_address(self):
        config = example_config()
        del config["access"]["allowFrom"]
        self.assertEqual(upgrade(config)["access"]["allowFrom"], [])
        old = {"network": {}, "routes": [], "guests": []}
        self.assertEqual(upgrade(old)["access"]["allowFrom"], [])

    def test_allowed(self):
        access = {"allowFrom": ["198.51.100.0/24", "203.0.113.7"]}
        self.assertTrue(allowed(access, "198.51.100.200"))
        self.assertTrue(allowed(access, "203.0.113.7"))
        self.assertFalse(allowed(access, "203.0.113.8"))
        self.assertFalse(allowed(access, "remote"))  # No address known: only an open list lets it in.
        self.assertTrue(allowed({"allowFrom": []}, "remote"))

    def test_rendered_for_caddy(self):
        config = remote(allowFrom=["203.0.113.7", "198.51.100.0/24"])
        text = caddyfile(validate(config))
        self.assertIn("kvm.example.com {\n\t@elsewhere not remote_ip 203.0.113.7 198.51.100.0/24\n"
                      "\trespond @elsewhere 403\n\treverse_proxy 127.0.0.1:8080\n}", text)
        address = remote(mode="address", address="192.168.1.5", allowFrom=["192.168.1.0/24"])
        self.assertIn("\ttls internal\n\t@elsewhere not remote_ip 192.168.1.0/24\n", caddyfile(validate(address)))
        self.assertNotIn("remote_ip", caddyfile(validate(remote())))

    @unittest.skipUnless(CADDY_BINARY, "Caddy isn't installed")
    def test_caddy_accepts_it(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "Caddyfile"
            path.write_text(caddyfile(validate(remote(allowFrom=["203.0.113.7", "198.51.100.0/24"]))))
            done = subprocess.run([CADDY_BINARY, "adapt", "--config", str(path), "--adapter", "caddyfile"],
                                  capture_output=True, text=True, env={**os.environ, "HOME": home}, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('"remote_ip"', done.stdout)

    def test_changes_mention_the_list(self):
        before, after = remote(), remote(allowFrom=["203.0.113.7"])
        texts = [item["text"] for item in changes(before, after)]
        self.assertIn("Remote access allowed from: anywhere → 203.0.113.7", texts)
        before["access"]["mode"] = after["access"]["mode"] = "off"
        self.assertEqual(changes(before, after), [])  # Not used while remote access is off.


class SiteFileTests(unittest.TestCase):
    def test_written_for_root_and_one_group(self):
        group = grp.getgrgid(os.getgid()).gr_name
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "kvm-edge.caddy"
            Host().write_file(path, "secret", group=group)
            self.assertEqual((path.stat().st_mode & 0o777, path.stat().st_gid), (0o640, os.getgid()))
            Host().write_file(path, "no caddy", group="no-such-group-kvm-edge")
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            Host().write_file(path, "plain")
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_the_applier_asks_for_the_caddy_group(self):
        host = FakeHost()
        applier = Applier(host, NFT, CADDY)
        from kvmedge.applier import Desired
        applier.apply(Desired.from_config(example_config()))
        self.assertEqual(host.groups[CADDY], "caddy")
        self.assertIsNone(host.groups[NFT])


class AdminSocketTests(unittest.TestCase):
    LINE = "\tadmin unix//run/caddy/admin.sock\n"

    def test_adds_global_options_when_there_are_none(self):
        status, text = caddyadmin.secure("# My sites\n:80 {\n\tfile_server\n}\n")
        self.assertEqual(status, "added")
        self.assertTrue(text.startswith("{\n\t# Caddy's admin API"))
        self.assertIn(self.LINE + "}\n\n# My sites\n:80 {", text)
        self.assertEqual(caddyadmin.secure("")[0], "added")
        self.assertEqual(caddyadmin.secure(text), ("present", text))

    def test_adds_to_existing_global_options(self):
        original = '{\n\temail me@example.com # {not a brace}\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\nexample.org {\n\trespond "}"\n}\n'
        status, text = caddyadmin.secure(original)
        self.assertEqual(status, "added")
        self.assertTrue(text.startswith("{\n\t# Caddy's admin API"))
        self.assertIn(self.LINE + "\temail me@example.com", text)
        self.assertEqual(text.replace(f"\t{caddyadmin.COMMENT}\n" + self.LINE, ""), original)

    def test_leaves_other_settings_alone(self):
        for text in ("{\n\tadmin localhost:2019\n}\n", "{\n\tadmin off\n}\n", "{\n\tadmin :2019 {\n\t\torigins x\n\t}\n}\n"):
            with self.subTest(text):
                self.assertEqual(caddyadmin.secure(text), ("custom", text))
        nested = "{\n\tservers {\n\t\tadmin x\n\t}\n}\n"  # Not the admin option itself.
        self.assertEqual(caddyadmin.secure(nested)[0], "added")
        for text in ("{ debug }\n:80 {\n}\n", "{\n\temail x\n", "{\n\tlog {\n\t\toutput <<EOF\n}\n"):
            with self.subTest(text):
                self.assertEqual(caddyadmin.secure(text), ("unsure", text))

    def test_command_line_keeps_the_file_mode(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "Caddyfile"
            path.write_text(":80 {\n}\n")
            path.chmod(0o640)
            run = lambda action: subprocess.run(  # noqa: E731
                ["python3", "-I", caddyadmin.__file__, action, str(path)], capture_output=True, text=True, check=True)
            self.assertEqual(run("check").stdout, "needed\n")
            self.assertEqual(path.read_text(), ":80 {\n}\n")
            self.assertEqual(run("write").stdout, "added\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(run("write").stdout, "present\n")

    @unittest.skipUnless(CADDY_BINARY, "Caddy isn't installed")
    def test_caddy_accepts_it(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "Caddyfile"
            path.write_text(caddyadmin.secure("{\n\temail me@example.com\n}\n:8080 {\n\trespond hi\n}\n")[1])
            done = subprocess.run([CADDY_BINARY, "adapt", "--config", str(path), "--adapter", "caddyfile"],
                                  capture_output=True, text=True, env={**os.environ, "HOME": home}, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(done.stdout)["admin"]["listen"], "unix//run/caddy/admin.sock")


def log(message, ts, logger="tls.obtain", **fields):
    return json.dumps({"level": "error" if "could" in message or "retry" in message or "fail" in message else "info",
                       "ts": ts, "logger": logger, "msg": message, **fields})


def problem(kind, detail):
    return {"type": f"urn:ietf:params:acme:error:{kind}", "title": "", "detail": detail, "instance": "", "subproblems": []}


class CertificateLogTests(unittest.TestCase):
    NAME = "app.example.com"

    def reasons(self, lines, now=T0 + 30):
        return certlog.reasons(lines, [self.NAME], clock=lambda: now)

    def test_cannot_reach_lets_encrypt(self):
        # As Caddy 2.6.2 logs it when the ACME server can't be reached.
        lines = [
            '{"level":"info","ts":1796488445.71,"logger":"tls.obtain","msg":"obtaining certificate","identifier":"app.example.com"}',
            '{"level":"error","ts":1796488446.22,"logger":"tls.obtain","msg":"could not get certificate from issuer",'
            '"identifier":"app.example.com","issuer":"acme-v02.api.letsencrypt.org-directory","error":"registering account [] '
            'with server: provisioning client: performing request: Get \\"https://acme-v02.api.letsencrypt.org/directory\\": '
            'dial tcp: lookup acme-v02.api.letsencrypt.org: i/o timeout"}',
            '{"level":"error","ts":1796488446.22,"logger":"tls.obtain","msg":"will retry","error":"[app.example.com] Obtain: '
            'registering account [] with server: ...","attempt":1,"retrying_in":600,"elapsed":0.5,"max_duration":2592000}',
            "Some other line that isn't JSON",
        ]
        found = self.reasons(lines, now=1796488446.22 + 60)
        self.assertEqual(set(found), {self.NAME})
        self.assertTrue(found[self.NAME]["message"].startswith("Caddy couldn't reach Let's Encrypt"))
        self.assertTrue(found[self.NAME]["message"].endswith("Caddy tries again in about 9 minutes."))
        self.assertEqual(found[self.NAME]["retryAt"], certlog.stamp(1796488446.22 + 600))

    def test_lets_encrypt_cannot_connect(self):
        detail = "93.184.215.14: Fetching http://app.example.com/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)"
        lines = [log("obtaining certificate", T0, identifier=self.NAME),
                 log("challenge failed", T0 + 5, logger="tls.issuance.acme.acme_client", identifier=self.NAME,
                     challenge_type="http-01", problem=problem("connection", detail)),
                 log("could not get certificate from issuer", T0 + 6, identifier=self.NAME,
                     error=f"HTTP 400 urn:ietf:params:acme:error:connection - {detail}")]
        message = self.reasons(lines)[self.NAME]["message"]
        self.assertIn("couldn't connect to this host from the internet", message)
        self.assertIn("TCP ports 80 and 443", message)

    def test_each_kind_of_refusal(self):
        cases = {
            ("dns", "DNS problem: NXDOMAIN looking up A for app.example.com"): "couldn't find app.example.com in DNS",
            ("unauthorized", "Invalid response from http://app.example.com/.well-known/acme-challenge/x: 404"):
                "the answer didn't come from this host",
            ("rateLimited", "too many failed authorizations recently"): "rate limit",
            ("caa", "CAA record for example.com prevents issuance"): "CAA record",
            ("rejectedIdentifier", "Policy forbids issuing for name"): "won't issue a certificate for app.example.com",
            ("badNonce", "something new"): "Let's Encrypt refused the certificate: urn:ietf:params:acme:error:badNonce something new",
        }
        for (kind, detail), expected in cases.items():
            with self.subTest(kind):
                lines = [log("obtaining certificate", T0, identifier=self.NAME),
                         log("challenge failed", T0 + 1, identifier=self.NAME, problem=problem(kind, detail))]
                self.assertIn(expected, self.reasons(lines)[self.NAME]["message"])

    def test_a_later_success_clears_it(self):
        lines = [log("obtaining certificate", T0, identifier=self.NAME),
                 log("challenge failed", T0 + 1, identifier=self.NAME, problem=problem("dns", "NXDOMAIN")),
                 log("obtaining certificate", T0 + 60, identifier=self.NAME),
                 log("certificate obtained successfully", T0 + 70, identifier=self.NAME)]
        self.assertEqual(self.reasons(lines), {})
        renewal = lines + [log("renewing certificate", T0 + 90, logger="tls.renew", identifier=self.NAME),
                           log("could not get certificate from issuer", T0 + 95, logger="tls.renew", identifier=self.NAME,
                               error="HTTP 400 urn:ietf:params:acme:error:connection - Connection refused")]
        self.assertIn("couldn't connect", self.reasons(renewal)[self.NAME]["message"])

    def test_the_latest_attempt_wins(self):
        lines = [log("obtaining certificate", T0, identifier=self.NAME),
                 log("challenge failed", T0 + 1, identifier=self.NAME, problem=problem("dns", "NXDOMAIN")),
                 log("obtaining certificate", T0 + 60, identifier=self.NAME),
                 log("challenge failed", T0 + 61, identifier=self.NAME, problem=problem("connection", "Timeout"))]
        self.assertIn("couldn't connect", self.reasons(lines)[self.NAME]["message"])

    def test_ignores_reloads_and_other_names(self):
        lines = [log("obtaining certificate", T0, identifier=self.NAME),
                 log("could not get certificate from issuer", T0 + 1, identifier=self.NAME,
                     error="registering account: context canceled"),
                 log("challenge failed", T0 + 1, identifier="other.example.com", problem=problem("dns", "NXDOMAIN")),
                 json.dumps({"level": "error", "ts": T0, "logger": "http.log.error", "msg": "challenge failed",
                             "identifier": self.NAME})]
        self.assertEqual(self.reasons(lines), {})

    def test_the_agent_reports_only_hostnames_it_is_asked_about(self):
        host = FakeHost()
        host.caddy_lines = [log("obtaining certificate", T0, identifier=self.NAME),
                            log("challenge failed", T0 + 1, identifier=self.NAME, problem=problem("dns", "NXDOMAIN")),
                            log("challenge failed", T0 + 1, identifier="secret.example.com", problem=problem("dns", "x"))]
        with tempfile.TemporaryDirectory() as root:
            agent = Agent(Applier(host, NFT, CADDY), Path(root) / "ui", Path(root) / "agent.json")
            reply = agent.handle({"command": "certificates", "names": [self.NAME]})
            self.assertTrue(reply["ok"], reply)
            self.assertEqual(set(reply["certificates"]), {self.NAME})
            for names in (["../etc/passwd"], "app.example.com", [self.NAME] * 41):
                with self.subTest(names=names):
                    self.assertFalse(agent.handle({"command": "certificates", "names": names})["ok"])
            agent.stop()

    def test_added_to_the_website_health(self):
        config = example_config()
        route = config["routes"][0]
        status = {"routes": {route["id"]: {
            "status": "warning", "message": "No certificate yet.",
            "upstream": health.result("ok", "The web server answers (HTTP 200)."),
            "certificate": health.result("warning", "No certificate yet.", label="No certificate yet")}}}
        self.assertEqual(health.certificate_names(status, config), [route["domain"]])
        health.add_certificate_reasons(status, config, {route["domain"]: {"at": "2026-12-05T10:00:00Z",
                                                                          "message": "Let's Encrypt couldn't connect."}})
        item = status["routes"][route["id"]]
        self.assertEqual((item["status"], item["message"]), ("warning", "Let's Encrypt couldn't connect."))
        self.assertEqual(item["certificate"]["label"], "Certificate failing")
        # A valid certificate stays as it is, whatever the log says.
        status["routes"][route["id"]]["certificate"] = health.result("ok", "Valid.")
        health.add_certificate_reasons(status, config, {route["domain"]: {"at": "", "message": "old failure"}})
        self.assertEqual(status["routes"][route["id"]]["certificate"]["message"], "Valid.")
        self.assertEqual(health.certificate_names(status, config), [])


if __name__ == "__main__":
    unittest.main()
