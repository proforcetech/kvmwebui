"""Live status checks for VMs, port forwards, websites, and drift."""

import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from kvmedge import health
from kvmedge.agent import Agent
from kvmedge.applier import Applier
from tests.fakes import FakeHost
from tests.test_model import GUEST_ID, example_config, legacy

MAC = "52:54:00:00:00:01"


def facts(running=True, libvirt=True):
    domains = [{"name": "web-vm", "running": running, "interfaces": [{"mac": MAC}]}]
    return {"libvirt": {"available": libvirt, "domains": domains if libvirt else []}}


class FakeProbes:
    def __init__(self, ports=None, neighbor=(MAC, "REACHABLE"), caddy="active", admin_open=False):
        self.ports = ports or {}
        self.admin_open = admin_open
        self.neighbor = neighbor
        self.caddy_state = caddy
        self.calls = []

    def tcp(self, ip, port, timeout=None):
        self.calls.append(("tcp", ip, port))
        return self.ports.get(port, "open")

    def http(self, ip, port, domain, https=False, path="/"):
        self.calls.append(("http", ip, port, domain) + ((path,) if path != "/" else ()))
        return health.result("ok", "The web server answers (HTTP 200).")

    def certificate(self, address, domain):
        self.calls.append(("certificate", address, domain))
        return health.result("warning", "No certificate yet.")

    def neighbors(self):
        return {"192.168.120.10": self.neighbor} if self.neighbor else {}

    def caddy(self):
        return self.caddy_state

    def check(self, config, host_facts):
        return health.check(config, host_facts, tcp=self.tcp, http=self.http, certificate=self.certificate,
                            neighbors=self.neighbors, caddy=self.caddy, caddy_admin=lambda: self.admin_open,
                            clock=lambda: 0)


class CheckTests(unittest.TestCase):
    def test_an_open_caddy_admin_api_is_reported(self):
        config = example_config()
        self.assertNotIn("caddyAdmin", FakeProbes().check(config, facts())["services"])
        status = FakeProbes(admin_open=True).check(config, facts())
        self.assertEqual(status["services"]["caddyAdmin"]["status"], "warning")
        self.assertIn("Rerun install.sh", status["services"]["caddyAdmin"]["message"])
        # Without websites or remote access, Caddy isn't KVM Edge's business.
        config["routes"].clear()
        self.assertNotIn("caddyAdmin", FakeProbes(admin_open=True).check(config, facts())["services"])

    def test_healthy_vm_with_services(self):
        probes = FakeProbes(ports={53: "open"})
        status = probes.check(example_config(), facts())
        self.assertEqual(status["guests"][GUEST_ID], {"status": "ok", "message": "Answering at 192.168.120.10.",
                                                 "label": "Running"})
        tcp, udp = example_config()["forwards"]
        self.assertEqual(status["forwards"][tcp["id"]]["status"], "ok")
        self.assertEqual(status["forwards"][udp["id"]]["message"], "UDP services can't be checked from here.")
        route = status["routes"][example_config()["routes"][0]["id"]]
        self.assertEqual(route["status"], "warning")  # The worse of the two parts.
        self.assertEqual(route["upstream"]["status"], "ok")
        self.assertIn(("certificate", "192.0.2.10", "app.example.com"), probes.calls)  # Through Caddy on the host.
        self.assertEqual(status["services"]["caddy"]["status"], "ok")
        self.assertEqual(status["checkedAt"], "1970-01-01T00:00:00Z")

    def test_websites_on_this_host_are_checked_on_loopback(self):
        config = example_config()
        config["routes"].append({**config["routes"][0], "id": "9" * 32, "guestId": "host", "domain": "c.example.com",
                                 "targetPort": 3000})
        probes = FakeProbes()
        status = probes.check(config, facts(running=False))
        self.assertIn(("http", "127.0.0.1", 3000, "c.example.com"), probes.calls)  # Even with the VM off.
        self.assertEqual(status["routes"]["9" * 32]["upstream"]["status"], "ok")

    def test_forward_outcomes(self):
        rule = example_config()["forwards"][0]
        for outcome, status, text in (("refused", "bad", "Nothing listens on port 22"),
                                      ("timeout", "warning", "firewall"),
                                      ("unreachable", "bad", "Can't reach the VM")):
            result = FakeProbes(ports={22: outcome}).check(example_config(), facts())["forwards"][rule["id"]]
            self.assertEqual(result["status"], status)
            self.assertIn(text, result["message"])

    def test_shut_off_vm_is_not_probed(self):
        probes = FakeProbes()
        status = probes.check(example_config(), facts(running=False))
        self.assertEqual(status["guests"][GUEST_ID]["message"], "Shut off.")
        self.assertEqual({item["status"] for item in status["forwards"].values()}, {"neutral"})
        self.assertFalse([call for call in probes.calls if call[0] in ("tcp", "http")])
        self.assertTrue([call for call in probes.calls if call[0] == "certificate"])  # Caddy still answers.

    def test_vm_not_answering_or_address_taken(self):
        status = FakeProbes(neighbor=("", "FAILED")).check(example_config(), facts())
        self.assertEqual(status["guests"][GUEST_ID]["status"], "warning")
        self.assertIn("attached to kvm-edge and uses DHCP", status["guests"][GUEST_ID]["message"])
        status = FakeProbes(neighbor=("52:54:00:99:99:99", "STALE")).check(example_config(), facts())
        self.assertEqual(status["guests"][GUEST_ID]["status"], "bad")
        self.assertIn("52:54:00:99:99:99", status["guests"][GUEST_ID]["message"])

    def test_ports_on_a_silent_vm_blame_the_vm(self):
        probes = FakeProbes(ports={22: "timeout"}, neighbor=None)
        probes.http = lambda ip, port, domain, https: health.result("warning", "timeout", label="No answer")
        status = probes.check(example_config(), facts())
        rule = example_config()["forwards"][0]
        self.assertEqual(status["forwards"][rule["id"]]["label"], "VM not answering")
        route = status["routes"][example_config()["routes"][0]["id"]]
        self.assertEqual(route["upstream"]["label"], "VM not answering")
        probes.ports = {22: "refused"}  # A refusal does come from the VM, so it stays.
        self.assertEqual(probes.check(example_config(), facts())["forwards"][rule["id"]]["label"], "Not listening")

    def test_without_libvirt_answering_still_counts(self):
        probes = FakeProbes()
        self.assertEqual(probes.check(example_config(), facts(libvirt=False))["guests"][GUEST_ID]["status"], "ok")
        probes.neighbor = None
        self.assertEqual(probes.check(example_config(), facts(libvirt=False))["guests"][GUEST_ID]["status"],
                         "neutral")

    def test_vm_unknown_to_libvirt(self):
        status = FakeProbes().check(example_config(), {"libvirt": {"available": True, "domains": []}})
        self.assertEqual(status["guests"][GUEST_ID]["message"], "No libvirt VM uses this MAC address.")

    def test_caddy_problems_only_matter_with_websites(self):
        self.assertIn("sudo systemctl start caddy",
                      FakeProbes(caddy="failed").check(example_config(), facts())["services"]["caddy"]["message"])
        self.assertIn("apt install caddy",
                      FakeProbes(caddy="missing").check(example_config(), facts())["services"]["caddy"]["message"])
        config = example_config()
        config["routes"] = []
        self.assertEqual(FakeProbes(caddy="failed").check(config, facts())["services"], {})


class Server:
    """A one-shot TCP server on localhost that replies with fixed bytes."""

    def __init__(self, reply):
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.reply = reply
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        connection, _ = self.socket.accept()
        with connection:
            connection.recv(1024)
            connection.sendall(self.reply)

    def close(self):
        self.socket.close()


def closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class ProbeTests(unittest.TestCase):
    def test_tcp(self):
        server = Server(b"")
        self.assertEqual(health.probe_tcp("127.0.0.1", server.port), "open")
        server.close()
        self.assertEqual(health.probe_tcp("127.0.0.1", closed_port()), "refused")

    def test_http(self):
        for reply, status, text in ((b"HTTP/1.1 200 OK\r\n\r\n", "ok", "HTTP 200"),
                                    (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", "warning", "HTTP 502"),
                                    (b"\x15\x03\x01\x00\x02\x02\x46", "warning", "expects HTTPS"),
                                    (b"SSH-2.0-OpenSSH\r\n", "warning", "not with HTTP")):
            server = Server(reply)
            answer = health.probe_http("127.0.0.1", server.port, "app.example.com")
            server.close()
            self.assertEqual(answer["status"], status, reply)
            self.assertIn(text, answer["message"])
        self.assertEqual(health.probe_http("127.0.0.1", closed_port(), "app.example.com")["status"], "bad")

    def test_certificate_failures(self):
        refused = health.probe_certificate("127.0.0.1", "app.example.com")
        if refused["status"] == "bad":  # Something real may listen on 443 here.
            self.assertIn("Nothing listens on port 443", refused["message"])


class DriftTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        (root / "ui").mkdir()
        (root / "ui" / "config.json").write_text(json.dumps({"revision": 1, "config": example_config()}))
        self.host = FakeHost()
        self.agent = Agent(Applier(self.host, "/nft", "/caddy"), root / "ui", root / "agent.json", 60)

    def tearDown(self):
        self.agent.stop()
        self.dir.cleanup()

    def test_nothing_applied_means_no_drift_report(self):
        self.assertEqual(self.agent.drift(), {"revision": None, "steps": []})

    def test_changes_made_outside_kvm_edge_are_listed(self):
        self.agent.apply(1)
        self.assertEqual(self.agent.drift(), {"revision": None, "steps": []})  # Waiting for confirmation.
        self.agent.confirm(1)
        self.assertEqual(self.agent.drift(), {"revision": 1, "steps": []})
        self.host.table = False  # Someone flushed the firewall.
        steps = self.agent.drift()["steps"]
        self.assertEqual([step["component"] for step in steps], ["firewall"])

    def test_older_applied_configurations_are_upgraded(self):
        self.agent.apply(1)
        self.agent.confirm(1)
        old = legacy(self.agent.state.data["applied"]["config"])
        del old["network"]["type"], old["network"]["inbound"]
        self.agent.state.data["applied"]["config"] = old
        self.assertEqual(self.agent.drift()["steps"], [])


if __name__ == "__main__":
    unittest.main()
