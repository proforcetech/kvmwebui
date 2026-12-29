from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import grp
import os

import app
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from tests.fakes import FakeHost
from tests.test_model import example_config


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.handle = tempfile.TemporaryDirectory()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        root = Path(cls.handle.name)
        cls.host = FakeHost()
        cls.agent = Agent(Applier(cls.host, "/nft", "/caddy"), root / "ui", root / "agent.json", 60)
        cls.agent_server = AgentServer(root / "agent.sock", cls.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=cls.agent_server.serve_forever, daemon=True).start()
        app.setup(cls.server, root / "ui", root / "agent.sock")
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.facts = mock.patch("kvmedge.discovery.host_facts", return_value={
            "available": False, "interfaces": [], "listening": [], "libvirt": {"networks": [], "domains": []},
        })
        cls.facts.start()
        cls.quiet = mock.patch.object(app.Handler, "log_message")
        cls.quiet.start()

    @classmethod
    def tearDownClass(cls):
        cls.facts.stop()
        cls.quiet.stop()
        cls.agent.stop()
        cls.agent_server.shutdown()
        cls.agent_server.server_close()
        cls.server.shutdown()
        cls.server.server_close()
        cls.handle.cleanup()

    def call(self, method, path, body=None, origin=True):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            if origin:
                headers["Origin"] = f"http://127.0.0.1:{self.port}"
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        kind = response.getheader("Content-Type", "")
        return response.status, json.loads(payload) if kind.startswith("application/json") else payload

    def test_serves_module_files_only_from_static(self):
        self.assertEqual(self.call("GET", "/views.js")[0], 200)
        self.assertEqual(self.call("GET", "/../app.py")[0], 404)
        self.assertEqual(self.call("GET", "/missing.js")[0], 404)

    def test_validate_reports_field_errors_without_saving(self):
        before = self.call("GET", "/api/config")[1]["revision"]
        config = example_config()
        config["guests"][0]["mac"] = "bad"
        status, result = self.call("POST", "/api/validate", {"config": config})
        self.assertEqual(status, 200)
        self.assertEqual([(e["section"], e["field"]) for e in result["errors"]], [("guests", "mac")])
        self.assertEqual(self.call("GET", "/api/config")[1]["revision"], before)

    def test_writes_require_local_origin(self):
        status, _ = self.call("POST", "/api/validate", {"config": example_config()}, origin=False)
        self.assertEqual(status, 403)

    def test_null_body_gets_a_reply(self):
        status, _ = self.call("POST", "/api/validate", None)
        self.assertEqual(status, 403)  # No body means no Origin header was sent either.
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", "/api/validate", body=b"null", headers={
            "Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        })
        self.assertEqual(connection.getresponse().status, 422)
        connection.close()

    def test_save_history_and_restore(self):
        current = self.call("GET", "/api/config")[1]["revision"]
        config = example_config()
        status, saved = self.call("PUT", "/api/config", {"revision": current, "config": config})
        self.assertEqual(status, 200)
        config["routes"].clear()
        status, saved = self.call("PUT", "/api/config", {"revision": saved["revision"], "config": config})
        status, history = self.call("GET", "/api/revisions")
        self.assertEqual(history["revisions"][0]["revision"], saved["revision"])
        status, restored = self.call("POST", f"/api/revisions/{saved['revision'] - 1}/restore",
                                     {"revision": saved["revision"]})
        self.assertEqual(status, 200)
        self.assertEqual(len(restored["config"]["routes"]), 1)

    def test_invalid_save_returns_every_error(self):
        config = example_config()
        config["guests"][0]["ip"] = "10.0.0.5"
        config["routes"][0]["domain"] = "bad domain"
        revision = self.call("GET", "/api/config")[1]["revision"]
        status, result = self.call("PUT", "/api/config", {"revision": revision, "config": config})
        self.assertEqual(status, 422)
        self.assertEqual({e["field"] for e in result["errors"]}, {"ip", "domain"})

    def test_the_plan_says_why_an_origin_certificate_is_missing(self):
        config = example_config()
        config["routes"][0]["cloudflareProxy"] = True
        current = self.call("GET", "/api/config")[1]["revision"]
        self.assertEqual(self.call("PUT", "/api/config", {"revision": current, "config": config})[0], 200)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(self.agent.applier, "origin_dir", Path(directory)):
            blockers = self.call("GET", "/api/deploy?plan=1")[1]["plan"]["blockers"]
        # Cloudflare isn't connected here, so KVM Edge couldn't get one: that replaces "there's none yet".
        self.assertIn("Couldn't get a Cloudflare origin certificate for app.example.com: connect KVM Edge to "
                      "Cloudflare first, on the DNS page, so it can get one.", blockers)
        self.assertFalse([item for item in blockers if item.startswith("There's no Cloudflare origin certificate")])
        self.assertEqual(self.call("GET", "/api/deploy?plan=1")[1]["plan"]["warnings"], [])
        with mock.patch("kvmedge.discovery.host_facts", return_value={"caddyVersion": "2.6.2"}):
            warnings = self.call("GET", "/api/deploy?plan=1")[1]["plan"]["warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("Caddy 2.6.2 can't serve websites behind Cloudflare's proxy"))
        status, body = self.call("POST", "/api/dns/origin/renew", {"name": "other.example.com"})
        self.assertEqual((status, body["error"]), (422, "The saved configuration doesn't put other.example.com "
                                                        "behind Cloudflare's proxy."))
        status, body = self.call("POST", "/api/dns/origin/renew", {"name": "app.example.com"})
        self.assertEqual((status, body["error"]), (422, "connect KVM Edge to Cloudflare first, on the DNS page, so it "
                                                        "can get one."))
        self.assertEqual(self.call("POST", "/api/dns/origin/renew", {"name": 5})[0], 422)
        current = self.call("GET", "/api/config")[1]["revision"]
        self.call("PUT", "/api/config", {"revision": current, "config": example_config()})

    def test_apply_confirm_through_the_ui(self):
        current = self.call("GET", "/api/config")[1]["revision"]
        saved = self.call("PUT", "/api/config", {"revision": current, "config": example_config()})[1]
        status, state = self.call("GET", "/api/deploy?plan=1")
        self.assertEqual(status, 200)
        self.assertTrue(state["agent"]["available"])
        self.assertEqual(state["plan"]["revision"], saved["revision"])
        self.assertTrue(state["plan"]["steps"])
        status, result = self.call("POST", "/api/apply", {"revision": saved["revision"] + 50})
        self.assertEqual(status, 409)
        self.assertIn("no longer the latest", result["error"])
        status, result = self.call("POST", "/api/apply", {"revision": saved["revision"]})
        self.assertEqual(status, 200)
        self.assertEqual(result["pending"]["revision"], saved["revision"])
        self.assertNotIn("config", result["pending"])
        status, result = self.call("POST", "/api/confirm", {"revision": saved["revision"]})
        self.assertEqual(result["applied"]["revision"], saved["revision"])
        self.assertNotIn("config", result["applied"])
        state = self.call("GET", "/api/deploy?plan=1")[1]
        self.assertEqual(state["changes"], [])
        self.assertEqual(state["plan"]["steps"], [])

    def test_live_status_is_cached_and_includes_drift(self):
        calls = []

        def check(config, facts, **_):
            calls.append(config)
            return {"guests": {}, "forwards": {}, "routes": {}, "services": {}}

        with mock.patch("kvmedge.health.check", side_effect=check):
            self.server.status.value = None
            status, first = self.call("GET", "/api/status")
            self.assertEqual(status, 200)
            self.assertIn("drift", first)
            self.assertEqual(first["revision"], self.call("GET", "/api/config")[1]["revision"])
            self.call("GET", "/api/status")
            self.assertEqual(len(calls), 1)  # Served from the cache.
            self.call("GET", "/api/status?refresh=1")
            self.assertEqual(len(calls), 2)

    def test_live_status_says_why_a_certificate_is_missing(self):
        config = example_config()
        current = self.call("GET", "/api/config")[1]["revision"]
        self.call("PUT", "/api/config", {"revision": current, "config": config})
        route = config["routes"][0]
        self.host.caddy_lines = [
            json.dumps({"level": "info", "ts": 1.0, "logger": "tls.obtain", "msg": "obtaining certificate",
                        "identifier": route["domain"]}),
            json.dumps({"level": "error", "ts": 2.0, "logger": "tls.obtain", "msg": "challenge failed",
                        "identifier": route["domain"], "problem": {
                            "type": "urn:ietf:params:acme:error:dns", "detail": "NXDOMAIN"}})]

        def check(config, facts, **_):
            return {"guests": {}, "forwards": {}, "services": {}, "routes": {route["id"]: {
                "status": "warning", "message": "No certificate yet.",
                "upstream": {"status": "ok", "message": "The web server answers (HTTP 200)."},
                "certificate": {"status": "warning", "message": "No certificate yet.", "label": "No certificate yet"}}}}

        try:
            with mock.patch("kvmedge.health.check", side_effect=check):
                status = self.call("GET", "/api/status?refresh=1")[1]
        finally:
            self.host.caddy_lines = []
        certificate = status["routes"][route["id"]]["certificate"]
        self.assertEqual(certificate["label"], "Certificate failing")
        self.assertIn(f"couldn't find {route['domain']} in DNS", certificate["message"])

    def test_what_the_host_can_do(self):
        from kvmedge.capabilities import Capabilities, gather
        from tests.test_capabilities import jammy_probe

        working = self.agent.capability_report
        self.agent.capability_report = Capabilities(gather=lambda: gather(jammy_probe()))
        try:
            status, body = self.call("GET", "/api/capabilities")
            self.assertEqual(status, 200)
            self.assertTrue(body["available"])
            self.assertFalse(body["features"]["vm.uefi"]["available"])
            self.assertIn("libvirt", {item["id"] for item in body["items"]})
            self.assertEqual(self.call("GET", "/api/capabilities?refresh=1")[0], 200)
        finally:
            self.agent.capability_report = working
        # Without the agent nothing is known, so nothing is held back.
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            body = self.call("GET", "/api/capabilities")[1]
        finally:
            self.server.agent = client
        self.assertEqual((body["available"], body["items"], body["features"]), (False, [], {}))
        self.assertTrue(body["reason"])

    def test_the_hosts_hardware(self):
        from kvmedge import hardware
        from tests import fakehardware

        root = fakehardware.build(Path(self.handle.name) / "hardware")
        working = self.agent.hardware
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS)
        try:
            status, body = self.call("GET", "/api/hardware")
        finally:
            self.agent.hardware = working
        self.assertEqual(status, 200)
        self.assertTrue(body["available"])
        self.assertEqual({disk["name"]: disk["vms"] for disk in body["disks"]}["nvme0n1"], ["db"])
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            body = self.call("GET", "/api/hardware")[1]
        finally:
            self.server.agent = client
        self.assertFalse(body["available"])
        self.assertTrue(body["reason"])

    def test_the_disks_health(self):
        asked = []
        reading = {"available": True, "checked": 1, "disks": [{"name": "sdb", "status": "ok", "problems": []}]}
        working = self.agent.disk_health
        self.agent.disk_health = type("Fixed", (), {"get": lambda _, refresh=False: asked.append(refresh) or reading})()
        try:
            self.assertEqual(self.call("GET", "/api/hardware/health"), (200, reading))
            self.assertEqual(self.call("GET", "/api/hardware/health?refresh=1")[1], reading)
        finally:
            self.agent.disk_health = working
        self.assertEqual(asked, [False, True])
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            body = self.call("GET", "/api/hardware/health")[1]
        finally:
            self.server.agent = client
        self.assertEqual((body["available"], body["disks"]), (False, []))

    def test_usage_over_time(self):
        recorder = self.server.metrics
        recorder.sample()
        recorder.sample()
        status, body = self.call("GET", "/api/metrics")
        self.assertEqual(status, 200)
        self.assertEqual(body["objects"][0]["key"], "host")
        self.assertEqual(body["sampleSeconds"], 15)
        self.assertIn("containers", body["sources"])  # The agent here has no Docker: said why.
        status, body = self.call("GET", "/api/metrics/series?key=host&range=24h")
        self.assertEqual((status, body["step"], len(body["metrics"]["memory"])), (200, 300, 288))
        for query, expected in (("key=host&range=2h", 422), ("key=../x&range=1h", 422), ("range=1h", 422),
                                ("key=vm:0b6f6a8e-6f0e-4a9e-9a43-6d1f7f0c1a11&range=1h", 404)):
            with self.subTest(query):
                self.assertEqual(self.call("GET", f"/api/metrics/series?{query}")[0], expected)

    def test_alerts(self):
        status, body = self.call("GET", "/api/alerts")
        self.assertEqual((status, body["settings"]["checks"], body["active"]), (200, "problems", []))
        rules = [{"metric": "cpu", "target": "host", "above": 90, "minutes": 5}]
        status, body = self.call("POST", "/api/alerts/settings", {"checks": "warnings", "reachability": False,
                                                                  "rules": rules})
        self.assertEqual(status, 200)
        self.assertEqual(body["settings"]["rules"][0]["text"], "CPU of this host above 90% for 5 minutes")
        self.assertEqual(self.call("POST", "/api/alerts/settings", {"checks": "loud"})[0], 422)
        status, body = self.call("POST", "/api/alerts/silence", {"key": None, "hours": 2})
        self.assertIsNotNone(body["silencedUntil"])
        self.assertEqual(self.call("POST", "/api/alerts/silence", {"key": "check:x", "hours": 2})[0], 422)
        self.assertEqual(self.call("POST", "/api/alerts/silence", [])[0], 422)
        # Sent through the agent, which has no webhook or email here.
        self.assertEqual(self.server.alerting.send([{"state": "firing", "title": "T", "detail": "", "since": None}],
                                                   None), {})
        # The health checks and reachability it watches.
        self.assertIn("checks", self.server.alerting.health())
        found = self.server.alerting.reachability()
        self.assertIn(("reach:vm:00000000000000000000000000000000", "VM web: Not answering"), [item[:2] for item in found])
        self.assertTrue(all(len(item) == 4 and isinstance(item[3], bool) for item in found))

    def test_kvm_edges_own_copies(self):
        directory = Path(self.handle.name) / "copies"
        directory.mkdir()
        (directory / "kvm-edge-1.3.0-20261201120000.tar.gz").write_bytes(b"x")
        working = self.agent.own_paths["backups"]
        self.agent.own_paths["backups"] = directory
        try:
            status, body = self.call("GET", "/api/own-copies")
        finally:
            self.agent.own_paths["backups"] = working
        self.assertEqual(status, 200)
        self.assertTrue(body["available"])
        self.assertEqual([item["name"] for item in body["copies"]], ["kvm-edge-1.3.0-20261201120000.tar.gz"])
        self.assertIsNone(body["lastExport"])
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            self.assertFalse(self.call("GET", "/api/own-copies")[1]["available"])
        finally:
            self.server.agent = client

    def test_the_network_map(self):
        from tests.test_topology import host_facts
        with mock.patch("kvmedge.discovery.host_facts", return_value=host_facts()) as facts:
            status, body = self.call("GET", "/api/topology?refresh=1")
        facts.assert_called_once_with(refresh=True)
        self.assertEqual(status, 200)
        self.assertIn("host:eth0", [segment["id"] for segment in body["segments"]])
        self.assertTrue(body["sources"]["host"])
        self.assertIn(22, [entry["port"] for entry in body["ports"]])

    def test_how_kvm_edge_is(self):
        from kvmedge import agent as agent_module
        from kvmedge.volumes import Storage
        from tests.fakes import FakeLibvirt

        storage = self.agent.storage
        self.agent.storage = Storage(FakeLibvirt().run, Path(self.handle.name) / "uploads", log=lambda _: None)
        self.addCleanup(setattr, self.agent, "storage", storage)
        status, body = self.call("GET", "/api/health")
        self.assertEqual(status, 200)
        ids = [item["id"] for item in body["checks"]]
        self.assertEqual(ids[:2], ["agent", "space-ui-own"])
        self.assertIn("space-agent", ids)
        self.assertNotIn("space-ui", ids)  # The agent's check of the UI's directory isn't listed twice.
        self.assertEqual(body["version"], body["agentVersion"])
        self.assertIsNone(body["maintenance"])
        # The agent runs another release, as after an update that restarted only one of them.
        with mock.patch.object(agent_module, "VERSION_FILE", Path(self.handle.name) / "OLD"):
            (Path(self.handle.name) / "OLD").write_text("0.9.0\n")
            body = self.call("GET", "/api/health")[1]
        mismatch = next(item for item in body["checks"] if item["id"] == "versions")
        self.assertEqual(mismatch["status"], "problem")
        self.assertIn("the agent 0.9.0", mismatch["detail"])
        self.assertEqual(mismatch["fix"], "sudo kvm-edge restart")
        # Maintenance shows, and so does what's still under way.
        self.agent.handle({"command": "maintenance", "on": True, "reason": "KVM Edge is about to update.", "minutes": 5})
        try:
            body = self.call("GET", "/api/health")[1]
            self.assertEqual(body["maintenance"]["reason"], "KVM Edge is about to update.")
            self.assertEqual(self.call("GET", "/api/deploy")[1]["maintenance"]["reason"], "KVM Edge is about to update.")
        finally:
            self.agent.tasks.resume()
        # Without the agent, the UI still checks its own directory.
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            body = self.call("GET", "/api/health")[1]
        finally:
            self.server.agent = client
        self.assertEqual([item["id"] for item in body["checks"]], ["agent", "space-ui-own"])
        self.assertEqual(body["checks"][0]["status"], "warning")
        self.assertEqual(body["checks"][0]["fix"], "sudo kvm-edge start")

    def test_tasks_are_listed_and_cancelled_through_the_agent(self):
        from kvmedge.tasks import Task

        task = self.agent.tasks.add(Task("Pull nginx:1.27"))
        task.canceller = lambda item: item.cancelled.set()
        try:
            status, body = self.call("GET", "/api/tasks")
            self.assertEqual((status, body["available"], body["tasks"][0]["title"]), (200, True, "Pull nginx:1.27"))
            status, body = self.call("POST", "/api/tasks/cancel", {"id": task.id})
            self.assertEqual((status, body["task"]["cancelling"]), (200, True))
            status, body = self.call("POST", "/api/tasks/cancel", {"id": "nope"})
            self.assertEqual(status, 409)
            self.assertIn("has finished", body["error"])
            self.assertEqual(self.call("POST", "/api/tasks/cancel", {"task": task.id})[0], 422)
        finally:
            self.agent.tasks.finish(task, "cancelled")
        client = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            body = self.call("GET", "/api/tasks")[1]
        finally:
            self.server.agent = client
        self.assertEqual((body["available"], body["tasks"]), (False, []))

    def test_without_agent_the_ui_falls_back_to_export(self):
        working = self.server.agent
        self.server.agent = app.AgentClient(Path(self.handle.name) / "missing.sock")
        try:
            state = self.call("GET", "/api/deploy")[1]
            self.assertFalse(state["agent"]["available"])
            self.assertEqual(self.call("POST", "/api/rollback", {})[0], 503)
        finally:
            self.server.agent = working

    def test_a_detected_address_is_applied_when_the_host_was_up_to_date(self):
        home = example_config()
        home["network"]["ingressAddress"] = "192.168.1.50"
        current = self.call("GET", "/api/config")[1]["revision"]
        saved = self.call("PUT", "/api/config", {"revision": current, "config": home})[1]
        self.call("POST", "/api/apply", {"revision": saved["revision"]})
        self.call("POST", "/api/confirm", {"revision": saved["revision"]})
        home["network"]["publicAddress"] = "93.184.215.14"
        detected = self.server.store.commit(saved["revision"], home, by="detected")
        result = app.deploy_detected(self.server, saved["revision"], detected["revision"])
        self.assertEqual(result, {"applied": True, "message": "The firewall was updated."})
        state = self.call("GET", "/api/deploy")[1]
        self.assertEqual((state["applied"]["revision"], state["pending"]), (detected["revision"], None))
        self.assertIn("ip daddr { 192.168.1.50, 93.184.215.14 }", self.host.files["/nft"])

    def test_router_state_and_checks(self):
        lookups = []
        watcher = self.server.watcher
        original = watcher.lookup
        watcher.lookup = lambda: lookups.append(1) or "93.184.215.14"
        try:
            self.assertEqual(self.call("GET", "/api/router"), (200, {"public": None, "lastChange": None, "router": None}))
            # The saved host has a public ingress address (or none), so nothing is looked up.
            status, state = self.call("POST", "/api/router/detect", {})
            self.assertEqual((status, state["public"], lookups), (200, None, []))
            self.assertEqual(self.call("POST", "/api/router/check", {})[0], 200)
            self.assertEqual(self.call("POST", "/api/router/detect", {}, origin=False)[0], 403)
        finally:
            watcher.lookup = original


if __name__ == "__main__":
    unittest.main()
