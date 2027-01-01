"""Phase 19g: the API's description, and metrics for Prometheus."""

import inspect
import json
from pathlib import Path
import re
import tempfile
import unittest

import app
from kvmedge import exporter
from kvmedge.exporter import MetricsToken, render
from tests import test_app_auth

DOCS = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"


class DescriptionTests(unittest.TestCase):
    def setUp(self):
        self.document = app.openapi_document()

    def test_the_copy_in_docs_is_current(self):
        self.assertEqual(json.loads(DOCS.read_text()), self.document,
                         "docs/openapi.json is out of date: run python3 app.py --openapi > docs/openapi.json")

    def test_every_get_route_is_described(self):
        source = inspect.getsource(app.Handler.do_GET)
        literals = set(re.findall(r'path == "(/[a-z0-9/._-]+)"', source)) - {"/"}
        self.assertEqual(literals - set(app.GET_ROUTES) - {"/metrics"}, set())
        endings = set(re.findall(r'(?:vm|console)\.group\(2\) == "([a-z-]+)"', source))
        self.assertEqual({f"/api/vms/{{uuid}}/{ending}" for ending in endings} - set(app.GET_ROUTES), set())
        for path in app.GET_ROUTES:
            self.assertIn("get", self.document["paths"][path], path)

    def test_every_write_is_described(self):
        paths = self.document["paths"]
        written = set()
        for table in (app.AGENT_ACTIONS, app.STORAGE_ACTIONS, app.BACKUP_ACTIONS, app.DOCKER_ACTIONS, app.HOST_ACTIONS,
                      app.ACCOUNT_ACTIONS, app.LOCAL_ACTIONS, app.DNS_ACTIONS, app.ALERT_ACTIONS, app.ROUTER_ACTIONS,
                      app.OTHER_POSTS):
            written |= set(table)
        written |= {f"/api/vms/{{uuid}}/{ending}" for ending in app.VM_ACTIONS}
        for path in written:
            self.assertIn("post", paths.get(path, {}), path)
        self.assertIn("put", paths["/api/config"])
        # Every POST the app takes is one of these: the list in Handler.post is the same.
        self.assertEqual({path for path in re.findall(r'"(/api/[a-z0-9/_-]+)"', inspect.getsource(app.Handler.post))
                          if path.count("/") > 1} - written - {"/api/revisions"}, set())

    def test_fields_and_references(self):
        build = self.document["paths"]["/api/docker/build"]["post"]
        schema = build["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual((schema["properties"]["cpus"], schema["properties"]["push"]["type"]),
                         ({"type": "number"}, "boolean"))
        self.assertIn("image.build", build["description"])
        self.assertIn("POST /api/preview", self.document["paths"]["/api/vms/{uuid}/delete"]["post"]["description"])
        self.assertEqual(self.document["paths"]["/api/vms/{uuid}/delete"]["post"]["parameters"][0]["name"], "uuid")
        text = json.dumps(self.document)
        for ref in set(re.findall(r'"\$ref": "#/([^"]+)"', text)):
            node = self.document
            for part in ref.split("/"):
                node = node[part]


class ExporterTests(unittest.TestCase):
    def test_the_text_format(self):
        overview = {"cpus": 8, "objects": [
            {"key": "host", "kind": "host", "name": "This host", "latest": {"cpu": 12.5, "memory": 2048, "read": None,
                                                                             "written": 0, "received": 10.0, "sent": 1.0},
             "total": 16 * 2**30},
            {"key": "container:odd", "kind": "container", "name": 'we"ird\\name', "latest": None, "total": None}]}
        text = render(overview=overview, vms=[{"uuid": "u1", "name": "web", "state": "running", "vcpus": 2}],
                      alerts={"active": [{"firing": True}, {"firing": False}], "waiting": 3},
                      health={"checks": [{"id": "agent", "area": "KVM Edge", "status": "problem"}], "maintenance": None},
                      schedules={"schedules": [{"id": "abc", "enabled": True, "summary": "Start VM web",
                                                "last": {"outcome": "failed"}}]},
                      revision=7, applied=6, version="1.2.3", problems={"agent": "down"})
        lines = text.splitlines()
        self.assertIn('kvm_edge_up{version="1.2.3"} 1', lines)
        self.assertIn('kvm_edge_cpu_percent{kind="host",name="This host",key="host"} 12.5', lines)
        self.assertIn('kvm_edge_memory_bytes{kind="host",name="This host",key="host"} 2048', lines)
        self.assertFalse(any(line.startswith("kvm_edge_disk_read_bytes_per_second") for line in lines))  # No sample: none.
        self.assertIn('kvm_edge_vm_state{name="web",uuid="u1",state="running"} 1', lines)
        self.assertIn('kvm_edge_vm_state{name="web",uuid="u1",state="paused"} 0', lines)
        self.assertIn("kvm_edge_alerts_firing 1", lines)
        self.assertIn('kvm_edge_health_check{id="agent",area="KVM Edge",status="problem"} 1', lines)
        self.assertIn('kvm_edge_schedule_last_ok{id="abc",name="Start VM web"} 0', lines)
        self.assertIn("kvm_edge_unapplied_changes 1", lines)
        self.assertIn('kvm_edge_source_error{source="agent",error="down"} 1', lines)
        self.assertEqual(sum(line == "# TYPE kvm_edge_vm_state gauge" for line in lines), 1)
        self.assertEqual(exporter.labels(name='we"ird\\name\nx'), '{name="we\\"ird\\\\name\\nx"}')
        for line in lines:
            self.assertRegex(line, r'^(# (HELP|TYPE) kvm_edge_\w+ .+|kvm_edge_\w+(\{.*\})? -?[0-9.e+]+)$')

    def test_the_token(self):
        with tempfile.TemporaryDirectory() as directory:
            tokens = MetricsToken(Path(directory) / "metrics-token.json")
            self.assertFalse(tokens.allows("Bearer anything"))
            token = tokens.create()
            self.assertTrue(token.startswith(exporter.TOKEN_PREFIX))
            self.assertNotIn(token, (Path(directory) / "metrics-token.json").read_text())
            self.assertEqual(oct((Path(directory) / "metrics-token.json").stat().st_mode & 0o777), "0o600")
            self.assertTrue(tokens.allows(f"Bearer {token}"))
            self.assertFalse(tokens.allows(token))
            self.assertFalse(tokens.allows(f"Bearer {token}x"))
            again = tokens.create()
            self.assertFalse(tokens.allows(f"Bearer {token}"))
            tokens.revoke()
            self.assertFalse(tokens.allows(f"Bearer {again}"))
            self.assertEqual(tokens.state(), {"set": False, "createdAt": None})


class ScrapeTests(unittest.TestCase):
    # The sign-in tests' server and helpers, without their tests.
    borrowed = test_app_auth.AuthAppTests
    setUp, tearDown, call = borrowed.setUp, borrowed.tearDown, borrowed.call
    create_account, sign_in, code = borrowed.create_account, borrowed.sign_in, borrowed.code

    def test_a_scraper_token_opens_metrics_and_nothing_else(self):
        self.create_account()
        self.sign_in()
        status, made = self.call("POST", "/api/metrics/token", {"action": "create"})
        self.assertEqual((status, made["set"]), (200, True))
        status, text = self.call("GET", "/metrics")
        self.assertEqual(status, 200)
        self.assertIn(b"kvm_edge_up", text)
        bearer = {"Authorization": f"Bearer {made['token']}"}
        self.assertEqual(self.call("GET", "/metrics", cookie=False, headers=bearer)[0], 200)
        self.assertEqual(self.call("GET", "/api/config", cookie=False, headers=bearer)[0], 401)
        self.assertEqual(self.call("GET", "/api/metrics", cookie=False, headers=bearer)[0], 401)
        self.assertEqual(self.call("GET", "/metrics", cookie=False)[0], 401)
        self.assertEqual(self.call("GET", "/metrics", cookie=False, headers={"Authorization": "Bearer nope"})[0], 401)
        self.assertEqual(self.call("POST", "/api/metrics/token", {"action": "revoke"})[1]["set"], False)
        self.assertEqual(self.call("GET", "/metrics", cookie=False, headers=bearer)[0], 401)
        events = [json.loads(line) for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]
        tokens = [event for event in events if event["action"] == "metrics.token"]
        self.assertEqual([event["details"]["action"] for event in tokens], ["create", "revoke"])
        self.assertNotIn(made["token"], json.dumps(events))


if __name__ == "__main__":
    unittest.main()
