"""The audit log: what it records, what it never records, and how it's read back."""

import csv
import grp
from http.client import HTTPConnection
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import app
from kvmedge import audit as auditing, auth
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.audit import Audit, AuditError
from kvmedge.store import Store
from kvmedge.tasks import Task, Tasks
from tests.fakes import FakeHost
from tests.test_agent import Clock
from tests.test_model import example_config

PASSWORD = "correct horse battery"
SECRET = "hunter2-do-not-log"
PEM_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2E\n-----END OPENSSH PRIVATE KEY-----"
USER = {"kind": "user", "name": "admin", "via": "remote", "address": "203.0.113.5", "session": "abc"}


class Folder(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.clock = Clock()


class RedactionTests(unittest.TestCase):
    def test_secret_looking_keys_are_redacted_wherever_they_are(self):
        cleaned = auditing.clean({"name": "web", "password": SECRET, "nested": {"apiToken": SECRET, "port": 22},
                                  "list": [{"passphrase": SECRET}], "env": "A=1", "compose": "services: {}",
                                  "privateKey": PEM_KEY, "alerts": {"smtp": {"user": "x"}}})
        self.assertEqual(cleaned, {"name": "web", "password": "[redacted]", "nested": {"apiToken": "[redacted]", "port": 22},
                                   "list": [{"passphrase": "[redacted]"}], "env": "[redacted]", "compose": "[redacted]",
                                   "privateKey": "[redacted]", "alerts": "[redacted]"})

    def test_strings_lose_private_keys_url_credentials_and_queries(self):
        self.assertEqual(auditing.scrub(f"key: {PEM_KEY} done"), "key: [redacted] done")
        self.assertEqual(auditing.scrub("https://me:pw@example.com/a.iso?token=abc#x"),
                         "https://[redacted]@example.com/a.iso?[redacted]#x")
        self.assertEqual(auditing.scrub("ftp://example.com/plain.iso"), "ftp://example.com/plain.iso")
        self.assertEqual(len(auditing.scrub("x" * 5000)), auditing.TEXT)

    def test_values_are_bounded(self):
        cleaned = auditing.clean({"deep": {"a": {"b": {"c": {"d": {"e": 1}}}}}, "many": list(range(500)), "obj": object()})
        self.assertEqual(cleaned["deep"]["a"]["b"]["c"], {"d": "[redacted]"})
        self.assertEqual(len(cleaned["many"]), auditing.LIST)
        self.assertIsInstance(cleaned["obj"], str)

    def test_an_actor_from_a_caller_is_checked(self):
        self.assertEqual(auditing.actor({"kind": "root", "name": "x"}), auditing.AGENT)
        self.assertEqual(auditing.actor("user"), auditing.AGENT)
        self.assertEqual(auditing.actor({"kind": "user", "name": "admin", "via": 7, "extra": "x"}),
                         {"kind": "user", "name": "admin", "via": None, "address": None, "session": None})


class LogTests(Folder):
    def test_events_are_appended_privately_and_read_back_newest_first(self):
        log = Audit(self.root / "state" / "audit.jsonl", clock=self.clock, host="kvm1")
        first = log.record("vm.power", "ok", USER, {"type": "vm", "id": "u1", "name": "web"}, details={"action": "start"})
        self.clock.value += 1
        second = log.record("vm.delete", "refused", USER, {"type": "vm", "id": "u1", "name": "web"}, error="It's running.",
                            status=409, request="r1")
        self.assertEqual(os.stat(log.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(log.path.parent).st_mode & 0o777, 0o700)
        self.assertEqual([event["id"] for event in log.search()], [second["id"], first["id"]])
        self.assertEqual(second["host"], "kvm1")
        self.assertEqual(second["at"], "1970-01-01T00:16:41.000000Z")
        self.assertEqual((second["outcome"], second["status"], second["error"], second["request"]),
                         ("refused", 409, "It's running.", "r1"))
        self.assertEqual(log.record("x", "made-up")["outcome"], "failed")

    def test_the_log_rotates_so_it_stays_bounded(self):
        log = Audit(self.root / "audit.jsonl", clock=self.clock, max_bytes=2000)
        for number in range(40):
            self.clock.value += 1
            log.record("vm.power", "ok", USER, details={"n": number})
        self.assertLessEqual(log.path.stat().st_size, 2000)
        self.assertLessEqual(log.older().stat().st_size, 2000)
        kept = [event["details"]["n"] for event in log.search(limit=100)]
        self.assertEqual(kept, sorted(kept, reverse=True))
        self.assertEqual(kept[0], 39)
        self.assertGreater(len(kept), 5)
        self.assertLess(len(kept), 40)  # The oldest went with the rotated file before it.

    def test_damaged_lines_are_skipped(self):
        path = self.root / "audit.jsonl"
        log = Audit(path, clock=self.clock)
        log.record("vm.power", "ok", USER)
        with open(path, "a") as file:
            file.write("not json\n[1]\n{\"id\": 3}\n")
        log.record("vm.power", "ok", USER)
        self.assertEqual(len(log.search()), 2)

    def test_a_log_that_cant_be_written_is_reported_not_raised(self):
        blocker = self.root / "file"
        blocker.write_text("")
        messages = []
        log = Audit(blocker / "audit.jsonl", log=messages.append)
        self.assertEqual(log.record("vm.power", "ok", USER)["action"], "vm.power")
        self.assertIn("Couldn't add to the audit log", messages[0])

    def test_filters_and_pages(self):
        log = Audit(self.root / "audit.jsonl", clock=self.clock)
        events = []
        for number, (action, outcome, who) in enumerate([
                ("vm.power", "ok", USER), ("vm.delete", "refused", USER), ("task.backup", "done", None),
                ("pool.remove", "failed", {"kind": "local", "via": "local"}), ("vm.power", "ok", USER)]):
            self.clock.value = 86_400 * (number + 1)
            events.append(log.record(action, outcome, who, {"type": "vm", "id": f"u{number}", "name": f"vm{number}"}))
        ids = lambda found: [event["id"] for event in found]  # noqa: E731
        self.assertEqual(ids(log.search({"outcome": "ok"})), [events[4]["id"], events[0]["id"]])
        self.assertEqual(ids(log.search({"actor": "agent"})), [events[2]["id"]])
        self.assertEqual(ids(log.search({"actor": "ADMIN"})), ids(log.search({"actor": "user"})))
        self.assertEqual(ids(log.search({"q": "vm.power vm4"})), [events[4]["id"]])
        filters = auditing.check_filters({"since": "1970-01-03", "until": "1970-01-04T00:00:00Z"})
        self.assertEqual(ids(log.search(filters)), [events[2]["id"], events[1]["id"]])
        page = log.search(limit=2)
        self.assertEqual(ids(page), [events[4]["id"], events[3]["id"]])
        self.assertEqual(ids(log.search(before=auditing.cursor(page[-1]), limit=2)), [events[2]["id"], events[1]["id"]])

    def test_bad_filters_are_refused(self):
        for query in ({"outcome": "maybe"}, {"since": "yesterday"}, {"q": "x" * 201}, {"actor": 7}):
            with self.subTest(query=query), self.assertRaises(AuditError):
                auditing.check_filters(query)
        for cursor in ("nope", 7, "2026-01-01T00:00:00.000Z/xyz"):
            with self.subTest(cursor=cursor), self.assertRaises(AuditError):
                auditing.check_cursor(cursor)
        self.assertIsNone(auditing.check_cursor(""))


class TaskAuditTests(Folder):
    def test_a_task_keeps_who_started_it_and_its_end_is_recorded(self):
        log = Audit(self.root / "audit.jsonl", clock=self.clock)
        tasks = Tasks(self.root / "tasks.json", clock=self.clock, log=lambda _: None, audit=log)
        with tasks.acting(USER, "req1") as started:
            task = tasks.add(Task("Pull nginx", {"image:nginx": "exclusive"}, {"type": "image", "id": "nginx", "name": "nginx"}))
        self.assertEqual(started, [task.id])
        outside = tasks.add(Task("Pull redis"))
        self.assertEqual(outside.actor, auditing.AGENT)
        self.assertEqual((task.summary()["actor"], task.summary()["request"]), (USER, "req1"))
        tasks.finish(task, "failed", "The registry refused.")
        tasks.finish(task, "failed")  # Twice is once.
        self.clock.value += 1
        tasks.finish(outside, "cancelled", "Cancelled.")
        failed, cancelled = log.search()[::-1]
        self.assertEqual((failed["action"], failed["outcome"], failed["task"], failed["request"], failed["error"]),
                         ("task.task", "failed", task.id, "req1", "The registry refused."))
        self.assertEqual(failed["actor"], USER)
        self.assertEqual(failed["details"]["title"], "Pull nginx")
        self.assertEqual((cancelled["outcome"], cancelled["error"], cancelled["actor"]["kind"]), ("cancelled", None, "agent"))
        # Kept across a restart, with the task list.
        again = Tasks(self.root / "tasks.json", log=lambda _: None)
        self.assertEqual(again.list()["tasks"][-1]["actor"], USER)

    def test_tasks_a_restart_interrupted_are_recorded(self):
        (self.root / "tasks.json").write_text(json.dumps({"tasks": [
            {"id": "old", "kind": "backup", "title": "Back up web to NAS", "state": "running", "request": "req9",
             "actor": {"kind": "schedule", "name": "Nightly"}, "resource": {"type": "vm", "id": "u1", "name": "web"}}]}))
        log = Audit(self.root / "audit.jsonl", clock=self.clock)
        tasks = Tasks(self.root / "tasks.json", clock=self.clock, log=lambda _: None, audit=log)
        tasks.recovering("backup", lambda record: "Its schedule runs it again next time.")
        tasks.recover()
        [event] = log.search()
        self.assertEqual((event["action"], event["outcome"], event["task"], event["request"]),
                         ("task.backup", "interrupted", "old", "req9"))
        self.assertEqual(event["actor"]["name"], "Nightly")
        self.assertEqual(event["details"]["notes"], ["Its schedule runs it again next time."])


class AgentAuditTests(Folder):
    def make(self, confirm_seconds=60):
        store = Store(self.root / "ui")
        store.update({"revision": 0, "config": example_config()})
        agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), self.root / "ui", self.root / "agent" / "state.json",
                      confirm_seconds, clock=self.clock, tasks=Tasks(self.root / "agent" / "tasks.json", log=lambda _: None))
        self.addCleanup(agent.stop)
        return agent

    def test_a_request_says_who_asked_and_hears_which_tasks_it_started(self):
        agent = self.make()

        def pull(reference):
            agent.tasks.add(Task(f"Pull {reference}", {f"image:{reference}": "exclusive"}))
            return {"job": "x"}

        with mock.patch.object(agent, "docker_pull", pull):
            reply = agent.handle({"command": "docker-pull", "reference": "nginx",
                                  "context": {"actor": USER, "request": "req1"}})
            self.assertTrue(reply["ok"], reply)
            [task] = agent.tasks.active
            self.assertEqual(reply["taskIds"], [task.id])
            self.assertEqual((task.actor, task.request), (USER, "req1"))
            # Without a context, from an older UI or the command line: the agent's own.
            reply = agent.handle({"command": "docker-pull", "reference": "redis"})
            self.assertEqual(agent.tasks.active[-1].actor, auditing.AGENT)
        self.assertNotIn("taskIds", agent.handle({"command": "task-list"}))
        self.assertFalse(agent.handle({"command": "task-list", "context": "admin"})["ok"])

    def test_the_agent_lists_its_events(self):
        agent = self.make()
        agent.audit.record("task.pull", "done", USER)
        agent.audit.record("task.stack", "failed", USER)
        reply = agent.handle({"command": "audit-list", "filters": {"outcome": "done"}, "before": None, "limit": 10})
        self.assertEqual([event["action"] for event in reply["events"]], ["task.pull"])
        for bad in ({"filters": [], "before": None, "limit": 10}, {"filters": {}, "before": None, "limit": 0},
                    {"filters": {"outcome": "x"}, "before": None, "limit": 10},
                    {"filters": {}, "before": "x", "limit": 10}):
            with self.subTest(bad=bad):
                self.assertFalse(agent.handle({"command": "audit-list", **bad})["ok"])

    def test_rollbacks_the_agent_decides_on_are_recorded(self):
        agent = self.make(confirm_seconds=0.05)
        self.assertTrue(agent.handle({"command": "apply", "revision": 1})["ok"])
        deadline = time.time() + 5
        # The rollback clears the pending change, then records it: wait for the record.
        while not agent.audit.search() and time.time() < deadline:
            time.sleep(0.02)
        [event] = agent.audit.search()
        self.assertEqual((event["action"], event["outcome"], event["actor"]["kind"], event["resource"]["id"]),
                         ("config.rollback", "ok", "agent", "1"))
        self.assertEqual(event["details"]["reason"], "it wasn't confirmed in time")
        # Asked for through the UI, the UI records it instead.
        agent.handle({"command": "apply", "revision": 1})
        agent.handle({"command": "rollback"})
        self.assertEqual(len(agent.audit.search()), 1)


class Server(unittest.TestCase):
    """The UI with a real agent behind it."""

    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), self.root / "ui", self.root / "agent" / "state.json", 60,
                           tasks=Tasks(self.root / "agent" / "tasks.json", log=lambda _: None))
        self.agent_server = AgentServer(self.root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=self.agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, self.root / "ui", self.root / "agent.sock")
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        for patch in (mock.patch("kvmedge.discovery.host_facts", return_value={
                "available": False, "interfaces": [], "listening": [], "libvirt": {"networks": [], "domains": []}}),
                mock.patch.object(app.Handler, "log_message")):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.stop)
        self.cookie = None
        self.now = 1_000_000.0
        self.server.accounts.clock = lambda: self.now

    def stop(self):
        self.agent.stop()
        self.agent_server.shutdown()
        self.agent_server.server_close()
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None, host=None, raw=False):
        host = host or f"127.0.0.1:{self.port}"
        headers = {"Host": host}
        if self.cookie:
            headers["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            headers["Origin"] = f"https://{host}" if host == "kvm.example.com" else f"http://{host}"
        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        cookie = response.getheader("Set-Cookie")
        if cookie:
            value = cookie.split(";", 1)[0]
            self.cookie = None if value.endswith("=") else value
        self.request_id = response.getheader("X-Request-Id")
        if raw:
            return response.status, response, payload
        kind = response.getheader("Content-Type", "")
        return response.status, json.loads(payload) if kind.startswith("application/json") else payload

    def ui_events(self):
        return self.server.audit.search(limit=1000)

    def written(self):
        """Every byte of both audit logs."""
        return b"".join(path.read_bytes() for path in self.root.rglob("audit.jsonl*"))


class UiAuditTests(Server):
    def test_every_change_the_ui_answers_has_an_entry(self):
        paths = set(app.ACCOUNT_ACTIONS) | set(app.DNS_ACTIONS) | set(app.STORAGE_ACTIONS) | set(app.BACKUP_ACTIONS) \
            | set(app.DOCKER_ACTIONS) | set(app.ROUTER_ACTIONS) | set(app.AGENT_ACTIONS) \
            | {"/api/validate", "/api/vms/create", "/api/tasks/cancel", "/api/storage/upload", "/api/config"}
        self.assertEqual(paths - set(app.AUDITED), set())
        self.assertEqual(set(app.VM_ACTIONS) | {"console"}, set(app.VM_AUDITED))

    def test_a_change_through_the_local_address_is_from_the_local_address(self):
        saved = self.call("GET", "/api/config")[1]
        status, body = self.call("PUT", "/api/config", {"revision": saved["revision"], "config": saved["config"]})
        self.assertEqual(status, 200, body)
        [event] = self.ui_events()
        self.assertEqual(event["actor"], {"kind": "local", "name": None, "via": "local", "address": None, "session": None})
        self.assertEqual((event["action"], event["outcome"], event["status"]), ("config.save", "ok", 200))
        self.assertEqual(event["resource"], {"type": "config", "id": str(body["revision"]), "name": None})
        self.assertEqual(event["details"], {"base": saved["revision"]})
        self.assertEqual(event["request"], self.request_id)

    def test_reads_and_checks_arent_recorded(self):
        self.call("GET", "/api/config")
        self.call("GET", "/api/tasks")
        self.call("POST", "/api/validate", {"config": example_config()})
        self.call("POST", "/api/backups/list", {"destination": "nas"})
        self.assertEqual(self.ui_events(), [])

    def test_refusals_and_failures_are_recorded_with_why(self):
        status, body = self.call("POST", "/api/storage/pools/remove", {"name": "isos"})
        self.assertNotEqual(status, 200)
        status, _ = self.call("POST", "/api/vms/11111111-2222-3333-4444-555555555555/power", {"action": "explode"})
        events = {event["action"]: event for event in self.ui_events()}
        removed = events["pool.remove"]
        self.assertIn(removed["outcome"], ("refused", "failed"))
        self.assertEqual(removed["error"], body["error"])
        self.assertEqual(removed["resource"], {"type": "pool", "id": "isos", "name": "isos"})
        power = events["vm.power"]
        self.assertEqual((power["resource"]["id"], power["details"]), ("11111111-2222-3333-4444-555555555555",
                                                                         {"action": "explode"}))
        # Another site's page asking: denied, and recorded.
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", "/api/docker/prune", body=b'{"what": "images"}', headers={
            "Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json", "Origin": "https://evil.example"})
        self.assertEqual(connection.getresponse().status, 403)
        connection.close()
        denied = [event for event in self.ui_events() if event["action"] == "docker.prune"]
        self.assertEqual([event["outcome"] for event in denied], ["denied"])

    def test_secrets_are_never_written(self):
        destination = {"id": "nas", "name": "NAS", "kind": "sftp", "host": "nas.lan", "port": 22, "user": "backup",
                       "password": SECRET, "privateKey": PEM_KEY, "path": "/backups", "hostKeys": []}
        requests = [
            ("/api/backups/passphrase", {"passphrase": SECRET, "current": SECRET}),
            ("/api/backups/destinations", {"destination": destination}),
            ("/api/backups/alerts", {"alerts": {"email": {"password": SECRET}, "webhook": f"https://x/{SECRET}"}}),
            ("/api/backups/restore", {"destination": "nas", "name": "web-1", "vmName": "", "pool": "default",
                                      "passphrase": SECRET, "replace": False}),
            ("/api/dns/provider", {"token": SECRET}),
            ("/api/docker/stack-save", {"name": "web", "compose": f"services:\n  db:\n    environment: [P={SECRET}]",
                                        "env": f"PASSWORD={SECRET}", "create": True}),
            ("/api/storage/download", {"pool": "isos", "url": f"https://me:{SECRET}@example.com/a.iso?token={SECRET}",
                                       "name": "a.iso", "sha256": None}),
            ("/api/session", {"username": "admin", "password": SECRET}),
            ("/api/account/password", {"password": SECRET, "newPassword": SECRET, "confirm": SECRET}),
            ("/api/account/totp/start", {"password": SECRET}),
            ("/api/account/recovery", {"password": SECRET}),
            ("/api/account/delete", {"password": SECRET}),
            ("/api/vms/11111111-2222-3333-4444-555555555555/snapshot-create", {"name": "s1", "description": SECRET}),
        ]
        for path, body in requests:
            self.call("POST", path, body)
        config = example_config()
        config["routes"][0]["basicAuth"] = {"username": "alice", "password": SECRET}
        saved = self.call("GET", "/api/config")[1]
        self.call("PUT", "/api/config", {"revision": saved["revision"], "config": config})
        self.assertEqual(len(self.ui_events()), len(requests) + 1)
        written = self.written()
        self.assertNotIn(SECRET.encode(), written)
        self.assertNotIn(b"PRIVATE KEY", written)
        download = next(event for event in self.ui_events() if event["action"] == "volume.download")
        self.assertEqual(download["details"]["url"], "https://[redacted]@example.com/a.iso?[redacted]")
        saved_destination = next(event for event in self.ui_events() if event["action"] == "backup.destination-save")
        self.assertEqual(saved_destination["resource"], {"type": "destination", "id": "nas", "name": "NAS"})
        self.assertEqual(saved_destination["details"], {"destination.kind": "sftp", "destination.host": "nas.lan"})

    def test_a_task_the_request_started_is_named_on_both_sides(self):
        agent = self.agent

        def pull(reference):
            agent.tasks.add(Task(f"Pull {reference}", {f"image:{reference}": "exclusive"},
                                 {"type": "image", "id": reference, "name": reference}))
            return {"job": "x"}

        with mock.patch.object(agent, "docker_pull", pull):
            status, body = self.call("POST", "/api/docker/pull", {"reference": "nginx"})
        self.assertEqual(status, 200, body)
        self.assertNotIn("taskIds", body)
        [task] = agent.tasks.active
        [event] = self.ui_events()
        self.assertEqual((event["action"], event["task"], event["request"]), ("image.pull", task.id, self.request_id))
        self.assertEqual(task.request, self.request_id)
        self.assertEqual(task.actor["kind"], "local")
        agent.tasks.finish(task, "done")
        # One list, from both logs, newest first.
        status, page = self.call("GET", "/api/audit")
        self.assertEqual(status, 200, page)
        self.assertTrue(page["agent"]["available"])
        self.assertEqual([item["action"] for item in page["events"]], ["task.task", "image.pull"])
        self.assertEqual(page["events"][0]["request"], event["request"])

    def test_pages_filters_and_an_agent_that_isnt_there(self):
        for number in range(5):
            self.server.audit.record("vm.power", "ok" if number % 2 else "refused", USER, details={"n": number})
            self.agent.audit.record("task.pull", "done", USER, details={"n": number})
        status, page = self.call("GET", "/api/audit?limit=4")
        self.assertEqual(len(page["events"]), 4)
        seen = page["events"]
        while page["next"]:
            status, page = self.call("GET", f"/api/audit?limit=4&before={page['next']}")
            self.assertEqual(status, 200, page)
            seen += page["events"]
        self.assertEqual(len(seen), 10)
        self.assertEqual(len({event["id"] for event in seen}), 10)
        status, page = self.call("GET", "/api/audit?outcome=refused")
        self.assertEqual([event["details"]["n"] for event in page["events"]], [4, 2, 0])
        for bad in ("outcome=maybe", "limit=0", "limit=5000", "before=nope", "since=soon", "format=xml"):
            with self.subTest(bad=bad):
                self.assertEqual(self.call("GET", f"/api/audit?{bad}")[0], 422)
        self.server.agent = app.AgentClient(self.root / "missing.sock")
        status, page = self.call("GET", "/api/audit")
        self.assertEqual(len(page["events"]), 5)
        self.assertFalse(page["agent"]["available"])

    def test_exports_are_downloads_and_are_recorded(self):
        self.server.audit.record("vm.power", "refused", {"kind": "user", "name": "=cmd|' /C calc'!A0"},
                                 {"type": "vm", "id": "u1", "name": "+web"}, error="-It's running.")
        status, response, body = self.call("GET", "/api/audit?format=csv&outcome=refused", raw=True)
        self.assertEqual(status, 200)
        self.assertIn("attachment", response.getheader("Content-Disposition"))
        rows = list(csv.reader(io.StringIO(body.decode())))
        self.assertEqual(rows[0][:4], ["at", "host", "actor", "actor name"])
        self.assertEqual((rows[1][3], rows[1][10], rows[1][13]), ("'=cmd|' /C calc'!A0", "'+web", "'-It's running."))
        status, response, body = self.call("GET", "/api/audit?format=jsonl", raw=True)
        self.assertEqual(status, 200)
        self.assertEqual(response.getheader("Content-Type"), "application/x-ndjson")
        self.assertEqual(len(body.decode().splitlines()), 2)  # And the CSV export before it.
        exports = [event for event in self.ui_events() if event["action"] == "audit.export"]
        self.assertEqual([event["details"] for event in exports], [{"format": "jsonl"}, {"format": "csv", "outcome": "refused"}])
        self.call("GET", "/api/bundle")
        self.assertEqual(self.ui_events()[0]["action"], "config.export")


class SignInAuditTests(Server):
    def code(self):
        self.now += 30
        return auth.totp_code(self.secret, int(self.now // 30))

    def setUp(self):
        super().setUp()
        credentials = {"username": "admin", "password": PASSWORD, "confirm": PASSWORD}
        self.secret = self.call("POST", "/api/account/begin", credentials)[1]["secret"]
        status, body = self.call("POST", "/api/account", {**credentials, "secret": self.secret, "code": self.code()})
        self.assertEqual(status, 200, body)

    def test_signing_in_and_out(self):
        [created] = self.ui_events()
        self.assertEqual((created["action"], created["actor"]["kind"], created["actor"]["name"], created["details"]),
                         ("account.create", "user", "admin", {"username": "admin"}))
        self.call("POST", "/api/session/end", {})
        self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": "wrong guess"})[0], 401)
        self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD})[0], 200)
        self.assertEqual(self.call("POST", "/api/session/verify", {"code": self.code()})[0], 200)
        self.call("POST", "/api/docker/image-remove", {"image": "nginx"})
        events = self.ui_events()[::-1]
        self.assertEqual([(event["action"], event["outcome"], event["actor"]["kind"]) for event in events], [
            ("account.create", "ok", "user"), ("session.sign-out", "ok", "user"), ("session.sign-in", "denied", "visitor"),
            ("session.sign-in", "ok", "visitor"), ("session.second-factor", "ok", "user"),
            ("image.remove", events[-1]["outcome"], "user")])
        self.assertEqual(events[4]["details"], {"usedRecovery": False})
        self.assertEqual(events[-1]["actor"]["session"], events[4]["actor"]["session"])
        self.assertEqual(len(events[-1]["actor"]["session"]), 12)
        self.assertNotIn(self.cookie.split("=", 1)[1].encode(), self.written())

    def test_requests_without_a_session_and_throttled_guesses_arent_recorded(self):
        self.call("POST", "/api/session/end", {})
        before = len(self.ui_events())
        self.assertEqual(self.call("POST", "/api/docker/prune", {"what": "images"})[0], 401)
        for _ in range(5):
            self.call("POST", "/api/session", {"username": "admin", "password": "wrong guess"})
        self.assertEqual(len(self.ui_events()), before + 5)
        for _ in range(5):
            self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": "wrong guess"})[0], 429)
        self.assertEqual(len(self.ui_events()), before + 5)


if __name__ == "__main__":
    unittest.main()


class ActionAndResourceFilters(unittest.TestCase):
    def test_by_action_family_and_by_resource(self):
        from kvmedge import audit
        power = {"action": "vm.power", "resource": {"type": "vm", "id": "6f1c", "name": "web"}, "actor": {}}
        stack = {"action": "stack.save", "resource": {"type": "stack", "id": "web", "name": None}, "actor": {}}
        vmish = {"action": "vmx.thing", "resource": None, "actor": {}}
        events = [power, stack, vmish]

        def found(**filters):
            checked = audit.check_filters(filters)
            return [event["action"] for event in events if audit.matches(event, checked)]

        self.assertEqual(found(action="vm"), ["vm.power"])
        self.assertEqual(found(action="vm."), ["vm.power"])
        self.assertEqual(found(action="VM.Power"), ["vm.power"])
        self.assertEqual(found(action="vm.pow"), [])
        self.assertEqual(found(resource="web"), ["vm.power", "stack.save"])
        self.assertEqual(found(resource="stack"), ["stack.save"])
        self.assertEqual(found(resource="we"), [])
        self.assertEqual(found(action="vm", resource="web"), ["vm.power"])
