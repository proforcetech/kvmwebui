"""kvm-edge status, start, stop and restart, against a fake systemctl and agent."""

import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from kvmedge import service, updater
from kvmedge.service import AGENT, FIREWALL, UI, Service, ServiceError


class FakeSystemd:
    def __init__(self, active=(AGENT, UI, FIREWALL), installed=True, fails=()):
        self.active, self.installed, self.fails, self.calls = set(active), installed, set(fails), []
        self.comes_up = True

    def __call__(self, command, **_):
        assert command[0] == "systemctl", command
        verb, units = command[1], [unit for unit in command[2:] if not unit.startswith("-")]
        if verb not in ("is-active", "cat"):
            self.calls.append((verb, *units))
        if verb == "is-active":
            code = 0 if units[0] in self.active else 3
        elif verb == "cat":
            code = 0 if self.installed else 1
        elif verb in self.fails:
            return subprocess.CompletedProcess(command, 1, "", "Access denied")
        else:
            code = 0
            if verb == "stop":
                self.active -= set(units)
            elif self.comes_up:
                self.active |= set(units)
        return subprocess.CompletedProcess(command, code, "", "")


class FakeAgent:
    def __init__(self):
        self.replies = {"status": {"ok": True, "pending": None}, "task-list": {"ok": True, "tasks": []},
                        "backup-state": {"backups": {"jobs": []}},
                        "storage-jobs": {"jobs": []}, "docker-state": {"docker": {"jobs": [], "stackJobs": []}},
                        "health": {"ok": True, "maintenance": None, "checks": []}}
        self.reachable = True
        self.maintenance = []  # The maintenance requests, in order.
        self.finishes_after = None  # Polls of task-list until the tasks listed have finished.

    def __call__(self, _path, command, timeout=10, arguments=None):
        if not self.reachable:
            raise PermissionError(13, "Permission denied")
        if command == "maintenance":
            self.maintenance.append(arguments)
            return self.replies.get("maintenance", {"ok": True, "maintenance": None})
        if command == "task-list" and self.finishes_after is not None:
            if self.finishes_after == 0:
                return {"ok": True, "tasks": []}
            self.finishes_after -= 1
        return self.replies[command]


class ServiceTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        (self.root / "VERSION").write_text("1.2.0\n")
        (self.root / "defaults").write_text("# The UI's port\nKVM_EDGE_PORT=9090\n")
        self.systemd, self.agent, self.out = FakeSystemd(), FakeAgent(), io.StringIO()
        self.now = [0.0]

    def make(self, euid=0, answers=True):
        def sleep(seconds):
            self.now[0] += seconds
        return Service(run=self.systemd, agent=self.root / "agent.sock", defaults=self.root / "defaults",
                       prefix=self.root, ask=self.agent, answers=lambda port: answers and UI in self.systemd.active,
                       sleep=sleep, clock=lambda: self.now[0], out=self.out, euid=lambda: euid)

    def test_stop_stops_the_ui_and_agent_but_not_the_firewall_rules(self):
        self.assertEqual(self.make().stop(), 0)
        self.assertEqual(self.systemd.calls, [("stop", UI, AGENT)])
        self.assertIn(FIREWALL, self.systemd.active)
        self.assertIn("VMs, containers, websites and port forwards carry on", self.out.getvalue())
        self.assertIn("sudo kvm-edge start", self.out.getvalue())
        self.systemd.calls.clear()
        self.assertEqual(self.make().stop(), 0)  # Already stopped.
        self.assertEqual(self.systemd.calls, [])
        self.assertIn("KVM Edge isn't running.", self.out.getvalue())

    def test_start_starts_everything_and_waits_for_the_ui(self):
        self.systemd.active = set()
        self.assertEqual(self.make().start(), 0)
        self.assertEqual(self.systemd.calls, [("start", FIREWALL, AGENT, UI)])
        self.assertIn("KVM Edge is running on 127.0.0.1:9090.", self.out.getvalue())
        self.assertEqual(self.make().start(), 0)
        self.assertIn("already running", self.out.getvalue())

    def test_a_start_that_doesnt_come_up_says_where_to_look(self):
        self.systemd.active, self.systemd.comes_up = set(), False
        with self.assertRaisesRegex(ServiceError, "didn't come up within 30 seconds of being started. Check: journalctl"):
            self.make().start()
        self.assertGreaterEqual(self.now[0], 30)
        self.systemd.active = {AGENT, UI}  # Running, but the UI never answers.
        with self.assertRaisesRegex(ServiceError, "of being restarted"):
            self.make(answers=False).restart()
        self.systemd.fails = {"start"}
        self.systemd.active = set()
        with self.assertRaisesRegex(ServiceError, "systemctl couldn't start KVM Edge: Access denied"):
            self.make().start()

    def test_restart_leaves_the_firewall_rules_in_place(self):
        self.assertEqual(self.make().restart(), 0)
        self.assertEqual(self.systemd.calls, [("restart", AGENT, UI)])

    def test_stopping_mid_task_is_refused_unless_forced(self):
        self.agent.replies.update({
            "status": {"ok": True, "pending": {"revision": 7, "secondsLeft": 80}},
            "task-list": {"ok": True, "tasks": [
                {"title": "Back up web1 to NAS", "state": "running"}, {"title": "Restore db over it from NAS", "state": "queued"},
                {"title": "Pull nginx:1.27", "state": "done"}]},
        })
        for verb in ("stop", "restart"):
            with self.subTest(verb=verb), self.assertRaises(ServiceError) as caught:
                getattr(self.make(), verb)()
            message = str(caught.exception)
            for expected in ("change 7, waiting to be confirmed (80s left)", "Back up web1 to NAS (running)",
                             "Restore db over it from NAS (waiting)", f"{verb} anyway with --force"):
                self.assertIn(expected, message)
            self.assertNotIn("nginx", message)
        self.assertEqual(self.make().stop(force=True), 0)
        self.assertIn("Interrupting: Back up web1 to NAS (running)", self.out.getvalue())

    def busy_agent(self, polls):
        self.agent.replies["task-list"] = {"ok": True, "tasks": [{"title": "Back up web1 to NAS", "state": "running"}]}
        self.agent.finishes_after = polls

    def test_waiting_holds_new_tasks_back_until_whats_under_way_finishes(self):
        self.busy_agent(3)
        self.assertEqual(self.make().restart(wait=30), 0)
        self.assertEqual(self.agent.maintenance,
                         [{"on": True, "reason": "KVM Edge is about to restart.", "minutes": 45}])
        self.assertEqual(self.systemd.calls, [("restart", AGENT, UI)])
        self.assertEqual(self.now[0], 3 * service.POLL_SECONDS)
        out = self.out.getvalue()
        self.assertEqual(out.count("Waiting (new tasks wait too) for:\n  - Back up web1 to NAS (running)\n"), 1)
        self.assertIn("Everything under way has finished.", out)

    def test_a_wait_that_runs_out_changes_nothing_and_lets_tasks_start_again(self):
        self.busy_agent(10 ** 6)
        with self.assertRaises(ServiceError) as caught:
            self.make().stop(wait=2)
        self.assertIn("After 2 minutes, these are still under way:\n  - Back up web1 to NAS (running)", str(caught.exception))
        self.assertIn("KVM Edge wasn't stopped, and takes on new tasks again", str(caught.exception))
        self.assertEqual(self.systemd.calls, [])
        self.assertEqual([item["on"] for item in self.agent.maintenance], [True, False])
        self.assertGreaterEqual(self.now[0], 120)

    def test_a_stop_that_fails_ends_maintenance(self):
        self.systemd.fails = ("stop",)
        with self.assertRaises(ServiceError):
            self.make().stop(wait=5)
        self.assertEqual([item["on"] for item in self.agent.maintenance], [True, False])

    def test_an_agent_without_maintenance_is_waited_for_all_the_same(self):
        self.busy_agent(1)
        self.agent.replies["maintenance"] = {"ok": False, "error": "Unknown command."}
        self.assertEqual(self.make().restart(wait=10), 0)
        self.assertIn("This agent can't hold new tasks back", self.out.getvalue())
        self.assertEqual(len(self.agent.maintenance), 1)  # Nothing to end.

    def test_forcing_doesnt_wait(self):
        self.busy_agent(10 ** 6)
        self.assertEqual(self.make().restart(force=True), 0)
        self.assertEqual(self.agent.maintenance, [])

    def test_an_older_agent_is_asked_for_each_kind_of_job(self):
        self.agent.replies.update({
            "task-list": {"ok": False, "error": "Unknown command."},
            "status": {"ok": True, "pending": {"revision": 7, "secondsLeft": 80}},
            "backup-state": {"backups": {"jobs": [{"kind": "backup", "vm": "web1", "state": "running"},
                                                  {"kind": "restore", "vm": "db", "state": "queued"},
                                                  {"kind": "backup", "vm": "old", "state": "done"}]}},
            "storage-jobs": {"jobs": [{"kind": "download", "name": "noble.img", "pool": "default", "state": "running"}]},
            "docker-state": {"docker": {"jobs": [{"reference": "nginx:1.27", "state": "running"}],
                                        "stackJobs": [{"stack": "site", "action": "up", "state": "running"}]}},
        })
        for verb in ("stop", "restart"):
            with self.subTest(verb=verb), self.assertRaises(ServiceError) as caught:
                getattr(self.make(), verb)()
            message = str(caught.exception)
            for expected in ("change 7, waiting to be confirmed (80s left). It's rolled back", "backup of web1 (running)",
                             "restore of db (queued)", "download of noble.img to pool default", "pull of nginx:1.27",
                             "stack site: up", f"{verb} anyway with --force"):
                self.assertIn(expected, message)
            self.assertNotIn("old", message)
        self.assertEqual(self.systemd.calls, [])
        self.assertEqual(self.make().stop(force=True), 0)
        self.assertIn("Interrupting: backup of web1 (running)", self.out.getvalue())
        self.assertEqual(self.systemd.calls, [("stop", UI, AGENT)])

    def test_an_agent_that_cant_be_asked_doesnt_block_a_stop(self):
        self.agent.reachable = False
        self.assertEqual(self.make().stop(), 0)

    def test_changing_the_services_needs_root_and_an_install(self):
        for verb in ("start", "stop", "restart"):
            with self.subTest(verb=verb), self.assertRaisesRegex(ServiceError, f"sudo kvm-edge {verb}"):
                getattr(self.make(euid=1000), verb)()
        self.systemd.installed = False
        with self.assertRaisesRegex(ServiceError, "aren't installed here"):
            self.make().stop()
        self.assertEqual(self.systemd.calls, [])

    def test_status(self):
        self.agent.replies["task-list"] = {"ok": True, "tasks": [{"title": "Back up web1 to NAS", "state": "running"}]}
        self.assertEqual(self.make().status(), 0)
        self.assertEqual(self.out.getvalue(), "KVM Edge 1.2.0\n"
                                              "  Web UI:    running, answering on 127.0.0.1:9090\n"
                                              "  Agent:     running\n"
                                              "  Firewall:  KVM Edge rules loaded\n"
                                              "  Working:   Back up web1 to NAS (running)\n"
                                              "  Health:    no problems found\n")
        self.out.truncate(0), self.out.seek(0)
        self.agent.replies["health"] = {"ok": True, "maintenance": {
            "reason": "KVM Edge is about to update.", "since": "2026-12-27T10:00:00Z", "until": "2026-12-27T11:15:00Z"},
            "checks": [{"status": "ok", "label": "The agent's records", "detail": "9 GiB free."},
                       {"status": "problem", "label": "Storage pool vms", "detail": "Only 400 MiB free of 100 GiB (0%)."}]}
        self.make().status()
        self.assertIn("  Paused:    KVM Edge is about to update. New tasks wait, until 2026-12-27T11:15:00Z at the latest.\n"
                      "  Health:    Problem: Storage pool vms: Only 400 MiB free of 100 GiB (0%).\n", self.out.getvalue())
        self.assertNotIn("records", self.out.getvalue())
        # Without root, the agent's socket can't be opened; the rest still shows.
        self.out.truncate(0), self.out.seek(0)
        self.agent.reachable = False
        self.assertEqual(self.make(euid=1000, answers=False).status(), 3)
        self.assertIn("running, but not answering on 127.0.0.1:9090", self.out.getvalue())
        self.assertIn("(run as root to see what the agent is doing and how it is)", self.out.getvalue())
        self.out.truncate(0), self.out.seek(0)
        self.systemd.active = {FIREWALL}
        self.assertEqual(self.make().status(), 3)
        self.assertIn("  Web UI:    stopped\n  Agent:     stopped\n", self.out.getvalue())
        self.assertIn("Start it with: sudo kvm-edge start", self.out.getvalue())

    def test_the_port_comes_from_the_installers_defaults(self):
        self.assertEqual(service.read_port(self.root / "defaults"), 9090)
        (self.root / "defaults").write_text('KVM_EDGE_PORT="8181"\n')
        self.assertEqual(service.read_port(self.root / "defaults"), 8181)
        (self.root / "defaults").write_text("KVM_EDGE_PORT=eighty\n")
        self.assertEqual(service.read_port(self.root / "defaults"), 8080)
        self.assertEqual(service.read_port(self.root / "missing"), 8080)

    def test_the_command(self):
        self.assertEqual(updater.main(["stop"], service=self.make()), 0)
        self.assertEqual(self.systemd.calls, [("stop", UI, AGENT)])
        self.agent.replies["status"] = {"ok": True, "pending": {"revision": 3, "secondsLeft": 5}}
        self.systemd.active = {AGENT, UI, FIREWALL}
        with mock.patch("sys.stderr", io.StringIO()) as errors:
            self.assertEqual(updater.main(["restart"], service=self.make()), 1)
        self.assertIn("Error: Restarting KVM Edge now would interrupt:", errors.getvalue())
        self.assertEqual(updater.main(["restart", "--force"], service=self.make()), 0)
        self.agent.replies["status"] = {"ok": True, "pending": None}
        self.assertEqual(updater.main(["restart", "--wait"], service=self.make()), 0)
        self.assertEqual(self.agent.maintenance[-1]["minutes"], service.WAIT_MINUTES + 15)
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            updater.main(["restart", "--wait", "5", "--force"], service=self.make())
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            updater.main(["stop", "--wait", "0"], service=self.make())
        self.assertEqual(updater.main(["status"], service=self.make()), 0)


class AgentSocketTests(unittest.TestCase):
    def test_a_request_is_a_line_of_json_each_way(self):
        import json
        import socket
        import threading
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "agent.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            server.listen(2)
            seen = []

            def serve():
                for _ in range(2):
                    connection, _ = server.accept()
                    with connection:
                        seen.append(json.loads(connection.makefile().readline()))
                        connection.sendall(b'{"ok": true, "pending": null}\n')
            thread = threading.Thread(target=serve)
            thread.start()
            self.assertEqual(service.ask_agent(path, "status"), {"ok": True, "pending": None})
            service.ask_agent(path, "maintenance", arguments={"on": False, "reason": None, "minutes": None})
            thread.join()
            server.close()
            # A change says who asked, for the agent's audit log.
            self.assertEqual(seen, [{"command": "status"},
                                    {"command": "maintenance", "on": False, "reason": None, "minutes": None,
                                     "context": {"actor": service.ACTOR}}])


if __name__ == "__main__":
    unittest.main()
