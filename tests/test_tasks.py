"""Background tasks: one record of them all, kept across restarts, cleaned up after when a restart
interrupts them, holding what they use so nothing races them, and cancelled on request."""

import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from kvmedge import tasks as tasks_module
from kvmedge.backups import Backups
from kvmedge.docker import Docker, DockerError
from kvmedge.machines import VmError
from kvmedge.stacks import Stacks
from kvmedge.tasks import EXCLUSIVE, SHARED, Task, TaskError, Tasks
from kvmedge.volumes import Storage
from tests import test_backups, test_docker_engine
from tests.fakes import FakeLibvirt, Result
from tests.test_backups import OPENSSL, PASSPHRASE, WEB
from tests.test_storage import Opener, Response

Engine = test_docker_engine.Engine


def eventually(check, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.02)
    raise AssertionError("It didn't happen in time.")


class Folder(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.path = self.root / "agent" / "tasks.json"

    def saved(self):
        return json.loads(self.path.read_text())["tasks"]


class RegistryTests(Folder):
    def test_tasks_are_kept_running_and_finished_and_after_a_restart(self):
        registry = Tasks(self.path, log=lambda _: None)
        first = registry.add(Task("Pull nginx:1.27"))
        second = registry.add(Task("Back up web to NAS", state="queued"))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual([task["state"] for task in self.saved()], ["running", "queued"])
        registry.start(second)
        registry.finish(first, "done")
        registry.finish(second, "failed", "The destination is full.")
        listed = registry.list()["tasks"]
        self.assertEqual([(task["title"], task["state"], task["error"]) for task in listed],
                         [("Back up web to NAS", "failed", "The destination is full."), ("Pull nginx:1.27", "done", None)])
        self.assertTrue(all(task["finished"] for task in listed))
        self.assertEqual(Tasks(self.path).list()["tasks"], listed)

    def test_running_tasks_come_first_and_history_is_bounded(self):
        registry = Tasks(self.path)
        for number in range(tasks_module.HISTORY + 10):
            registry.finish(registry.add(Task(f"Task {number}")), "done")
        running = registry.add(Task("Still going"))
        self.assertEqual(len(registry.history), tasks_module.HISTORY)
        listed = registry.list()["tasks"]
        self.assertEqual(len(listed), tasks_module.SHOWN)
        self.assertEqual((listed[0]["id"], listed[1]["title"]), (running.id, f"Task {tasks_module.HISTORY + 9}"))
        self.assertEqual(len(Tasks(self.path).history), tasks_module.HISTORY)

    def test_a_damaged_file_starts_the_history_again(self):
        self.path.parent.mkdir()
        logged = []
        for text in ("not json", '{"tasks": "x"}', "[]"):
            self.path.write_text(text)
            self.assertEqual(Tasks(self.path, log=logged.append).list(), {"tasks": []})
        self.assertEqual(len(logged), 3)

    def test_recovery_data_isnt_listed(self):
        registry = Tasks(self.path)
        task = registry.add(Task("Download x.iso into pool isos"))
        registry.remember(task, partial="/var/lib/libvirt/images/.x.iso.kvm-edge-part")
        self.assertEqual(self.saved()[0]["recovery"], {"partial": "/var/lib/libvirt/images/.x.iso.kvm-edge-part"})
        self.assertNotIn("recovery", registry.list()["tasks"][0])


class LockTests(unittest.TestCase):
    def test_what_tasks_hold_keeps_others_out_until_they_finish(self):
        registry = Tasks()
        backup = registry.add(Task("Back up web to NAS", {"vm:web": SHARED}))
        registry.add(Task("Back up web to S3", {"vm:web": SHARED}))  # Sharing is fine.
        with self.assertRaisesRegex(VmError, "is being backed up"):
            registry.add(Task("Restore web over it", {"vm:web": EXCLUSIVE}), error=VmError, busy="web is being backed up.")
        with self.assertRaisesRegex(TaskError, r"^Back up web to NAS is using what this needs"):
            registry.add(Task("Restore web over it", {"vm:web": EXCLUSIVE}))
        with self.assertRaisesRegex(VmError, r"Can't delete the VM while a task uses it: Back up web to NAS \(running\)"):
            registry.check({"vm:web": EXCLUSIVE}, error=VmError, doing="delete the VM")
        registry.check({"vm:web": SHARED})  # Starting it doesn't disturb a backup.
        registry.check({"vm:db": EXCLUSIVE})
        for task in list(registry.active):
            registry.finish(task, "done")
        registry.add(Task("Restore web over it", {"vm:web": EXCLUSIVE}))
        self.assertIsNot(registry.holder({"vm:web": SHARED}), backup)


class CancelTests(unittest.TestCase):
    def test_only_unfinished_tasks_that_can_stop_are_cancelled(self):
        registry, asked = Tasks(), []
        task = registry.add(Task("Download x.iso"))
        with self.assertRaisesRegex(TaskError, "can't be cancelled"):
            registry.cancel(task.id)
        task.canceller = lambda item: (asked.append(item), item.cancelled.set())
        self.assertTrue(registry.list()["tasks"][0]["cancellable"])
        summary = registry.cancel(task.id)
        self.assertEqual((asked, summary["cancelling"], summary["cancellable"]), ([task], True, False))
        registry.cancel(task.id)  # Asking again changes nothing.
        self.assertEqual(len(asked), 1)
        registry.finish(task, "cancelled", "Cancelled.")
        with self.assertRaisesRegex(TaskError, "has finished"):
            registry.cancel(task.id)


class RecoveryTests(Folder):
    def left(self, *records):
        self.path.parent.mkdir(exist_ok=True)
        self.path.write_text(json.dumps({"tasks": list(records)}))

    def test_a_restart_marks_unfinished_tasks_interrupted_after_cleaning_up(self):
        self.left({"id": "a", "kind": "download", "title": "Download x.iso", "state": "running", "notes": [],
                   "recovery": {"partial": "/p"}},
                  {"id": "b", "kind": "backup", "title": "Back up web", "state": "queued", "notes": ["Earlier."]},
                  {"id": "c", "kind": "pull", "title": "Pull x", "state": "running"},
                  {"id": "d", "kind": "stack", "title": "Old", "state": "done", "finished": "2026-01-01T00:00:00Z"})
        seen, logged = [], []
        registry = Tasks(self.path, clock=lambda: 0, log=logged.append)
        registry.recovering("download", lambda record: seen.append(record["recovery"]) or "The part was removed.")
        registry.recovering("backup", lambda record: None)

        def broken(record):
            raise OSError("permission denied")

        registry.recovering("pull", broken)
        registry.recover()
        self.assertEqual(seen, [{"partial": "/p"}])
        listed = {task["id"]: task for task in registry.list()["tasks"]}
        self.assertEqual({key: task["state"] for key, task in listed.items()},
                         {"a": "interrupted", "b": "interrupted", "c": "interrupted", "d": "done"})
        self.assertEqual(listed["a"]["error"], "KVM Edge's agent stopped while it was running.")
        self.assertEqual(listed["b"]["error"], "KVM Edge's agent stopped while it was waiting.")
        self.assertEqual((listed["a"]["notes"], listed["b"]["notes"]), (["The part was removed."], ["Earlier."]))
        self.assertEqual(listed["c"]["notes"], ["Couldn't clean up after it: permission denied"])
        self.assertEqual(listed["a"]["finished"], "1970-01-01T00:00:00Z")
        self.assertEqual(len(logged), 3)
        # Cleaned up once: the next start finds nothing left.
        registry = Tasks(self.path)
        registry.recovering("download", lambda record: self.fail("cleaned up twice"))
        registry.recover()
        self.assertEqual(len(registry.list()["tasks"]), 4)


class StorageTaskTests(Folder):
    def setUp(self):
        super().setUp()
        self.pool = self.root / "isos"
        self.pool.mkdir()
        self.libvirt = FakeLibvirt()
        self.libvirt.pools["isos"] = {"path": str(self.pool), "type": "dir", "active": True, "autostart": True}
        self.registry = Tasks(self.path)
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        release = self.release

        class Slow(Response):
            def read(self, size=-1):
                release.wait(10)
                return super().read(size)

        opener = Opener(b"installer" * 100)
        opener.open = lambda request, timeout: Slow(opener.data)
        self.storage = Storage(self.libvirt.run, self.root / "uploads", opener=opener, log=lambda _: None,
                               tasks=self.registry)

    def test_a_download_holds_its_file_and_its_pool(self):
        job = self.storage.download("isos", "https://example.org/debian.iso", None, None)["job"]
        with self.assertRaisesRegex(VmError, "debian.iso is already on its way into isos"):
            self.storage.download("isos", "https://example.org/other/debian.iso", None, None)
        with self.assertRaisesRegex(VmError, "Can't remove pool isos while a task uses it: Download debian.iso into pool isos"):
            self.storage.pool_remove("isos")
        self.assertEqual(self.saved()[0]["recovery"], {"partial": str(self.pool / ".debian.iso.kvm-edge-part")})
        self.registry.cancel(job["id"])
        self.release.set()
        eventually(lambda: not self.registry.active)
        self.assertEqual(self.registry.list()["tasks"][0]["state"], "cancelled")
        self.assertEqual(os.listdir(self.pool), [])

    def test_after_a_restart_the_part_written_is_removed(self):
        partial = self.pool / ".debian.iso.kvm-edge-part"
        partial.write_bytes(b"half")
        record = {"kind": "download", "recovery": {"partial": str(partial)}}
        self.assertEqual(Storage.recover(record), "The part it had written was removed. Download it again.")
        self.assertFalse(partial.exists())
        self.assertEqual(Storage.recover({"kind": "upload", "recovery": {"partial": str(partial)}}), "Upload the file again.")
        # Only KVM Edge's partial files, and only plain files.
        keep = self.pool / "debian.iso"
        keep.write_bytes(b"whole")
        Storage.recover({"kind": "download", "recovery": {"partial": str(keep)}})
        os.symlink(keep, partial)
        Storage.recover({"kind": "download", "recovery": {"partial": str(partial)}})
        self.assertTrue(keep.exists())
        self.assertTrue(partial.is_symlink())


@unittest.skipUnless(OPENSSL, "needs openssl")
class BackupTaskTests(unittest.TestCase):
    setUp = test_backups.BackupTests.setUp
    ready = test_backups.BackupTests.ready
    drain = test_backups.BackupTests.drain

    def make(self):
        self.registry = Tasks(self.root / "agent" / "tasks.json", log=lambda _: None)
        return Backups(self.machines, self.storage, self.root / "agent", log=lambda _: None, tools=self.tools,
                       start_threads=False, tasks=self.registry)

    def restart(self, saved):
        """The agent starting again with the task file as it was when it stopped."""
        (self.root / "agent" / "tasks.json").write_text(saved)
        self.backups = self.make()
        self.registry.recovering("backup", self.backups.recover)
        self.registry.recovering("restore", self.backups.recover)
        self.registry.recover()
        return self.registry.list()["tasks"][0]

    def test_an_interrupted_live_backup_is_stopped_and_cleaned_up(self):
        destination = self.ready()
        self.libvirt.domains[WEB].update(state="running", agent=True)
        self.libvirt.domains[WEB]["checkpoints"] = {"kvm-edge-old": {}, "kvm-edge-new": {}}
        self.backups.data["chains"]["s:" + WEB] = {"checkpoint": "kvm-edge-old"}
        self.backups.run_now([WEB], destination)
        stopped = {}

        def crash(job, *rest):
            stopped["file"] = (self.root / "agent" / "tasks.json").read_text()
            raise VmError("stand-in for the agent dying here")

        with mock.patch.object(self.backups, "upload", side_effect=crash):
            self.drain()
        record = json.loads(stopped["file"])["tasks"][-1]
        self.assertEqual((record["state"], record["recovery"]["live"]), ("running", True))
        work = Path(record["recovery"]["work"])
        work.mkdir(parents=True)  # As the dead agent left it.
        (work / "vda.qcow2").write_bytes(b"copy")
        record["recovery"]["checkpoint"] = "kvm-edge-new"
        live = self.libvirt.run

        def still_copying(*command, **options):
            if "domjobinfo" in command and "--completed" not in command:
                return Result(0, "Job type:         Unbounded\nOperation:        Backup\n")
            return live(*command, **options)

        self.machines.run = still_copying
        task = self.restart(json.dumps({"tasks": [record]}))
        self.assertEqual(task["state"], "interrupted")
        self.assertIn("libvirt's copy of its disks was stopped.", task["notes"][0])
        self.assertIn(["domjobabort", WEB], self.libvirt.commands)
        self.assertFalse(work.exists())
        # The checkpoint no backup holds goes; the one the next incremental builds on stays.
        self.assertEqual(list(self.libvirt.domains[WEB]["checkpoints"]), ["kvm-edge-old"])
        history = self.backups.state()["history"][0]
        self.assertEqual((history["state"], history["vm"], history["destination"]), ("interrupted", "web", "NAS"))
        self.assertIn("Start it again.", history["notes"])

    def test_an_interrupted_restore_removes_only_files_no_vm_uses(self):
        destination = self.ready()
        self.backups.run_now([WEB], destination)
        [backup] = self.drain()
        self.backups.restore(destination, backup.name, "web-copy", "default", PASSPHRASE)
        stopped = {}

        def crash(*arguments):
            stopped["file"] = (self.root / "agent" / "tasks.json").read_text()
            raise VmError("stand-in for the agent dying here")

        with mock.patch.object(self.backups, "define", side_effect=crash):
            self.drain()
        record = json.loads(stopped["file"])["tasks"][-1]
        [written] = record["recovery"]["written"]
        self.assertEqual(Path(written).name, "web-copy-vda.qcow2")
        Path(written).write_bytes(b"half a disk")
        record["recovery"]["written"].append(str(self.disk))  # Used by web: kept, whatever the record says.
        task = self.restart(json.dumps({"tasks": [record]}))
        self.assertFalse(Path(written).exists())
        self.assertTrue(self.disk.exists())
        self.assertIn(f"were removed: {written}.", task["notes"][0])
        self.assertIn("Start the restore again.", task["notes"][0])

    def test_a_restore_over_a_vm_waits_for_its_backups_and_the_other_way_round(self):
        destination = self.ready()
        self.backups.run_now([WEB], destination)
        [done] = self.drain()
        self.backups.run_now([WEB], destination)  # Waiting.
        with self.assertRaisesRegex(VmError, "A backup or restore of web is waiting or running"):
            self.backups.restore(destination, done.name, "", "default", PASSPHRASE, replace=True)
        self.drain()
        self.backups.restore(destination, done.name, "", "default", PASSPHRASE, replace=True)
        with self.assertRaisesRegex(VmError, "web is being restored, so it can't be backed up now"):
            self.backups.run_now([WEB], destination)
        self.registry.cancel(self.registry.active[0].id)
        self.assertEqual(self.registry.list()["tasks"][0]["state"], "cancelled")
        self.assertEqual(self.backups.queue, [])


# `docker compose` that takes its time over `up`, as pulling images can.
SLOW_COMPOSE = f"""#!{sys.executable}
import signal, sys, time
argv = sys.argv[1:]
if argv[:3] == ["compose", "version", "--short"]:
    print("2.29.7"); sys.exit(0)
if argv[9] == "up":
    signal.signal(signal.SIGTERM, lambda *_: (print("Gracefully stopping...", flush=True), sys.exit(130)))
    print("Pulling web", flush=True)
    time.sleep(30)
sys.exit(0)
"""


class StackTaskTests(Folder):
    def test_a_stack_action_can_be_cancelled(self):
        docker = self.root / "docker"
        docker.write_text(SLOW_COMPOSE)
        docker.chmod(0o755)
        registry = Tasks(self.path)
        stacks = Stacks(self.root / "stacks", log=lambda _: None, docker=str(docker), tasks=registry)
        (self.root / "stacks" / "demo").mkdir(parents=True)
        (self.root / "stacks" / "demo" / "compose.yaml").write_text("services: {}\n")
        job = stacks.act("demo", "up")["job"]
        with self.assertRaisesRegex(DockerError, "demo is busy"):
            stacks.act("demo", "stop")
        eventually(lambda: registry.list()["tasks"][0]["phase"] == "Pulling web")
        self.assertEqual(registry.list()["tasks"][0]["title"], "Starting stack demo")
        registry.cancel(job["id"])
        eventually(lambda: not registry.active)
        finished = registry.list()["tasks"][0]
        self.assertEqual((finished["state"], finished["error"]), ("cancelled", "Cancelled."))
        self.assertEqual(stacks.describe_jobs()[0]["state"], "cancelled")
        self.assertIn("Gracefully stopping", stacks.describe_jobs()[0]["output"])


class PullTaskTests(test_docker_engine.EngineCase):
    def test_a_pull_can_be_cancelled(self):
        Engine.slow = threading.Event()
        self.addCleanup(Engine.slow.set)
        original = Engine.reply

        def slowly(handler, code, body=None, raw=None, chunks=None):
            if chunks is None or "/images/create" not in handler.path:
                return original(handler, code, body, raw, chunks)
            handler.send_response(code)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            try:
                while not Engine.slow.wait(0.05):  # Until the client goes, as Docker notices.
                    chunk = json.dumps({"status": "Downloading", "id": "l1",
                                        "progressDetail": {"current": 10, "total": 100}}).encode() + b"\r\n"
                    handler.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    handler.wfile.flush()
            except OSError:
                Engine.state["gone"] = True

        registry = Tasks()
        self.docker = Docker(str(self.path), log=lambda _: None, tasks=registry)
        with mock.patch.object(Engine, "reply", slowly):
            job = self.docker.pull("nginx:1.27")["job"]
            with self.assertRaisesRegex(DockerError, "already being pulled"):
                self.docker.pull("nginx:1.27")
            eventually(lambda: registry.list()["tasks"][0]["total"] == 100)
            registry.cancel(job["id"])
            eventually(lambda: not registry.active)
            eventually(lambda: Engine.state.get("gone"))
        finished = registry.list()["tasks"][0]
        self.assertEqual((finished["state"], finished["phase"]), ("cancelled", "Cancelled"))
        self.assertEqual(self.docker.describe_jobs()[0]["state"], "cancelled")


class AgentTaskTests(Folder):
    def make(self):
        from kvmedge.agent import Agent
        from kvmedge.applier import Applier
        from kvmedge.machines import Machines
        from tests.fakes import FakeHost
        from tests.test_agent import Clock

        libvirt = FakeLibvirt()
        agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), self.root / "ui", self.path.parent / "state.json",
                      clock=Clock(), machines=Machines(libvirt.run, log=lambda _: None),
                      tasks=Tasks(self.path, log=lambda _: None))
        self.addCleanup(agent.stop)
        return agent

    def test_the_agent_lists_cancels_and_recovers_tasks(self):
        partial = self.root / ".debian.iso.kvm-edge-part"
        partial.write_bytes(b"half")
        self.path.parent.mkdir()
        self.path.write_text(json.dumps({"tasks": [{"id": "old", "kind": "download", "title": "Download debian.iso into pool isos",
                                                    "state": "running", "recovery": {"partial": str(partial)}}]}))
        agent = self.make()
        agent.start()
        self.assertFalse(partial.exists())
        [listed] = agent.handle({"command": "task-list"})["tasks"]
        self.assertEqual((listed["state"], listed["notes"]),
                         ("interrupted", ["The part it had written was removed. Download it again."]))
        task = agent.tasks.add(Task("Pull nginx:1.27"))
        task.canceller = lambda item: item.cancelled.set()
        reply = agent.handle({"command": "task-cancel", "id": task.id})
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["task"]["cancelling"])
        self.assertEqual(reply["tasks"][0]["id"], task.id)
        for bad in ("missing", 7):
            self.assertFalse(agent.handle({"command": "task-cancel", "id": bad})["ok"])

    def test_vm_changes_wait_for_the_tasks_using_the_vm(self):
        agent = self.make()
        uuid = "11111111-2222-3333-4444-555555555555"
        backup = agent.tasks.add(Task("Back up web to NAS", {f"vm:{uuid}": SHARED}))
        refused = {"vm-delete": {"disks": []},
                   "vm-snapshot-create": {"name": "s", "description": "", "memory": None, "quiesce": None},
                   "vm-snapshot-revert": {"name": "s"}, "vm-snapshot-delete": {"name": "s"},
                   "vm-disk-add": {"pool": "default", "name": "d", "sizeGiB": 1},
                   "vm-disk-resize": {"target": "vda", "sizeGiB": 9}, "vm-disk-detach": {"target": "vdb"}}
        for command, arguments in refused.items():
            with self.subTest(command=command):
                reply = agent.handle({"command": command, "uuid": uuid, **arguments})
                self.assertIn("while a task uses it: Back up web to NAS (running)", reply.get("error", ""))
        # Starting or stopping it doesn't disturb a backup; libvirt answers for the VM, which isn't here.
        reply = agent.handle({"command": "vm-power", "uuid": uuid, "action": "start"})
        self.assertNotIn("task", reply.get("error", ""))
        agent.tasks.finish(backup, "done")
        agent.tasks.add(Task("Restore web over it from NAS", {f"vm:{uuid}": EXCLUSIVE}))
        reply = agent.handle({"command": "vm-power", "uuid": uuid, "action": "start"})
        self.assertIn("Can't start or stop the VM while a task uses it: Restore web over it", reply["error"])
        agent.tasks.add(Task("Restore web as web2 from NAS", {"vm-name:web2": EXCLUSIVE}))
        reply = agent.handle({"command": "vm-create", "name": "web2", "vcpus": 1, "memoryMiB": 512, "firmware": "bios",
                              "disk": None, "install": None, "network": None, "mac": None, "autostart": False,
                              "start": False})
        self.assertIn("Can't create a VM called web2 while a task uses it", reply["error"])


if __name__ == "__main__":
    unittest.main()
