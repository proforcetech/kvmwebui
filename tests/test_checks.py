"""Checks before an update (`kvm-edge check`), and the agent's maintenance and health."""

from collections import namedtuple
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from kvmedge import checks
from kvmedge.agent import Agent
from kvmedge.applier import Applier
from kvmedge.audit import Audit
from kvmedge.machines import Machines
from kvmedge.store import Store
from kvmedge.tasks import Task, TaskError, Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeHost, FakeLibvirt
from tests.test_model import example_config


Usage = namedtuple("Usage", "total used free")
GIB = 1024 ** 3


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Paths:
    """A host's KVM Edge directories, in a temporary one."""

    def __init__(self, test):
        handle = tempfile.TemporaryDirectory()
        test.addCleanup(handle.cleanup)
        root = Path(handle.name)
        self.paths = {key: root / key for key in ("prefix", "state", "agent", "config", "backups")}
        for key in ("prefix", "state", "agent", "config"):
            self.paths[key].mkdir()

    def write(self, key, name, data):
        path = self.paths[key] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        return path


def by_id(found):
    return {item["id"]: item for item in found}


class UpdateCheckTests(unittest.TestCase):
    def setUp(self):
        self.host = Paths(self)
        self.paths = self.host.paths

    def run_main(self, upgrading=True):
        out = []
        code = checks.main({key: str(path) for key, path in self.paths.items()}, upgrading, say=out.append)
        return code, "\n".join(out)

    def test_what_this_release_reads_is_checked(self):
        Store(self.paths["state"]).update({"revision": 0, "config": example_config()})
        Store(self.paths["state"]).update({"revision": 1, "config": example_config()})
        self.host.write("agent", "state.json", {"applied": {"revision": 2, "appliedAt": "x", "config": example_config()},
                                                "pending": None, "lastResult": None})
        self.host.write("agent", "backups.json", {"passphrase": "p", "destinations": {
            "d1": {"id": "d1", "kind": "local", "name": "Here", "path": "/srv/backups"}},
            "schedules": {"s1": {"id": "s1", "name": "Nightly", "destination": "d1"}}})
        self.host.write("agent", "tasks.json", {"tasks": [{"id": "t1", "state": "done"}]})
        self.host.write("agent", "stacks/web/compose.yaml", "services: {}\n")
        code, out = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("Configuration: Revision 2 reads, and is valid.", out)
        self.assertIn("Earlier revisions: 2 read.", out)
        self.assertIn("Applied revision: The applied revision (2) reads, and is valid.", out)
        self.assertIn("Backup settings: 1 destination and 1 schedule read.", out)
        self.assertIn("Stacks: 1 read.", out)
        self.assertTrue(out.endswith("Nothing stops installing it."))

    def test_a_configuration_this_release_cant_read_stops_the_install(self):
        config = example_config()
        config["network"]["fromANewerRelease"] = True  # As after installing an older release over a newer one's data.
        self.host.write("state", "config.json", {"revision": 4, "config": config})
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("PROBLEM  Configuration: This release can't read", out)
        self.assertIn("restore it from /var/backups/kvm-edge", out)
        self.assertTrue(out.endswith("Fix the problems above first. Nothing was changed."))
        # Problems come last, where they're seen.
        self.assertGreater(out.index("PROBLEM"), out.index("ok       Python"))

    def test_files_that_arent_what_kvm_edge_writes(self):
        cases = {
            "data-config": ("state", "config.json", "{not json"),
            "data-account": ("state", "auth.json", {"username": "admin"}),
            "data-agent": ("agent", "state.json", {"applied": {"revision": "two"}}),
            "data-backups": ("agent", "backups.json", {"destinations": {"d": {"id": "d", "kind": "tape"}}}),
            "data-tasks": ("agent", "tasks.json", {"tasks": "none"}),
        }
        for key, name, data in cases.values():
            self.host.write(key, name, data)
        found = by_id(checks.data_checks(self.paths))
        for id_ in cases:
            with self.subTest(id_):
                self.assertEqual(found[id_]["status"], "problem", found[id_])
        self.assertIn("isn't valid JSON", found["data-config"]["detail"])
        self.assertIn("a destination is of a kind this release doesn't know", found["data-backups"]["detail"])

    def test_the_account_file_reads_in_either_shape(self):
        password = {"scheme": "scrypt", "hash": "x"}
        one = {"username": "admin", "password": password, "totp": {"secret": "S", "lastStep": 1}}
        self.assertEqual(checks.read_account(one), "The account admin reads, with two-factor sign-in.")
        several = {"version": 2, "invites": [], "users": [{**one, "role": "owner"}, {**one, "username": "vera"}]}
        self.assertEqual(checks.read_account(several), "The accounts admin, vera read, with two-factor sign-in.")
        for broken in ({"users": []}, {"users": [{"username": "admin"}]}, {"users": "admin"}, []):
            with self.subTest(broken=broken), self.assertRaises(checks.Unreadable):
                checks.read_account(broken)

    def test_a_link_isnt_followed(self):
        secret = self.host.write("config", "elsewhere.json", {"revision": 1})
        os.symlink(secret, self.paths["state"] / "config.json")
        found = by_id(checks.data_checks(self.paths))["data-config"]
        self.assertEqual(found["status"], "problem")
        self.assertIn("can't be opened", found["detail"])

    def test_work_a_restart_interrupts_is_a_warning(self):
        self.host.write("agent", "state.json", {"applied": None, "lastResult": None, "pending": {
            "revision": 5, "appliedAt": "x", "config": example_config()}})
        self.host.write("agent", "tasks.json", {"tasks": [{"id": "t", "state": "running"}, {"id": "u", "state": "queued"}]})
        found = by_id(checks.data_checks(self.paths))
        self.assertEqual(found["data-agent"]["status"], "warning")
        self.assertIn("Revision 5 is waiting for confirmation", found["data-agent"]["detail"])
        self.assertEqual(found["data-tasks"]["status"], "warning")
        self.assertIn("2 tasks are unfinished", found["data-tasks"]["detail"])

    def test_an_old_revision_this_release_cant_read_is_only_a_warning(self):
        Store(self.paths["state"]).update({"revision": 0, "config": example_config()})
        self.host.write("state", "revisions/00000007.json", {"revision": 7, "config": {"bad": True}, "savedAt": None})
        found = by_id(checks.data_checks(self.paths))["data-revisions"]
        self.assertEqual(found["status"], "warning")
        self.assertIn("can't restore revision 7. The other 1 read.", found["detail"])
        self.assertEqual(self.run_main()[0], 0)

    def test_a_fresh_install_checks_only_the_host(self):
        self.host.write("state", "config.json", "{not json")
        code, out = self.run_main(upgrading=False)
        self.assertEqual(code, 0)
        self.assertNotIn("Configuration", out)
        self.assertNotIn("back up the state", out)

    def test_an_old_python_stops_the_install(self):
        with mock.patch.object(checks, "MIN_PYTHON", (99, 0)):
            code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("older than the 99.0 this release needs", out)

    def test_the_disks_need_room(self):
        def usage(free):
            return mock.patch.object(checks.shutil, "disk_usage", return_value=Usage(100 * GIB, 0, free))
        with usage(10 * 1024 ** 2):
            code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("PROBLEM  Room for the release: Only 10 MiB free", out)
        with usage(300 * 1024 ** 2):
            code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("warning  Room for the UI's records: Only 300 MiB free", out)

    def test_where_disks_go_is_judged_by_share_and_amount(self):
        cases = [(500 * GIB, 400 * GIB, "ok"), (500 * GIB, 30 * GIB, "warning"), (500 * GIB, 10 * GIB, "problem"),
                 (2000 * GIB, 60 * GIB, "ok"),  # Plenty, though a small share.
                 (8 * GIB, 0.5 * GIB, "problem")]
        for total, free, status in cases:
            with self.subTest(total=total, free=free), \
                    mock.patch.object(checks.shutil, "disk_usage", return_value=Usage(total, 0, free)):
                self.assertEqual(checks.data_space("x", "Pool", "/srv/vms")["status"], status)

    def test_the_command_reads_the_releases_own_code(self):
        from kvmedge import updater
        with mock.patch.object(checks, "main", return_value=0) as main:
            self.assertEqual(updater.main(["check"]), 0)
        main.assert_called_once_with()


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        Store(self.root / "ui").update({"revision": 0, "config": example_config()})
        self.clock = Clock()
        self.libvirt = FakeLibvirt()
        self.pool = self.root / "vms"
        self.pool.mkdir()
        self.libvirt.pools = {
            "vms": {"path": str(self.pool), "type": "dir", "active": True, "autostart": True},
            "lvm": {"path": "/dev/vg0", "type": "logical", "active": True, "autostart": True},
            "off": {"path": "/srv/off", "type": "dir", "active": False, "autostart": False},
        }
        self.tasks = Tasks(self.root / "agent" / "tasks.json", clock=self.clock, log=lambda _: None)
        self.audit = Audit(self.root / "agent" / "audit.jsonl", clock=self.clock)
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), self.root / "ui", self.root / "agent" / "state.json", 60,
                           clock=self.clock, machines=machines, tasks=self.tasks, audit=self.audit,
                           storage=Storage(self.libvirt.run, self.root / "uploads", log=lambda _: None))
        self.addCleanup(self.agent.stop)

    def ask(self, command, **arguments):
        context = {"actor": {"kind": "local", "name": "kvm-edge command", "via": "command line"}}
        return self.agent.handle({"command": command, **arguments, "context": context})

    def test_new_tasks_and_applies_wait_while_running_ones_finish(self):
        running = self.tasks.add(Task("Back up web1"))
        reply = self.ask("maintenance", on=True, reason="KVM Edge is about to update.", minutes=30)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["busy"], ["Back up web1"])
        self.assertEqual(reply["maintenance"]["reason"], "KVM Edge is about to update.")
        with self.assertRaisesRegex(TaskError, "KVM Edge is about to update. New tasks can start once that's done."):
            self.tasks.add(Task("Pull nginx"))
        refused = self.agent.handle({"command": "apply", "revision": 1})
        self.assertFalse(refused["ok"])
        self.assertIn("Apply once that's done", refused["error"])
        self.assertEqual(self.agent.handle({"command": "status"})["maintenance"]["until"], "2027-01-15T08:30:00Z")
        self.tasks.finish(running, "done")  # What was under way still finishes.
        self.assertEqual(self.ask("maintenance", on=False, reason=None, minutes=None)["maintenance"], None)
        self.tasks.add(Task("Pull nginx"))

    def test_maintenance_ends_by_itself(self):
        self.ask("maintenance", on=True, reason="KVM Edge is about to restart.", minutes=1)
        self.clock.now += 61
        self.assertIsNone(self.tasks.paused())
        self.tasks.add(Task("Pull nginx"))

    def test_scheduled_backups_wait_and_run_after(self):
        backups = self.agent.backups
        backups.data["destinations"]["d"] = {"id": "d", "kind": "local", "name": "Here", "path": str(self.root)}
        backups.data["schedules"]["s"] = {"id": "s", "name": "Nightly", "destination": "d", "all": True, "vms": [],
                                          "frequency": "daily", "time": "00:00", "weekday": 0, "keep": 3}
        self.ask("maintenance", on=True, reason="KVM Edge is about to update.", minutes=30)
        backups.due()
        self.assertEqual(backups.data["lastRuns"], {})  # Not counted as run: it runs once maintenance is over.
        self.ask("maintenance", on=False, reason=None, minutes=None)
        backups.due()
        self.assertIn("s", backups.data["lastRuns"])

    def test_who_started_and_ended_it_is_recorded(self):
        self.ask("maintenance", on=True, reason="KVM Edge is about to update.", minutes=30)
        self.ask("maintenance", on=True, reason="KVM Edge is about to update.", minutes=30)  # Extended: no new event.
        self.ask("maintenance", on=False, reason=None, minutes=None)
        events = [event for event in self.audit.events() if event["action"] == "agent.maintenance"]
        self.assertEqual([event["details"]["on"] for event in events], [True, False])
        self.assertEqual(events[0]["actor"]["kind"], "local")
        self.assertEqual(events[0]["actor"]["via"], "command line")
        self.assertEqual(events[0]["details"]["reason"], "KVM Edge is about to update.")

    def test_bad_requests(self):
        for arguments, message in [({"on": "yes", "reason": "r", "minutes": 5}, "true or false"),
                                   ({"on": True, "reason": "", "minutes": 5}, "Say why"),
                                   ({"on": True, "reason": "r", "minutes": 0}, "from 1 to 1440"),
                                   ({"on": True, "reason": "r", "minutes": True}, "from 1 to 1440")]:
            with self.subTest(arguments):
                reply = self.ask("maintenance", **arguments)
                self.assertFalse(reply["ok"])
                self.assertIn(message, reply["error"])

    def test_health_covers_kvm_edge_and_where_disks_and_backups_go(self):
        self.agent.backups.data["destinations"]["d"] = {"id": "d", "kind": "local", "name": "USB", "path": str(self.root)}
        reply = self.agent.handle({"command": "health"})
        self.assertTrue(reply["ok"], reply)
        found = by_id(reply["checks"])
        self.assertEqual(set(found), {"space-agent", "space-ui", "space-pool-vms", "space-backup-work-directory",
                                      "space-backup-destination-usb", "private-files"})  # Not LVM, nor a pool not running.
        self.assertEqual(found["space-pool-vms"]["label"], "Storage pool vms")
        self.assertIn(str(self.pool), found["space-pool-vms"]["detail"])
        self.assertIsNone(reply["maintenance"])
        self.assertEqual(reply["version"], (Path(checks.__file__).resolve().parent.parent / "VERSION").read_text().strip())

    def test_container_usage_without_docker(self):
        self.agent.docker.socket_path = str(self.root / "missing.sock")
        reply = self.agent.handle({"command": "container-usage"})
        self.assertTrue(reply["ok"], reply)
        self.assertFalse(reply["available"])
        self.assertEqual(reply["containers"], [])

    def test_sending_alerts(self):
        item = {"state": "firing", "title": "Disk space: The agent's records", "detail": "Low.", "since": None}
        reply = self.agent.handle({"command": "alert-send", "items": [item], "channels": None})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["results"], {})  # Nothing set up.
        for items, channels in (([], None), ([{**item, "state": "odd"}], None), ([item], ["pager"]), ([item], [])):
            with self.subTest(items=items, channels=channels):
                self.assertFalse(self.agent.handle({"command": "alert-send", "items": items, "channels": channels})["ok"])
        self.agent.backups.sent = [self.agent.backups.clock()] * 60
        reply = self.agent.handle({"command": "alert-send", "items": [item], "channels": None})
        self.assertIn("in an hour", reply["error"])

    def test_the_copies_of_kvm_edges_own_settings(self):
        copies = self.root / "copies"
        copies.mkdir()
        (copies / "kvm-edge-1.3.0-20261201120000.tar.gz").write_bytes(b"x" * 10)
        (copies / "kvm-edge-1.4.0-20261202120000-before-restore.tar.gz").write_bytes(b"x")
        (copies / "something-else.tar.gz").write_bytes(b"x")
        self.agent.own_paths["backups"] = copies
        reply = self.agent.handle({"command": "own-copies"})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual([(item["version"], item["why"], item["size"]) for item in reply["copies"]],
                         [("1.4.0", "before-restore", 1), ("1.3.0", "before-update", 10)])
        self.assertEqual(reply["copies"][1]["made"], "2026-12-01 12:00:00")
        self.assertIsNone(reply["lastExport"])
        self.agent.own_paths["agent"].mkdir(parents=True, exist_ok=True)
        (self.agent.own_paths["agent"] / "exports.json").write_text(json.dumps(
            {"last": {"when": "2026-12-28T10:00:00Z", "file": "/mnt/nas/x.kvmedge", "secrets": True, "size": 5,
                      "version": "1.4.0"}}))
        reply = self.agent.handle({"command": "own-copies"})
        self.assertEqual(reply["lastExport"]["file"], "/mnt/nas/x.kvmedge")
        self.assertTrue(reply["lastExport"]["secrets"])

    def test_health_without_libvirt_still_reports(self):
        with mock.patch.object(self.agent.storage, "virsh", side_effect=FileNotFoundError(2, "No such file", "virsh")):
            reply = self.agent.handle({"command": "health"})
        self.assertTrue(reply["ok"], reply)
        found = by_id(reply["checks"])
        self.assertEqual(found["space-pools"]["status"], "warning")
        self.assertIn("libvirt couldn't list them", found["space-pools"]["detail"])
        self.assertIn("space-agent", found)


if __name__ == "__main__":
    unittest.main()
