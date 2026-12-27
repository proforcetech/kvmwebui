"""The agent runs as root and takes requests from the UI's user. If the UI were taken over,
whoever has it could send the agent anything. Each command must then answer with an error,
never fail in a way it didn't foresee, and never reach the host with what it was sent."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from kvmedge.agent import COMMANDS, Agent
from kvmedge.previews import PREVIEWED
from kvmedge import backups as backups_module, volumes
from kvmedge.alerts import Alerts
from kvmedge.applier import Applier
from kvmedge.backups import Backups
from kvmedge.docker import Docker
from kvmedge.machines import Machines
from kvmedge.stacks import Stacks
from kvmedge.tasks import Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeHost, FakeLibvirt


HOSTILE = (None, -1, 1.5, "", "../../../etc/shadow", "/etc/shadow", "a\nb\0c", "x" * 5000, [], [None], {"a": 1},
           {"command": "status"}, 10 ** 30)
UUID = "11111111-2222-3333-4444-555555555555"
# Valid settings for the arguments that are objects. Each of their fields is then made hostile in turn,
# so the checks after the first one are reached too.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEj1X4y0d3BbJ5h7bWzW7S7wS8Yv0V8h1cTqKq3O2l6Y test"
DESTINATIONS = {
    "local": {"kind": "local", "name": "Here", "path": None},  # The test's directory.
    "sftp": {"kind": "sftp", "name": "NAS", "host": "backup.example.com", "port": 22, "user": "kvm", "path": "/backups",
             "hostKeys": [], "limitMbps": None},
    "ftp": {"kind": "ftp", "name": "FTP", "host": "ftp.example.com", "port": 21, "user": "kvm", "password": "secret",
            "path": "/backups", "tls": True, "verify": True},
    "s3": {"kind": "s3", "name": "S3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "b",
           "prefix": "", "accessKey": "AKIAEXAMPLEKEY12", "secretKey": "secret-key-1234", "addressing": "auto"},
}
SCHEDULE = {"name": "Nightly", "destination": None, "all": False, "vms": [UUID], "frequency": "weekly", "time": "02:00",
            "weekday": 1, "keep": 7, "fullEvery": 7}
EMAIL = {"host": "smtp.example.com", "port": 587, "security": "starttls", "user": "kvm", "password": "secret",
         "sender": "kvm@example.com", "to": "admin@example.com"}
WEBHOOK = {"format": "json", "url": "https://hooks.example.com/x"}
INSTALLS = {
    "cloud": {"kind": "cloud", "pool": "default", "name": "debian.qcow2", "user": "debian", "sshKeys": [KEY],
              "password": None},
    "iso": {"kind": "iso", "pool": "default", "name": "debian.iso", "guest": "linux"},
}
FILTERS = {"q": "web", "outcome": "ok", "actor": "user", "since": None, "until": None}


def objects(base, names=None):
    """base with each of its fields hostile in turn, and then all of them."""
    names = names or [name for name in base if name != "kind"]
    for value in HOSTILE:
        for name in names:
            yield {**base, name: value}
        yield {**base, **{name: value for name in names}}


def refuse(*_arguments, **_options):
    """Programs and the network aren't there in this test: as if the host refused."""
    raise PermissionError("not in this test")


class HostileRequestTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        root = self.root = Path(handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", UUID)
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        tasks = Tasks(log=lambda _: None)
        storage = Storage(self.libvirt.run, root / "uploads", opener=refuse, log=lambda _: None)
        alerts = Alerts(opener=refuse, smtp=refuse, smtp_ssl=refuse, sleep=lambda _: None)
        backups = Backups(machines, storage, root / "agent", log=lambda _: None, tools={}, popen=refuse, run=refuse,
                          start_threads=False, alerts=alerts, tasks=tasks)
        self.host = FakeHost()
        self.agent = Agent(Applier(self.host, "/nft", "/caddy"), root / "ui", root / "agent" / "state.json", 60,
                           machines=machines, storage=storage, backups=backups, tasks=tasks,
                           docker=Docker(root / "no-docker.sock", log=lambda _: None),
                           stacks=Stacks(root / "agent" / "stacks", log=lambda _: None, compose=(), popen=refuse,
                                         run=refuse))
        self.addCleanup(self.agent.stop)

    def answer(self, request):
        reply = self.agent.handle(request)  # An exception escaping here is what this test is for.
        self.assertIsInstance(reply, dict)
        json.dumps(reply)
        self.assertNotIn("_fd", reply)
        self.assertIsInstance(reply.get("ok"), bool, reply)
        if not reply["ok"]:
            self.assertIsInstance(reply.get("error"), str, reply)
        return reply

    def test_every_command_refuses_hostile_arguments(self):
        before = self.libvirt.domains[UUID]["xml"]
        for command, names in COMMANDS.items():
            if not names:
                continue
            for value in HOSTILE:
                # Each argument on its own, the others missing, and then all of them at once.
                cases = [{name: (value if name == varied else None) for name in names} for varied in names]
                cases.append({name: value for name in names})
                for arguments in cases:
                    with self.subTest(command=command, arguments=repr(arguments)[:120]):
                        self.answer({"command": command, **arguments})
        self.assertEqual(self.host.calls, [])
        self.assertEqual(list(self.libvirt.domains), [UUID])
        self.assertEqual(self.libvirt.domains[UUID]["xml"], before)

    def test_settings_inside_objects_are_checked_too(self):
        trees = mock.patch.object(backups_module, "SYSTEM_TREES", tuple(t for t in volumes.SYSTEM_TREES if t != "/tmp"))
        trees.start()
        self.addCleanup(trees.stop)
        here = {**DESTINATIONS["local"], "path": str(self.root)}
        saved = self.answer({"command": "backup-destination-save", "destination": here})
        self.assertTrue(saved["ok"], saved)
        requests = []
        for kind, base in {**DESTINATIONS, "local": here}.items():
            requests += [{"command": "backup-destination-save", "destination": item} for item in objects(base)]
        schedule = {**SCHEDULE, "destination": saved["id"]}
        requests += [{"command": "backup-schedule-save", "schedule": item} for item in objects(schedule)]
        requests += [{"command": "backup-alerts", "alerts": {"webhook": item, "email": None}} for item in objects(WEBHOOK)]
        requests += [{"command": "backup-alerts", "alerts": {"webhook": None, "email": item}} for item in objects(EMAIL)]
        requests += [{"command": "backup-alerts", "alerts": item}
                     for item in objects({"webhook": WEBHOOK, "email": EMAIL, "manual": True, "successes": False})]
        new_vm = {"command": "vm-create", "name": "t1", "vcpus": 1, "memoryMiB": 512, "firmware": "bios",
                  "disk": {"pool": "default", "sizeGiB": 1}, "network": "default", "mac": "52:54:00:00:00:01",
                  "autostart": False, "start": False}
        for base in INSTALLS.values():
            requests += [{**new_vm, "install": item} for item in objects(base)]
        requests += [{**new_vm, "install": INSTALLS["iso"], "disk": item} for item in objects(new_vm["disk"])]
        requests += [{"command": "audit-list", "filters": item, "before": None, "limit": 10} for item in objects(FILTERS)]
        for action in PREVIEWED:
            requests += [{"command": "preview", "action": action, "arguments": item}
                         for item in objects(dict.fromkeys(COMMANDS[action]))]
        for request in requests:
            with self.subTest(request=repr(request)[:160]):
                self.answer(request)
        self.assertEqual(self.host.calls, [])

    def test_requests_that_arent_commands(self):
        for request in (None, [], "status", 5, {}, {"command": None}, {"command": ["status"]}, {"command": "__init__"},
                        {"command": "handle"}, {"command": "status", "extra": 1}, {"command": "status", "context": []},
                        {"command": "status", "context": {"expect": 5}},
                        {"command": "vm-power", "uuid": UUID, "action": "start", "context": {"expect": "x" * 64}}):
            with self.subTest(request=request):
                self.assertFalse(self.answer(request)["ok"])


if __name__ == "__main__":
    unittest.main()
