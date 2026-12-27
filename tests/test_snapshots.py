"""VM snapshots: which kind a VM gets, taking, reverting, and deleting them, and the endpoints."""

import grp
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

import app
from kvmedge import snapshots, vms
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.machines import Machines, VmError
from kvmedge.snapshots import Snapshots, method, parse_version
from tests.fakes import FakeHost, FakeLibvirt, domain_xml

WEB = "11111111-2222-3333-4444-555555555555"
WIN = "99999999-8888-7777-6666-555555555555"
QCOW = [("vda", "/pool/web.qcow2", "disk", "qcow2"), ("sda", "/isos/debian.iso", "cdrom", "raw")]


def root_of(xml):
    return ET.fromstring(xml)


class MethodTests(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(parse_version("Compiled against library: libvirt 12.0.0\nUsing library: libvirt 12.0.0\n"
                                       "Using API: QEMU 12.0.0\nRunning hypervisor: QEMU 9.2.0\n"
                                       "Running against daemon: 11.3.0\n"), (11, 3, 0))
        self.assertEqual(parse_version("Using library: libvirt 9.0.0\nUsing API: TEST 9.0.0\n"), (9, 0, 0))
        self.assertIsNone(parse_version(None))

    def test_bios_and_qcow2_disks_get_internal_snapshots(self):
        self.assertEqual(method(root_of(domain_xml("web", WEB, disks=QCOW)), (9, 0, 0)), ("internal", None))

    def test_uefi_or_raw_disks_need_external_snapshots_and_a_recent_libvirt(self):
        uefi = root_of(domain_xml("win", WIN, disks=[("sda", "/pool/win.qcow2", "disk", "qcow2")]).replace("<os>", "<os firmware='efi'>"))
        self.assertEqual(method(uefi, (10, 0, 0)), ("external", None))
        how, why = method(uefi, (9, 0, 0))
        self.assertIsNone(how)
        self.assertIn("because it boots with UEFI firmware, and libvirt 9.0.0 can't revert to those", why)
        raw = root_of(domain_xml("db", WEB, disks=[("vda", "/pool/db.img", "disk", "raw")]))
        self.assertEqual(method(raw, (11, 3, 0)), ("external", None))
        self.assertIn("aren't qcow2", method(raw, None)[1])

    def test_vms_without_disks_or_with_block_devices(self):
        self.assertEqual(method(root_of(domain_xml("empty", WEB, disks=[("sda", None, "cdrom", "raw")])), (11, 3, 0)),
                         (None, "empty has no disks to snapshot."))
        block = root_of(domain_xml("db", WEB, disks=[("vda", "/dev/vg/db", "disk", "raw")]).replace("type='file'", "type='block'"))
        self.assertIn("disks that aren't files", method(block, (11, 3, 0))[1])


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.memory = Path(self.handle.name) / "memory"
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, state="running", disks=QCOW)
        self.libvirt.add_volume("/pool/web.qcow2")
        self.libvirt.add("win", WIN, state="running", disks=[("sda", "/pool/win.qcow2", "disk", "qcow2")])
        for key in ("xml", "live"):
            self.libvirt.domains[WIN][key] = self.libvirt.domains[WIN][key].replace("<os>", "<os firmware='efi'>")
        self.libvirt.add_volume("/pool/win.qcow2")
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.snapshots = Snapshots(self.machines, memory_dir=self.memory, log=lambda _: None)

    def tearDown(self):
        self.handle.cleanup()

    def listing(self, uuid):
        return snapshots.read(uuid, self.libvirt.read)

    def last(self, name):
        return next(words for words in reversed(self.libvirt.commands) if words[0] == name)

    def test_internal_snapshot_of_a_running_vm(self):
        answer = self.snapshots.create(WEB, "before-upgrade", "Before the upgrade to 13")
        self.assertEqual((answer["snapshot"], answer["notes"]),
                         ({"name": "before-upgrade", "method": "internal", "memory": True}, []))
        self.assertEqual(self.last("snapshot-create-as"), ["snapshot-create-as", WEB, "--name", "before-upgrade", "--atomic",
                                                           "--description", "Before the upgrade to 13"])
        listing = self.listing(WEB)
        self.assertEqual((listing["method"], listing["reason"], listing["current"]), ("internal", None, "before-upgrade"))
        self.assertEqual(listing["snapshots"], [{
            "name": "before-upgrade", "description": "Before the upgrade to 13", "state": "running", "parent": None,
            "created": 1_766_000_000, "memory": True, "external": False}])

    def test_external_snapshot_of_a_running_uefi_vm_keeps_its_memory_outside_the_pools(self):
        answer = self.snapshots.create(WIN, "clean-install", "")
        self.assertEqual(answer["snapshot"]["method"], "external")
        self.assertIn("continues in a new file", answer["notes"][0])
        memory = self.memory / WIN / "clean-install.mem"
        self.assertEqual(self.last("snapshot-create-as"), [
            "snapshot-create-as", WIN, "--name", "clean-install", "--atomic", "--diskspec", "sda,snapshot=external",
            "--memspec", f"file={memory},snapshot=external"])
        self.assertEqual(oct(memory.parent.stat().st_mode & 0o777), "0o700")
        self.assertIn(["pool-refresh", "default"], self.libvirt.commands)
        self.assertEqual(self.libvirt.volumes["/pool/win.clean-install"]["backing"], "/pool/win.qcow2")
        listing = self.listing(WIN)
        self.assertEqual((listing["snapshots"][0]["external"], listing["snapshots"][0]["memory"]), (True, True))
        self.assertNotIn("memoryFile", listing["snapshots"][0])
        # Deleting it removes the memory file KVM Edge made, if libvirt left it.
        self.snapshots.delete(WIN, "clean-install")
        self.assertFalse(memory.exists())
        self.assertEqual(self.listing(WIN)["snapshots"], [])

    def test_external_snapshot_of_a_shut_off_vm_is_disk_only(self):
        self.libvirt.domains[WIN]["state"] = "shut off"
        self.snapshots.create(WIN, "offline", "")
        self.assertEqual(self.last("snapshot-create-as")[-1], "--disk-only")
        self.assertFalse((self.memory / WIN).exists())
        self.assertEqual(self.listing(WIN)["snapshots"][0]["state"], "disk-only")

    def test_cdroms_are_left_out_of_external_snapshots(self):
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["live"].replace("<os>", "<os firmware='efi'>")
        self.snapshots.create(WEB, "s1", "")
        command = self.last("snapshot-create-as")
        self.assertIn("vda,snapshot=external", command)
        self.assertIn("sda,snapshot=no", command)

    def test_what_is_refused(self):
        for name in ("", "-x", "a/b", "a b", "x" * 65, None):
            with self.assertRaisesRegex(VmError, "Name the snapshot"):
                self.snapshots.create(WEB, name, "")
        with self.assertRaisesRegex(VmError, "description"):
            self.snapshots.create(WEB, "s1", "bad\x1b[2J")
        with self.assertRaisesRegex(VmError, "description"):
            self.snapshots.create(WEB, "s1", "x" * 501)
        self.snapshots.create(WEB, "s1", "line one\nline two")
        with self.assertRaisesRegex(VmError, "already has a snapshot called s1"):
            self.snapshots.create(WEB, "s1", "")
        with self.assertRaisesRegex(VmError, "no snapshot called s2"):
            self.snapshots.revert(WEB, "s2")
        with self.assertRaisesRegex(VmError, "isn't a snapshot's name"):
            self.snapshots.delete(WEB, "../s1")
        self.libvirt.version = "9.0.0"
        with self.assertRaisesRegex(VmError, "libvirt 9.0.0 can't revert"):
            self.snapshots.create(WIN, "s1", "")
        self.libvirt.domains[WEB]["state"] = "in shutdown"
        with self.assertRaisesRegex(VmError, "Wait until"):
            self.snapshots.create(WEB, "s2", "")

    def test_revert_and_delete(self):
        self.snapshots.create(WEB, "s1", "")
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.snapshots.create(WEB, "s2", "")
        answer = self.snapshots.revert(WEB, "s1")
        self.assertEqual((answer["vm"]["state"], self.listing(WEB)["current"]), ("running", "s1"))
        self.snapshots.delete(WEB, "s1")
        listing = self.listing(WEB)
        self.assertEqual([(item["name"], item["parent"]) for item in listing["snapshots"]], [("s2", None)])
        self.libvirt.refuse["snapshot-revert"] = "revert requires force: target domain cpu is incompatible"
        with self.assertRaisesRegex(VmError, "Couldn't revert web to s2: revert requires force"):
            self.snapshots.revert(WEB, "s2")

    def test_reading_a_vm_that_doesnt_exist(self):
        self.assertIsNone(snapshots.read("00000000-0000-0000-0000-000000000000", self.libvirt.read))


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/pool/web.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/pool/web.qcow2")
        self.libvirt.add("win", WIN, disks=[("sda", "/pool/win.qcow2", "disk", "qcow2")])
        for key in ("xml", "live"):
            self.libvirt.domains[WIN][key] = self.libvirt.domains[WIN][key].replace("<os>", "<os firmware='efi'>")
        self.libvirt.add_volume("/pool/win.qcow2")
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60, machines=machines)
        self.agent.snapshots = Snapshots(machines, memory_dir=root / "memory", log=lambda _: None)
        self.memory = root / "memory"
        self.agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=self.agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "agent.sock")
        self.server.vms = vms.Reader(self.libvirt.read)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.quiet = mock.patch.object(app.Handler, "log_message")
        self.quiet.start()

    def tearDown(self):
        self.quiet.stop()
        self.agent.stop()
        self.agent_server.shutdown()
        self.agent_server.server_close()
        self.server.shutdown()
        self.server.server_close()
        self.handle.cleanup()

    def call(self, method, path, body=None):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        answer = json.loads(response.read())
        connection.close()
        return response.status, answer

    def reviewed(self, path, body):
        """A change that's previewed first, made with the confirmation the preview gave."""
        status, review = self.call("POST", "/api/preview", {"path": path, "payload": body})
        self.assertEqual(status, 200, review)
        if review["blockers"]:
            return None, review
        return self.call("POST", path, {**body, "confirm": review["confirm"]})

    def test_endpoints(self):
        status, answer = self.call("GET", f"/api/vms/{WEB}/snapshots")
        self.assertEqual((status, answer), (200, {"snapshots": [], "current": None, "method": "internal", "reason": None}))
        status, answer = self.call("POST", f"/api/vms/{WEB}/snapshot-create", {"name": "s1", "description": "first"})
        self.assertEqual((status, [item["name"] for item in answer["snapshots"]["snapshots"]], answer["vms"][0]["name"]),
                         (200, ["s1"], "web"))
        status, answer = self.call("POST", f"/api/vms/{WEB}/snapshot-create", {"name": "s1"})
        self.assertEqual((status, answer["error"]), (409, "web already has a snapshot called s1."))
        status, answer = self.reviewed(f"/api/vms/{WEB}/snapshot-revert", {"name": "s1"})
        self.assertEqual((status, answer["snapshots"]["current"]), (200, "s1"))
        status, answer = self.call("POST", f"/api/vms/{WEB}/snapshot-delete", {"name": "s1"})
        self.assertEqual((status, answer["snapshots"]["snapshots"]), (200, []))
        self.assertEqual(self.call("POST", f"/api/vms/{WEB}/snapshot-delete", {"name": "s1", "extra": 1})[0], 422)
        self.assertEqual(self.call("GET", "/api/vms/00000000-0000-0000-0000-000000000000/snapshots")[0], 404)

    def test_a_vm_with_external_snapshots_isnt_deleted_until_they_are(self):
        self.call("POST", f"/api/vms/{WIN}/snapshot-create", {"name": "s1"})
        status, review = self.reviewed(f"/api/vms/{WIN}/delete", {"disks": []})
        self.assertEqual((status, review["confirm"]), (None, None))
        self.assertIn("has snapshots kept in separate files (s1). Delete them first", review["blockers"][0])
        self.call("POST", f"/api/vms/{WIN}/snapshot-delete", {"name": "s1"})
        self.assertEqual(self.reviewed(f"/api/vms/{WIN}/delete", {"disks": []})[0], 200)
        # Internal snapshots go with the VM's disks, so they don't stop it being deleted.
        self.call("POST", f"/api/vms/{WEB}/snapshot-create", {"name": "s1"})
        status, review = self.call("POST", "/api/preview", {"path": f"/api/vms/{WEB}/delete", "payload": {"disks": ["vda"]}})
        self.assertIn({"effect": "delete", "text": "Snapshot s1"}, review["impact"]["changes"])
        self.assertEqual(self.call("POST", f"/api/vms/{WEB}/delete", {"disks": ["vda"], "confirm": review["confirm"]})[0], 200)


if __name__ == "__main__":
    unittest.main()
