"""A VM's other devices: each kind added, changed and removed in its saved definition, with the
checks that keep the definition one libvirt accepts and the host safe."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

from kvmedge import vmdevices
from kvmedge.machines import Machines, VmError
from tests.fakes import FakeLibvirt, domain_xml

WEB = "11111111-2222-3333-4444-555555555555"
DEVICES = ("<controller type='usb' index='0' model='ich9-ehci1'/><controller type='usb' index='0' model='ich9-uhci1'/>"
           "<input type='tablet' bus='usb'/><input type='mouse' bus='ps2'/>"
           "<video><model type='qxl' ram='65536' vram='65536' heads='1' primary='yes'/></video>"
           "<serial type='pty'><target port='0'/></serial><console type='pty'><target type='serial' port='0'/></console>")


def definition(extra=DEVICES, machine="pc-q35-9.2"):
    root = ET.fromstring(domain_xml("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")]))
    root.find("os/type").set("machine", machine)
    for element in ET.fromstring(f"<devices>{extra}</devices>"):
        root.find("devices").append(element)
    return root


class EditTests(unittest.TestCase):
    def setUp(self):
        self.root = definition()
        self.facts = {"tpm": True, "virtiofsd": True, "pools": [], "running": False}

    def edit(self, kind, action, settings=None, **facts):
        return vmdevices.edit(self.root, kind, action, settings or {}, {**self.facts, **facts})

    def refused(self, message, kind, action, settings=None, **facts):
        with self.assertRaisesRegex(VmError, message):
            self.edit(kind, action, settings, **facts)

    def test_video(self):
        self.edit("video", "change", {"model": "virtio"})
        [video] = self.root.findall("devices/video")
        self.assertEqual(video.find("model").attrib, {"type": "virtio", "heads": "1", "primary": "yes"})
        self.assertIn("show nothing", self.edit("video", "change", {"model": "none"})[0])
        self.refused("Choose a video model", "video", "change", {"model": "cirrus"})
        self.refused("one video card", "video", "remove")

    def test_sound(self):
        self.refused("no sound card to change", "sound", "change", {"model": "ich9"})
        self.edit("sound", "add", {"model": "ich9"})
        self.assertEqual(self.root.find("devices/sound").get("model"), "ich9")
        self.assertEqual(self.root.find("devices/sound/codec").get("type"), "duplex")
        self.refused("has a sound card already", "sound", "add", {"model": "ac97"})
        self.edit("sound", "change", {"model": "ac97"})
        self.assertEqual([item.get("model") for item in self.root.findall("devices/sound")], ["ac97"])
        self.edit("sound", "remove")
        self.assertIsNone(self.root.find("devices/sound"))

    def test_rng_watchdog_and_tablet(self):
        self.edit("rng", "add")
        self.assertEqual(self.root.find("devices/rng/backend").text, "/dev/urandom")
        self.refused("already", "rng", "add")
        self.edit("rng", "remove")
        self.refused("no random number generator", "rng", "remove")
        self.assertIn("is reset once it stops answering", self.edit("watchdog", "add", {"model": "itco", "action": "reset"})[0])
        self.edit("watchdog", "change", {"model": "i6300esb", "action": "poweroff"})
        self.assertEqual([item.attrib for item in self.root.findall("devices/watchdog")],
                         [{"model": "i6300esb", "action": "poweroff"}])
        self.refused("Choose what the watchdog does", "watchdog", "change", {"model": "i6300esb", "action": "dump"})
        self.root = definition(machine="pc-i440fx-9.2")
        self.refused("iTCO watchdog is part of the q35", "watchdog", "add", {"model": "itco", "action": "reset"})
        self.refused("has a tablet already", "tablet", "add")
        self.edit("tablet", "remove")
        self.assertEqual([item.get("type") for item in self.root.findall("devices/input")], ["mouse"])
        self.edit("tablet", "add")

    def test_the_usb_controller(self):
        self.edit("usb", "change", {"model": "qemu-xhci"})
        self.assertEqual([item.attrib for item in self.root.findall("devices/controller[@type='usb']")],
                         [{"type": "usb", "index": "0", "model": "qemu-xhci"}])
        self.refused("Remove what uses USB first: the tablet", "usb", "change", {"model": "none"})
        self.edit("tablet", "remove")
        self.edit("usb", "change", {"model": "none"})
        self.refused("A tablet needs a USB controller", "tablet", "add")
        self.refused("USB sound card needs a USB controller", "sound", "add", {"model": "usb"})

    def test_the_serial_console(self):
        self.refused("already", "serial", "add")
        self.assertIn("text console needs it", self.edit("serial", "remove")[0])
        self.assertEqual((self.root.find("devices/serial"), self.root.find("devices/console")), (None, None))
        self.assertIn("ttyS0", self.edit("serial", "add")[0])
        self.assertEqual(self.root.find("devices/console/target").attrib, {"type": "serial", "port": "0"})

    def test_the_scsi_controller(self):
        self.edit("scsi", "add")
        self.assertEqual(self.root.find("devices/controller[@type='scsi']").attrib,
                         {"type": "scsi", "index": "0", "model": "virtio-scsi"})
        self.refused("already", "scsi", "add")
        self.root.find("devices/disk/target").set("bus", "scsi")
        self.refused("Move its SCSI disks to another bus first: vda", "scsi", "remove")
        self.root.find("devices/disk/target").set("bus", "virtio")
        self.edit("scsi", "remove")

    def test_a_tpm(self):
        self.refused("Shut the VM down", "tpm", "add", running=True)
        self.refused("can't emulate a TPM", "tpm", "add", tpm=False)
        self.edit("tpm", "add")
        self.assertEqual(self.root.find("devices/tpm").get("model"), "tpm-crb")
        self.assertEqual(self.root.find("devices/tpm/backend").attrib, {"type": "emulator", "version": "2.0"})
        self.assertIn("recovery key", self.edit("tpm", "remove")[0])

    def test_kinds_actions_and_settings_are_fixed(self):
        self.refused("can't change that kind of device", "hostdev", "add")
        self.refused("added, changed or removed", "rng", "replace")
        with self.assertRaisesRegex(VmError, "settings as an object"):
            vmdevices.edit(self.root, "rng", "add", ["x"], self.facts)


class SharedFolderTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.base = Path(handle.name)
        (self.base / "shared").mkdir()
        (self.base / "pool").mkdir()
        # Temporary directories are in /tmp, which is otherwise refused.
        patch = mock.patch.object(vmdevices, "pool_dir", lambda text, what, use: text)
        patch.start()
        self.addCleanup(patch.stop)
        self.root = definition()
        self.facts = {"tpm": True, "virtiofsd": True, "pools": [str(self.base / "pool")], "running": False}

    def add(self, **settings):
        return vmdevices.edit(self.root, "filesystem", "add", settings, self.facts)

    def test_a_folder_is_shared_with_shared_memory(self):
        notes = self.add(source=str(self.base / "shared"), tag="data")
        self.assertIn("sudo mount -t virtiofs data /mnt/data", notes[0])
        [shared] = self.root.findall("devices/filesystem")
        self.assertEqual(shared.find("driver").get("type"), "virtiofs")
        self.assertEqual((shared.find("source").get("dir"), shared.find("target").get("dir")), (str(self.base / "shared"), "data"))
        backing = self.root.find("memoryBacking")
        self.assertEqual((backing.find("source").get("type"), backing.find("access").get("mode")), ("memfd", "shared"))
        # memoryBacking comes right after the memory, where libvirt's schema wants it.
        tags = [element.tag for element in self.root]
        self.assertEqual(tags.index("memoryBacking"), tags.index("currentMemory") + 1)
        with self.assertRaisesRegex(VmError, "shares a folder as data already"):
            self.add(source=str(self.base / "shared"), tag="data")
        vmdevices.edit(self.root, "filesystem", "remove", {"tag": "data"}, self.facts)
        self.assertIsNone(self.root.find("devices/filesystem"))

    def test_what_isnt_shared(self):
        for settings, facts, message in (
                ({"source": str(self.base / "shared"), "tag": "data"}, {"running": True}, "Shut the VM down"),
                ({"source": str(self.base / "shared"), "tag": "data"}, {"virtiofsd": False}, "sudo apt install virtiofsd"),
                ({"source": str(self.base / "shared"), "tag": "bad tag"}, {}, "Give the folder a tag"),
                ({"source": str(self.base / "missing"), "tag": "data"}, {}, "isn't a directory"),
                ({"source": str(self.base / "pool"), "tag": "data"}, {}, "holds, or is inside, the storage pool"),
                ({"source": str(self.base), "tag": "data"}, {}, "holds, or is inside, the storage pool"),
                ({"source": str(self.base / "shared"), "tag": "data", "readonly": True}, {}, "takes: source, tag")):
            with self.subTest(settings=settings, facts=facts):
                with self.assertRaisesRegex(VmError, message):
                    vmdevices.edit(self.root, "filesystem", "add", settings, {**self.facts, **facts})
        self.assertIsNone(self.root.find("devices/filesystem"))
        with self.assertRaisesRegex(VmError, "no shared folder with that tag"):
            vmdevices.edit(self.root, "filesystem", "remove", {"tag": "data"}, self.facts)

    def test_system_directories_are_refused(self):
        from kvmedge.volumes import pool_dir
        for path, message in (("/etc", "can't be shared"), ("/srv", "too broad to share"), ("/srv/.secret", "Hidden")):
            with self.subTest(path=path):
                with self.assertRaisesRegex(VmError, message):
                    pool_dir(path, "the folder to share", "shared")


class MachineTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)

    def test_a_change_is_saved_and_waits_for_a_running_vm(self):
        result = self.machines.device(WEB, "rng", "add", {}, {"tpm": True, "virtiofsd": False, "pools": []})
        self.assertEqual(result["notes"], [])
        self.assertIsNotNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/rng"))
        self.libvirt.domains[WEB]["state"] = "running"
        result = self.machines.device(WEB, "rng", "remove", {}, {"tpm": True, "virtiofsd": False, "pools": []})
        self.assertIn("gets this change when it next starts", result["notes"][0])
        self.assertIsNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/rng"))
        with self.assertRaisesRegex(VmError, "Shut the VM down to add or remove a TPM"):
            self.machines.device(WEB, "tpm", "add", {}, {"tpm": True, "virtiofsd": False, "pools": []})

    def test_the_agent_says_what_the_host_offers(self):
        from kvmedge.agent import Agent
        from kvmedge.applier import Applier
        from kvmedge.tasks import Tasks
        from kvmedge.volumes import Storage
        from tests.fakes import FakeHost
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "state.json", 60,
                          machines=self.machines, storage=Storage(self.libvirt.run, root / "uploads", log=lambda _: None),
                          tasks=Tasks(log=lambda _: None))
            self.addCleanup(agent.stop)
            agent.capability_report.get = lambda refresh=False: {"features": {"vm.tpm": {"available": False}}}
            reply = agent.handle({"command": "vm-device", "uuid": WEB, "kind": "tpm", "action": "add", "settings": {}})
            self.assertFalse(reply["ok"])
            self.assertIn("can't emulate a TPM", reply["error"])
            with mock.patch.object(os.path, "exists", return_value=False), mock.patch("shutil.which", return_value=None):
                reply = agent.handle({"command": "vm-device", "uuid": WEB, "kind": "filesystem", "action": "add",
                                      "settings": {"source": "/srv/shared", "tag": "data"}})
            self.assertIn("sudo apt install virtiofsd", reply["error"])
            reply = agent.handle({"command": "vm-device", "uuid": WEB, "kind": "rng", "action": "add", "settings": {}})
            self.assertTrue(reply["ok"], reply)


if __name__ == "__main__":
    unittest.main()
