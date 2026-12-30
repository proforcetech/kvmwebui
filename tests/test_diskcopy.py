import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from kvmedge import diskcopy
from kvmedge.diskcopy import DiskCopy, new_name
from kvmedge.machines import Machines, VmError
from kvmedge.tasks import Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeLibvirt


WEB = "11111111-1111-1111-1111-111111111111"
DB = "22222222-2222-2222-2222-222222222222"
GIB = 2 ** 30

# qemu-img for these tests: what `info` says comes from a hidden .NAME.info file beside the image;
# measure says .NAME.required or the file's size; convert copies, failing if .NAME.fail is there.
# Every file it's asked about is logged, to show which it was let near.
FAKE = f"""#!{sys.executable}
import json, os, shutil, sys
arguments = sys.argv[1:]
log = os.environ.get("FAKE_QEMU_LOG")
def side(path, what):
    return os.path.join(os.path.dirname(path), "." + os.path.basename(path) + "." + what)
path = arguments[-2] if arguments[0] == "convert" else arguments[-1]
open(log, "a").write(" ".join(arguments) + "\\n")
if arguments[0] == "info":
    found = json.load(open(side(path, "info"))) if os.path.exists(side(path, "info")) else {{"format": "raw"}}
    found.setdefault("virtual-size", os.path.getsize(path))
    print(json.dumps(found))
elif arguments[0] == "measure":
    required = open(side(path, "required")).read() if os.path.exists(side(path, "required")) else os.path.getsize(path)
    print(json.dumps({{"required": int(required), "fully-allocated": int(required)}}))
elif arguments[0] == "convert":
    if os.path.exists(side(path, "fail")):
        open(arguments[-1], "w").write("half")
        sys.stderr.write("qemu-img: error while reading sector 2048: Input/output error\\n")
        sys.exit(1)
    sys.stdout.write("    (0.00/100%)\\r    (50.00/100%)\\r    (100.00/100%)\\r")
    shutil.copyfile(path, arguments[-1])
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.images, self.fast = self.root / "images", self.root / "fast"
        self.images.mkdir()
        self.fast.mkdir()
        self.libvirt = FakeLibvirt()
        self.libvirt.pools["default"] = {"path": str(self.images), "type": "dir", "active": True, "autostart": True}
        self.libvirt.pools["fast"] = {"path": str(self.fast), "type": "dir", "active": True, "autostart": True}
        script = self.root / "qemu-img"
        script.write_text(FAKE)
        script.chmod(0o755)
        self.log = self.root / "qemu.log"
        self.log.write_text("")
        os.environ["FAKE_QEMU_LOG"] = str(self.log)
        self.addCleanup(os.environ.pop, "FAKE_QEMU_LOG", None)
        self.tasks = Tasks(log=lambda _: None)
        self.storage = Storage(self.libvirt.run, self.root / "uploads", tasks=self.tasks, log=lambda _: None)
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)
        self.copier = DiskCopy(self.storage, self.machines, tool=str(script), log=lambda _: None)
        self.jobs = []
        add = self.tasks.add
        self.tasks.add = lambda task, **options: (self.jobs.append(task), add(task, **options))[1]

    def image(self, name, data=b"disk" * 1024, pool="default", info=None, **sides):
        folder = self.images if pool == "default" else self.fast
        path = folder / name
        path.write_bytes(data)
        if info is not None:
            (folder / f".{name}.info").write_text(json.dumps(info))
        for what, text in sides.items():
            (folder / f".{name}.{what}").write_text(text)
        self.libvirt.add_volume(str(path), pool, format=(info or {}).get("format", "raw"), capacity=len(data))
        return str(path)

    def wait(self):
        for thread in threading.enumerate():
            if thread.name == "disk-copy":
                thread.join(10)
        return self.jobs[-1]

    def asked(self):
        return self.log.read_text()


class CopyTests(Fixture):
    def test_converting_a_vmdk_into_another_pool(self):
        path = self.image("old.vmdk", info={"format": "vmdk", "format-specific": {"type": "vmdk", "data": {
            "extents": [{"filename": str(self.images / "old.vmdk")}]}}})
        answer = self.copier.copy("default", "old.vmdk", "fast", "old.qcow2", "qcow2")
        self.assertEqual(answer["task"]["title"], "Copy old.vmdk from default to fast as old.qcow2")
        job = self.wait()
        self.assertEqual((job.state, job.error, job.done), ("done", None, 100))
        copy = self.fast / "old.qcow2"
        self.assertEqual(copy.read_bytes(), Path(path).read_bytes())
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.libvirt.volume("fast", "old.qcow2"), str(copy))
        self.assertIn(f"convert -p -f vmdk -O qcow2 {path} {self.fast}/.old.qcow2.kvm-edge-part", self.asked())
        self.assertEqual([entry.name for entry in self.fast.iterdir()], ["old.qcow2"])  # Nothing left behind.

    def test_files_an_image_refers_to_must_be_in_a_pool(self):
        outside = self.root / "secret"
        outside.write_text("root's")
        cases = [
            ({"format": "qcow2", "full-backing-filename": str(outside)},
             "refers to .*secret, which isn't a file in a storage pool"),
            ({"format": "qcow2", "backing-filename": 'json:{"file.driver":"http"}'}, "isn't a file in a storage pool"),
            ({"format": "qcow2", "format-specific": {"data": {"data-file": str(outside)}}}, "separate file"),
            ({"format": "vmdk", "format-specific": {"data": {"extents": [{"filename": str(outside)}]}}}, "several files"),
            ({"format": "luks"}, "is a luks image"),
            ({"format": "qcow2", "full-backing-filename": str(self.images / "base"), "backing-filename-format": "luks"},
             "backing file is a luks image"),
        ]
        for index, (info, message) in enumerate(cases):
            with self.subTest(info=info):
                self.image(f"bad{index}.img", info=info)
                with self.assertRaisesRegex(VmError, message):
                    self.copier.copy("default", f"bad{index}.img", "fast", f"copy{index}.qcow2", "qcow2")
        self.assertNotIn(str(outside), [line.split()[-1] for line in self.asked().splitlines()])  # Never opened.
        self.assertNotIn("convert", self.asked())

    def test_a_backing_chain_in_pools_is_folded_in(self):
        base = self.image("base.qcow2", info={"format": "qcow2"})
        self.image("top.qcow2", info={"format": "qcow2", "full-backing-filename": base, "backing-filename-format": "qcow2"})
        self.copier.copy("default", "top.qcow2", "fast", "flat.qcow2", "qcow2")
        self.assertEqual(self.wait().state, "done")
        self.assertIn(f"info --output json -U -f qcow2 {base}", self.asked())

    def test_other_refusals(self):
        self.image("web.qcow2", info={"format": "qcow2"}, required=str(200 * GIB))
        self.image("taken.qcow2", pool="fast")
        self.libvirt.add("web", WEB, state="running", disks=[("vda", str(self.images / "web.qcow2"), "disk", "qcow2")])
        for arguments, message in [
            (("default", "web.qcow2", "fast", "web.vmdk", "vmdk"), "qcow2 .* or raw"),
            (("default", "nope.qcow2", "fast", "x.qcow2", "qcow2"), "no volume called nope.qcow2"),
            (("default", "web.qcow2", "fast", "taken.qcow2", "qcow2"), "already has a file called taken.qcow2"),
            (("default", "web.qcow2", "fast", "../x", "qcow2"), "Name"),
            (("default", "web.qcow2", "fast", "web2.qcow2", "qcow2"), "web is running from web.qcow2"),
        ]:
            with self.subTest(arguments=arguments), self.assertRaisesRegex(VmError, message):
                self.copier.copy(*arguments)
        self.libvirt.domains[WEB]["state"] = "shut off"
        with self.assertRaisesRegex(VmError, "Pool fast has 70.0 GiB free, and this needs about 200.0 GiB"):
            self.copier.copy("default", "web.qcow2", "fast", "web2.qcow2", "qcow2")
        with self.assertRaisesRegex(VmError, "no qemu-img"):
            DiskCopy(self.storage, self.machines, tool="").copy("default", "web.qcow2", "fast", "web2.qcow2", "qcow2")

    def test_into_an_lvm_pool(self):
        group = self.root / "vg"  # Stands in for /dev/vmdata.
        group.mkdir()
        self.libvirt.pools["fast-lvm"] = {"path": str(group), "type": "logical", "active": True, "autostart": True,
                                          "group": "vmdata"}
        path = self.image("old.vmdk", data=b"v" * 3000, info={"format": "vmdk", "virtual-size": 3 * GIB})
        with self.assertRaisesRegex(VmError, "LVM pool are raw"):
            self.copier.copy("default", "old.vmdk", "fast-lvm", "old", "qcow2")
        self.copier.copy("default", "old.vmdk", "fast-lvm", "old", "raw")
        job = self.wait()
        self.assertEqual((job.state, job.error), ("done", None))
        self.assertIn(["vol-create-as", "fast-lvm", "old", "3G"], self.libvirt.commands)
        self.assertIn(f"convert -p -f vmdk -O raw -n {path} {group}/old", self.asked())
        self.assertEqual((group / "old").read_bytes(), b"v" * 3000)
        # A failed copy deletes the volume it made.
        (self.images / ".old.vmdk.fail").write_text("yes")
        self.copier.copy("default", "old.vmdk", "fast-lvm", "again", "raw")
        self.assertEqual(self.wait().state, "failed")
        self.assertIsNone(self.libvirt.volume("fast-lvm", "again"))
        self.assertIn(["vol-delete", "--pool", "fast-lvm", "again"], self.libvirt.commands)

    def test_a_failed_copy_leaves_nothing(self):
        self.image("bad.raw", fail="yes")
        self.copier.copy("default", "bad.raw", "fast", "bad.qcow2", "qcow2")
        job = self.wait()
        self.assertEqual(job.state, "failed")
        self.assertIn("Input/output error", job.error)
        self.assertEqual(list(self.fast.iterdir()), [])

    def test_after_a_restart(self):
        partial, made = self.fast / ".x.kvm-edge-part", self.fast / "web2-vda.qcow2"
        partial.write_text("half")
        made.write_text("whole")
        note = diskcopy.recover({"recovery": {"partials": [str(partial)], "made": [str(made)]}})
        self.assertEqual((note, partial.exists(), made.exists()), ("The part-made copy was removed.", False, False))
        self.assertIsNone(diskcopy.recover({"recovery": {"partials": ["relative"], "made": 5 * [None]}}))

    def test_names(self):
        self.assertEqual([new_name(name, "qcow2") for name in ("web.vmdk", "web.IMG", "web", ".qcow2", "a.b.vhd")],
                         ["web.qcow2", "web.qcow2", "web.qcow2", ".qcow2.qcow2", "a.b.qcow2"])


class VmTests(Fixture):
    def setUp(self):
        super().setUp()
        self.disk = self.image("web.qcow2", info={"format": "qcow2"})
        seed = self.image("web-cidata.iso")
        nvram = self.root / "web_VARS.fd"
        nvram.write_text("firmware settings")
        self.libvirt.add("web", WEB, disks=[("vda", self.disk, "disk", "qcow2"), ("sda", seed, "cdrom", "raw")],
                         interfaces=[("52:54:00:00:00:01", "kvm-edge")],
                         extra=f"<os><nvram>{nvram}</nvram></os><devices><tpm model='tpm-crb'/></devices>")
        xml = self.libvirt.domains[WEB]["xml"]
        # One <os> and one <devices>, as libvirt has them.
        tpm = "<devices><tpm model='tpm-crb'/>"
        xml = xml.replace("</os><os>", "").replace(f"{tpm}</devices><devices>", tpm)
        self.libvirt.domains[WEB].update(xml=xml, live=xml)

    def defined(self, name="web"):
        return next(ET.fromstring(d["xml"]) for d in self.libvirt.domains.values() if d["name"] == name)

    def test_moving_a_disk_to_another_pool(self):
        answer = self.copier.move(WEB, "vda", "fast", "web.raw", "raw", True)
        self.assertEqual(answer["task"]["title"], "Move web's disk vda to fast")
        job = self.wait()
        self.assertEqual((job.state, job.error), ("done", None))
        disk = self.defined().find("devices/disk")
        self.assertEqual((disk.find("source").get("file"), disk.find("driver").get("type")), (f"{self.fast}/web.raw", "raw"))
        self.assertFalse(os.path.exists(self.disk))
        self.assertEqual(job.notes, ["Deleted default/web.qcow2."])

    def test_moving_a_disk_into_an_lvm_pool(self):
        group = self.root / "vg"
        group.mkdir()
        self.libvirt.pools["fast-lvm"] = {"path": str(group), "type": "logical", "active": True, "autostart": True}
        self.copier.move(WEB, "vda", "fast-lvm", "web", "raw", False)
        self.assertEqual(self.wait().state, "done")
        disk = self.defined().find("devices/disk")
        self.assertEqual((disk.get("type"), disk.find("source").get("dev")), ("block", f"{group}/web"))

    def test_moving_keeps_the_old_disk_when_asked_or_used(self):
        self.copier.move(WEB, "vda", "fast", "web.qcow2", "qcow2", False)
        self.assertIn("is kept", self.wait().notes[0])
        self.assertTrue(os.path.exists(self.disk))
        self.libvirt.add("db", DB, disks=[("vda", f"{self.fast}/web.qcow2", "disk", "qcow2")])
        self.copier.move(WEB, "vda", "default", "web-again.qcow2", "qcow2", True)
        self.assertEqual(self.wait().notes, ["fast/web.qcow2 is kept: db still uses it."])

    def test_moving_refusals(self):
        for change, arguments, message in [
            (lambda: None, ("vdz", "fast", "x.qcow2", "qcow2", True), "no disk vdz"),
            (lambda: None, ("sda", "fast", "x.qcow2", "qcow2", True), "no disk sda"),
            (lambda: None, ("vda", "fast", "x.qcow2", "qcow2", "yes"), "Say whether"),
            (lambda: self.libvirt.domains[WEB].update(state="running"), ("vda", "fast", "x.qcow2", "qcow2", True),
             "Shut web down first"),
            (lambda: self.libvirt.domains[WEB].update(state="shut off", saved=True), ("vda", "fast", "x.qcow2", "qcow2", True),
             "saved state"),
        ]:
            change()
            with self.subTest(arguments=arguments), self.assertRaisesRegex(VmError, message):
                self.copier.move(WEB, *arguments)
        self.libvirt.domains[WEB]["saved"] = False
        self.machines.virsh("snapshot-create-as", WEB, "--name", "before")
        with self.assertRaisesRegex(VmError, "has snapshots"):
            self.copier.move(WEB, "vda", "fast", "x.qcow2", "qcow2", True)

    def test_cloning_a_vm(self):
        answer = self.copier.clone(WEB, "web2")
        self.assertEqual(answer["task"]["title"], "Clone web as web2")
        job = self.wait()
        self.assertEqual((job.state, job.error), ("done", None))
        clone, original = self.defined("web2"), self.defined("web")
        self.assertNotEqual(clone.findtext("uuid"), WEB)
        self.assertEqual([disk.find("source").get("file") for disk in clone.findall("devices/disk")],
                         [f"{self.images}/web2-vda.qcow2"])
        self.assertEqual(Path(f"{self.images}/web2-vda.qcow2").read_bytes(), Path(self.disk).read_bytes())
        self.assertIsNone(clone.find("devices/interface/mac"))
        self.assertEqual(Path(clone.findtext("os/nvram")).read_text(), "firmware settings")
        self.assertEqual(clone.findtext("os/nvram"), str(self.root / "web2_VARS.fd"))
        self.assertEqual(len(original.findall("devices/disk")), 2)  # The original is as it was.
        self.assertIn("SSH host keys", job.notes[0])
        self.assertIn("TPM starts empty", job.notes[1])
        with self.assertRaisesRegex(VmError, "already a VM called web2"):
            self.copier.clone(WEB, "web2")
        with self.assertRaisesRegex(VmError, "Name the clone"):
            self.copier.clone(WEB, "no/slash")

    def test_a_failed_clone_leaves_nothing(self):
        self.libvirt.refuse["define"] = "XML error"
        self.copier.clone(WEB, "web2")
        job = self.wait()
        self.assertEqual(job.state, "failed")
        self.assertIn("libvirt refused the clone: XML error", job.error)
        self.assertFalse(os.path.exists(f"{self.images}/web2-vda.qcow2"))
        self.assertFalse(os.path.exists(self.root / "web2_VARS.fd"))


if __name__ == "__main__":
    unittest.main()
