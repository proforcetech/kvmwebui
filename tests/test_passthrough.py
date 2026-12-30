"""Giving VMs the host's own disks and partitions (16c)."""

import tempfile
import unittest
from pathlib import Path

from kvmedge import hardware, passthrough, vms
from kvmedge.machines import Machines, VmError
from tests import fakehardware
from tests.fakes import FakeLibvirt

WEB = "11111111-2222-3333-4444-555555555555"
SDB = "/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0"


def given(name, uuid, source):
    return (name, [fakehardware.definition(name, uuid, f"<disk type='block' device='disk'><source dev='{source}'/>"
                                                       "<target dev='vdc' bus='virtio'/></disk>")])


class DiskChecks(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.tree = hardware.Tree(Path(fakehardware.build(handle.name)))

    def inventory(self, extra=(), known=True):
        if not known:
            return hardware.gather(self.tree, lambda: (_ for _ in ()).throw(RuntimeError("libvirt isn't answering")))
        return hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS + list(extra))

    def refused(self, device, vm="web", **options):
        with self.assertRaises(VmError) as caught:
            passthrough.check_disk(self.inventory(**options), device, vm)
        return str(caught.exception)

    def test_a_spare_disk_is_given_by_its_stable_name(self):
        entry, disk, path, warnings = passthrough.check_disk(self.inventory(), "/dev/sdb", "web")
        self.assertEqual((entry["name"], disk, path), ("sdb", None, SDB))
        self.assertIn("sdb1 holds a ext4 file system labelled spare: the VM gets it as it is.", warnings[0])
        _entry, disk, path, _ = passthrough.check_disk(self.inventory(), "/dev/sdb1", "web")
        self.assertEqual((disk["name"], path), ("sdb", SDB + "-part1"))

    def test_what_the_host_uses_is_refused(self):
        self.assertIn("The host uses sda: sda3: LVM volume vg0-root: the root filesystem, mounted at /.", self.refused("/dev/sda"))
        self.assertIn("The host uses sda2: the boot filesystem, mounted at /boot", self.refused("/dev/sda2"))
        self.assertIn("The host uses sda3: LVM volume vg0-root", self.refused("/dev/sda3"))
        self.assertIn("mounted at /srv/backups", self.refused("/dev/sdc1"))
        self.assertIn("The host uses sdc", self.refused("/dev/sdc"))

    def test_a_disk_goes_to_one_vm_at_a_time(self):
        nvme = "/dev/disk/by-id/nvme-Samsung_SSD_980_1TB_S64ANS0T"
        self.assertIn("db already has nvme0n1, or a partition on it: a disk goes to one VM at a time.", self.refused(nvme))
        self.assertIn("db already has nvme0n1", self.refused("/dev/nvme0n1p1"))  # The partition of db's disk.
        self.assertIn("db already has nvme0n1", self.refused(nvme, vm="db"))
        # A partition given to one VM: the disk it's on, and the partition, are refused for the rest.
        other = given("files", "22222222-0000-0000-0000-000000000009", SDB + "-part1")
        self.assertIn("files already has sdb, or a partition on it", self.refused("/dev/sdb", extra=[other]))
        self.assertIn("files already has sdb1", self.refused("/dev/sdb1", extra=[other]))

    def test_nothing_is_called_free_when_libvirt_doesnt_answer(self):
        self.assertIn("libvirt didn't list the VMs", self.refused("/dev/sdb", known=False))

    def test_only_the_hosts_disks(self):
        self.assertIn("Choose a disk", self.refused("/etc/shadow"))
        self.assertIn("no disk or partition called /dev/sdz", self.refused("/dev/sdz"))
        self.assertIn("Choose a disk", self.refused(None))

    def test_the_choices_say_why_not(self):
        choices = {item["name"]: item for item in passthrough.disk_choices(self.inventory(), "web")}
        self.assertIsNone(choices["sdb"]["refused"])
        self.assertEqual(choices["sdb1"]["device"], SDB + "-part1")
        self.assertTrue(choices["sdb1"]["partition"])
        self.assertIn("The host uses", choices["sda"]["refused"])
        self.assertIn("db already has", choices["nvme0n1"]["refused"])
        # An LVM signature that nothing uses now is a warning, not a refusal.
        self.assertIn("LVM physical volume", " ".join(passthrough.warnings({"name": "sdx", "fsType": "LVM2_member"})))


class Attaching(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.tree = hardware.Tree(Path(fakehardware.build(handle.name)))
        self.libvirt = FakeLibvirt()
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None,
                                 nvram_dir=handle.name)

    def test_attached_by_its_stable_name_raw_and_uncached_then_detached_as_it_was(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        result = self.machines.host_disk_attach(WEB, "/dev/sdb", True, inventory)
        self.assertEqual((result["target"], result["device"]), ("vdb", SDB))
        command = next(command for command in self.libvirt.commands if command[:1] == ["attach-disk"])
        for flags in (["--sourcetype", "block"], ["--subdriver", "raw"], ["--cache", "none"], ["--mode", "readonly"]):
            self.assertIn(" ".join(flags), " ".join(command))
        disks = vms.parse_domain(self.libvirt.domains[WEB]["xml"])["disks"]
        self.assertIn(("vdb", SDB), [(disk["target"], disk["source"]["path"]) for disk in disks])
        notes = self.machines.disk_detach(WEB, "vdb")["notes"]
        self.assertIn(f"The host's {SDB} is left as it is", notes[-1])

    def test_refusals_change_nothing(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        with self.assertRaisesRegex(VmError, "The host uses sda"):
            self.machines.host_disk_attach(WEB, "/dev/sda", False, inventory)
        with self.assertRaisesRegex(VmError, "readOnly must be true or false"):
            self.machines.host_disk_attach(WEB, "/dev/sdb", "yes", inventory)
        self.assertFalse([command for command in self.libvirt.commands if command[:1] == ["attach-disk"]])

    def test_a_vm_with_a_host_disk_isnt_deleted_with_it(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        self.machines.host_disk_attach(WEB, "/dev/sdb", False, inventory)
        with self.assertRaisesRegex(VmError, "isn't in a libvirt storage pool"):
            self.machines.delete_plan(WEB, ["vdb"])


if __name__ == "__main__":
    unittest.main()
