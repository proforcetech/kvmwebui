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


class UsbChecks(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(fakehardware.build(handle.name))
        self.tree = hardware.Tree(self.root)

    def inventory(self, extra=()):
        return hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS + list(extra))

    def second_keyboard(self):
        xhci = "/sys/devices/pci0000:00/0000:00:14.0"
        fakehardware.Builder(self.root).usb("1-5", xhci, "046d", "c31c", "00", "Logitech", "USB Keyboard", devnum=6,
                                            interface_class="03")

    def test_a_device_is_given_by_its_ids_or_its_port(self):
        row, xml = passthrough.check_usb(self.inventory(), "1-3", "web", False)
        self.assertEqual(row["product"], "USB Keyboard")
        self.assertEqual(xml, "<hostdev mode=\"subsystem\" type=\"usb\" managed=\"yes\"><source startupPolicy=\"optional\">"
                              "<vendor id=\"0x046d\" /><product id=\"0xc31c\" /></source></hostdev>")
        _row, xml = passthrough.check_usb(self.inventory(), "1-3", "web", True)
        self.assertIn('<address bus="1" device="4" />', xml)

    def test_hubs_the_hosts_disks_and_other_vms_devices_are_refused(self):
        def refused(name, vm="web", by_port=False, inventory=None):
            with self.assertRaises(VmError) as caught:
                passthrough.check_usb(inventory or self.inventory(), name, vm, by_port)
            return str(caught.exception)
        self.assertIn("a hub: give a VM the devices behind it instead", refused("1-1"))
        self.assertIn("The host uses Seagate Backup Plus (1-2): holds sdc", refused("1-2"))
        self.assertIn("home already has Silicon Labs CP2102 USB to UART Bridge (1-4): a device goes to one VM at a time",
                      refused("1-4"))
        self.assertIn("home already has", refused("1-4", vm="home"))
        self.assertIn("Choose a USB device", refused("9-9"))
        self.assertIn("byPort must be true or false", refused("1-3", by_port="yes"))
        failing = hardware.gather(self.tree, lambda: (_ for _ in ()).throw(RuntimeError("down")))
        self.assertIn("libvirt didn't list the VMs", refused("1-3", inventory=failing))

    def test_two_of_the_same_device_are_told_apart_by_port(self):
        self.second_keyboard()
        inventory = self.inventory()
        with self.assertRaisesRegex(VmError, "1-5 is the same kind of device, so its IDs don't say which"):
            passthrough.check_usb(inventory, "1-3", "web", False)
        _row, xml = passthrough.check_usb(inventory, "1-3", "web", True)
        self.assertIn('<address bus="1" device="4" />', xml)
        choices = {item["name"]: item for item in passthrough.usb_choices(inventory, "web")}
        self.assertEqual((choices["1-3"]["twins"], choices["1-3"]["refusedByPort"]), (["1-5"], None))
        self.assertIn("same kind of device", choices["1-3"]["refused"])


class PciChecks(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(fakehardware.build(handle.name))
        self.tree = hardware.Tree(self.root)
        self.inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)

    def refused(self, address, vm="web", inventory=None):
        with self.assertRaises(VmError) as caught:
            passthrough.check_pci(inventory or self.inventory, address, vm)
        return str(caught.exception)

    def test_a_gpu_goes_with_its_iommu_group(self):
        row, members, warnings = passthrough.check_pci(self.inventory, "0000:02:00.0", "web")
        self.assertEqual([address for address, _ in members], ["0000:02:00.0", "0000:02:00.1"])
        self.assertEqual(members[0][1], '<hostdev mode="subsystem" type="pci" managed="yes"><source>'
                                        '<address domain="0x0000" bus="0x02" slot="0x00" function="0x0" /></source></hostdev>')
        self.assertIn("Its IOMMU group goes with it: NVIDIA Corporation GA104 High Definition Audio Controller", warnings[0])
        self.assertIn("A GPU may need its ROM", warnings[-1])
        # A NIC the host has a driver for: it says the host loses it while the VM runs.
        _row, _members, warnings = passthrough.check_pci(self.inventory, "0000:03:00.0", "web")
        self.assertIn("uses the host's igb driver now", warnings[0])

    def test_what_the_host_needs_and_what_vms_have_are_refused(self):
        self.assertIn("The host needs Intel Corporation CoffeeLake-H GT2 [UHD Graphics 630] (0000:01:00.0): "
                      "the host's console display.", self.refused("0000:01:00.0"))
        # Its audio shares the group: the group goes whole, so it stays too.
        self.assertIn("The host needs 0000:01:00.0, in the same IOMMU group: the host's console display. "
                      "A group goes to a VM whole.", self.refused("0000:01:00.1"))
        self.assertIn("controls sda (sda3: LVM volume vg0-root: the root filesystem", self.refused("0000:00:17.0"))
        self.assertIn("runs eno1 (a port of br0, which carries the default route)", self.refused("0000:00:1f.6"))
        self.assertIn("is a PCI bridge", self.refused("0000:00:01.0"))
        self.assertIn("router already has Intel Corporation I211", self.refused("0000:04:00.0"))
        # The NVMe controller of the disk db has as a block device.
        self.assertIn("controls its disk nvme0n1, which db has", self.refused("0000:05:00.0"))
        self.assertIn("Choose a PCI device by its address", self.refused("../../etc"))
        self.assertIn("no PCI device at 0000:09:00.0", self.refused("0000:09:00.0"))

    def test_without_the_iommu_or_libvirt_nothing_goes(self):
        off = dict(self.inventory, iommu={"on": False, "hint": "Turn on VT-d."})
        self.assertIn("The IOMMU is off, so no PCI device can be given to a VM safely. Turn on VT-d.",
                      self.refused("0000:02:00.0", inventory=off))
        unknown = dict(self.inventory, vmsKnown=False)
        self.assertIn("libvirt didn't list the VMs", self.refused("0000:02:00.0", inventory=unknown))

    def test_giving_back_a_device_left_on_vfio(self):
        row, node = passthrough.check_reattach(self.inventory, "0000:02:00.0", running=set())
        self.assertEqual(node, "pci_0000_02_00_0")
        with self.assertRaisesRegex(VmError, "router is running with it"):
            passthrough.check_reattach(self.inventory, "0000:04:00.0", running={"router"})
        passthrough.check_reattach(self.inventory, "0000:04:00.0", running=set())  # router is shut off.
        with self.assertRaisesRegex(VmError, "isn't on vfio-pci"):
            passthrough.check_reattach(self.inventory, "0000:03:00.0", running=set())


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

    def test_a_usb_device_is_given_removed_and_reconnected(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        result = self.machines.host_usb_attach(WEB, "1-3", False, inventory)
        self.assertEqual(result["label"], "Logitech USB Keyboard")
        self.assertIn("comes back wherever it's plugged in", result["notes"][-1])
        [device] = [item for item in vms.parse_domain(self.libvirt.domains[WEB]["xml"])["devices"] if item["kind"] == "hostdev"]
        self.assertEqual(device["key"], "hostdev:usb:046d:c31c")
        with self.assertRaisesRegex(VmError, "Only a USB device of a running VM can be reconnected"):
            self.machines.hostdev(WEB, "reconnect", device["key"])
        self.libvirt.domains[WEB]["state"] = "running"
        self.machines.hostdev(WEB, "reconnect", device["key"])
        live = [command[0] for command in self.libvirt.commands if "--live" in command]
        self.assertEqual(live[-2:], ["detach-device", "attach-device"])
        self.machines.hostdev(WEB, "remove", device["key"])
        self.assertFalse([item for item in vms.parse_domain(self.libvirt.domains[WEB]["xml"])["devices"]
                          if item["kind"] == "hostdev"])
        with self.assertRaisesRegex(VmError, "no such host device"):
            self.machines.hostdev(WEB, "remove", device["key"])

    def test_a_pci_group_is_saved_for_the_next_start_and_removed_together(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        self.libvirt.domains[WEB]["state"] = "running"
        result = self.machines.host_pci_attach(WEB, "0000:02:00.0", inventory)
        self.assertEqual(result["addresses"], ["0000:02:00.0", "0000:02:00.1"])
        self.assertIn("gets it when it next starts", result["notes"][-1])
        attaches = [command for command in self.libvirt.commands if command[:1] == ["attach-device"]]
        self.assertEqual(len(attaches), 2)
        self.assertTrue(all("--config" in command and "--live" not in command for command in attaches))
        keys = [item["key"] for item in vms.parse_domain(self.libvirt.domains[WEB]["xml"])["devices"]
                if item["kind"] == "hostdev"]
        self.assertEqual(keys, ["hostdev:pci:0000:02:00.0", "hostdev:pci:0000:02:00.1"])
        answer = self.machines.hostdev(WEB, "remove", "hostdev:pci:0000:02:00.0",
                                       passthrough.pci_group_keys(inventory, "hostdev:pci:0000:02:00.0"))
        self.assertIn("when the VM next stops", answer["notes"][0])
        self.assertFalse([item for item in vms.parse_domain(self.libvirt.domains[WEB]["xml"])["devices"]
                          if item["kind"] == "hostdev"])

    def test_a_vm_with_a_host_disk_isnt_deleted_with_it(self):
        inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS)
        self.machines.host_disk_attach(WEB, "/dev/sdb", False, inventory)
        with self.assertRaisesRegex(VmError, "isn't in a libvirt storage pool"):
            self.machines.delete_plan(WEB, ["vdb"])


if __name__ == "__main__":
    unittest.main()
