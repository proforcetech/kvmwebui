"""The host's hardware, read from a sysfs built in a directory: what each device is, and
whether the host needs it, a VM has it, or it's free."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from kvmedge import hardware
from kvmedge.machines import Machines
from tests import fakehardware
from tests.fakes import FakeLibvirt


class HardwareTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.addCleanup(self.handle.cleanup)
        self.root = Path(fakehardware.build(self.handle.name))
        self.tree = hardware.Tree(self.root)

    def gather(self, definitions=lambda: fakehardware.DEFINITIONS, run=None):
        found = hardware.gather(self.tree, definitions, run)
        self.disks = {disk["name"]: disk for disk in found["disks"]}
        self.parts = {part["name"]: part for disk in found["disks"] for part in disk["partitions"]}
        self.nics = {nic["name"]: nic for nic in found["nics"]}
        self.pci = {device["address"]: device for device in found["pci"]}
        self.usb = {device["name"]: device for device in found["usb"]}
        return found

    def test_the_disk_the_host_runs_from_says_why(self):
        self.gather()
        sda = self.disks["sda"]
        self.assertEqual((sda["kind"], sda["model"], sda["size"]), ("SSD", "Samsung SSD 870", 512 * 1024 ** 3))
        # Through its partitions, and the LVM volumes built on the third.
        self.assertIn("sda3: LVM volume vg0-root: the root filesystem, mounted at /", sda["host"])
        self.assertIn("sda3: LVM volume vg0-swap: swap", sda["host"])
        self.assertIn("sda1: the EFI system partition, mounted at /boot/efi", sda["host"])
        self.assertEqual(self.parts["sda2"]["host"], ["the boot filesystem, mounted at /boot"])
        self.assertEqual(self.parts["sda3"]["fsType"], "LVM2_member")
        # The stable name to give a VM is the model and serial, before the WWN.
        self.assertEqual(sda["stableId"], "/dev/disk/by-id/ata-Samsung_SSD_870_S5Y1NX0R")
        self.assertEqual(self.parts["sda3"]["stableId"], "/dev/disk/by-id/ata-Samsung_SSD_870_S5Y1NX0R-part3")

    def test_a_spare_disk_is_free_and_a_vms_disk_is_its(self):
        self.gather()
        sdb = self.disks["sdb"]
        self.assertEqual((sdb["kind"], sdb["host"], sdb["vms"]), ("HDD", [], []))
        self.assertEqual((self.parts["sdb1"]["fsType"], self.parts["sdb1"]["label"]), ("ext4", "spare"))
        self.assertEqual(sdb["stableId"], "/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0")
        self.assertIn("/dev/disk/by-path/pci-0000:00:17.0-ata-2", sdb["paths"])
        # Given to db by its by-id name, which leads to the same device.
        nvme = self.disks["nvme0n1"]
        self.assertEqual((nvme["kind"], nvme["vms"], nvme["host"]), ("NVMe", ["db"], []))
        self.assertEqual(self.parts["nvme0n1p1"]["fsType"], "xfs")
        # A USB disk mounted on the host.
        self.assertEqual((self.disks["sdc"]["kind"], self.disks["sdc"]["host"]), ("USB", ["sdc1: mounted at /srv/backups"]))
        # Volumes built on disks aren't disks themselves.
        self.assertNotIn("dm-0", self.disks)

    def test_the_management_interface_and_what_its_built_on(self):
        self.gather(run=lambda *command, check: subprocess.CompletedProcess(command, 0, json.dumps([
            {"ifname": "br0", "addr_info": [{"local": "192.168.1.10", "prefixlen": 24, "scope": "global"},
                                            {"local": "fe80::1", "prefixlen": 64, "scope": "link"}]}]), ""))
        self.assertEqual(self.nics["br0"]["host"], ["carries the default route (the management connection)"])
        self.assertEqual(self.nics["br0"]["addresses"], ["192.168.1.10/24"])
        self.assertEqual(self.nics["br0"]["ports"], ["eno1"])
        eno1 = self.nics["eno1"]
        self.assertEqual((eno1["kind"], eno1["pci"], eno1["driver"], eno1["master"], eno1["speedMbps"]),
                         ("physical", "0000:00:1f.6", "e1000e", "br0", 1000))
        self.assertEqual(eno1["host"], ["a port of br0, which carries the default route"])
        self.assertEqual(eno1["traffic"], {"rxBytes": 5 * 1024 ** 3, "txBytes": 700 * 1024 ** 2, "errors": 2, "dropped": 1})
        self.assertIsNone(self.nics["virbr0"]["traffic"])
        self.assertEqual((self.nics["enp3s0"]["host"], self.nics["enp3s0"]["vms"], self.nics["enp3s0"]["state"]),
                         ([], [], "down"))
        # A VM on libvirt's network: on its tap, and so on the bridge.
        self.assertEqual((self.nics["vnet0"]["kind"], self.nics["vnet0"]["vms"]), ("tap", ["web"]))
        self.assertEqual((self.nics["virbr0"]["owner"], self.nics["virbr0"]["vms"]), ("libvirt", ["web"]))
        self.assertEqual(self.nics["docker0"]["owner"], "Docker")
        self.assertEqual(self.nics["lo"]["kind"], "loopback")
        # Without ip, there are no addresses, and nothing else is lost.
        self.gather(run=lambda *command, check: (_ for _ in ()).throw(RuntimeError("ip isn't installed")))
        self.assertEqual(self.nics["br0"]["addresses"], [])

    def test_pci_devices_the_host_needs_and_their_groups(self):
        found = self.gather()
        self.assertTrue(found["iommu"]["on"])
        self.assertEqual(found["iommu"]["groups"], 9)
        sata = self.pci["0000:00:17.0"]
        self.assertEqual((sata["vendor"], sata["device"], sata["className"], sata["driver"]),
                         ("Intel Corporation", "Cannon Lake PCH SATA AHCI Controller", "SATA controller", "ahci"))
        # The root filesystem says most, of everything on the disk it controls.
        self.assertEqual(sata["host"], ["controls sda (sda3: LVM volume vg0-root: the root filesystem, mounted at /)"])
        self.assertEqual(self.pci["0000:00:1f.6"]["host"],
                         ["runs eno1 (a port of br0, which carries the default route)"])
        self.assertEqual(self.pci["0000:00:14.0"]["host"], ["controls sdc (sdc1: mounted at /srv/backups)"])
        self.assertIn("a bridge in the host's PCI tree", self.pci["0000:00:01.0"]["host"])
        # The display the host boots with, and the audio that can only go with it.
        display, audio = self.pci["0000:01:00.0"], self.pci["0000:01:00.1"]
        self.assertTrue(display["gpu"])
        self.assertEqual(display["host"], ["the host's console display"])
        self.assertEqual((audio["host"], audio["groupHeld"]), ([], ["0000:01:00.0 (the host's console display)"]))
        self.assertEqual(audio["className"], "Audio device")  # Not in this pci.ids: its class says.
        # The second GPU, bound to vfio-pci, free; the NIC given to router.
        gpu = self.pci["0000:02:00.0"]
        self.assertEqual((gpu["device"], gpu["driver"], gpu["host"], gpu["vms"], gpu["groupHeld"], gpu["groupPeers"]),
                         ("GA104 [GeForce RTX 3070]", "vfio-pci", [], [], [], ["0000:02:00.1"]))
        self.assertEqual(self.pci["0000:04:00.0"]["vms"], ["router"])
        self.assertEqual(self.pci["0000:05:00.0"]["host"], [])  # The NVMe drive db has.

    def test_usb_devices(self):
        self.gather()
        self.assertNotIn("usb1", self.usb)  # A controller's root hub.
        self.assertEqual(self.usb["1-1"]["kind"], "hub")
        self.assertIn("a hub", self.usb["1-1"]["host"][0])
        self.assertEqual((self.usb["1-2"]["kind"], self.usb["1-2"]["host"]),
                         ("storage", ["holds sdc (sdc1: mounted at /srv/backups)"]))
        keyboard = self.usb["1-3"]
        self.assertEqual((keyboard["kind"], keyboard["host"], keyboard["vms"], keyboard["controller"]),
                         ("input", [], [], "0000:00:14.0"))
        stick = self.usb["1-4"]
        self.assertEqual((stick["vendorId"], stick["productId"], stick["product"], stick["vms"]),
                         ("10c4", "ea60", "CP2102 USB to UART Bridge", ["home"]))

    def test_a_usb_device_given_by_its_address_is_only_that_one(self):
        def given(bus, device):
            return [("home", [fakehardware.definition("home", "22222222-0000-0000-0000-000000000003",
                                                      "<hostdev mode='subsystem' type='usb'><source><vendor id='0x10c4'/>"
                                                      f"<product id='0xea60'/><address bus='{bus}' device='{device}'/>"
                                                      "</source></hostdev>")])]
        self.gather(lambda: given(1, 5))
        self.assertEqual(self.usb["1-4"]["vms"], ["home"])
        self.gather(lambda: given(2, 5))
        self.assertEqual(self.usb["1-4"]["vms"], [])

    def test_without_the_vms_nothing_is_called_free(self):
        def failing():
            raise RuntimeError("libvirt isn't answering")
        found = self.gather(failing)
        self.assertFalse(found["vmsKnown"])
        self.assertEqual(self.disks["nvme0n1"]["vms"], [])  # Unknown, and the UI says so.
        self.assertTrue(self.disks["sda"]["host"])  # What the host needs is still known.

    def test_without_an_iommu_it_says_how_to_turn_it_on(self):
        for group in (self.root / "sys/kernel/iommu_groups").iterdir():
            for entry in sorted(group.rglob("*"), reverse=True):
                entry.unlink() if entry.is_symlink() or entry.is_file() else entry.rmdir()
            group.rmdir()
        found = self.gather()
        self.assertFalse(found["iommu"]["on"])
        self.assertIn("intel_iommu=on", found["iommu"]["hint"])
        self.assertIsNone(self.pci["0000:02:00.0"]["group"])

    def test_mount_points_with_spaces_and_mounts_without_a_device_number(self):
        # btrfs reports an anonymous device number: the source names the device instead.
        mountinfo = self.root / "proc/self/mountinfo"
        mountinfo.write_text(mountinfo.read_text() + "40 1 0:44 / /srv/old\\040files rw - btrfs /dev/sdb1 rw\n")
        self.gather()
        self.assertEqual(self.parts["sdb1"]["host"], ["mounted at /srv/old files"])
        self.assertEqual(self.disks["sdb"]["host"], ["sdb1: mounted at /srv/old files"])

    def test_an_empty_host(self):
        with tempfile.TemporaryDirectory() as empty:
            found = hardware.gather(hardware.Tree(empty))
        self.assertEqual((found["disks"], found["nics"], found["pci"], found["usb"]), ([], [], [], []))
        self.assertFalse(found["iommu"]["on"])
        self.assertTrue(found["vmsKnown"])

    def test_a_link_out_of_the_tree_isnt_followed(self):
        (self.root / "dev/disk/by-id/escape").symlink_to("/etc")
        self.assertIsNone(self.tree.target("/dev/disk/by-id/escape"))
        self.gather()  # And the rest is read as before.
        self.assertEqual(self.disks["sdb"]["vms"], [])


class DefinitionsTests(unittest.TestCase):
    def test_every_vms_saved_and_running_definition(self):
        libvirt = FakeLibvirt()
        libvirt.add("web", "11111111-2222-3333-4444-555555555555", disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        machines = Machines(libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        listed = machines.definitions()
        self.assertEqual([name for name, _ in listed], ["web"])
        self.assertEqual(len(listed[0][1]), 2)
        used = hardware.vm_devices(listed)
        self.assertEqual(used["disks"], {"/images/web.qcow2": ["web"]})

    def test_the_agent_answers_with_the_inventory(self):
        from kvmedge.agent import Agent
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        with tempfile.TemporaryDirectory() as directory:
            root = Path(fakehardware.build(Path(directory) / "host"))
            agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), Path(directory) / "ui", Path(directory) / "agent" / "state.json",
                          hardware=lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS))
            reply = agent.handle({"command": "host-hardware"})
            self.assertTrue(reply["ok"], reply)
            self.assertIn("sda", [disk["name"] for disk in reply["hardware"]["disks"]])
            self.assertFalse(agent.handle({"command": "host-hardware", "refresh": True})["ok"])


if __name__ == "__main__":
    unittest.main()
