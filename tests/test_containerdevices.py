"""Devices, GPUs and privileges for containers, sharing the hardware's ownership with VMs (16f)."""

import tempfile
import unittest
from pathlib import Path

from kvmedge import containerdevices, hardware, passthrough
from kvmedge.docker import DockerError
from tests import fakehardware

XHCI = "/sys/devices/pci0000:00/0000:00:14.0/usb1"
GAME = "22222222-0000-0000-0000-000000000010"


class ContainerDevices(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(fakehardware.build(handle.name))
        build = fakehardware.Builder(self.root)

        def node(path, klass, sysfs):
            build.file(path)
            build.dir(sysfs)
            build.link(f"/sys/class/{klass}/{Path(path).name}", sysfs)
        # The Zigbee stick VM home has, and the keyboard nobody has, each with a serial port.
        node("/dev/ttyUSB0", "tty", f"{XHCI}/1-4/1-4:1.0/ttyUSB0/tty/ttyUSB0")
        node("/dev/ttyACM0", "tty", f"{XHCI}/1-3/1-3:1.0/tty/ttyACM0")
        build.link("/dev/serial/by-id/usb-Silicon_Labs_CP2102-if00", "/dev/ttyUSB0")
        # The host's display GPU, and the second GPU, which the VM game has.
        node("/dev/dri/renderD128", "drm", "/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/drm/renderD128")
        node("/dev/dri/renderD129", "drm", "/sys/devices/pci0000:00/0000:00:02.0/0000:02:00.0/drm/renderD129")
        for number in ("003", "005"):
            build.file(f"/dev/bus/usb/001/{number}")
        build.file("/dev/net/tun")
        build.file("/dev/sda")
        self.tree = hardware.Tree(self.root)
        game = ("game", [fakehardware.definition("game", GAME, "<hostdev mode='subsystem' type='pci' managed='yes'><source>"
                                                               "<address domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>"
                                                               "</source></hostdev>")])
        self.inventory = hardware.gather(self.tree, lambda: fakehardware.DEFINITIONS + [game])

    def check(self, *paths, read_only=False):
        return containerdevices.check_devices([{"path": path, "readOnly": read_only} for path in paths], self.tree,
                                              self.inventory, is_char=lambda path: True)

    def refused(self, path):
        with self.assertRaises(DockerError) as caught:
            self.check(path)
        return str(caught.exception)

    def test_free_devices_are_given_with_the_cgroup_allowing_only_them(self):
        found = self.check("/dev/ttyACM0", "/dev/dri/renderD128", "/dev/net/tun")
        self.assertEqual(found[0], {"PathOnHost": "/dev/ttyACM0", "PathInContainer": "/dev/ttyACM0", "CgroupPermissions": "rw"})
        self.assertEqual(found[2]["PathInContainer"], "/dev/net/tun")
        self.assertEqual(self.check("/dev/ttyACM0", read_only=True)[0]["CgroupPermissions"], "r")

    def test_what_a_vm_or_the_host_has_is_refused(self):
        self.assertIn("a serial port on hardware home has", self.refused("/dev/ttyUSB0"))
        self.assertIn("home has", self.refused("/dev/serial/by-id/usb-Silicon_Labs_CP2102-if00"))  # Its stable name.
        self.assertIn("a GPU on hardware game has", self.refused("/dev/dri/renderD129"))
        self.assertIn("a raw USB device on hardware home has", self.refused("/dev/bus/usb/001/005"))
        self.assertIn("hardware the host needs: holds sdc", self.refused("/dev/bus/usb/001/003"))

    def test_only_known_kinds_of_device(self):
        self.assertIn("Disks go to VMs", self.refused("/dev/sda"))
        self.assertIn("as a path under /dev", self.refused("/dev/../etc/shadow"))
        self.assertIn("as a path under /dev", self.refused("/etc/shadow"))
        self.assertIn("isn't on this host", self.refused("/dev/ttyUSB9"))
        with self.assertRaisesRegex(DockerError, "in the list twice"):
            self.check("/dev/ttyACM0", "/dev/ttyACM0")
        with self.assertRaisesRegex(DockerError, "isn't a device node"):
            containerdevices.check_devices([{"path": "/dev/ttyACM0"}], self.tree, self.inventory, is_char=lambda path: False)

    def test_vms_arent_given_what_a_container_has(self):
        inspected = [{"Name": "/zigbee2mqtt", "HostConfig": {"Devices": [{"PathOnHost": "/dev/ttyACM0"}]}},
                     {"Name": "/plex", "HostConfig": {"DeviceRequests": [{"Driver": "nvidia", "Count": -1,
                                                                          "Capabilities": [["gpu"]]}]}}]
        users = containerdevices.container_users(inspected, self.tree)
        self.assertEqual(users["nvidia"], ["plex"])
        inventory = dict(self.inventory, containers=users)
        with self.assertRaisesRegex(Exception, "The container zigbee2mqtt has Logitech USB Keyboard"):
            passthrough.check_usb(inventory, "1-3", "web", False)
        nvidia = dict(inventory, pci=[dict(row, driver="nvidia") if row["address"] == "0000:03:00.0" else row
                                      for row in inventory["pci"]])
        with self.assertRaisesRegex(Exception, "The container plex uses Intel Corporation I211"):
            passthrough.check_pci(nvidia, "0000:03:00.0", "web")

    def test_gpus_need_the_nvidia_runtime(self):
        with self.assertRaisesRegex(DockerError, "no NVIDIA runtime"):
            containerdevices.check_gpus("all", {"runc"})
        self.assertEqual(containerdevices.check_gpus("all", {"runc", "nvidia"}),
                         [{"Driver": "nvidia", "Count": -1, "Capabilities": [["gpu"]]}])
        self.assertEqual(containerdevices.check_gpus(2, {"nvidia"})[0]["Count"], 2)
        self.assertEqual(containerdevices.check_gpus(None, set()), [])
        with self.assertRaisesRegex(DockerError, '"all" or a number'):
            containerdevices.check_gpus("some", {"nvidia"})

    def test_privileges_are_accepted_by_name(self):
        self.assertEqual(containerdevices.check_privileges(["net_admin", "CAP_SYS_TIME"], False), ["NET_ADMIN", "SYS_TIME"])
        with self.assertRaisesRegex(DockerError, "doesn't add SYS_MODULE"):
            containerdevices.check_privileges(["SYS_MODULE"], False)
        keys = [item["key"] for item in containerdevices.elevations([], [], ["NET_ADMIN"], True)]
        self.assertEqual(keys, ["privileged", "cap:NET_ADMIN"])

    def test_a_containers_devices_come_back_into_its_spec(self):
        fields, lost = containerdevices.spec_fields({
            "Devices": [{"PathOnHost": "/dev/ttyACM0", "CgroupPermissions": "r"}], "CapAdd": ["NET_ADMIN"],
            "DeviceRequests": [{"Driver": "nvidia", "Count": -1, "Capabilities": [["gpu"]]}], "Privileged": True})
        self.assertEqual(fields, {"devices": [{"path": "/dev/ttyACM0", "readOnly": True}], "gpus": "all",
                                  "capAdd": ["NET_ADMIN"], "privileged": True})
        self.assertEqual(lost, [])
        _fields, lost = containerdevices.spec_fields({"CapAdd": ["SYS_MODULE"],
                                                      "DeviceRequests": [{"Driver": "nvidia", "DeviceIDs": ["0"],
                                                                          "Capabilities": [["gpu"]]}]})
        self.assertEqual(lost, ["GPUs", "added capabilities"])


if __name__ == "__main__":
    unittest.main()
