import unittest
from xml.etree import ElementTree as ET

from kvmedge import vmdevices
from kvmedge.guest import Guest, parse_domifaddr, parse_guestinfo
from kvmedge.machines import Machines, VmError
from tests.fakes import FakeLibvirt


WEB = "11111111-1111-1111-1111-111111111111"
AGENT = "<channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0' state='connected'/></channel>"
GUESTINFO = """user.count          : 1
user.0.name         : alice
user.0.login-time   : 1767000000000
os.id               : ubuntu
os.name             : Ubuntu
os.pretty-name      : Ubuntu 24.04.1 LTS
os.version          : 24.04.1 LTS (Noble Numbat)
os.kernel-release   : 6.8.0-50-generic
os.machine          : x86_64
timezone.name       : UTC
timezone.offset     : 0
hostname            : web
fs.count            : 2
fs.0.name           : vda1
fs.0.mountpoint     : /
fs.0.fstype         : ext4
fs.0.total-bytes    : 20000000000
fs.0.used-bytes     : 5000000000
fs.1.name           : vda15
fs.1.mountpoint     : /boot/efi
fs.1.fstype         : vfat
fs.1.total-bytes    :
fs.1.used-bytes     :
"""
ADDRESSES = """ Name       MAC address          Protocol     Address
-------------------------------------------------------------------------------
 lo         00:00:00:00:00:00    ipv4         127.0.0.1/8
 -          -                    ipv6         ::1/128
 enp1s0     52:54:00:AA:BB:CC    ipv4         192.168.120.10/24
 -          -                    ipv6         fe80::5054:ff:feaa:bbcc/64
"""


class ParsingTests(unittest.TestCase):
    def test_guestinfo(self):
        found = parse_guestinfo(GUESTINFO)
        self.assertEqual(found["os"]["prettyName"], "Ubuntu 24.04.1 LTS")
        self.assertEqual(found["os"]["kernel"], "6.8.0-50-generic")
        self.assertEqual((found["hostname"], found["timezone"]), ("web", {"name": "UTC", "offset": 0}))
        self.assertEqual(found["users"], [{"name": "alice", "domain": None, "since": 1767000000000}])
        self.assertEqual(found["filesystems"][0], {"name": "vda1", "mountpoint": "/", "type": "ext4",
                                                   "totalBytes": 20000000000, "usedBytes": 5000000000})
        self.assertIsNone(found["filesystems"][1]["totalBytes"])
        self.assertEqual(parse_guestinfo(""), {"os": None, "hostname": None, "timezone": None, "filesystems": [],
                                               "users": []})
        self.assertEqual(len(parse_guestinfo("fs.count : 100000\n")["filesystems"]), 64)  # Bounded.

    def test_addresses(self):
        self.assertEqual(parse_domifaddr(ADDRESSES), [{"name": "enp1s0", "mac": "52:54:00:aa:bb:cc", "addresses": [
            {"family": "ipv4", "address": "192.168.120.10/24"}, {"family": "ipv6", "address": "fe80::5054:ff:feaa:bbcc/64"}]}])
        self.assertEqual(parse_domifaddr("garbage\n"), [])


class GuestTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, state="running")
        domain = self.libvirt.domains[WEB]
        domain["xml"] = domain["live"] = domain["xml"].replace("</devices>", f"{AGENT}</devices>")
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)
        self.guest = Guest(self.machines)

    def test_what_the_guest_reports(self):
        self.libvirt.guest = {"info": GUESTINFO, "addresses": ADDRESSES, "freeze": "frozen"}
        found = self.guest.info(WEB)
        self.assertEqual((found["running"], found["agent"], found["hostname"], found["frozen"]), (True, "connected", "web", True))
        self.assertEqual(found["interfaces"][0]["addresses"][0]["address"], "192.168.120.10/24")
        # Not answering yet; disconnected; shut off.
        self.libvirt.guest = {}
        self.assertIn("didn't answer", self.guest.info(WEB)["problem"])
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["live"].replace("connected", "disconnected")
        self.libvirt.commands.clear()
        found = self.guest.info(WEB)
        self.assertEqual((found["agent"], found["os"]), ("disconnected", None))
        self.assertNotIn(["guestinfo", WEB], self.libvirt.commands)  # Not asked when it can't answer.
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.assertEqual((self.guest.info(WEB)["running"], self.guest.info(WEB)["agent"]), (False, None))

    def test_asking_the_guest(self):
        self.libvirt.guest = {"freeze": "frozen"}
        self.assertIn("thawed", self.guest.act(WEB, "thaw")["notes"][0])
        self.assertEqual(self.libvirt.guest["freeze"], "thawed")
        self.guest.act(WEB, "sync-time")
        self.assertIn(["domtime", WEB, "--sync"], self.libvirt.commands)
        self.guest.act(WEB, "shutdown")
        self.assertIn(["shutdown", WEB, "--mode", "agent"], self.libvirt.commands)
        self.assertEqual(self.libvirt.domains[WEB]["state"], "shut off")
        with self.assertRaisesRegex(VmError, "isn't running"):
            self.guest.act(WEB, "reboot")
        with self.assertRaisesRegex(VmError, "Ask the guest to"):
            self.guest.act(WEB, "rm -rf")
        self.libvirt.domains[WEB]["state"] = "running"
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["live"].replace("connected", "disconnected")
        with self.assertRaisesRegex(VmError, "isn't answering"):
            self.guest.act(WEB, "reboot")
        live = self.libvirt.domains[WEB]["live"]
        self.libvirt.domains[WEB]["live"] = live.replace(AGENT.replace("connected", "disconnected"), "")
        with self.assertRaisesRegex(VmError, "no guest agent channel"):
            self.guest.act(WEB, "reboot")

    def test_the_agent_channel_as_a_device(self):
        root = ET.fromstring("<domain><devices/></domain>")
        notes = vmdevices.edit(root, "agent", "add", {}, {})
        self.assertIn("qemu-guest-agent", notes[0])
        self.assertEqual(root.find("devices/channel/target").get("name"), "org.qemu.guest_agent.0")
        with self.assertRaisesRegex(VmError, "already"):
            vmdevices.edit(root, "agent", "add", {}, {})
        vmdevices.edit(root, "agent", "remove", {}, {})
        self.assertIsNone(root.find("devices/channel"))


if __name__ == "__main__":
    unittest.main()
