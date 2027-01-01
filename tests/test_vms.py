"""Virtual machines: reading them for the UI, and changing them through the agent."""

from http.client import HTTPConnection
import grp
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

import app
from kvmedge import vms
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.machines import Machines, VmError
from tests.fakes import FakeHost, FakeLibvirt, domain_xml


WEB = "11111111-2222-3333-4444-555555555555"
DB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

QEMU_XML = """<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>web</name>
  <uuid>11111111-2222-3333-4444-555555555555</uuid>
  <title>Web server</title>
  <metadata>
    <libosinfo:libosinfo xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0">
      <libosinfo:os id="http://debian.org/debian/12"/>
    </libosinfo:libosinfo>
  </metadata>
  <memory unit='KiB'>4194304</memory>
  <currentMemory unit='KiB'>2097152</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-9.2'>hvm</type>
  </os>
  <cpu mode='host-passthrough'>
    <topology sockets='1' dies='1' cores='2' threads='2'/>
  </cpu>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/web.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='volume' device='disk'>
      <driver name='qemu' type='raw'/>
      <source pool='data' volume='web-data'/>
      <target dev='vdb' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:AA:BB:CC'/>
      <source network='kvm-edge'/>
      <target dev='vnet3'/>
      <model type='virtio'/>
    </interface>
    <interface type='bridge'>
      <mac address='52:54:00:11:22:33'/>
      <source bridge='br0'/>
    </interface>
    <graphics type='vnc' port='-1' autoport='yes' passwd='secret'/>
  </devices>
  <qemu:commandline><qemu:arg value='-no-hpet'/></qemu:commandline>
</domain>"""

# A q35 VM as virt-install makes it, with a few devices passed through.
Q35_DEVICES = """<domain type='kvm'><name>lab</name><uuid>11111111-2222-3333-4444-555555555555</uuid>
  <memory unit='KiB'>2097152</memory><vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64' machine='pc-q35-9.2'>hvm</type></os>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='/pool/lab.qcow2'/>
      <target dev='vda' bus='virtio'/><boot order='1'/></disk>
    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='/isos/debian.iso'/>
      <target dev='sda' bus='sata'/><readonly/></disk>
    <controller type='usb' index='0' model='qemu-xhci' ports='15'/>
    <controller type='pci' index='0' model='pcie-root'/>
    <controller type='pci' index='1' model='pcie-root-port'/>
    <controller type='pci' index='2' model='pcie-root-port'/>
    <controller type='sata' index='0'/>
    <controller type='virtio-serial' index='0'/>
    <interface type='network'><mac address='52:54:00:aa:bb:cc'/><source network='kvm-edge'/><model type='virtio'/>
      <link state='down'/><boot order='2'/></interface>
    <serial type='pty'><target type='isa-serial' port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
    <channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>
    <input type='tablet' bus='usb'/>
    <input type='mouse' bus='ps2'/>
    <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1' passwd='hunter2'><listen type='address' address='127.0.0.1'/></graphics>
    <video><model type='virtio' heads='1' vram='16384'/></video>
    <tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>
    <watchdog model='itco' action='reset'/>
    <memballoon model='virtio'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <hostdev mode='subsystem' type='pci' managed='yes'><source><address domain='0x0000' bus='0x03' slot='0x00' function='0x0'/></source></hostdev>
    <hostdev mode='subsystem' type='usb' managed='yes'><source><vendor id='0x046d'/><product id='0xc52b'/></source></hostdev>
    <filesystem type='mount'><driver type='virtiofs'/><source dir='/srv/share'/><target dir='shared'/></filesystem>
  </devices>
</domain>"""

# What `virsh domstats --state --cpu-total --balloon --interface --block` prints for a running QEMU VM.
DOMSTATS = """Domain: 'web'
  state.state=1
  state.reason=1
  cpu.time=12000000000
  cpu.user=9000000000
  balloon.current=2097152
  balloon.maximum=4194304
  balloon.unused=1048576
  balloon.available=2000000
  balloon.rss=1500000
  net.count=1
  net.0.name=vnet3
  net.0.rx.bytes=1000
  net.0.tx.bytes=2000
  block.count=2
  block.0.name=vda
  block.0.path=/var/lib/libvirt/images/web.qcow2
  block.0.rd.bytes=4096
  block.0.wr.bytes=8192
  block.0.allocation=1073741824
  block.0.capacity=21474836480
  block.1.name=vdb
  block.1.rd.bytes=0
  block.1.wr.bytes=0

Domain: 'db'
  state.state=5
  state.reason=2
"""


class ReadingTests(unittest.TestCase):
    def test_a_definition_gives_what_the_ui_shows(self):
        vm = vms.parse_domain(QEMU_XML)
        self.assertEqual((vm["uuid"], vm["name"], vm["title"]), (WEB, "web", "Web server"))
        self.assertEqual((vm["vcpus"], vm["maxVcpus"], vm["memoryMiB"], vm["maxMemoryMiB"]), (2, 4, 2048, 4096))
        self.assertEqual((vm["firmware"], vm["machine"], vm["arch"]), ("UEFI", "pc-q35-9.2", "x86_64"))
        self.assertEqual([(d["target"], d["device"], d["source"]) for d in vm["disks"]], [
            ("vda", "disk", {"kind": "file", "path": "/var/lib/libvirt/images/web.qcow2"}),
            ("vdb", "disk", {"kind": "volume", "pool": "data", "volume": "web-data", "path": None}),
            ("sda", "cdrom", {"kind": "file", "path": None}),
        ])
        self.assertTrue(vm["disks"][2]["readonly"])
        self.assertEqual([(n["mac"], n["network"], n["bridge"], n["tap"]) for n in vm["interfaces"]], [
            ("52:54:00:aa:bb:cc", "kvm-edge", None, "vnet3"), ("52:54:00:11:22:33", None, "br0", None)])
        self.assertEqual(vm["graphics"], ["vnc"])
        self.assertNotIn("secret", str(vm))

    @mock.patch.object(vms, "USB_DEVICES", "/nonexistent/usb")  # Not this machine's devices.
    def test_every_device_is_listed(self):
        vm = vms.parse_domain(Q35_DEVICES)
        found = {item["key"]: (item["label"], item["detail"]) for item in vm["devices"]}
        self.assertEqual(found, {
            "controller:pci": ("PCI controllers", "3 (bus and ports)"),
            "controller:usb:0": ("USB controller", "qemu-xhci"),
            "controller:sata:0": ("SATA controller", ""),
            "controller:virtio-serial:0": ("virtio-serial controller", ""),
            "serial:0": ("Serial port", "pty"),
            "console:0": ("Console", "pty"),
            "channel:org.qemu.guest_agent.0": ("QEMU guest agent", "org.qemu.guest_agent.0"),
            "input:tablet:usb": ("Tablet", "usb"),
            "input:mouse:ps2": ("Mouse", "ps2"),
            "graphics:vnc": ("Display", "VNC, listening on 127.0.0.1"),
            "video:0": ("Video", "virtio, 16 MiB"),
            "tpm:0": ("TPM", "tpm-crb, emulator, version 2.0"),
            "watchdog:0": ("Watchdog", "itco, then reset"),
            "memballoon": ("Memory balloon", "virtio"),
            "rng:0": ("Random number generator", "virtio, from /dev/urandom"),
            "hostdev:pci:0000:03:00.0": ("Host PCI device", "0000:03:00.0"),
            "hostdev:usb:046d:c52b": ("Host USB device", "046d:c52b, not plugged in"),
            "filesystem:shared": ("Shared folder", "/srv/share as shared (virtiofs)"),
        })
        self.assertEqual(vm["boot"], ["disk:vda", "nic:52:54:00:aa:bb:cc"])
        self.assertEqual(vm["interfaces"][0]["link"], "down")
        self.assertNotIn("hunter2", str(vm))
        self.assertNotIn("hunter2", vms.sanitize(Q35_DEVICES))
        self.assertIn("passwd='(hidden)'", vms.sanitize(Q35_DEVICES))
        self.assertEqual(vms.boot_order(ET.fromstring(QEMU_XML.replace("<os firmware='efi'>",
                                                                       "<os firmware='efi'><boot dev='cdrom'/><boot dev='hd'/>"))),
                         ["dev:cdrom", "dev:hd"])

    def test_disk_and_interface_settings_waiting_for_a_restart_read_in_words(self):
        live = vms.parse_domain(Q35_DEVICES)
        root = ET.fromstring(Q35_DEVICES)
        disk = root.find("devices/disk")
        disk.find("driver").set("cache", "none")
        ET.SubElement(ET.SubElement(disk, "iotune"), "total_bytes_sec").text = str(50 * 1024 * 1024)
        nic = root.find("devices/interface")
        self.assertEqual(nic.find("link").get("state"), "down")  # The fixture's cable is unplugged: plug it in.
        nic.remove(nic.find("link"))
        ET.SubElement(nic, "mtu", size="9000")
        ET.SubElement(ET.SubElement(nic, "bandwidth"), "inbound", average="12500")
        texts = [item["text"] for item in vms.pending_changes(live, vms.parse_domain(ET.tostring(root, encoding="unicode")))]
        target, mac = disk.find("target").get("dev"), nic.find("mac").get("address")
        for expected in (f"Disk {target}: cache default now, none at next start",
                         f"Disk {target}: throughput limit none now, 50 MiB/s at next start",
                         f"Interface {mac}: cable unplugged now, plugged in at next start",
                         f"Interface {mac}: MTU none now, 9000 at next start",
                         f"Interface {mac}: download limit none now, 100 Mbit/s at next start"):
            self.assertIn(expected, texts)

    def test_what_changes_at_the_next_start_is_listed(self):
        live = vms.parse_domain(Q35_DEVICES)
        changed = (Q35_DEVICES.replace("<vcpu placement='static'>2</vcpu>", "<vcpu placement='static'>4</vcpu>")
                   .replace("<source file='/isos/debian.iso'/>", "")
                   .replace("<source network='kvm-edge'/>", "<source network='lab'/>")
                   .replace("<model type='virtio' heads='1' vram='16384'/>", "<model type='qxl' vram='65536'/>")
                   .replace("<watchdog model='itco' action='reset'/>", "")
                   .replace("</devices>", "<disk type='file' device='disk'><source file='/pool/new.qcow2'/>"
                                          "<target dev='vdc' bus='virtio'/></disk><sound model='ich9'/></devices>"))
        changes = [item["text"] for item in vms.pending_changes(live, vms.parse_domain(changed))]
        self.assertEqual(changes, [
            "vCPUs: 2 now, 4 at next start",
            "CD-ROM drive sda: /isos/debian.iso now, empty at next start",
            "Disk vdc: added at next start",
            "Interface 52:54:00:aa:bb:cc: on kvm-edge now, lab at next start",
            "Video: virtio, 16 MiB now, qxl, 64 MiB at next start",
            "Sound: added at next start",
            "Watchdog: removed at next start",
        ])
        self.assertEqual(vms.pending_changes(live, live), [])
        # Attached to the running VM alone: gone when it stops.
        hotplugged = vms.parse_domain(Q35_DEVICES.replace("</devices>", "<interface type='network'><mac address='52:54:00:00:00:09'/>"
                                                                        "<source network='lab'/></interface></devices>"))
        self.assertEqual([item["text"] for item in vms.pending_changes(hotplugged, live)],
                         ["Interface 52:54:00:00:00:09: attached until the VM stops, not in its saved settings"])

    def test_domstats_become_numbers_per_vm(self):
        stats = vms.parse_domstats(DOMSTATS)
        self.assertEqual(stats["web"]["cpu.time"], 12000000000)
        self.assertEqual(stats["web"]["block.0.path"], "/var/lib/libvirt/images/web.qcow2")
        self.assertEqual(stats["db"], {"state.state": 5, "state.reason": 2})
        self.assertEqual(vms.disk_sizes(stats["web"])["vda"], {"capacity": 21474836480, "allocation": 1073741824})
        self.assertEqual(vms.memory_used(stats["web"]), {"mib": (2000000 - 1048576) // 1024, "by": "guest"})
        self.assertEqual(vms.memory_used({"balloon.rss": 1500000}), {"mib": 1464, "by": "host"})
        self.assertIsNone(vms.memory_used({}))

    def test_usage_is_a_rate_between_two_readings(self):
        now = [100.0]
        usage = vms.Usage(clock=lambda: now[0])
        first = {"cpu.time": 10_000_000_000, "block.count": 1, "block.0.rd.bytes": 0, "block.0.wr.bytes": 0,
                 "net.count": 1, "net.0.rx.bytes": 0, "net.0.tx.bytes": 0}
        self.assertIsNone(usage.update(WEB, first, 2)["cpuPercent"])
        now[0] = 102.0
        later = {**first, "cpu.time": 12_000_000_000, "block.0.rd.bytes": 4000, "net.0.tx.bytes": 1000}
        rates = usage.update(WEB, later, 2)
        self.assertEqual(rates["cpuPercent"], 50.0)  # One second of CPU over two seconds, on two vCPUs.
        self.assertEqual((rates["readPerSecond"], rates["sentPerSecond"], rates["receivedPerSecond"]), (2000, 500, 0))
        now[0] = 104.0
        restarted = {**first, "cpu.time": 1_000_000_000}
        self.assertIsNone(usage.update(WEB, restarted, 2)["cpuPercent"])

    def test_the_list_has_state_autostart_pending_changes_and_usage(self):
        libvirt = FakeLibvirt()
        libvirt.add("web", WEB, state="running", autostart=True, vcpus=2, memory_mib=2048,
                    disks=[("vda", "/pool/web.qcow2", "disk", "qcow2")], interfaces=[("52:54:00:aa:bb:cc", "kvm-edge")],
                    stats={"cpu.time": 5, "block.count": 1, "block.0.name": "vda", "block.0.capacity": 10 * 2 ** 30})
        libvirt.domains[WEB]["xml"] = domain_xml("web", WEB, vcpus=4, memory_mib=2048)  # Changed for the next start.
        libvirt.add("db", DB, persistent=True)
        listing = vms.gather(libvirt.read)
        self.assertTrue(listing["available"])
        self.assertGreaterEqual(listing["host"]["cpus"], 1)
        web, db = sorted(listing["vms"], key=lambda vm: vm["name"], reverse=True)
        self.assertEqual((web["state"], web["autostart"], web["persistent"]), ("running", True, True))
        self.assertEqual(web["next"], {"vcpus": 4})
        self.assertEqual([item["text"] for item in web["pending"]][:1], ["vCPUs: 2 now, 4 at next start"])
        self.assertFalse(any("Most" in item["text"] for item in web["pending"]))
        root = ET.fromstring(domain_xml("web", WEB, vcpus=4, memory_mib=2048))
        root.find("vcpu").set("current", "2")
        root.append(ET.fromstring("<cpu mode='host-model'/>"))
        libvirt.domains[WEB]["xml"] = ET.tostring(root, encoding="unicode")
        web = next(vm for vm in vms.gather(libvirt.read)["vms"] if vm["name"] == "web")
        texts = [item["text"] for item in web["pending"]]
        self.assertIn("Most vCPUs: 2 now, 4 at next start", texts)
        self.assertIn("CPU: the default model now, a copy of the host's CPU model at next start", texts)
        self.assertEqual(web["disks"][0]["capacity"], 10 * 2 ** 30)
        self.assertIsNotNone(web["usage"])
        self.assertEqual((db["state"], db["usage"], db["next"]), ("shut-off", None, {}))

    def test_without_libvirt_the_list_says_so(self):
        listing = vms.gather(lambda *arguments: None)
        self.assertEqual((listing["available"], listing["vms"]), (False, []))

    def test_only_pool_volumes_no_other_vm_uses_can_go_with_a_vm(self):
        libvirt = FakeLibvirt()
        libvirt.add("web", WEB, disks=[("vda", "/pool/web.qcow2", "disk", "qcow2"), ("vdb", "/srv/web.img", "disk", "raw"),
                                       ("vdc", "/pool/shared.img", "disk", "raw"), ("sda", "/isos/d.iso", "cdrom", "raw")])
        libvirt.add("db", DB, disks=[("vda", "/pool/shared.img", "disk", "raw")])
        libvirt.add_volume("/pool/web.qcow2")
        libvirt.add_volume("/pool/shared.img")
        reader = vms.Reader(libvirt.read)
        disks = {disk["target"]: disk for disk in reader.disks(WEB)}
        self.assertEqual(set(disks), {"vda", "vdb", "vdc"})  # CD-ROMs are never offered.
        self.assertTrue(disks["vda"]["removable"])
        self.assertIn("storage pool", disks["vdb"]["reason"])
        self.assertEqual(disks["vdc"]["reason"], "db also uses it.")
        self.assertIsNone(reader.disks("00000000-0000-0000-0000-000000000000"))


class PowerTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, state="running")
        self.log = []
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384},
                                 log=self.log.append)

    def test_each_action_runs_its_virsh_command(self):
        for action, command, state in [("pause", "suspend", "paused"), ("resume", "resume", "running"),
                                       ("reboot", "reboot", "running"), ("shutdown", "shutdown", "shut off"),
                                       ("start", "start", "running"), ("forceoff", "destroy", "shut off")]:
            self.machines.power(WEB, action)
            self.assertEqual(self.libvirt.commands[-1], [command, WEB])
            self.assertEqual(self.libvirt.domains[WEB]["state"], state)
        self.assertEqual(self.log[-1], f"VM web ({WEB}): forceoff")

    def test_actions_that_dont_fit_the_state_are_explained(self):
        with self.assertRaisesRegex(VmError, "web is already running"):
            self.machines.power(WEB, "start")
        with self.assertRaisesRegex(VmError, "web can't resume while it's running"):
            self.machines.power(WEB, "resume")
        self.libvirt.domains[WEB]["state"] = "shut off"
        with self.assertRaisesRegex(VmError, "web isn't running"):
            self.machines.power(WEB, "shutdown")
        self.libvirt.domains[WEB]["state"] = "pmsuspended"
        self.machines.power(WEB, "resume")
        self.assertEqual(self.libvirt.commands[-1], ["dompmwakeup", WEB])

    def test_unknown_vms_and_actions_are_refused_before_virsh_runs(self):
        with self.assertRaisesRegex(VmError, "isn't a VM's UUID"):
            self.machines.power("web; rm -rf /", "start")
        with self.assertRaisesRegex(VmError, "Unknown action"):
            self.machines.power(WEB, "migrate")
        with self.assertRaisesRegex(VmError, "doesn't exist any more"):
            self.machines.power("00000000-0000-0000-0000-000000000000", "start")
        self.assertNotIn(["start", "web; rm -rf /"], self.libvirt.commands)

    def test_libvirts_reason_is_passed_on(self):
        self.libvirt.refuse["reboot"] = "Requested operation is not valid: guest agent is not responding"
        with self.assertRaisesRegex(VmError, "Couldn't reboot web: Requested operation is not valid: guest agent"):
            self.machines.power(WEB, "reboot")


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB)
        self.libvirt.domains[WEB]["xml"] = self.libvirt.domains[WEB]["live"] = QEMU_XML
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)

    def saved(self):
        return ET.fromstring(self.libvirt.domains[WEB]["xml"])

    def test_vcpus_and_memory_change_the_definition(self):
        result = self.machines.settings(WEB, None, 6, 3072, None)
        root = self.saved()
        self.assertEqual((root.findtext("vcpu"), root.find("vcpu").get("current")), ("6", None))
        self.assertEqual(root.find("cpu/topology").attrib, {"sockets": "1", "dies": "1", "cores": "3", "threads": "2"})
        self.assertEqual((root.findtext("memory"), root.findtext("currentMemory")), ("4194304", "3145728"))
        self.assertEqual(result["notes"], [])  # 3 GiB is below its 4 GiB ceiling, which stays.
        self.assertIn(["dumpxml", "--inactive", "--security-info", WEB], self.libvirt.commands)

    def test_redefining_keeps_secrets_and_namespaced_metadata(self):
        self.machines.settings(WEB, None, 4, None, None)
        text = self.libvirt.domains[WEB]["xml"]
        self.assertIn("passwd=\"secret\"", text)
        self.assertIn("<libosinfo:os id=\"http://debian.org/debian/12\"", text)
        self.assertIn("<qemu:commandline>", text)

    def test_a_count_under_the_ceiling_keeps_it_and_its_topology(self):
        self.machines.settings(WEB, None, 3, None, None)
        self.assertEqual((self.saved().findtext("vcpu"), self.saved().find("vcpu").get("current")), ("4", "3"))
        self.assertEqual(self.saved().find("cpu/topology").attrib["cores"], "2")

    def test_an_odd_count_drops_hyperthreads_from_the_topology(self):
        self.machines.settings(WEB, None, 5, None, None)
        self.assertEqual(self.saved().find("cpu/topology").attrib,
                         {"sockets": "1", "dies": "1", "cores": "5", "threads": "1"})

    def test_a_running_vm_changes_at_once_when_it_can(self):
        self.libvirt.domains[WEB]["state"] = "running"
        result = self.machines.settings(WEB, None, 3, 1024, None)
        self.assertIn(["setvcpus", WEB, "3", "--live"], self.libvirt.commands)
        self.assertIn(["setmem", WEB, "1048576", "--live"], self.libvirt.commands)
        self.assertEqual(len(result["notes"]), 1)
        self.assertIn("hand back memory", result["notes"][0])

    def test_more_than_a_running_vm_started_with_waits_for_its_next_start(self):
        self.libvirt.domains[WEB]["state"] = "running"
        result = self.machines.settings(WEB, None, 6, 8192, None)
        self.assertFalse(any(command[0] in ("setvcpus", "setmem") for command in self.libvirt.commands))
        self.assertEqual(result["notes"], ["The new vCPU count and memory size take effect when web next starts: shut it down, "
                                           "then start it. Rebooting from inside isn't enough."])

    def test_rename_and_autostart(self):
        self.machines.settings(WEB, "web-2", None, None, True)
        self.assertIn(["domrename", WEB, "web-2"], self.libvirt.commands)
        self.assertIn(["autostart", WEB], self.libvirt.commands)
        self.machines.settings(WEB, None, None, None, False)
        self.assertIn(["autostart", "--disable", WEB], self.libvirt.commands)
        self.assertFalse(any(command[0] == "define" for command in self.libvirt.commands))

    def test_values_are_checked(self):
        for arguments, message in [
            (("bad name!", None, None, None), "Name the VM"),
            ((None, 0, None, None), "between 1 and 8 vCPUs"),
            ((None, 9, None, None), "between 1 and 8 vCPUs"),
            ((None, "4", None, None), "between 1 and 8 vCPUs"),
            ((None, None, 64, None), "between 128 MiB and 16384 MiB"),
            ((None, None, 20000, None), "between 128 MiB and 16384 MiB"),
            ((None, None, None, "yes"), "on or off"),
        ]:
            with self.subTest(arguments), self.assertRaisesRegex(VmError, message):
                self.machines.settings(WEB, *arguments)

    def test_what_a_running_or_transient_vm_cant_change(self):
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut down web before renaming it"):
            self.machines.settings(WEB, "other", None, None, None)
        self.libvirt.domains[WEB]["persistent"] = False
        with self.assertRaisesRegex(VmError, "only exists while it runs"):
            self.machines.settings(WEB, None, 2, None, None)

    def test_layouts_kvm_edge_doesnt_edit_are_left_to_virsh_edit(self):
        self.libvirt.domains[WEB]["xml"] = QEMU_XML.replace(
            "<cpu mode='host-passthrough'>", "<cpu mode='host-passthrough'><numa><cell id='0' cpus='0-3' memory='4194304'/></numa>")
        with self.assertRaisesRegex(VmError, "NUMA cells"):
            self.machines.settings(WEB, None, None, 1024, None)
        self.libvirt.domains[WEB]["xml"] = QEMU_XML.replace(
            "<os firmware", "<maxMemory slots='16' unit='KiB'>4194304</maxMemory><os firmware")
        with self.assertRaisesRegex(VmError, "at most 4096 MiB"):
            self.machines.settings(WEB, None, None, 8192, None)

    def test_unchanged_values_redefine_nothing(self):
        self.machines.settings(WEB, "web", None, None, None)
        self.libvirt.domains[WEB]["xml"] = domain_xml("web", WEB, vcpus=2, memory_mib=2048)
        self.machines.settings(WEB, None, 2, 2048, None)
        self.assertFalse(any(command[0] in ("define", "domrename", "autostart") for command in self.libvirt.commands))


class DeleteTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/pool/web.qcow2", "disk", "qcow2"),
                                            ("vdb", "/srv/web.img", "disk", "raw"),
                                            ("vdc", "/pool/base.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/pool/web.qcow2")
        self.libvirt.add_volume("/pool/base.qcow2")
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)

    def test_deleting_removes_the_definition_and_chosen_volumes(self):
        result = self.machines.delete(WEB, ["vda"])
        self.assertNotIn(WEB, self.libvirt.domains)
        self.assertIn(["undefine", WEB, "--managed-save", "--snapshots-metadata", "--checkpoints-metadata", "--nvram"],
                      self.libvirt.commands)
        self.assertEqual(set(self.libvirt.volumes), {"/pool/base.qcow2"})
        self.assertEqual((result["deletedDisks"], result["notes"]), (["/pool/web.qcow2"], []))

    def test_without_disks_the_files_stay(self):
        self.machines.delete(WEB, [])
        self.assertEqual(set(self.libvirt.volumes), {"/pool/web.qcow2", "/pool/base.qcow2"})

    def test_nothing_is_deleted_when_a_disk_cant_be(self):
        self.libvirt.add("db", DB, disks=[("vda", "/pool/over.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/pool/over.qcow2", backing="/pool/base.qcow2")
        for disks, message in [(["vdb"], r"isn't in a libvirt storage pool"),
                               (["vdc"], r"is the base image of default/over.qcow2"),
                               (["vdz"], r"has no disk called vdz"),
                               (["../etc/shadow"], r"list of up to 32 disk names")]:
            with self.subTest(disks), self.assertRaisesRegex(VmError, message):
                self.machines.delete(WEB, ["vda", *disks])
        self.assertIn(WEB, self.libvirt.domains)
        self.assertIn("/pool/web.qcow2", self.libvirt.volumes)

    def test_a_disk_another_vm_uses_stays(self):
        self.libvirt.add("db", DB, disks=[("vdb", "/pool/web.qcow2", "disk", "qcow2")])
        with self.assertRaisesRegex(VmError, "also used by db"):
            self.machines.delete(WEB, ["vda"])

    def test_a_running_vm_must_be_shut_down_first(self):
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut down web before deleting it"):
            self.machines.delete(WEB, [])

    def test_a_disk_that_wont_delete_is_reported_after_the_vm_goes(self):
        self.libvirt.refuse["vol-delete"] = "cannot unlink file: Permission denied"
        result = self.machines.delete(WEB, ["vda"])
        self.assertNotIn(WEB, self.libvirt.domains)
        self.assertEqual(result["deletedDisks"], [])
        self.assertIn("Couldn't delete disk vda (/pool/web.qcow2): cannot unlink file", result["notes"][0])


class AgentCommandTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB)
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60,
                           machines=machines)

    def tearDown(self):
        self.agent.stop()
        self.handle.cleanup()

    def test_vm_commands_take_exactly_their_arguments(self):
        reply = self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "start"})
        self.assertEqual((reply["ok"], reply["vm"]["name"]), (True, "web"))
        reply = self.agent.handle({"command": "vm-power", "uuid": WEB})
        self.assertEqual((reply["ok"], reply["error"]), (False, "vm-power takes: uuid, action."))
        reply = self.agent.handle({"command": "vm-settings", "uuid": WEB, "name": None, "vcpus": 5,
                                   "memoryMiB": None, "autostart": None})
        self.assertFalse(reply["ok"])
        self.assertIn("between 1 and 4 vCPUs", reply["error"])
        reply = self.agent.handle({"command": "vm-delete", "uuid": WEB, "disks": []})
        self.assertFalse(reply["ok"])
        self.assertIn("Shut down web", reply["error"])


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/pool/web.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/pool/web.qcow2")
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60,
                           machines=machines)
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

    def test_listing_and_acting_on_a_vm(self):
        status, listing = self.call("GET", "/api/vms")
        self.assertEqual((status, [vm["name"] for vm in listing["vms"]]), (200, ["web"]))
        status, answer = self.call("POST", f"/api/vms/{WEB}/power", {"action": "start"})
        self.assertEqual((status, answer["vm"]["name"], answer["vms"][0]["state"]), (200, "web", "running"))
        status, answer = self.call("POST", f"/api/vms/{WEB}/power", {"action": "start"})
        self.assertEqual((status, answer["error"]), (409, "web is already running."))
        status, answer = self.call("POST", f"/api/vms/{WEB}/settings", {"autostart": True})
        self.assertEqual((status, answer["vms"][0]["autostart"]), (200, True))

    def test_a_vms_definition_reads_without_secrets(self):
        self.libvirt.domains[WEB]["xml"] = self.libvirt.domains[WEB]["xml"].replace(
            "</devices>", "<graphics type='vnc' passwd='hunter2'/></devices>")
        status, answer = self.call("GET", f"/api/vms/{WEB}/definition")
        self.assertEqual(status, 200, answer)
        self.assertIn("<name>web</name>", answer["live"])
        self.assertNotIn("hunter2", answer["live"])
        self.assertIsNone(answer["saved"])  # Shut off: the same as what runs.
        status, _ = self.call("GET", "/api/vms/00000000-0000-0000-0000-000000000000/definition")
        self.assertEqual(status, 404)

    def test_deleting_lists_disks_first(self):
        status, answer = self.call("GET", f"/api/vms/{WEB}/disks")
        self.assertEqual((status, [(d["target"], d["removable"]) for d in answer["disks"]]), (200, [("vda", True)]))
        status, answer = self.call("POST", f"/api/vms/{WEB}/delete", {"disks": ["vda"]})
        self.assertEqual((status, answer["review"]), (428, True))  # Deleting is reviewed first.
        status, review = self.call("POST", "/api/preview", {"path": f"/api/vms/{WEB}/delete", "payload": {"disks": ["vda"]}})
        self.assertEqual(status, 200, review)
        self.assertEqual([(change["effect"], change["text"]) for change in review["impact"]["changes"]][:2], [
            ("delete", "web's definition in libvirt, its firmware variables and saved state"),
            ("delete", "Disk vda: /pool/web.qcow2")])
        # The confirmation is for exactly what was reviewed.
        status, answer = self.call("POST", f"/api/vms/{WEB}/delete", {"disks": [], "confirm": review["confirm"]})
        self.assertEqual((status, answer["review"]), (409, True))
        status, review = self.call("POST", "/api/preview", {"path": f"/api/vms/{WEB}/delete", "payload": {"disks": ["vda"]}})
        status, answer = self.call("POST", f"/api/vms/{WEB}/delete", {"disks": ["vda"], "confirm": review["confirm"]})
        self.assertEqual((status, answer["vms"], answer["deletedDisks"]), (200, [], ["/pool/web.qcow2"]))
        self.assertEqual(self.call("GET", f"/api/vms/{WEB}/disks")[0], 404)

    def test_requests_are_checked(self):
        self.assertEqual(self.call("POST", f"/api/vms/{WEB}/power", {"action": "start", "extra": 1})[0], 422)
        self.assertEqual(self.call("POST", f"/api/vms/{WEB}/power", ["start"])[0], 422)
        self.assertEqual(self.call("POST", f"/api/vms/{WEB}/migrate", {})[0], 404)
        self.assertEqual(self.call("POST", "/api/vms/web/power", {"action": "start"})[0], 404)


if __name__ == "__main__":
    unittest.main()
