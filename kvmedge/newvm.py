"""Creating VMs, for the root agent: from a cloud image with cloud-init settings,
or from an installer ISO.

KVM Edge writes the libvirt definition itself rather than depending on
virt-install. Every input is checked first; disks and ISOs are named by pool
and volume, and a cloud image's disk is a qcow2 overlay on the downloaded
image, so the image is never changed and stays protected from deletion while
VMs use it. If any step fails, what was made so far is removed again.
"""

import platform
import shutil
from xml.etree import ElementTree as ET

from . import cloudinit
from .machines import MAC, POOL_NAME, VOLUME_NAME, VmError, libvirt_message
from .vms import to_bytes

GIB = 1024 ** 3
MAX_DISK_GIB = 64 * 1024
FIRMWARES = ("bios", "uefi")
GUESTS = ("linux", "windows")
SPARE_PORTS = 8  # Empty PCIe slots, so disks and interfaces can be added while the VM runs.


def sub(parent, tag, text=None, **attributes):
    element = ET.SubElement(parent, tag, {key.rstrip("_"): str(value) for key, value in attributes.items()})
    if text is not None:
        element.text = str(text)
    return element


def domain_xml(name, vcpus, memory_mib, firmware, disk, cdroms, network, mac, guest="linux", tpm=False):
    """A libvirt definition for a new q35 VM.

    disk is (path, format); cdroms are ISO paths. Linux guests get virtio devices;
    Windows gets devices its installer knows (SATA, e1000e), Hyper-V
    enlightenments, Secure Boot, and an emulated TPM when the host has swtpm.
    The VM boots from its disk and falls back to the first CD-ROM while the disk
    is still empty, so an installed system starts by itself afterwards."""
    windows = guest == "windows"
    root = ET.Element("domain", type="kvm")
    sub(root, "name", name)
    sub(root, "memory", memory_mib, unit="MiB")
    sub(root, "currentMemory", memory_mib, unit="MiB")
    sub(root, "vcpu", vcpus, placement="static")
    os_ = sub(root, "os", **({"firmware": "efi"} if firmware == "uefi" else {}))
    sub(os_, "type", "hvm", arch="x86_64", machine="q35")
    if firmware == "uefi" and windows:
        chosen = sub(os_, "firmware")
        sub(chosen, "feature", enabled="yes", name="secure-boot")
        sub(chosen, "feature", enabled="yes", name="enrolled-keys")
    sub(os_, "boot", dev="hd")
    if cdroms:
        sub(os_, "boot", dev="cdrom")
    features = sub(root, "features")
    sub(features, "acpi")
    sub(features, "apic")
    if windows:
        hyperv = sub(features, "hyperv", mode="custom")
        for flag in ("relaxed", "vapic"):
            sub(hyperv, flag, state="on")
        sub(hyperv, "spinlocks", state="on", retries=8191)
    if firmware == "uefi" and windows:
        sub(features, "smm", state="on")
    sub(root, "cpu", mode="host-passthrough", check="none", migratable="on")
    clock = sub(root, "clock", offset="localtime" if windows else "utc")
    sub(clock, "timer", name="rtc", tickpolicy="catchup")
    sub(clock, "timer", name="pit", tickpolicy="delay")
    sub(clock, "timer", name="hpet", present="no")
    if windows:
        sub(clock, "timer", name="hypervclock", present="yes")
    sub(root, "on_poweroff", "destroy")
    sub(root, "on_reboot", "restart")
    sub(root, "on_crash", "destroy")
    pm = sub(root, "pm")
    sub(pm, "suspend-to-mem", enabled="no")
    sub(pm, "suspend-to-disk", enabled="no")

    devices = sub(root, "devices")
    path, kind = disk
    element = sub(devices, "disk", type="file", device="disk")
    sub(element, "driver", name="qemu", type=kind, discard="unmap")
    sub(element, "source", file=path)
    sub(element, "target", dev="sda" if windows else "vda", bus="sata" if windows else "virtio")
    letters = "bcdefgh" if windows else "abcdefg"
    for letter, iso in zip(letters, cdroms):
        element = sub(devices, "disk", type="file", device="cdrom")
        sub(element, "driver", name="qemu", type="raw")
        sub(element, "source", file=iso)
        sub(element, "target", dev=f"sd{letter}", bus="sata")
        sub(element, "readonly")
    interface = sub(devices, "interface", type="network")
    sub(interface, "mac", address=mac)
    sub(interface, "source", network=network)
    sub(interface, "model", type="e1000e" if windows else "virtio")
    sub(devices, "controller", type="usb", model="qemu-xhci", ports=15)
    # Every PCI controller has its index written out. Left to itself, some libvirt
    # versions number the first root port 0, which only the q35 root may take.
    sub(devices, "controller", type="pci", index=0, model="pcie-root")
    for index in range(1, SPARE_PORTS + 1):
        sub(devices, "controller", type="pci", index=index, model="pcie-root-port")
    serial = sub(devices, "serial", type="pty")
    sub(serial, "target", type="isa-serial", port=0)
    console = sub(devices, "console", type="pty")
    sub(console, "target", type="serial", port=0)
    channel = sub(devices, "channel", type="unix")
    sub(channel, "target", type="virtio", name="org.qemu.guest_agent.0")
    sub(devices, "input", type="tablet", bus="usb")
    # VNC on a socket only libvirt and root can open: never on a network port.
    graphics = sub(devices, "graphics", type="vnc")
    sub(graphics, "listen", type="socket")
    video = sub(devices, "video")
    sub(video, "model", type="vga" if windows else "virtio", heads=1)
    if tpm:
        element = sub(devices, "tpm", model="tpm-crb")
        sub(element, "backend", type="emulator", version="2.0")
    sub(devices, "memballoon", model="virtio")
    rng = sub(devices, "rng", model="virtio")
    sub(rng, "backend", "/dev/urandom", model="random")
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def fields(value, keys, what):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise VmError(f"Send {what} as an object with: {', '.join(keys)}.")
    return value


class Creator:
    def __init__(self, machines, storage, which=shutil.which, arch=platform.machine, log=print):
        self.machines = machines
        self.storage = storage
        self.which = which
        self.arch = arch
        self.log = log

    def virsh(self, *arguments):
        return self.machines.virsh(*arguments)

    def free_name(self, pool, base, suffix):
        for candidate in [f"{base}{suffix}"] + [f"{base}-{number}{suffix}" for number in range(2, 100)]:
            if VOLUME_NAME.fullmatch(candidate) and self.virsh("vol-path", "--pool", pool, candidate).returncode != 0:
                return candidate
        raise VmError(f"{pool} has no free name for {base}{suffix}.")

    def volume(self, pool, name):
        """(path, format, capacity in bytes) of a pool volume."""
        path, kind = self.machines.pool_volume(pool, name)
        root = ET.fromstring(self.virsh("vol-dumpxml", "--pool", pool, name).stdout)
        return path, kind, to_bytes(root.find("capacity")) or 0

    def used_macs(self):
        found = set()
        for uuid in [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines() if line.strip()]:
            result = self.virsh("dumpxml", "--inactive", uuid)
            if result.returncode == 0:
                for element in ET.fromstring(result.stdout).findall("devices/interface/mac"):
                    found.add((element.get("address") or "").lower())
        return found

    def check(self, name, vcpus, memoryMiB, firmware, disk, install, network, mac, autostart, start):
        if self.arch() not in ("x86_64", "amd64"):
            raise VmError("KVM Edge creates VMs on x86-64 hosts only for now. Use virt-install on this host.")
        self.machines.checked_settings({"persistent": True, "name": name}, name, vcpus, memoryMiB, autostart)
        if name is None or vcpus is None or memoryMiB is None:
            raise VmError("Give the VM a name, vCPUs, and memory.")
        if self.virsh("dominfo", name).returncode == 0:
            raise VmError(f"There's already a VM called {name}.")
        if firmware not in FIRMWARES:
            raise VmError("Choose BIOS or UEFI firmware.")
        if type(start) is not bool or type(autostart) is not bool:
            raise VmError("Starting now and starting with the host are each on or off.")
        disk = fields(disk, ("pool", "sizeGiB"), "the disk")
        if not isinstance(disk["pool"], str) or not POOL_NAME.fullmatch(disk["pool"]):
            raise VmError("Choose a storage pool for the disk.")
        if type(disk["sizeGiB"]) is not int or not 1 <= disk["sizeGiB"] <= MAX_DISK_GIB:
            raise VmError(f"Choose a disk size between 1 and {MAX_DISK_GIB} GiB.")
        if not isinstance(mac, str) or not MAC.fullmatch(mac) or not mac.startswith("52:54:00:"):
            raise VmError("Give the VM a MAC address starting 52:54:00, as libvirt makes them.")
        if mac in self.used_macs():
            raise VmError(f"Another VM already uses MAC address {mac}.")
        network = self.machines.network(network)
        kind = install.get("kind") if isinstance(install, dict) else None
        if kind == "cloud":
            install = fields(install, ("kind", "pool", "name", "user", "sshKeys", "password"), "the cloud image")
            cloudinit.check(install["user"], install["sshKeys"], install["password"])
        elif kind == "iso":
            keys = ("kind", "pool", "name", "guest") + (("drivers",) if "drivers" in install else ())
            install = fields(install, keys, "the installer")
            drivers = install.get("drivers")
            if drivers is not None:
                fields(drivers, ("pool", "name"), "the drivers ISO")
                if (drivers["pool"], drivers["name"]) == (install["pool"], install["name"]):
                    raise VmError("Choose a drivers ISO other than the installer.")
            if install["guest"] not in GUESTS:
                raise VmError("Choose Linux (or another system with virtio drivers) or Windows.")
            if install["guest"] == "windows" and firmware != "uefi":
                raise VmError("Windows 11 needs UEFI firmware.")
        else:
            raise VmError("Install from a cloud image or an installer ISO.")
        return disk, install, network

    def create(self, name, vcpus, memoryMiB, firmware, disk, install, network, mac, autostart, start):
        disk, install, network = self.check(name, vcpus, memoryMiB, firmware, disk, install, network, mac,
                                            autostart, start)
        pool = self.storage.pool(disk["pool"], directory=install["kind"] == "cloud")
        size = disk["sizeGiB"]
        made = []  # (pool, volume) to remove if a later step fails
        notes = []
        try:
            source_path, source_kind, source_size = self.volume(install["pool"], install["name"])
            if install["kind"] == "cloud":
                if source_kind not in ("qcow2", "raw"):
                    raise VmError(f"{install['name']} isn't a disk image.")
                self.machines.check_chain(source_path, install["name"])
                if size * GIB < source_size:
                    raise VmError(f"The image is {-(-source_size // GIB)} GiB, so the disk needs at least "
                                  f"{-(-source_size // GIB)} GiB.")
                volume = self.free_name(disk["pool"], name, ".qcow2")
                self.machines.must(f"Couldn't create {name}'s disk", "vol-create-as", disk["pool"], volume, f"{size}G",
                                   "--format", "qcow2", "--backing-vol", source_path,
                                   "--backing-vol-format", source_kind)
                made.append((disk["pool"], volume))
                seed_name = self.free_name(disk["pool"], name, "-cidata.iso")
                seed = cloudinit.seed(name, install["user"], install["sshKeys"], install["password"])
                cdroms = [self.storage.write_file(disk["pool"], seed_name, seed)]
                made.append((disk["pool"], seed_name))
                guest, tpm = "linux", False
            else:
                if source_kind != "iso" and not install["name"].lower().endswith(".iso"):
                    raise VmError(f"{install['name']} isn't an ISO.")
                cdroms = [source_path]
                if install.get("drivers"):
                    drivers_path, drivers_kind, _ = self.volume(install["drivers"]["pool"], install["drivers"]["name"])
                    if drivers_kind != "iso" and not install["drivers"]["name"].lower().endswith(".iso"):
                        raise VmError(f"{install['drivers']['name']} isn't an ISO.")
                    cdroms.append(drivers_path)
                volume = self.free_name(disk["pool"], name, ".qcow2")
                self.machines.must(f"Couldn't create {name}'s disk", "vol-create-as", disk["pool"], volume, f"{size}G",
                                   "--format", "qcow2")
                made.append((disk["pool"], volume))
                guest = install["guest"]
                tpm = guest == "windows" and bool(self.which("swtpm"))
                if guest == "windows" and not tpm:
                    notes.append("Windows 11 wants a TPM, and this host can't emulate one. Install it with: "
                                 "sudo apt install swtpm swtpm-tools, then add one with virsh edit.")
            disk_path = self.virsh("vol-path", "--pool", disk["pool"], volume).stdout.strip()
            xml = domain_xml(name, vcpus, memoryMiB, firmware, (disk_path, "qcow2"), cdroms, network, mac, guest, tpm)
            result = self.machines.with_xml(xml, lambda path: self.virsh("define", path))
            if result.returncode != 0:
                message = libvirt_message(result)
                if firmware == "uefi" and ("firmware" in message.lower() or "loader" in message.lower()):
                    message += " UEFI needs the ovmf package: sudo apt install ovmf"
                raise VmError(f"libvirt refused the new VM: {message}")
        except Exception:
            for made_pool, made_volume in reversed(made):
                self.virsh("vol-delete", "--pool", made_pool, made_volume)
            raise
        uuid = self.virsh("domuuid", name).stdout.strip()
        self.log(f"VM {name} ({uuid}) created from {install['pool']}/{install['name']}")
        if autostart and self.virsh("autostart", name).returncode != 0:
            notes.append(f"{name} was created, but libvirt wouldn't make it start with the host.")
        if start:
            result = self.virsh("start", name)
            if result.returncode != 0:
                notes.append(f"{name} was created but didn't start: {libvirt_message(result)}")
        if install["kind"] == "cloud":
            notes.append(f"Sign in as {install['user']} once it has booted; the first boot takes a minute "
                         "while cloud-init sets it up.")
        else:
            notes.append(f"Install the system through {name}'s console: open it from the VM's page. "
                         "When the installer finishes, eject the ISO.")
        return {"vm": {"uuid": uuid, "name": name}, "notes": notes}
