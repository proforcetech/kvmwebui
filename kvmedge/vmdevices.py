"""A VM's other virtual devices: video, sound, random numbers, a watchdog, a tablet, a serial
console, the USB and SCSI controllers, a TPM, the guest agent's channel, and folders shared from the
host with virtiofs.

edit() changes a saved definition in place, for vm-device: each kind has a few fixed choices
and its own checks, so no XML is taken from the browser. Changes take effect at the VM's next
start; a few need it shut off first. facts says what the host offers: {"tpm", "virtiofsd",
"pools": [paths], "running"}.
"""

import os
import re
from xml.etree import ElementTree as ET

from .machines import VmError
from .volumes import pool_dir, under

KINDS = ("video", "sound", "rng", "watchdog", "tablet", "serial", "usb", "scsi", "tpm", "filesystem", "agent")
ACTIONS = ("add", "change", "remove")
VIDEO_MODELS = ("virtio", "qxl", "vga", "bochs", "ramfb", "none")
SOUND_MODELS = ("ich9", "ich6", "ac97", "usb")
WATCHDOG_MODELS = ("i6300esb", "itco")
WATCHDOG_ACTIONS = ("reset", "shutdown", "poweroff", "pause", "none")
USB_MODELS = ("qemu-xhci", "nec-xhci", "ich9-ehci1", "none")
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,35}")
WORDS = {"video": "the video card", "sound": "the sound card", "rng": "the random number generator",
         "watchdog": "the watchdog", "tablet": "the tablet", "serial": "the serial console", "usb": "the USB controller",
         "scsi": "the SCSI controller", "tpm": "the TPM", "filesystem": "the shared folder",
         "agent": "the guest agent channel"}


def devices(root):
    found = root.find("devices")
    if found is None:
        found = ET.SubElement(root, "devices")
    return found


def remove_all(parent, elements):
    for element in elements:
        parent.remove(element)


def choice(settings, key, allowed, what):
    value = settings.get(key)
    if value not in allowed:
        raise VmError(f"Choose {what}: {', '.join(allowed)}.")
    return value


def q35(root):
    os_type = root.find("os/type")
    return "q35" in ((os_type.get("machine") if os_type is not None else "") or "")


def has_usb(found):
    return any(item.get("model") != "none" for item in found.findall("controller[@type='usb']"))


def usb_users(root):
    """What on the VM needs its USB controller."""
    found = []
    for element in devices(root):
        bus = element.get("bus") or (element.find("target").get("bus") if element.find("target") is not None else None)
        if element.tag == "input" and bus == "usb":
            found.append(f"the {element.get('type')}")
        elif element.tag == "disk" and bus == "usb":
            found.append(f"disk {element.find('target').get('dev')}")
        elif element.tag == "hostdev" and element.get("type") == "usb":
            found.append("a USB device from the host")
        elif element.tag == "redirdev":
            found.append("USB redirection")
        elif element.tag == "sound" and element.get("model") == "usb":
            found.append("the USB sound card")
    return found


def edit(root, kind, action, settings, facts):
    """Change the definition root as asked. Returns notes for the user."""
    if kind not in KINDS:
        raise VmError(f"KVM Edge can't change that kind of device. It changes: {', '.join(KINDS)}.")
    if action not in ACTIONS:
        raise VmError("A device can be added, changed or removed.")
    if not isinstance(settings, dict):
        raise VmError("Send the device's settings as an object.")
    found = devices(root)
    return HANDLERS[kind](root, found, action, settings, facts)


def video(root, found, action, settings, facts):
    if action != "change":
        raise VmError("A VM has one video card: change its model, or choose none.")
    model = choice(settings, "model", VIDEO_MODELS, "a video model")
    remove_all(found, found.findall("video"))
    element = ET.SubElement(found, "video")
    ET.SubElement(element, "model", {"type": model, **({"heads": "1", "primary": "yes"} if model != "none" else {})})
    notes = []
    if model == "none":
        notes.append("The graphical console will show nothing. Use the text console, or SSH.")
    if model == "qxl" and not any(item.get("type") == "spice" for item in found.findall("graphics")):
        notes.append("QXL is meant for SPICE; with VNC, virtio or VGA work as well.")
    return notes


def sound(root, found, action, settings, facts):
    existing = found.findall("sound")
    if action == "remove":
        if not existing:
            raise VmError("It has no sound card.")
        remove_all(found, existing)
        return []
    if action == "add" and existing:
        raise VmError("It has a sound card already: change its model instead.")
    if action == "change" and not existing:
        raise VmError("It has no sound card to change: add one.")
    model = choice(settings, "model", SOUND_MODELS, "a sound model")
    if model == "usb" and not has_usb(found):
        raise VmError("A USB sound card needs a USB controller.")
    remove_all(found, existing)
    element = ET.SubElement(found, "sound", {"model": model})
    if model in ("ich9", "ich6"):
        ET.SubElement(element, "codec", {"type": "duplex"})
    return ["The console carries no sound: it's for a guest that streams it, or for passing audio on."]


def rng(root, found, action, settings, facts):
    existing = found.findall("rng")
    if action == "remove":
        if not existing:
            raise VmError("It has no random number generator.")
        remove_all(found, existing)
        return []
    if action != "add":
        raise VmError("A random number generator can be added or removed.")
    if existing:
        raise VmError("It has a random number generator already.")
    element = ET.SubElement(found, "rng", {"model": "virtio"})
    ET.SubElement(element, "backend", {"model": "random"}).text = "/dev/urandom"
    return []


def watchdog(root, found, action, settings, facts):
    existing = found.findall("watchdog")
    if action == "remove":
        if not existing:
            raise VmError("It has no watchdog.")
        remove_all(found, existing)
        return []
    if action == "add" and existing:
        raise VmError("It has a watchdog already: change it instead.")
    if action == "change" and not existing:
        raise VmError("It has no watchdog to change: add one.")
    model = choice(settings, "model", WATCHDOG_MODELS, "a watchdog model")
    what = choice(settings, "action", WATCHDOG_ACTIONS, "what the watchdog does when the guest stops answering")
    if model == "itco" and not q35(root):
        raise VmError("The iTCO watchdog is part of the q35 machine type; this VM has another. Choose i6300esb.")
    remove_all(found, existing)
    ET.SubElement(found, "watchdog", {"model": model, "action": what})
    if what == "none":
        return ["With no action, the watchdog only records that the guest stopped answering."]
    done = {"reset": "reset", "shutdown": "shut down", "poweroff": "powered off", "pause": "paused"}[what]
    return [f"The guest needs a watchdog service running, such as systemd's RuntimeWatchdogSec, or the VM is {done} "
            "once it stops answering."]


def tablet(root, found, action, settings, facts):
    existing = [item for item in found.findall("input") if item.get("type") == "tablet"]
    if action == "remove":
        if not existing:
            raise VmError("It has no tablet.")
        remove_all(found, existing)
        return ["Without it, the pointer in the graphical console may lag behind or drift from yours."]
    if action != "add":
        raise VmError("A tablet can be added or removed.")
    if existing:
        raise VmError("It has a tablet already.")
    if not has_usb(found):
        raise VmError("A tablet needs a USB controller: set one first.")
    ET.SubElement(found, "input", {"type": "tablet", "bus": "usb"})
    return ["The pointer in the graphical console follows yours exactly."]


def agent(root, found, action, settings, facts):
    existing = [item for item in found.findall("channel")
                if item.find("target") is not None and item.find("target").get("name") == "org.qemu.guest_agent.0"]
    if action == "remove":
        if not existing:
            raise VmError("It has no guest agent channel.")
        remove_all(found, existing)
        return ["Without it, the VM's page can't show what its guest reports, and backups can't freeze its filesystems."]
    if action != "add":
        raise VmError("A guest agent channel can be added or removed.")
    if existing:
        raise VmError("It has a guest agent channel already.")
    element = ET.SubElement(found, "channel", {"type": "unix"})
    ET.SubElement(element, "target", {"type": "virtio", "name": "org.qemu.guest_agent.0"})
    return ["The guest needs the agent itself: sudo apt install qemu-guest-agent on Debian or Ubuntu, or the VirtIO "
            "guest tools on Windows."]


def serial(root, found, action, settings, facts):
    serials = [item for item in found.findall("serial") if item.get("type") == "pty"]
    consoles = [item for item in found.findall("console")
                if item.find("target") is None or item.find("target").get("type") in (None, "serial")]
    if action == "remove":
        if not serials and not consoles:
            raise VmError("It has no serial console.")
        remove_all(found, serials + consoles)
        return ["The Console page's text console needs it, so it won't connect any more."]
    if action != "add":
        raise VmError("A serial console can be added or removed.")
    if serials:
        raise VmError("It has a serial console already.")
    element = ET.SubElement(found, "serial", {"type": "pty"})
    ET.SubElement(element, "target", {"port": "0"})
    if not consoles:
        console = ET.SubElement(found, "console", {"type": "pty"})
        ET.SubElement(console, "target", {"type": "serial", "port": "0"})
    return ["For a login on it, the guest needs a getty on ttyS0 (Linux: console=ttyS0 on the kernel command line, or "
            "sudo systemctl enable --now serial-getty@ttyS0)."]


def usb(root, found, action, settings, facts):
    if action != "change":
        raise VmError("A VM has one USB controller: change its model, or choose none.")
    model = choice(settings, "model", USB_MODELS, "a USB controller")
    if model == "none":
        users = usb_users(root)
        if users:
            raise VmError(f"Remove what uses USB first: {', '.join(users)}.")
    remove_all(found, found.findall("controller[@type='usb']"))
    ET.SubElement(found, "controller", {"type": "usb", "index": "0", "model": model})
    return []


def scsi(root, found, action, settings, facts):
    existing = [item for item in found.findall("controller[@type='scsi']") if item.get("model") == "virtio-scsi"]
    if action == "remove":
        if not existing:
            raise VmError("It has no virtio SCSI controller.")
        disks = [disk.find("target").get("dev") for disk in found.findall("disk")
                 if disk.find("target") is not None and disk.find("target").get("bus") == "scsi"]
        if disks:
            raise VmError(f"Move its SCSI disks to another bus first: {', '.join(disks)}.")
        remove_all(found, existing)
        return []
    if action != "add":
        raise VmError("A SCSI controller can be added or removed.")
    if existing:
        raise VmError("It has a virtio SCSI controller already.")
    taken = {item.get("index") for item in found.findall("controller[@type='scsi']")}
    index = next(str(number) for number in range(8) if str(number) not in taken)
    ET.SubElement(found, "controller", {"type": "scsi", "index": index, "model": "virtio-scsi"})
    return ["Disks on the SCSI bus use it: it supports discard, and many disks."]


def tpm(root, found, action, settings, facts):
    existing = found.findall("tpm")
    if facts.get("running"):
        raise VmError("Shut the VM down to add or remove a TPM.")
    if action == "remove":
        if not existing:
            raise VmError("It has no TPM.")
        remove_all(found, existing)
        return ["The keys in the TPM are gone. Disk encryption tied to it, such as BitLocker, will ask for its "
                "recovery key."]
    if action != "add":
        raise VmError("A TPM can be added or removed.")
    if existing:
        raise VmError("It has a TPM already.")
    if not facts.get("tpm"):
        raise VmError("This host can't emulate a TPM. Install it with: sudo apt install swtpm swtpm-tools")
    element = ET.SubElement(found, "tpm", {"model": "tpm-crb" if q35(root) else "tpm-tis"})
    ET.SubElement(element, "backend", {"type": "emulator", "version": "2.0"})
    return []


def shared_dir(text, pools):
    path = pool_dir(text, "the folder to share", "shared")
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise VmError(f"{path} isn't a directory on this host.")
    for pool in pools:
        if under(real, os.path.realpath(pool)) or under(os.path.realpath(pool), real):
            raise VmError(f"{path} holds, or is inside, the storage pool at {pool}: a VM given it could change other VMs' "
                          "disks. Share a directory of its own.")
    return path


def filesystem(root, found, action, settings, facts):
    existing = [item for item in found.findall("filesystem")
                if (item.find("driver") is not None and item.find("driver").get("type") == "virtiofs")]
    if action == "remove":
        tag = settings.get("tag")
        chosen = [item for item in existing if isinstance(tag, str) and item.find("target") is not None
                  and item.find("target").get("dir") == tag]
        if not chosen:
            raise VmError("It has no shared folder with that tag.")
        remove_all(found, chosen)
        return []
    if action != "add":
        raise VmError("A shared folder can be added or removed.")
    if set(settings) - {"source", "tag"}:
        raise VmError("A shared folder takes: source, tag.")
    if facts.get("running"):
        raise VmError("Shut the VM down to share a folder with it: it starts with shared memory, which virtiofs needs.")
    if not facts.get("virtiofsd"):
        raise VmError("This host has no virtiofsd, which shares folders with VMs. Install it with: "
                      "sudo apt install virtiofsd")
    tag = settings.get("tag")
    if not isinstance(tag, str) or not TAG.fullmatch(tag):
        raise VmError("Give the folder a tag the guest mounts it by: up to 36 letters, numbers, dots, hyphens and "
                      "underscores.")
    if any(item.find("target") is not None and item.find("target").get("dir") == tag for item in found.findall("filesystem")):
        raise VmError(f"It shares a folder as {tag} already.")
    source = shared_dir(settings.get("source"), facts.get("pools") or [])
    # virtiofs needs the guest's memory shared with virtiofsd.
    backing = root.find("memoryBacking")
    if backing is None:
        backing = ET.Element("memoryBacking")
        memory = root.find("currentMemory") if root.find("currentMemory") is not None else root.find("memory")
        root.insert(list(root).index(memory) + 1 if memory is not None else len(root), backing)
    if backing.find("source") is None and backing.find("hugepages") is None:
        ET.SubElement(backing, "source", {"type": "memfd"})
    access = backing.find("access")
    if access is None:
        access = ET.SubElement(backing, "access")
    access.set("mode", "shared")
    element = ET.SubElement(found, "filesystem", {"type": "mount", "accessmode": "passthrough"})
    ET.SubElement(element, "driver", {"type": "virtiofs"})
    ET.SubElement(element, "source", {"dir": source})
    ET.SubElement(element, "target", {"dir": tag})
    return [f"In a Linux guest, mount it with: sudo mount -t virtiofs {tag} /mnt/{tag}. Files keep the host's owners "
            "and permissions, and the VM can change anything in the folder."]


HANDLERS = {"agent": agent, "video": video, "sound": sound, "rng": rng, "watchdog": watchdog, "tablet": tablet, "serial": serial,
            "usb": usb, "scsi": scsi, "tpm": tpm, "filesystem": filesystem}
