"""Giving a VM the host's own hardware: whole disks and partitions (16c), USB devices (16d), and PCI
devices through VFIO (16e).

Every check reads the hardware inventory (hardware.gather), which already follows mounts,
swap, and the LVM, RAID and dm-crypt volumes built on a device, and reads every VM's saved and
running definitions. A device is given:
- by its stable name (/dev/disk/by-id, else by-path), never /dev/sdX, which can change at boot;
- to one VM at a time: a disk or partition another VM has, or the disk under a partition another
  VM has (or a partition of a disk another VM has), is refused, read-only or not;
- never while the host uses it, or anything on it.
Nothing is formatted, partitioned or wiped. Detaching leaves the device as it was.
"""

import re
from xml.etree import ElementTree as ET

from .hardware import main_reason, pci_in
from .machines import VmError

# Signatures the host may act on at its next boot, even if nothing uses them now.
MEMBERS = {"LVM2_member": "an LVM physical volume", "linux_raid_member": "part of a RAID array",
           "crypto_LUKS": "an encrypted (LUKS) volume", "zfs_member": "part of a ZFS pool", "bcache": "a bcache device"}
SERIAL_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.+- ")


def disk_entries(inventory):
    """[(entry, the disk it's on or None)] for every disk and partition."""
    found = []
    for disk in inventory.get("disks", []):
        found.append((disk, None))
        found.extend((part, disk) for part in disk.get("partitions", []))
    return found


def names(entry):
    return {entry["path"], *(entry.get("ids") or []), *(entry.get("paths") or []), entry.get("stableId")} - {None}


def find_disk(inventory, device):
    if not isinstance(device, str) or not device.startswith("/dev/"):
        raise VmError("Choose a disk or partition from the host's hardware.")
    for entry, disk in disk_entries(inventory):
        if device in names(entry):
            return entry, disk
    raise VmError(f"The host has no disk or partition called {device}.")


def who_has(entry, disk):
    """The VMs that have this device, the disk it's on, or (for a disk) one of its partitions."""
    found = list(entry.get("vms") or [])  # A disk's list already includes its partitions' VMs.
    if disk is not None:
        found += [vm for vm in disk.get("vms") or [] if vm not in found]
    return found


def why_not(entry, disk, vm_name, inventory):
    """Why this device can't be given to vm_name, or None."""
    label = entry["name"]
    if not inventory.get("vmsKnown"):
        return "libvirt didn't list the VMs, so KVM Edge can't tell whether another VM has it."
    if disk is None and entry.get("kind") == "optical":
        return f"{label} is a disc drive: insert ISOs in a CD-ROM drive instead."
    if entry.get("host"):
        return f"The host uses {label}: {main_reason(entry['host'])}."
    others = who_has(entry, disk)
    if others:
        holder = (f"{label}, or a partition on it" if disk is None else label) if entry.get("vms") else disk["name"]
        if vm_name in others:
            return f"{vm_name} already has {holder}."
        return f"{', '.join(others)} already {'has' if len(others) == 1 else 'have'} {holder}: a disk goes to one VM at a time."
    if not entry.get("stableId"):
        return f"{label} has no stable name in /dev/disk/by-id or by-path, so it could be another disk after a reboot."
    return None


def warnings(entry):
    """What to know before giving it: file systems the VM gets as they are, and signatures the host may act on."""
    found = []
    for item in [entry, *(entry.get("partitions") or [])]:
        kind = MEMBERS.get(item.get("fsType"))
        if kind:
            found.append(f"{item['name']} is {kind}. Nothing on the host uses it now, but the host may start using it "
                         "when it boots, while the VM writes to it.")
        elif item.get("fsType"):
            labelled = f" labelled {item['label']}" if item.get("label") else ""
            found.append(f"{item['name']} holds a {item['fsType']} file system{labelled}: the VM gets it as it is.")
    return found


def disk_choices(inventory, vm_name):
    """Every disk and partition, saying whether vm_name can have it, for the dialog."""
    found = []
    for entry, disk in disk_entries(inventory):
        found.append({"name": entry["name"], "device": entry.get("stableId") or entry["path"], "size": entry["size"],
                      "partition": disk is not None, "disk": disk["name"] if disk is not None else None,
                      "model": entry.get("model") if disk is None else disk.get("model"),
                      "kind": entry.get("kind") if disk is None else disk.get("kind"),
                      "fsType": entry.get("fsType"), "label": entry.get("label"),
                      "refused": why_not(entry, disk, vm_name, inventory), "warnings": warnings(entry)})
    return found


def check_disk(inventory, device, vm_name):
    """(entry, the disk it's on or None, the stable path, warnings), or VmError saying why not."""
    entry, disk = find_disk(inventory, device)
    reason = why_not(entry, disk, vm_name, inventory)
    if reason:
        raise VmError(reason)
    return entry, disk, entry["stableId"], warnings(entry)


def serial_of(entry, disk):
    """The drive's serial, for the guest to see the same one; partitions get none."""
    serial = entry.get("serial") if disk is None else None
    if serial and len(serial) <= 36 and set(serial) <= SERIAL_CHARS:
        return serial.strip() or None
    return None


def on_host_device(path):
    """Whether a VM's disk source is a device node rather than a file. A storage pool's logical
    volumes are too, so callers ask libvirt whether it's a pool's volume."""
    return isinstance(path, str) and path.startswith("/dev/")


# ---------- USB devices

USB_ID = re.compile(r"[0-9a-f]{4}")


def usb_label(row):
    named = " ".join(part for part in (row.get("manufacturer"), row.get("product")) if part)
    return named or f"USB device {row.get('vendorId')}:{row.get('productId')}"


def find_usb(inventory, name):
    for row in inventory.get("usb", []):
        if row["name"] == name:
            return row
    raise VmError("Choose a USB device that's plugged into the host.")


def twins(inventory, row):
    """Other devices plugged in with the same vendor and product IDs."""
    return [other["name"] for other in inventory.get("usb", []) if other is not row
            and (other["vendorId"], other["productId"]) == (row["vendorId"], row["productId"])]


def usb_containers(inventory, row):
    """The containers given a device node on this USB device (16f)."""
    found = []
    for key, names in (inventory.get("containers") or {}).items():
        on = key == f"usb:{row.get('bus')}:{row.get('device')}" or (
            row.get("sysfs") and key.startswith("/") and (key == row["sysfs"] or key.startswith(row["sysfs"] + "/")))
        found += [name for name in names if on and name not in found]
    return found


def pci_containers(inventory, row):
    """The containers given a device node on this PCI device, or the NVIDIA GPUs (16f)."""
    found = []
    for key, names in (inventory.get("containers") or {}).items():
        on = (key == "nvidia" and row.get("driver") == "nvidia") or (key.startswith("/") and row["address"] in pci_in(key))
        found += [name for name in names if on and name not in found]
    return found


def usb_why_not(inventory, row, vm_name, by_port):
    label = f"{usb_label(row)} ({row['name']})"
    if not inventory.get("vmsKnown"):
        return "libvirt didn't list the VMs, so KVM Edge can't tell whether another VM has it."
    if row["host"]:
        return f"The host uses {label}: {row['host'][0]}."
    if not (USB_ID.fullmatch(row.get("vendorId") or "") and USB_ID.fullmatch(row.get("productId") or "")):
        return f"{label} has no vendor and product IDs to find it by."
    if by_port and not (row.get("bus") and row.get("device")):
        return f"{label} has no bus and device numbers to find it by."
    others = row.get("vms") or []
    if vm_name in others:
        return f"{vm_name} already has {label}."
    if others:
        return f"{', '.join(others)} already {'has' if len(others) == 1 else 'have'} {label}: a device goes to one VM at a time."
    boxes = usb_containers(inventory, row)
    if boxes:
        return f"The container{'s' if len(boxes) > 1 else ''} {', '.join(boxes)} {'has' if len(boxes) == 1 else 'have'} {label}."
    same = twins(inventory, row)
    if same and not by_port:
        return (f"{', '.join(same)} {'is' if len(same) == 1 else 'are'} the same kind of device, so its IDs don't say which: "
                "give this one by the port it's plugged into.")
    return None


def usb_choices(inventory, vm_name):
    return [{"name": row["name"], "label": usb_label(row), "vendorId": row["vendorId"], "productId": row["productId"],
             "kind": row["kind"], "bus": row["bus"], "device": row["device"], "serial": row.get("serial"),
             "twins": twins(inventory, row), "refused": usb_why_not(inventory, row, vm_name, False),
             "refusedByPort": usb_why_not(inventory, row, vm_name, True)} for row in inventory.get("usb", [])]


def usb_xml(row, by_port):
    """A hostdev for the device: by its IDs, so it's found wherever it's plugged in, or by the port it's in now
    as well. startupPolicy optional lets the VM start while it's unplugged."""
    hostdev = ET.Element("hostdev", mode="subsystem", type="usb", managed="yes")
    source = ET.SubElement(hostdev, "source", startupPolicy="optional")
    ET.SubElement(source, "vendor", id=f"0x{row['vendorId']}")
    ET.SubElement(source, "product", id=f"0x{row['productId']}")
    if by_port:
        ET.SubElement(source, "address", bus=str(row["bus"]), device=str(row["device"]))
    return ET.tostring(hostdev, encoding="unicode")


def check_usb(inventory, name, vm_name, by_port):
    if type(by_port) is not bool:
        raise VmError("byPort must be true or false.")
    row = find_usb(inventory, name)
    reason = usb_why_not(inventory, row, vm_name, by_port)
    if reason:
        raise VmError(reason)
    return row, usb_xml(row, by_port)


def hostdev_key(element, index=0):
    """The key vms.describe_device gives a hostdev, so the page can name one to remove."""
    from .vms import describe_device
    return describe_device(element, index)["key"]


# ---------- PCI devices (VFIO)

PCI_ADDRESS = re.compile(r"([0-9a-f]{4}):([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])")


def pci_label(row):
    named = " ".join(part for part in (row.get("vendor"), row.get("device") or row.get("className")) if part)
    return named or f"{row.get('className') or 'PCI device'} {row.get('vendorId')}:{row.get('deviceId')}"


def behind(inventory):
    """{PCI address: [what a VM has behind it]}: a disk, interface or USB device given to a VM goes with its controller."""
    found = {}

    def add(sysfs, what):
        for address in pci_in(sysfs):
            if what not in found.setdefault(address, []):
                found[address].append(what)
    for disk in inventory.get("disks", []):
        for vm in disk.get("vms") or []:
            add(disk.get("sysfs"), f"its disk {disk['name']}, which {vm} has")
    for nic in inventory.get("nics", []):
        if nic.get("kind") == "physical":
            for vm in nic.get("vms") or []:
                add(nic.get("sysfs"), f"its interface {nic['name']}, which {vm} uses")
    for row in inventory.get("usb", []):
        for vm in row.get("vms") or []:
            add(row.get("sysfs"), f"the USB device {usb_label(row)}, which {vm} has")
    return found


def pci_rows(inventory):
    return {row["address"]: row for row in inventory.get("pci", [])}


def pci_why_not(inventory, row, vm_name):
    """Why the device, with the rest of its IOMMU group, can't go to vm_name, or None."""
    label = f"{pci_label(row)} ({row['address']})"
    iommu = inventory.get("iommu") or {}
    if not iommu.get("on"):
        return f"The IOMMU is off, so no PCI device can be given to a VM safely. {iommu.get('hint') or ''}".strip()
    if not inventory.get("vmsKnown"):
        return "libvirt didn't list the VMs, so KVM Edge can't tell whether another VM has it."
    if row.get("bridge"):
        return f"{label} is a PCI bridge, which stays with the host: give a VM the devices behind it instead."
    if row.get("group") is None:
        return f"{label} has no IOMMU group, so it can't be given to a VM."
    rows, held = pci_rows(inventory), behind(inventory)
    group = [row, *[rows[address] for address in row.get("groupPeers") or [] if address in rows]]
    for member in group:
        alone = member is row
        what = label if alone else f"{member['address']}, in the same IOMMU group"
        whole = "" if alone else " A group goes to a VM whole."
        if member.get("host"):
            return f"The host needs {what}: {member['host'][0]}.{whole}"
        if held.get(member["address"]):
            return f"{what[0].upper() + what[1:]} controls {held[member['address']][0]}.{whole}"
        others = [vm for vm in member.get("vms") or [] if vm != vm_name]
        if others:
            verb = "has" if len(others) == 1 else "have"
            return f"{', '.join(others)} already {verb} {what}: a group goes to one VM at a time."
        boxes = pci_containers(inventory, member)
        if boxes:
            verb = "uses" if len(boxes) == 1 else "use"
            return f"The container{'s' if len(boxes) > 1 else ''} {', '.join(boxes)} {verb} {what}.{whole}"
    if vm_name in (row.get("vms") or []):
        return f"{vm_name} already has {label}."
    return None


def pci_warnings(inventory, row):
    rows = pci_rows(inventory)
    group = [row, *[rows[address] for address in row.get("groupPeers") or [] if address in rows]]
    found = []
    if len(group) > 1:
        peers = ", ".join(f"{pci_label(member)} ({member['address']})" for member in group[1:])
        found.append(f"Its IOMMU group goes with it: {peers}.")
    for member in group:
        if member.get("driver") and member["driver"] != "vfio-pci":
            found.append(f"{member['address']} uses the host's {member['driver']} driver now. libvirt moves it to vfio-pci "
                         "when the VM starts, and back when it stops; the host can't use it in between.")
        for nic in inventory.get("nics", []):
            if nic.get("pci") == member["address"] and (nic.get("addresses") or nic.get("state") == "up"):
                having = f" with {', '.join(nic['addresses'])}" if nic.get("addresses") else ""
                found.append(f"It runs {nic['name']}, which is up{having}: the host loses it while the VM runs.")
    if row.get("gpu"):
        found.append("A GPU may need its ROM, a reset quirk or vendor settings in the guest to work, and some only reset "
                     "when the host restarts. Try it on a host you can reach without it.")
    return found


def pci_choices(inventory, vm_name):
    return [{"address": row["address"], "label": pci_label(row), "className": row.get("className"), "driver": row.get("driver"),
             "group": row.get("group"), "peers": row.get("groupPeers") or [], "gpu": row.get("gpu"),
             "refused": pci_why_not(inventory, row, vm_name), "warnings": pci_warnings(inventory, row)}
            for row in inventory.get("pci", []) if not row.get("bridge")]


def pci_xml(address):
    domain, bus, slot, function = PCI_ADDRESS.fullmatch(address).groups()
    hostdev = ET.Element("hostdev", mode="subsystem", type="pci", managed="yes")
    source = ET.SubElement(hostdev, "source")
    ET.SubElement(source, "address", domain=f"0x{domain}", bus=f"0x{bus}", slot=f"0x{slot}", function=f"0x{function}")
    return ET.tostring(hostdev, encoding="unicode")


def check_pci(inventory, address, vm_name):
    """(row, [(address, XML)] for the device and the rest of its group that vm_name doesn't have yet, warnings)."""
    if not isinstance(address, str) or not PCI_ADDRESS.fullmatch(address):
        raise VmError("Choose a PCI device by its address, such as 0000:02:00.0.")
    row = pci_rows(inventory).get(address)
    if row is None:
        raise VmError(f"The host has no PCI device at {address}.")
    reason = pci_why_not(inventory, row, vm_name)
    if reason:
        raise VmError(reason)
    rows = pci_rows(inventory)
    group = [address, *[peer for peer in row.get("groupPeers") or [] if vm_name not in (rows[peer].get("vms") or [])]]
    return row, [(member, pci_xml(member)) for member in group], pci_warnings(inventory, row)


def pci_group_keys(inventory, key):
    """The keys of a PCI device's IOMMU group peers, so removing one removes the group that can't work apart."""
    if not isinstance(key, str) or not key.startswith("hostdev:pci:"):
        return []
    row = pci_rows(inventory).get(key[len("hostdev:pci:"):])
    return [f"hostdev:pci:{peer}" for peer in (row.get("groupPeers") or [])] if row else []


def check_reattach(inventory, address, running):
    """A device left on vfio-pci that no running VM has, to give back to the host's own driver.
    running is the names of the running VMs."""
    if not isinstance(address, str) or not PCI_ADDRESS.fullmatch(address):
        raise VmError("Choose a PCI device by its address, such as 0000:02:00.0.")
    row = pci_rows(inventory).get(address)
    if row is None:
        raise VmError(f"The host has no PCI device at {address}.")
    if row.get("driver") != "vfio-pci":
        raise VmError(f"{pci_label(row)} isn't on vfio-pci: the host has it already.")
    using = [vm for vm in row.get("vms") or [] if vm in running]
    if using:
        raise VmError(f"{', '.join(using)} {'is' if len(using) == 1 else 'are'} running with it. Stop "
                      f"{'it' if len(using) == 1 else 'them'} first: libvirt gives it back when the VM stops.")
    return row, "pci_" + address.replace(":", "_").replace(".", "_")
