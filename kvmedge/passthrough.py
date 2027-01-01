"""Giving a VM the host's own hardware: whole disks and partitions (16c).

Every check reads the hardware inventory (hardware.gather), which already follows mounts,
swap, and the LVM, RAID and dm-crypt volumes built on a device, and reads every VM's saved and
running definitions. A device is given:
- by its stable name (/dev/disk/by-id, else by-path), never /dev/sdX, which can change at boot;
- to one VM at a time: a disk or partition another VM has, or the disk under a partition another
  VM has (or a partition of a disk another VM has), is refused, read-only or not;
- never while the host uses it, or anything on it.
Nothing is formatted, partitioned or wiped. Detaching leaves the device as it was.
"""

from .hardware import main_reason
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
