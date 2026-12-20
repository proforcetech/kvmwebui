"""VM snapshots: reading them for the UI, and taking, reverting to, and deleting them in the agent.

A VM whose writable disks are all qcow2 and that boots with BIOS gets internal
snapshots, kept inside its qcow2 files. Others (UEFI firmware keeps its variables
in a raw file, and raw disks can't hold snapshots) get external snapshots: each
disk continues in a new qcow2 file on top of the old one, next to it in its pool.
libvirt reverts to external snapshots from version 9.9 on, so older hosts can only
snapshot the first kind. A snapshot of a running VM includes its memory, so
reverting to it brings the VM back running where it was.
"""

import os
from pathlib import Path
import re
from xml.etree import ElementTree as ET

from .machines import INACTIVE, VmError, libvirt_message


NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_DESCRIPTION = 500
MAX_SNAPSHOTS = 100
EXTERNAL_REVERT = (9, 9, 0)
# Memory of external snapshots of running VMs, by VM UUID. Root-only, outside any pool.
MEMORY_DIR = Path("/var/lib/libvirt/qemu/snapshot-memory")


def parse_version(text):
    """libvirt's version from `virsh version`: the daemon's, else the library's."""
    found = {}
    for line in (text or "").splitlines():
        match = re.match(r"\s*(Running against daemon|Using library):\s*(?:libvirt\s+)?(\d+)\.(\d+)\.(\d+)", line)
        if match:
            found[match.group(1)] = tuple(int(part) for part in match.groups()[1:])
    return found.get("Running against daemon") or found.get("Using library")


def writable_disks(root):
    """(target, disk element) for each disk a snapshot covers: not CD-ROMs, read-only, or shared disks."""
    found = []
    for disk in root.findall("devices/disk"):
        target = disk.find("target")
        if target is None or not target.get("dev"):
            continue
        covered = (disk.get("device", "disk") == "disk" and disk.find("readonly") is None
                   and disk.find("shareable") is None)
        found.append((target.get("dev"), disk, covered))
    return found


def uefi(root):
    os_element = root.find("os")
    if os_element is None:
        return False
    loader = os_element.find("loader")
    return os_element.get("firmware") == "efi" or (loader is not None and loader.get("type") == "pflash")


def method(root, version):
    """("internal" or "external", None) for how this VM's snapshots are taken, or (None, why not)."""
    name = root.findtext("name") or "This VM"
    covered = [disk for _target, disk, yes in writable_disks(root) if yes]
    if not covered:
        return None, f"{name} has no disks to snapshot."
    formats = {(disk.find("driver").get("type") if disk.find("driver") is not None else "raw") for disk in covered}
    if formats == {"qcow2"} and not uefi(root):
        return "internal", None
    why = "it boots with UEFI firmware" if uefi(root) else "it has disks that aren't qcow2"
    if not version or version < EXTERNAL_REVERT:
        shown = ".".join(map(str, version)) if version else "on this host"
        return None, (f"{name} needs external snapshots, because {why}, and libvirt {shown} can't revert to those. "
                      "libvirt 9.9 or newer can.")
    if any(disk.get("type") not in ("file", "volume") for disk in covered):
        return None, f"{name} needs external snapshots, because {why}, and it has disks that aren't files."
    return "external", None


def parse_snapshot(text):
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    if root.tag != "domainsnapshot" or not root.findtext("name"):
        return None
    memory = root.find("memory")
    disks = root.findall("disks/disk")
    external = (memory is not None and memory.get("snapshot") == "external") or any(
        disk.get("snapshot") == "external" for disk in disks)
    created = root.findtext("creationTime") or ""
    return {
        "name": root.findtext("name"),
        "description": (root.findtext("description") or "").strip(),
        "state": (root.findtext("state") or "").replace("shutoff", "shut-off").replace("disk-snapshot", "disk-only"),
        "parent": root.findtext("parent/name"),
        "created": int(created) if created.isdigit() else None,
        "memory": memory is not None and memory.get("snapshot") in ("internal", "external"),
        "external": external,
        "memoryFile": memory.get("file") if memory is not None and memory.get("snapshot") == "external" else None,
    }


def names(output):
    return [line.strip() for line in (output or "").splitlines() if line.strip()][:MAX_SNAPSHOTS]


def read(uuid, virsh):
    """What the VM page shows: its snapshots, oldest first, the current one, and how new
    ones are taken. virsh returns stdout, or None when the command fails."""
    xml = virsh("dumpxml", uuid)
    if xml is None:
        return None
    root = ET.fromstring(xml)
    how, reason = method(root, parse_version(virsh("version")))
    snapshots = [item for item in (parse_snapshot(virsh("snapshot-dumpxml", uuid, name) or "")
                                   for name in names(virsh("snapshot-list", uuid, "--name"))) if item]
    for item in snapshots:
        item.pop("memoryFile")
    snapshots.sort(key=lambda item: (item["created"] or 0, item["name"]))
    current = (virsh("snapshot-current", uuid, "--name") or "").strip() or None
    return {"snapshots": snapshots, "current": current, "method": how, "reason": reason}


class Snapshots:
    def __init__(self, machines, memory_dir=MEMORY_DIR, log=print):
        self.machines = machines
        self.memory_dir = Path(memory_dir)
        self.log = log

    def existing(self, uuid):
        """{name: parsed snapshot} for a VM."""
        found = {}
        for name in names(self.machines.virsh("snapshot-list", uuid, "--name").stdout):
            result = self.machines.virsh("snapshot-dumpxml", uuid, name)
            parsed = parse_snapshot(result.stdout) if result.returncode == 0 else None
            if parsed:
                found[name] = parsed
        return found

    def snapshot(self, uuid, name):
        vm = self.machines.find(uuid)
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise VmError("That isn't a snapshot's name.")
        snapshots = self.existing(uuid)
        if name not in snapshots:
            raise VmError(f"{vm['name']} has no snapshot called {name}. Reload the page.")
        return vm, snapshots[name]

    def refresh_pools(self):
        """External snapshots add and remove files in the disks' pools."""
        for pool in names(self.machines.virsh("pool-list", "--name").stdout):
            self.machines.virsh("pool-refresh", pool)

    # ---------- commands

    def create(self, uuid, name, description):
        vm = self.machines.find(uuid)
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise VmError("Name the snapshot with up to 64 letters, numbers, dots, hyphens, and underscores, "
                          "starting with a letter or number.")
        if not isinstance(description, str) or len(description) > MAX_DESCRIPTION or any(
                ord(char) < 32 and char not in "\n\t" for char in description):
            raise VmError(f"The description is text of up to {MAX_DESCRIPTION} characters.")
        if vm["state"] not in INACTIVE | {"running", "paused"}:
            raise VmError(f"{vm['name']} is {vm['state']}. Wait until it's running or shut off.")
        snapshots = self.existing(uuid)
        if name in snapshots:
            raise VmError(f"{vm['name']} already has a snapshot called {name}.")
        if len(snapshots) >= MAX_SNAPSHOTS:
            raise VmError(f"{vm['name']} has {MAX_SNAPSHOTS} snapshots. Delete some first.")
        root = ET.fromstring(self.machines.must(f"Can't read {vm['name']}'s disks", "dumpxml", uuid))
        version = parse_version(self.machines.virsh("version").stdout)
        how, reason = method(root, version)
        if how is None:
            raise VmError(reason)
        arguments = ["snapshot-create-as", uuid, "--name", name, "--atomic"]
        if description.strip():
            arguments += ["--description", description.strip()]
        running = vm["state"] not in INACTIVE
        if how == "external":
            for target, _disk, covered in writable_disks(root):
                arguments += ["--diskspec", f"{target},snapshot={'external' if covered else 'no'}"]
            if running:
                folder = self.memory_dir / uuid
                folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                arguments += ["--memspec", f"file={folder / (name + '.mem')},snapshot=external"]
            else:
                arguments.append("--disk-only")
        self.machines.must(f"Couldn't take a snapshot of {vm['name']}", *arguments)
        if how == "external":
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): took {how} snapshot {name}")
        notes = []
        if how == "external":
            notes.append(f"Each of {vm['name']}'s disks now continues in a new file next to it, on top of the snapshot.")
        return {"snapshot": {"name": name, "method": how, "memory": running}, "notes": notes}

    def revert(self, uuid, name):
        vm, snapshot = self.snapshot(uuid, name)
        result = self.machines.virsh("snapshot-revert", uuid, name)
        if result.returncode != 0:
            raise VmError(f"Couldn't revert {vm['name']} to {name}: {libvirt_message(result)}")
        if snapshot["external"]:
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): reverted to snapshot {name}")
        return {"vm": self.machines.find(uuid)}

    def delete(self, uuid, name):
        vm, snapshot = self.snapshot(uuid, name)
        result = self.machines.virsh("snapshot-delete", uuid, name)
        if result.returncode != 0:
            raise VmError(f"Couldn't delete snapshot {name} of {vm['name']}: {libvirt_message(result)}")
        memory = snapshot["memoryFile"]
        # libvirt may leave an external snapshot's memory behind; remove it if it's one KVM Edge made.
        if memory and Path(memory).parent == self.memory_dir / uuid:
            Path(memory).unlink(missing_ok=True)
        if snapshot["external"]:
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): deleted snapshot {name}")
        return {}

    def check_delete_vm(self, uuid):
        """Deleting a VM with external snapshots would leave their files behind, unused but kept."""
        vm = self.machines.find(uuid)
        external = [name for name, item in self.existing(uuid).items() if item["external"]]
        if external:
            raise VmError(f"{vm['name']} has snapshots kept in separate files ({', '.join(external[:5])}"
                          f"{'…' if len(external) > 5 else ''}). Delete them first, so their files go too.")

    def forget_vm(self, uuid):
        """Remove a deleted VM's (empty) folder for snapshot memory."""
        try:
            os.rmdir(self.memory_dir / uuid)
        except OSError:
            pass
