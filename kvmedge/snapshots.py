"""VM snapshots: reading them for the UI, and taking, reverting to, and deleting them in the agent.

A VM whose writable disks are all qcow2 and that boots with BIOS gets internal
snapshots, kept inside its qcow2 files. Others (UEFI firmware keeps its variables
in a raw file, and raw disks can't hold snapshots) get external snapshots: each
disk continues in a new qcow2 file on top of the old one, next to it in its pool.
libvirt reverts to external snapshots from version 9.9 on, so older hosts can only
snapshot the first kind. A snapshot of a running VM includes its memory, so
reverting to it brings the VM back running where it was, unless it's external and
taken disk-only, optionally with the guest agent freezing the guest's filesystems.

Deleting an external snapshot merges its files into the disks, which takes a while:
the agent runs it as a task, with libvirt's block job progress, and says what the
disks are on if it fails.
"""

import os
from pathlib import Path
import re
import threading
from xml.etree import ElementTree as ET

from .machines import INACTIVE, VmError, libvirt_message
from .tasks import EXCLUSIVE, Task


NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_DESCRIPTION = 500
MAX_SNAPSHOTS = 100
EXTERNAL_REVERT = (9, 9, 0)
# Memory of external snapshots of running VMs, by VM UUID. Root-only, outside any pool.
MEMORY_DIR = Path("/var/lib/libvirt/qemu/snapshot-memory")
MAX_CHAIN = 16  # Backing files followed per disk.
GUEST_AGENT = "org.qemu.guest_agent.0"
PERCENT = re.compile(r"\[\s*(\d+(?:\.\d+)?)\s*%\s*\]")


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
        "disks": [disk.get("name") for disk in disks if disk.get("name") and disk.get("snapshot") != "no"],
    }


def guest_agent(root):
    """connected, disconnected, or None when the VM has no guest agent channel. Only a running
    VM's definition says whether the agent answers; a shut-off one's has no state."""
    for channel in root.findall("devices/channel"):
        target = channel.find("target")
        if target is not None and target.get("name") == GUEST_AGENT:
            return target.get("state") or "disconnected"
    return None


def chains(root, virsh):
    """[{target, files}] for each disk a snapshot covers: its file, then the files it's built on,
    top first. A running VM's definition lists them; otherwise each volume says what it's on."""
    found = []
    for target, disk, covered in writable_disks(root):
        source = disk.find("source")
        top = source.get("file") if source is not None else None
        if not covered or not top:
            continue
        files, store = [top], disk.find("backingStore")
        while store is not None and len(files) < MAX_CHAIN:
            below = store.find("source")
            if below is None or not below.get("file"):
                break
            files.append(below.get("file"))
            store = store.find("backingStore")
        while len(files) == 1 or (store is None and len(files) < MAX_CHAIN):
            xml = virsh("vol-dumpxml", files[-1])
            try:
                below = ET.fromstring(xml).findtext("backingStore/path") if xml else None
            except ET.ParseError:
                below = None
            if not below or below in files:
                break
            files.append(below)
        found.append({"target": target, "files": files})
    return found


def tree(snapshots):
    """The snapshots in tree order: each followed by the ones taken from it, oldest first, with
    its depth and how many follow from it."""
    known = {item["name"] for item in snapshots}
    children = {}
    for item in snapshots:
        children.setdefault(item["parent"] if item["parent"] in known else None, []).append(item)
    ordered, seen = [], set()

    def visit(parent, depth):
        for item in sorted(children.get(parent, []), key=lambda entry: (entry["created"] or 0, entry["name"])):
            if item["name"] in seen:
                continue
            seen.add(item["name"])
            ordered.append({**item, "depth": depth, "children": len(children.get(item["name"], []))})
            visit(item["name"], depth + 1)
    visit(None, 0)
    # A loop in libvirt's metadata would leave some out: they go last, at the top level.
    ordered += [{**item, "depth": 0, "children": 0} for item in snapshots if item["name"] not in seen]
    return ordered


def chains_text(found):
    return "; ".join(f"{item['target']}: {' → '.join(os.path.basename(path) for path in item['files'])}" for item in found)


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
        item.pop("disks")
    current = (virsh("snapshot-current", uuid, "--name") or "").strip() or None
    return {"snapshots": tree(snapshots), "current": current, "method": how, "reason": reason,
            "chains": chains(root, virsh), "guestAgent": guest_agent(root)}


class Merge(Task):
    """Deleting an external snapshot: libvirt merges its files into the disks."""

    kind = "snapshot-delete"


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

    def create(self, uuid, name, description, memory=None, quiesce=None):
        """memory: whether a running VM's snapshot keeps its memory (the default), or only its disks,
        which external snapshots allow. quiesce: freeze the guest's filesystems first, through its
        guest agent, for a disk-only snapshot."""
        vm = self.machines.find(uuid)
        if memory is not None and not isinstance(memory, bool) or quiesce is not None and not isinstance(quiesce, bool):
            raise VmError("memory and quiesce are true or false.")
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
        running = vm["state"] not in INACTIVE
        keep_memory = running and memory is not False
        if running and how == "internal" and memory is False:
            raise VmError(f"{vm['name']}'s snapshots are kept inside its disks, and libvirt can't take one of those "
                          "without memory while it runs. Shut it down for a snapshot of its disks alone.")
        if quiesce:
            if not running:
                raise VmError(f"{vm['name']} is shut off, so its disks are already consistent: there's nothing to freeze.")
            if keep_memory:
                raise VmError("The guest's filesystems can only be frozen for a snapshot of its disks alone, without memory.")
            if guest_agent(root) != "connected":
                raise VmError(f"{vm['name']}'s guest agent isn't answering, so its filesystems can't be frozen. "
                              "Install and start qemu-guest-agent in it, or take the snapshot without freezing.")
        arguments = ["snapshot-create-as", uuid, "--name", name, "--atomic"]
        if description.strip():
            arguments += ["--description", description.strip()]
        if how == "external":
            for target, _disk, covered in writable_disks(root):
                arguments += ["--diskspec", f"{target},snapshot={'external' if covered else 'no'}"]
            if keep_memory:
                folder = self.memory_dir / uuid
                folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                arguments += ["--memspec", f"file={folder / (name + '.mem')},snapshot=external"]
            else:
                arguments.append("--disk-only")
            if quiesce:
                arguments.append("--quiesce")
        self.machines.must(f"Couldn't take a snapshot of {vm['name']}", *arguments)
        if how == "external":
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): took {how} snapshot {name}"
                 + (" without memory" if running and not keep_memory else "") + (", quiesced" if quiesce else ""))
        notes = []
        if how == "external":
            notes.append(f"Each of {vm['name']}'s disks now continues in a new file next to it, on top of the snapshot.")
        if quiesce:
            notes.append("The guest agent froze its filesystems while it was taken, so they're consistent.")
        elif running and not keep_memory:
            notes.append("It holds the disks only, as if the power had been cut then: reverting to it starts the VM "
                         "from them, shut off, and files open at the time may need checking.")
        return {"snapshot": {"name": name, "method": how, "memory": keep_memory, "quiesced": bool(quiesce)}, "notes": notes}

    def revert(self, uuid, name):
        vm, snapshot = self.snapshot(uuid, name)
        result = self.machines.virsh("snapshot-revert", uuid, name)
        if result.returncode != 0:
            raise VmError(f"Couldn't revert {vm['name']} to {name}: {libvirt_message(result)}")
        if snapshot["external"]:
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): reverted to snapshot {name}")
        return {"vm": self.machines.find(uuid)}

    def delete(self, uuid, name, tasks=None):
        """Delete a snapshot. An external one's files are merged into the disks: with tasks, that
        runs as a task, and the answer is the task."""
        vm, snapshot = self.snapshot(uuid, name)
        if not (snapshot["external"] and tasks is not None):
            self.remove(vm, uuid, name, snapshot)
            return {}
        job = Merge(f"Delete snapshot {name} of {vm['name']}", locks={f"vm:{uuid}": EXCLUSIVE},
                    resource={"type": "vm", "id": uuid, "name": vm["name"]})
        job.phase, job.total = "Merging its files into the disks", 100
        tasks.add(job, error=VmError)
        tasks.remember(job, vm=uuid, snapshot=name)
        threading.Thread(target=self.merge, args=(job, tasks, vm, uuid, name, snapshot), daemon=True,
                         name="snapshot-merge").start()
        return {"task": job.summary(), "notes": [f"libvirt is merging {name}'s files into {vm['name']}'s disks. "
                                                 "It's on the Tasks page until it's done."]}

    def remove(self, vm, uuid, name, snapshot, job=None):
        result = self.machines.virsh("snapshot-delete", uuid, name, **({"long": True} if job else {}))
        if result.returncode != 0:
            message = f"Couldn't delete snapshot {name} of {vm['name']}: {libvirt_message(result)}"
            if snapshot["external"]:
                self.refresh_pools()
                xml = self.machines.virsh("dumpxml", uuid)
                found = chains(ET.fromstring(xml.stdout), self.read_only) if xml.returncode == 0 else []
                if found:
                    message += f" Its disks are now on: {chains_text(found)}."
            raise VmError(message)
        memory = snapshot["memoryFile"]
        # libvirt may leave an external snapshot's memory behind; remove it if it's one KVM Edge made.
        if memory and Path(memory).parent == self.memory_dir / uuid:
            Path(memory).unlink(missing_ok=True)
        if snapshot["external"]:
            self.refresh_pools()
        self.log(f"VM {vm['name']} ({uuid}): deleted snapshot {name}")

    def read_only(self, *arguments):
        result = self.machines.virsh(*arguments)
        return result.stdout if result.returncode == 0 else None

    def merge(self, job, tasks, vm, uuid, name, snapshot):
        """The task's thread: delete the snapshot while another thread reads the block jobs' progress."""
        finished = threading.Event()
        targets = snapshot["disks"]

        def watch():
            while not finished.wait(1):
                for target in targets:
                    output = self.read_only("blockjob", uuid, target, "--info") or ""
                    match = PERCENT.search(output)
                    if match:
                        job.phase, job.done = f"Merging {target}", int(float(match.group(1)))
                        break
        watcher = threading.Thread(target=watch, daemon=True, name="snapshot-merge-progress")
        watcher.start()
        try:
            self.remove(vm, uuid, name, snapshot, job)
            job.phase, job.done = None, 100
            tasks.finish(job, "done")
        except Exception as error:  # Reported in the task list; the thread must not die silently.
            tasks.finish(job, "failed", str(error))
            self.log(f"VM {vm['name']} ({uuid}): deleting snapshot {name} failed: {error}")
        finally:
            finished.set()

    @staticmethod
    def recover(record):
        """After a restart during a merge: libvirt carries on with it, or stops it, by itself."""
        return ("The agent stopped while libvirt was merging the snapshot. libvirt finishes or abandons the merge "
                "itself: open the VM's Snapshots to see whether the snapshot is still there, and delete it again if so.")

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
