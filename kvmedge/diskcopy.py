"""Copying and converting disk images, moving a VM's disk to another pool, and cloning a
shut-off VM, for the agent. Each runs as a task, with qemu-img.

A disk image can name other files: a qcow2's backing file or external data file, or a VMDK's
extents. qemu-img, running as root, would read those into the copy, so an image brought in from
elsewhere could copy any file on the host into a volume. Every file an image refers to must
therefore be a plain file in a storage pool. The chain is followed one image at a time, and each
is checked before qemu-img opens it (never `--backing-chain`, which opens them all first).

Copies are complete: backing files are folded in, so a copy doesn't depend on the original.
"""

import json
import os
import re
import shutil
import stat
import subprocess
import threading
from xml.etree import ElementTree as ET

from .machines import INACTIVE, VM_NAME, VmError, libvirt_message, preserve_namespaces
from .tasks import EXCLUSIVE, SHARED, Task
from .volumes import PARTIAL, under
from .vms import parse_domain


SOURCE_FORMATS = ("qcow2", "raw", "vmdk", "vdi", "vhdx", "vpc")
TARGET_FORMATS = ("qcow2", "raw")
MAX_CHAIN = 16
MARGIN = 256 * 2 ** 20  # Room left in a pool after a copy, besides what it needs.
PROGRESS = re.compile(r"\((\d+(?:\.\d+)?)/100%\)")
SUFFIXES = (".qcow2", ".raw", ".img", ".vmdk", ".vdi", ".vhdx", ".vhd")
GIB = 2 ** 30


class DiskJob(Task):
    kind = "disk-copy"


def gib(size):
    return f"{size / GIB:.1f} GiB"


def new_name(name, format):
    """A file name for a copy in another format: web.vmdk -> web.qcow2."""
    stem = name
    for suffix in SUFFIXES:
        if stem.lower().endswith(suffix) and len(stem) > len(suffix):
            stem = stem[:-len(suffix)]
            break
    return f"{stem}.{format}"


def recover(record):
    """After a restart: remove what a copy was writing, and copies a clone hadn't finished."""
    removed = 0
    recovery = record.get("recovery") or {}
    for path in (recovery.get("partials") or []) + (recovery.get("made") or []):
        if not isinstance(path, str) or not path.startswith("/"):
            continue
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                os.unlink(path)
                removed += 1
        except FileNotFoundError:
            continue
    return "The part-made copy was removed." if removed else None


class DiskCopy:
    def __init__(self, storage, machines, tool=None, popen=subprocess.Popen, log=print):
        self.storage, self.machines = storage, machines
        self.tool = tool if tool is not None else shutil.which("qemu-img")
        self.popen, self.log = popen, log

    # ---------- reading images

    def need_tool(self):
        if not self.tool:
            raise VmError("This host has no qemu-img, which copies disks. Install it (apt install qemu-utils).")

    def qemu_img(self, *arguments):
        process = self.popen([self.tool, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, err = process.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise VmError("qemu-img took too long to read the image.") from None
        if process.returncode != 0:
            text = err.decode(errors="replace").strip()
            raise VmError(text.splitlines()[-1] if text else "qemu-img couldn't read the image.")
        return out.decode(errors="replace")

    def pool_dirs(self):
        return [os.path.realpath(path) for path in self.storage.pool_paths().values() if path.startswith("/")]

    def volume_groups(self):
        """/dev/GROUP of each LVM pool, whose volumes are links to block devices."""
        found = []
        for name, path in self.storage.pool_paths().items():
            result = self.storage.virsh("pool-dumpxml", name)
            try:
                if result.returncode == 0 and ET.fromstring(result.stdout).get("type") == "logical":
                    found.append(os.path.normpath(path))
            except ET.ParseError:
                continue
        return found

    def inspect(self, path):
        """{format, virtualSize, chain}, having checked every file the image refers to."""
        dirs, groups = self.pool_dirs(), self.volume_groups()
        chain, current, given, top = [], path, None, None
        label = os.path.basename(path)
        while current:
            if len(chain) >= MAX_CHAIN:
                raise VmError(f"{label}'s backing files are nested more than {MAX_CHAIN} deep.")
            real = os.path.realpath(current) if current.startswith("/") else None
            # A logical volume is /dev/GROUP/NAME, a link to /dev/dm-N: it's in the pool by its own name.
            logical = bool(real) and os.path.dirname(os.path.normpath(current)) in groups
            if not real or not (logical or any(under(real, tree) and real != tree for tree in dirs)):
                raise VmError(f"{label} refers to {current}, which isn't a file in a storage pool. KVM Edge only "
                              "copies images whose files are all in pools.")
            try:
                info = os.stat(real)
            except OSError:
                raise VmError(f"{label} refers to {current}, which isn't there.") from None
            if not (stat.S_ISBLK(info.st_mode) if logical else stat.S_ISREG(info.st_mode)):
                raise VmError(f"{current} isn't a plain file or a logical volume, so KVM Edge doesn't copy it.")
            found = json.loads(self.qemu_img("info", "--output", "json", "-U", *(["-f", given] if given else []), real))
            kind = found.get("format")
            if kind not in SOURCE_FORMATS:
                raise VmError(f"{os.path.basename(current)} is a {kind} image. KVM Edge copies {', '.join(SOURCE_FORMATS)}.")
            data = (found.get("format-specific") or {}).get("data") or {}
            if data.get("data-file"):
                raise VmError(f"{os.path.basename(current)} keeps its data in a separate file, which KVM Edge doesn't copy.")
            if kind == "vmdk" and any(os.path.realpath(str(extent.get("filename", ""))) != real
                                      for extent in data.get("extents") or []):
                raise VmError(f"{os.path.basename(current)} is a VMDK made of several files. Export it as a single "
                              "file (monolithic sparse or stream-optimized) and bring that in.")
            chain.append(real)
            if top is None:
                top = {"format": kind, "virtualSize": int(found.get("virtual-size") or 0)}
            current = found.get("full-backing-filename") or found.get("backing-filename")
            given = found.get("backing-filename-format") if current else None
            if given is not None and given not in SOURCE_FORMATS:
                raise VmError(f"{os.path.basename(chain[-1])}'s backing file is a {given} image, which KVM Edge doesn't copy.")
        top["chain"] = chain
        return top

    def required(self, path, kind, out, size):
        """About how much a copy takes, by qemu-img measure; the image's size if it can't tell."""
        try:
            return int(json.loads(self.qemu_img("measure", "--output", "json", "-f", kind, "-O", out, path))["required"])
        except (VmError, ValueError, KeyError, TypeError):
            return size

    def space(self, needs):
        """Refuse when a pool hasn't room: needs is {pool: bytes}."""
        for pool, needed in needs.items():
            self.storage.virsh("pool-refresh", pool)
            result = self.storage.virsh("pool-dumpxml", pool)
            try:
                available = int(ET.fromstring(result.stdout).findtext("available") or "")
            except (ET.ParseError, ValueError):
                continue  # libvirt didn't say; qemu-img reports running out.
            if needed + MARGIN > available:
                raise VmError(f"Pool {pool} has {gib(available)} free, and this needs about {gib(needed)}.")

    def running_users(self, path):
        names = []
        for uuid in self.storage.virsh("list", "--uuid").stdout.split():
            parsed = parse_domain(self.storage.virsh("dumpxml", uuid).stdout or "")
            if parsed and any(disk["source"].get("path") == path for disk in parsed["disks"]):
                names.append(parsed["name"])
        return names

    def disk_path(self, disk):
        """A disk element's file, whether it names the file or a pool volume."""
        source = disk.find("source")
        if source is None or disk.get("type") not in ("file", "block", "volume"):
            return None
        if disk.get("type") in ("file", "block"):
            return source.get("file") or source.get("dev")
        if source.get("pool") and source.get("volume"):
            self.storage.pool(source.get("pool"))
            return self.storage.volume_path(source.get("pool"), source.get("volume"))
        return None

    def pool_of(self, path, what):
        result = self.storage.virsh("vol-pool", path)
        pool = result.stdout.strip() if result.returncode == 0 else ""
        if not pool:
            raise VmError(f"{what} isn't a volume in a storage pool, so KVM Edge doesn't copy it.")
        return pool

    # ---------- running a copy

    def start(self, job, work, partials):
        job.recovery["partials"] = list(partials)
        job.recovery["made"] = []
        job.process = None

        def cancel(task):
            task.cancelled.set()
            if task.process is not None and task.process.poll() is None:
                task.process.terminate()
        job.canceller = cancel
        job.total = 100
        self.storage.tasks.add(job, error=VmError)
        threading.Thread(target=self.finish, args=(job, work), daemon=True, name="disk-copy").start()
        return {"task": job.summary(), "notes": ["It's on the Tasks page until it's done."]}

    def recover(self, record):
        """recover(), and the logical volumes a copy had made."""
        note = recover(record)
        removed = False
        for item in (record.get("recovery") or {}).get("volumes") or []:
            if isinstance(item, list) and len(item) == 2 and all(isinstance(part, str) for part in item):
                removed = self.storage.virsh("vol-delete", "--pool", item[0], item[1]).returncode == 0 or removed
        return note or ("The part-made copy was removed." if removed else None)

    def destination(self, pool, name, out):
        """Where a copy goes: a new file in a directory pool, or a new logical volume in an LVM pool."""
        if self.storage.pool(pool)["type"] == "logical":
            if out != "raw":
                raise VmError("Volumes in an LVM pool are raw: choose raw.")
            if self.storage.volume_path(pool, name):
                raise VmError(f"{pool} already has a volume called {name}.")
            return {"pool": pool, "name": name, "block": True, "final": None, "partial": None}
        final, partial = self.storage.target(pool, name)
        return {"pool": pool, "name": name, "block": False, "final": final, "partial": partial}

    def finish(self, job, work):
        try:
            work(job)
            job.phase, job.done = None, 100
            self.storage.tasks.finish(job, "done")
            self.log(f"{job.title}: done")
        except Exception as error:  # Reported in the task list; the thread must not die silently.
            self.recover({"recovery": job.recovery})
            cancelled = job.cancelled.is_set()
            self.storage.tasks.finish(job, "cancelled" if cancelled else "failed", "Cancelled." if cancelled else str(error))
            self.log(f"{job.title}: {job.state}: {job.error}")

    def convert(self, job, path, kind, out, destination, size):
        """qemu-img convert into a part-file, reading its progress, then the copy takes its name. Into an LVM
        pool, a logical volume of the disk's size is made first, and written in place."""
        if job.cancelled.is_set():
            raise VmError("Cancelled.")
        pool = destination["pool"]
        if destination["block"]:
            self.storage.must(f"Couldn't make {destination['name']} in {pool}", "vol-create-as", pool, destination["name"],
                              f"{max(1, -(-size // GIB))}G")
            job.recovery.setdefault("volumes", []).append([pool, destination["name"]])
            self.storage.tasks.remember(job, volumes=list(job.recovery["volumes"]))
            destination["final"] = self.storage.volume_path(pool, destination["name"])
            arguments = ["-n", path, destination["final"]]  # -n: write into the volume that's there.
        else:
            arguments = [path, destination["partial"]]
        final, partial = destination["final"], destination["partial"]
        process = self.popen([self.tool, "convert", "-p", "-f", kind, "-O", out, *arguments],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        job.process = process
        start = job.done
        share = (100 - start) / max(1, job.recovery.get("left", 1))
        buffer = ""
        while chunk := process.stdout.read1(256) if hasattr(process.stdout, "read1") else process.stdout.read(256):
            buffer = (buffer + chunk.decode(errors="replace"))[-200:]
            found = PROGRESS.findall(buffer)
            if found:
                job.done = min(99, int(start + share * float(found[-1]) / 100))
        error = process.stderr.read().decode(errors="replace").strip()
        process.wait()
        job.process = None
        if job.cancelled.is_set():
            raise VmError("Cancelled.")
        if process.returncode != 0:
            raise VmError(f"qemu-img couldn't copy {os.path.basename(path)}: {error.splitlines()[-1] if error else 'it failed'}")
        job.recovery["left"] = max(1, job.recovery.get("left", 1) - 1)
        if destination["block"]:
            return
        if os.path.lexists(final):
            raise VmError(f"{pool} gained a file called {os.path.basename(final)} meanwhile.")
        os.chmod(partial, 0o600)
        os.rename(partial, final)
        job.recovery["made"].append(final)
        self.storage.tasks.remember(job, made=list(job.recovery["made"]))
        self.storage.virsh("pool-refresh", pool)

    # ---------- what the agent offers

    def output_format(self, format):
        if format not in TARGET_FORMATS:
            raise VmError("Choose qcow2 (grows as it fills, supports snapshots) or raw.")
        return format

    def copy(self, pool, name, toPool, toName, format):
        """Copy a volume into a directory or LVM pool, converting it to qcow2 or raw: bringing in a disk
        from VMware, VirtualBox or Hyper-V, or keeping a copy on another pool."""
        self.need_tool()
        out = self.output_format(format)
        self.storage.pool(pool)
        path = self.storage.volume_path(pool, name)
        if not path:
            raise VmError(f"{pool} has no volume called {name}.")
        destination = self.destination(toPool, toName, out)
        running = self.running_users(path)
        if running:
            raise VmError(f"{', '.join(running)} {'are' if len(running) > 1 else 'is'} running from {name}, so a copy "
                          "wouldn't be consistent. Shut it down first.")
        image = self.inspect(path)
        self.space({toPool: self.required(path, image["format"], out, image["virtualSize"])})
        job = DiskJob(f"Copy {name} from {pool} to {toPool} as {toName}",
                      locks={f"pool:{pool}": SHARED, f"file:{pool}/{name}": SHARED, f"pool:{toPool}": SHARED,
                             f"file:{toPool}/{toName}": EXCLUSIVE},
                      resource={"type": "volume", "id": f"{toPool}/{toName}", "name": toName})
        job.phase = f"Copying {name}" + (f" from {image['format']} to {out}" if image["format"] != out else "")
        self.log(f"Copying {pool}/{name} ({image['format']}) to {toPool}/{toName} ({out})")
        return self.start(job, lambda job: self.convert(job, path, image["format"], out, destination, image["virtualSize"]),
                          [destination["partial"]] if destination["partial"] else [])

    def shut_off(self, uuid, doing):
        vm = self.machines.find(uuid)
        if not vm["persistent"]:
            raise VmError(f"{vm['name']} only exists while it runs, so KVM Edge can't {doing} it.")
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut {vm['name']} down first: KVM Edge can only {doing} it while it's off.")
        if uuid in self.storage.virsh("list", "--all", "--uuid", "--with-managed-save").stdout.split():
            raise VmError(f"{vm['name']} has a saved state, which refers to its disks where they are. Start it, or "
                          "discard the saved state, first.")
        return vm

    def definition(self, vm):
        text = self.machines.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", vm["uuid"])
        preserve_namespaces(text)
        return ET.fromstring(text)

    @staticmethod
    def disk_by_target(root, target):
        for disk in root.findall("devices/disk"):
            node = disk.find("target")
            if node is not None and node.get("dev") == target:
                return disk
        return None

    @staticmethod
    def point_at(disk, path, out, block=False):
        disk.set("type", "block" if block else "file")
        source = disk.find("source")
        for attribute in list(source.attrib):
            del source.attrib[attribute]
        source.set("dev" if block else "file", path)
        for child in disk.findall("backingStore"):
            disk.remove(child)
        driver = disk.find("driver")
        if driver is None:
            driver = ET.SubElement(disk, "driver", name="qemu")
        driver.set("type", out)

    def move(self, uuid, target, pool, name, format, removeOld):
        """Move a shut-off VM's disk to another pool, or another format, and point the VM at it."""
        self.need_tool()
        out = self.output_format(format)
        if type(removeOld) is not bool:
            raise VmError("Say whether to delete the disk where it was.")
        vm = self.shut_off(uuid, "move a disk of")
        if self.machines.virsh("snapshot-list", uuid, "--name").stdout.strip():
            raise VmError(f"{vm['name']} has snapshots, which refer to its disks where they are. Delete them first, or "
                          "copy the disk instead.")
        root = self.definition(vm)
        disk = self.disk_by_target(root, target) if isinstance(target, str) else None
        if disk is None or disk.get("device", "disk") != "disk":
            raise VmError(f"{vm['name']} has no disk {target}.")
        path = self.disk_path(disk)
        if not path:
            raise VmError(f"{target} isn't a file disk, so KVM Edge can't move it.")
        old_pool = self.pool_of(path, target)
        old_name = os.path.basename(path)
        destination = self.destination(pool, name, out)
        image = self.inspect(path)
        self.space({pool: self.required(path, image["format"], out, image["virtualSize"])})
        job = DiskJob(f"Move {vm['name']}'s disk {target} to {pool}",
                      locks={f"vm:{uuid}": EXCLUSIVE, f"pool:{pool}": SHARED, f"file:{pool}/{name}": EXCLUSIVE,
                             f"file:{old_pool}/{old_name}": EXCLUSIVE},
                      resource={"type": "vm", "id": uuid, "name": vm["name"]})
        job.phase = f"Copying {target} to {pool}"

        def work(job):
            self.convert(job, path, image["format"], out, destination, image["virtualSize"])
            final = destination["final"]
            job.phase = f"Pointing {vm['name']} at the copy"
            if self.machines.find(uuid)["state"] not in INACTIVE:
                raise VmError(f"{vm['name']} was started meanwhile, so it still uses {target} where it was.")
            current = self.definition(vm)
            self.point_at(self.disk_by_target(current, target), final, out, destination["block"])
            self.machines.define(vm, ET.tostring(current, encoding="unicode"))
            self.storage.tasks.remember(job, made=[], volumes=[])  # The VM uses the copy now: it stays.
            self.log(f"VM {vm['name']} ({uuid}): disk {target} moved from {path} to {final}")
            if not removeOld:
                job.notes.append(f"The disk where it was, {old_pool}/{old_name}, is kept. Delete it once {vm['name']} "
                                 "starts and works.")
                return
            using = self.storage.users(path, old_pool, old_name)
            built = self.storage.bases(path)
            if using or built:
                others = using + built
                verb = "uses" if len(others) == 1 else "use"
                job.notes.append(f"{old_pool}/{old_name} is kept: {', '.join(others)} still {verb} it.")
                return
            result = self.storage.virsh("vol-delete", "--pool", old_pool, old_name)
            job.notes.append(f"Deleted {old_pool}/{old_name}." if result.returncode == 0
                             else f"Couldn't delete {old_pool}/{old_name}: {libvirt_message(result)}")

        self.log(f"Moving VM {vm['name']}'s disk {target} to {pool}/{name} ({out})")
        return self.start(job, work, [destination["partial"]] if destination["partial"] else [])

    def clone(self, uuid, name):
        """A new VM like a shut-off one, with copies of its disks, a new UUID and new MAC addresses."""
        self.need_tool()
        vm = self.shut_off(uuid, "clone")
        if not isinstance(name, str) or not VM_NAME.fullmatch(name):
            raise VmError("Name the clone with letters, numbers, dots, hyphens, underscores or plus signs.")
        if self.machines.virsh("dominfo", name).returncode == 0:
            raise VmError(f"There's already a VM called {name}.")
        root = self.definition(vm)
        plans, needs, locks = [], {}, {f"vm:{uuid}": EXCLUSIVE}
        devices = root.find("devices")
        for disk in list(devices.findall("disk")):
            target = disk.find("target").get("dev")
            device = disk.get("device", "disk")
            path = self.disk_path(disk) if disk.find("source") is not None else None
            if device == "cdrom":
                if path and os.path.basename(path).endswith("-cidata.iso"):
                    devices.remove(disk)  # The original's cloud-init seed, which goes when it does.
                continue
            if disk.find("readonly") is not None or disk.find("shareable") is not None:
                continue  # Shared with the original, as it was.
            if device != "disk" or not path:
                raise VmError(f"{vm['name']}'s {target} isn't a file disk, so KVM Edge can't copy it.")
            pool = self.pool_of(path, target)
            image = self.inspect(path)
            if self.storage.pool(pool)["type"] == "logical":
                out, copy_name = "raw", f"{name}-{target}"  # Beside it, as another logical volume.
            else:
                out = image["format"] if image["format"] in TARGET_FORMATS else "qcow2"
                copy_name = f"{name}-{target}.{out}"
            destination = self.destination(pool, copy_name, out)
            plans.append({"disk": disk, "target": target, "path": path, "format": image["format"], "out": out,
                          "destination": destination, "size": image["virtualSize"]})
            needs[pool] = needs.get(pool, 0) + self.required(path, image["format"], out, image["virtualSize"])
            locks.update({f"pool:{pool}": SHARED, f"file:{pool}/{copy_name}": EXCLUSIVE,
                          f"file:{pool}/{os.path.basename(path)}": SHARED})
        self.space(needs)
        nvram = root.find("os/nvram")
        nvram_copy = None
        if nvram is not None and (nvram.text or "").startswith("/") and os.path.isfile(nvram.text):
            nvram_copy = (nvram.text, os.path.join(os.path.dirname(nvram.text), f"{name}_VARS.fd"))
            if os.path.lexists(nvram_copy[1]):
                raise VmError(f"{nvram_copy[1]} is already there, so the clone's firmware settings would overwrite it.")
        root.find("name").text = name
        for element in root.findall("uuid"):
            root.remove(element)
        for interface in devices.findall("interface"):
            for mac in interface.findall("mac"):
                interface.remove(mac)  # libvirt makes new ones.
        tpm = devices.find("tpm") is not None
        job = DiskJob(f"Clone {vm['name']} as {name}", locks=locks, resource={"type": "vm", "id": uuid, "name": vm["name"]})
        job.recovery["left"] = max(1, len(plans))

        def work(job):
            for index, plan in enumerate(plans):
                job.phase = f"Copying {plan['target']} ({index + 1} of {len(plans)})"
                self.convert(job, plan["path"], plan["format"], plan["out"], plan["destination"], plan["size"])
                self.point_at(plan["disk"], plan["destination"]["final"], plan["out"], plan["destination"]["block"])
            job.phase = f"Defining {name}"
            if nvram_copy:
                descriptor = os.open(nvram_copy[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                self.storage.tasks.remember(job, made=job.recovery["made"] + [nvram_copy[1]])
                with open(nvram_copy[0], "rb") as source, os.fdopen(descriptor, "wb") as destination:
                    shutil.copyfileobj(source, destination)
                nvram.text = nvram_copy[1]
            result = self.machines.with_xml(ET.tostring(root, encoding="unicode"),
                                            lambda path: self.machines.virsh("define", path))
            if result.returncode != 0:
                raise VmError(f"libvirt refused the clone: {libvirt_message(result)}")
            self.storage.tasks.remember(job, made=[], volumes=[])
            job.notes.append(f"{name} has new MAC addresses, so its own addresses. Inside, it's still a copy of "
                             f"{vm['name']}: the same host name, machine ID and SSH host keys. Change them before both "
                             "run on the same network.")
            if tpm:
                job.notes.append("Its TPM starts empty: anything sealed to the original's, such as BitLocker, needs "
                                 "its recovery key.")
            self.log(f"VM {vm['name']} ({uuid}) cloned as {name}")

        self.log(f"Cloning VM {vm['name']} as {name}: {len(plans)} disk{'s' if len(plans) != 1 else ''}")
        return self.start(job, work, [plan["destination"]["partial"] for plan in plans if plan["destination"]["partial"]])
