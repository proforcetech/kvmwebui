"""Changing virtual machines, for the root agent.

Each request names a VM by its UUID and asks for one thing: a power action, new
settings, or deletion. Arguments are checked here, and libvirt does the work
through virsh with fixed arguments, so a request can never pass libvirt raw XML
or a file path of its choosing.
"""

from copy import deepcopy
import io
import os
import re
import secrets
import stat
import tempfile
import time
from xml.etree import ElementTree as ET

from .capabilities import parse_domcaps
from .vms import UUID, boot_keys, disk_tuning, expand_cpus, host_capacity, owned, parse_domain, to_bytes


LIBVIRT_URI = "qemu:///system"
VM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
DISK_TARGET = re.compile(r"[a-z]{2,3}[a-z0-9]{1,4}")
POOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
VOLUME_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
NETWORK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
MIN_MEMORY_MIB = 128
CPU_MODES = ("host-passthrough", "host-model", "custom")
CPU_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
MAX_TOPOLOGY = 256  # Sockets, cores or threads.
MAX_DISKS = 32
# virsh domstate's words, and the action each state allows.
INACTIVE = {"shut off", "crashed"}
LONG_TIMEOUT = 6 * 3600  # Seconds virsh may take for long work (Machines.virsh(long=True)).
DISK_CACHES = ("default", "none", "writeback", "writethrough", "directsync")
DISK_IO = ("default", "native", "threads", "io_uring")
DISK_DISCARD = ("default", "unmap", "ignore")
DISK_SERIAL = re.compile(r"[A-Za-z0-9._-]{1,20}")
NIC_MODELS = ("virtio", "e1000e", "e1000", "rtl8139")
NVRAM_DIR = "/var/lib/libvirt/qemu/nvram"
CLIPBOARD_CHANNEL = ("<channel type='qemu-vdagent'><source><clipboard copypaste='yes'/><mouse mode='client'/></source>"
                     "<target type='virtio' name='com.redhat.spice.0'/></channel>")
POWER = {
    "start": (("start",), INACTIVE, "start"),
    "shutdown": (("shutdown",), {"running", "idle", "blocked"}, "shut down"),
    "reboot": (("reboot",), {"running", "idle", "blocked"}, "reboot"),
    "reset": (("reset",), {"running", "idle", "blocked", "paused", "in shutdown"}, "reset"),
    "forceoff": (("destroy",), {"running", "idle", "blocked", "paused", "in shutdown", "pmsuspended"}, "force off"),
    "pause": (("suspend",), {"running", "idle", "blocked"}, "pause"),
    "resume": (("resume",), {"paused"}, "resume"),
    # Its memory to disk, and stopped: the next start carries on where it was.
    "save": (("managedsave",), {"running", "idle", "blocked", "paused"}, "save the state of"),
    "discard-save": (("managedsave-remove",), INACTIVE, "discard the saved state of"),
}
MAX_MANY = 64  # VMs in one request for several.
STATE_WORDS = {"shut off": "shut off", "crashed": "crashed", "paused": "paused", "in shutdown": "shutting down",
               "pmsuspended": "suspended by its guest", "running": "running", "idle": "running", "blocked": "running"}


class VmError(RuntimeError):
    """A request about a VM that can't be carried out, in words for the UI."""


def libvirt_message(result):
    """The useful part of virsh's error output: its last "error:" line, without the prefix."""
    found = [line.strip().removeprefix("error:").strip()
             for line in (result.stderr or result.stdout or "").splitlines() if line.strip()]
    return found[-1] if found else "libvirt gave no reason"


def preserve_namespaces(text):
    """Keep the prefixes of namespaced metadata (such as libosinfo) when the XML is written back."""
    for _, (prefix, uri) in ET.iterparse(io.StringIO(text), events=("start-ns",)):
        if prefix and not re.fullmatch(r"ns\d+", prefix):
            ET.register_namespace(prefix, uri)


def set_vcpus(root, count):
    vcpu = root.find("vcpu")
    if vcpu is None:
        vcpu = ET.SubElement(root, "vcpu")
    vcpu.text = str(count)
    vcpu.attrib.pop("current", None)
    topology = root.find("cpu/topology")
    if topology is not None:
        # Each topology level must multiply to the vCPU count. Keep threads per core
        # when they divide it, and put the rest in one socket.
        threads = int(topology.get("threads", "1") or 1)
        if count % threads:
            threads = 1
        for level in ("sockets", "dies", "clusters"):
            if level in topology.attrib:
                topology.set(level, "1")
        topology.set("cores", str(count // threads))
        topology.set("threads", str(threads))


def set_current(vcpu, count, maximum):
    if count == maximum:
        vcpu.attrib.pop("current", None)
    else:
        vcpu.set("current", str(count))


def set_memory(root, mib):
    for tag in ("memory", "currentMemory"):
        element = root.find(tag)
        if element is None:
            element = ET.SubElement(root, tag)
        element.set("unit", "KiB")
        element.text = str(mib * 1024)


class Machines:
    def __init__(self, run, capacity=host_capacity, log=print, nvram_dir=NVRAM_DIR):
        self.run = run  # Host.run: (*command, check=False) -> CompletedProcess
        self.capacity = capacity
        self.log = log
        self.nvram_dir = nvram_dir

    # ---------- plumbing

    def virsh(self, *arguments, long=False):
        """long: for work that can outlast the usual timeout, such as merging a snapshot's files."""
        return self.run("virsh", "-q", "-c", LIBVIRT_URI, *arguments, check=False,
                        **({"timeout": LONG_TIMEOUT} if long else {}))

    def must(self, failure, *arguments):
        result = self.virsh(*arguments)
        if result.returncode != 0:
            raise VmError(f"{failure}: {libvirt_message(result)}")
        return result.stdout

    def find(self, uuid):
        """The VM's name, state, and whether libvirt keeps its definition."""
        if not isinstance(uuid, str) or not UUID.fullmatch(uuid):
            raise VmError("That isn't a VM's UUID.")
        result = self.virsh("dominfo", uuid)
        if result.returncode != 0:
            raise VmError("That VM doesn't exist any more. Reload the page.")
        info = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(":")
            info[key.strip().lower()] = value.strip()
        return {"uuid": uuid, "name": info.get("name", uuid), "state": info.get("state", "unknown"),
                "persistent": info.get("persistent") == "yes", "autostart": info.get("autostart") == "enable"}

    # ---------- commands

    def power(self, uuid, action):
        if not isinstance(action, str) or action not in POWER:
            raise VmError(f"Unknown action. Choose one of: {', '.join(POWER)}.")
        vm = self.find(uuid)
        command, allowed, verb = POWER[action]
        state = vm["state"]
        if action == "resume" and state == "pmsuspended":
            command = ("dompmwakeup",)  # The guest suspended itself; wake it up.
        elif state not in allowed:
            if action == "start":
                raise VmError(f"{vm['name']} is already running.")
            if state in INACTIVE:
                raise VmError(f"{vm['name']} isn't running.")
            raise VmError(f"{vm['name']} can't {verb} while it's {STATE_WORDS.get(state, state)}.")
        self.must(f"Couldn't {verb} {vm['name']}", *command, uuid)
        self.log(f"VM {vm['name']} ({uuid}): {action}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": []}

    def power_many(self, uuids, action, check=lambda uuid: None):
        """The same power action for several VMs, each on its own: [{uuid, name, error}]. check(uuid) raises
        when another task holds the VM."""
        if not isinstance(uuids, list) or not 1 <= len(uuids) <= MAX_MANY or len(set(map(str, uuids))) != len(uuids):
            raise VmError(f"Choose from 1 to {MAX_MANY} different VMs.")
        if not isinstance(action, str) or action not in POWER:
            raise VmError(f"Unknown action. Choose one of: {', '.join(POWER)}.")
        results = []
        for uuid in uuids:
            try:
                check(uuid)
                name = self.power(uuid, action)["vm"]["name"]
                results.append({"uuid": uuid, "name": name, "error": None})
            except VmError as error:
                results.append({"uuid": uuid, "name": None, "error": str(error)})
        return {"results": results, "notes": []}

    def checked_settings(self, vm, name, vcpus, memory_mib, autostart):
        capacity = self.capacity()
        if name is not None and (not isinstance(name, str) or not VM_NAME.fullmatch(name)):
            raise VmError("Name the VM with letters, numbers, dots, hyphens, underscores, or plus signs, "
                          "up to 64 characters, starting with a letter or number.")
        if vcpus is not None and (type(vcpus) is not int or not 1 <= vcpus <= capacity["cpus"]):
            raise VmError(f"Choose between 1 and {capacity['cpus']} vCPUs, the number of CPUs this host has.")
        most = capacity["memoryMiB"] or 1024 * 1024
        if memory_mib is not None and (type(memory_mib) is not int or not MIN_MEMORY_MIB <= memory_mib <= most):
            raise VmError(f"Choose between {MIN_MEMORY_MIB} MiB and {most} MiB of memory, this host's total.")
        if autostart is not None and type(autostart) is not bool:
            raise VmError("Autostart is on or off.")
        if not vm["persistent"] and any(value is not None for value in (name, vcpus, memory_mib, autostart)):
            raise VmError(f"{vm['name']} only exists while it runs (libvirt keeps no definition for it), "
                          "so its settings can't be saved.")

    def settings(self, uuid, name, vcpus, memoryMiB, autostart):
        """Change a VM's name, vCPUs, memory, or autostart; None leaves one as it is.

        vCPUs and memory change in the saved definition, and also at once when the
        VM runs and the new value fits what it started with."""
        vm = self.find(uuid)
        self.checked_settings(vm, name, vcpus, memoryMiB, autostart)
        active = vm["state"] not in INACTIVE
        if name is not None and name != vm["name"] and active:
            raise VmError(f"Shut down {vm['name']} before renaming it.")
        notes = []
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        saved = parse_domain(text)
        if saved is None:
            raise VmError(f"libvirt returned settings for {vm['name']} that KVM Edge can't read.")
        # A changed count, or one whose maximum differs: KVM Edge keeps the two equal, unless a higher
        # maximum was chosen (the CPU and memory dialogs), which a count up to it keeps.
        vcpu_ceiling = saved["maxVcpus"] > saved["vcpus"] and vcpus is not None and vcpus <= saved["maxVcpus"]
        memory_ceiling = saved["maxMemoryMiB"] > saved["memoryMiB"] and memoryMiB is not None \
            and memoryMiB <= saved["maxMemoryMiB"]
        if vcpu_ceiling:
            new_vcpus = vcpus if vcpus != saved["vcpus"] else None
        else:
            new_vcpus = vcpus if vcpus is not None and {saved["vcpus"], saved["maxVcpus"]} != {vcpus} else None
        if memory_ceiling:
            new_memory = memoryMiB if memoryMiB != saved["memoryMiB"] else None
        else:
            new_memory = memoryMiB if memoryMiB is not None \
                and {saved["memoryMiB"], saved["maxMemoryMiB"]} != {memoryMiB} else None
        if new_vcpus is not None and saved["fixedLayout"]["vcpus"]:
            raise VmError(f"{vm['name']} lists each vCPU separately (a <vcpus> element), so change its count with "
                          f"virsh edit {vm['name']}.")
        if new_memory is not None and saved["fixedLayout"]["memory"]:
            raise VmError(f"{vm['name']} divides its memory into NUMA cells, so change it with virsh edit {vm['name']}.")
        if new_vcpus is not None or new_memory is not None:
            preserve_namespaces(text)
            root = ET.fromstring(text)
            limit = to_bytes(root.find("maxMemory"))
            if new_memory is not None and limit is not None and new_memory * 1024 * 1024 > limit:
                raise VmError(f"{vm['name']} can have at most {limit // 1024 // 1024} MiB (its maxMemory setting).")
            if new_vcpus is not None and vcpu_ceiling:
                set_current(root.find("vcpu"), new_vcpus, saved["maxVcpus"])
            elif new_vcpus is not None:
                set_vcpus(root, new_vcpus)
            if new_memory is not None and memory_ceiling:
                element = root.find("currentMemory")
                if element is None:
                    element = ET.SubElement(root, "currentMemory")
                element.set("unit", "KiB")
                element.text = str(new_memory * 1024)
            elif new_memory is not None:
                set_memory(root, new_memory)
            self.define(vm, ET.tostring(root, encoding="unicode"))
            if active:
                notes += self.live_changes(vm, new_vcpus, new_memory)
        if name is not None and name != vm["name"]:
            self.must(f"Couldn't rename {vm['name']}", "domrename", uuid, name)
        if autostart is not None and autostart != vm["autostart"]:
            self.must(f"Couldn't change autostart for {vm['name']}", "autostart",
                      *([] if autostart else ["--disable"]), uuid)
        self.log(f"VM {vm['name']} ({uuid}): settings name={name} vcpus={vcpus} memoryMiB={memoryMiB} "
                 f"autostart={autostart}")
        return {"vm": {"uuid": uuid, "name": name or vm["name"]}, "notes": notes}

    def define(self, vm, xml):
        result = self.with_xml(xml, lambda path: self.virsh("define", path))
        if result.returncode != 0:
            raise VmError(f"libvirt refused the new settings for {vm['name']}: {libvirt_message(result)}")

    def live_changes(self, vm, vcpus, memory_mib):
        """Apply new vCPU and memory counts to a running VM where it can take them."""
        notes, later = [], []
        live = parse_domain(self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", vm["uuid"]))
        if vcpus is not None and vcpus != live["vcpus"]:
            if vcpus <= live["maxVcpus"] and self.virsh("setvcpus", vm["uuid"], str(vcpus), "--live").returncode == 0:
                pass
            else:
                later.append("vCPU count")
        if memory_mib is not None and memory_mib != live["memoryMiB"]:
            if memory_mib <= live["maxMemoryMiB"] and self.virsh(
                    "setmem", vm["uuid"], f"{memory_mib * 1024}", "--live").returncode == 0:
                if memory_mib < live["memoryMiB"]:
                    notes.append(f"{vm['name']} was asked to hand back memory. Its guest needs a balloon driver "
                                 "(Linux has one built in) for that to take effect.")
            else:
                later.append("memory size")
        if later:
            notes.append(f"The new {' and '.join(later)} take{'s' if len(later) == 1 else ''} effect when "
                         f"{vm['name']} next starts: shut it down, then start it. Rebooting from inside isn't enough.")
        return notes

    def domain_disks(self, uuid, saved=True):
        """A VM's name and the sources of the devices it owns (its disks and cloud-init seed),
        as (name, {target: path}), volumes resolved to paths. Other VMs (saved=False) are read
        from their running definition, which transient VMs also have, and every device of
        theirs counts, CD-ROMs included."""
        if saved:
            parsed = parse_domain(self.must("Couldn't read the VM's disks", "dumpxml", "--inactive", uuid)) or {}
        else:
            result = self.virsh("dumpxml", uuid)
            parsed = (parse_domain(result.stdout) if result.returncode == 0 else None) or {}
        found = {}
        for disk in parsed.get("disks", []):
            if saved and not owned(disk):
                continue
            source = disk["source"]
            path = source.get("path")
            if source["kind"] == "volume" and source.get("pool") and source.get("volume"):
                result = self.virsh("vol-path", "--pool", source["pool"], source["volume"])
                path = result.stdout.strip() if result.returncode == 0 else None
            found[disk["target"]] = path
        return parsed.get("name"), found

    def backing_users(self, path):
        """Names of pool volumes that use this file as their backing file."""
        users = []
        pools = self.virsh("pool-list", "--name")
        for pool in [line.strip() for line in pools.stdout.splitlines() if line.strip()][:64]:
            volumes = self.virsh("vol-list", "--pool", pool)
            for line in volumes.stdout.splitlines()[:500]:
                words = line.split()
                if len(words) < 2:
                    continue
                xml = self.virsh("vol-dumpxml", "--pool", pool, words[0])
                if xml.returncode != 0:
                    continue
                try:
                    backing = ET.fromstring(xml.stdout).findtext("backingStore/path")
                except ET.ParseError:
                    continue
                if backing == path:
                    users.append(f"{pool}/{words[0]}")
        return users

    def delete(self, uuid, disks):
        """Remove a shut-off VM's definition, firmware variables, snapshot metadata, and
        saved state, and the disks asked for, if each is a pool volume no other VM uses."""
        vm, paths, _kept = self.delete_plan(uuid, disks)
        self.must(f"Couldn't delete {vm['name']}", "undefine", uuid, "--managed-save", "--snapshots-metadata",
                  "--checkpoints-metadata", "--nvram")
        notes = []
        for target, path in paths:
            result = self.virsh("vol-delete", path)
            if result.returncode != 0:
                notes.append(f"Couldn't delete disk {target} ({path}): {libvirt_message(result)}")
        self.log(f"VM {vm['name']} ({uuid}): deleted, with disks {[path for _, path in paths]}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes,
                "deletedDisks": [path for target, path in paths
                                 if not any(note.startswith(f"Couldn't delete disk {target} ") for note in notes)]}

    def delete_plan(self, uuid, disks):
        """What delete() would do, checked: (vm, [(target, path)] deleted, [(target, path)] kept).
        VmError says why it can't."""
        if not isinstance(disks, list) or len(disks) > MAX_DISKS or not all(
                isinstance(target, str) and DISK_TARGET.fullmatch(target) for target in disks):
            raise VmError(f"disks must be a list of up to {MAX_DISKS} disk names, such as vda.")
        vm = self.find(uuid)
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut down {vm['name']} before deleting it.")
        if not vm["persistent"]:
            raise VmError(f"{vm['name']} has no saved definition to delete.")
        paths = []
        _, sources = self.domain_disks(uuid)
        if disks:
            others = [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines()
                      if line.strip() and line.strip() != uuid]
            used = {}
            for other in others:
                name, other_disks = self.domain_disks(other, saved=False)
                for path in other_disks.values():
                    used.setdefault(path, []).append(name or other)
            for target in dict.fromkeys(disks):
                path = sources.get(target)
                if target not in sources:
                    raise VmError(f"{vm['name']} has no disk called {target}.")
                if not path or not path.startswith("/"):
                    raise VmError(f"{vm['name']}'s disk {target} isn't a file KVM Edge can delete.")
                if self.virsh("vol-pool", path).returncode != 0:
                    raise VmError(f"{vm['name']}'s disk {target} ({path}) isn't in a libvirt storage pool, so KVM Edge "
                                  "won't delete it. Remove it yourself if you're sure.")
                if used.get(path):
                    raise VmError(f"{vm['name']}'s disk {target} is also used by {', '.join(used[path])}.")
                backing = self.backing_users(path)
                if backing:
                    raise VmError(f"{vm['name']}'s disk {target} is the base image of {', '.join(backing)}, "
                                  "so deleting it would break them.")
                paths.append((target, path))
        deleted = {target for target, _ in paths}
        kept = sorted((target, path) for target, path in sources.items() if target not in deleted)
        return vm, paths, kept

    # ---------- hardware

    def change_device(self, vm, failure, *arguments):
        """Change a device in the saved definition, and at once when the VM runs. If the
        running VM can't take it, the saved definition still changes; returns notes."""
        if vm["state"] not in INACTIVE:
            if self.virsh(*arguments, "--config", "--live").returncode == 0:
                return []
            self.must(failure, *arguments, "--config")
            return [f"{vm['name']} gets this change when it next starts: shut it down, then start it."]
        self.must(failure, *arguments, "--config")
        return []

    def saved(self, vm):
        parsed = parse_domain(self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", vm["uuid"]))
        if parsed is None:
            raise VmError(f"libvirt returned settings for {vm['name']} that KVM Edge can't read.")
        return parsed

    def editable(self, uuid):
        vm = self.find(uuid)
        if not vm["persistent"]:
            raise VmError(f"{vm['name']} only exists while it runs, so its hardware can't be saved.")
        return vm

    def pool_volume(self, pool, name):
        """(path, format) of a volume named by pool and name."""
        if not isinstance(pool, str) or not POOL_NAME.fullmatch(pool) or not isinstance(name, str) \
                or not VOLUME_NAME.fullmatch(name):
            raise VmError("Choose a volume from a storage pool.")
        result = self.virsh("vol-dumpxml", "--pool", pool, name)
        if result.returncode != 0:
            raise VmError(f"{pool} has no volume called {name}.")
        root = ET.fromstring(result.stdout)
        path = root.findtext("target/path")
        if not path or not path.startswith("/"):
            raise VmError(f"{pool}/{name} isn't a file KVM Edge can attach.")
        kind = root.find("target/format")
        kind = kind.get("type") if kind is not None else None
        return path, "raw" if kind in (None, "", "none", "lvm2") else kind  # Logical volumes say none or lvm2.

    def check_chain(self, path, name, depth=8):
        """Refuse a volume whose qcow2 backing chain leaves libvirt's storage pools.

        A qcow2 file names its own base image, and qemu reads that file as the
        bottom of the disk. A downloaded image, or a raw disk a guest has written a
        qcow2 header into, could name /etc/shadow or a host disk, so every link
        has to be a volume libvirt manages."""
        for _ in range(depth):
            result = self.virsh("vol-dumpxml", path)
            if result.returncode != 0:
                raise VmError(f"{name} is built on {path}, which isn't in a storage pool, so KVM Edge won't give it "
                              "to a VM: a base image outside the pools could be any file on the host.")
            backing = ET.fromstring(result.stdout).findtext("backingStore/path")
            if not backing:
                return
            path = backing
        raise VmError(f"{name} is built on a chain of more than {depth} images.")

    def used_paths(self, except_uuid=None):
        """{path: [VM names]} over every VM's saved and running disks."""
        used = {}
        for uuid in [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines() if line.strip()]:
            if uuid == except_uuid:
                continue
            for flags in (["--inactive"], []):
                result = self.virsh("dumpxml", *flags, uuid)
                parsed = parse_domain(result.stdout) if result.returncode == 0 else None
                for disk in (parsed or {}).get("disks", []):
                    path = disk["source"].get("path")
                    if path and parsed["name"] not in used.setdefault(path, []):
                        used[path].append(parsed["name"])
        return used

    def definitions(self):
        """[(VM name, [saved XML, running XML])] for every VM, for what they use of the host's hardware."""
        listed = self.virsh("list", "--all", "--uuid")
        if listed.returncode != 0:
            raise VmError(f"libvirt didn't list the VMs: {libvirt_message(listed)}")
        found = []
        for uuid in [line.strip() for line in listed.stdout.splitlines() if line.strip()]:
            texts = [result.stdout for result in (self.virsh("dumpxml", *flags, uuid) for flags in (["--inactive"], []))
                     if result.returncode == 0]
            parsed = parse_domain(texts[0]) if texts else None
            if parsed:
                found.append((parsed["name"], texts))
        return found

    @staticmethod
    def free_target(disks, prefix):
        taken = {disk["target"] for disk in disks}
        for letter in "abcdefghijklmnopqrstuvwxyz":
            if f"{prefix}{letter}" not in taken:
                return f"{prefix}{letter}"
        raise VmError("This VM has no free disk names left.")

    def disk_add(self, uuid, pool, name, sizeGiB):
        """Attach a new volume of sizeGiB in pool, or the existing volume `name`."""
        vm = self.editable(uuid)
        saved = self.saved(vm)
        target = self.free_target(saved["disks"], "vd")
        created = None
        if name is None:
            if not isinstance(pool, str) or not POOL_NAME.fullmatch(pool):
                raise VmError("Choose a storage pool.")
            if type(sizeGiB) is not int or not 1 <= sizeGiB <= 64 * 1024:
                raise VmError("Choose a size between 1 and 65536 GiB.")
            base = f"{vm['name']}-{target}"
            definition = self.virsh("pool-dumpxml", pool)
            logical = definition.returncode == 0 and ET.fromstring(definition.stdout).get("type") == "logical"
            suffix = "" if logical else ".qcow2"  # A logical volume is raw, and named like one.
            name = next((candidate for candidate in [f"{base}{suffix}"] + [f"{base}-{n}{suffix}" for n in range(2, 100)]
                         if self.virsh("vol-path", "--pool", pool, candidate).returncode != 0), None)
            if name is None:
                raise VmError(f"{pool} has no free name for a new disk of {vm['name']}.")
            self.must(f"Couldn't create a disk in {pool}", "vol-create-as", pool, name, f"{sizeGiB}G",
                      *([] if logical else ["--format", "qcow2"]))
            created = name
        path, kind = self.pool_volume(pool, name)
        if kind == "iso":
            raise VmError(f"{name} is an ISO. Insert it in a CD-ROM drive instead.")
        if not created:
            using = self.used_paths().get(path)
            if using:
                raise VmError(f"{name} is already used by {', '.join(using)}.")
            self.check_chain(path, name)
        try:
            notes = self.change_device(vm, f"Couldn't attach {name} to {vm['name']}", "attach-disk", uuid, path, target,
                                       "--driver", "qemu", "--subdriver", kind, "--targetbus", "virtio",
                                       *(["--sourcetype", "block"] if path.startswith("/dev/") else []))
        except VmError:
            if created:
                self.virsh("vol-delete", "--pool", pool, created)
            raise
        self.log(f"VM {vm['name']} ({uuid}): disk {target} = {path}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "target": target, "notes": notes}

    def host_disk_attach(self, uuid, device, readOnly, inventory):
        """Give the VM a host disk or partition, by its stable name, when no one else has it (passthrough)."""
        from . import passthrough
        if type(readOnly) is not bool:
            raise VmError("readOnly must be true or false.")
        vm = self.editable(uuid)
        entry, disk, path, warnings = passthrough.check_disk(inventory, device, vm["name"])
        target = self.free_target(self.saved(vm)["disks"], "vd")
        serial = passthrough.serial_of(entry, disk)
        notes = self.change_device(vm, f"Couldn't give {entry['name']} to {vm['name']}", "attach-disk", uuid, path, target,
                                   "--sourcetype", "block", "--driver", "qemu", "--subdriver", "raw", "--cache", "none",
                                   "--io", "native", "--targetbus", "virtio", *(["--serial", serial] if serial else []),
                                   *(["--mode", "readonly"] if readOnly else []))
        self.log(f"VM {vm['name']} ({uuid}): host disk {path} as {target}{' read-only' if readOnly else ''}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "target": target, "device": path, "notes": warnings + notes}

    def host_usb_attach(self, uuid, name, byPort, inventory):
        """Give the VM a USB device plugged into the host, by its IDs or by the port it's in (passthrough)."""
        from . import passthrough
        vm = self.editable(uuid)
        row, xml = passthrough.check_usb(inventory, name, vm["name"], byPort)
        notes = self.with_xml(xml, lambda path: self.change_device(
            vm, f"Couldn't give {passthrough.usb_label(row)} to {vm['name']}", "attach-device", uuid, path))
        self.log(f"VM {vm['name']} ({uuid}): USB device {row['vendorId']}:{row['productId']}"
                 + (f" at {row['bus']}-{row['device']}" if byPort else ""))
        if not byPort:
            notes.append("It's found by its IDs, so it comes back wherever it's plugged in, when the VM next starts. "
                         "While the VM runs, use Reconnect after plugging it in again.")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "label": passthrough.usb_label(row), "notes": notes}

    def host_pci_attach(self, uuid, address, inventory):
        """Give the VM a PCI device and the rest of its IOMMU group, managed: libvirt moves them to vfio-pci when
        the VM starts and back to the host when it stops. Saved for the next start only, never hotplugged: a
        device leaving the host's driver while things run is where hosts hang."""
        from . import passthrough
        vm = self.editable(uuid)
        row, members, warnings = passthrough.check_pci(inventory, address, vm["name"])
        added = []
        try:
            for member, xml in members:
                self.with_xml(xml, lambda path: self.must(f"Couldn't give {member} to {vm['name']}", "attach-device", uuid,
                                                          path, "--config"))
                added.append(xml)
        except VmError:
            for xml in added:
                self.with_xml(xml, lambda path: self.virsh("detach-device", uuid, path, "--config"))
            raise
        self.log(f"VM {vm['name']} ({uuid}): PCI {', '.join(member for member, _ in members)}")
        notes = warnings + ([f"{vm['name']} gets it when it next starts: shut it down, then start it."]
                            if vm["state"] not in INACTIVE else [])
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "label": passthrough.pci_label(row),
                "addresses": [member for member, _ in members], "notes": notes}

    def hostdev(self, uuid, action, key, also=()):
        """Remove one of the host's devices from the VM, with the keys in also that it has (a PCI device's IOMMU
        group), or (running, USB) reconnect it after it was unplugged."""
        from . import passthrough
        if action not in ("remove", "reconnect"):
            raise VmError("Choose remove or reconnect.")
        vm = self.editable(uuid)
        root = ET.fromstring(self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", uuid))
        keyed = [(passthrough.hostdev_key(element, index), element)
                 for index, element in enumerate(root.findall("devices/hostdev"))]
        found = [element for name, element in keyed if isinstance(key, str) and name == key]
        if not found:
            raise VmError(f"{vm['name']} has no such host device.")
        xml = ET.tostring(found[0], encoding="unicode")
        if action == "remove" and found[0].get("type") == "pci":
            # Saved only: a running VM keeps it until it stops, and libvirt gives it back to the host then.
            for element in [found[0], *[element for name, element in keyed if name in also and name != key]]:
                text = ET.tostring(element, encoding="unicode")
                self.with_xml(text, lambda path: self.must(f"Couldn't remove the device from {vm['name']}", "detach-device",
                                                           uuid, path, "--config"))
            self.log(f"VM {vm['name']} ({uuid}): host device {key} removed, with {list(also)}")
            return {"vm": {"uuid": uuid, "name": vm["name"]},
                    "notes": ["The host gets it back when the VM next stops." if vm["state"] not in INACTIVE
                              else "The host has it back."]}
        if action == "remove":
            notes = self.with_xml(xml, lambda path: self.change_device(
                vm, f"Couldn't remove the device from {vm['name']}", "detach-device", uuid, path))
            self.log(f"VM {vm['name']} ({uuid}): host device {key} removed")
            return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes + ["The host has it back."]}
        if found[0].get("type") != "usb" or vm["state"] in INACTIVE:
            raise VmError("Only a USB device of a running VM can be reconnected: a VM that starts finds it by itself.")
        # The running VM may still hold it, or have dropped it when it was unplugged: detach if it can, then attach.
        self.with_xml(xml, lambda path: self.virsh("detach-device", uuid, path, "--live"))
        self.with_xml(xml, lambda path: self.must(f"Couldn't reconnect it to {vm['name']}: is it plugged in?",
                                                  "attach-device", uuid, path, "--live"))
        self.log(f"VM {vm['name']} ({uuid}): host device {key} reconnected")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": []}

    def disk(self, vm, target, devices=("disk",)):
        if not isinstance(target, str) or not DISK_TARGET.fullmatch(target):
            raise VmError("That isn't a disk's name, such as vda.")
        disk = next((item for item in self.saved(vm)["disks"] if item["target"] == target), None)
        if disk is None or disk["device"] not in devices:
            raise VmError(f"{vm['name']} has no {'disk' if devices == ('disk',) else 'drive'} called {target}.")
        return disk

    def disk_resize(self, uuid, target, sizeGiB):
        vm = self.editable(uuid)
        disk = self.disk(vm, target)
        source = disk["source"]
        if source["kind"] == "volume":
            path, _ = self.pool_volume(source.get("pool"), source.get("volume"))
        else:
            path = source.get("path")
        info = self.virsh("vol-dumpxml", path) if path and path.startswith("/") else None
        if not info or info.returncode != 0:
            raise VmError(f"{target} isn't a volume in a libvirt storage pool, so KVM Edge doesn't resize it.")
        capacity = to_bytes(ET.fromstring(info.stdout).find("capacity")) or 0
        if type(sizeGiB) is not int or not 1 <= sizeGiB <= 64 * 1024:
            raise VmError("Choose a size between 1 and 65536 GiB.")
        if sizeGiB * 1024 ** 3 <= capacity:
            raise VmError(f"{target} is already {capacity / 1024 ** 3:.1f} GiB. Disks can only grow: shrinking would "
                          "cut off the guest's data.")
        if vm["state"] not in INACTIVE:
            self.must(f"Couldn't grow {target}", "blockresize", uuid, target, f"{sizeGiB}G")
        else:
            self.must(f"Couldn't grow {target}", "vol-resize", path, f"{sizeGiB}G")
        self.log(f"VM {vm['name']} ({uuid}): disk {target} grown to {sizeGiB} GiB")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": [
            f"{target} is now {sizeGiB} GiB. Grow its partition and file system inside the guest to use the space "
            "(cloud images do this themselves when they boot)."]}

    def disk_settings(self, uuid, target, bus, cache, io, discard, readonly, serial, iops, bytesPerSec):
        """Change a disk's or drive's bus, cache and I/O modes, discard, read-only flag, serial, and total
        I/O limits, in its saved definition. A new bus needs the VM shut off, and gives the disk a new name
        (vda becomes sda); a running VM gets new limits at once, and the rest at its next start."""
        vm = self.editable(uuid)
        active = vm["state"] not in INACTIVE
        if not isinstance(target, str) or not DISK_TARGET.fullmatch(target):
            raise VmError("That isn't a disk's name, such as vda.")
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        preserve_namespaces(text)
        root = ET.fromstring(text)
        element = next((disk for disk in root.findall("devices/disk")
                        if disk.find("target") is not None and disk.find("target").get("dev") == target), None)
        if element is None or element.get("device", "disk") not in ("disk", "cdrom"):
            raise VmError(f"{vm['name']} has no disk or drive called {target}.")
        drive = element.get("device") == "cdrom"
        current = disk_tuning(element)
        was_readonly = element.find("readonly") is not None
        q35 = "q35" in (root.find("os/type").get("machine", "") if root.find("os/type") is not None else "")
        buses = ("sata", "scsi") if drive else ("virtio", "scsi", "sata")
        if not q35:
            buses += ("ide",)
        if bus not in buses:
            raise VmError(f"Choose a bus for {target}: {', '.join(buses)}.")
        for value, choices, what in ((cache, DISK_CACHES, "cache mode"), (io, DISK_IO, "I/O mode"),
                                     (discard, DISK_DISCARD, "discard setting")):
            if value not in choices:
                raise VmError(f"Choose a {what}: {', '.join(choices)}.")
        if io == "native" and cache not in ("none", "directsync"):
            raise VmError("Native I/O needs the cache mode none or directsync, which bypass the host's cache.")
        if type(readonly) is not bool:
            raise VmError("Say whether the disk is read-only.")
        if drive and not readonly:
            raise VmError("CD-ROM drives are always read-only.")
        if serial is not None and (not isinstance(serial, str) or not DISK_SERIAL.fullmatch(serial)):
            raise VmError("A disk's serial is up to 20 letters, numbers, dots, hyphens or underscores.")
        for value, top, what in ((iops, 1_000_000, "IOPS limit"), (bytesPerSec, 100_000 * 1024 * 1024, "throughput limit")):
            if value is not None and (type(value) is not int or not 1 <= value <= top):
                raise VmError(f"The {what} is a whole number above zero, or none.")
        limits_changed = (iops, bytesPerSec) != (current["iops"], current["bytesPerSec"])
        if limits_changed and current["otherLimits"]:
            raise VmError(f"{target} has I/O limits KVM Edge doesn't edit ({', '.join(current['otherLimits'])}). "
                          f"Change them with virsh blkdeviotune or virsh edit {vm['name']}.")
        old_bus = element.find("target").get("bus")
        new_target = target
        if bus != old_bus:
            if active:
                raise VmError(f"Shut down {vm['name']} to move {target} to another bus.")
            taken = [{"target": disk.find("target").get("dev")} for disk in root.findall("devices/disk")
                     if disk is not element and disk.find("target") is not None]
            new_target = self.free_target(taken, {"virtio": "vd", "scsi": "sd", "sata": "sd", "ide": "hd"}[bus])
            element.find("target").set("dev", new_target)
            element.find("target").set("bus", bus)
            for address in element.findall("address"):
                element.remove(address)  # libvirt places it again on the new bus.
            devices = root.find("devices")
            if bus == "scsi" and not any(controller.get("type") == "scsi" and controller.get("model") == "virtio-scsi"
                                         for controller in devices.findall("controller")):
                ET.SubElement(devices, "controller", type="scsi", index=str(sum(
                    1 for controller in devices.findall("controller") if controller.get("type") == "scsi")),
                    model="virtio-scsi")
        driver = element.find("driver")
        if driver is None:
            driver = ET.SubElement(element, "driver", name="qemu")
        for attribute, value in (("cache", cache), ("io", io), ("discard", discard)):
            if value == "default":
                driver.attrib.pop(attribute, None)
            else:
                driver.set(attribute, value)
        if not drive:
            for old in element.findall("readonly"):
                element.remove(old)
            if readonly:
                ET.SubElement(element, "readonly")
        for old in element.findall("serial"):
            element.remove(old)
        if serial:
            ET.SubElement(element, "serial").text = serial
        if limits_changed:
            for old in element.findall("iotune"):
                element.remove(old)
            if iops or bytesPerSec:
                iotune = ET.SubElement(element, "iotune")
                if bytesPerSec:
                    ET.SubElement(iotune, "total_bytes_sec").text = str(bytesPerSec)
                if iops:
                    ET.SubElement(iotune, "total_iops_sec").text = str(iops)
        self.define(vm, ET.tostring(root, encoding="unicode"))
        notes = []
        if new_target != target:
            notes.append(f"{target} is now {new_target} on the {bus} bus. The guest needs a driver for it, and finds it "
                         "by its file system's UUID or label rather than its old device name.")
        if active:
            plain = lambda value: None if value == "default" else value  # noqa: E731
            before = (current["cache"], current["io"], current["discard"], current["serial"], was_readonly)
            after = (plain(cache), plain(io), plain(discard), serial or None, readonly if not drive else was_readonly)
            applied = True
            if limits_changed:
                applied = self.virsh("blkdeviotune", uuid, target, "--total-iops-sec", str(iops or 0),
                                     "--total-bytes-sec", str(bytesPerSec or 0), "--live").returncode == 0
            if before != after or not applied:
                notes.append(f"{vm['name']} gets the new settings when it next starts: shut it down, then start it."
                             + (" Its new I/O limits apply already." if limits_changed and applied else ""))
            elif limits_changed:
                notes.append("The new I/O limits apply already.")
        self.log(f"VM {vm['name']} ({uuid}): disk {target} settings bus={bus} cache={cache} io={io} discard={discard} "
                 f"readonly={readonly} serial={serial} iops={iops} bytesPerSec={bytesPerSec}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "target": new_target, "notes": notes}

    def disk_detach(self, uuid, target):
        vm = self.editable(uuid)
        disk = self.disk(vm, target)
        notes = self.change_device(vm, f"Couldn't detach {target}", "detach-disk", uuid, target)
        self.log(f"VM {vm['name']} ({uuid}): disk {target} detached")
        kept = disk["source"].get("path") or f"{disk['source'].get('pool')}/{disk['source'].get('volume')}"
        if kept.startswith("/dev/") and self.virsh("vol-pool", kept).returncode != 0:
            return {"vm": {"uuid": uuid, "name": vm["name"]},
                    "notes": notes + [f"The host's {kept} is left as it is, free for the host or another VM."]}
        return {"vm": {"uuid": uuid, "name": vm["name"]},
                "notes": notes + [f"The volume ({kept}) is kept; delete it from Storage if you no longer need it."]}

    def cdrom(self, uuid, target, pool, name):
        """Insert the ISO pool/name into a CD-ROM drive, or eject it when pool and name are None.
        With no drive (target None), one is added to a shut-off VM."""
        vm = self.editable(uuid)
        active = vm["state"] not in INACTIVE
        path = None
        if pool is not None or name is not None:
            path, kind = self.pool_volume(pool, name)
        if target is not None:
            self.disk(vm, target, devices=("cdrom",))
            if path:
                notes = self.change_device(vm, f"Couldn't insert {name}", "change-media", uuid, target, path, "--update")
            else:
                notes = self.change_device(vm, "Couldn't eject the disc", "change-media", uuid, target, "--eject")
        else:
            if not path:
                raise VmError("Choose an ISO to insert.")
            if active:
                raise VmError(f"Shut down {vm['name']} to add a CD-ROM drive: running VMs can't gain one.")
            saved = self.saved(vm)
            q35 = "q35" in (saved["machine"] or "")
            target = self.free_target(saved["disks"], "sd" if q35 else "hd")
            notes = self.change_device(vm, f"Couldn't add a CD-ROM drive to {vm['name']}", "attach-disk", uuid, path,
                                       target, "--type", "cdrom", "--mode", "readonly",
                                       "--targetbus", "sata" if q35 else "ide")
        self.log(f"VM {vm['name']} ({uuid}): CD-ROM {target} = {path or 'empty'}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "target": target, "notes": notes}

    def cdrom_remove(self, uuid, target):
        """Take a CD-ROM drive out of a shut-off VM. Running VMs can't lose one, as they can't gain one."""
        vm = self.editable(uuid)
        self.disk(vm, target, devices=("cdrom",))
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut down {vm['name']} to remove a CD-ROM drive: running VMs can't lose one.")
        self.must(f"Couldn't remove {target}", "detach-disk", uuid, target, "--config")
        self.log(f"VM {vm['name']} ({uuid}): CD-ROM drive {target} removed")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": []}

    def boot(self, uuid, order):
        """Set the boot sequence: disks by target and interfaces by MAC, first to last, as per-device
        <boot order>. Devices left out aren't booted from; <os><boot dev> goes, as libvirt can't have both.
        A running VM gets it at its next start."""
        vm = self.editable(uuid)
        if not isinstance(order, list) or not 1 <= len(order) <= 8 or len(set(map(str, order))) != len(order) \
                or not all(isinstance(key, str) for key in order):
            raise VmError("Choose up to eight disks, drives or interfaces to boot from, in order, each once.")
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        preserve_namespaces(text)
        root = ET.fromstring(text)
        devices = {}
        for disk in root.findall("devices/disk"):
            target = disk.find("target")
            if target is not None and target.get("dev"):
                devices[f"disk:{target.get('dev')}"] = disk
        for interface in root.findall("devices/interface"):
            mac = interface.find("mac")
            if mac is not None and mac.get("address"):
                devices[f"nic:{mac.get('address').lower()}"] = interface
        missing = [key for key in order if key not in devices]
        if missing:
            raise VmError(f"{vm['name']} has no {missing[0].split(':', 1)[0] == 'nic' and 'interface' or 'disk or drive'} "
                          f"{missing[0].split(':', 1)[-1]}.")
        for element in root.iter():
            for boot in element.findall("boot"):
                if element.tag != "os":
                    element.remove(boot)
        os_element = root.find("os")
        if os_element is not None:
            for boot in os_element.findall("boot"):
                os_element.remove(boot)
        for position, key in enumerate(order, 1):
            element = devices[key]
            boot = ET.Element("boot", order=str(position))
            # libvirt wants <boot> after <target>/<source>: at the end is accepted for disks and interfaces.
            element.append(boot)
        self.define(vm, ET.tostring(root, encoding="unicode"))
        self.log(f"VM {vm['name']} ({uuid}): boot order {', '.join(order)}")
        notes = [f"{vm['name']} boots in this order from its next start."] if vm["state"] not in INACTIVE else []
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def clipboard(self, uuid, enabled):
        """Add or remove QEMU's clipboard agent, which carries copy and paste between the
        graphical console and a guest running spice-vdagent."""
        vm = self.editable(uuid)
        if type(enabled) is not bool:
            raise VmError("Say whether to share the clipboard.")
        root = ET.fromstring(self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", uuid))
        found = [channel for channel in root.findall("devices/channel") if channel.get("type") == "qemu-vdagent"]
        if enabled == bool(found):
            return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": []}
        if enabled:
            xml, verb, failure = CLIPBOARD_CHANNEL, "attach-device", f"Couldn't add the clipboard agent to {vm['name']}"
        else:
            xml, verb, failure = ET.tostring(found[0], encoding="unicode"), "detach-device", \
                f"Couldn't remove the clipboard agent from {vm['name']}"
        notes = self.with_xml(xml, lambda path: self.change_device(vm, failure, verb, uuid, path))
        if enabled:
            notes.append("The guest needs spice-vdagent running to take part: sudo apt install spice-vdagent on Linux "
                         "desktops, or the SPICE guest tools on Windows.")
        self.log(f"VM {vm['name']} ({uuid}): clipboard agent {'added' if enabled else 'removed'}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def device(self, uuid, kind, action, settings, facts):
        """Add, change or remove one of the VM's other devices (vmdevices) in its saved definition."""
        from . import vmdevices
        vm = self.editable(uuid)
        root = ET.fromstring(self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info",
                                       uuid))
        notes = vmdevices.edit(root, kind, action, settings, {**facts, "running": vm["state"] not in INACTIVE})
        self.define(vm, ET.tostring(root, encoding="unicode"))
        self.log(f"VM {vm['name']} ({uuid}): {action} {kind} {sorted(settings.items())}")
        if vm["state"] not in INACTIVE:
            notes.insert(0, f"{vm['name']} gets this change when it next starts: shut it down, then start it.")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def boot_once(self, uuid, key):
        """Start a shut-off VM from one disk, drive or interface this time only: the boot order is
        set with it first, the VM started, and the order put back as it was for later starts."""
        vm = self.editable(uuid)
        if vm["state"] not in INACTIVE:
            raise VmError(f"{vm['name']} is running. Shut it down to start it from another device.")
        original = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        saved = parse_domain(original)
        order = boot_keys(saved)
        if not isinstance(key, str) or key not in [f"disk:{disk['target']}" for disk in saved["disks"]] + \
                [f"nic:{nic['mac']}" for nic in saved["interfaces"]]:
            raise VmError(f"{vm['name']} has no disk, drive or interface {key}.")
        self.boot(uuid, ([key] + [item for item in order if item != key])[:8])
        try:
            self.power(uuid, "start")
        finally:
            # A running VM keeps the order it started with; the saved one goes back for next time.
            preserve_namespaces(original)
            self.define(vm, original)
        self.log(f"VM {vm['name']} ({uuid}): started once from {key}")
        return {"vm": {"uuid": uuid, "name": vm["name"]},
                "notes": [f"Its next start uses its usual boot order again{f', from {order[0][5:]}' if order else ''}."]}

    def firmware(self, uuid, firmware, secureBoot, machine):
        """Change a shut-off VM's firmware (BIOS or UEFI), Secure Boot, and machine type version.
        New firmware gets fresh firmware variables: the old file is kept beside it, renamed."""
        vm = self.editable(uuid)
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut down {vm['name']} to change its firmware or machine type.")
        if firmware not in ("bios", "uefi"):
            raise VmError("Choose BIOS or UEFI firmware.")
        if type(secureBoot) is not bool or (secureBoot and firmware != "uefi"):
            raise VmError("Secure Boot is a choice for UEFI firmware only.")
        if machine not in ("keep", "latest"):
            raise VmError("Keep the machine type, or update it to the newest version.")
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        saved = parse_domain(text)
        preserve_namespaces(text)
        root = ET.fromstring(text)
        os_element = root.find("os")
        kind = os_element.find("type")
        family = "q35" if "q35" in (kind.get("machine") or "") else "pc"
        if secureBoot and family != "q35":
            raise VmError("Secure Boot needs a q35 machine type, and this VM has an older i440fx (pc) one.")
        notes = []
        before = (saved["firmware"].lower(), saved["secureBoot"])
        if before != (firmware, secureBoot):
            for child in [item for item in os_element if item.tag in ("loader", "nvram", "firmware")]:
                os_element.remove(child)
            os_element.attrib.pop("firmware", None)
            if firmware == "uefi":
                os_element.set("firmware", "efi")
                chosen = ET.Element("firmware")
                ET.SubElement(chosen, "feature", enabled="yes" if secureBoot else "no", name="secure-boot")
                ET.SubElement(chosen, "feature", enabled="yes" if secureBoot else "no", name="enrolled-keys")
                # <firmware> goes straight after <type>, where libvirt expects it.
                os_element.insert(list(os_element).index(kind) + 1, chosen)
                features = root.find("features")
                if features is None:
                    features = ET.SubElement(root, "features")
                if secureBoot and features.find("smm") is None:
                    ET.SubElement(features, "smm", state="on")
            kept = self.set_aside_nvram(saved["nvram"])
            if kept:
                notes.append(f"Its old firmware variables are kept at {kept}; the new firmware starts with fresh ones.")
            if before[0] != firmware:
                notes.append(f"A system installed with {before[0].upper()} won't start with {firmware.upper()}: it boots "
                             "the way it was installed. Switch back to start it again.")
            if saved["tpm"]:
                notes.append("BitLocker and other disk encryption tied to the TPM may ask for its recovery key at the "
                             "next start, as the firmware changed.")
        if machine == "latest":
            kind.set("machine", family)  # libvirt picks the newest version of the family.
        self.define(vm, ET.tostring(root, encoding="unicode"))
        if machine == "latest":
            now = (parse_domain(self.must("Couldn't read the VM", "dumpxml", "--inactive", uuid)) or {}).get("machine")
            if now and now != saved["machine"]:
                notes.append(f"Its machine type is now {now} (was {saved['machine']}). Windows may ask to be activated "
                             "again, as it sees new hardware.")
        self.log(f"VM {vm['name']} ({uuid}): firmware={firmware} secureBoot={secureBoot} machine={machine}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def cpu_choices(self):
        """What the host offers: {"hostPassthrough", "hostModel", "models"}, from libvirt's domain capabilities."""
        for virttype in ("kvm", "qemu"):
            result = self.virsh("domcapabilities", "--virttype", virttype)
            found = parse_domcaps(result.stdout) if result.returncode == 0 else None
            if found:
                return found["cpu"]
        return {"hostPassthrough": True, "hostModel": None, "models": []}

    def cpu(self, uuid, mode, model, topology, maxVcpus, cpuset, pin):
        """Change a VM's CPU model, its topology (sockets × cores × threads), the most vCPUs it can have
        (more than it starts with lets vCPUs be added while it runs), and which host CPUs it runs on:
        all of them, a set (cpuset), or each vCPU pinned to its own host CPU from the set (pin)."""
        vm = self.editable(uuid)
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        saved = parse_domain(text)
        capacity = self.capacity()
        if mode not in CPU_MODES:
            raise VmError("Choose the host's CPU, a copy of its model, or a named model.")
        choices = self.cpu_choices()
        if mode == "custom":
            if not isinstance(model, str) or not CPU_MODEL.fullmatch(model):
                raise VmError("Choose a CPU model.")
            if choices["models"] and model not in choices["models"]:
                raise VmError(f"This host can't run the CPU model {model}. Choose one from the list.")
        elif mode == "host-passthrough" and choices["hostPassthrough"] is False:
            raise VmError("This host can't give VMs its own CPU. Choose a model instead.")
        if type(maxVcpus) is not int or not saved["vcpus"] <= maxVcpus <= capacity["cpus"]:
            raise VmError(f"Choose from {saved['vcpus']} (the vCPUs {vm['name']} starts with) to {capacity['cpus']} "
                          "(this host's CPUs) as the most vCPUs. Lower the vCPU count first to go below it.")
        if saved["fixedLayout"]["vcpus"] and maxVcpus != saved["maxVcpus"]:
            raise VmError(f"{vm['name']} lists each vCPU separately (a <vcpus> element), so change its count with "
                          f"virsh edit {vm['name']}.")
        if topology is not None:
            if not isinstance(topology, dict) or any(type(topology.get(name)) is not int
                                                     or not 1 <= topology[name] <= MAX_TOPOLOGY
                                                     for name in ("sockets", "cores", "threads")):
                raise VmError("Give the sockets, cores and threads as whole numbers, or leave the topology automatic.")
            product = topology["sockets"] * topology["cores"] * topology["threads"]
            if product != maxVcpus:
                raise VmError(f"Sockets × cores × threads is {product}; it must equal the most vCPUs, {maxVcpus}.")
        if (topology is not None or maxVcpus != saved["maxVcpus"]) and saved["cpu"]["numa"]:
            raise VmError(f"{vm['name']} divides its CPUs into NUMA cells, so change its topology with "
                          f"virsh edit {vm['name']}.")
        cpus = None
        if cpuset not in (None, ""):
            cpus = expand_cpus(cpuset)
            if not cpus or cpus[-1] >= capacity["cpus"]:
                raise VmError(f"List host CPUs as numbers and ranges from 0 to {capacity['cpus'] - 1}, such as 2-5,8.")
        if type(pin) is not bool:
            raise VmError("Pinning is on or off.")
        if pin and (cpus is None or len(cpus) < maxVcpus):
            raise VmError(f"Pinning gives each vCPU its own host CPU: list at least {maxVcpus} host CPUs.")
        preserve_namespaces(text)
        root = ET.fromstring(text)
        cpu = root.find("cpu")
        if cpu is None:
            cpu = ET.SubElement(root, "cpu")
        if (cpu.get("mode") or "custom") != mode or mode == "custom":
            for child in [item for item in cpu if item.tag in ("model", "feature", "vendor")]:
                cpu.remove(child)
        for name in ("match", "check", "migratable"):
            cpu.attrib.pop(name, None)
        cpu.set("mode", mode)
        if mode == "host-passthrough":
            cpu.set("check", "none")
            cpu.set("migratable", "on")
        else:
            cpu.set("check", "partial")
        if mode == "custom":
            cpu.set("match", "exact")
            element = ET.Element("model", fallback="forbid")
            element.text = model
            cpu.insert(0, element)
        for child in cpu.findall("topology"):
            cpu.remove(child)
        if topology is not None:
            element = ET.Element("topology", sockets=str(topology["sockets"]), dies="1",
                                 cores=str(topology["cores"]), threads=str(topology["threads"]))
            cpu.insert(len(cpu.findall("model")), element)
        vcpu = root.find("vcpu")
        if vcpu is None:
            vcpu = ET.SubElement(root, "vcpu")
        vcpu.text = str(maxVcpus)
        set_current(vcpu, saved["vcpus"], maxVcpus)
        if cpus and not pin:
            vcpu.set("cpuset", cpuset)
        else:
            vcpu.attrib.pop("cpuset", None)
        cputune = root.find("cputune")
        if cputune is not None:
            for child in cputune.findall("vcpupin"):
                cputune.remove(child)
        if pin:
            if cputune is None:
                cputune = ET.SubElement(root, "cputune")
            for index in range(maxVcpus):
                cputune.insert(index, ET.Element("vcpupin", vcpu=str(index), cpuset=str(cpus[index])))
        if cputune is not None and not len(cputune) and not cputune.attrib:
            root.remove(cputune)
        self.define(vm, ET.tostring(root, encoding="unicode"))
        notes = []
        if vm["state"] not in INACTIVE:
            notes.append(f"{vm['name']} gets the new CPU settings when it's shut down and started again.")
        if maxVcpus > saved["vcpus"]:
            notes.append(f"It starts with {saved['vcpus']} vCPU{'' if saved['vcpus'] == 1 else 's'}; raise the count up "
                         f"to {maxVcpus} in its settings, even while it runs.")
        self.log(f"VM {vm['name']} ({uuid}): cpu mode={mode} model={model} topology={topology} maxVcpus={maxVcpus} "
                 f"cpuset={cpuset!r} pin={pin}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def memory(self, uuid, maxMemoryMiB, balloon, freePageReporting):
        """Change the most memory a VM can have (more than it starts with lets the balloon hand it more while it
        runs), whether it has a balloon device, and whether that returns free guest memory to the host."""
        vm = self.editable(uuid)
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        saved = parse_domain(text)
        most = self.capacity()["memoryMiB"] or 1024 * 1024
        if type(maxMemoryMiB) is not int or not saved["memoryMiB"] <= maxMemoryMiB <= most:
            raise VmError(f"Choose from {saved['memoryMiB']} MiB (what {vm['name']} starts with) to {most} MiB "
                          "(this host's total) as the most memory. Lower its memory first to go below it.")
        if type(balloon) is not bool or type(freePageReporting) is not bool:
            raise VmError("The balloon and free page reporting are on or off.")
        if maxMemoryMiB > saved["memoryMiB"] and not balloon:
            raise VmError("Memory above what the VM starts with is handed over by the balloon: turn it on, or set the "
                          "most memory to what it starts with.")
        if freePageReporting and not balloon:
            raise VmError("Free page reporting works through the balloon: turn it on too.")
        if saved["fixedLayout"]["memory"] and maxMemoryMiB != saved["maxMemoryMiB"]:
            raise VmError(f"{vm['name']} divides its memory into NUMA cells, so change it with virsh edit {vm['name']}.")
        preserve_namespaces(text)
        root = ET.fromstring(text)
        limit = to_bytes(root.find("maxMemory"))
        if limit is not None and maxMemoryMiB * 1024 * 1024 > limit:
            raise VmError(f"{vm['name']} can have at most {limit // 1024 // 1024} MiB (its maxMemory setting).")
        for tag, mib in (("memory", maxMemoryMiB), ("currentMemory", saved["memoryMiB"])):
            element = root.find(tag)
            if element is None:
                element = ET.SubElement(root, tag)
            element.attrib.clear()
            element.set("unit", "KiB")
            element.text = str(mib * 1024)
        devices = root.find("devices")
        if devices is None:
            devices = ET.SubElement(root, "devices")
        element = devices.find("memballoon")
        if element is None:
            element = ET.SubElement(devices, "memballoon")
        if balloon:
            element.set("model", "virtio")
            if freePageReporting:
                element.set("freePageReporting", "on")
            else:
                element.attrib.pop("freePageReporting", None)
        else:
            element.attrib.clear()
            for child in list(element):
                element.remove(child)
            element.set("model", "none")
        self.define(vm, ET.tostring(root, encoding="unicode"))
        notes = []
        if vm["state"] not in INACTIVE and (maxMemoryMiB, balloon, freePageReporting) != (
                saved["maxMemoryMiB"], saved["balloon"] != "none", saved["freePageReporting"]):
            notes.append(f"{vm['name']} gets the new memory settings when it's shut down and started again.")
        if maxMemoryMiB > saved["memoryMiB"]:
            notes.append(f"It starts with {saved['memoryMiB']} MiB; raise its memory up to {maxMemoryMiB} MiB in its "
                         "settings, even while it runs. The guest needs a balloon driver (Linux has one built in; "
                         "Windows needs the VirtIO drivers).")
        self.log(f"VM {vm['name']} ({uuid}): memory max={maxMemoryMiB} balloon={balloon} "
                 f"freePageReporting={freePageReporting}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def set_aside_nvram(self, path):
        """Rename a VM's firmware variables file, so libvirt makes fresh ones from the new firmware's template.
        Only a plain file in libvirt's own directory; returns the new path, or None."""
        if not path or os.path.dirname(os.path.normpath(path)) != self.nvram_dir or os.path.normpath(path) != path:
            return None
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        kept = f"{path}.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.old"
        os.rename(path, kept)
        return kept

    def network(self, name):
        if not isinstance(name, str) or not NETWORK.fullmatch(name):
            raise VmError("Choose a libvirt network.")
        if self.virsh("net-info", name).returncode != 0:
            raise VmError(f"There's no libvirt network called {name}. Apply KVM Edge's changes first if it's new.")
        return name

    def nic_add(self, uuid, network):
        vm = self.editable(uuid)
        network = self.network(network)
        mac = "52:54:00:" + ":".join(f"{byte:02x}" for byte in secrets.token_bytes(3))
        notes = self.change_device(vm, f"Couldn't add an interface to {vm['name']}", "attach-interface", uuid, "network",
                                   network, "--model", "virtio", "--mac", mac)
        self.log(f"VM {vm['name']} ({uuid}): interface {mac} on {network}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "mac": mac, "notes": notes}

    def interface(self, vm, mac, text):
        if not isinstance(mac, str) or not MAC.fullmatch(mac):
            raise VmError("That isn't a MAC address.")
        root = ET.fromstring(text)
        for element in root.findall("devices/interface"):
            found = element.find("mac")
            if found is not None and (found.get("address") or "").lower() == mac:
                return element
        return None

    def nic_remove(self, uuid, mac):
        vm = self.editable(uuid)
        element = self.interface(vm, mac, self.must("Couldn't read the VM", "dumpxml", "--inactive", uuid))
        if element is None:
            raise VmError(f"{vm['name']} has no interface with MAC address {mac}.")
        notes = self.change_device(vm, f"Couldn't remove interface {mac}", "detach-interface", uuid,
                                   element.get("type", "network"), "--mac", mac)
        self.log(f"VM {vm['name']} ({uuid}): interface {mac} removed")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def moved(self, element, network):
        """An interface definition attached to another network, keeping its MAC, model, and address."""
        element = deepcopy(element)
        element.set("type", "network")
        for tag in ("source", "target", "alias", "virtualport", "vlan"):
            for child in element.findall(tag):
                element.remove(child)
        source = ET.Element("source", network=network)
        element.insert(1 if element.find("mac") is not None else 0, source)
        return ET.tostring(element, encoding="unicode")

    def nic_move(self, uuid, mac, network):
        vm = self.editable(uuid)
        network = self.network(network)
        element = self.interface(vm, mac, self.must("Couldn't read the VM", "dumpxml", "--inactive", uuid))
        if element is None:
            raise VmError(f"{vm['name']} has no interface with MAC address {mac}.")
        notes = []
        with_file = lambda xml, *flags: self.with_xml(xml, lambda path: self.virsh("update-device", uuid, path, *flags))  # noqa: E731
        result = with_file(self.moved(element, network), "--config")
        if result.returncode != 0:
            raise VmError(f"Couldn't move interface {mac}: {libvirt_message(result)}")
        if vm["state"] not in INACTIVE:
            live = self.interface(vm, mac, self.must("Couldn't read the VM", "dumpxml", uuid))
            if live is None or with_file(self.moved(live, network), "--live").returncode != 0:
                notes.append(f"{vm['name']} moves to {network} when it next starts: shut it down, then start it.")
        self.log(f"VM {vm['name']} ({uuid}): interface {mac} moved to {network}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": notes}

    def macs_in_use(self, except_uuid):
        """MAC addresses of every other VM's interfaces, saved or running."""
        found = set()
        for uuid in [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines() if line.strip()]:
            if uuid == except_uuid:
                continue
            for flags in (["--inactive"], []):
                result = self.virsh("dumpxml", *flags, uuid)
                parsed = parse_domain(result.stdout) if result.returncode == 0 else None
                found.update(nic["mac"] for nic in (parsed or {}).get("interfaces", []) if nic["mac"])
        return found

    def nic_settings(self, uuid, mac, model, link, newMac, inboundMbps, outboundMbps, mtu):
        """Change an interface's model, virtual cable, MAC address, average bandwidth limits and MTU
        in its saved definition. A new model or MAC needs the VM shut off; a running VM gets the cable
        and limits at once, and the MTU at its next start."""
        vm = self.editable(uuid)
        active = vm["state"] not in INACTIVE
        if not isinstance(mac, str) or not MAC.fullmatch(mac):
            raise VmError("That isn't a MAC address.")
        text = self.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", "--inactive", "--security-info", uuid)
        preserve_namespaces(text)
        root = ET.fromstring(text)
        element = next((nic for nic in root.findall("devices/interface")
                        if (nic.find("mac") is not None and (nic.find("mac").get("address") or "").lower() == mac)), None)
        if element is None:
            raise VmError(f"{vm['name']} has no interface with MAC address {mac}.")
        current = parse_domain(text)
        current = next(nic for nic in current["interfaces"] if nic["mac"] == mac)
        if model not in NIC_MODELS:
            raise VmError(f"Choose a model: {', '.join(NIC_MODELS)}.")
        if link not in ("up", "down"):
            raise VmError("Say whether the virtual cable is plugged in (up) or not (down).")
        if newMac is not None:
            if not isinstance(newMac, str) or not MAC.fullmatch(newMac.lower()):
                raise VmError("A MAC address is six pairs of hexadecimal digits, such as 52:54:00:12:34:56.")
            newMac = newMac.lower()
            if int(newMac[:2], 16) & 1:
                raise VmError("That's a multicast MAC address: the first pair must be even, as in 52:54:00:….")
            if newMac == mac:
                newMac = None
        if newMac and (newMac in self.macs_in_use(uuid) or any(
                (nic.find("mac").get("address") or "").lower() == newMac for nic in root.findall("devices/interface")
                if nic is not element and nic.find("mac") is not None)):
            raise VmError(f"Another interface already uses MAC address {newMac}.")
        for value, what in ((inboundMbps, "download limit"), (outboundMbps, "upload limit")):
            if value is not None and (type(value) is not int or not 1 <= value <= 100_000):
                raise VmError(f"The {what} is a whole number of Mbit/s from 1 to 100000, or none.")
        if mtu is not None and (type(mtu) is not int or not 576 <= mtu <= 9216):
            raise VmError("Choose an MTU from 576 to 9216, or none for the network's.")
        if mtu is not None and element.get("type") not in ("network", "bridge"):
            raise VmError(f"Interface {mac} is a {element.get('type')} interface, which libvirt can't give an MTU.")
        if active and model != (current["model"] or model):
            raise VmError(f"Shut down {vm['name']} to change the interface's model.")
        if active and newMac:
            raise VmError(f"Shut down {vm['name']} to change the interface's MAC address.")
        model_element = element.find("model")
        if model_element is None:
            model_element = ET.SubElement(element, "model")
        if model_element.get("type") != model:
            model_element.set("type", model)
            for address in element.findall("address"):
                element.remove(address)
        for old in element.findall("link"):
            element.remove(old)
        if link == "down":
            ET.SubElement(element, "link", state="down")
        if newMac:
            element.find("mac").set("address", newMac)
        inbound = inboundMbps * 125 if inboundMbps else None
        outbound = outboundMbps * 125 if outboundMbps else None
        limits_changed = (inbound, outbound) != (current["inboundKBps"], current["outboundKBps"])
        if limits_changed:
            for old in element.findall("bandwidth"):
                element.remove(old)
            if inbound or outbound:
                bandwidth = ET.SubElement(element, "bandwidth")
                if inbound:
                    ET.SubElement(bandwidth, "inbound", average=str(inbound))
                if outbound:
                    ET.SubElement(bandwidth, "outbound", average=str(outbound))
        for old in element.findall("mtu"):
            element.remove(old)
        if mtu:
            ET.SubElement(element, "mtu", size=str(mtu))
        self.define(vm, ET.tostring(root, encoding="unicode"))
        notes = []
        if active:
            live = parse_domain(self.must("Couldn't read the VM", "dumpxml", uuid)) or {"interfaces": []}
            running = next((nic for nic in live["interfaces"] if nic["mac"] == mac), None)
            later = []
            if running is None:
                later.append("all of it")
            else:
                if (running["link"] or "up") != link and \
                        self.virsh("domif-setlink", uuid, mac, link).returncode != 0:
                    later.append("the cable")
                if (running["inboundKBps"], running["outboundKBps"]) != (inbound, outbound) and self.virsh(
                        "domiftune", uuid, mac, "--inbound", str(inbound or 0), "--outbound", str(outbound or 0),
                        "--live").returncode != 0:
                    later.append("the limits")
                if running["mtu"] != mtu:
                    later.append("the MTU")
            if later:
                notes.append(f"{vm['name']} gets {', '.join(later)} when it next starts: shut it down, then start it.")
        if newMac:
            notes.append(f"Its MAC address is now {newMac}. The guest sees a new network card, and DHCP gives it a new "
                         "lease.")
        self.log(f"VM {vm['name']} ({uuid}): interface {mac} model={model} link={link} mac={newMac or mac} "
                 f"inbound={inboundMbps} outbound={outboundMbps} mtu={mtu}")
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "mac": newMac or mac, "notes": notes}

    def with_xml(self, xml, action):
        fd, path = tempfile.mkstemp(prefix="kvm-edge-device-", suffix=".xml")
        try:
            with os.fdopen(fd, "w") as destination:
                destination.write(xml)
            return action(path)
        finally:
            os.unlink(path)
