"""Changing virtual machines, for the root agent.

Each request names a VM by its UUID and asks for one thing: a power action, new
settings, or deletion. Arguments are checked here, and libvirt does the work
through virsh with fixed arguments, so a request can never pass libvirt raw XML
or a file path of its choosing.
"""

import io
import os
import re
import tempfile
from xml.etree import ElementTree as ET

from .vms import UUID, host_capacity, parse_domain, to_bytes


LIBVIRT_URI = "qemu:///system"
VM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
DISK_TARGET = re.compile(r"[a-z]{2,3}[a-z0-9]{1,4}")
MIN_MEMORY_MIB = 128
MAX_DISKS = 32
# virsh domstate's words, and the action each state allows.
INACTIVE = {"shut off", "crashed"}
POWER = {
    "start": (("start",), INACTIVE, "start"),
    "shutdown": (("shutdown",), {"running", "idle", "blocked"}, "shut down"),
    "reboot": (("reboot",), {"running", "idle", "blocked"}, "reboot"),
    "reset": (("reset",), {"running", "idle", "blocked", "paused", "in shutdown"}, "reset"),
    "forceoff": (("destroy",), {"running", "idle", "blocked", "paused", "in shutdown", "pmsuspended"}, "force off"),
    "pause": (("suspend",), {"running", "idle", "blocked"}, "pause"),
    "resume": (("resume",), {"paused"}, "resume"),
}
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


def set_memory(root, mib):
    for tag in ("memory", "currentMemory"):
        element = root.find(tag)
        if element is None:
            element = ET.SubElement(root, tag)
        element.set("unit", "KiB")
        element.text = str(mib * 1024)


class Machines:
    def __init__(self, run, capacity=host_capacity, log=print):
        self.run = run  # Host.run: (*command, check=False) -> CompletedProcess
        self.capacity = capacity
        self.log = log

    # ---------- plumbing

    def virsh(self, *arguments):
        return self.run("virsh", "-q", "-c", LIBVIRT_URI, *arguments, check=False)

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
        if action not in POWER:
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
        # A changed count, or one whose maximum differs: KVM Edge keeps the two equal.
        new_vcpus = vcpus if vcpus is not None and {saved["vcpus"], saved["maxVcpus"]} != {vcpus} else None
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
            if new_vcpus is not None:
                set_vcpus(root, new_vcpus)
            if new_memory is not None:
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
        fd, path = tempfile.mkstemp(prefix="kvm-edge-vm-", suffix=".xml")
        try:
            with os.fdopen(fd, "w") as destination:
                destination.write(xml)
            self.must(f"libvirt refused the new settings for {vm['name']}", "define", path)
        finally:
            os.unlink(path)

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
        """A VM's name and every disk source in its definition, as (name, {target: path}), volumes
        resolved to paths. Another VM's disks come from its running definition, which transient
        VMs also have."""
        if saved:
            parsed = parse_domain(self.must("Couldn't read the VM's disks", "dumpxml", "--inactive", uuid)) or {}
        else:
            result = self.virsh("dumpxml", uuid)
            parsed = (parse_domain(result.stdout) if result.returncode == 0 else None) or {}
        found = {}
        for disk in parsed.get("disks", []):
            if disk["device"] != "disk":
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
        if not isinstance(disks, list) or len(disks) > MAX_DISKS or not all(
                isinstance(target, str) and DISK_TARGET.fullmatch(target) for target in disks):
            raise VmError(f"disks must be a list of up to {MAX_DISKS} disk names, such as vda.")
        vm = self.find(uuid)
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut down {vm['name']} before deleting it.")
        if not vm["persistent"]:
            raise VmError(f"{vm['name']} has no saved definition to delete.")
        paths = []
        if disks:
            _, sources = self.domain_disks(uuid)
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
