"""An in-memory host that behaves like the parts of libvirt, nftables, and Caddy KVM Edge uses."""

import json
import os
import shutil
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

from kvmedge.host import HostError


class FakeHost:
    def __init__(self):
        self.files = {}
        self.groups = {}
        self.caddy_lines = []
        self.networks = {}          # name -> {"xml", "active", "autostart"}
        self.table = False
        self.forwarding = False
        self.caddy = True
        self.caddy_imports = True
        self.caddy_valid = True
        self.reloads = 0
        self.interfaces = {}        # network -> [{"domain", "mac", "tap"}]
        self.attached = []          # (tap, bridge)
        self.calls = []
        self.fail_on = None         # method name that raises HostError
        self.links = {"br0": "bridge", "eth0": "device"}  # name -> kind
        self.docker = None          # Docker's DOCKER-USER chain: None if absent, else KVM Edge's rules in it
        self.drop_chains = []       # (family, table, chain) dropping forwarded traffic

    def _call(self, name, *details):
        self.calls.append((name, *details))
        if self.fail_on == name:
            raise HostError(f"{name} exploded")

    def read_file(self, path):
        return self.files.get(str(path))

    def write_file(self, path, content, group=None):
        self._call("write_file", str(path))
        self.files[str(path)] = content
        self.groups[str(path)] = group

    def remove_file(self, path):
        self._call("remove_file", str(path))
        self.files.pop(str(path), None)

    def forward_drop_chains(self):
        return list(self.drop_chains)

    def docker_chain_exists(self):
        return self.docker is not None

    def docker_rules(self):
        return list(self.docker or [])

    def add_docker_rule(self, rule):
        self._call("add_docker_rule", rule)
        self.docker.insert(0, rule)

    def delete_docker_rule(self, rule):
        self._call("delete_docker_rule", rule)
        self.docker.remove(rule)

    def network_names(self):
        return list(self.networks)

    def network_state(self, name):
        state = self.networks.get(name)
        return dict(state) if state else None

    def define_network(self, xml):
        self._call("define_network")
        name = ET.fromstring(xml).findtext("name")
        current = self.networks.get(name, {"active": False, "autostart": False})
        self.networks[name] = {**current, "xml": xml}

    def undefine_network(self, name):
        self._call("undefine_network", name)
        del self.networks[name]

    def start_network(self, name):
        self._call("start_network", name)
        if self.networks[name]["active"]:
            raise HostError("network is already active")
        self.networks[name]["active"] = True

    def stop_network(self, name):
        self._call("stop_network", name)
        self.networks[name]["active"] = False

    def set_autostart(self, name):
        self._call("set_autostart", name)
        self.networks[name]["autostart"] = True

    def update_dhcp_host(self, name, operation, xml, live, parent=None):
        self._call("update_dhcp_host", operation, xml, live, *([parent] if parent is not None else []))
        root = ET.fromstring(self.networks[name]["xml"])
        ip = root.findall("ip")[parent or 0]
        dhcp = ip.find("dhcp")
        if dhcp is None:
            dhcp = ET.SubElement(ip, "dhcp")
        host = ET.fromstring(xml)
        # IPv4 reservations go by MAC address, IPv6 ones by hostname.
        key = "mac" if host.get("mac") else "name"
        existing = [item for item in dhcp.findall("host") if item.get(key) == host.get(key)]
        if operation == "delete":
            if not existing:
                raise HostError("no such host")
            dhcp.remove(existing[0])
        elif operation == "add-last":
            if existing or any(item.get("ip") == host.get("ip") for item in dhcp.findall("host")):
                raise HostError("there is already a host with that MAC or IP")
            dhcp.append(host)
        self.networks[name]["xml"] = ET.tostring(root, encoding="unicode")

    def update_network(self, name, operation, section, xml, live, parent=None):
        self._call("update_network", operation, section, xml, live)
        root = ET.fromstring(self.networks[name]["xml"])
        dns = root.find("dns")
        if dns is None:
            dns = ET.SubElement(root, "dns")
        item = ET.fromstring(xml)
        tag, key = {"dns-host": ("host", "ip"), "dns-txt": ("txt", "name")}[section]
        existing = [entry for entry in dns.findall(tag) if entry.get(key) == item.get(key)]
        if operation == "delete":
            if not existing:
                raise HostError(f"no such DNS {tag}")
            dns.remove(existing[0])
        elif operation == "add-last":
            # libvirt lets one name have several addresses (A and AAAA), but not an address twice.
            if existing:
                raise HostError(f"there is already a DNS {tag} with that {key}")
            dns.append(item)
        self.networks[name]["xml"] = ET.tostring(root, encoding="unicode")

    def running_interfaces(self, network):
        return list(self.interfaces.get(network, []))

    def link_kind(self, name):
        return self.links.get(name)

    def attach_tap(self, tap, bridge):
        self._call("attach_tap", tap, bridge)
        self.attached.append((tap, bridge))

    def nft_check(self, ruleset):
        self._call("nft_check")

    def nft_load(self, path):
        self._call("nft_load", str(path))
        self.table = True

    def nft_table_exists(self, tables=None):
        return self.table

    def nft_ruleset(self):
        return getattr(self, "ruleset", None)

    def iptables_version(self):
        return getattr(self, "iptables", "iptables v1.8.10 (nf_tables)")

    def kernel_log(self, lines=3000):
        return getattr(self, "kernel", "")

    def nft_listing(self, table):
        listings = getattr(self, "listings", {})
        return listings.get(table[1]) if self.table else None

    def nft_delete_table(self):
        self._call("nft_delete_table")
        self.table = False

    def caddy_installed(self):
        return self.caddy

    def caddy_imports_managed_sites(self):
        return self.caddy_imports

    def caddy_validate(self):
        self._call("caddy_validate")
        if not self.caddy_valid:
            raise HostError("caddy validate failed: ambiguous site definition")

    def caddy_log(self):
        return list(self.caddy_lines)

    def caddy_reload(self):
        self._call("caddy_reload")
        self.reloads += 1

    def ip_forward_enabled(self):
        return self.forwarding

    def enable_ip_forward(self):
        self._call("enable_ip_forward")
        self.forwarding = True

    def ip6_forward_enabled(self):
        return getattr(self, "forwarding6", False)

    def enable_ip6_forward(self, wan):
        self._call("enable_ip6_forward", wan)
        self.forwarding6 = True


BLOCK = 4096
INCREMENT = b"FAKE-INCREMENT\n"


def increment(before, after, path):
    """A disk's changes as a fake incremental backup holds them: its size, and each changed block."""
    blocks = {offset: after[offset:offset + BLOCK].hex() for offset in range(0, len(after), BLOCK)
              if after[offset:offset + BLOCK] != before[offset:offset + BLOCK]}
    with open(path, "wb") as output:
        output.write(INCREMENT + json.dumps({"size": len(after), "blocks": blocks}).encode())


# qemu-img for backup tests: convert copies; rebase -u notes an increment's base, and commit writes it into it.
FAKE_QEMU_IMG = f"""#!{sys.executable}
import json, shutil, sys
arguments = sys.argv[1:]
if arguments[0] == "rebase":
    open(arguments[-1] + ".base", "w").write(arguments[arguments.index("-b") + 1])
elif arguments[0] == "commit":
    path = arguments[-1]
    base = open(path + ".base").read()
    data = open(path, "rb").read()
    assert data.startswith({INCREMENT!r}), "not an increment"
    changes = json.loads(data[{len(INCREMENT)}:])
    disk = bytearray(open(base, "rb").read()[:changes["size"]].ljust(changes["size"], b"\\0"))
    for offset, block in changes["blocks"].items():
        disk[int(offset):int(offset) + len(block) // 2] = bytes.fromhex(block)
    open(base, "wb").write(disk)
else:
    shutil.copyfile(arguments[-2], arguments[-1])
"""


def domain_xml(name, uuid, vcpus=2, memory_mib=2048, disks=(), interfaces=(), extra=""):
    """A QEMU domain definition shaped like what libvirt returns."""
    disk_xml = "".join(
        f"<disk type='file' device='{device}'><driver name='qemu' type='{kind}'/>"
        + (f"<source file='{path}'/>" if path else "")
        + f"<target dev='{target}' bus='{'sata' if device == 'cdrom' else 'virtio'}'/>"
        + ("<readonly/>" if device == "cdrom" else "") + "</disk>"
        for target, path, device, kind in disks)
    nic_xml = "".join(f"<interface type='network'><mac address='{mac}'/><source network='{network}'/>"
                      f"<model type='virtio'/></interface>" for mac, network in interfaces)
    return (f"<domain type='kvm'><name>{name}</name><uuid>{uuid}</uuid>"
            f"<memory unit='KiB'>{memory_mib * 1024}</memory><currentMemory unit='KiB'>{memory_mib * 1024}</currentMemory>"
            f"<vcpu placement='static'>{vcpus}</vcpu>"
            f"<os><type arch='x86_64' machine='pc-q35-9.2'>hvm</type></os>{extra}"
            f"<devices>{disk_xml}{nic_xml}</devices></domain>")


class Result:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class FakeLibvirt:
    """Domains and storage volumes, answering the virsh commands KVM Edge sends.

    `run` stands in for Host.run (the agent's read-write virsh) and `read` for
    discovery.virsh (the UI's read-only one, which returns stdout or None)."""

    NUMBERS = {"running": 1, "paused": 3, "in shutdown": 4, "shut off": 5, "crashed": 6, "pmsuspended": 7}

    def __init__(self):
        self.domains = {}   # uuid -> {"name", "state", "persistent", "autostart", "xml", "live", "stats"}
        self.volumes = {}   # path -> {"pool", "name", "backing", "format", "capacity"}
        self.pools = {}     # name -> {"path", "type", "active", "autostart"}
        self.networks = {"kvm-edge", "default"}
        self.commands = []
        self.refuse = {}    # virsh subcommand -> error message
        self.before = {}    # virsh subcommand -> called first, to hold it or change what it finds
        self.blockjobs = {}  # disk target -> what `virsh blockjob --info` says about it
        self.no_live = set()  # subcommands a running VM can't take with --live
        self.version = "11.3.0"
        self.domcaps = None  # What `virsh domcapabilities` prints, if anything.
        self.guest = {}  # The guest agent's answers: "info" (guestinfo), "addresses" (domifaddr), "freeze".

    def add(self, name, uuid, state="shut off", persistent=True, autostart=False, stats=None, **xml):
        definition = domain_xml(name, uuid, **xml)
        self.domains[uuid] = {"name": name, "state": state, "persistent": persistent, "autostart": autostart,
                              "xml": definition, "live": definition, "stats": stats or {}}

    def add_volume(self, path, pool="default", backing=None, format="qcow2", capacity=10 * 2 ** 30):
        directory = path.rsplit("/", 1)[0]
        self.pools.setdefault(pool, {"path": directory, "type": "dir", "active": True, "autostart": True})
        self.volumes[path] = {"pool": pool, "name": path.rsplit("/", 1)[-1], "backing": backing, "format": format,
                              "capacity": capacity}

    @staticmethod
    def pool_source(pool):
        if "group" in pool:
            return f"<source><name>{pool['group']}</name></source>"
        if "source" not in pool:
            return ""
        host, path, kind = pool["source"]
        return f"<source><host name='{host}'/><dir path='{path}'/><format type='{kind}'/></source>"

    def volume(self, pool, name):
        return next((path for path, v in self.volumes.items() if v["pool"] == pool and v["name"] == name), None)

    def change_xml(self, domain, flags, change):
        """Apply change(root) to the saved and/or running definition, as --config and --live say."""
        keys = (["xml"] if "--config" in flags else []) + (["live"] if "--live" in flags else [])
        if "--live" in flags and domain["state"] == "shut off":
            return Result(1, stderr="error: Requested operation is not valid: domain is not running")
        for key in keys:
            root = ET.fromstring(domain[key])
            problem = change(root)
            if problem:
                return Result(1, stderr=f"error: {problem}")
            domain[key] = ET.tostring(root, encoding="unicode")
        if domain["state"] == "shut off":
            domain["live"] = domain["xml"]
        return Result(0)

    def find(self, key):
        for uuid, domain in self.domains.items():
            if key in (uuid, domain["name"]):
                return uuid, domain
        return None, None

    def run(self, *command, check=True, env=None, timeout=None):
        assert command[:4] == ("virsh", "-q", "-c", "qemu:///system"), command
        return self.virsh(list(command[4:]))

    def read(self, *arguments):
        result = self.virsh(list(arguments))
        return result.stdout if result.returncode == 0 else None

    def virsh(self, words):
        self.commands.append(words)
        name, rest = words[0], words[1:]
        if name in self.before:
            self.before[name]()
        if name in self.refuse:
            return Result(1, stderr=f"error: Failed\nerror: {self.refuse[name]}")
        if name == "domcapabilities":
            return Result(0, self.domcaps) if self.domcaps else Result(1, stderr="error: no capabilities here")
        if name == "nodedev-reattach":
            return Result(0, f"Device {rest[0]} re-attached\n")
        if name == "blockjob":
            target = [word for word in rest if not word.startswith("--")][-1]
            return Result(0, self.blockjobs.get(target, f"No current block job for {target}"))
        flags = {word for word in rest if word.startswith("--")}
        plain = [word for word in rest if not word.startswith("--")]
        if name == "list":
            chosen = [uuid for uuid, d in self.domains.items()
                      if ("--autostart" not in flags or d["autostart"]) and ("--persistent" not in flags or d["persistent"])
                      and ("--with-managed-save" not in flags or d.get("saved"))
                      and ("--all" in flags or d["state"] != "shut off")]
            return Result(0, "\n".join(chosen if "--uuid" in flags else [self.domains[u]["name"] for u in chosen]))
        if name == "domstats":
            text = ""
            for d in self.domains.values():
                fields = {"state.state": self.NUMBERS[d["state"]], "state.reason": 1, **d["stats"]}
                text += f"Domain: '{d['name']}'\n" + "".join(f"  {k}={v}\n" for k, v in fields.items()) + "\n"
            return Result(0, text)
        if name == "pool-list":
            chosen = [n for n, p in self.pools.items() if ("--all" in flags or p["active"])
                      and ("--autostart" not in flags or p["autostart"])]
            return Result(0, "\n".join(sorted(chosen)))
        if name in ("pool-dumpxml", "pool-info"):
            pool = self.pools.get(plain[0])
            if not pool:
                return Result(1, stderr="error: failed to get pool")
            return Result(0, f"<pool type='{pool['type']}'><name>{plain[0]}</name><capacity unit='bytes'>{100 * 2 ** 30}"
                             f"</capacity><allocation unit='bytes'>{30 * 2 ** 30}</allocation><available unit='bytes'>"
                             f"{70 * 2 ** 30}</available>{self.pool_source(pool)}<target><path>{pool['path']}</path></target></pool>")
        if name == "pool-define-as":
            option = lambda flag: rest[rest.index(flag) + 1] if flag in rest else None  # noqa: E731
            self.pools[plain[0]] = {"path": option("--target"), "type": plain[1], "active": False, "autostart": False}
            if plain[1] == "netfs":
                self.pools[plain[0]]["source"] = (option("--source-host"), option("--source-path"), option("--source-format"))
            if plain[1] == "logical":
                self.pools[plain[0]]["group"] = option("--source-name")
            return Result(0)
        if name == "pool-define":
            with open(plain[0]) as source:
                self.defined_pool = source.read()
            root = ET.fromstring(self.defined_pool)
            self.pools[root.findtext("name")] = {
                "path": root.findtext("target/path"), "type": root.get("type"), "active": False, "autostart": False,
                "source": (root.find("source/host").get("name"), root.find("source/dir").get("path"),
                           root.find("source/format").get("type"))}
            return Result(0)
        if name == "pool-destroy":
            self.pools[plain[0]]["active"] = False
            return Result(0)
        if name == "pool-undefine":
            if self.pools.get(plain[0], {}).get("active"):
                return Result(1, stderr="error: pool is still active")
            self.pools.pop(plain[0], None)
            return Result(0)
        if name == "pool-build":
            return Result(0)
        if name == "pool-refresh":  # Files placed in a real directory become volumes.
            pool = self.pools[plain[0]]
            if os.path.isdir(pool["path"]):
                for entry in os.scandir(pool["path"]):
                    if entry.is_file() and not entry.name.startswith(".") and entry.path not in self.volumes:
                        self.add_volume(entry.path, plain[0], format="iso" if entry.name.endswith(".iso") else "raw",
                                        capacity=entry.stat().st_size)
            return Result(0)
        if name == "pool-start":
            self.pools[plain[0]]["active"] = True
            return Result(0)
        if name == "pool-autostart":
            self.pools[plain[0]]["autostart"] = True
            return Result(0)
        if name == "vol-create-as":
            pool, volume, size = plain[:3]
            path = f"{self.pools[pool]['path']}/{volume}"
            if path in self.volumes:
                return Result(1, stderr="error: storage volume name already in use")
            backing = rest[rest.index("--backing-vol") + 1] if "--backing-vol" in rest else None
            self.add_volume(path, pool, format=rest[rest.index("--format") + 1] if "--format" in rest else "raw",
                            capacity=int(size[:-1]) * 2 ** 30,
                            backing=backing)
            return Result(0)
        if name == "vol-resize":
            self.volumes[plain[0]]["capacity"] = int(plain[1][:-1]) * 2 ** 30
            return Result(0)
        if name == "net-info":
            return Result(0, "Active: yes") if plain[0] in self.networks else Result(1, stderr="error: no network")
        if name == "vol-list":
            pool = plain[0]
            return Result(0, "\n".join(f" {v['name']}   {path}" for path, v in self.volumes.items() if v["pool"] == pool))
        if name == "vol-pool":
            volume = self.volumes.get(plain[0])
            return Result(0, volume["pool"]) if volume else Result(1, stderr="error: failed to get vol")
        if name == "vol-path":
            pool, volume = plain
            path = next((p for p, v in self.volumes.items() if v["pool"] == pool and v["name"] == volume), None)
            return Result(0, path) if path else Result(1, stderr="error: failed to get vol")
        if name == "vol-dumpxml":
            path = plain[0] if len(plain) == 1 else self.volume(*plain)
            if path not in self.volumes:
                return Result(1, stderr="error: failed to get vol")
            v = self.volumes[path]
            backing = v["backing"]
            return Result(0, f"<volume><name>{v['name']}</name><capacity unit='bytes'>{v['capacity']}</capacity>"
                             f"<target><path>{path}</path><format type='{v['format']}'/></target>"
                             + (f"<backingStore><path>{backing}</path></backingStore>" if backing else "") + "</volume>")
        if name == "vol-delete":
            path = plain[0] if len(plain) == 1 else self.volume(*plain)
            if path and os.path.isfile(path):  # libvirt deletes the file itself.
                os.unlink(path)
            return Result(0) if self.volumes.pop(path, None) else Result(1, stderr="error: failed to get vol")
        if name == "version":
            return Result(0, f"Compiled against library: libvirt {self.version}\nUsing library: libvirt {self.version}\n"
                             f"Using API: QEMU {self.version}\nRunning hypervisor: QEMU 9.2.0\n"
                             f"Running against daemon: {self.version}\n")
        if name == "define":
            with open(plain[0]) as source:
                xml = source.read()
            root = ET.fromstring(xml)
            uuid = root.findtext("uuid")
            if uuid is None:  # A new VM: libvirt gives it a UUID.
                uuid = str(__import__("uuid").uuid4())
                ET.SubElement(root, "uuid").text = uuid
                xml = ET.tostring(root, encoding="unicode")
            if uuid not in self.domains:
                if any(d["name"] == root.findtext("name") for d in self.domains.values()):
                    return Result(1, stderr="error: domain already exists")
                self.domains[uuid] = {"name": root.findtext("name"), "state": "shut off", "persistent": True,
                                      "autostart": False, "xml": xml, "live": xml, "stats": {}}
            self.domains[uuid]["xml"] = xml
            if self.domains[uuid]["state"] == "shut off":
                self.domains[uuid]["live"] = xml
            return Result(0, "Domain defined")
        uuid, domain = self.find(plain[0]) if plain else (None, None)
        if domain is None:
            return Result(1, stderr="error: failed to get domain")
        if name == "domuuid":
            return Result(0, uuid + "\n")
        if name.startswith("snapshot-"):
            return self.snapshot(name, rest, uuid, domain)
        if name == "dominfo":
            return Result(0, f"Name:           {domain['name']}\nUUID:           {uuid}\nState:          {domain['state']}\n"
                             f"Persistent:     {'yes' if domain['persistent'] else 'no'}\n"
                             f"Autostart:      {'enable' if domain['autostart'] else 'disable'}\n")
        if name == "dumpxml":
            return Result(0, domain["xml"] if "--inactive" in flags or domain["state"] == "shut off" else domain["live"])
        if name == "domfsfreeze":
            self.frozen = getattr(self, "frozen", []) + [uuid]
            return Result(0) if domain.get("agent") else Result(1, stderr="error: Guest agent is not responding")
        if name == "domfsthaw":
            self.guest["freeze"] = "thawed"
            return Result(0)
        if name == "backup-begin":
            # Copies each disk marked backup='yes' to its target, as QEMU's backup job would: all of it, or with
            # <incremental>, only the blocks changed since that checkpoint (in the format increment() writes).
            # With a checkpoint definition, it sets that checkpoint too.
            if domain["state"] not in ("running", "paused"):
                return Result(1, stderr="error: Requested operation is not valid: domain is not running")
            checkpoints = domain.setdefault("checkpoints", {})
            sources = {disk.find("target").get("dev"): disk.find("source").get("file")
                       for disk in ET.fromstring(domain["live"]).findall("devices/disk") if disk.find("source") is not None}
            backup = ET.parse(plain[1]).getroot()
            since = backup.findtext("incremental")
            if since is not None and since not in checkpoints:
                return Result(1, stderr=f"error: Domain checkpoint not found: no domain checkpoint with matching name '{since}'")
            new = ET.parse(plain[2]).getroot() if len(plain) > 2 else None
            if new is not None and new.findtext("name") in checkpoints:
                return Result(1, stderr="error: operation failed: domain checkpoint already exists")
            for disk in backup.findall("disks/disk"):
                if disk.get("backup") == "yes":
                    source, target = sources[disk.get("name")], disk.find("target").get("file")
                    if since is None:
                        shutil.copyfile(source, target)
                    else:
                        increment(checkpoints[since][disk.get("name")], open(source, "rb").read(), target)
            if new is not None:
                checkpoints[new.findtext("name")] = {
                    disk.get("name"): open(sources[disk.get("name")], "rb").read()
                    for disk in new.findall("disks/disk") if disk.get("checkpoint") == "bitmap"}
            self.backups_begun = getattr(self, "backups_begun", []) + [(since, new.findtext("name") if new is not None else None)]
            return Result(0, "Backup started")
        if name == "checkpoint-list":
            return Result(0, "".join(f"{item}\n" for item in domain.get("checkpoints", {})))
        if name == "checkpoint-delete":
            if plain[1] not in domain.get("checkpoints", {}):
                return Result(1, stderr=f"error: Domain checkpoint not found: no domain checkpoint with matching name '{plain[1]}'")
            del domain["checkpoints"][plain[1]]
            return Result(0, f"Domain checkpoint {plain[1]} deleted")
        if name == "domjobinfo":
            return Result(0, "Job type:         Completed\nOperation:        Backup\n" if "--completed" in flags
                          else "Job type:         None\n")
        if name == "domjobabort":
            return Result(0)
        if name == "guestinfo":
            return Result(0, self.guest["info"]) if "info" in self.guest else Result(1, stderr="error: agent timeout")
        if name == "domifaddr":
            return Result(0, self.guest.get("addresses", ""))
        if name == "qemu-agent-command":
            assert plain[1:] == ['{"execute":"guest-fsfreeze-status"}', "5"], plain
            return Result(0, json.dumps({"return": self.guest.get("freeze", "thawed")}))
        if name == "domtime":
            return Result(0)
        if name == "managedsave":
            domain.update(state="shut off", saved=True)
            return Result(0)
        if name == "managedsave-remove":
            domain["saved"] = False
            return Result(0)
        if name == "start":
            domain["saved"] = False
        transitions = {"start": "running", "shutdown": "shut off", "destroy": "shut off", "suspend": "paused",
                       "resume": "running", "dompmwakeup": "running", "reboot": None, "reset": None}
        if name in transitions:
            if transitions[name]:
                domain["state"] = transitions[name]
                if name == "start":
                    domain["live"] = domain["xml"]
            return Result(0)
        if name == "autostart":
            domain["autostart"] = "--disable" not in flags
            return Result(0)
        if name == "domrename":
            domain["name"] = plain[1]
            return Result(0)
        if name in ("setvcpus", "setmem", "blkdeviotune", "domif-setlink", "domiftune"):
            return Result(0)
        if name in self.no_live and "--live" in flags:
            return Result(1, stderr="error: Operation not supported: hotplug isn't possible here")
        if name == "attach-disk":
            source, target = plain[1], plain[2]
            device = rest[rest.index("--type") + 1] if "--type" in rest else "disk"
            block = "--sourcetype" in rest and rest[rest.index("--sourcetype") + 1] == "block"

            def attach(root):
                disk = ET.SubElement(root.find("devices"), "disk", type="block" if block else "file", device=device)
                ET.SubElement(disk, "source", **({"dev": source} if block else {"file": source}))
                ET.SubElement(disk, "target", dev=target, bus=rest[rest.index("--targetbus") + 1])
                if "--mode" in rest and rest[rest.index("--mode") + 1] == "readonly" and device == "disk":
                    ET.SubElement(disk, "readonly")
            return self.change_xml(domain, flags, attach)
        if name in ("attach-device", "detach-device"):
            with open(plain[1]) as source:
                element = ET.fromstring(source.read())

            def device(root):
                devices = root.find("devices")
                if name == "attach-device":
                    devices.append(element)
                    return None
                found = [item for item in devices.findall(element.tag) if item.get("type") == element.get("type")]
                if not found:
                    return "device not found"
                devices.remove(found[0])
                return None
            return self.change_xml(domain, flags, device)
        if name == "detach-disk":
            def detach(root):
                devices = root.find("devices")
                found = [d for d in devices.findall("disk") if d.find("target").get("dev") == plain[1]]
                if not found:
                    return f"No disk found whose source path or target is {plain[1]}"
                devices.remove(found[0])
            return self.change_xml(domain, flags, detach)
        if name == "change-media":
            def media(root):
                disk = next(d for d in root.findall("devices/disk") if d.find("target").get("dev") == plain[1])
                for old in disk.findall("source"):
                    disk.remove(old)
                if "--eject" not in flags:
                    disk.insert(0, ET.Element("source", file=plain[2]))
            return self.change_xml(domain, flags, media)
        if name == "attach-interface":
            def attach_nic(root):
                nic = ET.SubElement(root.find("devices"), "interface", type=plain[1])
                ET.SubElement(nic, "mac", address=rest[rest.index("--mac") + 1])
                ET.SubElement(nic, "source", network=plain[2])
            return self.change_xml(domain, flags, attach_nic)
        if name == "detach-interface":
            mac = rest[rest.index("--mac") + 1]
            def detach_nic(root):
                devices = root.find("devices")
                found = [n for n in devices.findall("interface") if n.find("mac").get("address") == mac]
                if not found:
                    return f"No interface with MAC address {mac} was found"
                devices.remove(found[0])
            return self.change_xml(domain, flags, detach_nic)
        if name == "update-device":
            with open(plain[1]) as source:
                new = ET.fromstring(source.read())
            mac = new.find("mac").get("address")
            def update(root):
                devices = root.find("devices")
                old = next(n for n in devices.findall("interface") if n.find("mac").get("address") == mac)
                devices.insert(list(devices).index(old), new)
                devices.remove(old)
            return self.change_xml(domain, flags, update)
        if name == "blockresize":
            return Result(0)
        if name == "undefine":
            if domain.get("snapshots") and "--snapshots-metadata" not in flags:
                return Result(1, stderr="error: Requested operation is not valid: cannot delete inactive domain with snapshots")
            del self.domains[uuid]
            return Result(0)
        raise AssertionError(f"Unexpected virsh command: {words}")

    def snapshot(self, name, rest, uuid, domain):
        """Snapshots as libvirt keeps them: metadata, the VM's state and definition, and for
        external ones a new overlay volume on top of each disk."""
        snapshots = domain.setdefault("snapshots", {})
        options, repeated = {}, []
        words = list(rest[1:])
        while words:
            word = words.pop(0)
            if word in ("--name", "--description", "--memspec") and words:
                options[word] = words.pop(0)
            elif word == "--diskspec" and words:
                repeated.append(words.pop(0))
            elif word.startswith("--"):
                options[word] = True
            else:
                options.setdefault("plain", []).append(word)
        target = (options.get("plain") or [None])[0]
        if name == "snapshot-list":
            return Result(0, "\n".join(snapshots))
        if name == "snapshot-current":
            current = domain.get("current")
            return Result(0, current + "\n") if current else Result(1, stderr="error: domain has no current snapshot")
        if name != "snapshot-create-as" and target not in snapshots:
            return Result(1, stderr=f"error: Domain snapshot not found: no domain snapshot with matching name '{target}'")
        if name == "snapshot-dumpxml":
            item = snapshots[target]
            memory = (f"<memory snapshot='external' file='{item['memspec']}'/>" if item["memspec"]
                      else f"<memory snapshot='{'internal' if item['state'] != 'shutoff' and not item['external'] else 'no'}'/>")
            disks = "".join(f"<disk name='{spec.split(',')[0]}' snapshot='{spec.split('snapshot=')[1]}'/>" for spec in item["specs"])
            return Result(0, f"<domainsnapshot><name>{target}</name>"
                             + (f"<description>{item['description']}</description>" if item["description"] else "")
                             + f"<state>{item['state']}</state>"
                             + (f"<parent><name>{item['parent']}</name></parent>" if item["parent"] else "")
                             + f"<creationTime>{item['created']}</creationTime>{memory}<disks>{disks}</disks>"
                             + f"{domain['xml']}</domainsnapshot>")
        if name == "snapshot-create-as":
            snapshot_name = options["--name"]
            if snapshot_name in snapshots:
                return Result(1, stderr=f"error: operation failed: snapshot '{snapshot_name}' already exists")
            external = any("snapshot=external" in spec for spec in repeated)
            if external and domain["state"] != "shut off" and "--memspec" not in options and "--disk-only" not in options:
                return Result(1, stderr="error: external snapshot of a running VM needs memory or --disk-only")
            if not external:
                for disk in ET.fromstring(domain["live"]).findall("devices/disk"):
                    if disk.get("device") == "disk" and disk.find("driver").get("type") != "qcow2":
                        return Result(1, stderr="error: internal snapshot requires qcow2 disks")
            state = {"running": "running", "paused": "paused"}.get(domain["state"], "shutoff")
            if "--disk-only" in options:
                state = "disk-snapshot"
            memspec = options.get("--memspec", "").split(",")[0].removeprefix("file=") or None
            if memspec:
                Path(memspec).write_bytes(b"memory")
            snapshots[snapshot_name] = {
                "description": options.get("--description", ""), "state": state, "parent": domain.get("current"),
                "created": 1_766_000_000 + len(snapshots) * 3600, "external": external, "memspec": memspec,
                "specs": repeated, "domainState": domain["state"], "xml": domain["xml"], "live": domain["live"]}
            if external:
                for spec in repeated:
                    if "snapshot=external" not in spec:
                        continue
                    target_dev = spec.split(",")[0]
                    for key in ("xml", "live"):
                        root = ET.fromstring(domain[key])
                        for disk in root.findall("devices/disk"):
                            if disk.find("target").get("dev") == target_dev:
                                source = disk.find("source")
                                old = source.get("file")
                                new = old.rsplit(".", 1)[0] + "." + snapshot_name
                                source.set("file", new)
                                disk.find("driver").set("type", "qcow2")
                                if new not in self.volumes:
                                    pool = self.volumes.get(old, {}).get("pool", "default")
                                    self.add_volume(new, pool=pool, backing=old)
                        domain[key] = ET.tostring(root, encoding="unicode")
            domain["current"] = snapshot_name
            return Result(0, f"Domain snapshot {snapshot_name} created")
        item = snapshots[target]
        if name == "snapshot-revert":
            domain["state"] = item["domainState"]
            domain["xml"], domain["live"] = item["xml"], item["live"]
            domain["current"] = target
            return Result(0)
        if name == "snapshot-delete":
            for other in snapshots.values():
                if other["parent"] == target:
                    other["parent"] = item["parent"]
            del snapshots[target]
            if domain.get("current") == target:
                domain["current"] = item["parent"]
            return Result(0, f"Domain snapshot {target} deleted")
        raise AssertionError(f"Unexpected snapshot command: {name} {rest}")
