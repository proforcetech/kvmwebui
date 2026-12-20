"""An in-memory host that behaves like the parts of libvirt, nftables, and Caddy KVM Edge uses."""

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

    def update_dhcp_host(self, name, operation, xml, live):
        self._call("update_dhcp_host", operation, xml, live)
        root = ET.fromstring(self.networks[name]["xml"])
        ip = root.find("ip")
        dhcp = ip.find("dhcp")
        if dhcp is None:
            dhcp = ET.SubElement(ip, "dhcp")
        host = ET.fromstring(xml)
        existing = [item for item in dhcp.findall("host") if item.get("mac") == host.get("mac")]
        if operation == "delete":
            if not existing:
                raise HostError("no such host")
            dhcp.remove(existing[0])
        elif operation == "add-last":
            if existing or any(item.get("ip") == host.get("ip") for item in dhcp.findall("host")):
                raise HostError("there is already a host with that MAC or IP")
            dhcp.append(host)
        self.networks[name]["xml"] = ET.tostring(root, encoding="unicode")

    def update_network(self, name, operation, section, xml, live):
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
            names = {name.text for name in item.findall("hostname")}
            if existing or any(name.text in names for name in dns.iter("hostname")):
                raise HostError(f"there is already a DNS {tag} with that {key} or hostname")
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

    def nft_table_exists(self):
        return self.table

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
        self.volumes = {}   # path -> {"pool", "name", "backing"}
        self.commands = []
        self.refuse = {}    # virsh subcommand -> error message

    def add(self, name, uuid, state="shut off", persistent=True, autostart=False, stats=None, **xml):
        definition = domain_xml(name, uuid, **xml)
        self.domains[uuid] = {"name": name, "state": state, "persistent": persistent, "autostart": autostart,
                              "xml": definition, "live": definition, "stats": stats or {}}

    def add_volume(self, path, pool="default", backing=None):
        self.volumes[path] = {"pool": pool, "name": path.rsplit("/", 1)[-1], "backing": backing}

    def find(self, key):
        for uuid, domain in self.domains.items():
            if key in (uuid, domain["name"]):
                return uuid, domain
        return None, None

    def run(self, *command, check=True, env=None):
        assert command[:4] == ("virsh", "-q", "-c", "qemu:///system"), command
        return self.virsh(list(command[4:]))

    def read(self, *arguments):
        result = self.virsh(list(arguments))
        return result.stdout if result.returncode == 0 else None

    def virsh(self, words):
        self.commands.append(words)
        name, rest = words[0], words[1:]
        if name in self.refuse:
            return Result(1, stderr=f"error: Failed\nerror: {self.refuse[name]}")
        flags = {word for word in rest if word.startswith("--")}
        plain = [word for word in rest if not word.startswith("--")]
        if name == "list":
            chosen = [uuid for uuid, d in self.domains.items()
                      if ("--autostart" not in flags or d["autostart"]) and ("--persistent" not in flags or d["persistent"])
                      and ("--all" in flags or d["state"] != "shut off")]
            return Result(0, "\n".join(chosen if "--uuid" in flags else [self.domains[u]["name"] for u in chosen]))
        if name == "domstats":
            text = ""
            for d in self.domains.values():
                fields = {"state.state": self.NUMBERS[d["state"]], "state.reason": 1, **d["stats"]}
                text += f"Domain: '{d['name']}'\n" + "".join(f"  {k}={v}\n" for k, v in fields.items()) + "\n"
            return Result(0, text)
        if name == "pool-list":
            return Result(0, "\n".join(sorted({v["pool"] for v in self.volumes.values()})))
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
            pool, volume = plain
            path = next((p for p, v in self.volumes.items() if v["pool"] == pool and v["name"] == volume), None)
            if not path:
                return Result(1, stderr="error: failed to get vol")
            backing = self.volumes[path]["backing"]
            return Result(0, f"<volume><name>{volume}</name><target><path>{path}</path></target>"
                             + (f"<backingStore><path>{backing}</path></backingStore>" if backing else "") + "</volume>")
        if name == "vol-delete":
            return Result(0) if self.volumes.pop(plain[0], None) else Result(1, stderr="error: failed to get vol")
        if name == "define":
            with open(plain[0]) as source:
                xml = source.read()
            uuid = ET.fromstring(xml).findtext("uuid")
            self.domains[uuid]["xml"] = xml
            if self.domains[uuid]["state"] == "shut off":
                self.domains[uuid]["live"] = xml
            return Result(0, "Domain defined")
        uuid, domain = self.find(plain[0]) if plain else (None, None)
        if domain is None:
            return Result(1, stderr="error: failed to get domain")
        if name == "dominfo":
            return Result(0, f"Name:           {domain['name']}\nUUID:           {uuid}\nState:          {domain['state']}\n"
                             f"Persistent:     {'yes' if domain['persistent'] else 'no'}\n"
                             f"Autostart:      {'enable' if domain['autostart'] else 'disable'}\n")
        if name == "dumpxml":
            return Result(0, domain["xml"] if "--inactive" in flags or domain["state"] == "shut off" else domain["live"])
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
        if name in ("setvcpus", "setmem"):
            return Result(0)
        if name == "undefine":
            del self.domains[uuid]
            return Result(0)
        raise AssertionError(f"Unexpected virsh command: {words}")
