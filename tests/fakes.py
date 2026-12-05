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
