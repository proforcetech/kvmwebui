"""Operations on the real host: libvirt, nftables, Caddy, and sysctl.

Only the agent (running as root) uses this module. Each method is a thin wrapper
around one tool so the planning logic in applier.py can be tested with a fake.
"""

import ipaddress
import grp
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from xml.etree import ElementTree as ET

from .discovery import parse_domain_xml


LIBVIRT_URI = "qemu:///system"
NFT_TABLE = ("ip", "kvmwebui")
# VM traffic over IPv4, the host's own ports, and VM traffic over IPv6.
NFT_TABLES = (NFT_TABLE, ("inet", "kvmwebui_host"), ("ip6", "kvmwebui6"))
SYSCTL_IPV6 = "/etc/sysctl.d/91-kvm-edge-ipv6.conf"
# Docker sets the iptables forward policy to drop, and leaves this chain for other
# software's rules. KVM Edge's rules there carry this comment so it only ever
# touches its own.
DOCKER_CHAIN = "DOCKER-USER"
DOCKER_COMMENT = "kvm-edge"
TIMEOUT = 90
PACKAGES = {"virsh": "libvirt-clients", "nft": "nftables", "caddy": "caddy", "ip": "iproute2", "sysctl": "procps",
            "iptables": "iptables", "smartctl": "smartmontools"}


class HostError(RuntimeError):
    pass


def parse_network(xml):
    """The parts of a libvirt network definition that KVM Edge manages."""
    root = ET.fromstring(xml)
    forward = root.find("forward")
    bridge = root.find("bridge")
    ip = next((item for item in root.findall("ip") if item.get("family", "ipv4") == "ipv4"), None)
    ip6 = next((item for item in root.findall("ip") if item.get("family") == "ipv6"), None)
    # IPv6 reservations, by hostname, and where the IPv6 <ip> element sits for `net-update --parent-index`.
    hosts6 = {host.get("name"): host.get("ip") for host in ip6.findall("dhcp/host")} if ip6 is not None else {}
    index6 = root.findall("ip").index(ip6) if ip6 is not None else None
    prefix = None
    hosts = {}
    if ip is not None:
        if ip.get("prefix"):
            prefix = int(ip.get("prefix"))
        elif ip.get("netmask"):
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{ip.get('netmask')}").prefixlen
        for host in ip.findall("dhcp/host"):
            if host.get("mac"):
                hosts[host.get("mac").lower()] = {"name": host.get("name"), "ip": host.get("ip")}
    domain = root.find("domain")
    # Names libvirt's DNS server answers, compared as sets.
    dns = {"hosts": {}, "txt": {}}
    for host in root.findall("dns/host"):
        dns["hosts"][host.get("ip")] = sorted(name.text for name in host.findall("hostname") if name.text)
    for txt in root.findall("dns/txt"):
        dns["txt"][txt.get("name")] = txt.get("value")
    return {
        "name": root.findtext("name"),
        "uuid": (root.findtext("uuid") or "").lower(),
        "structure": {
            "forward": forward.get("mode", "nat") if forward is not None else None,
            "bridge": bridge.get("name") if bridge is not None else None,
            "address": ip.get("address") if ip is not None else None,
            "prefix": prefix,
            "dhcp": bool(hosts),
            "domain": domain.get("name") if domain is not None else None,
            "address6": ip6.get("address") if ip6 is not None else None,
        },
        "hosts": hosts,
        "hosts6": hosts6,
        "index6": index6,
        "dns": dns,
    }


def parse_docker_rule(line):
    """A KVM Edge rule from `iptables -S DOCKER-USER`, as its interface matches ("-i virbr-kvm"), or None."""
    words = line.split()
    if words[:2] != ["-A", DOCKER_CHAIN] or words[-2:] != ["-j", "ACCEPT"]:
        return None
    if "--comment" not in words or words[words.index("--comment") + 1].strip('"') != DOCKER_COMMENT:
        return None
    matches = [f"{flag} {words[index + 1]}" for index, flag in enumerate(words) if flag in ("-i", "-o")]
    return " ".join(matches) or None


def dns_host_element(ip, names):
    element = ET.Element("host", ip=ip)
    for name in names:
        ET.SubElement(element, "hostname").text = name
    return ET.tostring(element, encoding="unicode")


def dns_txt_element(name, value):
    return ET.tostring(ET.Element("txt", name=name, value=value), encoding="unicode")


def host_element(mac, name, ip):
    element = ET.Element("host", mac=mac)
    if name:
        element.set("name", name)
    if ip:
        element.set("ip", ip)
    return ET.tostring(element, encoding="unicode")


class Host:
    def __init__(self, caddyfile="/etc/caddy/Caddyfile", caddy_dir="/etc/kvm-edge/caddy"):
        self.caddyfile = Path(caddyfile)
        self.caddy_dir = Path(caddy_dir)

    # ---------- plumbing

    def run(self, *command, check=True, env=None, timeout=TIMEOUT):
        if not shutil.which(command[0]):
            package = PACKAGES.get(command[0], command[0])
            raise HostError(f"{command[0]} isn't installed. Install it with: sudo apt install {package}")
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                                    stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C", **(env or {})})
        except subprocess.TimeoutExpired as error:
            raise HostError(f"{command[0]} {command[1] if len(command) > 1 else ''} timed out.") from error
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise HostError(f"{' '.join(command[:3])} failed: {detail[-1] if detail else 'no output'}")
        return result

    def virsh(self, *arguments, check=True):
        return self.run("virsh", "-q", "-c", LIBVIRT_URI, *arguments, check=check)

    def read_file(self, path):
        try:
            return Path(path).read_text()
        except FileNotFoundError:
            return None

    def write_file(self, path, content, group=None):
        """Write a file atomically: readable by everyone, or with a group, only by
        root and that group (such as Caddy's site file, which holds password hashes).
        A group that doesn't exist yet gets the first, since nothing private can be
        waiting for a program that isn't installed."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            gid = grp.getgrnam(group).gr_gid if group else None
        except KeyError:
            gid = None
        fd, pending = tempfile.mkstemp(dir=path.parent, prefix=".kvm-edge-")
        try:
            with os.fdopen(fd, "w") as destination:
                destination.write(content)
                destination.flush()
                os.fsync(destination.fileno())
            if gid is None:
                os.chmod(pending, 0o644)
            else:
                os.chown(pending, -1, gid)
                os.chmod(pending, 0o640)
            os.replace(pending, path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def remove_file(self, path):
        Path(path).unlink(missing_ok=True)

    def with_temp_file(self, content, action):
        fd, path = tempfile.mkstemp(prefix="kvm-edge-")
        try:
            with os.fdopen(fd, "w") as destination:
                destination.write(content)
            return action(path)
        finally:
            os.unlink(path)

    # ---------- libvirt

    def network_names(self):
        """Every libvirt network, defined or running."""
        listing = self.virsh("net-list", "--all", "--name")
        return [line.strip() for line in listing.stdout.splitlines() if line.strip()]

    def network_state(self, name):
        """None if the network isn't defined, else its inactive XML and flags."""
        if name not in self.network_names():
            return None
        info = {}
        for line in self.virsh("net-info", name).stdout.splitlines():
            key, _, value = line.partition(":")
            info[key.strip().lower()] = value.strip().lower()
        return {
            "xml": self.virsh("net-dumpxml", "--inactive", name).stdout,
            "active": info.get("active") == "yes",
            "autostart": info.get("autostart") == "yes",
        }

    def define_network(self, xml):
        self.with_temp_file(xml, lambda path: self.virsh("net-define", path))

    def undefine_network(self, name):
        self.virsh("net-undefine", name)

    def start_network(self, name):
        self.virsh("net-start", name)

    def stop_network(self, name):
        self.virsh("net-destroy", name)

    def set_autostart(self, name):
        self.virsh("net-autostart", name)

    def update_dhcp_host(self, name, operation, xml, live, parent=None):
        self.update_network(name, operation, "ip-dhcp-host", xml, live, parent)

    def update_network(self, name, operation, section, xml, live, parent=None):
        """Change one part of a network in place: DHCP reservations, DNS hosts, or TXT records.
        parent picks which <ip> element a reservation belongs to: the IPv6 one isn't the first."""
        where = ["--parent-index", str(parent)] if parent is not None else []
        self.virsh("net-update", name, operation, section, xml, *where, *(["--live"] if live else []), "--config")

    def running_interfaces(self, network):
        """Interfaces of running VMs attached to a network: [{domain, mac, tap}]."""
        found = []
        for domain in filter(None, (line.strip() for line in self.virsh("list", "--name").stdout.splitlines())):
            parsed = parse_domain_xml(self.virsh("dumpxml", domain).stdout)
            for nic in (parsed or {}).get("interfaces", []):
                if nic["network"] == network and nic.get("tap"):
                    found.append({"domain": domain, "mac": nic["mac"], "tap": nic["tap"]})
        return found

    def link_kind(self, name):
        """None if no such interface, "bridge" for a bridge, "device" for a plain interface."""
        result = self.run("ip", "-j", "-d", "link", "show", "dev", name, check=False)
        if result.returncode != 0:
            return None
        try:
            links = json.loads(result.stdout or "[]")
        except ValueError:
            return None
        if not links:
            return None
        return (links[0].get("linkinfo") or {}).get("info_kind") or "device"

    def attach_tap(self, tap, bridge):
        self.run("ip", "link", "set", "dev", tap, "master", bridge)
        self.run("ip", "link", "set", "dev", tap, "up")

    # ---------- nftables

    def nft_check(self, ruleset):
        self.with_temp_file(ruleset, lambda path: self.run("nft", "-c", "-f", path))

    def nft_load(self, path):
        self.run("nft", "-f", str(path))

    def nft_table_exists(self, tables=None):
        """Whether all of these tables are loaded; without a list, whether any of KVM Edge's is."""
        exists = lambda table: self.run("nft", "list", "table", *table, check=False).returncode == 0  # noqa: E731
        return all(map(exists, tables)) if tables else any(map(exists, NFT_TABLES))

    def nft_delete_table(self):
        for table in NFT_TABLES:
            if self.nft_table_exists([table]):
                self.run("nft", "delete", "table", *table)

    def nft_ruleset(self):
        """Every nftables table on the host as JSON, or None when nft can't list them."""
        result = self.run("nft", "-j", "list", "ruleset", check=False)
        return result.stdout if result.returncode == 0 else None

    def iptables_version(self):
        if not shutil.which("iptables"):
            return None
        result = self.run("iptables", "-V", check=False)
        return result.stdout if result.returncode == 0 else None

    def kernel_log(self, lines=3000):
        """The kernel's latest log lines, where the host firewall's logged drops are."""
        if not shutil.which("journalctl"):
            return None
        result = self.run("journalctl", "-k", "-n", str(lines), "-o", "short-iso", "--no-pager", check=False)
        return result.stdout if result.returncode == 0 else None

    def nft_listing(self, table):
        """One of KVM Edge's tables as JSON, for its rules' counters, or None when it isn't loaded."""
        result = self.run("nft", "-j", "list", "table", *table, check=False)
        return result.stdout if result.returncode == 0 else None

    def forward_drop_chains(self):
        """Base chains in other tables that drop forwarded traffic by default, as (family, table, chain)."""
        result = self.run("nft", "-j", "list", "chains", check=False)
        if result.returncode != 0:
            return []
        try:
            items = json.loads(result.stdout).get("nftables", [])
        except ValueError:
            return []
        return [(chain["family"], chain["table"], chain["name"]) for chain in (item.get("chain") for item in items)
                if chain and chain.get("hook") == "forward" and chain.get("policy") == "drop"
                and (chain.get("family"), chain.get("table")) not in NFT_TABLES]

    # ---------- Docker's firewall

    def docker_chain_exists(self):
        if not shutil.which("iptables"):
            return False
        return self.run("iptables", "-w", "-S", DOCKER_CHAIN, check=False).returncode == 0

    def docker_rules(self):
        result = self.run("iptables", "-w", "-S", DOCKER_CHAIN, check=False) if shutil.which("iptables") else None
        if not result or result.returncode != 0:
            return []
        return [rule for rule in map(parse_docker_rule, result.stdout.splitlines()) if rule]

    def docker_rule(self, action, rule):
        self.run("iptables", "-w", action, DOCKER_CHAIN, *rule.split(),
                 "-m", "comment", "--comment", DOCKER_COMMENT, "-j", "ACCEPT")

    def add_docker_rule(self, rule):
        self.docker_rule("-I", rule)

    def delete_docker_rule(self, rule):
        self.docker_rule("-D", rule)

    # ---------- Caddy

    def caddy_installed(self):
        return bool(shutil.which("caddy")) and self.caddyfile.exists()

    def caddy_imports_managed_sites(self):
        text = self.read_file(self.caddyfile) or ""
        return any(line.split()[:2] == ["import", f"{self.caddy_dir}/*.caddy"]
                   for line in text.splitlines() if line.strip())

    def caddy_validate(self):
        # Validation provisions Caddy's apps; give it a throwaway home so it never
        # creates root-owned files in the real Caddy data directory.
        with tempfile.TemporaryDirectory(prefix="kvm-edge-caddy-") as home:
            self.run("caddy", "validate", "--config", str(self.caddyfile), "--adapter", "caddyfile",
                     env={"HOME": home, "XDG_DATA_HOME": f"{home}/data", "XDG_CONFIG_HOME": f"{home}/config"})

    def caddy_reload(self):
        self.run("systemctl", "reload", "caddy")

    def caddy_log(self):
        """Caddy's recent log lines, newest last: two days covers its retries, which
        start a minute apart and back off to hours."""
        if not shutil.which("journalctl"):
            return []
        result = self.run("journalctl", "--unit=caddy.service", "--since=-48h", "--lines=5000",
                          "--output=cat", "--no-pager", "--quiet", check=False)
        return result.stdout.splitlines() if result.returncode == 0 else []

    # ---------- forwarding

    def ip_forward_enabled(self):
        return (self.read_file("/proc/sys/net/ipv4/ip_forward") or "0").strip() == "1"

    def enable_ip_forward(self):
        self.run("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")

    def ip6_forward_enabled(self):
        return (self.read_file("/proc/sys/net/ipv6/conf/all/forwarding") or "0").strip() == "1"

    def enable_ip6_forward(self, wan):
        """Forward IPv6, and keep taking router advertisements on the outside interface: a host
        that forwards ignores them otherwise (accept_ra 1), and loses its own IPv6 default route."""
        lines = ["# Managed by KVM Edge: VMs' IPv6 subnets are routed through this host."]
        accept_ra = f"/proc/sys/net/ipv6/conf/{wan}/accept_ra"
        if (self.read_file(accept_ra) or "").strip() == "1":
            self.run("sysctl", "-q", "-w", f"net.ipv6.conf.{wan}.accept_ra=2")
            lines.append(f"net.ipv6.conf.{wan}.accept_ra = 2")
        self.run("sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1")
        lines.append("net.ipv6.conf.all.forwarding = 1")
        self.write_file(SYSCTL_IPV6, "\n".join(lines) + "\n")
