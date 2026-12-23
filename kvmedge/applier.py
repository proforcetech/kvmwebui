"""Turn a saved configuration into the least disruptive set of host changes.

The applier compares what should be on the host (a Desired) with what is there
now, and produces Steps. Applying and rolling back use the same comparison: a
rollback is just converging the host back to a snapshot taken before applying.
"""

from dataclasses import asdict, dataclass, field
import ipaddress
import re
from typing import Callable
from xml.etree import ElementTree as ET

from .host import dns_host_element, dns_txt_element, host_element, parse_network
from .model import TYPE_LABELS, network_uuid
from .firewall import HOST_TABLE, host_on, host_table
from .origincerts import CERT_DIR, needs as origin_needs, read_info, wanted
from .renderers import DEFAULT_UI_PORT, FIREWALL, PROXY, firewalled, render


NFT_PATH = "/etc/kvm-edge/kvmwebui.nft"
CADDY_PATH = "/etc/kvm-edge/caddy/kvm-edge.caddy"
STRUCTURE_LABELS = {
    "forward": "network type", "bridge": "bridge", "address": "gateway",
    "prefix": "subnet size", "dhcp": "DHCP", "domain": "domain for VM names", "address6": "IPv6 subnet",
}


class Blocked(RuntimeError):
    """The plan can't run until the listed problems are fixed."""

    def __init__(self, blockers):
        self.blockers = blockers
        super().__init__(" ".join(blockers))


class ApplyFailed(RuntimeError):
    def __init__(self, step, error, restore_errors):
        self.step = step
        self.restore_errors = restore_errors
        restored = ("The host was restored to how it was before." if not restore_errors
                    else "Restoring the previous state also failed: " + " ".join(restore_errors))
        super().__init__(f"{step.summary} failed: {error} {restored}")


@dataclass
class Desired:
    """Everything KVM Edge manages on the host. None means "should not exist".

    networks lists {name, xml, active}. Networks KVM Edge created that aren't
    listed are removed, so a snapshot lists every one that existed."""

    networks: list
    firewall: str | None
    proxy: str | None
    forwards: int = 0
    routes: int = 0
    # From the configuration, for wording only; a snapshot of the host leaves them empty.
    kinds: dict = field(default_factory=dict)       # network name -> type
    inbound: dict = field(default_factory=dict)     # routed network name -> inbound
    upstream_routes: list = field(default_factory=list)
    remote_access: bool = False
    host_rules: int | None = None  # None: the host firewall is off.
    ipv6: bool = False  # Whether any network routes an IPv6 subnet, which needs IPv6 forwarding.
    wan: str = ""
    # Matches for KVM Edge's accept rules in Docker's DOCKER-USER chain, if Docker is there.
    docker_rules: list = field(default_factory=list)
    # [name, [hostnames]] for each site behind Cloudflare's proxy, whose Caddy block needs
    # that name's origin certificate installed. For checking only; a snapshot leaves it empty.
    origin: list = field(default_factory=list)

    @property
    def sites(self):
        """Sites Caddy serves for KVM Edge: websites, plus remote access to the UI."""
        return self.routes + (1 if self.remote_access else 0)

    @classmethod
    def from_config(cls, config, ui_port=DEFAULT_UI_PORT):
        ingress = config["network"]
        via = ingress["ingressAddress"] or f"this host's address on {ingress['wanInterface']}"
        networks = config["networks"]
        return cls(
            networks=[{"name": network["name"], "xml": render(config, f"{network['name']}.xml"), "active": True}
                      for network in networks],
            # NAT and routed networks and the host firewall need KVM Edge's tables; without them, they're removed.
            firewall=render(config, FIREWALL) if firewalled(config) or host_on(config) else None,
            proxy=render(config, PROXY, ui_port),
            forwards=len(config["forwards"]),
            routes=len(config["routes"]),
            kinds={network["name"]: network["type"] for network in networks},
            inbound={network["name"]: network["inbound"] for network in networks if network["type"] == "routed"},
            upstream_routes=[f"{network['subnet']} via {via}" for network in networks if network["type"] == "routed"]
            + [f"{network['subnet6']} to this host" for network in firewalled(config) if network["subnet6"]],
            remote_access=config["access"]["mode"] != "off",
            host_rules=len(config["hostRules"]) if host_on(config) else None,
            ipv6=any(network["subnet6"] for network in firewalled(config)),
            wan=ingress["wanInterface"],
            docker_rules=docker_rules(config),
            origin=[[name, domains] for name, domains in wanted(config)],
        )

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        data = dict(data)
        if "network_name" in data:
            # A snapshot taken before Phase 5c, when there was one network.
            data["networks"] = [{"name": data.pop("network_name"), "xml": data.pop("network"),
                                 "active": data.pop("network_active", True)}]
            for old in ("kind", "inbound", "upstream_route"):
                data.pop(old, None)
        return cls(**data)


@dataclass
class Step:
    component: str
    summary: str
    run: Callable[[], None]
    disruptive: bool = False
    affects: list = field(default_factory=list)

    def describe(self):
        return {"component": self.component, "summary": self.summary,
                "disruptive": self.disruptive, "affects": self.affects}


@dataclass
class Plan:
    steps: list
    blockers: list
    notes: list

    def describe(self):
        return {"steps": [step.describe() for step in self.steps], "blockers": self.blockers, "notes": self.notes}


def plural(count, word):
    return f"{count} {word}{'' if count == 1 else 's'}"


def docker_rules(config):
    """What KVM Edge's bridges need from Docker's firewall, which drops forwarded traffic by default.

    Accepting everything on a bridge there is safe: KVM Edge's own table still
    decides what may pass, and a packet has to get through both.
    """
    rules = []
    for network in config["networks"]:
        bridge = network["bridge"]
        if network["type"] in ("nat", "routed"):
            rules += [f"-i {bridge}", f"-o {bridge}"]
        elif network["type"] == "bridged":  # Docker loads br_netfilter, so even bridged frames meet its policy.
            rules.append(f"-i {bridge} -o {bridge}")
    return list(dict.fromkeys(rules))


def network_summary(shape, kind=""):
    """How a parsed network structure reads to people, for step summaries."""
    if shape["forward"] == "bridge":
        return f"bridged to the LAN through host bridge {shape['bridge']}"
    subnet = ipaddress.IPv4Network(f"{shape['address']}/{shape['prefix']}", strict=False)
    if shape["forward"] is None:
        label = "isolated"
    elif shape["forward"] == "open":
        # NAT and routed look the same to libvirt; only KVM Edge's firewall differs.
        label = TYPE_LABELS[kind] if kind in ("nat", "routed") else "NAT or routed"
    else:
        label = shape["forward"]
    return f"{label}, on bridge {shape['bridge']} ({subnet})"


def firewall_summary(desired):
    host = (f"the host firewall ({plural(desired.host_rules, 'rule')} for this host's ports)"
            if desired.host_rules is not None else None)
    forwards = plural(desired.forwards, "port forward") if desired.forwards else "no port forwards"
    handled = [(name, kind) for name, kind in desired.kinds.items() if kind in ("nat", "routed")]
    if not handled and host:
        return f"Load firewall rules: {host}"
    if not handled:
        return "Load KVM Edge's previous firewall rules"
    parts = []
    for name, kind in handled:
        subject = name if len(handled) > 1 else "guests"  # One network: no need to name it.
        if kind == "nat":
            parts.append(f"NAT for {subject}")
        else:
            inbound = ("incoming connections allowed" if desired.inbound.get(name) == "open"
                       else "only replies and port forwards let in")
            parts.append(f"routing for {subject} ({inbound})")
    joined = f"{', '.join(parts)}," if len(parts) > 1 else parts[0]
    return f"Load firewall rules: {joined} and {forwards}" + (f", and {host}" if host else "")


class Applier:
    def __init__(self, host, nft_path=NFT_PATH, caddy_path=CADDY_PATH, origin_dir=CERT_DIR):
        self.host = host
        self.nft_path = nft_path
        self.caddy_path = caddy_path
        self.origin_dir = origin_dir

    # ---------- reading the host

    def owned_networks(self):
        """libvirt networks KVM Edge created, as {name: state}. They carry the UUID
        KVM Edge derives from their name."""
        found = {}
        for name in self.host.network_names():
            state = self.host.network_state(name)
            if state and parse_network(state["xml"])["uuid"] == str(network_uuid(name)):
                found[name] = state
        return found

    def snapshot(self, desired):
        """How the host is now, for every network KVM Edge has or is about to create."""
        owned = self.owned_networks()
        networks = [{"name": name, "xml": state["xml"], "active": state["active"]} for name, state in owned.items()]
        networks += [{"name": item["name"], "xml": None, "active": False}
                     for item in desired.networks if item["name"] not in owned]
        firewall = self.host.read_file(self.nft_path)
        if firewall is not None and HOST_TABLE[1] not in firewall:
            # A file from before the host firewall existed: going back to it turns the host firewall off.
            firewall += host_table({})
        if firewall is not None and "kvmwebui6" not in firewall:
            # From before IPv6: going back to it removes the IPv6 table.
            firewall += "add table ip6 kvmwebui6\ndelete table ip6 kvmwebui6\n"
        return Desired(
            networks=networks,
            firewall=firewall,
            proxy=self.host.read_file(self.caddy_path),
            docker_rules=self.host.docker_rules(),
        )

    # ---------- planning

    def plan(self, desired):
        steps, blockers, notes = [], [], []
        # NAT and routed networks forward; the host firewall alone doesn't. A snapshot has no kinds: keep as before.
        forwards = not desired.kinds or any(kind in ("nat", "routed") for kind in desired.kinds.values())
        if desired.firewall is not None and forwards and not self.host.ip_forward_enabled():
            steps.append(Step("system", "Turn on IPv4 forwarding", self.host.enable_ip_forward))
        if desired.ipv6 and not self.host.ip6_forward_enabled():
            steps.append(Step("system", f"Turn on IPv6 forwarding, still taking router advertisements on {desired.wan}",
                              lambda: self.host.enable_ip6_forward(desired.wan)))
        self.plan_firewall(desired, steps, blockers)
        self.plan_docker(desired, steps, notes)
        self.plan_networks(desired, steps, blockers, notes)
        self.plan_proxy(desired, steps, blockers)
        if desired.upstream_routes and any(step.component in ("firewall", "network") for step in steps):
            routes = " and ".join(desired.upstream_routes)
            whose = ("VMs at their own addresses" if desired.ipv6
                     else "these VMs" if len(desired.kinds) <= 1 else "VMs on routed networks")
            notes.append(f"Outside traffic reaches {whose}, and their replies get back, only if your router "
                         f"or provider routes {routes}.")
        return Plan(steps, blockers, notes)

    def plan_firewall(self, desired, steps, blockers):
        current = self.host.read_file(self.nft_path)
        if desired.firewall is None:
            table = self.host.nft_table_exists()
            if current is not None or table:
                steps.append(Step("firewall", "Remove KVM Edge firewall rules", self.remove_firewall))
            return
        # Every table the file defines must be loaded, not just the file in place.
        declared = re.findall(r"^table (\S+) (\S+) \{", desired.firewall, re.MULTILINE)
        if current == desired.firewall and self.host.nft_table_exists(declared):
            return
        try:
            self.host.nft_check(desired.firewall)
        except Exception as error:  # noqa: BLE001 - any failure means the rules can't load.
            blockers.append(f"nftables rejected the generated rules: {error}")
            return
        steps.append(Step("firewall", firewall_summary(desired), lambda: self.load_firewall(desired.firewall)))

    def plan_docker(self, desired, steps, notes):
        docker = self.host.docker_chain_exists()
        if docker and sorted(self.host.docker_rules()) != sorted(desired.docker_rules):
            summary = ("Let VM traffic through Docker's firewall (accept rules in its DOCKER-USER chain)"
                       if desired.docker_rules else "Remove KVM Edge's rules from Docker's firewall")
            steps.append(Step("firewall", summary, lambda: self.converge_docker(desired.docker_rules)))
        if not desired.docker_rules:
            return
        bridges = list(dict.fromkeys(rule.split()[1] for rule in desired.docker_rules))
        names = " and ".join(bridges)
        for family, table, chain in self.host.forward_drop_chains():
            if docker and (family, table, chain) == ("ip", "filter", "FORWARD"):
                continue  # Docker's own policy, handled through DOCKER-USER above.
            notes.append(f"The {family} {table} table drops forwarded traffic by default (chain {chain}), so it "
                         f"blocks VMs on {names} unless it has rules accepting traffic in and out of "
                         f"{'them' if len(bridges) > 1 else bridges[0]}, such as iifname \"{bridges[0]}\" accept "
                         f"and oifname \"{bridges[0]}\" accept.")

    def converge_docker(self, wanted):
        if not self.host.docker_chain_exists():
            return
        have = self.host.docker_rules()
        for rule in have:
            if rule not in wanted:
                self.host.delete_docker_rule(rule)
        for rule in wanted:
            if rule not in have:
                self.host.add_docker_rule(rule)

    def load_firewall(self, ruleset):
        self.host.write_file(self.nft_path, ruleset)
        self.host.nft_load(self.nft_path)

    def remove_firewall(self):
        self.host.nft_delete_table()
        self.host.remove_file(self.nft_path)

    def plan_networks(self, desired, steps, blockers, notes):
        """Removals first, so a bridge or subnet a removed network used is free again."""
        wanted = {item["name"] for item in desired.networks}
        for name, have in self.owned_networks().items():
            if name not in wanted:
                self.plan_removal(name, have, steps)
        for item in desired.networks:
            if item["xml"] is None:
                have = self.host.network_state(item["name"])
                if have and parse_network(have["xml"])["uuid"] == str(network_uuid(item["name"])):
                    self.plan_removal(item["name"], have, steps)
        # With several networks, say which one a reservation or DNS change is on.
        several = sum(item["xml"] is not None for item in desired.networks) > 1
        for item in desired.networks:
            if item["xml"] is not None:
                self.plan_network(item, desired.kinds.get(item["name"], ""), steps, blockers, several)

    def plan_removal(self, name, have, steps):
        if have["active"]:
            affected = self.affected(name)
            note = (" Running VMs attached to it lose their connection until you attach them to another "
                    "network in their settings." if affected else "")
            steps.append(Step("network", f"Stop network {name}.{note}" if note else f"Stop network {name}",
                              lambda: self.host.stop_network(name), True, affected))
        steps.append(Step("network", f"Remove network {name}", lambda: self.host.undefine_network(name)))

    def plan_network(self, item, kind, steps, blockers, several=False):
        name, xml, active = item["name"], item["xml"], item["active"]
        have = self.host.network_state(name)
        want = parse_network(xml)
        shape = want["structure"]
        if shape["forward"] == "bridge":
            link = self.host.link_kind(shape["bridge"])
            if link is None:
                blockers.append(f"This host has no bridge named {shape['bridge']} for network {name}. Create it "
                                "first (see \"Bridged networks\" in the README), or pick an existing bridge "
                                "in Network settings.")
            elif link != "bridge":
                blockers.append(f"{shape['bridge']} is a network interface, not a bridge, so network {name} can't "
                                "use it. VMs can only join a bridge. Create one that contains it (see \"Bridged "
                                "networks\" in the README).")
        if have is None:
            steps.append(Step("network", f"Create network {name}: {network_summary(shape, kind)}",
                              lambda: self.create_network(item)))
            return

        current = parse_network(have["xml"])
        if current["uuid"] != want["uuid"]:
            blockers.append(f"A libvirt network named {name} already exists and wasn't created by KVM Edge. "
                            "Choose a different network name in Network settings.")
            return

        changed = [key for key in shape if shape[key] != current["structure"][key]]
        if changed:
            reasons = ", ".join(STRUCTURE_LABELS[key] for key in changed)
            if have["active"] and active:
                affected = self.affected(name)
                note = " Attached VMs are reconnected automatically." if affected else ""
                to_or_from_lan = "bridge" in (shape["forward"], current["structure"]["forward"])
                if "address" in changed or "prefix" in changed or ("forward" in changed and to_or_from_lan):
                    note += " VMs need to renew their DHCP lease to get their new address."
                steps.append(Step("network", f"Restart network {name} to change its {reasons}.{note}",
                                  lambda: self.restart_network(item), True, affected))
            else:
                steps.append(Step("network", f"Update network {name} ({reasons})",
                                  lambda: self.host.define_network(xml)))
                if active:
                    steps.append(Step("network", f"Start network {name}", lambda: self.host.start_network(name)))
        else:
            live = have["active"]
            where = f" on {name}" if several else ""
            for summary, operations in self.dhcp_changes(current["hosts"], want["hosts"]):
                steps.append(Step("network", summary + where,
                                  lambda ops=operations: self.update_reservations(name, ops, live)))
            for summary, operations in self.dhcp6_changes(current["hosts6"], want["hosts6"]):
                steps.append(Step("network", summary + where,
                                  lambda ops=operations: self.update_reservations(name, ops, live, want["index6"])))
            dns = self.dns_changes(current["dns"], want["dns"])
            if dns:
                summary, operations = dns
                steps.append(Step("network", summary + where,
                                  lambda: self.update_dns(name, operations, live)))
            if active and not have["active"]:
                steps.append(Step("network", f"Start network {name}", lambda: self.host.start_network(name)))
            if not active and have["active"]:
                steps.append(Step("network", f"Stop network {name}", lambda: self.host.stop_network(name), True,
                                  self.affected(name)))
        if active and not have["autostart"]:
            steps.append(Step("network", f"Start network {name} at boot", lambda: self.host.set_autostart(name)))

    @staticmethod
    def dhcp_changes(current, wanted):
        """Reservation edits as (summary, [(net-update operation, host XML)]), removals first."""
        removed, changed, added = [], [], []
        for mac, host in current.items():
            old = host_element(mac, host["name"], host["ip"])
            if mac not in wanted:
                removed.append((f"Remove the reservation for {host['name'] or mac} ({host['ip']})",
                                [("delete", old)]))
            elif wanted[mac] != host:
                new = wanted[mac]
                detail = (f"{host['ip']} → {new['ip']}" if host["ip"] != new["ip"]
                          else f"hostname {host['name']} → {new['name']}")
                changed.append((f"Change the reservation for {new['name']}: {detail}",
                                [("delete", old), ("add-last", host_element(mac, new["name"], new["ip"]))]))
        for mac, host in wanted.items():
            if mac not in current:
                added.append((f"Reserve {host['ip']} for {host['name']} ({mac})",
                              [("add-last", host_element(mac, host["name"], host["ip"]))]))
        return removed + changed + added

    @staticmethod
    def dns_changes(current, wanted):
        """One edit for every internal DNS change, as (summary, [(operation, section, XML)]),
        or None. Removals all go first, since libvirt refuses a name or address twice."""
        removals, additions, parts = [], [], []
        for ip, names in current["hosts"].items():
            if wanted["hosts"].get(ip) != names:
                removals.append(("delete", "dns-host", dns_host_element(ip, names)))
        for ip, names in wanted["hosts"].items():
            if current["hosts"].get(ip) != names:
                additions.append(("add-last", "dns-host", dns_host_element(ip, names)))
        # A name can have an IPv4 and an IPv6 address, so compare (name, address) pairs.
        old = {(name, ip) for ip, names in current["hosts"].items() for name in names}
        new = {(name, ip) for ip, names in wanted["hosts"].items() for name in names}
        kept = {name for name, _ in new}
        parts += [f"{name} → {ip}" for name, ip in sorted(new - old)]
        parts += [f"remove {name}" for name in sorted({name for name, _ in old} - kept)]
        parts += [f"remove {name} → {ip}" for name, ip in sorted(old - new) if name in kept
                  and not any(other == name and ipaddress.ip_address(ip).version == ipaddress.ip_address(new_ip).version
                              for other, new_ip in new - old)]
        for name, value in current["txt"].items():
            if wanted["txt"].get(name) != value:
                removals.append(("delete", "dns-txt", dns_txt_element(name, value)))
                if name not in wanted["txt"]:
                    parts.append(f"remove TXT {name}")
        for name, value in wanted["txt"].items():
            if current["txt"].get(name) != value:
                additions.append(("add-last", "dns-txt", dns_txt_element(name, value)))
                parts.append(f"TXT {name}")
        if not removals and not additions:
            return None
        detail = ", ".join(parts) if len(parts) <= 4 else f"{len(parts)} changes"
        return f"Update internal DNS names: {detail}", removals + additions

    def update_dns(self, name, operations, live):
        for operation, section, xml in operations:
            self.host.update_network(name, operation, section, xml, live)

    def update_reservations(self, name, operations, live, parent=None):
        for operation, xml in operations:
            self.host.update_dhcp_host(name, operation, xml, live, parent)

    @staticmethod
    def dhcp6_changes(current, wanted):
        """IPv6 reservation edits, keyed by hostname, like dhcp_changes."""
        found = []
        element = lambda name, ip: ET.tostring(ET.Element("host", name=name, ip=ip), encoding="unicode")  # noqa: E731
        for name, ip in current.items():
            if wanted.get(name) != ip:
                found.append((f"Remove the IPv6 reservation for {name} ({ip})", [("delete", element(name, ip))]))
        for name, ip in wanted.items():
            if current.get(name) != ip:
                found.append((f"Reserve {ip} for {name}", [("add-last", element(name, ip))]))
        return found

    def affected(self, network):
        return sorted({nic["domain"] for nic in self.host.running_interfaces(network)})

    def create_network(self, item):
        self.host.define_network(item["xml"])
        if item["active"]:
            self.host.start_network(item["name"])
            self.host.set_autostart(item["name"])

    def restart_network(self, item):
        name = item["name"]
        interfaces = self.host.running_interfaces(name)
        self.host.define_network(item["xml"])
        self.host.stop_network(name)
        self.host.start_network(name)
        bridge = parse_network(item["xml"])["structure"]["bridge"]
        for nic in interfaces:
            self.host.attach_tap(nic["tap"], bridge)

    def plan_proxy(self, desired, steps, blockers):
        current = self.host.read_file(self.caddy_path)
        if current == desired.proxy or (current is None and not desired.sites):
            return  # Caddy's import glob is fine with no file until there are websites.
        installed = self.host.caddy_installed()
        if desired.sites:
            if not installed:
                needs = plural(desired.routes, "website") if desired.routes else "Remote access"
                if desired.routes and desired.remote_access:
                    needs += " and remote access"
                verb = "need" if desired.routes else "needs"
                blockers.append(f"Caddy isn't installed, but {needs} {verb} it. "
                                "Install it with: sudo apt install caddy")
                return
            if not self.host.caddy_imports_managed_sites():
                blockers.append("Caddy doesn't load KVM Edge's websites yet. Add the line "
                                f"\"import {self.caddy_path.rsplit('/', 1)[0]}/*.caddy\" to the Caddyfile, "
                                "or rerun install.sh.")
                return
        for name, domains in desired.origin:
            if origin_needs(read_info(name, self.origin_dir), domains) in ("missing", "names"):
                blockers.append(f"There's no Cloudflare origin certificate for {', '.join(domains)} yet, which "
                                "Caddy needs for a website behind Cloudflare's proxy.")
        remote = " and remote access to KVM Edge" if desired.remote_access else ""
        if desired.proxy is None:
            summary = "Remove KVM Edge websites from Caddy"
        elif desired.routes:
            summary = f"Update Caddy with {plural(desired.routes, 'website')}{remote} and reload it"
        elif desired.remote_access:
            summary = "Update Caddy with remote access to KVM Edge and reload it"
        else:
            summary = "Remove all websites from Caddy"
        steps.append(Step("websites", summary, lambda: self.write_proxy(desired.proxy, current, installed)))

    def write_proxy(self, content, previous, installed):
        if content is None:
            self.host.remove_file(self.caddy_path)
        else:
            self.host.write_file(self.caddy_path, content, group="caddy")
        if not installed:
            return
        try:
            self.host.caddy_validate()
        except Exception:
            # Leave Caddy's files as they were so its next reload doesn't fail.
            if previous is None:
                self.host.remove_file(self.caddy_path)
            else:
                self.host.write_file(self.caddy_path, previous, group="caddy")
            raise
        self.host.caddy_reload()

    # ---------- applying

    def apply(self, desired):
        """Apply a Desired. Returns (snapshot, executed steps); restores the snapshot on failure."""
        plan = self.plan(desired)
        if plan.blockers:
            raise Blocked(plan.blockers)
        snapshot = self.snapshot(desired)
        for step in plan.steps:
            try:
                step.run()
            except Exception as error:  # noqa: BLE001 - every failure triggers a restore.
                raise ApplyFailed(step, error, self.restore(snapshot)) from error
        return snapshot, plan.steps

    def restore(self, snapshot):
        """Converge the host back to a snapshot. Returns the errors met, if any."""
        errors = []
        try:
            plan = self.plan(snapshot)
        except Exception as error:  # noqa: BLE001
            return [f"Couldn't plan the restore: {error}"]
        for step in plan.steps:
            try:
                step.run()
            except Exception as error:  # noqa: BLE001 - keep restoring the other parts.
                errors.append(f"{step.summary}: {error}")
        return errors
