"""Turn a saved configuration into the least disruptive set of host changes.

The applier compares what should be on the host (a Desired) with what is there
now, and produces Steps. Applying and rolling back use the same comparison: a
rollback is just converging the host back to a snapshot taken before applying.
"""

from dataclasses import asdict, dataclass, field
import ipaddress
from typing import Callable

from .host import dns_host_element, dns_txt_element, host_element, parse_network
from .model import TYPE_LABELS
from .renderers import DEFAULT_UI_PORT, render


NFT_PATH = "/etc/kvm-edge/kvmwebui.nft"
CADDY_PATH = "/etc/kvm-edge/caddy/kvm-edge.caddy"
STRUCTURE_LABELS = {
    "forward": "network type", "bridge": "bridge", "address": "gateway",
    "prefix": "subnet size", "dhcp": "DHCP", "domain": "domain for VM names",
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
    """Everything KVM Edge manages on the host. None means "should not exist"."""

    network_name: str
    network: str | None
    firewall: str | None
    proxy: str | None
    network_active: bool = True
    forwards: int = 0
    routes: int = 0
    # From the configuration, for wording only; a snapshot of the host leaves them empty.
    kind: str = ""
    inbound: str = ""
    upstream_route: str = ""
    remote_access: bool = False
    # Matches for KVM Edge's accept rules in Docker's DOCKER-USER chain, if Docker is there.
    docker_rules: list = field(default_factory=list)

    @property
    def sites(self):
        """Sites Caddy serves for KVM Edge: websites, plus remote access to the UI."""
        return self.routes + (1 if self.remote_access else 0)

    @classmethod
    def from_config(cls, config, ui_port=DEFAULT_UI_PORT):
        network = config["network"]
        kind = network["type"]
        route = ""
        if kind == "routed":
            via = network["ingressAddress"] or f"this host's address on {network['wanInterface']}"
            route = f"{network['subnet']} via {via}"
        return cls(
            network_name=network["name"],
            network=render(config, "network.xml"),
            # NAT and routed networks need KVM Edge's firewall table; other types remove it.
            firewall=render(config, "kvmwebui.nft") if kind in ("nat", "routed") else None,
            proxy=render(config, "Caddyfile", ui_port),
            forwards=len(config["forwards"]),
            routes=len(config["routes"]),
            kind=kind,
            inbound=network["inbound"] if kind == "routed" else "",
            upstream_route=route,
            remote_access=config["access"]["mode"] != "off",
            docker_rules=docker_rules(network),
        )

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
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


def docker_rules(network):
    """What KVM Edge's bridge needs from Docker's firewall, which drops forwarded traffic by default.

    Accepting everything on the bridge there is safe: KVM Edge's own table still
    decides what may pass, and a packet has to get through both.
    """
    bridge = network["bridge"]
    if network["type"] in ("nat", "routed"):
        return [f"-i {bridge}", f"-o {bridge}"]
    if network["type"] == "bridged":  # Docker loads br_netfilter, so even bridged frames meet its policy.
        return [f"-i {bridge} -o {bridge}"]
    return []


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
    forwards = plural(desired.forwards, "port forward") if desired.forwards else "no port forwards"
    if desired.kind == "routed":
        inbound = ("incoming connections allowed" if desired.inbound == "open"
                   else "only replies and port forwards let in")
        return f"Load firewall rules: routing for guests ({inbound}) and {forwards}"
    if desired.kind == "nat":
        return f"Load firewall rules: NAT for guests and {forwards}"
    return "Load KVM Edge's previous firewall rules"


class Applier:
    def __init__(self, host, nft_path=NFT_PATH, caddy_path=CADDY_PATH):
        self.host = host
        self.nft_path = nft_path
        self.caddy_path = caddy_path

    # ---------- reading the host

    def snapshot(self, network_name):
        state = self.host.network_state(network_name)
        return Desired(
            network_name=network_name,
            network=state["xml"] if state else None,
            network_active=bool(state and state["active"]),
            firewall=self.host.read_file(self.nft_path),
            proxy=self.host.read_file(self.caddy_path),
            docker_rules=self.host.docker_rules(),
        )

    # ---------- planning

    def plan(self, desired):
        steps, blockers, notes = [], [], []
        if desired.firewall is not None and not self.host.ip_forward_enabled():
            steps.append(Step("system", "Turn on IPv4 forwarding", self.host.enable_ip_forward))
        self.plan_firewall(desired, steps, blockers)
        self.plan_docker(desired, steps, notes)
        self.plan_network(desired, steps, blockers, notes)
        self.plan_proxy(desired, steps, blockers)
        if desired.upstream_route and any(step.component in ("firewall", "network") for step in steps):
            notes.append(f"Outside traffic reaches these VMs, and their replies get back, only if your router "
                         f"or provider routes {desired.upstream_route}.")
        return Plan(steps, blockers, notes)

    def plan_firewall(self, desired, steps, blockers):
        current = self.host.read_file(self.nft_path)
        table = self.host.nft_table_exists()
        if desired.firewall is None:
            if current is not None or table:
                steps.append(Step("firewall", "Remove KVM Edge firewall rules", self.remove_firewall))
            return
        if current == desired.firewall and table:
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
        bridge = desired.docker_rules[0].split()[1]
        for family, table, chain in self.host.forward_drop_chains():
            if docker and (family, table, chain) == ("ip", "filter", "FORWARD"):
                continue  # Docker's own policy, handled through DOCKER-USER above.
            notes.append(f"The {family} {table} table drops forwarded traffic by default (chain {chain}), so it "
                         f"blocks VMs on {bridge} unless it has rules accepting traffic in and out of {bridge}, "
                         f"such as iifname \"{bridge}\" accept and oifname \"{bridge}\" accept.")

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

    def plan_network(self, desired, steps, blockers, notes):
        name = desired.network_name
        have = self.host.network_state(name)
        if desired.network is None:
            if have:
                if have["active"]:
                    steps.append(Step("network", f"Stop network {name}", lambda: self.host.stop_network(name), True,
                                      self.affected(name)))
                steps.append(Step("network", f"Remove network {name}", lambda: self.host.undefine_network(name)))
            return

        want = parse_network(desired.network)
        shape = want["structure"]
        if shape["forward"] == "bridge":
            kind = self.host.link_kind(shape["bridge"])
            if kind is None:
                blockers.append(f"This host has no bridge named {shape['bridge']}. Create it first "
                                "(see \"Bridged networks\" in the README), or pick an existing bridge "
                                "in Network settings.")
            elif kind != "bridge":
                blockers.append(f"{shape['bridge']} is a network interface, not a bridge. VMs can only join "
                                "a bridge. Create one that contains it (see \"Bridged networks\" in the README).")
        if have is None:
            steps.append(Step("network", f"Create network {name}: {network_summary(shape, desired.kind)}",
                              lambda: self.create_network(desired)))
            return

        current = parse_network(have["xml"])
        if current["uuid"] != want["uuid"]:
            blockers.append(f"A libvirt network named {name} already exists and wasn't created by KVM Edge. "
                            "Choose a different network name in Network settings.")
            return

        changed = [key for key in shape if shape[key] != current["structure"][key]]
        if changed:
            reasons = ", ".join(STRUCTURE_LABELS[key] for key in changed)
            if have["active"] and desired.network_active:
                affected = self.affected(name)
                note = " Attached VMs are reconnected automatically." if affected else ""
                to_or_from_lan = "bridge" in (shape["forward"], current["structure"]["forward"])
                if "address" in changed or "prefix" in changed or ("forward" in changed and to_or_from_lan):
                    note += " VMs need to renew their DHCP lease to get their new address."
                steps.append(Step("network", f"Restart network {name} to change its {reasons}.{note}",
                                  lambda: self.restart_network(desired), True, affected))
            else:
                steps.append(Step("network", f"Update network {name} ({reasons})",
                                  lambda: self.host.define_network(desired.network)))
                if desired.network_active:
                    steps.append(Step("network", f"Start network {name}", lambda: self.host.start_network(name)))
        else:
            live = have["active"]
            for summary, operations in self.dhcp_changes(current["hosts"], want["hosts"]):
                steps.append(Step("network", summary,
                                  lambda ops=operations: self.update_reservations(name, ops, live)))
            dns = self.dns_changes(current["dns"], want["dns"])
            if dns:
                summary, operations = dns
                steps.append(Step("network", summary, lambda: self.update_dns(name, operations, live)))
            if desired.network_active and not have["active"]:
                steps.append(Step("network", f"Start network {name}", lambda: self.host.start_network(name)))
            if not desired.network_active and have["active"]:
                steps.append(Step("network", f"Stop network {name}", lambda: self.host.stop_network(name), True,
                                  self.affected(name)))
        if desired.network_active and not have["autostart"]:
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
        old = {name: ip for ip, names in current["hosts"].items() for name in names}
        new = {name: ip for ip, names in wanted["hosts"].items() for name in names}
        parts += [f"{name} → {ip}" for name, ip in new.items() if old.get(name) != ip]
        parts += [f"remove {name}" for name in old if name not in new]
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

    def update_reservations(self, name, operations, live):
        for operation, xml in operations:
            self.host.update_dhcp_host(name, operation, xml, live)

    def affected(self, network):
        return sorted({nic["domain"] for nic in self.host.running_interfaces(network)})

    def create_network(self, desired):
        self.host.define_network(desired.network)
        if desired.network_active:
            self.host.start_network(desired.network_name)
            self.host.set_autostart(desired.network_name)

    def restart_network(self, desired):
        name = desired.network_name
        interfaces = self.host.running_interfaces(name)
        self.host.define_network(desired.network)
        self.host.stop_network(name)
        self.host.start_network(name)
        bridge = parse_network(desired.network)["structure"]["bridge"]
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
            self.host.write_file(self.caddy_path, content)
        if not installed:
            return
        try:
            self.host.caddy_validate()
        except Exception:
            # Leave Caddy's files as they were so its next reload doesn't fail.
            if previous is None:
                self.host.remove_file(self.caddy_path)
            else:
                self.host.write_file(self.caddy_path, previous)
            raise
        self.host.caddy_reload()

    # ---------- applying

    def apply(self, desired):
        """Apply a Desired. Returns (snapshot, executed steps); restores the snapshot on failure."""
        plan = self.plan(desired)
        if plan.blockers:
            raise Blocked(plan.blockers)
        snapshot = self.snapshot(desired.network_name)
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
