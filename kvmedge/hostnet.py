"""The host's own bridges, VLANs and bonds through netplan (Phase 17c), with a timed rollback.

KVM Edge writes one file, /etc/netplan/90-kvm-edge.yaml, and owns only what's in
it: the bridges, bonds and VLANs made here, and the physical interfaces you chose
to take over. Every other file, and every interface set up in one, is left alone,
unless you take an interface over: its definition is then removed from the file
that had it, with `netplan set ethernets.NAME=null`, and it's set up in KVM Edge's
file from then on, by its MAC address and with its own name.

A change goes like this:

1. Every netplan file is copied, into the agent's state and into a folder of
   backups (netplan-backups/), before anything is written.
2. KVM Edge's file is written, `netplan generate` checks it, and `netplan apply`
   applies it. If either fails, the files go back as they were.
3. For up to 30 seconds the agent checks the host still has a default route, if
   it had one, and the addresses the change asks for. If not, it rolls back.
4. The change has to be confirmed within the time chosen (two minutes by default).
   If it isn't, as when the change cut off the SSH tunnel and the browser with it,
   or the agent restarts first, the files go back and netplan applies them again.

Netplan isn't parsed: KVM Edge writes its file from its own description, kept as
JSON in the file's first line, and reads the others only to see which interfaces
they name. Interfaces and addresses come from `ip -j`.
"""

from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import threading
import time

OWN_FILE = "90-kvm-edge.yaml"
SPEC_LINE = "# kvm-edge-spec: "
NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,14}")  # Linux allows 15 characters.
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
BOND_MODES = ("active-backup", "balance-rr", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb")
CONFIRM_DEFAULT, CONFIRM_MIN, CONFIRM_MAX = 120, 30, 600
HEALTH_SECONDS = 30
MAX_DEVICES = 32
KINDS = ("bridges", "bonds", "vlans")
IP_KEYS = ("dhcp4", "dhcp6", "addresses", "gateway4", "gateway6", "nameservers")


class HostNetError(ValueError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def need(condition, message, field=None):
    if not condition:
        raise HostNetError(message, field)


def empty():
    return {"bridges": [], "bonds": [], "vlans": [], "adopted": []}


# ---------- what's on the host

def read_facts(run, root="/"):
    """The interfaces, their addresses and the default routes, as `ip -j` gives them, and what netplan has."""
    def ip(*arguments):
        result = run("ip", "-j", *arguments, check=False)
        try:
            return json.loads(result.stdout or "[]") if result.returncode == 0 else []
        except ValueError:
            return []
    links, addresses = ip("-d", "link", "show"), ip("addr", "show")
    interfaces = {}
    for link in links:
        name = link.get("ifname")
        if not name or "LOOPBACK" in link.get("flags", []):
            continue
        kind = (link.get("linkinfo") or {}).get("info_kind")
        interfaces[name] = {"name": name, "mac": (link.get("address") or "").lower(), "kind": kind,
                            "physical": (Path(root) / "sys/class/net" / name / "device").exists() and not kind,
                            "master": link.get("master"), "up": "UP" in link.get("flags", []), "addresses": [],
                            "dynamic": False}
    for link in addresses:
        entry = interfaces.get(link.get("ifname"))
        for info in link.get("addr_info", []) if entry else []:
            if info.get("family") in ("inet", "inet6") and info.get("local") and info.get("scope") == "global":
                entry["addresses"].append(f"{info['local']}/{info.get('prefixlen')}")
                entry["dynamic"] = entry["dynamic"] or bool(info.get("dynamic"))
    routes = {}
    for family, flag in (("4", "-4"), ("6", "-6")):
        found = ip(flag, "route", "show", "default")
        if found:
            routes[family] = {"dev": found[0].get("dev"), "via": found[0].get("gateway")}
    directory = Path(root) / "etc/netplan"
    files = sorted(path.name for path in directory.glob("*.y*ml")) if directory.is_dir() else []
    defined = {}
    for name in files:
        if name == OWN_FILE:
            continue
        try:
            text = (directory / name).read_text()
        except OSError:
            continue
        for interface in interfaces:
            if re.search(rf"^\s+[\"']?{re.escape(interface)}[\"']?\s*:", text, re.MULTILINE):
                defined.setdefault(interface, []).append(name)
    # Under another root (tests, or a chroot), only that root's netplan counts.
    available = (bool(shutil.which("netplan")) if str(root) == "/"
                 else any((Path(root) / folder / "netplan").exists() for folder in ("usr/sbin", "usr/bin")))
    return {"interfaces": sorted(interfaces.values(), key=lambda item: item["name"]), "routes": routes,
            "netplan": {"available": available, "files": files, "own": OWN_FILE in files}, "definedIn": defined}


# ---------- checking what's asked for

def check_address(text, where, gateway=False):
    try:
        if gateway:
            return str(ipaddress.ip_address(text))
        interface = ipaddress.ip_interface(text)
        need("/" in text, "Write the address with its prefix, such as 192.168.1.10/24.", where)
        return str(interface)
    except (ValueError, TypeError):
        raise HostNetError("Enter an IP address, such as 192.168.1.1." if gateway
                           else "Enter an address with its prefix, such as 192.168.1.10/24.", where) from None


def check_ip(entry, where):
    """A device's addressing: DHCP, static addresses, gateways and name servers."""
    found = {"dhcp4": entry.get("dhcp4") is True, "dhcp6": entry.get("dhcp6") is True}
    addresses = entry.get("addresses") or []
    need(isinstance(addresses, list) and len(addresses) <= 16, "Up to 16 addresses.", f"{where}.addresses")
    found["addresses"] = [check_address(item, f"{where}.addresses") for item in addresses]
    for key, version in (("gateway4", 4), ("gateway6", 6)):
        value = entry.get(key) or None
        if value is not None:
            value = check_address(value, f"{where}.{key}", gateway=True)
            need(ipaddress.ip_address(value).version == version, f"Enter an IPv{version} gateway.", f"{where}.{key}")
            need(any(ipaddress.ip_address(value) in ipaddress.ip_interface(item).network for item in found["addresses"]
                     if ipaddress.ip_interface(item).version == version),
                 "A gateway goes with a fixed address, in that address's network.", f"{where}.{key}")
        found[key] = value
    servers = entry.get("nameservers") or []
    need(isinstance(servers, list) and len(servers) <= 8, "Up to 8 name servers.", f"{where}.nameservers")
    found["nameservers"] = [check_address(item, f"{where}.nameservers", gateway=True) for item in servers]
    return found


def has_ip(entry):
    return entry["dhcp4"] or entry["dhcp6"] or bool(entry["addresses"])


def check_shape(spec):
    """Refuse what isn't a description at all, before the host is looked at."""
    need(isinstance(spec, dict) and set(spec) <= {*KINDS, "adopted"}, "Send bridges, bonds, vlans and adopted.")
    for key in (*KINDS, "adopted"):
        items = spec.get(key) or []
        need(isinstance(items, list) and len(items) <= MAX_DEVICES and all(isinstance(item, dict) for item in items),
             f"{key} is a list of up to {MAX_DEVICES} objects.", key)


def check_spec(spec, facts, in_use=()):
    """What's asked for, checked against the host. in_use names bridges KVM Edge's bridged networks use."""
    check_shape(spec)
    live = {item["name"]: item for item in facts["interfaces"]}
    current = facts.get("own") or empty()
    clean, names = empty(), {}
    adopted = spec.get("adopted") or []
    need(isinstance(adopted, list), "adopted is a list.", "adopted")
    for index, item in enumerate(adopted):
        where = f"adopted[{index}]"
        need(isinstance(item, dict) and isinstance(item.get("name"), str), "Name the interface to take over.", where)
        name = item["name"]
        need(name in live and live[name]["physical"], f"{name} isn't a physical interface on this host.", where)
        mac = (item.get("mac") or live[name]["mac"]).lower()
        need(MAC.fullmatch(mac), "Enter its MAC address, such as 52:54:00:12:34:56.", where)
        need(name not in names, f"{name} is taken over once.", where)
        names[name] = "adopted"
        clean["adopted"].append({"name": name, "mac": mac, **check_ip(item, where)})
    for kind in KINDS:
        items = spec.get(kind) or []
        need(isinstance(items, list), f"{kind} is a list.", kind)
        for index, item in enumerate(items):
            where = f"{kind}[{index}]"
            need(isinstance(item, dict) and isinstance(item.get("name"), str) and NAME.fullmatch(item["name"]),
                 "Name it with letters, digits, - and _, up to 15 characters, starting with a letter.", f"{where}.name")
            name = item["name"]
            need(name not in names, f"{name} is used twice.", f"{where}.name")
            need(name not in live or name in owned_names(current),
                 f"There's already an interface called {name} that KVM Edge doesn't manage.", f"{where}.name")
            names[name] = kind
            entry = {"name": name, **check_ip(item, where)}
            if kind == "vlans":
                need(type(item.get("id")) is int and 1 <= item["id"] <= 4094, "A VLAN's ID is 1 to 4094.", f"{where}.id")
                need(isinstance(item.get("link"), str), "Choose the interface it's on.", f"{where}.link")
                entry.update(id=item["id"], link=item["link"])
            else:
                members = item.get("interfaces") or []
                need(isinstance(members, list) and all(isinstance(member, str) for member in members)
                     and len(set(members)) == len(members) and len(members) <= 8, "Choose up to 8 interfaces, once each.",
                     f"{where}.interfaces")
                entry["interfaces"] = list(members)
                if kind == "bonds":
                    need(len(members) >= 1, "A bond needs at least one interface.", f"{where}.interfaces")
                    need(item.get("mode", "active-backup") in BOND_MODES, f"Choose a mode: {', '.join(BOND_MODES)}.",
                         f"{where}.mode")
                    entry["mode"] = item.get("mode", "active-backup")
                else:
                    entry["stp"] = item.get("stp") is True
                    mac = item.get("mac") or None
                    need(mac is None or (isinstance(mac, str) and MAC.fullmatch(mac.lower())),
                         "Enter a MAC address, such as 52:54:00:12:34:56.", f"{where}.mac")
                    entry["mac"] = mac.lower() if mac else None
            clean[kind].append(entry)
    need(sum(len(clean[kind]) for kind in KINDS) <= MAX_DEVICES, f"KVM Edge sets up at most {MAX_DEVICES} devices.")
    adopted_names = {item["name"] for item in clean["adopted"]}

    def usable(member, where, physical_only=False):
        if member in names and names[member] != "adopted":
            need(not physical_only and names[member] != "vlans", f"{member} can't be used here.", where)
            return
        need(member in live and live[member]["physical"], f"{member} isn't an interface on this host.", where)
        if facts["definedIn"].get(member) and member not in adopted_names:
            files = ", ".join(facts["definedIn"][member])
            raise HostNetError(f"{member} is set up in {files}. Take it over to use it here: its settings there are "
                               "removed, and set up here instead.", where)
        if member not in adopted_names:
            need(not live[member]["addresses"], f"{member} has addresses of its own. Take it over to move them.", where)

    claimed = {}
    for kind in ("bridges", "bonds"):
        for index, item in enumerate(clean[kind]):
            for member in item["interfaces"]:
                where = f"{kind}[{index}].interfaces"
                usable(member, where, physical_only=kind == "bonds")
                need(member not in claimed, f"{member} is already in {claimed.get(member)}.", where)
                need(member != item["name"], "A device can't contain itself.", where)
                claimed[member] = item["name"]
    for index, item in enumerate(clean["vlans"]):
        usable(item["link"], f"vlans[{index}].link")
    for index, item in enumerate(clean["adopted"]):
        need(not (item["name"] in claimed and has_ip(item)),
             f"{item['name']} is in {claimed.get(item['name'])}: its addresses go on {claimed.get(item['name'])} instead.",
             f"adopted[{index}]")
    devices = {entry["name"]: entry for kind in KINDS for entry in clean[kind]}
    for name, owner in claimed.items():
        need(name not in devices or not has_ip(devices[name]), f"{name} is in {owner}: put its addresses on {owner} instead.")
    for family in ("gateway4", "gateway6"):
        with_gateway = [entry["name"] for kind in (*KINDS, "adopted") for entry in clean[kind] if entry[family]]
        need(len(with_gateway) <= 1, f"Only one device has the IPv{family[-1]} gateway: {', '.join(with_gateway)} do.")
    for bridge in in_use:
        need(bridge not in owned_names(current) or bridge in devices,
             f"A bridged network uses {bridge}: move that network to another bridge first.")
    return clean


def owned_names(spec):
    return {entry["name"] for kind in KINDS for entry in spec.get(kind, [])}


# ---------- writing netplan's file

def quoted(value):
    return json.dumps(value)


def flow(items):
    """A YAML list on one line: ["a", "b"]."""
    return f"[{', '.join(quoted(item) for item in items)}]"


def ip_lines(entry, indent):
    pad = " " * indent
    lines = [f"{pad}dhcp4: {'true' if entry['dhcp4'] else 'false'}", f"{pad}dhcp6: {'true' if entry['dhcp6'] else 'false'}"]
    if not entry["dhcp6"]:
        lines.append(f"{pad}accept-ra: false")
    if entry["addresses"]:
        lines.append(f"{pad}addresses: [{', '.join(quoted(item) for item in entry['addresses'])}]")
    routes = [(entry[key]) for key in ("gateway4", "gateway6") if entry[key]]
    if routes:
        lines.append(f"{pad}routes:")
        lines += [f"{pad}  - to: default\n{pad}    via: {quoted(via)}" for via in routes]
    if entry["nameservers"]:
        lines.append(f"{pad}nameservers:\n{pad}  addresses: [{', '.join(quoted(item) for item in entry['nameservers'])}]")
    return lines


def render(spec):
    """KVM Edge's netplan file, with the description it was made from in its first line."""
    lines = [SPEC_LINE + json.dumps(spec, separators=(",", ":")),
             "# Written by KVM Edge: change it from KVM Edge's Host page, which checks and can roll back a change.",
             "network:", "  version: 2"]
    claimed = {member for kind in ("bridges", "bonds") for entry in spec[kind] for member in entry["interfaces"]}
    adopted = {item["name"]: item for item in spec["adopted"]}
    plain = sorted((claimed | {entry["link"] for entry in spec["vlans"]}) - owned_names(spec) - set(adopted))
    if adopted or plain:
        lines.append("  ethernets:")
        for name in sorted(set(adopted) | set(plain)):
            lines.append(f"    {quoted(name)}:")
            if name in adopted:
                lines += [f"      match:\n        macaddress: {quoted(adopted[name]['mac'])}", f"      set-name: {quoted(name)}"]
                lines += ip_lines(adopted[name], 6)
            else:
                lines += ["      dhcp4: false", "      dhcp6: false", "      accept-ra: false"]
    if spec["bonds"]:
        lines.append("  bonds:")
        for entry in spec["bonds"]:
            lines += [f"    {quoted(entry['name'])}:", f"      interfaces: {flow(entry['interfaces'])}", "      parameters:",
                      f"        mode: {quoted(entry['mode'])}", "        mii-monitor-interval: 100"]
            lines += ip_lines(entry, 6)
    if spec["bridges"]:
        lines.append("  bridges:")
        for entry in spec["bridges"]:
            lines += [f"    {quoted(entry['name'])}:", f"      interfaces: {flow(entry['interfaces'])}"]
            if entry["mac"]:
                lines.append(f"      macaddress: {quoted(entry['mac'])}")
            lines += ["      parameters:", f"        stp: {'true' if entry['stp'] else 'false'}", "        forward-delay: 0"]
            lines += ip_lines(entry, 6)
    if spec["vlans"]:
        lines.append("  vlans:")
        for entry in spec["vlans"]:
            lines += [f"    {quoted(entry['name'])}:", f"      id: {entry['id']}", f"      link: {quoted(entry['link'])}"]
            lines += ip_lines(entry, 6)
    return "\n".join(lines) + "\n"


def parse_own(text):
    """The description in KVM Edge's file, or None."""
    first = (text or "").split("\n", 1)[0]
    if not first.startswith(SPEC_LINE):
        return None
    try:
        found = json.loads(first[len(SPEC_LINE):])
    except ValueError:
        return None
    return found if isinstance(found, dict) and set(KINDS) <= set(found) else None


def describe(old, new, facts):
    """What a change does, and warnings about connections it may cut, for people to read."""
    changes, warnings = [], []
    for kind, label in (("bridges", "Bridge"), ("bonds", "Bond"), ("vlans", "VLAN")):
        before = {entry["name"]: entry for entry in old[kind]}
        after = {entry["name"]: entry for entry in new[kind]}
        for name in after.keys() - before.keys():
            changes.append(f"{label} {name} added")
        for name in before.keys() - after.keys():
            changes.append(f"{label} {name} removed")
        for name in before.keys() & after.keys():
            if before[name] != after[name]:
                changes.append(f"{label} {name} changed")
    for name in {item["name"] for item in new["adopted"]} - {item["name"] for item in old["adopted"]}:
        files = ", ".join(facts["definedIn"].get(name, [])) or "no other file"
        changes.append(f"{name} taken over: its settings in {files} are removed, and set up in {OWN_FILE}")
    live = {item["name"]: item for item in facts["interfaces"]}
    wanted = {address.split("/")[0] for kind in (*KINDS, "adopted") for entry in new[kind] for address in entry["addresses"]}
    dhcp = {entry["name"] for kind in (*KINDS, "adopted") for entry in new[kind] if entry["dhcp4"]}
    moving = {member for kind in ("bridges", "bonds") for entry in new[kind] for member in entry["interfaces"]}
    for name in sorted(moving | {item["name"] for item in new["adopted"]}):
        for address in live.get(name, {}).get("addresses", []):
            bare = address.split("/")[0]
            if bare not in wanted and not dhcp:
                warnings.append(f"{bare} on {name} goes away: an SSH connection to it is cut.")
            elif bare not in wanted:
                warnings.append(f"{name} has {bare} now: by DHCP it may get another address, unless the bridge keeps "
                                f"{name}'s MAC address.")
    route = facts["routes"].get("4")
    if route and route["dev"] in moving and not any(entry["gateway4"] or entry["dhcp4"] for kind in KINDS
                                                    for entry in new[kind]):
        warnings.append(f"The default route is through {route['dev']}, and nothing here has a gateway or DHCP: "
                        "the host loses its way out.")
    return changes, warnings


# ---------- applying, with a timed rollback

class HostNetwork:
    def __init__(self, state_path, run, root="/", clock=time.time, sleep=time.sleep, audit=None, in_use=lambda: (),
                 health_seconds=HEALTH_SECONDS, spawn=None, log=print):
        self.path = Path(state_path)
        self.run, self.root, self.clock, self.sleep = run, Path(root), clock, sleep
        self.audit, self.in_use, self.health_seconds, self.log = audit, in_use, health_seconds, log
        self.spawn = spawn or (lambda target: threading.Thread(target=target, name="host-network", daemon=True).start())
        self.lock = threading.RLock()
        self.timer = None
        self.data = self.load()

    @property
    def directory(self):
        return self.root / "etc/netplan"

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            data = {}
        return {"pending": data.get("pending"), "last": data.get("last")}

    def save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        pending = self.path.with_name(f".{self.path.name}.tmp")
        with open(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
            json.dump(self.data, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, self.path)

    def netplan(self, *arguments):
        extra = () if str(self.root) == "/" else ("--root-dir", str(self.root))
        result = self.run("netplan", *arguments, *extra, check=False, timeout=120)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            raise HostNetError(f"netplan {arguments[0]} failed: {detail[-1] if detail else 'no output'}")
        return result

    def own(self):
        try:
            return parse_own((self.directory / OWN_FILE).read_text()) or empty()
        except OSError:
            return empty()

    def facts(self):
        found = read_facts(self.run, self.root)
        found["own"] = self.own()
        return found

    def state(self):
        facts = self.facts()
        with self.lock:
            pending = self.data["pending"]
            shown = pending and {key: pending[key] for key in ("startedAt", "deadline", "health", "healthMessage", "changes")}
            if shown:
                shown["secondsLeft"] = max(0, round(pending["deadline"] - self.clock()))
            return {**facts, "spec": facts["own"], "pending": shown, "last": self.data["last"],
                    "confirm": {"default": CONFIRM_DEFAULT, "min": CONFIRM_MIN, "max": CONFIRM_MAX}}

    def preview(self, spec):
        check_shape(spec)
        facts = self.facts()
        new = check_spec(spec, facts, self.in_use())
        changes, warnings = describe(facts["own"], new, facts)
        return {"yaml": render(new), "changes": changes, "warnings": warnings, "spec": new}

    def snapshot(self):
        files = {}
        for path in sorted(self.directory.glob("*.y*ml")) if self.directory.is_dir() else []:
            files[path.name] = path.read_text()
        return files

    def write(self, name, text):
        self.directory.mkdir(mode=0o755, parents=True, exist_ok=True)
        target = self.directory / name
        temporary = self.directory / f".{name}.kvm-edge"
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)

    def put_back(self, files):
        """Every netplan file as it was: ones made since are removed."""
        for path in self.directory.glob("*.y*ml") if self.directory.is_dir() else []:
            if path.name not in files:
                path.unlink()
        for name, text in files.items():
            self.write(name, text)

    def keep_copy(self, files):
        folder = self.path.parent / "netplan-backups" / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.clock()))
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name, text in files.items():
            with open(os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
                handle.write(text)
        return str(folder)

    def remove_devices(self, names, facts=None):
        live = {item["name"] for item in (facts or read_facts(self.run, self.root))["interfaces"]}
        for name in sorted(names & live):
            self.run("ip", "link", "delete", name, check=False)

    def apply(self, spec, confirm_seconds=CONFIRM_DEFAULT):
        need(type(confirm_seconds) is int and CONFIRM_MIN <= confirm_seconds <= CONFIRM_MAX,
             f"Choose {CONFIRM_MIN} to {CONFIRM_MAX} seconds to confirm in.", "confirmSeconds")
        check_shape(spec)
        with self.lock:
            need(not self.data["pending"], "A host network change is waiting to be confirmed or rolled back.")
            facts = self.facts()
            need(facts["netplan"]["available"], "netplan isn't installed: KVM Edge sets up the host's network with netplan.")
            old = facts["own"]
            new = check_spec(spec, facts, self.in_use())
            need(new != old, "That's how the host's network is set up already.")
            changes, warnings = describe(old, new, facts)
            files = self.snapshot()
            backup = self.keep_copy(files)
            now = self.clock()
            self.data["pending"] = {"spec": new, "previous": old, "files": files, "backup": backup, "startedAt": now,
                                    "deadline": now + confirm_seconds, "health": "applying", "healthMessage": None,
                                    "changes": changes, "hadRoute4": "4" in facts["routes"]}
            self.save()
            try:
                taken = {item["name"] for item in new["adopted"]} - {item["name"] for item in old["adopted"]}
                for name in sorted(taken):
                    if facts["definedIn"].get(name):
                        self.netplan("set", f"ethernets.{name}=null")
                self.write(OWN_FILE, render(new))
                self.netplan("generate")
            except (HostNetError, OSError) as error:
                self.put_back(files)
                self.data["pending"] = None
                self.finish("refused", f"Nothing changed: {error}")
                raise HostNetError(f"Nothing changed: {error}") from None
            try:
                self.netplan("apply")
                self.remove_devices(owned_names(old) - owned_names(new))
            except (HostNetError, OSError) as error:
                self.rollback(f"netplan apply failed: {error}", by_agent=True)
                raise HostNetError(f"netplan couldn't apply it, so it was rolled back: {error}") from None
            self.data["pending"]["health"] = "checking"
            self.save()
            self.arm(confirm_seconds)
        self.spawn(self.watch)
        return {"warnings": warnings, **self.state()}

    def expected(self, spec, facts):
        """What's wrong with the host after a change, or None."""
        live = {item["name"]: item for item in facts["interfaces"]}
        pending = self.data["pending"] or {}
        if pending.get("hadRoute4") and "4" not in facts["routes"]:
            return "the host has no default route"
        for kind in (*KINDS, "adopted"):
            for entry in spec[kind]:
                have = {address.split("/")[0] for address in live.get(entry["name"], {}).get("addresses", [])}
                for address in entry["addresses"]:
                    if address.split("/")[0] not in have:
                        return f"{entry['name']} doesn't have {address}"
                if entry["dhcp4"] and not any(":" not in address for address in have):
                    return f"{entry['name']} has no address from DHCP"
        return None

    def watch(self):
        """Roll back unless the host has what the change asks for within health_seconds."""
        started = self.clock()
        problem = "it wasn't checked"
        while True:
            with self.lock:
                pending = self.data["pending"]
                if not pending or pending["health"] != "checking":
                    return
                spec = pending["spec"]
            problem = self.expected(spec, read_facts(self.run, self.root))
            if problem is None:
                with self.lock:
                    if self.data["pending"] is pending:
                        pending["health"] = "ok"
                        self.save()
                return
            if self.clock() - started >= self.health_seconds:
                break
            self.sleep(1)
        with self.lock:
            if self.data["pending"] is pending:
                self.rollback(f"{problem} after the change", by_agent=True)

    def arm(self, seconds):
        self.disarm()
        self.timer = threading.Timer(seconds, self.expire, args=(self.data["pending"]["startedAt"],))
        self.timer.daemon = True
        self.timer.start()

    def disarm(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None

    def expire(self, started):
        with self.lock:
            pending = self.data["pending"]
            if pending and pending["startedAt"] == started:
                self.rollback("it wasn't confirmed in time", by_agent=True)

    def confirm(self):
        with self.lock:
            pending = self.data["pending"]
            need(pending, "There's no host network change to confirm.")
            need(pending["health"] == "ok", "The change is still being checked: confirm in a few seconds."
                 if pending["health"] == "checking" else "That change can't be confirmed.")
            self.disarm()
            self.data["pending"] = None
            self.finish("confirmed", "Kept the host network change.")
        return self.state()

    def rollback(self, reason="you asked to roll back", by_agent=False):
        with self.lock:
            pending = self.data["pending"]
            need(pending, "There's no host network change to roll back.")
            self.disarm()
            errors = []
            try:
                self.put_back(pending["files"])
            except OSError as error:
                errors.append(f"The files couldn't be put back: {error}. They're in {pending['backup']}.")
            try:
                self.remove_devices(owned_names(pending["spec"]) - owned_names(pending["previous"]))
                self.netplan("apply")
            except (HostNetError, OSError) as error:
                errors.append(str(error))
            self.data["pending"] = None
            message = f"Rolled back the host network change because {reason}."
            if errors:
                message += " " + " ".join(errors)
            self.finish("rolled-back", message)
            if by_agent and self.audit:
                self.audit("host.network-rollback", "failed" if errors else "ok", " ".join(errors) or None, reason)
        return self.state()

    def recover(self):
        """At the agent's start: a change left unconfirmed is rolled back."""
        with self.lock:
            if self.data["pending"]:
                self.rollback("the agent restarted before it was confirmed", by_agent=True)

    def finish(self, outcome, message):
        self.data["last"] = {"outcome": outcome, "message": message, "at": self.clock()}
        self.save()
        self.log(message)
