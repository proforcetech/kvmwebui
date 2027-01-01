"""The host's own firewall: which ports on this host accept new connections.

It lives in its own table, `inet kvmwebui_host`, so it covers IPv4 and IPv6
alike, next to the `ip kvmwebui` table that handles VM traffic. When it's on,
the input chain drops new connections unless a rule allows them; what the host
and KVM Edge itself need is always allowed. Other firewalls keep working: a
packet that any table drops stays dropped.

Every rule carries a comment naming the rule it came from, so the agent can
report each rule's packet counter.
"""

import ipaddress
import json
from pathlib import Path
import re

from .firewallview import DROP_PREFIX
from .model import port_range


HOST_TABLE = ("inet", "kvmwebui_host")
VM_TABLE = ("ip", "kvmwebui")
VM6_TABLE = ("ip6", "kvmwebui6")
COMMENT = "kvm-edge:"
# libvirt names its own NAT networks' bridges virbr0, virbr1, ... Their VMs get DHCP and DNS from the host.
LIBVIRT_BRIDGES = "virbr*"
SSHD_CONFIG = Path("/etc/ssh/sshd_config")


def host_on(data):
    return bool(data.get("firewall", {}).get("hostInput"))


def dhcp_bridges(data):
    """KVM Edge's bridges whose VMs get DHCP and DNS from libvirt's dnsmasq on this host.
    A bridged network's bridge is the host's own LAN interface, so it gets nothing extra."""
    return [network["bridge"] for network in data["networks"] if network["type"] != "bridged"]


def nft_set(items):
    items = list(items)
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def l4(protocol, ports):
    if protocol == "both":
        return f"meta l4proto {{ tcp, udp }} th dport {ports}"
    return f"{protocol} dport {ports}"


def traffic(protocol, ports):
    """A VM or network rule's match, with a trailing space, or nothing for any protocol."""
    return "" if protocol == "any" else l4(protocol, ports) + " "


def of_version(entries, version):
    return [str(ipaddress.ip_network(entry)) for entry in entries if ipaddress.ip_network(entry).version == version]


def applies(entries, version):
    """Whether a rule's addresses leave anything for this IP version: none listed means anywhere."""
    return not entries or bool(of_version(entries, version))


def addresses(field, entries, version=4):
    """A match on the rule's addresses of one IP version, with a trailing space, or nothing for anywhere."""
    chosen = of_version(entries, version)
    return f"{'ip' if version == 4 else 'ip6'} {field} {nft_set(chosen)} " if chosen else ""


def rule_versions(rule, data):
    """The IP versions a VM traffic rule takes effect for, in this configuration."""
    networks = {network["id"]: network for network in data["networks"]}
    found = set()
    if "guestId" in rule:
        guest = next((item for item in data["guests"] if item["id"] == rule["guestId"]), None)
        network = networks.get(guest["networkId"]) if guest else None
        if network is None or network["type"] not in ("nat", "routed"):
            return found
        ipv6 = bool(network.get("subnet6"))
        if rule["direction"] == "in":
            closed = network["type"] == "routed" and network["inbound"] == "closed"
            if closed and applies(rule["addresses"], 4):
                found.add(4)
            # IPv6 isn't translated, so on a NAT network too it comes in only as rules allow.
            if ipv6 and guest.get("ip6") and (closed or network["type"] == "nat") and applies(rule["addresses"], 6):
                found.add(6)
        elif guest["id"] in data["firewall"]["restrictOutbound"]:
            if applies(rule["addresses"], 4):
                found.add(4)
            if ipv6 and applies(rule["addresses"], 6):
                found.add(6)
        return found
    pair = [networks.get(rule["fromNetworkId"]), networks.get(rule["toNetworkId"])]
    if all(network and network["type"] in ("nat", "routed") for network in pair):
        found.add(4)
        if all(network.get("subnet6") for network in pair):
            found.add(6)
    return found


def in_effect(rule, data):
    """Why a VM traffic rule does nothing in this configuration, or None when it's in effect."""
    if rule_versions(rule, data):
        return None
    networks = {network["id"]: network for network in data["networks"]}
    if "guestId" not in rule:
        return "Only NAT and routed networks pass through KVM Edge's firewall."
    guest = next((item for item in data["guests"] if item["id"] == rule["guestId"]), None)
    network = networks.get(guest["networkId"]) if guest else None
    if network is None or network["type"] not in ("nat", "routed"):
        return "Only VMs on NAT and routed networks pass through KVM Edge's firewall."
    ipv6 = bool(network.get("subnet6"))
    only6 = bool(rule["addresses"]) and not of_version(rule["addresses"], 4)
    if rule["direction"] == "out":
        if guest["id"] not in data["firewall"]["restrictOutbound"]:
            return f"{guest['name']} can connect anywhere: its outgoing traffic isn't restricted."
        return f"It lists only IPv6 addresses, and network {network['name']} has no IPv6 subnet."
    if network["type"] == "nat":
        if not (ipv6 and guest.get("ip6")):
            return ("VMs on a NAT network are reached through port forwards, or directly over IPv6 once the "
                    "network has an IPv6 subnet and the VM an IPv6 address.")
        return "On a NAT network only IPv6 connections reach VMs directly. List IPv6 addresses, or use a port forward."
    if network["inbound"] == "open":
        return f"Network {network['name']} lets every incoming connection in."
    if only6:
        return f"It lists only IPv6 addresses, and {guest['name']} has no IPv6 address."
    return "This rule doesn't match any traffic."


def sourced(sources, match, comment):
    """One accept rule per address family the sources need, or one for anywhere."""
    if not sources:
        return [f"    {match} counter accept comment \"{comment}\"\n"]
    networks = [ipaddress.ip_network(entry) for entry in sources]
    lines = []
    for family, version in (("ip", 4), ("ip6", 6)):
        chosen = [str(network) for network in networks if network.version == version]
        if chosen:
            lines.append(f"    {family} saddr {nft_set(chosen)} {match} counter accept comment \"{comment}\"\n")
    return lines


def always_allowed(data):
    """What the host firewall lets in whatever the rules say, as (key, text) for people."""
    items = [
        ("replies", "Replies to connections this host makes, and anything on loopback"),
        ("icmp", "Ping and network error messages (ICMP), which IPv6 can't work without"),
        ("dhcp-client", "DHCP replies, if this host gets its own address that way"),
        ("vms", "DHCP and DNS from VMs on KVM Edge's and libvirt's own networks"),
    ]
    access = data["access"]
    if data["routes"] or access["mode"] == "hostname":
        items.append(("web", "Websites: TCP 80 and 443, and UDP 443 for HTTP/3, served by Caddy"))
    if access["mode"] == "address":
        where = ", ".join(access["allowFrom"]) if access["allowFrom"] else "anywhere"
        items.append(("access", f"Remote access to KVM Edge: port {access['port']}, from {where}"))
    return items


def host_table(data):
    """The host table's part of the firewall file. Loading it replaces the table,
    or removes it when the host firewall is off."""
    family, name = HOST_TABLE
    head = f"add table {family} {name}\ndelete table {family} {name}\n"
    if not host_on(data):
        return "# The host firewall is off.\n" + head
    bridges = [f'"{bridge}"' for bridge in dhcp_bridges(data)]
    lines = [
        '    iif "lo" accept\n',
        "    ct state { established, related } accept\n",
        "    ct state invalid counter drop\n",
        f'    meta l4proto {{ icmp, ipv6-icmp }} counter accept comment "{COMMENT}icmp"\n',
        f'    udp sport 67 udp dport 68 counter accept comment "{COMMENT}dhcp-client"\n',
        f'    ip6 saddr fe80::/10 udp sport 547 udp dport 546 counter accept comment "{COMMENT}dhcp-client"\n',
    ]
    for match in ([nft_set(bridges)] if bridges else []) + [f'"{LIBVIRT_BRIDGES}"']:
        lines += [
            f'    iifname {match} udp dport {{ 53, 67, 547 }} counter accept comment "{COMMENT}vms"\n',
            f'    iifname {match} tcp dport 53 counter accept comment "{COMMENT}vms"\n',
        ]
    access = data["access"]
    if data["routes"] or access["mode"] == "hostname":
        lines += [f'    tcp dport {{ 80, 443 }} counter accept comment "{COMMENT}web"\n',
                  f'    udp dport 443 counter accept comment "{COMMENT}web"\n']
    if access["mode"] == "address":
        lines += sourced(access["allowFrom"], f"meta l4proto {{ tcp, udp }} th dport {access['port']}",
                         f"{COMMENT}access")
    for rule in data["hostRules"]:
        lines += sourced(rule["from"], l4(rule["protocol"], rule["ports"]), f"{COMMENT}{rule['id']}")
    if data["firewall"].get("logDrops"):  # At most 10 a minute, so a scan can't flood the log.
        lines.append(f'    limit rate 10/minute burst 20 packets log prefix "{DROP_PREFIX}" level info\n')
    lines.append(f'    counter drop comment "{COMMENT}dropped"\n')
    return (
        "# The host firewall: new connections to this host need a rule.\n"
        + head
        + f"table {family} {name} {{\n"
        "  chain input {\n"
        "    type filter hook input priority filter; policy accept;\n"
        + "".join(lines)
        + "  }\n"
        "}\n"
    )


# ---------- what the agent reads back

def counters(listing):
    """{rule key: {"packets", "bytes"}} from `nft -j list table inet kvmwebui_host`,
    keyed by what follows "kvm-edge:" in each rule's comment, summed across families."""
    try:
        items = json.loads(listing or "{}").get("nftables", [])
    except ValueError:
        return {}
    found = {}
    for item in items:
        rule = item.get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict) or not str(rule.get("comment", "")).startswith(COMMENT):
            continue
        key = rule["comment"][len(COMMENT):]
        for expression in rule.get("expr", []):
            counter = expression.get("counter") if isinstance(expression, dict) else None
            if isinstance(counter, dict):
                total = found.setdefault(key, {"packets": 0, "bytes": 0})
                total["packets"] += int(counter.get("packets", 0))
                total["bytes"] += int(counter.get("bytes", 0))
    return found


# ---------- lockout protection, from the UI

def ssh_ports(config_path=SSHD_CONFIG):
    """The ports sshd listens on, from its configuration (22 unless it says otherwise)."""
    ports = set()
    paths = [Path(config_path)] + sorted(Path(config_path).parent.glob("sshd_config.d/*.conf"))
    for path in paths:
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            words = line.split("#", 1)[0].split()
            if len(words) >= 2 and words[0].lower() == "port" and words[1].isdigit():
                ports.add(int(words[1]))
            elif len(words) >= 2 and words[0].lower() == "listenaddress":
                # 192.0.2.1:2222 or [2001:db8::1]:2222; a bare IPv6 address has no port.
                found = re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]]+):([0-9]{1,5})", words[1])
                if found:
                    ports.add(int(found.group(1)))
    return sorted(port for port in ports if 1 <= port <= 65535) or [22]


def established_peers(output, ports):
    """Addresses connected to these local TCP ports, from `ss -H -tn state established`."""
    peers = set()
    for line in (output or "").splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        local, peer = columns[-2], columns[-1]
        local_port = local.rsplit(":", 1)[-1]
        if not local_port.isdigit() or int(local_port) not in ports:
            continue
        host = peer.rsplit(":", 1)[0].strip("[]")
        host = host.removeprefix("::ffff:")
        try:
            address = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            continue
        if not address.is_loopback:
            peers.add(str(address))
    return sorted(peers)


def allows(data, protocol, port, peer):
    """Whether the host firewall in this configuration lets a new connection in."""
    if not host_on(data):
        return True
    address = ipaddress.ip_address(peer)
    for rule in data["hostRules"]:
        if rule["protocol"] not in (protocol, "both"):
            continue
        first, last = port_range(rule["ports"])
        if not first <= port <= last:
            continue
        if not rule["from"] or any(address in ipaddress.ip_network(entry) for entry in rule["from"]):
            return True
    return False


def lockout(data, ports, peers):
    """Why saving this configuration would cut off SSH, or None."""
    if not host_on(data):
        return None
    listed = " or ".join(str(port) for port in ports)
    blocked = [peer for peer in peers if not any(allows(data, "tcp", port, peer) for port in ports)]
    if blocked:
        many = len(blocked) > 1
        return (f"This would block SSH (TCP {listed}) from {', '.join(blocked)}, where "
                f"{'SSH sessions are' if many else 'an SSH session is'} connected now, such as the one this page may "
                f"come through. Add a rule allowing TCP {ports[0]} from {'them' if many else 'it'} first.")
    if not peers and not any(rule["protocol"] in ("tcp", "both") and any(
            port_range(rule["ports"])[0] <= port <= port_range(rule["ports"])[1] for port in ports)
            for rule in data["hostRules"]):
        return (f"Add a rule allowing SSH (TCP {listed}) before turning the host firewall on: KVM Edge is "
                "reached through an SSH tunnel, and so is the host.")
    return None
