"""Read-only facts about the host, used to suggest settings and flag likely mistakes.

Everything here runs unprivileged: `ip -j`, `ss`, and libvirt's read-only socket
(`virsh -r`), which Debian makes available to every local user. Each source is
optional; when a tool is missing the UI simply offers fewer suggestions.
"""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import shutil
import subprocess
import threading
import time
from xml.etree import ElementTree as ET

from .origincerts import old_caddy_message


LIBVIRT_URI = "qemu:///system"
COMMAND_TIMEOUT = 5
CACHE_SECONDS = 15
MAX_DOMAINS = 200
MAX_CANDIDATES = 24
SUBNET_CANDIDATES = (
    [f"192.168.{n}.0/24" for n in range(120, 200)]
    + [f"10.{n}.0.0/24" for n in range(120, 200)]
)
WELL_KNOWN = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 111: "RPC", 443: "HTTPS",
    631: "printing", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8080: "HTTP", 16509: "libvirt",
}


def run(*command):
    """Return a command's stdout, or None if it is unavailable or fails."""
    if not shutil.which(command[0]):
        return None
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=COMMAND_TIMEOUT, check=False,
            env={**os.environ, "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def run_json(*command):
    output = run(*command)
    try:
        return json.loads(output) if output else None
    except ValueError:
        return None


def network_of(destination):
    try:
        return ipaddress.IPv4Network(destination, strict=False)
    except ValueError:
        return None


def parse_interfaces(links, addresses):
    found = {}
    for link in links or []:
        name = link.get("ifname")
        if name:
            found[name] = {
                "name": name, "addresses": [], "addresses6": [],
                "up": "UP" in link.get("flags", []),
                "loopback": "LOOPBACK" in link.get("flags", []),
                # Present with `ip -d`: the link type, and the bridge it belongs to.
                "kind": (link.get("linkinfo") or {}).get("info_kind"),
                "master": link.get("master"),
            }
    for link in addresses or []:
        name = link.get("ifname")
        entry = found.setdefault(name, {"name": name, "addresses": [], "addresses6": [], "up": True, "loopback": False,
                                        "kind": None, "master": None})
        for info in link.get("addr_info", []):
            if info.get("family") == "inet" and info.get("local"):
                entry["addresses"].append(f"{info['local']}/{info.get('prefixlen', 32)}")
            elif info.get("family") == "inet6" and info.get("local") and info.get("scope") == "global":
                # Global ones only, for the public IPv6 address websites can use.
                entry["addresses6"].append(f"{info['local']}/{info.get('prefixlen', 128)}")
    return [entry for entry in found.values() if entry["name"]]


def host_bridges(interfaces, libvirt):
    """Bridges a bridged network could use: not ones libvirt created for its own
    NAT or isolated networks, nor the taps of running VMs. Bridges with a
    physical interface come first, since only those reach the LAN."""
    managed = {n["bridge"] for n in libvirt["networks"] if n["bridge"] and n["mode"] != "bridge"}
    bridges = []
    for interface in interfaces:
        if interface.get("kind") != "bridge" or interface["name"] in managed:
            continue
        members = [i["name"] for i in interfaces
                   if i.get("master") == interface["name"] and i.get("kind") not in ("tun", "tap")
                   and not i["name"].startswith(("vnet", "tap", "veth"))]
        subnet = next((str(network_of(a)) for a in interface["addresses"]), None)
        address = interface["addresses"][0].split("/")[0] if interface["addresses"] else None
        bridges.append({"name": interface["name"], "members": members, "subnet": subnet, "address": address})
    return sorted(bridges, key=lambda item: (not item["members"], item["name"]))


def parse_default_route(routes, interfaces):
    for route in routes or []:
        if route.get("dst") == "default" and route.get("dev"):
            device = route["dev"]
            address = route.get("prefsrc")
            if not address:
                owned = next((i["addresses"] for i in interfaces if i["name"] == device), [])
                address = owned[0].split("/")[0] if owned else None
            return {"interface": device, "gateway": route.get("gateway"), "address": address}
    return None


def parse_listening(output):
    """Parse `ss -H -tuln` into [{protocol, port, address}]."""
    listening = []
    for line in (output or "").splitlines():
        columns = line.split()
        if len(columns) < 5 or columns[0] not in ("tcp", "udp"):
            continue
        local, _, port = columns[4].rpartition(":")
        if not port.isdigit():
            continue
        address = local.strip("[]").split("%")[0]
        try:
            if ipaddress.ip_address(address).is_loopback:
                continue  # Unreachable from outside, so forwards can't shadow it.
        except ValueError:
            pass  # "*" and similar wildcards.
        listening.append({"protocol": columns[0], "port": int(port), "address": address})
    return listening


def parse_network_xml(text):
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    bridge = root.find("bridge")
    subnet = None
    for ip in root.findall("ip"):
        if ip.get("family", "ipv4") != "ipv4" or not ip.get("address"):
            continue
        mask = ip.get("prefix") or ip.get("netmask")
        if mask:
            subnet = network_of(f"{ip.get('address')}/{mask}")
            break
    return {
        "name": root.findtext("name"),
        "bridge": bridge.get("name") if bridge is not None else None,
        "subnet": str(subnet) if subnet else None,
        "mode": (root.find("forward").get("mode", "nat") if root.find("forward") is not None else "isolated"),
    }


def parse_domain_xml(text):
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    interfaces = []
    for interface in root.findall("devices/interface"):
        mac = interface.find("mac")
        source = interface.find("source")
        target = interface.find("target")
        if mac is None or not mac.get("address"):
            continue
        interfaces.append({
            "mac": mac.get("address").lower(),
            "type": interface.get("type"),
            "network": source.get("network") if source is not None else None,
            "bridge": source.get("bridge") if source is not None else None,
            "tap": target.get("dev") if target is not None else None,
        })
    return {"name": root.findtext("name"), "interfaces": interfaces}


def virsh(*arguments):
    return run("virsh", "-r", "-q", "-c", LIBVIRT_URI, *arguments)


def libvirt_facts():
    networks_list = virsh("net-list", "--all", "--name")
    domains_list = virsh("list", "--all", "--name")
    if networks_list is None and domains_list is None:
        return {"available": False, "networks": [], "domains": []}
    network_names = [n.strip() for n in (networks_list or "").splitlines() if n.strip()]
    domain_names = [n.strip() for n in (domains_list or "").splitlines() if n.strip()][:MAX_DOMAINS]
    running = {n.strip() for n in (virsh("list", "--name") or "").splitlines() if n.strip()}
    with ThreadPoolExecutor(max_workers=8) as pool:
        networks = pool.map(lambda name: parse_network_xml(virsh("net-dumpxml", name) or ""), network_names)
        domains = pool.map(lambda name: parse_domain_xml(virsh("dumpxml", name) or ""), domain_names)
        networks = [n for n in networks if n]
        domains = [d for d in domains if d]
    for domain in domains:
        domain["running"] = domain["name"] in running
    return {"available": True, "networks": networks, "domains": domains}


def first_free(candidates, used):
    return next((candidate for candidate in candidates if candidate not in used), None)


def suggest(interfaces, default_route, routes, libvirt):
    """Propose network settings that don't collide with anything on the host."""
    usable = [i for i in interfaces if not i["loopback"] and i["addresses"]]
    wan, ingress = None, None
    if default_route:
        wan, ingress = default_route["interface"], default_route["address"]
    elif usable:
        wan, ingress = usable[0]["name"], usable[0]["addresses"][0].split("/")[0]

    used_names = {n["name"] for n in libvirt["networks"]}
    names = [c for c in ["kvm-edge"] + [f"kvm-edge-{n}" for n in range(2, 100)] if c not in used_names]
    used_links = {i["name"] for i in interfaces} | {n["bridge"] for n in libvirt["networks"] if n["bridge"]}
    bridges = [c for c in ["virbr-kvm"] + [f"virbr-kvm{n}" for n in range(1, 100)] if c not in used_links]

    taken = [network for network, _ in in_use_networks(interfaces, routes, libvirt)]
    subnets = [c for c in SUBNET_CANDIDATES if not any(ipaddress.IPv4Network(c).overlaps(t) for t in taken)]
    subnet = subnets[0] if subnets else None
    return {
        "name": names[0] if names else None, "bridge": bridges[0] if bridges else None, "subnet": subnet,
        "gateway": str(next(ipaddress.IPv4Network(subnet).hosts())) if subnet else None,
        "wanInterface": wan, "ingressAddress": ingress or "",
        # More free values, for networks added after the first. The UI skips the ones
        # its other networks already use.
        "candidates": {"names": names[:MAX_CANDIDATES], "bridges": bridges[:MAX_CANDIDATES],
                       "subnets": subnets[:MAX_CANDIDATES]},
    }


def in_use_networks(interfaces, routes, libvirt, skip_bridges=(), skip_networks=()):
    """Yield (network, description) pairs already present on the host."""
    seen = set()
    for interface in interfaces:
        if interface["loopback"] or interface["name"] in skip_bridges:
            continue
        for value in interface["addresses"]:
            network = network_of(value)
            if network and network not in seen:
                seen.add(network)
                yield network, f"{interface['name']} ({network})"
    for route in routes or []:
        if route.get("dst") in (None, "default") or route.get("dev") in skip_bridges:
            continue
        network = network_of(route["dst"])
        if network and network not in seen:
            seen.add(network)
            yield network, f"a route via {route.get('dev', 'unknown')} ({network})"
    for item in libvirt["networks"]:
        if item["name"] in skip_networks or not item["subnet"]:
            continue
        network = network_of(item["subnet"])
        if network and network not in seen:
            seen.add(network)
            yield network, f"libvirt network {item['name']} ({network})"


def gather():
    links = run_json("ip", "-j", "-d", "link", "show")
    addresses = run_json("ip", "-j", "addr", "show")  # Both families: IPv6 for the public IPv6 address.
    routes = run_json("ip", "-j", "-4", "route", "show", "table", "main")
    interfaces = parse_interfaces(links, addresses)
    default_route = parse_default_route(routes, interfaces)
    libvirt = libvirt_facts()
    return {
        "available": links is not None,
        "interfaces": interfaces,
        "routes": routes or [],
        "defaultRoute": default_route,
        "listening": parse_listening(run("ss", "-H", "-tuln")),
        "libvirt": libvirt,
        "bridges": host_bridges(interfaces, libvirt),
        "suggestion": suggest(interfaces, default_route, routes, libvirt),
        "caddyVersion": (run("caddy", "version") or "").strip() or None,
    }


_cache = {"at": 0.0, "facts": None}
_cache_lock = threading.Lock()


def host_facts(refresh=False):
    with _cache_lock:
        if refresh or not _cache["facts"] or time.monotonic() - _cache["at"] > CACHE_SECONDS:
            _cache["facts"] = gather()
            _cache["at"] = time.monotonic()
        return _cache["facts"]


def forget():
    """Read the host again next time, after something changed it."""
    with _cache_lock:
        _cache["at"] = 0.0


def service_name(port):
    return f" ({WELL_KNOWN[port]})" if port in WELL_KNOWN else ""


def warnings(config, facts):
    """Likely mistakes that validation can't rule out on its own. Never blocking."""
    found = []

    def warn(message, section=None, record_id=None, field=None):
        found.append({"section": section, "id": record_id, "field": field, "message": message})

    ingress = config["network"]
    interfaces = {i["name"]: i for i in facts.get("interfaces", [])}
    libvirt = facts.get("libvirt", {})
    libvirt_networks = libvirt.get("networks", [])
    # KVM Edge's own networks may be rearranged in one save (two swapping subnets,
    # say), so what they use on the host now never counts against the draft.
    ours = {network["name"] for network in config["networks"]}
    our_bridges = {network["bridge"] for network in config["networks"] if network["type"] != "bridged"}
    owned = {a.split("/")[0] for i in facts.get("interfaces", []) for a in i["addresses"]}
    for network in config["networks"]:
        nid = network["id"]
        bridged = network.get("type") == "bridged"
        if facts.get("available") and bridged:
            bridge = interfaces.get(network["bridge"])
            members = [i for i in facts["interfaces"] if i.get("master") == network["bridge"]
                       and not i["name"].startswith(("vnet", "tap", "veth"))]
            if not bridge:
                available = ", ".join(b["name"] for b in facts.get("bridges", [])) or "none"
                warn(f"This host has no bridge named {network['bridge']} (bridges found: {available}). "
                     "Create one before applying; see \"Bridged networks\" in the README.", "networks", nid, "bridge")
            elif bridge.get("kind") != "bridge":  # Physical NICs have no link kind at all.
                warn(f"{network['bridge']} is a plain network interface, not a bridge. VMs can only join a bridge.",
                     "networks", nid, "bridge")
            elif not members:
                warn(f"No physical interface is attached to {network['bridge']}, so VMs won't reach your LAN.",
                     "networks", nid, "bridge")
            for guest in config["guests"]:
                if guest["networkId"] == nid and guest["ip"] in owned and guest["ip"] != ingress["ingressAddress"]:
                    warn(f"{guest['ip']} belongs to this host. Give the VM its own LAN address.",
                         "guests", guest["id"], "ip")
        if (facts.get("available") and libvirt.get("available") and not bridged
                and network["bridge"] in interfaces
                and not any(item["bridge"] == network["bridge"] for item in libvirt_networks)):
            warn(f"An interface named {network['bridge']} already exists on this host. libvirt creates "
                 "this bridge itself, so choose a name that isn't in use.", "networks", nid, "bridge")
        subnet = network_of(network["subnet"]) if isinstance(network.get("subnet"), str) else None
        if facts.get("available") and subnet and not bridged:  # A bridged network shares the LAN's subnet on purpose.
            for taken, where in in_use_networks(facts["interfaces"], facts.get("routes"), facts["libvirt"],
                                                skip_bridges=our_bridges, skip_networks=ours):
                if subnet.overlaps(taken):
                    warn(f"The guest subnet overlaps {where}.", "networks", nid, "subnet")
                    break
        for item in libvirt_networks:
            # Several bridged networks may share a host bridge; only libvirt's own bridges clash.
            if (item["bridge"] == network["bridge"] and item["name"] not in ours
                    and not (bridged and item["mode"] == "bridge")):
                warn(f"Bridge {network['bridge']} already belongs to libvirt network {item['name']}.",
                     "networks", nid, "bridge")

    if facts.get("available"):
        wan = interfaces.get(ingress["wanInterface"])
        if not wan:
            names = ", ".join(n for n, i in interfaces.items() if not i["loopback"]) or "none"
            warn(f"This host has no interface named {ingress['wanInterface']}. Detected: {names}.",
                 "network", None, "wanInterface")
        elif ingress["ingressAddress"] and not any(
                a.split("/")[0] == ingress["ingressAddress"] for a in wan["addresses"]):
            here = ", ".join(a.split("/")[0] for a in wan["addresses"]) or "no IPv4 address"
            warn(f"{ingress['ingressAddress']} isn't assigned to {ingress['wanInterface']} "
                 f"(it has {here}).", "network", None, "ingressAddress")

    networks = {network["id"]: network for network in config["networks"]}
    attached = {}
    for domain in libvirt.get("domains", []):
        for interface in domain["interfaces"]:
            attached[interface["mac"]] = (domain["name"], interface)
    for guest in config["guests"]:
        network = networks.get(guest["networkId"])
        if guest["mac"] not in attached or not network:
            continue
        domain, interface = attached[guest["mac"]]
        if interface["network"] != network["name"] and interface["bridge"] != network["bridge"]:
            source = interface["network"] or interface["bridge"] or interface["type"]
            warn(f"VM {domain} has this interface on {source}, not {network['name']}. "
                 f"Attach it to {network['name']} so the reservation applies.", "guests", guest["id"], "mac")

    access = config.get("access", {})
    if facts.get("available") and access.get("mode") == "address" and access.get("address"):
        owned = {a.split("/")[0] for i in facts.get("interfaces", []) for a in i["addresses"]}
        if access["address"] not in owned:
            warn(f"{access['address']} isn't one of this host's addresses, so Caddy can't serve KVM Edge there. "
                 f"This host has: {', '.join(sorted(owned)) or 'no IPv4 address'}.", "access", None, "address")

    # Once for all of them, rather than once per website.
    old_caddy = old_caddy_message(facts.get("caddyVersion"))
    if old_caddy and any(route.get("cloudflareProxy") for route in config["routes"]):
        warn(old_caddy, "routes")
    if old_caddy and access.get("mode") == "hostname" and access.get("cloudflareProxy"):
        warn(old_caddy, "access", None, "cloudflareProxy")

    wildcard = {"0.0.0.0", "*", "::", ingress["ingressAddress"]}
    listening = {(item["protocol"], item["port"]) for item in facts.get("listening", [])
                 if item["address"] in wildcard}
    for rule in config["forwards"]:
        key = (rule["protocol"], rule["externalPort"])
        if key in listening:
            warn(f"This host already listens on {key[0].upper()} {key[1]}{service_name(key[1])}. "
                 "Outside connections to that port will reach the VM instead of the host.",
                 "forwards", rule["id"], "externalPort")
    return found
