"""The host's networks in one picture: KVM Edge's networks, libvirt's, Docker's and the host's
own, who is on each, every port published to the outside, and where they collide.

build() is pure: it takes what the UI already reads (the saved configuration, the host's
interfaces and routes from discovery, the VMs from libvirt, and Docker's state from the agent)
and returns:

- segments: each network, with its subnets, bridge and members (VMs and containers);
- ports: every published port, by whom, and where it leads;
- conflicts: subnets that overlap across owners, a port two owners claim, a MAC two VMs share,
  and an address two owners use;
- free: subnets and TCP ports nothing uses, for something new.

Nothing it finds is changed: it describes networks KVM Edge doesn't manage, and says so.
"""

import ipaddress
import re

from .discovery import SUBNET_CANDIDATES

CADDY_PORTS = (80, 443)
WILDCARDS = ("", "0.0.0.0", "::", "*", None)
FREE_PORTS_FROM = 8080
KINDS = {"kvm-edge": "KVM Edge network", "libvirt": "libvirt network", "docker": "Docker network",
         "host": "host interface"}


def network(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except (TypeError, ValueError):
        return None


def docker_bridge(item):
    """The host bridge a Docker bridge network uses: docker0, a name given in its options, or br-<id>."""
    if item.get("driver") != "bridge":
        return None
    return item.get("bridge") or ("docker0" if item.get("name") == "bridge" else
                                  f"br-{(item.get('id') or '')[:12]}" if item.get("id") else None)


def vm_member(vm, nic, address=None):
    return {"kind": "vm", "name": vm["name"], "uuid": vm.get("uuid"), "mac": nic.get("mac"), "address": address,
            "state": vm.get("state")}


def segments_of(config, host, vms, docker):
    interfaces = {item["name"]: item for item in host.get("interfaces", [])}
    libvirt_networks = (host.get("libvirt") or {}).get("networks", [])
    reservations = {guest["mac"].lower(): guest for guest in config.get("guests", []) if guest.get("mac")}
    segments, bridges = [], {}

    def add(segment):
        segments.append(segment)
        if segment.get("bridge"):
            bridges.setdefault(segment["bridge"], segment)
        return segment

    def addresses_on(name):
        return [str(network(value)) for value in (interfaces.get(name) or {}).get("addresses", []) if network(value)]

    ours = {item["name"] for item in config.get("networks", [])}
    for item in config.get("networks", []):
        bridged = item.get("type") == "bridged"
        subnets = addresses_on(item["bridge"]) if bridged else [item["subnet"]]
        if item.get("subnet6"):
            subnets.append(item["subnet6"])
        add({"id": f"kvm-edge:{item['id']}", "kind": "kvm-edge", "name": item["name"], "type": item.get("type"),
             "bridge": item.get("bridge"), "subnets": [value for value in subnets if value], "members": [],
             "managed": True})
    for item in libvirt_networks:
        if item["name"] in ours:
            continue
        add({"id": f"libvirt:{item['name']}", "kind": "libvirt", "name": item["name"], "type": item.get("mode"),
             "bridge": item.get("bridge") if item.get("mode") != "bridge" else None,
             "subnets": [item["subnet"]] if item.get("subnet") else [], "members": [], "managed": False})
    containers = docker.get("containers", []) if docker.get("available") else []
    for item in docker.get("networks", []) if docker.get("available") else []:
        if item.get("driver") in ("host", "null") or item.get("name") in ("host", "none"):
            continue
        segment = add({"id": f"docker:{item['name']}", "kind": "docker", "name": item["name"], "type": item.get("driver"),
                       "bridge": docker_bridge(item), "subnets": [entry["subnet"] for entry in item.get("subnets", [])
                                                                   if entry.get("subnet")],
                       "members": [], "managed": False, "project": item.get("project")})
        for container in containers:
            if item["name"] not in container.get("networks", []):
                continue
            address = next((entry["address"] for entry in container.get("ownAddresses", [])
                            if entry["network"] == item["name"]), None)
            segment["members"].append({"kind": "container", "name": container["name"], "id": container.get("id"),
                                       "address": address, "state": container.get("state")})
    # The host's own interfaces with addresses, unless a network above is on them.
    default = (host.get("defaultRoute") or {}).get("interface")
    for name, item in interfaces.items():
        if item.get("loopback") or name in bridges or not item.get("addresses"):
            continue
        if name.startswith(("vnet", "veth", "tap")):
            continue
        # Docker's and libvirt's bridges, when Docker or libvirt didn't say: by their names.
        owner = ("Docker's bridge" if name == "docker0" or re.fullmatch(r"br-[0-9a-f]{12}", name) else
                 "libvirt's bridge" if re.fullmatch(r"virbr\d+", name) else None)
        add({"id": f"host:{name}", "kind": "host", "name": name, "type": owner or item.get("kind") or "interface",
             "bridge": name, "subnets": addresses_on(name), "members": [], "managed": False})
    for segment in segments:
        segment["uplink"] = bool(default) and segment.get("bridge") == default
    # VMs, by the network or bridge each interface is on.
    by_network = {segment["name"]: segment for segment in segments if segment["kind"] in ("kvm-edge", "libvirt")}
    for vm in vms.get("vms", []):
        for nic in vm.get("interfaces", []):
            segment = (by_network.get(nic.get("network")) if nic.get("type") == "network" else
                       bridges.get(nic.get("bridge")) if nic.get("type") == "bridge" else None)
            if segment is None:
                continue
            reserved = reservations.get((nic.get("mac") or "").lower())
            address = reserved["ip"] if reserved and segment["kind"] == "kvm-edge" else None
            segment["members"].append(vm_member(vm, nic, address))
    # Reservations for VMs that don't exist (yet), so their addresses still count.
    present = {(member.get("mac") or "") for segment in segments for member in segment["members"]}
    by_id = {segment["id"]: segment for segment in segments}
    for guest in config.get("guests", []):
        segment = by_id.get(f"kvm-edge:{guest.get('networkId')}")
        if segment is not None and guest["mac"].lower() not in present:
            segment["members"].append({"kind": "reservation", "name": guest["name"], "mac": guest["mac"].lower(),
                                       "address": guest.get("ip"), "state": None})
    # Containers that share the host's network.
    for container in containers:
        if container.get("hostNetwork") and default and bridges.get(default):
            bridges[default]["members"].append({"kind": "container", "name": container["name"], "id": container.get("id"),
                                                "address": None, "state": container.get("state"), "hostNetwork": True})
    for segment in segments:
        segment["members"].sort(key=lambda member: (member["kind"], member["name"].lower()))
    return segments, bridges


def overlaps(first, second):
    return first.version == second.version and first.overlaps(second)


def label(segment):
    return f"{KINDS[segment['kind']]} {segment['name']}"


def subnet_conflicts(segments, host, bridges):
    """Subnets that overlap across different networks, including routes the host has elsewhere."""
    claims = [(network(subnet), segment["id"], f"{subnet} ({label(segment)})")
              for segment in segments for subnet in segment["subnets"] if network(subnet)]
    for route in host.get("routes", []):
        destination, device = route.get("dst"), route.get("dev")
        if destination in (None, "default") or network(destination) is None:
            continue
        owner = bridges.get(device)
        claims.append((network(destination), owner["id"] if owner else f"route:{device}",
                       f"{destination} (a route via {device or 'a gateway'})"))
    found, seen = [], set()
    for index, (first, owner, where) in enumerate(claims):
        for second, other, there in claims[index + 1:]:
            if owner == other or not overlaps(first, second):
                continue
            key = frozenset((where, there))
            if key in seen:
                continue
            seen.add(key)
            found.append({"kind": "subnet", "severity": "problem", "message": f"{where} overlaps {there}.",
                          "where": [owner, other]})
    return found


def published(config, host, docker):
    """Every port reachable from outside the host, by whom."""
    ports = []
    guests = {guest["id"]: guest for guest in config.get("guests", [])}
    ingress = (config.get("network") or {}).get("ingressAddress") or "0.0.0.0"
    for rule in config.get("forwards", []):
        guest = guests.get(rule.get("guestId"))
        for protocol in (("tcp", "udp") if rule.get("protocol") == "both" else (rule.get("protocol"),)):
            ports.append({"protocol": protocol, "port": rule["externalPort"], "address": ingress, "owner": "forward",
                          "name": f"Port forward to {guest['name'] if guest else 'a VM'}",
                          "target": f"{guest['ip']}:{rule['targetPort']}" if guest else None, "id": rule.get("id")})
    if config.get("routes"):
        for port in CADDY_PORTS:
            ports.append({"protocol": "tcp", "port": port, "address": "0.0.0.0", "owner": "caddy",
                          "name": "Websites", "target": f"{len(config['routes'])} website"
                          f"{'' if len(config['routes']) == 1 else 's'}"})
    access = config.get("access") or {}
    if access.get("mode") not in (None, "off"):
        ports.append({"protocol": "tcp", "port": access.get("port"), "address": "0.0.0.0", "owner": "caddy",
                      "name": "Remote access to KVM Edge", "target": "KVM Edge"})
    for container in docker.get("containers", []) if docker.get("available") else []:
        for entry in container.get("ports", []):
            if entry.get("public") and entry.get("exposure") != "internal":
                ports.append({"protocol": entry.get("protocol", "tcp"), "port": entry["public"],
                              "address": entry.get("address") or "0.0.0.0", "owner": "docker",
                              "name": f"Container {container['name']}", "target": f"{entry.get('private')}",
                              "id": container.get("id"), "exposure": entry.get("exposure")})
    # What else listens. Docker's proxy and Caddy listen on the ports above themselves, so those are theirs.
    claimed = {(entry["protocol"], entry["port"]) for entry in ports if entry["owner"] in ("docker", "caddy")}
    for entry in host.get("listening", []):
        if (entry["protocol"], entry["port"]) in claimed:
            continue
        ports.append({"protocol": entry["protocol"], "port": entry["port"], "address": entry.get("address"),
                      "owner": "host", "name": "A service on this host", "target": None})
    unique, seen = [], set()
    for entry in ports:
        key = (entry["protocol"], entry["port"], entry["address"], entry["owner"], entry["name"])
        if key not in seen:
            seen.add(key)
            unique.append(entry)
    return sorted(unique, key=lambda entry: (entry["port"] or 0, entry["protocol"], entry["owner"]))


def same_address(first, second):
    return first in WILDCARDS or second in WILDCARDS or first == second


def who(entry):
    if entry["owner"] == "caddy":
        return f"Caddy ({entry['name'].lower()})"
    return entry["name"].lower() if entry["owner"] == "host" else entry["name"]


def port_conflicts(ports):
    found = []
    for index, first in enumerate(ports):
        for second in ports[index + 1:]:
            if (first["protocol"], first["port"]) != (second["protocol"], second["port"]):
                continue
            if first["owner"] == second["owner"] == "host" or first["name"] == second["name"]:
                continue
            if not same_address(first["address"], second["address"]):
                continue
            found.append({"kind": "port", "severity": "problem",
                          "message": f"{first['protocol'].upper()} port {first['port']} is claimed by {who(first)} and by "
                                     f"{who(second)}: only one of them gets the connections.",
                          "where": [first.get("id"), second.get("id")]})
    return found


def mac_conflicts(vms):
    seen = {}
    for vm in vms.get("vms", []):
        for nic in vm.get("interfaces", []):
            if nic.get("mac"):
                names = seen.setdefault(nic["mac"].lower(), [])
                if vm["name"] not in names:
                    names.append(vm["name"])
    return [{"kind": "mac", "severity": "problem", "message": f"MAC address {mac} is on {', '.join(names)}: on one "
             "network, they'd take each other's traffic.", "where": names}
            for mac, names in sorted(seen.items()) if len(names) > 1]


def address_conflicts(segments, host):
    """An address two owners use. A VM and its own reservation are one owner: they share a MAC."""
    owners = {}

    def claim(address, key, text):
        if address:
            owners.setdefault(address, {}).setdefault(key, text)

    for item in host.get("interfaces", []):
        if not item.get("loopback"):
            for value in item.get("addresses", []):
                claim(value.split("/")[0], "host", f"this host ({item['name']})")
    for segment in segments:
        for member in segment["members"]:
            kind = {"vm": "VM", "container": "container", "reservation": "the reservation for"}[member["kind"]]
            claim(member.get("address"), member.get("mac") or f"{member['kind']}:{member['name']}",
                  f"{kind} {member['name']}")
    return [{"kind": "address", "severity": "problem", "message": f"{address} is used by {' and '.join(who.values())}.",
             "where": list(who.values())} for address, who in sorted(owners.items()) if len(who) > 1]


def free(segments, ports, host):
    taken = [network(subnet) for segment in segments for subnet in segment["subnets"]]
    taken += [network(route.get("dst")) for route in host.get("routes", []) if route.get("dst") not in (None, "default")]
    taken = [item for item in taken if item is not None]
    subnets = [candidate for candidate in SUBNET_CANDIDATES
               if not any(overlaps(ipaddress.ip_network(candidate), item) for item in taken)][:3]
    used = {entry["port"] for entry in ports if entry["protocol"] == "tcp"}
    tcp = [port for port in range(FREE_PORTS_FROM, 65536) if port not in used][:5]
    return {"subnets": subnets, "tcpPorts": tcp}


def build(config, host, vms, docker):
    host = host or {}
    vms = vms or {}
    docker = docker or {}
    segments, bridges = segments_of(config, host, vms, docker)
    ports = published(config, host, docker)
    conflicts = (subnet_conflicts(segments, host, bridges) + port_conflicts(ports) + mac_conflicts(vms)
                 + address_conflicts(segments, host))
    return {
        "sources": {"host": bool(host.get("available")), "libvirt": bool((host.get("libvirt") or {}).get("available")),
                    "vms": bool(vms.get("available")), "docker": bool(docker.get("available"))},
        "defaultRoute": host.get("defaultRoute"),
        "segments": segments, "ports": ports, "conflicts": conflicts, "free": free(segments, ports, host),
    }
