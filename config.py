"""Validate desired network state and render configuration for a Debian host."""

import ipaddress
import re
import uuid
from xml.etree import ElementTree as ET


DEFAULT_STATE = {
    "network": {
        "name": "kvm-edge",
        "bridge": "virbr-kvm",
        "subnet": "192.168.120.0/24",
        "gateway": "192.168.120.1",
        "wanInterface": "eth0",
        "ingressAddress": "",
    },
    "guests": [],
    "forwards": [],
    "routes": [],
}

PRIVATE_SUBNETS = tuple(map(ipaddress.IPv4Network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
)))
INTERFACE = r"[A-Za-z][A-Za-z0-9_.-]{0,14}"
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ID = r"[0-9a-f]{32}"
ARTIFACTS = ("network.xml", "kvmwebui.nft", "Caddyfile")


class InvalidConfig(ValueError):
    pass


def fields(value, *names):
    if not isinstance(value, dict) or value.keys() != set(names):
        raise InvalidConfig(f"Expected fields: {', '.join(names)}.")
    return value


def match(value, pattern, label):
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise InvalidConfig(f"Invalid {label}.")
    return value


def address(value, label):
    if not isinstance(value, str):
        raise InvalidConfig(f"Invalid {label}.")
    try:
        return ipaddress.IPv4Address(value)
    except ValueError as error:
        raise InvalidConfig(f"Invalid {label}.") from error


def port(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise InvalidConfig(f"{label} must be between 1 and 65535.")
    return value


def records(value, label):
    if not isinstance(value, list) or len(value) > 512:
        raise InvalidConfig(f"{label} must be a list of up to 512 entries.")
    return value


def unique(seen, value, message):
    if value in seen:
        raise InvalidConfig(message)
    seen.add(value)


def validate(data):
    fields(data, "network", "guests", "forwards", "routes")
    network = fields(data["network"], *DEFAULT_STATE["network"])
    match(network["name"], r"[A-Za-z][A-Za-z0-9_-]{0,62}", "libvirt network name")
    bridge = match(network["bridge"], INTERFACE, "bridge interface")
    wan = match(network["wanInterface"], INTERFACE, "ingress interface")
    if bridge == wan or "lo" in (bridge, wan):
        raise InvalidConfig("Choose distinct, non-loopback bridge and ingress interfaces.")
    try:
        if not isinstance(network["subnet"], str) or "/" not in network["subnet"]:
            raise ValueError
        subnet = ipaddress.IPv4Network(network["subnet"])
        if str(subnet) != network["subnet"]:
            raise ValueError
    except ValueError as error:
        raise InvalidConfig("Enter a subnet in IPv4 CIDR notation, such as 192.168.120.0/24.") from error
    if not 16 <= subnet.prefixlen <= 30 or not any(subnet.subnet_of(block) for block in PRIVATE_SUBNETS):
        raise InvalidConfig("Use a private IPv4 subnet with a /16 to /30 prefix.")
    gateway = address(network["gateway"], "gateway address")
    if gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address):
        raise InvalidConfig("The gateway must be a usable address inside the guest subnet.")
    ingress = network["ingressAddress"]
    if ingress != "":
        ingress = address(ingress, "ingress IPv4 address")
        if (ingress in subnet or ingress.is_unspecified or ingress.is_loopback
                or ingress.is_multicast or ingress.is_link_local or ingress.is_reserved):
            raise InvalidConfig("Use an ingress address outside the guest subnet that the Debian host owns.")
    if (data["forwards"] or data["routes"]) and not ingress:
        raise InvalidConfig("Set the ingress IPv4 address in Network settings before adding traffic rules.")

    ids, guests, names, ips, macs = set(), set(), set(), {gateway}, set()
    for guest in records(data["guests"], "Guests"):
        fields(guest, "id", "name", "mac", "ip")
        guest_id = match(guest["id"], ID, "guest ID")
        unique(ids, guest_id, "Duplicate entry ID.")
        guests.add(guest_id)
        name = match(guest["name"], DNS_LABEL, "guest hostname")
        mac = match(guest["mac"], MAC, "MAC address")
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise InvalidConfig("Use a nonzero unicast MAC address.")
        ip = address(guest["ip"], "guest IPv4 address")
        if ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address):
            raise InvalidConfig("The guest address must be usable inside the guest subnet.")
        unique(names, name, "This guest hostname is already reserved.")
        unique(macs, mac, "This MAC address already has a reservation.")
        unique(ips, ip, "This IP address is already reserved or is the gateway.")

    forwards = set()
    for rule in records(data["forwards"], "Port forwards"):
        fields(rule, "id", "guestId", "protocol", "externalPort", "targetPort")
        unique(ids, match(rule["id"], ID, "forward ID"), "Duplicate entry ID.")
        if match(rule["guestId"], ID, "guest ID") not in guests:
            raise InvalidConfig("Every port forward must reference an existing guest.")
        protocol = match(rule["protocol"], r"tcp|udp", "protocol")
        external = port(rule["externalPort"], "Ingress port")
        port(rule["targetPort"], "Guest port")
        if data["routes"] and external in (80, 443):
            raise InvalidConfig("Ports 80 and 443 are reserved for Caddy while domain routes exist.")
        unique(forwards, (protocol, external), "This ingress port and protocol already have a forward.")

    domains = set()
    for route in records(data["routes"], "Domain routes"):
        fields(route, "id", "guestId", "domain", "targetPort")
        unique(ids, match(route["id"], ID, "route ID"), "Duplicate entry ID.")
        if match(route["guestId"], ID, "guest ID") not in guests:
            raise InvalidConfig("Every domain route must reference an existing guest.")
        domain = match(route["domain"], rf"(?=.{{1,253}}$)(?:{DNS_LABEL}\.)+{DNS_LABEL}", "public hostname")
        if domain.split(".")[-1].isdigit():
            raise InvalidConfig("Use a DNS hostname for the domain route.")
        port(route["targetPort"], "Guest HTTP port")
        unique(domains, domain, "This hostname already has a route.")
    return data


def libvirt_xml(data):
    network = data["network"]
    root = ET.Element("network")
    ET.SubElement(root, "name").text = network["name"]
    # libvirt matches redefinitions to the existing network UUID.
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:kvmwebui:network:{network['name']}")
    ET.SubElement(root, "uuid").text = str(identifier)
    ET.SubElement(root, "forward", mode="open")
    ET.SubElement(root, "bridge", name=network["bridge"], stp="on", delay="0")
    subnet = ipaddress.IPv4Network(network["subnet"])
    ip = ET.SubElement(root, "ip", address=network["gateway"], prefix=str(subnet.prefixlen))
    if data["guests"]:
        dhcp = ET.SubElement(ip, "dhcp")
        for guest in data["guests"]:
            ET.SubElement(dhcp, "host", mac=guest["mac"], name=guest["name"], ip=guest["ip"])
    ET.indent(root)
    return ET.tostring(root, encoding="unicode") + "\n"


def nftables(data):
    network = data["network"]
    wan, bridge = network["wanInterface"], network["bridge"]
    subnet, ingress = network["subnet"], network["ingressAddress"]
    guests = {guest["id"]: guest["ip"] for guest in data["guests"]}
    incoming = []
    allowed = []
    for rule in data["forwards"]:
        protocol, external, target = rule["protocol"], rule["externalPort"], rule["targetPort"]
        ip = guests[rule["guestId"]]
        incoming.append(
            f'    iifname "{wan}" ip daddr {ingress} {protocol} dport {external} dnat to {ip}:{target}\n'
        )
        allowed.append(
            f'    iifname "{wan}" oifname "{bridge}" ip daddr {ip} {protocol} dport {target} '
            f'ct status dnat ct original ip daddr {ingress} ct original proto-dst {external} accept\n'
        )

    return (
        "# Replace only the table owned by KVM Edge. Load with nft -f.\n"
        "add table ip kvmwebui\n"
        "delete table ip kvmwebui\n"
        "table ip kvmwebui {\n"
        "  chain prerouting {\n"
        "    type nat hook prerouting priority dstnat; policy accept;\n"
        + "".join(incoming)
        + "  }\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy accept;\n"
        f'    iifname "{bridge}" ip saddr != {subnet} drop\n'
        f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} ct state {{ new, established, related }} accept\n'
        f'    iifname "{wan}" oifname "{bridge}" ip daddr {subnet} ct state {{ established, related }} accept\n'
        + "".join(allowed)
        + f'    iifname "{bridge}" drop\n'
        f'    oifname "{bridge}" drop\n'
        "  }\n"
        "  chain postrouting {\n"
        "    type nat hook postrouting priority srcnat; policy accept;\n"
        f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} masquerade\n'
        "  }\n"
        "}\n"
    )


def caddyfile(data):
    if not data["routes"]:
        return "# No managed domain routes.\n"
    guests = {guest["id"]: guest["ip"] for guest in data["guests"]}
    ingress = data["network"]["ingressAddress"]
    blocks = [f"{{\n\tdefault_bind {ingress}\n}}\n"]
    for route in data["routes"]:
        upstream = guests[route["guestId"]]
        blocks.append(f'{route["domain"]} {{\n\treverse_proxy {upstream}:{route["targetPort"]}\n}}\n')
    return "\n".join(blocks)


def render(data, name):
    validate(data)
    return {
        "network.xml": libvirt_xml,
        "kvmwebui.nft": nftables,
        "Caddyfile": caddyfile,
    }[name](data)
