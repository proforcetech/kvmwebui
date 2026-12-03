"""Render validated desired state into libvirt, nftables, and Caddy configuration."""

import ipaddress
import uuid
from xml.etree import ElementTree as ET

from .model import TYPE_LABELS, internal_dns, validate, www_alias


DEFAULT_UI_PORT = 8080


ARTIFACTS = ("network.xml", "kvmwebui.nft", "Caddyfile")


def libvirt_xml(data):
    network = data["network"]
    kind = network["type"]
    root = ET.Element("network")
    ET.SubElement(root, "name").text = network["name"]
    # libvirt matches redefinitions to the existing network UUID.
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:kvmwebui:network:{network['name']}")
    ET.SubElement(root, "uuid").text = str(identifier)
    if kind == "bridged":
        # VMs join an existing host bridge; the LAN's router hands out addresses.
        ET.SubElement(root, "forward", mode="bridge")
        ET.SubElement(root, "bridge", name=network["bridge"])
    else:
        # NAT and routed use "open" so libvirt adds no firewall rules and KVM
        # Edge's own table decides; switching between them only swaps that
        # table. Isolated has no <forward>, and libvirt itself blocks traffic
        # between the guests and anything but this host.
        if kind in ("nat", "routed"):
            ET.SubElement(root, "forward", mode="open")
        ET.SubElement(root, "bridge", name=network["bridge"], stp="on", delay="0")
        if network["domain"]:
            # libvirt's dnsmasq answers for the domain itself and never asks
            # upstream, and DHCP hands it to VMs as their search domain.
            ET.SubElement(root, "domain", name=network["domain"], localOnly="yes")
            hosts, txt = internal_dns(data)
            if hosts or txt:
                dns = ET.SubElement(root, "dns")
                for name, text in txt.items():
                    ET.SubElement(dns, "txt", name=name, value=text)
                for ip, names in hosts.items():
                    host = ET.SubElement(dns, "host", ip=ip)
                    for name in names:
                        ET.SubElement(host, "hostname").text = name
        subnet = ipaddress.IPv4Network(network["subnet"])
        ip = ET.SubElement(root, "ip", address=network["gateway"], prefix=str(subnet.prefixlen))
        if data["guests"]:
            dhcp = ET.SubElement(ip, "dhcp")
            for guest in data["guests"]:
                ET.SubElement(dhcp, "host", mac=guest["mac"], name=guest["name"], ip=guest["ip"])
    ET.indent(root)
    return ET.tostring(root, encoding="unicode") + "\n"


def nftables(data):
    # Every rule counts its packets, so `nft list table ip kvmwebui` shows where traffic stops.
    network = data["network"]
    if network["type"] not in ("nat", "routed"):
        return (
            f"# A {TYPE_LABELS[network['type']]} network needs no rules from KVM Edge.\n"
            "# Loading this file with nft -f removes KVM Edge's table if it exists.\n"
            "add table ip kvmwebui\n"
            "delete table ip kvmwebui\n"
        )
    routed = network["type"] == "routed"
    wan, bridge = network["wanInterface"], network["bridge"]
    subnet, ingress = network["subnet"], network["ingressAddress"]
    guests = {guest["id"]: guest["ip"] for guest in data["guests"]}
    # Hairpin NAT: VMs and the host itself use the same address and port as
    # everyone else, including the public address when a router forwards to
    # this host and doesn't send its LAN's own traffic back in.
    public = network["publicAddress"]
    own = f"{{ {ingress}, {public} }}" if public and public != ingress else ingress
    incoming, hairpin, local, allowed = [], [], [], []
    for rule in data["forwards"]:
        protocol, external, target = rule["protocol"], rule["externalPort"], rule["targetPort"]
        ip = guests[rule["guestId"]]
        incoming.append(
            f'    iifname "{wan}" ip daddr {ingress} {protocol} dport {external} counter dnat to {ip}:{target}\n'
        )
        hairpin.append(
            f'    iifname "{bridge}" ip daddr {own} {protocol} dport {external} counter dnat to {ip}:{target}\n'
        )
        local.append(f'    ip daddr {own} {protocol} dport {external} counter dnat to {ip}:{target}\n')
        allowed.append(
            f'    iifname "{wan}" oifname "{bridge}" ip daddr {ip} {protocol} dport {target} '
            f'ct status dnat ct original ip daddr {ingress} ct original proto-dst {external} counter accept\n'
        )
    if public and public != ingress and (data["routes"] or data["access"]["mode"] == "hostname"):
        # Websites at the public address are served by Caddy on this host.
        web = f"ip daddr {public} meta l4proto {{ tcp, udp }} th dport {{ 80, 443 }} counter dnat to {ingress}\n"
        hairpin.append(f'    iifname "{bridge}" {web}')
        local.append(f"    {web}")
    # A VM reaching another VM (or itself) through a port forward: the reply
    # must come back through the host, so the host stands in as the sender.
    hairpins = bool(data["forwards"])
    output = ("  chain output {\n"
              "    type nat hook output priority dstnat; policy accept;\n"
              + "".join(local)
              + "  }\n") if local else ""
    looped = f'    iifname "{bridge}" oifname "{bridge}" ct status dnat counter masquerade\n' if hairpins else ""

    if routed:
        # Guests keep their own addresses, so nothing going out is masqueraded. Outside
        # hosts reach them directly once the upstream router sends the subnet here.
        inbound = (f'    iifname "{wan}" oifname "{bridge}" ip daddr {subnet} counter accept\n'
                   if network["inbound"] == "open" else "")
        masquerade = looped
    else:
        inbound = ""
        masquerade = f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} counter masquerade\n' + looped
    postrouting = ("  chain postrouting {\n"
                   "    type nat hook postrouting priority srcnat; policy accept;\n"
                   + masquerade
                   + "  }\n") if masquerade else ""
    return (
        "# Replace only the table owned by KVM Edge. Load with nft -f.\n"
        "add table ip kvmwebui\n"
        "delete table ip kvmwebui\n"
        "table ip kvmwebui {\n"
        "  chain prerouting {\n"
        "    type nat hook prerouting priority dstnat; policy accept;\n"
        + "".join(incoming)
        + "".join(hairpin)
        + "  }\n"
        + output
        + "  chain forward {\n"
        "    type filter hook forward priority filter; policy accept;\n"
        f'    iifname "{bridge}" ip saddr != {subnet} counter drop\n'
        f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} ct state {{ new, established, related }} counter accept\n'
        f'    iifname "{wan}" oifname "{bridge}" ip daddr {subnet} ct state {{ established, related }} counter accept\n'
        + inbound
        + "".join(allowed)
        # Between VMs on the bridge. Usually switched without reaching this chain,
        # but with br_netfilter loaded (Docker loads it) it passes through here too.
        + f'    iifname "{bridge}" oifname "{bridge}" counter accept\n'
        + f'    iifname "{bridge}" counter drop\n'
        f'    oifname "{bridge}" counter drop\n'
        "  }\n"
        + postrouting
        + "}\n"
    )


def caddyfile(data, ui_port=DEFAULT_UI_PORT):
    """Site blocks only, with no global options, so the same text works as a whole
    Caddyfile or as a file imported next to other sites in an existing one."""
    header = "# Websites managed by KVM Edge. Changes here are overwritten.\n"
    access = data["access"]
    if not data["routes"] and access["mode"] == "off":
        return header + "# No websites configured.\n"
    guests = {guest["id"]: guest["ip"] for guest in data["guests"]}
    blocks = [header]
    for route in data["routes"]:
        blocks.append(website(route, guests[route["guestId"]]))
    if access["mode"] != "off":
        # KVM Edge's own UI. It still only listens on localhost, and requires sign-in
        # for every request that arrives this way.
        if access["mode"] == "hostname":
            site, tls = access["hostname"], ""
        else:
            site, tls = f"https://{access['address']}:{access['port']}", "\ttls internal\n"
        blocks.append(f"# Remote access to KVM Edge, with sign-in.\n{site} {{\n{tls}"
                      f"\treverse_proxy 127.0.0.1:{ui_port}\n}}\n")
    return "\n".join(blocks)


def website(route, ip):
    domain, port = route["domain"], route["targetPort"]
    lines = [f"{domain} {{"]
    auth = route["basicAuth"]
    if auth:
        # "basicauth" rather than "basic_auth": Debian's Caddy 2.6 only knows the
        # older name, and newer versions still accept it.
        lines += ["\tbasicauth {", f"\t\t{auth['username']} {auth['passwordHash']}", "\t}"]
    if route["upstreamHttps"]:
        # The VM's own certificate is usually self-signed. The connection stays on
        # this host's network, so encrypting it without checking the certificate is
        # still no weaker than the plain HTTP used otherwise.
        lines += [f"\treverse_proxy https://{ip}:{port} {{", "\t\ttransport http {",
                  "\t\t\ttls_insecure_skip_verify", f"\t\t\ttls_server_name {domain}", "\t\t}", "\t}"]
    else:
        lines.append(f"\treverse_proxy {ip}:{port}")
    block = "\n".join(lines) + "\n}\n"
    alias = www_alias(domain) if route["redirectWww"] else None
    if alias:
        block += f"\n{alias} {{\n\tredir https://{domain}{{uri}} permanent\n}}\n"
    return block


def render(data, name, ui_port=DEFAULT_UI_PORT):
    validate(data)
    if name == "Caddyfile":
        return caddyfile(data, ui_port)
    return {"network.xml": libvirt_xml, "kvmwebui.nft": nftables}[name](data)
