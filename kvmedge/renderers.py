"""Render validated desired state into libvirt, nftables, and Caddy configuration."""

import ipaddress
from xml.etree import ElementTree as ET

from .firewall import COMMENT, addresses, host_table, rule_versions, traffic
from .origincerts import CLOUDFLARE_RANGES, paths as origin_paths
from .model import HOST_ADDRESS, HOST_TARGET, dhcp6_range, internal_dns, ipv6_gateway, network_uuid, validate, www_alias


DEFAULT_UI_PORT = 8080
FIREWALL, PROXY = "kvmwebui.nft", "Caddyfile"


def artifacts(data):
    """The files a configuration renders to: one libvirt definition per network
    (network names never contain a dot), the firewall table, and Caddy's sites."""
    return [f"{network['name']}.xml" for network in data["networks"]] + [FIREWALL, PROXY]


def libvirt_xml(data, network):
    kind = network["type"]
    root = ET.Element("network")
    ET.SubElement(root, "name").text = network["name"]
    # libvirt matches redefinitions to the existing network UUID.
    ET.SubElement(root, "uuid").text = str(network_uuid(network["name"]))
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
            hosts, txt = internal_dns(data, network)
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
        guests = [guest for guest in data["guests"] if guest["networkId"] == network["id"]]
        if guests:
            dhcp = ET.SubElement(ip, "dhcp")
            for guest in guests:
                ET.SubElement(dhcp, "host", mac=guest["mac"], name=guest["name"], ip=guest["ip"])
        if network.get("subnet6") and kind in ("nat", "routed"):
            # The host advertises the subnet and hands out addresses with DHCPv6. libvirt's
            # IPv6 reservations go by hostname, the name the VM sends when it asks.
            ip6 = ET.SubElement(root, "ip", family="ipv6", address=ipv6_gateway(network["subnet6"]), prefix="64")
            dhcp6 = ET.SubElement(ip6, "dhcp")
            first, last = dhcp6_range(network["subnet6"])
            ET.SubElement(dhcp6, "range", start=first, end=last)
            for guest in guests:
                if guest.get("ip6"):
                    ET.SubElement(dhcp6, "host", name=guest["name"], ip=guest["ip6"])
    ET.indent(root)
    return ET.tostring(root, encoding="unicode") + "\n"


def firewalled(data):
    """The networks KVM Edge's firewall table handles: NAT and routed. libvirt
    itself confines isolated networks, and bridged ones are the LAN's business."""
    return [network for network in data["networks"] if network["type"] in ("nat", "routed")]


def nftables(data):
    """The whole firewall file: VM traffic, then the host's own ports."""
    return network_table(data) + network6_table(data) + host_table(data)


def network_table(data):
    # Every rule counts its packets, so `nft list table ip kvmwebui` shows where traffic stops.
    networks = firewalled(data)
    if not networks:
        return (
            "# None of KVM Edge's networks needs rules: isolated and bridged networks have none.\n"
            "# Loading this file with nft -f removes KVM Edge's table if it exists.\n"
            "add table ip kvmwebui\n"
            "delete table ip kvmwebui\n"
        )
    wan, ingress = data["network"]["wanInterface"], data["network"]["ingressAddress"]
    bridges = {network["id"]: network["bridge"] for network in networks}
    guests = {guest["id"]: guest for guest in data["guests"]}
    # Hairpin NAT: VMs and the host itself use the same address and port as
    # everyone else, including the public address when a router forwards to
    # this host and doesn't send its LAN's own traffic back in.
    public = data["network"]["publicAddress"]
    own = f"{{ {ingress}, {public} }}" if public and public != ingress else ingress
    every = " ".join(f'"{bridge}",' for bridge in bridges.values()).rstrip(",")
    all_bridges = f"{{ {every} }}" if len(bridges) > 1 else every
    incoming, hairpin, local, allowed = [], [], [], []
    for rule in data["forwards"]:
        guest = guests[rule["guestId"]]
        bridge = bridges.get(guest["networkId"])
        if bridge is None:
            continue  # Validation keeps forwards to NAT and routed networks.
        protocol, external, target, ip = rule["protocol"], rule["externalPort"], rule["targetPort"], guest["ip"]
        # Only the listed sources get through; from anywhere else the port isn't forwarded.
        incoming.append(
            f'    iifname "{wan}" {addresses("saddr", rule["from"])}ip daddr {ingress} {protocol} dport {external} '
            f'counter dnat to {ip}:{target} comment "{COMMENT}{rule["id"]}"\n'
        )
        hairpin.append(
            f'    iifname {all_bridges} ip daddr {own} {protocol} dport {external} counter dnat to {ip}:{target}\n'
        )
        local.append(f'    ip daddr {own} {protocol} dport {external} counter dnat to {ip}:{target}\n')
        allowed.append(
            f'    iifname "{wan}" oifname "{bridge}" ip daddr {ip} {protocol} dport {target} '
            f'ct status dnat ct original ip daddr {ingress} ct original proto-dst {external} counter accept\n'
        )
        others = [name for nid, name in bridges.items() if nid != guest["networkId"]]
        if others:
            # A VM on another network using this forward: the host routes it across.
            source = f'"{others[0]}"' if len(others) == 1 else "{ " + ", ".join(f'"{name}"' for name in others) + " }"
            allowed.append(
                f'    iifname {source} oifname "{bridge}" ip daddr {ip} {protocol} dport {target} '
                f'ct status dnat counter accept\n'
            )
    if public and public != ingress and (data["routes"] or data["access"]["mode"] == "hostname"):
        # Websites at the public address are served by Caddy on this host.
        web = f"ip daddr {public} meta l4proto {{ tcp, udp }} th dport {{ 80, 443 }} counter dnat to {ingress}\n"
        hairpin.append(f'    iifname {all_bridges} {web}')
        local.append(f"    {web}")
    output = ("  chain output {\n"
              "    type nat hook output priority dstnat; policy accept;\n"
              + "".join(local)
              + "  }\n") if local else ""

    forward, masquerade = [], []
    between = [rule for rule in data["networkRules"] if 4 in rule_versions(rule, data)]
    if between:
        # Replies to connections a rule below let through from one network to another.
        forward.append(f"    iifname {all_bridges} oifname {all_bridges} ct state {{ established, related }} counter accept\n")
    elif len(networks) > 1:
        # Replies to connections made through a port forward from another network.
        forward.append(f"    iifname {all_bridges} oifname {all_bridges} ct status dnat ct state {{ established, related }} "
                       "counter accept\n")
    for network in networks:
        bridge, subnet = network["bridge"], network["subnet"]
        forward.append(f'    iifname "{bridge}" ip saddr != {subnet} counter drop\n')
        forward += restriction_lines(data, network, 4, wan)
        forward += [
            f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} ct state {{ new, established, related }} counter accept\n',
            f'    iifname "{wan}" oifname "{bridge}" ip daddr {subnet} ct state {{ established, related }} counter accept\n',
        ]
        if network["type"] == "routed":
            # Guests keep their own addresses, so nothing going out is masqueraded. Outside
            # hosts reach them directly once the upstream router sends the subnet here.
            if network["inbound"] == "open":
                forward.append(f'    iifname "{wan}" oifname "{bridge}" ip daddr {subnet} counter accept\n')
            forward += incoming_lines(data, network, 4, wan)
        else:
            masquerade.append(f'    iifname "{bridge}" oifname "{wan}" ip saddr {subnet} counter masquerade\n')
        if data["forwards"]:
            # A VM reaching another VM on its own network (or itself) through a port
            # forward: the reply must come back through the host, so the host stands
            # in as the sender.
            masquerade.append(f'    iifname "{bridge}" oifname "{bridge}" ct status dnat counter masquerade\n')
    forward += allowed
    forward += between_lines(data, 4)
    for network in networks:
        # Between VMs on the bridge. Usually switched without reaching this chain,
        # but with br_netfilter loaded (Docker loads it) it passes through here too.
        forward.append(f'    iifname "{network["bridge"]}" oifname "{network["bridge"]}" counter accept\n')
    # Anything else in or out of KVM Edge's bridges stops here, including traffic
    # between two of its networks.
    forward += [f"    iifname {all_bridges} counter drop\n", f"    oifname {all_bridges} counter drop\n"]
    postrouting = ("  chain postrouting {\n"
                   "    type nat hook postrouting priority srcnat; policy accept;\n"
                   + "".join(masquerade)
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
        + "".join(forward)
        + "  }\n"
        + postrouting
        + "}\n"
    )


def restriction_lines(data, network, version, wan):
    """Restricted VMs open only the connections their rules allow; replies to others still go out.
    They're matched by MAC address, so changing their own address doesn't get them past."""
    lines, bridge = [], network["bridge"]
    for guest in data["guests"]:
        if guest["networkId"] != network["id"] or guest["id"] not in data["firewall"]["restrictOutbound"]:
            continue
        for rule in data["vmRules"]:
            if rule["guestId"] == guest["id"] and rule["direction"] == "out" and version in rule_versions(rule, data):
                lines.append(f'    iifname "{bridge}" oifname "{wan}" ether saddr {guest["mac"]} '
                             f'{addresses("daddr", rule["addresses"], version)}{traffic(rule["protocol"], rule["ports"])}'
                             f'ct state new counter accept comment "{COMMENT}{rule["id"]}"\n')
        lines.append(f'    iifname "{bridge}" oifname "{wan}" ether saddr {guest["mac"]} ct state new '
                     f'counter drop comment "{COMMENT}out-{guest["id"]}"\n')
    return lines


def incoming_lines(data, network, version, wan):
    """Incoming rules: outside machines reaching one VM directly at its own address."""
    lines, key = [], "ip" if version == 4 else "ip6"
    guests = {guest["id"]: guest[key] for guest in data["guests"] if guest["networkId"] == network["id"]}
    for rule in data["vmRules"]:
        if rule["direction"] == "in" and rule["guestId"] in guests and version in rule_versions(rule, data):
            lines.append(f'    iifname "{wan}" oifname "{network["bridge"]}" {addresses("saddr", rule["addresses"], version)}'
                         f'{key} daddr {guests[rule["guestId"]]} {traffic(rule["protocol"], rule["ports"])}'
                         f'counter accept comment "{COMMENT}{rule["id"]}"\n')
    return lines


def between_lines(data, version):
    """New connections from VMs on one network to another, as rules allow."""
    lines, family = [], "ip" if version == 4 else "ip6"
    key = "subnet" if version == 4 else "subnet6"
    networks = {network["id"]: network for network in data["networks"]}
    for rule in data["networkRules"]:
        if version not in rule_versions(rule, data):
            continue
        source, target = networks[rule["fromNetworkId"]], networks[rule["toNetworkId"]]
        lines.append(f'    iifname "{source["bridge"]}" oifname "{target["bridge"]}" {family} saddr {source[key]} '
                     f'{family} daddr {target[key]} {traffic(rule["protocol"], rule["ports"])}ct state new '
                     f'counter accept comment "{COMMENT}{rule["id"]}"\n')
    return lines


def network6_table(data):
    """IPv6 for VMs: routed, never translated, so every VM has a public address and
    this table decides what may connect to it. A NAT network lets in only what rules
    allow; a routed network follows its setting for incoming connections."""
    networks = [network for network in firewalled(data) if network["subnet6"]]
    head = "add table ip6 kvmwebui6\ndelete table ip6 kvmwebui6\n"
    if not networks:
        return "# No network has an IPv6 subnet.\n" + head
    wan = data["network"]["wanInterface"]
    every = [network["bridge"] for network in firewalled(data)]
    all_bridges = f'"{every[0]}"' if len(every) == 1 else "{ " + ", ".join(f'"{name}"' for name in every) + " }"
    forward = []
    if between_lines(data, 6):
        forward.append(f"    iifname {all_bridges} oifname {all_bridges} ct state {{ established, related }} counter accept\n")
    for network in networks:
        bridge, subnet = network["bridge"], network["subnet6"]
        forward.append(f'    iifname "{bridge}" ip6 saddr != {subnet} counter drop\n')
        forward += restriction_lines(data, network, 6, wan)
        forward += [
            f'    iifname "{bridge}" oifname "{wan}" ip6 saddr {subnet} ct state {{ new, established, related }} counter accept\n',
            f'    iifname "{wan}" oifname "{bridge}" ip6 daddr {subnet} ct state {{ established, related }} counter accept\n',
            # Ping, and the error messages IPv6 needs, such as "packet too big".
            f'    iifname "{wan}" oifname "{bridge}" ip6 daddr {subnet} icmpv6 type {{ echo-request, destination-unreachable, '
            "packet-too-big, time-exceeded, parameter-problem } counter accept\n",
        ]
        if network["type"] == "routed" and network["inbound"] == "open":
            forward.append(f'    iifname "{wan}" oifname "{bridge}" ip6 daddr {subnet} counter accept\n')
        forward += incoming_lines(data, network, 6, wan)
    forward += between_lines(data, 6)
    for network in networks:
        forward.append(f'    iifname "{network["bridge"]}" oifname "{network["bridge"]}" counter accept\n')
    forward += [f"    iifname {all_bridges} counter drop\n", f"    oifname {all_bridges} counter drop\n"]
    return (
        "# IPv6 for VMs: their addresses are public, so this decides what reaches them.\n"
        + head
        + "table ip6 kvmwebui6 {\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy accept;\n"
        + "".join(forward)
        + "  }\n"
        "}\n"
    )


def caddyfile(data, ui_port=DEFAULT_UI_PORT):
    """Site blocks only, with no global options, so the same text works as a whole
    Caddyfile or as a file imported next to other sites in an existing one."""
    header = "# Websites managed by KVM Edge. Changes here are overwritten.\n"
    access = data["access"]
    if not data["routes"] and access["mode"] == "off":
        return header + "# No websites configured.\n"
    guests = {guest["id"]: guest["ip"] for guest in data["guests"]}
    guests[HOST_TARGET] = HOST_ADDRESS
    blocks = [header]
    sites = {}  # One site block per hostname, in the order they first appear.
    for route in data["routes"]:
        sites.setdefault(route["domain"], []).append(route)
    for routes in sites.values():
        blocks.append(website(routes, guests))
    if access["mode"] != "off":
        # KVM Edge's own UI. It still only listens on localhost, and requires sign-in
        # for every request that arrives this way.
        proxied = access["mode"] == "hostname" and access.get("cloudflareProxy", False)
        if access["mode"] == "hostname":
            site, tls = access["hostname"], origin_tls(access["hostname"]) if proxied else ""
        else:
            site, tls = f"https://{access['address']}:{access['port']}", "\ttls internal\n"
        allow = access["allowFrom"]
        # remote_ip is the address that connected, which a visitor can't fake with a header.
        # Behind Cloudflare's proxy that's always Cloudflare, so its ranges get through, and
        # KVM Edge checks the visitor's address Cloudflare passes on (CF-Connecting-IP).
        let_in = allow + ([str(network) for network in CLOUDFLARE_RANGES] if proxied and allow else [])
        limit = (f"\t@elsewhere not remote_ip {' '.join(let_in)}\n\trespond @elsewhere 403\n" if allow else "")
        note = " Only from the listed addresses." if allow else ""
        blocks.append(f"# Remote access to KVM Edge, with sign-in.{note}\n{site} {{\n{tls}{limit}"
                      f"\treverse_proxy 127.0.0.1:{ui_port}\n}}\n")
    return "\n".join(blocks)


def origin_tls(name):
    """Caddy's tls line for a hostname behind Cloudflare's proxy: its Cloudflare origin certificate."""
    certificate, key, _ = origin_paths(name)
    return f"\ttls {certificate} {key}\n"


def upstream(guests, guest_id, port, https):
    return f"{'https://' if https else ''}{guests[guest_id]}:{port}"


def proxy(route, guests, indent):
    """The reverse_proxy for one route: its upstreams, how requests are shared and checked, and headers.
    WebSocket connections need nothing more: Caddy's reverse_proxy passes the upgrade through."""
    https = route["upstreamHttps"]
    targets = [upstream(guests, route["guestId"], route["targetPort"], https)]
    targets += [upstream(guests, target["guestId"], target["targetPort"], https) for target in route.get("targets", [])]
    inner = []
    if len(targets) > 1:
        inner.append(f"lb_policy {route.get('lbPolicy', 'round_robin')}")
    if route.get("healthPath"):
        inner += [f"health_uri {route['healthPath']}", "health_interval 30s"]
    for header in route.get("headers", []):
        inner.append(f'header_{header["direction"]} {header["name"]} "{header["value"]}"')
    if https:
        # The VM's own certificate is usually self-signed. The connection stays on
        # this host's network, so encrypting it without checking the certificate is
        # still no weaker than the plain HTTP used otherwise.
        inner += ["transport http {", "\ttls_insecure_skip_verify", f"\ttls_server_name {route['domain']}", "}"]
    pad = "\t" * indent
    if not inner:
        return [f"{pad}reverse_proxy {' '.join(targets)}"]
    return [f"{pad}reverse_proxy {' '.join(targets)} {{", *(f"{pad}\t{line}" for line in inner), f"{pad}}}"]


def guarded(route, guests, indent):
    """A route's password, if it has one, and its proxy."""
    pad = "\t" * indent
    lines = []
    auth = route["basicAuth"]
    if auth:
        # "basicauth" rather than "basic_auth": Debian's Caddy 2.6 only knows the
        # older name, and newer versions still accept it.
        lines += [f"{pad}basicauth {{", f"{pad}\t{auth['username']} {auth['passwordHash']}", f"{pad}}}"]
    return lines + proxy(route, guests, indent)


def website(routes, guests):
    """One hostname's site block. Routes for parts of the site (by path) go first, longest path first;
    without a route for the rest, the rest of the site answers 404."""
    first = routes[0]
    domain = first["domain"]
    lines = [f"{domain} {{"]
    if first.get("cloudflareProxy"):
        lines.append(origin_tls(domain).rstrip("\n"))
    whole = [route for route in routes if not route.get("path")]
    parts = sorted((route for route in routes if route.get("path")), key=lambda route: -len(route["path"]))
    if not parts:
        lines += guarded(whole[0], guests, 1)
    else:
        for number, route in enumerate(parts, 1):
            path = route["path"].rstrip("/")
            # Both /api and everything under /api/, but not /apis. (handle_path takes no named matcher.)
            lines += [f"\t@part{number} path {path} {path}/*", f"\thandle @part{number} {{"]
            if route.get("stripPath"):
                lines.append(f"\t\turi strip_prefix {path}")
            lines += guarded(route, guests, 2) + ["\t}"]
        lines += ["\thandle {"] + (guarded(whole[0], guests, 2) if whole else ['\t\trespond "Not found" 404']) + ["\t}"]
    block = "\n".join(lines) + "\n}\n"
    alias = www_alias(domain) if first["redirectWww"] else None
    if alias:
        tls = origin_tls(domain) if first.get("cloudflareProxy") else ""  # The certificate covers both names.
        block += f"\n{alias} {{\n{tls}\tredir https://{domain}{{uri}} permanent\n}}\n"
    return block


def render(data, name, ui_port=DEFAULT_UI_PORT):
    """One of the files artifacts() lists, from a configuration checked first."""
    validate(data)
    if name == PROXY:
        return caddyfile(data, ui_port)
    if name == FIREWALL:
        return nftables(data)
    network = next((item for item in data["networks"] if f"{item['name']}.xml" == name), None)
    if network is None:
        raise KeyError(name)
    return libvirt_xml(data, network)
