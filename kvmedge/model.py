"""Desired network state: defaults, upgrades, validation, and change summaries.

Validation reports every problem it can find, each tied to the record and field
that caused it, so the UI can point at the exact input that needs attention.
"""

import ipaddress
import re
from copy import deepcopy
import uuid


NETWORK_TYPES = ("nat", "isolated", "routed", "bridged")
TYPE_LABELS = {"nat": "NAT", "isolated": "isolated", "routed": "routed", "bridged": "bridged to the LAN"}
# Which unsolicited incoming connections a routed network lets through to its VMs.
INBOUND = ("open", "closed")
INBOUND_LABELS = {"open": "allowed", "closed": "only replies and port forwards"}
# Where outside traffic arrives: one interface and address for the whole host,
# shared by every network.
INGRESS_DEFAULTS = {
    "wanInterface": "eth0",
    "ingressAddress": "",
    "publicAddress": "",
    # This host's public IPv6 address, for websites' AAAA records. Empty for none: IPv6 visitors use IPv4.
    "publicAddress6": "",
    # Behind a home router the ingress address is private. KVM Edge then looks up
    # the router's public address itself and keeps publicAddress current.
    "publicAddressAuto": True,
    # Ask the router to forward ports to this host with UPnP. Off unless chosen.
    "upnp": False,
}
NETWORK_DEFAULTS = {
    "type": "nat",
    "inbound": "open",
    "name": "kvm-edge",
    "bridge": "virbr-kvm",
    "subnet": "192.168.120.0/24",
    "gateway": "192.168.120.1",
    # VMs find each other as <name>.<domain> through libvirt's DNS server. New
    # networks get one; older configurations are upgraded with none, so their
    # network isn't restarted.
    "domain": "internal",
    # An IPv6 /64 the provider routes to this host, for NAT and routed networks; empty for none.
    # VMs get public addresses from it: IPv6 has no NAT here, so the firewall decides what reaches them.
    "subnet6": "",
    # libvirt's DNS server also answers websites' hostnames with this host's address on the network,
    # so VMs reach them directly instead of through the public address.
    "websiteNames": False,
}
MAX_NETWORKS = 16
# In each IPv6 subnet the host is ::1, and DHCPv6 hands out ::8000 to ::ffff to VMs without a
# reservation. Reserved addresses go below, such as ::10 for the VM at 192.168.120.10.
DHCP6_FIRST, DHCP6_LAST = 0x8000, 0xFFFF


def ipv6_gateway(subnet6):
    return str(ipaddress.IPv6Network(subnet6)[1])


def dhcp6_range(subnet6):
    network = ipaddress.IPv6Network(subnet6)
    return str(network[DHCP6_FIRST]), str(network[DHCP6_LAST])


def network_uuid(name):
    """The UUID KVM Edge gives the libvirt network with this name. libvirt matches
    redefinitions by it, and it tells KVM Edge's networks apart from others."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"urn:kvmwebui:network:{name}")


def default_network(name="kvm-edge", **values):
    """A network record. Its ID comes from its first name, so upgrading the same
    older configuration twice gives the same ID."""
    return {"id": network_uuid(name).hex, **NETWORK_DEFAULTS, "name": name, **values}


# Remote access to KVM Edge itself, served by Caddy: off, a public hostname with a
# certificate from Let's Encrypt, or a LAN address with Caddy's own certificate.
# allowFrom limits it to some IPv4 addresses and subnets; empty allows any.
# cloudflareProxy: the hostname goes through Cloudflare's proxy, so it gets a
# Cloudflare origin certificate, and visitors' addresses come from Cloudflare.
ACCESS_MODES = ("off", "hostname", "address")
ACCESS_DEFAULTS = {"mode": "off", "hostname": "", "address": "", "port": 8443, "allowFrom": [],
                   "cloudflareProxy": False,
                   # How long a session that signed in remotely lasts: idle, then at most. The SSH tunnel
                   # keeps the longer defaults. viewOnly refuses every change made through remote access.
                   "idleMinutes": 720, "maxHours": 168, "viewOnly": False}
IDLE_MINUTES, MAX_HOURS = (5, 720), (1, 168)
MAX_ALLOW_FROM = 32
# The host's own firewall: off until turned on, then only what rules allow gets in.
# VMs listed in restrictOutbound may only open the outgoing connections their rules allow.
FIREWALL_DEFAULTS = {"hostInput": False, "restrictOutbound": [], "logDrops": False}
HOST_RULE_PROTOCOLS = ("tcp", "udp", "both")
# Rules for VM traffic can also match every protocol, with no ports.
VM_RULE_PROTOCOLS = ("any", "tcp", "udp", "both")
VM_RULE_DIRECTIONS = ("in", "out")
MAX_HOST_RULES = 64
MAX_VM_RULES = 256
MAX_RULE_SOURCES = 32
DEFAULT_STATE = {
    "network": INGRESS_DEFAULTS,
    "networks": [default_network()],
    "access": ACCESS_DEFAULTS,
    "firewall": FIREWALL_DEFAULTS,
    "guests": [],
    "forwards": [],
    "routes": [],
    "dnsRecords": [],
    "hostRules": [],
    "vmRules": [],
    "networkRules": [],
}
SECTIONS = ("networks", "guests", "forwards", "routes", "dnsRecords", "hostRules", "vmRules", "networkRules")
TOP_LEVEL = ("network", "access", "firewall", *SECTIONS)
RECORD_FIELDS = {
    "networks": ("id", *NETWORK_DEFAULTS),
    # ip6 is reserved by hostname: libvirt's DHCPv6 can't match a VM by its MAC address.
    "guests": ("id", "networkId", "name", "mac", "ip", "ip6"),
    "forwards": ("id", "guestId", "protocol", "externalPort", "targetPort", "from"),
    "routes": ("id", "guestId", "domain", "targetPort", "upstreamHttps", "redirectWww", "basicAuth", "cloudflareProxy",
               "path", "stripPath", "targets", "lbPolicy", "healthPath", "headers", "container"),
    "dnsRecords": ("id", "networkId", "type", "name", "value"),
    "hostRules": ("id", "name", "protocol", "ports", "from"),
    # Incoming (from outside, to a VM on a routed network) or outgoing (from a VM).
    "vmRules": ("id", "name", "guestId", "direction", "protocol", "ports", "addresses"),
    # New connections from VMs on one of KVM Edge's networks to another.
    "networkRules": ("id", "name", "fromNetworkId", "toNetworkId", "protocol", "ports"),
}
# Extra names libvirt's DNS server answers inside the network. An alias answers
# with the address of a VM or A record, so it follows that address as it changes.
RECORD_TYPES = ("A", "alias", "TXT")
# Per-website options, added after routes first existed.
ROUTE_DEFAULTS = {"upstreamHttps": False, "redirectWww": False, "basicAuth": None, "cloudflareProxy": False,
                  # Phase 17e: part of a site by path, more upstreams, headers, and a container as the target.
                  "path": "", "stripPath": False, "targets": [], "lbPolicy": "round_robin", "healthPath": "",
                  "headers": [], "container": None}
LB_POLICIES = ("round_robin", "least_conn", "ip_hash", "first", "random")
MAX_TARGETS = 8
MAX_HEADERS = 16
URL_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()+,;=:@%/-]{0,200}")
HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
# A header's value: no quotes, backslashes or control characters; braces only around a Caddy placeholder.
HEADER_VALUE = re.compile(r'(?:[^"\\\x00-\x1f\x7f{}]|\{[A-Za-z0-9_.>-]{1,64}\})*')
CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
MAX_RECORDS = 512

PRIVATE_SUBNETS = tuple(map(ipaddress.IPv4Network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
)))
NETWORK_NAME = r"[A-Za-z][A-Za-z0-9_-]{0,62}"
INTERFACE = r"[A-Za-z][A-Za-z0-9_.-]{0,14}"
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = rf"(?=.{{1,253}}$)(?:{DNS_LABEL}\.)+{DNS_LABEL}"
LOCAL_DOMAIN = rf"(?=.{{1,200}}$)(?:{DNS_LABEL}\.)*{DNS_LABEL}"
RECORD_NAME = rf"(?:{DNS_LABEL}\.)*{DNS_LABEL}"
TXT_NAME = rf"(?:_?{DNS_LABEL}\.)*_?{DNS_LABEL}"  # Such as _dmarc or _acme-challenge.
# dnsmasq splits TXT text at commas, and libvirt doesn't quote it.
TXT_VALUE = r"[ !#-+\--\[\]-~]{1,255}"
ID = r"[0-9a-f]{32}"
# A website's target that isn't a VM: a service on this host's loopback, such as a container
# published on 127.0.0.1. Entry IDs are hex, so it can't be a VM's.
HOST_TARGET = "host"
HOST_ADDRESS = "127.0.0.1"
# A website's password protection: Caddy's basicauth, which takes a bcrypt hash.
SITE_USER = r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}"
BCRYPT_HASH = r"\$2[aby]\$(?:0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}"
SITE_PASSWORD_MIN, SITE_PASSWORD_MAX = 8, 72  # bcrypt ignores everything past 72 bytes.
# Stands in for a hash while a draft is only being checked; never saved.
UNHASHED = "$2a$14$" + "." * 53


class InvalidConfig(ValueError):
    """Raised with one or more problems; each is {section, id, field, message}."""

    def __init__(self, message, section=None, record_id=None, field=None, errors=None):
        self.errors = errors or [problem(message, section, record_id, field)]
        super().__init__(self.errors[0]["message"])


def problem(message, section=None, record_id=None, field=None):
    return {"section": section, "id": record_id, "field": field, "message": message}


def fields(value, *names, section=None, record_id=None):
    if not isinstance(value, dict) or value.keys() != set(names):
        raise InvalidConfig(f"Expected fields: {', '.join(names)}.", section, record_id)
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


def address6(value):
    """A plain IPv6 address, without a zone or prefix."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", value, re.ASCII):
        raise InvalidConfig("Enter an IPv6 address, such as 2001:db8::10.")
    try:
        return ipaddress.IPv6Address(value)
    except ValueError as error:
        raise InvalidConfig("Enter an IPv6 address, such as 2001:db8::10.") from error


def port(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise InvalidConfig(f"{label} must be between 1 and 65535.")
    return value


def subnet_value(value, kind="nat"):
    bridged = kind == "bridged"
    example = "192.168.1.0/24" if bridged else "192.168.120.0/24"
    try:
        if not isinstance(value, str) or "/" not in value:
            raise ValueError
        subnet = ipaddress.IPv4Network(value)
        if str(subnet) != value:
            raise ValueError
    except ValueError as error:
        raise InvalidConfig(f"Enter a subnet in IPv4 CIDR notation, such as {example}.") from error
    first = subnet.network_address
    unicast = not (first.is_loopback or first.is_multicast or first.is_link_local
                   or first.is_reserved or first.is_unspecified)
    if bridged:
        # The LAN is whatever it is: often private, sometimes a provider's public block.
        if not 8 <= subnet.prefixlen <= 30 or not unicast:
            raise InvalidConfig("Enter the LAN's IPv4 subnet with a /8 to /30 prefix, such as 192.168.1.0/24.")
    elif kind == "routed":
        # Often a provider's extra public block, such as a /29 routed to this host.
        if not 16 <= subnet.prefixlen <= 30 or not unicast:
            raise InvalidConfig("Use a unicast IPv4 subnet with a /16 to /30 prefix, "
                                "such as 192.168.120.0/24 or a block your provider routes to this host.")
    elif not 16 <= subnet.prefixlen <= 30 or not any(subnet.subnet_of(block) for block in PRIVATE_SUBNETS):
        raise InvalidConfig("Use a private IPv4 subnet with a /16 to /30 prefix.")
    return subnet


def choice(value, options, label):
    if value not in options:
        raise InvalidConfig(f"Choose a {label}: {', '.join(options)}.")
    return value


def hostname(value):
    match(value, HOSTNAME, "public hostname")
    if value.split(".")[-1].isdigit():
        raise InvalidConfig("Use a DNS hostname for the domain route.")
    return value


class Problems:
    """Collects problems, recording where each one was found."""

    def __init__(self):
        self.items = []

    def add(self, message, section=None, record_id=None, field=None):
        self.items.append(problem(message, section, record_id, field))

    def check(self, location, check, *args):
        """Run a check; on failure record it at location and return None."""
        try:
            return check(*args)
        except InvalidConfig as error:
            for item in error.errors:
                self.add(item["message"], *location)
            return None

    def raise_if_any(self):
        if self.items:
            raise InvalidConfig(None, errors=self.items)


def upgrade(config):
    """Fill in fields added after a configuration was first saved."""
    if not isinstance(config, dict):
        return config
    config.setdefault("access", {**ACCESS_DEFAULTS, "allowFrom": []})
    if isinstance(config["access"], dict):
        config["access"].setdefault("allowFrom", [])
        config["access"].setdefault("cloudflareProxy", False)
    config.setdefault("dnsRecords", [])
    config.setdefault("firewall", {"hostInput": False})
    if isinstance(config["firewall"], dict):
        config["firewall"].setdefault("restrictOutbound", [])
        config["firewall"].setdefault("logDrops", False)
    for section in ("hostRules", "vmRules", "networkRules"):
        config.setdefault(section, [])
    for section, key in (("networks", "subnet6"), ("guests", "ip6")):
        if isinstance(config.get(section), list):
            for entry in config[section]:
                if isinstance(entry, dict):
                    entry.setdefault(key, "")
    if isinstance(config.get("forwards"), list):
        for rule in config["forwards"]:
            if isinstance(rule, dict):
                rule.setdefault("from", [])
    if isinstance(config.get("routes"), list):
        for route in config["routes"]:
            if isinstance(route, dict):
                for key, value in ROUTE_DEFAULTS.items():
                    route.setdefault(key, deepcopy(value))
    if "networks" not in config and isinstance(config.get("network"), dict):
        # Before Phase 5c there was one network, and its settings sat next to the ingress.
        old = config["network"]
        old.setdefault("publicAddress", "")
        old.setdefault("type", "nat")
        old.setdefault("inbound", "open")
        old.setdefault("domain", "")
        name = old.get("name") if isinstance(old.get("name"), str) else "kvm-edge"
        network = {"id": network_uuid(name).hex, **{key: old.get(key) for key in NETWORK_DEFAULTS}}
        config["networks"] = [network]
        config["network"] = {key: old[key] for key in INGRESS_DEFAULTS if key in old}
        for section in ("guests", "dnsRecords"):
            for entry in config.get(section) if isinstance(config.get(section), list) else []:
                if isinstance(entry, dict):
                    entry.setdefault("networkId", network["id"])
    ingress = config.get("network")
    if isinstance(ingress, dict):
        # An address someone typed stays theirs; an empty one is looked up from now on.
        ingress.setdefault("publicAddressAuto", ingress.get("publicAddress", "") == "")
        ingress.setdefault("upnp", False)
        ingress.setdefault("publicAddress6", "")
    for network in config.get("networks") if isinstance(config.get("networks"), list) else []:
        if isinstance(network, dict):
            network.setdefault("websiteNames", False)
    if isinstance(config.get("access"), dict):
        for key in ("idleMinutes", "maxHours", "viewOnly"):
            config["access"].setdefault(key, ACCESS_DEFAULTS[key])
    return config


def www_alias(domain):
    """The other name a website can redirect from: example.com and www.example.com
    each redirect from the other. None when there's no such name."""
    alias = domain[4:] if domain.startswith("www.") else f"www.{domain}"
    if "." not in alias or not re.fullmatch(HOSTNAME, alias, re.ASCII):
        return None
    return alias


def check_site_password(password):
    if not isinstance(password, str) or len(password.encode()) < SITE_PASSWORD_MIN:
        raise InvalidConfig(f"Use at least {SITE_PASSWORD_MIN} characters.")
    if len(password.encode()) > SITE_PASSWORD_MAX:
        raise InvalidConfig(f"Use at most {SITE_PASSWORD_MAX} bytes; longer passwords aren't fully checked.")
    if any(ord(character) < 32 or ord(character) == 127 for character in password):
        raise InvalidConfig("Passwords can't contain control characters such as line breaks.")
    return password


def new_site_passwords(config):
    """Each website whose draft carries a newly typed password, as (route, basicAuth)."""
    routes = config.get("routes") if isinstance(config, dict) else None
    found = []
    for route in routes if isinstance(routes, list) else []:
        auth = route.get("basicAuth") if isinstance(route, dict) else None
        if isinstance(auth, dict) and "password" in auth:
            found.append((route, auth))
    return found


def take_site_passwords(config, hasher=None):
    """Replace each newly typed website password with its hash, so no saved revision
    ever holds a password. Without a hasher, only check them. Returns problems."""
    problems = Problems()
    for route, auth in new_site_passwords(config):
        password = auth.pop("password")
        location = ("routes", route.get("id") if isinstance(route.get("id"), str) else None, "basicAuthPassword")
        auth["passwordHash"] = UNHASHED
        if problems.check(location, check_site_password, password) is not None and hasher:
            hashed = problems.check(location, hasher, password)
            if hashed:
                auth["passwordHash"] = hashed
    return problems.items


def records(data, section):
    value = data[section]
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise InvalidConfig(f"Expected a list of up to {MAX_RECORDS} entries.", section)
    for entry in value:
        record_id = entry.get("id") if isinstance(entry, dict) else None
        fields(entry, *RECORD_FIELDS[section], section=section,
               record_id=record_id if isinstance(record_id, str) else None)
    return value


def validate(data):
    """Return data unchanged, or raise InvalidConfig listing every problem."""
    fields(data, *TOP_LEVEL)
    ingress_settings = fields(data["network"], *INGRESS_DEFAULTS, section="network")
    access = fields(data["access"], *ACCESS_DEFAULTS, section="access")
    firewall = fields(data["firewall"], *FIREWALL_DEFAULTS, section="firewall")
    for section in SECTIONS:
        records(data, section)
    if len(data["networks"]) > MAX_NETWORKS:
        raise InvalidConfig(f"KVM Edge manages up to {MAX_NETWORKS} networks.", "networks")

    problems = Problems()
    at = lambda field: ("network", None, field)  # noqa: E731
    wan = problems.check(at("wanInterface"), match, ingress_settings["wanInterface"], INTERFACE, "ingress interface")
    if wan == "lo":
        problems.add("Choose a non-loopback interface.", *at("wanInterface"))
    ingress = None
    if ingress_settings["ingressAddress"] != "":
        ingress = problems.check(at("ingressAddress"), address, ingress_settings["ingressAddress"],
                                 "ingress IPv4 address")
        if ingress and (ingress.is_unspecified or ingress.is_loopback or ingress.is_multicast
                        or ingress.is_link_local or ingress.is_reserved):
            problems.add("Use an address that this host owns.", *at("ingressAddress"))
            ingress = None
    if (data["forwards"] or data["routes"]) and ingress_settings["ingressAddress"] == "":
        problems.add("Set the ingress IPv4 address in Network settings before adding traffic rules.",
                     *at("ingressAddress"))
    if ingress_settings["publicAddress"] != "":
        public = problems.check(at("publicAddress"), address, ingress_settings["publicAddress"], "public IPv4 address")
        if public and not public.is_global:
            problems.add("Enter the internet-facing public IPv4 address, or leave this empty.",
                         *at("publicAddress"))
    if ingress_settings["publicAddress6"] != "":
        public6 = problems.check(at("publicAddress6"), address6, ingress_settings["publicAddress6"])
        if public6 and not public6.is_global:
            problems.add("Enter this host's public IPv6 address, such as 2001:db8::10, or leave this empty.",
                         *at("publicAddress6"))
    for name in ("publicAddressAuto", "upnp"):
        if type(ingress_settings[name]) is not bool:
            problems.add("Choose on or off.", *at(name))

    # Values that must be unique: value -> ids of every record using it.
    claims = {}

    def claim(kind, value, location):
        claims.setdefault((kind, value), []).append(location)

    ids = set()

    def record_id(section, entry):
        value = problems.check((section, None, "id"), match, entry["id"], ID, "entry ID")
        if value and value in ids:
            problems.add("Duplicate entry ID.", section, value, "id")
        ids.add(value)
        return value

    if not data["networks"]:
        problems.add("Add a network for your VMs.", "networks")
    guests_by_id = {guest["id"]: guest for guest in data["guests"] if isinstance(guest.get("id"), str)}
    networks = {}  # id -> what later checks need to know about each network
    for network in data["networks"]:
        nid = record_id("networks", network)
        networks[nid] = validate_network(network, nid, data, wan, ingress, guests_by_id, claim, problems)
    subnets = [(nid, info["subnet"]) for nid, info in networks.items() if info["subnet"]]
    for index, (nid, subnet) in enumerate(subnets):
        for other, other_subnet in subnets[:index] + subnets[index + 1:]:
            if subnet.overlaps(other_subnet):
                problems.add(f"Overlaps network {networks[other]['name']} ({other_subnet}). Each network needs "
                             "its own addresses.", "networks", nid, "subnet")
                break
    if ingress and any(info["subnet"] and ingress in info["subnet"] and info["kind"] != "bridged"
                       for info in networks.values()):
        problems.add("Use an ingress address outside the guest subnets that the Debian host owns.",
                     *at("ingressAddress"))

    for guest in data["guests"]:
        gid = record_id("guests", guest)
        where = lambda field: ("guests", gid, field)  # noqa: E731
        info = networks.get(guest["networkId"]) if isinstance(guest["networkId"], str) else None
        if info is None:
            problems.add("Choose a network for this VM.", *where("networkId"))
        name = problems.check(where("name"), match, guest["name"], DNS_LABEL, "guest hostname")
        mac = problems.check(where("mac"), match, guest["mac"], MAC, "MAC address")
        if mac and (int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
            problems.add("Use a nonzero unicast MAC address.", *where("mac"))
            mac = None
        ip = problems.check(where("ip"), address, guest["ip"], "guest IPv4 address")
        subnet = info and info["subnet"]
        if ip and subnet and (ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address)):
            of = f" of {info['name']}" if len(networks) > 1 else ""
            problems.add(f"The address must be usable inside the {'LAN' if info['kind'] == 'bridged' else 'guest'} "
                         f"subnet{of} ({subnet}).", *where("ip"))
        elif ip and info and ip == info["gateway"]:
            problems.add("This IP address is the network gateway.", *where("ip"))
        elif ip and ip == ingress:
            problems.add("This is the host's own address.", *where("ip"))
        elif ip:
            claim("ip", ip, where("ip"))
        ip6 = validate_guest_ip6(guest["ip6"], info, where("ip6"), problems)
        if ip6:
            claim("ip6", ip6, where("ip6"))
        if name and info:
            # Names are per network: each network's DNS server answers its own.
            claim("name", (guest["networkId"], name), where("name"))
        if mac:
            claim("mac", mac, where("mac"))

    guests = {gid for gid in guests_by_id}
    for rule in data["forwards"]:
        fid = record_id("forwards", rule)
        where = lambda field: ("forwards", fid, field)  # noqa: E731
        if rule["guestId"] not in guests:
            problems.add("Every port forward must reference an existing guest.", *where("guestId"))
        protocol = problems.check(where("protocol"), match, rule["protocol"], r"tcp|udp", "protocol")
        external = problems.check(where("externalPort"), port, rule["externalPort"], "Ingress port")
        problems.check(where("targetPort"), port, rule["targetPort"], "Guest port")
        check_addresses(rule["from"], problems, where("from"), ipv4=True)
        if external in (80, 443) and (data["routes"] or access["mode"] == "hostname"):
            problems.add("Ports 80 and 443 are reserved for Caddy while websites or remote access by "
                         "hostname exist.", *where("externalPort"))
        elif protocol and external:
            claim("forward", (protocol, external), where("externalPort"))

    sites = {}  # domain -> its first route, whose site-wide settings the others must match.
    for route in data["routes"]:
        rid = record_id("routes", route)
        where = lambda field: ("routes", rid, field)  # noqa: E731
        if route["guestId"] not in guests and route["guestId"] != HOST_TARGET:
            problems.add("Every domain route must reference an existing guest, or this host.", *where("guestId"))
        domain = problems.check(where("domain"), hostname, route["domain"])
        problems.check(where("targetPort"), port, route["targetPort"], "Guest HTTP port")
        if route["guestId"] == HOST_TARGET and route["targetPort"] in (80, 443):
            # Caddy itself listens there, so a website would send visitors back to Caddy.
            problems.add("Caddy uses ports 80 and 443 on this host. Choose the port the service listens on.",
                         *where("targetPort"))
        path = validate_route_extras(route, guests, where, problems)
        if domain:
            claim("domain", f"{domain}{path or ''}", where("path" if path else "domain"))
            first = sites.setdefault(domain, route)
            for name, text in (("cloudflareProxy", "Cloudflare's proxy"), ("redirectWww", "the www redirect")):
                if first is not route and route[name] != first[name]:
                    problems.add(f"Routes for {domain} share its certificate and name: set {text} the same for each.",
                                 *where(name))
        for name in ("upstreamHttps", "redirectWww", "cloudflareProxy"):
            if type(route[name]) is not bool:
                problems.add("Choose on or off.", *where(name))
        if route["redirectWww"] is True and domain:
            alias = www_alias(domain)
            if alias:
                claim("domain", alias, where("redirectWww"))
            else:
                problems.add(f"There's no www name to redirect for {domain}.", *where("redirectWww"))
        validate_basic_auth(route["basicAuth"], where, problems)

    validate_records(data, networks, record_id, claim, problems)
    validate_access(access, data, problems)
    validate_host_rules(firewall, data, record_id, claim, problems)
    validate_vm_rules(firewall, data, record_id, claim, problems)

    # Names only need to be unique within a network, which is worth saying once there are several.
    here = " on this network" if len(networks) > 1 else ""
    duplicate = {
        "ip": "This IP address is already reserved.",
        "ip6": "This IPv6 address is already reserved.",
        "subnet6": "Another network already uses this IPv6 subnet.",
        "name": f"Another VM{here} already has this name.",
        "mac": "This MAC address already has a reservation.",
        "forward": "This ingress port and protocol already have a forward.",
        "domain": "This hostname already has a route.",
        "record": f"Another record{here} already has this name.",
        "txt": f"Another TXT record{here} already has this name.",
        "network": "Another network already has this name.",
        "host-rule": "Another rule already allows this.",
        "vm-rule": "Another rule already allows this.",
        "network-rule": "Another rule already allows this.",
        "bridge": "Another network already uses this bridge.",
        "local-domain": "Another network already uses this domain. Give each network its own, such as "
                        "lab.internal.",
    }
    for (kind, value), locations in claims.items():
        if len(locations) > 1:
            for location in locations:
                if location[2] == "redirectWww":
                    problems.add(f"{value} is already a website or redirect of its own.", *location)
                else:
                    problems.add(duplicate[kind], *location)

    problems.raise_if_any()
    return data


def validate_network(network, nid, data, wan, ingress, guests, claim, problems):
    """Check one network's own settings. Returns what the rest of validation needs."""
    at = lambda field: ("networks", nid, field)  # noqa: E731
    kind = problems.check(at("type"), choice, network["type"], NETWORK_TYPES, "network type")
    bridged = kind == "bridged"
    problems.check(at("inbound"), choice, network["inbound"], INBOUND, "setting for incoming connections")
    name = problems.check(at("name"), match, network["name"], NETWORK_NAME, "libvirt network name")
    bridge = problems.check(at("bridge"), match, network["bridge"], INTERFACE, "bridge interface")
    if bridge == "lo":
        problems.add("Choose a non-loopback interface.", *at("bridge"))
    # A bridged host usually receives outside traffic on the bridge itself.
    elif bridge and bridge == wan and not bridged:
        problems.add("The bridge and ingress interface must be different.", *at("bridge"))
    if name:
        claim("network", name, at("name"))
    if bridge:
        claim("bridge", bridge, at("bridge"))

    subnet = problems.check(at("subnet"), subnet_value, network["subnet"], kind)
    gateway = None
    if bridged:
        # The LAN's router is the guests' gateway; KVM Edge doesn't use this value.
        if not isinstance(network["gateway"], str):
            problems.add("Invalid gateway address.", *at("gateway"))
    else:
        gateway = problems.check(at("gateway"), address, network["gateway"], "gateway address")
        if subnet and gateway and (gateway not in subnet
                                   or gateway in (subnet.network_address, subnet.broadcast_address)):
            problems.add("The gateway must be a usable address inside the guest subnet.", *at("gateway"))
        if gateway and gateway == ingress:
            problems.add("This is the host's ingress address. Use an address of its own on this network.",
                         *at("gateway"))

    members = {gid for gid, guest in guests.items() if guest.get("networkId") == nid}
    forwards = [rule for rule in data["forwards"] if rule.get("guestId") in members]
    if forwards and kind in ("isolated", "bridged"):
        count = len(forwards)
        reason = ("VMs on an isolated network can't be reached from outside" if kind == "isolated"
                  else "VMs on a bridged network are on your LAN, so forward ports on your router instead")
        problems.add(f"Port forwards need a NAT or routed network: {reason}. Remove the {count} port "
                     f"forward{'s' if count != 1 else ''} to VMs on this network first, or choose NAT or routed.",
                     *at("type"))

    subnet6 = validate_subnet6(network["subnet6"], kind, at("subnet6"), problems)
    if subnet6:
        claim("subnet6", subnet6, at("subnet6"))
    domain = validate_domain(network, nid, data, claim, problems)
    records = [record for record in data["dnsRecords"] if record.get("networkId") == nid]
    if records and bridged:
        count = len(records)
        problems.add(f"DNS records need a NAT, routed, or isolated network: on a bridged network, your router "
                     f"answers DNS. Remove the {count} DNS record{'s' if count != 1 else ''} first, or choose "
                     "another network type.", *at("type"))
    elif records and network["domain"] == "":
        problems.add("Enter a domain for VM names, such as internal, before adding DNS records.", *at("domain"))
    if type(network["websiteNames"]) is not bool:
        problems.add("Choose on or off.", *at("websiteNames"))
    elif network["websiteNames"] and (bridged or network["domain"] == ""):
        problems.add("Only a NAT, routed or isolated network with a domain for VM names has a DNS server here to "
                     "answer for websites.", *at("websiteNames"))
    return {"kind": kind, "name": name or "this network", "subnet": subnet, "gateway": gateway, "domain": domain,
            "subnet6": subnet6}


def validate_subnet6(text, kind, where, problems):
    """A network's IPv6 subnet, or None when it has none or it's invalid."""
    if text == "":
        return None
    if not isinstance(text, str) or not re.fullmatch(r"[0-9A-Fa-f:]{2,39}/[0-9]{1,3}", text, re.ASCII):
        problems.add("Enter an IPv6 subnet, such as 2001:db8:1:2::/64.", *where)
        return None
    try:
        subnet = ipaddress.IPv6Network(text)
    except ValueError:
        try:
            loose = ipaddress.IPv6Network(text, strict=False)
        except ValueError:
            problems.add(f"{text} isn't an IPv6 subnet.", *where)
            return None
        problems.add(f"{text} isn't the start of a subnet. Use {loose}.", *where)
        return None
    if subnet.prefixlen != 64:
        problems.add("Use a /64: VMs need one to configure IPv6. If your provider routes a larger prefix, such "
                     "as a /56, give each network one /64 from it.", *where)
        return None
    if (subnet.is_multicast or subnet.is_link_local or subnet.is_loopback or subnet.is_unspecified
            or subnet.is_site_local or subnet.network_address.ipv4_mapped):
        problems.add("Use a global IPv6 subnet that your provider routes to this host.", *where)
        return None
    if kind not in ("nat", "routed"):
        problems.add("IPv6 subnets work on NAT and routed networks. On a bridged network your router hands out "
                     "IPv6 addresses.", *where)
        return None
    if str(subnet) != text:
        problems.add(f"Write it as {subnet}.", *where)
        return None
    return subnet


def validate_guest_ip6(text, info, where, problems):
    """A VM's reserved IPv6 address, or None."""
    if text == "":
        return None
    if not isinstance(text, str) or not re.fullmatch(r"[0-9A-Fa-f:]{2,39}", text, re.ASCII):
        problems.add("Enter an IPv6 address, such as 2001:db8:1:2::10, or leave this empty.", *where)
        return None
    try:
        ip6 = ipaddress.IPv6Address(text)
    except ValueError:
        problems.add(f"{text} isn't an IPv6 address.", *where)
        return None
    if info is None:
        return None
    subnet6 = info.get("subnet6")
    if subnet6 is None:
        problems.add(f"Network {info['name']} has no IPv6 subnet. Add one in Network settings, or leave this empty.",
                     *where)
        return None
    if ip6 not in subnet6:
        problems.add(f"Use an address in {info['name']}'s IPv6 subnet, {subnet6}.", *where)
        return None
    host = int(ip6) - int(subnet6.network_address)
    if host in (0, 1):
        problems.add("This address belongs to the network itself. Use another, such as ::10.", *where)
        return None
    if DHCP6_FIRST <= host <= DHCP6_LAST:
        problems.add("Addresses from ::8000 to ::ffff go to VMs without a reservation. Use a lower one, such as ::10.",
                     *where)
        return None
    if str(ip6) != text:
        problems.add(f"Write it as {ip6}.", *where)
        return None
    return ip6


def validate_basic_auth(auth, where, problems):
    if auth is None:
        return
    if not isinstance(auth, dict) or auth.keys() != {"username", "passwordHash"}:
        problems.add("Invalid password protection.", *where("basicAuth"))
        return
    if not isinstance(auth["username"], str) or not re.fullmatch(SITE_USER, auth["username"], re.ASCII):
        problems.add("Use letters, numbers, dots, hyphens, underscores, or @, starting with a letter or number.",
                     *where("basicAuthUser"))
    if not isinstance(auth["passwordHash"], str) or not re.fullmatch(BCRYPT_HASH, auth["passwordHash"], re.ASCII):
        problems.add("Enter a password.", *where("basicAuthPassword"))


def validate_domain(network, nid, data, claim, problems):
    """The domain VM names live under, or None when it's empty or invalid."""
    domain = network["domain"]
    if domain == "":
        return None
    where = ("networks", nid, "domain")
    if not isinstance(domain, str) or not re.fullmatch(LOCAL_DOMAIN, domain, re.ASCII) \
            or domain.split(".")[-1].isdigit():
        problems.add("Use lowercase letters, numbers, hyphens, and dots, such as internal or lab.internal.", *where)
        return None
    claim("local-domain", domain, where)
    # libvirt's DNS server answers everything under the domain itself, so VMs
    # couldn't look up a public name there.
    public = website_names(data) + ([data["access"]["hostname"]] if data["access"]["mode"] == "hostname" else [])
    clash = next((name for name in public if isinstance(name, str)
                  and (name == domain or name.endswith(f".{domain}"))), None)
    if clash:
        problems.add(f"VMs couldn't look up {clash} under this domain. Use a name that isn't on the internet, "
                     "such as internal.", *where)
    return domain


def validate_records(data, networks, record_id, claim, problems):
    here = " on this network" if len(networks) > 1 else ""
    names = {}  # network id -> VM names, then A record names too: what an alias can point to
    for guest in data["guests"]:
        if isinstance(guest.get("name"), str):
            names.setdefault(guest.get("networkId"), set()).add(guest["name"])
    vms = {nid: set(found) for nid, found in names.items()}
    aliases = []
    for record in data["dnsRecords"]:
        did = record_id("dnsRecords", record)
        where = lambda field: ("dnsRecords", did, field)  # noqa: E731
        nid = record["networkId"] if isinstance(record["networkId"], str) else None
        info = networks.get(nid)
        if info is None:
            problems.add("Choose a network for this record.", *where("networkId"))
        domain = info and info["domain"]
        kind = problems.check(where("type"), choice, record["type"], RECORD_TYPES, "record type")
        pattern = TXT_NAME if kind == "TXT" else RECORD_NAME
        name = record["name"]
        if not isinstance(name, str) or not re.fullmatch(pattern, name, re.ASCII):
            problems.add("Use lowercase letters, numbers, and hyphens, with dots between parts"
                         + (", and _ to start a part." if kind == "TXT" else "."), *where("name"))
            name = None
        elif domain and len(name) + 1 + len(domain) > 253:
            problems.add("This name is too long once the domain is added.", *where("name"))
        elif domain and name.endswith(f".{domain}"):
            problems.add(f"Leave out .{domain}; it's added for you.", *where("name"))
        value = record["value"]
        if kind == "A":
            ip = problems.check(where("value"), address, value, "IPv4 address")
            if ip and (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved):
                problems.add("Use an address a VM can connect to.", *where("value"))
        elif kind == "alias":
            if not isinstance(value, str) or not re.fullmatch(RECORD_NAME, value, re.ASCII):
                problems.add("Choose a VM or an A record.", *where("value"))
            else:
                aliases.append((nid, value, name, where))
        elif kind == "TXT":
            if not isinstance(value, str) or not re.fullmatch(TXT_VALUE, value, re.ASCII):
                problems.add("Use up to 255 characters of plain text, without commas or quotes.", *where("value"))
        if name and kind == "TXT":
            claim("txt", (nid, name), where("name"))
        elif name and kind:
            claim("record", (nid, name), where("name"))
            if name in vms.get(nid, ()):
                problems.add(f"A VM{here} already has this name.", *where("name"))
            if kind == "A":
                names.setdefault(nid, set()).add(name)
    for nid, target, name, where in aliases:
        if target == name:
            problems.add("An alias can't point to itself.", *where("value"))
        elif target not in names.get(nid, ()):
            problems.add(f"There's no VM or A record named {target}{here}.", *where("value"))


def internal_dns(data, network):
    """What a network's libvirt DNS server answers: ({address: [names]}, {name: text}).
    Empty when it has no domain, or when it's bridged, where the LAN's router
    answers DNS."""
    domain = network.get("domain", "")
    if not domain or network["type"] == "bridged":
        return {}, {}
    hosts, addresses, txt = {}, {}, {}

    def add(name, ip):
        hosts.setdefault(ip, []).append(f"{name}.{domain}")
        addresses.setdefault(name, []).append(ip)

    for guest in data["guests"]:
        if guest["networkId"] == network["id"]:
            add(guest["name"], guest["ip"])
            if guest.get("ip6") and network.get("subnet6"):
                add(guest["name"], guest["ip6"])
    records = [record for record in data.get("dnsRecords", []) if record["networkId"] == network["id"]]
    for record in records:
        if record["type"] == "A":
            add(record["name"], record["value"])
    for record in records:
        if record["type"] == "alias" and record["value"] in addresses:
            for ip in list(addresses[record["value"]]):
                add(record["name"], ip)
        elif record["type"] == "TXT":
            txt[f"{record['name']}.{domain}"] = record["value"]
    if network.get("websiteNames"):
        # Caddy on this host answers at its address on the network. Names behind Cloudflare's proxy
        # stay with public DNS: their origin certificate is only trusted by Cloudflare.
        here = [network["gateway"]] + ([ipv6_gateway(network["subnet6"])] if network.get("subnet6")
                                       and network["type"] in ("nat", "routed") else [])
        for name in local_website_names(data):
            for ip in here:
                hosts.setdefault(ip, []).append(name)
    return hosts, txt


def local_website_names(data):
    """Hostnames VMs can reach on this host directly: websites, and remote access by hostname,
    except those behind Cloudflare's proxy."""
    proxied = {route["domain"] for route in data["routes"] if route.get("cloudflareProxy")}
    names = [name for name in website_names(data)
             if name not in proxied and not any(name == www_alias(domain) for domain in proxied)]
    access = data["access"]
    if access["mode"] == "hostname" and not access.get("cloudflareProxy"):
        names.append(access["hostname"])
    return list(dict.fromkeys(names))


def website_names(data):
    """Every hostname KVM Edge's websites answer on, redirects included."""
    names = []
    for route in data["routes"]:
        names.append(route["domain"])
        alias = www_alias(route["domain"]) if route.get("redirectWww") else None
        if alias:
            names.append(alias)
    return list(dict.fromkeys(names))  # A hostname with routes for several paths, once.


def validate_route_extras(route, guests, where, problems):
    """A route's path, extra upstreams, health check, headers and container. Returns its path, or None."""
    path = route["path"]
    if path != "" and (not isinstance(path, str) or not URL_PATH.fullmatch(path) or "//" in path
                       or any(part in (".", "..") for part in path.split("/"))):
        problems.add("Enter a path such as /api, or leave it empty for the whole site.", *where("path"))
        path = None
    elif path == "/":
        problems.add("Leave the path empty for the whole site.", *where("path"))
        path = None
    path = (path or "").rstrip("/") or None
    if type(route["stripPath"]) is not bool:
        problems.add("Choose on or off.", *where("stripPath"))
    elif route["stripPath"] and not path:
        problems.add("Only a route for a path can strip it.", *where("stripPath"))
    targets = route["targets"]
    if not isinstance(targets, list) or len(targets) > MAX_TARGETS:
        problems.add(f"Add up to {MAX_TARGETS} more upstreams.", *where("targets"))
    else:
        seen = {(route["guestId"], route["targetPort"])}
        for target in targets:
            if not isinstance(target, dict) or set(target) != {"guestId", "targetPort"}:
                problems.add("Each upstream needs a VM (or this host) and a port.", *where("targets"))
                break
            if target["guestId"] not in guests and target["guestId"] != HOST_TARGET:
                problems.add("Every upstream must be an existing VM, or this host.", *where("targets"))
                break
            try:
                port(target["targetPort"], "Upstream port")
            except InvalidConfig as error:
                problems.add(str(error), *where("targets"))
                break
            if target["guestId"] == HOST_TARGET and target["targetPort"] in (80, 443):
                problems.add("Caddy uses ports 80 and 443 on this host. Choose the port the service listens on.",
                             *where("targets"))
                break
            if (target["guestId"], target["targetPort"]) in seen:
                problems.add("Each upstream once.", *where("targets"))
                break
            seen.add((target["guestId"], target["targetPort"]))
    if route["lbPolicy"] not in LB_POLICIES:
        problems.add(f"Choose how to share requests: {', '.join(LB_POLICIES)}.", *where("lbPolicy"))
    health = route["healthPath"]
    if health != "" and (not isinstance(health, str) or not URL_PATH.fullmatch(health) or ".." in health.split("/")):
        problems.add("Enter a path to check, such as /health, or leave it empty.", *where("healthPath"))
    headers = route["headers"]
    if not isinstance(headers, list) or len(headers) > MAX_HEADERS:
        problems.add(f"Set up to {MAX_HEADERS} headers.", *where("headers"))
    else:
        for header in headers:
            if not isinstance(header, dict) or set(header) != {"direction", "name", "value"} \
                    or header["direction"] not in ("up", "down"):
                problems.add("Each header is sent to the upstream (up) or to visitors (down), with a name and value.",
                             *where("headers"))
                break
            if not isinstance(header["name"], str) or not HEADER_NAME.fullmatch(header["name"]):
                problems.add("Name headers with letters, digits and hyphens, such as X-Forwarded-Prefix.", *where("headers"))
                break
            if not isinstance(header["value"], str) or len(header["value"]) > 256 \
                    or not HEADER_VALUE.fullmatch(header["value"]):
                problems.add("A header's value can't have quotes, backslashes or line breaks, and braces only around a "
                             "Caddy placeholder such as {remote_host}.", *where("headers"))
                break
    container = route["container"]
    if container is not None:
        if not isinstance(container, str) or not CONTAINER_NAME.fullmatch(container):
            problems.add("That isn't a container's name.", *where("container"))
        elif route["guestId"] != HOST_TARGET:
            problems.add("A container is reached through a port it publishes on this host.", *where("container"))
    return path


def validate_access(access, data, problems):
    at = lambda field: ("access", None, field)  # noqa: E731
    mode = problems.check(at("mode"), choice, access["mode"], ACCESS_MODES, "remote access setting")
    for field in ("hostname", "address"):
        if not isinstance(access[field], str):
            problems.add(f"Invalid {field}.", *at(field))
    port_value = problems.check(at("port"), port, access["port"], "Port")
    if mode == "hostname":
        domain = problems.check(at("hostname"), hostname, access["hostname"])
        if domain and domain in set(website_names(data)):
            problems.add("This hostname is already one of your websites. Use its own hostname, "
                         "such as kvm.example.com.", *at("hostname"))
    elif mode == "address":
        ip = problems.check(at("address"), address, access["address"], "IPv4 address")
        if ip and (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved):
            problems.add("Use one of this host's own addresses, such as its LAN address.", *at("address"))
        if port_value == 80:
            problems.add("Caddy uses port 80 for itself. Use another port, such as 8443.", *at("port"))
        elif port_value and any(rule["protocol"] == "tcp" and rule["externalPort"] == port_value
                                for rule in data["forwards"]):
            problems.add(f"A port forward already uses TCP {port_value}. Choose another port.", *at("port"))
    if type(access["cloudflareProxy"]) is not bool:
        problems.add("Choose on or off.", *at("cloudflareProxy"))
    validate_allow_from(access["allowFrom"], problems.add, at("allowFrom"))
    for field, (low, high), unit in (("idleMinutes", IDLE_MINUTES, "minutes"), ("maxHours", MAX_HOURS, "hours")):
        value = access[field]
        if type(value) is not int or not low <= value <= high:
            problems.add(f"Enter {low} to {high} {unit}.", *at(field))
    if type(access["viewOnly"]) is not bool:
        problems.add("Choose on or off.", *at("viewOnly"))


def port_range(text):
    """A rule's ports, "22" or "60000-61000", as (first, last), or raise InvalidConfig."""
    found = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", text, re.ASCII) if isinstance(text, str) else None
    if not found:
        raise InvalidConfig("Enter a port, such as 22, or a range, such as 60000-61000.")
    first, last = int(found.group(1)), int(found.group(2) or found.group(1))
    if not (1 <= first <= 65535 and 1 <= last <= 65535):
        raise InvalidConfig("Ports go from 1 to 65535.")
    if last < first:
        raise InvalidConfig(f"Put the lower port first: {last}-{first}.")
    if last == first and found.group(2):
        raise InvalidConfig(f"That's one port. Enter {first}.")
    return first, last


def source_entry(text):
    """An IPv4 or IPv6 address or subnet a rule allows, or raise InvalidConfig."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9A-Fa-f.:/]{2,43}", text, re.ASCII):
        raise InvalidConfig("Enter addresses or subnets, such as 203.0.113.7, 198.51.100.0/24, or 2001:db8::/48.")
    try:
        network = ipaddress.ip_network(text)
    except ValueError as error:
        try:
            loose = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise InvalidConfig(f"{text} isn't an address or subnet.") from error
        raise InvalidConfig(f"{text} isn't the start of a subnet. Use {loose}.") from error
    if network.prefixlen == 0:
        raise InvalidConfig(f"{text} is every address. Leave the list empty to allow any address.")
    return network


def validate_host_rules(firewall, data, record_id, claim, problems):
    if type(firewall["hostInput"]) is not bool:
        problems.add("Choose on or off.", "firewall", None, "hostInput")
    if type(firewall["logDrops"]) is not bool:
        problems.add("Choose on or off.", "firewall", None, "logDrops")
    if len(data["hostRules"]) > MAX_HOST_RULES:
        problems.add(f"Keep to {MAX_HOST_RULES} firewall rules. A range or a subnet covers several.", "hostRules")
        return
    for rule in data["hostRules"]:
        hid = record_id("hostRules", rule)
        where = lambda field: ("hostRules", hid, field)  # noqa: E731
        rule_name(rule, problems, where("name"))
        protocol = problems.check(where("protocol"), choice, rule["protocol"], HOST_RULE_PROTOCOLS, "protocol")
        ports = problems.check(where("ports"), port_range, rule["ports"])
        seen = check_addresses(rule["from"], problems, where("from"))
        if protocol and ports and seen is not None:
            claim("host-rule", (protocol, ports, seen), where("ports"))


def check_addresses(entries, problems, where, ipv4=False):
    """A rule's list of addresses and subnets as a frozenset, or None after reporting what's wrong.
    Port forwards are IPv4 only, since IPv6 isn't translated."""
    if not isinstance(entries, list) or len(entries) > MAX_RULE_SOURCES:
        problems.add(f"List up to {MAX_RULE_SOURCES} addresses or subnets.", *where)
        return None
    seen = set()
    for entry in entries:
        try:
            network = source_entry(entry)
        except InvalidConfig as error:
            problems.add(error.errors[0]["message"], *where)
            return None
        if ipv4 and network.version != 4:
            problems.add("Port forwards are for IPv4: VMs' IPv6 addresses are reached directly. Enter IPv4 "
                         "addresses or subnets.", *where)
            return None
        if network in seen:
            problems.add(f"{entry} is listed twice.", *where)
            return None
        seen.add(network)
    return frozenset(seen)


def rule_ports(protocol, ports, problems, where):
    """A VM or network rule's ports: none for any protocol, otherwise a port or range."""
    if protocol == "any":
        if ports != "":
            problems.add("Choose TCP, UDP, or both to limit the rule to some ports.", *where)
            return None
        return ()
    return problems.check(where, port_range, ports)


def rule_name(rule, problems, where):
    if not isinstance(rule["name"], str) or not re.fullmatch(r"[^\x00-\x1f\x7f]{0,64}", rule["name"]):
        problems.add("Name the rule in up to 64 characters.", *where)


def validate_vm_rules(firewall, data, record_id, claim, problems):
    guests = {guest["id"] for guest in data["guests"] if isinstance(guest, dict)}
    networks = {network["id"] for network in data["networks"] if isinstance(network, dict)}
    restricted = firewall["restrictOutbound"]
    if (not isinstance(restricted, list) or len(set(map(str, restricted))) != len(restricted)
            or any(not isinstance(item, str) or item not in guests for item in restricted)):
        problems.add("Restrict outgoing traffic only for VMs that exist, each once.", "firewall", None, "restrictOutbound")
    if len(data["vmRules"]) + len(data["networkRules"]) > MAX_VM_RULES:
        problems.add(f"Keep to {MAX_VM_RULES} rules for VM traffic. A range or a subnet covers several.", "vmRules")
        return
    for rule in data["vmRules"]:
        vid = record_id("vmRules", rule)
        where = lambda field: ("vmRules", vid, field)  # noqa: E731
        rule_name(rule, problems, where("name"))
        if rule["guestId"] not in guests:
            problems.add("Choose one of your VMs.", *where("guestId"))
        direction = problems.check(where("direction"), choice, rule["direction"], VM_RULE_DIRECTIONS, "direction")
        protocol = problems.check(where("protocol"), choice, rule["protocol"], VM_RULE_PROTOCOLS, "protocol")
        ports = rule_ports(protocol, rule["ports"], problems, where("ports")) if protocol else None
        seen = check_addresses(rule["addresses"], problems, where("addresses"))
        if direction and protocol and ports is not None and seen is not None:
            claim("vm-rule", (rule["guestId"], direction, protocol, ports, seen), where("ports"))
    for rule in data["networkRules"]:
        nid = record_id("networkRules", rule)
        where = lambda field: ("networkRules", nid, field)  # noqa: E731
        rule_name(rule, problems, where("name"))
        if rule["fromNetworkId"] not in networks:
            problems.add("Choose one of your networks.", *where("fromNetworkId"))
        if rule["toNetworkId"] not in networks:
            problems.add("Choose one of your networks.", *where("toNetworkId"))
        elif rule["toNetworkId"] == rule["fromNetworkId"]:
            problems.add("VMs on the same network already reach each other. Choose another network.",
                         *where("toNetworkId"))
        protocol = problems.check(where("protocol"), choice, rule["protocol"], VM_RULE_PROTOCOLS, "protocol")
        ports = rule_ports(protocol, rule["ports"], problems, where("ports")) if protocol else None
        if protocol and ports is not None:
            claim("network-rule", (rule["fromNetworkId"], rule["toNetworkId"], protocol, ports), where("ports"))


def allow_from_entry(text):
    """An address or subnet remote access may come from, IPv4 or IPv6, or raise InvalidConfig."""
    return source_entry(text)


def validate_allow_from(entries, add, where):
    if not isinstance(entries, list):
        add("Invalid list of allowed addresses.", *where)
        return
    if len(entries) > MAX_ALLOW_FROM:
        add(f"List up to {MAX_ALLOW_FROM} addresses or subnets. Use a subnet to cover several.", *where)
        return
    seen = set()
    for entry in entries:
        try:
            network = allow_from_entry(entry)
        except InvalidConfig as error:
            add(error.errors[0]["message"], *where)
            return
        if network in seen:
            add(f"{entry} is listed twice.", *where)
            return
        seen.add(network)


def allowed(access, ip):
    """Whether remote access lets an address in."""
    entries = access.get("allowFrom") or []
    try:
        address_value = ipaddress.ip_address(ip)
    except ValueError:
        return not entries
    return not entries or any(address_value in ipaddress.ip_network(entry) for entry in entries)


def access_url(access):
    """Where remote access to KVM Edge is served, or None when it's off."""
    if access.get("mode") == "hostname":
        return f"https://{access['hostname']}"
    if access.get("mode") == "address":
        return f"https://{access['address']}" + ("" if access["port"] == 443 else f":{access['port']}")
    return None


# Addresses a host behind NAT has: private LAN ranges, and an internet provider's
# shared (carrier-grade NAT) range.
NAT_RANGES = tuple(ipaddress.IPv4Network(block) for block in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


def behind_router(ingress):
    """Whether outside traffic reaches this host through a router's NAT, because its
    ingress address is private. Matches behindRouter in static/views.js."""
    try:
        address = ipaddress.IPv4Address(ingress.get("ingressAddress", ""))
    except ValueError:
        return False
    return any(address in block for block in NAT_RANGES)


def outside_address(ingress):
    """The address people on the internet reach this host at, or "" when it isn't known yet."""
    if ingress.get("publicAddress"):
        return ingress["publicAddress"]
    return "" if behind_router(ingress) else ingress.get("ingressAddress", "")


def guest_label(config, guest_id):
    if guest_id == HOST_TARGET:
        return "this host"
    guest = next((g for g in config.get("guests", []) if g.get("id") == guest_id), None)
    return guest["name"] if guest else "removed VM"


def network_of(config, network_id):
    return next((n for n in config.get("networks", []) if n.get("id") == network_id), None)


def traffic_text(protocol, ports):
    if protocol == "any":
        return "all traffic"
    label = {"both": "TCP and UDP"}.get(protocol, protocol.upper())
    return f"{label} {'ports' if '-' in ports else 'port'} {ports}"


def describe(section, entry, config):
    if section == "networks":
        place = "on host bridge" if entry["type"] == "bridged" else "on bridge"
        return f"Network {entry['name']} ({TYPE_LABELS.get(entry['type'], entry['type'])}, {entry['subnet']}, " \
               f"{place} {entry['bridge']})"
    if section == "guests":
        text = f"VM {entry['name']} ({entry['ip']}, {entry['ip6'] + ', ' if entry.get('ip6') else ''}{entry['mac']})"
        network = network_of(config, entry["networkId"])
        return f"{text} on {network['name']}" if network and len(config["networks"]) > 1 else text
    if section == "forwards":
        text = (f"{entry['protocol'].upper()} {entry['externalPort']} → "
                f"{guest_label(config, entry['guestId'])}:{entry['targetPort']}")
        return f"{text} (only from {', '.join(entry['from'])})" if entry.get("from") else text
    if section == "vmRules":
        what = traffic_text(entry["protocol"], entry["ports"])
        places = ", ".join(entry["addresses"]) or "anywhere"
        guest = guest_label(config, entry["guestId"])
        text = (f"Firewall: allow {what} to {guest} from {places}" if entry["direction"] == "in"
                else f"Firewall: allow {guest} {what} to {places}")
        return f"{text} ({entry['name']})" if entry["name"] else text
    if section == "networkRules":
        name = lambda network_id: (network_of(config, network_id) or {}).get("name", "?")  # noqa: E731
        text = (f"Firewall: allow {traffic_text(entry['protocol'], entry['ports'])} from network "
                f"{name(entry['fromNetworkId'])} to network {name(entry['toNetworkId'])}")
        return f"{text} ({entry['name']})" if entry["name"] else text
    if section == "hostRules":
        protocol = {"both": "TCP and UDP"}.get(entry["protocol"], entry["protocol"].upper())
        ports = f"{'ports' if '-' in entry['ports'] else 'port'} {entry['ports']}"
        text = f"Firewall: allow {protocol} {ports} from {', '.join(entry['from']) or 'anywhere'}"
        return f"{text} ({entry['name']})" if entry["name"] else text
    if section == "dnsRecords":
        network = network_of(config, entry["networkId"]) or {}
        domain = network.get("domain", "")
        full = lambda name: f"{name}.{domain}" if domain else name  # noqa: E731
        if entry["type"] == "alias":
            return f"DNS alias {full(entry['name'])} → {full(entry['value'])}"
        if entry["type"] == "TXT":
            return f"DNS TXT record {full(entry['name'])}: {entry['value']}"
        return f"DNS record {full(entry['name'])} → {entry['value']}"
    target = f"container {entry['container']}" if entry.get("container") else guest_label(config, entry["guestId"])
    text = f"{entry['domain']}{entry.get('path') or ''} → {target}:{entry['targetPort']}"
    options = []
    if entry.get("stripPath") and entry.get("path"):
        options.append(f"without {entry['path']}")
    if entry.get("targets"):
        count = len(entry["targets"]) + 1
        options.append(f"{count} upstreams, {entry.get('lbPolicy', 'round_robin').replace('_', ' ')}")
    if entry.get("healthPath"):
        options.append(f"checked at {entry['healthPath']}")
    if entry.get("headers"):
        options.append(f"{len(entry['headers'])} header{'s' if len(entry['headers']) != 1 else ''}")
    if entry.get("upstreamHttps"):
        options.append("HTTPS to the service" if entry["guestId"] == HOST_TARGET else "HTTPS to the VM")
    if entry.get("redirectWww") and www_alias(entry["domain"]):
        options.append(f"redirect from {www_alias(entry['domain'])}")
    if entry.get("basicAuth"):
        options.append(f"password for {entry['basicAuth']['username']}")
    if entry.get("cloudflareProxy"):
        options.append("behind Cloudflare's proxy")
    return f"{text} ({', '.join(options)})" if options else text


INGRESS_LABELS = {"wanInterface": "Ingress interface", "ingressAddress": "Ingress address",
                  "publicAddress": "Public address", "publicAddress6": "Public IPv6 address",
                  "publicAddressAuto": "Detect the public address",
                  "upnp": "Open router ports with UPnP"}
NETWORK_LABELS = {
    "name": "name", "type": "type", "inbound": "incoming connections", "bridge": "bridge", "subnet": "subnet",
    "gateway": "gateway", "domain": "domain for VM names", "subnet6": "IPv6 subnet",
    "websiteNames": "answers websites' hostnames",
}


def network_changes(old, new, named=True):
    """What changed in one network, field by field. With only one network, its
    name is left out."""
    found = []
    for key, label in NETWORK_LABELS.items():
        was, now = old.get(key, ""), new.get(key, "")
        if key == "type":
            was, now = TYPE_LABELS.get(was or "nat", was), TYPE_LABELS.get(now, now)
        elif key == "inbound":
            if new.get("type") != "routed":
                continue  # Only a routed network lets unsolicited connections in.
            was, now = INBOUND_LABELS.get(was or "open", was), INBOUND_LABELS.get(now, now)
        elif key in ("gateway", "domain") and new.get("type") == "bridged":
            continue  # Not used on a bridged network.
        elif key == "websiteNames":
            was, now = ("on" if was else "off"), ("on" if now else "off")
        if was != now:
            subject = f"Network {new['name']} {label}" if named else f"Network {label}"
            found.append({"kind": "changed", "text": f"{subject}: {was or '(empty)'} → {now or '(empty)'}"})
    return found


def changes(before, after):
    """Summarise what changed between two configurations, for people to read."""
    summary = []
    if before is None:
        before = DEFAULT_STATE
    for key, label in INGRESS_LABELS.items():
        old, new = before["network"].get(key, ""), after["network"].get(key, "")
        if isinstance(new, bool):
            old, new = ("on" if old else "off"), ("on" if new else "off")
        if old != new:
            summary.append({"kind": "changed", "text": f"{label}: {old or '(empty)'} → {new or '(empty)'}"})
    was, now = access_url(before.get("access", {})), access_url(after.get("access", {}))
    if was != now:
        summary.append({"kind": "changed", "text": f"Remote access: {was or 'off'} → {now or 'off'}"})
    was_proxied = before.get("access", {}).get("mode") == "hostname" and before["access"].get("cloudflareProxy", False)
    now_proxied = after["access"].get("mode") == "hostname" and after["access"].get("cloudflareProxy", False)
    if was and now and was_proxied != now_proxied:
        summary.append({"kind": "changed", "text": "Remote access behind Cloudflare's proxy: "
                                                   f"{'on' if was_proxied else 'off'} → {'on' if now_proxied else 'off'}"})
    for key, text in (("idleMinutes", "Remote sessions sign out when idle for (minutes)"),
                      ("maxHours", "Remote sessions sign in again after (hours)"),
                      ("viewOnly", "Remote access is view only")):
        old, new = before.get("access", {}).get(key, ACCESS_DEFAULTS[key]), after["access"].get(key, ACCESS_DEFAULTS[key])
        if old != new:
            old, new = (("on" if old else "off"), ("on" if new else "off")) if isinstance(new, bool) else (old, new)
            summary.append({"kind": "changed", "text": f"{text}: {old} → {new}"})
    old_allow, new_allow = before.get("access", {}).get("allowFrom", []), after["access"].get("allowFrom", [])
    if now and list(old_allow) != list(new_allow):
        summary.append({"kind": "changed", "text": "Remote access allowed from: "
                                                   f"{', '.join(old_allow) or 'anywhere'} → {', '.join(new_allow) or 'anywhere'}"})
    was_on = before.get("firewall", {}).get("hostInput", False)
    now_on = after.get("firewall", {}).get("hostInput", False)
    if was_on != now_on:
        summary.append({"kind": "changed", "text": "Host firewall: "
                                                   f"{'on' if was_on else 'off'} → {'on' if now_on else 'off'}"})
    was_logged = before.get("firewall", {}).get("logDrops", False)
    now_logged = after.get("firewall", {}).get("logDrops", False)
    if was_logged != now_logged:
        summary.append({"kind": "changed", "text": "Logging connections the host firewall drops: "
                                                   f"{'on' if was_logged else 'off'} → {'on' if now_logged else 'off'}"})
    was_kept = set(before.get("firewall", {}).get("restrictOutbound", []))
    now_kept = set(after.get("firewall", {}).get("restrictOutbound", []))
    for guest_id in sorted(now_kept - was_kept, key=lambda item: guest_label(after, item)):
        summary.append({"kind": "changed", "text": f"VM {guest_label(after, guest_id)} outgoing connections: "
                                                   "anywhere → only what its rules allow"})
    for guest_id in sorted((was_kept - now_kept) & {guest["id"] for guest in after["guests"]},
                           key=lambda item: guest_label(after, item)):
        summary.append({"kind": "changed", "text": f"VM {guest_label(after, guest_id)} outgoing connections: "
                                                   "only what its rules allow → anywhere"})
    for section in SECTIONS:
        old = {entry["id"]: entry for entry in before.get(section, [])}
        new = {entry["id"]: entry for entry in after[section]}
        for record_id, entry in new.items():
            if record_id not in old:
                summary.append({"kind": "added", "text": describe(section, entry, after)})
            elif entry != old[record_id] and section == "networks":
                summary += network_changes(old[record_id], entry, named=len(after["networks"]) > 1)
            elif entry != old[record_id]:
                was, now = describe(section, old[record_id], before), describe(section, entry, after)
                if was == now:
                    if entry.get("basicAuth") != old[record_id].get("basicAuth"):
                        summary.append({"kind": "changed", "text": f"{now}: new password"})
                else:
                    summary.append({"kind": "changed", "text": f"{was} ⇒ {now}"})
        for record_id, entry in old.items():
            if record_id not in new:
                summary.append({"kind": "removed", "text": describe(section, entry, before)})
    return summary
