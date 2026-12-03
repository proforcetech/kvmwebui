"""Desired network state: defaults, upgrades, validation, and change summaries.

Validation reports every problem it can find, each tied to the record and field
that caused it, so the UI can point at the exact input that needs attention.
"""

import ipaddress
import re


NETWORK_TYPES = ("nat", "isolated", "routed", "bridged")
TYPE_LABELS = {"nat": "NAT", "isolated": "isolated", "routed": "routed", "bridged": "bridged to the LAN"}
# Which unsolicited incoming connections a routed network lets through to its VMs.
INBOUND = ("open", "closed")
INBOUND_LABELS = {"open": "allowed", "closed": "only replies and port forwards"}
NETWORK_DEFAULTS = {
    "type": "nat",
    "inbound": "open",
    "name": "kvm-edge",
    "bridge": "virbr-kvm",
    "subnet": "192.168.120.0/24",
    "gateway": "192.168.120.1",
    "wanInterface": "eth0",
    "ingressAddress": "",
    "publicAddress": "",
    # VMs find each other as <name>.<domain> through libvirt's DNS server. New
    # networks get one; older configurations are upgraded with none, so their
    # network isn't restarted.
    "domain": "internal",
}
# Remote access to KVM Edge itself, served by Caddy: off, a public hostname with a
# certificate from Let's Encrypt, or a LAN address with Caddy's own certificate.
ACCESS_MODES = ("off", "hostname", "address")
ACCESS_DEFAULTS = {"mode": "off", "hostname": "", "address": "", "port": 8443}
DEFAULT_STATE = {
    "network": NETWORK_DEFAULTS,
    "access": ACCESS_DEFAULTS,
    "guests": [],
    "forwards": [],
    "routes": [],
    "dnsRecords": [],
}
SECTIONS = ("guests", "forwards", "routes", "dnsRecords")
TOP_LEVEL = ("network", "access", *SECTIONS)
RECORD_FIELDS = {
    "guests": ("id", "name", "mac", "ip"),
    "forwards": ("id", "guestId", "protocol", "externalPort", "targetPort"),
    "routes": ("id", "guestId", "domain", "targetPort", "upstreamHttps", "redirectWww", "basicAuth"),
    "dnsRecords": ("id", "type", "name", "value"),
}
# Extra names libvirt's DNS server answers inside the network. An alias answers
# with the address of a VM or A record, so it follows that address as it changes.
RECORD_TYPES = ("A", "alias", "TXT")
# Per-website options, added after routes first existed.
ROUTE_DEFAULTS = {"upstreamHttps": False, "redirectWww": False, "basicAuth": None}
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
    if isinstance(config, dict) and isinstance(config.get("network"), dict):
        config["network"].setdefault("publicAddress", "")
        config["network"].setdefault("type", "nat")
        config["network"].setdefault("inbound", "open")
        config["network"].setdefault("domain", "")
    if isinstance(config, dict):
        config.setdefault("access", dict(ACCESS_DEFAULTS))
        config.setdefault("dnsRecords", [])
        if isinstance(config.get("routes"), list):
            for route in config["routes"]:
                if isinstance(route, dict):
                    for key, value in ROUTE_DEFAULTS.items():
                        route.setdefault(key, value)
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
    network = fields(data["network"], *NETWORK_DEFAULTS, section="network")
    access = fields(data["access"], *ACCESS_DEFAULTS, section="access")
    for section in SECTIONS:
        records(data, section)

    problems = Problems()
    at = lambda field: ("network", None, field)  # noqa: E731
    kind = problems.check(at("type"), choice, network["type"], NETWORK_TYPES, "network type")
    bridged = kind == "bridged"
    problems.check(at("inbound"), choice, network["inbound"], INBOUND, "setting for incoming connections")
    problems.check(at("name"), match, network["name"], NETWORK_NAME, "libvirt network name")
    bridge = problems.check(at("bridge"), match, network["bridge"], INTERFACE, "bridge interface")
    wan = problems.check(at("wanInterface"), match, network["wanInterface"], INTERFACE, "ingress interface")
    # A bridged host usually receives outside traffic on the bridge itself.
    if bridge and bridge == wan and not bridged:
        problems.add("The bridge and ingress interface must be different.", *at("bridge"))
    for field, value in (("bridge", bridge), ("wanInterface", wan)):
        if value == "lo":
            problems.add("Choose a non-loopback interface.", *at(field))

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

    ingress = None
    if network["ingressAddress"] != "":
        ingress = problems.check(at("ingressAddress"), address, network["ingressAddress"], "ingress IPv4 address")
        if ingress and ((subnet and ingress in subnet and not bridged) or ingress.is_unspecified
                        or ingress.is_loopback or ingress.is_multicast or ingress.is_link_local
                        or ingress.is_reserved):
            problems.add("Use an address that this host owns." if bridged else
                         "Use an ingress address outside the guest subnet that the Debian host owns.",
                         *at("ingressAddress"))
    if data["forwards"] and kind in ("isolated", "bridged"):
        count = len(data["forwards"])
        reason = ("VMs on an isolated network can't be reached from outside" if kind == "isolated"
                  else "VMs on a bridged network are on your LAN, so forward ports on your router instead")
        problems.add(f"Port forwards need a NAT or routed network: {reason}. Remove the {count} port "
                     f"forward{'s' if count != 1 else ''} first, or choose NAT or routed.", *at("type"))
    if (data["forwards"] or data["routes"]) and network["ingressAddress"] == "":
        problems.add("Set the ingress IPv4 address in Network settings before adding traffic rules.",
                     *at("ingressAddress"))
    if network["publicAddress"] != "":
        public = problems.check(at("publicAddress"), address, network["publicAddress"], "public IPv4 address")
        if public and not public.is_global:
            problems.add("Enter the internet-facing public IPv4 address, or leave this empty.",
                         *at("publicAddress"))

    local_domain = validate_domain(network, data, problems)
    if data["dnsRecords"] and bridged:
        count = len(data["dnsRecords"])
        problems.add(f"DNS records need a NAT, routed, or isolated network: on a bridged network, your router "
                     f"answers DNS. Remove the {count} DNS record{'s' if count != 1 else ''} first, or choose "
                     "another network type.", *at("type"))
    elif data["dnsRecords"] and network["domain"] == "":
        problems.add("Enter a domain for VM names, such as internal, before adding DNS records.", *at("domain"))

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

    guests = set()
    for guest in data["guests"]:
        gid = record_id("guests", guest)
        guests.add(gid)
        where = lambda field: ("guests", gid, field)  # noqa: E731
        name = problems.check(where("name"), match, guest["name"], DNS_LABEL, "guest hostname")
        mac = problems.check(where("mac"), match, guest["mac"], MAC, "MAC address")
        if mac and (int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
            problems.add("Use a nonzero unicast MAC address.", *where("mac"))
            mac = None
        ip = problems.check(where("ip"), address, guest["ip"], "guest IPv4 address")
        if ip and subnet and (ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address)):
            problems.add(f"The address must be usable inside the {'LAN' if bridged else 'guest'} subnet "
                         f"({subnet}).", *where("ip"))
        elif ip and ip == gateway:
            problems.add("This IP address is the network gateway.", *where("ip"))
        elif ip and ip == ingress:
            problems.add("This is the host's own address.", *where("ip"))
        elif ip:
            claim("ip", ip, where("ip"))
        if name:
            claim("name", name, where("name"))
        if mac:
            claim("mac", mac, where("mac"))

    for rule in data["forwards"]:
        fid = record_id("forwards", rule)
        where = lambda field: ("forwards", fid, field)  # noqa: E731
        if rule["guestId"] not in guests:
            problems.add("Every port forward must reference an existing guest.", *where("guestId"))
        protocol = problems.check(where("protocol"), match, rule["protocol"], r"tcp|udp", "protocol")
        external = problems.check(where("externalPort"), port, rule["externalPort"], "Ingress port")
        problems.check(where("targetPort"), port, rule["targetPort"], "Guest port")
        if external in (80, 443) and (data["routes"] or access["mode"] == "hostname"):
            problems.add("Ports 80 and 443 are reserved for Caddy while websites or remote access by "
                         "hostname exist.", *where("externalPort"))
        elif protocol and external:
            claim("forward", (protocol, external), where("externalPort"))

    for route in data["routes"]:
        rid = record_id("routes", route)
        where = lambda field: ("routes", rid, field)  # noqa: E731
        if route["guestId"] not in guests:
            problems.add("Every domain route must reference an existing guest.", *where("guestId"))
        domain = problems.check(where("domain"), hostname, route["domain"])
        problems.check(where("targetPort"), port, route["targetPort"], "Guest HTTP port")
        if domain:
            claim("domain", domain, where("domain"))
        for name in ("upstreamHttps", "redirectWww"):
            if type(route[name]) is not bool:
                problems.add("Choose on or off.", *where(name))
        if route["redirectWww"] is True and domain:
            alias = www_alias(domain)
            if alias:
                claim("domain", alias, where("redirectWww"))
            else:
                problems.add(f"There's no www name to redirect for {domain}.", *where("redirectWww"))
        validate_basic_auth(route["basicAuth"], where, problems)

    validate_records(data, local_domain, record_id, claim, problems)
    validate_access(access, data, problems)

    duplicate = {
        "ip": "This IP address is already reserved.",
        "name": "This guest hostname is already reserved.",
        "mac": "This MAC address already has a reservation.",
        "forward": "This ingress port and protocol already have a forward.",
        "domain": "This hostname already has a route.",
        "record": "Another record already has this name.",
        "txt": "Another TXT record already has this name.",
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


def validate_domain(network, data, problems):
    """The domain VM names live under, or None when it's empty or invalid."""
    domain = network["domain"]
    if domain == "":
        return None
    where = ("network", None, "domain")
    if not isinstance(domain, str) or not re.fullmatch(LOCAL_DOMAIN, domain, re.ASCII) \
            or domain.split(".")[-1].isdigit():
        problems.add("Use lowercase letters, numbers, hyphens, and dots, such as internal or lab.internal.", *where)
        return None
    # libvirt's DNS server answers everything under the domain itself, so VMs
    # couldn't look up a public name there.
    public = website_names(data) + ([data["access"]["hostname"]] if data["access"]["mode"] == "hostname" else [])
    clash = next((name for name in public if isinstance(name, str)
                  and (name == domain or name.endswith(f".{domain}"))), None)
    if clash:
        problems.add(f"VMs couldn't look up {clash} under this domain. Use a name that isn't on the internet, "
                     "such as internal.", *where)
    return domain


def validate_records(data, domain, record_id, claim, problems):
    guests = {guest["name"] for guest in data["guests"] if isinstance(guest.get("name"), str)}
    addresses = set(guests)
    aliases = []
    for record in data["dnsRecords"]:
        did = record_id("dnsRecords", record)
        where = lambda field: ("dnsRecords", did, field)  # noqa: E731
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
                aliases.append((value, name, where))
        elif kind == "TXT":
            if not isinstance(value, str) or not re.fullmatch(TXT_VALUE, value, re.ASCII):
                problems.add("Use up to 255 characters of plain text, without commas or quotes.", *where("value"))
        if name and kind == "TXT":
            claim("txt", name, where("name"))
        elif name and kind:
            claim("record", name, where("name"))
            if name in guests:
                problems.add("A VM already has this name.", *where("name"))
            if kind == "A":
                addresses.add(name)
    for target, name, where in aliases:
        if target == name:
            problems.add("An alias can't point to itself.", *where("value"))
        elif target not in addresses:
            problems.add(f"There's no VM or A record named {target}.", *where("value"))


def internal_dns(data):
    """What libvirt's DNS server answers inside the network: ({address: [names]},
    {name: text}). Empty when there's no domain, or on a bridged network, where the
    LAN's router answers DNS."""
    network = data["network"]
    domain = network.get("domain", "")
    if not domain or network["type"] == "bridged":
        return {}, {}
    hosts, addresses, txt = {}, {}, {}

    def add(name, ip):
        hosts.setdefault(ip, []).append(f"{name}.{domain}")
        addresses[name] = ip

    for guest in data["guests"]:
        add(guest["name"], guest["ip"])
    records = data.get("dnsRecords", [])
    for record in records:
        if record["type"] == "A":
            add(record["name"], record["value"])
    for record in records:
        if record["type"] == "alias" and record["value"] in addresses:
            add(record["name"], addresses[record["value"]])
        elif record["type"] == "TXT":
            txt[f"{record['name']}.{domain}"] = record["value"]
    return hosts, txt


def website_names(data):
    """Every hostname KVM Edge's websites answer on, redirects included."""
    names = []
    for route in data["routes"]:
        names.append(route["domain"])
        alias = www_alias(route["domain"]) if route.get("redirectWww") else None
        if alias:
            names.append(alias)
    return names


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


def access_url(access):
    """Where remote access to KVM Edge is served, or None when it's off."""
    if access.get("mode") == "hostname":
        return f"https://{access['hostname']}"
    if access.get("mode") == "address":
        return f"https://{access['address']}" + ("" if access["port"] == 443 else f":{access['port']}")
    return None


def guest_label(config, guest_id):
    guest = next((g for g in config.get("guests", []) if g.get("id") == guest_id), None)
    return guest["name"] if guest else "removed VM"


def describe(section, entry, config):
    if section == "guests":
        return f"VM {entry['name']} ({entry['ip']}, {entry['mac']})"
    if section == "forwards":
        return (f"{entry['protocol'].upper()} {entry['externalPort']} → "
                f"{guest_label(config, entry['guestId'])}:{entry['targetPort']}")
    if section == "dnsRecords":
        domain = config.get("network", {}).get("domain", "")
        full = lambda name: f"{name}.{domain}" if domain else name  # noqa: E731
        if entry["type"] == "alias":
            return f"DNS alias {full(entry['name'])} → {full(entry['value'])}"
        if entry["type"] == "TXT":
            return f"DNS TXT record {full(entry['name'])}: {entry['value']}"
        return f"DNS record {full(entry['name'])} → {entry['value']}"
    text = f"{entry['domain']} → {guest_label(config, entry['guestId'])}:{entry['targetPort']}"
    options = []
    if entry.get("upstreamHttps"):
        options.append("HTTPS to the VM")
    if entry.get("redirectWww") and www_alias(entry["domain"]):
        options.append(f"redirect from {www_alias(entry['domain'])}")
    if entry.get("basicAuth"):
        options.append(f"password for {entry['basicAuth']['username']}")
    return f"{text} ({', '.join(options)})" if options else text


NETWORK_LABELS = {
    "type": "type", "inbound": "incoming connections", "name": "network name", "bridge": "bridge", "subnet": "subnet", "gateway": "gateway",
    "wanInterface": "ingress interface", "ingressAddress": "ingress address",
    "publicAddress": "public address", "domain": "domain for VM names",
}


def changes(before, after):
    """Summarise what changed between two configurations, for people to read."""
    summary = []
    if before is None:
        before = DEFAULT_STATE
    for key, label in NETWORK_LABELS.items():
        old, new = before["network"].get(key, ""), after["network"].get(key, "")
        if key == "type":
            old, new = TYPE_LABELS.get(old or "nat", old), TYPE_LABELS.get(new, new)
        elif key == "inbound":
            if after["network"].get("type") != "routed":
                continue  # Only a routed network lets unsolicited connections in.
            old, new = INBOUND_LABELS.get(old or "open", old), INBOUND_LABELS.get(new, new)
        elif key in ("gateway", "domain") and after["network"].get("type") == "bridged":
            continue  # Not used on a bridged network.
        if old != new:
            summary.append({"kind": "changed", "text": f"Network {label}: {old or '(empty)'} → {new or '(empty)'}"})
    was, now = access_url(before.get("access", {})), access_url(after.get("access", {}))
    if was != now:
        summary.append({"kind": "changed", "text": f"Remote access: {was or 'off'} → {now or 'off'}"})
    for section in SECTIONS:
        old = {entry["id"]: entry for entry in before.get(section, [])}
        new = {entry["id"]: entry for entry in after[section]}
        for record_id, entry in new.items():
            if record_id not in old:
                summary.append({"kind": "added", "text": describe(section, entry, after)})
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
