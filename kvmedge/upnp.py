"""Ask the home router to forward ports to this host, with UPnP (Internet Gateway Device).

A router that offers it answers a multicast search on the LAN (SSDP), describes
its services in XML, and takes SOAP requests to add and remove port forwards.
KVM Edge only ever removes forwards it made: they point at this host and their
description starts with "KVM Edge".

Everything here talks only to the router on the LAN, never through a proxy, and
never follows a redirect or a URL that points anywhere but the router.
"""

from http.client import HTTPConnection, HTTPException
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape


SSDP = ("239.255.255.250", 1900)
SEARCH_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
)
# In order of preference: a router may offer more than one.
SERVICES = (
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
DESCRIPTION = "KVM Edge"
LEASE = 3600  # Renewed well before it runs out; forwards lapse on their own if KVM Edge stops.
SEARCH_SECONDS = 3
HTTP_SECONDS = 5
MAX_XML = 256 * 1024
NO_SUCH_ENTRY = "714"
ONLY_PERMANENT = "725"
CGNAT = ipaddress.IPv4Network("100.64.0.0/10")


class UpnpError(RuntimeError):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


# ---------- finding the router

def parse_search_reply(data, source):
    """The LOCATION of a router's description, if this reply is one and it points at
    the machine that sent it."""
    try:
        text = data.decode("latin-1")
    except UnicodeError:
        return None
    lines = text.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/1.1 200"):
        return None
    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator:
            headers[name.strip().lower()] = value.strip()
    location = headers.get("location", "")
    parts = urlsplit(location)
    if parts.scheme != "http" or parts.hostname != source:
        return None
    return location


def search(source, gateway=None, timeout=SEARCH_SECONDS, make_socket=socket.socket, clock=time.monotonic):
    """Description URLs from routers on the LAN, the default gateway's first."""
    found = []
    with make_socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        try:
            if source:
                sock.bind((source, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            for target in SEARCH_TARGETS:
                request = (f'M-SEARCH * HTTP/1.1\r\nHOST: {SSDP[0]}:{SSDP[1]}\r\nMAN: "ssdp:discover"\r\n'
                           f"MX: 2\r\nST: {target}\r\n\r\n")
                sock.sendto(request.encode(), SSDP)
        except OSError as error:
            raise UpnpError(f"Couldn't search the LAN for the router ({error}).") from error
        deadline = clock() + timeout
        while (left := deadline - clock()) > 0:
            sock.settimeout(left)
            try:
                data, (sender, _) = sock.recvfrom(4096)
            except OSError:
                break
            location = parse_search_reply(data, sender)
            if location and location not in found:
                found.append(location)
    return sorted(found, key=lambda url: urlsplit(url).hostname != gateway)


def http(url, body=None, headers=None, timeout=HTTP_SECONDS):
    """(status, body) from the router. Plain HTTP on the LAN: no proxies, no redirects."""
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise UpnpError("The router gave an address KVM Edge won't use.")
    connection = HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request("POST" if body is not None else "GET", path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read(MAX_XML + 1)
    except (OSError, HTTPException) as error:
        raise UpnpError(f"The router didn't answer ({error}).") from error
    finally:
        connection.close()
    if len(data) > MAX_XML:
        raise UpnpError("The router's reply was too large.")
    return response.status, data


def parse_xml(data):
    # Routers have no reason to declare entities; refusing them rules out entity expansion.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise UpnpError("The router's reply wasn't plain XML.")
    try:
        return ET.fromstring(data)
    except ET.ParseError as error:
        raise UpnpError("The router's reply wasn't valid XML.") from error


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(element, name):
    for child in element:
        if local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def describe(location, fetch=http):
    """The Gateway a router's description offers for port forwarding."""
    status, data = fetch(location)
    if status != 200:
        raise UpnpError(f"The router's description wasn't available (HTTP {status}).")
    root = parse_xml(data)
    base = child_text(root, "URLBase") or location
    offered = {}
    for element in root.iter():
        if local(element.tag) == "service":
            kind, control = child_text(element, "serviceType"), child_text(element, "controlURL")
            if kind in SERVICES and control:
                offered.setdefault(kind, urljoin(base, control))
    for kind in SERVICES:
        if kind in offered:
            control = offered[kind]
            if urlsplit(control).hostname != urlsplit(location).hostname:
                raise UpnpError("The router pointed KVM Edge at another machine.")
            return Gateway(control, kind, fetch)
    raise UpnpError("The router answered, but doesn't offer port forwarding over UPnP.")


def find_gateway(source, gateway=None, searcher=search, fetch=http):
    """The router that forwards ports for this host."""
    reasons = []
    for location in searcher(source, gateway):
        try:
            return describe(location, fetch)
        except UpnpError as error:
            reasons.append(str(error))
    if reasons:
        raise UpnpError(reasons[0])
    raise UpnpError("No router answered. Turn on UPnP in the router's settings, or forward the ports by hand.")


# ---------- talking to it

class Gateway:
    def __init__(self, control, service, fetch=http):
        self.control = control
        self.service = service
        self.fetch = fetch

    def call(self, action, **arguments):
        body = "".join(f"<{name}>{escape(str(value))}</{name}>" for name, value in arguments.items())
        envelope = ('<?xml version="1.0"?>\r\n<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:{action} xmlns:u="{self.service}">{body}</u:{action}></s:Body></s:Envelope>')
        status, data = self.fetch(self.control, envelope.encode(), {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{self.service}#{action}"',
        })
        root = parse_xml(data) if data.strip() else None
        if status != 200:
            code = description = ""
            for element in root.iter() if root is not None else []:
                if local(element.tag) == "UPnPError":
                    code, description = child_text(element, "errorCode"), child_text(element, "errorDescription")
            raise UpnpError(f"{description or f'HTTP {status}'}{f' (error {code})' if code else ''}", code or None)
        for element in root.iter() if root is not None else []:
            if local(element.tag) == f"{action}Response":
                return {local(child.tag): (child.text or "").strip() for child in element}
        raise UpnpError(f"The router's reply to {action} wasn't understood.")

    def external_address(self):
        return self.call("GetExternalIPAddress").get("NewExternalIPAddress", "")

    def get(self, protocol, port):
        """The router's forward for an outside port, or None."""
        try:
            entry = self.call("GetSpecificPortMappingEntry", NewRemoteHost="", NewExternalPort=port,
                              NewProtocol=protocol)
        except UpnpError as error:
            if error.code == NO_SUCH_ENTRY:
                return None
            raise
        return {"client": entry.get("NewInternalClient", ""), "port": entry.get("NewInternalPort", ""),
                "description": entry.get("NewPortMappingDescription", ""),
                "lease": entry.get("NewLeaseDuration", "")}

    def add(self, protocol, port, client, description):
        arguments = dict(NewRemoteHost="", NewExternalPort=port, NewProtocol=protocol, NewInternalPort=port,
                         NewInternalClient=client, NewEnabled=1, NewPortMappingDescription=description)
        try:
            self.call("AddPortMapping", **arguments, NewLeaseDuration=LEASE)
        except UpnpError as error:
            if error.code != ONLY_PERMANENT:
                raise
            self.call("AddPortMapping", **arguments, NewLeaseDuration=0)

    def delete(self, protocol, port):
        self.call("DeletePortMapping", NewRemoteHost="", NewExternalPort=port, NewProtocol=protocol)


# ---------- what to forward

def mappings(config):
    """The outside ports the router should send to this host: (protocol, port, label)."""
    guests = {guest["id"]: guest["name"] for guest in config["guests"]}
    wanted = []
    if config["routes"] or config["access"]["mode"] == "hostname":
        wanted += [("TCP", 80, "websites (HTTP)"), ("TCP", 443, "websites (HTTPS)")]
    for rule in config["forwards"]:
        protocol = rule["protocol"].upper()
        wanted.append((protocol, rule["externalPort"],
                       f"{protocol} {rule['externalPort']} → {guests.get(rule['guestId'], 'VM')}:{rule['targetPort']}"))
    return wanted


def sync(gateway, client, wanted, remembered):
    """Make the router forward each wanted port to client, and remove forwards KVM
    Edge made that aren't wanted now. Returns a result per port ("TCP:2222"), and
    the forwards KVM Edge now owns."""
    results, owned = {}, []
    for protocol, port, label in wanted:
        key = f"{protocol}:{port}"
        try:
            current = gateway.get(protocol, port)
            if current and (current["client"] != client or current["port"] != str(port)):
                note = f" ({current['description']})" if current["description"] else ""
                results[key] = {"status": "conflict", "message":
                                f"The router already forwards {protocol} {port} to {current['client']}{note}. "
                                "Remove that forward in the router's settings, or use another port."}
                continue
            if current and not current["description"].startswith(DESCRIPTION) and current["lease"] in ("", "0"):
                results[key] = {"status": "ok", "message": "Already forwarded to this host in the router's settings."}
                continue
            gateway.add(protocol, port, client, f"{DESCRIPTION}: {label}")
        except UpnpError as error:
            results[key] = {"status": "error", "message": f"The router refused to forward it: {error}"}
            continue
        owned.append({"protocol": protocol, "port": port, "client": client})
        results[key] = {"status": "ok", "message": "Forwarded by the router (UPnP)."}
    keep = {(protocol, port) for protocol, port, _ in wanted}
    for item in remembered:
        if (item["protocol"], item["port"]) in keep:
            continue
        try:
            current = gateway.get(item["protocol"], item["port"])
            if current and current["client"] == item["client"] and current["description"].startswith(DESCRIPTION):
                gateway.delete(item["protocol"], item["port"])
        except UpnpError:
            owned.append(item)  # Try again next time.
    return results, owned


def external_note(external, public):
    """What the router's own internet address says about reaching this host, or None."""
    try:
        address = ipaddress.IPv4Address(external)
    except ValueError:
        return None
    if address in CGNAT:
        return {"status": "bad", "message":
                f"The router's internet address, {external}, is shared carrier-grade NAT: your internet provider "
                "puts many customers behind one public address, so connections from the internet can't reach this "
                "host even with the ports forwarded. Ask your provider for a public IPv4 address, or reach your "
                "services through a tunnel or VPN instead."}
    if not address.is_global:
        return {"status": "warning", "message":
                f"The router's internet address, {external}, is private, so another router sits in front of it. "
                f"Forward the same ports on that router to {external} too, or put this router in bridge mode."}
    if public and external != public:
        return {"status": "warning", "message":
                f"The router says its internet address is {external}, but the internet sees this host as "
                f"{public}. Traffic may leave through a VPN or a second connection, so forwarded ports may not "
                "be reachable at the public address."}
    return None
