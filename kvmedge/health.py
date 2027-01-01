"""Live status: whether VMs, port forwards, and websites actually answer.

Everything here runs unprivileged in the UI process. A VM counts as answering
when the host's neighbour table shows its MAC at its address after a connection
attempt. Port forwards are checked by connecting to the VM's port directly,
because the host can't send traffic through its own port forwards. Websites are
checked twice: the VM's web server the way Caddy reaches it (plain HTTP, or
HTTPS without checking the VM's certificate), and the certificate Caddy
presents for the hostname.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import re
import shutil
import socket
import ssl
import time

from .discovery import run, run_json
from .model import HOST_ADDRESS
from .origincerts import old_caddy_message


CONNECT_TIMEOUT = 2.0
PRESENCE_TIMEOUT = 1.0
TLS_TIMEOUT = 4.0
ANSWERING = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"}
SEVERITY = {"bad": 3, "warning": 2, "neutral": 1, "ok": 0}


def result(status, message, **extra):
    return {"status": status, "message": message, **extra}


def worst(*results):
    return max(results, key=lambda item: SEVERITY[item["status"]])


def ipv6_checks(config, facts, pool, certificate):
    """{route id: a certificate check at this host's public IPv6 address}, for websites not behind
    Cloudflare's proxy. Only when the address is this host's own, so a mistyped one isn't asked."""
    address = config["network"].get("publicAddress6")
    if not address:
        return {}
    own = {item.split("/")[0] for interface in facts.get("interfaces", []) for item in interface.get("addresses6", [])}
    if facts.get("available") and address not in own:
        missing = result("warning", f"{address} isn't one of this host's addresses, so IPv6 visitors can't reach "
                                    "it here. Check the public IPv6 address in Network settings.", label="IPv6 address")
        return {route["id"]: missing for route in config["routes"] if not route.get("cloudflareProxy")}
    if address not in own:
        return {}  # Interfaces unknown: nothing to say either way.
    return {route["id"]: pool.submit(certificate, address, route["domain"])
            for route in config["routes"] if not route.get("cloudflareProxy")}


def over_ipv6(value, address):
    """A website's certificate check at the IPv6 address, as a warning at worst: IPv4 still works."""
    if value.get("status") == "ok":
        return result("ok", f"Answers over IPv6 at {address}.", label="IPv6")
    if value.get("label") == "IPv6 address":
        return value
    return result("warning", f"Over IPv6 at {address}: {value.get('message', '')}", label="IPv6")


def several(checked, guests):
    """One website's upstream result from each of its upstreams' [(target, result)]. With one, that
    one's result. With more, the site works while any answers, so it's a warning until none do."""
    if len(checked) == 1:
        return checked[0][1]
    named = lambda target: (f"{guests[target['guestId']]['name']}:{target['targetPort']}"  # noqa: E731
                            if target["guestId"] in guests else f"this host:{target['targetPort']}")
    each = [{**value, "upstream": named(target)} for target, value in checked]
    working = [item for item in each if item["status"] in ("ok", "neutral")]
    failing = [item for item in each if item not in working]
    if not failing:
        return {**result("ok", f"All {len(each)} upstreams answer."), "upstreams": each}
    text = "; ".join(f"{item['upstream']}: {item['message']}" for item in failing)
    if any(item["status"] == "ok" for item in working):
        return {**result("warning", f"{len(working)} of {len(each)} upstreams answer. {text}",
                         label=f"{len(working)} of {len(each)} up"), "upstreams": each}
    return {**worst(*each), "message": f"No upstream answers. {text}", "label": "None up", "upstreams": each}


# ---------- probes (each returns quickly and never raises)

def probe_tcp(ip, port, timeout=CONNECT_TIMEOUT):
    """'open', 'refused', 'timeout', or 'unreachable'."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "unreachable"


def probe_http(ip, port, domain, https=False, path="/", timeout=CONNECT_TIMEOUT):
    request = (f"HEAD {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: KVM-Edge-status\r\n"
               "Connection: close\r\n\r\n").encode()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            if https:
                # As Caddy does for these websites: encrypted, whatever certificate the VM has.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(raw, server_hostname=domain) as connection:
                    connection.sendall(request)
                    answer = connection.recv(256)
            else:
                raw.sendall(request)
                answer = raw.recv(256)
    except ssl.SSLError:
        return result("warning", f"Port {port} in the VM doesn't answer HTTPS. If it serves plain HTTP, turn off "
                                 "\u201cThe VM serves HTTPS\u201d for this website.", label="Not HTTPS")
    except ConnectionRefusedError:
        return result("bad", f"Nothing listens on port {port} in the VM.", label="Not listening")
    except TimeoutError:
        return result("warning", f"Port {port} in the VM doesn't answer. Check the VM's firewall.", label="No answer")
    except OSError:
        return result("bad", f"Can't reach the VM at {ip}.", label="Unreachable")
    status = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", answer)
    if status:
        code = int(status.group(1))
        if code >= 500:
            return result("warning", f"The web server answers with an error (HTTP {code}).", label=f"HTTP {code}")
        return result("ok", f"The web server answers (HTTP {code}).", label=f"HTTP {code}")
    if answer[:1] == b"\x15":  # A TLS alert: the port expects HTTPS.
        return result("warning", f"Port {port} expects HTTPS, but Caddy sends plain HTTP to the VM. Turn on "
                                 "\u201cThe VM serves HTTPS\u201d for this website, or use the VM's plain HTTP port.",
                      label="Expects HTTPS")
    return result("warning", f"Port {port} answers, but not with HTTP.", label="Not HTTP")


def probe_certificate(address, domain, port=443, timeout=TLS_TIMEOUT, clock=time.time):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                certificate = tls.getpeercert()
    except ssl.SSLCertVerificationError as error:
        return result("bad", f"Browsers won't trust the certificate: {error.verify_message.rstrip('.')}.",
                      label="Untrusted certificate")
    except ssl.SSLError:
        return result("warning", "No certificate yet. Caddy gets one automatically once the hostname's DNS "
                                 "points here and ports 80 and 443 reach this host.", label="No certificate yet")
    except ConnectionRefusedError:
        return result("bad", "Nothing listens on port 443. Check that Caddy is running.", label="HTTPS down")
    except OSError:
        return result("warning", f"Couldn't connect to port 443 on {address}.", label="HTTPS unchecked")
    expires = ssl.cert_time_to_seconds(certificate["notAfter"])
    lifetime = expires - ssl.cert_time_to_seconds(certificate["notBefore"])
    issuer = dict(pair for entry in certificate.get("issuer", ()) for pair in entry)
    issued_by = issuer.get("organizationName") or issuer.get("commonName") or "an unknown issuer"
    remaining = expires - clock()
    date = datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%d")
    extra = {"expires": date, "issuer": issued_by}
    if remaining <= 0:
        return result("bad", f"The certificate expired on {date}.", label="Certificate expired", **extra)
    days = int(remaining // 86400)
    message = f"Valid until {date} ({days} day{'s' if days != 1 else ''} left), from {issued_by}."
    # Caddy renews when a third of the lifetime is left, so this little means renewal is failing.
    if remaining < lifetime / 6:
        return result("warning", message + " Caddy should have renewed it by now; check journalctl -u caddy.",
                      label="Renewal overdue", **extra)
    return result("ok", message, label="HTTPS ready", **extra)


def probe_origin(address, domain, info, port=443, timeout=TLS_TIMEOUT, clock=time.time):
    """A website behind Cloudflare's proxy: whether Caddy serves the origin certificate KVM Edge
    installed for it. Browsers don't trust these, and don't need to: they see Cloudflare's."""
    if info is None:
        return result("warning", "No Cloudflare origin certificate yet. KVM Edge gets one when you open the "
                                 "Deployments page.", label="No certificate yet")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Compared with the installed one instead.
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                served = tls.getpeercert(binary_form=True)
    except ConnectionRefusedError:
        return result("bad", "Nothing listens on port 443. Check that Caddy is running.", label="HTTPS down")
    except (ssl.SSLError, OSError):
        return result("warning", f"Couldn't connect to port 443 on {address}.", label="HTTPS unchecked")
    extra = {"expires": info.get("expires"), "issuer": "Cloudflare Origin CA"}
    if not served or hashlib.sha256(served).hexdigest() != info.get("fingerprint"):
        return result("warning", "Caddy isn't serving the Cloudflare origin certificate yet. Apply the configuration "
                                 "on the Deployments page.", label="Not applied", **extra)
    remaining = info.get("notAfter", 0) - clock()
    if remaining <= 0:
        return result("bad", f"The origin certificate expired on {info.get('expires')}.", label="Certificate expired",
                      **extra)
    message = (f"A Cloudflare origin certificate, valid until {info.get('expires')}. Cloudflare checks it; visitors "
               "see Cloudflare's own certificate.")
    if remaining < 30 * 86400:
        return result("warning", message + " KVM Edge gets a new one when you next open the Deployments page.",
                      label="Renewal due", **extra)
    return result("ok", message, label="HTTPS ready", **extra)


def add_certificate_reasons(status, config, reasons):
    """Replace "no certificate yet" and the like with why Caddy couldn't get one,
    from reasons(): {hostname: {"message", ...}} read from Caddy's log."""
    for route in config["routes"]:
        item = status["routes"].get(route["id"])
        reason = reasons.get(route["domain"])
        if not item or not reason or item["certificate"]["status"] == "ok":
            continue
        keep = {key: value for key, value in item["certificate"].items() if key in ("expires", "issuer")}
        cert = result("warning", reason["message"], label="Certificate failing", failedAt=reason["at"], **keep)
        status["routes"][route["id"]] = {**worst(item["upstream"], cert), "upstream": item["upstream"],
                                         "certificate": cert}


def certificate_names(status, config):
    """Hostnames of websites whose certificate from Let's Encrypt isn't in order."""
    return [route["domain"] for route in config["routes"]
            if not route.get("cloudflareProxy")
            and status["routes"].get(route["id"], {}).get("certificate", {}).get("status", "ok") != "ok"]


def read_neighbors():
    """The host's IPv4 neighbour table, as {ip: (mac, state)}."""
    table = {}
    for entry in run_json("ip", "-j", "-4", "neigh", "show") or []:
        if isinstance(entry, dict) and entry.get("dst"):
            states = entry.get("state") or []
            table[entry["dst"]] = ((entry.get("lladdr") or "").lower(), states[0] if states else "")
    return table


CADDY_ADMIN = ("127.0.0.1", 2019)  # Caddy's default admin API, which has no sign-in.


def caddy_admin_open():
    """Whether Caddy's admin API takes connections over TCP, where any program on
    this host can use it to rewrite Caddy's configuration."""
    return probe_tcp(*CADDY_ADMIN, timeout=0.5) == "open"


def caddy_state():
    if not shutil.which("caddy"):
        return "missing"
    output = run("systemctl", "is-active", "caddy")
    return (output or "inactive").strip()


# ---------- interpreting the probes

def guest_result(guest, domain, neighbor, libvirt_known, network):
    """network is the libvirt network the VM's reservation is on."""
    ip = guest["ip"]
    if libvirt_known and domain is None:
        return result("neutral", "No libvirt VM uses this MAC address.", label="Not in libvirt")
    if domain is not None and not domain["running"]:
        return result("neutral", "Shut off.", label="Shut off")
    mac, state = neighbor or ("", "")
    if mac and mac != guest["mac"] and state in ANSWERING:
        return result("bad", f"Another device ({mac}) answers at {ip}. Two machines are using this address.",
                      label="Address in use")
    if mac == guest["mac"] and state in ANSWERING:
        return result("ok", f"Answering at {ip}.", label="Running")
    if domain is None:
        return result("neutral", f"Not answering at {ip}, and libvirt can't be read to tell whether it's running.",
                      label="Not answering")
    hint = ("uses this address on your LAN" if network["type"] == "bridged"
            else f"is attached to {network['name']} and uses DHCP")
    return result("warning", f"Running, but not answering at {ip}. Check that the VM {hint}.",
                  label="Not answering")


def forward_result(rule, outcome):
    port = rule["targetPort"]
    return {
        "open": result("ok", f"The VM answers on port {port}.", label="Answering"),
        "refused": result("bad", f"Nothing listens on port {port} in the VM.", label="Not listening"),
        "timeout": result("warning", f"Port {port} in the VM doesn't answer. Check the VM's firewall.",
                          label="No answer"),
        "unreachable": result("bad", f"Can't reach the VM at {rule['ip']}.", label="Unreachable"),
    }[outcome]


def check(config, facts, *, tcp=probe_tcp, http=probe_http, certificate=probe_certificate,
          neighbors=read_neighbors, caddy=caddy_state, caddy_admin=caddy_admin_open, clock=time.time,
          origin=None, origin_certificate=probe_origin):
    """Check every VM, port forward, and website in a configuration. origin maps each
    hostname with a Cloudflare origin certificate to its installed certificate's information."""
    origin = origin or {}
    networks = {network["id"]: network for network in config["networks"]}
    guests = {guest["id"]: guest for guest in config["guests"]}
    libvirt = facts.get("libvirt") or {}
    libvirt_known = bool(libvirt.get("available"))
    domains = {}
    for domain in libvirt.get("domains", []):
        for nic in domain["interfaces"]:
            domains[nic["mac"]] = domain

    def stopped(guest):
        domain = domains.get(guest["mac"])
        return (libvirt_known and domain is None) or (domain is not None and not domain["running"])

    def first_port(guest):
        ports = [r["targetPort"] for r in config["forwards"] if r["guestId"] == guest["id"] and r["protocol"] == "tcp"]
        ports += [target["targetPort"] for r in config["routes"] for target in [r, *r.get("targets", [])]
                  if target["guestId"] == guest["id"]]
        return ports[0] if ports else 22  # Any port: the attempt alone makes the VM answer ARP.

    caddy_address = config["network"]["ingressAddress"] or "127.0.0.1"
    with ThreadPoolExecutor(max_workers=16) as pool:
        presence = [pool.submit(tcp, guest["ip"], first_port(guest), PRESENCE_TIMEOUT)
                    for guest in guests.values() if not stopped(guest)]
        forwards = {}
        for rule in config["forwards"]:
            guest = guests[rule["guestId"]]
            if rule["protocol"] == "udp":
                forwards[rule["id"]] = result("neutral", "UDP services can't be checked from here.",
                                              label="Not checked")
            elif stopped(guest):
                forwards[rule["id"]] = result("neutral", "The VM is shut off.", label="VM off")
            else:
                forwards[rule["id"]] = pool.submit(tcp, guest["ip"], rule["targetPort"])
        upstreams, certificates = {}, {}
        for route in config["routes"]:
            # Its health path, or what Caddy sends it: the route's path, unless that's stripped.
            asked = route.get("healthPath") or (route.get("path") if not route.get("stripPath") else "")
            extra = {"path": asked} if asked else {}
            checks = []
            for target in [route, *route.get("targets", [])]:
                guest = guests.get(target["guestId"])  # None for a service on this host.
                checks.append((target, result("neutral", "The VM is shut off.", label="VM off") if guest and stopped(guest)
                               else pool.submit(http, guest["ip"] if guest else HOST_ADDRESS, target["targetPort"],
                                                route["domain"], route.get("upstreamHttps", False), **extra)))
            upstreams[route["id"]] = checks
            if route.get("cloudflareProxy"):
                certificates[route["id"]] = pool.submit(origin_certificate, caddy_address, route["domain"],
                                                        origin.get(route["domain"]))
            else:
                certificates[route["id"]] = pool.submit(certificate, caddy_address, route["domain"])
        ipv6 = ipv6_checks(config, facts, pool, certificate)
        uses_caddy = bool(config["routes"]) or config["access"]["mode"] != "off"
        caddy_future = pool.submit(caddy) if config["routes"] else None
        admin_future = pool.submit(caddy_admin) if uses_caddy else None
        for future in presence:
            future.result()
        table = neighbors()

        def settle(value):
            return value.result() if hasattr(value, "result") else value

        forward_results = {}
        for rule in config["forwards"]:
            value = settle(forwards[rule["id"]])
            ip = guests[rule["guestId"]]["ip"]
            forward_results[rule["id"]] = value if isinstance(value, dict) else forward_result({**rule, "ip": ip}, value)
        route_results = {}
        for route in config["routes"]:
            upstream = several([(target, settle(value)) for target, value in upstreams[route["id"]]], guests)
            cert = settle(certificates[route["id"]])
            route_results[route["id"]] = {**worst(upstream, cert), "upstream": upstream, "certificate": cert}
            if route["id"] in ipv6:
                over6 = over_ipv6(settle(ipv6[route["id"]]), config["network"]["publicAddress6"])
                route_results[route["id"]] = {**worst(upstream, cert, over6), "upstream": upstream, "certificate": cert,
                                              "ipv6": over6}
        caddy_status = settle(caddy_future) if caddy_future else None
        admin_open = settle(admin_future) if admin_future else False

    guest_results = {
        gid: guest_result(guest, domains.get(guest["mac"]), table.get(guest["ip"]), libvirt_known,
                          networks[guest["networkId"]])
        for gid, guest in guests.items()
    }
    # A port that times out on a VM that doesn't answer at all says nothing about the port.
    silent = {gid for gid, item in guest_results.items() if item.get("label") == "Not answering"}
    unanswered = ("No answer", "Unreachable")
    for rule in config["forwards"]:
        if rule["guestId"] in silent and forward_results[rule["id"]].get("label") in unanswered:
            forward_results[rule["id"]] = result("warning", f"Can't check port {rule['targetPort']}: the VM itself "
                                                            "isn't answering.", label="VM not answering")
    for route in config["routes"]:
        upstream, cert = route_results[route["id"]]["upstream"], route_results[route["id"]]["certificate"]
        if route["guestId"] in silent and upstream.get("label") in unanswered:
            upstream = result("warning", "Can't check the web server: the VM itself isn't answering.",
                              label="VM not answering")
            route_results[route["id"]] = {**route_results[route["id"]], **worst(upstream, cert), "upstream": upstream,
                                          "certificate": cert}
    # A direct check gets a handshake from old Caddy; Cloudflare doesn't, so don't call it ready.
    old_caddy = old_caddy_message(facts.get("caddyVersion"))
    for route in config["routes"] if old_caddy else []:
        if route.get("cloudflareProxy"):
            upstream = route_results[route["id"]]["upstream"]
            cert = result("bad", old_caddy, label="Caddy too old")
            route_results[route["id"]] = {**route_results[route["id"]], **worst(upstream, cert), "upstream": upstream,
                                          "certificate": cert}
    services = {}
    if caddy_status is not None:
        services["caddy"] = {
            "active": result("ok", "Caddy is running."),
            "missing": result("bad", "Caddy isn't installed, so websites can't be served. Install it with: "
                                     "sudo apt install caddy"),
        }.get(caddy_status, result("bad", f"Caddy isn't running ({caddy_status}). Start it with: "
                                          "sudo systemctl start caddy"))
    if admin_open:
        services["caddyAdmin"] = result(
            "warning", "Caddy's admin API answers on port 2019 without a password, so any program on this host "
                       "can change what Caddy serves, including the sites in front of KVM Edge. Rerun install.sh "
                       "to move it to a socket only Caddy and root can use.", label="Caddy admin open")
    return {
        "checkedAt": datetime.fromtimestamp(clock(), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "guests": guest_results,
        "forwards": forward_results,
        "routes": route_results,
        "services": services,
    }
