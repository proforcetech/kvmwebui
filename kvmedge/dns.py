"""Check whether each routed hostname's DNS records point at this host."""

from concurrent.futures import ThreadPoolExecutor, wait
import ipaddress
import socket
import threading
import time


TIMEOUT = 4
CACHE_SECONDS = 30

_cache = {}
_cache_lock = threading.Lock()


def resolve(domain, family):
    try:
        infos = socket.getaddrinfo(domain, None, family, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({info[4][0] for info in infos})


def classify(domain, ipv4, ipv6, expected, expected6=None):
    """Describe one hostname's records relative to the addresses DNS should use. Without
    expected6, AAAA records are flagged: this host has no IPv6 address for visitors."""
    result = {"domain": domain, "ipv4": ipv4, "ipv6": ipv6, "expected": expected, "expected6": expected6}
    if not ipv4:
        return {**result, "status": "missing",
                "message": f"No A record found. Create one pointing {domain} to {expected or 'your public IP'}."}
    if not expected:
        return {**result, "status": "unknown", "message": "Set the ingress address to verify this record."}
    if not ipaddress.IPv4Address(expected).is_global:
        return {**result, "status": "unverified",
                "message": f"Resolves to {', '.join(ipv4)}. This host is behind a router and its public IPv4 "
                           "address isn't known yet. Turn on automatic detection in Network settings, or enter "
                           "the address there, so this can be checked."}
    if ipv4 == [expected]:
        message = "Points to this host."
        status = "ok"
    elif expected in ipv4:
        others = ", ".join(a for a in ipv4 if a != expected)
        message = f"Also points to {others}. Remove the extra A records."
        status = "partial"
    else:
        message = f"Points to {', '.join(ipv4)}, not {expected}. Update the A record."
        status = "mismatch"
    if status != "ok":
        return {**result, "status": status, "message": message}
    if expected6:
        wanted = ipaddress.IPv6Address(expected6)
        found = {ipaddress.IPv6Address(item) for item in ipv6 if ":" in item}
        if not found:
            return {**result, "status": "partial", "message": f"Points to this host over IPv4. Create an AAAA record "
                                                              f"pointing {domain} to {expected6} for IPv6 visitors."}
        if found != {wanted}:
            others = ", ".join(sorted(str(item) for item in found - {wanted}))
            fix = "Remove the extra AAAA records" if wanted in found else f"Point the AAAA record at {expected6}"
            return {**result, "status": "mismatch", "message": f"IPv6 visitors are sent to {others}, not this host. {fix}."}
        return {**result, "status": "ok", "message": "Points to this host, over IPv4 and IPv6."}
    if ipv6:
        return {**result, "status": "partial",
                "message": "Has AAAA (IPv6) records too. Remove them, or enter this host's public IPv6 address in "
                           "Network settings if they point here, or some visitors won't connect."}
    return {**result, "status": status, "message": message}


def check(domains, expected, resolver=resolve, timeout=TIMEOUT, refresh=False, expected6=None):
    """Return a check result for each domain, in the order given."""
    results, pending = {}, {}
    now = time.monotonic()
    with _cache_lock:
        for domain in [] if refresh else domains:
            cached = _cache.get((domain, expected, expected6, resolver))
            if cached and now - cached[0] < CACHE_SECONDS:
                results[domain] = cached[1]
    pool = ThreadPoolExecutor(max_workers=8)
    try:
        for domain in domains:
            if domain not in results:
                pending[domain] = (pool.submit(resolver, domain, socket.AF_INET),
                                   pool.submit(resolver, domain, socket.AF_INET6))
        wait([f for pair in pending.values() for f in pair], timeout=timeout)
        for domain, (v4, v6) in pending.items():
            if not (v4.done() and v6.done()):
                results[domain] = {"domain": domain, "ipv4": [], "ipv6": [], "expected": expected,
                                   "status": "timeout", "message": "The DNS lookup timed out. Try again."}
                continue
            results[domain] = classify(domain, v4.result(), v6.result(), expected, expected6)
            with _cache_lock:
                _cache[(domain, expected, expected6, resolver)] = (now, results[domain])
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return [results[domain] for domain in domains]


def expected_address(network):
    """DNS should point at the public address when one is set, else the ingress address."""
    return network.get("publicAddress") or network.get("ingressAddress") or None


def expected_address6(network):
    """The IPv6 address AAAA records should hold, or None for none."""
    return network.get("publicAddress6") or None
