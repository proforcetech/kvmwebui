"""Find this host's public IPv4 address when it sits behind a router.

A router doing NAT keeps the public address to itself, so ask a server on the
internet which address our connection came from. Cloudflare's trace page
answers with just that, over HTTPS, and connecting to 1.1.1.1 by address makes
sure the answer is the IPv4 one.
"""

import ipaddress
from urllib.error import URLError
from urllib.request import Request, urlopen


TRACE_URLS = ("https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace")
TIMEOUT = 8
MAX_REPLY = 4096


class LookupFailed(RuntimeError):
    pass


def parse_trace(text):
    """The global IPv4 address in a trace reply, or None."""
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "ip":
            try:
                found = ipaddress.IPv4Address(value.strip())
            except ValueError:
                return None
            return str(found) if found.is_global else None
    return None


def lookup(opener=urlopen, urls=TRACE_URLS, timeout=TIMEOUT):
    """This host's public IPv4 address, as the internet sees it."""
    reasons = []
    for url in urls:
        request = Request(url, headers={"User-Agent": "KVM-Edge"})
        try:
            with opener(request, timeout=timeout) as response:
                text = response.read(MAX_REPLY).decode("utf-8", "replace")
        except (URLError, OSError, ValueError) as error:
            reasons.append(str(getattr(error, "reason", error)))
            continue
        address = parse_trace(text)
        if address:
            return address
        reasons.append("the reply had no public IPv4 address")
    raise LookupFailed("Couldn't look up the public address (" + "; ".join(dict.fromkeys(reasons)) + "). "
                       "Check that this host can reach the internet over HTTPS.")
