"""Outbound HTTP for a process running as root, with the checks each kind of request needs.

- public_opener() is for downloads from an address someone pastes. Every connection it
  makes must reach a public address, including the ones a redirect leads to. The check is
  on the address actually connected to, after DNS: a name that resolves to 127.0.0.1, the
  LAN, or a cloud's metadata address is refused. So is a name that answers differently
  between a check and the connection, and an address written in a form only the resolver
  reads, such as https://2130706433/. Redirects are followed only to https:// addresses.
  Through a proxy, the connection is to the proxy, which then decides where it goes.
- credentialed_opener() is for APIs that get a key with every request: Cloudflare's and S3
  storage. It refuses redirects, because urllib would send the Authorization header to
  wherever one points. The redirect comes back as the HTTPError it is.
- no_downgrade_opener() is for webhooks: redirects are followed, but never from https:// to
  http://, where what's sent could be read on the way.
"""

import http.client
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request


class Refused(urllib.error.URLError):
    """A connection or redirect these rules don't allow."""


def public(address):
    """Whether an address, as a socket reports it, is a public one."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def checked_connection(create=socket.create_connection):
    """socket.create_connection, refusing to stay connected to an address that isn't public."""

    def connect(address, *arguments, **options):
        sock = create(address, *arguments, **options)
        try:
            peer = sock.getpeername()[0]
        except OSError:
            sock.close()
            raise
        if not public(peer):
            sock.close()
            raise Refused(f"{address[0]} is at {peer}, which isn't a public address")
        return sock

    return connect


class PublicHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *arguments, **options):
        super().__init__(*arguments, **options)
        self._create_connection = checked_connection(self._create_connection)

    def set_tunnel(self, *arguments, **options):
        # Through a proxy the socket's peer is the proxy, which is often on the LAN.
        super().set_tunnel(*arguments, **options)
        self._create_connection = socket.create_connection


class PublicHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, request):
        return self.do_open(PublicHTTPSConnection, request, context=self._context)


class HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to other https:// addresses."""

    def redirect_request(self, request, fp, code, message, headers, url):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise Refused(f"the download redirected to a non-HTTPS address ({url})")
        return super().redirect_request(request, fp, code, message, headers, url)


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Don't follow redirects: urllib then raises the 3xx answer as an HTTPError."""

    def redirect_request(self, request, fp, code, message, headers, url):
        return None


class NoDowngrade(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but not from https:// to http://."""

    def redirect_request(self, request, fp, code, message, headers, url):
        if request.type == "https" and urllib.parse.urlsplit(url).scheme != "https":
            raise Refused(f"it redirected from https:// to a plain http:// address ({url})")
        return super().redirect_request(request, fp, code, message, headers, url)


def public_opener():
    return urllib.request.build_opener(PublicHTTPSHandler(), HttpsRedirects)


def credentialed_opener():
    return urllib.request.build_opener(NoRedirects)


def no_downgrade_opener():
    return urllib.request.build_opener(NoDowngrade)
