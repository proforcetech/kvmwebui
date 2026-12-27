from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

from kvmedge import safehttp
from kvmedge.safehttp import (NoDowngrade, PublicHTTPSConnection, Refused, checked_connection, credentialed_opener,
                              public, public_opener)
from kvmedge.volumes import Storage
from tests.fakes import FakeLibvirt
from tests.test_storage import wait


class Peer:
    """A connected socket, as far as checked_connection looks at one."""

    def __init__(self, address):
        self.address, self.closed = address, False

    def getpeername(self):
        return (self.address, 443)

    def close(self):
        self.closed = True


class Listener:
    """A TCP port on 127.0.0.1 that records whether anything was sent to it."""

    def __init__(self):
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.received = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            connection, _ = self.socket.accept()
        except OSError:
            return
        with connection:
            connection.settimeout(2)
            try:
                self.received.append(connection.recv(1024))
            except OSError:
                self.received.append(b"")

    def close(self):
        self.socket.close()
        self.thread.join(3)


class PublicAddressTests(unittest.TestCase):
    def test_only_public_addresses_count(self):
        for address in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "100.64.0.1",
                        "0.0.0.0", "::1", "fe80::1%eth0", "fd00::5", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
                        "224.0.0.1", "ff02::1", "not an address"):
            with self.subTest(address):
                self.assertFalse(public(address))
        for address in ("1.1.1.1", "151.101.2.132", "2a04:4e42::644", "::ffff:1.1.1.1"):
            with self.subTest(address):
                self.assertTrue(public(address))

    def test_a_connection_to_a_private_address_is_closed(self):
        peers = []

        def create(address, *arguments, **options):
            peers.append(Peer("10.0.0.7"))
            return peers[-1]

        with self.assertRaisesRegex(Refused, r"nas.example.com is at 10.0.0.7, which isn't a public address"):
            checked_connection(create)(("nas.example.com", 443), 30)
        self.assertTrue(peers[0].closed)
        peer = Peer("151.101.2.132")
        self.assertIs(checked_connection(lambda *_args, **_options: peer)(("deb.debian.org", 443)), peer)
        self.assertFalse(peer.closed)


def without_proxies(test):
    """A proxy in the environment would take these requests elsewhere."""
    proxies = {key: "" for key in os.environ if key.lower().endswith("_proxy")}
    patcher = mock.patch.dict(os.environ, proxies)
    patcher.start()
    test.addCleanup(patcher.stop)


class PublicOpenerTests(unittest.TestCase):
    def setUp(self):
        without_proxies(self)

    def test_a_name_for_this_host_is_refused_before_anything_is_sent(self):
        listener = Listener()
        self.addCleanup(listener.close)
        for url in (f"https://localhost:{listener.port}/x.iso", f"https://127.1:{listener.port}/x.iso",
                    f"https://2130706433:{listener.port}/x.iso"):
            with self.subTest(url), self.assertRaises(urllib.error.URLError) as caught:
                public_opener().open(url, timeout=5)
            self.assertIn("isn't a public address", str(caught.exception.reason))
        listener.thread.join(3)
        self.assertEqual(listener.received, [b""])  # Not even the TLS handshake.

    def test_through_a_proxy_the_proxy_is_trusted_to_decide(self):
        connection = PublicHTTPSConnection("proxy.lan", 3128)
        self.assertIsNot(connection._create_connection, socket.create_connection)
        connection.set_tunnel("deb.debian.org", 443)
        self.assertIs(connection._create_connection, socket.create_connection)

    def test_a_download_from_a_private_address_fails(self):
        listener = Listener()
        self.addCleanup(listener.close)
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        pool = Path(handle.name) / "isos"
        pool.mkdir()
        libvirt = FakeLibvirt()
        libvirt.pools["isos"] = {"path": str(pool), "type": "dir", "active": True, "autostart": True}
        storage = Storage(libvirt.run, Path(handle.name) / "uploads", log=lambda _: None)
        job = storage.download("isos", f"https://localhost:{listener.port}/debian.iso", None, None)["job"]
        done = wait(storage.list_jobs, job["id"])
        self.assertEqual(done["state"], "failed")
        self.assertIn("isn't a public address", done["error"])
        self.assertEqual(list(pool.iterdir()), [])


class RedirectTests(unittest.TestCase):
    def setUp(self):
        without_proxies(self)

    def serve(self, location):
        seen = []

        class Answer(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(302 if location and self.path == "/start" else 200)
                if location and self.path == "/start":
                    self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}", seen

    def test_credentials_never_follow_a_redirect(self):
        elsewhere, elsewhere_seen = self.serve(None)
        start, seen = self.serve(f"{elsewhere}/collect")
        request = urllib.request.Request(f"{start}/start", headers={"Authorization": "Bearer secret"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            credentialed_opener().open(request, timeout=5)
        caught.exception.close()
        self.assertEqual(caught.exception.code, 302)
        self.assertEqual(seen, [("/start", "Bearer secret")])
        self.assertEqual(elsewhere_seen, [])

    def test_webhooks_never_go_from_https_to_http(self):
        handler = NoDowngrade()
        secure = urllib.request.Request("https://hooks.example.com/x", data=b"{}", method="POST")
        with self.assertRaisesRegex(Refused, "plain http://"):
            handler.redirect_request(secure, None, 301, "Moved", {}, "http://hooks.example.com/x")
        plain = urllib.request.Request("http://ntfy.lan/x")
        self.assertEqual(handler.redirect_request(plain, None, 302, "Found", {}, "http://ntfy.lan/y").full_url,
                         "http://ntfy.lan/y")
        self.assertEqual(handler.redirect_request(plain, None, 302, "Found", {}, "https://ntfy.lan/y").full_url,
                         "https://ntfy.lan/y")

    def test_the_callers_use_these_openers(self):
        from kvmedge.alerts import Alerts
        from kvmedge.destinations import S3
        from kvmedge.publicdns import Cloudflare

        def handlers(opener):
            return {type(handler) for handler in opener.handlers}

        s3 = S3("https://s3.example.com", "us-east-1", "bucket", "", "AKIAEXAMPLEKEY12", "secret-key-1234")
        self.assertIn(safehttp.NoRedirects, handlers(s3.opener))
        self.assertIn(safehttp.NoRedirects, handlers(Cloudflare("t" * 40).opener.__self__))
        self.assertIn(safehttp.NoDowngrade, handlers(Alerts().opener.__self__))
        self.assertTrue({safehttp.PublicHTTPSHandler, safehttp.HttpsRedirects}
                        <= handlers(Storage(lambda *_: None, "/nonexistent").opener))


if __name__ == "__main__":
    unittest.main()
