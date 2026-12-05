"""A host behind a home router: the public address, router port forwards (UPnP),
and Cloudflare records that follow the address when it changes."""

from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
import re
import tempfile
import threading
import unittest
from urllib.error import URLError

from kvmedge import publicip, upnp
from kvmedge.model import InvalidConfig, behind_router, changes, outside_address, upgrade, validate
from kvmedge.publicdns import PublicDns
from kvmedge.store import Store
from kvmedge.watch import Watcher
from tests.test_dns_records import TOKEN, FakeCloudflare
from tests.test_model import example_config, legacy


LAN = "192.168.1.50"
PUBLIC = "93.184.215.14"


def home_config():
    config = example_config()
    config["network"]["ingressAddress"] = LAN
    return config


# ---------- a fake router

DESCRIPTION = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList><device><deviceList><device>
      <serviceList><service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>{control}</controlURL>
      </service></serviceList>
    </device></deviceList></device></deviceList>
  </device>
</root>"""


class FakeRouter:
    """Enough of a UPnP Internet Gateway Device, over real HTTP on 127.0.0.1."""

    def __init__(self, external=PUBLIC):
        self.external = external
        self.mappings = {}  # (protocol, port) -> {client, port, description, lease}
        self.permanent_only = False
        self.refuse = None  # (action, code, description)
        self.control = "/ctl/IPConn"
        self.actions = []
        router = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", 'text/xml; charset="utf-8"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/desc.xml":
                    return self.reply(200, DESCRIPTION.format(control=router.control))
                self.reply(404, "")

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                action = self.headers["SOAPAction"].strip('"').split("#")[1]
                arguments = dict(re.findall(r"<(New\w+)>([^<]*)</New\w+>", body))
                router.actions.append((action, arguments))
                status, result = router.handle(action, arguments)
                if status != 200:
                    code, text = result
                    return self.reply(500, f"""<?xml version="1.0"?><s:Envelope
                        xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>
                        <faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>
                        <UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode>
                        <errorDescription>{text}</errorDescription></UPnPError></detail></s:Fault></s:Body>
                        </s:Envelope>""")
                values = "".join(f"<{key}>{value}</{key}>" for key, value in result.items())
                self.reply(200, f"""<?xml version="1.0"?><s:Envelope
                    xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
                    <u:{action}Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">{values}
                    </u:{action}Response></s:Body></s:Envelope>""")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.location = f"http://127.0.0.1:{self.server.server_port}/desc.xml"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def handle(self, action, arguments):
        if self.refuse and self.refuse[0] == action:
            return 500, self.refuse[1:]
        key = (arguments.get("NewProtocol"), int(arguments.get("NewExternalPort", 0)))
        if action == "GetExternalIPAddress":
            return 200, {"NewExternalIPAddress": self.external}
        if action == "GetSpecificPortMappingEntry":
            entry = self.mappings.get(key)
            if not entry:
                return 500, ("714", "NoSuchEntryInArray")
            return 200, {"NewInternalPort": entry["port"], "NewInternalClient": entry["client"], "NewEnabled": "1",
                         "NewPortMappingDescription": entry["description"], "NewLeaseDuration": entry["lease"]}
        if action == "AddPortMapping":
            if self.permanent_only and arguments["NewLeaseDuration"] != "0":
                return 500, ("725", "OnlyPermanentLeasesSupported")
            existing = self.mappings.get(key)
            if existing and existing["client"] != arguments["NewInternalClient"]:
                return 500, ("718", "ConflictInMappingEntry")
            self.mappings[key] = {"client": arguments["NewInternalClient"], "port": arguments["NewInternalPort"],
                                  "description": arguments["NewPortMappingDescription"],
                                  "lease": arguments["NewLeaseDuration"]}
            return 200, {}
        if action == "DeletePortMapping":
            if key not in self.mappings:
                return 500, ("714", "NoSuchEntryInArray")
            del self.mappings[key]
            return 200, {}
        return 500, ("401", "Invalid Action")

    def find(self, source, gateway=None):
        return upnp.find_gateway(source, gateway, searcher=lambda *_: [self.location])


# ---------- configuration

class ConfigurationTests(unittest.TestCase):
    def test_new_configurations_detect_the_address_and_leave_upnp_off(self):
        network = home_config()["network"]
        self.assertTrue(network["publicAddressAuto"])
        self.assertFalse(network["upnp"])

    def test_upgrade_keeps_a_typed_address_and_detects_a_missing_one(self):
        typed = legacy(home_config())
        typed["network"]["publicAddress"] = PUBLIC
        self.assertFalse(upgrade(typed)["network"]["publicAddressAuto"])
        empty = legacy(home_config())
        self.assertTrue(upgrade(empty)["network"]["publicAddressAuto"])
        # A configuration saved by Phase 5c, with networks but without these fields.
        recent = home_config()
        for key in ("publicAddressAuto", "upnp"):
            del recent["network"][key]
        validate(upgrade(recent))
        self.assertEqual((recent["network"]["publicAddressAuto"], recent["network"]["upnp"]), (True, False))

    def test_switches_must_be_on_or_off(self):
        config = home_config()
        config["network"]["upnp"] = "yes"
        with self.assertRaises(InvalidConfig) as caught:
            validate(config)
        self.assertEqual([(p["section"], p["field"]) for p in caught.exception.errors], [("network", "upnp")])

    def test_changes_read_on_and_off(self):
        before = home_config()
        after = deepcopy(before)
        after["network"]["upnp"] = True
        after["network"]["publicAddress"] = PUBLIC
        texts = [change["text"] for change in changes(before, after)]
        self.assertIn("Open router ports with UPnP: off → on", texts)
        self.assertIn(f"Public address: (empty) → {PUBLIC}", texts)

    def test_outside_address(self):
        self.assertTrue(behind_router({"ingressAddress": LAN}))
        self.assertTrue(behind_router({"ingressAddress": "100.72.1.5"}))  # Carrier-grade NAT.
        self.assertFalse(behind_router({"ingressAddress": "93.184.216.4"}))
        self.assertFalse(behind_router({"ingressAddress": ""}))
        self.assertFalse(behind_router({"ingressAddress": "192.0.2.10"}))  # Documentation range: not a home LAN.
        self.assertEqual(outside_address({"ingressAddress": LAN, "publicAddress": ""}), "")
        self.assertEqual(outside_address({"ingressAddress": LAN, "publicAddress": PUBLIC}), PUBLIC)
        self.assertEqual(outside_address({"ingressAddress": "93.184.216.4", "publicAddress": ""}), "93.184.216.4")


# ---------- looking up the public address

class Reply(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class PublicAddressTests(unittest.TestCase):
    def test_reads_the_ip_line(self):
        self.assertEqual(publicip.parse_trace(f"fl=1\nh=1.1.1.1\nip={PUBLIC}\nts=1\n"), PUBLIC)
        self.assertIsNone(publicip.parse_trace("ip=2001:db8::1\n"))
        self.assertIsNone(publicip.parse_trace("ip=10.0.0.1\n"))
        self.assertIsNone(publicip.parse_trace("nothing here"))

    def test_tries_the_second_server_and_sends_nothing_identifying(self):
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.get_header("User-agent")))
            if len(seen) == 1:
                raise URLError("timed out")
            return Reply(f"ip={PUBLIC}\n".encode())

        self.assertEqual(publicip.lookup(opener), PUBLIC)
        self.assertEqual(seen, [("https://1.1.1.1/cdn-cgi/trace", "KVM-Edge"),
                                ("https://1.0.0.1/cdn-cgi/trace", "KVM-Edge")])

    def test_failure_explains_itself(self):
        def opener(request, timeout):
            raise URLError("Network is unreachable")

        with self.assertRaisesRegex(publicip.LookupFailed, "Network is unreachable.*over HTTPS"):
            publicip.lookup(opener)


# ---------- UPnP

class SearchTests(unittest.TestCase):
    def test_accepts_only_replies_pointing_at_their_sender(self):
        reply = b"HTTP/1.1 200 OK\r\nST: x\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n"
        self.assertEqual(upnp.parse_search_reply(reply, "192.168.1.1"), "http://192.168.1.1:5000/rootDesc.xml")
        self.assertIsNone(upnp.parse_search_reply(reply, "192.168.1.66"))
        self.assertIsNone(upnp.parse_search_reply(reply.replace(b"http:", b"file:"), "192.168.1.1"))
        self.assertIsNone(upnp.parse_search_reply(b"NOTIFY * HTTP/1.1\r\n\r\n", "192.168.1.1"))

    def test_search_puts_the_default_gateway_first(self):
        replies = [(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.9/d.xml\r\n\r\n", ("192.168.1.9", 1900)),
                   (b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1/d.xml\r\n\r\n", ("192.168.1.1", 1900))]

        class FakeSocket:
            sent = []

            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def bind(self, address):
                self.bound = address

            def setsockopt(self, *args):
                pass

            def settimeout(self, seconds):
                pass

            def sendto(self, data, address):
                FakeSocket.sent.append((data, address))

            def recvfrom(self, size):
                if not replies:
                    raise TimeoutError
                return replies.pop(0)

        found = upnp.search(LAN, "192.168.1.1", make_socket=FakeSocket)
        self.assertEqual(found, ["http://192.168.1.1/d.xml", "http://192.168.1.9/d.xml"])
        self.assertEqual(len(FakeSocket.sent), 2)
        self.assertTrue(all(address == upnp.SSDP for _, address in FakeSocket.sent))
        self.assertIn(b'MAN: "ssdp:discover"', FakeSocket.sent[0][0])


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.router = FakeRouter()
        self.addCleanup(self.router.close)

    def gateway(self):
        return self.router.find(LAN)

    def test_adds_reads_and_removes_a_forward(self):
        gateway = self.gateway()
        self.assertEqual(gateway.external_address(), PUBLIC)
        self.assertIsNone(gateway.get("TCP", 2222))
        gateway.add("TCP", 2222, LAN, "KVM Edge: test")
        self.assertEqual(gateway.get("TCP", 2222), {"client": LAN, "port": "2222", "description": "KVM Edge: test",
                                                    "lease": str(upnp.LEASE)})
        gateway.delete("TCP", 2222)
        self.assertEqual(self.router.mappings, {})

    def test_falls_back_to_a_permanent_forward(self):
        self.router.permanent_only = True
        self.gateway().add("UDP", 51820, LAN, "KVM Edge: wg")
        self.assertEqual(self.router.mappings[("UDP", 51820)]["lease"], "0")

    def test_router_errors_carry_their_code(self):
        self.router.refuse = ("AddPortMapping", "606", "Action not authorized")
        with self.assertRaises(upnp.UpnpError) as caught:
            self.gateway().add("TCP", 2222, LAN, "x")
        self.assertEqual((str(caught.exception), caught.exception.code), ("Action not authorized (error 606)", "606"))

    def test_refuses_a_control_url_on_another_machine(self):
        self.router.control = "http://192.0.2.80/ctl"
        with self.assertRaisesRegex(upnp.UpnpError, "another machine"):
            self.gateway()

    def test_refuses_entity_declarations(self):
        with self.assertRaisesRegex(upnp.UpnpError, "plain XML"):
            upnp.parse_xml(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>')

    def test_no_router_says_how_to_fix_it(self):
        with self.assertRaisesRegex(upnp.UpnpError, "Turn on UPnP"):
            upnp.find_gateway(LAN, searcher=lambda *_: [])


class SyncTests(unittest.TestCase):
    def setUp(self):
        self.router = FakeRouter()
        self.addCleanup(self.router.close)
        self.gateway = self.router.find(LAN)

    def test_mappings_cover_websites_and_forwards(self):
        self.assertEqual(upnp.mappings(home_config()), [
            ("TCP", 80, "websites (HTTP)"), ("TCP", 443, "websites (HTTPS)"),
            ("TCP", 2222, "TCP 2222 → web:22"), ("UDP", 2222, "UDP 2222 → web:53")])
        config = home_config()
        config["routes"].clear()
        self.assertEqual([port for _, port, _ in upnp.mappings(config)], [2222, 2222])
        config["access"].update(mode="hostname", hostname="kvm.example.com")
        self.assertEqual([port for _, port, _ in upnp.mappings(config)], [80, 443, 2222, 2222])

    def test_forwards_wanted_ports_and_reports_conflicts(self):
        self.router.mappings[("TCP", 443)] = {"client": "192.168.1.20", "port": "443", "description": "NAS",
                                              "lease": "0"}
        results, owned = upnp.sync(self.gateway, LAN, upnp.mappings(home_config()), [])
        self.assertEqual(results["TCP:443"]["status"], "conflict")
        self.assertIn("already forwards TCP 443 to 192.168.1.20 (NAS)", results["TCP:443"]["message"])
        self.assertEqual({key: result["status"] for key, result in results.items() if key != "TCP:443"},
                         {"TCP:80": "ok", "TCP:2222": "ok", "UDP:2222": "ok"})
        self.assertEqual(self.router.mappings[("TCP", 2222)]["description"], "KVM Edge: TCP 2222 → web:22")
        self.assertEqual(self.router.mappings[("TCP", 443)]["client"], "192.168.1.20")  # Left alone.
        self.assertEqual(sorted((item["protocol"], item["port"]) for item in owned),
                         [("TCP", 80), ("TCP", 2222), ("UDP", 2222)])

    def test_a_forward_set_up_by_hand_is_left_alone(self):
        self.router.mappings[("TCP", 2222)] = {"client": LAN, "port": "2222", "description": "ssh", "lease": "0"}
        results, owned = upnp.sync(self.gateway, LAN, [("TCP", 2222, "x")], [])
        self.assertEqual(results["TCP:2222"]["status"], "ok")
        self.assertEqual(owned, [])
        self.assertEqual(self.router.mappings[("TCP", 2222)]["description"], "ssh")

    def test_removes_only_its_own_forwards(self):
        _, owned = upnp.sync(self.gateway, LAN, [("TCP", 2222, "x"), ("TCP", 8000, "y")], [])
        # Someone repointed 8000 by hand meanwhile: it isn't KVM Edge's to remove any more.
        self.router.mappings[("TCP", 8000)].update(client="192.168.1.20", description="game")
        _, owned = upnp.sync(self.gateway, LAN, [], owned)
        self.assertEqual(owned, [])
        self.assertEqual(list(self.router.mappings), [("TCP", 8000)])

    def test_external_address_notes(self):
        self.assertIsNone(upnp.external_note(PUBLIC, PUBLIC))
        self.assertEqual(upnp.external_note("100.72.1.5", PUBLIC)["status"], "bad")
        self.assertIn("carrier-grade NAT", upnp.external_note("100.72.1.5", PUBLIC)["message"])
        self.assertIn("another router", upnp.external_note("192.168.0.2", PUBLIC)["message"])
        self.assertIn("VPN", upnp.external_note("93.184.216.9", PUBLIC)["message"])
        self.assertIsNone(upnp.external_note("", PUBLIC))


# ---------- the background watcher

class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class WatcherTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.store = Store(self.root / "ui")
        self.store.commit(0, home_config())
        self.lookups = []
        self.address = PUBLIC
        self.deploys, self.follows = [], []
        self.applied = None
        self.router = FakeRouter()
        self.addCleanup(self.router.close)
        self.clock = FakeClock()
        self.watcher = self.make()

    def make(self):
        return Watcher(self.store, self.root / "ui" / "router.json", applied=lambda: self.applied,
                       deploy=self.deploy, follow_dns=self.follow, lookup=self.lookup,
                       find_gateway=self.router.find, clock=self.clock)

    def lookup(self):
        self.lookups.append(self.clock.now)
        if isinstance(self.address, Exception):
            raise self.address
        return self.address

    def deploy(self, before, revision):
        self.deploys.append((before, revision))
        return {"applied": True, "message": "The firewall was updated."}

    def follow(self, old, new):
        self.follows.append((old, new))
        return {"done": [f"Pointed app.example.com at {new}"]}

    def saved(self):
        return self.store.get()

    def test_fills_in_the_address_as_a_detected_revision(self):
        self.watcher.tick()
        saved = self.saved()
        self.assertEqual((saved["revision"], saved["config"]["network"]["publicAddress"]), (2, PUBLIC))
        self.assertEqual(self.store.history()[0]["by"], "detected")
        self.assertIsNone(self.store.history()[1]["by"])
        self.assertEqual(self.deploys, [(1, 2)])
        self.assertEqual(self.follows, [])  # Nothing pointed at an older address.
        self.assertEqual(self.watcher.state()["public"]["address"], PUBLIC)

    def test_looks_again_only_when_due(self):
        self.watcher.tick()
        self.watcher.tick()
        self.assertEqual(len(self.lookups), 1)
        self.clock.now += 601
        self.watcher.tick()
        self.assertEqual(len(self.lookups), 2)
        self.assertEqual(self.saved()["revision"], 2)  # The same address saves nothing.

    def test_a_new_address_updates_the_firewall_and_dns(self):
        self.watcher.tick()
        self.address = "93.184.215.34"
        self.clock.now += 601
        self.watcher.tick()
        self.assertEqual(self.saved()["config"]["network"]["publicAddress"], "93.184.215.34")
        self.assertEqual(self.deploys, [(1, 2), (2, 3)])
        self.assertEqual(self.follows, [(PUBLIC, "93.184.215.34")])
        change = self.watcher.state()["lastChange"]
        self.assertEqual((change["from"], change["to"], change["revision"]), (PUBLIC, "93.184.215.34", 3))
        # Remembered across a restart.
        self.assertEqual(self.make().state()["lastChange"], change)

    def test_nothing_is_looked_up_for_a_public_ingress_or_a_typed_address(self):
        config = self.saved()["config"]
        config["network"]["ingressAddress"] = "93.184.216.4"
        self.store.commit(1, config)
        self.watcher.tick()
        config["network"].update(ingressAddress=LAN, publicAddressAuto=False, publicAddress="93.184.216.30")
        self.store.commit(2, config)
        self.watcher.tick()
        self.assertEqual(self.lookups, [])
        # Asking still looks, but doesn't overwrite what was typed.
        self.assertEqual(self.watcher.detect_now()["public"]["address"], PUBLIC)
        self.assertEqual(self.saved()["config"]["network"]["publicAddress"], "93.184.216.30")

    def test_a_failed_lookup_is_reported_and_retried_sooner(self):
        self.address = publicip.LookupFailed("Couldn't look up the public address (offline).")
        self.watcher.tick()
        self.assertIn("offline", self.watcher.state()["public"]["error"])
        self.address = PUBLIC
        self.clock.now += 121
        self.watcher.tick()
        self.assertEqual(self.saved()["config"]["network"]["publicAddress"], PUBLIC)

    def test_router_forwards_follow_the_applied_revision(self):
        self.watcher.tick()
        self.assertEqual(self.router.mappings, {})  # Nothing applied yet.
        applied = self.saved()["config"]
        applied["network"]["upnp"] = True
        self.applied = applied
        self.watcher.tick()
        self.assertEqual(sorted(self.router.mappings), [("TCP", 80), ("TCP", 443), ("TCP", 2222), ("UDP", 2222)])
        router = self.watcher.state()["router"]
        self.assertEqual((router["enabled"], router["external"], router["note"]), (True, PUBLIC, None))
        self.assertEqual(router["ports"]["TCP:2222"]["status"], "ok")
        # A forward removed and applied: its router forward goes too.
        applied = deepcopy(applied)
        applied["forwards"] = [rule for rule in applied["forwards"] if rule["protocol"] == "tcp"]
        self.applied = applied
        self.watcher.tick()
        self.assertNotIn(("UDP", 2222), self.router.mappings)
        # Turning UPnP off removes the rest, even after a restart.
        applied = deepcopy(applied)
        applied["network"]["upnp"] = False
        self.applied = applied
        self.watcher = self.make()
        self.watcher.tick()
        self.assertEqual(self.router.mappings, {})
        self.assertIsNone(self.watcher.state()["router"])

    def test_router_forwards_are_renewed(self):
        applied = self.saved()["config"]
        applied["network"]["upnp"] = True
        self.applied = applied
        self.watcher.tick()
        adds = lambda: sum(1 for action, _ in self.router.actions if action == "AddPortMapping")  # noqa: E731
        first = adds()
        self.watcher.tick()
        self.assertEqual(adds(), first)
        self.clock.now += 1201
        self.watcher.tick()
        self.assertEqual(adds(), 2 * first)

    def test_no_router_is_reported(self):
        applied = self.saved()["config"]
        applied["network"]["upnp"] = True
        self.applied = applied
        self.watcher.find_gateway = lambda *_: upnp.find_gateway(LAN, searcher=lambda *_: [])
        self.watcher.tick()
        self.assertIn("Turn on UPnP", self.watcher.state()["router"]["error"])


# ---------- Cloudflare follows the address

class FollowTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.cloud = FakeCloudflare()
        self.dns = PublicDns(Path(handle.name) / "dns-provider.json", client=self.cloud.client)
        self.dns.connect(TOKEN)

    def contents(self):
        return {(r["name"], r["content"]) for r in self.cloud.records}

    def test_repoints_only_records_that_pointed_at_the_old_address(self):
        self.cloud.add("A", "app.example.com", PUBLIC)
        self.cloud.add("A", "kvm.example.com", "192.0.2.99")  # Wrong before: still waits for review.
        result = self.dns.follow(["app.example.com", "kvm.example.com", "new.example.com"], PUBLIC, "93.184.215.34")
        self.assertEqual(result, {"done": ["Pointed app.example.com at 93.184.215.34"]})
        self.assertEqual(self.contents(), {("app.example.com", "93.184.215.34"), ("kvm.example.com", "192.0.2.99")})

    def test_can_be_turned_off(self):
        self.cloud.add("A", "app.example.com", PUBLIC)
        self.dns.set_follow(False)
        self.assertFalse(self.dns.summary()["follow"])
        self.assertIsNone(self.dns.follow(["app.example.com"], PUBLIC, "93.184.215.34"))
        self.assertEqual(self.contents(), {("app.example.com", PUBLIC)})

    def test_reports_cloudflare_errors(self):
        self.cloud.add("A", "app.example.com", PUBLIC)
        self.cloud.fail = ("PATCH", 403, "Authentication error")
        result = self.dns.follow(["app.example.com"], PUBLIC, "93.184.215.34")
        self.assertEqual(result["done"], [])
        self.assertIn("Couldn't point app.example.com at 93.184.215.34", result["error"])


# ---------- applying a detected address

class FakeAgent:
    def __init__(self, applied, plan_steps):
        self.status = {"applied": applied, "pending": None}
        self.plan_steps = plan_steps
        self.calls = []

    def call(self, command, **arguments):
        self.calls.append((command, arguments))
        if command == "status":
            return self.status
        if command == "plan":
            return {"revision": 2, "steps": self.plan_steps}
        if command == "apply":
            return {"pending": {"revision": arguments["revision"]}}
        return {}


class DeployDetectedTests(unittest.TestCase):
    def setUp(self):
        import app
        self.app = app
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.store = Store(Path(handle.name))
        self.store.commit(0, home_config())
        detected = home_config()
        detected["network"]["publicAddress"] = PUBLIC
        self.store.commit(1, detected, by="detected")

    def run_with(self, applied_config, steps):
        server = type("Server", (), {})()
        server.store = self.store
        server.agent = FakeAgent({"revision": 1, "appliedAt": "x", "config": applied_config}, steps)
        return server, self.app.deploy_detected(server, 1, 2)

    def test_applies_and_confirms_a_firewall_only_change(self):
        server, result = self.run_with(home_config(), [{"component": "firewall", "disruptive": False}])
        self.assertTrue(result["applied"])
        self.assertEqual([command for command, _ in server.agent.calls], ["status", "plan", "apply", "confirm"])

    def test_leaves_it_when_other_changes_are_waiting(self):
        older = home_config()
        older["forwards"].pop()
        server, result = self.run_with(older, [{"component": "firewall", "disruptive": False}])
        self.assertFalse(result["applied"])
        self.assertIn("along with your other changes", result["message"])
        self.assertNotIn("apply", [command for command, _ in server.agent.calls])

    def test_leaves_a_plan_that_touches_more_than_the_firewall(self):
        server, result = self.run_with(home_config(), [{"component": "network", "disruptive": True}])
        self.assertFalse(result["applied"])
        self.assertNotIn("apply", [command for command, _ in server.agent.calls])


if __name__ == "__main__":
    unittest.main()
