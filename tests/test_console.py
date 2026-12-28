"""Consoles: the agent opening them, the tickets, and the WebSocket bridge."""

import base64
import grp
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import socket
import struct
import tempfile
import termios
import threading
import time
import unittest
from unittest import mock

import app
from kvmedge import agent as agent_protocol, vms, websocket
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.console import Consoles
from kvmedge.machines import Machines, VmError
from kvmedge.tickets import Busy, Tickets
from tests.fakes import FakeHost, FakeLibvirt

WEB = "11111111-2222-3333-4444-555555555555"


def masked(opcode, payload=b"", final=True, mask=b"\x01\x02\x03\x04"):
    """A frame as a browser sends it."""
    size = len(payload)
    first = (0x80 if final else 0) | opcode
    if size < 126:
        head = struct.pack("!BB", first, 0x80 | size)
    elif size < 1 << 16:
        head = struct.pack("!BBH", first, 0x80 | 126, size)
    else:
        head = struct.pack("!BBQ", first, 0x80 | 127, size)
    return head + mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))


def read_frame(sock):
    """One server frame: (opcode, payload)."""
    def exactly(count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data
    first, second = exactly(2)
    size = second & 0x7F
    if size == 126:
        size = struct.unpack("!H", exactly(2))[0]
    elif size == 127:
        size = struct.unpack("!Q", exactly(8))[0]
    assert not second & 0x80, "server frames are never masked"
    return first & 0x0F, exactly(size)


def devices(uuid, inner):
    return (f"<domain type='kvm'><name>web</name><uuid>{uuid}</uuid><memory unit='KiB'>1048576</memory>"
            f"<vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os><devices>{inner}</devices></domain>")


class FrameTests(unittest.TestCase):
    def test_accept_key_matches_the_rfc_example(self):
        self.assertEqual(websocket.accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_reader_unmasks_and_waits_for_whole_frames(self):
        reader = websocket.Reader()
        data = masked(websocket.BINARY, b"hello") + masked(websocket.PING, b"p")
        self.assertEqual(reader.feed(data[:4]), [])
        self.assertEqual(reader.feed(data[4:]), [(websocket.BINARY, b"hello"), (websocket.PING, b"p")])
        long = os.urandom(70_000)
        self.assertEqual(reader.feed(masked(websocket.BINARY, long)), [(websocket.BINARY, long)])
        medium = os.urandom(300)
        self.assertEqual(reader.feed(masked(websocket.CONTINUATION, medium, final=False)), [(websocket.CONTINUATION, medium)])

    def test_reader_refuses_what_browsers_never_send(self):
        with self.assertRaisesRegex(websocket.ProtocolError, "masked"):
            websocket.Reader().feed(b"\x82\x01x")
        with self.assertRaisesRegex(websocket.ProtocolError, "Reserved"):
            websocket.Reader().feed(b"\xc2\x81abcdx")
        with self.assertRaisesRegex(websocket.ProtocolError, "Control frames"):
            websocket.Reader().feed(masked(websocket.PING, b"x" * 126))
        with self.assertRaises(websocket.ProtocolError) as caught:
            websocket.Reader(max_frame=10).feed(masked(websocket.BINARY, b"x" * 11))
        self.assertEqual(caught.exception.code, websocket.TOO_BIG)

    def test_server_frames(self):
        self.assertEqual(websocket.frame(websocket.BINARY, b"ab"), b"\x82\x02ab")
        self.assertEqual(websocket.frame(websocket.BINARY, b"x" * 200)[:4], b"\x82\x7e\x00\xc8")
        self.assertEqual(websocket.close_frame(1000, "bye"), b"\x88\x05\x03\xe8bye")


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.browser, self.server_side = socket.socketpair()
        self.vm, self.target = socket.socketpair()
        self.stop_with = None
        self.result = None
        target = self.target.detach()
        self.addCleanup(os.close, target)

        def run():
            self.result = websocket.bridge(self.server_side, target, stopped=lambda: self.stop_with, tick=0.05)
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.browser.settimeout(5)
        self.vm.settimeout(5)

    def tearDown(self):
        # The browser going away ends the bridge; only then close what it was using.
        self.browser.close()
        self.thread.join(5)
        for sock in (self.server_side, self.vm):
            sock.close()

    def test_bytes_go_both_ways(self):
        self.browser.sendall(masked(websocket.BINARY, b"key press") + masked(websocket.TEXT, b"!"))
        received = b""
        while len(received) < 10:
            received += self.vm.recv(100)
        self.assertEqual(received, b"key press!")
        self.vm.sendall(b"screen update")
        self.assertEqual(read_frame(self.browser), (websocket.BINARY, b"screen update"))
        self.browser.sendall(masked(websocket.PING, b"hi"))
        self.assertEqual(read_frame(self.browser), (websocket.PONG, b"hi"))

    def test_the_vm_side_closing_ends_it(self):
        self.vm.close()
        opcode, payload = read_frame(self.browser)
        self.assertEqual((opcode, struct.unpack("!H", payload[:2])[0], payload[2:]),
                         (websocket.CLOSE, 1000, b"The console closed."))
        self.thread.join(5)
        self.assertEqual(self.result, (1000, "The console closed."))

    def test_the_browser_closing_ends_it(self):
        self.browser.sendall(masked(websocket.CLOSE, struct.pack("!H", 1000)))
        self.assertEqual(read_frame(self.browser)[0], websocket.CLOSE)
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_stopping_from_outside(self):
        self.stop_with = (4001, "Opened elsewhere.")
        opcode, payload = read_frame(self.browser)
        self.assertEqual((opcode, struct.unpack("!H", payload[:2])[0]), (websocket.CLOSE, 4001))
        self.thread.join(5)
        self.assertEqual(self.result, (4001, "Opened elsewhere."))

    def test_unmasked_frames_close_it(self):
        self.browser.sendall(b"\x82\x01x")
        opcode, payload = read_frame(self.browser)
        self.assertEqual((opcode, struct.unpack("!H", payload[:2])[0]), (websocket.CLOSE, websocket.PROTOCOL_ERROR))


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.root = Path(self.handle.name).resolve()
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, state="running")
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        pattern = re.compile(re.escape(str(self.root)) + r"/domain-[^/]+/vnc\.sock")
        self.consoles = Consoles(self.machines, vnc_socket=pattern)

    def tearDown(self):
        self.handle.cleanup()

    def live(self, inner):
        self.libvirt.domains[WEB]["live"] = devices(WEB, inner)

    def listening(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(path))
        server.listen(1)
        self.addCleanup(server.close)
        return server

    def test_vnc_socket(self):
        path = self.root / "domain-1-web" / "vnc.sock"
        server = self.listening(path)
        self.live(f"<graphics type='vnc' socket='{path}'><listen type='socket' socket='{path}'/></graphics>")
        info, fd = self.consoles.open(WEB, "graphics")
        self.assertEqual(info, {"kind": "graphics", "name": "web"})
        peer, _ = server.accept()
        os.write(fd, b"RFB?")
        self.assertEqual(peer.recv(4), b"RFB?")
        peer.close()
        os.close(fd)

    def test_only_libvirts_own_vnc_socket(self):
        other = self.root / "elsewhere" / "vnc.sock"
        self.listening(other)
        self.live(f"<graphics type='vnc'><listen type='socket' socket='{other}'/></graphics>")
        with self.assertRaisesRegex(VmError, "isn't where libvirt keeps them"):
            self.consoles.open(WEB, "graphics")
        # A symlink in the domain's directory pointing elsewhere is refused too.
        (self.root / "domain-1-web").mkdir()
        (self.root / "domain-1-web" / "vnc.sock").symlink_to(other)
        self.live(f"<graphics type='vnc' socket='{self.root}/domain-1-web/vnc.sock'/>")
        with self.assertRaisesRegex(VmError, "isn't where libvirt keeps them"):
            self.consoles.open(WEB, "graphics")
        self.live(f"<graphics type='vnc' socket='{self.root}/domain-1-web/../elsewhere/vnc.sock'/>")
        with self.assertRaisesRegex(VmError, "isn't where libvirt keeps them"):
            self.consoles.open(WEB, "graphics")

    def test_vnc_on_a_port(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        if port < 5900:
            self.skipTest("the free port is below the VNC range")
        self.live(f"<graphics type='vnc' port='{port}' autoport='yes' listen='0.0.0.0'><listen type='address' address='0.0.0.0'/></graphics>")
        _info, fd = self.consoles.open(WEB, "graphics")
        server.accept()[0].close()
        os.close(fd)

    def test_displays_it_cant_show(self):
        self.live("<graphics type='spice' autoport='yes'/>")
        with self.assertRaisesRegex(VmError, "SPICE"):
            self.consoles.open(WEB, "graphics")
        self.live("")
        with self.assertRaisesRegex(VmError, "no graphical display"):
            self.consoles.open(WEB, "graphics")
        self.live("<graphics type='vnc' port='-1' autoport='yes'/>")
        with self.assertRaisesRegex(VmError, "doesn't report a VNC port"):
            self.consoles.open(WEB, "graphics")

    def test_serial_pty_is_opened_raw(self):
        primary, secondary = os.openpty()
        self.addCleanup(os.close, primary)
        path = os.ttyname(secondary)
        os.close(secondary)
        self.live(f"<serial type='pty'><source path='{path}'/><target port='0'/></serial>"
                  f"<console type='pty' tty='{path}'><source path='{path}'/><target type='serial' port='0'/></console>")
        info, fd = self.consoles.open(WEB, "serial")
        self.assertEqual(info["kind"], "serial")
        attributes = termios.tcgetattr(fd)
        self.assertFalse(attributes[3] & (termios.ECHO | termios.ICANON))
        os.write(primary, b"login: ")
        time.sleep(0.05)
        self.assertEqual(os.read(fd, 100), b"login: ")
        os.close(fd)

    def test_serial_ports_it_wont_open(self):
        self.live("<serial type='pty'><source path='/etc/shadow'/></serial>")
        with self.assertRaisesRegex(VmError, "isn't a pty"):
            self.consoles.open(WEB, "serial")
        self.live("<serial type='unix'><source mode='bind' path='/tmp/s'/></serial>")
        with self.assertRaisesRegex(VmError, "unix device"):
            self.consoles.open(WEB, "serial")
        self.live("")
        with self.assertRaisesRegex(VmError, "no serial port"):
            self.consoles.open(WEB, "serial")

    def test_needs_a_running_vm(self):
        self.libvirt.domains[WEB]["state"] = "shut off"
        with self.assertRaisesRegex(VmError, "isn't running"):
            self.consoles.open(WEB, "graphics")
        with self.assertRaisesRegex(VmError, "graphics or serial"):
            self.consoles.open(WEB, "audio")


class AgentFdTests(unittest.TestCase):
    def test_the_open_file_comes_back_with_the_reply(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        root = Path(handle.name)
        libvirt = FakeLibvirt()
        libvirt.add("web", WEB, state="running")
        machines = Machines(libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60, machines=machines)
        ours, theirs = socket.socketpair()
        agent.consoles = mock.Mock(open=lambda uuid, kind: ({"kind": kind, "name": "web"}, theirs.detach()))
        server = AgentServer(root / "agent.sock", agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(agent.stop)
        reply, fd = agent_protocol.call(root / "agent.sock", {"command": "vm-console", "uuid": WEB, "kind": "serial"},
                                        with_fd=True)
        self.assertEqual((reply["ok"], reply["console"], "_fd" in reply), (True, {"kind": "serial", "name": "web"}, False))
        os.write(fd, b"ping")
        self.assertEqual(ours.recv(4), b"ping")
        os.close(fd)
        ours.close()
        reply, fd = agent_protocol.call(root / "agent.sock", {"command": "vm-console", "uuid": WEB}, with_fd=True)
        self.assertEqual((reply["ok"], fd), (False, None))


class TicketTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.tickets = Tickets(clock=lambda: self.now, seconds=30, limit=3)

    def fd(self):
        read, write = os.pipe()
        os.close(write)
        return read

    def closed(self, fd):
        try:
            os.fstat(fd)
        except OSError:
            return True
        return False

    def test_a_ticket_works_once_for_its_session_and_vm(self):
        fd = self.fd()
        ticket = self.tickets.issue(fd, WEB, "graphics", "session-a")
        self.assertIsNone(self.tickets.redeem(ticket, WEB, "session-b"))
        self.assertIsNone(self.tickets.redeem(ticket, "other", "session-a"))
        got, kind, live = self.tickets.redeem(ticket, WEB, "session-a")
        self.assertEqual((got, kind), (fd, "graphics"))
        self.assertIsNone(self.tickets.redeem(ticket, WEB, "session-a"))
        self.tickets.finish(live)
        os.close(fd)

    def test_unused_tickets_expire_and_close_their_file(self):
        fd = self.fd()
        ticket = self.tickets.issue(fd, WEB, "graphics", "")
        self.now += 31
        self.assertIsNone(self.tickets.redeem(ticket, WEB, ""))
        self.assertTrue(self.closed(fd))

    def test_a_limit_on_open_consoles(self):
        files = [self.fd() for _ in range(4)]
        for fd in files[:3]:
            self.tickets.issue(fd, WEB, "graphics", "")
        with self.assertRaisesRegex(Busy, "3 consoles are open"):
            self.tickets.issue(files[3], WEB, "graphics", "")
        self.assertTrue(self.closed(files[3]))

    def test_a_limit_on_viewers_of_one_screen(self):
        tickets = Tickets(clock=lambda: self.now, seconds=30, limit=8, viewers=2)
        live = [tickets.redeem(tickets.issue(self.fd(), WEB, "graphics", ""), WEB, "") for _ in range(2)]
        self.assertEqual(tickets.viewers(WEB, "graphics"), 2)
        spare = self.fd()
        with self.assertRaisesRegex(Busy, "open in 2 windows already"):
            tickets.issue(spare, WEB, "graphics", "")
        self.assertTrue(self.closed(spare))
        # Another VM's screen, and this VM's text console, aren't held back.
        for uuid, kind in (("other", "graphics"), (WEB, "serial")):
            fd = self.fd()
            tickets.issue(fd, uuid, kind, "")
        tickets.finish(live[0][2])
        self.assertEqual(tickets.viewers(WEB, "graphics"), 1)
        for item in live:
            os.close(item[0])

    def test_a_new_text_console_takes_over(self):
        first = self.tickets.redeem(self.tickets.issue(self.fd(), WEB, "serial", ""), WEB, "")
        graphics = self.tickets.redeem(self.tickets.issue(self.fd(), WEB, "graphics", ""), WEB, "")
        self.assertIsNone(first[2].stopped())
        second = self.tickets.redeem(self.tickets.issue(self.fd(), WEB, "serial", ""), WEB, "")
        self.assertEqual(first[2].stopped()[0], 4001)
        self.assertIsNone(graphics[2].stopped())
        self.assertIsNone(second[2].stopped())
        for item in (first, graphics, second):
            os.close(item[0])


class EndpointTests(unittest.TestCase):
    """The UI's two steps: a POST for a ticket, then the WebSocket."""

    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, state="running")
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60, machines=machines)
        self.vm_side = []

        def open_console(uuid, kind):
            if kind == "graphics":
                raise VmError("web shows its screen over SPICE, which the browser console can't show.")
            ours, theirs = socket.socketpair()
            self.vm_side.append(ours)
            return {"kind": kind, "name": "web"}, theirs.detach()
        self.agent.consoles = mock.Mock(open=open_console)
        self.agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=self.agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "agent.sock")
        self.server.vms = vms.Reader(self.libvirt.read)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_port
        self.quiet = mock.patch.object(app.Handler, "log_message")
        self.quiet.start()

    def tearDown(self):
        self.quiet.stop()
        for sock in self.vm_side:
            sock.close()
        self.agent.stop()
        self.agent_server.shutdown()
        self.agent_server.server_close()
        self.server.shutdown()
        self.server.server_close()
        self.handle.cleanup()

    def ticket(self, kind="serial"):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", f"/api/vms/{WEB}/console", body=json.dumps({"kind": kind}),
                           headers={"Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}",
                                    "Content-Type": "application/json"})
        response = connection.getresponse()
        answer = json.loads(response.read())
        connection.close()
        return response.status, answer

    def upgrade(self, ticket, origin=None, key=None):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        key = key or base64.b64encode(os.urandom(16)).decode()
        request = (f"GET /api/vms/{WEB}/console?ticket={ticket} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                   f"Origin: {origin or f'http://127.0.0.1:{self.port}'}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: binary\r\n\r\n")
        sock.sendall(request.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(1)
            if not chunk:
                break
            head += chunk
        return sock, head.decode(), key

    def test_a_console_end_to_end(self):
        status, answer = self.ticket()
        self.assertEqual((status, answer["console"], answer["others"]), (200, {"kind": "serial", "name": "web"}, 0))
        sock, head, key = self.upgrade(answer["ticket"])
        self.addCleanup(sock.close)
        # HTTP/1.1, as RFC 6455 says: Firefox refuses a WebSocket answered with HTTP/1.0.
        self.assertTrue(head.startswith("HTTP/1.1 101 "), head)
        self.assertIn(f"Sec-WebSocket-Accept: {websocket.accept_key(key)}", head)
        self.assertIn("Sec-WebSocket-Protocol: binary", head)
        vm = self.vm_side[0]
        vm.settimeout(5)
        sock.sendall(masked(websocket.BINARY, b"root\r"))
        self.assertEqual(vm.recv(10), b"root\r")
        vm.sendall(b"Password: ")
        self.assertEqual(read_frame(sock), (websocket.BINARY, b"Password: "))
        self.assertEqual(self.server.tickets.count(), 1)
        # The ticket was used up.
        again, head, _ = self.upgrade(answer["ticket"])
        again.close()
        self.assertIn("403", head.splitlines()[0])
        vm.close()
        self.vm_side.clear()
        self.assertEqual(read_frame(sock)[0], websocket.CLOSE)
        deadline = time.monotonic() + 5
        while self.server.tickets.count() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.server.tickets.count(), 0)

    def test_problems_come_back_from_the_post(self):
        status, answer = self.ticket("graphics")
        self.assertEqual((status, answer["error"]), (409, "web shows its screen over SPICE, which the browser console can't show."))
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", f"/api/vms/{WEB}/console", body=json.dumps({"kind": "serial", "x": 1}),
                           headers={"Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}",
                                    "Content-Type": "application/json"})
        self.assertEqual(connection.getresponse().status, 422)
        connection.close()

    def test_another_sites_page_cant_open_one(self):
        _status, answer = self.ticket()
        sock, head, _ = self.upgrade(answer["ticket"], origin="https://evil.example")
        sock.close()
        self.assertIn("403", head.splitlines()[0])
        # The ticket wasn't spent on the refused attempt, but it's no use to anyone else either.
        sock, head, _ = self.upgrade("not-a-ticket")
        sock.close()
        self.assertIn("403", head.splitlines()[0])

    def test_a_plain_request_isnt_a_websocket(self):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", f"/api/vms/{WEB}/console?ticket=x",
                           headers={"Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}"})
        response = connection.getresponse()
        self.assertEqual((response.status, json.loads(response.read())["error"]), (400, "This address takes a WebSocket."))
        connection.close()

    def test_vendored_novnc_is_served_by_exact_path(self):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", "/vendor/novnc/core/rfb.js", headers={"Host": f"127.0.0.1:{self.port}"})
        response = connection.getresponse()
        body = response.read()
        self.assertEqual((response.status, response.getheader("Content-Type")), (200, "text/javascript; charset=utf-8"))
        self.assertIn(b"export default class RFB", body)
        self.assertIn("img-src 'self' data:", response.getheader("Content-Security-Policy"))
        for path in ("/vendor/novnc/LICENSE.txt", "/vendor/novnc/core/../core/rfb.js", "/vendor/novnc/README.md"):
            connection.request("GET", path, headers={"Host": f"127.0.0.1:{self.port}"})
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 404, path)
        connection.close()


if __name__ == "__main__":
    unittest.main()
