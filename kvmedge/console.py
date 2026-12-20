"""Open a running VM's graphical (VNC) or text (serial) console for the UI.

The agent opens the console as root and passes the open file to the UI over its
socket, so the UI never needs access to qemu's sockets or ptys. Only what libvirt
reports for the VM is opened, and only inside the places libvirt puts consoles:
a VNC socket in a domain's directory, a TCP port qemu listens on, or a pty.
"""

import os
import re
import socket
import stat
import tty
from xml.etree import ElementTree as ET

from .machines import VmError


KINDS = ("graphics", "serial")
# Where libvirt puts a VNC socket it makes for <listen type='socket'/>: the domain's
# own directory. Other sockets there, like a vTPM's, are never handed out.
VNC_SOCKET = re.compile(r"/var/lib/libvirt/qemu/domain-[^/]+/vnc\.sock")
PTY = re.compile(r"/dev/pts/[0-9]{1,6}")
RUNNING = ("running", "paused", "in shutdown")
CONNECT_SECONDS = 5


class Consoles:
    def __init__(self, machines, vnc_socket=VNC_SOCKET, pty=PTY):
        self.machines = machines
        self.vnc_socket = vnc_socket
        self.pty = pty

    def open(self, uuid, kind):
        """({"kind", "name", ...}, fd) for a running VM's console. The caller closes fd."""
        if kind not in KINDS:
            raise VmError("The console is graphics or serial.")
        vm = self.machines.find(uuid)
        if vm["state"] not in RUNNING:
            raise VmError(f"{vm['name']} isn't running. Start it to use its console.")
        root = ET.fromstring(self.machines.must(f"Can't read {vm['name']}'s devices", "dumpxml", uuid))
        if kind == "graphics":
            return {"kind": kind, "name": vm["name"]}, self.graphics(vm, root)
        return {"kind": kind, "name": vm["name"]}, self.serial(vm, root)

    # ---------- VNC

    def graphics(self, vm, root):
        displays = root.findall("devices/graphics")
        vnc = next((item for item in displays if item.get("type") == "vnc"), None)
        if vnc is None:
            if any(item.get("type") == "spice" for item in displays):
                raise VmError(f"{vm['name']} shows its screen over SPICE, which the browser console can't show. "
                              "Use virt-manager, or change its display to VNC.")
            raise VmError(f"{vm['name']} has no graphical display. Try its text console.")
        listen = vnc.find("listen")
        path = vnc.get("socket") or (listen.get("socket") if listen is not None and listen.get("type") == "socket" else None)
        if path:
            return self.unix(vm, path)
        port = vnc.get("port") or ""
        if not port.isdigit() or not 5900 <= int(port) <= 65535:
            raise VmError(f"libvirt doesn't report a VNC port for {vm['name']} yet. Try again in a moment.")
        address = vnc.get("listen") or (listen.get("address") if listen is not None else None) or "127.0.0.1"
        if address in ("0.0.0.0", ""):
            address = "127.0.0.1"
        elif address == "::":
            address = "::1"
        try:
            connection = socket.create_connection((address, int(port)), timeout=CONNECT_SECONDS)
        except OSError as error:
            raise VmError(f"Can't reach {vm['name']}'s display at {address} port {port}: "
                          f"{error.strerror or error}.") from error
        return self.handed(connection)

    def unix(self, vm, path):
        # Only the socket libvirt made for this display: the UI must never get a root
        # connection to anything else, like libvirt's own control socket.
        real = os.path.realpath(path)
        if real != path or not self.vnc_socket.fullmatch(real):
            raise VmError(f"{vm['name']}'s display socket {path} isn't where libvirt keeps them, "
                          "so KVM Edge won't open it.")
        try:
            if not stat.S_ISSOCK(os.lstat(real).st_mode):
                raise VmError(f"{vm['name']}'s display socket {path} isn't a socket.")
        except FileNotFoundError as error:
            raise VmError(f"{vm['name']}'s display socket isn't there yet. Try again in a moment.") from error
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(CONNECT_SECONDS)
        try:
            connection.connect(real)
        except OSError as error:
            connection.close()
            raise VmError(f"Can't reach {vm['name']}'s display: {error.strerror or error}.") from error
        return self.handed(connection)

    @staticmethod
    def handed(connection):
        connection.setblocking(True)
        return connection.detach()

    # ---------- serial

    def serial(self, vm, root):
        devices = root.find("devices")
        path = None
        candidates = devices.findall("console") + devices.findall("serial") if devices is not None else []
        for item in candidates:
            if item.get("type") != "pty":
                continue
            source = item.find("source")
            path = item.get("tty") or (source.get("path") if source is not None else None)
            if path:
                break
        if not path:
            kinds = {item.get("type") for item in (devices.findall("serial") if devices is not None else [])}
            if kinds:
                raise VmError(f"{vm['name']}'s serial port is a {', '.join(sorted(kinds))} device; "
                              "the text console needs a pty one.")
            raise VmError(f"{vm['name']} has no serial port. Try its graphical console.")
        if not self.pty.fullmatch(path):
            raise VmError(f"{vm['name']}'s serial port {path} isn't a pty, so KVM Edge won't open it.")
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            raise VmError(f"Can't open {vm['name']}'s serial port: {error.strerror or error}.") from error
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode):
                raise VmError(f"{vm['name']}'s serial port isn't a terminal.")
            # Raw, so the guest's bytes arrive untouched and nothing is echoed back into it.
            if os.isatty(fd):
                tty.setraw(fd)
        except BaseException:
            os.close(fd)
            raise
        return fd
