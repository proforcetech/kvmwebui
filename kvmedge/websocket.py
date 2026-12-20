"""A small WebSocket server side (RFC 6455), enough to carry a console's bytes.

The UI bridges a browser's WebSocket to a VM's VNC socket or serial port. Only the
server half is here: the handshake answer, frame parsing for what browsers send
(always masked), and a loop that moves bytes both ways with backpressure.
"""

import base64
import hashlib
import os
import selectors
import struct
import time


GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 1024 * 1024  # Browsers send keys, pointer moves, and pasted text: never this much at once.
BUFFER = 256 * 1024  # Stop reading one side while this much waits for the other.
CHUNK = 64 * 1024
PING_SECONDS = 30

CONTINUATION, TEXT, BINARY, CLOSE, PING, PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA
NORMAL, GOING_AWAY, PROTOCOL_ERROR, TOO_BIG = 1000, 1001, 1002, 1009


class ProtocolError(ValueError):
    def __init__(self, message, code=PROTOCOL_ERROR):
        super().__init__(message)
        self.code = code


def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


def handshake(headers):
    """The Sec-WebSocket-Accept value for an upgrade request, or a ValueError saying
    why it isn't one."""
    tokens = lambda name: {item.strip().lower() for item in ",".join(headers.get_all(name, [])).split(",")}  # noqa: E731
    if "websocket" not in tokens("Upgrade") or "upgrade" not in tokens("Connection"):
        raise ValueError("This address takes a WebSocket.")
    if headers.get_all("Sec-WebSocket-Version") != ["13"]:
        raise ValueError("Use WebSocket version 13.")
    keys = headers.get_all("Sec-WebSocket-Key", [])
    try:
        valid = len(keys) == 1 and len(base64.b64decode(keys[0].strip(), validate=True)) == 16
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Send one valid Sec-WebSocket-Key.")
    return accept_key(keys[0].strip())


def offered(headers, protocol):
    """Whether the browser offered this subprotocol (noVNC asks for "binary")."""
    return protocol in {item.strip() for item in ",".join(headers.get_all("Sec-WebSocket-Protocol", [])).split(",")}


def frame(opcode, payload=b""):
    """One unmasked, unfragmented frame, as a server sends."""
    size = len(payload)
    if size < 126:
        head = struct.pack("!BB", 0x80 | opcode, size)
    elif size < 1 << 16:
        head = struct.pack("!BBH", 0x80 | opcode, 126, size)
    else:
        head = struct.pack("!BBQ", 0x80 | opcode, 127, size)
    return head + payload


def close_frame(code, reason=""):
    return frame(CLOSE, struct.pack("!H", code) + reason.encode()[:123])


class Reader:
    """Splits what a browser sends into frames: feed() bytes, get (opcode, payload) back."""

    def __init__(self, max_frame=MAX_FRAME):
        self.buffer = bytearray()
        self.max_frame = max_frame

    def feed(self, data):
        self.buffer += data
        frames = []
        while True:
            parsed = self.next()
            if parsed is None:
                return frames
            frames.append(parsed)

    def next(self):
        data = self.buffer
        if len(data) < 2:
            return None
        first, second = data[0], data[1]
        if first & 0x70:
            raise ProtocolError("Reserved bits are set.")
        opcode, final = first & 0x0F, first & 0x80
        if not second & 0x80:
            raise ProtocolError("Browser frames must be masked.")
        size, offset = second & 0x7F, 2
        if size == 126:
            if len(data) < 4:
                return None
            size, offset = struct.unpack_from("!H", data, 2)[0], 4
        elif size == 127:
            if len(data) < 10:
                return None
            size, offset = struct.unpack_from("!Q", data, 2)[0], 10
        if opcode >= CLOSE and (size > 125 or not final):
            raise ProtocolError("Control frames must be short and whole.")
        if opcode not in (CONTINUATION, TEXT, BINARY, CLOSE, PING, PONG):
            raise ProtocolError("Unknown frame type.")
        if size > self.max_frame:
            raise ProtocolError("That frame is too large.", TOO_BIG)
        if len(data) < offset + 4 + size:
            return None
        mask = bytes(data[offset:offset + 4])
        start = offset + 4
        payload = bytes(data[start:start + size])
        del data[:start + size]
        if size:
            # XOR with the repeating 4-byte mask, done on whole integers for speed.
            repeated = (mask * (size // 4 + 1))[:size]
            payload = (int.from_bytes(payload, "big") ^ int.from_bytes(repeated, "big")).to_bytes(size, "big")
        return opcode, payload


def bridge(connection, target, *, stopped=lambda: None, every=None, clock=time.monotonic, tick=1.0):
    """Carry bytes between a WebSocket (already past its handshake) and a file descriptor.

    connection is the browser's socket; target is a socket or tty file descriptor.
    Message boundaries don't matter: a console is a byte stream both ways.
    stopped() returns a (code, reason) pair to end the console from outside, or None.
    every is (seconds, callback) for periodic checks; the callback works the same way.
    Returns the (code, reason) the console ended with.
    """
    connection.setblocking(False)
    os.set_blocking(target, False)
    reader = Reader()
    to_target, to_browser = bytearray(), bytearray()
    selector = selectors.DefaultSelector()
    browser_fd = connection.fileno()
    selector.register(browser_fd, selectors.EVENT_READ)
    selector.register(target, selectors.EVENT_READ)
    last_heard = last_check = clock()
    ending = None  # (code, reason) once the console is closing: flush, then stop.
    target_open = True

    def finish(code, reason):
        nonlocal ending
        if ending is None:
            ending = (code, reason)
            to_browser.extend(close_frame(code, reason))

    try:
        while True:
            now = clock()
            if ending is None:
                ended = stopped()
                if ended:
                    finish(*ended)
                if every and now - last_check >= every[0]:
                    last_check = now
                    ended = every[1]()
                    if ended:
                        finish(*ended)
                if now - last_heard >= PING_SECONDS and len(to_browser) < BUFFER:
                    to_browser.extend(frame(PING))
                    last_heard = now
            if ending is not None and not to_browser:
                return ending
            want = {
                browser_fd: (selectors.EVENT_READ if ending is None and len(to_target) < BUFFER else 0)
                | (selectors.EVENT_WRITE if to_browser else 0),
                target: (selectors.EVENT_READ if ending is None and target_open and len(to_browser) < BUFFER else 0)
                | (selectors.EVENT_WRITE if to_target and target_open else 0),
            }
            for fd, events in want.items():
                if events and fd in selector.get_map():
                    selector.modify(fd, events)
                elif events:
                    selector.register(fd, events)
                elif fd in selector.get_map():
                    selector.unregister(fd)
            if ending is not None and not selector.get_map():
                return ending
            for key, events in selector.select(tick):
                fd = key.fd
                if fd == browser_fd and events & selectors.EVENT_WRITE:
                    try:
                        sent = connection.send(to_browser)
                    except BlockingIOError:
                        sent = 0
                    except OSError:
                        return ending or (GOING_AWAY, "The browser went away.")
                    del to_browser[:sent]
                if fd == browser_fd and events & selectors.EVENT_READ:
                    try:
                        data = connection.recv(CHUNK)
                    except BlockingIOError:
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        return ending or (GOING_AWAY, "The browser went away.")
                    last_heard = clock()
                    try:
                        for opcode, payload in reader.feed(data):
                            if opcode in (CONTINUATION, TEXT, BINARY):
                                to_target.extend(payload)
                            elif opcode == PING:
                                to_browser.extend(frame(PONG, payload))
                            elif opcode == CLOSE:
                                finish(NORMAL, "")  # Answer the browser's close, then stop.
                                break
                    except ProtocolError as error:
                        finish(error.code, str(error))
                if fd == target and events & selectors.EVENT_WRITE:
                    try:
                        sent = os.write(target, to_target)
                    except BlockingIOError:
                        sent = 0
                    except OSError:
                        target_open = False
                        finish(NORMAL, "The console closed.")
                        continue
                    del to_target[:sent]
                if fd == target and events & selectors.EVENT_READ:
                    try:
                        data = os.read(target, CHUNK)
                    except BlockingIOError:
                        continue
                    except OSError:  # A pty reads EIO once the VM's side closes.
                        data = b""
                    if not data:
                        target_open = False
                        finish(NORMAL, "The console closed.")
                    else:
                        to_browser.extend(frame(BINARY, data))
    finally:
        selector.close()
