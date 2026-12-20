"""Consoles the UI has opened through the agent, waiting for or carried by a WebSocket.

Opening a console is two steps so that problems arrive as ordinary JSON errors:
a POST asks the agent to open it and gets back a single-use ticket, then the
browser's WebSocket presents the ticket. A ticket works once, only for the session
that asked for it, and only for a short while; its file is closed if unused.
"""

import os
import secrets
import threading
import time


TICKET_SECONDS = 30
MAX_CONSOLES = 8  # Each one holds a thread of the UI server.


class Busy(RuntimeError):
    pass


class Live:
    """A console being carried: stop() ends it from outside, as when another tab takes over."""

    def __init__(self):
        self.reason = None

    def stop(self, code, reason):
        self.reason = (code, reason)

    def stopped(self):
        return self.reason


class Tickets:
    def __init__(self, clock=time.monotonic, seconds=TICKET_SECONDS, limit=MAX_CONSOLES):
        self.clock = clock
        self.seconds = seconds
        self.limit = limit
        self.lock = threading.Lock()
        self.waiting = {}  # ticket -> (fd, uuid, kind, session, deadline)
        self.live = {}  # Live -> (uuid, kind)

    def sweep(self):
        now = self.clock()
        with self.lock:
            expired = [ticket for ticket, item in self.waiting.items() if item[4] <= now]
            files = [self.waiting.pop(ticket)[0] for ticket in expired]
        for fd in files:
            os.close(fd)

    def issue(self, fd, uuid, kind, session):
        """A ticket for an open console file, which the Tickets now own."""
        self.sweep()
        with self.lock:
            if len(self.waiting) + len(self.live) >= self.limit:
                busy = True
            else:
                busy = False
                ticket = secrets.token_urlsafe(24)
                self.waiting[ticket] = (fd, uuid, kind, session, self.clock() + self.seconds)
        if busy:
            os.close(fd)
            raise Busy(f"{self.limit} consoles are open already. Close one first.")
        return ticket

    def redeem(self, ticket, uuid, session):
        """(fd, kind, live) for a valid ticket, or None. The caller closes fd and calls finish(live)."""
        self.sweep()
        with self.lock:
            item = self.waiting.get(ticket) if isinstance(ticket, str) else None
            if not item or item[1] != uuid or not secrets.compare_digest(item[3] or "", session or ""):
                return None
            del self.waiting[ticket]
            fd, _uuid, kind = item[:3]
            live = Live()
            # One text console per VM: a serial port has one reader, so the newest tab takes it over.
            if kind == "serial":
                for other, (other_uuid, other_kind) in self.live.items():
                    if other_uuid == uuid and other_kind == "serial":
                        other.stop(4001, "The text console was opened somewhere else.")
            self.live[live] = (uuid, kind)
        return fd, kind, live

    def finish(self, live):
        with self.lock:
            self.live.pop(live, None)

    def count(self):
        with self.lock:
            return len(self.waiting) + len(self.live)
