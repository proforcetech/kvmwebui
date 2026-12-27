"""Confirmations for reviewed changes, held by the UI.

POST /api/preview hands one out with the preview of a dangerous change. It's
bound to the browser session that asked, the agent command and its exact
arguments, and the preview's digest. It lasts SECONDS and works once. The change
itself sends it back; the UI passes the digest on, and the agent refuses the
change if it would now do something other than what was reviewed.
"""

import hashlib
import json
import secrets
import threading
import time

SECONDS = 120
MOST = 200  # Confirmations kept at once; the oldest go first.


def fingerprint(command, arguments):
    return hashlib.sha256(json.dumps([command, arguments], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Reviews:
    def __init__(self, clock=time.monotonic, seconds=SECONDS):
        self.clock, self.seconds = clock, seconds
        self.lock = threading.Lock()
        self.held = {}  # token -> (owner, fingerprint, digest, expires)

    def issue(self, owner, command, arguments, digest):
        token = secrets.token_urlsafe(24)
        with self.lock:
            now = self.clock()
            self.held = {key: value for key, value in self.held.items() if value[3] > now}
            while len(self.held) >= MOST:
                self.held.pop(next(iter(self.held)))
            self.held[token] = (owner, fingerprint(command, arguments), digest, now + self.seconds)
        return token

    def redeem(self, token, owner, command, arguments):
        """The reviewed digest, if the token confirms exactly this change for this owner; else None. Used up either way."""
        if not isinstance(token, str):
            return None
        with self.lock:
            held = self.held.pop(token, None)
        if held is None:
            return None
        held_owner, held_fingerprint, digest, expires = held
        if (not secrets.compare_digest(held_owner, owner) or held_fingerprint != fingerprint(command, arguments)
                or expires <= self.clock()):
            return None
        return digest
