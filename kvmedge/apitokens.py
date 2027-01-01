"""API tokens for scripts and services (19d): each with a role, and optionally limited to some VMs and stacks.

A token is "kvme_<id>_<secret>", sent as "Authorization: Bearer <token>". Only a hash of the secret is
kept, in api-tokens.json in the UI's state directory (mode 0600). Rotating a token makes a new secret;
the old one keeps working for a grace period, so whatever uses it can switch. Owners make and revoke
tokens; a token is never an owner, and never manages accounts or tokens.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path

from kvmedge.auth import AuthError

ROLES = ("admin", "operator", "backup", "viewer")
MAX_TOKENS = 50
MAX_SCOPE = 100
MAX_DAYS = 3650
MAX_GRACE_MINUTES = 7 * 24 * 60
SEEN_EVERY = 60  # Seconds between saving when a token was last used.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}")
TOKEN = re.compile(r"kvme_([0-9a-f]{12})_([A-Za-z0-9_-]{43})")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STACK = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")


class TokenError(AuthError):
    pass


def hashed(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def check_scope(scope):
    """None (everything the role allows), or {"vms": [uuids], "stacks": [names]} with at least one."""
    if scope is None:
        return None
    if not isinstance(scope, dict) or set(scope) - {"vms", "stacks"}:
        raise TokenError("Limit the token to VMs and stacks, or to nothing.", "scope")
    found = {}
    for key, pattern, what in (("vms", UUID, "VM IDs"), ("stacks", STACK, "stack names")):
        items = scope.get(key, [])
        if not isinstance(items, list) or len(items) > MAX_SCOPE or not all(
                isinstance(item, str) and pattern.fullmatch(item) for item in items):
            raise TokenError(f"Send at most {MAX_SCOPE} {what}.", "scope")
        found[key] = sorted(set(items))
    if not found["vms"] and not found["stacks"]:
        raise TokenError("Choose at least one VM or stack, or don't limit the token.", "scope")
    return found


class ApiTokens:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.RLock()

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return {"tokens": []}
        return data if isinstance(data, dict) and isinstance(data.get("tokens"), list) else {"tokens": []}

    def save(self, data):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".api-tokens-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                json.dump(data, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    @staticmethod
    def public(item):
        return {key: item.get(key) for key in ("id", "name", "role", "scope", "created", "createdBy", "expires", "lastUsed",
                                               "lastAddress", "rotated")} | {
            "graceUntil": (item.get("previous") or {}).get("until")}

    def list(self):
        return [self.public(item) for item in self.load()["tokens"]]

    def need(self, data, token_id):
        found = next((item for item in data["tokens"] if isinstance(token_id, str) and item["id"] == token_id), None)
        if not found:
            raise TokenError("That token was already revoked.")
        return found

    def create(self, by, name, role, scope=None, days=None):
        """A new token: (the token, shown once; its public details)."""
        if not isinstance(name, str) or not NAME.fullmatch(name.strip()):
            raise TokenError("Name it with up to 60 letters, numbers, spaces, dots, hyphens or underscores.", "name")
        if role not in ROLES:
            raise TokenError(f"Choose a role: {', '.join(ROLES)}.", "role")
        if days is not None and (type(days) is not int or not 1 <= days <= MAX_DAYS):
            raise TokenError(f"Expire it after 1 to {MAX_DAYS} days, or never.", "days")
        scope = check_scope(scope)
        with self.lock:
            data = self.load()
            if len(data["tokens"]) >= MAX_TOKENS:
                raise TokenError(f"That's {MAX_TOKENS} tokens already. Revoke one you don't use.")
            if any(item["name"] == name.strip() for item in data["tokens"]):
                raise TokenError(f"There's a token called {name.strip()} already.", "name")
            token_id, secret = secrets.token_hex(6), secrets.token_urlsafe(32)
            now = int(self.clock())
            item = {"id": token_id, "name": name.strip(), "role": role, "scope": scope, "hash": hashed(secret),
                    "created": now, "createdBy": by, "expires": now + days * 86400 if days else None,
                    "lastUsed": None, "lastAddress": None, "rotated": None, "previous": None}
            data["tokens"].append(item)
            self.save(data)
            return f"kvme_{token_id}_{secret}", self.public(item)

    def rotate(self, token_id, grace_minutes=0):
        """A new secret for the token. The old one works for grace_minutes more."""
        if type(grace_minutes) is not int or not 0 <= grace_minutes <= MAX_GRACE_MINUTES:
            raise TokenError(f"Keep the old secret working for 0 to {MAX_GRACE_MINUTES} minutes.", "graceMinutes")
        with self.lock:
            data = self.load()
            item = self.need(data, token_id)
            now = int(self.clock())
            item["previous"] = {"hash": item["hash"], "until": now + grace_minutes * 60} if grace_minutes else None
            secret = secrets.token_urlsafe(32)
            item["hash"] = hashed(secret)
            item["rotated"] = now
            self.save(data)
            return f"kvme_{token_id}_{secret}", self.public(item)

    def revoke(self, token_id):
        with self.lock:
            data = self.load()
            data["tokens"].remove(self.need(data, token_id))
            self.save(data)

    def check(self, header, address=None):
        """The token an Authorization header carries, if it's valid now; else None."""
        if not isinstance(header, str) or not header.startswith("Bearer "):
            return None
        match = TOKEN.fullmatch(header[len("Bearer "):].strip())
        if not match:
            return None
        token_id, secret = match.groups()
        digest = hashed(secret)
        now = self.clock()
        with self.lock:
            data = self.load()
            item = next((entry for entry in data["tokens"] if entry["id"] == token_id), None)
            if item is None or (item.get("expires") and now >= item["expires"]):
                return None
            previous = item.get("previous") or {}
            current = hmac.compare_digest(item["hash"], digest)
            if not current and not (previous and now < previous["until"] and hmac.compare_digest(previous["hash"], digest)):
                return None
            if not item.get("lastUsed") or now - item["lastUsed"] >= SEEN_EVERY or item.get("lastAddress") != address:
                item["lastUsed"], item["lastAddress"] = int(now), address
                if previous and now >= previous["until"]:
                    item["previous"] = None
                self.save(data)
            return self.public(item)
