"""Sign-in: accounts with a password and an authenticator app, their roles, and browser sessions.

Until an account exists, KVM Edge only answers on its local address, as before.
Once it does, every request needs a signed-in session, whether it arrives
through an SSH tunnel or through Caddy for remote access.

The accounts live in auth.json in the UI's state directory (mode 0600): for
each, its role, an scrypt password hash, the authenticator secret, and hashes
of one-time recovery codes; and hashes of open invitations. It is never part of a saved revision or an exported bundle.
Two-factor sign-in is part of every account: the account is only created once
the authenticator app has produced a valid code, and it can be moved to a new
phone but not turned off.

Sessions are kept only in memory and never written anywhere, so restarting the
UI signs everyone out.
"""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile
import threading
import time
from urllib.parse import quote


SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
MIN_PASSWORD, MAX_PASSWORD = 10, 256
USERNAME = r"[a-z][a-z0-9._-]{0,31}"
ISSUER = "KVM Edge"
TOTP_STEP, TOTP_DIGITS = 30, 6
RECOVERY_CODES = 8
SESSION_IDLE = 12 * 3600
SESSION_MAX = 7 * 86400
SECOND_FACTOR_SECONDS = 300


CODE_MISMATCH = ("That code doesn't match. Check that your phone's clock is set automatically, "
                 "then enter the code that's showing now.")


class AuthError(ValueError):
    """A problem to show beside a field (or at the top of the form, without one)."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


# ---------- passwords

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, maxmem=64 * 1024 * 1024, **SCRYPT)
    return {"scheme": "scrypt", **SCRYPT, "salt": base64.b64encode(salt).decode(),
            "hash": base64.b64encode(digest).decode()}


def verify_password(stored, password):
    if not isinstance(password, str) or len(password) > MAX_PASSWORD:
        return False
    salt = base64.b64decode(stored["salt"])
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, maxmem=64 * 1024 * 1024,
                            n=stored["n"], r=stored["r"], p=stored["p"])
    return hmac.compare_digest(digest, base64.b64decode(stored["hash"]))


def check_new_password(password, username):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise AuthError(f"Use at least {MIN_PASSWORD} characters. A few unrelated words work well.", "password")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"Use at most {MAX_PASSWORD} characters.", "password")
    if password.lower() == username.lower():
        raise AuthError("Don't use your username as the password.", "password")


# ---------- authenticator codes (RFC 6238, as every authenticator app expects)

def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret, step):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** TOTP_DIGITS).zfill(TOTP_DIGITS)


def totp_uri(secret, username):
    label = quote(f"{ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}"


def match_totp(secret, code, now, last_step=-1):
    """The time step a code belongs to, allowing one step of clock drift, or None.
    A step already used can't be used again."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    current = int(now // TOTP_STEP)
    for step in (current, current - 1, current + 1):
        if step > last_step and hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


def normalize_recovery(code):
    return re.sub(r"[\s-]", "", code or "").lower()


def hash_recovery(code):
    return hashlib.sha256(normalize_recovery(code).encode()).hexdigest()


def new_recovery_codes():
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = base64.b32encode(secrets.token_bytes(5)).decode().lower()  # 40 random bits.
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


# ---------- the account file

ROLES = ("owner", "admin", "operator", "backup", "viewer")
INVITE_SECONDS = 72 * 3600
MAX_USERS = 50
MAX_INVITES = 20
# Checked against when the username is unknown, so a wrong username takes as long as a wrong password.
_NOBODY = hash_password(secrets.token_urlsafe(16))


def hash_invite(code):
    return hashlib.sha256(re.sub(r"\s", "", code or "").encode()).hexdigest()


class Accounts:
    """The accounts in auth.json: {"version": 2, "users": [...], "invites": [...]}. A file from before
    several accounts (one account at the top level) is read as that account, its owner, and written back
    in the new shape on the next change. Every account has two-factor sign-in; an account is only made once
    its authenticator app has produced a valid code, by its own person, from an invitation."""

    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.RLock()

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return None
        if isinstance(data, dict) and "users" not in data and "username" in data:
            data = {"version": 2, "users": [{**data, "role": "owner"}], "invites": []}  # One account, from before.
        return data if data and data.get("users") else None

    def save(self, data):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".auth-")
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
    def user(data, username):
        if not data or not isinstance(username, str):
            return None
        return next((item for item in data["users"] if item["username"] == username), None)

    def need_user(self, data, username):
        found = self.user(data, username)
        if found is None:
            raise AuthError("That account doesn't exist any more. Sign in again.")
        return found

    def exists(self):
        return self.load() is not None

    def summary(self, username):
        found = self.user(self.load(), username)
        if not found:
            return None
        return {"username": found["username"], "role": found.get("role", "owner"), "totp": bool(found.get("totp")),
                "recoveryLeft": len(found.get("recovery", [])), "linked": (found.get("oidc") or {}).get("display")}

    def role(self, username):
        found = self.user(self.load(), username)
        return found.get("role", "owner") if found else None

    def users(self):
        data = self.load() or {"users": [], "invites": []}
        now = self.clock()
        return {"users": [{"username": item["username"], "role": item.get("role", "owner"),
                           "created": item.get("created"), "createdBy": item.get("createdBy"),
                           "linked": (item.get("oidc") or {}).get("display")} for item in data["users"]],
                "invites": [{"id": item["hash"][:12], "username": item["username"], "role": item["role"],
                             "expires": item["expires"], "by": item.get("by")}
                            for item in data.get("invites", []) if item["expires"] > now]}

    @staticmethod
    def check_new(username, password):
        """The normalized username, if the username and password are acceptable."""
        username = (username or "").strip().lower() if isinstance(username, str) else ""
        if not re.fullmatch(USERNAME, username, re.ASCII):
            raise AuthError("Use lowercase letters, numbers, dots, hyphens, or underscores, "
                            "starting with a letter.", "username")
        check_new_password(password, username)
        return username

    def new_user(self, username, password, secret, code, role, by=None):
        if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
            raise AuthError("Start the setup again.")
        step = match_totp(secret, code, self.clock())
        if step is None:
            raise AuthError(CODE_MISMATCH, "code")
        codes = new_recovery_codes()
        return {"username": username, "role": role, "password": hash_password(password),
                "totp": {"secret": secret, "lastStep": step}, "recovery": [hash_recovery(item) for item in codes],
                "created": int(self.clock()), "createdBy": by}, codes

    def create(self, username, password, secret, code):
        """The first account, its owner, once its authenticator works. Returns the recovery codes."""
        with self.lock:
            if self.exists():
                raise AuthError("An account already exists.")
            username = self.check_new(username, password)
            user, codes = self.new_user(username, password, secret, code, "owner")
            self.save({"version": 2, "users": [user], "invites": []})
            return codes

    def check_password(self, username, password):
        """The account's username when the password is right, else None. A wrong username costs as much time."""
        name = (username or "").strip().lower() if isinstance(username, str) else ""
        found = self.user(self.load(), name)
        matches = verify_password(found["password"] if found else _NOBODY, password)
        return name if found and matches else None

    def ready(self):
        """Whether an account with two-factor sign-in exists, as remote access requires."""
        data = self.load()
        return bool(data and all(item.get("totp") for item in data["users"]))

    def check_second_factor(self, username, code):
        """'totp' or 'recovery' when the code is right (using it up), otherwise None."""
        with self.lock:
            data = self.load()
            found = self.user(data, username)
            if not found or not found.get("totp"):
                return None
            totp = found["totp"]
            step = match_totp(totp["secret"], code, self.clock(), totp.get("lastStep", -1))
            if step is not None:
                totp["lastStep"] = step
                self.save(data)
                return "totp"
            hashed = hash_recovery(code)
            for stored in found.get("recovery", []):
                if len(normalize_recovery(code)) == 8 and hmac.compare_digest(stored, hashed):
                    found["recovery"].remove(stored)
                    self.save(data)
                    return "recovery"
            return None

    def require_password(self, found, password):
        if not verify_password(found["password"], password):
            raise AuthError("That password isn't right.", "password")

    def change_password(self, username, current, new):
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            self.require_password(found, current)
            try:
                check_new_password(new, username)
            except AuthError as error:
                raise AuthError(str(error), "newPassword") from error
            found["password"] = hash_password(new)
            self.save(data)

    def check_password_only(self, username, password):
        with self.lock:
            self.require_password(self.need_user(self.load(), username), password)

    def replace_totp(self, username, secret, code):
        """Move two-factor sign-in to a new authenticator. Returns new recovery codes."""
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            step = match_totp(secret, code, self.clock())
            if step is None:
                raise AuthError(CODE_MISMATCH, "code")
            codes = new_recovery_codes()
            found["totp"] = {"secret": secret, "lastStep": step}
            found["recovery"] = [hash_recovery(item) for item in codes]
            self.save(data)
            return codes

    def replace_recovery_codes(self, username, password):
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            self.require_password(found, password)
            codes = new_recovery_codes()
            found["recovery"] = [hash_recovery(item) for item in codes]
            self.save(data)
            return codes

    @staticmethod
    def owners(data):
        return [item["username"] for item in data["users"] if item.get("role", "owner") == "owner"]

    def delete(self, username, password):
        """Delete one's own account. The last account goes with the file, turning sign-in off; the last owner
        can't go while others remain."""
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            self.require_password(found, password)
            if len(data["users"]) == 1:
                self.path.unlink()
                return
            if self.owners(data) == [username]:
                raise AuthError("You're the only owner. Make another account an owner first, or remove the others.")
            data["users"].remove(found)
            self.save(data)

    # ---------- a sign-in provider's identity, linked to an account (19f)

    def find_linked(self, issuer, subject):
        """The account a provider's identity is linked to, or None."""
        data = self.load()
        for item in (data or {}).get("users", []):
            link = item.get("oidc") or {}
            if link.get("issuer") == issuer and isinstance(subject, str) and link.get("subject") == subject:
                return item["username"]
        return None

    def link(self, username, issuer, subject, display):
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            other = self.find_linked(issuer, subject)
            if other and other != username:
                raise AuthError(f"That sign-in is already linked to the account {other}. Unlink it there first.")
            found["oidc"] = {"issuer": issuer, "subject": subject, "display": display, "linked": int(self.clock())}
            self.save(data)

    def unlink(self, username):
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            if not found.pop("oidc", None):
                raise AuthError(f"{username} has no linked sign-in.")
            self.save(data)

    # ---------- managing others' accounts (owners only, checked by the caller)

    def invite(self, by, username, role):
        """An invitation for a new account: its code, shown once. The person it's for sets the password and
        authenticator themselves."""
        if role not in ROLES:
            raise AuthError(f"Choose a role: {', '.join(ROLES)}.", "role")
        name = (username or "").strip().lower() if isinstance(username, str) else ""
        if not re.fullmatch(USERNAME, name, re.ASCII):
            raise AuthError("Use lowercase letters, numbers, dots, hyphens, or underscores, starting with a letter.",
                            "username")
        with self.lock:
            data = self.load()
            now = self.clock()
            data["invites"] = [item for item in data.get("invites", []) if item["expires"] > now and item["username"] != name]
            if self.user(data, name):
                raise AuthError(f"There's an account called {name} already.", "username")
            if len(data["users"]) + len(data["invites"]) >= MAX_USERS or len(data["invites"]) >= MAX_INVITES:
                raise AuthError("That's as many accounts and invitations as KVM Edge keeps.")
            code = secrets.token_urlsafe(24)
            data["invites"].append({"hash": hash_invite(code), "username": name, "role": role,
                                    "expires": int(now + INVITE_SECONDS), "by": by})
            self.save(data)
            return code, name

    def find_invite(self, data, code):
        hashed = hash_invite(code if isinstance(code, str) else "")
        now = self.clock()
        return next((item for item in data.get("invites", [])
                     if item["expires"] > now and hmac.compare_digest(item["hash"], hashed)), None)

    def invitation(self, code):
        """{username, role} of a valid invitation, or AuthError."""
        found = self.find_invite(self.load() or {"invites": []}, code)
        if not found:
            raise AuthError("That invitation isn't valid: it was used, withdrawn or more than three days old. Ask for "
                            "another.", "invite")
        return {"username": found["username"], "role": found["role"]}

    def accept(self, code, password, secret, totp):
        """Make the invited account once its authenticator works. Returns (username, recovery codes)."""
        with self.lock:
            data = self.load()
            found = self.find_invite(data or {"invites": []}, code)
            if not found:
                raise AuthError("That invitation isn't valid any more. Ask for another.", "invite")
            check_new_password(password, found["username"])
            user, codes = self.new_user(found["username"], password, secret, totp, found["role"], by=found.get("by"))
            data["invites"].remove(found)
            data["users"].append(user)
            self.save(data)
            return found["username"], codes

    def withdraw(self, invite_id):
        with self.lock:
            data = self.load()
            before = len(data.get("invites", []))
            data["invites"] = [item for item in data.get("invites", [])
                               if not (isinstance(invite_id, str) and item["hash"][:12] == invite_id)]
            if len(data["invites"]) == before:
                raise AuthError("That invitation was already used or withdrawn.")
            self.save(data)

    def set_role(self, username, role):
        if role not in ROLES:
            raise AuthError(f"Choose a role: {', '.join(ROLES)}.", "role")
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            if found.get("role", "owner") == "owner" and role != "owner" and self.owners(data) == [username]:
                raise AuthError(f"{username} is the only owner. Make another account an owner first.")
            found["role"] = role
            self.save(data)

    def remove(self, username):
        with self.lock:
            data = self.load()
            found = self.need_user(data, username)
            if found.get("role", "owner") == "owner" and self.owners(data) == [username]:
                raise AuthError(f"{username} is the only owner, and can't be removed.")
            data["users"].remove(found)
            self.save(data)


# ---------- sessions

class Sessions:
    """Browser sessions, keyed by a hash of the cookie's random token."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.lock = threading.Lock()
        self.items = {}
        # (idle, most) seconds for sessions signed in through remote access, read at each request
        # so a new policy applies to sessions already open. Never longer than the defaults.
        self.remote_limits = lambda: (SESSION_IDLE, SESSION_MAX)

    @staticmethod
    def key(token):
        return hashlib.sha256((token or "").encode()).hexdigest()

    def create(self, stage, remote=False, username=None):
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self.lock:
            self.items[self.key(token)] = {"stage": stage, "created": now, "seen": now, "pendingSecret": None,
                                           "remote": remote, "username": username}
        return token

    def limits(self, session):
        if not session.get("remote"):
            return SESSION_IDLE, SESSION_MAX
        try:
            idle, most = self.remote_limits()
        except (OSError, ValueError, KeyError, TypeError):
            idle, most = SESSION_IDLE, SESSION_MAX
        return min(idle, SESSION_IDLE), min(most, SESSION_MAX)

    def get(self, token):
        if not token:
            return None
        now = self.clock()
        with self.lock:
            session = self.items.get(self.key(token))
            if not session:
                return None
            idle, most = self.limits(session)
            limit = SECOND_FACTOR_SECONDS if session["stage"] == "password" else idle
            if now - session["seen"] > limit or now - session["created"] > most:
                del self.items[self.key(token)]
                return None
            session["seen"] = now
            return session

    def promote(self, token, remote=False):
        """A new token for a fully signed-in session; the old one stops working."""
        with self.lock:
            old = self.items.get(self.key(token)) or {}
        self.revoke(token)
        return self.create("full", remote, old.get("username"))

    def revoke(self, token):
        with self.lock:
            self.items.pop(self.key(token), None)

    def revoke_all(self, keep=None):
        with self.lock:
            kept = self.items.get(self.key(keep)) if keep else None
            self.items = {self.key(keep): kept} if kept else {}

    def revoke_user(self, username, keep=None):
        """Sign one account out everywhere, but for the session keep, if given."""
        with self.lock:
            self.items = {key: item for key, item in self.items.items()
                          if item.get("username") != username or (keep and key == self.key(keep))}


class Throttle:
    """Slows down guessing: a few failures per client, and a cap across all clients."""

    PER_CLIENT, OVERALL, WINDOW = 5, 30, 900

    def __init__(self, clock=time.time):
        self.clock = clock
        self.lock = threading.Lock()
        self.failures = {}  # client -> failure times
        self.everyone = []

    def wait(self, client):
        """Seconds until this client may try again (0 if now)."""
        now = self.clock()
        with self.lock:
            recent = [t for t in self.failures.get(client, []) if now - t < self.WINDOW]
            self.failures[client] = recent
            self.everyone = [t for t in self.everyone if now - t < self.WINDOW]
            waits = []
            if len(recent) >= self.PER_CLIENT:
                waits.append(recent[-self.PER_CLIENT] + self.WINDOW - now)
            if len(self.everyone) >= self.OVERALL:
                waits.append(self.everyone[-self.OVERALL] + self.WINDOW - now)
            return max(waits, default=0)

    def failed(self, client):
        now = self.clock()
        with self.lock:
            self.failures.setdefault(client, []).append(now)
            self.everyone.append(now)

    def succeeded(self, client):
        with self.lock:
            self.failures.pop(client, None)
