"""Sign-in: one account with a password and an authenticator app, and browser sessions.

Until an account exists, KVM Edge only answers on its local address, as before.
Once it does, every request needs a signed-in session, whether it arrives
through an SSH tunnel or through Caddy for remote access.

The account lives in auth.json in the UI's state directory (mode 0600): an
scrypt password hash, the authenticator secret, and hashes of one-time
recovery codes. It is never part of a saved revision or an exported bundle.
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

class Accounts:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.RLock()

    def load(self):
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return None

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

    def exists(self):
        return self.load() is not None

    def summary(self):
        data = self.load()
        if not data:
            return None
        return {"username": data["username"], "totp": bool(data.get("totp")),
                "recoveryLeft": len(data.get("recovery", []))}

    @staticmethod
    def check_new(username, password):
        """The normalized username, if the username and password are acceptable."""
        username = (username or "").strip().lower() if isinstance(username, str) else ""
        if not re.fullmatch(USERNAME, username, re.ASCII):
            raise AuthError("Use lowercase letters, numbers, dots, hyphens, or underscores, "
                            "starting with a letter.", "username")
        check_new_password(password, username)
        return username

    def create(self, username, password, secret, code):
        """Create the account once its authenticator works. Returns the recovery codes."""
        with self.lock:
            if self.exists():
                raise AuthError("An account already exists.")
            username = self.check_new(username, password)
            if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
                raise AuthError("Start the setup again.")
            step = match_totp(secret, code, self.clock())
            if step is None:
                raise AuthError(CODE_MISMATCH, "code")
            codes = new_recovery_codes()
            self.save({"username": username, "password": hash_password(password),
                       "totp": {"secret": secret, "lastStep": step},
                       "recovery": [hash_recovery(item) for item in codes]})
            return codes

    def check_password(self, username, password):
        data = self.load()
        if not data:
            return False
        matches = verify_password(data["password"], password)  # Always hash, so timing says nothing.
        return matches and hmac.compare_digest((username or "").strip().lower().encode(), data["username"].encode())

    def ready(self):
        """Whether an account with two-factor sign-in exists, as remote access requires."""
        data = self.load()
        return bool(data and data.get("totp"))

    def check_second_factor(self, code):
        """'totp' or 'recovery' when the code is right (using it up), otherwise None."""
        with self.lock:
            data = self.load()
            if not data or not data.get("totp"):
                return None
            totp = data["totp"]
            step = match_totp(totp["secret"], code, self.clock(), totp.get("lastStep", -1))
            if step is not None:
                totp["lastStep"] = step
                self.save(data)
                return "totp"
            hashed = hash_recovery(code)
            for stored in data.get("recovery", []):
                if len(normalize_recovery(code)) == 8 and hmac.compare_digest(stored, hashed):
                    data["recovery"].remove(stored)
                    self.save(data)
                    return "recovery"
            return None

    def require_password(self, data, password):
        if not verify_password(data["password"], password):
            raise AuthError("That password isn't right.", "password")

    def change_password(self, current, new):
        with self.lock:
            data = self.load()
            self.require_password(data, current)
            try:
                check_new_password(new, data["username"])
            except AuthError as error:
                raise AuthError(str(error), "newPassword") from error
            data["password"] = hash_password(new)
            self.save(data)

    def check_password_only(self, password):
        with self.lock:
            self.require_password(self.load(), password)

    def replace_totp(self, secret, code):
        """Move two-factor sign-in to a new authenticator. Returns new recovery codes."""
        with self.lock:
            data = self.load()
            step = match_totp(secret, code, self.clock())
            if step is None:
                raise AuthError(CODE_MISMATCH, "code")
            codes = new_recovery_codes()
            data["totp"] = {"secret": secret, "lastStep": step}
            data["recovery"] = [hash_recovery(item) for item in codes]
            self.save(data)
            return codes

    def replace_recovery_codes(self, password):
        with self.lock:
            data = self.load()
            self.require_password(data, password)
            codes = new_recovery_codes()
            data["recovery"] = [hash_recovery(item) for item in codes]
            self.save(data)
            return codes

    def delete(self, password):
        with self.lock:
            self.require_password(self.load(), password)
            self.path.unlink()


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

    def create(self, stage, remote=False):
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self.lock:
            self.items[self.key(token)] = {"stage": stage, "created": now, "seen": now, "pendingSecret": None,
                                           "remote": remote}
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
        self.revoke(token)
        return self.create("full", remote)

    def revoke(self, token):
        with self.lock:
            self.items.pop(self.key(token), None)

    def revoke_all(self, keep=None):
        with self.lock:
            kept = self.items.get(self.key(keep)) if keep else None
            self.items = {self.key(keep): kept} if kept else {}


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
