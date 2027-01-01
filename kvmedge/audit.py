"""Who changed what on this host, and how it went: the audit log.

Two processes write one, each to its own file, and the Audit page shows both:

- the UI records each change someone asks for, as it answers the request: who
  asked, what they asked for, which resource, and whether it worked;
- the agent records what happens after the request: how each background task
  ended, including the ones a restart interrupted, and changes it makes itself,
  such as rolling back an unconfirmed apply.

An event that started a task names it, and the task's own event names the
request, so the two can be matched up.

Events keep names, IDs and a few chosen settings, never a password, passphrase,
key, token, Compose file or environment value. The UI picks the fields it
records for each kind of request, and clean() removes anything secret-looking
that's left, so a field added later doesn't leak by accident.

Each file is JSON lines, appended to and rotated once it reaches MAX_BYTES, so
the log stays bounded: between MAX_BYTES and twice that for each process.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import socket
import threading
import time

MAX_BYTES = 2 * 1024 * 1024
SHOWN = 200
MOST = 10_000  # The most events one export holds.
OUTCOMES = ("ok", "refused", "denied", "failed", "done", "cancelled", "interrupted")
ACTORS = ("user", "token", "local", "visitor", "schedule", "agent")
AGENT = {"kind": "agent", "name": None, "via": None, "address": None, "session": None}
REDACTED = "[redacted]"
TEXT = 300  # The longest string an event keeps.
LIST = 50  # The most items of a list an event keeps.

# Keys whose values are never kept, wherever they are in an event.
SECRET_KEY = re.compile(r"pass(word|phrase)?|secret|token|key|credential|private|cookie|auth|totp|code|signature"
                        r"|env|compose|cert|pem|smtp|webhook|alerts", re.IGNORECASE)
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)", re.DOTALL)
USERINFO = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)[^/@\s]+@", re.IGNORECASE)
QUERY = re.compile(r"(?P<url>[a-z][a-z0-9+.-]*://[^\s?#]+)\?[^\s#]*", re.IGNORECASE)
CURSOR = re.compile(r"[0-9TZ:.-]{20,30}/[0-9a-f]{16}")
FILTERS = ("q", "outcome", "actor", "action", "resource", "since", "until")


class AuditError(ValueError):
    """A request for the log that can't be answered."""


def stamp(when):
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def scrub(text):
    """A string without private keys, a URL's user name and password, or its query, which often holds a token."""
    text = PEM.sub(REDACTED, text)
    text = USERINFO.sub(lambda match: f"{match['scheme']}{REDACTED}@", text)
    text = QUERY.sub(lambda match: f"{match['url']}?{REDACTED}", text)
    return text[:TEXT]


def clean(value, depth=0):
    """A copy of value fit for the log: secret-looking keys redacted, strings scrubbed, sizes bounded."""
    if depth > 4:
        return REDACTED
    if isinstance(value, dict):
        return {str(key)[:60]: REDACTED if SECRET_KEY.search(str(key)) else clean(item, depth + 1)
                for key, item in list(value.items())[:LIST]}
    if isinstance(value, (list, tuple)):
        return [clean(item, depth + 1) for item in value[:LIST]]
    if isinstance(value, str):
        return scrub(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return scrub(str(value))


def actor(value):
    """A well-formed actor from what a caller sent, or the agent itself if it's missing or malformed."""
    if not isinstance(value, dict) or value.get("kind") not in ACTORS:
        return dict(AGENT)
    return {key: scrub(value[key]) if isinstance(value.get(key), str) else None
            for key in ("kind", "name", "via", "address", "session")}


def resource(value):
    if not isinstance(value, dict):
        return None
    return {key: scrub(str(value[key])) if value.get(key) is not None else None for key in ("type", "id", "name")}


def check_filters(query):
    """The filters from a request, checked: {name: text}. AuditError names a bad one."""
    found = {}
    for name in FILTERS:
        value = query.get(name)
        if value in (None, ""):
            continue
        if not isinstance(value, str) or len(value) > 200:
            raise AuditError(f"The {name} filter is too long.")
        found[name] = value.strip()
    if found.get("outcome") and found["outcome"] not in OUTCOMES:
        raise AuditError(f"Result must be one of: {', '.join(OUTCOMES)}.")
    for name in ("since", "until"):
        if name in found:
            try:
                parsed = datetime.fromisoformat(found[name].replace("Z", "+00:00"))
            except ValueError as error:
                raise AuditError(f"The {name} filter must be a date, such as 2026-12-31.") from error
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            found[name] = stamp(parsed.timestamp())
    return found


def check_cursor(value):
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not CURSOR.fullmatch(value):
        raise AuditError("That page of the log isn't one KVM Edge gave out.")
    return value


def cursor(event):
    return f"{event['at']}/{event['id']}"


def text_of(event):
    """Everything the free-text filter looks through."""
    who = event.get("actor") or {}
    where = event.get("resource") or {}
    return " ".join(str(part) for part in (
        event.get("action"), event.get("outcome"), event.get("error"), event.get("task"), event.get("request"),
        who.get("kind"), who.get("name"), who.get("address"), who.get("via"),
        where.get("type"), where.get("id"), where.get("name"), json.dumps(event.get("details") or {}),
    ) if part).lower()


def matches(event, filters, before=None):
    if before and cursor(event) >= before:
        return False
    if filters.get("outcome") and event.get("outcome") != filters["outcome"]:
        return False
    if filters.get("since") and event.get("at", "") < filters["since"]:
        return False
    if filters.get("until") and event.get("at", "") > filters["until"]:
        return False
    if filters.get("actor"):
        who = event.get("actor") or {}
        wanted = filters["actor"].lower()
        if wanted not in (str(who.get("kind")).lower(), str(who.get("name") or "").lower()):
            return False
    if filters.get("action"):
        # "vm" or "vm." finds vm.power, vm.settings…; "vm.power" finds only that.
        wanted = filters["action"].lower().rstrip(".")
        action = str(event.get("action") or "").lower()
        if action != wanted and not action.startswith(f"{wanted}."):
            return False
    if filters.get("resource"):
        # A type ("vm"), an ID or a name, whole.
        where = event.get("resource") or {}
        if filters["resource"].lower() not in (str(where.get(key) or "").lower() for key in ("type", "id", "name")):
            return False
    if filters.get("q"):
        haystack = text_of(event)
        if not all(word in haystack for word in filters["q"].lower().split()):
            return False
    return True


def newest(events, limit):
    return sorted(events, key=cursor, reverse=True)[:limit]


class Audit:
    def __init__(self, path, clock=time.time, log=print, max_bytes=MAX_BYTES, host=None):
        self.path = Path(path) if path else None
        self.clock, self.log, self.max_bytes = clock, log, max_bytes
        self.host = host or socket.gethostname()
        self.lock = threading.Lock()

    def record(self, action, outcome, actor_=None, resource_=None, error=None, request=None, task=None,
               details=None, status=None):
        """Append one event, and return it. A log that can't be written is reported, never raised:
        the change itself already happened, or was already refused."""
        event = {
            "id": secrets.token_hex(8), "at": stamp(self.clock()), "host": self.host,
            "actor": actor(actor_) if actor_ is not None else dict(AGENT),
            "action": scrub(str(action)), "resource": resource(resource_),
            "outcome": outcome if outcome in OUTCOMES else "failed", "status": status if isinstance(status, int) else None,
            "error": scrub(str(error)) if error else None,
            "request": scrub(str(request)) if request else None, "task": scrub(str(task)) if task else None,
            "details": clean(details or {}),
        }
        if not self.path:
            return event
        line = (json.dumps(event, separators=(",", ":")) + "\n").encode()
        with self.lock:
            try:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                    os.replace(self.path, self.older())
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, line)
                finally:
                    os.close(fd)
            except OSError as error:
                self.log(f"Couldn't add to the audit log in {self.path}: {error}")
        return event

    def older(self):
        return self.path.with_name(self.path.name + ".1")

    def events(self):
        """Every event in the log, as written. A damaged line is skipped."""
        if not self.path:
            return []
        found = []
        with self.lock:
            for path in (self.older(), self.path):
                try:
                    lines = path.read_text(errors="replace").splitlines()
                except FileNotFoundError:
                    continue
                except OSError as error:
                    self.log(f"Couldn't read the audit log in {path}: {error}")
                    continue
                for line in lines:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict) and isinstance(event.get("id"), str) and isinstance(event.get("at"), str):
                        found.append(event)
        return found

    def search(self, filters=None, before=None, limit=SHOWN):
        """The newest events that match, newest first."""
        filters = filters or {}
        return newest([event for event in self.events() if matches(event, filters, before)], limit)
