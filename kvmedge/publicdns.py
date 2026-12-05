"""Public DNS records at Cloudflare, so a website's hostname points at this host
without a trip to the provider's dashboard.

The UI process talks to Cloudflare directly: the token never reaches the root
agent, and is kept like auth.json (0600, next to the configuration). Records
are planned from the saved configuration, shown to the person, and changed only
when they confirm that exact list.
"""

import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

API = "https://api.cloudflare.com/client/v4"
# Records KVM Edge creates carry this comment. Only those are ever removed when a
# website goes away; records that already existed are only repointed.
COMMENT = "Managed by KVM Edge"
TOKEN = r"[A-Za-z0-9_-]{20,200}"
TIMEOUT = 15
CACHE_SECONDS = 30
MAX_PAGES = 20


class ProviderError(RuntimeError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


class Stale(RuntimeError):
    """The records changed since the person reviewed them."""

    def __init__(self, state):
        super().__init__("DNS records changed since you looked. Review the new list, then try again.")
        self.state = state


def cloudflare_message(payload):
    errors = payload.get("errors") if isinstance(payload, dict) else None
    messages = [str(item.get("message")) for item in errors or [] if isinstance(item, dict) and item.get("message")]
    return " ".join(messages)


class Cloudflare:
    """The handful of Cloudflare API calls KVM Edge needs."""

    def __init__(self, token, opener=urlopen):
        self.token = token
        self.opener = opener

    def call(self, method, path, query=None, body=None):
        url = API + path + (f"?{urlencode(query)}" if query else "")
        request = Request(url, method=method, data=None if body is None else json.dumps(body).encode(), headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": "kvm-edge",
        })
        try:
            with self.opener(request, timeout=TIMEOUT) as response:
                payload = json.load(response)
        except HTTPError as error:
            try:
                detail = cloudflare_message(json.load(error))
            except (ValueError, OSError):
                detail = ""
            if error.code in (401, 403):
                raise ProviderError("Cloudflare didn't accept the token, or it isn't allowed to do this. "
                                    "Check that it can edit DNS for your zones." + (f" ({detail})" if detail else ""),
                                    "token") from error
            raise ProviderError(f"Cloudflare refused the request: {detail or f'HTTP {error.code}'}.") from error
        except (URLError, TimeoutError, OSError, ValueError) as error:
            reason = getattr(error, "reason", None) or error
            raise ProviderError(f"Couldn't reach Cloudflare: {reason}. Check this host's internet access.") from error
        if not isinstance(payload, dict) or not payload.get("success"):
            raise ProviderError(f"Cloudflare refused the request: {cloudflare_message(payload) or 'no reason given'}.")
        return payload

    def pages(self, path, query, per_page):
        items, page = [], 1
        while page <= MAX_PAGES:
            payload = self.call("GET", path, {**query, "page": page, "per_page": per_page})
            items += payload.get("result") or []
            total = (payload.get("result_info") or {}).get("total_pages") or 1
            if page >= total:
                break
            page += 1
        return items

    def zones(self):
        return [{"id": zone["id"], "name": zone["name"]} for zone in self.pages("/zones", {}, 50)]

    def records(self, zone, name):
        """Every record at exactly this name."""
        return self.pages(f"/zones/{quote(zone)}/dns_records", {"name": name}, 100)

    def managed(self, zone):
        """Records KVM Edge created in a zone."""
        found = self.pages(f"/zones/{quote(zone)}/dns_records", {"comment.exact": COMMENT}, 100)
        return [record for record in found if record.get("comment") == COMMENT]

    def create(self, zone, name, content):
        self.call("POST", f"/zones/{quote(zone)}/dns_records", body={
            "type": "A", "name": name, "content": content, "ttl": 1, "proxied": False, "comment": COMMENT})

    def update(self, zone, record, content):
        self.call("PATCH", f"/zones/{quote(zone)}/dns_records/{quote(record)}", body={"content": content})

    def delete(self, zone, record):
        self.call("DELETE", f"/zones/{quote(zone)}/dns_records/{quote(record)}")


def zone_for(name, zones):
    """The most specific zone a name belongs to, or None."""
    matches = [zone for zone in zones if name == zone["name"] or name.endswith(f".{zone['name']}")]
    return max(matches, key=lambda zone: len(zone["name"]), default=None)


def change(action, zone, name, text, record_type="A", content="", record="", was=""):
    """One change at Cloudflare. was is what an updated record held before."""
    key = f"{action}:{record_type}:{name}:{content}:{record}"
    return {"key": key, "action": action, "zone": zone, "name": name, "type": record_type,
            "content": content, "record": record, "text": text, "was": was}


def plan(names, expected, zones, existing, managed):
    """What should change at Cloudflare so every name points at `expected`.

    existing maps each name that has a zone to the records at it; managed lists
    the records KVM Edge created, each with its "zone". Returns one item per name,
    for display, and the changes, in the order they must run."""
    items, changes = [], []
    for name in names:
        zone = zone_for(name, zones)
        if zone is None:
            items.append({"name": name, "status": "outside",
                          "message": "Not in a zone this token can edit. Create its A record where its DNS is "
                                     "hosted, or give the token access to that zone."})
            continue
        records = existing.get(name, [])
        a = [record for record in records if record.get("type") == "A"]
        cname = [record for record in records if record.get("type") == "CNAME"]
        before = len(changes)
        for record in cname:
            changes.append(change("delete", zone["id"], name, f"Remove the CNAME record {name} → "
                                  f"{record.get('content')}, so it can have an A record", "CNAME",
                                  record.get("content", ""), record["id"]))
        right = [record for record in a if record.get("content") == expected]
        wrong = [record for record in a if record.get("content") != expected]
        if not a:
            changes.append(change("create", zone["id"], name, f"Create {name} → {expected}", content=expected))
        elif not right:
            first, wrong = wrong[0], wrong[1:]
            changes.append(change("update", zone["id"], name, f"Point {name} at {expected} "
                                  f"(now {first.get('content')})", content=expected, record=first["id"],
                                  was=first.get("content", "")))
        for record in wrong:
            changes.append(change("delete", zone["id"], name, f"Remove the extra A record {name} → "
                                  f"{record.get('content')}", content=record.get("content", ""), record=record["id"]))
        if len(changes) > before:
            items.append({"name": name, "status": "change", "message": "; ".join(
                item["text"] for item in changes[before:]) + "."})
        elif any(record.get("proxied") for record in right):
            items.append({"name": name, "status": "proxied",
                          "message": f"Points to {expected} through Cloudflare's proxy, so lookups show "
                                     "Cloudflare's addresses instead."})
        else:
            items.append({"name": name, "status": "ok", "message": f"Points to {expected}."})
    wanted = set(names)
    for record in managed:
        if record.get("type") == "A" and record.get("name") not in wanted:
            changes.append(change("delete", record["zone"], record["name"],
                                  f"Remove {record['name']} → {record.get('content')}: no website uses it now",
                                  content=record.get("content", ""), record=record["id"]))
    return {"items": items, "changes": changes}


def blocker(expected):
    """Why records can't be planned for this address, or None."""
    if not expected:
        return "Enter the ingress address in Network settings first."
    if not ipaddress.IPv4Address(expected).is_global:
        return (f"This host is behind a router, and its public IPv4 address isn't known yet. Records pointing at "
                f"{expected}, its private address, wouldn't reach it from the internet. Turn on automatic "
                "detection in Network settings, or enter the address there.")
    return None


class PublicDns:
    """The Cloudflare connection, and the records it should hold for the saved configuration."""

    def __init__(self, path, client=Cloudflare, clock=time.monotonic, seconds=CACHE_SECONDS):
        self.path = Path(path)
        self.client = client
        self.clock = clock
        self.seconds = seconds
        self.lock = threading.RLock()
        self.cache = None  # (key, at, state)

    # ---------- the token file

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return None
        return data if isinstance(data, dict) and isinstance(data.get("token"), str) else None

    def save(self, data):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".dns-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                json.dump(data, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def connect(self, token):
        token = token.strip() if isinstance(token, str) else ""
        if not re.fullmatch(TOKEN, token, re.ASCII):
            raise ProviderError("Paste the API token Cloudflare showed when you created it.", "token")
        zones = self.client(token).zones()
        if not zones:
            raise ProviderError("This token can't see any zones. Give it Zone → DNS → Edit for your domains, "
                                "and Zone → Zone → Read if they still don't appear.", "token")
        with self.lock:
            self.save({"provider": "cloudflare", "token": token, "zones": zones, "touched": [], "follow": True})
            self.cache = None

    def disconnect(self):
        with self.lock:
            self.path.unlink(missing_ok=True)
            self.cache = None

    def summary(self):
        data = self.load()
        if not data:
            return {"connected": False}
        return {"connected": True, "provider": "cloudflare", "zones": sorted(zone["name"] for zone in data["zones"]),
                "follow": data.get("follow", True)}

    def set_follow(self, follow):
        """Whether records follow the public address on their own when it changes."""
        if type(follow) is not bool:
            raise ProviderError("Choose on or off.", "follow")
        with self.lock:
            data = self.load()
            if not data:
                raise ProviderError("Connect Cloudflare first.")
            data["follow"] = follow
            self.save(data)
            self.cache = None

    # ---------- planning and changing records

    def gather(self, data, names, expected):
        api = self.client(data["token"])
        zones = api.zones()
        if zones != data["zones"]:
            data["zones"] = zones
            self.save(data)
        existing, used = {}, {}
        for name in names:
            zone = zone_for(name, zones)
            if zone:
                existing[name] = api.records(zone["id"], name)
                used[zone["id"]] = zone
        # Zones KVM Edge has created records in, so it notices ones no website uses now.
        known = {zone["id"]: zone for zone in zones}
        for zone_id in data.get("touched", []):
            if zone_id in known:
                used.setdefault(zone_id, known[zone_id])
        managed = [{**record, "zone": zone_id} for zone_id in used for record in api.managed(zone_id)]
        return plan(names, expected, zones, existing, managed)

    def state(self, names, expected, refresh=False):
        with self.lock:
            data = self.load()
            if not data:
                return {"connected": False}
            base = {**self.summary(), "expected": expected, "items": [], "changes": []}
            reason = blocker(expected)
            if reason:
                return {**base, "blocker": reason}
            key = (tuple(names), expected)
            if not refresh and self.cache and self.cache[0] == key and self.clock() - self.cache[1] < self.seconds:
                return self.cache[2]
            try:
                state = {**base, **self.gather(data, names, expected)}
                state["zones"] = sorted(zone["name"] for zone in data["zones"])
            except ProviderError as error:
                return {**base, "error": str(error)}
            self.cache = (key, self.clock(), state)
            return state

    def apply(self, names, expected, keys):
        """Make the changes the person reviewed, if they're still exactly what's needed."""
        with self.lock:
            state = self.state(names, expected, refresh=True)
            if not state.get("connected"):
                raise ProviderError("Connect Cloudflare first.")
            if state.get("blocker"):
                raise ProviderError(state["blocker"], "network")
            if state.get("error"):
                raise ProviderError(state["error"])
            if [item["key"] for item in state["changes"]] != list(keys):
                raise Stale(state)
            data = self.load()
            data.setdefault("touched", [])
            api = self.client(data["token"])
            done = []
            try:
                for item in state["changes"]:
                    if item["action"] == "create":
                        if item["zone"] not in data["touched"]:
                            data["touched"].append(item["zone"])
                            self.save(data)
                        api.create(item["zone"], item["name"], item["content"])
                    elif item["action"] == "update":
                        api.update(item["zone"], item["record"], item["content"])
                    else:
                        api.delete(item["zone"], item["record"])
                    done.append(item["text"])
            except ProviderError as error:
                return {"done": done, "error": f"{item['text']} failed: {error}"}
            finally:
                self.cache = None
            return {"done": done}

    def follow(self, names, old, new):
        """When the public address changes from old to new, repoint the records that
        pointed at old, without waiting for someone to review them: they were right
        a moment ago. Anything else still waits for review. None when Cloudflare
        isn't connected or this is turned off."""
        with self.lock:
            data = self.load()
            if not data or not data.get("follow", True):
                return None
            state = self.state(names, new, refresh=True)
            problem = state.get("blocker") or state.get("error")
            if problem:
                return {"done": [], "error": problem}
            api = self.client(data["token"])
            done = []
            try:
                for item in state["changes"]:
                    if item["action"] == "update" and item["was"] == old:
                        api.update(item["zone"], item["record"], item["content"])
                        done.append(f"Pointed {item['name']} at {new}")
            except ProviderError as error:
                return {"done": done, "error": f"Couldn't point {item['name']} at {new}: {error}"}
            finally:
                self.cache = None
            return {"done": done}
