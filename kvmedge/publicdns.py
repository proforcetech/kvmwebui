"""Public DNS records at a DNS provider, so a website's hostname points at this host
without a trip to the provider's dashboard. Cloudflare is the only provider so far;
PROVIDERS says which client speaks for each, and Provider what one has to do.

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
from urllib.request import Request

from .origincerts import CLOUDFLARE_ID, needs, wanted
from .safehttp import credentialed_opener

API = "https://api.cloudflare.com/client/v4"
# Records KVM Edge creates carry this comment. Only those are ever removed when a
# website goes away; records that already existed are only repointed.
COMMENT = "Managed by KVM Edge"
TOKEN = r"[A-Za-z0-9_-]{20,200}"
TIMEOUT = 15
CACHE_SECONDS = 30
# After Cloudflare refuses an origin certificate, wait this long before asking again.
ORIGIN_RETRY_SECONDS = 300
ORIGIN_PERMISSION = "SSL and Certificates → Edit, so KVM Edge can get origin certificates"
ORIGIN_PAGE = "SSL/TLS → Origin Server"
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


class Provider:
    """What a DNS provider's client offers, made from the saved token. Records are dicts with
    id, type, name, content and, where the provider has them, proxied and comment. Calls raise
    ProviderError with a message for people."""

    label = "the DNS provider"

    def zones(self):
        """[{"id", "name"}] the token can edit."""
        raise NotImplementedError

    def records(self, zone, name):
        """Every record at exactly this name."""
        raise NotImplementedError

    def managed(self, zone):
        """Records KVM Edge created in the zone."""
        raise NotImplementedError

    def create(self, zone, name, content, proxied=False, record_type="A"):
        raise NotImplementedError

    def update(self, zone, record, content=None, proxied=None):
        raise NotImplementedError

    def delete(self, zone, record):
        raise NotImplementedError

    def ssl_mode(self, zone):
        """A proxy's TLS mode for the zone, or None where the provider has no proxy."""
        return None


class Cloudflare(Provider):
    """The handful of Cloudflare API calls KVM Edge needs."""

    def __init__(self, token, opener=None):
        self.token = token
        self.opener = opener or credentialed_opener().open  # The token goes only to Cloudflare.

    def call(self, method, path, query=None, body=None, permission="DNS → Edit for your zones"):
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
                                    f"Check that it has Zone → {permission}." + (f" ({detail})" if detail else ""),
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

    label = "Cloudflare"

    def create(self, zone, name, content, proxied=False, record_type="A"):
        self.call("POST", f"/zones/{quote(zone)}/dns_records", body={
            "type": record_type, "name": name, "content": content, "ttl": 1, "proxied": proxied, "comment": COMMENT})

    def update(self, zone, record, content=None, proxied=None):
        body = {**({"content": content} if content else {}), **({"proxied": True} if proxied else {})}
        self.call("PATCH", f"/zones/{quote(zone)}/dns_records/{quote(record)}", body=body)

    def origin_certificate(self, csr, hostnames):
        """A Cloudflare Origin CA certificate for the request, valid for 15 years:
        {"certificate": its PEM text, "id": Cloudflare's id for it, or ""}."""
        payload = self.call("POST", "/certificates", body={
            "csr": csr, "hostnames": hostnames, "request_type": "origin-ecc", "requested_validity": 5475,
        }, permission=ORIGIN_PERMISSION)
        result = payload.get("result") or {}
        certificate = result.get("certificate")
        if not isinstance(certificate, str):
            raise ProviderError("Cloudflare didn't send a certificate back.")
        identifier = result.get("id")
        if not isinstance(identifier, str) or not re.fullmatch(CLOUDFLARE_ID, identifier):
            identifier = ""
        return {"certificate": certificate, "id": identifier}

    def revoke_origin_certificate(self, identifier):
        """Revoke an origin certificate, so Cloudflare no longer accepts it from the origin."""
        self.call("DELETE", f"/certificates/{quote(identifier, safe='')}", permission=ORIGIN_PERMISSION)

    def ssl_mode(self, zone):
        """The zone's SSL/TLS encryption mode (off, flexible, full or strict), or None if it can't be read."""
        try:
            value = (self.call("GET", f"/zones/{quote(zone)}/settings/ssl").get("result") or {}).get("value")
        except ProviderError:
            return None
        return value if isinstance(value, str) else None

    def delete(self, zone, record):
        self.call("DELETE", f"/zones/{quote(zone)}/dns_records/{quote(record)}")


def zone_for(name, zones):
    """The most specific zone a name belongs to, or None."""
    matches = [zone for zone in zones if name == zone["name"] or name.endswith(f".{zone['name']}")]
    return max(matches, key=lambda zone: len(zone["name"]), default=None)


def change(action, zone, name, text, record_type="A", content="", record="", was="", proxied=False):
    """One change at Cloudflare. was is what an updated record held before."""
    key = f"{action}:{record_type}:{name}:{content}:{record}" + (":proxied" if proxied else "")
    return {"key": key, "action": action, "zone": zone, "name": name, "type": record_type,
            "content": content, "record": record, "text": text, "was": was, "proxied": proxied}


SSL_MODES = {"off": "Off", "flexible": "Flexible", "full": "Full", "strict": "Full (strict)"}


def proxy_message(expected, mode, zone):
    """(status, message) for a name behind Cloudflare's proxy, given its zone's SSL/TLS mode."""
    message = f"Points to {expected} through Cloudflare's proxy, with a Cloudflare origin certificate here."
    where = f"Set it to Full (strict) in Cloudflare's dashboard, under {zone} → SSL/TLS."
    if mode in ("off", "flexible"):
        return "proxyWarning", (f"Cloudflare's SSL/TLS mode for {zone} is {SSL_MODES[mode]}, so it doesn't reach this "
                                f"host over HTTPS and visitors may be sent in circles. {where}")
    if mode == "full":
        return "proxyWarning", (message + f" Cloudflare's SSL/TLS mode for {zone} is Full, which doesn't check the "
                                f"certificate. {where}")
    if mode is None:
        return "proxied", message + f" Check that {zone}'s SSL/TLS mode is Full (strict)."
    return "proxied", message


def plan(names, expected, zones, existing, managed, proxied=(), modes=None, expected6=None):
    """What should change at the provider so every name points at `expected`, and at
    `expected6` over IPv6 when this host has a public IPv6 address.

    existing maps each name that has a zone to the records at it; managed lists
    the records KVM Edge created, each with its "zone". Names in proxied go
    through Cloudflare's proxy: their records are created proxied, or have the
    proxy turned on. Names not in it are left as they are. modes maps zone IDs
    to their SSL/TLS mode, where known. Without expected6, AAAA records KVM Edge
    made are removed and others are left for the DNS check to point out. Returns
    one item per name, for display, and the changes, in the order they must run."""
    proxied, modes = set(proxied), modes or {}
    items, changes = [], []
    pointed = f"{expected} and {expected6}" if expected6 else expected
    for name in names:
        zone = zone_for(name, zones)
        if zone is None:
            items.append({"name": name, "status": "outside",
                          "message": "Not in a zone this token can edit. Create its A record where its DNS is "
                                     "hosted, or give the token access to that zone."})
            continue
        records = existing.get(name, [])
        cname = [record for record in records if record.get("type") == "CNAME"]
        before = len(changes)
        for record in cname:
            changes.append(change("delete", zone["id"], name, f"Remove the CNAME record {name} → "
                                  f"{record.get('content')}, so it can have an A record", "CNAME",
                                  record.get("content", ""), record["id"]))
        proxy = name in proxied
        right = point(changes, zone, name, records, "A", expected, proxy)
        if expected6:
            point(changes, zone, name, records, "AAAA", expected6, proxy)
        if len(changes) > before:
            items.append({"name": name, "status": "change", "message": "; ".join(
                item["text"] for item in changes[before:]) + "."})
        elif proxy:
            status, message = proxy_message(pointed, modes.get(zone["id"]), zone["name"])
            items.append({"name": name, "status": status, "message": message})
        elif any(record.get("proxied") for record in right):
            items.append({"name": name, "status": "proxyWarning",
                          "message": f"Points to {pointed} through Cloudflare's proxy, which often keeps Let's Encrypt "
                                     "from giving Caddy a certificate. Mark it as behind Cloudflare's proxy in KVM Edge, "
                                     "so it gets a Cloudflare origin certificate instead."})
        else:
            items.append({"name": name, "status": "ok", "message": f"Points to {pointed}."})
    wanted = set(names)
    for record in managed:
        kind = record.get("type")
        if kind == "A" and record.get("name") not in wanted:
            reason = "no website uses it now"
        elif kind == "AAAA" and record.get("name") not in wanted:
            reason = "no website uses it now"
        elif kind == "AAAA" and not expected6:
            reason = "this host has no public IPv6 address set now"
        else:
            continue
        changes.append(change("delete", record["zone"], record["name"],
                              f"Remove {record['name']} → {record.get('content')}: {reason}", kind,
                              content=record.get("content", ""), record=record["id"]))
    return {"items": items, "changes": changes}


def point(changes, zone, name, records, kind, expected, proxy):
    """Add the changes that leave name with one record of this kind, holding expected.
    Returns the records that already hold it."""
    found = [record for record in records if record.get("type") == kind]
    right = [record for record in found if same_address(record.get("content"), expected)]
    wrong = [record for record in found if not same_address(record.get("content"), expected)]
    through = " through Cloudflare's proxy" if proxy else ""
    label = "" if kind == "A" else " (IPv6)"
    if not found:
        changes.append(change("create", zone["id"], name, f"Create {name} → {expected}{through}", kind, content=expected,
                              proxied=proxy))
    elif not right:
        first, wrong = wrong[0], wrong[1:]
        turn_on = proxy and not first.get("proxied")
        changes.append(change("update", zone["id"], name, f"Point {name}{label} at {expected} "
                              f"(now {first.get('content')})" + (", through Cloudflare's proxy" if turn_on else ""), kind,
                              content=expected, record=first["id"], was=first.get("content", ""), proxied=turn_on))
    elif proxy and not any(record.get("proxied") for record in right):
        changes.append(change("update", zone["id"], name, f"Turn on Cloudflare's proxy for {name}{label}", kind,
                              record=right[0]["id"], was=expected, proxied=True))
    for record in wrong:
        changes.append(change("delete", zone["id"], name, f"Remove the extra {kind} record {name} → "
                              f"{record.get('content')}", kind, content=record.get("content", ""), record=record["id"]))
    return right


def same_address(one, other):
    """Whether two addresses are the same, however IPv6 is written."""
    try:
        return ipaddress.ip_address(one) == ipaddress.ip_address(other)
    except (TypeError, ValueError):
        return one == other


def blocker(expected):
    """Why records can't be planned for this address, or None."""
    if not expected:
        return "Enter the ingress address in Network settings first."
    if not ipaddress.IPv4Address(expected).is_global:
        return (f"This host is behind a router, and its public IPv4 address isn't known yet. Records pointing at "
                f"{expected}, its private address, wouldn't reach it from the internet. Turn on automatic "
                "detection in Network settings, or enter the address there.")
    return None


PROVIDERS = {"cloudflare": Cloudflare}


class PublicDns:
    """The DNS provider connection, and the records it should hold for the saved configuration."""

    def __init__(self, path, client=None, clock=time.monotonic, seconds=CACHE_SECONDS, providers=None):
        self.path = Path(path)
        # Each provider's client, by the name saved with its token. client stands in for Cloudflare's.
        self.providers = dict(providers or PROVIDERS)
        if client is not None:
            self.providers["cloudflare"] = client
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

    def client(self, token, provider=None):
        """The client for the connected provider (or the one named), made with its token."""
        name = provider or (self.load() or {}).get("provider", "cloudflare")
        if name not in self.providers:
            raise ProviderError(f"KVM Edge doesn't know the DNS provider {name!r}. Connect one again.")
        return self.providers[name](token)

    def connect(self, token, provider="cloudflare"):
        token = token.strip() if isinstance(token, str) else ""
        if provider not in self.providers:
            raise ProviderError("Choose a DNS provider KVM Edge knows.", "provider")
        if not re.fullmatch(TOKEN, token, re.ASCII):
            raise ProviderError("Paste the API token Cloudflare showed when you created it.", "token")
        zones = self.client(token, provider).zones()
        if not zones:
            raise ProviderError("This token can't see any zones. Give it Zone → DNS → Edit for your domains, "
                                "and Zone → Zone → Read if they still don't appear. Websites behind Cloudflare's "
                                "proxy also need Zone → SSL and Certificates → Edit.", "token")
        with self.lock:
            self.save({"provider": provider, "token": token, "zones": zones, "touched": [], "follow": True})
            self.cache = None

    def disconnect(self):
        with self.lock:
            self.path.unlink(missing_ok=True)
            self.cache = None

    def summary(self):
        data = self.load()
        if not data:
            return {"connected": False}
        return {"connected": True, "provider": data.get("provider", "cloudflare"),
                "zones": sorted(zone["name"] for zone in data["zones"]),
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

    def gather(self, data, names, expected, proxied=(), expected6=None):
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
        # Proxied names need the zone's SSL/TLS mode on Full (strict); say so where it isn't.
        modes = {}
        for name in proxied:
            zone = zone_for(name, zones)
            if zone and zone["id"] not in modes:
                modes[zone["id"]] = api.ssl_mode(zone["id"])
        return plan(names, expected, zones, existing, managed, proxied, modes, expected6)

    def state(self, names, expected, refresh=False, proxied=(), expected6=None):
        with self.lock:
            data = self.load()
            if not data:
                return {"connected": False}
            base = {**self.summary(), "expected": expected, "expected6": expected6, "items": [], "changes": []}
            reason = blocker(expected)
            if reason:
                return {**base, "blocker": reason}
            key = (tuple(names), expected, tuple(sorted(proxied)), expected6)
            if not refresh and self.cache and self.cache[0] == key and self.clock() - self.cache[1] < self.seconds:
                return self.cache[2]
            try:
                state = {**base, **self.gather(data, names, expected, proxied, expected6)}
                state["zones"] = sorted(zone["name"] for zone in data["zones"])
            except ProviderError as error:
                return {**base, "error": str(error)}
            self.cache = (key, self.clock(), state)
            return state

    def apply(self, names, expected, keys, proxied=(), expected6=None):
        """Make the changes the person reviewed, if they're still exactly what's needed."""
        with self.lock:
            state = self.state(names, expected, refresh=True, proxied=proxied, expected6=expected6)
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
                        api.create(item["zone"], item["name"], item["content"], proxied=item["proxied"],
                                   record_type=item["type"])
                    elif item["action"] == "update":
                        api.update(item["zone"], item["record"], item["content"] or None, proxied=item["proxied"])
                    else:
                        api.delete(item["zone"], item["record"])
                    done.append(item["text"])
            except ProviderError as error:
                return {"done": done, "error": f"{item['text']} failed: {error}"}
            finally:
                self.cache = None
            return {"done": done}

    def follow(self, names, old, new, proxied=(), expected6=None):
        """When the public address changes from old to new, repoint the records that
        pointed at old, without waiting for someone to review them: they were right
        a moment ago. Anything else still waits for review. None when Cloudflare
        isn't connected or this is turned off."""
        with self.lock:
            data = self.load()
            if not data or not data.get("follow", True):
                return None
            state = self.state(names, new, refresh=True, proxied=proxied, expected6=expected6)
            problem = state.get("blocker") or state.get("error")
            if problem:
                return {"done": [], "error": problem}
            api = self.client(data["token"])
            done = []
            try:
                for item in state["changes"]:
                    if item["action"] == "update" and item["type"] == "A" and item["was"] == old:
                        api.update(item["zone"], item["record"], item["content"], proxied=item["proxied"])
                        done.append(f"Pointed {item['name']} at {new}")
            except ProviderError as error:
                return {"done": done, "error": f"Couldn't point {item['name']} at {new}: {error}"}
            finally:
                self.cache = None
            return {"done": done}


class OriginIssuer:
    """Gets the Cloudflare origin certificates a configuration needs, through the agent,
    which makes and keeps the keys. call(command, **arguments) asks the agent, raising
    ProviderError when it can't."""

    def __init__(self, public_dns, call, clock=time.monotonic, retry=ORIGIN_RETRY_SECONDS):
        self.public_dns, self.call, self.clock, self.retry = public_dns, call, clock, retry
        self.lock = threading.Lock()
        self.failures = {}  # (name, names) -> (when, message)

    def issue(self, name, domains):
        """A new key and certificate for name, installed by the agent: its reply, which says
        whether Caddy was reloaded to serve it."""
        data = self.public_dns.load()
        if not data:
            raise ProviderError("connect KVM Edge to Cloudflare first, on the DNS page, so it can get one.", "provider")
        csr = self.call("origin-request", name=name, domains=domains)["csr"]
        signed = self.public_dns.client(data["token"]).origin_certificate(csr, domains)
        return self.call("origin-install", name=name, domains=domains, certificate=signed["certificate"],
                         cloudflareId=signed["id"])

    def installed(self):
        return {info["name"]: info for info in self.call("origin-list")["certificates"]}

    def ensure(self, config):
        """Get any certificate the configuration needs and doesn't have, or that expires soon.
        Returns why any couldn't be got, as sentences."""
        wants = wanted(config)
        if not wants:
            return []
        with self.lock:
            try:
                installed = self.installed()
            except ProviderError as error:
                return [f"Couldn't check Cloudflare origin certificates: {error}"]
            errors = []
            for name, domains in wants:
                if needs(installed.get(name), domains) is None:
                    continue
                key = (name, tuple(domains))
                failed = self.failures.get(key)
                if failed and self.clock() - failed[0] < self.retry:
                    errors.append(failed[1])
                    continue
                try:
                    reply = self.issue(name, domains)
                except ProviderError as error:
                    message = f"Couldn't get a Cloudflare origin certificate for {', '.join(domains)}: {error}"
                    self.failures[key] = (self.clock(), message)
                    errors.append(message)
                    continue
                self.failures.pop(key, None)
                if reply.get("caddy") == "failed":
                    errors.append(f"KVM Edge got a new origin certificate for {', '.join(domains)}, but Caddy couldn't "
                                  f"reload to use it: {reply.get('caddyError')}. Run: sudo systemctl reload caddy")
            return errors

    def renew(self, config, name):
        """Replace name's certificate now, with a new key, and revoke the old one at Cloudflare
        once Caddy serves the new one. Returns {"certificate", "caddy", "revoked", "message"}."""
        wants = dict(wanted(config))
        if name not in wants:
            raise ProviderError(f"The saved configuration doesn't put {name} behind Cloudflare's proxy.", "name")
        domains = wants[name]
        with self.lock:
            old = self.installed().get(name) or {}
            reply = self.issue(name, domains)
            self.failures.pop((name, tuple(domains)), None)
            info, caddy = reply["certificate"], reply.get("caddy")
            sentences = [f"KVM Edge got a new origin certificate for {', '.join(domains)}, valid until {info['expires']}."]
            if caddy == "reloaded":
                sentences.append("Caddy is serving it now.")
            elif caddy == "failed":
                sentences.append(f"Caddy couldn't reload to use it ({reply.get('caddyError')}), so it still serves the "
                                 "old one. Run: sudo systemctl reload caddy")
            else:
                sentences.append("Caddy uses it once you apply the configuration.")
            revoked, old_id = False, old.get("cloudflareId")
            if not old:
                pass
            elif caddy == "failed":
                sentences.append(f"The old certificate is still valid at Cloudflare: revoke it under {ORIGIN_PAGE} "
                                 "once Caddy serves the new one.")
            elif not old_id:
                sentences.append(f"Revoke the old certificate in Cloudflare under {ORIGIN_PAGE}, as KVM Edge doesn't "
                                 "know its id.")
            elif old_id != info.get("cloudflareId"):
                try:
                    data = self.public_dns.load()
                    if not data:
                        raise ProviderError("Cloudflare isn't connected any more")
                    self.public_dns.client(data["token"]).revoke_origin_certificate(old_id)
                except ProviderError as error:
                    sentences.append(f"Couldn't revoke the old certificate at Cloudflare ({str(error).rstrip('.')}). "
                                     f"Revoke it under {ORIGIN_PAGE}.")
                else:
                    revoked = True
                    sentences.append("The old one is revoked at Cloudflare.")
            return {"certificate": info, "caddy": caddy, "revoked": revoked, "message": " ".join(sentences)}
