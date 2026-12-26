#!/usr/bin/env python3
"""KVM Edge web UI. The web process never needs root or libvirt write access.

It only listens on localhost. People reach it through an SSH tunnel, or, when
remote access is turned on, through Caddy, which proxies a hostname or LAN
address to it. Remote requests are only answered once a sign-in account exists,
and once one does, every request needs a signed-in session.
"""

import argparse
import os
from copy import deepcopy
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile

from kvmedge import agent as agent_protocol, discovery, dns, firewall, health, qr, snapshots, storage, vms, websocket
from kvmedge.tickets import Busy, Tickets
from kvmedge.auth import Accounts, AuthError, Sessions, Throttle, new_secret, totp_uri
from kvmedge.model import (BCRYPT_HASH, InvalidConfig, TOP_LEVEL, access_url, allowed, changes, fields, new_site_passwords,
                           take_site_passwords, upgrade, validate, website_names)
from kvmedge.origincerts import from_cloudflare, old_caddy_message, wanted as origin_wanted
from kvmedge.publicdns import OriginIssuer, ProviderError, PublicDns, Stale
from kvmedge.renderers import artifacts, render
from kvmedge.store import StaleRevision, Store, UnknownRevision
from kvmedge.watch import Watcher


ROOT = Path(__file__).resolve().parent
MAX_BODY = 512 * 1024
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
# The SSH tunnel's address: a loopback name, on whatever local port the tunnel chose (ssh -L 9090:127.0.0.1:8080
# arrives as 127.0.0.1:9090). Only the name guards against DNS rebinding; another site's page is still refused,
# as its Origin won't match the Host it sends.
LOOPBACK_HOST = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", re.IGNORECASE)
STATIC_FILE = re.compile(r"/([a-z0-9-]+\.(?:js|css))")
# noVNC, vendored: only the modules shipped in static/vendor/novnc, by their exact paths.
VENDOR = ROOT / "static" / "vendor" / "novnc"
VENDOR_FILES = {f"/vendor/novnc/{path.relative_to(VENDOR).as_posix()}": path
                for path in sorted(VENDOR.rglob("*.js"))} if VENDOR.is_dir() else {}
RESTORE = re.compile(r"/api/revisions/([1-9][0-9]{0,8})/restore")
SHELL_PATH = re.compile(r"/api/docker/containers/([0-9a-f]{12,64})/shell")
VM_PATH = re.compile(r"/api/vms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/([a-z-]+)")
VM_ACTIONS = {  # path ending -> (agent command, the request's fields with their defaults)
    "power": ("vm-power", {"action": None}),
    "settings": ("vm-settings", {"name": None, "vcpus": None, "memoryMiB": None, "autostart": None}),
    "delete": ("vm-delete", {"disks": []}),
    "disk-add": ("vm-disk-add", {"pool": None, "name": None, "sizeGiB": None}),
    "disk-resize": ("vm-disk-resize", {"target": None, "sizeGiB": None}),
    "disk-detach": ("vm-disk-detach", {"target": None}),
    "cdrom": ("vm-cdrom", {"target": None, "pool": None, "name": None}),
    "nic-add": ("vm-nic-add", {"network": None}),
    "nic-remove": ("vm-nic-remove", {"mac": None}),
    "nic-move": ("vm-nic-move", {"mac": None, "network": None}),
    "snapshot-create": ("vm-snapshot-create", {"name": None, "description": ""}),
    "snapshot-revert": ("vm-snapshot-revert", {"name": None}),
    "snapshot-delete": ("vm-snapshot-delete", {"name": None}),
}
STORAGE_ACTIONS = {
    "/api/storage/pools": ("pool-create", {"name": None, "kind": "standard", "path": "", "host": "", "export": ""}),
    "/api/storage/pools/start": ("pool-start", {"name": None}),
    "/api/storage/pools/remove": ("pool-remove", {"name": None}),
    "/api/storage/volumes": ("volume-create", {"pool": None, "name": None, "sizeGiB": None, "format": "qcow2"}),
    "/api/storage/volumes/delete": ("volume-delete", {"pool": None, "name": None}),
    "/api/storage/download": ("storage-download", {"pool": None, "url": None, "name": None, "sha256": None}),
    "/api/storage/jobs/cancel": ("storage-cancel", {"job": None}),
    "/api/storage/cloud-image": ("storage-cloud-image", {"image": None}),
}
# Backups: the agent keeps their settings and secrets; the UI only passes requests on.
BACKUP_ACTIONS = {
    "/api/backups/passphrase": ("backup-passphrase", {"passphrase": None, "current": ""}),
    "/api/backups/settings": ("backup-settings", {"workDir": ""}),
    "/api/backups/alerts": ("backup-alerts", {"alerts": None}),
    "/api/backups/alerts/test": ("backup-alerts-test", {}),
    "/api/backups/destinations": ("backup-destination-save", {"destination": None}),
    "/api/backups/destinations/remove": ("backup-destination-remove", {"id": None}),
    "/api/backups/destinations/test": ("backup-destination-test", {"id": None}),
    "/api/backups/host-keys": ("backup-host-keys", {"host": None, "port": 22}),
    "/api/backups/schedules": ("backup-schedule-save", {"schedule": None}),
    "/api/backups/schedules/remove": ("backup-schedule-remove", {"id": None}),
    "/api/backups/run": ("backup-run", {"uuids": None, "destination": None}),
    "/api/backups/cancel": ("backup-cancel", {"job": None}),
    "/api/backups/list": ("backup-list", {"destination": None}),
    "/api/backups/info": ("backup-info", {"destination": None, "name": None}),
    "/api/backups/delete": ("backup-delete", {"destination": None, "name": None}),
    "/api/backups/restore": ("backup-restore", {"destination": None, "name": None, "vmName": "", "pool": None,
                                                "passphrase": "", "replace": False}),
}
DOCKER_ACTIONS = {
    "/api/docker/container": ("docker-container", {"id": None, "action": None}),
    "/api/docker/logs": ("docker-logs", {"id": None, "tail": 200}),
    "/api/docker/pull": ("docker-pull", {"reference": None}),
    "/api/docker/image-remove": ("docker-image-remove", {"image": None}),
    "/api/docker/prune": ("docker-prune", {"what": None}),
    "/api/docker/shell-resize": ("docker-shell-resize", {"exec": None, "cols": None, "rows": None}),
    "/api/docker/stack": ("docker-stack-get", {"name": None}),
    "/api/docker/stack-save": ("docker-stack-save", {"name": None, "compose": None, "env": "", "create": False}),
    "/api/docker/stack-action": ("docker-stack-action", {"name": None, "action": None}),
    "/api/docker/stack-remove": ("docker-stack-remove", {"name": None, "volumes": False}),
}
VM_CREATE = ("vm-create", {"name": None, "vcpus": None, "memoryMiB": None, "firmware": "bios", "disk": None,
                           "install": None, "network": None, "mac": None, "autostart": False, "start": True})
MAX_UPLOAD = 64 * 1024 ** 3
UPLOAD_CHUNK = 1024 * 1024
AGENT_ACTIONS = {  # path -> (agent command, takes a revision)
    "/api/apply": ("apply", True),
    "/api/confirm": ("confirm", True),
    "/api/rollback": ("rollback", False),
}
# Reachable without a signed-in session; each handler checks what it allows.
OPEN_PATHS = {"/api/session", "/api/session/verify", "/api/session/end", "/api/account/begin", "/api/account"}
COOKIE = "kvmedge_session"
REPLIED = object()  # json_body already sent an error response.
STATUS_SECONDS = 20
REMOTE_HOSTS_SECONDS = 5


class AgentUnavailable(RuntimeError):
    pass


class AgentRefused(RuntimeError):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


class AgentClient:
    """Talks to the root agent over its Unix socket."""

    def __init__(self, path):
        self.path = Path(path)

    def call(self, command, **arguments):
        try:
            reply = agent_protocol.call(self.path, {"command": command, **arguments})
        except FileNotFoundError as error:
            raise AgentUnavailable("The apply agent isn't installed or isn't running.") from error
        except PermissionError as error:
            raise AgentUnavailable("This UI isn't allowed to use the apply agent's socket.") from error
        except (OSError, ValueError) as error:
            raise AgentUnavailable(f"The apply agent didn't answer: {error}") from error
        if not reply.get("ok"):
            raise AgentRefused(reply.get("error", "The agent refused the request."), reply)
        return reply

    def open_console(self, command, **arguments):
        """The agent's reply and the console's open file, which the caller closes."""
        try:
            reply, fd = agent_protocol.call(self.path, {"command": command, **arguments}, timeout=30, with_fd=True)
        except FileNotFoundError as error:
            raise AgentUnavailable("The apply agent isn't installed or isn't running.") from error
        except PermissionError as error:
            raise AgentUnavailable("This UI isn't allowed to use the apply agent's socket.") from error
        except (OSError, ValueError) as error:
            raise AgentUnavailable(f"The apply agent didn't answer: {error}") from error
        if not reply.get("ok") or fd is None:
            if fd is not None:
                os.close(fd)
            raise AgentRefused(reply.get("error", "The agent didn't open the console."), reply)
        return reply, fd


def public_status(status):
    """Agent status without the full applied configuration."""
    applied = status.get("applied")
    return {
        "applied": applied and {"revision": applied["revision"], "appliedAt": applied["appliedAt"]},
        "pending": status.get("pending"),
        "lastResult": status.get("lastResult"),
        "confirmSeconds": status.get("confirmSeconds"),
    }


class StatusCache:
    """Live status is slow to gather, so share one recent result between requests."""

    def __init__(self, gather, seconds=STATUS_SECONDS, clock=time.monotonic):
        self.gather = gather
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.value, self.key, self.at = None, None, 0.0

    def get(self, key, refresh=False):
        with self.lock:
            if refresh or self.value is None or key != self.key or self.clock() - self.at > self.seconds:
                self.value, self.key, self.at = self.gather(), key, self.clock()
            return self.value


def agent_drift(agent):
    """Host changes made outside KVM Edge since the applied revision, if the agent can tell."""
    try:
        reply = agent.call("drift")
    except (AgentUnavailable, AgentRefused):
        return None
    if reply.get("revision") is None:
        return None
    return {"revision": reply["revision"], "steps": [step["summary"] for step in reply["steps"]]}


def certificate_reasons(agent, names):
    """Why Caddy has no certificate for these hostnames, from its log, which only the agent can read."""
    if not names:
        return {}
    try:
        return agent.call("certificates", names=names[:agent_protocol.MAX_NAMES]).get("certificates", {})
    except (AgentUnavailable, AgentRefused):
        return {}


def live_status(server):
    saved = server.store.get()
    try:
        origin = {info["name"]: info for info in server.agent.call("origin-list")["certificates"]}
    except (AgentUnavailable, AgentRefused, KeyError, TypeError):
        origin = {}
    status = health.check(saved["config"], discovery.host_facts(refresh=True), origin=origin)
    reasons = certificate_reasons(server.agent, health.certificate_names(status, saved["config"]))
    health.add_certificate_reasons(status, saved["config"], reasons)
    status["revision"] = saved["revision"]
    status["drift"] = agent_drift(server.agent)
    return status


def draft_warnings(config):
    """Best-effort hints for a draft that may not be valid yet."""
    try:
        return discovery.warnings(config, discovery.host_facts())
    except (KeyError, TypeError, ValueError, AttributeError):
        return []


def remote_authorities(access):
    """Host header values that remote access through Caddy arrives with."""
    if access.get("mode") == "hostname" and access.get("hostname"):
        return {access["hostname"], f"{access['hostname']}:443"}
    if access.get("mode") == "address" and access.get("address"):
        authority = f"{access['address']}:{access['port']}"
        return {authority, access["address"]} if access["port"] == 443 else {authority}
    return set()


class RemoteHosts:
    """Host names remote access may arrive with: those in the saved revision, and those
    in the revision applied on the host, which is what Caddy actually serves. Without
    the second, saving "off" through remote access would cut you off before you could
    apply it."""

    def __init__(self, server, seconds=REMOTE_HOSTS_SECONDS, clock=time.monotonic):
        self.server = server
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.applied, self.at = None, None  # The applied revision's access settings.

    def settings(self):
        """Remote access settings, saved and applied, of those that aren't off."""
        found = []
        try:
            found.append(self.server.store.get()["config"]["access"])
        except (OSError, ValueError, KeyError):
            pass
        with self.lock:
            if self.at is None or self.clock() - self.at > self.seconds:
                self.applied, self.at = self.read_applied(), self.clock()
            if self.applied:
                found.append(self.applied)
        return [access for access in found if access.get("mode", "off") != "off"]

    def get(self):
        hosts = set()
        for access in self.settings():
            hosts |= remote_authorities(access)
        return hosts

    def allows(self, address):
        """Whether either revision's allow list lets the address in, so neither saving nor
        applying a change shuts out the browser making it."""
        found = self.settings()
        return not found or any(allowed(access, address) for access in found)

    def read_applied(self):
        try:
            applied = self.server.agent.call("status").get("applied")
        except (AgentUnavailable, AgentRefused):
            return None
        return upgrade(applied["config"]).get("access") if applied else None


def caddy_hash_password(password):
    """A bcrypt hash made by Caddy itself, in the form its basicauth expects. The
    password goes in on stdin, so it never shows up in a process listing."""
    caddy = shutil.which("caddy")
    if not caddy:
        raise InvalidConfig("Install Caddy first: KVM Edge uses it to protect websites with a password.")
    try:
        done = subprocess.run([caddy, "hash-password"], input=password + "\n", capture_output=True, text=True,
                              timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InvalidConfig("Caddy couldn't hash the password. Try again.") from error
    hashed = done.stdout.strip()
    if done.returncode or not re.fullmatch(BCRYPT_HASH, hashed):
        raise InvalidConfig("Caddy couldn't hash the password. Try again.")
    return hashed


def with_hashed_passwords(config, hasher):
    """Check a draft first, then hash any newly typed website passwords in place,
    so slow hashing only happens for a draft that can be saved."""
    if not new_site_passwords(config):
        return
    trial = deepcopy(config)
    errors = take_site_passwords(trial)
    try:
        validate(upgrade(trial))
    except InvalidConfig as error:
        errors += error.errors
    errors = errors or take_site_passwords(config, hasher)
    if errors:
        raise InvalidConfig(None, errors=errors)


def applied_config(server):
    """The configuration the host runs. Without an agent, the saved one is applied
    by hand, so it's the best guess."""
    try:
        applied = server.agent.call("status").get("applied")
    except AgentUnavailable:
        return server.store.get()["config"]
    except AgentRefused:
        return None
    return upgrade(deepcopy(applied["config"])) if applied else None


def deploy_detected(server, before, revision):
    """Apply a revision whose only change is a detected public address, if the host
    ran the revision before it. Otherwise it waits to be applied with the rest."""
    wait = {"applied": False, "message": "Apply it on the Deployments page to update the firewall."}
    try:
        status = server.agent.call("status")
        applied = status.get("applied")
        previous = server.store.revision(before)["config"] if before else None
        if status.get("pending") or not applied or previous is None \
                or changes(upgrade(deepcopy(applied["config"])), previous):
            return {**wait, "message": "Apply it along with your other changes on the Deployments page."}
        plan = server.agent.call("plan")
        if plan["revision"] != revision or any(step["component"] != "firewall" or step.get("disruptive")
                                               for step in plan["steps"]):
            return wait
        status = server.agent.call("apply", revision=revision)
        if status.get("pending"):
            server.agent.call("confirm", revision=revision)
    except AgentUnavailable:
        return {"applied": False, "message": "Export the bundle again and load its firewall rules on the host."}
    except (AgentRefused, UnknownRevision, OSError, ValueError, KeyError) as error:
        return {**wait, "message": f"Couldn't update the firewall ({error}). {wait['message']}"}
    return {"applied": True, "message": "The firewall was updated."}


def follow_dns(server, old, new):
    config = server.store.get()["config"]
    return server.public_dns.follow(public_names(config), old, new, proxied_names(config))


def agent_for_origin(server):
    """The agent's calls for origin certificates, failing as ProviderError."""
    def call(command, **arguments):
        try:
            return server.agent.call(command, **arguments)
        except (AgentUnavailable, AgentRefused) as error:
            raise ProviderError(str(error)) from error
    return call


def default_gateway():
    try:
        return (discovery.host_facts().get("defaultRoute") or {}).get("gateway")
    except (OSError, ValueError):
        return None


def ssh_sessions():
    """sshd's ports, and the addresses SSH sessions to them come from now."""
    ports = firewall.ssh_ports()
    return ports, firewall.established_peers(discovery.run("ss", "-H", "-tn", "state", "established"), ports)


def firewall_lockout(payload, sessions=None):
    """Why saving a configuration would cut off SSH to this host, or None. Problems
    with the configuration itself are left for validation to report."""
    try:
        config = payload["config"]
        if not config["firewall"]["hostInput"]:
            return None
        ports, peers = (sessions or ssh_sessions)()
        return firewall.lockout(config, ports, peers)
    except (KeyError, TypeError, ValueError, AttributeError, InvalidConfig):
        return None


def capabilities_state(agent, refresh=False):
    """What this host can do, from the agent. Without it, nothing is known, and nothing is held back."""
    try:
        return {"available": True, **agent.call("capabilities", refresh=refresh)["capabilities"]}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "items": [], "features": {}}


def tasks_state(agent):
    """Background work, running and finished, from the agent, which does it."""
    try:
        return {"available": True, "tasks": agent.call("task-list")["tasks"]}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "tasks": []}


def firewall_state(agent):
    """What the Firewall page shows beside the configuration: SSH, and each rule's counter."""
    ports, peers = ssh_sessions()
    state = {"sshPorts": ports, "sshClients": peers, "loaded": False, "vmLoaded": False, "counters": {},
             "countersError": None}
    try:
        reply = agent.call("firewall-counters")
        state.update(loaded=reply["loaded"], vmLoaded=reply.get("vmLoaded", False), counters=reply["counters"])
    except (AgentUnavailable, AgentRefused) as error:
        state["countersError"] = str(error)
    return state


def setup(server, state_dir, agent_socket):
    server.store = Store(state_dir)
    server.agent = AgentClient(agent_socket)
    server.status = StatusCache(lambda: live_status(server))
    server.vms = vms.Reader()
    server.storage = storage.Reader(server.vms)
    server.uploads = Path(state_dir) / "uploads"
    clear_uploads(server.uploads)
    server.accounts = Accounts(Path(state_dir) / "auth.json")
    server.sessions = Sessions()
    server.tickets = Tickets()
    server.throttle = Throttle()
    server.remote_hosts = RemoteHosts(server)
    server.hash_password = caddy_hash_password
    server.public_dns = PublicDns(Path(state_dir) / "dns-provider.json")
    server.origin = OriginIssuer(server.public_dns, agent_for_origin(server))
    server.watcher = Watcher(server.store, Path(state_dir) / "router.json",
                             applied=lambda: applied_config(server),
                             deploy=lambda before, revision: deploy_detected(server, before, revision),
                             follow_dns=lambda old, new: follow_dns(server, old, new),
                             gateway_address=default_gateway)


def clear_uploads(directory, age=24 * 3600):
    """Remove uploads the agent never took, such as after a closed browser tab."""
    try:
        for item in Path(directory).glob("*.part"):
            if time.time() - item.stat().st_mtime > age:
                item.unlink(missing_ok=True)
    except OSError:
        pass


def storage_jobs(agent):
    try:
        return agent.call("storage-jobs").get("jobs", [])
    except (AgentUnavailable, AgentRefused):
        return []


def public_names(config):
    """Every hostname that should point at this host in public DNS."""
    names = website_names(config)
    if config["access"]["mode"] == "hostname":
        names.append(config["access"]["hostname"])
    return names


def proxied_names(config):
    """Hostnames that go through Cloudflare's proxy, with their www names."""
    return [name for _, domains in origin_wanted(config) for name in domains]


class Handler(BaseHTTPRequestHandler):
    server_version = "KVMEdge"

    # ---------- responses

    def respond(self, status, body, content_type, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            # data: images are the console's cursors and JPEG screen updates.
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        for cookie in getattr(self, "set_cookies", []):
            self.send_header("Set-Cookie", cookie)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.respond(status, json.dumps(data).encode(), "application/json; charset=utf-8")

    # ---------- who is asking

    def begin(self, path, method):
        """Check the Host header, and the session where one is needed. False after an error reply."""
        self.set_cookies = []
        self.remote = False
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Use the local server address."})
            return False
        self.authority = hosts[0]
        if not LOOPBACK_HOST.fullmatch(self.authority):
            if self.authority.lower() not in self.server.remote_hosts.get():
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Use the local server address."})
                return False
            if not self.server.accounts.ready():
                self.send_json(HTTPStatus.FORBIDDEN, {
                    "error": "Remote access needs a sign-in account with two-factor sign-in. "
                             "Create one through the SSH tunnel first."})
                return False
            self.remote = True
            # Caddy checks the address that connected. Behind Cloudflare's proxy that's Cloudflare's,
            # so there the visitor's own address is checked here.
            if self.through_cloudflare() and not self.server.remote_hosts.allows(self.client()):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Remote access isn't allowed from your address."})
                return False
        if path in OPEN_PATHS or (method == "GET" and (path == "/" or STATIC_FILE.fullmatch(path) or path in VENDOR_FILES)):
            return True
        if not self.server.accounts.exists() or self.session("full"):
            return True
        self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to continue.", "signIn": True})
        return False

    def origin(self):
        return f"{'https' if self.remote else 'http'}://{self.authority}"

    def client(self):
        """The visitor's address, for throttling and the allow list. Caddy puts the address that
        connected last in X-Forwarded-For. When that's Cloudflare's proxy, the visitor is in the
        CF-Connecting-IP header Cloudflare sets; anyone else's copy of that header is ignored."""
        if not self.remote:
            return "local"
        return self.through_cloudflare() or self.headers.get("X-Forwarded-For", "").rsplit(",", 1)[-1].strip() or "remote"

    def through_cloudflare(self):
        """The visitor's address when the request came through Cloudflare's proxy, else None."""
        connected = self.headers.get("X-Forwarded-For", "").rsplit(",", 1)[-1].strip()
        visitor = self.headers.get_all("CF-Connecting-IP", [])
        if not self.remote or not from_cloudflare(connected) or len(visitor) != 1:
            return None
        try:
            return str(ipaddress.ip_address(visitor[0].strip()))
        except ValueError:
            return None

    def lockout(self, payload):
        """Why a configuration would shut out the browser saving it through remote
        access, or None. The SSH tunnel doesn't go through Caddy, so it's never shut out."""
        try:
            access = payload["config"]["access"]
            wanted = access["mode"] != "off" and isinstance(access["allowFrom"], list)
        except (KeyError, TypeError):
            return None
        if not self.remote or not wanted:
            return None
        address = self.client()
        try:
            if allowed(access, address):
                return None
        except (TypeError, ValueError):
            return None  # Validation explains a malformed list.
        return (f"You're connecting from {address}, which isn't in the list, so this browser would lose access. "
                "Add it, or make this change through the SSH tunnel.")

    def token(self):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return cookies[COOKIE].value if COOKIE in cookies else None

    def session(self, stage=None):
        session = self.server.sessions.get(self.token())
        return session if session and (stage is None or session["stage"] == stage) else None

    def set_session(self, token):
        secure = "; Secure" if self.remote else ""
        if token:
            self.set_cookies.append(f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}")
        else:
            self.set_cookies.append(f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{secure}")

    # ---------- reading

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if not self.begin(path, "GET"):
            return
        try:
            if path == "/":
                return self.static("index.html")
            static = STATIC_FILE.fullmatch(path)
            if static and (ROOT / "static" / static.group(1)).is_file():
                return self.static(static.group(1))
            if path in VENDOR_FILES:
                return self.respond(HTTPStatus.OK, VENDOR_FILES[path].read_bytes(), CONTENT_TYPES[".js"])
            console = VM_PATH.fullmatch(path)
            if console and console.group(2) == "console":
                return self.console(console.group(1), query.get("ticket", [None])[0])
            shell = SHELL_PATH.fullmatch(path)
            if shell:
                return self.console(shell.group(1), query.get("ticket", [None])[0])
            if path == "/api/session":
                return self.send_json(HTTPStatus.OK, self.session_state())
            if path == "/api/config":
                return self.send_json(HTTPStatus.OK, self.server.store.get())
            if path == "/api/host":
                return self.send_json(HTTPStatus.OK, discovery.host_facts(refresh="refresh" in query))
            if path == "/api/dns":
                config = self.server.store.get()["config"]
                domains = public_names(config)
                return self.send_json(HTTPStatus.OK, {
                    "expected": dns.expected_address(config["network"]),
                    "results": dns.check(domains, dns.expected_address(config["network"]),
                                         refresh="refresh" in query),
                })
            if path == "/api/dns/public":
                return self.send_json(HTTPStatus.OK, self.public_dns_state(refresh="refresh" in query))
            if path == "/api/firewall":
                return self.send_json(HTTPStatus.OK, firewall_state(self.server.agent))
            if path == "/api/router":
                return self.send_json(HTTPStatus.OK, self.server.watcher.state())
            if path == "/api/capabilities":
                return self.send_json(HTTPStatus.OK, capabilities_state(self.server.agent, "refresh" in query))
            if path == "/api/tasks":
                return self.send_json(HTTPStatus.OK, tasks_state(self.server.agent))
            if path == "/api/status":
                saved = self.server.store.get()
                return self.send_json(HTTPStatus.OK, self.server.status.get(saved["revision"], "refresh" in query))
            if path == "/api/deploy":
                return self.send_json(HTTPStatus.OK, self.deploy_state(with_plan="plan" in query))
            if path == "/api/vms":
                return self.send_json(HTTPStatus.OK, self.server.vms.get(refresh="refresh" in query))
            if path == "/api/docker":
                return self.docker_action("docker-state", {}, {})
            if path == "/api/docker/stats":
                return self.docker_action("docker-stats", {}, {})
            if path == "/api/backups":
                return self.backup_action("backup-state", {}, {})
            if path == "/api/storage":
                return self.send_json(HTTPStatus.OK, {**self.server.storage.get(refresh="refresh" in query),
                                                      "jobs": storage_jobs(self.server.agent)})
            vm = VM_PATH.fullmatch(path)
            if vm and vm.group(2) == "disks":
                disks = self.server.vms.disks(vm.group(1))
                if disks is None:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "That VM doesn't exist any more."})
                return self.send_json(HTTPStatus.OK, {"disks": disks})
            if vm and vm.group(2) == "snapshots":
                found = self.snapshot_list(vm.group(1))
                if found is None:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "That VM doesn't exist any more."})
                return self.send_json(HTTPStatus.OK, found)
            if path == "/api/revisions":
                return self.send_json(HTTPStatus.OK, {"revisions": self.server.store.history()})
            if path == "/api/bundle":
                saved = self.server.store.get()
                bundle = BytesIO()
                with ZipFile(bundle, "w", compression=ZIP_DEFLATED) as archive:
                    for name in artifacts(saved["config"]):
                        archive.writestr(name, render(saved["config"], name, self.server.server_port))
                return self.respond(HTTPStatus.OK, bundle.getvalue(), "application/zip",
                                    f"kvm-edge-r{saved['revision']}.zip")
            prefix = "/api/artifacts/"
            if path.startswith(prefix):
                name = path.removeprefix(prefix)
                config = self.server.store.get()["config"]
                if name in artifacts(config):
                    content = render(config, name, self.server.server_port)
                    return self.respond(HTTPStatus.OK, content.encode(), "text/plain; charset=utf-8")
        except (OSError, ValueError) as error:
            return self.storage_error(error)
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})

    def session_state(self):
        account = self.server.accounts.summary()
        session = self.session()
        signed_in = account is None or bool(session and session["stage"] == "full")
        try:
            url = access_url(self.server.store.get()["config"]["access"])
        except (OSError, ValueError, KeyError):
            url = None
        return {
            "account": account is not None,
            "signedIn": signed_in,
            "stage": "second-factor" if account and session and session["stage"] == "password" else None,
            "remote": self.remote,
            "clientAddress": self.client() if self.remote else None,
            "accessUrl": url,
            **({"username": account["username"], "totp": account["totp"],
                "recoveryLeft": account["recoveryLeft"]} if account and signed_in else {}),
        }

    def deploy_state(self, with_plan=False):
        saved = self.server.store.get()
        try:
            status = self.server.agent.call("status")
        except AgentUnavailable as error:
            return {"agent": {"available": False, "reason": str(error)}, "revision": saved["revision"]}
        applied = status.get("applied")
        result = {
            "agent": {"available": True},
            "revision": saved["revision"],
            **public_status(status),
            # The applied revision may predate fields added since; upgrade it so they don't look changed.
            "changes": (changes(upgrade(deepcopy(applied["config"])) if applied else None, saved["config"])
                        if saved["revision"] else []),
        }
        if with_plan and saved["revision"]:
            # Websites behind Cloudflare's proxy need their origin certificates before Caddy can use them.
            problems = self.server.origin.ensure(saved["config"])
            try:
                result["plan"] = self.server.agent.call("plan")
            except (AgentUnavailable, AgentRefused) as error:
                result["planError"] = str(error)
            if problems and "plan" in result:
                # Say why, in place of the agent's "there's no certificate yet".
                blockers = [item for item in result["plan"]["blockers"]
                            if not item.startswith("There's no Cloudflare origin certificate for ")]
                result["plan"]["blockers"] = problems + blockers
            if "plan" in result:
                old_caddy = old_caddy_message(discovery.host_facts().get("caddyVersion"))
                # Applying still works; Cloudflare just can't reach those websites until Caddy is upgraded.
                result["plan"]["warnings"] = [old_caddy] if old_caddy and origin_wanted(saved["config"]) else []
        return result

    def static(self, filename):
        content_type = CONTENT_TYPES[Path(filename).suffix]
        self.respond(HTTPStatus.OK, (ROOT / "static" / filename).read_bytes(), content_type)

    # ---------- writing

    def json_body(self):
        """Check a write request and return its JSON payload, or REPLIED after an error reply."""
        if self.headers.get_all("Origin") != [self.origin()]:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Configuration writes require the UI's own origin."})
            return REPLIED
        if self.headers.get_content_type() != "application/json":
            self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send JSON."})
            return REPLIED
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Send a valid Content-Length."})
            return REPLIED
        size = int(lengths[0])
        if not 0 < size <= MAX_BODY:
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Invalid request size."})
            return REPLIED
        try:
            return json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON."})
            return REPLIED

    def do_PUT(self):
        path = urlsplit(self.path).path
        if not self.begin(path, "PUT"):
            return
        if path != "/api/config":
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
        payload = self.json_body()
        if payload is REPLIED:
            return
        try:
            remote_wanted = payload["config"]["access"]["mode"] != "off"
        except (KeyError, TypeError):
            remote_wanted = False
        if remote_wanted and not self.server.accounts.ready():
            message = "Create a sign-in account, with two-factor sign-in, before turning on remote access."
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": message, "errors": [
                {"section": "access", "id": None, "field": "mode", "message": message}]})
        message = self.lockout(payload)
        if message:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": message, "errors": [
                {"section": "access", "id": None, "field": "allowFrom", "message": message}]})
        message = firewall_lockout(payload)
        if message:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": message, "errors": [
                {"section": "firewall", "id": None, "field": "hostInput", "message": message}]})
        def update():
            if isinstance(payload, dict):
                with_hashed_passwords(payload.get("config"), self.server.hash_password)
            return self.server.store.update(payload)
        self.save(update)

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self.begin(path, "POST"):
            return
        restore = RESTORE.fullmatch(path)
        vm = VM_PATH.fullmatch(path)
        vm = vm if vm and (vm.group(2) in VM_ACTIONS or vm.group(2) == "console") else None
        shell = SHELL_PATH.fullmatch(path)
        known = shell or (path in AGENT_ACTIONS or path in ACCOUNT_ACTIONS or path in DNS_ACTIONS or path in STORAGE_ACTIONS
                 or path in BACKUP_ACTIONS or path in DOCKER_ACTIONS or path in ROUTER_ACTIONS
                 or path in ("/api/validate", "/api/vms/create", "/api/tasks/cancel") or restore or vm)
        if path == "/api/storage/upload":
            return self.upload()
        if not known:
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
        payload = self.json_body()
        if payload is REPLIED:
            return
        if path in AGENT_ACTIONS:
            return self.agent_action(path, payload)
        if vm and vm.group(2) == "console":
            return self.open_console(vm.group(1), payload)
        if shell:
            return self.open_shell(shell.group(1), payload)
        if vm:
            return self.vm_action(vm.group(1), vm.group(2), payload)
        if path in STORAGE_ACTIONS:
            return self.storage_action(*STORAGE_ACTIONS[path], payload)
        if path in BACKUP_ACTIONS:
            return self.backup_action(*BACKUP_ACTIONS[path], payload)
        if path in DOCKER_ACTIONS:
            return self.docker_action(*DOCKER_ACTIONS[path], payload)
        if path == "/api/vms/create":
            return self.vm_create(payload)
        if path == "/api/tasks/cancel":
            reply = self.call_agent("task-cancel", {"id": None}, payload)
            if reply is not None:
                self.send_json(HTTPStatus.OK, {"available": True, "task": reply["task"], "tasks": reply["tasks"]})
            return
        if path in ROUTER_ACTIONS:
            try:
                return self.send_json(HTTPStatus.OK, getattr(self.server.watcher, ROUTER_ACTIONS[path])())
            except (OSError, ValueError) as error:
                return self.storage_error(error)
        if path in ACCOUNT_ACTIONS:
            if not isinstance(payload, dict):
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
            try:
                return getattr(self, ACCOUNT_ACTIONS[path])(payload)
            except AuthError as error:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "field": error.field})
            except (OSError, ValueError) as error:
                return self.storage_error(error)
        if path in DNS_ACTIONS:
            if not isinstance(payload, dict):
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
            try:
                return getattr(self, DNS_ACTIONS[path])(payload)
            except ProviderError as error:
                status = HTTPStatus.UNPROCESSABLE_ENTITY if error.field else HTTPStatus.BAD_GATEWAY
                return self.send_json(status, {"error": str(error), "field": error.field})
            except Stale as error:
                return self.send_json(HTTPStatus.CONFLICT, {"error": str(error), "state": error.state})
            except OSError as error:
                return self.storage_error(error)
        if restore:
            if not isinstance(payload, dict) or "revision" not in payload:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the current revision."})
            try:
                old = {"config": self.server.store.revision(int(restore.group(1)))["config"]}
                message = self.lockout(old) or firewall_lockout({"config": upgrade(old["config"])})
            except (UnknownRevision, OSError, ValueError):
                message = None  # Saving reports these.
            if message:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": message})
            return self.save(lambda: self.server.store.restore(int(restore.group(1)), payload["revision"]))
        self.validate_draft(payload)

    def agent_action(self, path, payload):
        command, needs_revision = AGENT_ACTIONS[path]
        arguments = {}
        if needs_revision:
            if not isinstance(payload, dict) or type(payload.get("revision")) is not int:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the revision number."})
            arguments["revision"] = payload["revision"]
        try:
            reply = self.server.agent.call(command, **arguments)
        except AgentUnavailable as error:
            return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            return self.send_json(HTTPStatus.CONFLICT, {"error": str(error), **public_status(error.status)})
        self.server.watcher.wake()  # The router may need to forward different ports now.
        self.send_json(HTTPStatus.OK, public_status(reply))

    def call_agent(self, command, defaults, payload, **fixed):
        """Pass a request's fields to the agent, which checks every value again. Returns
        its reply, or None after answering with the problem."""
        if not isinstance(payload, dict) or set(payload) - set(defaults):
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"Send a JSON object with: {', '.join(defaults)}."})
            return None
        try:
            return self.server.agent.call(command, **fixed, **{**defaults, **payload})
        except AgentUnavailable as error:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        return None

    def docker_action(self, command, defaults, payload):
        """A Docker request; changes are answered with Docker's state afterwards."""
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        answer = {key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS}
        if command in ("docker-container", "docker-pull", "docker-image-remove", "docker-prune", "docker-stack-save",
                       "docker-stack-action", "docker-stack-remove"):
            try:
                answer["docker"] = self.server.agent.call("docker-state")["docker"]
            except (AgentUnavailable, AgentRefused):
                pass
        self.send_json(HTTPStatus.OK, answer)

    def backup_action(self, command, defaults, payload):
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        if command == "backup-restore":
            discovery.forget()
        self.send_json(HTTPStatus.OK, {key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS})

    def vm_action(self, uuid, action, payload):
        """A VM change, answered with the VM list as it is afterwards."""
        reply = self.call_agent(*VM_ACTIONS[action], payload, uuid=uuid)
        discovery.forget()  # VM cards show libvirt's state from the host facts.
        if reply is None:
            return
        extra = {"snapshots": self.snapshot_list(uuid)} if action.startswith("snapshot-") else {}
        self.send_json(HTTPStatus.OK, {**{key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS},
                                       **self.server.vms.get(refresh=True), **extra})

    def snapshot_list(self, uuid):
        try:
            return snapshots.read(uuid, self.server.vms.virsh)
        except ET.ParseError:
            return None

    def vm_create(self, payload):
        """A new VM, answered with the VM list and storage as they are afterwards."""
        reply = self.call_agent(*VM_CREATE, payload)
        discovery.forget()
        if reply is None:
            return
        self.send_json(HTTPStatus.OK, {"vm": reply.get("vm"), "notes": reply.get("notes", []),
                                       **self.server.vms.get(refresh=True),
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   "jobs": storage_jobs(self.server.agent)}})

    # ---------- consoles

    def session_key(self):
        """Who a console ticket belongs to: the signed-in session, or "" with no accounts."""
        return Sessions.key(self.token()) if self.server.accounts.exists() else ""

    def open_console(self, uuid, payload):
        """Have the agent open a VM's console, and hand back a ticket for the WebSocket."""
        if not isinstance(payload, dict) or set(payload) != {"kind"}:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object with: kind."})
        self.issue_console(uuid, "console", lambda reply: reply["console"]["kind"],
                           "vm-console", uuid=uuid, kind=payload["kind"])

    def open_shell(self, container_id, payload):
        """Have the agent start a shell in a container, and hand back a ticket for the WebSocket."""
        if not isinstance(payload, dict) or set(payload) != {"cols", "rows"}:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object with: cols, rows."})
        self.issue_console(container_id, "shell", lambda reply: "shell",
                           "docker-shell", id=container_id, cols=payload["cols"], rows=payload["rows"])

    def issue_console(self, target, key, kind_of, command, **arguments):
        try:
            reply, fd = self.server.agent.open_console(command, **arguments)
        except AgentUnavailable as error:
            return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            return self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        try:
            ticket = self.server.tickets.issue(fd, target, kind_of(reply), self.session_key())
        except Busy as error:
            return self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(error)})
        self.send_json(HTTPStatus.OK, {"ticket": ticket, key: reply[key]})

    def console(self, uuid, ticket):
        """Carry a console's bytes over a WebSocket until either side closes it."""
        # Browsers always send Origin with a WebSocket; another site's page mustn't open one.
        if self.headers.get_all("Origin") != [self.origin()]:
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Consoles open only from the UI's own pages."})
        try:
            accept = websocket.handshake(self.headers)
        except ValueError as error:
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        redeemed = self.server.tickets.redeem(ticket, uuid, self.session_key())
        if redeemed is None:
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "That console ticket isn't valid. Open the console again."})
        fd, kind, live = redeemed
        token = self.token()
        accounts, sessions = self.server.accounts, self.server.sessions

        def signed_in():
            if accounts.exists() and not (sessions.get(token) or {}).get("stage") == "full":
                return (4002, "You were signed out.")
            return None

        try:
            self.send_response(HTTPStatus.SWITCHING_PROTOCOLS)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            if websocket.offered(self.headers, "binary"):
                self.send_header("Sec-WebSocket-Protocol", "binary")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            websocket.bridge(self.connection, fd, stopped=live.stopped, every=(15, signed_in))
        except OSError:
            pass  # The browser went away.
        finally:
            os.close(fd)
            self.server.tickets.finish(live)

    def storage_action(self, command, defaults, payload):
        """A storage change, answered with storage as it is afterwards."""
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        self.send_json(HTTPStatus.OK, {**{key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS},
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   "jobs": storage_jobs(self.server.agent)}})

    def upload(self):
        """Receive a file from the browser into the UI's own state directory, then
        ask the agent to take it into a storage pool."""
        query = parse_qs(urlsplit(self.path).query)
        pool, name = query.get("pool", [""])[0], query.get("name", [""])[0]
        # The same checks as JSON writes: another site can't make a browser send this,
        # and octet-stream isn't a type a cross-site form can post without asking first.
        if self.headers.get_all("Origin") != [self.origin()]:
            self.close_connection = True
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Uploads require the UI's own origin."})
        if self.headers.get_content_type() != "application/octet-stream":
            self.close_connection = True
            return self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send the file as application/octet-stream."})
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 12:
            self.close_connection = True
            return self.send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Send the file's length."})
        length = int(lengths[0])
        if not 0 < length <= MAX_UPLOAD:
            self.close_connection = True
            return self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                                  {"error": f"Upload files up to {MAX_UPLOAD // 1024 ** 3} GiB."})
        if not storage.POOL_NAME.fullmatch(pool) or not storage.VOLUME_NAME.fullmatch(name):
            self.close_connection = True
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {
                "error": "Name the file with letters, numbers, dots, hyphens, underscores, or plus signs."})
        self.server.uploads.mkdir(mode=0o700, exist_ok=True)
        if shutil.disk_usage(self.server.uploads).free < length:
            self.close_connection = True
            return self.send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": "This host doesn't have room for the file."})
        upload = secrets.token_hex(16)
        target = self.server.uploads / f"{upload}.part"
        self.connection.settimeout(60)  # A browser that stops sending mustn't hold this thread forever.
        try:
            with open(target, "xb") as destination:
                left = length
                while left:
                    chunk = self.rfile.read(min(UPLOAD_CHUNK, left))
                    if not chunk:
                        raise OSError("the upload stopped before the whole file arrived")
                    destination.write(chunk)
                    left -= len(chunk)
        except OSError as error:
            target.unlink(missing_ok=True)
            self.close_connection = True
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"The upload failed: {error}"})
        reply = self.call_agent("storage-import", {"upload": None, "pool": None, "name": None},
                                {"upload": upload, "pool": pool, "name": name})
        if reply is None:
            target.unlink(missing_ok=True)
            return
        self.send_json(HTTPStatus.OK, {"job": reply.get("job"),
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   "jobs": storage_jobs(self.server.agent)}})

    def validate_draft(self, payload):
        """Report every error and warning for a draft without saving it."""
        try:
            config = upgrade(fields(payload, "config")["config"])
            fields(config, *TOP_LEVEL)
        except InvalidConfig as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "errors": error.errors})
        errors = take_site_passwords(config)  # Checked only; nothing is hashed or kept.
        try:
            validate(config)
        except InvalidConfig as error:
            errors += error.errors
        self.send_json(HTTPStatus.OK, {"errors": errors, "warnings": draft_warnings(config)})

    def save(self, operation):
        try:
            self.send_json(HTTPStatus.OK, operation())
            self.server.watcher.wake()
        except InvalidConfig as error:
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "errors": error.errors})
        except StaleRevision as error:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        except UnknownRevision as error:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": str(error)})
        except (OSError, ValueError) as error:
            self.storage_error(error)

    def storage_error(self, error):
        self.log_error("Configuration unavailable: %s", error)
        self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Configuration storage is unavailable."})

    # ---------- public DNS

    def public_dns_state(self, refresh=False):
        config = self.server.store.get()["config"]
        return self.server.public_dns.state(public_names(config), dns.expected_address(config["network"]),
                                            refresh=refresh, proxied=proxied_names(config))

    def connect_dns(self, payload):
        self.server.public_dns.connect(payload.get("token"))
        self.send_json(HTTPStatus.OK, self.public_dns_state(refresh=True))

    def follow_dns_setting(self, payload):
        self.server.public_dns.set_follow(payload.get("follow"))
        self.send_json(HTTPStatus.OK, self.public_dns_state())

    def disconnect_dns(self, payload):
        self.server.public_dns.disconnect()
        self.send_json(HTTPStatus.OK, {"connected": False})

    def update_dns(self, payload):
        keys = payload.get("changes")
        if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the changes you reviewed."})
        config = self.server.store.get()["config"]
        result = self.server.public_dns.apply(public_names(config), dns.expected_address(config["network"]), keys,
                                              proxied_names(config))
        self.send_json(HTTPStatus.OK, {**result, "state": self.public_dns_state()})

    def renew_origin(self, payload):
        name = payload.get("name")
        if not isinstance(name, str):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the hostname."})
        result = self.server.origin.renew(self.server.store.get()["config"], name)
        self.send_json(HTTPStatus.OK, result)

    # ---------- signing in

    def throttled(self):
        wait = self.server.throttle.wait(self.client())
        if wait:
            minutes = max(1, round(wait / 60))
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {
                "error": f"Too many attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}."})
        return bool(wait)

    def sign_in(self, payload):
        if self.throttled():
            return
        accounts = self.server.accounts
        if not accounts.check_password(payload.get("username"), payload.get("password")):
            self.server.throttle.failed(self.client())
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "That username or password isn't right."})
        # Every account has two-factor sign-in, so a password alone never signs in.
        self.server.sessions.revoke(self.token())
        self.set_session(self.server.sessions.create("password"))
        self.send_json(HTTPStatus.OK, {"stage": "second-factor"})

    def verify(self, payload):
        if not self.session("password"):
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in again: that took too long.",
                                                           "signIn": True})
        if self.throttled():
            return
        used = self.server.accounts.check_second_factor(str(payload.get("code", "")))
        if not used:
            self.server.throttle.failed(self.client())
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "That code isn't right. Enter the code your "
                                                           "authenticator app shows now, or a recovery code."})
        self.server.throttle.succeeded(self.client())
        self.set_session(self.server.sessions.promote(self.token()))
        left = self.server.accounts.summary()["recoveryLeft"]
        self.send_json(HTTPStatus.OK, {"signedIn": True, "usedRecovery": used == "recovery", "recoveryLeft": left})

    def sign_out(self, payload):
        self.server.sessions.revoke(self.token())
        self.set_session(None)
        self.send_json(HTTPStatus.OK, {"signedIn": False})

    def new_account_allowed(self):
        if self.server.accounts.exists():
            self.send_json(HTTPStatus.CONFLICT, {"error": "An account already exists."})
            return False
        if self.remote:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Create the account through the SSH tunnel."})
            return False
        return True

    def begin_account(self, payload):
        """Check the username and password, and hand out an authenticator secret to set up."""
        if not self.new_account_allowed():
            return
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        username = self.server.accounts.check_new(payload.get("username"), payload.get("password"))
        self.send_json(HTTPStatus.OK, self.totp_setup(new_secret(), username))

    def create_account(self, payload):
        """Create the account once the authenticator app has produced a valid code."""
        if not self.new_account_allowed():
            return
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        codes = self.server.accounts.create(payload.get("username"), payload.get("password"),
                                            payload.get("secret"), str(payload.get("code", "")))
        self.server.sessions.revoke_all()
        self.set_session(self.server.sessions.create("full"))
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    @staticmethod
    def totp_setup(secret, username):
        uri = totp_uri(secret, username)
        return {"secret": secret, "uri": uri, "qr": qr.svg(uri)}

    def session_state_after(self):
        """Session state for the reply that also sets a new cookie."""
        account = self.server.accounts.summary()
        return {"account": account is not None, "signedIn": True, "stage": None, "remote": self.remote,
                **({"username": account["username"], "totp": account["totp"],
                    "recoveryLeft": account["recoveryLeft"]} if account else {})}

    def require_signed_in(self):
        if not self.server.accounts.exists():
            raise AuthError("Create an account first.")

    def change_password(self, payload):
        self.require_signed_in()
        if payload.get("newPassword") != payload.get("confirm"):
            raise AuthError("The new passwords don't match.", "confirm")
        self.server.accounts.change_password(payload.get("password"), payload.get("newPassword"))
        self.rotate_session()
        self.send_json(HTTPStatus.OK, self.session_state_after())

    def rotate_session(self):
        """After a security change, sign out every other browser and renew this one's cookie."""
        self.server.sessions.revoke_all()
        self.set_session(self.server.sessions.create("full"))

    def start_new_phone(self, payload):
        """Step one of moving two-factor sign-in to a new phone: a new secret to scan."""
        self.require_signed_in()
        self.server.accounts.check_password_only(payload.get("password"))
        secret = new_secret()
        self.session()["pendingSecret"] = secret
        self.send_json(HTTPStatus.OK, self.totp_setup(secret, self.server.accounts.summary()["username"]))

    def finish_new_phone(self, payload):
        self.require_signed_in()
        session = self.session()
        if not session.get("pendingSecret"):
            raise AuthError("Start again.")
        codes = self.server.accounts.replace_totp(session["pendingSecret"], str(payload.get("code", "")))
        self.rotate_session()
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    def recovery_codes(self, payload):
        self.require_signed_in()
        codes = self.server.accounts.replace_recovery_codes(payload.get("password"))
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    def delete_account(self, payload):
        self.require_signed_in()
        if self.server.store.get()["config"]["access"]["mode"] != "off":
            raise AuthError("Turn off remote access first, so KVM Edge isn't reachable without signing in.")
        self.server.accounts.delete(payload.get("password"))
        self.server.sessions.revoke_all()
        self.set_session(None)
        self.send_json(HTTPStatus.OK, {"account": False, "signedIn": True, "stage": None, "remote": self.remote})


ACCOUNT_ACTIONS = {  # path -> Handler method
    "/api/session": "sign_in",
    "/api/session/verify": "verify",
    "/api/session/end": "sign_out",
    "/api/account/begin": "begin_account",
    "/api/account": "create_account",
    "/api/account/password": "change_password",
    "/api/account/totp/start": "start_new_phone",
    "/api/account/totp/finish": "finish_new_phone",
    "/api/account/recovery": "recovery_codes",
    "/api/account/delete": "delete_account",
}


DNS_ACTIONS = {  # path -> Handler method
    "/api/dns/provider": "connect_dns",
    "/api/dns/provider/disconnect": "disconnect_dns",
    "/api/dns/provider/follow": "follow_dns_setting",
    "/api/dns/public": "update_dns",
    "/api/dns/origin/renew": "renew_origin",
}
ROUTER_ACTIONS = {  # path -> Watcher method, each run now rather than when it's due
    "/api/router/detect": "detect_now",
    "/api/router/check": "sync_router",
}


def reset_sign_in(state_dir):
    path = Path(state_dir) / "auth.json"
    if not path.exists():
        print(f"There's no sign-in account in {state_dir}.")
        return
    path.unlink()
    print("The sign-in account was removed. KVM Edge now answers only on its local address, without sign-in,\n"
          "until you create a new account. Restart the UI to end existing sessions:\n"
          "    sudo systemctl restart kvm-edge-ui")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    parser.add_argument("--agent-socket", type=Path, default=Path("/run/kvm-edge/agent.sock"),
                        help="The apply agent's socket. Without an agent, the UI exports bundles instead.")
    parser.add_argument("--reset-sign-in", action="store_true",
                        help="Remove the sign-in account (if you've lost your password or authenticator) and exit.")
    args = parser.parse_args()
    if args.reset_sign_in:
        reset_sign_in(args.state_dir)
        return
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        setup(server, args.state_dir, args.agent_socket)
        server.watcher.start()
        print(f"KVM Edge listening on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    sys.exit(main())
