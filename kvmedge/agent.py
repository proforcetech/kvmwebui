"""Privileged apply agent.

Runs as root and listens on a Unix socket that only the UI's group can open. It
accepts a small fixed set of commands, reads the saved configuration from the
UI's state directory itself, validates it again, and never takes configuration
from the request. Every apply must be confirmed within a time limit, or the
agent puts the host back the way it was.
"""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import grp
import json
import os
import pwd
from pathlib import Path
import signal
import socket
import shutil
import socketserver
import stat
import tempfile
import threading
import time
from xml.etree import ElementTree as ET

from .applier import ApplyFailed, Applier, Blocked, Desired, docker_rules
from .host import Host, HostError
from .hostnet import HostNetError, HostNetwork
from . import containerdevices, passthrough
from . import certlog, firewall
from .console import Consoles
from .snapshots import Snapshots
from .machines import Machines, VmError
from .newvm import Creator
from .volumes import Storage
from .backups import Backups
from .destinations import DestinationError
from .docker import Docker, DockerError
from . import adoption, containers, dockerobjects, images
from .gitstacks import GitStacks
from .imagebuild import Builder
from .registries import Registries
from .stacks import Exposed, Stacks
from .model import InvalidConfig, fields, hostname, upgrade, validate
from .capabilities import Capabilities, gather as gather_capabilities
from . import hardware as host_hardware, hostinfo, metrics, smart
from .origincerts import OriginCertificates, OriginError, wanted
from .renderers import DEFAULT_UI_PORT
from .tasks import EXCLUSIVE, SHARED, TaskError, Tasks
from . import audit as auditing
from .audit import Audit, AuditError
from .previews import PREVIEWED, Changed, Previews
from . import checks, diskcopy, firewallview, guest, selfbackup, startorder
from .volumes import POOL_NAME


MAX_REQUEST = 16384  # A new VM's request carries its SSH public keys.
MAX_CONFIG = 2 * 1024 * 1024
CONFIRM_SECONDS = 60
COMMANDS = {
    "status": (),
    "plan": (),
    "drift": (),
    # Cloudflare origin certificates: the key is made and kept here; the UI has Cloudflare sign the request.
    "origin-request": ("name", "domains"),
    "origin-install": ("name", "domains", "certificate", "cloudflareId"),
    "origin-list": (),
    "apply": ("revision",),
    "host-network": (),
    "host-network-preview": ("spec",),
    "host-network-apply": ("spec", "confirmSeconds"),
    "host-network-confirm": (),
    "host-network-rollback": (),
    "confirm": ("revision",),
    "rollback": (),
    "certificates": ("names",),
    "firewall-counters": (),
    "firewall-inventory": (),
    "capabilities": ("refresh",),
    "host-hardware": (),
    "host-disk-health": ("refresh",),
    "host-power": ("action", "hostname"),
    # Background work of every kind: pulls, stack actions, downloads and uploads, backups and restores.
    "task-list": (),
    "task-cancel": ("id",),
    "audit-list": ("filters", "before", "limit"),
    "preview": ("action", "arguments"),
    # Before an update or restart: refuse new tasks while what's under way finishes. And how the agent is.
    "maintenance": ("on", "reason", "minutes"),
    "health": (),
    # KVM Edge's own settings: the copies kept before updates and restores, and the last export.
    "own-copies": (),
    # Virtual machines, acted on at once rather than through revisions.
    "vm-power": ("uuid", "action"),
    "vm-guest-info": ("uuid",),
    "vm-disk-move": ("uuid", "target", "pool", "name", "format", "removeOld"),
    "vm-clone": ("uuid", "name"),
    "vm-power-many": ("uuids", "action"),
    "vm-start-order": (),
    "vm-start-order-set": ("items",),
    "vm-guest": ("uuid", "action"),
    "vm-settings": ("uuid", "name", "vcpus", "memoryMiB", "autostart"),
    "vm-delete": ("uuid", "disks"),
    "vm-disk-add": ("uuid", "pool", "name", "sizeGiB"),
    "vm-disk-resize": ("uuid", "target", "sizeGiB"),
    "vm-disk-detach": ("uuid", "target"),
    "vm-clipboard": ("uuid", "enabled"),
    "vm-boot-once": ("uuid", "key"),
    "vm-firmware": ("uuid", "firmware", "secureBoot", "machine"),
    "vm-cpu": ("uuid", "mode", "model", "topology", "maxVcpus", "cpuset", "pin"),
    "vm-memory": ("uuid", "maxMemoryMiB", "balloon", "freePageReporting"),
    "vm-nic-settings": ("uuid", "mac", "model", "link", "newMac", "inboundMbps", "outboundMbps", "mtu"),
    "vm-disk-settings": ("uuid", "target", "bus", "cache", "io", "discard", "readonly", "serial", "iops", "bytesPerSec"),
    "vm-cdrom": ("uuid", "target", "pool", "name"),
    "vm-cdrom-remove": ("uuid", "target"),
    "vm-boot": ("uuid", "order"),
    "vm-device": ("uuid", "kind", "action", "settings"),
    "vm-host-disk": ("uuid", "device", "readOnly"),
    "vm-host-disk-choices": ("uuid",),
    "vm-host-usb": ("uuid", "device", "byPort"),
    "vm-host-usb-choices": ("uuid",),
    "vm-hostdev": ("uuid", "action", "key"),
    "vm-host-pci": ("uuid", "device"),
    "vm-host-pci-choices": ("uuid",),
    "host-pci-reattach": ("device",),
    "vm-nic-add": ("uuid", "network"),
    "vm-nic-remove": ("uuid", "mac"),
    "vm-nic-move": ("uuid", "mac", "network"),
    # Opens a running VM's console and passes the open file back with the reply.
    "vm-console": ("uuid", "kind"),
    "vm-snapshot-create": ("uuid", "name", "description", "memory", "quiesce"),
    "vm-snapshot-revert": ("uuid", "name"),
    "vm-snapshot-delete": ("uuid", "name"),
    "vm-create": ("name", "vcpus", "memoryMiB", "firmware", "disk", "install", "network", "mac", "autostart", "start"),
    # Storage. Downloads and uploads run in the background; storage-jobs follows them.
    "pool-create": ("name", "kind", "path", "host", "export", "group", "username", "password", "domain"),
    "pool-start": ("name",),
    "pool-stop": ("name",),
    "pool-refresh": ("name",),
    "pool-sources": (),
    "pool-remove": ("name",),
    "volume-create": ("pool", "name", "sizeGiB", "format"),
    "volume-delete": ("pool", "name"),
    "storage-download": ("pool", "url", "name", "sha256"),
    "storage-import": ("upload", "pool", "name"),
    "storage-jobs": (),
    "volume-checksum": ("pool", "name"),
    "volume-copy": ("pool", "name", "toPool", "toName", "format"),
    "storage-cancel": ("job",),
    "storage-cloud-image": ("image",),
    # Backups. Making and restoring them run one at a time in the background.
    "backup-state": (),
    "backup-passphrase": ("passphrase", "current"),
    "backup-settings": ("workDir",),
    "backup-alerts": ("alerts",),
    "backup-alerts-test": (),
    "alert-send": ("items", "channels"),
    "backup-destination-save": ("destination",),
    "backup-destination-remove": ("id",),
    "backup-destination-test": ("id",),
    "backup-host-keys": ("host", "port"),
    "backup-schedule-save": ("schedule",),
    "backup-schedule-remove": ("id",),
    "backup-run": ("uuids", "destination"),
    "backup-run-stacks": ("stacks", "destination"),
    "backup-run-volumes": ("volumeNames", "destination"),
    "backup-restore-volume": ("destination", "name", "volume", "newName", "passphrase"),
    "backup-verify": ("destination", "name", "passphrase"),
    "backup-replace-stack-preview": ("destination", "name", "passphrase"),
    "backup-replace-stack": ("destination", "name", "passphrase", "confirm", "public", "start"),
    "backup-rehearse-stack": ("destination", "name", "passphrase"),
    "backup-restore-stack-preview": ("destination", "name", "newName", "passphrase", "ports"),
    "backup-restore-stack": ("destination", "name", "newName", "passphrase", "ports", "public", "start"),
    "backup-cancel": ("job",),
    "backup-list": ("destination",),
    "backup-info": ("destination", "name"),
    "backup-delete": ("destination", "name"),
    "backup-restore": ("destination", "name", "vmName", "pool", "passphrase", "replace"),
    # Docker, through its socket, which only the agent may open.
    "docker-state": (),
    "docker-stats": (),
    # Running containers' counters from their cgroups, for usage over time: cheaper than Docker's own stats.
    "container-usage": (),
    "docker-container": ("id", "action"),
    "docker-logs": ("id", "tail", "stream"),
    "docker-processes": ("id",),
    "docker-inspect": ("id",),
    "docker-inspect-reveal": ("id",),
    "docker-container-create": ("spec", "public"),
    "docker-container-spec": ("id",),
    "docker-container-rename": ("id", "name"),
    "docker-container-recreate": ("id", "spec", "public", "pull", "stopTimeout"),
    "docker-container-rollback": ("id", "stopTimeout"),
    "docker-network-create": ("name", "internal", "subnet", "gateway"),
    "docker-network-remove": ("name",),
    "docker-network-connect": ("network", "container", "aliases", "address"),
    "docker-network-disconnect": ("network", "container"),
    "docker-volume-create": ("name",),
    "docker-volume-remove": ("name",),
    "docker-volume-usage": (),
    "docker-pull": ("reference",),
    "docker-image-remove": ("image",),
    "docker-image-detail": ("image",),
    "docker-image-tag": ("image", "reference"),
    "docker-image-updates": (),
    "docker-push": ("reference",),
    "docker-registries": (),
    "docker-registry-login": ("server", "username", "password"),
    "docker-registry-test": ("server",),
    "docker-registry-logout": ("server",),
    "docker-registry-tags": ("server", "repository"),
    "docker-build-cache": (),
    "docker-build": ("source", "stack", "upload", "folder", "dockerfile", "tag", "args", "platforms", "pull", "noCache",
                     "push", "memoryMb", "cpus", "minutes"),
    "docker-build-info": (),
    "docker-builder-create": (),
    "docker-prune": ("what",),
    "docker-shell": ("id", "cols", "rows", "shell", "user", "workDir"),
    "docker-shell-resize": ("exec", "cols", "rows"),
    "docker-stack-get": ("name",),
    "docker-stack-save": ("name", "compose", "env", "create", "public", "override", "profiles"),
    "docker-stack-inspect": ("name",),
    "docker-stack-history": ("name",),
    "docker-stack-adopt-plan": ("name",),
    "docker-stack-git-review": ("name", "url", "ref", "path", "username", "token", "create"),
    "docker-stack-git-deploy": ("name", "url", "ref", "path", "username", "token", "commit", "create", "public", "start"),
    "docker-stack-git-check": ("name",),
    "docker-stack-git-unlink": ("name",),
    "docker-stack-adopt": ("name", "digest", "public"),
    "docker-stack-diff": ("name", "older", "newer"),
    "docker-stack-rollback": ("name", "revision", "public", "deploy"),
    "docker-stack-check": ("name", "compose", "env", "override", "profiles", "create"),
    "docker-stack-action": ("name", "action"),
    "docker-stack-service": ("name", "service", "action", "count"),
    "docker-stack-backup-settings": ("name", "binds", "images", "stop", "dumps"),
    "docker-stack-remove": ("name", "volumes", "files"),
    "docker-stack-restore": ("id",),
    "docker-stack-delete-kept": ("id",),
}
MAX_NAMES = 40
# What every reply carries about applying, which VM and storage answers leave out.
# Keys of every reply that the UI keeps to itself: the agent's status, and the tasks a request started.
# Where distributions put virtiofsd, which shares host folders with VMs.
VIRTIOFSD = ("/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd", "/usr/lib/virtiofsd")
# Restarting or shutting down the host: systemctl's verb, and how it's said.
POWER = {"reboot": "restarts", "poweroff": "shuts down"}
POWER_DELAY = 3  # Seconds, so the answer, and its audit record, get out first.
STATUS_KEYS = ("ok", "applied", "pending", "lastResult", "confirmSeconds", "maintenance", "taskIds")
MAX_MAINTENANCE_MINUTES = 24 * 60
VERSION_FILE = Path(__file__).resolve().parent.parent / "VERSION"
FILE_POOLS = ("dir", "fs", "netfs")  # Pools whose target is a directory with a filesystem's free space.
FD = "_fd"  # A reply's open file, sent alongside it over the socket rather than in the JSON.


class AgentError(RuntimeError):
    """A problem to report back to the UI."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_saved(state_dir):
    """Read the UI's current configuration without trusting the files' owner.

    The UI user owns the state directory, so refuse symlinks, FIFOs, devices, and
    oversized files rather than following them as root.
    """
    path = Path(state_dir) / "config.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError as error:
        raise AgentError("Nothing has been saved yet. Save a configuration first.") from error
    except OSError as error:
        raise AgentError(f"Can't read the saved configuration: {error.strerror}.") from error
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG:
            raise AgentError("The saved configuration isn't a regular file of a sensible size.")
        try:
            saved = json.loads(source.read(MAX_CONFIG + 1))
            if isinstance(saved, dict):
                upgrade(saved.get("config"))
            fields(saved, "revision", "config")
            if type(saved["revision"]) is not int or saved["revision"] < 1:
                raise InvalidConfig("Saved revision is invalid.")
            validate(saved["config"])
        except (ValueError, RecursionError) as error:
            raise AgentError(f"The saved configuration is invalid: {error}") from error
    return saved


class AgentState:
    """Durable record of what is applied and what awaits confirmation."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = {"applied": None, "pending": None, "lastResult": None}
        if self.path.exists():
            self.data.update(json.loads(self.path.read_text()))

    def save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".state-")
        try:
            with os.fdopen(fd, "w") as destination:
                json.dump(self.data, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)


class Agent:
    def __init__(self, applier, state_dir, agent_state, confirm_seconds=CONFIRM_SECONDS, clock=time.time,
                 ui_port=DEFAULT_UI_PORT, machines=None, storage=None, backups=None, docker=None, stacks=None,
                 origin=None, capabilities=None, tasks=None, audit=None, hardware=None, disk_health=None):
        self.applier = applier
        self.origin = origin or OriginCertificates(applier.origin_dir)
        self.audit = audit or Audit(Path(agent_state).parent / "audit.jsonl")
        self.tasks = tasks or Tasks(Path(agent_state).parent / "tasks.json")
        if self.tasks.audit is None:
            self.tasks.audit = self.audit
        self.previews = Previews(self)
        run = lambda *command, **options: applier.host.run(*command, **options)  # noqa: E731
        self.machines = machines or Machines(run)
        self.passthrough_lock = threading.Lock()
        self.hostnet = HostNetwork(Path(agent_state).parent / "hostnet.json", run, audit=self.host_network_audit,
                                        in_use=self.bridges_in_use)
        self.guest = guest.Guest(self.machines)
        self.start_order = startorder.StartOrder(Path(agent_state).parent / "start-order.json", self.machines)
        self.storage = storage or Storage(run, Path(state_dir) / "uploads")
        self.creator = Creator(self.machines, self.storage)
        self.consoles = Consoles(self.machines)
        self.snapshots = Snapshots(self.machines)
        self.backups = backups or Backups(self.machines, self.storage, Path(agent_state).parent, start_threads=False)
        self.docker = docker or Docker()
        self.stacks = stacks or Stacks(Path(agent_state).parent / "stacks")
        # Registry logins, in the Docker client settings Compose uses too (stacks.environment).
        self.registries = Registries(Path(agent_state).parent / "docker-config", lambda: self.docker)
        self.docker.auth = self.registries.auth_header
        self.stacks.engine = lambda: self.docker
        # Image builds: from a stack's folder, or an uploaded archive unpacked beside the stacks.
        self.builder = Builder(self.stacks, self.storage.uploads, Path(agent_state).parent / "builds")
        # Read when used, so tests can swap the stacks and Docker in use.
        self.backups.stacks, self.backups.docker = (lambda: self.stacks), (lambda: self.docker)
        # One registry for every module's tasks, so they can't race each other.
        for owner in (self.storage, self.backups, self.docker, self.stacks, self.builder):
            owner.tasks = self.tasks
        self.disk_copy = diskcopy.DiskCopy(self.storage, self.machines)
        self.tasks.recovering("disk-copy", lambda record: self.disk_copy.recover(record))
        self.storage.smb_dir = Path(applier.origin_dir).parent / "smb"  # Beside KVM Edge's other configuration.
        for kind, recover in (("download", self.storage.recover), ("upload", self.storage.recover),
                              ("backup", self.backups.recover), ("restore", self.backups.recover),
                              ("pull", self.docker.recover), ("stack", self.stacks.recover),
                              ("image-build", self.builder.recover),
                              ("recreate", lambda record: containers.recover(self.docker, record)),
                              ("snapshot-delete", Snapshots.recover)):
            self.tasks.recovering(kind, recover)
        self.capability_report = capabilities or Capabilities(lambda: gather_capabilities(
            docker=self.docker_version, compose=lambda: (self.stacks.compose() or (None, None))[1]))
        # The host's disks, interfaces, PCI and USB devices, and what uses each: read, never changed.
        self.hardware = hardware or (lambda: host_hardware.gather(definitions=self.machines.definitions, run=run))
        # Restarting or shutting down the host, a few seconds after answering; tests replace it.
        self.power_switch = lambda action: threading.Timer(POWER_DELAY, lambda: applier.host.run(
            "systemctl", action, check=False)).start()
        self.host_tree = host_hardware.Tree()
        # The disks' SMART health, read with smartctl when it's installed, and kept a while.
        self.disk_health = disk_health or smart.Health(lambda: smart.read_all(self.host_tree, self.smartctl))
        self.unit_enabled = lambda unit: (hostinfo.command("systemctl", "is-enabled", unit) or "").strip() == "enabled"
        self.ui_port = ui_port
        self.state_dir = state_dir
        # KVM Edge's own folders: checked to be private, and where the installer keeps copies before updates.
        self.own_paths = {"state": Path(state_dir), "agent": Path(agent_state).parent,
                          "config": Path(getattr(applier, "nft_path", selfbackup.PATHS["config"] / "x")).parent,
                          "backups": selfbackup.PATHS["backups"]}
        self.state = AgentState(agent_state)
        self.confirm_seconds = confirm_seconds
        self.clock = clock
        self.lock = threading.RLock()
        self.timer = None

    # ---------- lifecycle

    def start(self):
        """An apply left unconfirmed by a restart or crash is rolled back, and what a restart
        interrupted is cleaned up after."""
        with self.lock:
            if self.state.data["pending"]:
                self.rollback("the agent restarted before the change was confirmed", by_agent=True)
        self.tasks.recover()
        self.hostnet.recover()
        self.start_order.at_boot()

    def stop(self):
        self.hostnet.disarm()
        if self.timer:
            self.timer.cancel()
        self.backups.stop()

    # ---------- protocol

    def handle(self, request):
        """Answer one request. Its optional context says who asked, through the UI, and which of
        the UI's requests this is: {"actor": {...}, "request": id}. Tasks it starts keep both,
        and their IDs come back in taskIds. For a change that was previewed, the context's
        "expect" is the preview's digest: the change is refused if it would now do something else."""
        try:
            if not isinstance(request, dict) or not isinstance(request.get("command"), str) \
                    or request["command"] not in COMMANDS:
                raise AgentError("Unknown command.")
            command = request["command"]
            context = request.get("context")
            arguments = {key: value for key, value in request.items() if key not in ("command", "context")}
            if set(arguments) != set(COMMANDS[command]):
                raise AgentError(f"{command} takes: {', '.join(COMMANDS[command]) or 'no arguments'}.")
            if "revision" in arguments and (type(arguments["revision"]) is not int or arguments["revision"] < 1):
                raise AgentError("Revision must be a positive integer.")
            if context is not None and not isinstance(context, dict):
                raise AgentError("A request's context must be an object.")
            context = context or {}
            request_id = context.get("request")
            request_id = request_id[:40] if isinstance(request_id, str) else None
            expect = context.get("expect")
            with self.tasks.acting(auditing.actor(context.get("actor")), request_id) as started:
                if expect is not None:
                    if not isinstance(expect, str) or command not in PREVIEWED:
                        raise AgentError("Only a previewed change can expect a preview.")
                    self.previews.recheck(command, arguments, expect)
                reply = {"ok": True, **getattr(self, command.replace("-", "_"))(**arguments)}
            if started:
                reply["taskIds"] = started
            return reply
        except Exposed as error:
            return {"ok": False, "error": str(error), "exposed": error.exposures, **self.status()}
        except (AgentError, InvalidConfig, HostError, Blocked, ApplyFailed, VmError, DestinationError, DockerError,
                OriginError, TaskError, AuditError, HostNetError) as error:
            return {"ok": False, "error": str(error), **self.status()}
        except Changed as error:
            return {"ok": False, "error": str(error), "changed": True, **self.status()}
        except ET.ParseError as error:
            return {"ok": False, "error": f"libvirt returned XML KVM Edge can't read: {error}", **self.status()}
        except OSError as error:
            return {"ok": False, "error": f"The host refused: {error.strerror or error}", **self.status()}

    # ---------- commands

    def status(self):
        data = self.state.data
        pending = data["pending"]
        return {
            "applied": data["applied"],
            "pending": pending and {
                "revision": pending["revision"],
                "appliedAt": pending["appliedAt"],
                "secondsLeft": max(0, round(pending["deadline"] - self.clock())),
            },
            "lastResult": data["lastResult"],
            "confirmSeconds": self.confirm_seconds,
            "maintenance": self.tasks.paused(),
        }

    def docker_version(self):
        """Docker's /version answer, or None without a Docker socket."""
        if not os.path.exists(self.docker.socket_path):
            return None
        return self.docker.request("GET", "/version", timeout=5)

    def capabilities(self, refresh):
        if not isinstance(refresh, bool):
            raise AgentError("refresh must be true or false.")
        return {"capabilities": self.capability_report.get(refresh=refresh)}

    def host_hardware(self):
        return {"hardware": self.hardware()}

    def host_disk_health(self, refresh):
        if refresh is not None and not isinstance(refresh, bool):
            raise AgentError("refresh must be true or false.")
        return {"health": self.disk_health.get(refresh=bool(refresh))}

    def own_copies(self):
        """The copies of KVM Edge's state kept before updates, restores and rollbacks, and the last export."""
        return {"copies": selfbackup.copies(self.own_paths["backups"])[:20], "directory": str(self.own_paths["backups"]),
                "lastExport": selfbackup.last_export(self.own_paths["agent"])}

    def smartctl(self, *command, **options):
        if not shutil.which("smartctl"):
            raise HostError("smartctl isn't installed, so disks' health can't be read. Install it with: "
                            "sudo apt install smartmontools")
        return self.applier.host.run(*command, **options)

    def host_power(self, action, hostname):
        """Restart or shut down the host. It's previewed: the review lists what stops, and what comes back."""
        self.previews.host_power(action, hostname)  # Its checks, again, even without a review.
        self.power_switch(action)
        return {"message": f"This host {POWER[action]} in a few seconds."
                + (" Reconnect when it's back." if action == "reboot" else "")}

    def task_list(self):
        return self.tasks.list()

    def task_cancel(self, id):
        if not isinstance(id, str):
            raise AgentError("Say which task to cancel.")
        return {"task": self.tasks.cancel(id), **self.tasks.list()}

    def preview(self, action, arguments):
        """What a change would do, without doing it: {"impact", "blockers", "digest"}."""
        if action not in PREVIEWED:
            raise AgentError(f"KVM Edge can't preview {action}.")
        if not isinstance(arguments, dict) or set(arguments) != set(COMMANDS[action]):
            raise AgentError(f"{action} takes: {', '.join(COMMANDS[action])}.")
        return self.previews.preview(action, arguments)

    def maintenance(self, on, reason, minutes):
        """Start or end maintenance. While it lasts, new tasks and applies are refused, and scheduled
        backups wait; it ends after minutes, or when the agent restarts, if nothing ends it before."""
        if not isinstance(on, bool):
            raise AgentError("on must be true or false.")
        before = self.tasks.paused()
        if on:
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 200:
                raise AgentError("Say why, in up to 200 characters.")
            if type(minutes) is not int or not 1 <= minutes <= MAX_MAINTENANCE_MINUTES:
                raise AgentError(f"minutes must be a whole number from 1 to {MAX_MAINTENANCE_MINUTES}.")
            state = self.tasks.pause(reason.strip(), minutes * 60)
        else:
            self.tasks.resume()
            state = None
        if bool(before) != bool(state):
            context = getattr(self.tasks.context, "current", None)
            self.audit.record("agent.maintenance", "ok", context[0] if context else None,
                              {"type": "agent", "id": "agent", "name": "The agent"},
                              request=context[1] if context else None,
                              details={"on": on, **({"reason": state["reason"], "until": state["until"]} if state else {})})
        return {"maintenance": state, "busy": self.tasks.busy()}

    def health(self):
        """How the agent and the disks KVM Edge writes to are doing, as checks.Check items."""
        found = [checks.own_space("space-agent", "The agent's records", self.state.path.parent),
                 checks.own_space("space-ui", "The web UI's records", self.state_dir)]
        try:
            pools = self.file_pools()
        except (OSError, ET.ParseError) as error:
            pools = {}
            found.append(checks.check("space-pools", "Disk space", "Storage pools", "warning",
                                      f"libvirt couldn't list them: {getattr(error, 'strerror', None) or error}."))
        for name, path in pools.items():
            found.append(checks.data_space(f"space-pool-{name}", f"Storage pool {name}", path))
        work = self.backups.data.get("workDir")
        places = {"Backup work directory": work} if work else {}
        for destination in self.backups.data.get("destinations", {}).values():
            if destination.get("kind") == "local" and destination.get("path"):
                places[f"Backup destination {destination.get('name')}"] = destination["path"]
        for label, path in places.items():
            found.append(checks.data_space(f"space-{label.lower().replace(' ', '-')}", label, path))
        found += smart.checks(self.disk_health.cached(), checks.check)
        try:
            service_uid = pwd.getpwnam(selfbackup.SERVICE_USER).pw_uid
        except KeyError:
            service_uid = None
        found.append(selfbackup.private_files(self.own_paths, service_uid))
        try:
            version = VERSION_FILE.read_text().strip() or None
        except OSError:
            version = None
        return {"version": version, "maintenance": self.tasks.paused(), "busy": self.tasks.busy(), "checks": found}

    def file_pools(self):
        """{name: directory} of the running pools that are directories, whose free space means something."""
        found = {}
        names = self.storage.virsh("pool-list", "--name").stdout.splitlines()
        for name in [line.strip() for line in names if line.strip()][:64]:
            result = self.storage.virsh("pool-dumpxml", name) if POOL_NAME.fullmatch(name) else None
            if result is None or result.returncode != 0:
                continue
            root = ET.fromstring(result.stdout)
            path = root.findtext("target/path")
            if root.get("type") in FILE_POOLS and path:
                found[name] = path
        return found

    def audit_list(self, filters, before, limit):
        """The agent's own audit events that match, newest first. The UI adds its own to these."""
        if not isinstance(filters, dict):
            raise AgentError("filters must be an object.")
        if type(limit) is not int or not 1 <= limit <= auditing.MOST:
            raise AgentError(f"limit must be a whole number from 1 to {auditing.MOST}.")
        events = self.audit.search(auditing.check_filters(filters), auditing.check_cursor(before), limit)
        return {"events": events}

    def firewall_counters(self):
        """Packets each of KVM Edge's firewall rules has matched since it was loaded: the host
        firewall's, port forwards', and VM traffic rules'. Rule ids are distinct across tables."""
        host = self.applier.host.nft_listing(firewall.HOST_TABLE)
        vms = self.applier.host.nft_listing(firewall.VM_TABLE)
        vms6 = self.applier.host.nft_listing(firewall.VM6_TABLE)
        # A rule for both IPv4 and IPv6 has a counter in each table: they add up.
        total = {}
        for listing in (vms, vms6, host):
            for key, counted in firewall.counters(listing).items():
                into = total.setdefault(key, {"packets": 0, "bytes": 0})
                into["packets"] += counted["packets"]
                into["bytes"] += counted["bytes"]
        return {"loaded": host is not None, "vmLoaded": vms is not None, "counters": total}

    def firewall_inventory(self):
        """Every nftables table on the host and who keeps it, how Docker filters, and the host firewall's logged drops."""
        host = self.applier.host
        try:
            info = self.docker.request("GET", "/info", timeout=5)
        except Exception:  # No Docker, or it isn't answering: nothing to say about it.
            info = None
        tables = firewallview.inventory(host.nft_ruleset())
        return {"tables": tables, "tablesRead": tables is not None,
                "docker": firewallview.docker_backend(info, host.iptables_version(), host.docker_chain_exists()),
                "drops": firewallview.drops(host.kernel_log())}

    def certificates(self, names):
        """Why Caddy has no certificate for some hostnames, from its log. Only the
        names asked about are reported, and only hostnames can be asked about."""
        if not isinstance(names, list) or len(names) > MAX_NAMES:
            raise AgentError(f"names must be a list of up to {MAX_NAMES} hostnames.")
        for name in names:
            hostname(name)  # Raises InvalidConfig for anything else.
        return {"certificates": certlog.reasons(self.applier.host.caddy_log(), names)}

    # VM actions don't take the apply lock: libvirt orders them itself, and a VM can
    # be started or stopped while a network change waits for confirmation. They're
    # refused while a task needs the VM as it is: a backup, which can't follow a VM's
    # disks changing or the VM going, or a restore over it, which needs it shut off.

    def need_vm(self, uuid, doing, mode=EXCLUSIVE):
        self.tasks.check({f"vm:{uuid}": mode}, error=VmError, doing=doing)

    def vm_power(self, uuid, action):
        self.need_vm(uuid, "start or stop the VM", SHARED)
        return self.machines.power(uuid, action)

    def volume_copy(self, pool, name, toPool, toName, format):
        return self.disk_copy.copy(pool, name, toPool, toName, format)

    def vm_disk_move(self, uuid, target, pool, name, format, removeOld):
        self.need_vm(uuid, "move its disk")
        return self.disk_copy.move(uuid, target, pool, name, format, removeOld)

    def vm_clone(self, uuid, name):
        self.need_vm(uuid, "clone it", SHARED)
        return self.disk_copy.clone(uuid, name)

    def vm_power_many(self, uuids, action):
        return self.machines.power_many(uuids, action, lambda uuid: self.need_vm(uuid, "start or stop the VM", SHARED))

    def vm_start_order(self):
        return self.start_order.state()

    def vm_start_order_set(self, items):
        return self.start_order.set(items)

    def vm_guest_info(self, uuid):
        return self.guest.info(uuid)

    def vm_guest(self, uuid, action):
        self.need_vm(uuid, "ask the guest", SHARED)
        return self.guest.act(uuid, action)

    def vm_settings(self, uuid, name, vcpus, memoryMiB, autostart):
        self.need_vm(uuid, "change the VM", SHARED)
        answer = self.machines.settings(uuid, name, vcpus, memoryMiB, autostart)
        if autostart is True:  # libvirt starts it now: it leaves KVM Edge's start order.
            self.start_order.forget(uuid)
        return answer

    def vm_delete(self, uuid, disks):
        self.need_vm(uuid, "delete the VM")
        self.snapshots.check_delete_vm(uuid)
        result = self.machines.delete(uuid, disks)
        self.snapshots.forget_vm(uuid)
        return result

    def vm_snapshot_create(self, uuid, name, description, memory, quiesce):
        self.need_vm(uuid, "take a snapshot")
        return self.snapshots.create(uuid, name, description, memory, quiesce)

    def vm_snapshot_revert(self, uuid, name):
        self.need_vm(uuid, "revert to a snapshot")
        return self.snapshots.revert(uuid, name)

    def vm_snapshot_delete(self, uuid, name):
        self.need_vm(uuid, "delete a snapshot")
        return self.snapshots.delete(uuid, name, self.tasks)

    def vm_disk_add(self, uuid, pool, name, sizeGiB):
        self.need_vm(uuid, "add a disk")
        return self.machines.disk_add(uuid, pool, name, sizeGiB)

    def vm_disk_resize(self, uuid, target, sizeGiB):
        self.need_vm(uuid, "resize a disk")
        return self.machines.disk_resize(uuid, target, sizeGiB)

    def vm_disk_detach(self, uuid, target):
        self.need_vm(uuid, "detach a disk")
        return self.machines.disk_detach(uuid, target)

    def vm_cdrom(self, uuid, target, pool, name):
        return self.machines.cdrom(uuid, target, pool, name)

    def vm_disk_settings(self, uuid, target, bus, cache, io, discard, readonly, serial, iops, bytesPerSec):
        self.need_vm(uuid, "change a disk's settings")
        return self.machines.disk_settings(uuid, target, bus, cache, io, discard, readonly, serial, iops, bytesPerSec)

    def vm_nic_settings(self, uuid, mac, model, link, newMac, inboundMbps, outboundMbps, mtu):
        self.need_vm(uuid, "change an interface's settings")
        return self.machines.nic_settings(uuid, mac, model, link, newMac, inboundMbps, outboundMbps, mtu)

    def vm_boot_once(self, uuid, key):
        self.need_vm(uuid, "start the VM", SHARED)
        return self.machines.boot_once(uuid, key)

    def vm_cpu(self, uuid, mode, model, topology, maxVcpus, cpuset, pin):
        self.need_vm(uuid, "change the VM's CPU settings")
        return self.machines.cpu(uuid, mode, model, topology, maxVcpus, cpuset, pin)

    def vm_memory(self, uuid, maxMemoryMiB, balloon, freePageReporting):
        self.need_vm(uuid, "change the VM's memory settings")
        return self.machines.memory(uuid, maxMemoryMiB, balloon, freePageReporting)

    def vm_firmware(self, uuid, firmware, secureBoot, machine):
        self.need_vm(uuid, "change the VM's firmware")
        return self.machines.firmware(uuid, firmware, secureBoot, machine)

    def vm_clipboard(self, uuid, enabled):
        self.need_vm(uuid, "change the VM's clipboard sharing", SHARED)
        return self.machines.clipboard(uuid, enabled)

    def vm_cdrom_remove(self, uuid, target):
        self.need_vm(uuid, "remove a CD-ROM drive")
        return self.machines.cdrom_remove(uuid, target)

    def vm_device(self, uuid, kind, action, settings):
        self.need_vm(uuid, "change the VM's devices", SHARED)
        features = self.capability_report.get()["features"]
        virtiofsd = any(os.path.exists(path) for path in VIRTIOFSD) or bool(shutil.which("virtiofsd"))
        facts = {"tpm": features.get("vm.tpm", {}).get("available") is not False, "virtiofsd": virtiofsd,
                 "pools": list(self.storage.pool_paths().values())}
        return self.machines.device(uuid, kind, action, settings, facts)

    def vm_host_disk(self, uuid, device, readOnly):
        self.need_vm(uuid, "give the VM a host disk", SHARED)
        with self.passthrough_lock:  # Two requests mustn't both find the same disk free.
            return self.machines.host_disk_attach(uuid, device, readOnly, self.inventory())

    def inventory(self):
        """The hardware inventory, with what containers were given ("containers": {sysfs path or "nvidia": [names]}),
        so a VM isn't given what a container has."""
        found = self.hardware()
        try:
            listed = self.docker.request("GET", "/containers/json", {"all": "1"}, timeout=5) or []
            inspected = [self.docker.request("GET", f"/containers/{item['Id']}/json", timeout=5) for item in listed[:500]]
            found["containers"] = containerdevices.container_users(inspected, self.host_tree)
        except Exception:  # No Docker, or it isn't answering: its containers aren't running either.
            found["containers"] = {}
        return found

    def device_context(self):
        try:
            info = self.docker.request("GET", "/info", timeout=5) or {}
        except Exception:
            info = {}
        return {"tree": self.host_tree, "inventory": self.hardware(), "runtimes": set(info.get("Runtimes") or {})}

    def vm_host_disk_choices(self, uuid):
        vm = self.machines.find(uuid)
        return {"choices": passthrough.disk_choices(self.inventory(), vm["name"])}

    def vm_host_usb(self, uuid, device, byPort):
        self.need_vm(uuid, "give the VM a USB device", SHARED)
        with self.passthrough_lock:
            return self.machines.host_usb_attach(uuid, device, byPort, self.inventory())

    def vm_host_usb_choices(self, uuid):
        vm = self.machines.find(uuid)
        return {"choices": passthrough.usb_choices(self.inventory(), vm["name"])}

    def vm_hostdev(self, uuid, action, key):
        self.need_vm(uuid, "change the VM's host devices", SHARED)
        pci = isinstance(key, str) and key.startswith("hostdev:pci:")
        also = passthrough.pci_group_keys(self.hardware(), key) if pci else []
        return self.machines.hostdev(uuid, action, key, also)

    def vm_host_pci(self, uuid, device):
        self.need_vm(uuid, "give the VM a PCI device", SHARED)
        with self.passthrough_lock:
            return self.machines.host_pci_attach(uuid, device, self.inventory())

    def vm_host_pci_choices(self, uuid):
        vm = self.machines.find(uuid)
        found = self.inventory()
        return {"choices": passthrough.pci_choices(found, vm["name"]), "iommu": found.get("iommu")}

    def host_pci_reattach(self, device):
        with self.passthrough_lock:
            listed = self.machines.virsh("list", "--name")  # Running VMs only.
            if listed.returncode != 0:
                raise VmError("libvirt didn't list the running VMs, so KVM Edge can't tell whether one has it.")
            running = {line.strip() for line in listed.stdout.splitlines() if line.strip()}
            row, node = passthrough.check_reattach(self.inventory(), device, running)
            self.machines.must(f"Couldn't give {device} back to the host", "nodedev-reattach", node)
        return {"device": device, "label": passthrough.pci_label(row)}

    def vm_boot(self, uuid, order):
        self.need_vm(uuid, "change the boot order", SHARED)
        return self.machines.boot(uuid, order)

    def vm_nic_add(self, uuid, network):
        return self.machines.nic_add(uuid, network)

    def vm_nic_remove(self, uuid, mac):
        return self.machines.nic_remove(uuid, mac)

    def vm_nic_move(self, uuid, mac, network):
        return self.machines.nic_move(uuid, mac, network)

    def vm_console(self, uuid, kind):
        info, fd = self.consoles.open(uuid, kind)
        return {"console": info, FD: fd}

    def vm_create(self, name, vcpus, memoryMiB, firmware, disk, install, network, mac, autostart, start):
        if isinstance(name, str):
            self.tasks.check({f"vm-name:{name}": EXCLUSIVE}, error=VmError, doing=f"create a VM called {name}")
        return self.creator.create(name, vcpus, memoryMiB, firmware, disk, install, network, mac, autostart, start)

    def storage_cloud_image(self, image):
        return self.storage.cloud_image(image)

    def pool_create(self, name, kind, path, host, export, group, username, password, domain):
        return self.storage.pool_create(name, kind, path, host, export, group, username, password, domain)

    def pool_start(self, name):
        return self.storage.pool_start(name)

    def pool_stop(self, name):
        return self.storage.pool_stop(name)

    def pool_refresh(self, name):
        return self.storage.pool_refresh(name)

    def pool_sources(self):
        return self.storage.pool_sources()

    def pool_remove(self, name):
        return self.storage.pool_remove(name)

    def volume_create(self, pool, name, sizeGiB, format):
        return self.storage.volume_create(pool, name, sizeGiB, format)

    def volume_delete(self, pool, name):
        return self.storage.volume_delete(pool, name)

    def storage_download(self, pool, url, name, sha256):
        return self.storage.download(pool, url, name, sha256)

    def storage_import(self, upload, pool, name):
        return self.storage.import_upload(upload, pool, name)

    def storage_jobs(self):
        return self.storage.list_jobs()

    def volume_checksum(self, pool, name):
        return self.storage.checksum(pool, name)

    def storage_cancel(self, job):
        return self.storage.cancel(job)

    # ---------- Docker

    def docker_state(self):
        state = self.docker.state()
        if state["available"]:
            state.update(self.stacks.state(state["containers"]))
            state["buildJobs"] = self.builder.describe_jobs()
            try:
                state["registries"] = self.registries.list()
            except DockerError as error:
                state["registries"] = {"registries": [], "helpers": [], "error": str(error)}
        return {"docker": state}

    def docker_stats(self):
        return self.docker.stats()

    def container_usage(self):
        return metrics.container_counters(self.docker, self.host_tree)

    def docker_container(self, id, action):
        return self.docker.act(id, action)

    def docker_inspect(self, id):
        return containers.inspect(self.docker, id)

    def docker_inspect_reveal(self, id):
        return containers.inspect(self.docker, id, reveal=True)

    def docker_container_create(self, spec, public):
        with self.passthrough_lock:  # A container's devices are checked against VMs', as VMs' are against containers'.
            return containers.create(self.docker, spec, public, self.device_context)

    def docker_container_spec(self, id):
        return containers.read_spec(self.docker, id)

    def docker_container_rename(self, id, name):
        return containers.rename(self.docker, id, name)

    def docker_container_recreate(self, id, spec, public, pull, stopTimeout):
        with self.passthrough_lock:
            return containers.recreate(self.docker, id, spec, public, pull, stopTimeout, self.device_context)

    def docker_container_rollback(self, id, stopTimeout):
        return containers.roll_back(self.docker, id, stopTimeout)

    def docker_network_create(self, name, internal, subnet, gateway):
        return dockerobjects.create_network(self.docker, name, internal, subnet, gateway)

    def docker_network_remove(self, name):
        return dockerobjects.remove_network(self.docker, name)

    def docker_network_connect(self, network, container, aliases, address):
        return dockerobjects.connect(self.docker, network, container, aliases, address)

    def docker_network_disconnect(self, network, container):
        return dockerobjects.disconnect(self.docker, network, container)

    def docker_volume_create(self, name):
        return dockerobjects.create_volume(self.docker, name)

    def docker_volume_remove(self, name):
        return dockerobjects.remove_volume(self.docker, name)

    def docker_volume_usage(self):
        return dockerobjects.usage(self.docker)

    def docker_image_detail(self, image):
        return images.detail(self.docker, image)

    def docker_image_tag(self, image, reference):
        return images.tag(self.docker, image, reference)

    def docker_image_updates(self):
        return images.check_updates(self.docker, self.registries.auth_header)

    def docker_push(self, reference):
        return self.docker.pull(reference, kind="push")

    def docker_registries(self):
        return self.registries.list()

    def docker_registry_login(self, server, username, password):
        return self.registries.login(server, username, password)

    def docker_registry_test(self, server):
        return self.registries.test(server)

    def docker_registry_logout(self, server):
        return self.registries.logout(server)

    def docker_registry_tags(self, server, repository):
        return self.registries.tags(server, repository)

    def docker_build_cache(self):
        return images.build_cache(self.docker)

    def docker_build(self, **request):
        self.builder.stacks = self.stacks  # Tests swap the stacks in use.
        return self.builder.build(**request)

    def docker_build_info(self):
        self.builder.stacks = self.stacks
        return {"info": self.builder.info(refresh=True), "jobs": self.builder.describe_jobs()}

    def docker_builder_create(self):
        self.builder.stacks = self.stacks
        return self.builder.create_builder()

    def docker_logs(self, id, tail, stream):
        return self.docker.logs(id, tail, stream)

    def docker_processes(self, id):
        return self.docker.processes(id)

    def docker_pull(self, reference):
        return self.docker.pull(reference)

    def docker_image_remove(self, image):
        return self.docker.remove_image(image)

    def docker_prune(self, what):
        return self.docker.prune(what)

    def docker_shell(self, id, cols, rows, shell, user, workDir):
        info, fd = self.docker.shell(id, cols, rows, shell, user, workDir)
        return {"shell": info, FD: fd}

    def docker_shell_resize(self, exec, cols, rows):
        return self.docker.resize(exec, cols, rows)

    def docker_stack_get(self, name):
        return {"stack": self.stacks.get(name)}

    def projects(self):
        """Compose projects with containers on this host, KVM Edge's or not."""
        return {item["project"] for item in self.docker.state()["containers"] if item.get("project")}

    def docker_stack_save(self, name, compose, env, create, public, override, profiles):
        if not isinstance(public, list):
            raise DockerError("Say which public ports to accept, as a list of their keys.")
        return self.stacks.save(name, compose, env, create, self.projects() if create else (), public, override, profiles)

    def docker_stack_inspect(self, name):
        return self.stacks.inspect(name)

    def docker_stack_history(self, name):
        return self.stacks.stack_history(name)

    def docker_stack_git_review(self, name, url, ref, path, username, token, create):
        return {"review": self.git_stacks().review(name, url, ref, path, username, token, create,
                                                   self.projects() if create is True else ())}

    def docker_stack_git_deploy(self, name, url, ref, path, username, token, commit, create, public, start):
        if not isinstance(public, list):
            raise DockerError("Say which public ports to accept, as a list of their keys.")
        return self.git_stacks().deploy(name, url, ref, path, username, token, commit, create, public, start,
                                        self.projects() if create is True else ())

    def docker_stack_git_check(self, name):
        return {"review": self.git_stacks().check(name)}

    def docker_stack_git_unlink(self, name):
        return self.git_stacks().unlink(name)

    def git_stacks(self):
        # Made for the stacks in use, which tests may swap.
        if getattr(self, "_git_stacks", None) is None or self._git_stacks.stacks is not self.stacks:
            self._git_stacks = GitStacks(self.stacks)
        return self._git_stacks

    def docker_stack_adopt_plan(self, name):
        return {"plan": adoption.public_plan(adoption.plan(self.stacks, name))}

    def docker_stack_backup_settings(self, name, binds, images, stop, dumps):
        return self.stacks.set_backup_settings(name, binds, images, stop, dumps)

    def docker_stack_service(self, name, service, action, count):
        return self.stacks.service_action(name, service, action, count)

    def docker_stack_adopt(self, name, digest, public):
        return adoption.adopt(self.stacks, name, digest, public)

    def docker_stack_diff(self, name, older, newer):
        return self.stacks.diff(name, older, newer)

    def docker_stack_rollback(self, name, revision, public, deploy):
        if not isinstance(public, list):
            raise DockerError("Say which public ports to accept, as a list of their keys.")
        return self.stacks.rollback(name, revision, public, deploy)

    def docker_stack_check(self, name, compose, env, override, profiles, create):
        if type(create) is not bool:
            raise DockerError("Say whether this is a new stack.")
        return self.stacks.check(name, compose, env, override, profiles, create, self.projects() if create else ())

    def docker_stack_action(self, name, action):
        return self.stacks.act(name, action)

    def docker_stack_remove(self, name, volumes, files):
        return self.stacks.remove(name, volumes, files)

    def docker_stack_restore(self, id):
        return self.stacks.restore(id, self.projects())

    def docker_stack_delete_kept(self, id):
        return self.stacks.delete_kept(id)

    # ---------- backups

    def backup_state(self):
        return {"backups": self.backups.state()}

    def backup_passphrase(self, passphrase, current):
        return self.backups.set_passphrase(passphrase, current)

    def backup_settings(self, workDir):
        return self.backups.set_work_dir(workDir)

    def backup_alerts(self, alerts):
        return self.backups.save_alerts(alerts)

    def backup_alerts_test(self):
        return self.backups.test_alerts()

    def alert_send(self, items, channels):
        return self.backups.send_alert(items, channels)

    def backup_destination_save(self, destination):
        return self.backups.save_destination(destination)

    def backup_destination_remove(self, id):
        return self.backups.remove_destination(id)

    def backup_destination_test(self, id):
        return self.backups.test_destination(id)

    def backup_host_keys(self, host, port):
        return self.backups.host_keys(host, port)

    def backup_schedule_save(self, schedule):
        return self.backups.save_schedule(schedule)

    def backup_schedule_remove(self, id):
        return self.backups.remove_schedule(id)

    def backup_run(self, uuids, destination):
        return self.backups.run_now(uuids, destination)

    def backup_run_stacks(self, stacks, destination):
        return self.backups.run_stacks(stacks, destination)

    def backup_run_volumes(self, volumeNames, destination):
        return self.backups.run_volumes(volumeNames, destination)

    def backup_restore_volume(self, destination, name, volume, newName, passphrase):
        return self.backups.restore_volume(destination, name, volume, newName, passphrase)

    def backup_replace_stack_preview(self, destination, name, passphrase):
        return self.backups.replace_stack_preview(destination, name, passphrase)

    def backup_replace_stack(self, destination, name, passphrase, confirm, public, start):
        return self.backups.replace_stack(destination, name, passphrase, confirm, public, start)

    def backup_rehearse_stack(self, destination, name, passphrase):
        return self.backups.rehearse_stack(destination, name, passphrase)

    def backup_verify(self, destination, name, passphrase):
        return self.backups.verify(destination, name, passphrase)

    def backup_restore_stack_preview(self, destination, name, newName, passphrase, ports):
        return self.backups.restore_stack_preview(destination, name, newName, passphrase, ports)

    def backup_restore_stack(self, destination, name, newName, passphrase, ports, public, start):
        return self.backups.restore_stack(destination, name, newName, passphrase, ports, public, start)

    def backup_cancel(self, job):
        return self.backups.cancel(job)

    def backup_list(self, destination):
        return self.backups.list(destination)

    def backup_info(self, destination, name):
        return self.backups.info(destination, name)

    def backup_delete(self, destination, name):
        return self.backups.delete(destination, name)

    def backup_restore(self, destination, name, vmName, pool, passphrase, replace):
        return self.backups.restore(destination, name, vmName, pool, passphrase, replace)

    def plan(self):
        with self.lock:
            saved = read_saved(self.state_dir)
            plan = self.applier.plan(Desired.from_config(saved["config"], self.ui_port))
            return {"revision": saved["revision"], **plan.describe()}

    def drift(self):
        """What would have to change for the host to match the applied revision again.

        Anything listed was changed outside KVM Edge since that revision was applied.
        """
        with self.lock:
            applied = self.state.data["applied"]
            if not applied or self.state.data["pending"]:
                return {"revision": None, "steps": []}
            config = upgrade(deepcopy(applied["config"]))  # Applied before newer fields existed.
            plan = self.applier.plan(Desired.from_config(config, self.ui_port))
            return {"revision": applied["revision"], "steps": [step.describe() for step in plan.steps]}

    def apply(self, revision):
        with self.lock:
            if self.state.data["pending"]:
                raise AgentError("Keep or roll back the change you just applied before applying another.")
            paused = self.tasks.paused()
            if paused:
                raise AgentError(f"{paused['reason']} Apply once that's done: a restart would roll the change back.")
            saved = read_saved(self.state_dir)
            if saved["revision"] != revision:
                raise AgentError(f"Revision {revision} is no longer the latest (revision {saved['revision']} is). "
                                 "Review the changes again.")
            desired = Desired.from_config(saved["config"], self.ui_port)
            try:
                snapshot, steps = self.applier.apply(desired)
            except ApplyFailed as error:
                self.record("failed", revision, str(error))
                raise
            applied = {"revision": revision, "appliedAt": now(), "config": saved["config"]}
            if not steps:
                # The host already matched: nothing to confirm or undo.
                self.state.data["applied"] = applied
                self.record("unchanged", revision, "The host already matched this revision.")
                return self.status()
            self.state.data["pending"] = {
                **applied,
                "deadline": self.clock() + self.confirm_seconds,
                "snapshot": snapshot.to_dict(),
                "previous": deepcopy(self.state.data["applied"]),
                "steps": [step.describe() for step in steps],
            }
            self.record("applied", revision, f"Applied {len(steps)} change{'s' if len(steps) != 1 else ''}.")
            self.arm_timer(revision)
            return self.status()

    def confirm(self, revision):
        with self.lock:
            pending = self.state.data["pending"]
            if not pending or pending["revision"] != revision:
                raise AgentError(f"Revision {revision} isn't waiting for confirmation.")
            self.cancel_timer()
            self.state.data["applied"] = {key: pending[key] for key in ("revision", "appliedAt", "config")}
            self.state.data["pending"] = None
            self.record("confirmed", revision, "Changes kept.")
            self.prune_origin(pending["config"])
            return self.status()

    def prune_origin(self, config):
        """Remove origin certificates neither the confirmed configuration nor the saved one uses."""
        keep = {name for name, _ in wanted(upgrade(deepcopy(config)))}
        try:
            keep |= {name for name, _ in wanted(upgrade(read_saved(self.state_dir)["config"]))}
        except (OSError, ValueError, KeyError, AgentError):
            return  # Without the saved configuration, keep everything.
        try:
            for name in self.origin.prune(keep):
                print(f"Removed the Cloudflare origin certificate for {name}: no website uses it now", flush=True)
        except OSError as error:
            print(f"Couldn't remove unused origin certificates: {error}", flush=True)

    # ---------- origin certificates

    def check_origin(self, name, domains):
        """Only names the saved configuration puts behind Cloudflare's proxy get keys and certificates."""
        wants = dict(wanted(upgrade(read_saved(self.state_dir)["config"])))
        if wants.get(name) != domains:
            raise AgentError(f"The saved configuration doesn't put {name} behind Cloudflare's proxy with those names.")

    def origin_request(self, name, domains):
        self.check_origin(name, domains)
        return self.origin.request(name, domains)

    def origin_install(self, name, domains, certificate, cloudflareId):
        """Install a certificate, and reload Caddy if what it runs uses that name: Caddy reads
        certificate files only when it loads, and the Caddyfile doesn't change when one is replaced."""
        self.check_origin(name, domains)
        with self.lock:  # Not while an apply or a rollback rewrites Caddy's files.
            result = self.origin.install(name, domains, certificate, cloudflareId)
            print(f"Installed a Cloudflare origin certificate for {', '.join(domains)}, "
                  f"valid until {result['certificate']['expires']}", flush=True)
            if name not in self.running_origin_names():
                return {**result, "caddy": "unused"}
            try:
                self.applier.host.caddy_reload()
            except HostError as error:
                print(f"Couldn't reload Caddy to serve the new certificate: {error}", flush=True)
                return {**result, "caddy": "failed", "caddyError": str(error)}
            return {**result, "caddy": "reloaded"}

    def running_origin_names(self):
        """Names with origin certificates in what the host runs: the applied revision, and one
        waiting for confirmation, whose Caddy files are in place."""
        found = set()
        for entry in (self.state.data["pending"], self.state.data["applied"]):
            if entry and entry.get("config"):
                found |= {name for name, _ in wanted(upgrade(deepcopy(entry["config"])))}
        return found

    # ---------- the host's own network (bridges, VLANs and bonds through netplan)

    def bridges_in_use(self):
        """Host bridges the applied configuration's bridged networks use."""
        applied = (self.state.data.get("applied") or {}).get("config") or {}
        return {network.get("bridge") for network in applied.get("networks", [])
                if isinstance(network, dict) and network.get("kind") == "bridged" and network.get("bridge")}

    def host_network_audit(self, action, outcome, error, reason):
        self.audit.record(action, outcome, auditing.AGENT, {"type": "host", "id": "network", "name": "Host network"},
                          error=error, details={"reason": reason})

    def host_network(self):
        return {"network": self.hostnet.state()}

    def host_network_preview(self, spec):
        return {"preview": self.hostnet.preview(spec)}

    def host_network_apply(self, spec, confirmSeconds):
        return {"network": self.hostnet.apply(spec, confirmSeconds)}

    def host_network_confirm(self):
        return {"network": self.hostnet.confirm()}

    def host_network_rollback(self):
        return {"network": self.hostnet.rollback()}

    def origin_list(self):
        return {"certificates": self.origin.installed()}

    def rollback(self, reason="you asked to roll back", by_agent=False):
        """Put back what the unconfirmed apply changed. by_agent: the agent decided to,
        rather than someone asking through the UI, which records that itself."""
        with self.lock:
            pending = self.state.data["pending"]
            if not pending:
                raise AgentError("There is no unconfirmed change to roll back.")
            self.cancel_timer()
            errors = self.applier.restore(Desired.from_dict(pending["snapshot"]))
            self.state.data["applied"] = pending["previous"]
            self.state.data["pending"] = None
            message = f"Rolled back revision {pending['revision']} because {reason}."
            if errors:
                message += " Some parts couldn't be restored: " + " ".join(errors)
            self.record("rolled-back", pending["revision"], message, errors)
            if by_agent:
                self.audit.record("config.rollback", "failed" if errors else "ok", auditing.AGENT,
                                  {"type": "config", "id": pending["revision"], "name": f"Revision {pending['revision']}"},
                                  error=" ".join(errors) or None, details={"reason": reason})
            return self.status()

    # ---------- helpers

    def record(self, kind, revision, message, errors=()):
        self.state.data["lastResult"] = {"kind": kind, "revision": revision, "message": message,
                                         "errors": list(errors), "at": now()}
        self.state.save()

    def arm_timer(self, revision):
        self.cancel_timer()
        self.timer = threading.Timer(self.confirm_seconds, self.expire, args=(revision,))
        self.timer.daemon = True
        self.timer.start()

    def cancel_timer(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None

    def expire(self, revision):
        with self.lock:
            pending = self.state.data["pending"]
            if pending and pending["revision"] == revision:
                self.rollback("it wasn't confirmed in time", by_agent=True)


class RequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(MAX_REQUEST + 1)
        if len(line) > MAX_REQUEST:
            response = {"ok": False, "error": "Request too large."}
        else:
            try:
                response = self.server.agent.handle(json.loads(line))
            except (ValueError, RecursionError):
                response = {"ok": False, "error": "Malformed request."}
        fd = response.pop(FD, None)
        data = json.dumps(response).encode() + b"\n"
        if fd is None:
            self.wfile.write(data)
            return
        try:
            # The open file goes with the reply's first bytes; the rest follow as usual.
            sent = socket.send_fds(self.request, [data], [fd])
            self.wfile.write(data[sent:])
        finally:
            os.close(fd)


class AgentServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, agent, group=None):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        previous = os.umask(0o117)  # The socket is never world-accessible, even briefly.
        try:
            super().__init__(str(path), RequestHandler)
        finally:
            os.umask(previous)
        if group is not None:
            try:
                gid = grp.getgrnam(group).gr_gid
            except KeyError:
                path.unlink(missing_ok=True)
                raise SystemExit(f"Group {group!r} doesn't exist. Run install.sh, or pass --group.") from None
            os.chown(path, 0 if os.geteuid() == 0 else -1, gid)
        os.chmod(path, 0o660)
        self.agent = agent


def boot_firewall(action, host, applier, agent_state):
    """Load (or remove) KVM Edge's firewall rules outside the agent, for kvm-edge-firewall.service.

    At boot the nftables table comes back from its file, and the rules in Docker's
    DOCKER-USER chain, which don't survive a reboot, from the applied revision. The
    unit runs after Docker, so the chain exists by then.
    """
    if action == "unload":
        host.nft_delete_table()
        applier.converge_docker([])
        return
    if host.read_file(applier.nft_path) is not None:
        host.nft_load(applier.nft_path)
    applied = AgentState(agent_state).data.get("applied")
    applier.converge_docker(docker_rules(upgrade(deepcopy(applied["config"]))) if applied else [])


def call(path, request, timeout=180, with_fd=False):
    """Send one request to the agent. Used by the UI and by tests.

    With with_fd, returns (reply, fd), fd being the open file the agent passed back
    or None; the caller closes it.
    """
    fds = []
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(str(path))
            connection.sendall(json.dumps(request).encode() + b"\n")
            reply = b""
            while not reply.endswith(b"\n"):
                if with_fd:
                    chunk, received, _flags, _address = socket.recv_fds(connection, 65536, 1)
                    fds += received
                else:
                    chunk = connection.recv(65536)
                if not chunk:
                    break
                reply += chunk
        result = json.loads(reply)
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    if not with_fd:
        return result
    for fd in fds[1:]:
        os.close(fd)
    return result, (fds[0] if fds else None)


def main():
    parser = argparse.ArgumentParser(description="KVM Edge apply agent (runs as root).")
    parser.add_argument("--socket", default="/run/kvm-edge/agent.sock")
    parser.add_argument("--group", default="kvm-edge", help="Group allowed to use the socket.")
    parser.add_argument("--state-dir", default="/var/lib/kvm-edge", help="The UI's state directory.")
    parser.add_argument("--agent-state", default="/var/lib/kvm-edge-agent/state.json")
    parser.add_argument("--confirm-seconds", type=int, default=CONFIRM_SECONDS)
    parser.add_argument("--caddyfile", default="/etc/caddy/Caddyfile")
    parser.add_argument("--config-dir", default="/etc/kvm-edge")
    parser.add_argument("--ui-port", type=int, default=DEFAULT_UI_PORT,
                        help="The UI's local port, which Caddy proxies to for remote access.")
    parser.add_argument("--firewall", choices=("load", "unload"),
                        help="Load or remove KVM Edge's firewall rules (including Docker's) and exit. "
                             "Used by kvm-edge-firewall.service.")
    args = parser.parse_args()

    config_dir = Path(args.config_dir)
    host = Host(caddyfile=args.caddyfile, caddy_dir=config_dir / "caddy")
    applier = Applier(host, nft_path=str(config_dir / "kvmwebui.nft"),
                      caddy_path=str(config_dir / "caddy" / "kvm-edge.caddy"), origin_dir=config_dir / "certs")
    if args.firewall:
        boot_firewall(args.firewall, host, applier, args.agent_state)
        return
    agent = Agent(applier, args.state_dir, args.agent_state, args.confirm_seconds, ui_port=args.ui_port)
    agent.start()  # First, so what a restart interrupted is cleaned up before new backups begin.
    agent.backups.start()
    server = AgentServer(args.socket, agent, args.group)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    print(f"KVM Edge agent listening on {args.socket}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        agent.stop()
        server.server_close()
        Path(args.socket).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
