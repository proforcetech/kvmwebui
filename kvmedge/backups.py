"""Full-VM backups, for the root agent: on demand and on a schedule, always encrypted.

A backup is one file: a tar stream of the VM's definition, its disks (as qcow2,
with any base images folded in), and its UEFI variables and TPM state, through
zstd when the host has it, then encrypted by the host's openssl (AES-256-CBC,
key from the passphrase with PBKDF2-SHA256). A small index file beside it
carries an HMAC-SHA256 of the encrypted bytes, under a second key from the same
passphrase, so a restore notices a corrupted or altered backup before it
defines anything.

Disks are copied consistently:

- a running VM through libvirt's backup job (`virsh backup-begin`), which
  captures every disk at the moment it starts while the VM keeps running. When
  the QEMU guest agent answers, the guest's filesystems are frozen for that
  moment, so they're clean rather than as after a power cut;
- a shut-off VM with `qemu-img convert`, whose image lock keeps the VM from
  starting until the copy is done.

Copies go to a work directory, then stream straight to the destination, so the
host needs room for the disks' contents once, not for the archive too.

Settings live in the agent's own state directory, readable by root only: the
passphrase (needed to run scheduled backups unattended), destinations with
their passwords and keys, and schedules. The UI is told which secrets are set,
never what they are.
"""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
import uuid as uuids
from xml.etree import ElementTree as ET

from . import alerts, destinations, dumps, stackbackups, stackrestore, volumedata
from .alerts import Alerts
from .destinations import DestinationError
from .docker import DockerError
from .stackbackups import STACK_FORMAT, parse_stack_backup_name, stack_backup_name
from .volumedata import VOLUME_FORMAT, parse_volume_backup_name, volume_backup_name
from .machines import DISK_TARGET, INACTIVE, UUID, VM_NAME, VmError, libvirt_message, preserve_namespaces
from .tasks import EXCLUSIVE, SHARED, Task, Tasks
from .vms import parse_domain
from .volumes import SAFE_PATH, SYSTEM_TREES, under


FORMAT = "kvm-edge-backup/1"
SUFFIX = ".kvmbackup"
INDEX = ".json"
KDF_ITERATIONS = 600_000
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", str(KDF_ITERATIONS), "-md", "sha256"]
ID = re.compile(r"[0-9a-f]{32}")
TIME = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")
STAMP = re.compile(r"[0-9]{8}T[0-9]{6}Z")
# What made a backup: by hand, or a schedule's ID; "i" after it marks one with only the changes since the one before.
TAG = re.compile(r"manual|[0-9a-f]{8}i?")
DESTINATION_KINDS = ("local", "sftp", "ftp", "s3")
SECRETS = {"ftp": "password", "s3": "secretKey"}
MAX_DESTINATIONS = 16
MAX_SCHEDULES = 32
MAX_KEEP = 100
MAX_FULL_EVERY = 60   # A schedule's incremental backups between full ones, at most.
MAX_CHAIN = 200       # Backups read back to find the full one a restore starts from.
MAX_HISTORY = 100
MAX_ALERT_MESSAGES = 60  # In an hour, from the web UI's alerts, so a fault there can't flood anyone.
MIN_PASSPHRASE = 12
NVRAM_DIR = "/var/lib/libvirt/qemu/nvram"
SWTPM_DIR = "/var/lib/libvirt/swtpm"
MEMBER_DISK = re.compile(r"disks/([a-z]{2,3}[a-z0-9]{1,4})\.qcow2")
MEMBER_SAFE = re.compile(r"[A-Za-z0-9_.+-]{1,128}")
UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4}
POLL_SECONDS = 2
MAX_LIMIT_MBPS = 100_000


def stamp(when):
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def iso(when):
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def backup_name(vm_name, vm_uuid, when, tag):
    """`web.1a2b3c4d.20261220T031500Z.manual.kvmbackup`: the VM, when, and what made it."""
    return f"{vm_name}.{vm_uuid[:8]}.{stamp(when)}.{tag}{SUFFIX}"


def parse_backup_name(name):
    """{vm, uuid8, stamp, tag} from a backup's file name, or None."""
    if not name.endswith(SUFFIX):
        return None
    parts = name[:-len(SUFFIX)].rsplit(".", 3)
    if len(parts) != 4 or not VM_NAME.fullmatch(parts[0]) or not re.fullmatch(r"[0-9a-f]{8}", parts[1]) \
            or not STAMP.fullmatch(parts[2]) or not TAG.fullmatch(parts[3]):
        return None
    return {"vm": parts[0], "uuid8": parts[1], "stamp": parts[2], "tag": parts[3], "schedule8": parts[3][:8],
            "incremental": parts[3].endswith("i") and parts[3] != "manual"}


def derive(passphrase, salt):
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, KDF_ITERATIONS)


def key_check(key):
    return hmac.new(key, b"kvm-edge backup key check", hashlib.sha256).hexdigest()[:16]


def most_recent(schedule, now):
    """The latest moment at or before now (epoch seconds) the schedule asks for, in the host's time zone."""
    hour, minute = (int(part) for part in schedule["time"].split(":"))
    local = datetime.fromtimestamp(now)
    candidate = local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if schedule["frequency"] == "weekly":
        candidate -= timedelta(days=(candidate.weekday() - schedule["weekday"]) % 7)
        if candidate.timestamp() > now:
            candidate -= timedelta(days=7)
    elif candidate.timestamp() > now:
        candidate -= timedelta(days=1)
    return candidate.timestamp()


def next_run(schedule, now):
    """The next moment after now the schedule asks for."""
    step = timedelta(days=7 if schedule["frequency"] == "weekly" else 1)
    return (datetime.fromtimestamp(most_recent(schedule, now)) + step).timestamp()


def check_text(value, what, limit=64):
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit \
            or any(ord(ch) < 32 for ch in value):
        raise VmError(f"Enter {what}, up to {limit} characters.")
    return value.strip()


def check_directory(path, what="the directory"):
    """A directory backups may be written to or worked in: existing, absolute, and not the system's."""
    if not isinstance(path, str) or not SAFE_PATH.fullmatch(path.strip().rstrip("/") or "/"):
        raise VmError(f"Write {what} as an absolute path, such as /mnt/backups.")
    path = path.strip().rstrip("/")
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        raise VmError(f"Write {what} without //, . or .. in it.")
    for candidate in dict.fromkeys((path, os.path.realpath(path))):
        if candidate == "/" or any(under(candidate, tree) for tree in SYSTEM_TREES if tree != "/var/lib/kvm-edge-agent"):
            raise VmError(f"{candidate} holds files the system or KVM Edge needs. Choose another directory, "
                          "such as /mnt/backups or /srv/backups.")
        if under(candidate, "/home"):
            raise VmError("KVM Edge's agent can't use home directories. Choose another directory, such as /srv/backups.")
    if not os.path.isdir(path):
        raise VmError(f"{path} doesn't exist. Create it, or mount the disk or share there, first.")
    return path


class HmacReader:
    """Reads a stream, keeping an HMAC and a count of what passed through."""

    def __init__(self, stream, key, job=None):
        self.stream, self.mac, self.job, self.count = stream, hmac.new(key, digestmod=hashlib.sha256), job, 0

    def read(self, size=destinations.CHUNK):
        if self.job and self.job.cancelled.is_set():
            raise VmError("Cancelled.")
        data = self.stream.read(size)
        self.mac.update(data)
        self.count += len(data)
        if self.job:
            self.job.done = self.count
        return data


class Throttle:
    """A stream read no faster than rate bytes a second, on average: a destination's speed limit.

    Uploads read from it as fast as they send, so they're held back too; reads are kept small so
    the pace stays even rather than arriving in bursts."""

    def __init__(self, stream, rate, clock=time.monotonic, sleep=time.sleep):
        self.stream, self.rate = stream, rate
        self.clock, self.sleep = clock, sleep
        self.started, self.count = None, 0
        self.step = max(16 * 1024, min(destinations.CHUNK, int(rate / 8)))

    def read(self, size=destinations.CHUNK):
        if self.started is None:
            self.started = self.clock()
        data = self.stream.read(self.step if size is None or size < 0 else min(size, self.step))
        self.count += len(data)
        ahead = self.count / self.rate - (self.clock() - self.started)
        if ahead > 0:
            self.sleep(ahead)
        return data


def limited(stream, destination):
    """The stream, held to the destination's speed limit if it has one."""
    limit = destination.get("limitMbps")
    return Throttle(stream, limit * 125_000) if limit else stream


def check_limit(value):
    """A speed limit in Mbit/s, or None for none."""
    if value in (None, "", 0):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.1 <= value <= MAX_LIMIT_MBPS:
        raise VmError(f"Set a speed limit from 0.1 to {MAX_LIMIT_MBPS:,} Mbit/s, or leave it empty for none.")
    return round(float(value), 1)


class Job(Task):
    """A backup or restore. vm is {name, uuid}; for a stack's backup (workload "stack"), {name} is the stack's."""

    def __init__(self, kind, vm, destination, **extra):
        workload = extra.get("workload") or "vm"
        if kind == "verify":
            title = f"Verify {extra.get('backup')} on {destination['name']}"
            locks = {f"destination:{destination['id']}": SHARED}
        elif kind == "rehearse":
            title = f"Rehearse restoring stack {extra.get('source')} from {destination['name']}"
            locks = {f"stack-name:{vm['name']}": EXCLUSIVE, f"destination:{destination['id']}": SHARED}
        elif workload == "stack" and kind == "restore" and extra.get("replace"):
            title = f"Replace stack {vm['name']} with its backup from {destination['name']}"
            locks = {f"stack:{vm['name']}": EXCLUSIVE, f"stack-name:{vm['name']}": EXCLUSIVE,
                     f"destination:{destination['id']}": SHARED}
        elif workload == "stack" and kind == "restore":
            title = f"Restore stack {extra.get('source')} as {vm['name']} from {destination['name']}"
            locks = {f"stack-name:{vm['name']}": EXCLUSIVE, f"destination:{destination['id']}": SHARED}
        elif workload == "stack":
            title = f"Back up stack {vm['name']} to {destination['name']}"
            locks = {f"stack:{vm['name']}": SHARED, f"destination:{destination['id']}": SHARED}
        elif workload == "volume" and kind == "restore":
            title = f"Restore volume {extra.get('source')} as {vm['name']} from {destination['name']}"
            locks = {f"volume:{vm['name']}": EXCLUSIVE, f"destination:{destination['id']}": SHARED}
        elif workload == "volume":
            title = f"Back up volume {vm['name']} to {destination['name']}"
            locks = {f"volume:{vm['name']}": SHARED, f"destination:{destination['id']}": SHARED}
        elif kind == "restore":
            title = f"Restore {vm['name']} {'over it' if extra.get('replace') else 'as ' + str(extra.get('restoreAs'))} " \
                    f"from {destination['name']}"
            locks = {f"destination:{destination['id']}": SHARED, f"pool:{extra.get('pool')}": SHARED,
                     **({f"vm:{vm.get('uuid')}": EXCLUSIVE} if extra.get("replace")
                        else {f"vm-name:{extra.get('restoreAs')}": EXCLUSIVE})}
        else:
            title = f"Back up {vm['name']} to {destination['name']}"
            locks = {f"vm:{vm.get('uuid')}": SHARED, f"destination:{destination['id']}": SHARED}
        resource = {"type": "backup", "id": extra.get("backup"), "name": extra.get("backup")} if kind == "verify" \
            else {"type": workload, "id": vm["name"], "name": vm["name"]} if workload in ("stack", "volume") \
            else {"type": "vm", "id": vm.get("uuid"), "name": vm["name"]}
        super().__init__(title, locks, resource, state="queued")
        self.workload = workload
        self.kind, self.vm, self.destination = kind, vm, destination
        self.extra = extra
        self.phase = "Waiting"
        self.name = None
        self.processes = []
        # What the Backups page's history needs, should a restart interrupt it.
        self.recovery = {"vm": vm["name"], "destination": destination["name"], "destinationId": destination["id"],
                         "schedule": extra.get("schedule"), "workload": workload}

    def describe(self):
        return {"id": self.id, "kind": self.kind, "workload": self.workload, "vm": self.vm["name"], "vmUuid": self.vm.get("uuid"),
                "destination": self.destination["name"], "destinationId": self.destination["id"],
                "state": self.state, "phase": self.phase, "error": self.error, "notes": self.notes,
                "done": self.done, "total": self.total, "name": self.name, "schedule": self.extra.get("schedule"),
                "incremental": bool(self.extra.get("incremental")),
                "started": iso(self.started or self.created), "finished": iso(self.finished) if self.finished else None}


class Backups:
    def __init__(self, machines, storage, state_dir, log=print, clock=time.time, tools=None, popen=subprocess.Popen,
                 run=subprocess.run, start_threads=True, alerts=None, tasks=None):
        self.machines, self.storage = machines, storage
        self.tasks = tasks or Tasks()
        self.alerts = alerts or Alerts()
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "backups.json"
        self.keys = self.state_dir / "backup-keys"
        self.log, self.clock, self.popen, self.run = log, clock, popen, run
        self.tools = tools or {name: shutil.which(name) for name in ("openssl", "qemu-img", "zstd", "ssh", "ssh-keygen")}
        self.lock = threading.RLock()
        self.jobs, self.queue = [], []
        self.wake = threading.Event()
        self.stopping = threading.Event()
        self.data = self.load()
        # Callables giving the agent's Stacks and Docker client (or None), for stacks' backups.
        self.stacks = self.docker = lambda: None
        self.threads = []
        if start_threads:
            self.start()

    def start(self):
        """The worker that runs jobs one at a time, and the scheduler that queues them."""
        if self.threads:
            return
        for target in (self.worker, self.scheduler):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self.threads.append(thread)

    # ---------- settings

    def load(self):
        data = {"passphrase": None, "workDir": str(self.state_dir / "backup-work"), "destinations": {}, "schedules": {},
                "lastRuns": {}, "history": [], "lastAlert": None,
                # "schedule:vm" -> the checkpoint and backup a schedule's next incremental backup of the VM builds on.
                "chains": {},
                # Where alerts go, and which: failed scheduled backups always; by hand, and successes, if asked.
                "alerts": {"webhook": None, "email": None, "manual": False, "successes": False}}
        if self.path.exists():
            data.update(json.loads(self.path.read_text()))
        return data

    def save(self):
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.state_dir, prefix=".backups-")
        try:
            with os.fdopen(fd, "w") as destination:
                json.dump(self.data, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def public_destination(self, destination):
        shown = {key: value for key, value in destination.items() if key not in ("password", "secretKey")}
        if destination["kind"] in SECRETS:
            shown[f"{SECRETS[destination['kind']]}Set"] = bool(destination.get(SECRETS[destination["kind"]]))
        if destination["kind"] == "sftp":
            public = self.keys / f"{destination['id']}.pub"
            shown["publicKey"] = public.read_text().strip() if public.exists() else None
        return shown

    def state(self):
        with self.lock:
            now = self.clock()
            schedules = [{**schedule, "lastRun": self.data["lastRuns"].get(schedule["id"]),
                          "nextRun": iso(next_run(schedule, now))} for schedule in self.data["schedules"].values()]
            return {
                "passphraseSet": bool(self.data["passphrase"]),
                "workDir": self.data["workDir"],
                "tools": {"openssl": bool(self.tools.get("openssl")), "qemuImg": bool(self.tools.get("qemu-img")),
                          "zstd": bool(self.tools.get("zstd")), "ssh": bool(self.tools.get("ssh"))},
                "destinations": [self.public_destination(item) for item in self.data["destinations"].values()],
                "stacks": self.stacks().names() if self.stacks() else [],
                "schedules": sorted(schedules, key=lambda item: item["name"].lower()),
                "jobs": [job.describe() for job in self.jobs[-20:]][::-1],
                "history": self.data["history"][-MAX_HISTORY:][::-1],
                "alerts": self.public_alerts(),
            }

    def public_alerts(self):
        settings = self.data["alerts"]
        webhook, email = settings["webhook"], settings["email"]
        return {
            "webhook": webhook and {"format": webhook["format"], "host": urllib.parse.urlsplit(webhook["url"]).hostname,
                                    "signed": bool(webhook.get("secret"))},
            "email": email and {**{key: value for key, value in email.items() if key != "password"},
                                "passwordSet": bool(email["password"])},
            "manual": settings["manual"], "successes": settings["successes"], "last": self.data["lastAlert"],
        }

    # ---------- alerts

    def save_alerts(self, entry):
        if not isinstance(entry, dict):
            raise VmError("Send the alert settings.")
        with self.lock:
            existing = self.data["alerts"]
            clean = {"manual": entry.get("manual") is True, "successes": entry.get("successes") is True}
            made = None
            try:
                webhook = entry.get("webhook")
                if webhook:
                    if not isinstance(webhook, dict) or not isinstance(webhook.get("format"), str) \
                            or webhook["format"] not in alerts.FORMATS:
                        raise alerts.AlertError("Choose the webhook's format.")
                    # An empty URL keeps the one saved, which the UI never sees.
                    url = webhook.get("url") or (existing["webhook"] or {}).get("url")
                    clean["webhook"] = {"format": webhook["format"], "url": alerts.check_webhook(url)}
                    # Signing: a secret is made when it's turned on, or a new one asked for, and kept otherwise.
                    secret = (existing["webhook"] or {}).get("secret")
                    if webhook.get("signed") is True:
                        if not secret or webhook.get("newSecret") is True:
                            secret = made = secrets.token_hex(32)
                        clean["webhook"]["secret"] = secret
                else:
                    clean["webhook"] = None
                email = entry.get("email")
                clean["email"] = alerts.check_email(email, existing["email"]) if email else None
            except alerts.AlertError as error:
                raise VmError(str(error)) from error
            self.data["alerts"] = clean
            self.save()
        self.log("Backup alerts saved")
        # A new signing secret is shown this once, to set up the receiver with.
        return {"notes": [], "backups": self.state(), **({"signingSecret": made} if made else {})}

    def test_alerts(self):
        with self.lock:
            settings = deepcopy(self.data["alerts"])
        if not settings["webhook"] and not settings["email"]:
            raise VmError("Set up a webhook or email first.")
        results = self.alerts.send(settings, {"kind": "test", "host": os.uname().nodename}, retries=())
        failed = [f"{'Webhook' if channel == 'webhook' else 'Email'}: {error}" for channel, error in results.items() if error]
        if failed:
            raise VmError(" ".join(failed))
        sent = " and ".join("the webhook" if channel == "webhook" else "the email" for channel in results)
        return {"notes": [], "message": f"Sent a test alert to {sent}.", "backups": self.state()}

    def send_alert(self, items, channels):
        """Send the web UI's alerts (alerts.check_items) in one message, to the channels named, or every one set up.
        Returns {"results": {channel: None or the error}}: the UI tries a failed channel again later."""
        try:
            items = alerts.check_items(items)
        except alerts.AlertError as error:
            raise VmError(str(error)) from error
        if channels is not None and (not isinstance(channels, list) or not channels
                                     or not set(channels) <= {"webhook", "email"}):
            raise VmError("channels must be webhook, email, or both.")
        now = self.clock()
        with self.lock:
            settings = deepcopy(self.data["alerts"])
            self.sent = [moment for moment in getattr(self, "sent", []) if moment > now - 3600]
            if len(self.sent) >= MAX_ALERT_MESSAGES:
                raise VmError(f"More than {MAX_ALERT_MESSAGES} alert messages in an hour: the rest wait.")
            self.sent.append(now)
        chosen = {channel: settings[channel] for channel in ("webhook", "email")
                  if settings.get(channel) and (channels is None or channel in channels)}
        results = self.alerts.send(chosen, {"kind": "alerts", "host": os.uname().nodename, "items": items}, retries=())
        for channel, error in results.items():
            if error:
                self.log(f"Alert by {channel} failed: {error}")
        return {"results": results}

    def notify(self, job):
        """Send an alert about a finished backup, if the settings ask for one, without holding up the next job."""
        settings = deepcopy(self.data["alerts"])
        scheduled = bool(job.extra.get("schedule"))
        wanted = (job.state == "failed" and (scheduled or settings["manual"])) or \
                 (job.state == "done" and scheduled and settings["successes"])
        if not wanted or not (settings["webhook"] or settings["email"]):
            return None
        schedule = self.data["schedules"].get(job.extra.get("schedule") or "")
        label = f"{job.workload} {job.vm['name']}" if job.workload in ("stack", "volume") else job.vm["name"]
        event = {"kind": "failed" if job.state == "failed" else "done", "host": os.uname().nodename, "vm": label,
                 "destination": job.destination["name"], "schedule": schedule["name"] if schedule else None,
                 "error": job.error, "time": iso(job.finished or self.clock()), "name": job.name, "size": job.done}

        def send():
            results = self.alerts.send(settings, event)
            for channel, error in results.items():
                if error:
                    self.log(f"Backup alert by {channel} failed: {error}")
            with self.lock:
                self.data["lastAlert"] = {"at": iso(self.clock()), "kind": event["kind"], "vm": event["vm"],
                                          "results": results}
                self.save()

        thread = threading.Thread(target=send, daemon=True)
        thread.start()
        return thread

    def set_passphrase(self, passphrase, current):
        if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE or len(passphrase) > 1024:
            raise VmError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters: several words are easy to "
                          "remember and hard to guess.")
        with self.lock:
            if self.data["passphrase"] and not hmac.compare_digest(str(current or ""), self.data["passphrase"]):
                raise VmError("Enter the current passphrase to change it.")
            changed = bool(self.data["passphrase"])
            self.data["passphrase"] = passphrase
            for chain in self.data["chains"].values():
                chain["stale"] = "The backup passphrase changed, so this is a full backup."
            self.save()
        self.log("Backup passphrase " + ("changed" if changed else "set"))
        notes = ["Backups made before keep needing the old passphrase to restore."] if changed else []
        return {"notes": notes, "backups": self.state()}

    def set_work_dir(self, path):
        path = str(self.state_dir / "backup-work") if not path else check_directory(path, "the work directory")
        with self.lock:
            self.data["workDir"] = path
            self.save()
        return {"notes": [], "backups": self.state()}

    def destination_check(self, entry):
        if not isinstance(entry, dict):
            raise VmError("Send the destination's settings.")
        kind = entry.get("kind")
        if kind not in DESTINATION_KINDS:
            raise VmError("Choose a directory, SFTP, FTP, or S3-compatible storage.")
        existing = self.data["destinations"].get(entry["id"]) if isinstance(entry.get("id"), str) else None
        if entry.get("id") and (existing is None or existing["kind"] != kind):
            raise VmError("That destination doesn't exist any more. Reload the page.")
        clean = {"id": existing["id"] if existing else secrets.token_hex(16), "kind": kind,
                 "name": check_text(entry.get("name"), "a name for the destination"),
                 "limitMbps": check_limit(entry.get("limitMbps"))}
        try:
            if kind == "local":
                clean["path"] = check_directory(entry.get("path"))
            elif kind == "sftp":
                clean["host"] = destinations.check_host(entry.get("host"))
                clean["port"] = destinations.check_port(entry.get("port"), 22)
                if not isinstance(entry.get("user"), str) or not destinations.USER.fullmatch(entry["user"]):
                    raise VmError("Enter the user name on the server.")
                clean["user"] = entry["user"]
                clean["path"] = destinations.check_remote_dir(entry.get("path"))
                keys = entry.get("hostKeys")
                if not isinstance(keys, list) or not keys or len(keys) > 8 or not all(
                        isinstance(key, str) and re.fullmatch(r"(ssh-[a-z0-9-]+|ecdsa-sha2-nistp[0-9]+) [A-Za-z0-9+/=]{20,2048}", key)
                        for key in keys):
                    raise VmError("Check the server's key first, and confirm its fingerprint.")
                clean["hostKeys"] = keys
            elif kind == "ftp":
                clean["host"] = destinations.check_host(entry.get("host"))
                clean["port"] = destinations.check_port(entry.get("port"), 21)
                clean["user"] = check_text(entry.get("user"), "the user name", 128)
                clean["path"] = destinations.check_remote_dir(entry.get("path"))
                clean["tls"] = entry.get("tls") is not False
                clean["verify"] = entry.get("verify") is not False
                clean["password"] = entry.get("password") or (existing or {}).get("password")
                if not isinstance(clean["password"], str) or not clean["password"] or len(clean["password"]) > 256:
                    raise VmError("Enter the password.")
            else:
                clean["endpoint"] = destinations.check_endpoint(entry.get("endpoint"))
                clean["region"] = entry.get("region") or "us-east-1"
                clean["bucket"] = entry.get("bucket")
                clean["prefix"] = entry.get("prefix") or ""
                clean["accessKey"] = entry.get("accessKey")
                clean["addressing"] = entry.get("addressing") or "auto"
                clean["secretKey"] = entry.get("secretKey") or (existing or {}).get("secretKey")
                destinations.S3(clean["endpoint"], clean["region"], clean["bucket"], clean["prefix"],
                                clean["accessKey"], clean["secretKey"] or "", clean["addressing"])
        except DestinationError as error:
            raise VmError(str(error)) from error
        return clean

    def save_destination(self, entry):
        with self.lock:
            clean = self.destination_check(entry)
            if clean["id"] not in self.data["destinations"] and len(self.data["destinations"]) >= MAX_DESTINATIONS:
                raise VmError(f"KVM Edge keeps up to {MAX_DESTINATIONS} destinations.")
            if clean["kind"] == "sftp":
                self.ssh_key(clean["id"])
                where = clean["host"] if clean["port"] == 22 else f"[{clean['host']}]:{clean['port']}"
                (self.keys / f"{clean['id']}.known").write_text("".join(f"{where} {key}\n" for key in clean["hostKeys"]))
            self.data["destinations"][clean["id"]] = clean
            self.save()
        self.log(f"Backup destination {clean['name']} ({clean['kind']}) saved")
        return {"id": clean["id"], "notes": [], "backups": self.state()}

    def ssh_key(self, destination_id):
        """The destination's own SSH key, made once."""
        self.keys.mkdir(mode=0o700, parents=True, exist_ok=True)
        private = self.keys / destination_id
        if not private.exists():
            result = self.run([self.tools.get("ssh-keygen") or "ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                               "-C", f"kvm-edge-backup@{os.uname().nodename}", "-f", str(private)],
                              capture_output=True, text=True)
            if result.returncode != 0:
                raise VmError(f"Couldn't make an SSH key: {result.stderr.strip() or 'ssh-keygen failed'}.")
        return private

    def remove_destination(self, destination_id):
        with self.lock:
            destination = self.destination(destination_id)
            using = [item["name"] for item in self.data["schedules"].values() if item["destination"] == destination_id]
            if using:
                raise VmError(f"Schedule {', '.join(using)} backs up to {destination['name']}. Change or remove it first.")
            if any(job.destination["id"] == destination_id and job.state in ("queued", "running") for job in self.jobs):
                raise VmError(f"A backup to {destination['name']} is running. Wait for it, or cancel it.")
            del self.data["destinations"][destination_id]
            self.save()
            for suffix in ("", ".pub", ".known"):
                (self.keys / f"{destination_id}{suffix}").unlink(missing_ok=True)
        self.log(f"Backup destination {destination['name']} removed; its backups were kept")
        return {"notes": [f"Backups already in {destination['name']} are still there."], "backups": self.state()}

    def destination(self, destination_id):
        if not isinstance(destination_id, str) or destination_id not in self.data["destinations"]:
            raise VmError("That destination doesn't exist any more. Reload the page.")
        return self.data["destinations"][destination_id]

    def open_destination(self, destination):
        kind = destination["kind"]
        if kind == "local":
            return destinations.Directory(destination["path"])
        if kind == "sftp":
            if not self.tools.get("ssh"):
                raise VmError("This host has no ssh client. Install it (apt install openssh-client).")
            return destinations.Sftp(destination["host"], destination["port"], destination["user"], destination["path"],
                                     self.keys / destination["id"], self.keys / f"{destination['id']}.known",
                                     popen=self.popen)
        if kind == "ftp":
            return destinations.Ftp(destination["host"], destination["port"], destination["user"],
                                    destination["password"], destination["path"], destination["tls"],
                                    destination["verify"])
        return destinations.S3(destination["endpoint"], destination["region"], destination["bucket"],
                               destination["prefix"], destination["accessKey"], destination["secretKey"],
                               destination["addressing"])

    def test_destination(self, destination_id):
        destination = self.destination(destination_id)
        target = self.open_destination(destination)
        name = f"kvm-edge-test-{secrets.token_hex(4)}.tmp"
        data = secrets.token_bytes(64)
        try:
            target.put_bytes(name, data)
            if name not in target.list():
                raise VmError(f"Wrote a test file to {destination['name']}, but it isn't listed there.")
            stream = target.get(name)
            try:
                back = destinations.read_full(stream, 1024)
            finally:
                stream.close()
            target.delete(name)
            if back != data:
                raise VmError(f"A test file written to {destination['name']} read back differently.")
        except DestinationError as error:
            raise VmError(str(error)) from error
        finally:
            target.close()
        return {"notes": [f"{destination['name']} works: KVM Edge wrote, listed, read and deleted a test file."],
                "backups": self.state()}

    def host_keys(self, host, port):
        try:
            return {"keys": destinations.scan_host_keys(host, port, run=self.run), "notes": []}
        except DestinationError as error:
            raise VmError(str(error)) from error

    def save_schedule(self, entry):
        if not isinstance(entry, dict):
            raise VmError("Send the schedule's settings.")
        with self.lock:
            existing = self.data["schedules"].get(entry["id"]) if isinstance(entry.get("id"), str) else None
            if entry.get("id") and existing is None:
                raise VmError("That schedule doesn't exist any more. Reload the page.")
            if existing is None and len(self.data["schedules"]) >= MAX_SCHEDULES:
                raise VmError(f"KVM Edge keeps up to {MAX_SCHEDULES} schedules.")
            clean = {"id": existing["id"] if existing else secrets.token_hex(16),
                     "name": check_text(entry.get("name"), "a name for the schedule"),
                     "destination": self.destination(entry.get("destination"))["id"],
                     "all": entry.get("all") is True,
                     "vms": [],
                     "allStacks": entry.get("allStacks") is True,
                     "stacks": [],
                     "frequency": entry.get("frequency"),
                     "weekday": entry.get("weekday") if entry.get("frequency") == "weekly" else 0,
                     "time": entry.get("time"),
                     "keep": entry.get("keep"),
                     "fullEvery": entry.get("fullEvery", 1),
                     "created": existing["created"] if existing else iso(self.clock())}
            if not clean["all"]:
                chosen = entry.get("vms", [])
                if not isinstance(chosen, list) or len(chosen) > 256 or not all(
                        isinstance(item, str) and UUID.fullmatch(item) for item in chosen):
                    raise VmError("Choose the VMs to back up, or all of them.")
                clean["vms"] = sorted(set(chosen))
            if not clean["allStacks"]:
                chosen = entry.get("stacks", [])
                if not isinstance(chosen, list) or len(chosen) > 256 or not all(
                        isinstance(item, str) and stackbackups.NAME.fullmatch(item) for item in chosen):
                    raise VmError("Choose the stacks to back up by their names, or all of them.")
                clean["stacks"] = sorted(set(chosen))
            if not (clean["all"] or clean["vms"] or clean["allStacks"] or clean["stacks"]):
                raise VmError("Choose the VMs or stacks to back up, or all of either.")
            if clean["frequency"] not in ("daily", "weekly"):
                raise VmError("Choose daily or weekly.")
            if type(clean["weekday"]) is not int or not 0 <= clean["weekday"] <= 6:
                raise VmError("Choose a day of the week.")
            if not isinstance(clean["time"], str) or not TIME.fullmatch(clean["time"]):
                raise VmError("Enter a time of day, such as 03:30.")
            if type(clean["keep"]) is not int or not 1 <= clean["keep"] <= MAX_KEEP:
                raise VmError(f"Keep between 1 and {MAX_KEEP} backups of each VM.")
            if type(clean["fullEvery"]) is not int or not 1 <= clean["fullEvery"] <= MAX_FULL_EVERY:
                raise VmError(f"Make a full backup every 1 to {MAX_FULL_EVERY} backups.")
            if not self.data["passphrase"]:
                raise VmError("Set the backup passphrase first: scheduled backups use it.")
            if existing is None:
                # The schedule starts from now, rather than running at once for a time already passed today.
                self.data["lastRuns"][clean["id"]] = iso(self.clock())
            self.data["schedules"][clean["id"]] = clean
            self.save()
        self.log(f"Backup schedule {clean['name']} saved")
        return {"id": clean["id"], "notes": [], "backups": self.state()}

    def remove_schedule(self, schedule_id):
        with self.lock:
            if not isinstance(schedule_id, str) or schedule_id not in self.data["schedules"]:
                raise VmError("That schedule doesn't exist any more. Reload the page.")
            schedule = self.data["schedules"].pop(schedule_id)
            self.data["lastRuns"].pop(schedule_id, None)
            chains = {key: self.data["chains"].pop(key) for key in list(self.data["chains"]) if key.startswith(schedule_id + ":")}
            self.save()
        for key, chain in chains.items():  # Stop the VMs tracking changes for it.
            self.machines.virsh("checkpoint-delete", key.split(":", 1)[1], chain["checkpoint"])
        return {"notes": [f"Backups {schedule['name']} made are kept until you delete them."], "backups": self.state()}

    # ---------- running jobs

    def enqueue(self, job, action, busy=None):
        with self.lock:
            job.action = action
            job.canceller = lambda task: self.cancel(task.id)
            self.tasks.add(job, error=VmError, busy=busy)
            self.jobs.append(job)
            self.jobs = [item for item in self.jobs if item.state in ("queued", "running")] + \
                [item for item in self.jobs if item.state not in ("queued", "running")][-30:]
            self.queue.append(job)
        self.wake.set()
        return job

    def worker(self):
        while not self.stopping.is_set():
            self.wake.wait(5)
            self.wake.clear()
            while True:
                with self.lock:
                    job = self.queue.pop(0) if self.queue else None
                if job is None:
                    break
                self.execute(job)

    def execute(self, job):
        if job.cancelled.is_set():
            job.finished = self.clock()
            self.tasks.finish(job, "cancelled")
            return
        self.tasks.start(job, self.clock())
        state, error = "failed", "It stopped unexpectedly."
        try:
            job.action(job)
            state, error, job.phase = "done", None, "Done"
        except (VmError, DestinationError, OSError, subprocess.SubprocessError, tarfile.TarError, ET.ParseError) as failure:
            cancelled = job.cancelled.is_set()
            state, error = ("cancelled", "Cancelled.") if cancelled else ("failed", str(failure))
            job.phase = "Cancelled" if cancelled else "Failed"
            self.log(f"Backup job {job.id} ({job.kind} of {job.vm['name']}) {state}: {error}")
        finally:
            job.state, job.error, job.finished = state, error, self.clock()
            self.add_history(job.describe(), job.done)
            self.tasks.finish(job, state, error)
            if job.kind == "backup":
                self.notify(job)

    def add_history(self, entry, size):
        with self.lock:
            entry.pop("done", None)
            entry["size"] = size
            self.data["history"] = (self.data["history"] + [entry])[-MAX_HISTORY:]
            self.save()

    def recover(self, record):
        """After a restart: stop libvirt's copy of a running VM, remove the work directory, and what a
        restore had begun writing, and list the backup or restore in the history."""
        info, vm = record.get("recovery") or {}, record.get("resource") or {}
        uuid, notes = vm.get("id"), []
        if isinstance(uuid, str) and UUID.fullmatch(uuid):
            if info.get("live") and self.job_info(self.machines.virsh("domjobinfo", uuid).stdout).get("operation") == "Backup":
                self.machines.virsh("domjobabort", uuid)
                notes.append("libvirt's copy of its disks was stopped.")
            checkpoint = info.get("checkpoint")
            with self.lock:
                kept = {chain.get("checkpoint") for chain in self.data["chains"].values()}
            if checkpoint and checkpoint not in kept:
                self.machines.virsh("checkpoint-delete", uuid, checkpoint)  # It marks changes no backup holds.
        work = Path(info["work"]) if isinstance(info.get("work"), str) else None
        if work and work.name == record.get("id") and work.is_dir() and not work.is_symlink():
            shutil.rmtree(work, ignore_errors=True)
        removed = []
        for path in info.get("written") or []:
            if isinstance(path, str) and os.path.isfile(path) and not os.path.islink(path) and not self.storage.users(path, "", ""):
                os.unlink(path)
                removed.append(path)
        if removed:
            notes.append(f"The disk files it had begun writing were removed: {', '.join(removed)}.")
        if info.get("swapping"):
            notes.append(f"It had begun replacing {vm.get('name')}'s disks: check them before starting it.")
        stopped = [item for item in info.get("stopped") or [] if isinstance(item, str) and re.fullmatch(r"[0-9a-f]{12,64}", item)]
        if stopped and self.docker():
            failed = []
            for container in stopped:
                try:
                    self.docker().request("POST", f"/containers/{container}/start", timeout=60)
                except DockerError:
                    failed.append(container[:12])
            notes.append("The stack's containers it had stopped were started again." if not failed else
                         f"It had stopped the stack's containers; {', '.join(failed)} couldn't be started again: "
                         "start the stack.")
        for made in info.get("createdVolumes") or []:
            if isinstance(made, str) and volumedata.VOLUME.fullmatch(made) and self.docker():
                try:
                    self.docker().request("DELETE", f"/volumes/{made}")
                except DockerError:
                    notes.append(f"Volume {made} couldn't be deleted: delete it.")
        stack = info.get("createdStack")
        if isinstance(stack, str) and stackbackups.NAME.fullmatch(stack) and self.stacks():
            if (self.stacks().directory / stack).is_dir():
                try:  # A rehearsal's may be running.
                    self.stacks().compose_now(stack, "down", "--volumes", "--remove-orphans")
                except DockerError:
                    pass
            shutil.rmtree(self.stacks().directory / stack, ignore_errors=True)
            notes.append(f"The stack {stack} it had begun restoring, and its volumes, were deleted.")
        replacing = info.get("replacing")
        if isinstance(replacing, dict) and isinstance(replacing.get("stack"), str) and self.stacks() and self.docker() \
                and stackbackups.NAME.fullmatch(replacing["stack"]):
            notes.append(f"It had begun replacing stack {replacing['stack']} with its backup.")
            stackrestore.undo_replace(self, replacing, notes)
        made = info.get("createdVolume")
        if isinstance(made, str) and volumedata.VOLUME.fullmatch(made) and self.docker():
            try:
                self.docker().request("DELETE", f"/volumes/{made}")
                notes.append(f"The volume {made} it had begun restoring into was deleted.")
            except DockerError as error:
                notes.append(f"The volume {made} it had begun restoring into couldn't be deleted ({error}): delete it.")
        if record.get("kind") == "backup":
            notes.append("Its schedule runs it again next time." if info.get("schedule") else "Start it again.")
        else:
            notes.append("Start the restore again.")
        error = f"KVM Edge's agent stopped while it was {'waiting' if record.get('state') == 'queued' else 'running'}."
        job = Job(record.get("kind") if record.get("kind") in ("backup", "restore", "verify", "rehearse") else "backup",
                  {"name": vm.get("name") or info.get("vm") or "?", "uuid": uuid},
                  {"name": info.get("destination") or "?", "id": info.get("destinationId")}, schedule=info.get("schedule"),
                  workload=info.get("workload") if info.get("workload") in ("stack", "volume") else None,
                  backup=vm.get("name") if record.get("kind") == "verify" else None)
        job.id, job.state, job.phase, job.error, job.notes = record.get("id") or job.id, "interrupted", "Interrupted", error, notes
        job.finished = self.clock()
        self.add_history(job.describe(), 0)
        if job.kind == "backup":
            job.state = "failed"  # For the alert, which says a scheduled backup didn't happen.
            self.notify(job)
        return " ".join(notes)

    def cancel(self, job_id):
        with self.lock:
            job = next((item for item in self.jobs if item.id == job_id), None)
            if job is None or job.state not in ("queued", "running"):
                raise VmError("That backup isn't running.")
            job.cancelled.set()
            if job in self.queue:
                self.queue.remove(job)
                job.phase, job.finished = "Cancelled", self.clock()
                self.tasks.finish(job, "cancelled")
        for process in list(job.processes):
            if process.poll() is None:
                process.terminate()
        if job.extra.get("live"):
            self.machines.virsh("domjobabort", job.vm["uuid"])
        return {"notes": [], "backups": self.state()}

    def run_now(self, uuid_list, destination_id):
        if not self.data["passphrase"]:
            raise VmError("Set the backup passphrase first.")
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are encrypted with. Install it (apt install openssl).")
        destination = self.destination(destination_id)
        if not isinstance(uuid_list, list) or not uuid_list or len(uuid_list) > 256:
            raise VmError("Choose the VMs to back up.")
        vms = [self.machines.find(item) for item in dict.fromkeys(uuid_list)]
        refused = []
        for vm in vms:
            try:
                self.enqueue(Job("backup", vm, destination), lambda job: self.backup(job),
                             busy=f"{vm['name']} is being restored, so it can't be backed up now.")
            except VmError as error:
                refused.append(str(error))
        if refused and len(refused) == len(vms):
            raise VmError(" ".join(refused))
        return {"notes": refused, "backups": self.state()}

    def run_stacks(self, names, destination_id):
        """Back up stacks' files and the images they run, now."""
        if not self.data["passphrase"]:
            raise VmError("Set the backup passphrase first.")
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are encrypted with. Install it (apt install openssl).")
        destination = self.destination(destination_id)
        stacks = self.stacks()
        known = stacks.names() if stacks else []
        if not isinstance(names, list) or not names or len(names) > 256 or not all(isinstance(item, str) for item in names):
            raise VmError("Choose the stacks to back up.")
        missing = [item for item in names if item not in known]
        if missing:
            raise VmError(f"KVM Edge has no stack named {missing[0]}.")
        refused = []
        for name in dict.fromkeys(names):
            try:
                self.enqueue_stack(name, destination)
            except VmError as error:
                refused.append(str(error))
        if refused and len(refused) == len(set(names)):
            raise VmError(" ".join(refused))
        return {"notes": refused, "backups": self.state()}

    def enqueue_stack(self, name, destination, **extra):
        return self.enqueue(Job("backup", {"name": name}, destination, workload="stack", **extra),
                            lambda job: self.backup_stack(job),
                            busy=f"Stack {name} is busy with another job, so it can't be backed up now. "
                                 "Try again when it's done.")

    def run_volumes(self, names, destination_id):
        """Back up Docker volumes' files now."""
        if not self.data["passphrase"]:
            raise VmError("Set the backup passphrase first.")
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are encrypted with. Install it (apt install openssl).")
        destination = self.destination(destination_id)
        if not isinstance(names, list) or not names or len(names) > 64 or not all(
                isinstance(item, str) and volumedata.VOLUME.fullmatch(item) for item in names):
            raise VmError("Choose the volumes to back up.")
        for name in dict.fromkeys(names):
            self.volume_root(name)  # Refuse what can't be backed up now, rather than in the job.
        for name in dict.fromkeys(names):
            self.enqueue(Job("backup", {"name": name}, destination, workload="volume"), lambda job: self.backup_volume(job),
                         busy=f"Volume {name} is being restored, so it can't be backed up now.")
        return {"notes": [], "backups": self.state()}

    def volume_root(self, name):
        docker = self.docker()
        if docker is None:
            raise VmError("Docker isn't available on this host.")
        try:
            return volumedata.mountpoint(docker, name)
        except DockerError as error:
            raise VmError(f"Couldn't read volume {name}: {error}") from error

    def volume_users(self, name):
        """The containers that mount a volume, and whether they run."""
        try:
            found = self.docker().request("GET", "/containers/json", {"all": "1", "filters": json.dumps({"volume": [name]})})
        except DockerError:
            return []
        return [{"container": (item.get("Names") or ["?"])[0].lstrip("/"), "running": item.get("State") == "running"}
                for item in found or []]

    def volume_record(self, name, found, users):
        running = [user["container"] for user in users if user["running"]]
        return {"name": name, "driver": found.get("Driver"), "labels": found.get("Labels") or {},
                "usedBy": [user["container"] for user in users],
                # Copied while a container ran, files can be from different moments: never a consistent copy of a database.
                "consistency": "live" if running else "stopped", "runningDuringCopy": running}

    def add_volumes(self, job, tar, volumes):
        """Each volume's files into the archive; returns their records, with what was found."""
        done = []
        for record, root in volumes:
            job.phase = f"Copying volume {record['name']}"
            summary, notes = volumedata.add_volume(tar, record["name"], root, cancelled=job.cancelled.is_set)
            job.notes += notes
            done.append({**record, **summary})
        return done

    def scheduler(self):
        while not self.stopping.wait(30):
            try:
                self.due()
            except (VmError, OSError) as error:
                self.log(f"Backup scheduler: {error}")

    def due(self):
        """Queue the backups any schedule asks for now, once, also after the host was off at that time.
        During maintenance they wait, and run when it's over, as after the host was off."""
        if self.tasks.paused():
            return
        now = self.clock()
        with self.lock:
            for schedule in list(self.data["schedules"].values()):
                moment = most_recent(schedule, now)
                last = self.data["lastRuns"].get(schedule["id"])
                if last and datetime.fromisoformat(last.replace("Z", "+00:00")).timestamp() >= moment:
                    continue
                self.data["lastRuns"][schedule["id"]] = iso(now)
                self.save()
                destination = self.data["destinations"].get(schedule["destination"])
                if destination is None:
                    continue
                listing = [line.strip() for line in self.machines.virsh("list", "--all", "--uuid").stdout.splitlines()
                           if line.strip()]
                chosen = listing if schedule["all"] else [item for item in schedule["vms"] if item in listing]
                by = {"kind": "schedule", "name": schedule["name"], "via": None, "address": None, "session": None}
                for vm_uuid in chosen:
                    try:
                        vm = self.machines.find(vm_uuid)
                    except VmError:
                        continue
                    try:
                        with self.tasks.acting(by):
                            self.enqueue(Job("backup", vm, destination, schedule=schedule["id"], keep=schedule["keep"],
                                             fullEvery=schedule.get("fullEvery", 1)),
                                         lambda job: self.backup(job),
                                         busy=f"{vm['name']} is being restored, so it can't be backed up now.")
                    except VmError as error:
                        self.log(f"Backup schedule {schedule['name']}: {error}")
                stacks = self.stacks()
                known = stacks.names() if stacks else []
                chosen = known if schedule.get("allStacks") else [item for item in schedule.get("stacks", []) if item in known]
                for name in chosen:
                    try:
                        with self.tasks.acting(by):
                            self.enqueue_stack(name, destination, schedule=schedule["id"], keep=schedule["keep"])
                    except VmError as error:
                        self.log(f"Backup schedule {schedule['name']}: {error}")

    def stop(self):
        self.stopping.set()
        self.wake.set()

    # ---------- making a backup

    def disks(self, vm_uuid, xml):
        """The VM's disks to back up, those with nothing behind them, and the host's own disks given to it,
        which are left out: a restore would write over a physical disk."""
        parsed = parse_domain(xml)
        if parsed is None:
            raise VmError("libvirt returned a definition KVM Edge can't read.")
        found, skipped, hosts = [], [], []
        for disk in parsed["disks"]:
            if disk["device"] != "disk" or not disk["target"] or not DISK_TARGET.fullmatch(disk["target"]):
                continue
            source = disk["source"]
            path = source.get("path")
            if source.get("kind") == "volume" and source.get("pool") and source.get("volume"):
                result = self.machines.virsh("vol-path", "--pool", source["pool"], source["volume"])
                path = result.stdout.strip() if result.returncode == 0 else None
            if path and path.startswith("/dev/") and self.machines.virsh("vol-pool", path).returncode != 0:
                hosts.append(disk["target"])  # One of the host's own disks, given to the VM.
            elif path and path.startswith("/"):
                found.append({"target": disk["target"], "path": path, "format": disk["format"] or "raw"})
            else:
                skipped.append(disk["target"])
        return found, skipped, hosts

    def work_dir(self, job):
        base = Path(self.data["workDir"])
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = base / job.id
        work.mkdir(mode=0o700)
        self.tasks.remember(job, work=str(work))
        return work

    @staticmethod
    def size_on_disk(path):
        try:
            info = os.stat(path)
            if info.st_blocks:
                return info.st_blocks * 512
            with open(path, "rb") as device:
                return device.seek(0, os.SEEK_END)
        except OSError:
            return 0

    def backup(self, job):
        vm_uuid = job.vm["uuid"]
        vm = self.machines.find(vm_uuid)
        job.vm = vm
        passphrase = self.data["passphrase"]
        if not passphrase:
            raise VmError("Set the backup passphrase first.")
        xml = self.machines.must("Couldn't read the VM", "dumpxml", "--inactive", vm_uuid)
        running = vm["state"] not in INACTIVE
        disks, skipped, hosts = self.disks(vm_uuid, self.machines.must("Couldn't read the VM", "dumpxml", vm_uuid)
                                           if running else xml)
        if skipped:
            job.notes.append(f"Disks {', '.join(skipped)} aren't files or devices on this host, so they're not in the backup.")
        if hosts:
            job.notes.append(f"Disks {', '.join(hosts)} are the host's own disks, given to the VM, so they're not in the "
                             "backup: back up what's on them from inside the guest.")
        need = sum(self.size_on_disk(disk["path"]) for disk in disks)
        job.total = need
        plan = self.chain_plan(job, vm, disks, running)
        work = self.work_dir(job)
        try:
            free = shutil.disk_usage(work).free
            if free < need * 1.05 + 256 * 1024 ** 2:
                raise VmError(f"The work directory {self.data['workDir']} has {free / 1024 ** 3:.1f} GiB free, and "
                              f"{vm['name']}'s disks need about {need / 1024 ** 3:.1f} GiB. Choose a work directory on "
                              "a larger disk in the backup settings.")
            if running:
                consistency = self.copy_running(job, vm, disks, work, plan)
            else:
                consistency = "shut off"
                self.copy_stopped(job, disks, work)
            if job.cancelled.is_set():
                raise VmError("Cancelled.")
            self.upload(job, vm, xml, disks, work, consistency, passphrase, plan)
        except BaseException:
            if plan and plan.get("started"):  # The checkpoint marks changes no backup holds: the next starts before it.
                self.machines.virsh("checkpoint-delete", vm["uuid"], plan["checkpoint"])
            raise
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if plan:
            self.chain_advance(job, vm, plan)
        if job.extra.get("schedule"):
            self.prune(job)

    def backup_volume(self, job):
        """A Docker volume's files, with their owners and modes, as one encrypted file (see volumedata)."""
        passphrase = self.data["passphrase"]
        if not passphrase:
            raise VmError("Set the backup passphrase first.")
        name = job.vm["name"]
        root, found = self.volume_root(name)
        record = self.volume_record(name, found, self.volume_users(name))
        if record["runningDuringCopy"]:
            job.notes.append(f"{', '.join(record['runningDuringCopy'])} kept running while volume {name} was copied, so "
                             "its files may be from different moments: not a consistent copy of a database.")
        job.total = volumedata.scan(root)[0]
        now = self.clock()
        manifest = {"format": VOLUME_FORMAT, "type": "volume", "version": 1, "created": iso(now),
                    "host": os.uname().nodename, "volumes": [record]}
        backup = volume_backup_name(name, stamp(now), "manual")
        done = []

        def write(archive):
            with tarfile.open(fileobj=archive, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                self.add_member(tar, "manifest.json", json.dumps(manifest, indent=2).encode(), now)
                done.extend(self.add_volumes(job, tar, [(record, root)]))

        self.send(job, backup, write, passphrase, lambda: {
            "format": VOLUME_FORMAT, "type": "volume", "version": 1, "name": backup, "created": manifest["created"],
            "host": manifest["host"], "consistency": record["consistency"], "volumes": done, "schedule": None})
        self.log(f"Backed up volume {name} to {job.destination['name']} as {backup} ({job.done} bytes)")

    def add_member(self, tar, member, data, when):
        info = tarfile.TarInfo(member)
        info.size, info.mode, info.mtime = len(data), 0o600, int(when)
        tar.addfile(info, _bytes_io(data))

    def backup_stack(self, job):
        """A stack's files, settings, the images it runs, its volumes and chosen bind mounts, as one encrypted file
        (see stackbackups). Database dumps run first; with stop, its containers are stopped while its data is
        copied, and always started again."""
        passphrase = self.data["passphrase"]
        if not passphrase:
            raise VmError("Set the backup passphrase first.")
        stacks, name = self.stacks(), job.vm["name"]
        if stacks is None or name not in stacks.names():
            raise VmError(f"KVM Edge has no stack named {name} any more.")
        job.phase = "Reading the stack"
        try:
            manifest, members, notes = stackbackups.collect(stacks, self.docker(), name)
        except Exception as error:  # A DockerError or OSError reading its files.
            raise VmError(f"Couldn't read stack {name}: {error}") from error
        job.notes += notes
        chosen = stacks.backup_settings(name)
        backup = None
        work = self.work_dir(job) if chosen["images"] or chosen["dumps"] else None
        try:
            dumped = self.run_dumps(job, name, chosen["dumps"], work) if chosen["dumps"] else []
            saved = self.save_images(job, manifest["images"], work) if chosen["images"] else None
            stopped = self.stop_stack(job, stacks, name) if chosen["stop"] else []
            try:
                backup = self.send_stack(job, name, manifest, members, dumped, saved, work, passphrase, bool(stopped))
            finally:
                if stopped:
                    self.start_again(job, stopped)
        finally:
            if work:
                shutil.rmtree(work, ignore_errors=True)
        self.log(f"Backed up stack {name} to {job.destination['name']} as {backup} ({job.done} bytes)")
        if job.extra.get("schedule"):
            self.prune(job)

    def send_stack(self, job, name, manifest, members, dumped, saved, work, passphrase, stopped):
        stacks = self.stacks()
        volumes = self.stack_volumes(job, name)
        binds = self.stack_binds(job, stacks, name, stacks.backup_settings(name)["binds"])
        now = self.clock()
        manifest.update({"created": iso(now), "host": os.uname().nodename,
                         "volumes": [record for record, _ in volumes], "binds": [record for record, _ in binds],
                         "dumps": dumped, "stoppedDuringCopy": stopped})
        if volumes or binds:
            live = any(record["runningDuringCopy"] for record, _ in volumes + binds)
            manifest["consistency"] = "live" if live else "stopped"
        job.total = sum(len(data) for data in members.values()) + sum(volumedata.scan(root)[0] for _, root in volumes + binds) \
            + sum(item["bytes"] for item in dumped) + (saved["bytes"] if saved else 0)
        backup = stack_backup_name(name, stamp(now), job.extra["schedule"][:8] if job.extra.get("schedule") else "manual")
        done, kept = [], []

        def write(archive):
            with tarfile.open(fileobj=archive, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for member, data in [("manifest.json", json.dumps(manifest, indent=2).encode()), *sorted(members.items())]:
                    self.add_member(tar, member, data, now)
                for item in dumped:
                    if item.get("member"):
                        tar.add(work / item["member"], arcname=item["member"], recursive=False)
                done.extend(self.add_volumes(job, tar, volumes))
                for number, (record, root) in enumerate(binds):
                    job.phase = f"Copying {record['source']}"
                    summary, found = volumedata.add_tree(tar, f"binds/{number}", root, record["source"],
                                                         cancelled=job.cancelled.is_set)
                    job.notes += found
                    kept.append({**record, **summary, "member": f"binds/{number}"})
                if saved:
                    job.phase = "Adding the images"
                    tar.add(work / "images.tar", arcname="images/images.tar", recursive=False)

        self.send(job, backup, write, passphrase, lambda: {
            **{key: manifest[key] for key in ("format", "type", "version", "stack", "created", "consistency", "files",
                                              "profiles", "revision", "source", "images", "host", "revisions", "dumps",
                                              "stoppedDuringCopy")},
            "volumes": done, "binds": kept, "imageArchive": saved and {key: saved[key] for key in ("images", "bytes")},
            "name": backup, "schedule": job.extra.get("schedule")})
        return backup

    def stack_containers(self, name, running=True):
        query = {"filters": json.dumps({"label": [f"com.docker.compose.project={name}"],
                                        **({"status": ["running"]} if running else {})})}
        return self.docker().request("GET", "/containers/json", query) or []

    def run_dumps(self, job, name, chosen, work):
        """Each chosen service's database dump, made in its running container, into the work directory."""
        found = {}
        try:
            for container in self.stack_containers(name):
                found.setdefault((container.get("Labels") or {}).get("com.docker.compose.service"), container["Id"])
        except DockerError as error:
            raise VmError(f"Couldn't find the stack's containers to dump their databases: {error}") from error
        done = []
        (work / "dumps").mkdir(exist_ok=True)
        for item in chosen:
            profile = dumps.PROFILES[item["profile"]]
            container = found.get(item["service"])
            if container is None:
                raise VmError(f"{item['service']} isn't running, so its database can't be dumped. Start it, or stop "
                              "dumping it in the stack's backup settings.")
            job.phase = f"Dumping {item['service']}'s database"
            member = f"dumps/{item['service']}.{profile['extension']}" if profile["extension"] else None
            try:
                with open(work / member, "wb") if member else open(os.devnull, "wb") as target:
                    code, errors, size = self.docker().run_to_file(container, profile["argv"], target)
            except DockerError as error:
                raise VmError(f"Couldn't dump {item['service']}'s database: {error}") from error
            if code != 0:
                raise VmError(f"Dumping {item['service']}'s database failed (exit {code}): {errors[-500:] or 'no message'}. "
                              "Nothing was backed up.")
            done.append({"service": item["service"], "profile": item["profile"], "label": profile["label"],
                         "member": member, "bytes": size if member else 0})
        return done

    def stop_stack(self, job, stacks, name):
        """Stop the stack's running containers, last-started first; returns them in the order to start them again."""
        try:
            running = self.stack_containers(name)
            levels = stacks.inspect(name)["levels"]
        except DockerError as error:
            raise VmError(f"Couldn't read the stack to stop it: {error}") from error
        step = {service: index for index, names in enumerate(levels) for service in names}
        order = sorted(({"id": item["Id"], "service": (item.get("Labels") or {}).get("com.docker.compose.service"),
                         "name": (item.get("Names") or ["?"])[0].lstrip("/")} for item in running),
                       key=lambda item: (step.get(item["service"], len(levels)), item["name"]))
        if not order:
            return []
        self.tasks.remember(job, stopped=[item["id"] for item in order])  # Started again after a restart, too.
        job.phase = "Stopping the stack"
        for item in reversed(order):
            try:
                self.docker().request("POST", f"/containers/{item['id']}/stop", {"t": "60"}, timeout=90)
            except DockerError as error:
                self.start_again(job, order)
                raise VmError(f"Couldn't stop {item['name']}: {error}. The stack was started again; nothing was backed up.") \
                    from error
        job.notes.append(f"{', '.join(item['name'] for item in order)} {'was' if len(order) == 1 else 'were'} stopped while "
                         "the data was copied, and started again.")
        return order

    def start_again(self, job, order):
        """Start what stop_stack stopped, in dependency order; a failure is said, and doesn't stop the rest."""
        job.phase = "Starting the stack again"
        for item in order:
            try:
                self.docker().request("POST", f"/containers/{item['id']}/start", timeout=60)
            except DockerError as error:
                job.notes.append(f"Couldn't start {item['name']} again: {error}. Start the stack.")
        self.tasks.remember(job, stopped=[])

    def stack_binds(self, job, stacks, name, chosen):
        """[(record, path)] for the bind mounts chosen to go in a stack's backups, checked again now."""
        if not chosen:
            return []
        try:
            candidates = {item["source"]: item for item in stacks.bind_candidates(name, stacks.inspect(name)["services"])}
        except DockerError as error:
            job.notes.append(f"Compose couldn't read the stack ({error}), so its bind mounts aren't in the backup.")
            return []
        running = []
        try:
            running = [(item.get("Names") or ["?"])[0].lstrip("/") for item in self.docker().request(
                "GET", "/containers/json", {"filters": json.dumps({"label": [f"com.docker.compose.project={name}"],
                                                                   "status": ["running"]})}) or []]
        except (DockerError, AttributeError):
            pass
        found = []
        for source in chosen:
            item = candidates.get(source)
            problem = "it isn't one of its bind mounts any more" if item is None else item["problem"]
            if problem:
                job.notes.append(f"{source} isn't in the backup: {problem}.")
                continue
            found.append(({"source": source, "services": item["services"], "consistency": "live" if running else "stopped",
                           "runningDuringCopy": running}, os.path.realpath(source)))
        if found and running:
            job.notes.append(f"{', '.join(running)} kept running while its bind mounts were copied, so their files may be "
                             "from different moments.")
        return found

    def save_images(self, job, images, work):
        """`docker save` of the images a stack's containers run, into the work directory; None if there are none."""
        names = sorted({item["image"] for item in images if item.get("image")})
        if not names:
            job.notes.append("No containers were running from it, so there were no images to save.")
            return None
        docker = self.docker()
        need = 0
        for image in {item["imageId"] for item in images if item.get("imageId")}:
            try:
                need += (docker.request("GET", f"/images/{image}/json") or {}).get("Size") or 0
            except DockerError:
                pass
        free = shutil.disk_usage(work).free
        if free < need * 1.05 + 256 * 1024 ** 2:
            raise VmError(f"The work directory {self.data['workDir']} has {free / 1024 ** 3:.1f} GiB free, and the stack's "
                          f"images need about {need / 1024 ** 3:.1f} GiB. Choose a work directory on a larger disk, or don't "
                          "save the images.")
        job.phase = "Saving the images"
        try:
            with open(work / "images.tar", "wb") as target:
                size = docker.download("/images/get", {"names": names}, target)
        except DockerError as error:
            raise VmError(f"Couldn't save the images: {error}") from error
        return {"images": names, "bytes": size}

    def stack_volumes(self, job, name):
        """[(record, directory)] for a stack's named volumes that can be backed up here; notes for the others."""
        docker = self.docker()
        if docker is None:
            return []
        try:
            found = docker.request("GET", "/volumes", {"filters": json.dumps({"label": [f"com.docker.compose.project={name}"]})})
        except DockerError as error:
            job.notes.append(f"Docker didn't answer ({error}), so the stack's volumes aren't in the backup.")
            return []
        volumes = []
        for item in sorted((found or {}).get("Volumes") or [], key=lambda item: item["Name"]):
            try:
                root, details = self.volume_root(item["Name"])
            except VmError as error:
                job.notes.append(f"{error} It isn't in the backup.")
                continue
            record = self.volume_record(item["Name"], details, self.volume_users(item["Name"]))
            if record["runningDuringCopy"]:
                job.notes.append(f"{', '.join(record['runningDuringCopy'])} kept running while volume {item['Name']} was "
                                 "copied, so its files may be from different moments: not a consistent copy of a database.")
            volumes.append((record, root))
        return volumes

    def chain_plan(self, job, vm, disks, running):
        """For a schedule that makes incremental backups: the checkpoint this backup sets, so the next can copy
        only what changed after it, and the checkpoint and backup this one builds on, if it can."""
        schedule, every = job.extra.get("schedule"), job.extra.get("fullEvery") or 1
        if not schedule or every <= 1:
            return None
        key = f"{schedule}:{vm['uuid']}"
        if not running:
            job.notes.append("It's shut off, so this is a full backup: only a running VM's changes are tracked.")
            return None
        if any(disk["format"] != "qcow2" for disk in disks):
            job.notes.append("Not all its disks are qcow2, which keeps track of changes, so this is a full backup.")
            return None
        chain = self.data["chains"].get(key)
        plan = {"key": key, "checkpoint": f"kvm-edge-{schedule[:8]}-{stamp(self.clock())}", "base": None,
                "parent": None, "count": 1, "previous": chain["checkpoint"] if chain else None,
                "disks": sorted(disk["target"] for disk in disks)}
        if chain:
            reason = self.chain_broken(job, vm, plan, chain, every)
            if reason is None:
                plan.update(base=chain["backup"], parent=chain["checkpoint"], count=chain["count"] + 1)
                job.extra["incremental"] = True
            elif reason:
                job.notes.append(reason)
        return plan

    def chain_broken(self, job, vm, plan, chain, every):
        """Why the next backup can't build on the chain: "" when it's time for a full one, None when it can."""
        if chain.get("stale"):
            return chain["stale"]
        if chain["count"] >= every:
            return ""
        if chain["destination"] != job.destination["id"]:
            return "The schedule's destination changed, so this is a full backup."
        if chain["disks"] != plan["disks"]:
            return f"{vm['name']}'s disks changed, so this is a full backup."
        checkpoints = self.machines.virsh("checkpoint-list", vm["uuid"], "--name").stdout.split()
        if chain["checkpoint"] not in checkpoints:
            return f"{vm['name']}'s record of what changed is gone, so this is a full backup."
        target = self.open_destination(job.destination)
        try:
            names = target.list()
        except DestinationError as error:
            raise VmError(f"Couldn't list {job.destination['name']}: {error}") from error
        finally:
            target.close()
        if chain["backup"] not in names or chain["backup"] + INDEX not in names:
            return f"{chain['backup']}, which this backup would build on, is gone, so this is a full backup."
        return None

    def chain_advance(self, job, vm, plan):
        """After a backup: the next builds on it, and the checkpoint before it isn't needed."""
        with self.lock:
            self.data["chains"][plan["key"]] = {"checkpoint": plan["checkpoint"], "backup": job.name,
                                                "count": plan["count"], "destination": job.destination["id"],
                                                "disks": plan["disks"]}
            self.save()
        if plan["previous"] and plan["previous"] != plan["checkpoint"]:
            result = self.machines.virsh("checkpoint-delete", vm["uuid"], plan["previous"])
            if result.returncode != 0:
                job.notes.append(f"Couldn't delete the older checkpoint {plan['previous']}: {libvirt_message(result)}")

    def copy_running(self, job, vm, disks, work, plan=None):
        """libvirt's backup job, which copies every disk as it was when the job began: all of it, or with a plan
        that builds on a checkpoint, only what changed after it. With a plan, it sets a new checkpoint."""
        job.phase = "Copying disks"
        job.extra["live"] = True
        live = ET.fromstring(self.machines.must("Couldn't read the VM", "dumpxml", vm["uuid"]))
        included = {disk["target"] for disk in disks}
        lines, marks = [], []
        for disk in live.findall("devices/disk"):
            target = disk.find("target")
            name = target.get("dev") if target is not None else None
            if not name:
                continue
            if name in included:
                lines.append(f"<disk name='{name}' backup='yes' type='file'><target file='{work}/{name}.qcow2'/>"
                             "<driver type='qcow2'/></disk>")
                marks.append(f"<disk name='{name}' checkpoint='bitmap'/>")
            else:
                lines.append(f"<disk name='{name}' backup='no'/>")
                marks.append(f"<disk name='{name}' checkpoint='no'/>")
        since = f"<incremental>{plan['parent']}</incremental>" if plan and plan["parent"] else ""
        backup_xml = f"<domainbackup mode='push'>{since}<disks>{''.join(lines)}</disks></domainbackup>"
        (work / "backup.xml").write_text(backup_xml)
        arguments = ["backup-begin", vm["uuid"], str(work / "backup.xml")]
        if plan:
            (work / "checkpoint.xml").write_text(f"<domaincheckpoint><name>{plan['checkpoint']}</name>"
                                                 f"<disks>{''.join(marks)}</disks></domaincheckpoint>")
            arguments.append(str(work / "checkpoint.xml"))
        frozen = self.machines.virsh("domfsfreeze", vm["uuid"]).returncode == 0
        try:
            result = self.machines.virsh(*arguments)
        finally:
            if frozen:
                self.machines.virsh("domfsthaw", vm["uuid"])
        if result.returncode != 0:
            message = libvirt_message(result)
            if "unsupported" in message.lower() or "not supported" in message.lower():
                message += " (backing up a running VM needs libvirt 7.2 or newer with QEMU 4.2 or newer: shut it down to back it up)"
            raise VmError(f"Couldn't start copying {vm['name']}'s disks: {message}")
        if plan:
            plan["started"] = True
        self.tasks.remember(job, live=True, checkpoint=plan["checkpoint"] if plan else None)
        while True:
            if self.stopping.wait(POLL_SECONDS):
                self.machines.virsh("domjobabort", vm["uuid"])
                raise VmError("The agent stopped during the backup.")
            info = self.job_info(self.machines.virsh("domjobinfo", vm["uuid"]).stdout)
            if info.get("job type", "None") in ("None", "Completed", "Failed", "Cancelled"):
                break
            if info.get("data total"):
                job.phase = f"Copying disks ({info.get('data processed', '?')} of {info['data total']})"
        finished = self.machines.virsh("domjobinfo", vm["uuid"], "--completed")
        state = self.job_info(finished.stdout).get("job type")
        if job.cancelled.is_set():
            raise VmError("Cancelled.")
        if state not in (None, "Completed") or not all((work / f"{disk['target']}.qcow2").exists() for disk in disks):
            raise VmError(f"libvirt couldn't copy {vm['name']}'s disks ({state or 'no result'}). If the VM shut down "
                          "during the backup, try again.")
        return "filesystems frozen" if frozen else "crash-consistent"

    @staticmethod
    def job_info(text):
        info = {}
        for line in (text or "").splitlines():
            key, _, value = line.partition(":")
            if value:
                info[key.strip().lower()] = value.strip()
        return info

    def copy_stopped(self, job, disks, work):
        if not self.tools.get("qemu-img"):
            raise VmError("This host has no qemu-img, which copies a shut-off VM's disks. Install it (apt install qemu-utils).")
        for index, disk in enumerate(disks, 1):
            job.phase = f"Copying disk {disk['target']} ({index} of {len(disks)})"
            process = self.popen([self.tools["qemu-img"], "convert", "-f", disk["format"], "-O", "qcow2",
                                  disk["path"], str(work / f"{disk['target']}.qcow2")],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            job.processes.append(process)
            _, error = process.communicate()
            job.processes.remove(process)
            if job.cancelled.is_set():
                raise VmError("Cancelled.")
            if process.returncode != 0:
                text = error.decode(errors="replace").strip()
                if "lock" in text:
                    text = "the VM was started during the copy. Shut it down, or back it up while it runs."
                raise VmError(f"Couldn't copy disk {disk['target']}: {text or 'qemu-img failed'}")

    def extras(self, vm, xml):
        """The VM's UEFI variables file and TPM state directory, if it has them."""
        root = ET.fromstring(xml)
        nvram = (root.findtext("os/nvram") or "").strip()
        tpm = Path(SWTPM_DIR) / vm["uuid"]
        return (Path(nvram) if nvram and os.path.isfile(nvram) else None,
                tpm if root.find("devices/tpm/backend[@type='emulator']") is not None and tpm.is_dir() else None)

    def upload(self, job, vm, xml, disks, work, consistency, passphrase, plan=None):
        now = self.clock()
        base = plan["base"] if plan else None
        tag = job.extra["schedule"][:8] + ("i" if base else "") if job.extra.get("schedule") else "manual"
        name = backup_name(vm["name"], vm["uuid"], now, tag)
        nvram, tpm = self.extras(vm, xml)
        manifest = {"format": FORMAT, "vm": {"name": vm["name"], "uuid": vm["uuid"]}, "created": iso(now),
                    "consistency": consistency, "host": os.uname().nodename,
                    "disks": [{"target": disk["target"], "size": os.path.getsize(work / f"{disk['target']}.qcow2")}
                              for disk in disks],
                    "nvram": nvram.name if nvram else None, "tpm": bool(tpm), "base": base}
        self.send(job, name, lambda archive: self.write_archive(archive, manifest, xml, disks, work, nvram, tpm), passphrase,
                  {"format": FORMAT, "name": name, "vm": manifest["vm"], "created": manifest["created"],
                   "consistency": consistency, "disks": manifest["disks"], "schedule": job.extra.get("schedule"),
                   "host": manifest["host"],
                   # The backup this one holds the changes since, and the checkpoint it set on the VM.
                   "base": base, "checkpoint": plan["checkpoint"] if plan else None})
        self.log(f"Backed up {vm['name']} to {job.destination['name']} as {name} ({job.done} bytes)")

    def send(self, job, name, write, passphrase, fields):
        """Stream an archive (write(file) makes it) through zstd and openssl to the destination as name, then its
        index: the fields (or what a function of none gives, once the archive is written), with the size, how it's
        encrypted and the HMAC of what was sent. A failure deletes it."""
        job.phase = "Encrypting and uploading"
        job.name = name
        destination = job.destination
        target = self.open_destination(destination)
        salt = secrets.token_bytes(16)
        key = derive(passphrase, salt)
        compression = "zstd" if self.tools.get("zstd") else None
        reader, wait = self.encrypting(job, passphrase, compression, write)
        hashed = HmacReader(limited(reader, destination), key, job)
        try:
            if isinstance(target, destinations.S3):
                target.put(name, hashed, expected_size=job.total)
            else:
                target.put(name, hashed)
            wait()
            index = {**(fields() if callable(fields) else fields), "size": hashed.count, "compression": compression,
                     "cipher": "aes-256-cbc/pbkdf2-sha256", "iterations": KDF_ITERATIONS, "salt": salt.hex(),
                     "hmac": hashed.mac.hexdigest(), "keyCheck": key_check(key)}
            target.put_bytes(name + INDEX, json.dumps(index, indent=2).encode())
        except BaseException:
            for process in job.processes:
                if process.poll() is None:
                    process.kill()
            try:
                target.delete(name)
            except (DestinationError, OSError):
                pass
            raise
        finally:
            target.close()

    def write_archive(self, archive, manifest, xml, disks, work, nvram, tpm):
        with tarfile.open(fileobj=archive, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            def add_bytes(member, data):
                info = tarfile.TarInfo(member)
                info.size, info.mode, info.mtime = len(data), 0o600, int(self.clock())
                tar.addfile(info, _bytes_io(data))

            add_bytes("manifest.json", json.dumps(manifest, indent=2).encode())
            add_bytes("domain.xml", xml.encode())
            for disk in disks:
                tar.add(work / f"{disk['target']}.qcow2", arcname=f"disks/{disk['target']}.qcow2", recursive=False)
            if nvram:
                tar.add(nvram, arcname=f"nvram/{nvram.name}", recursive=False)
            if tpm:
                for path in sorted(tpm.rglob("*")):
                    if path.is_file() and not path.is_symlink():
                        tar.add(path, arcname=f"tpm/{path.relative_to(tpm)}", recursive=False)

    def encrypting(self, job, passphrase, compression, write):
        """Start tar (in a thread), zstd and openssl; returns openssl's output and a function that waits for all."""
        read_pass, write_pass = os.pipe()
        os.write(write_pass, passphrase.encode() + b"\n")
        os.close(write_pass)
        errors = tempfile.TemporaryFile()
        try:
            openssl = self.popen([self.tools["openssl"], "enc", "-e", *CIPHER, "-salt", "-pass", f"fd:{read_pass}"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, pass_fds=(read_pass,))
        finally:
            os.close(read_pass)
        job.processes.append(openssl)
        archive_input = openssl.stdin
        compressor = None
        if compression:
            compressor = self.popen([self.tools["zstd"], "-q", "-T0", "-3", "-c"], stdin=subprocess.PIPE,
                                    stdout=openssl.stdin, stderr=errors)
            openssl.stdin.close()
            job.processes.append(compressor)
            archive_input = compressor.stdin
        failure = []

        def produce():
            try:
                write(archive_input)
            except (OSError, tarfile.TarError) as error:
                failure.append(error)
            finally:
                try:
                    archive_input.close()
                except OSError:
                    pass

        thread = threading.Thread(target=produce, daemon=True)
        thread.start()

        def wait():
            with errors:
                thread.join()
                codes = [process.wait() for process in ([compressor] if compressor else []) + [openssl]]
                if failure:
                    raise VmError(f"Couldn't write the archive: {failure[0]}")
                if any(codes):
                    errors.seek(0)
                    raise VmError(f"Couldn't encrypt the backup: {errors.read(2000).decode(errors='replace').strip()}")

        return openssl.stdout, wait

    def prune(self, job):
        """Delete this schedule's oldest backups of the VM beyond what it keeps."""
        keep = job.extra.get("keep")
        if not keep:
            return
        target = self.open_destination(job.destination)
        try:
            names = target.list()
            if job.workload == "stack":
                mine = sorted((name for name in names if (parsed := parse_stack_backup_name(name))
                               and parsed["stack"] == job.vm["name"] and parsed["schedule8"] == job.extra["schedule"][:8]),
                              key=lambda name: parse_stack_backup_name(name)["stamp"])
            else:
                mine = sorted(name for name in names if (parsed := parse_backup_name(name))
                              and parsed["uuid8"] == job.vm["uuid"][:8] and parsed["schedule8"] == job.extra["schedule"][:8])
            needed = set(mine[-keep:])
            for name in mine[-keep:] if job.workload != "stack" else []:  # And every backup they build on, back to a full one.
                while parse_backup_name(name)["incremental"]:
                    try:
                        name = self.index(target, name).get("base")
                    except VmError:
                        job.notes.append(f"Couldn't read {name}'s index, so no older backups were deleted.")
                        return
                    if not name or name in needed:
                        break
                    needed.add(name)
            for name in mine[:-keep]:
                if name in needed:
                    continue
                target.delete(name)
                if name + INDEX in names:
                    target.delete(name + INDEX)
                job.notes.append(f"Deleted the older backup {name}.")
        except DestinationError as error:
            job.notes.append(f"Couldn't delete older backups: {error}")
        finally:
            target.close()

    # ---------- what's in a destination

    def list(self, destination_id):
        destination = self.destination(destination_id)
        target = self.open_destination(destination)
        try:
            names = target.list()
        except DestinationError as error:
            raise VmError(str(error)) from error
        finally:
            target.close()
        found = []
        for name in names:
            parsed = parse_backup_name(name)
            if parsed:
                when = datetime.strptime(parsed["stamp"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
                found.append({"name": name, "workload": "vm", "vm": parsed["vm"], "uuid8": parsed["uuid8"],
                              "created": when.isoformat().replace("+00:00", "Z"),
                              "schedule": None if parsed["tag"] == "manual" else parsed["schedule8"],
                              "incremental": parsed["incremental"],
                              "complete": name + INDEX in names})
            elif parsed := parse_volume_backup_name(name):
                when = datetime.strptime(parsed["stamp"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
                found.append({"name": name, "workload": "volume", "volume": parsed["volume"], "vm": None,
                              "created": when.isoformat().replace("+00:00", "Z"), "schedule": None,
                              "incremental": False, "complete": name + INDEX in names})
            elif parsed := parse_stack_backup_name(name):
                when = datetime.strptime(parsed["stamp"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
                found.append({"name": name, "workload": "stack", "stack": parsed["stack"], "vm": None,
                              "created": when.isoformat().replace("+00:00", "Z"),
                              "schedule": None if parsed["tag"] == "manual" else parsed["schedule8"],
                              "incremental": False, "complete": name + INDEX in names})
        found.sort(key=lambda item: item["created"], reverse=True)
        return {"backups": found, "destination": destination_id, "notes": []}

    def index(self, target, name):
        stack, volume = parse_stack_backup_name(name), parse_volume_backup_name(name)
        if not parse_backup_name(name) and not stack and not volume:
            raise VmError("That isn't a backup's name.")
        try:
            stream = target.get(name + INDEX)
            try:
                text = destinations.read_full(stream, 1024 * 1024)
            finally:
                stream.close()
            index = json.loads(text)
        except (DestinationError, ValueError) as error:
            raise VmError(f"Couldn't read {name}'s index: {error}. The backup may not have finished.") from error
        expected = STACK_FORMAT if stack else VOLUME_FORMAT if volume else FORMAT
        if not isinstance(index, dict) or index.get("format") != expected or index.get("name") != name:
            raise VmError(f"{name} isn't a backup this version of KVM Edge can read.")
        return index

    def chain(self, target, index):
        """The indexes a backup needs to be restored: the full backup it builds on first, then each one
        holding the changes since the one before, ending with this one."""
        chain = [index]
        while chain[0].get("base"):
            base = chain[0]["base"]
            if len(chain) > MAX_CHAIN:
                raise VmError(f"{index['name']} builds on more than {MAX_CHAIN} earlier backups, which is too many to restore.")
            try:
                earlier = self.index(target, base)
            except VmError:
                raise VmError(f"{base}, which this backup builds on, is missing or can't be read, "
                              "so it can't be restored.") from None
            if earlier["vm"]["uuid"] != index["vm"]["uuid"] or earlier["created"] >= chain[0]["created"]:
                raise VmError(f"{base} isn't an earlier backup of {index['vm']['name']}, so this one can't be restored.")
            chain.insert(0, earlier)
        return chain

    def info(self, destination_id, name):
        destination = self.destination(destination_id)
        target = self.open_destination(destination)
        chain, problem = [], None
        try:
            index = self.index(target, name)
            try:
                chain = self.chain(target, index) if index["format"] == FORMAT else [index]
            except VmError as error:
                problem = str(error)
        finally:
            target.close()
        passphrase = self.data["passphrase"]
        matches = bool(passphrase) and hmac.compare_digest(
            key_check(derive(passphrase, bytes.fromhex(index["salt"]))), index["keyCheck"])
        shown = ("name", "vm", "created", "consistency", "size", "compression", "disks", "host", "schedule", "base") \
            if index["format"] == FORMAT else ("name", "stack", "created", "consistency", "size", "compression", "host",
                                               "schedule", "files", "profiles", "revision", "source", "images", "volumes",
                                               "binds", "imageArchive", "revisions", "dumps", "stoppedDuringCopy")
        workload = {FORMAT: "vm", STACK_FORMAT: "stack", VOLUME_FORMAT: "volume"}[index["format"]]
        return {"backup": {"workload": workload, **{key: index.get(key) for key in shown}},
                "chain": [{"name": item["name"], "created": item["created"], "size": item.get("size")} for item in chain[:-1]],
                "chainProblem": problem, "passphraseMatches": matches, "notes": []}

    def delete(self, destination_id, name):
        destination = self.destination(destination_id)
        if not parse_backup_name(name) and not parse_stack_backup_name(name) and not parse_volume_backup_name(name):
            raise VmError("That isn't a backup's name.")
        target = self.open_destination(destination)
        try:
            names = target.list()
            parsed = parse_backup_name(name)
            # Newer changes-only backups of the same schedule may build on a VM's backup.
            for later in sorted(names, reverse=True) if parsed else []:
                other = parse_backup_name(later)
                if other and other["incremental"] and other["uuid8"] == parsed["uuid8"] and \
                        other["schedule8"] == parsed["schedule8"] and other["stamp"] > parsed["stamp"] and \
                        later + INDEX in names and self.index(target, later).get("base") == name:
                    raise VmError(f"{later} holds only the changes since this backup, so it can't be restored without it. "
                                  "Delete the newer backups first, newest first.")
            for item in (name, name + INDEX):
                if item in names:
                    target.delete(item)
        except DestinationError as error:
            raise VmError(str(error)) from error
        finally:
            target.close()
        self.log(f"Deleted backup {name} from {destination['name']}")
        return {"notes": [], **self.list(destination_id)}

    # ---------- restoring

    def restore(self, destination_id, name, vm_name, pool, passphrase, replace=False):
        """Restore a backup as a new VM, or with replace, over the VM it was made from."""
        destination = self.destination(destination_id)
        if parse_stack_backup_name(name) or parse_volume_backup_name(name):
            raise VmError("This backup isn't a VM's. Restore a volume from it as a new volume; restoring whole stacks "
                          "comes in a later version of KVM Edge.")
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are decrypted with. Install it (apt install openssl).")
        if type(replace) is not bool:
            raise VmError("Say whether to replace the existing VM.")
        if not replace:
            if not isinstance(vm_name, str) or not VM_NAME.fullmatch(vm_name):
                raise VmError("Name the VM with letters, numbers, dots, hyphens, underscores, or plus signs.")
            if self.machines.virsh("dominfo", vm_name).returncode == 0:
                raise VmError(f"There's already a VM called {vm_name}. Choose another name.")
        pool_info = self.storage.pool(pool, directory=True)
        target = self.open_destination(destination)
        try:
            index = self.index(target, name)
            chain = self.chain(target, index)
        finally:
            target.close()
        passphrase = passphrase or self.data["passphrase"]
        if not passphrase:
            raise VmError("Enter the passphrase the backup was made with.")
        key = derive(passphrase, bytes.fromhex(index["salt"]))
        if not hmac.compare_digest(key_check(key), index["keyCheck"]):
            raise VmError("That isn't the passphrase this backup was made with.")
        for item in chain:
            if item.get("compression") not in (None, "zstd") or (item.get("compression") and not self.tools.get("zstd")):
                raise VmError("This backup is compressed with zstd, which this host doesn't have. Install it (apt install zstd).")
            if sorted(disk["target"] for disk in item["disks"]) != sorted(disk["target"] for disk in index["disks"]):
                raise VmError(f"{item['name']}, which this backup builds on, doesn't have the same disks, so it can't be restored.")
        if len(chain) > 1 and not self.tools.get("qemu-img"):
            raise VmError("This host has no qemu-img, which puts a backup's changes together. Install it (apt install qemu-utils).")
        if replace:
            vm_name, placements, kept = self.replacing(index, pool_info["path"])
        else:
            placements, kept = {}, []
            for disk in index["disks"]:
                path = Path(pool_info["path"]) / f"{vm_name}-{disk['target']}.qcow2"
                if not DISK_TARGET.fullmatch(disk["target"]) or path.exists():
                    raise VmError(f"{path} already exists. Choose another name for the VM.")
                placements[disk["target"]] = (path, path)
        vm = {"name": index["vm"]["name"], "uuid": index["vm"]["uuid"]}
        job = Job("restore", vm, destination, restoreAs=vm_name, pool=pool, replace=replace)
        job.total = sum(item.get("size") or 0 for item in chain)
        job.name = name
        job.notes += kept
        if len(chain) > 1:
            job.notes.append(f"It holds the changes since an earlier backup, so {len(chain)} backups were downloaded, "
                             f"starting with the full one, {chain[0]['name']}.")
        keys = {index["name"]: key}
        busy = (f"A backup or restore of {vm['name']} is waiting or running. Let it finish first." if replace
                else f"Another restore is making a VM called {vm_name}. Choose another name.")
        self.enqueue(job, lambda job: self.restore_job(job, chain, keys, passphrase, vm_name, pool, placements, replace),
                     busy=busy)
        return {"notes": [], "backups": self.state()}

    def restore_volume(self, destination_id, name, volume, new_name, passphrase=""):
        """Restore one volume from a volume's or a stack's backup as a new Docker volume. The new volume is made
        first and deleted if anything fails, so nothing that exists is changed."""
        destination = self.destination(destination_id)
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are decrypted with. Install it (apt install openssl).")
        if not parse_volume_backup_name(name) and not parse_stack_backup_name(name):
            raise VmError("Only a volume's or a stack's backup holds volumes.")
        if not isinstance(new_name, str) or not volumedata.VOLUME.fullmatch(new_name):
            raise VmError("Name the new volume with letters, digits, _, . and -, starting with a letter or digit.")
        if passphrase is not None and not isinstance(passphrase, str):
            raise VmError("Send the passphrase as text.")
        docker = self.docker()
        if docker is None:
            raise VmError("Docker isn't available on this host.")
        try:
            existing = {item["Name"] for item in (docker.request("GET", "/volumes") or {}).get("Volumes") or []}
        except DockerError as error:
            raise VmError(f"Couldn't read Docker's volumes: {error}") from error
        if new_name in existing:
            raise VmError(f"There's already a volume named {new_name}. Choose a new name: restoring never writes over one.")
        target = self.open_destination(destination)
        try:
            index = self.index(target, name)
        finally:
            target.close()
        records = {item.get("name"): item for item in index.get("volumes") or [] if isinstance(item, dict)}
        if volume not in records:
            raise VmError(f"{name} holds no volume named {volume}." if records else f"{name} holds no volumes' data.")
        passphrase = passphrase or self.data["passphrase"]
        if not passphrase:
            raise VmError("Enter the passphrase the backup was made with.")
        key = derive(passphrase, bytes.fromhex(index["salt"]))
        if not hmac.compare_digest(key_check(key), index["keyCheck"]):
            raise VmError("That isn't the passphrase this backup was made with.")
        job = Job("restore", {"name": new_name}, destination, workload="volume", source=volume, restoreAs=new_name)
        self.enqueue(job, lambda job: self.restore_volume_job(job, index, key, passphrase, records[volume]),
                     busy=f"Volume {new_name} is in use by another job.")
        return {"notes": [], "backups": self.state()}

    def restore_volume_job(self, job, index, key, passphrase, record):
        docker, new_name = self.docker(), job.vm["name"]
        job.phase = "Making the volume"
        job.total = record.get("bytes") or 0
        try:
            docker.request("POST", "/volumes/create", body={"Name": new_name, "Labels": {
                "kvm-edge.restored-from": index["name"], "kvm-edge.restored-volume": record["name"]}})
        except DockerError as error:
            raise VmError(f"Couldn't make volume {new_name}: {error}") from error
        self.tasks.remember(job, createdVolume=new_name)
        try:
            root, _ = self.volume_root(new_name)
            free = shutil.disk_usage(root).free
            if free < job.total * 1.05 + 64 * 1024 ** 2:
                raise VmError(f"Docker's volumes have {free / 1024 ** 3:.1f} GiB free here, and {record['name']} needs "
                              f"about {job.total / 1024 ** 3:.1f} GiB.")
            job.phase = "Downloading, decrypting and writing the files"
            extractor = volumedata.Extractor(f"volumes/{record['name']}", root, label=f"Volume {record['name']}")
            target = self.open_destination(job.destination)
            try:
                stream = target.get(index["name"])
                try:
                    hashed = HmacReader(limited(stream, job.destination), key, job)
                    output, wait = self.decrypting(job, passphrase, index.get("compression"), hashed)
                    with tarfile.open(fileobj=output, mode="r|") as tar:
                        for member in tar:
                            if extractor.owns(member):
                                extractor.add(tar, member)
                    wait()
                finally:
                    stream.close()
            finally:
                target.close()
                extractor.close()
            if not hmac.compare_digest(hashed.mac.hexdigest(), index["hmac"]):
                raise VmError(f"{index['name']}'s contents don't match its index: it was damaged or altered.")
            count = extractor.check()
        except BaseException:
            try:
                docker.request("DELETE", f"/volumes/{new_name}")
                job.notes.append(f"The new volume {new_name} was deleted, so nothing changed.")
            except DockerError:
                job.notes.append(f"Couldn't delete the volume {new_name} it had begun restoring into: delete it.")
            raise
        job.notes.append(f"Restored {count} files, directories and links into the new volume {new_name}. Mount it in a "
                         "container to use it.")
        self.log(f"Restored volume {record['name']} from {index['name']} as {new_name}")

    def verify(self, destination_id, name, passphrase=""):
        """Download and check a backup whole, writing nothing (see stackrestore)."""
        destination = self.destination(destination_id)
        if not self.tools.get("openssl"):
            raise VmError("This host has no openssl, which backups are decrypted with. Install it (apt install openssl).")
        target = self.open_destination(destination)
        try:
            index = self.index(target, name)
        finally:
            target.close()
        passphrase = passphrase or self.data["passphrase"]
        if not isinstance(passphrase, str) or not passphrase:
            raise VmError("Enter the passphrase the backup was made with.")
        key = derive(passphrase, bytes.fromhex(index["salt"]))
        if not hmac.compare_digest(key_check(key), index["keyCheck"]):
            raise VmError("That isn't the passphrase this backup was made with.")
        workload = {FORMAT: "vm", STACK_FORMAT: "stack", VOLUME_FORMAT: "volume"}[index["format"]]
        self.enqueue(Job("verify", {"name": name}, destination, workload=workload, backup=name),
                     lambda job: stackrestore.verify_job(self, job, index, key, passphrase))
        return {"notes": [], "backups": self.state()}

    def replace_stack_preview(self, destination_id, name, passphrase=""):
        return stackrestore.replace_preview(self, destination_id, name, passphrase)

    def replace_stack(self, destination_id, name, passphrase="", confirm="", public=None, start=False):
        return stackrestore.replace(self, destination_id, name, passphrase, confirm, [] if public is None else public, start)

    def rehearse_stack(self, destination_id, name, passphrase=""):
        return stackrestore.rehearse(self, destination_id, name, passphrase)

    def restore_stack_preview(self, destination_id, name, new_name, passphrase="", ports=None):
        return stackrestore.preview(self, destination_id, name, new_name, passphrase, ports or {})

    def restore_stack(self, destination_id, name, new_name, passphrase="", ports=None, public=None, start=False):
        return stackrestore.restore(self, destination_id, name, new_name, passphrase, ports or {},
                                    [] if public is None else public, start)

    def replacing(self, index, pool_path):
        """(name, placements, notes) for restoring over the VM a backup was made from. Each disk the VM has
        is written beside the file it replaces, under a temporary name, so it can take the file's place
        in one rename once the whole backup has been checked; others go into the pool."""
        uuid = index["vm"]["uuid"]
        try:
            vm = self.machines.find(uuid)
        except VmError:
            raise VmError(f"{index['vm']['name']} isn't on this host any more. Restore the backup as a new VM.") from None
        if vm["state"] not in INACTIVE:
            raise VmError(f"Shut {vm['name']} off first: its disks can only be replaced while it isn't running.")
        snapshots = [line for line in self.machines.virsh("snapshot-list", uuid, "--name").stdout.splitlines() if line.strip()]
        if snapshots:
            raise VmError(f"{vm['name']} has snapshots, which replacing its disks would break. Delete them first, "
                          "or restore the backup as a new VM.")
        if any(job.state in ("queued", "running") and job.vm.get("uuid") == uuid for job in self.jobs):
            raise VmError(f"A backup or restore of {vm['name']} is waiting or running. Let it finish first.")
        current, _, hosts = self.disks(uuid, self.machines.must("Couldn't read the VM", "dumpxml", "--inactive", uuid))
        current = {disk["target"]: disk["path"] for disk in current}
        given = sorted({disk["target"] for disk in index["disks"]} & set(hosts))
        if given:
            now = "is now one of the host's own disks" if len(given) == 1 else "are now the host's own disks"
            raise VmError(f"{vm['name']}'s {', '.join(given)} {now}, which a restore won't write over. "
                          "Restore the backup as a new VM.")
        placements, notes = {}, []
        token = secrets.token_hex(4)
        for disk in index["disks"]:
            target = disk["target"]
            if not DISK_TARGET.fullmatch(target):
                raise VmError("The backup's index lists a disk KVM Edge doesn't restore.")
            path = current.get(target)
            if path is None:
                final = Path(pool_path) / f"{vm['name']}-{target}.qcow2"
                if final.exists():
                    raise VmError(f"{final} already exists, and {vm['name']} doesn't use it. Move it, or restore as a new VM.")
                placements[target] = (final, final)
                continue
            final = Path(path)
            if not final.is_file() or final.is_symlink():
                raise VmError(f"{vm['name']}'s disk {target} at {path} isn't a plain file, so KVM Edge won't replace it. "
                              "Restore the backup as a new VM.")
            bases = self.storage.bases(path)
            if bases:
                raise VmError(f"{path} is the base image of {', '.join(bases)}, which replacing it would break. "
                              "Restore the backup as a new VM.")
            placements[target] = (final.parent / f".{final.name}.restore-{token}", final)
        for target, path in sorted(current.items()):
            if target not in placements:
                notes.append(f"Disk {target} wasn't in the backup, so it's no longer attached; {path} is kept.")
        return vm["name"], placements, notes

    def restore_job(self, job, chain, keys, passphrase, vm_name, pool, placements, replace=False):
        target = self.open_destination(job.destination)
        work = self.work_dir(job)
        written = []
        self.tasks.remember(job, written=[str(first) for first, _ in placements.values()])
        try:
            for number, index in enumerate(chain):
                key = keys.get(index["name"]) or derive(passphrase, bytes.fromhex(index["salt"]))
                if not hmac.compare_digest(key_check(key), index["keyCheck"]):
                    raise VmError(f"{index['name']}, which this backup builds on, was made with another passphrase. "
                                  "Nothing was restored.")
                part = work / str(number)
                part.mkdir(mode=0o700)
                # The full backup's disks go where they're restored to; each later one's changes beside them, until applied.
                where = placements if number == 0 else {disk: (part / f"{disk}.qcow2",) * 2 for disk in placements}
                job.phase = "Downloading and decrypting" + (f" ({number + 1} of {len(chain)})" if len(chain) > 1 else "")
                xml = self.fetch(job, target, index, key, passphrase, where, part, written)
                if number:
                    job.phase = f"Applying the changes ({number} of {len(chain) - 1})"
                    self.apply_changes(job, index, placements, where, written)
            if xml is None:
                raise VmError("The backup has no VM definition in it.")
            if replace:
                job.phase = "Replacing the disks"
                self.tasks.remember(job, swapping=True)
                self.swap(placements, written)
            job.phase = "Defining the VM"
            self.define(job, xml, vm_name, pool, placements, part, written, replace)
        except BaseException:
            for path in written:
                Path(path).unlink(missing_ok=True)
            raise
        finally:
            target.close()
            shutil.rmtree(work, ignore_errors=True)

    def fetch(self, job, target, index, key, passphrase, placements, work, written):
        """Download, decrypt and unpack one backup, checking it against its index; returns its VM definition."""
        stream = target.get(index["name"])
        try:
            hashed = HmacReader(limited(stream, job.destination), key, job)
            output, wait = self.decrypting(job, passphrase, index.get("compression"), hashed)
            xml = self.read_archive(output, placements, work, written)
            wait()
        finally:
            stream.close()
        if not hmac.compare_digest(hashed.mac.hexdigest(), index["hmac"]):
            raise VmError(f"{index['name']}'s contents don't match its index: it was damaged or altered. Nothing was restored.")
        return xml

    def apply_changes(self, job, index, placements, changes, written):
        """Write each disk's changes into the disk restored so far: qemu-img reads the changes file on top of it,
        then commits them down into it."""
        for disk, (path, _) in changes.items():
            if not path.exists():
                raise VmError(f"{index['name']} doesn't hold disk {disk}. Nothing was restored.")
            base = str(placements[disk][0])
            self.qemu_img(job, f"apply the changes to disk {disk}", "rebase", "-u", "-f", "qcow2", "-b", base, "-F", "qcow2", str(path))
            self.qemu_img(job, f"apply the changes to disk {disk}", "commit", "-q", "-f", "qcow2", str(path))
            path.unlink()
            written.remove(str(path))

    def qemu_img(self, job, what, *arguments):
        process = self.popen([self.tools["qemu-img"], *arguments], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        job.processes.append(process)
        _, error = process.communicate()
        job.processes.remove(process)
        if job.cancelled.is_set():
            raise VmError("Cancelled.")
        if process.returncode != 0:
            raise VmError(f"qemu-img couldn't {what}: {error.decode(errors='replace').strip() or 'it failed'}")

    def decrypting(self, job, passphrase, compression, source):
        read_pass, write_pass = os.pipe()
        os.write(write_pass, passphrase.encode() + b"\n")
        os.close(write_pass)
        errors = tempfile.TemporaryFile()
        try:
            openssl = self.popen([self.tools["openssl"], "enc", "-d", *CIPHER, "-pass", f"fd:{read_pass}"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, pass_fds=(read_pass,))
        finally:
            os.close(read_pass)
        job.processes.append(openssl)
        output = openssl.stdout
        decompressor = None
        if compression:
            decompressor = self.popen([self.tools["zstd"], "-q", "-d", "-c"], stdin=openssl.stdout,
                                      stdout=subprocess.PIPE, stderr=errors)
            openssl.stdout.close()
            job.processes.append(decompressor)
            output = decompressor.stdout
        failure = []

        def feed():
            try:
                while True:
                    data = source.read(destinations.CHUNK)
                    if not data:
                        break
                    openssl.stdin.write(data)
            except (OSError, VmError, DestinationError) as error:
                failure.append(error)
            finally:
                try:
                    openssl.stdin.close()
                except OSError:
                    pass

        thread = threading.Thread(target=feed, daemon=True)
        thread.start()

        def wait():
            with errors:
                # Read anything left, so the processes can finish.
                while output.read(destinations.CHUNK):
                    pass
                thread.join()
                codes = [process.wait() for process in [openssl] + ([decompressor] if decompressor else [])]
                if failure and not isinstance(failure[0], BrokenPipeError):
                    raise VmError(f"Couldn't download the backup: {failure[0]}")
                if any(codes):
                    errors.seek(0)
                    raise VmError(f"Couldn't decrypt the backup: {errors.read(2000).decode(errors='replace').strip()}")

        return output, wait

    def forget_checkpoints(self, uuid):
        """After a VM's disks were replaced, the change records its checkpoints stood for are gone with them:
        drop the checkpoints, and start each schedule's backups of it over with a full one."""
        for name in self.machines.virsh("checkpoint-list", uuid, "--name").stdout.split():
            self.machines.virsh("checkpoint-delete", uuid, name, "--metadata")
        with self.lock:
            for key in [key for key in self.data["chains"] if key.endswith(":" + uuid)]:
                del self.data["chains"][key]
            self.save()

    def swap(self, placements, written):
        """Put each restored disk in the place of the one it replaces, with that file's owner and mode.
        Past this point the VM's old disks are gone."""
        for temporary, final in placements.values():
            if temporary == final:
                continue
            old = os.stat(final)
            os.chown(temporary, old.st_uid, old.st_gid)
            os.chmod(temporary, stat.S_IMODE(old.st_mode))
            os.replace(temporary, final)
            written.remove(str(temporary))

    def read_archive(self, stream, placements, work, written):
        """Unpack the archive's known members: disks where placements say, everything else into the work directory."""
        xml = None
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                name = member.name
                if member.isdir():
                    continue
                if not member.isfile():
                    raise VmError(f"The backup holds {name}, which isn't a plain file.")
                parts = name.split("/")
                disk = MEMBER_DISK.fullmatch(name)
                if name in ("manifest.json", "domain.xml"):
                    if member.size > 4 * 1024 * 1024:
                        raise VmError(f"The backup's {name} is too large.")
                    data = tar.extractfile(member).read()
                    if name == "domain.xml":
                        xml = data.decode()
                    continue
                if disk:
                    if disk.group(1) not in placements:
                        raise VmError(f"The backup holds disk {disk.group(1)}, which its index doesn't list.")
                    destination = placements[disk.group(1)][0]
                elif parts[0] in ("nvram", "tpm") and len(parts) >= 2 and all(MEMBER_SAFE.fullmatch(part) and part not in (".", "..")
                                                                             for part in parts[1:]):
                    destination = work / name
                    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                else:
                    raise VmError(f"The backup holds {name}, which KVM Edge doesn't restore.")
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                written.append(str(destination))
                with os.fdopen(fd, "wb") as output:
                    shutil.copyfileobj(tar.extractfile(member), output, destinations.CHUNK)
        return xml

    def define(self, job, xml, vm_name, pool, placements, work, written, replace=False):
        preserve_namespaces(xml)
        root = ET.fromstring(xml)
        original_uuid = (root.findtext("uuid") or "").strip()
        current_nvram = None
        if replace:
            current = ET.fromstring(self.machines.must("Couldn't read the VM", "dumpxml", "--inactive", original_uuid))
            current_nvram = current.findtext("os/nvram")
        keep = replace or (bool(original_uuid) and self.machines.virsh("dominfo", original_uuid).returncode != 0)
        new_uuid = original_uuid if keep else str(uuids.uuid4())
        (root.find("name") if root.find("name") is not None else ET.SubElement(root, "name")).text = vm_name
        (root.find("uuid") if root.find("uuid") is not None else ET.SubElement(root, "uuid")).text = new_uuid
        restored = {target: str(final) for target, (_temporary, final) in placements.items()}
        devices = root.find("devices")
        for disk in list(devices.findall("disk")) if devices is not None else []:
            target = disk.find("target")
            name = target.get("dev") if target is not None else None
            if disk.get("device", "disk") == "disk":
                if name not in restored:
                    devices.remove(disk)
                    job.notes.append(f"Disk {name} wasn't in the backup, so the restored VM doesn't have it.")
                    continue
                disk.set("type", "file")
                for child in disk.findall("source") + disk.findall("backingStore"):
                    disk.remove(child)
                driver = disk.find("driver")
                if driver is None:
                    driver = ET.Element("driver", name="qemu")
                    disk.insert(0, driver)
                driver.set("type", "qcow2")
                disk.insert(1, ET.Element("source", file=restored[name]))
            else:
                source = disk.find("source")
                path = source.get("file") if source is not None else None
                if path and not os.path.exists(path):
                    disk.remove(source)
                    job.notes.append(f"Its {name} drive was empty, because {path} isn't on this host.")
        if replace:
            job.notes.append(f"Replaced {vm_name}'s disks and settings with the backup's.")
        elif not keep:
            for mac in root.findall("devices/interface/mac"):
                mac.set("address", "52:54:00:" + ":".join(f"{byte:02x}" for byte in secrets.token_bytes(3)))
            job.notes.append(f"{job.vm['name']} still exists here, so the copy has a new UUID and new MAC addresses.")
        nvram = root.find("os/nvram")
        saved_nvram = next((path for path in (work / "nvram").glob("*")), None) if (work / "nvram").is_dir() else None
        if nvram is not None and saved_nvram:
            path = Path(current_nvram or Path(NVRAM_DIR) / f"{vm_name}_VARS.fd")
            path.parent.mkdir(parents=True, exist_ok=True)
            # Over the VM's own variables when replacing it, through a rename; never over another's.
            temporary = path.with_name(f".{path.name}.restore") if replace else path
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            written.append(str(temporary))
            with os.fdopen(fd, "wb") as output, open(saved_nvram, "rb") as source:
                shutil.copyfileobj(source, output)
            if replace:
                os.replace(temporary, path)
                written.remove(str(temporary))
            nvram.text = str(path)
        elif nvram is not None:
            nvram.text = None  # libvirt makes fresh variables from the template.
        if (work / "tpm").is_dir():
            state = Path(SWTPM_DIR) / new_uuid
            if replace and state.exists():
                aside = state.with_name(f"{state.name}.before-restore")
                shutil.rmtree(aside, ignore_errors=True)
                state.rename(aside)
                shutil.copytree(work / "tpm", state)
                shutil.rmtree(aside, ignore_errors=True)
            elif state.exists():
                job.notes.append("Its TPM state wasn't restored, because this host already has TPM state for that UUID.")
            else:
                shutil.copytree(work / "tpm", state)
                written.append(str(state))
        for network in {source.get("network") for source in root.findall("devices/interface/source") if source.get("network")}:
            if self.machines.virsh("net-info", network).returncode != 0:
                job.notes.append(f"Network {network} isn't on this host. Use Move on the VM's page to connect it elsewhere.")
        definition = work / "domain.xml"
        definition.write_text(ET.tostring(root, encoding="unicode"))
        result = self.machines.virsh("define", str(definition))
        if result.returncode != 0:
            raise VmError(f"libvirt refused the restored definition: {libvirt_message(result)}")
        written.clear()  # Defined: the files now belong to the VM.
        if replace:
            self.forget_checkpoints(new_uuid)
        self.machines.virsh("pool-refresh", pool)
        job.vm = {"name": vm_name, "uuid": new_uuid}
        self.log(f"Restored {job.name} {'over' if replace else 'as'} VM {vm_name} ({new_uuid})")


class _bytes_io:
    def __init__(self, data):
        self.data, self.offset = data, 0

    def read(self, size=-1):
        if size < 0:
            size = len(self.data) - self.offset
        chunk = self.data[self.offset:self.offset + size]
        self.offset += len(chunk)
        return chunk
