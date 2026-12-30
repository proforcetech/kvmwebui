"""Metrics for Prometheus (Phase 19g): GET /metrics, in Prometheus' text format.

Everything here is what the web UI already has: the usage it samples every 15
seconds (metrics.Metrics), the VM list, the alerts, the health checks, the
scheduled actions and the configuration's revisions. Reading /metrics never asks
the agent or Docker for anything new, so scraping it often costs nothing.

A scraper signs in with a bearer token made for it (MetricsToken), which only
opens /metrics: it can't read or change anything else. Without one, /metrics
needs a signed-in session, as the rest of the API does.

Labels are names KVM Edge shows anyway: the host's, the VMs' and containers'.
Values are gauges of the latest sample, and are left out when there isn't one,
rather than reported as zero.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
TOKEN_PREFIX = "kvme_metrics_"

USAGE = (
    # metric, help, the overview's field, scale
    ("kvm_edge_cpu_percent", "CPU use, in percent: the host's of all its CPUs, a VM's of its vCPUs, a container's of the host's.",
     "cpu", 1),
    ("kvm_edge_memory_bytes", "Memory in use.", "memory", 1),
    ("kvm_edge_disk_read_bytes_per_second", "Bytes read from disk a second.", "read", 1),
    ("kvm_edge_disk_written_bytes_per_second", "Bytes written to disk a second.", "written", 1),
    ("kvm_edge_network_received_bytes_per_second", "Bytes received a second.", "received", 1),
    ("kvm_edge_network_sent_bytes_per_second", "Bytes sent a second.", "sent", 1),
)
VM_STATES = ("running", "paused", "shut off", "shutting-down", "crashed", "pmsuspended")
CHECK_STATUSES = ("ok", "warning", "problem", "unknown")


def escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def labels(**values):
    shown = ",".join(f'{key}="{escape(value)}"' for key, value in values.items() if value is not None)
    return f"{{{shown}}}" if shown else ""


def number(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    return repr(float(value))


class Writer:
    def __init__(self):
        self.lines = []
        self.declared = set()

    def gauge(self, name, help_text, value, /, **label_values):
        if value is None:
            return
        if name not in self.declared:
            self.declared.add(name)
            self.lines += [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
        self.lines.append(f"{name}{labels(**label_values)} {number(value)}")

    def text(self):
        return "\n".join(self.lines) + "\n"


def render(overview=None, vms=None, alerts=None, health=None, schedules=None, revision=None, applied=None, version=None,
           problems=None):
    """The exposition text. Each argument is the matching UI state, or None when it couldn't be read."""
    out = Writer()
    out.gauge("kvm_edge_up", "1 while KVM Edge's web UI answers.", 1, version=version)
    for name, why in sorted((problems or {}).items()):
        out.gauge("kvm_edge_source_error", "1 for each source of figures that couldn't be read this time.", 1, source=name,
                  error=why)
    for item in (overview or {}).get("objects", []):
        latest = item.get("latest") or {}
        for metric, help_text, field, scale in USAGE:
            value = latest.get(field)
            out.gauge(metric, help_text, None if value is None else value * scale, kind=item["kind"], name=item["name"],
                      key=item["key"])
        if item.get("total") and item["kind"] in ("host", "vm"):
            out.gauge("kvm_edge_memory_total_bytes", "Memory the host has, or a VM is given.", item["total"], kind=item["kind"],
                      name=item["name"], key=item["key"])
    if overview and overview.get("cpus"):
        out.gauge("kvm_edge_host_cpus", "The host's CPUs.", overview["cpus"])
    for vm in vms or []:
        state = vm.get("state")
        for known in VM_STATES:
            out.gauge("kvm_edge_vm_state", "1 for the state each VM is in.", int(state == known), name=vm.get("name"),
                      uuid=vm.get("uuid"), state=known)
        if vm.get("vcpus") is not None:
            out.gauge("kvm_edge_vm_vcpus", "vCPUs each VM is given.", vm["vcpus"], name=vm.get("name"), uuid=vm.get("uuid"))
    if alerts is not None:
        active = alerts.get("active") or []
        out.gauge("kvm_edge_alerts_firing", "Alerts firing now.", sum(1 for item in active if item.get("firing")))
        pending = sum(1 for item in active if not item.get("firing"))
        out.gauge("kvm_edge_alerts_pending", "Problems seen that haven't fired yet.", pending)
        out.gauge("kvm_edge_alert_messages_waiting", "Alert messages waiting to be sent.", alerts.get("waiting", 0))
    for check in (health or {}).get("checks") or []:
        status = check.get("status") if check.get("status") in CHECK_STATUSES else "unknown"
        for known in CHECK_STATUSES:
            out.gauge("kvm_edge_health_check", "1 for each health check's status.", int(status == known), id=check.get("id"),
                      area=check.get("area"), status=known)
    if health is not None:
        out.gauge("kvm_edge_maintenance", "1 while maintenance is on.", bool(health.get("maintenance")))
    for item in (schedules or {}).get("schedules", []):
        last = item.get("last") or {}
        out.gauge("kvm_edge_schedule_enabled", "1 for each scheduled action that's on.", item["enabled"], id=item["id"],
                  name=item.get("name") or item.get("summary"))
        if last.get("outcome"):
            out.gauge("kvm_edge_schedule_last_ok", "1 when a scheduled action's last run worked.", last["outcome"] == "done",
                      id=item["id"], name=item.get("name") or item.get("summary"))
    out.gauge("kvm_edge_config_revision", "The saved configuration's revision.", revision)
    out.gauge("kvm_edge_applied_revision", "The revision applied to the host.", applied)
    if revision is not None and applied is not None:
        out.gauge("kvm_edge_unapplied_changes", "1 when the saved configuration isn't the one applied.", revision != applied)
    return out.text()


class MetricsToken:
    """The one bearer token for scraping /metrics, kept as a SHA-256 hash in metrics-token.json (0600)."""

    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.lock = threading.Lock()

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and isinstance(data.get("hash"), str) else None

    def state(self):
        data = self.load()
        return {"set": data is not None, "createdAt": data.get("createdAt") if data else None}

    def create(self):
        """A new token, returned this once; the old one stops working."""
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        data = {"hash": hashlib.sha256(token.encode()).hexdigest(),
                "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))}
        with self.lock:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".metrics-token-")
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w") as destination:
                    json.dump(data, destination)
                os.replace(pending, self.path)
            finally:
                Path(pending).unlink(missing_ok=True)
        return token

    def revoke(self):
        with self.lock:
            self.path.unlink(missing_ok=True)

    def allows(self, header):
        """Whether an Authorization header carries the token."""
        data = self.load()
        if data is None or not isinstance(header, str) or not header.startswith("Bearer "):
            return False
        offered = hashlib.sha256(header[len("Bearer "):].strip().encode()).hexdigest()
        return hmac.compare_digest(offered, data["hash"])
