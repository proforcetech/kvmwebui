"""Usage over time: the host's, each VM's and each container's CPU, memory, disk and network.

The web UI samples every 15 seconds:

- the host from /proc and /sys, as its own unprivileged user: CPU busy time, memory
  in use (MemTotal less MemAvailable), bytes read and written by its physical disks,
  and bytes through its physical network interfaces;
- running VMs from `virsh -r domstats`, as the VM list reads them: CPU time over the
  VM's vCPUs, memory in use (the guest's count, or what QEMU holds), and bytes
  through their disks and interfaces;
- running containers from their cgroups, which the agent reads as root
  (container_counters): CPU time over the host's CPUs, memory less what the kernel
  can drop at once (as `docker stats` counts it), block I/O, and bytes through the
  container's own network namespace. Containers on the host's network have none.

Rates come from two readings in a row, so the first sample after a start, or after a
VM or container restarts its counters, has none.

Each object keeps three tiers, each a ring of fixed-size buckets averaging what fell
in them: 15 seconds for the last hour, 5 minutes for the last day, and an hour for
the last 30 days. So memory stays bounded however long KVM Edge runs: about 40 KiB
an object, for at most MAX_OBJECTS objects. A bucket nothing was sampled in is
missing, never zero: the chart shows a gap where KVM Edge wasn't running, or the VM
was off. The two coarse tiers are saved to metrics.json every ten minutes and when
the UI stops; the 15-second tier starts afresh.

Containers are kept by name, not ID, so a container Compose recreates keeps its
history. Objects with nothing left in their 30 days are forgotten.
"""

from array import array
import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time

from .hardware import Tree

SAMPLE_SECONDS = 15
SAVE_SECONDS = 600
TIERS = ((15, 240), (300, 288), (3600, 720))  # (seconds a bucket, buckets): an hour, a day, 30 days.
RANGES = {"1h": (3600, 0), "6h": (6 * 3600, 1), "24h": (86400, 1), "7d": (7 * 86400, 2), "30d": (30 * 86400, 2)}
METRICS = ("cpu", "memory", "read", "written", "received", "sent")
MAX_OBJECTS = 300
KEY = re.compile(r"host|vm:[0-9a-f-]{36}|container:[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
SECTOR = 512  # /proc/diskstats counts 512-byte sectors, whatever the disk's own.
CGROUP = "sys/fs/cgroup"


# ---------- reading the host

def host_counters(tree):
    """The host's raw counters: {"cpu": (busy, total) jiffies, "memory", "memoryTotal", "read", "written",
    "received", "sent"} in bytes; a value that can't be read is None."""
    found = dict.fromkeys(("cpu", "memory", "memoryTotal", "read", "written", "received", "sent"))
    stat = tree.read("/proc/stat") or ""
    for line in stat.splitlines():
        parts = line.split()
        if parts and parts[0] == "cpu":
            try:
                numbers = [int(value) for value in parts[1:9]]
            except ValueError:
                break
            numbers += [0] * (8 - len(numbers))
            total = sum(numbers)
            idle = numbers[3] + numbers[4]  # idle and iowait
            found["cpu"] = (total - idle, total)
            break
    memory = {}
    for line in (tree.read("/proc/meminfo") or "").splitlines():
        name, _, rest = line.partition(":")
        if rest.split() and rest.split()[0].isdigit():
            memory[name] = int(rest.split()[0]) * 1024
    if "MemTotal" in memory and "MemAvailable" in memory:
        found["memory"] = memory["MemTotal"] - memory["MemAvailable"]
        found["memoryTotal"] = memory["MemTotal"]
    disks = {name for name in tree.names("/sys/block") if tree.exists(f"/sys/block/{name}/device")}
    read = written = 0
    counted = False
    for line in (tree.read("/proc/diskstats") or "").splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[2] in disks:
            try:
                read += int(parts[5]) * SECTOR
                written += int(parts[9]) * SECTOR
                counted = True
            except ValueError:
                continue
    if counted:
        found["read"], found["written"] = read, written
    received = sent = 0
    counted = False
    for line in (tree.read("/proc/net/dev") or "").splitlines():
        name, separator, rest = line.partition(":")
        name = name.strip()
        fields = rest.split()
        if separator and len(fields) >= 9 and tree.exists(f"/sys/class/net/{name}/device"):
            try:
                received += int(fields[0])
                sent += int(fields[8])
                counted = True
            except ValueError:
                continue
    if counted:
        found["received"], found["sent"] = received, sent
    return found


def namespace_traffic(text):
    """(received, sent) bytes over every interface but lo, from a /proc/PID/net/dev."""
    received = sent = 0
    for line in (text or "").splitlines():
        name, separator, rest = line.partition(":")
        fields = rest.split()
        if separator and name.strip() != "lo" and len(fields) >= 9:
            try:
                received += int(fields[0])
                sent += int(fields[8])
            except ValueError:
                continue
    return received, sent


def container_cgroup(tree, container_id):
    """The container's cgroup (v2) under tree, with the systemd driver or cgroupfs, or None."""
    for path in (f"{CGROUP}/system.slice/docker-{container_id}.scope", f"{CGROUP}/docker/{container_id}"):
        if tree.exists(f"{path}/cgroup.controllers"):
            return path
    return None


def container_counters(docker, tree=None):
    """Each running container's raw counters, read from its cgroup as root. Docker only names them."""
    tree = tree or Tree()
    if not os.path.exists(getattr(docker, "socket_path", "")):
        return {"available": False, "reason": "Docker isn't installed, or isn't running.", "containers": []}
    try:
        listed = docker.request("GET", "/containers/json", timeout=10) or []
    except Exception as error:  # DockerError, or the socket going away.
        return {"available": False, "reason": f"Docker didn't answer: {error}", "containers": []}
    if not tree.exists(f"{CGROUP}/cgroup.controllers"):
        return {"available": False, "reason": "This host uses cgroup v1, whose container counters KVM Edge doesn't read.",
                "containers": []}
    found = []
    for item in listed[:MAX_OBJECTS]:
        container_id = item.get("Id")
        names = item.get("Names") or []
        if not isinstance(container_id, str) or not re.fullmatch(r"[0-9a-f]{64}", container_id):
            continue
        name = names[0].lstrip("/") if names else container_id[:12]
        path = container_cgroup(tree, container_id)
        entry = {"name": name, "id": container_id, "cpuUsec": None, "memory": None, "memoryLimit": None, "read": None,
                 "written": None, "received": None, "sent": None}
        if path:
            for line in (tree.read(f"{path}/cpu.stat") or "").splitlines():
                key, _, value = line.partition(" ")
                if key == "usage_usec" and value.strip().isdigit():
                    entry["cpuUsec"] = int(value)
            current = (tree.read(f"{path}/memory.current") or "").strip()
            if current.isdigit():
                inactive = 0
                for line in (tree.read(f"{path}/memory.stat") or "").splitlines():
                    key, _, value = line.partition(" ")
                    if key == "inactive_file" and value.strip().isdigit():
                        inactive = int(value)
                entry["memory"] = max(int(current) - inactive, 0)
            limit = (tree.read(f"{path}/memory.max") or "").strip()
            entry["memoryLimit"] = int(limit) if limit.isdigit() else None
            io = (tree.read(f"{path}/io.stat") or "")
            if io or tree.exists(f"{path}/io.stat"):
                entry["read"] = sum(int(value) for value in re.findall(r"\brbytes=(\d+)", io))
                entry["written"] = sum(int(value) for value in re.findall(r"\bwbytes=(\d+)", io))
            host_network = (item.get("HostConfig") or {}).get("NetworkMode") == "host"
            pids = (tree.read(f"{path}/cgroup.procs") or "").split()
            if not host_network and pids and pids[0].isdigit():
                traffic = tree.read(f"/proc/{pids[0]}/net/dev")
                if traffic:
                    entry["received"], entry["sent"] = namespace_traffic(traffic)
        found.append(entry)
    return {"available": True, "containers": found, "cpus": os.cpu_count() or 1}


# ---------- keeping it

class Timeline:
    """One object's metrics in three tiers of buckets. Values are averages; a bucket with no samples is None."""

    def __init__(self, kind, name):
        self.kind, self.name, self.seen = kind, name, 0.0
        self.total = None  # Memory it can have, for the chart's scale.
        self.buckets = [array("i", [-1]) * size for _step, size in TIERS]
        self.sums = [{metric: array("f", [0.0]) * size for metric in METRICS} for _step, size in TIERS]
        self.counts = [{metric: array("B", [0]) * size for metric in METRICS} for _step, size in TIERS]

    def add(self, when, values):
        self.seen = when
        for tier, (step, size) in enumerate(TIERS):
            bucket = int(when // step)
            index = bucket % size
            if self.buckets[tier][index] != bucket:
                self.buckets[tier][index] = bucket
                for metric in METRICS:
                    self.sums[tier][metric][index] = 0.0
                    self.counts[tier][metric][index] = 0
            for metric, value in values.items():
                if value is None or metric not in METRICS or not math.isfinite(value):
                    continue
                if self.counts[tier][metric][index] < 255:
                    self.sums[tier][metric][index] += value
                    self.counts[tier][metric][index] += 1

    def values(self, tier, first, last, metric):
        """Averages for buckets first..last of a tier, None where nothing was sampled."""
        step, size = TIERS[tier]
        out = []
        for bucket in range(first, last + 1):
            index = bucket % size
            count = self.counts[tier][metric][index]
            if self.buckets[tier][index] == bucket and count:
                out.append(round(self.sums[tier][metric][index] / count, 2))
            else:
                out.append(None)
        return out

    def latest(self, now):
        """The newest 15-second bucket's values, if it's from the last minute."""
        step, _size = TIERS[0]
        bucket = int(now // step)
        for back in range(4):
            values = {metric: self.values(0, bucket - back, bucket - back, metric)[0] for metric in METRICS}
            if any(value is not None for value in values.values()):
                return values
        return None

    def empty(self, now):
        step, size = TIERS[-1]
        last = int(now // step)
        return not any(last - size < bucket <= last for bucket in self.buckets[-1])

    def saved(self):
        """The two coarse tiers, oldest bucket first, as JSON can hold them."""
        tiers = []
        for tier in (1, 2):
            held = sorted(bucket for bucket in self.buckets[tier] if bucket >= 0)
            if not held:
                tiers.append(None)
                continue
            first, last = held[0], held[-1]
            tiers.append({"first": first, "metrics": {metric: self.values(tier, first, last, metric) for metric in METRICS}})
        return {"kind": self.kind, "name": self.name, "seen": self.seen, "total": self.total, "tiers": tiers}

    def restore(self, data):
        for tier, entry in zip((1, 2), data.get("tiers") or []):
            if not isinstance(entry, dict) or type(entry.get("first")) is not int:
                continue
            step, size = TIERS[tier]
            metrics = entry.get("metrics") if isinstance(entry.get("metrics"), dict) else {}
            length = max((len(values) for values in metrics.values() if isinstance(values, list)), default=0)
            for offset in range(min(length, size)):
                bucket = entry["first"] + offset
                index = bucket % size
                self.buckets[tier][index] = bucket
                for metric in METRICS:
                    values = metrics.get(metric) if isinstance(metrics.get(metric), list) else []
                    value = values[offset] if offset < len(values) else None
                    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
                    self.sums[tier][metric][index] = float(value) if ok else 0.0
                    self.counts[tier][metric][index] = 1 if ok else 0
        if isinstance(data.get("seen"), (int, float)):
            self.seen = float(data["seen"])
        if isinstance(data.get("total"), int):
            self.total = data["total"]


class Metrics:
    """The sampler and its timelines. sample() is called every SAMPLE_SECONDS by start()'s thread, or by tests."""

    def __init__(self, path, host=None, vms=None, domstats=None, containers=None, clock=time.time,
                 monotonic=time.monotonic, cpus=None, log=print):
        self.path = Path(path)
        self.host = host or (lambda: host_counters(Tree()))
        self.vms = vms or (lambda: [])  # [{"uuid", "name", "vcpus", "memoryMiB", "state"}]
        self.domstats = domstats or (lambda: {})  # {name: {field: value}}, as vms.parse_domstats gives
        self.containers = containers or (lambda: {"available": False, "reason": "No agent.", "containers": []})
        self.clock, self.monotonic, self.log = clock, monotonic, log
        self.cpus = cpus or os.cpu_count() or 1
        self.lock = threading.Lock()
        self.timelines = {}
        self.previous = {}  # key -> (monotonic time, counters)
        self.sources = {"host": None, "vms": None, "containers": None}
        self.saved_at = monotonic()
        self.thread = None
        self.load()

    # ---------- the files

    def load(self):
        try:
            with open(self.path, "rb") as source:
                data = json.loads(source.read(64 * 1024 * 1024))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as error:
            self.log(f"Usage history in {self.path} couldn't be read, so it starts afresh: {error}")
            return
        objects = data.get("objects") if isinstance(data, dict) else None
        for key, entry in list((objects or {}).items())[:MAX_OBJECTS]:
            if isinstance(key, str) and KEY.fullmatch(key) and isinstance(entry, dict) \
                    and entry.get("kind") in ("host", "vm", "container") and isinstance(entry.get("name"), str):
                timeline = Timeline(entry["kind"], entry["name"][:255])
                timeline.restore(entry)
                self.timelines[key] = timeline

    def save(self):
        now = self.clock()
        with self.lock:
            for key in [key for key, timeline in self.timelines.items() if timeline.empty(now)]:
                del self.timelines[key]
            data = {"version": 1, "saved": now,
                    "objects": {key: timeline.saved() for key, timeline in self.timelines.items()}}
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".metrics-")
        try:
            with os.fdopen(fd, "w") as target:
                json.dump(data, target, separators=(",", ":"))
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)
        self.saved_at = self.monotonic()

    # ---------- sampling

    @staticmethod
    def rate(before, field, value, seconds):
        """Per second since the last reading, or None at the first one and when a counter went back."""
        old = (before or {}).get(field)
        if value is None or old is None or value < old or seconds <= 0:
            return None
        return (value - old) / seconds

    def record(self, key, kind, name, counters, compute, when, now):
        before = self.previous.get(key)
        seconds = now - before["at"] if before else 0
        values = compute(lambda field: self.rate(before and before["counters"], field, counters.get(field), seconds))
        self.previous[key] = {"at": now, "counters": dict(counters)}
        if key not in self.timelines:
            if len(self.timelines) >= MAX_OBJECTS:
                return
            self.timelines[key] = Timeline(kind, name)
        timeline = self.timelines[key]
        timeline.name = name
        if before:
            timeline.add(when, values)
        else:
            timeline.seen = when

    def sample(self):
        when, now = self.clock(), self.monotonic()
        seen = set()
        with self.lock:
            # The host.
            try:
                host = self.host()
                self.sources["host"] = None
            except OSError as error:
                host, self.sources["host"] = {}, f"/proc couldn't be read: {error}"
            busy_total = host.get("cpu")
            flat = {"busy": busy_total[0] if busy_total else None, "total": busy_total[1] if busy_total else None,
                    **{field: host.get(field) for field in ("read", "written", "received", "sent")}}

            def host_values(rate):
                busy, total = rate("busy"), rate("total")
                return {"cpu": min(100.0, busy / total * 100) if busy is not None and total else None,
                        "memory": host.get("memory"),
                        **{field: rate(field) for field in ("read", "written", "received", "sent")}}
            self.record("host", "host", "This host", flat, host_values, when, now)
            if host.get("memoryTotal"):
                self.timelines["host"].total = host["memoryTotal"]
            seen.add("host")
            # VMs.
            try:
                vms = [vm for vm in self.vms() if vm.get("state") in ("running", "paused", "shutting-down")]
                stats = self.domstats() if vms else {}
                self.sources["vms"] = None
            except OSError as error:
                vms, stats, self.sources["vms"] = [], {}, f"libvirt couldn't be read: {error}"
            for vm in vms:
                own = stats.get(vm.get("name")) or {}
                if not own or not isinstance(vm.get("uuid"), str):
                    continue
                counters = {"cpu": own.get("cpu.time") if isinstance(own.get("cpu.time"), int) else None,
                            "read": counted(own, "block", "rd.bytes"), "written": counted(own, "block", "wr.bytes"),
                            "received": counted(own, "net", "rx.bytes"), "sent": counted(own, "net", "tx.bytes")}
                memory = vm_memory(own)
                vcpus = vm.get("vcpus") if isinstance(vm.get("vcpus"), int) and vm["vcpus"] > 0 else 1

                def vm_values(rate, memory=memory, vcpus=vcpus):
                    cpu = rate("cpu")
                    return {"cpu": min(100.0, cpu / 1e9 / vcpus * 100) if cpu is not None else None, "memory": memory,
                            **{field: rate(field) for field in ("read", "written", "received", "sent")}}
                key = f"vm:{vm['uuid']}"
                self.record(key, "vm", vm.get("name") or vm["uuid"], counters, vm_values, when, now)
                if key in self.timelines and isinstance(vm.get("memoryMiB"), int):
                    self.timelines[key].total = vm["memoryMiB"] * 1024 * 1024
                seen.add(key)
            # Containers.
            try:
                listing = self.containers()
            except OSError as error:
                listing = {"available": False, "reason": str(error), "containers": []}
            self.sources["containers"] = None if listing.get("available") else listing.get("reason")
            cpus = listing.get("cpus") or self.cpus
            for container in listing.get("containers") or []:
                name = container.get("name")
                if not isinstance(name, str) or not KEY.fullmatch(f"container:{name}"):
                    continue
                counters = {"cpu": container.get("cpuUsec"),
                            **{field: container.get(field) for field in ("read", "written", "received", "sent")}}

                def container_values(rate, container=container, cpus=cpus):
                    cpu = rate("cpu")
                    return {"cpu": min(100.0, cpu / 1e6 / cpus * 100) if cpu is not None else None,
                            "memory": container.get("memory"),
                            **{field: rate(field) for field in ("read", "written", "received", "sent")}}
                key = f"container:{name}"
                self.record(key, "container", name, counters, container_values, when, now)
                if key in self.timelines:
                    self.timelines[key].total = container.get("memoryLimit")
                seen.add(key)
            for key in list(self.previous):
                if key not in seen:  # Off, or gone: its next reading starts again.
                    del self.previous[key]
        if self.monotonic() - self.saved_at >= SAVE_SECONDS:
            try:
                self.save()
            except OSError as error:
                self.log(f"Usage history couldn't be saved to {self.path}: {error}")

    def start(self):
        if self.thread:
            return

        def loop():
            while True:
                started = self.monotonic()
                try:
                    self.sample()
                except Exception as error:  # Never let one bad reading end the sampling.
                    self.log(f"Usage sampling failed: {error}")
                time.sleep(max(1.0, SAMPLE_SECONDS - (self.monotonic() - started)))
        self.thread = threading.Thread(target=loop, daemon=True, name="metrics")
        self.thread.start()

    # ---------- answering

    def overview(self):
        """Every object with its latest values, and why a kind of object has none."""
        now = self.clock()
        with self.lock:
            objects = [{"key": key, "kind": timeline.kind, "name": timeline.name, "latest": timeline.latest(now),
                        "total": timeline.total, "seen": round(timeline.seen) or None}
                       for key, timeline in self.timelines.items()]
            sources = dict(self.sources)
        order = {"host": 0, "vm": 1, "container": 2}
        objects.sort(key=lambda item: (order[item["kind"]], item["name"].lower()))
        return {"sampleSeconds": SAMPLE_SECONDS, "cpus": self.cpus, "objects": objects, "sources": sources,
                "ranges": list(RANGES)}

    def series(self, key, span):
        if span not in RANGES:
            raise ValueError(f"range must be one of {', '.join(RANGES)}.")
        seconds, tier = RANGES[span]
        step, _size = TIERS[tier]
        now = self.clock()
        last = int(now // step)
        first = last - seconds // step + 1
        with self.lock:
            timeline = self.timelines.get(key)
            if timeline is None:
                return None
            metrics = {metric: timeline.values(tier, first, last, metric) for metric in METRICS}
            return {"key": key, "kind": timeline.kind, "name": timeline.name, "range": span, "step": step,
                    "start": first * step, "total": timeline.total, "cpus": self.cpus, "metrics": metrics}


def counted(stats, group, field):
    """The sum of a per-device counter over every device, or None when the VM has none listed."""
    count = stats.get(f"{group}.count")
    if not isinstance(count, int):
        return None
    total = 0
    for index in range(count):
        value = stats.get(f"{group}.{index}.{field}")
        total += value if isinstance(value, int) else 0
    return total


def vm_memory(stats):
    """Bytes in use: the guest's own count when its balloon driver gives one, else what QEMU holds."""
    available, unused = stats.get("balloon.available"), stats.get("balloon.unused")
    if isinstance(available, int) and isinstance(unused, int) and available >= unused:
        return (available - unused) * 1024
    if isinstance(stats.get("balloon.rss"), int):
        return stats["balloon.rss"] * 1024
    return None
