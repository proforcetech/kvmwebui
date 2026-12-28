"""The host as a system: its release and kernel, uptime and load, CPU and memory, temperatures,
the services KVM Edge works with, the versions of their packages, and whether it needs a restart.

The UI reads this itself, as its own unprivileged user: everything here is readable by anyone
on the host. Files are read through hardware.Tree, and commands through run(), so tests can
supply both.
"""

import os
import re
import socket
import subprocess

from .hardware import Tree

# The services KVM Edge works with, and what each is for. Hosts have one of libvirtd and virtqemud.
SERVICES = (
    ("kvm-edge-ui", "KVM Edge's web UI"),
    ("kvm-edge-agent", "KVM Edge's agent, which makes changes as root"),
    ("kvm-edge-firewall", "Loads KVM Edge's firewall rules at boot"),
    ("libvirtd", "libvirt, which runs the VMs"),
    ("virtqemud", "libvirt's QEMU daemon, which runs the VMs"),
    ("libvirt-guests", "Shuts VMs down cleanly when the host stops, and starts them again"),
    ("docker", "Docker Engine"),
    ("containerd", "Runs Docker's containers"),
    ("caddy", "Serves websites and remote access"),
    ("nftables", "Loads the host's firewall rules at boot"),
    ("ssh", "SSH, and the tunnel to KVM Edge"),
)
PACKAGES = ("qemu-system-x86", "libvirt-daemon-system", "docker-ce", "docker.io", "containerd.io", "caddy", "nftables",
            "ovmf", "swtpm", "openssh-server")
SUSPEND_DEFAULTS = {"ON_BOOT": "start", "ON_SHUTDOWN": "suspend"}  # libvirt-guests' own defaults.


def command(*arguments, timeout=10):
    """A command's standard output, whatever its exit status (systemctl and dpkg-query report
    the parts they found, and fail for the rest), or None when it can't run."""
    try:
        done = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                              env={**os.environ, "LC_ALL": "C"}, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout


def os_release(tree):
    fields = {}
    for line in (tree.read("/etc/os-release") or tree.read("/usr/lib/os-release") or "").splitlines():
        key, _, value = line.partition("=")
        fields[key] = value.strip().strip('"')
    return fields


def meminfo(tree):
    found = {}
    for line in (tree.read("/proc/meminfo") or "").splitlines():
        key, _, value = line.partition(":")
        parts = value.split()
        if parts and parts[0].isdigit():
            found[key] = int(parts[0]) * 1024
    return found


def system(tree, hostname=None, machine=None):
    release = os_release(tree)
    memory = meminfo(tree)
    cpu = tree.read("/proc/cpuinfo") or ""
    uptime = (tree.read("/proc/uptime") or "").split()
    load = (tree.read("/proc/loadavg") or "").split()
    model = re.search(r"^model name\s*:\s*(.+)$", cpu, re.M)
    pending = tree.read("/run/reboot-required.pkgs")
    return {
        "hostname": hostname or socket.gethostname(),
        "os": release.get("PRETTY_NAME") or None, "osId": release.get("ID") or None,
        "osVersion": release.get("VERSION_ID") or None,
        "kernel": tree.read("/proc/sys/kernel/osrelease"), "arch": machine or os.uname().machine,
        "uptimeSeconds": int(float(uptime[0])) if uptime else None,
        "load": [float(value) for value in load[:3]] if len(load) >= 3 else None,
        "cpus": len(re.findall(r"^processor\s*:", cpu, re.M)) or os.cpu_count(),
        "cpuModel": model.group(1).strip() if model else None,
        "memory": {"total": memory.get("MemTotal"), "available": memory.get("MemAvailable"),
                   "swapTotal": memory.get("SwapTotal"), "swapFree": memory.get("SwapFree")},
        "rebootRequired": tree.exists("/run/reboot-required"),
        "rebootPackages": sorted(set((pending or "").split())),
        "updates": updates(tree),
    }


def updates(tree):
    """Ubuntu's count of waiting updates, from update-notifier, or None where it isn't kept."""
    text = tree.read("/var/lib/update-notifier/updates-available")
    if text is None:
        return None
    total = re.search(r"(\d+) updates? can be applied immediately", text)
    security = re.search(r"(\d+) of these updates (?:is a|are) (?:standard )?security updates?", text)
    return {"total": int(total.group(1)) if total else 0, "security": int(security.group(1)) if security else 0}


def temperatures(tree):
    """[{"sensor", "label", "celsius", "high", "critical"}] from hwmon, or thermal zones without it."""
    found = []

    def degrees(path):
        value = tree.read(path)
        try:
            return round(int(value) / 1000, 1) if value is not None else None
        except ValueError:
            return None

    for hwmon in tree.names("/sys/class/hwmon"):
        base = f"/sys/class/hwmon/{hwmon}"
        sensor = tree.read(f"{base}/name") or hwmon
        for entry in tree.names(base):
            match = re.fullmatch(r"temp(\d+)_input", entry)
            if not match:
                continue
            number = match.group(1)
            celsius = degrees(f"{base}/{entry}")
            if celsius is None:
                continue
            found.append({"sensor": sensor, "label": tree.read(f"{base}/temp{number}_label") or f"temp{number}",
                          "celsius": celsius, "high": degrees(f"{base}/temp{number}_max"),
                          "critical": degrees(f"{base}/temp{number}_crit")})
    if not found:
        for zone in tree.names("/sys/class/thermal"):
            if zone.startswith("thermal_zone"):
                celsius = degrees(f"/sys/class/thermal/{zone}/temp")
                if celsius is not None:
                    found.append({"sensor": tree.read(f"/sys/class/thermal/{zone}/type") or zone, "label": zone,
                                  "celsius": celsius, "high": None, "critical": None})
    for item in found:
        limit = item["high"] or item["critical"]
        item["hot"] = bool(limit) and item["celsius"] >= limit - 5
    return found


def parse_show(text):
    """`systemctl show -p ...` for several units: one dict per unit, in order."""
    units, current = [], {}
    for line in (text or "").splitlines():
        if not line.strip():
            if current:
                units.append(current)
                current = {}
            continue
        key, _, value = line.partition("=")
        current[key] = value
    if current:
        units.append(current)
    return units


def services(run=command):
    names = [f"{name}.service" for name, _ in SERVICES]
    shown = parse_show(run("systemctl", "show", "--no-pager", "-p", "Id,LoadState,ActiveState,SubState,UnitFileState",
                           *names))
    by_id = {unit.get("Id"): unit for unit in shown}
    found = []
    for name, purpose in SERVICES:
        unit = by_id.get(f"{name}.service")
        if not unit or unit.get("LoadState") == "not-found":
            continue
        found.append({"name": name, "purpose": purpose, "active": unit.get("ActiveState"), "sub": unit.get("SubState"),
                      "enabled": unit.get("UnitFileState") or None})
    return {"available": bool(shown), "services": found}


def packages(run=command):
    text = run("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n", *PACKAGES)
    found = []
    for line in (text or "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[2] == "installed":
            found.append({"name": parts[0], "version": parts[1]})
    return found


def gather(tree=None, run=command, hostname=None, machine=None):
    tree = tree or Tree()
    return {"system": system(tree, hostname, machine), "temperatures": temperatures(tree), **services(run),
            "packages": packages(run)}


# ---------- what a restart or shutdown does to VMs (read by the agent, as root)

def libvirt_guests(tree, enabled):
    """What libvirt-guests does to running VMs when the host stops: {"enabled", "onShutdown", "onBoot"}."""
    settings = dict(SUSPEND_DEFAULTS)
    for path in ("/usr/libexec/libvirt-guests.sh", "/usr/lib/libvirt/libvirt-guests.sh",
                 "/etc/default/libvirt-guests", "/etc/sysconfig/libvirt-guests"):
        for line in (tree.read(path) or "").splitlines():
            match = re.fullmatch(r"\s*(ON_BOOT|ON_SHUTDOWN)=['\"]?(\w+)['\"]?\s*(#.*)?", line)
            if match:
                settings[match.group(1)] = match.group(2)
    return {"enabled": enabled, "onShutdown": settings["ON_SHUTDOWN"], "onBoot": settings["ON_BOOT"]}
