"""What this host can do: the software KVM Edge relies on, its versions, and the features
that depend on them.

The agent runs this as root, so it can ask libvirt's system daemon and Docker's socket.
gather() reads the host through a Probe (so tests can supply outputs from older and newer
systems) and returns plain facts; report() turns them into what the Host page shows:

- items: one per piece of software or support, with a status ("ok", "limited",
  "missing", "unknown" or "info"), its version, what it's for, and how to fix it;
- features: {id: {"available": True, False or None, "reason"}}, for the pages that offer
  them. None means it couldn't be told, and the UI offers the feature as before:
  only something known to be missing is held back.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from xml.etree import ElementTree as ET

from .origincerts import CADDY_FOR_CLOUDFLARE, parse_caddy_version

CACHE_SECONDS = 300
VIRSH = ("virsh", "-c", "qemu:///system")
BACKUP_TOOLS = ("openssl", "qemu-img", "zstd", "ssh")
STATUSES = ("ok", "limited", "missing", "unknown", "info")


class Probe:
    """Reads the host. Every method answers None, False or 0 rather than raising."""

    def run(self, *command, timeout=20):
        """A command's output, or None if it isn't installed or fails."""
        if not shutil.which(command[0]):
            return None
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                                  env={**os.environ, "LC_ALL": "C"}, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    def which(self, name):
        return bool(shutil.which(name))

    def exists(self, path):
        return os.path.exists(path)

    def read(self, path):
        try:
            return Path(path).read_text(errors="replace")
        except OSError:
            return ""

    def entries(self, path):
        """How many entries a directory has, or None if it isn't there."""
        try:
            return len(os.listdir(path))
        except OSError:
            return None


# ---------- reading the outputs

def version_in(text, pattern=r"(\d+\.\d+(?:\.\d+)?)"):
    found = re.search(pattern, text or "")
    return found.group(1) if found else None


def parse_virsh_version(text):
    """`virsh version --daemon`: {"library", "daemon", "hypervisor", "hypervisorVersion"}, or None."""
    if not text:
        return None
    library = version_in(text, r"Using library: libvirt (\d+\.\d+\.\d+)")
    daemon = version_in(text, r"Running against daemon: (\d+\.\d+\.\d+)")
    hypervisor = re.search(r"Running hypervisor: (\S+) (\d+\.\d+\.\d+)", text)
    if not (library or daemon):
        return None
    return {"library": library, "daemon": daemon or library,
            "hypervisor": hypervisor.group(1) if hypervisor else None,
            "hypervisorVersion": hypervisor.group(2) if hypervisor else None}


def parse_domcaps(text):
    """`virsh domcapabilities --machine q35`: firmware, TPM, and backup support, or None."""
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError:
        return None
    if root.tag != "domainCapabilities":
        return None

    def values(element, name):
        return [value.text for value in element.findall(f"enum[@name='{name}']/value")] if element is not None else []

    os_ = root.find("os")
    loader = os_.find("loader") if os_ is not None else None
    loaders = [value.text for value in loader.findall("value")] if loader is not None else []
    tpm = root.find("devices/tpm")
    features = root.find("features")
    backup = features.find("backup") if features is not None else None
    vcpu = root.find("vcpu")
    modes = {mode.get("name"): mode for mode in root.findall("cpu/mode") if mode.get("supported") == "yes"}
    return {
        "machine": root.findtext("machine"),
        "cpu": {"hostPassthrough": "host-passthrough" in modes,
                "hostModel": (modes["host-model"].findtext("model") or None) if "host-model" in modes else None,
                "models": sorted({model.text for model in modes["custom"].findall("model")
                                  if model.text and model.get("usable") != "no"}) if "custom" in modes else []},
        "maxVcpus": int(vcpu.get("max")) if vcpu is not None and (vcpu.get("max") or "").isdigit() else None,
        # Firmware autoselection lists "efi" when it found UEFI firmware descriptors; older libvirt only lists loaders.
        "efi": "efi" in values(os_, "firmware") or any("OVMF" in path or "edk2" in path for path in loaders),
        "loaders": loaders,
        "secureBoot": "yes" in values(loader, "secure"),
        "tpm": {"supported": tpm is not None and tpm.get("supported") == "yes",
                "models": values(tpm, "model"), "emulator": "emulator" in values(tpm, "backendModel"),
                "versions": values(tpm, "backendVersion")},
        # Older libvirt doesn't say; None then, rather than no.
        "backup": None if backup is None else backup.get("supported") == "yes",
    }


def parse_pool_types(text):
    """`virsh pool-capabilities`: the pool types this libvirt supports, or None."""
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError:
        return None
    return sorted(pool.get("type") for pool in root.findall("pool") if pool.get("supported") == "yes")


def parse_iptables_backend(text):
    """"nf_tables" or "legacy" from `iptables --version`, or None."""
    found = re.search(r"\((nf_tables|legacy)\)", text or "")
    return found.group(1) if found else None


def gather(probe=None, docker=None, compose=None):
    """Facts about the host. docker() returns Docker's /version answer, or None when there's
    no Docker socket, and raises when Docker doesn't answer; compose() returns Compose's
    version, or None."""
    probe = probe or Probe()
    cpu = probe.read("/proc/cpuinfo")
    accelerated = probe.run(*VIRSH, "domcapabilities", "--virttype", "kvm", "--machine", "q35")
    domcaps = accelerated or probe.run(*VIRSH, "domcapabilities", "--virttype", "qemu", "--machine", "q35")
    facts = {
        "kvm": {"device": probe.exists("/dev/kvm"), "cpu": sorted(set(re.findall(r"\b(vmx|svm)\b", cpu))),
                "accelerated": accelerated is not None},
        "libvirt": parse_virsh_version(probe.run(*VIRSH, "version", "--daemon")),
        "domcaps": parse_domcaps(domcaps),
        "pools": parse_pool_types(probe.run(*VIRSH, "pool-capabilities")),
        "nfsClient": probe.exists("/sbin/mount.nfs") or probe.exists("/usr/sbin/mount.nfs"),
        "swtpm": probe.which("swtpm"),
        "tools": {name: probe.which(name) for name in BACKUP_TOOLS},
        "nft": version_in(probe.run("nft", "--version")),
        "iptables": parse_iptables_backend(probe.run("iptables", "--version")),
        "caddy": (probe.run("caddy", "version") or "").strip() or None,
        "caddyInstalled": probe.which("caddy"),
        "iommuGroups": probe.entries("/sys/kernel/iommu_groups"),
        "docker": None,
        "compose": None,
    }
    if docker:
        try:
            answer = docker()
            facts["docker"] = answer and {"version": answer.get("Version"), "apiVersion": answer.get("ApiVersion")}
        except Exception as error:  # Docker's own errors, a timeout, or a closed socket: all mean "not answering".
            facts["docker"] = {"error": str(error) or "Docker didn't answer."}
    if compose and facts["docker"] is not None:
        try:
            facts["compose"] = compose()
        except Exception:  # Asking Compose failed: as good as not installed, for this report.
            facts["compose"] = None
    return facts


# ---------- what it means

def report(facts, clock=time.time):
    """{"checkedAt", "items": [...], "features": {...}} for the Host page and the pages it gates."""
    items, features = [], {}

    def item(key, area, label, status, detail, version=None, fix=None):
        assert status in STATUSES
        items.append({"id": key, "area": area, "label": label, "status": status, "version": version,
                      "detail": detail, "fix": fix})

    def feature(key, available, reason=None):
        features[key] = {"available": available, "reason": reason}

    # Virtualization.
    kvm, libvirt, domcaps = facts["kvm"], facts["libvirt"], facts["domcaps"]
    if kvm["device"] and kvm["accelerated"]:
        item("kvm", "Virtualization", "KVM acceleration", "ok", "VMs run at full speed on this CPU.")
    elif kvm["device"]:
        item("kvm", "Virtualization", "KVM acceleration", "unknown",
             "/dev/kvm is there, but libvirt couldn't confirm VMs can use it.")
    else:
        item("kvm", "Virtualization", "KVM acceleration", "missing", "Without it, VMs can't start.",
             fix="Turn on virtualization (Intel VT-x or AMD-V) in the firmware settings. In a VM, turn on nested "
                 "virtualization for it." if not kvm["cpu"] else "Load the module: sudo modprobe kvm_intel "
                 "(or kvm_amd)")
    if libvirt:
        hypervisor = f"{libvirt['hypervisor']} {libvirt['hypervisorVersion']}" if libvirt["hypervisorVersion"] else None
        item("libvirt", "Virtualization", "libvirt", "ok", "Runs VMs and their networks.", libvirt["daemon"])
        if hypervisor:
            item("qemu", "Virtualization", "QEMU", "ok", "Emulates the VMs' hardware.", libvirt["hypervisorVersion"])
        else:
            item("qemu", "Virtualization", "QEMU", "missing", "libvirt has no QEMU to run VMs with.",
                 fix="sudo apt install qemu-system-x86")
    else:
        item("libvirt", "Virtualization", "libvirt", "missing", "Runs VMs and their networks; KVM Edge needs it.",
             fix="sudo apt install libvirt-daemon-system")
    # Copy and paste through the graphical console: QEMU's own clipboard agent, which libvirt 8.4 can add.
    numbers = lambda text: tuple(int(part) for part in (text or "0").split(".")[:3])  # noqa: E731
    clipboard = bool(libvirt) and numbers(libvirt["daemon"]) >= (8, 4) and numbers(libvirt["hypervisorVersion"]) >= (6, 1)
    feature("vm.clipboard", clipboard, None if clipboard else
            "Copy and paste through the console needs libvirt 8.4 and QEMU 6.1 or later (Debian 12, Ubuntu 24.04).")
    can_create = bool(libvirt and kvm["device"])
    feature("vm.create", can_create, None if can_create else "VMs need libvirt and KVM acceleration: see the Host page.")

    if domcaps is None:
        reason = "libvirt couldn't say which firmware and devices this host offers." if libvirt else None
        for key in ("vm.uefi", "vm.secureBoot", "vm.tpm", "backups.live"):
            feature(key, None, reason)
    else:
        if domcaps["efi"]:
            item("uefi", "Virtualization", "UEFI firmware", "ok", "For VMs that boot with UEFI, such as Windows 11.")
        else:
            item("uefi", "Virtualization", "UEFI firmware", "missing", "VMs can only boot with BIOS.",
                 fix="sudo apt install ovmf")
        feature("vm.uefi", domcaps["efi"], None if domcaps["efi"] else
                "This host has no UEFI firmware for VMs. Install it with: sudo apt install ovmf")
        secure = domcaps["efi"] and domcaps["secureBoot"]
        item("secureBoot", "Virtualization", "Secure Boot", "ok" if secure else "missing",
             "For Windows 11 VMs." if secure else "UEFI VMs boot without Secure Boot.",
             fix=None if secure else "sudo apt install ovmf")
        feature("vm.secureBoot", secure, None if secure else
                "This host's UEFI firmware has no Secure Boot. Install it with: sudo apt install ovmf")
        tpm = domcaps["tpm"]["supported"] and domcaps["tpm"]["emulator"] and facts["swtpm"]
        item("tpm", "Virtualization", "Emulated TPM", "ok" if tpm else "missing",
             "For Windows 11 VMs." if tpm else "VMs get no TPM, which Windows 11 wants.",
             "2.0" if tpm and "2.0" in domcaps["tpm"]["versions"] else None,
             None if tpm else "sudo apt install swtpm swtpm-tools")
        feature("vm.tpm", bool(tpm), None if tpm else
                "This host can't emulate a TPM. Install it with: sudo apt install swtpm swtpm-tools")
        if domcaps["backup"] is None:
            item("liveBackup", "Backups", "Backups of running VMs", "unknown",
                 "This libvirt doesn't say whether it can back up a running VM.")
        else:
            item("liveBackup", "Backups", "Backups of running VMs", "ok" if domcaps["backup"] else "missing",
                 "Running VMs are backed up without stopping, and scheduled backups can be incremental."
                 if domcaps["backup"] else "Only shut-off VMs can be backed up, and every backup is full.",
                 fix=None if domcaps["backup"] else "Needs libvirt 7.2 or later, with QEMU 4.2 or later.")
        feature("backups.live", domcaps["backup"], None if domcaps["backup"] is not False else
                "This host's libvirt and QEMU can't back up a running VM: shut it down first. That needs "
                "libvirt 7.2 or later, with QEMU 4.2 or later.")

    # Storage.
    pools = facts["pools"]
    netfs = None if pools is None else "netfs" in pools
    if not facts["nfsClient"]:
        item("nfs", "Storage", "NFS storage pools", "missing", "There's no NFS client to mount shares with.",
             fix="sudo apt install nfs-common")
        feature("storage.nfs", False, "This host can't mount NFS shares yet. Install its NFS client: "
                                      "sudo apt install nfs-common")
    elif netfs is False:
        item("nfs", "Storage", "NFS storage pools", "missing", "This libvirt can't use NFS shares.")
        feature("storage.nfs", False, "This host's libvirt can't use NFS shares.")
    else:
        # With a client, and pool types libvirt didn't list, it's left to libvirt to say.
        item("nfs", "Storage", "NFS storage pools", "ok" if netfs else "unknown",
             "Pools on an NFS share." if netfs else "This libvirt doesn't say which pool types it supports.")
        feature("storage.nfs", netfs)
    if pools:
        item("pools", "Storage", "Pool types", "info", "What libvirt here can use. KVM Edge creates directory and NFS "
                                                        "pools.", ", ".join(pools))

    # Backups.
    missing = [name for name, found in facts["tools"].items() if not found]
    packages = {"openssl": "openssl", "qemu-img": "qemu-utils", "zstd": "zstd", "ssh": "openssh-client"}
    item("backupTools", "Backups", "Backup tools", "missing" if "openssl" in missing or "qemu-img" in missing
         else "limited" if missing else "ok",
         "openssl, qemu-img, zstd and ssh are all here." if not missing else f"Missing: {', '.join(missing)}. "
         "The Backups page says what each one is for.",
         fix=f"sudo apt install {' '.join(packages[name] for name in missing)}" if missing else None)

    # Containers.
    docker = facts["docker"]
    if docker is None:
        item("docker", "Containers", "Docker Engine", "missing", "Runs containers and Compose stacks.",
             fix="Rerun install.sh with --with-docker")
        feature("docker", False, "Docker isn't installed on this host.")
    elif docker.get("error"):
        item("docker", "Containers", "Docker Engine", "missing", f"Docker isn't answering: {docker['error']}",
             fix="sudo systemctl start docker")
        feature("docker", False, f"Docker isn't answering: {docker['error']}")
    else:
        item("docker", "Containers", "Docker Engine", "ok", f"API {docker['apiVersion']}." if docker.get("apiVersion")
             else "Runs containers.", docker.get("version"))
        feature("docker", True)
    if docker is not None and not docker.get("error"):
        item("compose", "Containers", "Docker Compose", "ok" if facts["compose"] else "missing",
             "Runs stacks." if facts["compose"] else "Without it, stacks can't be created or started.",
             facts["compose"], None if facts["compose"] else "sudo apt install docker-compose-v2")
        feature("compose", bool(facts["compose"]), None if facts["compose"] else
                "Docker Compose isn't installed. Install it with: sudo apt install docker-compose-v2")
    else:
        feature("compose", False, "Compose needs Docker.")

    # Networking.
    item("nftables", "Networking", "nftables", "ok" if facts["nft"] else "missing",
         "KVM Edge's port forwards and firewall rules." if facts["nft"] else "KVM Edge can't apply its rules without it.",
         facts["nft"], None if facts["nft"] else "sudo apt install nftables")
    if docker is not None and facts["iptables"]:
        item("dockerFirewall", "Networking", "Docker's firewall rules", "info",
             "Docker publishes ports with iptables, through nftables." if facts["iptables"] == "nf_tables" else
             "Docker publishes ports with legacy iptables, beside KVM Edge's nftables rules.",
             facts["iptables"])

    # Websites.
    version = parse_caddy_version(facts["caddy"])
    shown = ".".join(map(str, version)) if version else None
    if not facts["caddyInstalled"]:
        item("caddy", "Websites", "Caddy", "missing", "Serves websites and remote access with HTTPS.",
             fix="Rerun install.sh, which installs it")
        feature("websites", False, "Caddy isn't installed, so websites can't be served.")
        feature("cloudflareProxy", False, "Caddy isn't installed, so websites can't be served.")
    else:
        old = version is not None and version[:2] < CADDY_FOR_CLOUDFLARE
        item("caddy", "Websites", "Caddy", "limited" if old else "ok" if version else "unknown",
             "Serves websites, but not ones behind Cloudflare's proxy, which need Caddy 2.10 or later. Updating "
             "KVM Edge upgrades it from Caddy's own packages." if old else
             "Serves websites and remote access with HTTPS." if version else "Caddy didn't say its version.",
             shown, "sudo kvm-edge update --force" if old else None)
        feature("websites", True)
        feature("cloudflareProxy", None if version is None else not old, (
            f"Caddy {shown} can't serve websites behind Cloudflare's proxy: that needs Caddy 2.10 or later."
            if old else None))

    # For later: passing devices through to VMs needs an IOMMU.
    groups = facts["iommuGroups"]
    item("iommu", "Virtualization", "IOMMU", "info", f"{groups} device groups, for passing devices through to VMs "
         "(not offered yet)." if groups else "Off, or not supported: devices can't be passed through to VMs.",
         str(groups) if groups else None)

    return {"checkedAt": datetime.fromtimestamp(clock(), timezone.utc).isoformat(timespec="seconds")
            .replace("+00:00", "Z"), "items": items, "features": features,
            "cpu": (domcaps or {}).get("cpu") or {"hostPassthrough": None, "hostModel": None, "models": []}}


class Capabilities:
    """The report, kept for a few minutes: it runs a dozen commands."""

    def __init__(self, gather=gather, clock=time.monotonic, seconds=CACHE_SECONDS):
        self.gather, self.clock, self.seconds = gather, clock, seconds
        self.lock = threading.Lock()
        self.cached, self.at = None, 0.0

    def get(self, refresh=False):
        with self.lock:
            if refresh or self.cached is None or self.clock() - self.at > self.seconds:
                self.cached, self.at = report(self.gather()), self.clock()
            return self.cached
