"""libvirt storage pools and their volumes, read through the read-only socket.

The UI shows each pool's space and volumes, which VMs use each volume, and
which volumes are installer ISOs. Changing storage is the agent's job (volumes.py).
"""

from concurrent.futures import ThreadPoolExecutor
import threading
import time
from xml.etree import ElementTree as ET

from . import discovery
from .machines import POOL_NAME, VOLUME_NAME
from .vms import to_bytes


CACHE_SECONDS = 5
MAX_POOLS = 64
MAX_VOLUMES = 500
# The pools KVM Edge offers to create: libvirt's usual place for disk images, and one for installer ISOs.
STANDARD_POOLS = {
    "default": {"path": "/var/lib/libvirt/images", "purpose": "Disk images"},
    "isos": {"path": "/var/lib/libvirt/isos", "purpose": "Installer ISOs"},
}
# Cloud images KVM Edge can download for new VMs, checked against the checksum list
# published beside each one. Only x86-64 for now; "latest" names stay the same
# when the distribution publishes a new build.
CLOUD_IMAGES = {
    "debian-13": {"label": "Debian 13 (trixie)", "file": "debian-13-genericcloud-amd64.qcow2",
                  "base": "https://cloud.debian.org/images/cloud/trixie/latest/", "sums": "SHA512SUMS",
                  "algorithm": "sha512", "user": "debian", "size": 600 * 1024 ** 2},
    "debian-12": {"label": "Debian 12 (bookworm)", "file": "debian-12-genericcloud-amd64.qcow2",
                  "base": "https://cloud.debian.org/images/cloud/bookworm/latest/", "sums": "SHA512SUMS",
                  "algorithm": "sha512", "user": "debian", "size": 450 * 1024 ** 2},
    "ubuntu-24.04": {"label": "Ubuntu 24.04 LTS", "file": "noble-server-cloudimg-amd64.img",
                     "base": "https://cloud-images.ubuntu.com/noble/current/", "sums": "SHA256SUMS",
                     "algorithm": "sha256", "user": "ubuntu", "size": 600 * 1024 ** 2},
    "ubuntu-22.04": {"label": "Ubuntu 22.04 LTS", "file": "jammy-server-cloudimg-amd64.img",
                     "base": "https://cloud-images.ubuntu.com/jammy/current/", "sums": "SHA256SUMS",
                     "algorithm": "sha256", "user": "ubuntu", "size": 650 * 1024 ** 2},
}


def is_seed(volume):
    """A cloud-init seed disc KVM Edge made for one VM: private to it, so never offered as an ISO."""
    return (volume["name"] or "").endswith("-cidata.iso")


def catalog(pools):
    """The cloud images, each with the pool and volume holding it once downloaded."""
    found = {}
    for pool in pools:
        for volume in pool["volumes"]:
            found.setdefault(volume["name"], {"pool": pool["name"], "name": volume["name"],
                                              "capacity": volume["capacity"]})
    return [{"id": key, "label": image["label"], "file": image["file"], "size": image["size"], "user": image["user"],
             "volume": found.get(image["file"])} for key, image in CLOUD_IMAGES.items()]


def lines(output):
    return [line.strip() for line in (output or "").splitlines() if line.strip()]


def parse_pool(text):
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    return {
        "name": root.findtext("name") or "",
        "type": root.get("type"),
        "path": root.findtext("target/path"),
        "sourceHost": root.find("source/host").get("name") if root.find("source/host") is not None else None,
        "sourcePath": root.find("source/dir").get("path") if root.find("source/dir") is not None else None,
        "sourceFormat": root.find("source/format").get("type") if root.find("source/format") is not None else None,
        "sourceName": root.findtext("source/name"),  # An LVM pool's volume group.
        "capacity": to_bytes(root.find("capacity")),
        "allocation": to_bytes(root.find("allocation")),
        "available": to_bytes(root.find("available")),
    }


def parse_volume(text):
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    format_element = root.find("target/format")
    return {
        "name": root.findtext("name") or "",
        "path": root.findtext("target/path"),
        "capacity": to_bytes(root.find("capacity")),
        "allocation": to_bytes(root.find("allocation")),
        "format": format_element.get("type") if format_element is not None else None,
        "backing": root.findtext("backingStore/path"),
    }


def is_iso(volume):
    return volume["format"] == "iso" or (volume["name"] or "").lower().endswith(".iso")


def volume_names(output):
    """Names from `virsh vol-list --pool P`: name, then path, separated by spaces."""
    names = []
    for line in lines(output):
        name = line.split()[0]
        if VOLUME_NAME.fullmatch(name):
            names.append(name)
    return names


def users(vms):
    """{path: [VM names]} for every disk and CD-ROM of every VM."""
    found = {}
    for vm in vms:
        for disk in vm["disks"]:
            source = disk["source"]
            key = source.get("path") or (f"{source['pool']}/{source['volume']}" if source.get("pool") else None)
            if key:
                found.setdefault(key, [])
                if vm["name"] not in found[key]:
                    found[key].append(vm["name"])
    return found


def gather(vms, virsh=discovery.virsh):
    """Every pool with its volumes, or {"available": False} when libvirt can't be read."""
    listing = virsh("pool-list", "--all", "--name")
    if listing is None:
        return {"available": False, "pools": [], "standard": STANDARD_POOLS, "catalog": catalog([])}
    names = [name for name in lines(listing) if POOL_NAME.fullmatch(name)][:MAX_POOLS]
    active = set(lines(virsh("pool-list", "--name")))
    autostart = set(lines(virsh("pool-list", "--all", "--name", "--autostart")))
    used = users(vms)

    def read_pool(name):
        pool = parse_pool(virsh("pool-dumpxml", name) or "")
        if pool is None:
            return None
        pool.update(active=name in active, autostart=name in autostart, volumes=[])
        if pool["active"]:
            volumes = volume_names(virsh("vol-list", "--pool", name))[:MAX_VOLUMES]
            for volume_name in volumes:
                volume = parse_volume(virsh("vol-dumpxml", "--pool", name, volume_name) or "")
                if volume:
                    pool["volumes"].append(volume)
        return pool

    with ThreadPoolExecutor(max_workers=8) as executor:
        pools = [pool for pool in executor.map(read_pool, names) if pool]
    bases = {}
    for pool in pools:
        for volume in pool["volumes"]:
            if volume["backing"]:
                bases.setdefault(volume["backing"], []).append(f"{pool['name']}/{volume['name']}")
    for pool in pools:
        for volume in pool["volumes"]:
            volume["seed"] = is_seed(volume)
            volume["iso"] = is_iso(volume) and not volume["seed"]
            volume["usedBy"] = used.get(volume["path"], []) + used.get(f"{pool['name']}/{volume['name']}", [])
            volume["baseOf"] = bases.get(volume["path"], [])
        pool["volumes"].sort(key=lambda volume: volume["name"].lower())
        # What its disks could grow to, thin-provisioned: more than the pool holds is overcommitted.
        pool["provisioned"] = sum(volume["capacity"] or 0 for volume in pool["volumes"] if not volume["iso"])
    pools.sort(key=lambda pool: pool["name"].lower())
    return {"available": True, "pools": pools, "standard": STANDARD_POOLS, "catalog": catalog(pools)}


class Reader:
    def __init__(self, vms_reader, virsh=discovery.virsh, seconds=CACHE_SECONDS, clock=time.monotonic):
        self.vms = vms_reader
        self.virsh = virsh
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.cached = None
        self.at = 0.0

    def get(self, refresh=False):
        with self.lock:
            if refresh or self.cached is None or self.clock() - self.at > self.seconds:
                self.cached = gather(self.vms.get(refresh)["vms"], self.virsh)
                self.at = self.clock()
            return self.cached
