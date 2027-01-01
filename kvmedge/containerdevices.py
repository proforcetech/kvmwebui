"""Host devices, GPUs and extra privileges for standalone containers (16f).

A container may be given character devices of a few known kinds: a GPU's render and card nodes,
serial ports, cameras, sound, HID, I2C, GPIO, the TUN device and raw USB devices. Never a block
device: a disk goes to a VM, or its file system is bound in as a path. Each device is followed
through /sys/dev's class entries to the hardware behind it, and refused when a VM has that
hardware (16c-16e), sharing one inventory; VMs are refused what a container has, the same way.
The cgroup allows reading and writing, or reading alone, and never mknod.

NVIDIA GPUs come through Docker's device requests, only when the NVIDIA runtime is installed.
Added capabilities and privileged mode give a container more of the host than a container
normally has, so each has to be accepted by name before it's saved, like a public port.
"""

import os
import re
import stat

from .docker import DockerError
from .hardware import pci_in
from .stacks import Exposed

MAX_DEVICES = 16
# The real path (links followed), and the sysfs class it's listed in. Raw USB devices are found by bus and number.
NODES = [
    (re.compile(r"/dev/dri/((?:card|renderD)\d+)"), "drm", "a GPU"),
    (re.compile(r"/dev/(tty(?:USB|ACM|S|AMA)\d+)"), "tty", "a serial port"),
    (re.compile(r"/dev/(video\d+)"), "video4linux", "a camera or capture device"),
    (re.compile(r"/dev/(hidraw\d+)"), "hidraw", "a HID device"),
    (re.compile(r"/dev/snd/([A-Za-z0-9]+)"), "sound", "sound"),
    (re.compile(r"/dev/(i2c-\d+)"), "i2c-dev", "an I2C bus"),
    (re.compile(r"/dev/(gpiochip\d+)"), "gpio", "GPIO pins"),
    (re.compile(r"/dev/net/tun"), None, "the TUN device, for VPNs"),
    (re.compile(r"/dev/bus/usb/(\d{3})/(\d{3})"), "usb", "a raw USB device"),
]
PATH = re.compile(r"/dev/[A-Za-z0-9._:/+-]{1,200}")
# Capabilities a container may be given, each accepted by name. Docker already gives a few, such as CHOWN.
CAPABILITIES = ("NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "NET_BROADCAST", "SYS_TIME", "SYS_NICE", "SYS_RESOURCE",
                "IPC_LOCK", "SYS_PTRACE", "AUDIT_WRITE", "SYS_RAWIO", "SYS_ADMIN", "MKNOD", "DAC_READ_SEARCH")


class Elevated(Exposed):
    """A container would have more of the host than containers normally do, and it hasn't been accepted yet."""

    def __init__(self, items, what="This container"):
        self.exposures = items
        DockerError.__init__(self, f"{what} would have more of the host than a container normally does: "
                             + "; ".join(item["text"] for item in items) + ". Accept each to save it.")


def need(condition, message):
    if not condition:
        raise DockerError(message)


def char_device(path):
    """Whether path (on the real host) is a character device node."""
    try:
        return stat.S_ISCHR(os.stat(path).st_mode)
    except OSError:
        return False


def resolve(tree, path, is_char=char_device):
    """(real path, kind's words, sysfs path of the hardware or None) for a device node a container may have."""
    need(isinstance(path, str) and PATH.fullmatch(path) and ".." not in path.split("/"),
         "Give each device as a path under /dev, such as /dev/dri/renderD128.")
    real = tree.target(path)
    need(real is not None, f"{path} isn't on this host.")
    for pattern, klass, words in NODES:
        match = pattern.fullmatch(real)
        if not match:
            continue
        need(is_char(str(tree.path(real))), f"{path} isn't a device node.")
        if klass == "usb":
            return real, words, ("usb", int(match.group(1)), int(match.group(2)))
        sysfs = tree.target(f"/sys/class/{klass}/{match.group(1)}") if klass else None
        return real, words, sysfs
    raise DockerError(f"{path} isn't a kind of device KVM Edge gives containers: a GPU's /dev/dri nodes, serial ports, "
                      "cameras, sound, HID, I2C, GPIO, /dev/net/tun and raw USB devices. Disks go to VMs, or are bound in "
                      "as a path.")


def usb_row(inventory, where):
    """The USB device a sysfs path (or ("usb", bus, number)) is on: the deepest one, so a hub doesn't count."""
    rows = inventory.get("usb", [])
    if isinstance(where, tuple):
        return next((row for row in rows if (row.get("bus"), row.get("device")) == where[1:]), None)
    found = [row for row in rows if row.get("sysfs") and (where == row["sysfs"] or where.startswith(row["sysfs"] + "/"))]
    return max(found, key=lambda row: len(row["sysfs"]), default=None)


def owners(inventory, where):
    """Who has the hardware behind a device node: (VMs, the host's reason or None)."""
    if where is None:
        return [], None
    row = usb_row(inventory, where)
    vms, host = list(row.get("vms") or []) if row else [], None
    if row and row.get("kind") != "hub" and row.get("host"):
        host = row["host"][0]
    sysfs = row.get("sysfs") if isinstance(where, tuple) and row else where
    pci = {item["address"]: item for item in inventory.get("pci", [])}
    for address in pci_in(sysfs if isinstance(sysfs, str) else ""):
        vms += [vm for vm in (pci.get(address) or {}).get("vms") or [] if vm not in vms]
    return vms, host


def sysfs_path(inventory, where):
    if isinstance(where, tuple):
        row = usb_row(inventory, where)
        return row.get("sysfs") if row else None
    return where


def check_devices(devices, tree, inventory, is_char=char_device):
    """Docker's Devices from the spec's [{"path", "readOnly"}], checked against the host and its VMs."""
    need(isinstance(devices, list) and len(devices) <= MAX_DEVICES, f"Give up to {MAX_DEVICES} devices, as a list.")
    found, seen = [], set()
    for item in devices:
        need(isinstance(item, dict) and set(item) <= {"path", "readOnly"}, "Give each device as its path, and readOnly.")
        read_only = item.get("readOnly", False)
        need(type(read_only) is bool, "readOnly must be true or false.")
        real, words, where = resolve(tree, item.get("path"), is_char)
        need(real not in seen, f"{item['path']} is in the list twice.")
        seen.add(real)
        if where is not None:
            need(inventory.get("vmsKnown"), "libvirt didn't list the VMs, so KVM Edge can't tell whether one has the "
                                            f"hardware behind {item['path']}.")
        vms, host = owners(inventory, where)
        need(not vms, f"{item['path']} is {words} on hardware {', '.join(vms)} {'has' if len(vms) == 1 else 'have'}: "
                      "it goes to one at a time.")
        need(not host, f"{item['path']} is {words} on hardware the host needs: {host}.")
        found.append({"PathOnHost": item["path"], "PathInContainer": real, "CgroupPermissions": "r" if read_only else "rw"})
    return found


def check_gpus(gpus, runtimes):
    """Docker's DeviceRequests for NVIDIA GPUs: "all", or a count. runtimes is the set docker info lists."""
    if gpus in (None, "", 0):
        return []
    need(gpus == "all" or (type(gpus) is int and 1 <= gpus <= 16), 'Give GPUs as "all" or a number from 1 to 16.')
    need("nvidia" in runtimes, "Docker has no NVIDIA runtime: install the NVIDIA Container Toolkit "
                               "(nvidia-container-toolkit), run sudo nvidia-ctk runtime configure --runtime=docker, and "
                               "restart Docker. Intel and AMD GPUs are given as their /dev/dri devices instead.")
    return [{"Driver": "nvidia", "Count": -1 if gpus == "all" else gpus, "Capabilities": [["gpu"]]}]


def check_privileges(cap_add, privileged):
    need(isinstance(cap_add, list) and all(isinstance(name, str) for name in cap_add) and len(cap_add) <= len(CAPABILITIES),
         "Give the capabilities to add as a list of their names.")
    names = [name.upper().removeprefix("CAP_") for name in cap_add]
    unknown = [name for name in names if name not in CAPABILITIES]
    need(not unknown, f"KVM Edge doesn't add {', '.join(unknown)}. It adds: {', '.join(CAPABILITIES)}.")
    need(len(set(names)) == len(names), "A capability is in the list twice.")
    need(type(privileged) is bool, "privileged must be true or false.")
    return names


def elevations(devices, gpus, cap_add, privileged):
    """What has to be accepted by name: privileged mode and each added capability. Devices and GPUs are checked
    against the hardware instead, and don't need it."""
    found = []
    if privileged:
        found.append({"key": "privileged", "kind": "privilege",
                      "text": "privileged mode: every device of the host, and nearly everything root can do on it"})
    for name in cap_add:
        found.append({"key": f"cap:{name}", "kind": "privilege", "text": f"the {name} capability"})
    return found


def container_users(docker_containers, tree):
    """{sysfs path or "nvidia": [container names]} for what containers were given, for the VMs' checks.
    docker_containers is Docker's inspect of each container."""
    found = {}
    for item in docker_containers:
        name = (item.get("Name") or "").lstrip("/")
        host = item.get("HostConfig") or {}
        for device in host.get("Devices") or []:
            try:
                real, _words, where = resolve(tree, device.get("PathOnHost"), is_char=lambda path: True)
            except DockerError:
                continue
            key = where if isinstance(where, str) else (f"usb:{where[1]}:{where[2]}" if where else None)
            if key and name not in found.setdefault(key, []):
                found[key].append(name)
        if any(request.get("Driver") == "nvidia" or ["gpu"] in (request.get("Capabilities") or [])
               for request in host.get("DeviceRequests") or []):
            found.setdefault("nvidia", []).append(name)
    return found


def spec_fields(host):
    """The spec's devices, gpus, capAdd and privileged from a container's HostConfig, when KVM Edge can carry them."""
    fields, lost = {}, []
    devices = []
    for device in host.get("Devices") or []:
        path, permissions = device.get("PathOnHost"), device.get("CgroupPermissions") or "rwm"
        if isinstance(path, str) and PATH.fullmatch(path) and permissions in ("r", "rw", "rwm"):
            devices.append({"path": path, "readOnly": permissions == "r"})
        else:
            lost.append("host devices")
    if devices:
        fields["devices"] = devices
    requests = host.get("DeviceRequests") or []
    if requests:
        request = requests[0]
        if len(requests) == 1 and request.get("Driver") in ("nvidia", "") and request.get("Capabilities") == [["gpu"]] \
                and not request.get("DeviceIDs"):
            fields["gpus"] = "all" if request.get("Count") == -1 else request.get("Count")
        else:
            lost.append("GPUs")
    caps = [name.upper().removeprefix("CAP_") for name in host.get("CapAdd") or []]
    if caps:
        if all(name in CAPABILITIES for name in caps):
            fields["capAdd"] = caps
        else:
            lost.append("added capabilities")
    if host.get("Privileged"):
        fields["privileged"] = True
    return fields, sorted(set(lost))
