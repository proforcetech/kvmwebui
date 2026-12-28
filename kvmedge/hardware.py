"""The host's hardware: disks and their partitions, network interfaces, PCI devices and their
IOMMU groups, and USB devices, each with what uses it.

This only reads. It's the inventory that giving a VM a physical disk, a USB device or a PCI
device will be checked against, so it says, for every device, whether the host itself needs it
(and why), which VMs have it, or that it's free. When it can't tell, it doesn't say "free".

Everything comes from sysfs, /proc and udev's records under /run/udev, through a Tree rooted at
"/", so tests can build a host in a directory. `ip -j address` adds interface addresses when it
answers; the VMs' definitions come from libvirt, through definitions().
"""

import json
import os
from pathlib import Path
import re
from xml.etree import ElementTree as ET

PCI_ADDRESS = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
PCI_IDS = ("/usr/share/misc/pci.ids", "/usr/share/hwdata/pci.ids", "/usr/share/pci.ids")
# Block devices that aren't disks: memory, compressed swap, loop files and network block devices.
NOT_DISKS = re.compile(r"(ram|zram|loop|nbd|fd)\d+")
SYSTEM_MOUNTS = {"/": "the root filesystem", "/boot": "the boot filesystem", "/boot/efi": "the EFI system partition",
                 "/efi": "the EFI system partition", "/usr": "the system's /usr", "/var": "the system's /var"}
# PCI classes by their first byte, for devices pci.ids doesn't name.
PCI_CLASSES = {
    "00": "Device", "01": "Storage controller", "02": "Network controller", "03": "Display controller",
    "04": "Multimedia controller", "05": "Memory controller", "06": "Bridge", "07": "Communication controller",
    "08": "System peripheral", "09": "Input controller", "0b": "Processor", "0c": "Serial bus controller",
    "0d": "Wireless controller", "10": "Encryption controller", "11": "Signal processing controller",
    "12": "Processing accelerator", "13": "Instrumentation",
}
# PCI subclasses that matter here.
PCI_SUBCLASSES = {"0c03": "USB controller", "0c05": "SMBus", "0106": "SATA controller", "0108": "NVMe controller",
                  "0104": "RAID controller", "0107": "SAS controller", "0300": "VGA controller",
                  "0302": "3D controller", "0403": "Audio device", "0200": "Ethernet controller",
                  "0280": "Network controller", "0600": "Host bridge", "0601": "ISA bridge", "0604": "PCI bridge"}
USB_CLASSES = {"01": "audio", "02": "communications", "03": "input", "06": "camera", "07": "printer",
               "08": "storage", "09": "hub", "0a": "communications", "0b": "smart card", "0e": "camera",
               "e0": "wireless", "ef": "other", "ff": "vendor-specific"}


class Tree:
    """The host's files, read under root. Every method answers None or empty rather than raising."""

    def __init__(self, root="/"):
        self.root = Path(root)

    def path(self, path):
        return self.root / path.lstrip("/")

    def read(self, path):
        try:
            return self.path(path).read_text(errors="replace").strip()
        except OSError:
            return None

    def names(self, path):
        try:
            return sorted(os.listdir(self.path(path)))
        except OSError:
            return []

    def exists(self, path):
        return os.path.lexists(self.path(path))

    def target(self, path):
        """Where path leads once its links are followed, as a path inside the tree, or None."""
        if not self.exists(path):
            return None
        resolved = Path(os.path.realpath(self.path(path)))
        root = Path(os.path.realpath(self.root))
        if not resolved.exists():  # A link to nothing leads nowhere.
            return None
        try:
            return "/" + str(resolved.relative_to(root)) if resolved != root else "/"
        except ValueError:
            return None

    def link_name(self, path):
        target = self.target(path)
        return Path(target).name if target else None


# ---------- block devices

def udev(tree, dev):
    """udev's properties for a device (its "major:minor"): {"ID_FS_TYPE": "ext4", ...}."""
    properties = {}
    for line in (tree.read(f"/run/udev/data/b{dev}") or "").splitlines():
        if line.startswith("E:"):
            key, _, value = line[2:].partition("=")
            properties[key] = value
    return properties


def unescape(text):
    """Mount points in /proc are written with octal escapes for spaces and the like."""
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), text)


def device_name(tree, path):
    """A /dev path's block device name, following /dev/mapper and /dev/disk links."""
    if not path or not path.startswith("/dev/"):
        return None
    target = tree.target(path)
    return Path(target or path).name


def mounts(tree, by_dev):
    """{device name: [mount points]} from /proc/self/mountinfo."""
    found = {}
    for line in (tree.read("/proc/self/mountinfo") or "").splitlines():
        fields = line.split()
        if len(fields) < 10 or "-" not in fields:
            continue
        source = fields[fields.index("-") + 2]
        name = by_dev.get(fields[2]) or device_name(tree, source)
        if name:
            point = unescape(fields[4])
            if point not in found.setdefault(name, []):
                found[name].append(point)
    return found


def swaps(tree):
    """Device names used as swap. Swap files are on a mounted filesystem, so they're covered by its mount."""
    names = set()
    for line in (tree.read("/proc/swaps") or "").splitlines()[1:]:
        fields = line.split()
        if fields and fields[1:2] == ["partition"]:
            names.add(device_name(tree, unescape(fields[0])))
    return names - {None}


def disk_links(tree):
    """{device name: {"by-id": [...], "by-path": [...]}}, the stable names udev gives disks."""
    links = {}
    for kind in ("by-id", "by-path"):
        for entry in tree.names(f"/dev/disk/{kind}"):
            name = tree.link_name(f"/dev/disk/{kind}/{entry}")
            if name:
                links.setdefault(name, {}).setdefault(kind, []).append(f"/dev/disk/{kind}/{entry}")
    return links


def stable_id(links):
    """The name to give a VM: by-id from the drive's model and serial before WWNs and EUIs, then by-path."""
    ids = links.get("by-id", [])
    ranked = sorted(ids, key=lambda path: (Path(path).name.startswith(("wwn-", "nvme-eui.", "nvme-nvme.", "dm-", "lvm-",
                                                                         "md-")), path))
    return (ranked or links.get("by-path") or [None])[0]


def holder_kind(device):
    uuid = device.get("dmUuid") or ""
    if device["name"].startswith("md"):
        return "RAID array"
    if uuid.startswith("LVM-"):
        return "LVM volume"
    if uuid.startswith("CRYPT-"):
        return "encrypted volume"
    return "device-mapper volume"


def block_devices(tree):
    """Every block device, by name, as sysfs describes it."""
    devices = {}
    for name in tree.names("/sys/class/block"):
        base = f"/sys/class/block/{name}"
        partition = tree.exists(f"{base}/partition")
        sysfs = tree.target(base) or ""
        disk = f"/sys/class/block/{Path(sysfs).parent.name}" if partition else base
        dev = tree.read(f"{base}/dev")
        devices[name] = {
            "name": name, "dev": dev, "partition": partition, "sysfs": sysfs,
            "parent": Path(sysfs).parent.name if partition else None,
            "size": int(tree.read(f"{base}/size") or 0) * 512,
            "holders": tree.names(f"{base}/holders"),
            "removable": tree.read(f"{disk}/removable") == "1",
            "readOnly": tree.read(f"{base}/ro") == "1",
            "rotational": tree.read(f"{disk}/queue/rotational") == "1",
            "model": tree.read(f"{disk}/device/model"),
            "vendor": tree.read(f"{disk}/device/vendor"),
            "serial": tree.read(f"{disk}/device/serial"),
            "scsiType": tree.read(f"{disk}/device/type"),
            "hasDevice": tree.exists(f"{disk}/device"),
            "dmName": tree.read(f"{base}/dm/name"),
            "dmUuid": tree.read(f"{base}/dm/uuid"),
            "udev": udev(tree, dev) if dev else {},
        }
    return devices


def host_uses(devices, mounted, swapped):
    """{name: [why the host needs it]}, following partitions and the volumes built on a device."""
    reasons, seen = {}, set()

    def of(name):
        if name in reasons:
            return reasons[name]
        if name in seen:  # A loop in sysfs: shouldn't happen, and mustn't hang.
            return []
        seen.add(name)
        device, found = devices.get(name), []
        if device is None:
            return found
        for point in mounted.get(name, []):
            found.append(f"{SYSTEM_MOUNTS[point]}, mounted at {point}" if point in SYSTEM_MOUNTS else f"mounted at {point}")
        if name in swapped:
            found.append("swap")
        for holder in device["holders"]:
            label = devices[holder]["dmName"] or holder if holder in devices else holder
            kind = holder_kind(devices[holder]) if holder in devices else "volume"
            under = of(holder)
            if under:
                found.extend(f"{kind} {label}: {reason}" for reason in under)
            else:
                found.append(f"part of {kind} {label}")
        if not device["partition"]:
            for other in devices.values():
                if other["parent"] == name:
                    found.extend(f"{other['name']}: {reason}" for reason in of(other["name"]))
        reasons[name] = found
        return found

    for name in devices:
        of(name)
    return reasons


def main_reason(reasons):
    """The reason that says most, for a one-line explanation: the root filesystem before /boot, and both before swap."""
    rank = lambda reason: (0 if "root filesystem" in reason else 1 if "boot" in reason or "EFI" in reason  # noqa: E731
                           else 2 if "swap" not in reason else 3)
    return sorted(reasons, key=rank)[0]


def disk_kind(device):
    name, bus = device["name"], device["udev"].get("ID_BUS")
    if device["scsiType"] == "5" or name.startswith("sr"):
        return "optical"
    if name.startswith("nvme"):
        return "NVMe"
    if bus == "usb":
        return "USB"
    if name.startswith("vd"):
        return "virtio"
    if name.startswith("mmcblk"):
        return "SD/MMC"
    return "HDD" if device["rotational"] else "SSD"


# ---------- what VMs use

def vm_devices(definitions):
    """What the VMs' saved and running definitions use: {"disks": {path: [VM]}, "pci": {address: [VM]},
    "usb": [(VM, vendor, product, bus, device)], "nics": {name: [VM]}, "bridges": {name: [VM]}}."""
    used = {"disks": {}, "pci": {}, "usb": [], "nics": {}, "bridges": {}}

    def add(table, key, vm):
        if key and vm not in table.setdefault(key, []):
            table[key].append(vm)

    def number(text):
        try:
            return int(text, 0) if text else None
        except ValueError:
            return None

    for vm, texts in definitions:
        for text in texts:
            try:
                root = ET.fromstring(text)
            except ET.ParseError:
                continue
            for disk in root.findall("devices/disk"):
                source = disk.find("source")
                if source is not None:
                    add(used["disks"], source.get("dev") or source.get("file"), vm)
            for hostdev in root.findall("devices/hostdev"):
                source = hostdev.find("source")
                if source is None:
                    continue
                if hostdev.get("type") == "pci":
                    address = source.find("address")
                    if address is not None:
                        parts = [number(address.get(part)) for part in ("domain", "bus", "slot", "function")]
                        if None not in parts:
                            add(used["pci"], "{:04x}:{:02x}:{:02x}.{:x}".format(*parts), vm)
                elif hostdev.get("type") == "usb":
                    vendor, product, address = source.find("vendor"), source.find("product"), source.find("address")
                    entry = (vm, (vendor.get("id") or "").lower().replace("0x", "") if vendor is not None else None,
                             (product.get("id") or "").lower().replace("0x", "") if product is not None else None,
                             number(address.get("bus")) if address is not None else None,
                             number(address.get("device")) if address is not None else None)
                    if entry not in used["usb"]:
                        used["usb"].append(entry)
            for interface in root.findall("devices/interface"):
                source, target = interface.find("source"), interface.find("target")
                if interface.get("type") == "direct" and source is not None:
                    add(used["nics"], source.get("dev"), vm)
                if interface.get("type") == "bridge" and source is not None:
                    add(used["bridges"], source.get("bridge"), vm)
                if target is not None:
                    add(used["nics"], target.get("dev"), vm)
    return used


def disk_vms(tree, used):
    """{device name: [VMs]} for the VMs given a host block device, by any of its names."""
    found = {}
    for path, names in used["disks"].items():
        name = device_name(tree, path)
        if name:
            for vm in names:
                if vm not in found.setdefault(name, []):
                    found[name].append(vm)
    return found


def disks(tree, used):
    devices = block_devices(tree)
    by_dev = {device["dev"]: name for name, device in devices.items() if device["dev"]}
    mounted, swapped, links = mounts(tree, by_dev), swaps(tree), disk_links(tree)
    host = host_uses(devices, mounted, swapped)
    vms = disk_vms(tree, used)

    def entry(device):
        name, properties = device["name"], device["udev"]
        names = links.get(name, {})
        given = list(vms.get(name, []))
        return {
            "name": name, "path": f"/dev/{name}", "size": device["size"], "readOnly": device["readOnly"],
            "fsType": properties.get("ID_FS_TYPE") or None, "label": properties.get("ID_FS_LABEL") or None,
            "ids": names.get("by-id", []), "paths": names.get("by-path", []), "stableId": stable_id(names),
            "host": host.get(name, []), "vms": given,
        }

    result = []
    for name, device in devices.items():
        if device["partition"] or NOT_DISKS.fullmatch(name) or not device["hasDevice"]:
            continue
        if device["size"] == 0 and disk_kind(device) != "optical":
            continue
        item = entry(device)
        model = " ".join(part for part in (device["vendor"] if device["vendor"] not in (None, "ATA") else None,
                                           device["model"] or device["udev"].get("ID_MODEL")) if part)
        partitions = [entry(other) for other in devices.values() if other["parent"] == name]
        partitions.sort(key=lambda part: (len(part["name"]), part["name"]))
        # A VM given a partition uses the disk too, for the purpose of giving the disk to another.
        item["vms"] += [vm for part in partitions for vm in part["vms"] if vm not in item["vms"]]
        item.update(kind=disk_kind(device), model=model or None, removable=device["removable"],
                    serial=device["serial"] or device["udev"].get("ID_SERIAL_SHORT") or None,
                    partitions=partitions, sysfs=device["sysfs"])
        result.append(item)
    return sorted(result, key=lambda item: (item["kind"] == "optical", item["name"]))


# ---------- network interfaces

def addresses(run):
    """{interface: ["192.0.2.10/24", ...]} from `ip -j address`, or {} when it doesn't answer."""
    if run is None:
        return {}
    try:
        result = run("ip", "-j", "address", check=False)
        listed = json.loads(result.stdout) if result.returncode == 0 else []
    except Exception:  # Addresses are a detail: without ip, or with odd output, they're left out.
        return {}
    return {item.get("ifname"): [f"{info.get('local')}/{info.get('prefixlen')}" for info in item.get("addr_info", [])
                                 if info.get("local") and info.get("scope") != "link"]
            for item in listed if isinstance(item, dict)}


def default_routes(tree):
    """The interfaces that carry a default route, IPv4 or IPv6."""
    found = []
    for line in (tree.read("/proc/net/route") or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and fields[1] == "00000000" and fields[7] == "00000000" and fields[0] not in found:
            found.append(fields[0])
    for line in (tree.read("/proc/net/ipv6_route") or "").splitlines():
        fields = line.split()
        if len(fields) == 10 and fields[0] == "0" * 32 and fields[1] == "00" and fields[9] not in ("lo", *found):
            if fields[4] != "0" * 32:  # Only a route through a gateway; this rules out unreachable defaults.
                found.append(fields[9])
    return found


def nic_kind(tree, name):
    base = f"/sys/class/net/{name}"
    if name == "lo" or tree.read(f"{base}/type") == "772":
        return "loopback"
    if tree.exists(f"{base}/bridge"):
        return "bridge"
    if tree.exists(f"{base}/bonding"):
        return "bond"
    if tree.exists(f"/proc/net/vlan/{name}"):
        return "VLAN"
    if tree.exists(f"{base}/device"):
        return "wireless" if tree.exists(f"{base}/wireless") or tree.exists(f"{base}/phy80211") else "physical"
    if tree.exists(f"{base}/tun_flags"):
        return "tap"
    if tree.read(f"{base}/iflink") not in (None, tree.read(f"{base}/ifindex")):
        return "veth" if name.startswith("veth") else "virtual"
    return "virtual"


def traffic(tree, base):
    """An interface's counters since boot: {"rxBytes", "txBytes", "errors", "dropped"}, or None."""
    def counter(name):
        value = tree.read(f"{base}/statistics/{name}")
        return int(value) if value and value.isdigit() else None

    received, sent = counter("rx_bytes"), counter("tx_bytes")
    if received is None and sent is None:
        return None
    return {"rxBytes": received, "txBytes": sent,
            "errors": sum(counter(name) or 0 for name in ("rx_errors", "tx_errors")),
            "dropped": sum(counter(name) or 0 for name in ("rx_dropped", "tx_dropped"))}


def nics(tree, used, run=None):
    names = [name for name in tree.names("/sys/class/net") if tree.exists(f"/sys/class/net/{name}/address")
             or name == "lo"]
    lower = {name: [entry[len("lower_"):] for entry in tree.names(f"/sys/class/net/{name}") if entry.startswith("lower_")]
             for name in names}
    for name in names:
        lower[name] += [port for port in tree.names(f"/sys/class/net/{name}/brif") if port not in lower[name]]
        lower[name] += [port for port in (tree.read(f"/sys/class/net/{name}/bonding/slaves") or "").split()
                        if port not in lower[name]]
    routes, found = default_routes(tree), addresses(run)
    # The management connection: whatever carries the default route, and what it's built on.
    management, waiting = {}, [(name, "carries the default route (the management connection)") for name in routes]
    while waiting:
        name, why = waiting.pop()
        if name in management:
            continue
        management[name] = why
        waiting += [(port, f"a port of {name}, which carries the default route") for port in lower.get(name, [])]
    result = []
    for name in names:
        base = f"/sys/class/net/{name}"
        kind = nic_kind(tree, name)
        device = tree.target(f"{base}/device") or ""
        pci = Path(device).name if PCI_ADDRESS.fullmatch(Path(device).name) else None
        speed = tree.read(f"{base}/speed")
        host = [management[name]] if name in management else []
        if kind == "loopback":
            host.append("the host's loopback")
        vms = list(used["nics"].get(name, [])) + [vm for vm in used["bridges"].get(name, [])
                                                 if vm not in used["nics"].get(name, [])]
        result.append({
            "name": name, "kind": kind, "mac": tree.read(f"{base}/address") if kind != "loopback" else None,
            "state": tree.read(f"{base}/operstate"), "mtu": int(tree.read(f"{base}/mtu") or 0) or None,
            "speedMbps": int(speed) if speed and speed.isdigit() and int(speed) > 0 else None,
            "driver": tree.link_name(f"{base}/device/driver"), "pci": pci, "sysfs": device or None,
            "master": tree.link_name(f"{base}/master"), "ports": lower[name], "addresses": found.get(name, []),
            "traffic": traffic(tree, base),
            "owner": "Docker" if name == "docker0" or re.fullmatch(r"br-[0-9a-f]{12}", name) else
            "libvirt" if re.fullmatch(r"virbr\d+(-nic)?", name) else None,
            "host": host, "vms": vms,
        })
    # A bridge's VMs include those with a port on it, such as a VM on a libvirt network.
    by_name = {item["name"]: item for item in result}
    for item in result:
        if item["master"] in by_name:
            bridge = by_name[item["master"]]
            bridge["vms"] += [vm for vm in item["vms"] if vm not in bridge["vms"]]
    order = {"physical": 0, "wireless": 1, "bond": 2, "VLAN": 3, "bridge": 4}
    return sorted(result, key=lambda item: (order.get(item["kind"], 5), item["name"]))


# ---------- PCI

def pci_names(tree, wanted):
    """{"vendors": {id: name}, "devices": {(vendor, device): name}, "classes": {"0300": name}} from pci.ids,
    for just the vendors wanted: the file has tens of thousands of lines."""
    names = {"vendors": {}, "devices": {}, "classes": {}}
    text = next((tree.read(path) for path in PCI_IDS if tree.exists(path)), None)
    vendor, klass = None, None
    for line in (text or "").splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("C "):
            code, _, label = line[2:].partition("  ")
            klass, vendor = code.strip(), None
            names["classes"][klass] = label.strip()
        elif not line.startswith("\t"):
            code, _, label = line.partition("  ")
            klass = None
            vendor = code if code in wanted else None
            if vendor:
                names["vendors"][vendor] = label.strip()
        elif not line.startswith("\t\t"):
            code, _, label = line[1:].partition("  ")
            if vendor:
                names["devices"][(vendor, code)] = label.strip()
            elif klass:
                names["classes"][klass + code] = label.strip()
    return names


def pci(tree, used, protect):
    """PCI devices with their IOMMU group. protect is {address: [why the host needs it]}."""
    rows = []
    for address in tree.names("/sys/bus/pci/devices"):
        base = f"/sys/bus/pci/devices/{address}"
        ids = [(tree.read(f"{base}/{part}") or "").lower().replace("0x", "") for part in ("vendor", "device", "class")]
        rows.append({"address": address, "vendorId": ids[0], "deviceId": ids[1], "class": ids[2][:4],
                     "driver": tree.link_name(f"{base}/driver"), "group": tree.link_name(f"{base}/iommu_group"),
                     "bootVga": tree.read(f"{base}/boot_vga") == "1", "sysfs": tree.target(base)})
    names = pci_names(tree, {row["vendorId"] for row in rows})
    for row in rows:
        klass = row["class"]
        row["vendor"] = names["vendors"].get(row["vendorId"])
        row["device"] = names["devices"].get((row["vendorId"], row["deviceId"]))
        row["className"] = (names["classes"].get(klass) or PCI_SUBCLASSES.get(klass)
                            or names["classes"].get(klass[:2]) or PCI_CLASSES.get(klass[:2], "Device"))
        row["bridge"] = klass[:2] == "06"
        row["gpu"] = klass[:2] == "03"
        host = list(protect.get(row["address"], []))
        if row["bridge"]:
            host.append("a bridge in the host's PCI tree")
        if row["bootVga"]:
            host.append("the host's console display")
        row["host"], row["vms"] = host, list(used["pci"].get(row["address"], []))
    # A device can only be given to a VM with the other devices in its IOMMU group (bridges aside),
    # so a device the host needs holds back the rest of its group.
    groups = {}
    for row in rows:
        if row["group"] is not None:
            groups.setdefault(row["group"], []).append(row)
    for row in rows:
        peers = [peer for peer in groups.get(row["group"], []) if peer is not row and not peer["bridge"]]
        row["groupPeers"] = [peer["address"] for peer in peers]
        if not row["bridge"]:
            row["groupHeld"] = [f"{peer['address']} ({peer['host'][0]})" for peer in peers if peer["host"]]
    return sorted(rows, key=lambda row: row["address"])


def pci_in(path):
    """The PCI addresses a sysfs device path passes through, nearest the root first."""
    return [part for part in (path or "").split("/") if PCI_ADDRESS.fullmatch(part)]


# ---------- USB

def usb(tree, used, protect_paths):
    """USB devices other than the controllers' root hubs. protect_paths is {sysfs path: why}, for
    devices the host needs that sit behind a USB device, such as a disk mounted at /srv."""
    rows = []
    for name in tree.names("/sys/bus/usb/devices"):
        if ":" in name or name.startswith("usb"):
            continue
        base = f"/sys/bus/usb/devices/{name}"
        sysfs = tree.target(base) or ""
        klass = (tree.read(f"{base}/bDeviceClass") or "00").lower()
        if klass == "00":  # Each interface says.
            classes = {(tree.read(f"{base}/{entry}/bInterfaceClass") or "").lower() for entry in tree.names(base)
                       if entry.startswith(f"{name}:")} - {""}
            klass = sorted(classes)[0] if len(classes) == 1 else "ef" if classes else "00"
        number = lambda field: int(tree.read(f"{base}/{field}") or 0) or None  # noqa: E731
        row = {"name": name, "vendorId": (tree.read(f"{base}/idVendor") or "").lower(),
               "productId": (tree.read(f"{base}/idProduct") or "").lower(),
               "manufacturer": tree.read(f"{base}/manufacturer"), "product": tree.read(f"{base}/product"),
               "serial": tree.read(f"{base}/serial"), "bus": number("busnum"), "device": number("devnum"),
               "speedMbps": tree.read(f"{base}/speed"), "kind": USB_CLASSES.get(klass, "other"), "sysfs": sysfs,
               "controller": (pci_in(sysfs) or [None])[-1]}
        host = [why for path, why in protect_paths.items() if sysfs and path.startswith(sysfs + "/")]
        if row["kind"] == "hub":
            host.append("a hub: give a VM the devices behind it instead")
        row["host"] = host
        row["vms"] = [vm for vm, vendor, product, bus, device in used["usb"]
                      if (vendor, product) == (row["vendorId"], row["productId"]) and bus in (None, row["bus"])
                      and device in (None, row["device"])]
        rows.append(row)
    return sorted(rows, key=lambda row: (row["bus"] or 0, row["device"] or 0))


# ---------- all of it

def iommu(tree):
    groups = len(tree.names("/sys/kernel/iommu_groups"))
    cmdline = (tree.read("/proc/cmdline") or "").split()
    cpu = tree.read("/proc/cpuinfo") or ""
    vendor = "amd" if "AuthenticAMD" in cpu else "intel"
    hint = None
    if not groups:
        hint = ("Turn on the IOMMU (AMD-Vi, or IOMMU) in the firmware settings." if vendor == "amd" else
                "Turn on VT-d in the firmware settings, then add intel_iommu=on to the kernel command line "
                "(GRUB_CMDLINE_LINUX in /etc/default/grub, then sudo update-grub) and restart.")
    return {"groups": groups, "on": groups > 0, "hint": hint,
            "passthroughMode": "iommu=pt" in cmdline, "vfio": tree.exists("/sys/bus/pci/drivers/vfio-pci")}


def gather(tree=None, definitions=lambda: [], run=None):
    """The inventory: {"disks", "nics", "pci", "usb", "iommu", "vmsKnown"}. definitions() gives
    [(VM name, [definition XML, ...])]; when it fails, VMs' use is unknown, and nothing is called free."""
    tree = tree or Tree()
    try:
        listed, known = definitions(), True
    except Exception:  # libvirt isn't answering: say so, rather than call everything free.
        listed, known = [], False
    used = vm_devices(listed)
    disk_rows = disks(tree, used)
    nic_rows = nics(tree, used, run)
    # PCI devices the host needs: the controllers behind its disks and its management interface.
    protect = {}
    for disk in disk_rows:
        for address in pci_in(disk["sysfs"]) if disk["host"] else []:
            protect.setdefault(address, []).append(f"controls {disk['name']} ({main_reason(disk['host'])})")
    for nic in nic_rows:
        if nic["host"] and nic["sysfs"] and nic["kind"] != "loopback":
            for address in pci_in(nic["sysfs"]):
                protect.setdefault(address, []).append(f"runs {nic['name']} ({nic['host'][0]})")
    paths = {disk["sysfs"]: f"holds {disk['name']} ({main_reason(disk['host'])})" for disk in disk_rows if disk["host"]}
    return {"disks": disk_rows, "nics": nic_rows, "pci": pci(tree, used, protect), "usb": usb(tree, used, paths),
            "iommu": iommu(tree), "vmsKnown": known}
