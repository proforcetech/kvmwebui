"""The host's virtual machines, read through libvirt's read-only socket.

The UI process lists every VM on qemu:///system with its settings, disks,
interfaces, and live use. Changing anything is the agent's job (machines.py).
CPU, disk, and network use are rates, worked out between two readings.
"""

from concurrent.futures import ThreadPoolExecutor
import os
import re
import threading
import time
from xml.etree import ElementTree as ET

from . import discovery


CACHE_SECONDS = 2
MAX_DOMAINS = discovery.MAX_DOMAINS
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# libvirt's domain states (virDomainState), as numbers in domstats.
STATES = {0: "unknown", 1: "running", 2: "running", 3: "paused", 4: "shutting-down", 5: "shut-off", 6: "crashed",
          7: "suspended"}
UNITS = {"b": 1, "bytes": 1, "k": 1024, "kib": 1024, "kb": 1000, "m": 1024 ** 2, "mib": 1024 ** 2, "mb": 1000 ** 2,
         "g": 1024 ** 3, "gib": 1024 ** 3, "gb": 1000 ** 3, "t": 1024 ** 4, "tib": 1024 ** 4, "tb": 1000 ** 4}


def to_bytes(element):
    """A libvirt size element (<memory unit='KiB'>…</memory>) in bytes, or None."""
    if element is None or not (element.text or "").strip().isdigit():
        return None
    return int(element.text.strip()) * UNITS.get(element.get("unit", "KiB").lower(), 1024)


def mib(value):
    return None if value is None else value // (1024 * 1024)


def disk_source(disk):
    """Where a disk's data lives, as {kind, path} or {kind, pool, volume}."""
    source = disk.find("source")
    kind = disk.get("type", "file")
    if source is None:
        return {"kind": kind, "path": None}  # An empty CD-ROM drive.
    if kind == "volume":
        return {"kind": kind, "pool": source.get("pool"), "volume": source.get("volume"), "path": None}
    if kind == "network":
        return {"kind": kind, "path": None, "protocol": source.get("protocol"), "name": source.get("name")}
    return {"kind": kind, "path": source.get("file") or source.get("dev") or source.get("dir")}


CHANNELS = {"org.qemu.guest_agent.0": "QEMU guest agent", "com.redhat.spice.0": "SPICE agent"}
# Devices listed elsewhere in the hardware table, or not worth a row.
LISTED = {"disk", "interface", "emulator"}


def text_of(element, path, attribute):
    found = element.find(path) if path else element
    return found.get(attribute) if found is not None else None


def device(kind, key, label, detail, **extra):
    return {"kind": kind, "key": key, "label": label, "detail": detail, **extra}


def hex_id(text):
    """A USB ID as four lowercase hex digits: 0x10C4 and 10c4 are both 10c4."""
    text = (text or "").lower()
    return (text[2:] if text.startswith("0x") else text).rjust(4, "0")[-4:] if text else "????"


USB_DEVICES = "/sys/bus/usb/devices"


def usb_plugged(vendor, product, bus=None, number=None, root=None):
    """{"label"} for a plugged-in USB device with these IDs (and bus and device numbers, when given), or None.
    sysfs is readable by anyone, so the UI reads it itself."""
    root = root or USB_DEVICES
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return None
    for name in names:
        if ":" in name or name.startswith("usb"):
            continue
        read = lambda field: _read(os.path.join(root, name, field))  # noqa: E731
        if (read("idVendor"), read("idProduct")) != (vendor, product):
            continue
        if bus and number and (read("busnum"), read("devnum")) != (str(int(bus, 0)), str(int(number, 0))):
            continue
        label = " ".join(part for part in (read("manufacturer"), read("product")) if part) or f"{vendor}:{product}"
        return {"label": label}
    return None


def _read(path):
    try:
        with open(path) as handle:
            return handle.read().strip().lower() if path.endswith(("idVendor", "idProduct")) else handle.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


def describe_device(element, index):
    """One device other than a disk or network interface, for the hardware table."""
    tag = element.tag
    if tag == "controller":
        kind, model = element.get("type"), element.get("model")
        return device("controller", f"controller:{kind}:{element.get('index', index)}",
                      f"{(kind or 'unknown').upper() if kind in ('usb', 'sata', 'scsi', 'ide', 'pci') else kind} controller",
                      model or "", type=kind, model=model)
    if tag == "video":
        model = text_of(element, "model", "type")
        vram = text_of(element, "model", "vram")
        return device("video", f"video:{index}", "Video", f"{model or 'default'}"
                      + (f", {int(vram) // 1024} MiB" if vram and vram.isdigit() and int(vram) >= 1024 else ""), model=model)
    if tag == "graphics":
        kind = element.get("type")
        listen = element.get("listen") or text_of(element, "listen", "address")
        return device("graphics", f"graphics:{kind}", "Display", f"{(kind or '').upper()}"
                      + (f", listening on {listen}" if listen else ""), type=kind, listen=listen)
    if tag == "sound":
        return device("sound", f"sound:{index}", "Sound", element.get("model") or "", model=element.get("model"))
    if tag == "input":
        kind, bus = element.get("type"), element.get("bus")
        return device("input", f"input:{kind}:{bus}", (kind or "input").capitalize(), bus or "", type=kind, bus=bus)
    if tag == "channel":
        name = text_of(element, "target", "name")
        if element.get("type") == "qemu-vdagent":
            copy = text_of(element, "source/clipboard", "copypaste") == "yes"
            return device("channel", f"channel:{name or index}", "Clipboard agent",
                          "copy and paste through the console" if copy else "without copy and paste", name=name,
                          clipboard=copy)
        return device("channel", f"channel:{name or index}", CHANNELS.get(name, "Channel"), name or element.get("type") or "",
                      name=name)
    if tag in ("serial", "console", "parallel"):
        port = text_of(element, "target", "port") or str(index)
        return device(tag, f"{tag}:{port}", {"serial": "Serial port", "console": "Console", "parallel": "Parallel port"}[tag],
                      element.get("type") or "", type=element.get("type"))
    if tag == "rng":
        backend = element.find("backend")
        return device("rng", f"rng:{index}", "Random number generator",
                      f"{element.get('model') or ''}, from {(backend.text or '').strip() if backend is not None else 'the host'}",
                      model=element.get("model"))
    if tag == "watchdog":
        return device("watchdog", f"watchdog:{index}", "Watchdog",
                      f"{element.get('model') or ''}, then {element.get('action') or 'reset'}", model=element.get("model"))
    if tag == "tpm":
        backend = element.find("backend")
        version = backend.get("version") if backend is not None else None
        return device("tpm", f"tpm:{index}", "TPM", ", ".join(item for item in (
            element.get("model"), backend.get("type") if backend is not None else None,
            f"version {version}" if version else None) if item), model=element.get("model"))
    if tag == "memballoon":
        return device("memballoon", "memballoon", "Memory balloon", element.get("model") or "", model=element.get("model"))
    if tag == "hostdev":
        kind = element.get("type")
        source = element.find("source")
        if kind == "usb" and source is not None:
            vendor, product = (hex_id(text_of(source, name, "id")) for name in ("vendor", "product"))
            bus, number = text_of(source, "address", "bus"), text_of(source, "address", "device")
            port = f"{bus}.{number}" if bus and number else None
            plugged = usb_plugged(vendor, product, bus, number)
            what = (f"{plugged['label'] if plugged else f'{vendor}:{product}'}"
                    + (f", in port {bus}-{number} only" if port else "") + ("" if plugged else ", not plugged in"))
            return device("hostdev", f"hostdev:usb:{vendor}:{product}" + (f":{port}" if port else ""), "Host USB device",
                          what, type=kind, vendorId=vendor, productId=product, present=bool(plugged))
        if source is not None and source.find("address") is not None:
            address = source.find("address")
            what = ":".join(address.get(part, "?").replace("0x", "") for part in ("domain", "bus", "slot")) \
                + "." + address.get("function", "0").replace("0x", "")
        else:
            what = ""
        return device("hostdev", f"hostdev:{kind}:{what or index}", f"Host {(kind or '').upper()} device", what, type=kind)
    if tag == "filesystem":
        return device("filesystem", f"filesystem:{text_of(element, 'target', 'dir') or index}", "Shared folder",
                      f"{text_of(element, 'source', 'dir') or '?'} as {text_of(element, 'target', 'dir') or '?'}"
                      + (f" ({text_of(element, 'driver', 'type')})" if text_of(element, "driver", "type") else ""))
    return device(tag, f"{tag}:{index}", tag.capitalize(), element.get("model") or element.get("type") or "")


def devices(root):
    """Every device but disks and interfaces, which are listed on their own. PCI controllers, of
    which a q35 machine has many, are one row."""
    found, pci = [], 0
    counts = {}
    for element in root.find("devices") if root.find("devices") is not None else []:
        if element.tag in LISTED:
            continue
        if element.tag == "controller" and element.get("type") == "pci":
            pci += 1
            continue
        index = counts.get(element.tag, 0)
        counts[element.tag] = index + 1
        found.append(describe_device(element, index))
    if pci:
        found.insert(0, device("controller", "controller:pci", "PCI controllers", f"{pci} (bus and ports)", type="pci"))
    return found


def boot_order(root):
    """The boot sequence: per-device <boot order>, else <os><boot dev>."""
    ordered = []
    for disk in root.findall("devices/disk"):
        order = text_of(disk, "boot", "order")
        if order and order.isdigit():
            ordered.append((int(order), f"disk:{text_of(disk, 'target', 'dev')}"))
    for interface in root.findall("devices/interface"):
        order = text_of(interface, "boot", "order")
        if order and order.isdigit():
            ordered.append((int(order), f"nic:{(text_of(interface, 'mac', 'address') or '').lower()}"))
    if ordered:
        return [key for _, key in sorted(ordered)]
    return [f"dev:{item.get('dev')}" for item in root.findall("os/boot") if item.get("dev")]


def shown(field, value):
    """A disk setting in words, for the list of what changes at the next start."""
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None:
        return "default" if field in ("cache", "io", "discard", "bus", "format") else "none"
    if field == "bytesPerSec":
        return f"{value // (1024 * 1024)} MiB/s"
    return str(value)


def disk_tuning(disk):
    """A disk's cache and I/O settings, serial, and I/O limits, as KVM Edge shows and edits them."""
    driver = disk.find("driver")
    iotune = disk.find("iotune")
    limits = {child.tag: child.text for child in (iotune if iotune is not None else [])}
    def number(tag):
        text = (limits.get(tag) or "").strip()
        return int(text) if text.isdigit() and int(text) else None
    serial = disk.findtext("serial")
    return {
        "cache": driver.get("cache") if driver is not None else None,
        "io": driver.get("io") if driver is not None else None,
        "discard": driver.get("discard") if driver is not None else None,
        "serial": serial.strip() if serial else None,
        "iops": number("total_iops_sec"),
        "bytesPerSec": number("total_bytes_sec"),
        # Limits split by reads and writes, or by burst, are left to virsh: KVM Edge edits totals only.
        "otherLimits": sorted(tag for tag in limits if tag not in ("total_iops_sec", "total_bytes_sec")),
    }


def nic_words(field, value):
    """An interface setting in words: its cable, MTU, or a limit in Mbit/s (libvirt keeps kilobytes a second)."""
    if field == "link":
        return "unplugged" if value == "down" else "plugged in"
    if not value:
        return "none"
    return f"{value * 8 / 1000:g} Mbit/s" if field.endswith("KBps") else str(value)


def interface_tuning(interface):
    """An interface's MTU and its average bandwidth limits, in kilobytes a second as libvirt keeps them."""
    mtu = interface.find("mtu")
    limits = {}
    for direction in ("inbound", "outbound"):
        element = interface.find(f"bandwidth/{direction}")
        average = element.get("average") if element is not None else None
        limits[direction] = int(average) if average and average.isdigit() and int(average) else None
    size = mtu.get("size") if mtu is not None else None
    return {"mtu": int(size) if size and size.isdigit() else None, "inboundKBps": limits["inbound"],
            "outboundKBps": limits["outbound"]}


def secure_boot(os_element):
    """Whether UEFI firmware boots with Secure Boot: asked for by feature, or a secure loader."""
    if os_element is None:
        return False
    for feature in os_element.findall("firmware/feature"):
        if feature.get("name") == "secure-boot":
            return feature.get("enabled") == "yes"
    loader = os_element.find("loader")
    return loader is not None and loader.get("secure") == "yes"


def boot_keys(parsed):
    """The boot sequence as device keys, with <os><boot dev> expanded: "hd" is the disks,
    "cdrom" the drives, and "network" the interfaces, each in definition order."""
    kinds = {"hd": [f"disk:{disk['target']}" for disk in parsed["disks"] if disk["device"] == "disk"],
             "cdrom": [f"disk:{disk['target']}" for disk in parsed["disks"] if disk["device"] == "cdrom"],
             "network": [f"nic:{nic['mac']}" for nic in parsed["interfaces"] if nic["mac"]]}
    keys = []
    for key in parsed["boot"]:
        for item in kinds.get(key[4:], []) if key.startswith("dev:") else [key]:
            if item not in keys:
                keys.append(item)
    return keys


def expand_cpus(text):
    """"0-3,6" as [0, 1, 2, 3, 6], or None if it isn't such a list."""
    if not isinstance(text, str) or not re.fullmatch(r"\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*", text):
        return None
    found = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        first, last = int(first), int(last or first)
        if last < first or last - first > 1024:
            return None
        found += range(first, last + 1)
    return sorted(set(found))


def cpu_settings(root):
    """The CPU model, topology and placement KVM Edge shows and edits."""
    cpu = root.find("cpu")
    vcpu = root.find("vcpu")
    topology = cpu.find("topology") if cpu is not None else None
    model = cpu.find("model") if cpu is not None else None
    pins = {item.get("vcpu"): item.get("cpuset") for item in root.findall("cputune/vcpupin")}

    def level(name):
        try:
            return int(topology.get(name, "1")) if topology is not None else None
        except ValueError:
            return None
    return {
        "mode": (cpu.get("mode") or ("custom" if model is not None else None)) if cpu is not None else None,
        "model": (model.text or "").strip() or None if model is not None else None,
        "topology": None if topology is None else {name: level(name) for name in ("sockets", "dies", "cores", "threads")},
        "cpuset": vcpu.get("cpuset") if vcpu is not None else None,
        "pinned": [pins[key] for key in sorted(pins, key=lambda key: int(key) if (key or "").isdigit() else 0)],
        "numa": cpu is not None and cpu.find("numa") is not None,
    }


def balloon_settings(root):
    balloon = root.find("devices/memballoon")
    return {"balloon": None if balloon is None else balloon.get("model"),
            "freePageReporting": balloon is not None and balloon.get("freePageReporting") == "on"}


def cpu_words(cpu):
    """The CPU settings in a few words, for the list of what changes at the next start."""
    model = {"host-passthrough": "the host's CPU", "host-model": "a copy of the host's CPU model"}.get(
        cpu.get("mode"), cpu.get("model") or "the default model")
    topology = cpu.get("topology")
    shape = f", {topology['sockets']}×{topology['cores']}×{topology['threads']}" if topology else ""
    placed = f", pinned to {', '.join(cpu['pinned'])}" if cpu.get("pinned") else \
        f", on host CPUs {cpu['cpuset']}" if cpu.get("cpuset") else ""
    return f"{model}{shape}{placed}"


def parse_domain(text):
    """The parts of a domain definition the UI shows and edits, or None."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    uuid = (root.findtext("uuid") or "").strip().lower()
    vcpu = root.find("vcpu")
    try:
        maximum = int((vcpu.text or "1").strip()) if vcpu is not None else 1
        current = int(vcpu.get("current", maximum)) if vcpu is not None else maximum
    except ValueError:
        maximum = current = 1
    os_element = root.find("os")
    loader = os_element.find("loader") if os_element is not None else None
    os_type = os_element.find("type") if os_element is not None else None
    efi = (os_element is not None and os_element.get("firmware") == "efi") or (
        loader is not None and (loader.get("type") == "pflash" or "OVMF" in (loader.text or "")
                                or "AAVMF" in (loader.text or "")))
    disks = []
    for disk in root.findall("devices/disk"):
        target = disk.find("target")
        driver = disk.find("driver")
        disks.append({
            "target": target.get("dev") if target is not None else None,
            "bus": target.get("bus") if target is not None else None,
            "device": disk.get("device", "disk"),
            "format": driver.get("type") if driver is not None else None,
            "readonly": disk.find("readonly") is not None,
            "source": disk_source(disk),
            **disk_tuning(disk),
        })
    interfaces = []
    for interface in root.findall("devices/interface"):
        mac = interface.find("mac")
        source = interface.find("source")
        model = interface.find("model")
        target = interface.find("target")
        link = interface.find("link")
        interfaces.append({
            "mac": (mac.get("address") or "").lower() if mac is not None else None,
            "type": interface.get("type"),
            "network": source.get("network") if source is not None else None,
            "bridge": source.get("bridge") if source is not None else None,
            "model": model.get("type") if model is not None else None,
            "tap": target.get("dev") if target is not None else None,
            "link": link.get("state") if link is not None else None,
            **interface_tuning(interface),
        })
    return {
        "uuid": uuid,
        "name": root.findtext("name") or "",
        "title": (root.findtext("title") or "").strip(),
        "description": (root.findtext("description") or "").strip(),
        "vcpus": current,
        "maxVcpus": maximum,
        "memoryMiB": mib(to_bytes(root.find("currentMemory")) or to_bytes(root.find("memory"))),
        "maxMemoryMiB": mib(to_bytes(root.find("memory"))),
        "firmware": "UEFI" if efi else "BIOS",
        "secureBoot": secure_boot(os_element),
        "nvram": (os_element.findtext("nvram") or "").strip() or None if os_element is not None else None,
        "tpm": root.find("devices/tpm") is not None,
        "machine": os_type.get("machine") if os_type is not None else None,
        "arch": os_type.get("arch") if os_type is not None else None,
        "disks": disks,
        "interfaces": interfaces,
        "graphics": [item.get("type") for item in root.findall("devices/graphics") if item.get("type")],
        "devices": devices(root),
        "boot": boot_order(root),
        "cpu": cpu_settings(root),
        **balloon_settings(root),
        # Layouts KVM Edge doesn't edit: changing the CPU or memory count would need them redone.
        "fixedLayout": {
            "vcpus": root.find("vcpus") is not None,
            "memory": root.find("cpu/numa/cell") is not None,
        },
    }


def parse_domstats(text):
    """`virsh domstats` output as {name: {field: value}}, numbers converted."""
    stats, current = {}, None
    for line in (text or "").splitlines():
        heading = re.fullmatch(r"Domain: '(.*)'", line.strip())
        if heading:
            current = stats.setdefault(heading.group(1), {})
            continue
        key, separator, value = line.strip().partition("=")
        if current is None or not separator:
            continue
        try:
            current[key] = int(value)
        except ValueError:
            try:
                current[key] = float(value)
            except ValueError:
                current[key] = value
    return stats


def counted(stats, group, field):
    """The sum of a per-device counter, such as block.N.rd.bytes, over every device."""
    total = 0
    for index in range(stats.get(f"{group}.count", 0) if isinstance(stats.get(f"{group}.count"), int) else 0):
        value = stats.get(f"{group}.{index}.{field}")
        total += value if isinstance(value, int) else 0
    return total


def disk_sizes(stats):
    """{target: {capacity, allocation}} in bytes, from domstats' block group."""
    sizes = {}
    count = stats.get("block.count")
    for index in range(count if isinstance(count, int) else 0):
        name = stats.get(f"block.{index}.name")
        if isinstance(name, str):
            sizes[name] = {key: stats.get(f"block.{index}.{key}") for key in ("capacity", "allocation")
                           if isinstance(stats.get(f"block.{index}.{key}"), int)}
    return sizes


def memory_used(stats):
    """Memory in use, as {mib, by}: the guest's own count when its balloon driver
    reports one, else what QEMU holds on the host."""
    available, unused = stats.get("balloon.available"), stats.get("balloon.unused")
    if isinstance(available, int) and isinstance(unused, int) and available >= unused:
        return {"mib": (available - unused) // 1024, "by": "guest"}
    if isinstance(stats.get("balloon.rss"), int):
        return {"mib": stats["balloon.rss"] // 1024, "by": "host"}
    return None


class Usage:
    """Rates between two readings of a VM's counters."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.previous = {}

    def update(self, uuid, stats, vcpus):
        now = self.clock()
        sample = {
            "cpu": stats.get("cpu.time") if isinstance(stats.get("cpu.time"), int) else None,
            "read": counted(stats, "block", "rd.bytes"), "written": counted(stats, "block", "wr.bytes"),
            "received": counted(stats, "net", "rx.bytes"), "sent": counted(stats, "net", "tx.bytes"),
        }
        before = self.previous.get(uuid)
        self.previous[uuid] = (now, sample)
        rates = {"cpuPercent": None, "readPerSecond": None, "writtenPerSecond": None,
                 "receivedPerSecond": None, "sentPerSecond": None}
        if not before or now - before[0] < 0.5:
            return rates
        seconds = now - before[0]
        old = before[1]
        if sample["cpu"] is not None and old["cpu"] is not None and sample["cpu"] >= old["cpu"]:
            share = (sample["cpu"] - old["cpu"]) / 1e9 / seconds / max(1, vcpus) * 100
            rates["cpuPercent"] = round(min(100.0, share), 1)
        for key, rate in (("read", "readPerSecond"), ("written", "writtenPerSecond"),
                          ("received", "receivedPerSecond"), ("sent", "sentPerSecond")):
            if sample[key] >= old[key]:  # Counters restart with the VM.
                rates[rate] = round((sample[key] - old[key]) / seconds)
        return rates

    def forget(self, keep):
        for uuid in list(self.previous):
            if uuid not in keep:
                del self.previous[uuid]


def host_capacity():
    """This host's logical CPUs and memory, the most one VM can be given."""
    memory = None
    try:
        with open("/proc/meminfo") as source:
            for line in source:
                if line.startswith("MemTotal:"):
                    memory = int(line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        pass
    return {"cpus": os.cpu_count() or 1, "memoryMiB": memory}


def lines(output):
    return [line.strip() for line in (output or "").splitlines() if line.strip()]


def media(disk):
    source = disk["source"]
    if source.get("kind") == "volume":
        return f"{source.get('pool')}/{source.get('volume')}"
    return source.get("path") or source.get("name")


def pending_changes(live, saved):
    """What differs between the running definition and the saved one, which the VM gets when it's
    shut down and started again: each {"key", "text"}, as the hardware table keys devices."""
    changes = []
    labels = {"vcpus": "vCPUs", "memoryMiB": "Memory", "name": "Name", "firmware": "Firmware", "machine": "Machine type"}
    for key, label in labels.items():
        if saved.get(key) != live.get(key):
            unit = " MiB" if key == "memoryMiB" else ""
            changes.append({"key": key, "text": f"{label}: {live.get(key)}{unit} now, {saved.get(key)}{unit} at next start"})
    kinds = {"disk": "Disk", "cdrom": "CD-ROM drive", "floppy": "Floppy drive", "lun": "LUN"}
    running = {disk["target"]: disk for disk in live["disks"]}
    stored = {disk["target"]: disk for disk in saved["disks"]}
    for target in sorted(set(running) | set(stored)):
        now, later = running.get(target), stored.get(target)
        what = kinds.get((later or now)["device"], "Disk")
        key = f"disk:{target}"
        if now is None:
            changes.append({"key": key, "text": f"{what} {target}: added at next start"})
        elif later is None:
            changes.append({"key": key, "text": f"{what} {target}: attached until the VM stops, not in its saved settings"})
        else:
            if media(now) != media(later):
                changes.append({"key": key, "text": f"{what} {target}: {media(now) or 'empty'} now, "
                                                    f"{media(later) or 'empty'} at next start"})
            for field, label in (("bus", "bus"), ("format", "format"), ("readonly", "read-only"), ("cache", "cache"),
                                 ("io", "I/O mode"), ("discard", "discard"), ("serial", "serial"), ("iops", "IOPS limit"),
                                 ("bytesPerSec", "throughput limit")):
                if now.get(field) != later.get(field):
                    changes.append({"key": key, "text": f"{what} {target}: {label} {shown(field, now.get(field))} now, "
                                                        f"{shown(field, later.get(field))} at next start"})
    running = {nic["mac"]: nic for nic in live["interfaces"]}
    stored = {nic["mac"]: nic for nic in saved["interfaces"]}
    for mac in sorted(set(running) | set(stored), key=str):
        now, later = running.get(mac), stored.get(mac)
        key = f"nic:{mac}"
        if now is None:
            changes.append({"key": key, "text": f"Interface {mac}: added at next start"})
        elif later is None:
            changes.append({"key": key, "text": f"Interface {mac}: attached until the VM stops, not in its saved settings"})
        else:
            where = lambda nic: nic["network"] or nic["bridge"] or nic["type"]  # noqa: E731
            if where(now) != where(later):
                changes.append({"key": key, "text": f"Interface {mac}: on {where(now)} now, {where(later)} at next start"})
            if now.get("model") != later.get("model"):
                changes.append({"key": key, "text": f"Interface {mac}: model {now.get('model')} now, "
                                                    f"{later.get('model')} at next start"})
            for field, label in (("link", "cable"), ("mtu", "MTU"), ("inboundKBps", "download limit"),
                                 ("outboundKBps", "upload limit")):
                before, after = now.get(field), later.get(field)
                if field == "link":
                    before, after = before or "up", after or "up"
                if before != after:
                    changes.append({"key": key, "text": f"Interface {mac}: {label} {nic_words(field, before)} now, "
                                                        f"{nic_words(field, after)} at next start"})
    running = {item["key"]: item for item in live["devices"]}
    stored = {item["key"]: item for item in saved["devices"]}
    for key in [item["key"] for item in saved["devices"]] + [k for k in running if k not in stored]:
        now, later = running.get(key), stored.get(key)
        if now is None:
            changes.append({"key": key, "text": f"{later['label']}: added at next start"})
        elif later is None:
            changes.append({"key": key, "text": f"{now['label']}: removed at next start"})
        elif now["detail"] != later["detail"]:
            changes.append({"key": key, "text": f"{now['label']}: {now['detail']} now, {later['detail']} at next start"})
    for key, count, label, unit in (("maxVcpus", "vcpus", "Most vCPUs", ""),
                                    ("maxMemoryMiB", "memoryMiB", "Most memory", " MiB")):
        # Only with a ceiling above the count, on either side: otherwise the count's line says it all.
        ceiling = saved.get(key) != saved.get(count) or live.get(key) != live.get(count)
        if saved.get(key) != live.get(key) and ceiling:
            changes.append({"key": key, "text": f"{label}: {live.get(key)}{unit} now, {saved.get(key)}{unit} at next start"})
    if live.get("cpu") and saved.get("cpu") and cpu_words(live["cpu"]) != cpu_words(saved["cpu"]):
        changes.append({"key": "cpu", "text": f"CPU: {cpu_words(live['cpu'])} now, {cpu_words(saved['cpu'])} at next start"})
    if (live.get("balloon"), live.get("freePageReporting")) != (saved.get("balloon"), saved.get("freePageReporting")):
        changes.append({"key": "balloon", "text": "Memory balloon: changes at next start"})
    if live.get("boot") != saved.get("boot"):
        changes.append({"key": "boot", "text": "Boot order: changes at next start"})
    return changes


def describe(live, saved, state, stats, autostart, persistent, usage):
    """One VM for the UI: the running definition, and what changes at its next start."""
    vm = {**live, "state": state, "autostart": autostart, "persistent": persistent}
    sizes = disk_sizes(stats)
    for disk in vm["disks"]:
        disk.update(sizes.get(disk["target"], {}))
    vm["next"] = {}
    vm["pending"] = []
    if saved and state not in ("shut-off", "crashed"):
        for key in ("vcpus", "memoryMiB", "name"):
            if saved[key] != live[key]:
                vm["next"][key] = saved[key]
        vm["pending"] = pending_changes(live, saved)
    vm["restartNeeded"] = bool(vm["pending"])
    if saved:
        vm["fixedLayout"] = saved["fixedLayout"]
    vm["usage"] = None
    if state in ("running", "paused", "shutting-down"):
        vm["usage"] = {**usage.update(live["uuid"], stats, live["vcpus"]), "memory": memory_used(stats)}
    return vm


def gather(virsh=discovery.virsh, usage=None):
    """Every VM, or {"available": False} when libvirt can't be read."""
    usage = usage or Usage()
    listing = virsh("list", "--all", "--uuid")
    if listing is None:
        return {"available": False, "host": host_capacity(), "vms": []}
    uuids = [uuid for uuid in lines(listing) if UUID.fullmatch(uuid)][:MAX_DOMAINS]
    autostart = set(lines(virsh("list", "--all", "--uuid", "--autostart")))
    persistent = set(lines(virsh("list", "--all", "--uuid", "--persistent")))
    saved_state = set(lines(virsh("list", "--all", "--uuid", "--with-managed-save") or ""))
    stats = parse_domstats(virsh("domstats", "--state", "--cpu-total", "--balloon", "--interface", "--block"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        live = list(pool.map(lambda uuid: parse_domain(virsh("dumpxml", uuid) or ""), uuids))
        saved = list(pool.map(lambda uuid: parse_domain(virsh("dumpxml", "--inactive", uuid) or "")
                              if uuid in persistent else None, uuids))
    vms = []
    for uuid, definition, inactive in zip(uuids, live, saved):
        if not definition:
            continue  # Removed between the listing and reading it.
        domain_stats = stats.get(definition["name"], {})
        state = STATES.get(domain_stats.get("state.state"), "unknown")
        vms.append(describe(definition, inactive, state, domain_stats, uuid in autostart, uuid in persistent, usage))
        vms[-1]["savedState"] = state == "shut-off" and uuid in saved_state
    usage.forget({vm["uuid"] for vm in vms})
    vms.sort(key=lambda vm: vm["name"].lower())
    return {"available": True, "host": host_capacity(), "vms": vms}


def volume_pool(path, virsh=discovery.virsh):
    """The storage pool holding a file, or None when it isn't a pool volume."""
    pool = virsh("vol-pool", path) if path and path.startswith("/") else None
    return (pool.strip() or None) if pool else None


def owned(disk):
    """Whether a device belongs to its VM alone, so it may go when the VM is deleted:
    a disk, or the cloud-init seed KVM Edge made for it (never a shared installer ISO)."""
    if disk["device"] == "disk":
        return True
    name = (disk["source"].get("path") or disk["source"].get("volume") or "").rsplit("/", 1)[-1]
    return disk["device"] == "cdrom" and name.endswith("-cidata.iso")


def removable_disks(uuid, vms, virsh=discovery.virsh):
    """A VM's disks, saying which the agent may delete along with it: volumes in a
    storage pool that no other VM uses."""
    vm = next((item for item in vms if item["uuid"] == uuid), None)
    if vm is None:
        return None
    used = {}
    for other in vms:
        if other["uuid"] == uuid:
            continue
        for disk in other["disks"]:
            if disk["source"].get("path"):
                used.setdefault(disk["source"]["path"], []).append(other["name"])
    disks = []
    for disk in vm["disks"]:
        if not owned(disk):
            continue
        source = disk["source"]
        path = source.get("path")
        if source["kind"] == "volume":
            pool = source.get("pool")
            found = virsh("vol-path", "--pool", pool, source.get("volume")) if pool and source.get("volume") else None
            path = found.strip() if found else None
        else:
            pool = volume_pool(path, virsh)
        reason = None
        if not path or not path.startswith("/"):
            reason = "It isn't a file KVM Edge can delete."
        elif not pool:
            reason = "It isn't in a libvirt storage pool, so KVM Edge leaves it alone."
        elif used.get(path):
            reason = f"{', '.join(used[path])} also uses it."
        disks.append({"target": disk["target"], "path": path, "pool": pool, "capacity": disk.get("capacity"),
                      "removable": reason is None, "reason": reason})
    return disks


class Reader:
    """The VM list, shared by every browser polling it, with usage rates kept between readings."""

    def __init__(self, virsh=discovery.virsh, seconds=CACHE_SECONDS, clock=time.monotonic):
        self.virsh = virsh
        self.seconds = seconds
        self.clock = clock
        self.usage = Usage(clock)
        self.lock = threading.Lock()
        self.cached = None
        self.at = 0.0

    def get(self, refresh=False):
        with self.lock:
            if refresh or self.cached is None or self.clock() - self.at > self.seconds:
                self.cached = gather(self.virsh, self.usage)
                self.at = self.clock()
            return self.cached

    def recent(self, seconds):
        """The VM list as last read, if it's younger than seconds; else read now."""
        with self.lock:
            if self.cached is not None and self.clock() - self.at <= seconds:
                return self.cached
        return self.get()

    def disks(self, uuid):
        return removable_disks(uuid, self.get()["vms"], self.virsh)

    def definition(self, uuid):
        """The VM's running and saved definitions as libvirt's read-only socket gives them, which leaves
        out passwords, with any that slip through blanked. None if there's no such VM."""
        if not any(vm["uuid"] == uuid for vm in self.get()["vms"]):
            return None
        live = sanitize(self.virsh("dumpxml", uuid))
        saved = sanitize(self.virsh("dumpxml", "--inactive", uuid))
        return {"live": live, "saved": saved if saved != live else None}


SECRET_ATTRIBUTES = re.compile(r"""\b(passwd|password|secret_key|key)=(['"])[^'"]*\2""")


def sanitize(text):
    return SECRET_ATTRIBUTES.sub(lambda match: f"{match.group(1)}={match.group(2)}(hidden){match.group(2)}", text) \
        if text else None
