"""A host's sysfs, /proc and /dev, built in a directory: what hardware.Tree reads.

The host has:
- an SSD, sda: the EFI partition, /boot, and an LVM volume group holding / and swap;
- a spare hard disk, sdb, with nothing on it in use;
- a USB disk, sdc, mounted at /srv/backups;
- an NVMe drive, given whole to the VM "db" by its by-id name;
- the host's display (a GPU sharing its IOMMU group with its audio), and a second GPU bound
  to vfio-pci, free for a VM;
- eno1 under the bridge br0, which carries the default route; enp3s0, free; a NIC given to the
  VM "router"; libvirt's virbr0 with the VM "web" on it, and docker0;
- on USB: a hub, the disk, a keyboard, and a Zigbee stick given to the VM "home".
"""

import os
from pathlib import Path

PCI_IDS = """\
# A few lines of pci.ids.
8086  Intel Corporation
\t1901  6th-10th Gen Core Processor PCIe Controller (x16)
\t15bc  Ethernet Connection (7) I219-V
\ta352  Cannon Lake PCH SATA AHCI Controller
\ta36d  Cannon Lake PCH USB 3.1 xHCI Host Controller
\t3e9b  CoffeeLake-H GT2 [UHD Graphics 630]
\t1539  I211 Gigabit Network Connection
10de  NVIDIA Corporation
\t2484  GA104 [GeForce RTX 3070]
\t228b  GA104 High Definition Audio Controller
144d  Samsung Electronics Co Ltd
\ta809  NVMe SSD Controller 980
C 03  Display controller
\t00  VGA compatible controller
"""

DM_ROOT = "dm-0"
DM_SWAP = "dm-1"


class Builder:
    def __init__(self, root):
        self.root = Path(root)

    def file(self, path, text=""):
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def dir(self, path):
        (self.root / path.lstrip("/")).mkdir(parents=True, exist_ok=True)

    def link(self, path, target):
        """A relative link, so it stays inside the tree."""
        where = self.root / path.lstrip("/")
        where.parent.mkdir(parents=True, exist_ok=True)
        (self.root / target.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(os.path.relpath(self.root / target.lstrip("/"), where.parent), where)

    def pci(self, address, vendor, device, klass, group, driver=None, parent="/sys/devices/pci0000:00", boot_vga=None):
        base = f"{parent}/{address}"
        self.file(f"{base}/vendor", f"0x{vendor}\n")
        self.file(f"{base}/device", f"0x{device}\n")
        self.file(f"{base}/class", f"0x{klass}\n")
        if boot_vga is not None:
            self.file(f"{base}/boot_vga", "1\n" if boot_vga else "0\n")
        self.dir(f"/sys/kernel/iommu_groups/{group}/devices")
        self.link(f"{base}/iommu_group", f"/sys/kernel/iommu_groups/{group}")
        self.link(f"/sys/kernel/iommu_groups/{group}/devices/{address}", base)
        if driver:
            self.dir(f"/sys/bus/pci/drivers/{driver}")
            self.link(f"{base}/driver", f"/sys/bus/pci/drivers/{driver}")
        self.link(f"/sys/bus/pci/devices/{address}", base)
        return base

    def block(self, name, device_path, size_gib, dev, model=None, rotational=False, serial=None, udev=None,
              partitions=()):
        base = f"{device_path}/block/{name}"
        self.file(f"{base}/size", f"{size_gib * 1024 ** 3 // 512}\n")
        self.file(f"{base}/dev", f"{dev}\n")
        self.file(f"{base}/removable", "0\n")
        self.file(f"{base}/ro", "0\n")
        self.file(f"{base}/queue/rotational", "1\n" if rotational else "0\n")
        self.dir(f"{base}/holders")
        if model:
            self.file(f"{device_path}/model", f"{model}\n")
        if serial:
            self.file(f"{device_path}/serial", f"{serial}\n")
        self.link(f"{base}/device", device_path)
        self.link(f"/sys/class/block/{name}", base)
        self.file(f"/run/udev/data/b{dev}", "".join(f"E:{key}={value}\n" for key, value in (udev or {}).items()))
        self.link(f"/dev/{name}", f"/dev/.nodes/{name}")
        self.file(f"/dev/.nodes/{name}")
        for number, (part_gib, part_dev, part_udev) in enumerate(partitions, 1):
            part = f"{name}p{number}" if name[-1].isdigit() else f"{name}{number}"
            self.file(f"{base}/{part}/partition", f"{number}\n")
            self.file(f"{base}/{part}/size", f"{part_gib * 1024 ** 3 // 512}\n")
            self.file(f"{base}/{part}/dev", f"{part_dev}\n")
            self.file(f"{base}/{part}/ro", "0\n")
            self.dir(f"{base}/{part}/holders")
            self.link(f"/sys/class/block/{part}", f"{base}/{part}")
            self.file(f"/run/udev/data/b{part_dev}", "".join(f"E:{key}={value}\n" for key, value in part_udev.items()))
            self.file(f"/dev/.nodes/{part}")
            self.link(f"/dev/{part}", f"/dev/.nodes/{part}")
        return base

    def dm(self, name, dm_name, uuid, dev, under):
        base = f"/sys/devices/virtual/block/{name}"
        self.file(f"{base}/size", "1000\n")
        self.file(f"{base}/dev", f"{dev}\n")
        self.file(f"{base}/dm/name", f"{dm_name}\n")
        self.file(f"{base}/dm/uuid", f"{uuid}\n")
        self.dir(f"{base}/holders")
        self.link(f"/sys/class/block/{name}", base)
        self.file(f"/dev/.nodes/{name}")
        self.link(f"/dev/{name}", f"/dev/.nodes/{name}")
        self.link(f"/dev/mapper/{dm_name}", f"/dev/.nodes/{name}")
        for part in under:
            self.link(f"{self.root_of(part)}/holders/{name}", base)

    def root_of(self, name):
        return "/" + str(Path(os.path.realpath(self.root / "sys/class/block" / name)).relative_to(
            os.path.realpath(self.root)))

    def net(self, name, mac, device=None, kind=None, master=None, ports=(), state="up", speed=None, driver=None):
        base = f"{device}/net/{name}" if device else f"/sys/devices/virtual/net/{name}"
        self.file(f"{base}/address", f"{mac}\n")
        self.file(f"{base}/operstate", f"{state}\n")
        self.file(f"{base}/mtu", "1500\n")
        self.file(f"{base}/type", "772\n" if kind == "loopback" else "1\n")
        self.file(f"{base}/ifindex", "1\n")
        self.file(f"{base}/iflink", "1\n")
        if speed:
            self.file(f"{base}/speed", f"{speed}\n")
            for counter, value in (("rx_bytes", 5 * 1024 ** 3), ("tx_bytes", 700 * 1024 ** 2), ("rx_errors", 2),
                                   ("tx_errors", 0), ("rx_dropped", 1), ("tx_dropped", 0)):
                self.file(f"{base}/statistics/{counter}", f"{value}\n")
        if device:
            self.link(f"{base}/device", device)
        if kind == "bridge":
            self.dir(f"{base}/bridge")
            self.dir(f"{base}/brif")
        if kind == "tap":
            self.file(f"{base}/tun_flags", "0x1002\n")
        self.link(f"/sys/class/net/{name}", base)
        if master:
            self.link(f"{base}/master", f"/sys/class/net/{master}")
            self.link(f"/sys/class/net/{master}/brif/{name}", base)
            self.link(f"/sys/class/net/{master}/lower_{name}", base)

    def usb(self, name, controller, vendor, product, klass, manufacturer=None, product_name=None, bus=1, devnum=2,
            interface_class=None):
        base = f"{controller}/usb{bus}/{name}"
        self.file(f"{base}/idVendor", f"{vendor}\n")
        self.file(f"{base}/idProduct", f"{product}\n")
        self.file(f"{base}/bDeviceClass", f"{klass}\n")
        self.file(f"{base}/busnum", f"{bus}\n")
        self.file(f"{base}/devnum", f"{devnum}\n")
        self.file(f"{base}/speed", "480\n")
        if manufacturer:
            self.file(f"{base}/manufacturer", f"{manufacturer}\n")
        if product_name:
            self.file(f"{base}/product", f"{product_name}\n")
        if interface_class:
            self.file(f"{base}/{name}:1.0/bInterfaceClass", f"{interface_class}\n")
        self.link(f"/sys/bus/usb/devices/{name}", base)
        return base


def build(root):
    """The host described above, in root. Returns root."""
    host = Builder(root)
    host.pci("0000:00:00.0", "8086", "3e30", "060000", 0)
    host.pci("0000:00:01.0", "8086", "1901", "060400", 1, driver="pcieport")
    display = host.pci("0000:01:00.0", "8086", "3e9b", "030000", 1, driver="i915",
                       parent="/sys/devices/pci0000:00/0000:00:01.0", boot_vga=True)
    host.pci("0000:01:00.1", "8086", "a348", "040300", 1, driver="snd_hda_intel",
             parent="/sys/devices/pci0000:00/0000:00:01.0")
    del display
    host.pci("0000:00:02.0", "8086", "1901", "060400", 2, driver="pcieport")
    host.pci("0000:02:00.0", "10de", "2484", "030000", 2, driver="vfio-pci", parent="/sys/devices/pci0000:00/0000:00:02.0",
             boot_vga=False)
    host.pci("0000:02:00.1", "10de", "228b", "040300", 2, driver="vfio-pci", parent="/sys/devices/pci0000:00/0000:00:02.0")
    sata = host.pci("0000:00:17.0", "8086", "a352", "010601", 3, driver="ahci")
    nic = host.pci("0000:00:1f.6", "8086", "15bc", "020000", 4, driver="e1000e")
    spare_nic = host.pci("0000:03:00.0", "8086", "1539", "020000", 5, driver="igb")
    host.pci("0000:04:00.0", "8086", "1539", "020000", 6, driver="vfio-pci")
    xhci = host.pci("0000:00:14.0", "8086", "a36d", "0c0330", 7, driver="xhci_hcd")
    nvme = host.pci("0000:05:00.0", "144d", "a809", "010802", 8, driver="nvme")

    # Disks.
    host.block("sda", f"{sata}/ata1/host0/target0:0:0/0:0:0:0", 512, "8:0", model="Samsung SSD 870",
               serial="S5Y1NX0R", udev={"ID_BUS": "ata", "ID_MODEL": "Samsung_SSD_870"},
               partitions=[(1, "8:1", {"ID_FS_TYPE": "vfat"}), (1, "8:2", {"ID_FS_TYPE": "ext4"}),
                           (510, "8:3", {"ID_FS_TYPE": "LVM2_member"})])
    host.dm("dm-0", "vg0-root", "LVM-abc123root", "253:0", ["sda3"])
    host.dm("dm-1", "vg0-swap", "LVM-abc123swap", "253:1", ["sda3"])
    host.block("sdb", f"{sata}/ata2/host1/target1:0:0/1:0:0:0", 4000, "8:16", model="WDC WD40EFRX", rotational=True,
               serial="WD-WCC7K0", udev={"ID_BUS": "ata"},
               partitions=[(4000, "8:17", {"ID_FS_TYPE": "ext4", "ID_FS_LABEL": "spare"})])
    usb_disk = host.usb("1-2", xhci, "0bc2", "ab38", "00", "Seagate", "Backup Plus", devnum=3, interface_class="08")
    host.block("sdc", f"{usb_disk}/1-2:1.0/host6/target6:0:0/6:0:0:0", 2000, "8:32", model="Backup+ Hub BK",
               udev={"ID_BUS": "usb"}, partitions=[(2000, "8:33", {"ID_FS_TYPE": "ext4"})])
    host.block("nvme0n1", f"{nvme}/nvme/nvme0", 1000, "259:0", model="Samsung SSD 980 1TB", serial="S64ANS0T",
               partitions=[(1000, "259:1", {"ID_FS_TYPE": "xfs"})])
    for path, name in [("by-id/ata-Samsung_SSD_870_S5Y1NX0R", "sda"), ("by-id/wwn-0x5002538f", "sda"),
                       ("by-id/ata-Samsung_SSD_870_S5Y1NX0R-part3", "sda3"),
                       ("by-id/wwn-0x50014ee2", "sdb"), ("by-id/ata-WDC_WD40EFRX_WD-WCC7K0", "sdb"),
                       ("by-id/ata-WDC_WD40EFRX_WD-WCC7K0-part1", "sdb1"),
                       ("by-id/usb-Seagate_Backup+_Hub_BK-0:0", "sdc"),
                       ("by-id/nvme-Samsung_SSD_980_1TB_S64ANS0T", "nvme0n1"),
                       ("by-id/nvme-eui.002538b1", "nvme0n1"),
                       ("by-path/pci-0000:00:17.0-ata-2", "sdb"), ("by-id/dm-name-vg0-root", "dm-0")]:
        host.link(f"/dev/disk/{path}", f"/dev/.nodes/{name}")
    host.file("/proc/self/mountinfo", "".join(f"{n} 1 {dev} / {point} rw - {fs} {source} rw\n" for n, (dev, point, fs, source)
                                               in enumerate([("253:0", "/", "ext4", "/dev/mapper/vg0-root"),
                                                             ("8:2", "/boot", "ext4", "/dev/sda2"),
                                                             ("8:1", "/boot/efi", "vfat", "/dev/sda1"),
                                                             ("8:33", "/srv/backups", "ext4", "/dev/sdc1"),
                                                             ("0:25", "/proc", "proc", "proc")], 20)))
    host.file("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/dm-1  partition\t8388604\t0\t-2\n")

    # Network.
    host.net("lo", "00:00:00:00:00:00", kind="loopback")
    host.net("br0", "52:54:00:aa:00:01", kind="bridge")
    host.net("eno1", "3c:7c:3f:00:00:01", device=nic, master="br0", speed=1000)
    host.net("enp3s0", "3c:7c:3f:00:00:02", device=spare_nic, state="down")
    host.net("virbr0", "52:54:00:aa:00:02", kind="bridge")
    host.net("vnet0", "fe:54:00:00:00:01", kind="tap", master="virbr0")
    host.net("docker0", "02:42:ac:11:00:01", kind="bridge", state="down")
    host.file("/proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                                 "br0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                                 "br0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")

    # USB.
    host.usb("1-1", xhci, "05e3", "0610", "09", "Genesys Logic", "USB2.1 Hub", devnum=2)
    host.usb("1-3", xhci, "046d", "c31c", "00", "Logitech", "USB Keyboard", devnum=4, interface_class="03")
    host.usb("1-4", xhci, "10c4", "ea60", "00", "Silicon Labs", "CP2102 USB to UART Bridge", devnum=5,
             interface_class="ff")
    host.dir("/sys/bus/usb/devices/usb1")

    host.file("/usr/share/misc/pci.ids", PCI_IDS)
    host.file("/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/mapper/vg0-root ro intel_iommu=on iommu=pt\n")
    host.file("/proc/cpuinfo", "vendor_id\t: GenuineIntel\nflags\t: vmx\n")
    host.dir("/sys/bus/pci/drivers/vfio-pci")
    return root


def definition(name, uuid, devices):
    return f"<domain type='kvm'><name>{name}</name><uuid>{uuid}</uuid><devices>{devices}</devices></domain>"


DEFINITIONS = [
    ("db", [definition("db", "22222222-0000-0000-0000-000000000001",
                       "<disk type='block' device='disk'><source dev='/dev/disk/by-id/nvme-Samsung_SSD_980_1TB_S64ANS0T'/>"
                       "<target dev='vdb' bus='virtio'/></disk>")]),
    ("router", [definition("router", "22222222-0000-0000-0000-000000000002",
                           "<hostdev mode='subsystem' type='pci' managed='yes'><source>"
                           "<address domain='0x0000' bus='0x04' slot='0x00' function='0x0'/></source></hostdev>")]),
    ("home", [definition("home", "22222222-0000-0000-0000-000000000003",
                         "<hostdev mode='subsystem' type='usb'><source><vendor id='0x10c4'/><product id='0xea60'/>"
                         "</source></hostdev>")]),
    ("web", [definition("web", "22222222-0000-0000-0000-000000000004",
                        "<interface type='network'><source network='default'/><mac address='52:54:00:00:00:01'/>"
                        "</interface>"),
             definition("web", "22222222-0000-0000-0000-000000000004",
                        "<interface type='network'><source network='default' bridge='virbr0'/><target dev='vnet0'/>"
                        "</interface>")]),
]
