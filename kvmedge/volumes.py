"""Changing libvirt storage, for the root agent: pools, volumes, and files brought in.

Pools are libvirt's standard two, a directory you choose, an NFS or SMB share
libvirt mounts, or an LVM volume group (see poolkinds). A pool's files can be deleted or attached to a VM, so chosen
directories are checked (after following links) to stay out of the system's
own trees, KVM Edge's state, home directories themselves, hidden directories,
and other pools. Removing a pool only forgets it: its files stay. Volumes are
named, never given as paths. Files come in two ways, each as a background job
the UI follows:

- downloaded over HTTPS by the agent, optionally checked against a SHA-256, or
- uploaded through the browser to the UI's own state directory, then taken
  from there by the agent, which opens the file without following links and
  copies exactly what it opened.
"""

import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree as ET

from . import poolkinds
from .machines import LIBVIRT_URI, VmError, libvirt_message
from .safehttp import public_opener
from .storage import CLOUD_IMAGES, POOL_NAME, STANDARD_POOLS, VOLUME_NAME
from .tasks import EXCLUSIVE, SHARED, Task, Tasks
from .vms import parse_domain


GIB = 1024 ** 3
MAX_VOLUME_GIB = 64 * 1024
MAX_DOWNLOAD = 64 * GIB
MAX_JOBS = 20
MAX_SUMS = 1024 * 1024
DIGESTS = {"sha256": re.compile(r"[0-9a-f]{64}"), "sha512": re.compile(r"[0-9a-f]{128}")}
UPLOAD_ID = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
CHUNK = 1024 * 1024
FORMATS = ("qcow2", "raw")
POOL_KINDS = ("standard", "dir", "netfs", "lvm", "smb")
# Where a pool's files could be system files, KVM Edge's own, or libvirt's.
SYSTEM_TREES = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root", "/run",
                "/sbin", "/sys", "/usr", "/tmp", "/var/tmp", "/var/lib/kvm-edge", "/var/lib/kvm-edge-agent",
                "/opt/kvm-edge", "/snap")
TOO_BROAD = ("/", "/home", "/srv", "/mnt", "/media", "/opt", "/var", "/var/lib", "/var/lib/libvirt", "/data")
# Under /var, only libvirt's own storage directories.
LIBVIRT_INTERNAL = ("qemu", "dnsmasq", "network", "swtpm", "lxc", "sanlock", "ch")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._@+/-]{1,254}")
HOSTNAME = re.compile(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
NETFS_ROOT = "/var/lib/libvirt/pools"


def under(path, tree):
    return path == tree or path.startswith(tree.rstrip("/") + "/")


def pool_dir(text, what="the directory", use="pool"):
    """A directory a pool may use, or one shared with a VM (use="shared"): absolute, plain, and away
    from system files, also after following links."""
    shared = use == "shared"
    if not isinstance(text, str) or not text.strip():
        raise VmError(f"Enter {what}, such as /srv/vms.")
    text = text.strip().rstrip("/") or "/"
    if not SAFE_PATH.fullmatch(text) and text != "/":
        raise VmError(f"Write {what} as an absolute path, like /srv/vms, with letters, numbers, dots, hyphens, "
                      "underscores, @ and +.")
    parts = text.split("/")[1:] if text != "/" else []
    if any(part in ("", ".", "..") for part in parts):
        raise VmError(f"Write {what} without //, . or .. in it.")
    if any(part.startswith(".") for part in parts):
        raise VmError(f"Hidden directories can't be {'shared' if shared else 'pools'}.")
    for path in dict.fromkeys((text, os.path.realpath(text))):
        if path in TOO_BROAD:
            raise VmError(f"{path} is too broad to share: share a directory inside it, such as {path.rstrip('/')}/shared."
                          if shared else f"{path} is too broad to be a pool: every file in it would become a volume. "
                          f"Use a directory inside it, such as {path.rstrip('/')}/vms.")
        if any(under(path, tree) for tree in SYSTEM_TREES):
            raise VmError(f"{path} holds files the system or KVM Edge needs, so it can't be "
                          f"{'shared' if shared else 'a pool'}.")
        if under(path, "/home"):
            # The agent runs with systemd's ProtectHome, so it can't see inside them.
            raise VmError(f"KVM Edge's agent can't use home directories. Use a directory such as /srv/vms; "
                          "a second disk can be mounted there.")
        if under(path, "/var") and not (under(path, "/var/lib/libvirt") and path.split("/")[4:5] != []
                                         and path.split("/")[4] not in LIBVIRT_INTERNAL):
            raise VmError(f"Under /var, {'shared folders' if shared else 'pools'} go in /var/lib/libvirt, such as "
                          f"/var/lib/libvirt/{path.rsplit('/', 1)[-1]}.")
    return text


def nfs_client():
    return any(os.path.exists(path) for path in ("/sbin/mount.nfs", "/usr/sbin/mount.nfs"))


def check_url(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise VmError("Paste the file's HTTPS address.")
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise VmError("Downloads need an https:// address, so the file can't be changed on the way.")
    try:
        if not ipaddress.ip_address(parts.hostname).is_global:
            raise VmError("Download from a public HTTPS address.")
    except ValueError:
        pass  # A hostname: the connection checks the address it leads to.
    return url.strip()


def default_name(url):
    name = urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])
    return name if VOLUME_NAME.fullmatch(name) else None


PARTIAL = ".kvm-edge-part"


JOB_TITLES = {"download": "Download {name} into pool {pool}", "upload": "Add the upload {name} into pool {pool}",
              "checksum": "Work out the checksum of {name} in pool {pool}"}


class Job(Task):
    def __init__(self, kind, pool, name, total=None):
        super().__init__(JOB_TITLES[kind].format(name=name, pool=pool),
                         {f"pool:{pool}": SHARED, f"file:{pool}/{name}": SHARED if kind == "checksum" else EXCLUSIVE},
                         {"type": "volume", "id": f"{pool}/{name}", "name": name})
        self.kind, self.pool, self.name = kind, pool, name
        self.total = total

    def describe(self):
        return {"id": self.id, "kind": self.kind, "pool": self.pool, "name": self.name, "total": self.total,
                "done": self.done, "state": self.state, "error": self.error, "started": round(self.started)}


class Storage:
    def __init__(self, run, uploads_dir, opener=None, log=print, tasks=None):
        self.run = run
        self.tasks = tasks or Tasks()
        self.uploads = Path(uploads_dir)
        self.system = run  # Commands other than virsh: vgs and lvs.
        self.devices = poolkinds.host_devices
        self.smb_dir = poolkinds.SMB_DIR
        # Only to public addresses, also after DNS and redirects: the agent runs as root, on the LAN.
        self.opener = opener or public_opener()
        self.log = log
        self.jobs = []
        self.lock = threading.Lock()
        self.sums = {}  # path -> {"sha256", "size", "mtime", "how"}: worked out here, or checked on download.

    # ---------- plumbing

    def virsh(self, *arguments):
        return self.run("virsh", "-q", "-c", LIBVIRT_URI, *arguments, check=False)

    def must(self, failure, *arguments):
        result = self.virsh(*arguments)
        if result.returncode != 0:
            raise VmError(f"{failure}: {libvirt_message(result)}")
        return result.stdout

    def pool(self, name, directory=False):
        """A pool's type and directory, checking it exists and is running."""
        if not isinstance(name, str) or not POOL_NAME.fullmatch(name):
            raise VmError("That isn't a storage pool's name.")
        result = self.virsh("pool-dumpxml", name)
        if result.returncode != 0:
            raise VmError(f"There's no storage pool called {name}.")
        root = ET.fromstring(result.stdout)
        if name not in [line.strip() for line in self.virsh("pool-list", "--name").stdout.splitlines()]:
            raise VmError(f"Storage pool {name} isn't running. Start it with: virsh pool-start {name}")
        path = root.findtext("target/path")
        if directory and (root.get("type") not in ("dir", "netfs") or not path or not path.startswith("/")):
            raise VmError(f"Files can only be brought into directory pools, and {name} isn't one.")
        return {"type": root.get("type"), "path": path}

    def volume_path(self, pool, name):
        if not isinstance(name, str) or not VOLUME_NAME.fullmatch(name):
            raise VmError("Name volumes with letters, numbers, dots, hyphens, underscores, or plus signs, "
                          "starting with a letter or number.")
        result = self.virsh("vol-path", "--pool", pool, name)
        return result.stdout.strip() if result.returncode == 0 else None

    def users(self, path, pool, name):
        """Names of VMs whose disks or CD-ROMs use this volume, saved or running."""
        found = []
        for uuid in [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines() if line.strip()]:
            for flags in (["--inactive"], []):
                result = self.virsh("dumpxml", *flags, uuid)
                parsed = parse_domain(result.stdout) if result.returncode == 0 else None
                if not parsed:
                    continue
                for disk in parsed["disks"]:
                    source = disk["source"]
                    if source.get("path") == path or (source.get("pool"), source.get("volume")) == (pool, name):
                        if parsed["name"] not in found:
                            found.append(parsed["name"])
        return found

    def bases(self, path):
        """Volumes in any pool built on this file as their backing image."""
        found = []
        for pool in [line.strip() for line in self.virsh("pool-list", "--name").stdout.splitlines() if line.strip()][:64]:
            for line in self.virsh("vol-list", "--pool", pool).stdout.splitlines()[:500]:
                words = line.split()
                if not words:
                    continue
                result = self.virsh("vol-dumpxml", "--pool", pool, words[0])
                if result.returncode != 0:
                    continue
                try:
                    if ET.fromstring(result.stdout).findtext("backingStore/path") == path:
                        found.append(f"{pool}/{words[0]}")
                except ET.ParseError:
                    continue
        return found

    # ---------- pools and volumes

    def pool_paths(self):
        """{name: directory} of every pool libvirt has, running or not."""
        found = {}
        for name in [line.strip() for line in self.virsh("pool-list", "--all", "--name").stdout.splitlines()][:64]:
            result = self.virsh("pool-dumpxml", name) if POOL_NAME.fullmatch(name) else None
            if result is not None and result.returncode == 0:
                path = ET.fromstring(result.stdout).findtext("target/path")
                if path:
                    found[name] = path
        return found

    def vm_paths(self):
        """Every file or device a VM's disks use, saved or running."""
        found = set()
        for uuid in [line.strip() for line in self.virsh("list", "--all", "--uuid").stdout.splitlines() if line.strip()]:
            for flags in (["--inactive"], []):
                result = self.virsh("dumpxml", *flags, uuid)
                parsed = parse_domain(result.stdout) if result.returncode == 0 else None
                found.update(disk["source"]["path"] for disk in (parsed or {}).get("disks", []) if disk["source"].get("path"))
        return found

    def pool_sources(self):
        """What new pools could use: LVM volume groups, and whether SMB shares can be mounted."""
        return {"lvm": poolkinds.volume_groups(self.system, self.vm_paths(), self.devices),
                "smb": {"available": poolkinds.smb_client()}}

    def pool_create(self, name, kind="standard", path="", host="", export="", group="", username="", password="",
                    domain=""):
        if kind not in POOL_KINDS:
            raise VmError("Choose a directory on this host, an NFS or SMB share, or an LVM volume group.")
        if kind == "lvm":
            return self.lvm_pool(name, group)
        if kind == "smb":
            return self.smb_pool(name, path, host, export, username, password, domain)
        if kind == "standard":
            if name not in STANDARD_POOLS:
                raise VmError(f"libvirt's standard pools are {', '.join(STANDARD_POOLS)}.")
            path = STANDARD_POOLS[name]["path"]
        elif not isinstance(name, str) or not POOL_NAME.fullmatch(name):
            raise VmError("Name the pool with letters, numbers, dots, hyphens, or underscores, such as vms or nas.")
        if self.virsh("pool-info", name).returncode == 0:
            raise VmError(f"Storage pool {name} already exists.")
        notes = []
        if kind == "dir":
            path = pool_dir(path)
            if os.path.exists(path) and not os.path.isdir(path):
                raise VmError(f"{path} is a file, not a directory.")
            if not os.path.isdir(os.path.dirname(path)):
                raise VmError(f"{os.path.dirname(path)} doesn't exist. If it's a disk, mount it first.")
            if os.path.isdir(path):
                notes.append(f"Files already in {path} show up as its volumes.")
        if kind == "netfs":
            host, export = self.nfs_source(host, export)
            path = pool_dir(path or f"{NETFS_ROOT}/{name}", "the mount point")
            if os.path.isdir(path) and any(os.scandir(path)):
                raise VmError(f"{path} isn't empty, and mounting the share there would hide its files. "
                              "Choose an empty or new directory.")
            if not nfs_client():
                raise VmError("This host can't mount NFS shares yet. Install its NFS client "
                              "(apt install nfs-common, or dnf install nfs-utils), then try again.")
        for other, other_path in self.pool_paths().items():
            if under(path, other_path) or under(other_path, path):
                raise VmError(f"{path} overlaps pool {other} ({other_path}). Pools need directories of their own.")
        if kind == "netfs":
            self.must(f"Couldn't create pool {name}", "pool-define-as", name, "netfs", "--source-host", host,
                      "--source-path", export, "--source-format", "nfs", "--target", path)
        else:
            self.must(f"Couldn't create pool {name}", "pool-define-as", name, "dir", "--target", path)
        try:
            if not os.path.isdir(path):
                self.must(f"Couldn't create {path}", "pool-build", name)
            self.must(f"Couldn't {'mount the share for' if kind == 'netfs' else 'start'} pool {name}", "pool-start", name)
            self.must(f"Couldn't make pool {name} start with the host", "pool-autostart", name)
        except VmError:
            self.virsh("pool-undefine", name)  # Leave nothing half made.
            raise
        where = f"{host}:{export} at {path}" if kind == "netfs" else path
        self.log(f"Storage pool {name} created: {kind} {where}")
        return {"pool": name, "notes": notes}

    def new_pool_name(self, name):
        if not isinstance(name, str) or not POOL_NAME.fullmatch(name):
            raise VmError("Name the pool with letters, numbers, dots, hyphens, or underscores, such as vms or nas.")
        if self.virsh("pool-info", name).returncode == 0:
            raise VmError(f"Storage pool {name} already exists.")

    def start_new(self, name, cleanup=lambda: None):
        try:
            self.must(f"Couldn't start pool {name}", "pool-start", name)
            self.must(f"Couldn't make pool {name} start with the host", "pool-autostart", name)
        except VmError:
            self.virsh("pool-undefine", name)  # Leave nothing half made.
            cleanup()
            raise

    def lvm_pool(self, name, group):
        """Adopt an existing volume group the host doesn't use itself. Nothing is formatted."""
        self.new_pool_name(name)
        if not isinstance(group, str) or not poolkinds.VG_NAME.fullmatch(group):
            raise VmError("Choose a volume group.")
        found = poolkinds.volume_groups(self.system, self.vm_paths(), self.devices)
        if not found["available"]:
            raise VmError(found["reason"])
        chosen = next((item for item in found["groups"] if item["name"] == group), None)
        if chosen is None:
            raise VmError(f"This host has no volume group called {group}.")
        if not chosen["usable"]:
            raise VmError(f"Volume group {group} can't be a pool. {chosen['reason']}")
        path = f"/dev/{group}"
        for other, other_path in self.pool_paths().items():
            if other_path == path:
                raise VmError(f"Volume group {group} is already pool {other}.")
        self.must(f"Couldn't create pool {name}", "pool-define-as", name, "logical", "--source-name", group, "--target", path)
        self.start_new(name)
        self.log(f"Storage pool {name} created: LVM volume group {group}")
        notes = [f"Its volumes are logical volumes in {group}: raw and fixed in size."]
        if chosen["volumes"]:
            notes.append(f"The {chosen['volumes']} already in it show up as volumes.")
        return {"pool": name, "notes": notes}

    def smb_pool(self, name, path, host, share, username, password, domain):
        self.new_pool_name(name)
        host = self.server_name(host, "SMB")
        share = share.strip().strip("/") if isinstance(share, str) else ""
        if not poolkinds.SHARE.fullmatch(share) or any(part in (".", "..") for part in share.split("/")):
            raise VmError("Enter the share's name, such as vms, optionally with a folder in it, such as vms/kvm.")
        credentials = poolkinds.smb_credentials(username, password, domain)
        path = pool_dir(path or f"{NETFS_ROOT}/{name}", "the mount point")
        if os.path.isdir(path) and any(os.scandir(path)):
            raise VmError(f"{path} isn't empty, and mounting the share there would hide its files. "
                          "Choose an empty or new directory.")
        if not poolkinds.smb_client():
            raise VmError("This host can't mount SMB shares yet. Install cifs-utils (apt install cifs-utils), then try again.")
        for other, other_path in self.pool_paths().items():
            if under(path, other_path) or under(other_path, path):
                raise VmError(f"{path} overlaps pool {other} ({other_path}). Pools need directories of their own.")
        file = self.smb_dir / f"{name}.credentials"
        if credentials:
            poolkinds.write_private(file, credentials)
        cleanup = lambda: file.unlink(missing_ok=True)  # noqa: E731
        xml = poolkinds.smb_pool_xml(name, host, share, path, str(file) if credentials else None)
        try:
            result = self.with_file(xml, lambda definition: self.virsh("pool-define", definition))
            if result.returncode != 0:
                raise VmError(f"Couldn't create pool {name}: {libvirt_message(result)}")
            if not os.path.isdir(path):
                self.must(f"Couldn't create {path}", "pool-build", name)
        except VmError:
            self.virsh("pool-undefine", name)
            cleanup()
            raise
        self.start_new(name, cleanup)
        self.log(f"Storage pool {name} created: SMB //{host}/{share} at {path}")
        return {"pool": name, "notes": ["The share is mounted for libvirt's qemu user, so the server needs to let "
                                        f"{'that account' if credentials else 'guests'} read and write."]}

    @staticmethod
    def with_file(text, action):
        handle, name = tempfile.mkstemp(prefix="kvm-edge-pool-", suffix=".xml")
        try:
            with os.fdopen(handle, "w") as file:
                file.write(text)
            return action(name)
        finally:
            os.unlink(name)

    def server_name(self, host, kind):
        if not isinstance(host, str) or not host.strip():
            raise VmError(f"Enter the {kind} server's name or address.")
        host = host.strip().strip("[]")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not HOSTNAME.fullmatch(host):
                raise VmError(f"Enter the {kind} server as a hostname or an IP address, such as nas.lan or 192.168.1.20.")
        return host

    def nfs_source(self, host, export):
        host = self.server_name(host, "NFS")
        if not isinstance(export, str) or not SAFE_PATH.fullmatch(export.strip().rstrip("/") or "/") \
                or ".." in export.split("/"):
            raise VmError("Enter the share's path on the server, such as /export/vms (showmount -e SERVER lists them).")
        return host, export.strip().rstrip("/") or "/"

    def pool_start(self, name):
        self.named(name)
        self.must(f"Couldn't start pool {name}", "pool-start", name)
        self.log(f"Storage pool {name} started")
        return {"pool": name, "notes": []}

    def pool_stop(self, name):
        """Stop a pool no running VM uses; it starts again with the host if it did before."""
        self.named(name)
        self.tasks.check({f"pool:{name}": EXCLUSIVE}, error=VmError, doing=f"stop pool {name}")
        using = self.users_of_pool(name, running=True)
        if using:
            raise VmError(f"{', '.join(using)} {'are' if len(using) > 1 else 'is'} running from {name}. Shut "
                          f"{'them' if len(using) > 1 else 'it'} down first.")
        self.must(f"Couldn't stop pool {name}", "pool-destroy", name)
        self.log(f"Storage pool {name} stopped")
        return {"pool": name, "notes": []}

    def pool_refresh(self, name):
        """Have libvirt look again for files or logical volumes added outside KVM Edge."""
        self.named(name)
        self.must(f"Couldn't rescan pool {name}", "pool-refresh", name)
        return {"pool": name, "notes": []}

    def users_of_pool(self, name, running=False):
        path = self.pool_paths().get(name)
        using = []
        listing = ("list", "--uuid") if running else ("list", "--all", "--uuid")
        for uuid in [line.strip() for line in self.virsh(*listing).stdout.splitlines() if line.strip()]:
            for flags in ([[]] if running else [["--inactive"], []]):
                result = self.virsh("dumpxml", *flags, uuid)
                parsed = parse_domain(result.stdout) if result.returncode == 0 else None
                for disk in (parsed or {}).get("disks", []):
                    source = disk["source"]
                    if source.get("pool") == name or (path and source.get("path") and under(source["path"], path)):
                        if parsed["name"] not in using:
                            using.append(parsed["name"])
        return using

    def named(self, name):
        if not isinstance(name, str) or not POOL_NAME.fullmatch(name) or self.virsh("pool-info", name).returncode != 0:
            raise VmError(f"There's no storage pool called {name}.")
        return name

    def pool_remove(self, name):
        """Forgets a pool, keeping its files. Refused while a VM uses anything in it."""
        self.named(name)
        self.tasks.check({f"pool:{name}": EXCLUSIVE}, error=VmError, doing=f"remove pool {name}")
        path = self.pool_paths().get(name)
        definition = ET.fromstring(self.must("Couldn't read the pool", "pool-dumpxml", name))
        server = definition.find("source/host")
        using = self.users_of_pool(name)
        if using:
            raise VmError(f"{', '.join(using)} {'use' if len(using) > 1 else 'uses'} disks or ISOs in {name}. "
                          "Detach them first.")
        if name in [line.strip() for line in self.virsh("pool-list", "--name").stdout.splitlines()]:
            self.must(f"Couldn't stop pool {name}", "pool-destroy", name)
        self.must(f"Couldn't remove pool {name}", "pool-undefine", name)
        (self.smb_dir / f"{name}.credentials").unlink(missing_ok=True)
        self.log(f"Storage pool {name} removed; its files were kept")
        if definition.get("type") == "logical":
            group = definition.findtext("source/name") or path
            return {"pool": name, "notes": [f"Its logical volumes are still in volume group {group}."]}
        if server is not None:
            return {"pool": name, "notes": [f"Its files are still on {server.get('name')}."]}
        return {"pool": name, "notes": [f"Its files are still in {path}."] if path else []}

    def volume_create(self, pool, name, sizeGiB, format):
        self.pool(pool)
        if format not in FORMATS:
            raise VmError("Choose qcow2 (grows as it fills, supports snapshots) or raw.")
        if type(sizeGiB) is not int or not 1 <= sizeGiB <= MAX_VOLUME_GIB:
            raise VmError(f"Choose a size between 1 and {MAX_VOLUME_GIB} GiB.")
        if self.volume_path(pool, name):
            raise VmError(f"{pool} already has a volume called {name}.")
        if self.pool(pool)["type"] == "logical":
            if format != "raw":
                raise VmError("Volumes in an LVM pool are raw: choose raw.")
            self.must(f"Couldn't create {name}", "vol-create-as", pool, name, f"{sizeGiB}G")
        else:
            self.must(f"Couldn't create {name}", "vol-create-as", pool, name, f"{sizeGiB}G", "--format", format)
        self.log(f"Volume {pool}/{name} created, {sizeGiB} GiB {format}")
        return {"pool": pool, "name": name, "path": self.volume_path(pool, name), "notes": []}

    def volume_delete(self, pool, name):
        self.volume_delete_plan(pool, name)
        self.must(f"Couldn't delete {name}", "vol-delete", "--pool", pool, name)
        self.log(f"Volume {pool}/{name} deleted")
        return {"pool": pool, "name": name, "notes": []}

    def volume_delete_plan(self, pool, name):
        """The path volume_delete() would delete, checked. VmError says why it can't."""
        self.pool(pool)
        path = self.volume_path(pool, name)
        if not path:
            raise VmError(f"{pool} has no volume called {name}.")
        self.tasks.check({f"file:{pool}/{name}": EXCLUSIVE}, error=VmError, doing=f"delete {name}")
        using = self.users(path, pool, name)
        if using:
            raise VmError(f"{name} is used by {', '.join(using)}. Detach it from {'them' if len(using) > 1 else 'it'} first.")
        built = self.bases(path)
        if built:
            raise VmError(f"{name} is the base image of {', '.join(built)}, so deleting it would break them.")
        if self.pool(pool)["type"] == "logical" and poolkinds.volume_open(self.system, path):
            raise VmError(f"Something on the host has {name} open or mounted, so KVM Edge doesn't delete it.")
        return path

    # ---------- bringing files in

    def start(self, job, work):
        with self.lock:
            if sum(1 for other in self.jobs if other.state == "running") >= 4:
                raise VmError("Four downloads, uploads or checksums are already running. Wait for one to finish.")
            job.canceller = lambda task: task.cancelled.set()
            self.tasks.add(job, error=VmError, busy=f"{job.name} is already on its way into {job.pool}.")
            self.jobs.append(job)
            del self.jobs[:-MAX_JOBS]
        threading.Thread(target=self.finish, args=(job, work), daemon=True).start()
        return {"job": job.describe(), "notes": []}

    def finish(self, job, work):
        try:
            work(job)
            self.tasks.finish(job, "done")
            self.log(f"{job.kind} of {job.pool}/{job.name} finished")
        except Exception as error:  # Reported to the UI; the job thread must not die silently.
            cancelled = job.cancelled.is_set()
            self.tasks.finish(job, "cancelled" if cancelled else "failed", "Cancelled." if cancelled else str(error))
            self.log(f"{job.kind} of {job.pool}/{job.name} {job.state}: {job.error}")

    @staticmethod
    def recover(record):
        """After a restart: remove the file the download or upload was writing."""
        partial = (record.get("recovery") or {}).get("partial")
        again = "Upload the file again." if record.get("kind") == "upload" else "Download it again."
        if not isinstance(partial, str) or not os.path.basename(partial).endswith(PARTIAL):
            return again
        try:
            info = os.lstat(partial)
        except FileNotFoundError:
            return again
        if not stat.S_ISREG(info.st_mode):
            return again
        os.unlink(partial)
        return f"The part it had written was removed. {again}"
    def target(self, pool, name):
        """The final and partial paths for a new file in a directory pool."""
        directory = self.pool(pool, directory=True)["path"]
        if self.volume_path(pool, name) or os.path.lexists(os.path.join(directory, name)):
            raise VmError(f"{pool} already has a file called {name}.")
        return os.path.join(directory, name), os.path.join(directory, f".{name}{PARTIAL}")

    def place(self, job, partial, final):
        if os.path.lexists(final):
            raise VmError(f"{job.pool} gained a file called {job.name} meanwhile.")
        # Installer ISOs are public; disk images stay root's, as libvirt makes them, and
        # libvirt gives them to the VM's qemu when it starts.
        os.chmod(partial, 0o644 if job.name.lower().endswith(".iso") else 0o600)
        os.rename(partial, final)
        self.virsh("pool-refresh", job.pool)

    def download(self, pool, url, name, sha256):
        url = check_url(url)
        name = name or default_name(url)
        if not name or not VOLUME_NAME.fullmatch(name):
            raise VmError("Name the file with letters, numbers, dots, hyphens, underscores, or plus signs.")
        if sha256 is not None and (not isinstance(sha256, str) or not SHA256.fullmatch(sha256.strip().lower())):
            raise VmError("A SHA-256 checksum is 64 hexadecimal characters.")
        return self.fetch(pool, url, name, "sha256", sha256.strip().lower() if sha256 else None)

    def cloud_image(self, image):
        """Download one of the catalog's cloud images into the default pool, creating
        the pool if needed, checked against the distribution's published checksum."""
        entry = CLOUD_IMAGES.get(image) if isinstance(image, str) else None
        if entry is None:
            raise VmError(f"KVM Edge offers these cloud images: {', '.join(CLOUD_IMAGES)}.")
        if self.virsh("pool-info", "default").returncode != 0:
            self.pool_create("default")
        try:
            with self.opener.open(urllib.request.Request(entry["base"] + entry["sums"],
                                                         headers={"User-Agent": "kvm-edge"}), timeout=30) as response:
                listing = response.read(MAX_SUMS + 1)
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise VmError(f"Couldn't fetch {entry['label']}'s checksum list: {getattr(error, 'reason', error)}") from error
        if len(listing) > MAX_SUMS:
            raise VmError(f"{entry['label']}'s checksum list is larger than expected.")
        expected = None
        for line in listing.decode("utf-8", "replace").splitlines():
            words = line.split()
            if len(words) == 2 and words[1].lstrip("*") == entry["file"] \
                    and DIGESTS[entry["algorithm"]].fullmatch(words[0].lower()):
                expected = words[0].lower()
        if expected is None:
            raise VmError(f"{entry['label']}'s checksum list doesn't mention {entry['file']}. Try again later.")
        return self.fetch("default", entry["base"] + entry["file"], entry["file"], entry["algorithm"], expected)

    def fetch(self, pool, url, name, algorithm, expected):
        final, partial = self.target(pool, name)
        job = Job("download", pool, name)
        job.recovery["partial"] = partial

        def work(job):
            digest = hashlib.new(algorithm)
            try:
                with self.opener.open(urllib.request.Request(url, headers={"User-Agent": "kvm-edge"}), timeout=30) as response:
                    length = response.headers.get("Content-Length")
                    job.total = int(length) if length and length.isdigit() else None
                    if job.total and job.total > MAX_DOWNLOAD:
                        raise VmError(f"The file is larger than {MAX_DOWNLOAD // GIB} GiB.")
                    if job.total and job.total > shutil.disk_usage(os.path.dirname(final)).free:
                        raise VmError(f"Pool {pool} doesn't have room for it.")
                    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as destination:
                        while chunk := response.read(CHUNK):
                            if job.cancelled.is_set():
                                raise VmError("Cancelled.")
                            job.done += len(chunk)
                            if job.done > MAX_DOWNLOAD:
                                raise VmError(f"The file is larger than {MAX_DOWNLOAD // GIB} GiB.")
                            digest.update(chunk)
                            destination.write(chunk)
                if job.total and job.done != job.total:
                    raise VmError("The download ended early. Try again.")
                if expected and digest.hexdigest() != expected:
                    label = algorithm.upper().replace("SHA", "SHA-")
                    raise VmError(f"The file's {label} checksum doesn't match, so it was deleted. Expected {expected}, "
                                  f"got {digest.hexdigest()}.")
                self.place(job, partial, final)
                if algorithm == "sha256":
                    self.remember_sum(final, digest.hexdigest(), "checked against the one given" if expected
                                      else "worked out while downloading")
            except (urllib.error.URLError, OSError, ValueError) as error:
                raise VmError(f"Couldn't download {name}: {getattr(error, 'reason', error)}") from error
            finally:
                Path(partial).unlink(missing_ok=True)

        return self.start(job, work)

    def import_upload(self, upload, pool, name):
        """Take a file the UI received from the browser into a directory pool."""
        if not isinstance(upload, str) or not UPLOAD_ID.fullmatch(upload):
            raise VmError("That isn't an upload.")
        if not isinstance(name, str) or not VOLUME_NAME.fullmatch(name):
            raise VmError("Name the file with letters, numbers, dots, hyphens, underscores, or plus signs.")
        source = self.uploads / f"{upload}.part"
        try:
            folder = os.lstat(self.uploads)  # The directory itself, not where a link would lead.
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as error:
            raise VmError("The upload isn't there any more. Upload the file again.") from error
        if not stat.S_ISDIR(folder.st_mode):
            os.close(fd)
            raise VmError("KVM Edge's upload directory isn't a plain directory.")
        info = os.fstat(fd)
        owner = folder.st_uid
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != owner:
            os.close(fd)
            raise VmError("The upload isn't a plain file. Upload it again.")
        try:
            final, partial = self.target(pool, name)
        except VmError:
            os.close(fd)
            raise
        job = Job("upload", pool, name, total=info.st_size)
        job.recovery["partial"] = partial

        def work(job):
            # A copy, never a link: a linked file would stay the same inode the UI's user
            # wrote, which that user could still change or read after a VM starts using it.
            try:
                out = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(out, "wb") as destination, os.fdopen(os.dup(fd), "rb") as origin:
                    while chunk := origin.read(CHUNK):
                        if job.cancelled.is_set():
                            raise VmError("Cancelled.")
                        destination.write(chunk)
                        job.done += len(chunk)
                self.place(job, partial, final)
                # Remove the upload only if it's still the file that was taken.
                current = os.stat(source, follow_symlinks=False)
                if (current.st_ino, current.st_dev) == (info.st_ino, info.st_dev):
                    source.unlink()
            except OSError as error:
                raise VmError(f"Couldn't add {name} to {pool}: {error.strerror or error}") from error
            finally:
                os.close(fd)
                Path(partial).unlink(missing_ok=True)

        try:
            return self.start(job, work)
        except VmError:
            os.close(fd)  # The work that would have closed it won't run.
            raise

    def write_file(self, pool, name, data):
        """Put a small file KVM Edge made, such as a cloud-init seed, into a directory
        pool, readable by root only. Returns its path."""
        final, partial = self.target(pool, name)
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as destination:
                destination.write(data)
            if os.path.lexists(final):
                raise VmError(f"{pool} gained a file called {name} meanwhile.")
            os.rename(partial, final)
        finally:
            Path(partial).unlink(missing_ok=True)
        self.virsh("pool-refresh", pool)
        return final

    def list_jobs(self):
        with self.lock:
            return {"jobs": [job.describe() for job in reversed(self.jobs)], "checksums": self.checksums()}

    # ---------- checksums

    def remember_sum(self, path, digest, how):
        try:
            info = os.stat(path)
        except OSError:
            return
        self.sums[path] = {"sha256": digest, "size": info.st_size, "mtime": info.st_mtime_ns, "how": how}

    def checksums(self):
        """The SHA-256 of each volume worked out, while the file is as it was then."""
        found = {}
        for path, item in list(self.sums.items()):
            try:
                info = os.stat(path)
            except OSError:
                self.sums.pop(path, None)
                continue
            if (info.st_size, info.st_mtime_ns) == (item["size"], item["mtime"]):
                found[path] = {"sha256": item["sha256"], "how": item["how"]}
        return found

    def checksum(self, pool, name):
        """Work out a volume's SHA-256 in the background, to compare with the one its publisher lists."""
        self.pool(pool)
        path = self.volume_path(pool, name)
        if not path or not path.startswith("/"):
            raise VmError(f"{pool} has no volume called {name}.")
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise VmError(f"{name} isn't a file, so KVM Edge doesn't work out its checksum.")
        job = Job("checksum", pool, name, total=info.st_size)

        def work(job):
            digest = hashlib.sha256()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as source:
                while chunk := source.read(CHUNK):
                    if job.cancelled.is_set():
                        raise VmError("Cancelled.")
                    digest.update(chunk)
                    job.done += len(chunk)
            self.remember_sum(path, digest.hexdigest(), "worked out")

        return self.start(job, work)

    def cancel(self, job):
        with self.lock:
            found = next((item for item in self.jobs if item.id == job), None)
        if not found or found.state != "running":
            raise VmError("That download isn't running.")
        found.cancelled.set()
        return {"notes": []}
