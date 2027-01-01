"""The storage pools beyond directories and NFS: LVM volume groups and SMB shares, for the agent.

An LVM pool adopts a volume group that already exists, and never formats or partitions
anything: KVM Edge doesn't run `pool-build` for one. libvirt lists every logical volume in the
group as a volume, any of which could then be attached to a VM or deleted. So a group is refused
while the host itself uses any of its volumes: mounted, swapped on, or open for something other
than a VM. Use a volume group of its own for VMs.

An SMB (CIFS) share is a libvirt `netfs` pool that mounts `//server/share`. The user name and
password are written to a root-only credentials file the mount reads, never into libvirt's pool
definition, which any libvirt reader can see.
"""

import grp
import os
from pathlib import Path
import pwd
import re
import shutil
import tempfile
from xml.etree import ElementTree as ET

from .machines import VmError


VG_NAME = re.compile(r"[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,126}")
SHARE = re.compile(r"[A-Za-z0-9._$-]{1,80}(/[A-Za-z0-9._-]{1,80}){0,4}")
DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}")
FS_NAMESPACE = "http://libvirt.org/schemas/storagepool/fs/1.0"
SMB_DIR = Path("/etc/kvm-edge/smb")
MAX_GROUPS = 64


def host_devices():
    """Real paths of the block devices the host has mounted or swaps on."""
    found = set()
    for source in ("/proc/self/mounts", "/proc/swaps"):
        try:
            lines = Path(source).read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            words = line.split()
            if words and words[0].startswith("/dev/"):
                found.add(os.path.realpath(words[0].replace("\\040", " ")))
    return found


def smb_client():
    return any(shutil.which(name) or os.path.exists(f"/sbin/{name}") or os.path.exists(f"/usr/sbin/{name}")
               for name in ("mount.cifs", "mount.smb3"))


def lines(result):
    return [line.strip() for line in (result.stdout or "").splitlines() if line.strip()] if result.returncode == 0 else []


def volume_groups(system, vm_paths, devices=host_devices):
    """{available, reason, groups: [{name, size, free, volumes, usable, reason}]}, read with vgs and lvs."""
    try:
        groups = system("vgs", "--noheadings", "--units", "b", "--nosuffix", "--separator", "|",
                        "-o", "vg_name,vg_size,vg_free", check=False)
        volumes = system("lvs", "--noheadings", "--separator", "|", "-o", "vg_name,lv_name,lv_path,lv_attr", check=False)
    except Exception as error:  # lvm2 isn't installed, typically.
        return {"available": False, "reason": f"This host can't list LVM volume groups: {error}", "groups": []}
    if groups.returncode != 0:
        return {"available": False, "reason": "This host can't list LVM volume groups. Is lvm2 installed?", "groups": []}
    in_use = devices()
    used_by_vms = {os.path.realpath(path) for path in vm_paths}
    members = {}
    for line in lines(volumes):
        fields = [field.strip() for field in line.split("|")]
        if len(fields) == 4:
            members.setdefault(fields[0], []).append({"name": fields[1], "path": fields[2], "attr": fields[3]})
    found = []
    for line in lines(groups)[:MAX_GROUPS]:
        fields = [field.strip() for field in line.split("|")]
        if len(fields) != 3 or not VG_NAME.fullmatch(fields[0]):
            continue
        name = fields[0]
        host_uses, thin = [], False
        for volume in members.get(name, []):
            real = os.path.realpath(volume["path"]) if volume["path"] else ""
            is_open = len(volume["attr"]) > 5 and volume["attr"][5] == "o"
            if real in in_use or (is_open and real not in used_by_vms):
                host_uses.append(volume["name"])
            thin = thin or volume["attr"][:1] in ("t", "V")
        reason = None
        if host_uses:
            reason = (f"The host uses {', '.join(host_uses[:5])}{' and more' if len(host_uses) > 5 else ''} in it, "
                      "so it can't be a pool: its volumes could be deleted or given to a VM.")
        elif thin:
            reason = "It has thin volumes, which libvirt's LVM pools don't manage."
        try:
            size, free = int(fields[1]), int(fields[2])
        except ValueError:
            size = free = None
        found.append({"name": name, "size": size, "free": free, "volumes": len(members.get(name, [])),
                      "usable": reason is None, "reason": reason})
    return {"available": True, "reason": None, "groups": found}


def volume_open(system, path):
    """Whether something has an LVM volume open, or the host has it mounted."""
    if os.path.realpath(path) in host_devices():
        return True
    try:
        result = system("lvs", "--noheadings", "-o", "lv_attr", path, check=False)
    except Exception:
        return False
    attr = result.stdout.strip() if result.returncode == 0 else ""
    return len(attr) > 5 and attr[5] == "o"


def smb_credentials(username, password, domain):
    """The credentials file's text, checked: no line breaks or other control characters."""
    for value, what in ((username, "user name"), (password, "password"), (domain, "domain")):
        if not isinstance(value, str) or any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise VmError(f"The {what} can't contain line breaks or other control characters.")
        if len(value) > 256:
            raise VmError(f"The {what} is too long.")
    if domain and not DOMAIN.fullmatch(domain):
        raise VmError("Enter the domain or workgroup as a name, such as WORKGROUP, or leave it empty.")
    if not username:
        return None  # Guest access.
    return f"username={username}\npassword={password}\n" + (f"domain={domain}\n" if domain else "")


def write_private(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".credentials-")
    try:
        with os.fdopen(handle, "w") as file:
            file.write(text)
        os.chmod(name, 0o600)
        os.replace(name, path)
    except BaseException:
        os.unlink(name)
        raise


def smb_pool_xml(name, host, share, mount, credentials):
    """libvirt's definition of an SMB pool, mounted for libvirt's qemu user."""
    ET.register_namespace("fs", FS_NAMESPACE)
    root = ET.Element("pool", type="netfs")
    ET.SubElement(root, "name").text = name
    source = ET.SubElement(root, "source")
    ET.SubElement(source, "host", name=host)
    ET.SubElement(source, "dir", path=share)
    ET.SubElement(source, "format", type="cifs")
    target = ET.SubElement(root, "target")
    ET.SubElement(target, "path").text = mount
    options = [f"credentials={credentials}" if credentials else "guest", "nobrl", "file_mode=0660", "dir_mode=0770"]
    for option, (lookup, owner) in (("uid", (pwd.getpwnam, "libvirt-qemu")), ("gid", (grp.getgrnam, "kvm"))):
        try:
            lookup(owner)
            options.append(f"{option}={owner}")
        except KeyError:
            continue
    mount_options = ET.SubElement(root, f"{{{FS_NAMESPACE}}}mount_opts")
    for option in options:
        ET.SubElement(mount_options, f"{{{FS_NAMESPACE}}}option", name=option)
    return ET.tostring(root, encoding="unicode")
