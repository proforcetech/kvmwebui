"""A Docker volume's files in a backup archive, and back.

In an archive a volume is `volumes/NAME/data/...` (the volume's directory
itself first, as `volumes/NAME/data`), then `volumes/NAME/manifest.jsonl`: a
line for each entry with its type, size, mode, owner, time and SHA-256 or
link target. Only regular files, directories and symbolic links go in. Hard
links are stored as separate files. Sockets, pipes and device files are left
out with a note.

Restoring trusts nothing in the archive:
- every name must be under the volume's prefix, with no empty, `.` or `..`
  parts;
- each directory on the way is opened with O_NOFOLLOW from the volume's own
  directory, so a link the archive made earlier can't lead anywhere else;
- files are created with O_EXCL, so an entry can't overwrite another;
- link targets are kept as data and never followed;
- setuid and setgid bits are dropped;
- what was written is checked against the manifest.

Owners are restored by number, as the containers that use the volume expect
(when running as root, as the agent does).
"""

import hashlib
import json
import os
import re
import stat
import tarfile
import tempfile

from .machines import VmError

STAMP = re.compile(r"[0-9]{8}T[0-9]{6}Z")
# Docker's rule for volume names.
VOLUME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
TAG = re.compile(r"manual|[0-9a-f]{8}")
SUFFIX = ".kvmbackup"
MARK = "volume"
VOLUME_FORMAT = "kvm-edge-volume-backup/1"
CHUNK = 1024 * 1024
MAX_DEPTH = 256
MAX_NAME = 4096


class DataError(VmError):
    """A volume that can't be backed up, or an archive that can't be restored (reported like any backup failure)."""


def volume_backup_name(name, stamp, tag):
    """`pgdata.volume.20261220T031500Z.manual.kvmbackup`."""
    return f"{name}.{MARK}.{stamp}.{tag}{SUFFIX}"


def parse_volume_backup_name(name):
    if not isinstance(name, str) or not name.endswith(SUFFIX):
        return None
    parts = name[:-len(SUFFIX)].rsplit(".", 3)
    if len(parts) != 4 or not VOLUME.fullmatch(parts[0]) or parts[1] != MARK or not STAMP.fullmatch(parts[2]) \
            or not TAG.fullmatch(parts[3]):
        return None
    return {"volume": parts[0], "stamp": parts[2], "tag": parts[3], "schedule8": parts[3][:8]}


def mountpoint(docker, name):
    """A local volume's directory on this host, checked to be Docker's own (`.../volumes/NAME/_data`)."""
    if not isinstance(name, str) or not VOLUME.fullmatch(name):
        raise DataError("Name a Docker volume.")
    found = docker.request("GET", f"/volumes/{name}")
    if found.get("Driver") != "local" or found.get("Options"):
        raise DataError(f"Volume {name} isn't a plain local volume (it uses the {found.get('Driver')} driver, or mounts "
                        "something such as NFS or a device), so its data is backed up where it really is, not here.")
    path = found.get("Mountpoint") or ""
    if not path.startswith("/") or not path.endswith(f"/volumes/{name}/_data") or os.path.realpath(path) != path \
            or not os.path.isdir(path):
        raise DataError(f"Volume {name}'s directory ({path or 'none'}) isn't where Docker keeps volumes.")
    return path, found


def scan(root):
    """(bytes, entries) under a directory (or of a file), without following links: for progress and room."""
    details = os.lstat(root)
    if not stat.S_ISDIR(details.st_mode):
        return (details.st_size if stat.S_ISREG(details.st_mode) else 0), 1
    total, count = 0, 1
    stack = [root]
    while stack:
        with os.scandir(stack.pop()) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                count += 1
                if stat.S_ISDIR(info.st_mode):
                    stack.append(entry.path)
                elif stat.S_ISREG(info.st_mode):
                    total += info.st_size
    return total, count


class Exactly:
    """Reads exactly size bytes of a file being read while it may change, hashing them; notes if it did change."""

    def __init__(self, handle, size, progress):
        self.handle, self.left, self.progress = handle, size, progress
        self.sha, self.changed = hashlib.sha256(), False

    def read(self, size=CHUNK):
        if self.left <= 0:
            return b""
        data = self.handle.read(min(size, self.left))
        if not data:  # It got shorter: pad it to the size the archive already says.
            self.changed = True
            data = b"\0" * min(size, self.left)
        self.left -= len(data)
        self.sha.update(data)
        self.progress(len(data))
        return data


def info_for(name, details, kind, size=0, target=""):
    item = tarfile.TarInfo(name)
    item.type = {"file": tarfile.REGTYPE, "dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE}[kind]
    item.size, item.linkname = size, target
    item.mode, item.uid, item.gid = stat.S_IMODE(details.st_mode), details.st_uid, details.st_gid
    item.mtime = int(details.st_mtime)
    return item


def add_volume(tar, name, root, progress=lambda amount: None, cancelled=lambda: False):
    """Write a volume's files to an open tar stream; returns (summary, notes)."""
    summary, notes = add_tree(tar, f"volumes/{name}", root, f"Volume {name}", progress, cancelled)
    return {"name": name, **summary}, notes


def add_tree(tar, base, root, label, progress=lambda amount: None, cancelled=lambda: False):
    """Write a directory's files (or one file) to an open tar stream as base/data, then base/manifest.jsonl."""
    prefix = f"{base}/data"
    notes, skipped, changed = [], [], []
    files = total = 0
    with tempfile.TemporaryFile() as listing:
        def record(entry):
            listing.write(json.dumps(entry, ensure_ascii=False).encode("utf-8", "surrogateescape") + b"\n")

        details = os.lstat(root)
        stack = [(root, "")]
        if stat.S_ISREG(details.st_mode):  # A bind-mounted file: the entry is the file itself.
            stack = []
            with os.fdopen(os.open(root, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
                reader = Exactly(handle, details.st_size, progress)
                tar.addfile(info_for(prefix, details, "file", size=details.st_size), reader)
                if reader.changed or handle.read(1):
                    changed.append(os.path.basename(root))
            files, total = 1, details.st_size
            record({"path": "", "type": "file", "mode": stat.S_IMODE(details.st_mode), "uid": details.st_uid,
                    "gid": details.st_gid, "mtime": int(details.st_mtime), "size": details.st_size,
                    "sha256": reader.sha.hexdigest()})
        elif stat.S_ISDIR(details.st_mode):
            tar.addfile(info_for(prefix, details, "dir"))
            record({"path": "", "type": "dir", "mode": stat.S_IMODE(details.st_mode), "uid": details.st_uid,
                    "gid": details.st_gid})
        else:
            raise DataError(f"{label} isn't a file or a directory.")
        while stack:
            directory, relative = stack.pop()
            with os.scandir(directory) as found:
                entries = sorted(found, key=lambda entry: entry.name)
            for entry in entries:
                if cancelled():
                    raise DataError("Cancelled.")
                path = f"{relative}/{entry.name}" if relative else entry.name
                details = entry.stat(follow_symlinks=False)
                common = {"path": path, "mode": stat.S_IMODE(details.st_mode), "uid": details.st_uid, "gid": details.st_gid,
                          "mtime": int(details.st_mtime)}
                if stat.S_ISDIR(details.st_mode):
                    tar.addfile(info_for(f"{prefix}/{path}", details, "dir"))
                    record({**common, "type": "dir"})
                    stack.append((entry.path, path))
                elif stat.S_ISLNK(details.st_mode):
                    target = os.readlink(entry.path)
                    tar.addfile(info_for(f"{prefix}/{path}", details, "symlink", target=target))
                    record({**common, "type": "symlink", "target": target})
                elif stat.S_ISREG(details.st_mode):
                    try:
                        handle = os.fdopen(os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW), "rb")
                    except OSError:
                        skipped.append(path)  # Gone, or replaced by something else, since it was listed.
                        continue
                    with handle:
                        reader = Exactly(handle, details.st_size, progress)
                        tar.addfile(info_for(f"{prefix}/{path}", details, "file", size=details.st_size), reader)
                        if reader.changed or handle.read(1):
                            changed.append(path)
                    files += 1
                    total += details.st_size
                    record({**common, "type": "file", "size": details.st_size, "sha256": reader.sha.hexdigest()})
                else:
                    skipped.append(path)
        listing.flush()
        item = tarfile.TarInfo(f"{base}/manifest.jsonl")
        item.size, item.mode = listing.tell(), 0o600
        listing.seek(0)
        tar.addfile(item, listing)
    if skipped:
        one = len(skipped) == 1
        what = "entry that isn’t a file, directory or link" if one else "entries that aren’t files, directories or links"
        notes.append(f"{label}: {len(skipped)} {what} "
                     f"(a socket, pipe or device), or that went away, {'was' if one else 'were'} left out: "
                     f"{', '.join(skipped[:5])}{'…' if len(skipped) > 5 else ''}.")
    if changed:
        notes.append(f"{label}: {len(changed)} file{'' if len(changed) == 1 else 's'} changed while being copied, "
                     f"so {'it' if len(changed) == 1 else 'they'} may not be whole: {', '.join(changed[:5])}"
                     f"{'…' if len(changed) > 5 else ''}.")
    return {"files": files, "bytes": total, "changed": len(changed), "skipped": len(skipped)}, notes


def parts_of(relative):
    parts = relative.split("/") if relative else []
    if len(relative) > MAX_NAME or len(parts) > MAX_DEPTH or any(part in ("", ".", "..") or "\0" in part for part in parts):
        raise DataError(f"The backup has an entry named {relative[:200]!r}, which isn't a plain path inside the volume. "
                        "Nothing more was restored.")
    return parts


class Extractor:
    """Writes one tree's entries from an archive (base `volumes/NAME` or `binds/N`) into a new, empty directory,
    or with dry, only checks them. A tree whose root is a file (a bind-mounted file) is written as file_name."""

    def __init__(self, base, root=None, as_root=None, dry=False, file_name=None, label=None):
        self.base, self.prefix, self.dry, self.file_name = base, f"{base}/data", dry, file_name
        self.name = label or base.split("/", 1)[-1]
        self.as_root = os.geteuid() == 0 if as_root is None else as_root
        self.root = None if dry else os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.written = {}
        self.manifest = None
        self.bytes = 0

    def close(self):
        if self.root is not None:
            os.close(self.root)
            self.root = None

    def owns(self, member):
        return member.name == self.prefix or member.name.startswith(self.prefix + "/") \
            or member.name == f"{self.base}/manifest.jsonl"

    def parent(self, parts):
        """An open descriptor of the directory parts lead to from the tree's, made as needed, never through a link."""
        fd = os.dup(self.root)
        try:
            for part in parts:
                try:
                    following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = following
            return fd
        except OSError as error:
            os.close(fd)
            raise DataError(f"The backup puts {'/'.join(parts)} somewhere it can't be ({error.strerror}). "
                            "Nothing more was restored.") from None

    def settle(self, fd, member):
        mode = stat.S_IMODE(member.mode) & ~(stat.S_ISUID | stat.S_ISGID)
        if self.as_root:
            os.fchown(fd, member.uid, member.gid)
        os.fchmod(fd, mode)

    def add(self, tar, member):
        if member.name == f"{self.base}/manifest.jsonl":
            if not member.isreg() or member.size > 1024 ** 3:
                raise DataError(f"{self.name}'s manifest in the backup isn't one.")
            self.manifest = tar.extractfile(member).read()
            return
        relative = member.name[len(self.prefix) + 1:] if member.name != self.prefix else ""
        parts = parts_of(relative)
        if relative in self.written:
            raise DataError(f"The backup has {relative or '/'} twice. Nothing more was restored.")
        if not (member.isdir() or member.isreg() or member.issym()):
            raise DataError(f"The backup has {relative or '/'}, which is a {'device' if member.isdev() else 'kind of'} file "
                            "KVM Edge doesn't restore. Nothing more was restored.")
        if not parts and not member.isdir() and not (member.isreg() and self.file_name):
            raise DataError(f"{self.name}'s root in the backup isn't a directory.")
        if self.dry:
            if member.isreg():
                sha, source = hashlib.sha256(), tar.extractfile(member)
                while data := source.read(CHUNK):
                    sha.update(data)
                self.bytes += member.size
                self.written[relative] = ("file", sha.hexdigest())
            else:
                self.written[relative] = ("dir", None) if member.isdir() else ("symlink", member.linkname)
            return
        if member.isdir():
            fd = self.parent(parts)
            try:
                self.settle(fd, member)
            finally:
                os.close(fd)
            self.written[relative] = ("dir", None)
            return
        parent = self.parent(parts[:-1])
        leaf = parts[-1] if parts else self.file_name
        try:
            if member.issym():
                os.symlink(member.linkname, leaf, dir_fd=parent)
                if self.as_root:
                    os.chown(leaf, member.uid, member.gid, dir_fd=parent, follow_symlinks=False)
                self.written[relative] = ("symlink", member.linkname)
            else:
                fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
                sha = hashlib.sha256()
                try:
                    source = tar.extractfile(member)
                    while data := source.read(CHUNK):
                        sha.update(data)
                        os.write(fd, data)
                    self.settle(fd, member)
                    os.utime(fd, (member.mtime, member.mtime))
                finally:
                    os.close(fd)
                self.bytes += member.size
                self.written[relative] = ("file", sha.hexdigest())
        except FileExistsError:
            raise DataError(f"{leaf} is already there, so the backup's {relative or '/'} wasn't written over it. "
                            "Nothing more was restored.") from None
        finally:
            os.close(parent)

    def check(self):
        """Compare what was written with the manifest that came with it."""
        if self.manifest is None:
            raise DataError(f"{self.name}'s manifest is missing from the backup.")
        expected = {}
        for line in self.manifest.decode("utf-8", "surrogateescape").splitlines():
            entry = json.loads(line)
            expected[entry["path"]] = (entry["type"], entry.get("sha256") if entry["type"] == "file" else entry.get("target"))
        if expected.keys() - self.written.keys():
            missing = sorted(expected.keys() - self.written.keys())
            raise DataError(f"{self.name} is missing {len(missing)} entr{'y' if len(missing) == 1 else 'ies'} the "
                            f"backup lists, such as {missing[0] or '/'}.")
        for path, value in self.written.items():
            if expected.get(path) != value:
                raise DataError(f"{self.name}'s {path or '/'} doesn't match the backup's manifest.")
        return len(self.written)
