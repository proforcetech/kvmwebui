"""Changing libvirt storage, for the root agent: pools, volumes, and files brought in.

KVM Edge only creates its two standard directory pools, so a request can never
turn an arbitrary host directory into storage whose files could then be
deleted or attached to a VM. Volumes are named, never given as paths. Files
come in two ways, each as a background job the UI follows:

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
import secrets
import shutil
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree as ET

from .machines import LIBVIRT_URI, VmError, libvirt_message
from .storage import CLOUD_IMAGES, POOL_NAME, STANDARD_POOLS, VOLUME_NAME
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


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to other HTTPS addresses."""

    def redirect_request(self, request, fp, code, message, headers, url):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise urllib.error.URLError(f"the download redirected to a non-HTTPS address ({url})")
        return super().redirect_request(request, fp, code, message, headers, url)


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
        pass  # A hostname.
    return url.strip()


def default_name(url):
    name = urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])
    return name if VOLUME_NAME.fullmatch(name) else None


class Job:
    def __init__(self, kind, pool, name, total=None):
        self.id = secrets.token_hex(8)
        self.kind, self.pool, self.name = kind, pool, name
        self.total, self.done = total, 0
        self.state, self.error = "running", None
        self.started = time.time()
        self.cancelled = threading.Event()

    def describe(self):
        return {"id": self.id, "kind": self.kind, "pool": self.pool, "name": self.name, "total": self.total,
                "done": self.done, "state": self.state, "error": self.error, "started": round(self.started)}


class Storage:
    def __init__(self, run, uploads_dir, opener=None, log=print):
        self.run = run
        self.uploads = Path(uploads_dir)
        self.opener = opener or urllib.request.build_opener(HttpsOnly)
        self.log = log
        self.jobs = []
        self.lock = threading.Lock()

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
        if directory and (root.get("type") != "dir" or not path or not path.startswith("/")):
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

    def pool_create(self, name):
        if name not in STANDARD_POOLS:
            raise VmError(f"KVM Edge creates only these pools: {', '.join(STANDARD_POOLS)}.")
        if self.virsh("pool-info", name).returncode == 0:
            raise VmError(f"Storage pool {name} already exists.")
        path = STANDARD_POOLS[name]["path"]
        self.must(f"Couldn't create pool {name}", "pool-define-as", name, "dir", "--target", path)
        self.must(f"Couldn't create {path}", "pool-build", name)
        self.must(f"Couldn't start pool {name}", "pool-start", name)
        self.must(f"Couldn't make pool {name} start with the host", "pool-autostart", name)
        self.log(f"Storage pool {name} created at {path}")
        return {"pool": name, "notes": []}

    def volume_create(self, pool, name, sizeGiB, format):
        self.pool(pool)
        if format not in FORMATS:
            raise VmError("Choose qcow2 (grows as it fills, supports snapshots) or raw.")
        if type(sizeGiB) is not int or not 1 <= sizeGiB <= MAX_VOLUME_GIB:
            raise VmError(f"Choose a size between 1 and {MAX_VOLUME_GIB} GiB.")
        if self.volume_path(pool, name):
            raise VmError(f"{pool} already has a volume called {name}.")
        self.must(f"Couldn't create {name}", "vol-create-as", pool, name, f"{sizeGiB}G", "--format", format)
        self.log(f"Volume {pool}/{name} created, {sizeGiB} GiB {format}")
        return {"pool": pool, "name": name, "path": self.volume_path(pool, name), "notes": []}

    def volume_delete(self, pool, name):
        self.pool(pool)
        path = self.volume_path(pool, name)
        if not path:
            raise VmError(f"{pool} has no volume called {name}.")
        using = self.users(path, pool, name)
        if using:
            raise VmError(f"{name} is used by {', '.join(using)}. Detach it from {'them' if len(using) > 1 else 'it'} first.")
        built = self.bases(path)
        if built:
            raise VmError(f"{name} is the base image of {', '.join(built)}, so deleting it would break them.")
        self.must(f"Couldn't delete {name}", "vol-delete", "--pool", pool, name)
        self.log(f"Volume {pool}/{name} deleted")
        return {"pool": pool, "name": name, "notes": []}

    # ---------- bringing files in

    def start(self, job, work):
        with self.lock:
            if sum(1 for other in self.jobs if other.state == "running") >= 4:
                raise VmError("Four downloads or uploads are already running. Wait for one to finish.")
            self.jobs.append(job)
            del self.jobs[:-MAX_JOBS]
        threading.Thread(target=self.finish, args=(job, work), daemon=True).start()
        return {"job": job.describe(), "notes": []}

    def finish(self, job, work):
        try:
            work(job)
            job.state = "done"
            self.log(f"{job.kind} of {job.pool}/{job.name} finished")
        except Exception as error:  # Reported to the UI; the job thread must not die silently.
            job.state = "cancelled" if job.cancelled.is_set() else "failed"
            job.error = "Cancelled." if job.cancelled.is_set() else str(error)
            self.log(f"{job.kind} of {job.pool}/{job.name} {job.state}: {job.error}")

    def target(self, pool, name):
        """The final and partial paths for a new file in a directory pool."""
        directory = self.pool(pool, directory=True)["path"]
        if self.volume_path(pool, name) or os.path.lexists(os.path.join(directory, name)):
            raise VmError(f"{pool} already has a file called {name}.")
        return os.path.join(directory, name), os.path.join(directory, f".{name}.kvm-edge-part")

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

        return self.start(job, work)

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
            return {"jobs": [job.describe() for job in reversed(self.jobs)]}

    def cancel(self, job):
        with self.lock:
            found = next((item for item in self.jobs if item.id == job), None)
        if not found or found.state != "running":
            raise VmError("That download isn't running.")
        found.cancelled.set()
        return {"notes": []}
