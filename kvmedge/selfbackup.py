"""`kvm-edge export | restore | rollback`: KVM Edge's own settings, kept off the host and put back.

    kvm-edge export [FILE] [--secrets] [--passphrase-file FILE]
    kvm-edge restore FILE [--list | --extract DIRECTORY] [--passphrase-file FILE] [--yes] [--force | --wait [MINUTES]]
    kvm-edge rollback [--list] [--to COPY] [--yes] [--force | --wait [MINUTES]]

An export is one file with KVM Edge's settings in it, encrypted with a passphrase:
the configuration and its revisions, both audit logs, the backup settings, and the
installer's choices. Secrets are left out unless --secrets asks for them: the
sign-in account, the Cloudflare token, the backup passphrase and destinations'
passwords and keys, alert passwords and webhooks, registry logins, and origin
certificates with their keys. Without them, an export is still encrypted, as the
audit log and the configuration say a lot about the host.

The file is a header line, then openssl's AES-256-CBC (PBKDF2-SHA256), then nothing
else: an HMAC-SHA256 in the header covers the header and the ciphertext, and is
checked before anything is decrypted, so a changed or cut-short file is refused.
Inside is a gzipped tar of manifest.json, listing every file with its size and
SHA-256, and the files. A restore reads the whole thing first, and refuses a file
the manifest doesn't list, a path KVM Edge doesn't keep, anything but a plain file,
and settings this release can't read, all before it changes anything.

A restore stops the agent and web UI, keeps a copy of what it replaces in
/var/backups/kvm-edge (as the installer does before an update), writes the files
through directory handles that never follow a link, and starts them again; if they
don't come up, the copy goes back. It never touches the host itself: the restored
configuration is saved as a new revision, and the networks, firewall and websites
it describes are applied from the web UI, reviewed as any change is. On a host
with no configuration yet, the revisions come back as they were. This host's own
audit log and secrets are kept, unless it has none or the export has them.

A rollback puts back one of the copies in /var/backups/kvm-edge: by default the
one the installer made before the last update, together with the release that
was installed then, so an update can be undone. It too keeps a copy first.

Standalone, like the updater, but for reading settings the way this release does
(kvmedge.checks), which is the point of a check.
"""

from copy import deepcopy
from datetime import datetime, timezone
import errno
import getpass
import grp
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time

from kvmedge.service import AGENT, UI, ServiceError


PATHS = {
    "prefix": Path("/opt/kvm-edge"),
    "state": Path("/var/lib/kvm-edge"),
    "agent": Path("/var/lib/kvm-edge-agent"),
    "config": Path("/etc/kvm-edge"),
    "backups": Path("/var/backups/kvm-edge"),
}
ROOTS = ("state", "agent", "config")
SERVICE_USER = "kvm-edge"
CADDY_GROUP = "caddy"
MAGIC = b"KVM-EDGE-SETTINGS 1\n"
SUFFIX = ".kvmedge"
FORMAT = "kvm-edge-settings"
ITERATIONS = 600_000
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", str(ITERATIONS), "-md", "sha256"]
MIN_PASSPHRASE = 12
MAX_FILE = 64 * 1024 * 1024  # As in checks.py: larger than any record KVM Edge writes.
MAX_TOTAL = 256 * 1024 * 1024
MAX_FILES = 2000
MAX_HEADER = 4096
KEEP_COPIES = 5  # As the installer keeps.
KEEP_EXPORTS = 10  # Exports in the default place; elsewhere they're the user's to keep.
EXPORTS_RECORD = "exports.json"

# What an export may hold: (set, root, path pattern, secret). Nothing else is written by a restore.
CATALOG = (
    ("config", "state", r"config\.json", False),
    ("revisions", "state", r"revisions/[0-9]{8}\.json", False),
    ("audit", "state", r"audit\.jsonl(\.1)?", False),
    ("account", "state", r"auth\.json", True),
    ("account", "state", r"api-tokens\.json", True),  # 19d
    ("account", "state", r"oidc\.json", True),  # 19f: the sign-in provider, with its client secret.
    ("cloudflare", "state", r"dns-provider\.json", True),
    ("audit", "agent", r"audit\.jsonl(\.1)?", False),
    ("backups", "agent", r"backups\.json", False),  # Its secrets are taken out, unless --secrets.
    ("backup-keys", "agent", r"backup-keys/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", True),
    ("registries", "agent", r"docker-config/config\.json", True),
    ("install", "config", r"install\.conf", False),
    ("certificates", "config", r"certs/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.(crt|key|json)", True),
)
SUBDIRECTORIES = {"state": ("revisions",), "agent": ("backup-keys", "docker-config"), "config": ("certs",)}
SET_WORDS = {
    "config": "the configuration", "revisions": "its revisions", "audit": "the audit logs",
    "account": "the sign-in accounts, API tokens and sign-in provider", "cloudflare": "the Cloudflare connection",
    "backups": "the backup settings",
    "backup-keys": "SFTP destinations' keys", "registries": "registry logins", "install": "the installer's choices",
    "certificates": "origin certificates and their keys",
}
SECRET_SETS = tuple(dict.fromkeys(name for name, _root, _pattern, secret in CATALOG if secret))
# What a copy in /var/backups/kvm-edge is called: by the installer before an update, or here before a change.
COPY = re.compile(r"kvm-edge-(?P<version>[0-9A-Za-z.+_-]+?)-(?P<stamp>[0-9]{14})"
                  r"(?:-(?P<why>before-restore|before-rollback))?\.tar\.gz")
COPY_WHY = {"before-update": "before an update", "before-restore": "before a restore",
            "before-rollback": "before a rollback"}
NAME_PART = re.compile(r"[A-Za-z0-9_@+][A-Za-z0-9_.@+-]{0,199}")
SKIPPED = ("uploads",)  # Partly uploaded files: never worth keeping or putting back.


class SelfBackupError(Exception):
    pass


def now_text(when=None):
    return datetime.fromtimestamp(time.time() if when is None else when, timezone.utc) \
        .isoformat(timespec="seconds").replace("+00:00", "Z")


def classify(root, relative):
    """(set, secret) for a path KVM Edge keeps and an export may hold, else None."""
    for name, place, pattern, secret in CATALOG:
        if place == root and re.fullmatch(pattern, relative):
            return name, secret
    return None


def canonical(header):
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def derive(passphrase, salt):
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, ITERATIONS)


def key_check(key):
    return hmac.new(key, b"kvm-edge settings key check", hashlib.sha256).hexdigest()[:16]


def mac(key, header, ciphertext):
    return hmac.new(key, MAGIC + canonical(header) + b"\n" + ciphertext, hashlib.sha256).hexdigest()


def check_passphrase(passphrase):
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise SelfBackupError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters: several words are easy "
                              "to remember and hard to guess.")
    if "\n" in passphrase or "\r" in passphrase or len(passphrase) > 1024:
        raise SelfBackupError("The passphrase can't have line breaks, or be longer than 1024 characters.")
    return passphrase


def redact_backups(data):
    """The backup settings without their secrets, and what was taken out."""
    data, taken = deepcopy(data), []
    if not isinstance(data, dict):
        return data, taken
    if data.get("passphrase"):
        taken.append("passphrase")
    data["passphrase"] = None
    for key, destination in (data.get("destinations") or {}).items():
        if not isinstance(destination, dict):
            continue
        for secret in ("password", "secretKey"):
            if destination.get(secret):
                destination[secret] = ""
                taken.append(f"destinations.{key}.{secret}")
    alerts = data.get("alerts")
    if isinstance(alerts, dict):
        if alerts.get("webhook"):
            alerts["webhook"] = None
            taken.append("alerts.webhook")
        if isinstance(alerts.get("email"), dict) and alerts["email"].get("password"):
            alerts["email"]["password"] = ""
            taken.append("alerts.email.password")
    return data, taken


def merge_backups(restored, current, taken):
    """Put this host's own secrets back into restored backup settings, where the export took them out."""
    if not isinstance(restored, dict) or not isinstance(current, dict):
        return restored, list(taken)
    missing = []
    for item in taken:
        parts = item.split(".")
        if parts == ["passphrase"]:
            if current.get("passphrase"):
                restored["passphrase"] = current["passphrase"]
                continue
        elif parts[0] == "destinations" and len(parts) == 3:
            mine = (current.get("destinations") or {}).get(parts[1])
            theirs = (restored.get("destinations") or {}).get(parts[1])
            if isinstance(mine, dict) and isinstance(theirs, dict) and mine.get("kind") == theirs.get("kind") \
                    and mine.get(parts[2]):
                theirs[parts[2]] = mine[parts[2]]
                continue
        elif parts == ["alerts", "webhook"]:
            webhook = (current.get("alerts") or {}).get("webhook")
            if webhook and isinstance(restored.get("alerts"), dict):
                restored["alerts"]["webhook"] = webhook
                continue
        elif parts == ["alerts", "email", "password"]:
            mine = (current.get("alerts") or {}).get("email")
            theirs = (restored.get("alerts") or {}).get("email")
            if isinstance(mine, dict) and isinstance(theirs, dict) and mine.get("password") \
                    and mine.get("host") == theirs.get("host") and mine.get("user") == theirs.get("user"):
                theirs["password"] = mine["password"]
                continue
        missing.append(item)
    return restored, missing


def missing_words(missing, destinations):
    """What to enter again, in words."""
    words = []
    for item in missing:
        parts = item.split(".")
        if parts == ["passphrase"]:
            words.append("the backup passphrase (Backups page)")
        elif parts[0] == "destinations":
            name = ((destinations or {}).get(parts[1]) or {}).get("name") or parts[1]
            words.append(f"the {'password' if parts[2] == 'password' else 'secret key'} of destination {name}")
        elif parts == ["alerts", "webhook"]:
            words.append("the alerts' webhook")
        elif parts == ["alerts", "email", "password"]:
            words.append("the alert email's password")
    return words


def parse_copy(name):
    found = COPY.fullmatch(name)
    if not found:
        return None
    stamp = found["stamp"]
    try:
        when = datetime.strptime(stamp, "%Y%m%d%H%M%S")
    except ValueError:
        return None
    return {"name": name, "version": found["version"], "why": found["why"] or "before-update",
            "made": when.strftime("%Y-%m-%d %H:%M:%S"), "stamp": stamp}


def copies(directory):
    """The copies of KVM Edge's state in directory, newest first."""
    found = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                parsed = parse_copy(entry.name)
                if parsed and entry.is_file(follow_symlinks=False):
                    found.append({**parsed, "size": entry.stat(follow_symlinks=False).st_size})
    except OSError:
        return []
    return sorted(found, key=lambda item: (item["stamp"], item["name"]), reverse=True)


def last_export(agent_dir):
    """What `kvm-edge export` last wrote, as it recorded it, or None."""
    try:
        with open(Path(agent_dir) / EXPORTS_RECORD, "rb") as source:
            data = json.loads(source.read(64 * 1024))
    except (OSError, ValueError):
        return None
    latest = data.get("last") if isinstance(data, dict) else None
    if not isinstance(latest, dict):
        return None
    return {key: latest.get(key) for key in ("when", "file", "secrets", "size", "version")}


# ---------- files, read and written through directory handles that never follow a link

class Tree:
    """One of KVM Edge's directories. Every component is opened without following links, so a link
    planted under it (the UI's own user owns /var/lib/kvm-edge) can't send a write elsewhere."""

    def __init__(self, root):
        self.root = Path(root)

    def open_root(self):
        return os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def open_dir(self, parts, create=None):
        """A handle on root/parts; create=(mode, uid, gid, chown) makes missing directories."""
        fd = self.open_root()
        try:
            for part in parts:
                try:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    if create is None:
                        raise
                    mode, uid, gid, chown = create
                    os.mkdir(part, mode, dir_fd=fd)
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    chown(child, uid, gid)
                    os.fchmod(child, mode)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(self, relative, limit=MAX_FILE):
        """A plain file's bytes, or None when it isn't there."""
        *parents, name = relative.split("/")
        try:
            directory = self.open_dir(parents)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise SelfBackupError(f"{self.root / relative}: a folder on the way isn't a plain folder "
                                  f"({error.strerror or error}).") from None
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                return None
            except OSError as error:
                if error.errno == errno.ELOOP:
                    raise SelfBackupError(f"{self.root / relative} is a link, which KVM Edge never makes.") from None
                raise
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise SelfBackupError(f"{self.root / relative} isn't a plain file.")
                if info.st_size > limit:
                    raise SelfBackupError(f"{self.root / relative} is larger than anything KVM Edge writes.")
                data = source.read(limit + 1)
                if len(data) > limit:
                    raise SelfBackupError(f"{self.root / relative} is larger than anything KVM Edge writes.")
                return data
        finally:
            os.close(directory)

    def listing(self, relative=""):
        """Names of the files in a directory, and of links, which read() refuses; [] when it isn't there."""
        parts = [part for part in relative.split("/") if part]
        try:
            fd = self.open_dir(parts)
        except FileNotFoundError:
            return []
        except OSError as error:
            raise SelfBackupError(f"{self.root / relative} isn't a plain folder ({error.strerror or error}).") from None
        try:
            with os.scandir(fd) as entries:
                return sorted(entry.name for entry in entries if not entry.name.startswith(".")
                              and (entry.is_file(follow_symlinks=False) or entry.is_symlink()))
        finally:
            os.close(fd)

    def walk(self, skip=()):
        """Every plain file under the root, as relative paths; links and odd files are passed over."""
        found = []

        def visit(fd, prefix, depth):
            with os.scandir(fd) as entries:
                listed = sorted(entries, key=lambda entry: entry.name)
            for entry in listed:
                relative = f"{prefix}{entry.name}"
                if entry.name.startswith("."):
                    continue  # Files on their way in, as KVM Edge writes them.
                if entry.is_file(follow_symlinks=False):
                    found.append(relative)
                elif entry.is_dir(follow_symlinks=False) and depth < 6 and relative not in skip:
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        visit(child, f"{relative}/", depth + 1)
                    finally:
                        os.close(child)

        try:
            fd = self.open_root()
        except FileNotFoundError:
            return []
        try:
            visit(fd, "", 0)
        finally:
            os.close(fd)
        return found

    def check_dirs(self, relative):
        """Refuse when a folder on the way to relative is a link or not a folder."""
        parts = relative.split("/")[:-1]
        fd = self.open_root()
        try:
            for part in parts:
                try:
                    info = os.stat(part, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    return
                if not stat.S_ISDIR(info.st_mode):
                    raise SelfBackupError(f"{self.root / relative}: {part} isn't a plain folder, so nothing is "
                                          "written there. Move it away first.")
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            try:
                info = os.stat(relative.split("/")[-1], dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if not stat.S_ISREG(info.st_mode):
                raise SelfBackupError(f"{self.root / relative} isn't a plain file, so it isn't replaced. "
                                      "Move it away first.")
        finally:
            os.close(fd)

    def write(self, relative, data, mode, uid, gid, directory_mode, chown):
        *parents, name = relative.split("/")
        fd = self.open_dir(parents, create=(directory_mode, uid, gid, chown))
        pending = f".{name}.restore-{secrets.token_hex(4)}"
        try:
            out = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(out, "wb", closefd=False) as target:
                    target.write(data)
                    target.flush()
                    chown(out, uid, gid)
                    os.fchmod(out, mode)
                    os.fsync(out)
            finally:
                os.close(out)
            os.replace(pending, name, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        except BaseException:
            try:
                os.unlink(pending, dir_fd=fd)
            except OSError:
                pass
            raise
        finally:
            os.close(fd)

    def remove(self, relative):
        *parents, name = relative.split("/")
        try:
            fd = self.open_dir(parents)
        except FileNotFoundError:
            return
        try:
            os.unlink(name, dir_fd=fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)


# ---------- the command

class SelfBackup:
    def __init__(self, paths=None, run=subprocess.run, service=None, updater=None, ask=getpass.getpass,
                 confirm=input, out=sys.stdout, euid=os.geteuid, clock=time.time, hostname=socket.gethostname,
                 openssl=None):
        self.paths = {**PATHS, **{key: Path(value) for key, value in (paths or {}).items()}}
        self.run, self.service, self.updater = run, service, updater
        self.ask, self.confirm, self.out, self.euid, self.clock, self.hostname = ask, confirm, out, euid, clock, hostname
        self.openssl = openssl if openssl is not None else shutil.which("openssl")
        self.trees = {root: Tree(self.paths[root]) for root in ROOTS}

    def say(self, text=""):
        print(text, file=self.out, flush=True)

    def need_root(self, command):
        if self.euid() != 0:
            raise SelfBackupError(f"Run it as root: sudo kvm-edge {command}")

    def version(self):
        try:
            return (self.paths["prefix"] / "VERSION").read_text().strip() or "unknown"
        except OSError:
            return "unknown"

    # ---------- who owns what

    def owners(self):
        """{root: (uid, gid)}, and the Caddy group's id or None."""
        if os.geteuid() != 0:  # Tests, and --extract: files stay the user's own.
            mine = (os.getuid(), os.getgid())
            return {root: mine for root in ROOTS}, None
        try:
            user = pwd.getpwnam(SERVICE_USER)
        except KeyError:
            raise SelfBackupError(f"There's no {SERVICE_USER} user here. Install KVM Edge first, then restore "
                                  "into it: sudo ./install.sh") from None
        try:
            caddy = grp.getgrnam(CADDY_GROUP).gr_gid
        except KeyError:
            caddy = None
        return {"state": (user.pw_uid, user.pw_gid), "agent": (0, 0), "config": (0, 0)}, caddy

    @staticmethod
    def chown(fd, uid, gid):
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)

    def placement(self, root, relative, owners, caddy):
        """(mode, uid, gid, directory mode) a restored file gets, as KVM Edge itself makes it."""
        uid, gid = owners[root]
        if root == "config":
            if relative.endswith(".key") or relative.startswith("caddy/"):
                return (0o640, 0, caddy, 0o755) if caddy is not None else (0o600, 0, 0, 0o755)
            return 0o644, uid, gid, 0o755
        return 0o600, uid, gid, 0o700

    def put(self, root, relative, data, owners, caddy):
        mode, uid, gid, directory_mode = self.placement(root, relative, owners, caddy)
        self.trees[root].write(relative, data, mode, uid, gid, directory_mode, self.chown)

    # ---------- passphrases and encryption

    def passphrase(self, passphrase_file, twice):
        if passphrase_file:
            path = Path(passphrase_file)
            try:
                info = path.stat()
                text = path.read_text()
            except OSError as error:
                raise SelfBackupError(f"Couldn't read {path}: {error.strerror or error}.") from None
            if info.st_mode & 0o077:
                raise SelfBackupError(f"Others on this host can read {path}. Make it yours alone first: "
                                      f"chmod 600 {path}")
            return check_passphrase(text.rstrip("\r\n"))
        if twice:
            first = check_passphrase(self.ask("Passphrase for the export: "))
            if self.ask("The same passphrase again: ") != first:
                raise SelfBackupError("The passphrases don't match. Nothing was written.")
            return first
        return self.ask("The export's passphrase: ")

    def openssl_run(self, direction, data, passphrase):
        if not self.openssl:
            raise SelfBackupError("This host has no openssl, which exports are encrypted with. Install it: "
                                  "sudo apt install openssl")
        read, write = os.pipe()
        try:
            os.write(write, passphrase.encode() + b"\n")
        finally:
            os.close(write)
        try:
            done = self.run([self.openssl, "enc", direction, *CIPHER, *(["-salt"] if direction == "-e" else []),
                             "-pass", f"fd:{read}"], input=data, capture_output=True, pass_fds=(read,), timeout=300)
        finally:
            os.close(read)
        if done.returncode != 0:
            raise SelfBackupError(f"openssl couldn't {'encrypt' if direction == '-e' else 'decrypt'} it: "
                                  f"{done.stderr.decode(errors='replace').strip() or 'no reason given'}.")
        return done.stdout

    def seal(self, plain, passphrase, header):
        salt = secrets.token_bytes(16)
        key = derive(passphrase, salt)
        ciphertext = self.openssl_run("-e", plain, passphrase)
        header = {**header, "format": FORMAT, "formatVersion": 1, "cipher": "aes-256-cbc/pbkdf2-sha256",
                  "iterations": ITERATIONS, "salt": salt.hex(), "keyCheck": key_check(key)}
        line = canonical({**header, "hmac": mac(key, header, ciphertext)})
        return MAGIC + line + b"\n" + ciphertext

    @staticmethod
    def header_of(data):
        if not data.startswith(MAGIC):
            raise SelfBackupError("This isn't a KVM Edge settings export.")
        end = data.find(b"\n", len(MAGIC), len(MAGIC) + MAX_HEADER)
        if end < 0:
            raise SelfBackupError("The export's header is damaged.")
        try:
            header = json.loads(data[len(MAGIC):end])
        except ValueError:
            raise SelfBackupError("The export's header is damaged.") from None
        if not isinstance(header, dict) or header.get("format") != FORMAT:
            raise SelfBackupError("This isn't a KVM Edge settings export.")
        if header.get("formatVersion") != 1:
            raise SelfBackupError("This export was made by a newer KVM Edge: update this one first "
                                  "(sudo kvm-edge update).")
        if header.get("iterations") != ITERATIONS or not isinstance(header.get("hmac"), str) \
                or not re.fullmatch(r"[0-9a-f]{32}", str(header.get("salt"))):
            raise SelfBackupError("The export's header is damaged.")
        return header, data[end + 1:]

    def unseal(self, data, passphrase):
        header, ciphertext = self.header_of(data)
        key = derive(passphrase, bytes.fromhex(header["salt"]))
        if not hmac.compare_digest(key_check(key), str(header.get("keyCheck"))):
            raise SelfBackupError("That isn't the export's passphrase.")
        expected = header.pop("hmac")
        if not hmac.compare_digest(mac(key, header, ciphertext), expected):
            raise SelfBackupError("The export has been changed or cut short since it was made, so it isn't used.")
        return header, self.openssl_run("-d", ciphertext, passphrase)

    # ---------- what's on this host

    def collect(self, include_secrets):
        """{archive path: (set, bytes)} of the files an export holds, and what was taken out of them."""
        files, taken = {}, []
        for root in ROOTS:
            tree = self.trees[root]
            names = list(tree.listing())
            for directory in SUBDIRECTORIES[root]:
                names += [f"{directory}/{name}" for name in tree.listing(directory)]
            for relative in names:
                found = classify(root, relative)
                if not found or (found[1] and not include_secrets):
                    continue
                data = tree.read(relative)
                if data is None:
                    continue
                if found[0] == "backups" and not include_secrets:
                    try:
                        parsed = json.loads(data)
                    except ValueError:
                        raise SelfBackupError(f"{tree.root / relative} isn't JSON, so it can't be exported without "
                                              "its secrets.") from None
                    parsed, taken = redact_backups(parsed)
                    data = json.dumps(parsed, indent=2).encode()
                files[f"{root}/{relative}"] = (found[0], data)
        return files, taken

    def archive(self, files, manifest):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            def add(name, data):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), 0o600, int(self.clock())
                archive.addfile(info, io.BytesIO(data))
            add("manifest.json", json.dumps(manifest, indent=2).encode())
            for path, (_set, data) in sorted(files.items()):
                add(f"files/{path}", data)
        return buffer.getvalue()

    # ---------- kvm-edge export

    def export(self, output=None, include_secrets=False, passphrase_file=None):
        self.need_root("export")
        files, taken = self.collect(include_secrets)
        if not any(path == "state/config.json" for path in files):
            raise SelfBackupError(f"There's no configuration in {self.paths['state']} to export yet.")
        passphrase = self.passphrase(passphrase_file, twice=True)
        created, version = now_text(self.clock()), self.version()
        manifest = {"format": FORMAT, "formatVersion": 1, "created": created, "host": self.hostname(),
                    "kvmEdge": version, "secrets": include_secrets, "redacted": {"backups": taken} if taken else {},
                    "files": [{"path": path, "set": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                              for path, (kind, data) in sorted(files.items())]}
        sealed = self.seal(self.archive(files, manifest), passphrase,
                           {"created": created, "kvmEdge": version, "secrets": include_secrets})
        default = output is None
        if default:
            stamp = datetime.fromtimestamp(self.clock(), timezone.utc).strftime("%Y%m%d%H%M%S")
            host = re.sub(r"[^A-Za-z0-9.-]", "_", self.hostname())[:64] or "host"
            output = self.paths["backups"] / f"kvm-edge-settings-{host}-{stamp}{SUFFIX}"
            output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        output = Path(output)
        if output.is_dir():
            raise SelfBackupError(f"{output} is a folder: name the file to write.")
        pending = output.with_name(f".{output.name}.{secrets.token_hex(4)}")
        try:
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as target:
                target.write(sealed)
                target.flush()
                os.fsync(target.fileno())
            os.replace(pending, output)
        except OSError as error:
            pending.unlink(missing_ok=True)
            raise SelfBackupError(f"Couldn't write {output}: {error.strerror or error}.") from None
        if default:
            self.prune_exports()
        self.record_export(output, include_secrets, len(sealed), version)
        sets = list(dict.fromkeys(kind for kind, _data in files.values()))
        self.say(f"Exported {', '.join(SET_WORDS[kind] for kind in sets)} to:\n  {output}")
        if include_secrets:
            self.say("It holds secrets too, encrypted with the passphrase: keep both safe, and apart.")
        else:
            self.say("Secrets were left out: the sign-in accounts, API tokens and provider, Cloudflare token, backup passphrase, "
                     "destinations' passwords and keys, alert passwords, registry logins and origin certificates. Add them with "
                     "--secrets.")
        self.say("Copy it somewhere off this host: an export kept only here is lost with the host.")
        return 0

    def prune_exports(self):
        found = sorted(self.paths["backups"].glob(f"kvm-edge-settings-*{SUFFIX}"),
                       key=lambda path: path.stat().st_mtime, reverse=True)
        for old in found[KEEP_EXPORTS:]:
            old.unlink(missing_ok=True)

    def record_export(self, output, include_secrets, size, version):
        record = {"last": {"when": now_text(self.clock()), "file": str(output), "secrets": include_secrets,
                           "size": size, "version": version}}
        try:
            self.put("agent", EXPORTS_RECORD, json.dumps(record, indent=2).encode(), *self.owners())
        except (OSError, SelfBackupError):
            pass  # Only what the Host page shows; the export itself is written.

    # ---------- reading an export

    def open_export(self, path, passphrase_file):
        path = Path(path)
        try:
            with open(path, "rb") as source:
                data = source.read(MAX_TOTAL + 1)
        except OSError as error:
            raise SelfBackupError(f"Couldn't read {path}: {error.strerror or error}.") from None
        if len(data) > MAX_TOTAL:
            raise SelfBackupError(f"{path} is larger than any export KVM Edge makes.")
        self.header_of(data)  # Not one of ours: said before asking for a passphrase.
        header, plain = self.unseal(data, self.passphrase(passphrase_file, twice=False))
        return header, self.unpack(plain)

    @staticmethod
    def unpack(plain):
        """The manifest and {archive path: bytes}, after checking every member and the manifest."""
        found, total, manifest = {}, 0, None
        try:
            with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as archive:
                for count, member in enumerate(archive, 1):
                    if count > MAX_FILES:
                        raise SelfBackupError("The export holds more files than KVM Edge keeps.")
                    if not member.isfile():
                        raise SelfBackupError(f"The export holds {member.name!r}, which isn't a plain file.")
                    total += member.size
                    if member.size > MAX_FILE or total > MAX_TOTAL:
                        raise SelfBackupError("The export holds more than KVM Edge ever writes.")
                    data = archive.extractfile(member).read()
                    if member.name == "manifest.json":
                        manifest = data
                    elif member.name.startswith("files/") and member.name[6:] not in found:
                        found[member.name[6:]] = data
                    else:
                        raise SelfBackupError(f"The export holds {member.name!r}, which KVM Edge doesn't keep.")
        except (tarfile.TarError, OSError, EOFError) as error:
            raise SelfBackupError(f"The export's contents are damaged: {error}.") from None
        try:
            manifest = json.loads(manifest)
        except (TypeError, ValueError):
            raise SelfBackupError("The export has no list of what's in it.") from None
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or not isinstance(manifest.get("files"), list):
            raise SelfBackupError("The export's list of what's in it is damaged.")
        listed = {}
        for item in manifest["files"]:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise SelfBackupError("The export's list of what's in it is damaged.")
            root, _, relative = item["path"].partition("/")
            kind = classify(root, relative) if root in ROOTS else None
            if not kind or kind[0] != item.get("set"):
                raise SelfBackupError(f"The export holds {item['path']}, which KVM Edge doesn't keep.")
            if kind[1] and manifest.get("secrets") is not True:
                raise SelfBackupError(f"The export holds {item['path']}, a secret, but says it has none.")
            data = found.get(item["path"])
            if data is None or len(data) != item.get("size") \
                    or hashlib.sha256(data).hexdigest() != item.get("sha256"):
                raise SelfBackupError(f"{item['path']} in the export isn't what its list says.")
            listed[item["path"]] = data
        if set(found) != set(listed):
            raise SelfBackupError("The export holds files its list doesn't name.")
        return manifest, listed

    @staticmethod
    def check_contents(files):
        """Read the settings the way this release does: a problem stops the restore before anything changes."""
        from kvmedge import checks
        from kvmedge.model import InvalidConfig
        readers = {"state/config.json": ("Configuration", checks.read_config),
                   "state/auth.json": ("Sign-in account", checks.read_account),
                   "state/dns-provider.json": ("Cloudflare connection", checks.read_dns),
                   "agent/backups.json": ("Backup settings", checks.read_backups)}
        for path, data in files.items():
            label, read = readers.get(path, (None, None))
            try:
                parsed = json.loads(data) if path.endswith(".json") else None
                if read:
                    read(parsed)
                elif path.startswith("state/revisions/"):
                    if not isinstance(parsed, dict) or type(parsed.get("revision")) is not int:
                        raise checks.Unreadable("it has no revision number")
                elif path.endswith(".jsonl") or path.endswith(".jsonl.1"):
                    data.decode()
            except (checks.Unreadable, InvalidConfig, KeyError, TypeError, AttributeError, ValueError) as error:
                reason = checks.config_problem(error) if isinstance(error, InvalidConfig) else str(error)
                raise SelfBackupError(f"This release can't read {label or path} in the export: {reason.rstrip('.')}. "
                                      "Nothing was changed.") from None

    # ---------- kvm-edge restore

    def describe(self, header, manifest, files):
        self.say(f"Made {manifest.get('created')} on {manifest.get('host')} by KVM Edge {manifest.get('kvmEdge')}, "
                 f"{'with' if manifest.get('secrets') else 'without'} secrets:")
        for kind in dict.fromkeys(kind for kind, *_ in CATALOG):
            paths = [path for path in files if classify(*path.split("/", 1))[0] == kind]
            if paths:
                size = sum(len(files[path]) for path in paths)
                self.say(f"  {SET_WORDS[kind]}: {len(paths)} file{'s' if len(paths) != 1 else ''}, {size:,} bytes")

    def restore(self, path, passphrase_file=None, listing=False, extract=None, yes=False, force=False, wait=None):
        if not listing:
            self.need_root("restore")
        header, (manifest, files) = self.open_export(path, passphrase_file)
        self.describe(header, manifest, files)
        if listing:
            return 0
        self.check_contents(files)
        if extract is not None:
            return self.extract(files, Path(extract))
        owners, caddy = self.owners()
        plan, notes = self.plan(manifest, files)
        for root, relative, _data in plan:
            self.trees[root].check_dirs(relative)
        self.say("Restoring would write:")
        for root, relative, _data in plan:
            self.say(f"  {self.paths[root] / relative}")
        for note in notes:
            self.say(f"  ({note})")
        if not yes and self.confirm("Stop KVM Edge, restore these and start it again? [y/N] ").strip().lower() \
                not in ("y", "yes"):
            self.say("Nothing was changed.")
            return 1
        copy = self.change("restore", force, wait, lambda: self.write_plan(plan, owners, caddy))
        self.say(f"Restored. What it replaced is in {copy}: put it back with sudo kvm-edge rollback --to {copy.name}")
        self.after_restore(manifest, files)
        return 0

    def extract(self, files, directory):
        """Decrypted files into a new folder, for a look or to take one by hand: nothing else changes."""
        try:
            directory.mkdir(mode=0o700)
        except OSError as error:
            raise SelfBackupError(f"Couldn't make {directory}: {error.strerror or error}. Name a new folder.") from None
        tree = Tree(directory)
        for path, data in files.items():
            tree.write(path, data, 0o600, os.getuid(), os.getgid(), 0o700, lambda *_: None)
        self.say(f"The files are in {directory}, readable only by you. Delete them when you're done.")
        return 0

    def plan(self, manifest, files):
        """[(root, relative path, bytes)] to write, and notes on what's kept."""
        plan, notes = [], []
        restored = {path: data for path, data in files.items()}
        current_config = self.read_json("state", "config.json")
        if "state/config.json" in restored:
            raw = restored.pop("state/config.json")
            exported = json.loads(raw)
            revisions = {path: restored.pop(path) for path in list(restored) if path.startswith("state/revisions/")}
            if current_config is None:  # A new host: the history comes back as it was.
                plan += [("state", path[len("state/"):], data) for path, data in sorted(revisions.items())]
                plan.append(("state", "config.json", raw))
            else:
                number = int(current_config.get("revision") or 0) + 1
                saved = {"revision": number, "config": exported["config"]}
                plan.append(("state", f"revisions/{number:08d}.json",
                             json.dumps({**saved, "savedAt": now_text(self.clock()), "by": "restored"},
                                        indent=2).encode() + b"\n"))
                plan.append(("state", "config.json", json.dumps(saved, indent=2).encode() + b"\n"))
                notes.append(f"the configuration becomes revision {number}, after this host's {number - 1}; "
                             "its own history is kept")
        for path in sorted(restored):
            root, relative = path.split("/", 1)
            data = restored[path]
            kind = classify(root, relative)[0]
            if kind == "audit":
                existing = self.trees[root].read(relative)
                if existing:
                    notes.append(f"this host's own {relative} in {self.paths[root]} is kept")
                    continue
            if kind == "backups":
                taken = (manifest.get("redacted") or {}).get("backups") or []
                if taken:
                    current = self.read_json("agent", "backups.json")
                    merged, _missing = merge_backups(json.loads(data), current, taken)
                    data = json.dumps(merged, indent=2).encode()
            plan.append((root, relative, data))
        if not manifest.get("secrets"):
            notes.append("the export has no secrets, so this host's own are kept")
        return plan, notes

    def read_json(self, root, relative):
        data = self.trees[root].read(relative)
        if data is None:
            return None
        try:
            return json.loads(data)
        except ValueError:
            return None

    def write_plan(self, plan, owners, caddy):
        for root, relative, data in plan:
            self.put(root, relative, data, owners, caddy)

    def after_restore(self, manifest, files):
        self.say("Nothing on the host itself changed yet. Open KVM Edge's Deployments page to review the restored "
                 "settings and apply them: that makes the networks, firewall rules and websites they describe.")
        if manifest.get("secrets"):
            return
        backups = self.read_json("agent", "backups.json") or {}
        taken = (manifest.get("redacted") or {}).get("backups") or []
        missing = [item for item in taken if self.still_missing(item, backups)]
        words = missing_words(missing, backups.get("destinations"))
        if words:
            self.say("Enter again, as the export had no secrets: " + "; ".join(words) + ".")
        if not self.trees["state"].read("auth.json"):
            self.say("This host has no sign-in account yet: KVM Edge asks you to make one when you open it.")
        self.say("VMs and stacks aren't in an export: restore them from their backups on the Backups page.")

    @staticmethod
    def still_missing(item, backups):
        parts = item.split(".")
        if parts == ["passphrase"]:
            return not backups.get("passphrase")
        if parts[0] == "destinations" and len(parts) == 3:
            return not ((backups.get("destinations") or {}).get(parts[1]) or {}).get(parts[2])
        if parts == ["alerts", "webhook"]:
            return not (backups.get("alerts") or {}).get("webhook")
        if parts == ["alerts", "email", "password"]:
            return not ((backups.get("alerts") or {}).get("email") or {}).get("password")
        return True

    # ---------- copies of the state, as the installer makes before an update

    def snapshot_files(self):
        """{(root, relative): bytes} of what a restore or rollback may replace."""
        found = {}
        for root in ROOTS:
            tree = self.trees[root]
            if root == "agent":
                names = list(tree.listing())
                for directory in SUBDIRECTORIES["agent"]:
                    names += [f"{directory}/{name}" for name in tree.listing(directory)]
            else:
                names = tree.walk(skip=SKIPPED)
            for relative in names:
                data = tree.read(relative)
                if data is not None:
                    found[(root, relative)] = data
        return found

    def keep_copy(self, why):
        """Write a copy of the state, as the installer names its own, and keep the newest few."""
        directory = self.paths["backups"]
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        stamp = datetime.fromtimestamp(self.clock()).strftime("%Y%m%d%H%M%S")
        version = re.sub(r"[^0-9A-Za-z.+-]", "_", self.version())
        path = directory / f"kvm-edge-{version}-{stamp}-before-{why}.tar.gz"
        pending = directory / f".{path.name}.{secrets.token_hex(4)}"
        try:
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as target, tarfile.open(fileobj=target, mode="w:gz") as archive:
                for (root, relative), data in sorted(self.snapshot_files().items()):
                    mode, uid, gid, _directory_mode = self.placement(root, relative, *self.owners())
                    info = tarfile.TarInfo(f"{str(self.paths[root]).lstrip('/')}/{relative}")
                    info.size, info.mode, info.uid, info.gid, info.mtime = len(data), mode, uid, gid, int(self.clock())
                    archive.addfile(info, io.BytesIO(data))
            os.replace(pending, path)
        except (OSError, tarfile.TarError) as error:
            pending.unlink(missing_ok=True)
            raise SelfBackupError(f"Couldn't keep a copy of the state in {directory}: {error}. Nothing was "
                                  "changed.") from None
        for old in copies(directory)[KEEP_COPIES:]:
            (directory / old["name"]).unlink(missing_ok=True)
        return path

    def read_copy(self, path, allow_empty=False):
        """[(root, relative, bytes)] of a copy's files, every member checked first."""
        prefixes = {root: str(self.paths[root]).lstrip("/") + "/" for root in ROOTS}
        found, total = [], 0
        try:
            with tarfile.open(path, mode="r:gz") as archive:
                for count, member in enumerate(archive, 1):
                    if count > MAX_FILES * 4:
                        raise SelfBackupError(f"{path.name} holds more files than KVM Edge keeps.")
                    name = member.name.lstrip("./") if member.name.startswith("./") else member.name
                    root = next((key for key, prefix in prefixes.items() if name.startswith(prefix)), None)
                    if member.isdir() and (root or any(prefix.startswith(name.rstrip("/") + "/")
                                                       for prefix in prefixes.values())):
                        continue
                    relative = name[len(prefixes[root]):] if root else ""
                    parts = relative.split("/")
                    if root and member.isfile() and any(part.startswith(".") and part not in (".", "..")
                                                        for part in parts):
                        continue  # A file on its way in when the copy was made.
                    if not root or not member.isfile() or not all(NAME_PART.fullmatch(part) for part in parts) \
                            or len(parts) > 6:
                        raise SelfBackupError(f"{path.name} holds {member.name!r}, which KVM Edge doesn't keep, "
                                              "so none of it is used.")
                    if root == "agent" and len(parts) > 1 and parts[0] not in SUBDIRECTORIES["agent"]:
                        raise SelfBackupError(f"{path.name} holds {member.name!r}, which a copy never holds.")
                    if parts[0] in SKIPPED:
                        continue
                    total += member.size
                    if member.size > MAX_FILE or total > MAX_TOTAL:
                        raise SelfBackupError(f"{path.name} holds more than KVM Edge ever writes.")
                    found.append((root, relative, archive.extractfile(member).read()))
        except (tarfile.TarError, OSError, EOFError) as error:
            raise SelfBackupError(f"{path.name} is damaged: {error}.") from None
        if not found and not allow_empty:
            raise SelfBackupError(f"{path.name} is empty.")
        return found

    def put_back(self, files):
        owners, caddy = self.owners()
        for root, relative, data in files:
            self.put(root, relative, data, owners, caddy)
        revisions = {relative for root, relative, _data in files if root == "state" and relative.startswith("revisions/")}
        if revisions:  # Revisions saved after the copy would be overwritten, later, by new ones: they go.
            for name in self.trees["state"].listing("revisions"):
                if f"revisions/{name}" not in revisions and re.fullmatch(r"[0-9]{8}\.json", name):
                    self.trees["state"].remove(f"revisions/{name}")

    # ---------- stopping, changing and starting again

    def change(self, why, force, wait, write, install=None):
        """Stop the agent and UI, keep a copy, write(), run install() if given or start them again.
        If anything fails, the copy goes back and they start again. Returns the copy's path."""
        if self.service is None:
            raise SelfBackupError("KVM Edge's services can't be reached from here.")
        try:
            self.service.need_root(why)
            paused = self.service.check_idle(why, force, wait)
        except ServiceError as error:
            raise SelfBackupError(str(error)) from None
        stopped = self.service.systemctl("stop", UI, AGENT)
        if stopped.returncode != 0:
            if paused:
                self.service.resume()
            raise SelfBackupError(f"systemctl couldn't stop KVM Edge: {stopped.stderr.strip() or 'no reason given'}. "
                                  "Nothing was changed.")
        try:
            copy = self.keep_copy(why)
        except SelfBackupError:
            self.service.systemctl("start", AGENT, UI)
            raise
        kept = self.read_copy(copy, allow_empty=True)  # A new host has nothing to keep.
        try:
            write()
            if install is not None:
                code = install()
                if code != 0:
                    raise SelfBackupError(f"The installer stopped (exit status {code}).")
            else:
                self.service.systemctl("start", AGENT, UI)
                if not self.service.healthy():
                    raise SelfBackupError("KVM Edge didn't come up with them.")
        except (OSError, SelfBackupError) as error:
            self.say(f"That didn't work: {error} Putting back what was there.")
            try:
                self.put_back(kept)
            finally:
                self.service.systemctl("restart", AGENT, UI)
            raise SelfBackupError(f"Nothing was {'restored' if why == 'restore' else 'rolled back'}, and what was "
                                  f"there is back. Check: journalctl -u kvm-edge-agent -u kvm-edge-ui -n 50") from None
        return copy

    # ---------- kvm-edge rollback

    def list_copies(self):
        found = copies(self.paths["backups"])
        if not found:
            self.say(f"There are no copies in {self.paths['backups']} yet: the installer makes one before each update.")
            return 0
        self.say(f"Copies of KVM Edge's state in {self.paths['backups']}, newest first:")
        for item in found:
            self.say(f"  {item['name']}\n      {item['made']}, of {item['version']}, {COPY_WHY[item['why']]}, "
                     f"{item['size']:,} bytes")
        return 0

    def pick_copy(self, name):
        found = copies(self.paths["backups"])
        if name is None:
            chosen = next((item for item in found if item["why"] == "before-update"), None)
            if chosen is None:
                raise SelfBackupError("There's no copy from before an update to go back to. See them all with: "
                                      "sudo kvm-edge rollback --list")
            return chosen
        name = Path(name).name
        chosen = next((item for item in found if item["name"] == name), None)
        if chosen is None:
            raise SelfBackupError(f"There's no copy named {name} in {self.paths['backups']}. See them with: "
                                  "sudo kvm-edge rollback --list")
        return chosen

    def rollback(self, name=None, listing=False, yes=False, force=False, wait=None):
        self.need_root("rollback")
        if listing:
            return self.list_copies()
        chosen = self.pick_copy(name)
        path = self.paths["backups"] / chosen["name"]
        files = self.read_copy(path)
        for root, relative, _data in files:
            self.trees[root].check_dirs(relative)
        installed, version = self.version(), chosen["version"]
        reinstall = version != installed
        if reinstall and (version == "unknown" or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?",
                                                                    version)):
            raise SelfBackupError(f"{chosen['name']} doesn't say which release made it, so only its files could go "
                                  "back. Install the release by hand first: sudo kvm-edge update --version vX.Y.Z")
        self.say(f"{chosen['name']}: KVM Edge's state as it was {chosen['made']}, with {version}, "
                 f"{COPY_WHY[chosen['why']]}.")
        self.say(f"Rolling back puts back its {len(files)} files" + (f" and reinstalls KVM Edge {version} (now "
                 f"{installed}). Changes saved since then are lost," if reinstall else ". Changes saved since then are lost,")
                 + " but kept in a copy made first.")
        if not yes and self.confirm("Go ahead? [y/N] ").strip().lower() not in ("y", "yes"):
            self.say("Nothing was changed.")
            return 1
        install = None
        if reinstall:
            if self.updater is None:
                raise SelfBackupError("The updater can't be reached from here.")
            try:
                release = self.updater.release(f"v{version}")
                source = self.updater.download(release)
            except Exception as error:  # The updater's own error, said as it is.
                raise SelfBackupError(f"Couldn't get KVM Edge {version}: {error} Nothing was changed.") from None
            self.say(f"Downloaded KVM Edge {release['tag']}.")
            install = lambda: self.run(["bash", str(source / "install.sh")], cwd=str(source)).returncode  # noqa: E731
        copy = self.change("rollback", force, wait, lambda: self.put_back(files), install)
        self.say(f"Rolled back to {chosen['name']}" + (f", with KVM Edge {version}" if reinstall else "")
                 + f". What was there before is in {copy.name}: put it back with sudo kvm-edge rollback --to {copy.name}")
        return 0


# ---------- KVM Edge's own files, private as they should be: a health check

def private_files(paths=None, service_uid=None, root_uid=0):
    """A check that the folders holding KVM Edge's secrets are its own, and the configuration only root's to change."""
    from kvmedge.checks import check
    paths = {**PATHS, **(paths or {})}
    wrong, fixes = [], []

    def look(path, problem_bits, what, fix, owner=None):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as error:
            wrong.append(f"{path} can't be checked: {error.strerror or error}")
            return
        if stat.S_ISLNK(info.st_mode):
            wrong.append(f"{path} is a link")
            return
        if info.st_mode & problem_bits:
            wrong.append(f"{what} ({path}, mode {stat.S_IMODE(info.st_mode):o})")
            fixes.append(fix)
        if owner is not None and info.st_uid != owner:
            wrong.append(f"{path} belongs to user {info.st_uid}")
            fixes.append(f"sudo chown {'root' if owner == root_uid else SERVICE_USER} {path}")

    state, agent, config, backups = (Path(paths[key]) for key in ("state", "agent", "config", "backups"))
    look(agent, 0o077, "others can open the agent's records, with backup passwords and keys",
         f"sudo chmod 700 {agent}", root_uid)
    look(state, 0o077, "others can open the web UI's records, with the sign-in account", f"sudo chmod 700 {state}",
         service_uid)
    look(config, 0o022, "others can change KVM Edge's firewall rules and websites", f"sudo chmod 755 {config}",
         root_uid)
    look(config / "certs", 0o022, "others can change KVM Edge's certificates", f"sudo chmod 755 {config / 'certs'}",
         root_uid)
    try:
        keys = sorted((config / "certs").glob("*.key"))
    except OSError:
        keys = []
    for key in keys:
        look(key, 0o007, "anyone can read a certificate's key", f"sudo chmod 640 {key}")
    look(backups, 0o077, "others can open the copies made before updates, with KVM Edge's secrets",
         f"sudo chmod 700 {backups}", root_uid)
    if wrong:
        return check("private-files", "Security", "KVM Edge's own files", "problem",
                     "; ".join(wrong) + ".", " && ".join(dict.fromkeys(fixes)) or None)
    return check("private-files", "Security", "KVM Edge's own files", "ok",
                 "Its records, secrets and configuration are private to it.")
