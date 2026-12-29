"""`kvm-edge`: the installed command for KVM Edge's version, updates and services.

    kvm-edge version
    kvm-edge update [--check] [--version vX.Y.Z] [--force | --wait [MINUTES]] [--skip-checks]
    kvm-edge check                                                   (see checks.py)
    kvm-edge status | start | stop [--force | --wait] | restart [--force | --wait]   (see service.py)
    kvm-edge export | restore | rollback                                 (see selfbackup.py)

An update downloads a tagged release from GitHub (the newest, unless --version
names one), unpacks it into /var/lib/kvm-edge-update, and runs its install.sh. The
installer reuses the choices saved at install time, backs up KVM Edge's state,
and puts the previous version back if the services don't come up. Before it changes
anything, the installer runs the release's own `kvm-edge check`, which reads every
file KVM Edge keeps the way the new release will, and checks for disk space.

An update restarts the agent, so like `kvm-edge restart` it refuses while a task is
under way or a change waits for confirmation, unless --force; --wait lets them finish
first, with new tasks held back meanwhile.

Standalone, with no imports from the rest of KVM Edge but service.py (standalone
too), so it keeps working whatever else an update changes. `check` is the exception:
it imports the release's own code, which is the point of it; so do export, restore and
rollback, which read settings as `check` does.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

from kvmedge.service import WAIT_MINUTES, Service, ServiceError


REPOSITORY = "proforcetech/kvmwebui"
API = "https://api.github.com"
PREFIX = Path("/opt/kvm-edge")
SETTINGS = Path("/etc/kvm-edge/install.conf")
WORK = Path("/var/lib/kvm-edge-update")
MAX_DOWNLOAD = 200 * 1024 * 1024
DOWNLOAD_ROOM = 64 * 1024 * 1024  # A release is a few MiB, unpacked next to its archive.
VERSION = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?")
REPOSITORY_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class UpdateError(Exception):
    pass


def version_key(text):
    """A sortable key for a version such as v1.2.3 or 1.2.3-rc.1, or None. Build data after + is ignored."""
    match = VERSION.fullmatch((text or "").strip())
    if not match:
        return None
    major, minor, patch, pre, _build = match.groups()
    # A release sorts after its pre-releases.
    return (int(major), int(minor), int(patch), 0 if pre else 1, pre or "")


def read_settings(path):
    found = {}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return found
    for line in lines:
        key, _, value = line.partition("=")
        if key.strip() and not key.strip().startswith("#"):
            found[key.strip()] = value.strip()
    return found


class Updater:
    def __init__(self, prefix=PREFIX, settings=SETTINGS, work=WORK, api=API, opener=None, run=subprocess.run,
                 out=sys.stdout, service=None):
        self.prefix, self.work, self.api, self.out = Path(prefix), Path(work), api.rstrip("/"), out
        self.service = service or Service(out=out)
        self.opener = opener or urllib.request.build_opener()
        self.run = run
        repository = read_settings(settings).get("UPDATE_REPO", REPOSITORY)
        if not REPOSITORY_NAME.fullmatch(repository):
            raise UpdateError(f"UPDATE_REPO in {settings} isn't a GitHub repository's owner/name.")
        self.repository = repository

    def say(self, text):
        print(text, file=self.out, flush=True)

    def installed(self):
        try:
            return (self.prefix / "VERSION").read_text().strip() or "unknown"
        except OSError:
            return "unknown"

    def fetch(self, url, accept="application/vnd.github+json"):
        request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "kvm-edge-updater"})
        try:
            return self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise UpdateError(f"GitHub has no such release of {self.repository}." if "/tags/" in url
                                  else f"{self.repository} has no published releases yet.") from None
            if error.code in (403, 429) and error.headers.get("X-RateLimit-Remaining") == "0":
                reset = error.headers.get("X-RateLimit-Reset", "")
                when = time.strftime("%H:%M", time.localtime(int(reset))) if reset.isdigit() else "an hour"
                raise UpdateError("GitHub limits how often an address may ask without signing in, and this one has "
                                  f"reached the limit. Try again after {when}.") from None
            raise UpdateError(f"GitHub answered {error.code} {error.reason}.") from None
        except (urllib.error.URLError, OSError) as error:
            raise UpdateError(f"Couldn't reach GitHub: {getattr(error, 'reason', error)}") from None

    def release(self, tag=None):
        """{"tag", "tarball"} of the newest release, or of the one tagged tag."""
        if tag is not None and version_key(tag) is None:
            raise UpdateError(f"{tag} isn't a version such as v1.2.3.")
        path = f"releases/tags/{tag}" if tag else "releases/latest"
        with self.fetch(f"{self.api}/repos/{self.repository}/{path}") as response:
            try:
                data = json.loads(response.read(1024 * 1024))
            except ValueError:
                raise UpdateError("GitHub's answer wasn't JSON.") from None
        name = data.get("tag_name") if isinstance(data, dict) else None
        if not isinstance(name, str) or version_key(name) is None:
            raise UpdateError(f"The release's tag, {name!r}, isn't a version such as v1.2.3.")
        if data.get("draft"):
            raise UpdateError(f"{name} is a draft.")
        return {"tag": name, "tarball": f"{self.api}/repos/{self.repository}/tarball/{name}"}

    def download(self, release):
        """Download and unpack a release; returns the directory holding its install.sh."""
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.work, 0o700)
        archive = self.work / "download.tar.gz"
        size = 0
        with self.fetch(release["tarball"], accept="application/octet-stream") as response, open(archive, "wb") as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise UpdateError("The release is larger than any KVM Edge release should be.")
                output.write(chunk)
        destination = self.work / re.sub(r"[^0-9A-Za-z.+-]", "_", release["tag"])
        shutil.rmtree(destination, ignore_errors=True)
        try:
            self.unpack(archive, destination)
        finally:
            archive.unlink(missing_ok=True)
        if not (destination / "install.sh").is_file() or not (destination / "app.py").is_file():
            raise UpdateError(f"{release['tag']} doesn't look like a KVM Edge release: it has no install.sh.")
        return destination

    @staticmethod
    def unpack(archive, destination):
        """Unpack GitHub's tarball without its top directory. Only plain files and directories, all inside."""
        destination.mkdir(mode=0o700)
        root = destination.resolve()
        try:
            with tarfile.open(archive, "r:gz") as tar:
                for member in tar:
                    parts = member.name.split("/")[1:]
                    if not parts or not parts[0] or member.name.startswith("/"):
                        continue
                    if any(part in ("..", "") for part in parts) or not (member.isfile() or member.isdir()):
                        if member.issym() or member.islnk():
                            continue  # Links have no place in a release; skipping them can't do harm.
                        raise UpdateError(f"The release holds {member.name}, which isn't allowed.")
                    target = root.joinpath(*parts)
                    if root not in target.resolve().parents:
                        raise UpdateError(f"The release holds {member.name}, which isn't allowed.")
                    if member.isdir():
                        target.mkdir(mode=0o755, parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    with tar.extractfile(member) as source, open(target, "wb") as output:
                        shutil.copyfileobj(source, output)
                    os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)
        except (tarfile.TarError, EOFError, OSError) as error:
            raise UpdateError(f"Couldn't unpack the release: {error}") from None

    def room(self):
        """Refuse to start a download that can't fit."""
        place = self.work
        while not place.exists() and place != place.parent:
            place = place.parent
        try:
            left = shutil.disk_usage(place).free
        except OSError:
            return
        if left < DOWNLOAD_ROOM:
            raise UpdateError(f"There's only {left // (1024 * 1024)} MiB free for {self.work}, and an update needs "
                              f"{DOWNLOAD_ROOM // (1024 * 1024)} MiB. Free up space on that disk first.")

    def idle(self, force, wait):
        try:
            return self.service.check_idle("update", force, wait)
        except ServiceError as error:
            raise UpdateError(str(error)) from None

    def update(self, tag=None, check=False, force=False, wait=None, skip_checks=False):
        current = self.installed()
        release = self.release(tag)
        newer = version_key(release["tag"]) > (version_key(current) or (-1,))
        if check:
            self.say(f"Installed: {current}. Newest release: {release['tag']}."
                     + (" Update with: sudo kvm-edge update" if newer else " Up to date."))
            return 0
        if not newer and not force and not tag:
            self.say(f"KVM Edge {current} is up to date.")
            return 0
        if os.geteuid() != 0:
            raise UpdateError("Run updates as root: sudo kvm-edge update")
        self.room()
        # Refused at once if something's under way; with --wait, the download comes first, so the wait is shorter.
        paused = self.idle(force, None) if wait is None else False
        code = 1
        try:
            self.say(f"Downloading KVM Edge {release['tag']} (installed: {current})")
            source = self.download(release)
            if wait is not None:
                paused = self.idle(force, wait)
            self.say(f"Running {release['tag']}'s installer")
            code = self.run(["bash", str(source / "install.sh"), *(["--skip-checks"] if skip_checks else [])],
                            cwd=str(source)).returncode
        finally:
            if paused and code != 0:
                self.service.resume()  # The installer stopped before restarting the agent, or it's back as it was.
        if code == 0:
            for old in self.work.iterdir():  # Keep only what was just installed.
                if old != source:
                    shutil.rmtree(old, ignore_errors=True)
        return code


def main(arguments=None, updater=None, service=None):
    parser = argparse.ArgumentParser(prog="kvm-edge", description="KVM Edge's version, updates and services.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="Show the installed version.")
    update = commands.add_parser("update", help="Install the newest release.")
    update.add_argument("--check", action="store_true", help="Only say whether there's a newer release.")
    update.add_argument("--version", dest="tag", help="Install this release, such as v1.2.0, even if it's older.")
    update.add_argument("--skip-checks", action="store_true",
                        help="Install even if the release's checks of this host and its data find a problem.")
    commands.add_parser("check", help="Check that this release can run on this host and read its data, "
                                      "as the installer does before an update.")
    commands.add_parser("status", help="Show whether KVM Edge is running, what it's doing, and its health.")
    commands.add_parser("start", help="Start KVM Edge's agent and web UI.")
    export = commands.add_parser("export", help="Write KVM Edge's settings to one file, encrypted with a passphrase.")
    export.add_argument("file", nargs="?", help="Where to write it (by default, in /var/backups/kvm-edge).")
    export.add_argument("--secrets", action="store_true",
                        help="Include the sign-in account, Cloudflare token, backup passphrase, passwords and keys.")
    export.add_argument("--passphrase-file", metavar="FILE", help="Read the passphrase from FILE, which only you can read.")
    restore = commands.add_parser("restore", help="Put back the settings in an export, keeping a copy of what's here.")
    restore.add_argument("file", help="The export, as `kvm-edge export` wrote it.")
    looks = restore.add_mutually_exclusive_group()
    looks.add_argument("--list", action="store_true", help="Only say what's in it.")
    looks.add_argument("--extract", metavar="DIRECTORY", help="Only decrypt its files into a new DIRECTORY.")
    restore.add_argument("--passphrase-file", metavar="FILE", help="Read the passphrase from FILE.")
    rollback = commands.add_parser("rollback", help="Go back to KVM Edge's state, and release, from before the last "
                                                    "update, or to another copy in /var/backups/kvm-edge.")
    rollback.add_argument("--list", action="store_true", help="Only list the copies there are.")
    rollback.add_argument("--to", metavar="COPY", help="The copy to go back to, as --list names it.")
    for command in (restore, rollback):
        command.add_argument("--yes", action="store_true", help="Don't ask before going ahead.")
    for name, verb in (("stop", "Stop"), ("restart", "Restart"), ("update", "Update"), ("restore", "Restore"),
                       ("rollback", "Roll back")):
        command = {"update": update, "restore": restore, "rollback": rollback}.get(name) or commands.add_parser(
            name, help=f"{verb} KVM Edge's agent and web UI. VMs, containers, websites and port forwards carry on.")
        how = command.add_mutually_exclusive_group()
        how.add_argument("--force", action="store_true",
                         help=f"{verb} even if it interrupts a backup, download or pull, or an unconfirmed change"
                              + (", or reinstall the release that's installed." if name == "update" else "."))
        how.add_argument("--wait", nargs="?", type=int, const=WAIT_MINUTES, metavar="MINUTES",
                         help="Let what's under way finish first, holding new tasks back meanwhile, for up to "
                              f"MINUTES ({WAIT_MINUTES} if not given).")
    options = parser.parse_args(arguments)
    if getattr(options, "wait", None) is not None and not 1 <= options.wait <= 24 * 60:
        parser.error("--wait takes from 1 to 1440 minutes.")
    if options.command == "check":
        from kvmedge import checks
        return checks.main()
    if options.command in ("export", "restore", "rollback"):
        from kvmedge.selfbackup import SelfBackup, SelfBackupError
        try:
            tool = SelfBackup(service=service or Service(), updater=updater or Updater())
            if options.command == "export":
                return tool.export(options.file, include_secrets=options.secrets, passphrase_file=options.passphrase_file)
            if options.command == "restore":
                return tool.restore(options.file, options.passphrase_file, listing=options.list, extract=options.extract,
                                    yes=options.yes, force=options.force, wait=options.wait)
            return tool.rollback(options.to, listing=options.list, yes=options.yes, force=options.force,
                                 wait=options.wait)
        except (SelfBackupError, ServiceError, KeyboardInterrupt, EOFError) as error:
            print(f"Error: {error or 'stopped.'}", file=sys.stderr)
            return 1
    if options.command in ("status", "start", "stop", "restart"):
        try:
            service = service or Service()
            if options.command in ("stop", "restart"):
                return getattr(service, options.command)(force=options.force, wait=options.wait)
            return getattr(service, options.command)()
        except ServiceError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
    try:
        updater = updater or Updater()
        if options.command == "version":
            updater.say(updater.installed())
            return 0
        return updater.update(options.tag, check=options.check, force=options.force, wait=options.wait,
                              skip_checks=options.skip_checks)
    except UpdateError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
