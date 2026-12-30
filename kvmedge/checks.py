"""Checks of this host and of KVM Edge's own files, for updates and for its health.

`kvm-edge check` runs this release's checks before it's installed: Python, room on
the disks an install writes to, and every file KVM Edge keeps, read the way this
release reads them, without writing anything. A configuration an older release can't
read, as after going back to an older version, stops the installer before it changes
anything. The agent's health report uses the same disk checks for its own state, the
UI's, storage pools and backup locations.

A check is {"id", "area", "label", "status", "detail", "fix"}: status is "ok",
"warning" (worth knowing) or "problem" (an update stops; something will fail).
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import stat
import sys

from .model import InvalidConfig, fields, upgrade, validate


MIN_PYTHON = (3, 10)
MIB, GIB = 1024 ** 2, 1024 ** 3
MAX_FILE = 64 * MIB  # Larger than any record KVM Edge writes.
# KVM Edge's own directories hold small files: a little room is enough, but none breaks every save.
OWN_PROBLEM, OWN_WARNING = 64 * MIB, 512 * MIB
# Pools and backup locations hold disks: what's left matters as a share, and as an amount.
DATA_PROBLEM_SHARE, DATA_WARNING_SHARE = 0.03, 0.10
DATA_PROBLEM, DATA_ROOMY = 1 * GIB, 50 * GIB
# What an install writes: the release next to the one it replaces, and a backup of the state.
INSTALL_ROOM = 64 * MIB
PATHS = {
    "prefix": Path("/opt/kvm-edge"),
    "state": Path("/var/lib/kvm-edge"),
    "agent": Path("/var/lib/kvm-edge-agent"),
    "config": Path("/etc/kvm-edge"),
    "backups": Path("/var/backups/kvm-edge"),
}


def check(id, area, label, status, detail, fix=None):
    return {"id": id, "area": area, "label": label, "status": status, "detail": detail, "fix": fix}


def size(amount):
    if amount >= GIB:
        return f"{amount / GIB:.1f} GiB"
    return f"{amount / MIB:.0f} MiB"


def existing(path):
    """The path, or the nearest directory above it that exists: what a new file there would use."""
    path = Path(path)
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def free(path):
    """(free bytes for root, total bytes) of the filesystem a path is on."""
    usage = shutil.disk_usage(existing(path))
    return usage.free, usage.total


def own_space(id, label, path, needed=0):
    """Room in one of KVM Edge's own directories, which hold only small files."""
    try:
        left, _total = free(path)
    except OSError as error:
        return check(id, "Disk space", label, "warning", f"Couldn't check {path}: {error.strerror or error}.")
    detail = f"{size(left)} free for {path}."
    fix = f"Free up space on the disk that holds {existing(path)}."
    if left < max(OWN_PROBLEM, needed):
        return check(id, "Disk space", label, "problem", f"Only {detail} KVM Edge can't save its records without room.",
                     fix)
    if left < OWN_WARNING + needed:
        return check(id, "Disk space", label, "warning", f"Only {detail}", fix)
    return check(id, "Disk space", label, "ok", detail)


def data_space(id, label, path):
    """Room where disks and backups go: a share of the filesystem, and enough to be of use."""
    try:
        left, total = free(path)
    except OSError as error:
        return check(id, "Disk space", label, "warning", f"Couldn't check {path}: {error.strerror or error}.")
    share = left / total if total else 0
    detail = f"{size(left)} free of {size(total)} ({share:.0%}) for {path}."
    fix = f"Free up space there, or move what's in {path} to a larger disk."
    if left < DATA_PROBLEM or share < DATA_PROBLEM_SHARE:
        return check(id, "Disk space", label, "problem", f"Only {detail} Writes there will soon fail.", fix)
    if share < DATA_WARNING_SHARE and left < DATA_ROOMY:
        return check(id, "Disk space", label, "warning", f"Only {detail}", fix)
    return check(id, "Disk space", label, "ok", detail)


# ---------- reading KVM Edge's files as this release does

class Unreadable(ValueError):
    pass


def read_json(path):
    """A file's JSON, or None if it isn't there. Links and anything but a small regular file are refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Unreadable(f"can't be opened: {error.strerror or error}") from error
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            raise Unreadable("isn't a regular file of a sensible size")
        try:
            return json.loads(source.read(MAX_FILE + 1))
        except (ValueError, RecursionError) as error:
            raise Unreadable(f"isn't valid JSON: {error}") from error


def revision_file(data, *extra):
    """A saved revision as the UI's store reads it: {"revision", "config", ...extra}."""
    if isinstance(data, dict):
        upgrade(data.get("config"))
        if "by" in extra and "by" not in data:
            data["by"] = None
    fields(data, "revision", "config", *extra)
    if type(data["revision"]) is not int or data["revision"] < 1:
        raise InvalidConfig("its revision number is invalid.")
    validate(data["config"])
    return data


def config_problem(error):
    """What's wrong with a configuration, in a sentence: the first of its problems, and how many more."""
    errors = getattr(error, "errors", None) or []
    if not errors:
        return str(error)
    first = errors[0].get("message", str(error))
    return first + (f" (and {len(errors) - 1} more)" if len(errors) > 1 else "")


def file_check(id, label, path, read):
    """Read path with read(data) -> detail, or (status, detail) for something worth knowing.
    A file that isn't there is fine: KVM Edge starts it afresh."""
    try:
        data = read_json(path)
        if data is None:
            return check(id, "Data", label, "ok", f"None yet ({path}).")
        found = read(data)
        status, detail = found if isinstance(found, tuple) else ("ok", found)
        return check(id, "Data", label, status, detail)
    except PermissionError:
        return check(id, "Data", label, "warning", f"Run as root to read {path}.", "sudo kvm-edge check")
    except (Unreadable, InvalidConfig, KeyError, TypeError, AttributeError, ValueError) as error:
        reason = config_problem(error) if isinstance(error, InvalidConfig) else str(error)
        return check(id, "Data", label, "problem", f"This release can't read {path}: {reason}",
                     "Install the release that wrote it, or restore it from /var/backups/kvm-edge.")


def read_config(data):
    revision_file(data)
    return f"Revision {data['revision']} reads, and is valid."


def read_account(data):
    """auth.json: several accounts (19c), or the one account from before."""
    users = data.get("users") if isinstance(data, dict) and "users" in data else [data]
    if not isinstance(users, list) or not users or not all(
            isinstance(user, dict) and isinstance(user.get("username"), str) and isinstance(user.get("password"), dict)
            for user in users):
        raise Unreadable("it has no user name and password")
    names = ", ".join(user["username"] for user in users)
    factor = ", with two-factor sign-in." if all(user.get("totp") for user in users) else "."
    return f"The account{'s' if len(users) > 1 else ''} {names} read{'s' if len(users) == 1 else ''}{factor}"


def read_dns(data):
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        raise Unreadable("it has no Cloudflare token")
    return "The Cloudflare connection reads."


def read_agent_state(data):
    if not isinstance(data, dict):
        raise Unreadable("it isn't an object")
    for key in ("applied", "pending"):
        entry = data.get(key)
        if entry is None:
            continue
        if not isinstance(entry, dict) or type(entry.get("revision")) is not int:
            raise Unreadable(f"its {key} revision is malformed")
        validate(upgrade(deepcopy(entry.get("config"))))
    applied = data.get("applied")
    if data.get("pending"):
        return ("warning", f"Revision {data['pending']['revision']} is waiting for confirmation, and restarting "
                           "the agent rolls it back. Keep or roll back the change first.")
    return f"The applied revision ({applied['revision']}) reads, and is valid." if applied else "Nothing is applied yet."


def read_backups(data):
    from .backups import DESTINATION_KINDS
    if not isinstance(data, dict):
        raise Unreadable("it isn't an object")
    destinations, schedules = data.get("destinations", {}), data.get("schedules", {})
    if not isinstance(destinations, dict) or not isinstance(schedules, dict):
        raise Unreadable("its destinations or schedules aren't lists KVM Edge knows")
    for item in destinations.values():
        if not isinstance(item, dict) or item.get("kind") not in DESTINATION_KINDS or not isinstance(item.get("id"), str):
            raise Unreadable("a destination is of a kind this release doesn't know")
    for item in schedules.values():
        if not isinstance(item, dict) or not isinstance(item.get("destination"), str) or not isinstance(item.get("name"), str):
            raise Unreadable("a schedule is malformed")
    passphrase = data.get("passphrase")
    if passphrase is not None and not isinstance(passphrase, str):
        raise Unreadable("its passphrase is malformed")
    return f"{len(destinations)} destination{'s' if len(destinations) != 1 else ''} and " \
           f"{len(schedules)} schedule{'s' if len(schedules) != 1 else ''} read."


def read_tasks(data):
    if not isinstance(data, dict) or not isinstance(data.get("tasks", []), list):
        raise Unreadable("it has no list of tasks")
    active = [item for item in data["tasks"] if isinstance(item, dict) and item.get("state") in ("queued", "running")]
    if active:
        return ("warning", f"{len(active)} task{'s are' if len(active) != 1 else ' is'} unfinished, and restarting "
                           "the agent interrupts them.")
    return f"{len(data['tasks'])} tasks read."


def revisions_check(directory):
    """Older revisions are only read to restore one: one this release can't read is worth knowing, no more."""
    try:
        paths = sorted(path for path in Path(directory).glob("*.json") if path.stem.isdigit())
    except PermissionError:
        return check("data-revisions", "Data", "Earlier revisions", "warning", f"Run as root to read {directory}.")
    bad = []
    for path in paths:
        try:
            revision_file(read_json(path), "savedAt", "by")
        except (Unreadable, InvalidConfig, KeyError, TypeError, AttributeError, ValueError, PermissionError):
            bad.append(path.stem.lstrip("0") or "0")
    if bad:
        return check("data-revisions", "Data", "Earlier revisions", "warning",
                     f"This release can't restore revision{'s' if len(bad) != 1 else ''} {', '.join(bad)}. "
                     f"The other {len(paths) - len(bad)} read.")
    return check("data-revisions", "Data", "Earlier revisions", "ok", f"{len(paths)} read.")


def stacks_check(directory):
    from .stacks import COMPOSE_FILE, NAME
    try:
        entries = sorted(Path(directory).iterdir()) if Path(directory).is_dir() else []
    except PermissionError:
        return check("data-stacks", "Data", "Stacks", "warning", f"Run as root to read {directory}.")
    odd = [entry.name for entry in entries if not entry.is_dir() or entry.is_symlink() or not NAME.fullmatch(entry.name)
           or not (entry / COMPOSE_FILE).is_file()]
    if odd:
        return check("data-stacks", "Data", "Stacks", "warning",
                     f"KVM Edge doesn't list {', '.join(odd)} in {directory}: not a stack it keeps.")
    return check("data-stacks", "Data", "Stacks", "ok", f"{len(entries)} read.")


def data_checks(paths):
    state, agent = Path(paths["state"]), Path(paths["agent"])
    return [
        file_check("data-config", "Configuration", state / "config.json", read_config),
        revisions_check(state / "revisions"),
        file_check("data-account", "Sign-in account", state / "auth.json", read_account),
        file_check("data-dns", "Cloudflare connection", state / "dns-provider.json", read_dns),
        file_check("data-agent", "Applied revision", agent / "state.json", read_agent_state),
        file_check("data-backups", "Backup settings", agent / "backups.json", read_backups),
        file_check("data-tasks", "Tasks", agent / "tasks.json", read_tasks),
        stacks_check(agent / "stacks"),
    ]


def install_checks(paths, upgrading=True):
    """What an install of this release needs: checked before it changes anything."""
    found = []
    version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info[:2] < MIN_PYTHON:
        found.append(check("python", "Host", "Python", "problem",
                           f"Python {version} is older than the {'.'.join(map(str, MIN_PYTHON))} this release needs.",
                           "Upgrade the host to a supported Ubuntu or Debian release."))
    else:
        found.append(check("python", "Host", "Python", "ok", f"Python {version}."))
    found.append(own_space("space-prefix", "Room for the release", Path(paths["prefix"]).parent, INSTALL_ROOM))
    if upgrading:
        found.append(own_space("space-backup", "Room to back up the state", paths["backups"],
                               state_size(paths) + INSTALL_ROOM))
    found += [own_space("space-state", "Room for the UI's records", paths["state"]),
              own_space("space-agent", "Room for the agent's records", paths["agent"])]
    if upgrading:
        found += data_checks(paths)
    return found


def state_size(paths):
    """Bytes the installer's backup holds at most: the UI's state, the configuration, and the agent's top-level files."""
    total = 0
    for key in ("state", "config"):
        for root, _directories, files in os.walk(paths[key]):
            for name in files:
                try:
                    total += os.lstat(os.path.join(root, name)).st_size
                except OSError:
                    pass
    try:
        with os.scandir(paths["agent"]) as entries:
            total += sum(entry.stat(follow_symlinks=False).st_size for entry in entries if entry.is_file(follow_symlinks=False))
    except OSError:
        pass
    return total


MARKS = {"ok": "ok", "warning": "warning", "problem": "PROBLEM"}


def report(found, say):
    """Print checks, problems last so they're what's seen; True when nothing stops an update."""
    order = {"ok": 0, "warning": 1, "problem": 2}
    for item in sorted(found, key=lambda item: order[item["status"]]):
        say(f"  {MARKS[item['status']]:<8} {item['label']}: {item['detail']}")
        if item["fix"] and item["status"] != "ok":
            say(f"  {'':<8} {item['fix']}")
    return not any(item["status"] == "problem" for item in found)


def main(paths=None, upgrading=None, say=print):
    """`kvm-edge check`: 0 when this release can be installed over what's here, 1 when it can't."""
    paths = {**PATHS, **(paths or {})}
    if upgrading is None:
        upgrading = Path(paths["prefix"]).exists() or Path(paths["state"]).exists()
    version = (Path(__file__).resolve().parent.parent / "VERSION")
    version = version.read_text().strip() if version.is_file() else "from a checkout"
    say(f"Checking KVM Edge {version} against this host{' and its data' if upgrading else ''}:")
    if report(install_checks(paths, upgrading), say):
        say("Nothing stops installing it.")
        return 0
    say("Fix the problems above first. Nothing was changed.")
    return 1
