"""Compose stacks that KVM Edge keeps: a compose file and its .env in the agent's state.

Each stack is a directory, stacks/NAME/ with compose.yaml and .env, and the
project name NAME. An optional compose.override.yaml is read after compose.yaml,
as Compose reads one, and the profiles chosen for the stack are kept beside it
(.kvm-edge.json); both are passed to every Compose command. The agent runs `docker compose` (or Compose v2's standalone
`docker-compose`) with a fixed set of subcommands, always naming the project,
its directory, and its file, so nothing else on the host is touched. A file is
checked with `compose config` before it's saved. Starting, updating, stopping,
and removing run in the background, with their output kept for the UI.

Compose files can do anything Docker can, such as mount the host's files, which
is as much as root can: the same trust as the rest of KVM Edge's agent.

Saving reads what the file publishes, from `compose config --format json`. A
port open to every network (or a public address), the host's network, or a
macvlan/ipvlan network has to be accepted once, by name, and the acceptance is
kept beside the stack (.kvm-edge.json); a new one asks again.

Removing a stack takes its containers and networks down, and by default keeps
its data: named volumes stay, and its directory (compose file, .env, and
anything bind-mounted from it) is set aside in stacks/.removed/NAME.TIME, from
where it can be restored or, separately, deleted. Deleting data at removal is
asked for explicitly. Before Phase 14j/15d, removing also deleted the directory.
"""

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

from . import compose as reading
from .docker import DockerError, reach, split_reference
from . import dumps
from .volumes import SYSTEM_TREES, TOO_BROAD, under
from .stackhistory import History, stamp
from .tasks import EXCLUSIVE, Task, Tasks


NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
COMPOSE_FILE = "compose.yaml"
OVERRIDE_FILE = "compose.override.yaml"
ENV_FILE = ".env"
SETTINGS_FILE = ".kvm-edge.json"  # What KVM Edge was told about the stack: the public exposures accepted, its profiles.
PROFILE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
MAX_PROFILES = 20
KEPT = ".removed"  # Stacks removed with their data kept, as NAME.YYYYMMDDTHHMMSSZ.
KEPT_ID = re.compile(r"([a-z0-9][a-z0-9_-]{0,62})\.([0-9]{8}T[0-9]{6}Z)(?:-[0-9]{1,3})?")
REMOVALS = {
    # action: (delete named volumes, delete the directory)
    "remove": (False, False), "remove-volumes": (True, False), "remove-files": (False, True), "remove-all": (True, True),
}
OPEN = ("everywhere", "public", "host", "own-address")  # Exposures that are accepted by name before saving.
MAX_ACCEPTED = 200
MAX_COMPOSE = 256 * 1024
MAX_ENV = 64 * 1024
MAX_OUTPUT_LINES = 400
MAX_JOBS = 20
ACTIONS = {
    # action: (what the job says, the compose arguments)
    "up": ("Starting", ["up", "--detach", "--remove-orphans"]),
    "update": ("Updating", None),  # pull, then up
    "build": ("Building and starting", ["up", "--detach", "--build", "--remove-orphans"]),
    "pull": ("Pulling images for", ["pull"]),
    "restart": ("Restarting", ["restart"]),
    "stop": ("Stopping", ["stop"]),
    "down": ("Taking down", ["down", "--remove-orphans"]),
}
SERVICE_ACTIONS = {
    # action: (what the job says, the compose arguments before the service's name)
    "start": ("Starting", ["up", "--detach"]),
    "restart": ("Restarting", ["restart"]),
    "stop": ("Stopping", ["stop"]),
    "pull": ("Pulling the image of", ["pull"]),
    "rebuild": ("Building the image of", ["build", "--pull"]),
    "recreate": ("Recreating", ["up", "--detach", "--no-deps", "--force-recreate"]),
    "scale": ("Scaling", ["up", "--detach", "--no-deps", "--no-recreate", "--scale"]),
}
MAX_SCALE = 20
TIMEOUT = 3600


def check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise DockerError("Name the stack with lowercase letters, digits, - and _, starting with a letter or digit.")
    return name


class Exposed(DockerError):
    """A stack publishes something to more than this host, and it hasn't been accepted yet."""

    def __init__(self, exposures, what="This stack"):
        self.exposures = exposures
        names = "; ".join(item["text"] for item in exposures[:5])
        super().__init__(f"{what} would be reachable from other networks: {names}"
                         + (f"; and {len(exposures) - 5} more" if len(exposures) > 5 else "")
                         + ". Publish on 127.0.0.1 instead, or accept each to save it as it is.")


def where(address):
    kind = reach(address)
    if kind == "everywhere":
        return kind, "on every address of this host"
    if kind == "local":
        return kind, "on this host only"
    if kind == "lan":
        return kind, f"on {address}, a LAN address"
    if kind == "public":
        return kind, f"on {address}, a public address"
    return kind, f"on {address}"


def exposures(config):
    """What a stack makes reachable, from `compose config --format json`, sorted. Each has a key, by which
    an open one is accepted, a kind (as docker.reach gives, or host / own-address / internal) and a text."""
    services = config.get("services") if isinstance(config, dict) else None
    networks = config.get("networks") if isinstance(config, dict) else None
    networks = networks if isinstance(networks, dict) else {}
    found = []
    for service, spec in sorted((services or {}).items()):
        if not isinstance(spec, dict):
            continue
        if spec.get("network_mode") == "host":
            found.append({"key": f"{service} host-network", "kind": "host", "service": service,
                          "text": f"{service} uses the host's network: every port it listens on is open on the "
                                  "host's addresses"})
        for port in spec.get("ports") or []:
            if not isinstance(port, dict):
                continue
            address = str(port.get("host_ip") or "")
            published = str(port.get("published") or "")
            target, protocol = port.get("target"), port.get("protocol") or "tcp"
            kind, text = where(address)
            what = f"{published} → {target}/{protocol}" if published else f"{target}/{protocol} on a random port"
            found.append({"key": f"{service} {address or '*'}:{published or 'random'}->{target}/{protocol}",
                          "kind": kind, "service": service, "address": address or None,
                          "published": published or None, "target": target, "protocol": protocol,
                          "text": f"{service} publishes {what}, {text}"})
        joined = spec.get("networks") or {}
        for network in sorted(joined if isinstance(joined, dict) else joined if isinstance(joined, list) else []):
            driver = (networks.get(network) or {}).get("driver") if isinstance(networks.get(network), dict) else None
            if driver in ("macvlan", "ipvlan"):
                found.append({"key": f"{service} {network}", "kind": "own-address", "service": service,
                              "text": f"{service} joins {network} ({driver}): it has an address of its own on the "
                                      "LAN, and every port it listens on is open there"})
    return found


def check_accepted(accepted):
    if (not isinstance(accepted, list) or len(accepted) > MAX_ACCEPTED
            or not all(isinstance(item, str) and 0 < len(item) <= 300 for item in accepted)):
        raise DockerError("Say which public ports to accept, as a list of their keys.")
    return set(accepted)


def check_profiles(profiles):
    if (not isinstance(profiles, list) or len(profiles) > MAX_PROFILES
            or not all(isinstance(item, str) and PROFILE.fullmatch(item) for item in profiles)):
        raise DockerError(f"Name up to {MAX_PROFILES} profiles, each with letters, digits, _, . and -.")
    return list(dict.fromkeys(profiles))


def drafts(scratch, compose, override, env):
    """Write a stack's files into a scratch directory; the compose files, in the order Compose reads them."""
    files = [Path(scratch) / COMPOSE_FILE]
    files[0].write_text(compose)
    if override.strip():
        files.append(Path(scratch) / OVERRIDE_FILE)
        files[1].write_text(override)
    (Path(scratch) / ENV_FILE).write_text(env)
    return files


def check_text(text, limit, what):
    if not isinstance(text, str) or "\0" in text:
        raise DockerError(f"The {what} has to be text.")
    if len(text.encode()) > limit:
        raise DockerError(f"The {what} is over {limit // 1024} KiB.")
    return text if not text or text.endswith("\n") else text + "\n"


class StackJob(Task):
    kind = "stack"

    def __init__(self, stack, action, kept=None, service=None, count=None):
        if service:
            title = f"{SERVICE_ACTIONS[action][0]} {service} in stack {stack}" + (f" to {count}" if action == "scale" else "")
        elif action == "delete-kept":
            title = f"Deleting what was kept of stack {stack}"
        else:
            title = f"{'Removing' if action in REMOVALS else ACTIONS[action][0]} stack {stack}"
        super().__init__(title, {f"stack:{stack}": EXCLUSIVE}, {"type": "stack", "id": stack, "name": stack})
        self.stack, self.action, self.kept, self.service, self.count = stack, action, kept, service, count
        self.output = []
        self.process = None

    def add(self, line):
        self.output = (self.output + [line.rstrip("\r\n")])[-MAX_OUTPUT_LINES:]

    def progress(self):
        return (self.output[-1][:200] if self.output else None), self.done, self.total

    def describe(self):
        return {"id": self.id, "kind": "stack", "stack": self.stack, "action": self.action, "service": self.service,
                "count": self.count, "state": self.state,
                "error": self.error, "output": "\n".join(self.output), "started": round(self.started),
                "finished": round(self.finished) if self.finished else None}


class Stacks:
    def __init__(self, directory, log=print, docker="docker", compose=None, popen=subprocess.Popen, run=subprocess.run,
                 tasks=None):
        self.directory = Path(directory)
        self.log = log
        self.tasks = tasks or Tasks()
        self.docker = docker
        self.compose_command = compose  # Found on first use unless given.
        self.popen, self.run = popen, run
        self.jobs = []
        self.lock = threading.Lock()
        self.history = History(self.directory)
        self.engine = None  # () -> the agent's Docker, to read which images a deployment ran.

    # ---------- the compose command

    def environment(self):
        # The agent can't read /root (ProtectHome), so Docker's client settings, such as registry
        # logins, live in the agent's state.
        config = self.directory.parent / "docker-config"
        config.mkdir(mode=0o700, parents=True, exist_ok=True)
        return {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "HOME": str(self.directory.parent),
                "DOCKER_CONFIG": str(config), "LANG": "C.UTF-8"}

    def compose(self):
        """(argv prefix, version), or None when Compose isn't installed."""
        if self.compose_command is not None:
            return self.compose_command or None
        for command in ([self.docker, "compose"], ["docker-compose"]):
            if not shutil.which(command[0]):
                continue
            try:
                done = self.run([*command, "version", "--short"], capture_output=True, text=True, timeout=20,
                                env=self.environment())
            except (OSError, subprocess.TimeoutExpired):
                continue
            version = done.stdout.strip().lstrip("v")
            if done.returncode == 0 and version[:1].isdigit():
                if int(version.split(".")[0]) < 2:
                    continue  # Compose v1 reads files differently and is long unsupported.
                self.compose_command = (command, version)
                return self.compose_command
        self.compose_command = ()
        return None

    def need_compose(self):
        found = self.compose()
        if not found:
            raise DockerError("Docker Compose isn't installed. Install it with: sudo apt install docker-compose-v2 "
                              "(or docker-compose-plugin from Docker's own packages).")
        return found[0]

    def argv(self, name, *arguments, directory=None, files=None, profiles=None, env_file=None):
        """A Compose command for a stack: its project, directory, compose files and profiles, then the arguments.
        An adopted stack keeps the project directory it was started from, and its .env copy is named."""
        own = self.directory / name
        project = self.project_directory(name)
        if directory is None:
            directory = Path(project) if project else own
            env_file = own / ENV_FILE if project else None
        if files is None:
            files = [own / COMPOSE_FILE] + ([own / OVERRIDE_FILE] if (own / OVERRIDE_FILE).is_file() else [])
        if profiles is None:
            profiles = self.profiles(name)
        return [*self.need_compose(), "--ansi", "never", "--project-name", name, "--project-directory", str(directory),
                *(["--env-file", str(env_file)] if env_file else []),
                *[part for file in files for part in ("--file", str(file))],
                *[part for profile in profiles for part in ("--profile", profile)], *arguments]

    @staticmethod
    def where(project, scratch):
        """argv()'s directory for files in scratch: scratch itself, or a project directory of its own with scratch's .env."""
        if project:
            return {"directory": Path(project), "env_file": Path(scratch) / ENV_FILE}
        return {"directory": Path(scratch)}

    def project_directory(self, name):
        """Where an adopted stack's relative paths and data are: the directory it was started from. None for others."""
        found = self.settings(name).get("projectDirectory")
        return found if isinstance(found, str) and found.startswith("/") else None

    # ---------- reading

    def names(self):
        if not self.directory.is_dir():
            return []
        return sorted(path.name for path in self.directory.iterdir()
                      if NAME.fullmatch(path.name) and (path / COMPOSE_FILE).is_file())

    def state(self, containers):
        """KVM Edge's stacks, and Compose projects started elsewhere, with their containers' states."""
        found = self.compose()
        projects = {}
        for container in containers:
            if container.get("project"):
                projects.setdefault(container["project"], []).append(container)
        stacks = []
        for name in self.names():
            members = projects.pop(name, [])
            stacks.append({"name": name, "managed": True, "directory": str(self.directory / name),
                           "containers": len(members), "running": sum(item["state"] == "running" for item in members),
                           "modified": round((self.directory / name / COMPOSE_FILE).stat().st_mtime)})
        for name, members in sorted(projects.items()):
            stacks.append({"name": name, "managed": False, "directory": members[0].get("projectDirectory"),
                           "containers": len(members), "running": sum(item["state"] == "running" for item in members)})
        return {"compose": found[1] if found else None, "stacks": stacks, "keptStacks": self.kept(),
                "stackJobs": self.describe_jobs()}

    def kept(self):
        """Stacks removed with their data kept, newest first."""
        place = self.directory / KEPT
        if not place.is_dir():
            return []
        found = []
        for path in place.iterdir():
            match = KEPT_ID.fullmatch(path.name)
            if not match or not path.is_dir() or path.is_symlink():
                continue
            stamp = match.group(2)
            found.append({"id": path.name, "name": match.group(1), "directory": str(path),
                          "removed": f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}T{stamp[9:11]}:{stamp[11:13]}:{stamp[13:15]}Z",
                          "files": sorted(item.name for item in path.iterdir())})
        return sorted(found, key=lambda item: (item["removed"], item["id"]), reverse=True)

    def kept_path(self, kept_id):
        if not isinstance(kept_id, str) or not KEPT_ID.fullmatch(kept_id):
            raise DockerError("Choose a removed stack that was kept.")
        path = self.directory / KEPT / kept_id
        if not path.is_dir() or path.is_symlink():
            raise DockerError("There's no kept stack by that name. It may have been restored or deleted.")
        return path, KEPT_ID.fullmatch(kept_id).group(1)

    def settings(self, name):
        try:
            data = json.loads((self.directory / name / SETTINGS_FILE).read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def accepted(self, name):
        return {item for item in self.settings(name).get("public") or [] if isinstance(item, str)}

    def profiles(self, name):
        found = self.settings(name).get("profiles")
        return [item for item in found if isinstance(item, str) and PROFILE.fullmatch(item)] if isinstance(found, list) else []

    def get(self, name):
        check_name(name)
        directory = self.directory / name
        if not (directory / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        env, override = directory / ENV_FILE, directory / OVERRIDE_FILE
        return {"name": name, "directory": str(directory), "compose": (directory / COMPOSE_FILE).read_text(errors="replace"),
                "override": override.read_text(errors="replace") if override.is_file() else "",
                "env": env.read_text(errors="replace") if env.is_file() else "", "profiles": self.profiles(name)}

    def inspect(self, name):
        """A stack as Compose reads it now, with its files: services, dependencies, warnings and the reading, masked."""
        stack = self.get(name)
        directory = self.directory / name
        config, notes = self.read_config(name, str(directory), None, directory)
        source = self.settings(name).get("source")
        described = self.described(name, config, notes, str(directory), None)
        return {"stack": stack, **described, "binds": self.bind_candidates(name, described["services"]),
                "backup": self.backup_settings(name), "dumpProfiles": dumps.public(),
                "dumpable": [{"service": service["name"], "profile": dumps.suggest(service.get("image"))}
                             for service in described["services"] if dumps.suggest(service.get("image"))],
                "source": {key: value for key, value in source.items() if key != "token"} | {"token": bool(source.get("token"))}
                if isinstance(source, dict) else None,
                "projectDirectory": self.project_directory(name)}

    def check(self, name, compose, env, override, profiles, create, projects=()):
        """What saving these files would make of a stack, without saving them."""
        check_name(name)
        compose, env, override = self.checked_texts(compose, env, override)
        profiles = check_profiles(profiles)
        exists = (self.directory / name / COMPOSE_FILE).is_file()
        if create and (exists or name in projects):
            raise DockerError(f"There's already a stack or Compose project named {name}.")
        if not create and not exists:
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".check-") as scratch:
            files = drafts(scratch, compose, override, env)
            config, notes = self.read_config(name, scratch, files, self.directory / name, profiles)
            found = self.described(name, config, notes, scratch, files)
        accepted = self.accepted(name) if exists and not create else set()
        found["unaccepted"] = [item for item in found["exposures"] if item["kind"] in OPEN and item["key"] not in accepted]
        usable = "it, once what it opens is accepted" if found["unaccepted"] else "it"
        return {**found, "message": f"Compose can use {usable}."}

    def described(self, name, config, notes, directory, files, project=None):
        found = reading.describe(config) if config is not None else {"services": [], "levels": [], "warnings": [], "config": None}
        return {**found, "exposures": exposures(config) if config is not None else [], "notes": notes,
                "available": self.available_profiles(name, directory, files, project)}

    def available_profiles(self, name, directory, files, project=None):
        """Every profile the compose files name, active or not; [] from a Compose that can't list them."""
        project = project or self.project_directory(name)
        where = self.where(project, directory)
        try:
            done = self.run(self.argv(name, "config", "--profiles", files=files, profiles=[], **where),
                            capture_output=True, text=True, timeout=60, env=self.environment(), cwd=directory)
        except subprocess.TimeoutExpired:
            return []
        if done.returncode != 0:
            return []
        return sorted({line.strip() for line in done.stdout.splitlines() if PROFILE.fullmatch(line.strip())})

    @staticmethod
    def checked_texts(compose, env, override):
        compose = check_text(compose, MAX_COMPOSE, "compose file")
        env = check_text(env, MAX_ENV, ".env file")
        override = check_text(override, MAX_COMPOSE, "override file")
        if not compose.strip():
            raise DockerError("The compose file is empty.")
        return compose, env, override

    # ---------- changing

    def save(self, name, compose, env, create, projects=(), public=None, override="", profiles=None, reason=None,
             project=None):
        """Write a stack's files after Compose has read them without complaint, and anything it opens to
        other networks has been accepted: `public` names what's accepted now, as exposures() keys them.
        The override file is deleted when it's saved empty; profiles None keeps the stack's. project sets the
        project directory of a stack whose relative paths are elsewhere (a Git checkout)."""
        check_name(name)
        compose, env, override = self.checked_texts(compose, env, override)
        public = check_accepted([] if public is None else public)
        if type(create) is not bool:
            raise DockerError("Say whether this is a new stack.")
        directory = self.directory / name
        exists = (directory / COMPOSE_FILE).is_file()
        if create and exists:
            raise DockerError(f"There's already a stack named {name}.")
        if create and name in projects:
            raise DockerError(f"Compose project {name} was started elsewhere. Choose another name.")
        if not create and not exists:
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        profiles = (self.profiles(name) if exists else []) if profiles is None else check_profiles(profiles)
        if exists:
            self.baseline(name)
        directory.mkdir(mode=0o700, exist_ok=True)
        # Checked as a project of its own beside the stack, so .env and env_file: .env are the new ones.
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".check-") as scratch:
            files = drafts(scratch, compose, override, env)
            config, notes = self.read_config(name, scratch, files, directory, profiles, project=project)
            found = exposures(config) if config is not None else []
            accepted = (self.accepted(name) if exists else set()) | public
            missing = [item for item in found if item["kind"] in OPEN and item["key"] not in accepted]
            if missing:
                raise Exposed(missing)
            for source in (*files, Path(scratch) / ENV_FILE):
                os.chmod(source, 0o600)
                os.replace(source, directory / source.name)
            if len(files) == 1:
                (directory / OVERRIDE_FILE).unlink(missing_ok=True)
        opened = sorted(item["key"] for item in found if item["kind"] in OPEN)
        settings = directory / SETTINGS_FILE
        if opened or profiles or project or settings.exists():
            kept = {key: value for key, value in self.settings(name).items()
                    if key in ("projectDirectory", "adopted", "source", "backup")}
            self.write_settings(name, {"public": opened, **({"profiles": profiles} if profiles else {}), **kept,
                                       **({"projectDirectory": project} if project else {})})
        revision = self.history.record(name, {"compose": compose, "override": override, "env": env, "profiles": profiles},
                                       reason or ("Created" if create else "Saved"), self.actor())
        self.log(f"Docker stack {name}: {'created' if create else 'saved'} as revision {revision}")
        lan = [item["text"] for item in found if item["kind"] == "lan"]
        if lan:
            notes.append("Reachable from your LAN: " + "; ".join(lan) + ".")
        if not self.history.openssl:
            notes.append("The history keeps the .env's variable names only: install openssl to keep their values, encrypted.")
        return {"notes": notes, "exposures": found, "revision": revision,
                "message": f"{'Created' if create else 'Saved'} stack {name}."}

    # ---------- history

    def write_settings(self, name, settings):
        draft = self.directory / name / f".{SETTINGS_FILE}.new"
        draft.write_text(json.dumps(settings, indent=2) + "\n")
        os.chmod(draft, 0o600)
        os.replace(draft, self.directory / name / SETTINGS_FILE)

    def actor(self):
        current = getattr(self.tasks.context, "current", None)
        actor = current[0] if current else None
        return actor.get("name") if isinstance(actor, dict) else None

    def baseline(self, name):
        """A stack saved before KVM Edge kept history gets its files as they are as revision 1."""
        if not self.history.ids(name):
            stack = self.get(name)
            self.history.record(name, {key: stack[key] for key in ("compose", "override", "env", "profiles")},
                                "As it was before history was kept")

    def stack_history(self, name):
        check_name(name)
        self.get(name)
        self.baseline(name)
        revisions = self.history.revisions(name)
        return {"revisions": revisions, "current": revisions[0]["id"] if revisions else None,
                "deployments": self.history.deployments(name)}

    def diff(self, name, older, newer):
        check_name(name)
        self.get(name)
        return {"diff": self.history.diff(name, older, newer)}

    def rollback(self, name, revision, public, deploy, projects=()):
        """Save a revision's files again, as a new revision; with deploy, start the stack with them, putting back
        the images the revision last ran well with where they're still on this host."""
        check_name(name)
        if type(deploy) is not bool:
            raise DockerError("Say whether to deploy it now.")
        current = self.get(name)
        files = self.history.files(name, revision)
        notes = []
        if files["env"] is None:
            notes.append(f"Revision {revision} kept only the .env's variable names, so the current .env is kept.")
        saved = self.save(name, files["compose"], current["env"] if files["env"] is None else files["env"], False,
                          projects, public, files["override"], files["profiles"], reason=f"Rolled back to revision {revision}")
        notes += saved["notes"]
        message = f"Rolled {name} back to revision {revision}, saved as revision {saved['revision']}."
        if deploy:
            self.need_compose()
            restored, missing = self.put_back(self.history.last_good(name, revision))
            if restored:
                notes.append(f"Put back the images it ran with: {', '.join(restored)}.")
            if missing:
                notes.append(f"No longer on this host, so they're used as tagged now: {', '.join(missing)}.")
            job = self.enqueue(name, "up", rollback=revision)
            return {"notes": notes, "job": job.describe(), "revision": saved["revision"], "message": f"{message} Starting it."}
        return {"notes": notes, "revision": saved["revision"], "message": f"{message} Start or update it to use it."}

    def put_back(self, images):
        """Tag the images a deployment ran with as they were named then. ([names put back], [names missing])."""
        docker = self.engine() if self.engine else None
        if not images or docker is None:
            return [], []
        restored, missing = [], []
        for service, image in sorted(images.items()):
            reference, wanted = image.get("image") or "", image.get("id") or ""
            if not reference or reference.startswith("sha256:") or not wanted:
                continue
            try:
                found = docker.request("GET", f"/images/{wanted}/json")
            except DockerError:
                missing.append(reference)
                continue
            if reference in (found.get("RepoTags") or []):
                continue
            repository, tag = split_reference(reference)
            docker.request("POST", f"/images/{wanted}/tag", {"repo": repository, "tag": tag or "latest"})
            restored.append(f"{reference} ({service})")
        return restored, missing

    def images_of(self, name):
        """The image each of a stack's services runs, by name, ID and registry digests; None without Docker."""
        docker = self.engine() if self.engine else None
        if docker is None:
            return None
        found, digests = {}, {}
        for item in docker.request("GET", "/containers/json", {"all": "1"}) or []:
            labels = item.get("Labels") or {}
            if labels.get("com.docker.compose.project") != name or not labels.get("com.docker.compose.service"):
                continue
            image_id = item.get("ImageID")
            if image_id and image_id not in digests:
                try:
                    digests[image_id] = docker.request("GET", f"/images/{image_id}/json").get("RepoDigests") or []
                except DockerError:
                    digests[image_id] = []
            found[labels["com.docker.compose.service"]] = {"image": item.get("Image"), "id": image_id,
                                                           "digests": digests.get(image_id, [])}
        return found

    def read_config(self, name, scratch, files, directory, profiles=None, project=None):
        """Compose's own reading of the files in scratch (a stack's drafts, or its directory with files None),
        as JSON, or (None, notes) from a Compose too old to give it. DockerError if Compose can't use them.
        A project directory of its own (an adopted stack's, or one being adopted) is kept, with scratch's .env."""
        project = project or self.project_directory(name)

        def ask(*arguments):
            where = self.where(project, scratch)
            try:
                return self.run(self.argv(name, "config", *arguments, files=files, profiles=profiles, **where),
                                capture_output=True, text=True, timeout=60, env=self.environment(), cwd=scratch)
            except subprocess.TimeoutExpired as error:
                raise DockerError("Compose took too long to read the file.") from error
        done = ask("--format", "json")
        old = done.returncode != 0 and "unknown flag" in (done.stderr or "")
        if old:
            done = ask("--quiet")
        if done.returncode != 0:
            problem = (done.stderr or done.stdout).strip().replace(str(scratch), str(directory))
            raise DockerError(f"Compose can't use this file: {problem[-1500:] or 'it gave no reason'}")
        if old:
            return None, ["This Compose can't say which ports the stack publishes, so they weren't checked."]
        try:
            return json.loads(done.stdout), []
        except ValueError:
            return None, ["Compose's reading of the file couldn't be understood, so its ports weren't checked."]

    def act(self, name, action):
        check_name(name)
        if action not in ACTIONS:
            raise DockerError(f"Choose one of: {', '.join(ACTIONS)}.")
        if not (self.directory / name / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.need_compose()
        job = self.enqueue(name, action)
        return {"notes": [], "job": job.describe(), "message": f"{ACTIONS[action][0]} {name}."}

    # ---------- what a stack's backups hold besides its files and volumes

    def backup_settings(self, name):
        found = self.settings(name).get("backup")
        found = found if isinstance(found, dict) else {}
        return {"binds": [item for item in found.get("binds") or [] if isinstance(item, str)],
                "images": found.get("images") is True, "stop": found.get("stop") is True,
                "dumps": [item for item in found.get("dumps") or [] if isinstance(item, dict)
                          and isinstance(item.get("service"), str) and item.get("profile") in dumps.PROFILES]}

    def bind_problem(self, name, source):
        """Why a bind mount's source can't go in a backup, or None. Only real data: not system directories,
        Docker's socket, or a directory as broad as /srv; the stack's own and project directories are fine."""
        own = [str(self.directory / name)] + ([self.project_directory(name)] if self.project_directory(name) else [])
        if not isinstance(source, str) or not source.startswith("/") or "\0" in source:
            return "it isn't a path on this host"
        real = os.path.realpath(source)
        if any(under(real, item) for item in own):
            return None if os.path.lexists(real) else "it doesn't exist"
        if real in ("/var/run/docker.sock", "/run/docker.sock") or real.endswith(".sock"):
            return "a socket isn't data"
        if any(under(real, tree) for tree in SYSTEM_TREES) or real.startswith("/var/lib/docker"):
            return "it's in a system directory"
        if real in TOO_BROAD:
            return "it's too broad: mount and back up the directory under it"
        if not os.path.isdir(real) and not os.path.isfile(real):
            return "it doesn't exist, or isn't a file or directory"
        return None

    def bind_candidates(self, name, services):
        """The stack's bind mounts: which can go in its backups, and which are chosen to."""
        chosen = set(self.backup_settings(name)["binds"])
        found = {}
        for service in services:
            for mount in service["mounts"]:
                if mount["type"] == "bind" and mount.get("source"):
                    found.setdefault(mount["source"], []).append(service["name"])
        return [{"source": source, "services": sorted(set(users)), "problem": self.bind_problem(name, source),
                 "chosen": source in chosen} for source, users in sorted(found.items())]

    def set_backup_settings(self, name, binds, images, stop=False, chosen_dumps=()):
        check_name(name)
        if not (self.directory / name / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        if not isinstance(binds, list) or len(binds) > 50 or not all(isinstance(item, str) for item in binds) \
                or type(images) is not bool or type(stop) is not bool:
            raise DockerError("Send the bind mounts to back up, as a list of their paths, and whether to save the images "
                              "and to stop the stack.")
        if not isinstance(chosen_dumps, (list, tuple)) or len(chosen_dumps) > dumps.MAX_DUMPS or not all(
                isinstance(item, dict) and isinstance(item.get("service"), str) for item in chosen_dumps):
            raise DockerError(f"Choose up to {dumps.MAX_DUMPS} services to dump, each with a profile.")
        services = self.inspect(name)["services"]
        names = {service["name"] for service in services}
        for item in chosen_dumps:
            if item["service"] not in names:
                raise DockerError(f"{name} has no service {item['service']}.")
            if item.get("profile") not in dumps.PROFILES:
                raise DockerError(f"Choose how to dump {item['service']}: {', '.join(dumps.PROFILES)}.")
        candidates = {item["source"]: item for item in self.bind_candidates(name, services)}
        for source in binds:
            if source not in candidates:
                raise DockerError(f"{source} isn't a bind mount of {name}.")
            if candidates[source]["problem"]:
                raise DockerError(f"{source} can't be backed up: {candidates[source]['problem']}.")
        settings = self.settings(name)
        kept = sorted({item["service"]: item["profile"] for item in chosen_dumps}.items())
        settings["backup"] = {"binds": sorted(set(binds)), "images": images, "stop": stop,
                              "dumps": [{"service": service, "profile": profile} for service, profile in kept]}
        self.write_settings(name, settings)
        chosen = len(set(binds))
        extra = f", {chosen} bind mount{'' if chosen == 1 else 's'}" if chosen else ""
        extra += f", dumps of {', '.join(service for service, _ in kept)}" if kept else ""
        how = " It's stopped while its data is copied, and started again." if stop else ""
        return {"notes": [], "message": f"{name}'s backups will hold its files, named volumes{extra}"
                + (" and its images." if images else ".") + how}

    def service_action(self, name, service, action, count=None):
        """Start, restart, stop, pull, rebuild, recreate or scale one service of a stack, in the background."""
        check_name(name)
        if action not in SERVICE_ACTIONS:
            raise DockerError(f"Choose one of: {', '.join(SERVICE_ACTIONS)}.")
        found = {item["name"]: item for item in self.inspect(name)["services"]}
        if not isinstance(service, str) or service not in found:
            raise DockerError(f"{name} has no service {service}, or it's in a profile that isn't chosen.")
        if action == "scale":
            if type(count) is not int or not 0 <= count <= MAX_SCALE:
                raise DockerError(f"Scale it to between 0 and {MAX_SCALE} containers.")
            if count > 1 and not found[service]["scalable"]:
                raise DockerError(f"{service} can't have more than one container: {found[service]['unscalable']}.")
        elif count is not None:
            raise DockerError("Only scaling takes a number of containers.")
        if action == "rebuild" and not found[service]["build"]:
            raise DockerError(f"{service} isn't built here: it uses {found[service]['image']}. Pull it instead.")
        self.need_compose()
        job = self.enqueue(name, action, service=service, count=count)
        what = SERVICE_ACTIONS[action][0]
        scaled = f" to {count} container{'' if count == 1 else 's'}." if action == "scale" else "."
        return {"notes": [], "job": job.describe(), "message": f"{what} {service}{scaled}"}

    def remove(self, name, volumes, files):
        self.remove_plan(name, volumes, files)
        action = next(key for key, value in REMOVALS.items() if value == (volumes, files))
        job = self.enqueue(name, action)
        return {"notes": [], "job": job.describe(), "message": f"Removing {name}."}

    def remove_plan(self, name, volumes, files):
        """The stack's directory and what's in it, sorted, if remove() can go ahead. DockerError says why not."""
        check_name(name)
        if type(volumes) is not bool:
            raise DockerError("Say whether to delete the stack's volumes too.")
        if type(files) is not bool:
            raise DockerError("Say whether to delete the stack's files too.")
        directory = self.directory / name
        if not (directory / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.need_compose()
        return directory, sorted(item.name for item in directory.iterdir())

    def restore(self, kept_id, projects=()):
        """Put a kept stack back where it was, stopped. Its named volumes, if kept, are found again by name."""
        path, name = self.kept_path(kept_id)
        if (self.directory / name).exists():
            raise DockerError(f"There's a stack named {name} again. Remove it first, or keep this one where it is.")
        if name in projects:
            raise DockerError(f"Compose project {name} was started elsewhere since. Stop it first.")
        if not (path / COMPOSE_FILE).is_file():
            raise DockerError(f"What was kept of {name} has no compose file.")
        self.tasks.check({f"stack:{name}": EXCLUSIVE}, error=DockerError, doing=f"restore {name}")
        os.replace(path, self.directory / name)
        self.log(f"Docker stack {name}: restored from {kept_id}")
        return {"notes": [], "message": f"Restored {name}. Start it when you're ready."}

    def delete_kept(self, kept_id):
        path, name = self.kept_path(kept_id)
        job = self.enqueue(name, "delete-kept", kept=kept_id)
        return {"notes": [], "job": job.describe(), "message": f"Deleting what was kept of {name}."}

    def set_aside(self, name):
        """Move a removed stack's directory out of the way, keeping it whole."""
        place = self.directory / KEPT
        place.mkdir(mode=0o700, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        target = place / f"{name}.{stamp}"
        count = 1
        while target.exists():
            target, count = place / f"{name}.{stamp}-{count}", count + 1
        os.replace(self.directory / name, target)
        return target

    def enqueue(self, name, action, kept=None, rollback=None, service=None, count=None):
        job = StackJob(name, action, kept, service, count)
        job.rollback = rollback
        job.canceller = self.cancel
        with self.lock:
            self.tasks.add(job, error=DockerError, busy=f"{name} is busy. Wait for it to finish.")
            self.jobs = (self.jobs + [job])[-MAX_JOBS:]
        threading.Thread(target=self.working, args=(job,), daemon=True).start()
        return job

    def cancel(self, job):
        """Stop Docker Compose, which leaves the stack as far as it got."""
        job.cancelled.set()
        process = job.process
        if process is not None and process.poll() is None:
            process.terminate()

    @staticmethod
    def recover(record):
        """After a restart: Compose stopped with the agent, part-way."""
        name = (record.get("resource") or {}).get("name", "the stack")
        return f"Docker Compose stopped part-way. Check {name}'s containers, and run the action again."

    def working(self, job):
        name = job.stack
        state, error = "failed", "It stopped unexpectedly."
        deployment = self.deploying(job) if job.action in ("up", "update", "build") and not job.service else None
        try:
            volumes, files = REMOVALS.get(job.action, (False, False)) if not job.service else (False, False)
            if job.service:
                arguments = SERVICE_ACTIONS[job.action][1] + ([f"{job.service}={job.count}"] if job.action == "scale" else [])
                steps = [[*arguments, job.service]]
            elif job.action == "delete-kept":
                steps = []
            elif job.action == "update":
                steps = [["pull"], ACTIONS["up"][1]]
            elif job.action in REMOVALS:
                steps = [["down", "--remove-orphans", *(["--volumes"] if volumes else [])]]
            else:
                steps = [ACTIONS[job.action][1]]
            for arguments in steps:
                if job.cancelled.is_set():
                    raise DockerError("Cancelled.")
                self.execute(job, arguments)
            if job.cancelled.is_set():
                raise DockerError("Cancelled.")
            if job.service:
                pass
            elif job.action == "delete-kept":
                job.add(f"Deleting {self.directory / KEPT / job.kept}")
                shutil.rmtree(self.directory / KEPT / job.kept)
            elif job.action in REMOVALS and files:
                # The compose file, .env and anything bind-mounted from the directory, as asked.
                job.add(f"Deleting {self.directory / name}")
                shutil.rmtree(self.directory / name)
            elif job.action in REMOVALS:
                kept = self.set_aside(name)
                job.add(f"Kept its files in {kept}")
                job.notes.append(f"Its files are kept in {kept}.")
            state, error = "done", None
            self.log(f"Docker stack {name}: {job.action} done")
        except DockerError as failure:
            error = str(failure)
            self.log(f"Docker stack {name}: {job.action} failed: {failure}")
        except OSError as failure:
            error = f"{failure.strerror or failure}."
        finally:
            if state != "done" and job.cancelled.is_set():
                state, error = "cancelled", "Cancelled."
            job.finished = time.time()
            if deployment:
                self.deployed(name, deployment, state, error)
            self.tasks.finish(job, state, error)

    def deploying(self, job):
        """A deployment's record as it starts, or None if the history can't be written."""
        latest = self.history.latest(job.stack)
        deployment = {"id": job.id, "action": job.action, "revision": latest["id"] if latest else None,
                      "rollback": job.rollback, "started": stamp(), "actor": self.actor_of(job), "state": "running"}
        try:
            self.history.deployed(job.stack, deployment)
        except OSError:
            return None
        return deployment

    def deployed(self, name, deployment, state, error):
        try:
            images = self.images_of(name) if state == "done" else None
        except DockerError:
            images = None
        try:
            self.history.deployed(name, {"id": deployment["id"], "finished": stamp(), "state": state, "error": error,
                                         "images": images})
        except OSError as failure:
            self.log(f"Docker stack {name}: its deployment couldn't be recorded: {failure}")

    @staticmethod
    def actor_of(job):
        actor = getattr(job, "actor", None)
        return actor.get("name") if isinstance(actor, dict) else None

    def execute(self, job, subcommand):
        argv = self.argv(job.stack, *subcommand)
        job.add("$ docker compose " + " ".join(subcommand))
        process = self.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace", env=self.environment(), cwd=str(self.directory / job.stack))
        job.process = process
        deadline = time.monotonic() + TIMEOUT
        for line in process.stdout:
            job.add(line)
            if time.monotonic() > deadline:
                process.kill()
        code = process.wait()
        if code != 0:
            raise DockerError(f"docker compose {subcommand[0]} failed (exit {code}). See its output.")

    def compose_now(self, name, *subcommand, timeout=TIMEOUT):
        """Run Compose for a stack and wait, for a job that already holds the stack (a restore). Returns its output;
        DockerError says why it failed."""
        self.need_compose()
        try:
            done = self.run(self.argv(name, *subcommand), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            errors="replace", env=self.environment(), cwd=str(self.directory / name), timeout=timeout)
        except subprocess.TimeoutExpired:
            raise DockerError(f"docker compose {subcommand[0]} took too long.") from None
        except OSError as error:
            raise DockerError(f"Couldn't run docker compose: {error}.") from error
        output = (done.stdout or "") + (done.stderr or "")
        if done.returncode != 0:
            raise DockerError(f"docker compose {subcommand[0]} failed (exit {done.returncode}): {output.strip()[-500:]}")
        return output

    def describe_jobs(self):
        return [job.describe() for job in self.jobs][::-1]
