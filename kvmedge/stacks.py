"""Compose stacks that KVM Edge keeps: a compose file and its .env in the agent's state.

Each stack is a directory, stacks/NAME/ with compose.yaml and .env, and the
project name NAME. The agent runs `docker compose` (or Compose v2's standalone
`docker-compose`) with a fixed set of subcommands, always naming the project,
its directory, and its file, so nothing else on the host is touched. A file is
checked with `compose config` before it's saved. Starting, updating, stopping,
and removing run in the background, with their output kept for the UI.

Compose files can do anything Docker can, such as mount the host's files, which
is as much as root can: the same trust as the rest of KVM Edge's agent.
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

from .docker import DockerError
from .tasks import EXCLUSIVE, Task, Tasks


NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
COMPOSE_FILE = "compose.yaml"
ENV_FILE = ".env"
MAX_COMPOSE = 256 * 1024
MAX_ENV = 64 * 1024
MAX_OUTPUT_LINES = 400
MAX_JOBS = 20
ACTIONS = {
    # action: (what the job says, the compose arguments)
    "up": ("Starting", ["up", "--detach", "--remove-orphans"]),
    "update": ("Updating", None),  # pull, then up
    "pull": ("Pulling images for", ["pull"]),
    "restart": ("Restarting", ["restart"]),
    "stop": ("Stopping", ["stop"]),
    "down": ("Taking down", ["down", "--remove-orphans"]),
}
TIMEOUT = 3600
FIXED = 8  # The arguments argv() puts before a subcommand: --ansi never --project-name N ...


def check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise DockerError("Name the stack with lowercase letters, digits, - and _, starting with a letter or digit.")
    return name


def check_text(text, limit, what):
    if not isinstance(text, str) or "\0" in text:
        raise DockerError(f"The {what} has to be text.")
    if len(text.encode()) > limit:
        raise DockerError(f"The {what} is over {limit // 1024} KiB.")
    return text if not text or text.endswith("\n") else text + "\n"


class StackJob(Task):
    kind = "stack"

    def __init__(self, stack, action):
        doing = "Removing" if action.startswith("remove") else ACTIONS[action][0]
        super().__init__(f"{doing} stack {stack}", {f"stack:{stack}": EXCLUSIVE},
                         {"type": "stack", "id": stack, "name": stack})
        self.stack, self.action = stack, action
        self.output = []
        self.process = None

    def add(self, line):
        self.output = (self.output + [line.rstrip("\r\n")])[-MAX_OUTPUT_LINES:]

    def progress(self):
        return (self.output[-1][:200] if self.output else None), self.done, self.total

    def describe(self):
        return {"id": self.id, "kind": "stack", "stack": self.stack, "action": self.action, "state": self.state,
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

    def argv(self, name, *arguments, directory=None, file=None):
        directory = directory or self.directory / name
        return [*self.need_compose(), "--ansi", "never", "--project-name", name, "--project-directory", str(directory),
                "--file", str(file or directory / COMPOSE_FILE), *arguments]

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
        return {"compose": found[1] if found else None, "stacks": stacks, "stackJobs": self.describe_jobs()}

    def get(self, name):
        check_name(name)
        directory = self.directory / name
        if not (directory / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        env = directory / ENV_FILE
        return {"name": name, "directory": str(directory), "compose": (directory / COMPOSE_FILE).read_text(errors="replace"),
                "env": env.read_text(errors="replace") if env.is_file() else ""}

    # ---------- changing

    def save(self, name, compose, env, create, projects=()):
        """Write a stack's files after Compose has read them without complaint."""
        check_name(name)
        compose = check_text(compose, MAX_COMPOSE, "compose file")
        env = check_text(env, MAX_ENV, ".env file")
        if not compose.strip():
            raise DockerError("The compose file is empty.")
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
        directory.mkdir(mode=0o700, exist_ok=True)
        # Checked as a project of its own beside the stack, so .env and env_file: .env are the new ones.
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".check-") as scratch:
            draft = Path(scratch) / COMPOSE_FILE
            draft.write_text(compose)
            env_draft = Path(scratch) / ENV_FILE
            env_draft.write_text(env)
            try:
                done = self.run(self.argv(name, "config", "--quiet", directory=Path(scratch), file=draft),
                                capture_output=True, text=True, timeout=60, env=self.environment(), cwd=scratch)
            except subprocess.TimeoutExpired as error:
                raise DockerError("Compose took too long to read the file.") from error
            if done.returncode != 0:
                problem = (done.stderr or done.stdout).strip().replace(str(draft), COMPOSE_FILE).replace(scratch, str(directory))
                raise DockerError(f"Compose can't use this file: {problem[-1500:] or 'it gave no reason'}")
            for source, target in ((draft, COMPOSE_FILE), (env_draft, ENV_FILE)):
                os.chmod(source, 0o600)
                os.replace(source, directory / target)
        self.log(f"Docker stack {name}: {'created' if create else 'saved'}")
        return {"notes": [], "message": f"{'Created' if create else 'Saved'} stack {name}."}

    def act(self, name, action):
        check_name(name)
        if action not in ACTIONS:
            raise DockerError(f"Choose one of: {', '.join(ACTIONS)}.")
        if not (self.directory / name / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.need_compose()
        job = self.enqueue(name, action)
        return {"notes": [], "job": job.describe(), "message": f"{ACTIONS[action][0]} {name}."}

    def remove(self, name, volumes):
        self.remove_plan(name, volumes)
        job = self.enqueue(name, "remove-volumes" if volumes else "remove")
        return {"notes": [], "job": job.describe(), "message": f"Removing {name}."}

    def remove_plan(self, name, volumes):
        """The stack's directory and what's in it, sorted, if remove() can go ahead. DockerError says why not."""
        check_name(name)
        if type(volumes) is not bool:
            raise DockerError("Say whether to delete the stack's volumes too.")
        directory = self.directory / name
        if not (directory / COMPOSE_FILE).is_file():
            raise DockerError(f"KVM Edge has no stack named {name}.")
        self.need_compose()
        return directory, sorted(item.name for item in directory.iterdir())

    def enqueue(self, name, action):
        job = StackJob(name, action)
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
        try:
            if job.action == "update":
                steps = [["pull"], ACTIONS["up"][1]]
            elif job.action in ("remove", "remove-volumes"):
                steps = [["down", "--remove-orphans", *(["--volumes"] if job.action == "remove-volumes" else [])]]
            else:
                steps = [ACTIONS[job.action][1]]
            for arguments in steps:
                if job.cancelled.is_set():
                    raise DockerError("Cancelled.")
                self.execute(job, self.argv(name, *arguments))
            if job.cancelled.is_set():
                raise DockerError("Cancelled.")
            if job.action in ("remove", "remove-volumes"):
                # Bind-mounted data in the stack's directory goes with it; named volumes only if asked.
                shutil.rmtree(self.directory / name)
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
            self.tasks.finish(job, state, error)

    def execute(self, job, argv):
        subcommand = argv[len(self.need_compose()) + FIXED:]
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

    def describe_jobs(self):
        return [job.describe() for job in self.jobs][::-1]
