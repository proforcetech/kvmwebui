"""Building images from a Dockerfile (Phase 14i).

The build context is either a stack's own folder (its files, or its Git checkout),
which KVM Edge already manages, or an archive uploaded from the browser. An
archive is checked member by member and unpacked into a private directory of the
agent's, never somewhere a path in it chooses, and removed when the build ends.

BuildKit (docker buildx) builds when it's installed. Docker can't limit one
BuildKit build's memory or CPU, so a build with limits uses the classic builder,
which can. Building for several platforms at once needs a builder with the
docker-container driver, and the result must be pushed to a registry: Docker's
own image store keeps one platform per tag.
"""

import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import threading
import time

from .docker import IMAGE_ID, REFERENCE, DockerError
from .stacks import check_name
from .tasks import EXCLUSIVE, Task, Tasks
from .volumes import UPLOAD_ID

MAX_CONTEXT = 1024 ** 3  # An uploaded archive, as sent.
MAX_UNPACKED = 4 * 1024 ** 3  # Its files, unpacked.
MAX_MEMBERS = 100_000
MAX_ARGS = 32
MAX_OUTPUT_LINES = 600
MAX_JOBS = 20
DEFAULT_MINUTES, MAX_MINUTES = 60, 360
ARG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
RELATIVE = re.compile(r"[A-Za-z0-9._@+/-]{1,255}")
PLATFORM = re.compile(r"linux/(?:amd64(?:/v[234])?|arm64(?:/v8)?|arm/v[567]|386|ppc64le|s390x|riscv64|mips64le)")
BUILDER_NAME = "kvm-edge-multi"
INFO_SECONDS = 60


def need(condition, message):
    if not condition:
        raise DockerError(message)


def relative(text, what, default=""):
    """A path inside a context, such as Dockerfile or app/Dockerfile: never absolute, never up a level."""
    if text in (None, ""):
        return default
    need(isinstance(text, str) and RELATIVE.fullmatch(text) and not text.startswith("/"),
         f"Enter {what} as a path inside the context, such as app/Dockerfile.")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    need(".." not in parts, f"{what.capitalize()} can't go up out of the context.")
    return "/".join(parts)


def inside(path, base):
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def parse_inspect(text):
    """(driver, [platforms]) from `docker buildx inspect`."""
    driver, platforms = None, []
    for line in (text or "").splitlines():
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key == "driver" and driver is None:
            driver = value.strip() or None
        elif key == "platforms" and not platforms:
            platforms = [item.strip().rstrip("*") for item in value.split(",") if item.strip()]
    return driver, platforms


def check_members(archive):
    """The archive's members, once each is known to stay inside the directory it's unpacked in:
    plain files, directories and links within it, nothing else, and not too many or too much."""
    members, total, names = [], 0, set()
    for member in archive:
        members.append(member)
        need(len(members) <= MAX_MEMBERS, f"The archive has more than {MAX_MEMBERS} files.")
        name = PurePosixPath(member.name)
        need(not name.is_absolute() and ".." not in name.parts and member.name.strip("./"),
             f"The archive has a file outside its own folder: {member.name[:200]}")
        if member.issym():
            target = PurePosixPath(member.linkname)
            resolved = os.path.normpath(str(name.parent / target))
            need(not target.is_absolute() and not resolved.startswith(".."),
                 f"The archive has a link out of its own folder: {member.name[:200]} → {member.linkname[:200]}")
        elif member.islnk():
            need(member.linkname in names, f"The archive has a hard link to a file it doesn't have: {member.name[:200]}")
        else:
            need(member.isfile() or member.isdir(),
                 f"The archive has something that isn't a file, folder or link: {member.name[:200]}")
        total += max(member.size, 0)
        need(total <= MAX_UNPACKED, f"The archive unpacks to more than {MAX_UNPACKED // 1024 ** 3} GiB.")
        names.add(member.name)
    need(members, "The archive is empty.")
    return members, total


class BuildJob(Task):
    kind = "image-build"

    def __init__(self, tag, source):
        super().__init__(f"Building {tag}", {f"image:{tag}": EXCLUSIVE}, {"type": "image", "id": tag, "name": tag})
        self.tag, self.source = tag, source
        self.output = []
        self.process = None

    def add(self, line):
        self.output = (self.output + [line.rstrip("\r\n")])[-MAX_OUTPUT_LINES:]

    def progress(self):
        return (self.output[-1][:200] if self.output else None), self.done, self.total

    def describe(self):
        return {"id": self.id, "kind": self.kind, "tag": self.tag, "source": self.source, "state": self.state,
                "error": self.error, "notes": list(self.notes), "output": "\n".join(self.output),
                "started": round(self.started) if self.started else None,
                "finished": round(self.finished) if self.finished else None,
                "cancellable": self.state == "running" and not self.cancelled.is_set()}


class Builder:
    def __init__(self, stacks, uploads, workdir, docker="docker", popen=subprocess.Popen, run=subprocess.run,
                 tasks=None, log=print, clock=time.monotonic):
        self.stacks = stacks  # Its folders, project directories and Docker client settings.
        self.uploads = Path(uploads)
        self.workdir = Path(workdir)
        self.docker = docker
        self.popen, self.run = popen, run
        self.tasks = tasks or Tasks()
        self.log, self.clock = log, clock
        self.jobs = []
        self.lock = threading.Lock()
        self.cached = None  # (at, info)

    # ---------- what this host can build with

    def command(self, *arguments, timeout=30):
        try:
            done = self.run([self.docker, *arguments], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            errors="replace", env=self.stacks.environment(), timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return done

    def info(self, refresh=False):
        """{"buildkit", "version", "driver", "builder", "platforms"}: whether BuildKit is installed, and what
        the builder KVM Edge uses can build for."""
        if not refresh and self.cached and self.clock() - self.cached[0] < INFO_SECONDS:
            return self.cached[1]
        version = self.command("buildx", "version")
        found = {"buildkit": False, "version": None, "driver": None, "builder": None, "platforms": []}
        if version is not None and version.returncode == 0:
            words = (version.stdout or "").split()  # "github.com/docker/buildx v0.12.1 30feaa1"
            found.update(buildkit=True, version=words[1] if len(words) > 1 else None)
            inspect = self.command("buildx", "inspect")
            if inspect is not None and inspect.returncode == 0:
                found["driver"], found["platforms"] = parse_inspect(inspect.stdout)
                name = re.search(r"^Name:\s*(\S+)", inspect.stdout, re.MULTILINE)
                found["builder"] = name.group(1) if name else None
        self.cached = (self.clock(), found)
        return found

    def create_builder(self):
        """A buildx builder with the docker-container driver, for building several platforms at once. It runs
        BuildKit in a container of its own, and becomes the builder KVM Edge's builds use."""
        need(self.info()["buildkit"], "BuildKit (docker buildx) isn't installed. Install docker-buildx-plugin, "
                                      "or docker-buildx on Debian and Ubuntu.")
        done = self.command("buildx", "create", "--name", BUILDER_NAME, "--driver", "docker-container", "--use",
                            "--bootstrap", timeout=300)
        if done is not None and done.returncode != 0 and "existing instance" in (done.stderr or ""):
            done = self.command("buildx", "use", BUILDER_NAME)
        need(done is not None and done.returncode == 0,
             f"Couldn't create the builder: {((done.stderr or done.stdout) if done else 'docker did not answer').strip()[-400:]}")
        return {"info": self.info(refresh=True)}

    # ---------- checking a request

    def plan(self, source, stack, upload, folder, dockerfile, tag, args, platforms, pull, noCache, push,
             memoryMb, cpus, minutes):
        """Everything a build needs, checked. Raises DockerError saying what's wrong."""
        need(isinstance(tag, str) and len(tag) <= 255 and REFERENCE.fullmatch(tag) and not IMAGE_ID.fullmatch(tag),
             "Name the image, such as myapp:1.0 or registry.example.com/team/myapp:1.0.")
        for flag, value in (("pull", pull), ("noCache", noCache), ("push", push)):
            need(type(value) is bool, f"Choose on or off for {flag}.")
        need(isinstance(args, dict) and len(args) <= MAX_ARGS, f"Give up to {MAX_ARGS} build arguments.")
        for name, value in args.items():
            need(ARG_NAME.fullmatch(name), f"Name build arguments with letters, digits and underscores: {name[:64]!r}.")
            need(isinstance(value, str) and len(value) <= 1024 and not any(ord(c) < 32 for c in value),
                 f"The build argument {name} needs a value on one line, up to 1024 characters.")
        need(isinstance(platforms, list) and len(platforms) <= 8 and len(set(platforms)) == len(platforms)
             and all(isinstance(item, str) and PLATFORM.fullmatch(item) for item in platforms),
             "Choose platforms such as linux/amd64 and linux/arm64.")
        limits = memoryMb is not None or cpus is not None
        if memoryMb is not None:
            need(type(memoryMb) is int and 64 <= memoryMb <= 1024 * 1024, "Limit memory to 64 MiB or more.")
        if cpus is not None:
            need(type(cpus) in (int, float) and 0.1 <= cpus <= 256, "Limit CPUs to between 0.1 and 256.")
        minutes = DEFAULT_MINUTES if minutes is None else minutes
        need(type(minutes) is int and 1 <= minutes <= MAX_MINUTES, f"Allow 1 to {MAX_MINUTES} minutes.")
        info = self.info()
        buildkit = info["buildkit"] and not limits
        if platforms:
            need(not limits, "Memory and CPU limits use the classic builder, which only builds for this host's "
                             "platform. Leave the limits empty to choose platforms.")
            need(info["buildkit"], "Choosing platforms needs BuildKit (docker buildx).")
            unknown = [item for item in platforms if info["platforms"] and item not in info["platforms"]]
            need(not unknown, f"The builder can't build for {', '.join(unknown)}. It builds for "
                              f"{', '.join(info['platforms'])}. Install QEMU's binfmt support for others.")
        if len(platforms) > 1:
            need(push, "An image for several platforms can only be pushed to a registry: Docker keeps one platform "
                       "per tag on this host. Turn on pushing, or choose one platform.")
            need(info["driver"] not in (None, "docker"), "Building for several platforms at once needs a builder "
                                                          "with the docker-container driver. Create one first.")
        need(source in ("stack", "upload"), "Build from a stack's folder or an uploaded archive.")
        context = relative(folder, "the context folder")
        dockerfile = relative(dockerfile, "the Dockerfile", "Dockerfile")
        found = {"source": source, "tag": tag, "args": args, "platforms": platforms, "pull": pull, "noCache": noCache,
                 "push": push, "memoryMb": memoryMb, "cpus": cpus, "minutes": minutes, "buildkit": buildkit,
                 "context": context, "dockerfile": dockerfile}
        if source == "stack":
            need(isinstance(stack, str), "Choose the stack to build from.")
            check_name(stack)
            need(stack in self.stacks.names(), f"There's no stack {stack}.")
            base = Path(self.stacks.project_directory(stack) or self.stacks.directory / stack).resolve()
            folder = (base / context).resolve()
            need(inside(folder, base) and folder.is_dir(), f"{context or 'The stack folder'} isn't a folder in the stack.")
            file = (folder / dockerfile).resolve()
            need(inside(file, base) and file.is_file(), f"There's no {dockerfile} in {context or 'the stack folder'}.")
            found.update(stack=stack, directory=str(folder), file=str(file), described=f"stack {stack}")
        else:
            need(isinstance(upload, str) and UPLOAD_ID.fullmatch(upload), "Upload the build context first.")
            found.update(upload=upload, described="an uploaded archive")
        return found

    def argv(self, plan, directory, file):
        """The build command, and its environment's extra settings."""
        extra = {}
        if plan["buildkit"]:
            argv = [self.docker, "buildx", "build", "--progress", "plain"]
        else:
            argv, extra = [self.docker, "build"], {"DOCKER_BUILDKIT": "0"}
            if plan["memoryMb"] is not None:
                argv += ["--memory", f"{plan['memoryMb']}m", "--memory-swap", f"{plan['memoryMb']}m"]
            if plan["cpus"] is not None:
                argv += ["--cpu-period", "100000", "--cpu-quota", str(max(1000, round(plan["cpus"] * 100000)))]
        argv += ["--file", str(file), "--tag", plan["tag"]]
        for name, value in plan["args"].items():
            argv += ["--build-arg", f"{name}={value}"]
        argv += (["--pull"] if plan["pull"] else []) + (["--no-cache"] if plan["noCache"] else [])
        if plan["buildkit"]:
            if plan["platforms"]:
                argv += ["--platform", ",".join(plan["platforms"])]
            argv.append("--push" if plan["push"] else "--load")
        argv.append(str(directory))
        return argv, extra

    # ---------- building

    def build(self, source, stack=None, upload=None, folder="", dockerfile="", tag=None, args=None, platforms=None,
              pull=False, noCache=False, push=False, memoryMb=None, cpus=None, minutes=None):
        """folder is where in the stack's folder or the archive the build's files are ("context" is taken:
        the agent's requests use it for who's asking)."""
        plan = self.plan(source, stack, upload, folder, dockerfile, tag, {} if args is None else args,
                         [] if platforms is None else platforms, pull, noCache, push, memoryMb, cpus, minutes)
        job = BuildJob(plan["tag"], plan["described"])
        job.plan = plan
        job.canceller = self.cancel
        if source == "upload":
            job.recovery["directory"] = str(self.workdir / job.id)
        with self.lock:
            self.tasks.add(job, error=DockerError, busy=f"{plan['tag']} is already being built.")
            self.jobs = (self.jobs + [job])[-MAX_JOBS:]
        threading.Thread(target=self.working, args=(job,), daemon=True).start()
        return {"job": job.describe()}

    def take_upload(self, upload):
        """The uploaded archive, opened, once it's a plain file in the upload directory."""
        source = self.uploads / f"{upload}.part"
        try:
            folder = os.lstat(self.uploads)
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as error:
            raise DockerError("The upload isn't there any more. Upload the archive again.") from error
        info = os.fstat(fd)
        if not stat.S_ISDIR(folder.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 \
                or info.st_uid != folder.st_uid or info.st_size > MAX_CONTEXT:
            os.close(fd)
            raise DockerError("The upload isn't a plain file of up to 1 GiB. Upload the archive again.")
        return os.fdopen(fd, "rb")

    def unpack(self, job):
        """Unpack the job's archive into a directory only root can use. Returns (context folder, Dockerfile)."""
        plan = job.plan
        target = self.workdir / job.id
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.mkdir(mode=0o700)
        with self.take_upload(plan["upload"]) as handle:
            try:
                with tarfile.open(fileobj=handle, mode="r:*") as archive:
                    members, total = check_members(archive)
                    need(shutil.disk_usage(self.workdir).free > total + 256 * 1024 ** 2,
                         "This host doesn't have room to unpack the archive.")
                    job.add(f"Unpacking {len(members)} files ({total // 1024 ** 2} MiB)")
                    extra = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                    archive.extractall(target, members=members, **extra)
            except (tarfile.TarError, EOFError, OSError) as error:
                raise DockerError(f"That isn't a tar archive KVM Edge can read (.tar, .tar.gz, .tar.xz): {error}") from None
        (self.uploads / f"{plan['upload']}.part").unlink(missing_ok=True)
        base = target.resolve()
        folder = (base / plan["context"]).resolve()
        need(inside(folder, base) and folder.is_dir(), f"There's no folder {plan['context']} in the archive.")
        file = (folder / plan["dockerfile"]).resolve()
        need(inside(file, base) and file.is_file(),
             f"There's no {plan['dockerfile']} in {plan['context'] or 'the top of the archive'}.")
        return folder, file

    def cancel(self, job):
        job.cancelled.set()
        process = job.process
        if process is not None and process.poll() is None:
            process.terminate()

    @staticmethod
    def shown(argv):
        """The command for the output, with build arguments' values left out: they may be private."""
        words = list(argv)
        for index in range(1, len(words)):
            if words[index - 1] == "--build-arg":
                words[index] = words[index].split("=", 1)[0] + "=…"
        return "$ " + " ".join(words)

    def execute(self, job, argv, extra, deadline):
        job.add(self.shown(argv))
        process = self.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             errors="replace", env={**self.stacks.environment(), **extra})
        job.process = process
        late = False
        for line in process.stdout:
            job.add(line)
            if self.clock() > deadline and not late:
                late = True
                job.add(f"It took longer than {job.plan['minutes']} minutes, so KVM Edge stopped it.")
                process.kill()
        code = process.wait()
        if job.cancelled.is_set():
            raise DockerError("Cancelled.")
        need(not late, f"The build took longer than {job.plan['minutes']} minutes.")
        need(code == 0, f"{' '.join(argv[1:3])} failed (exit {code}). See its output.")

    def working(self, job):
        plan = job.plan
        state, error = "failed", "It stopped unexpectedly."
        try:
            deadline = self.clock() + plan["minutes"] * 60
            if plan["source"] == "upload":
                directory, file = self.unpack(job)
            else:
                directory, file = plan["directory"], plan["file"]
            if job.cancelled.is_set():
                raise DockerError("Cancelled.")
            argv, extra = self.argv(plan, directory, file)
            self.execute(job, argv, extra, deadline)
            if plan["push"] and not plan["buildkit"]:
                self.execute(job, [self.docker, "push", plan["tag"]], {}, deadline)
            job.notes.append(f"Pushed {plan['tag']}." if plan["push"] else f"Built {plan['tag']}.")
            state, error = "done", None
            self.log(f"Docker image {plan['tag']} built from {plan['described']}")
        except DockerError as failure:
            error = str(failure)
        except OSError as failure:
            error = f"{failure.strerror or failure}."
        finally:
            if state != "done" and job.cancelled.is_set():
                state, error = "cancelled", "Cancelled."
            if plan["source"] == "upload":
                shutil.rmtree(self.workdir / job.id, ignore_errors=True)
                (self.uploads / f"{plan['upload']}.part").unlink(missing_ok=True)
            job.finished = time.time()
            self.tasks.finish(job, state, error)

    def recover(self, record):
        """After a restart: the build stopped with the agent. Its unpacked archive goes."""
        directory = (record.get("recovery") or {}).get("directory")
        if isinstance(directory, str) and inside(Path(directory), self.workdir) and Path(directory) != self.workdir:
            shutil.rmtree(directory, ignore_errors=True)
        return "The build stopped when KVM Edge's agent did. Start it again."

    def describe_jobs(self):
        return [job.describe() for job in self.jobs][::-1]
