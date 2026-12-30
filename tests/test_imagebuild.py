"""Building images (Phase 14i): contexts, archives, the build command, and its job."""

import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest

from kvmedge.docker import DockerError
from kvmedge.imagebuild import BuildJob, Builder, check_members, parse_inspect, relative
from kvmedge.tasks import Tasks

INSPECT = """Name:          default
Driver:        docker
Last Activity: 2026-12-29 10:00:00 +0000 UTC

Nodes:
Name:      default
Endpoint:  default
Status:    running
Platforms: linux/amd64, linux/amd64/v2, linux/386, linux/arm64*
"""


class FakeStacks:
    def __init__(self, root):
        self.directory = root / "stacks"
        (self.directory / "web" / "app").mkdir(parents=True)
        (self.directory / "web" / "app" / "Dockerfile").write_text("FROM busybox\n")
        (self.directory / "outside").mkdir()

    def names(self):
        return ["web"]

    def project_directory(self, name):
        return None

    def environment(self):
        return {"PATH": "/usr/bin:/bin", "DOCKER_CONFIG": "/tmp/nowhere"}


class Done:
    def __init__(self, code=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = code, stdout, stderr


class FakeProcess:
    def __init__(self, lines, code=0, hold=None):
        self.lines, self.code, self.hold = lines, code, hold
        self.terminated = False
        self.stdout = self.read()

    def read(self):
        for line in self.lines:
            yield line + "\n"
        if self.hold:
            self.hold.wait(5)

    def poll(self):
        return None if not self.terminated else self.code

    def terminate(self):
        self.terminated = True
        if self.hold:
            self.hold.set()

    kill = terminate

    def wait(self):
        return -15 if self.terminated else self.code


def archive(files, links=()):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, text in files.items():
            body = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return data.getvalue()


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.stacks = FakeStacks(self.root)
        self.uploads = self.root / "uploads"
        self.uploads.mkdir(mode=0o700)
        self.commands, self.processes = [], []
        self.buildx = Done(0, "github.com/docker/buildx v0.12.1 30feaa1\n")
        self.inspect = Done(0, INSPECT)
        self.output, self.code, self.hold = ["#1 [internal] load build definition", "#9 DONE 0.4s"], 0, None
        self.builder = Builder(self.stacks, self.uploads, self.root / "builds", run=self.fake_run, popen=self.fake_popen,
                               tasks=Tasks(), log=lambda *a: None)

    def fake_run(self, argv, **options):
        self.commands.append(argv)
        if argv[1:3] == ["buildx", "version"]:
            return self.buildx
        if argv[1:3] == ["buildx", "inspect"]:
            return self.inspect
        return Done(0)

    def fake_popen(self, argv, **options):
        process = FakeProcess(self.output, self.code, self.hold)
        self.processes.append((argv, options, process))
        return process

    def build(self, **request):
        request.setdefault("tag", "myapp:1.0")
        job_id = self.builder.build(**request)["job"]["id"]
        job = next(item for item in self.builder.jobs if item.id == job_id)
        for _ in range(200):
            if job.finished:
                return job
            time.sleep(0.01)
        self.fail("The build didn't finish.")

    def upload(self, data):
        upload = "a" * 32
        (self.uploads / f"{upload}.part").write_bytes(data)
        return upload

    def test_info_reads_buildx(self):
        info = self.builder.info()
        self.assertEqual((info["buildkit"], info["version"], info["driver"], info["builder"]),
                         (True, "v0.12.1", "docker", "default"))
        self.assertEqual(info["platforms"], ["linux/amd64", "linux/amd64/v2", "linux/386", "linux/arm64"])
        self.buildx = Done(1, "", "unknown command")
        self.assertFalse(self.builder.info(refresh=True)["buildkit"])

    def test_a_stack_folder_builds_with_buildkit(self):
        job = self.build(source="stack", stack="web", folder="app", args={"VERSION": "1.2", "TOKEN": "s3cret"},
                         pull=True)
        self.assertEqual((job.state, job.error, job.notes), ("done", None, ["Built myapp:1.0."]))
        argv, options, _ = self.processes[0]
        folder = (self.stacks.directory / "web" / "app").resolve()
        self.assertEqual(argv, ["docker", "buildx", "build", "--progress", "plain", "--file", str(folder / "Dockerfile"),
                                "--tag", "myapp:1.0", "--build-arg", "VERSION=1.2", "--build-arg", "TOKEN=s3cret", "--pull",
                                "--load", str(folder)])
        self.assertEqual(options["env"]["DOCKER_CONFIG"], "/tmp/nowhere")  # Registry logins.
        self.assertIn("--build-arg TOKEN=…", job.output[0])
        self.assertNotIn("s3cret", "\n".join(job.output))

    def test_limits_use_the_classic_builder(self):
        job = self.build(source="stack", stack="web", folder="app", memoryMb=512, cpus=1.5, push=True,
                         tag="registry.example.com/team/app:2")
        self.assertEqual(job.state, "done", job.error)
        build, push = self.processes[0][0], self.processes[1][0]
        self.assertEqual(build[:8], ["docker", "build", "--memory", "512m", "--memory-swap", "512m", "--cpu-period", "100000"])
        self.assertEqual(build[8:10], ["--cpu-quota", "150000"])
        self.assertEqual(self.processes[0][1]["env"]["DOCKER_BUILDKIT"], "0")
        self.assertEqual(push, ["docker", "push", "registry.example.com/team/app:2"])

    def test_requests_are_checked(self):
        bad = [
            ({"source": "stack", "stack": "web", "tag": "Not A Tag"}, "Name the image"),
            ({"source": "stack", "stack": "nope"}, "There's no stack nope"),
            ({"source": "stack", "stack": "web", "folder": "../outside"}, "can't go up"),
            ({"source": "stack", "stack": "web", "folder": "/etc"}, "path inside the context"),
            ({"source": "stack", "stack": "web"}, "There's no Dockerfile"),
            ({"source": "stack", "stack": "web", "folder": "app", "args": {"BAD-NAME": "x"}}, "Name build arguments"),
            ({"source": "stack", "stack": "web", "folder": "app", "args": {"A": "two\nlines"}}, "one line"),
            ({"source": "stack", "stack": "web", "folder": "app", "platforms": ["windows/amd64"]}, "Choose platforms"),
            ({"source": "stack", "stack": "web", "folder": "app", "platforms": ["linux/s390x"]}, "can't build for"),
            ({"source": "stack", "stack": "web", "folder": "app", "platforms": ["linux/amd64", "linux/arm64"]},
             "only be pushed"),
            ({"source": "stack", "stack": "web", "folder": "app", "platforms": ["linux/amd64", "linux/arm64"],
              "push": True}, "docker-container driver"),
            ({"source": "stack", "stack": "web", "folder": "app", "platforms": ["linux/arm64"], "memoryMb": 512},
             "classic builder"),
            ({"source": "stack", "stack": "web", "folder": "app", "minutes": 0}, "Allow 1 to"),
            ({"source": "upload", "upload": "../../etc"}, "Upload the build context first"),
        ]
        for request, text in bad:
            with self.assertRaises(DockerError, msg=request) as caught:
                self.builder.build(**{"tag": "myapp:1.0", **request})
            self.assertIn(text, str(caught.exception), request)
        self.assertEqual(self.processes, [])

    def test_several_platforms_with_a_container_builder_are_pushed(self):
        self.inspect = Done(0, INSPECT.replace("Driver:        docker", "Driver:        docker-container"))
        job = self.build(source="stack", stack="web", folder="app", platforms=["linux/amd64", "linux/arm64"], push=True,
                         tag="ghcr.io/owner/app:1")
        self.assertEqual(job.state, "done", job.error)
        self.assertEqual(self.processes[0][0][-4:], ["--platform", "linux/amd64,linux/arm64", "--push",
                                                    str((self.stacks.directory / "web" / "app").resolve())])

    def test_an_uploaded_archive_is_unpacked_built_and_removed(self):
        upload = self.upload(archive({"src/Dockerfile": "FROM busybox\n", "src/app.py": "print(1)\n"},
                                     links=[("src/link", "app.py")]))
        job = self.build(source="upload", upload=upload, folder="src")
        self.assertEqual(job.state, "done", job.error)
        argv = self.processes[0][0]
        self.assertEqual(argv[-1], str((self.root / "builds" / job.id / "src").resolve()))
        self.assertFalse((self.root / "builds" / job.id).exists())
        self.assertFalse((self.uploads / f"{upload}.part").exists())
        self.assertIn("Unpacking 3 files", "\n".join(job.output))

    def test_archives_that_reach_outside_are_refused(self):
        for files, links, text in (
            ({"../evil": "x", "Dockerfile": "FROM x"}, (), "outside its own folder"),
            ({"/etc/cron.d/evil": "x"}, (), "outside its own folder"),
            ({"Dockerfile": "FROM x"}, [("link", "../../etc/passwd")], "link out of its own folder"),
            ({"Dockerfile": "FROM x"}, [("link", "/etc/passwd")], "link out of its own folder"),
        ):
            upload = self.upload(archive(files, links))
            job = self.build(source="upload", upload=upload)
            self.assertEqual(job.state, "failed")
            self.assertIn(text, job.error)
            self.assertEqual(self.processes, [])
            self.assertFalse((self.root / "etc").exists())
        upload = self.upload(b"not an archive at all")
        job = self.build(source="upload", upload=upload)
        self.assertIn("isn't a tar archive", job.error)
        upload = self.upload(archive({"README": "no Dockerfile"}))
        self.assertIn("There's no Dockerfile", self.build(source="upload", upload=upload).error)

    def test_an_upload_must_be_a_plain_file(self):
        target = self.root / "secret"
        target.write_text("x")
        os.symlink(target, self.uploads / f"{'b' * 32}.part")
        job = self.build(source="upload", upload="b" * 32)
        self.assertIn("isn't there any more", job.error)

    def test_a_failed_build_says_so_and_cancelling_stops_it(self):
        self.code = 1
        job = self.build(source="stack", stack="web", folder="app")
        self.assertEqual(job.state, "failed")
        self.assertIn("buildx build failed (exit 1)", job.error)
        self.code, self.hold = 0, threading.Event()
        job_id = self.builder.build(source="stack", stack="web", folder="app", tag="myapp:2")["job"]["id"]
        job = next(item for item in self.builder.jobs if item.id == job_id)
        for _ in range(200):
            if self.processes and len(self.processes) == 2:
                break
            time.sleep(0.01)
        self.builder.cancel(job)
        for _ in range(200):
            if job.finished:
                break
            time.sleep(0.01)
        self.assertEqual((job.state, job.error), ("cancelled", "Cancelled."))

    def test_recovery_removes_the_unpacked_archive(self):
        folder = self.root / "builds" / "abc"
        folder.mkdir(parents=True)
        message = self.builder.recover({"recovery": {"directory": str(folder)}})
        self.assertIn("Start it again", message)
        self.assertFalse(folder.exists())
        self.builder.recover({"recovery": {"directory": str(self.root / "stacks")}})  # Not one of its own.
        self.assertTrue((self.root / "stacks").exists())


class HelperTests(unittest.TestCase):
    def test_relative_paths(self):
        self.assertEqual(relative("./app//Dockerfile", "the Dockerfile"), "app/Dockerfile")
        self.assertEqual(relative("", "the Dockerfile", "Dockerfile"), "Dockerfile")
        for bad in ("../x", "a/../../b", "/abs", "a b", 5):
            with self.assertRaises(DockerError):
                relative(bad, "the Dockerfile")

    def test_parse_inspect(self):
        self.assertEqual(parse_inspect(INSPECT)[0], "docker")
        self.assertEqual(parse_inspect(""), (None, []))

    def test_hard_links_must_point_at_earlier_members(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as tar:
            info = tarfile.TarInfo("hard")
            info.type, info.linkname = tarfile.LNKTYPE, "etc/shadow"
            tar.addfile(info)
        data.seek(0)
        with tarfile.open(fileobj=data) as tar, self.assertRaises(DockerError) as caught:
            check_members(tar)
        self.assertIn("hard link", str(caught.exception))

    def test_a_job_describes_itself(self):
        job = BuildJob("myapp:1", "stack web")
        self.assertEqual((job.describe()["tag"], job.describe()["source"], job.kind), ("myapp:1", "stack web", "image-build"))


if __name__ == "__main__":
    unittest.main()
