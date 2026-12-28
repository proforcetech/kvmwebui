"""`kvm-edge update`: finding a release on GitHub, downloading it safely, and running its installer."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

from kvmedge import updater
from kvmedge.service import ServiceError
from kvmedge.updater import UpdateError, Updater, version_key


def tarball(files, top="proforcetech-kvmwebui-abc1234"):
    """A gzipped tar like GitHub's: everything under one top directory. files maps names to bytes or TarInfo."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        tar.addfile(_directory(top))
        for name, content in files.items():
            if isinstance(content, tarfile.TarInfo):
                tar.addfile(content)
                continue
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode = len(content), 0o755 if name.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def _directory(name):
    info = tarfile.TarInfo(name)
    info.type, info.mode = tarfile.DIRTYPE, 0o755
    return info


RELEASE = {"install.sh": b"#!/bin/bash\necho installed\n", "app.py": b"", "kvmedge/__init__.py": b"", "VERSION": b"1.2.0\n"}


class FakeGitHub(BaseHTTPRequestHandler):
    releases = {}   # tag -> tarball bytes
    latest = None
    limited = False
    requests = []

    def do_GET(self):
        FakeGitHub.requests.append((self.path, self.headers.get("User-Agent")))
        prefix = "/repos/proforcetech/kvmwebui/"
        if self.path == prefix + "releases/latest" and self.latest:
            return self.reply(200, json.dumps({"tag_name": self.latest, "draft": False}).encode())
        if self.path.startswith(prefix + "releases/tags/") and self.path.rsplit("/", 1)[1] in self.releases:
            return self.reply(200, json.dumps({"tag_name": self.path.rsplit("/", 1)[1]}).encode())
        if self.path.startswith(prefix + "tarball/") and self.path.rsplit("/", 1)[1] in self.releases:
            # GitHub's API sends tarballs from another address.
            self.send_response(302)
            self.send_header("Location", "/codeload/" + self.path.rsplit("/", 1)[1])
            self.end_headers()
            return None
        if self.path.startswith("/codeload/"):
            return self.reply(200, self.releases[self.path.rsplit("/", 1)[1]])
        if self.limited:
            self.send_response(403)
            self.send_header("X-RateLimit-Remaining", "0")
            self.send_header("X-RateLimit-Reset", "1797821683")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return None
        return self.reply(404, b'{"message": "Not Found"}')

    def reply(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class FakeService:
    """What the updater asks of service.Service: whether the agent is busy, and maintenance."""

    def __init__(self, busy=()):
        self.busy, self.calls = list(busy), []

    def check_idle(self, command, force, wait=None):
        self.calls.append(("check_idle", command, force, wait))
        if self.busy and not force and wait is None:
            raise ServiceError("Updating KVM Edge now would interrupt:\n  - " + "\n  - ".join(self.busy))
        return wait is not None

    def resume(self):
        self.calls.append(("resume",))


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        FakeGitHub.releases, FakeGitHub.latest, FakeGitHub.requests, FakeGitHub.limited = {}, None, [], False
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        (self.root / "opt").mkdir()
        (self.root / "opt" / "VERSION").write_text("1.1.0\n")
        self.ran = []
        self.out = io.StringIO()
        patch = mock.patch.object(updater.os, "geteuid", return_value=0)
        patch.start()
        self.addCleanup(patch.stop)
        self.make = lambda: Updater(prefix=self.root / "opt", settings=self.root / "install.conf",  # noqa: E731
                                    work=self.root / "work", api=f"http://127.0.0.1:{server.server_port}",
                                    run=self.run_installer, out=self.out, service=self.service)
        self.service = FakeService()

    def run_installer(self, arguments, cwd):
        self.ran.append((arguments, cwd, Path(arguments[1]).read_bytes()))
        return subprocess.CompletedProcess(arguments, 0)

    def test_a_newer_release_is_downloaded_and_installed(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        (self.root / "work").mkdir()
        (self.root / "work" / "v1.0.0").mkdir()  # An older download, removed once this one installs.
        self.assertEqual(self.make().update(), 0)
        [(arguments, cwd, script)] = self.ran
        self.assertEqual(arguments, ["bash", str(self.root / "work" / "v1.2.0" / "install.sh")])
        self.assertEqual((cwd, script), (str(self.root / "work" / "v1.2.0"), RELEASE["install.sh"]))
        self.assertEqual(oct((self.root / "work" / "v1.2.0" / "install.sh").stat().st_mode & 0o777), "0o755")
        self.assertEqual(oct((self.root / "work").stat().st_mode & 0o777), "0o700")
        self.assertEqual(sorted(os.listdir(self.root / "work")), ["v1.2.0"])
        self.assertIn("Downloading KVM Edge v1.2.0 (installed: 1.1.0)", self.out.getvalue())
        self.assertEqual({agent for _, agent in FakeGitHub.requests}, {"kvm-edge-updater"})

    def test_nothing_happens_when_up_to_date(self):
        FakeGitHub.latest = "v1.1.0"
        self.assertEqual(self.make().update(), 0)
        self.assertEqual(self.ran, [])
        self.assertIn("KVM Edge 1.1.0 is up to date.", self.out.getvalue())
        self.assertEqual([path for path, _ in FakeGitHub.requests], ["/repos/proforcetech/kvmwebui/releases/latest"])

    def test_check_only_says_whats_available(self):
        FakeGitHub.latest = "v1.3.0"
        self.assertEqual(self.make().update(check=True), 0)
        self.assertEqual(self.ran, [])
        self.assertIn("Installed: 1.1.0. Newest release: v1.3.0. Update with: sudo kvm-edge update", self.out.getvalue())

    def test_a_named_version_is_installed_even_if_older(self):
        FakeGitHub.releases["v1.0.0"] = tarball(RELEASE)
        self.assertEqual(self.make().update("v1.0.0"), 0)
        self.assertEqual(len(self.ran), 1)
        with self.assertRaisesRegex(UpdateError, "no such release"):
            self.make().update("v9.9.9")
        with self.assertRaisesRegex(UpdateError, "isn't a version"):
            self.make().update("main")

    def test_updates_need_root(self):
        FakeGitHub.latest = "v1.2.0"
        with mock.patch.object(updater.os, "geteuid", return_value=1000), \
                self.assertRaisesRegex(UpdateError, "sudo kvm-edge update"):
            self.make().update()

    def test_a_release_cant_write_outside_its_directory(self):
        for bad in ("proforcetech-kvmwebui-abc1234/../../escape", "proforcetech-kvmwebui-abc1234/a/../../../escape"):
            FakeGitHub.releases["v1.2.0"] = tarball({**RELEASE, "x": tarfile.TarInfo(bad)})
            FakeGitHub.latest = "v1.2.0"
            with self.assertRaisesRegex(UpdateError, "isn't allowed"):
                self.make().update()
        self.assertFalse((self.root / "escape").exists())
        self.assertFalse((self.root / "work" / "escape").exists())
        device = tarfile.TarInfo("proforcetech-kvmwebui-abc1234/disk")
        device.type = tarfile.CHRTYPE
        FakeGitHub.releases["v1.2.0"] = tarball({**RELEASE, "disk": device})
        with self.assertRaisesRegex(UpdateError, "isn't allowed"):
            self.make().update()
        link = tarfile.TarInfo("proforcetech-kvmwebui-abc1234/passwd")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        FakeGitHub.releases["v1.2.0"] = tarball({**RELEASE, "passwd": link})
        self.assertEqual(self.make().update(), 0)  # Links are skipped, never followed.
        self.assertFalse((self.root / "work" / "v1.2.0" / "passwd").exists())
        self.assertEqual(len(self.ran), 1)

    def test_something_that_isnt_kvm_edge_isnt_run(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball({"README.md": b"hello"})
        with self.assertRaisesRegex(UpdateError, "doesn't look like a KVM Edge release"):
            self.make().update()
        self.assertEqual(self.ran, [])

    def test_a_failed_install_keeps_the_download_and_reports_it(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        updater_ = self.make()
        updater_.run = lambda arguments, cwd: subprocess.CompletedProcess(arguments, 1)
        self.assertEqual(updater_.update(), 1)
        self.assertTrue((self.root / "work" / "v1.2.0" / "install.sh").exists())

    def test_the_repository_can_be_changed_but_must_be_a_name(self):
        (self.root / "install.conf").write_text("WITH_DOCKER=yes\nUPDATE_REPO=someone/fork\n")
        self.assertEqual(self.make().repository, "someone/fork")
        (self.root / "install.conf").write_text("UPDATE_REPO=../../evil\n")
        with self.assertRaisesRegex(UpdateError, "isn't a GitHub repository"):
            self.make()

    def test_an_update_doesnt_interrupt_work_unless_forced(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        self.service.busy = ["Back up web1 to NAS (running)"]
        with self.assertRaisesRegex(UpdateError, "would interrupt:\n  - Back up web1 to NAS"):
            self.make().update()
        self.assertEqual((self.ran, FakeGitHub.requests[-1][0]), ([], "/repos/proforcetech/kvmwebui/releases/latest"))
        self.assertEqual(self.make().update(force=True), 0)
        self.assertEqual(len(self.ran), 1)

    def test_waiting_downloads_first_then_lets_work_finish(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        order = []
        self.service.check_idle = lambda command, force, wait: order.append(("idle", wait)) or True
        self.run_installer = lambda arguments, cwd: order.append(("install", arguments[2:])) \
            or subprocess.CompletedProcess(arguments, 0)
        self.assertEqual(self.make().update(wait=30), 0)
        self.assertEqual(order, [("idle", 30), ("install", [])])
        self.assertTrue(any(path.startswith("/codeload/") for path, _ in FakeGitHub.requests))
        self.assertNotIn(("resume",), self.service.calls)  # The installer restarted the agent: nothing to end.

    def test_a_failed_install_ends_the_maintenance_it_started(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        self.run_installer = lambda arguments, cwd: subprocess.CompletedProcess(arguments, 1)
        self.assertEqual(self.make().update(wait=30), 1)
        self.assertEqual(self.service.calls[-1], ("resume",))

    def test_the_installers_checks_can_be_skipped(self):
        FakeGitHub.latest = "v1.2.0"
        FakeGitHub.releases["v1.2.0"] = tarball(RELEASE)
        self.assertEqual(self.make().update(skip_checks=True), 0)
        self.assertEqual(self.ran[0][0][2:], ["--skip-checks"])

    def test_there_must_be_room_for_the_download(self):
        FakeGitHub.latest = "v1.2.0"
        with mock.patch.object(updater.shutil, "disk_usage", return_value=mock.Mock(free=10 * 1024 * 1024)), \
                self.assertRaisesRegex(UpdateError, "only 10 MiB free"):
            self.make().update()
        self.assertEqual(self.service.calls, [])

    def test_the_command(self):
        (self.root / "opt" / "VERSION").write_text("1.1.0+git.d03cc51\n")
        self.assertEqual(updater.main(["version"], updater=self.make()), 0)
        self.assertEqual(self.out.getvalue(), "1.1.0+git.d03cc51\n")
        FakeGitHub.latest = None  # No releases yet.
        with mock.patch("sys.stderr", io.StringIO()) as errors:
            self.assertEqual(updater.main(["update"], updater=self.make()), 1)
        self.assertIn("proforcetech/kvmwebui has no published releases yet.", errors.getvalue())
        FakeGitHub.limited = True
        with mock.patch("sys.stderr", io.StringIO()) as errors:
            self.assertEqual(updater.main(["update", "--check"], updater=self.make()), 1)
        self.assertIn("has reached the limit. Try again after ", errors.getvalue())


class VersionTests(unittest.TestCase):
    def test_order(self):
        ordered = ["0.9.9", "v1.0.0-rc.1", "1.0.0", "1.0.1", "v1.10.0", "2.0.0"]
        self.assertEqual(sorted(ordered, key=version_key), ordered)
        self.assertEqual(version_key("1.0.0+git.abc"), version_key("v1.0.0"))
        self.assertIsNone(version_key("unknown"))
        self.assertIsNone(version_key("1.0"))


if __name__ == "__main__":
    unittest.main()
