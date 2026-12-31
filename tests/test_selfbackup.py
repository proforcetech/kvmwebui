"""KVM Edge's own settings: exports, restores, rollbacks, and whether its files are private."""

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from kvmedge import selfbackup
from kvmedge.model import DEFAULT_STATE
from kvmedge.selfbackup import SelfBackup, SelfBackupError
from kvmedge.service import ServiceError

OPENSSL = shutil.which("openssl")
PASSPHRASE = "correct horse battery staple"


class Done:
    def __init__(self, returncode=0, stderr=""):
        self.returncode, self.stderr, self.stdout = returncode, stderr, ""


class FakeService:
    """Records systemctl calls; busy or unhealthy on request."""

    def __init__(self):
        self.calls, self.busy, self.up, self.resumed = [], None, True, False

    def need_root(self, command):
        pass

    def check_idle(self, command, force, wait=None):
        if self.busy and not force:
            raise ServiceError(f"Restoring KVM Edge now would interrupt:\n  - {self.busy}\n")
        return False

    def systemctl(self, *arguments):
        self.calls.append(arguments)
        return Done()

    def healthy(self):
        return self.up

    def resume(self):
        self.resumed = True


def write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


def config(revision):
    return {"revision": revision, "config": json.loads(json.dumps(DEFAULT_STATE))}


@unittest.skipUnless(OPENSSL, "needs openssl")
class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.out = io.StringIO()
        self.service = FakeService()

    def host(self, name):
        """A KVM Edge host's folders under root/name."""
        base = self.root / name
        paths = {"prefix": base / "opt", "state": base / "state", "agent": base / "agent", "config": base / "etc",
                 "backups": base / "backups"}
        for key in ("state", "agent", "config"):
            paths[key].mkdir(parents=True, mode=0o700)
        write(paths["prefix"] / "VERSION", "1.4.0\n", 0o644)
        return paths

    def tool(self, paths, **options):
        options.setdefault("ask", lambda prompt: PASSPHRASE)
        options.setdefault("confirm", lambda prompt: "y")
        return SelfBackup(paths=paths, service=self.service, out=self.out, euid=lambda: 0,
                          hostname=lambda: "edge1", **options)

    def furnish(self, paths, revision=7):
        """Settings, secrets and records as a running host has them."""
        state, agent, conf = paths["state"], paths["agent"], paths["config"]
        write(state / "config.json", json.dumps(config(revision)))
        for number in range(revision - 2, revision + 1):
            write(state / "revisions" / f"{number:08d}.json", json.dumps({**config(number), "savedAt": None}))
        write(state / "audit.jsonl", '{"action": "settings.save"}\n')
        write(state / "auth.json", json.dumps({"username": "admin", "password": {"scheme": "scrypt", "hash": "x"},
                                               "totp": "SECRET"}))
        write(state / "dns-provider.json", json.dumps({"token": "cf-token"}))
        write(state / "uploads" / "big.iso.part", "partial")
        write(state / "router.json", "{}")
        write(agent / "state.json", json.dumps({"applied": None, "pending": None}))
        write(agent / "audit.jsonl", '{"action": "task.done"}\n')
        write(agent / "backups.json", json.dumps({
            "passphrase": "backup passphrase", "destinations": {
                "d1": {"id": "d1", "kind": "s3", "name": "Wasabi", "accessKey": "AK", "secretKey": "SK"},
                "d2": {"id": "d2", "kind": "sftp", "name": "NAS", "host": "nas"}},
            "schedules": {"s1": {"id": "s1", "name": "Nightly", "destination": "d1"}},
            "alerts": {"webhook": {"format": "ntfy", "url": "https://ntfy.sh/secret-topic"},
                       "email": {"host": "smtp.example.com", "user": "me", "password": "mail-pass"}}}))
        write(agent / "backup-keys" / "d2", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
        write(agent / "backup-keys" / "d2.pub", "ssh-ed25519 AAAA")
        write(agent / "docker-config" / "config.json", json.dumps({"auths": {"ghcr.io": {"auth": "dXNlcjpwYXNz"}}}))
        write(agent / "stacks" / "web" / "compose.yaml", "services: {}\n")
        write(conf / "install.conf", "PORT=8080\n", 0o644)
        write(conf / "kvmwebui.nft", "table ip kvmwebui {}\n", 0o644)
        write(conf / "certs" / "site.crt", "CERT", 0o644)
        write(conf / "certs" / "site.key", "KEY", 0o640)
        return paths

    def export(self, paths, **options):
        target = self.root / f"export-{len(list(self.root.glob('export-*')))}{selfbackup.SUFFIX}"
        self.assertEqual(self.tool(paths).export(target, **options), 0)
        return target


class ExportTests(Base):
    def test_an_export_is_encrypted_and_leaves_secrets_out(self):
        paths = self.furnish(self.host("a"))
        target = self.export(paths)
        data = target.read_bytes()
        self.assertTrue(data.startswith(selfbackup.MAGIC))
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
        for secret in (b"cf-token", b"backup passphrase", b"SECRET", b"settings.save", b"networks"):
            self.assertNotIn(secret, data)
        header, (manifest, files) = self.tool(paths).open_export(target, None)
        self.assertFalse(header["secrets"])
        self.assertEqual(set(files), {"state/config.json", "state/revisions/00000005.json", "state/revisions/00000006.json",
                                      "state/revisions/00000007.json", "state/audit.jsonl", "agent/audit.jsonl",
                                      "agent/backups.json", "config/install.conf"})
        backups = json.loads(files["agent/backups.json"])
        self.assertIsNone(backups["passphrase"])
        self.assertEqual(backups["destinations"]["d1"]["secretKey"], "")
        self.assertEqual(backups["destinations"]["d1"]["accessKey"], "AK")  # Not a secret on its own.
        self.assertIsNone(backups["alerts"]["webhook"])
        self.assertEqual(backups["alerts"]["email"]["password"], "")
        self.assertEqual(set(manifest["redacted"]["backups"]),
                         {"passphrase", "destinations.d1.secretKey", "alerts.webhook", "alerts.email.password"})
        self.assertIn("Secrets were left out", self.out.getvalue())
        self.assertIn("off this host", self.out.getvalue())

    def test_with_secrets_it_holds_them(self):
        paths = self.furnish(self.host("a"))
        _header, (manifest, files) = self.tool(paths).open_export(self.export(paths, include_secrets=True), None)
        self.assertTrue(manifest["secrets"])
        for path in ("state/auth.json", "state/dns-provider.json", "agent/backup-keys/d2", "agent/backup-keys/d2.pub",
                     "agent/docker-config/config.json", "config/certs/site.crt", "config/certs/site.key"):
            self.assertIn(path, files)
        self.assertEqual(json.loads(files["agent/backups.json"])["passphrase"], "backup passphrase")
        self.assertNotIn("agent/state.json", files)  # What this host has applied: not a setting.
        self.assertNotIn("config/kvmwebui.nft", files)  # Made from the configuration when it's applied.
        self.assertFalse(any("stacks" in path or "uploads" in path for path in files))

    def test_the_default_place_records_it_for_the_host_page(self):
        paths = self.furnish(self.host("a"))
        self.assertEqual(self.tool(paths).export(), 0)
        made = list(paths["backups"].glob("kvm-edge-settings-edge1-*.kvmedge"))
        self.assertEqual(len(made), 1)
        last = selfbackup.last_export(paths["agent"])
        self.assertEqual(last["file"], str(made[0]))
        self.assertFalse(last["secrets"])
        self.assertEqual(last["version"], "1.4.0")

    def test_passphrases(self):
        paths = self.furnish(self.host("a"))
        with self.assertRaisesRegex(SelfBackupError, "at least 12"):
            self.tool(paths, ask=lambda prompt: "short").export(self.root / "x.kvmedge")
        answers = iter([PASSPHRASE, PASSPHRASE + "!"])
        with self.assertRaisesRegex(SelfBackupError, "don't match"):
            self.tool(paths, ask=lambda prompt: next(answers)).export(self.root / "x.kvmedge")
        secret = self.root / "pass"
        write(secret, PASSPHRASE + "\n", 0o644)
        with self.assertRaisesRegex(SelfBackupError, "Others on this host can read"):
            self.tool(paths).export(self.root / "x.kvmedge", passphrase_file=secret)
        os.chmod(secret, 0o600)
        self.assertEqual(self.tool(paths, ask=None).export(self.root / "x.kvmedge", passphrase_file=secret), 0)
        self.assertFalse((self.root / "y.kvmedge").exists())

    def test_only_root(self):
        paths = self.furnish(self.host("a"))
        with self.assertRaisesRegex(SelfBackupError, "sudo kvm-edge export"):
            SelfBackup(paths=paths, euid=lambda: 1000).export()

    def test_a_link_planted_in_the_state_is_not_followed(self):
        paths = self.furnish(self.host("a"))
        (paths["state"] / "auth.json").unlink()
        (paths["state"] / "auth.json").symlink_to("/etc/shadow")
        with self.assertRaisesRegex(SelfBackupError, "is a link"):
            self.tool(paths).export(self.root / "x.kvmedge", include_secrets=True)


class TamperTests(Base):
    def setUp(self):
        super().setUp()
        self.paths = self.furnish(self.host("a"))
        self.target = self.export(self.paths)

    def opens(self, data, ask=lambda prompt: PASSPHRASE):
        path = self.root / "changed.kvmedge"
        path.write_bytes(data)
        return self.tool(self.paths, ask=ask).open_export(path, None)

    def test_a_wrong_passphrase(self):
        with self.assertRaisesRegex(SelfBackupError, "isn't the export's passphrase"):
            self.opens(self.target.read_bytes(), ask=lambda prompt: "not the passphrase at all")

    def test_a_changed_or_cut_short_file(self):
        data = self.target.read_bytes()
        for changed in (data[:-1], data[:-20] + bytes([data[-20] ^ 1]) + data[-19:], data + b"x",
                        data.replace(b'"secrets":false', b'"secrets":true')):
            with self.subTest(len(changed)), self.assertRaisesRegex(SelfBackupError, "changed or cut short"):
                self.opens(changed)

    def test_not_an_export(self):
        for data in (b"", b"hello", selfbackup.MAGIC + b"{not json\n", selfbackup.MAGIC + b'{"format":"other"}\n'):
            with self.subTest(data), self.assertRaisesRegex(SelfBackupError, "isn't a KVM Edge settings export|damaged"):
                self.opens(data)

    def sealed(self, members, manifest):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, data, kind in [("manifest.json", json.dumps(manifest).encode(), tarfile.REGTYPE), *members]:
                info = tarfile.TarInfo(name)
                info.type = kind
                info.size = len(data) if kind == tarfile.REGTYPE else 0
                if kind == tarfile.SYMTYPE:
                    info.linkname = "/etc/shadow"
                archive.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        tool = self.tool(self.paths)
        return tool.seal(buffer.getvalue(), PASSPHRASE, {"created": "x", "kvmEdge": "1.4.0", "secrets": False})

    def entry(self, path, data, kind="config"):
        import hashlib
        return {"path": path, "set": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def test_contents_kvm_edge_does_not_keep_are_refused(self):
        good = json.dumps(config(3)).encode()
        base = {"format": selfbackup.FORMAT, "secrets": False}
        cases = [
            ([("files/state/../../etc/passwd", b"x", tarfile.REGTYPE)],
             {**base, "files": [self.entry("state/../../etc/passwd", b"x")]}, "doesn't keep"),
            ([("files/state/config.json", b"", tarfile.SYMTYPE)], {**base, "files": []}, "isn't a plain file"),
            ([("files/agent/stacks/web/compose.yaml", b"x", tarfile.REGTYPE)],
             {**base, "files": [self.entry("agent/stacks/web/compose.yaml", b"x")]}, "doesn't keep"),
            ([("files/state/auth.json", b"{}", tarfile.REGTYPE)],
             {**base, "files": [self.entry("state/auth.json", b"{}", "account")]}, "says it has none"),
            ([("files/state/config.json", good, tarfile.REGTYPE)],
             {**base, "files": [self.entry("state/config.json", good + b" ")]}, "isn't what its list says"),
            ([("files/state/config.json", good, tarfile.REGTYPE)], {**base, "files": []}, "doesn't name"),
            ([("elsewhere", b"x", tarfile.REGTYPE)], {**base, "files": []}, "doesn't keep"),
        ]
        for members, manifest, message in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(SelfBackupError, message):
                    self.opens(self.sealed(members, manifest))

    def test_settings_this_release_cannot_read_change_nothing(self):
        bad = json.dumps({"revision": 3, "config": {"networks": "nope"}}).encode()
        data = self.sealed([("files/state/config.json", bad, tarfile.REGTYPE)],
                           {"format": selfbackup.FORMAT, "secrets": False,
                            "files": [self.entry("state/config.json", bad)]})
        path = self.root / "bad.kvmedge"
        path.write_bytes(data)
        before = (self.paths["state"] / "config.json").read_bytes()
        with self.assertRaisesRegex(SelfBackupError, "can't read the configuration|can't read Configuration"):
            self.tool(self.paths).restore(path)
        self.assertEqual((self.paths["state"] / "config.json").read_bytes(), before)
        self.assertEqual(self.service.calls, [])  # Never stopped.


class RestoreTests(Base):
    def test_onto_a_new_host_everything_comes_back_as_it_was(self):
        source = self.furnish(self.host("old"))
        target = self.host("new")
        export = self.export(source, include_secrets=True)
        self.assertEqual(self.tool(target).restore(export), 0)
        for root, relative in (("state", "config.json"), ("state", "revisions/00000006.json"), ("state", "auth.json"),
                               ("state", "audit.jsonl"), ("agent", "backups.json"), ("agent", "backup-keys/d2"),
                               ("config", "certs/site.key"), ("config", "install.conf")):
            self.assertEqual((target[root] / relative).read_bytes(), (source[root] / relative).read_bytes(), relative)
        self.assertEqual(os.stat(target["state"] / "auth.json").st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(target["config"] / "install.conf").st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(target["config"] / "certs" / "site.key").st_mode & 0o777, 0o600)  # No caddy group here.
        self.assertFalse((target["agent"] / "state.json").exists())  # Nothing applied: the UI offers it all.
        self.assertEqual(self.service.calls, [("stop", selfbackup.UI, selfbackup.AGENT),
                                              ("start", selfbackup.AGENT, selfbackup.UI)])
        text = self.out.getvalue()
        self.assertIn("review the restored settings and apply", text)
        self.assertIn("rollback --to kvm-edge-1.4.0-", text)

    def test_onto_a_working_host_it_is_a_new_revision_and_its_own_secrets_stay(self):
        source = self.furnish(self.host("old"), revision=7)
        target = self.furnish(self.host("new"), revision=12)
        mine = json.loads((target["agent"] / "backups.json").read_text())
        mine["passphrase"] = "this host's own passphrase"
        write(target["agent"] / "backups.json", json.dumps(mine))
        write(target["state"] / "auth.json", json.dumps({"username": "me", "password": "h2"}))
        self.assertEqual(self.tool(target).restore(self.export(source)), 0)
        saved = json.loads((target["state"] / "config.json").read_text())
        self.assertEqual(saved["revision"], 13)
        self.assertEqual(saved["config"], config(7)["config"])
        history = json.loads((target["state"] / "revisions" / "00000013.json").read_text())
        self.assertEqual(history["by"], "restored")
        self.assertTrue((target["state"] / "revisions" / "00000012.json").exists())  # Its own history stays.
        self.assertEqual(json.loads((target["state"] / "auth.json").read_text())["username"], "me")
        self.assertEqual((target["state"] / "audit.jsonl").read_text(), '{"action": "settings.save"}\n')
        backups = json.loads((target["agent"] / "backups.json").read_text())
        self.assertEqual(backups["passphrase"], "this host's own passphrase")
        self.assertEqual(backups["destinations"]["d1"]["secretKey"], "SK")  # The same destination: its own key.
        self.assertEqual(backups["alerts"]["webhook"]["url"], "https://ntfy.sh/secret-topic")
        self.assertIn("this host's own audit.jsonl", self.out.getvalue())
        copies = selfbackup.copies(target["backups"])
        self.assertEqual([item["why"] for item in copies], ["before-restore"])

    def test_without_secrets_on_a_new_host_it_says_what_to_enter_again(self):
        source = self.furnish(self.host("old"))
        target = self.host("new")
        self.assertEqual(self.tool(target).restore(self.export(source)), 0)
        text = self.out.getvalue()
        for words in ("the backup passphrase", "secret key of destination Wasabi", "the alerts' webhook",
                      "the alert email's password", "no sign-in account yet", "restore them from their backups"):
            self.assertIn(words, text)

    def test_asked_first(self):
        source, target = self.furnish(self.host("old")), self.furnish(self.host("new"), revision=3)
        before = (target["state"] / "config.json").read_bytes()
        self.assertEqual(self.tool(target, confirm=lambda prompt: "n").restore(self.export(source)), 1)
        self.assertEqual((target["state"] / "config.json").read_bytes(), before)
        self.assertEqual(self.service.calls, [])

    def test_refused_while_busy(self):
        source, target = self.furnish(self.host("old")), self.host("new")
        self.service.busy = "backup of web (running)"
        with self.assertRaisesRegex(SelfBackupError, "would interrupt"):
            self.tool(target).restore(self.export(source))
        self.assertFalse((target["state"] / "config.json").exists())

    def test_if_kvm_edge_does_not_come_up_what_was_there_goes_back(self):
        source = self.furnish(self.host("old"), revision=7)
        target = self.furnish(self.host("new"), revision=12)
        before = (target["state"] / "config.json").read_bytes()
        self.service.up = False
        with self.assertRaisesRegex(SelfBackupError, "what was there is back"):
            self.tool(target).restore(self.export(source))
        self.assertEqual((target["state"] / "config.json").read_bytes(), before)
        self.assertFalse((target["state"] / "revisions" / "00000013.json").exists())
        self.assertEqual(self.service.calls[-1], ("restart", selfbackup.AGENT, selfbackup.UI))

    def test_a_link_where_a_file_goes_is_refused_before_anything_changes(self):
        source = self.furnish(self.host("old"))
        target = self.furnish(self.host("new"), revision=3)
        shutil.rmtree(target["state"] / "revisions")
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (target["state"] / "revisions").symlink_to(elsewhere)
        with self.assertRaisesRegex(SelfBackupError, "isn't a plain folder"):
            self.tool(target).restore(self.export(source))
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertEqual(self.service.calls, [])

    def test_the_list_and_extract_change_nothing(self):
        source = self.furnish(self.host("old"))
        export = self.export(source, include_secrets=True)
        self.out.truncate(0)
        self.assertEqual(self.tool(source).restore(export, listing=True), 0)
        self.assertIn("with secrets", self.out.getvalue())
        self.assertIn("the sign-in accounts, API tokens and sign-in provider: 1 file", self.out.getvalue())
        folder = self.root / "look"
        self.assertEqual(self.tool(source).restore(export, extract=folder), 0)
        self.assertEqual(json.loads((folder / "state" / "dns-provider.json").read_text()), {"token": "cf-token"})
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
        self.assertEqual(self.service.calls, [])


class RollbackTests(Base):
    def make_copy(self, paths, version="1.3.0", stamp="20261201120000", why=""):
        """A copy as install.sh's backup_state makes one: tar -C / of the state, the configuration and the agent's files."""
        paths["backups"].mkdir(exist_ok=True)
        path = paths["backups"] / f"kvm-edge-{version}-{stamp}{why}.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for key in ("state", "config"):
                archive.add(paths[key], arcname=str(paths[key]).lstrip("/"))
            for item in paths["agent"].iterdir():
                if item.is_file():
                    archive.add(item, arcname=str(item).lstrip("/"))
        return path

    def test_the_list(self):
        paths = self.furnish(self.host("a"))
        self.make_copy(paths, "1.3.0", "20261201120000")
        self.make_copy(paths, "1.4.0", "20261205120000", "-before-restore")
        self.assertEqual(self.tool(paths).rollback(listing=True), 0)
        text = self.out.getvalue()
        self.assertLess(text.index("1.4.0-20261205120000"), text.index("1.3.0-20261201120000"))
        self.assertIn("before a restore", text)
        self.assertIn("before an update", text)

    def test_the_same_release_puts_back_only_the_files(self):
        paths = self.furnish(self.host("a"), revision=7)
        self.make_copy(paths, "1.4.0")
        write(paths["state"] / "config.json", json.dumps(config(9)))
        write(paths["state"] / "revisions" / "00000008.json", json.dumps(config(8)))
        write(paths["state"] / "revisions" / "00000009.json", json.dumps(config(9)))
        updater = mock.Mock()
        self.assertEqual(self.tool(paths, updater=updater).rollback(), 0)
        self.assertEqual(json.loads((paths["state"] / "config.json").read_text())["revision"], 7)
        self.assertFalse((paths["state"] / "revisions" / "00000009.json").exists())
        self.assertTrue((paths["state"] / "uploads" / "big.iso.part").exists())  # Never touched.
        updater.release.assert_not_called()
        self.assertEqual(self.service.calls[-1], ("start", selfbackup.AGENT, selfbackup.UI))
        self.assertEqual([item["why"] for item in selfbackup.copies(paths["backups"])],
                         ["before-rollback", "before-update"])

    def test_an_older_release_is_installed_after_its_files_go_back(self):
        paths = self.furnish(self.host("a"), revision=7)
        self.make_copy(paths, "1.3.0")
        write(paths["state"] / "config.json", json.dumps(config(9)))
        release = self.root / "release"
        release.mkdir()
        seen = {}
        updater = mock.Mock()
        updater.release.return_value = {"tag": "v1.3.0", "tarball": "x"}
        updater.download.return_value = release

        def run(command, **options):
            if command[0] == "bash":
                seen["revision"] = json.loads((paths["state"] / "config.json").read_text())["revision"]
                seen["command"] = command
                return Done(0)
            return subprocess.run(command, **options)

        self.assertEqual(self.tool(paths, updater=updater, run=run).rollback(), 0)
        updater.release.assert_called_once_with("v1.3.0")
        self.assertEqual(seen, {"revision": 7, "command": ["bash", str(release / "install.sh")]})
        self.assertNotIn(("start", selfbackup.AGENT, selfbackup.UI), self.service.calls)  # The installer starts them.
        self.assertIn("with KVM Edge 1.3.0", self.out.getvalue())

    def test_when_the_installer_fails_what_was_there_comes_back(self):
        paths = self.furnish(self.host("a"), revision=7)
        self.make_copy(paths, "1.3.0")
        write(paths["state"] / "config.json", json.dumps(config(9)))
        updater = mock.Mock()
        updater.release.return_value = {"tag": "v1.3.0", "tarball": "x"}
        updater.download.return_value = self.root

        def run(command, **options):
            return Done(1) if command[0] == "bash" else subprocess.run(command, **options)

        with self.assertRaisesRegex(SelfBackupError, "Nothing was rolled back"):
            self.tool(paths, updater=updater, run=run).rollback()
        self.assertEqual(json.loads((paths["state"] / "config.json").read_text())["revision"], 9)

    def test_a_copy_with_anything_odd_is_refused(self):
        paths = self.furnish(self.host("a"))
        paths["backups"].mkdir()
        for name, member in (("traversal", f"{str(paths['state']).lstrip('/')}/../../etc/cron.d/x"),
                             ("elsewhere", "etc/cron.d/x"),
                             ("stacks", f"{str(paths['agent']).lstrip('/')}/stacks/web/compose.yaml")):
            path = paths["backups"] / f"kvm-edge-1.4.0-2026120112000{len(name) % 10}.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                info = tarfile.TarInfo(member)
                info.size = 1
                archive.addfile(info, io.BytesIO(b"x"))
            with self.subTest(name), self.assertRaisesRegex(SelfBackupError, "doesn't keep|never holds"):
                self.tool(paths).rollback(path.name)
            path.unlink()
        self.assertEqual(self.service.calls, [])

    def test_without_a_copy(self):
        paths = self.furnish(self.host("a"))
        with self.assertRaisesRegex(SelfBackupError, "no copy from before an update"):
            self.tool(paths).rollback()
        with self.assertRaisesRegex(SelfBackupError, "no copy named"):
            self.tool(paths).rollback("kvm-edge-9.9.9-20260101000000.tar.gz")


class PrivateFilesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.paths = {key: self.root / key for key in ("state", "agent", "config", "backups")}
        for key, path in self.paths.items():
            path.mkdir(mode=0o755 if key == "config" else 0o700)
        os.chmod(self.paths["config"], 0o755)

    def test_private_folders_are_ok(self):
        found = selfbackup.private_files(self.paths, os.getuid(), os.getuid())
        self.assertEqual(found["status"], "ok", found)

    def test_folders_others_can_open_or_change(self):
        os.chmod(self.paths["agent"], 0o755)
        os.chmod(self.paths["config"], 0o777)
        (self.paths["config"] / "certs").mkdir()
        key = self.paths["config"] / "certs" / "site.key"
        write(key, "KEY", 0o644)
        found = selfbackup.private_files(self.paths, os.getuid(), os.getuid())
        self.assertEqual(found["status"], "problem")
        self.assertIn("others can open the agent's records", found["detail"])
        self.assertIn("others can change KVM Edge's firewall rules", found["detail"])
        self.assertIn("anyone can read a certificate's key", found["detail"])
        self.assertIn(f"sudo chmod 700 {self.paths['agent']}", found["fix"])
        self.assertIn(f"sudo chmod 640 {key}", found["fix"])
        self.assertNotIn("belongs to user", found["detail"])
        if os.getuid() != 0:
            self.assertIn("belongs to user", selfbackup.private_files(self.paths, os.getuid())["detail"])

    def test_missing_folders_are_fine(self):
        found = selfbackup.private_files({key: self.root / "none" / key for key in self.paths})
        self.assertEqual(found["status"], "ok")


class CommandTests(unittest.TestCase):
    def test_the_commands_are_wired(self):
        from kvmedge import updater
        with mock.patch.object(selfbackup.SelfBackup, "export", return_value=0) as export:
            self.assertEqual(updater.main(["export", "/tmp/x.kvmedge", "--secrets"], updater=object(),
                                          service=object()), 0)
        export.assert_called_once_with("/tmp/x.kvmedge", include_secrets=True, passphrase_file=None)
        with mock.patch.object(selfbackup.SelfBackup, "restore", side_effect=SelfBackupError("no")), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(updater.main(["restore", "f", "--yes", "--wait", "5"], updater=object(), service=object()), 1)
        with mock.patch.object(selfbackup.SelfBackup, "rollback", return_value=0) as rollback:
            self.assertEqual(updater.main(["rollback", "--to", "c.tar.gz", "--force"], updater=object(),
                                          service=object()), 0)
        rollback.assert_called_once_with("c.tar.gz", listing=False, yes=False, force=True, wait=None)


if __name__ == "__main__":
    unittest.main()
