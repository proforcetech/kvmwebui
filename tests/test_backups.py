"""Backups: settings, schedules, making them, and restoring them, against a fake libvirt and real openssl."""

from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

from kvmedge import backups, destinations, volumes
from kvmedge.backups import Backups, Job, most_recent, next_run, parse_backup_name
from kvmedge.destinations import DestinationError, S3, Ftp
from kvmedge.machines import Machines, VmError
from kvmedge.volumes import Storage
from tests.fakes import FAKE_QEMU_IMG, FakeLibvirt, domain_xml


WEB = "11111111-2222-3333-4444-555555555555"
PASSPHRASE = "correct horse battery staple"
OPENSSL = shutil.which("openssl")
ZSTD = shutil.which("zstd")


@unittest.skipUnless(OPENSSL, "needs openssl")
class BackupTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        for name in ("images", "dest", "agent", "nvram", "swtpm"):
            (self.root / name).mkdir()
        # Temporary directories live in /tmp, which backups otherwise refuse.
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", tuple(t for t in volumes.SYSTEM_TREES if t != "/tmp"))
            patch.start()
            self.addCleanup(patch.stop)
        for name, value in (("NVRAM_DIR", str(self.root / "nvram")), ("SWTPM_DIR", str(self.root / "swtpm")),
                            ("POLL_SECONDS", 0), ("KDF_ITERATIONS", 1000)):
            patch = mock.patch.object(backups, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(backups, "CIPHER", ["-aes-256-cbc", "-pbkdf2", "-iter", "1000", "-md", "sha256"])
        patch.start()
        self.addCleanup(patch.stop)
        qemu_img = self.root / "qemu-img"
        qemu_img.write_text(FAKE_QEMU_IMG)
        qemu_img.chmod(0o755)
        self.libvirt = FakeLibvirt()
        self.disk = self.root / "images" / "web.qcow2"
        self.disk.write_bytes(os.urandom(300_000))
        self.libvirt.add_volume(str(self.disk))
        self.libvirt.pools["default"]["path"] = str(self.root / "images")
        self.libvirt.add("web", WEB, disks=[("vda", str(self.disk), "disk", "qcow2"), ("sda", None, "cdrom", "raw")],
                         interfaces=[("52:54:00:00:00:01", "kvm-edge")])
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 32768}, log=lambda _: None)
        self.storage = Storage(self.libvirt.run, self.root / "uploads", log=lambda _: None)
        self.tools = {"openssl": OPENSSL, "qemu-img": str(qemu_img), "zstd": None, "ssh": None,
                      "ssh-keygen": shutil.which("ssh-keygen")}
        self.backups = self.make()

    def make(self):
        return Backups(self.machines, self.storage, self.root / "agent", log=lambda _: None, tools=self.tools,
                       start_threads=False)

    def drain(self):
        jobs = []
        while self.backups.queue:
            job = self.backups.queue.pop(0)
            self.backups.execute(job)
            jobs.append(job)
        return jobs

    def ready(self):
        self.backups.set_passphrase(PASSPHRASE, "")
        return self.backups.save_destination({"kind": "local", "name": "NAS", "path": str(self.root / "dest")})["id"]

    # ---------- settings

    def test_the_passphrase_is_long_and_changing_it_needs_the_old_one(self):
        with self.assertRaisesRegex(VmError, "at least 12"):
            self.backups.set_passphrase("short", "")
        self.backups.set_passphrase(PASSPHRASE, "")
        self.assertTrue(self.backups.state()["passphraseSet"])
        with self.assertRaisesRegex(VmError, "current passphrase"):
            self.backups.set_passphrase("another long passphrase", "wrong")
        answer = self.backups.set_passphrase("another long passphrase", PASSPHRASE)
        self.assertIn("old passphrase", answer["notes"][0])
        self.assertNotIn(PASSPHRASE, json.dumps(self.backups.state()))
        self.assertEqual(oct((self.root / "agent" / "backups.json").stat().st_mode & 0o777), "0o600")

    def test_secrets_stay_in_the_agent(self):
        saved = self.backups.save_destination({"kind": "ftp", "name": "Box", "host": "ftp.example.com", "user": "me",
                                               "password": "hunter22", "path": "kvm"})
        shown = saved["backups"]["destinations"][0]
        self.assertTrue(shown["passwordSet"])
        self.assertNotIn("hunter22", json.dumps(saved))
        # Saving again without a password keeps the one stored.
        self.backups.save_destination({"id": saved["id"], "kind": "ftp", "name": "Box 2", "host": "ftp.example.com",
                                       "user": "me", "password": "", "path": "kvm"})
        self.assertEqual(self.backups.data["destinations"][saved["id"]]["password"], "hunter22")
        s3 = self.backups.save_destination({"kind": "s3", "name": "Wasabi", "endpoint": "s3.wasabisys.com",
                                            "region": "us-east-1", "bucket": "my-backups", "accessKey": "AKIAEXAMPLE",
                                            "secretKey": "s3cr3t-key-value"})
        self.assertNotIn("s3cr3t", json.dumps(s3))
        self.assertEqual(self.backups.data["destinations"][s3["id"]]["endpoint"], "https://s3.wasabisys.com")

    def test_destinations_are_checked(self):
        for entry, message in [({"kind": "local", "name": "x", "path": "/etc"}, "system or KVM Edge"),
                               ({"kind": "local", "name": "x", "path": "/home/me/backups"}, "home directories"),
                               ({"kind": "local", "name": "x", "path": str(self.root / "missing")}, "doesn't exist"),
                               ({"kind": "local", "name": "", "path": str(self.root / "dest")}, "a name"),
                               ({"kind": "s3", "name": "x", "endpoint": "http://s3.example.com", "bucket": "b-1",
                                 "accessKey": "AKIAEXAMPLE", "secretKey": "longenough"}, "Use https://"),
                               ({"kind": "s3", "name": "x", "endpoint": "https://s3.example.com", "bucket": "Bad_Bucket",
                                 "accessKey": "AKIAEXAMPLE", "secretKey": "longenough"}, "bucket"),
                               ({"kind": "sftp", "name": "x", "host": "backup.example.com", "user": "me"}, "server's key"),
                               ({"kind": "ftp", "name": "x", "host": "-oProxy=evil", "user": "me", "password": "p"},
                                "hostname or an IP"),
                               ({"kind": "rsync", "name": "x"}, "Choose a directory")]:
            with self.subTest(entry=entry), self.assertRaisesRegex(VmError, message):
                self.backups.save_destination(entry)
        # MinIO on the LAN may use plain http.
        self.backups.save_destination({"kind": "s3", "name": "MinIO", "endpoint": "http://192.168.1.5:9000",
                                       "bucket": "kvm", "accessKey": "minioadmin", "secretKey": "minioadmin"})

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_an_sftp_destination_gets_its_own_key_and_the_confirmed_host_key(self):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOxP8Gq6l0K3T4ofaTPn6x9ZJ2c7dL2v9H0W5Hn7x1xY"
        saved = self.backups.save_destination({"kind": "sftp", "name": "Box", "host": "u1.your-storagebox.de",
                                               "port": 23, "user": "u1", "path": "kvm", "hostKeys": [key]})
        shown = saved["backups"]["destinations"][0]
        self.assertTrue(shown["publicKey"].startswith("ssh-ed25519 "))
        keys = self.root / "agent" / "backup-keys"
        self.assertEqual((keys / f"{saved['id']}.known").read_text(), f"[u1.your-storagebox.de]:23 {key}\n")
        self.assertEqual(oct((keys / saved["id"]).stat().st_mode & 0o777), "0o600")
        self.backups.remove_destination(saved["id"])
        self.assertFalse((keys / saved["id"]).exists())

    # ---------- schedules

    def test_schedules_run_at_their_time_once(self):
        destination = self.ready()
        noon = datetime(2026, 12, 21, 12, 0).timestamp()  # A Monday.
        self.backups.clock = lambda: noon
        saved = self.backups.save_schedule({"name": "Nightly", "destination": destination, "all": True,
                                            "frequency": "daily", "time": "03:30", "keep": 7})
        self.assertEqual(self.backups.state()["schedules"][0]["nextRun"],
                         backups.iso(datetime(2026, 12, 22, 3, 30).timestamp()))
        self.backups.due()
        self.assertEqual(self.backups.queue, [])  # 03:30 today was before the schedule existed.
        self.backups.clock = lambda: datetime(2026, 12, 22, 3, 31).timestamp()
        self.backups.due()
        self.assertEqual([job.vm["name"] for job in self.backups.queue], ["web"])
        self.assertEqual(self.backups.queue[0].extra["schedule"], saved["id"])
        self.backups.due()
        self.assertEqual(len(self.backups.queue), 1)  # Not queued twice.
        # Off all night: the missed run happens once when the host is back.
        self.backups.queue.clear()
        self.backups.clock = lambda: datetime(2026, 12, 25, 9, 0).timestamp()
        self.backups.due()
        self.assertEqual(len(self.backups.queue), 1)

    def test_weekly_times(self):
        schedule = {"frequency": "weekly", "weekday": 6, "time": "02:00"}  # Sundays.
        monday = datetime(2026, 12, 21, 12, 0).timestamp()
        self.assertEqual(datetime.fromtimestamp(most_recent(schedule, monday)), datetime(2026, 12, 20, 2, 0))
        self.assertEqual(datetime.fromtimestamp(next_run(schedule, monday)), datetime(2026, 12, 27, 2, 0))
        sunday_early = datetime(2026, 12, 20, 1, 0).timestamp()
        self.assertEqual(datetime.fromtimestamp(most_recent(schedule, sunday_early)), datetime(2026, 12, 13, 2, 0))

    def test_schedules_are_checked(self):
        destination = self.ready()
        for entry, message in [({"frequency": "hourly"}, "daily or weekly"), ({"time": "25:00"}, "time of day"),
                               ({"keep": 0}, "between 1 and"), ({"all": False, "vms": []}, "Choose the VMs or stacks"),
                               ({"destination": "0" * 32}, "doesn't exist")]:
            schedule = {"name": "x", "destination": destination, "all": True, "frequency": "daily", "time": "03:00",
                        "keep": 3, **entry}
            with self.subTest(entry=entry), self.assertRaisesRegex(VmError, message):
                self.backups.save_schedule(schedule)
        with self.assertRaisesRegex(VmError, "backs up to"):
            self.backups.save_schedule({"name": "x", "destination": destination, "all": True, "frequency": "daily",
                                        "time": "03:00", "keep": 3})
            self.backups.remove_destination(destination)

    # ---------- making and restoring

    def backup(self, destination, uuid=WEB):
        self.backups.run_now([uuid], destination)
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        return job

    def test_a_shut_off_vm_is_backed_up_encrypted_and_restored(self):
        destination = self.ready()
        job = self.backup(destination)
        files = sorted(os.listdir(self.root / "dest"))
        self.assertEqual(files, [job.name, job.name + ".json"])
        self.assertEqual(parse_backup_name(job.name)["tag"], "manual")
        data = (self.root / "dest" / job.name).read_bytes()
        self.assertTrue(data.startswith(b"Salted__"))  # openssl's format: nothing readable.
        self.assertNotIn(self.disk.read_bytes()[:64], data)
        self.assertFalse(any((self.root / "agent" / "backup-work").iterdir()))  # The copies are gone.
        listing = self.backups.list(destination)["backups"]
        self.assertEqual([(item["vm"], item["complete"]) for item in listing], [("web", True)])
        info = self.backups.info(destination, job.name)
        self.assertTrue(info["passphraseMatches"])
        self.assertEqual(info["backup"]["consistency"], "shut off")

        self.backups.restore(destination, job.name, "web-copy", "default", "")
        [restore] = self.drain()
        self.assertEqual((restore.state, restore.error), ("done", None))
        restored = self.root / "images" / "web-copy-vda.qcow2"
        self.assertEqual(restored.read_bytes(), self.disk.read_bytes())
        uuid, domain = next((u, d) for u, d in self.libvirt.domains.items() if d["name"] == "web-copy")
        self.assertNotEqual(uuid, WEB)  # web still exists, so the copy is a new VM.
        root = ET.fromstring(domain["xml"])
        self.assertEqual(root.find("devices/disk/source").get("file"), str(restored))
        self.assertNotEqual(root.find("devices/interface/mac").get("address"), "52:54:00:00:00:01")
        self.assertIn("new UUID", " ".join(restore.notes))

    def test_a_restore_after_losing_the_vm_keeps_its_identity(self):
        destination = self.ready()
        job = self.backup(destination)
        del self.libvirt.domains[WEB]
        self.backups.restore(destination, job.name, "web", "default", "")
        [restore] = self.drain()
        self.assertEqual(restore.state, "done", restore.error)
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        self.assertEqual(root.find("devices/interface/mac").get("address"), "52:54:00:00:00:01")

    def test_a_restore_can_replace_the_vm_it_was_made_from(self):
        destination = self.ready()
        before = self.disk.read_bytes()
        job = self.backup(destination)
        self.disk.write_bytes(b"broken by an upgrade" * 1000)
        os.chmod(self.disk, 0o640)
        listing = set(os.listdir(self.root / "images"))
        self.backups.restore(destination, job.name, "", "default", "", True)
        [restore] = self.drain()
        self.assertEqual((restore.state, restore.error), ("done", None))
        self.assertEqual(self.disk.read_bytes(), before)  # The same file, with the backup's contents.
        self.assertEqual(oct(self.disk.stat().st_mode & 0o777), "0o640")  # And its own mode.
        self.assertEqual(set(os.listdir(self.root / "images")), listing)  # No copies or leftovers.
        self.assertEqual([d["name"] for d in self.libvirt.domains.values()], ["web"])  # No second VM.
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        self.assertEqual(root.find("devices/disk/source").get("file"), str(self.disk))
        self.assertEqual(root.find("devices/interface/mac").get("address"), "52:54:00:00:00:01")
        self.assertIn("Replaced web's disks", " ".join(restore.notes))

    def test_the_hosts_own_disks_are_left_out_and_never_restored_over(self):
        host_disk = "<disk type='block' device='disk'><driver name='qemu' type='raw'/>" \
                    "<source dev='/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0'/><target dev='vdb' bus='virtio'/></disk>"
        xml = self.libvirt.domains[WEB]["xml"].replace("</devices>", host_disk + "</devices>")
        found, skipped, hosts = self.backups.disks(WEB, xml)
        self.assertEqual(([disk["target"] for disk in found], hosts), (["vda"], ["vdb"]))
        # A backup taken before vda became a host disk isn't restored over it.
        destination = self.ready()
        job = self.backup(destination)
        self.assertNotIn("host's own disks", " ".join(job.notes))
        for key in ("xml", "live"):
            self.libvirt.domains[WEB][key] = self.libvirt.domains[WEB][key].replace(
                "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
                f"<source file='{self.disk}'/>",
                "<disk type='block' device='disk'><driver name='qemu' type='raw'/>"
                "<source dev='/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0'/>")
        with self.assertRaisesRegex(VmError, "vda is now one of the host's own disks, which a restore won't write over"):
            self.backups.restore(destination, job.name, "", "default", "", True)

    def test_replacing_needs_a_shut_off_vm_with_plain_disks_nothing_depends_on(self):
        destination = self.ready()
        job = self.backup(destination)
        restore = lambda: self.backups.restore(destination, job.name, "", "default", "", True)  # noqa: E731
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut web off first"):
            restore()
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.libvirt.domains[WEB]["snapshots"] = {"before-upgrade": {}}
        with self.assertRaisesRegex(VmError, "has snapshots"):
            restore()
        self.libvirt.domains[WEB]["snapshots"] = {}
        self.libvirt.add_volume(str(self.root / "images" / "clone.qcow2"), backing=str(self.disk))
        with self.assertRaisesRegex(VmError, "base image of default/clone.qcow2"):
            restore()
        del self.libvirt.volumes[str(self.root / "images" / "clone.qcow2")]
        del self.libvirt.domains[WEB]
        with self.assertRaisesRegex(VmError, "isn't on this host any more"):
            restore()

    def test_a_damaged_backup_leaves_the_vm_it_would_replace_alone(self):
        destination = self.ready()
        job = self.backup(destination)
        path = self.root / "dest" / job.name
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 1
        path.write_bytes(bytes(data))
        current = self.disk.read_bytes()
        definition = self.libvirt.domains[WEB]["xml"]
        listing = set(os.listdir(self.root / "images"))
        self.backups.restore(destination, job.name, "", "default", "", True)
        [restore] = self.drain()
        self.assertEqual(restore.state, "failed")
        self.assertEqual(self.disk.read_bytes(), current)
        self.assertEqual(self.libvirt.domains[WEB]["xml"], definition)
        self.assertEqual(set(os.listdir(self.root / "images")), listing)

    def test_a_running_vm_is_copied_by_libvirt_with_its_filesystems_frozen(self):
        destination = self.ready()
        self.libvirt.domains[WEB].update(state="running", agent=True)
        job = self.backup(destination)
        self.assertIn(["domfsthaw", WEB], self.libvirt.commands)
        self.assertEqual(self.backups.info(destination, job.name)["backup"]["consistency"], "filesystems frozen")
        backup_xml = next(words for words in self.libvirt.commands if words[0] == "backup-begin")
        self.assertEqual(backup_xml[1], WEB)
        self.libvirt.domains[WEB]["agent"] = False
        job = self.backup(destination)
        self.assertEqual(self.backups.info(destination, job.name)["backup"]["consistency"], "crash-consistent")

    def test_a_restore_needs_the_passphrase_the_backup_was_made_with(self):
        destination = self.ready()
        job = self.backup(destination)
        self.backups.set_passphrase("a brand new passphrase", PASSPHRASE)
        self.assertFalse(self.backups.info(destination, job.name)["passphraseMatches"])
        with self.assertRaisesRegex(VmError, "isn't the passphrase"):
            self.backups.restore(destination, job.name, "web-copy", "default", "")
        self.backups.restore(destination, job.name, "web-copy", "default", PASSPHRASE)
        [restore] = self.drain()
        self.assertEqual(restore.state, "done", restore.error)

    def test_a_damaged_backup_restores_nothing(self):
        destination = self.ready()
        job = self.backup(destination)
        path = self.root / "dest" / job.name
        data = bytearray(path.read_bytes())
        data[-40] ^= 1  # One bit in the last blocks: openssl may still decrypt it.
        path.write_bytes(bytes(data))
        self.backups.restore(destination, job.name, "web-copy", "default", "")
        [restore] = self.drain()
        self.assertEqual(restore.state, "failed")
        self.assertRegex(restore.error, "damaged or altered|Couldn't decrypt")
        self.assertFalse((self.root / "images" / "web-copy-vda.qcow2").exists())
        self.assertFalse(any(d["name"] == "web-copy" for d in self.libvirt.domains.values()))

    def test_an_archive_with_unexpected_files_is_refused(self):
        destination = self.ready()
        job = self.backup(destination)
        index = json.loads((self.root / "dest" / (job.name + ".json")).read_text())
        # A correctly encrypted and signed archive that tries to write outside the pool.
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name, data in (("domain.xml", b"<domain/>"), ("../../etc/cron.d/evil", b"x")):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        self.resign(destination, job.name, index, archive.getvalue())
        self.backups.restore(destination, job.name, "web-copy", "default", "")
        [restore] = self.drain()
        self.assertEqual(restore.state, "failed")
        self.assertIn("doesn't restore", restore.error)

    def resign(self, destination, name, index, plaintext):
        import subprocess
        encrypted = subprocess.run([OPENSSL, "enc", "-e", *backups.CIPHER, "-salt", "-pass", f"pass:{PASSPHRASE}"],
                                   input=plaintext, capture_output=True, check=True).stdout
        (self.root / "dest" / name).write_bytes(encrypted)
        key = backups.derive(PASSPHRASE, bytes.fromhex(index["salt"]))
        import hashlib
        import hmac
        index["hmac"] = hmac.new(key, encrypted, hashlib.sha256).hexdigest()
        index["compression"] = None
        (self.root / "dest" / (name + ".json")).write_text(json.dumps(index))

    def test_schedules_keep_their_last_backups_and_leave_manual_ones(self):
        destination = self.ready()
        manual = self.backup(destination)
        clock = iter(datetime(2026, 12, 22, 3, minute).timestamp() for minute in range(0, 60))
        self.backups.clock = lambda: next(clock)
        schedule = self.backups.save_schedule({"name": "Nightly", "destination": destination, "all": False,
                                               "vms": [WEB], "frequency": "daily", "time": "03:00", "keep": 2})["id"]
        made = []
        for _ in range(3):
            job = Job("backup", self.machines.find(WEB), self.backups.destination(destination), schedule=schedule, keep=2)
            self.backups.enqueue(job, lambda job: self.backups.backup(job))
            made += self.drain()
        names = sorted(name for name in os.listdir(self.root / "dest") if name.endswith(".kvmbackup"))
        self.assertEqual(names, sorted([manual.name, made[1].name, made[2].name]))
        self.assertIn("Deleted the older backup", " ".join(made[2].notes))
        self.assertEqual(len(self.backups.state()["history"]), 4)

    # ---------- incremental backups

    def nightly(self, destination, full_every=3, keep=10):
        clock = iter(datetime(2026, 12, 22, 3, 0).timestamp() + minute * 60 for minute in range(1000))
        self.backups.clock = lambda: next(clock)
        self.libvirt.domains[WEB].update(state="running", agent=True)
        return self.backups.save_schedule({"name": "Nightly", "destination": destination, "all": False, "vms": [WEB],
                                           "frequency": "daily", "time": "03:00", "keep": keep,
                                           "fullEvery": full_every})["id"]

    def scheduled(self, destination, schedule, change=None):
        if change is not None:  # Something the VM writes before the backup.
            with open(self.disk, "r+b") as disk:
                disk.seek(change)
                disk.write(os.urandom(100))
        found = self.backups.data["schedules"][schedule]
        job = Job("backup", self.machines.find(WEB), self.backups.destination(destination), schedule=schedule,
                  keep=found["keep"], fullEvery=found["fullEvery"])
        self.backups.enqueue(job, lambda job: self.backups.backup(job))
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        return job

    def index(self, job):
        return json.loads((self.root / "dest" / (job.name + ".json")).read_text())

    def test_a_schedule_can_back_up_only_what_changed(self):
        destination = self.ready()
        schedule = self.nightly(destination, full_every=3)
        first = self.scheduled(destination, schedule)
        second = self.scheduled(destination, schedule, change=10_000)
        expected = self.disk.read_bytes()
        third = self.scheduled(destination, schedule, change=250_000)
        fourth = self.scheduled(destination, schedule, change=4096)
        self.assertEqual([parse_backup_name(job.name)["incremental"] for job in (first, second, third, fourth)],
                         [False, True, True, False])  # Every third backup is a full one again.
        self.assertEqual((self.index(second)["base"], self.index(third)["base"], self.index(fourth)["base"]),
                         (first.name, second.name, None))
        self.assertLess(self.index(second)["size"], self.index(first)["size"] / 10)  # Only the changed blocks.
        # libvirt was asked for the changes since each checkpoint, and only the newest checkpoint stays.
        self.assertEqual([since for since, _ in self.libvirt.backups_begun],
                         [None, self.index(first)["checkpoint"], self.index(second)["checkpoint"], None])
        self.assertEqual(list(self.libvirt.domains[WEB]["checkpoints"]), [self.index(fourth)["checkpoint"]])
        info = self.backups.info(destination, second.name)
        self.assertEqual([item["name"] for item in info["chain"]], [first.name])
        self.assertIsNone(info["chainProblem"])
        listed = {item["name"]: item["incremental"] for item in self.backups.list(destination)["backups"]}
        self.assertEqual(listed[second.name], True)
        # Restoring one puts its full backup and every change since back together.
        self.backups.restore(destination, second.name, "web-then", "default", "")
        [restore] = self.drain()
        self.assertEqual((restore.state, restore.error), ("done", None))
        self.assertEqual((self.root / "images" / "web-then-vda.qcow2").read_bytes(), expected)
        self.assertIn("2 backups were downloaded", " ".join(restore.notes))
        self.assertEqual(sorted(os.listdir(self.root / "images")), ["web-then-vda.qcow2", "web.qcow2"])

    def test_restoring_the_newest_of_a_long_chain_applies_every_change_in_order(self):
        destination = self.ready()
        schedule = self.nightly(destination, full_every=10)
        self.scheduled(destination, schedule)
        for offset in (0, 4000, 4096, 299_950, 0):  # Overlapping and repeated changes, and the last block.
            job = self.scheduled(destination, schedule, change=offset)
        with open(self.disk, "ab") as disk:  # And the disk grew.
            disk.write(os.urandom(50_000))
        job = self.scheduled(destination, schedule, change=320_000)
        expected = self.disk.read_bytes()
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.backups.restore(destination, job.name, "", "default", "", True)
        [restore] = self.drain()
        self.assertEqual((restore.state, restore.error), ("done", None))
        self.assertEqual(self.disk.read_bytes(), expected)
        # The disks no longer hold what the checkpoints marked: the next backup starts over.
        self.assertEqual(self.libvirt.domains[WEB]["checkpoints"], {})
        self.assertEqual(self.backups.data["chains"], {})
        self.libvirt.domains[WEB]["state"] = "running"
        self.assertFalse(parse_backup_name(self.scheduled(destination, schedule).name)["incremental"])

    def test_pruning_keeps_the_backups_newer_ones_build_on(self):
        destination = self.ready()
        schedule = self.nightly(destination, full_every=3, keep=1)
        made = [self.scheduled(destination, schedule, change=offset) for offset in (0, 10_000, 20_000)]
        present = lambda: sorted(n for n in os.listdir(self.root / "dest") if n.endswith(".kvmbackup"))  # noqa: E731
        self.assertEqual(present(), sorted(job.name for job in made))  # The newest needs both before it.
        fourth = self.scheduled(destination, schedule, change=30_000)  # A full one: the others can go.
        self.assertEqual(present(), [fourth.name])

    def test_a_backup_newer_ones_build_on_cant_be_deleted_first(self):
        destination = self.ready()
        schedule = self.nightly(destination)
        first = self.scheduled(destination, schedule)
        second = self.scheduled(destination, schedule, change=0)
        with self.assertRaisesRegex(VmError, "holds only the changes since this backup"):
            self.backups.delete(destination, first.name)
        self.backups.delete(destination, second.name)
        self.backups.delete(destination, first.name)

    def test_a_chain_starts_over_when_what_it_builds_on_is_gone(self):
        destination = self.ready()
        schedule = self.nightly(destination, full_every=30)
        self.scheduled(destination, schedule)
        self.assertTrue(parse_backup_name(self.scheduled(destination, schedule, change=0).name)["incremental"])
        self.libvirt.domains[WEB]["checkpoints"].clear()
        job = self.scheduled(destination, schedule, change=0)
        self.assertFalse(parse_backup_name(job.name)["incremental"])
        self.assertIn("record of what changed is gone", " ".join(job.notes))
        self.backups.set_passphrase("another long passphrase", PASSPHRASE)
        job = self.scheduled(destination, schedule, change=0)
        self.assertIn("passphrase changed", " ".join(job.notes))
        self.assertFalse(parse_backup_name(job.name)["incremental"])
        os.unlink(self.root / "dest" / job.name)
        job = self.scheduled(destination, schedule, change=0)
        self.assertIn("is gone", " ".join(job.notes))
        self.libvirt.domains[WEB]["state"] = "shut off"
        job = self.scheduled(destination, schedule, change=0)
        self.assertIn("It's shut off", " ".join(job.notes))
        self.assertFalse(parse_backup_name(job.name)["incremental"])

    def test_a_restore_stops_where_the_chain_is_broken(self):
        destination = self.ready()
        schedule = self.nightly(destination)
        first = self.scheduled(destination, schedule)
        second = self.scheduled(destination, schedule, change=0)
        os.unlink(self.root / "dest" / (first.name + ".json"))
        self.assertIn("missing or can't be read", self.backups.info(destination, second.name)["chainProblem"])
        with self.assertRaisesRegex(VmError, "missing or can't be read"):
            self.backups.restore(destination, second.name, "web-then", "default", "")

    def test_removing_a_schedule_removes_its_checkpoints(self):
        destination = self.ready()
        schedule = self.nightly(destination)
        self.scheduled(destination, schedule)
        self.assertEqual(len(self.libvirt.domains[WEB]["checkpoints"]), 1)
        self.backups.remove_schedule(schedule)
        self.assertEqual((self.libvirt.domains[WEB]["checkpoints"], self.backups.data["chains"]), ({}, {}))

    def test_a_destination_can_have_a_speed_limit(self):
        destination = self.ready()
        self.backups.save_destination({"id": destination, "kind": "local", "name": "NAS", "path": str(self.root / "dest"),
                                       "limitMbps": 80})
        self.assertEqual(self.backups.state()["destinations"][0]["limitMbps"], 80.0)
        for limit in (-1, 0.01, 200_000, "fast", True):
            with self.subTest(limit=limit), self.assertRaisesRegex(VmError, "speed limit"):
                self.backups.save_destination({"kind": "local", "name": "x", "path": str(self.root / "dest"),
                                               "limitMbps": limit})
        # Backups and restores both pass through the limit.
        throttled = []
        real = backups.Throttle

        def recording(stream, rate, **kwargs):
            throttled.append(rate)
            return real(stream, rate, **kwargs)
        with mock.patch.object(backups, "Throttle", recording):
            job = self.backup(destination)
            self.backups.restore(destination, job.name, "web-copy", "default", "")
            [restore] = self.drain()
        self.assertEqual(restore.state, "done", restore.error)
        self.assertEqual(throttled, [10_000_000, 10_000_000])  # 80 Mbit/s in bytes.

    def test_a_signed_webhook_has_a_secret_shown_once(self):
        hook = {"format": "json", "url": "https://hooks.example.com/kvm"}
        made = self.backups.save_alerts({"webhook": {**hook, "signed": True}})["signingSecret"]
        self.assertEqual(len(made), 64)
        self.assertTrue(self.backups.state()["alerts"]["webhook"]["signed"])
        self.assertNotIn(made, json.dumps(self.backups.state()))
        kept = self.backups.save_alerts({"webhook": {"format": "json", "url": "", "signed": True}})
        self.assertNotIn("signingSecret", kept)
        self.assertEqual(self.backups.data["alerts"]["webhook"]["secret"], made)
        again = self.backups.save_alerts({"webhook": {**hook, "signed": True, "newSecret": True}})["signingSecret"]
        self.assertNotEqual(again, made)
        self.backups.save_alerts({"webhook": hook})
        self.assertNotIn("secret", self.backups.data["alerts"]["webhook"])

    def test_alerts_keep_their_secrets_in_the_agent(self):
        self.backups.save_alerts({"webhook": {"format": "slack", "url": "https://hooks.slack.com/services/T0/B0/secret"},
                                  "email": {"host": "smtp.example.com", "user": "me@example.com", "password": "app-password",
                                            "sender": "kvm@example.com", "to": "a@example.com"}})
        shown = self.backups.state()["alerts"]
        self.assertEqual(shown["webhook"], {"format": "slack", "host": "hooks.slack.com", "signed": False})
        self.assertTrue(shown["email"]["passwordSet"])
        self.assertNotIn("secret", json.dumps(shown))
        self.assertNotIn("app-password", json.dumps(shown))
        # Saving again without the URL or password keeps them; leaving a channel out turns it off.
        self.backups.save_alerts({"webhook": {"format": "discord", "url": ""}, "email": None, "manual": True})
        self.assertEqual(self.backups.data["alerts"]["webhook"],
                         {"format": "discord", "url": "https://hooks.slack.com/services/T0/B0/secret"})
        self.assertIsNone(self.backups.data["alerts"]["email"])
        with self.assertRaisesRegex(VmError, "Use https://"):
            self.backups.save_alerts({"webhook": {"format": "json", "url": "http://example.com/hook"}})

    def test_failed_scheduled_backups_send_an_alert(self):
        sent = []

        class Recorder:
            def send(self, settings, event, retries=()):
                sent.append((settings, event))
                return {"webhook": None}
        self.backups.alerts = Recorder()
        destination = self.ready()
        schedule = self.backups.save_schedule({"name": "Nightly", "destination": destination, "all": True,
                                               "frequency": "daily", "time": "03:30", "keep": 7})["id"]
        self.backups.save_alerts({"webhook": {"format": "json", "url": "https://hooks.example.com/x"}})
        threads = []
        notify = self.backups.notify
        self.backups.notify = lambda job: threads.append(notify(job))

        def run(**extra):
            self.backups.enqueue(Job("backup", self.machines.find(WEB), self.backups.destination(destination), **extra),
                                 lambda job: self.backups.backup(job))
            [job] = self.drain()
            for thread in threads:
                if thread:
                    thread.join()
            return job

        self.assertEqual(run(schedule=schedule, keep=7).state, "done")
        self.assertEqual(sent, [])  # Successes only if asked.
        shutil.rmtree(self.root / "dest")  # The NAS went away.
        self.assertEqual(run().state, "failed")
        self.assertEqual(sent, [])  # Backups by hand only if asked.
        job = run(schedule=schedule, keep=7)
        [(settings, event)] = sent
        self.assertEqual((event["kind"], event["vm"], event["destination"], event["schedule"]), ("failed", "web", "NAS", "Nightly"))
        self.assertEqual(event["error"], job.error)
        self.assertEqual(self.backups.state()["alerts"]["last"]["results"], {"webhook": None})
        self.backups.save_alerts({"webhook": {"format": "json", "url": ""}, "manual": True})
        run()
        self.assertEqual(len(sent), 2)

    def test_backups_need_room_in_the_work_directory(self):
        destination = self.ready()
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=1000)):
            self.backups.run_now([WEB], destination)
            [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertIn("larger disk", job.error)

    @unittest.skipUnless(ZSTD, "needs zstd")
    def test_compressed_with_zstd_when_the_host_has_it(self):
        self.tools["zstd"] = ZSTD
        self.disk.write_bytes(bytes(2_000_000))
        destination = self.ready()
        job = self.backup(destination)
        self.assertLess((self.root / "dest" / job.name).stat().st_size, 100_000)
        self.backups.restore(destination, job.name, "web-copy", "default", "")
        [restore] = self.drain()
        self.assertEqual(restore.state, "done", restore.error)
        self.assertEqual((self.root / "images" / "web-copy-vda.qcow2").read_bytes(), bytes(2_000_000))


class ThrottleTests(unittest.TestCase):
    def test_reads_are_held_to_the_rate_on_average(self):
        now, slept = [0.0], []

        def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds
        throttle = backups.Throttle(io.BytesIO(b"x" * 1_000_000), 100_000, clock=lambda: now[0], sleep=sleep)
        total = 0
        while chunk := throttle.read(destinations.CHUNK):
            self.assertLessEqual(len(chunk), 16 * 1024)  # Small steps keep the pace even.
            total += len(chunk)
        self.assertEqual(total, 1_000_000)
        self.assertAlmostEqual(now[0], 10.0, delta=0.2)  # A megabyte at 100 kB/s.

    def test_time_spent_elsewhere_counts(self):
        now = [0.0]

        def read_slowly(size):
            now[0] += 1.0  # The source itself is slower than the limit.
            return b"x" * size
        source = mock.Mock(read=read_slowly)
        slept = []
        throttle = backups.Throttle(source, 1_000_000, clock=lambda: now[0], sleep=slept.append)
        throttle.read(100_000)
        self.assertEqual(slept, [])


class ApiTests(unittest.TestCase):
    """The UI passes backup requests to the agent, and secrets never come back."""

    def setUp(self):
        import grp
        import app
        from kvmedge import storage as storage_reader, vms
        from kvmedge.agent import Agent, AgentServer
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        root = Path(handle.name)
        self.libvirt = FakeLibvirt()
        machines = Machines(self.libvirt.run, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "agent.json", 60,
                           machines=machines, storage=Storage(self.libvirt.run, root / "ui" / "uploads", log=lambda _: None))
        self.agent.backups.log = lambda _: None
        agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "agent.sock")
        self.server.vms = vms.Reader(self.libvirt.read)
        self.server.storage = storage_reader.Reader(self.server.vms, self.libvirt.read)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        for close in (quiet.stop, self.agent.stop, agent_server.shutdown, agent_server.server_close,
                      self.server.shutdown, self.server.server_close):
            self.addCleanup(close)

    def call(self, method, path, body=None):
        from http.client import HTTPConnection
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
        connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        answer = response.read().decode()
        connection.close()
        return response.status, answer

    def test_settings_go_through_the_agent_without_their_secrets(self):
        status, answer = self.call("GET", "/api/backups")
        self.assertEqual(status, 200, answer)
        self.assertFalse(json.loads(answer)["backups"]["passphraseSet"])
        status, answer = self.call("POST", "/api/backups/passphrase", {"passphrase": PASSPHRASE})
        self.assertEqual(status, 200, answer)
        self.assertNotIn(PASSPHRASE, answer)
        status, answer = self.call("POST", "/api/backups/destinations", {"destination": {
            "kind": "s3", "name": "B2", "endpoint": "https://s3.us-west-004.backblazeb2.com", "region": "us-west-004",
            "bucket": "kvm-backups", "accessKey": "004keyid", "secretKey": "K004-very-secret"}})
        self.assertEqual(status, 200, answer)
        self.assertNotIn("K004-very-secret", answer)
        self.assertTrue(json.loads(answer)["backups"]["destinations"][0]["secretKeySet"])
        status, answer = self.call("POST", "/api/backups/destinations", {"destination": {"kind": "local", "name": "x",
                                                                                        "path": "/etc"}})
        self.assertEqual(status, 409)
        self.assertIn("system or KVM Edge", answer)
        status, answer = self.call("POST", "/api/backups/run", {"uuids": [WEB], "destination": "0" * 32})
        self.assertEqual(status, 409)
        self.assertIn("doesn't exist", answer)
        self.assertEqual(self.call("POST", "/api/backups/run", {"uuids": [WEB], "extra": 1})[0], 422)


class FakeS3(BaseHTTPRequestHandler):
    """Just enough of S3 for KVM Edge, checking each request's signature."""

    objects, uploads = {}, {}

    def log_message(self, *_):
        pass

    def check(self, body):
        url = f"http://{self.headers['Host']}{self.path}"
        signed = self.headers["Authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
        headers = {key: value for key, value in self.headers.items()
                   if key.lower() in signed and key.lower() not in ("host", "x-amz-date", "x-amz-content-sha256")}
        when = datetime.strptime(self.headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=__import__("datetime").timezone.utc)
        expected = destinations.signature_v4(self.command, url, headers, self.headers["x-amz-content-sha256"],
                                             "AKIAEXAMPLE", "secret-key-123", "us-east-1", when)
        if expected["Authorization"] != self.headers["Authorization"]:
            self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error>")
            return False
        import hashlib
        if body and hashlib.sha256(body).hexdigest() != self.headers["x-amz-content-sha256"]:
            self.reply(400, b"<Error><Code>BadDigest</Code><Message>digest</Message></Error>")
            return False
        return True

    def reply(self, code, body=b"", headers=None):
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def parts(self):
        from urllib.parse import parse_qs, urlsplit
        url = urlsplit(self.path)
        return url.path.split("/", 2)[2] if url.path.count("/") >= 2 else "", parse_qs(url.query, keep_blank_values=True)

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if not self.check(body):
            return
        key, query = self.parts()
        if "partNumber" in query:
            self.uploads[query["uploadId"][0]][int(query["partNumber"][0])] = body
            self.reply(200, headers={"ETag": f'"etag-{query["partNumber"][0]}"'})
        else:
            self.objects[key] = body
            self.reply(200)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if not self.check(body):
            return
        key, query = self.parts()
        if "uploads" in query:
            self.uploads["u1"] = {}
            self.reply(200, b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>")
        else:
            parts = self.uploads.pop(query["uploadId"][0])
            self.objects[key] = b"".join(parts[number] for number in sorted(parts))
            self.reply(200, b"<CompleteMultipartUploadResult/>")

    def do_GET(self):
        if not self.check(b""):
            return
        key, query = self.parts()
        if "list-type" in query:
            prefix = query.get("prefix", [""])[0]
            items = "".join(f"<Contents><Key>{name}</Key></Contents>" for name in sorted(self.objects) if name.startswith(prefix))
            self.reply(200, f"<ListBucketResult><IsTruncated>false</IsTruncated>{items}</ListBucketResult>".encode())
        elif key in self.objects:
            self.reply(200, self.objects[key])
        else:
            self.reply(404, b"<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>")

    def do_DELETE(self):
        if not self.check(b""):
            return
        key, query = self.parts()
        self.objects.pop(key, None)
        self.reply(204)


class S3Tests(unittest.TestCase):
    def setUp(self):
        FakeS3.objects, FakeS3.uploads = {}, {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeS3)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.s3 = S3(f"http://127.0.0.1:{self.server.server_port}", "us-east-1", "bucket", "kvm-edge", "AKIAEXAMPLE",
                     "secret-key-123")

    def test_large_files_go_up_in_parts(self):
        data = os.urandom(5 * 1024 * 1024 + 17)
        with mock.patch.object(destinations, "MIN_PART", 1024 * 1024):
            self.s3.put("web.kvmbackup", io.BytesIO(data))
        self.assertEqual(FakeS3.objects["kvm-edge/web.kvmbackup"], data)
        self.s3.put_bytes("web.kvmbackup.json", b"{}")
        self.assertEqual(self.s3.list(), ["web.kvmbackup", "web.kvmbackup.json"])
        stream = self.s3.get("web.kvmbackup")
        self.assertEqual(destinations.read_full(stream, 10 * 1024 * 1024), data)
        self.s3.delete("web.kvmbackup")
        self.assertEqual(self.s3.list(), ["web.kvmbackup.json"])

    def test_storage_errors_are_explained(self):
        wrong = S3(f"http://127.0.0.1:{self.server.server_port}", "us-east-1", "bucket", "", "AKIAEXAMPLE", "wrong-key-123")
        with self.assertRaisesRegex(DestinationError, "secret key is wrong"):
            wrong.list()
        with self.assertRaisesRegex(DestinationError, "missing"):
            self.s3.get("nothing.kvmbackup")

    def test_aws_uses_virtual_hosted_addresses(self):
        aws = S3("https://s3.eu-central-1.amazonaws.com", "eu-central-1", "my-bucket", "", "AKIAEXAMPLE", "secret-key-123")
        self.assertEqual(aws.url("a.kvmbackup"), "https://my-bucket.s3.eu-central-1.amazonaws.com/a.kvmbackup")
        self.assertEqual(self.s3.url("kvm-edge/a"), f"http://127.0.0.1:{self.server.server_port}/bucket/kvm-edge/a")


class FtpTests(unittest.TestCase):
    def test_uploads_go_to_a_part_file_then_are_renamed(self):
        files = {}
        fake = mock.Mock()
        fake.storbinary.side_effect = lambda command, stream, blocksize: files.__setitem__(
            command.split(" ", 1)[1], destinations.read_full(stream, 10 ** 7))
        fake.rename.side_effect = lambda old, new: files.__setitem__(new, files.pop(old))
        fake.delete.side_effect = lambda name: files.pop(name) if name in files else (_ for _ in ()).throw(
            __import__("ftplib").error_perm("550 no"))
        fake.nlst.side_effect = lambda: sorted(files)
        ftp = Ftp("ftp.example.com", None, "me", "pw", "kvm", factory=lambda: fake)
        ftp.put("web.kvmbackup", io.BytesIO(b"data"))
        self.assertEqual(files, {"web.kvmbackup": b"data"})
        fake.cwd.assert_called_with("kvm")
        self.assertEqual(ftp.list(), ["web.kvmbackup"])


if __name__ == "__main__":
    unittest.main()


class FakeDockerForStacks:
    """What a stack's or volume's backup asks Docker: containers, images' digests, and volumes in directories here."""

    def __init__(self, fail=False, root=None):
        self.fail, self.root = fail, root
        self.volumes = {}   # name -> labels
        self.users = {}     # volume -> [(container, running)]
        self.containers = [{"Id": "c" * 64, "Names": ["/shop-web-1"], "State": "exited", "Image": "nginx:1.27",
                            "ImageID": "sha256:abc", "Labels": {"com.docker.compose.project": "shop",
                                                               "com.docker.compose.service": "web"}}]
        self.actions, self.ran = [], []

    def add_volume(self, name, labels=None):
        (self.root / "volumes" / name / "_data").mkdir(parents=True)
        self.volumes[name] = labels or {}
        return self.root / "volumes" / name / "_data"

    def run_to_file(self, container, argv, target):
        self.ran.append((container, argv))
        if "fail" in self.containers[-1]["Names"][0]:
            return 1, "pg_dumpall: error: connection refused", 0
        target.write(b"-- PostgreSQL database cluster dump\n")
        return 0, "", 36

    def upload(self, path, source, size):
        self.loaded = (path, source.read(), size)
        return "Loaded image: nginx:1.27"

    def download(self, path, query, target):
        assert path == "/images/get" and "nginx:1.27" in query["names"], (path, query)
        target.write(b"docker save of nginx:1.27")
        return 25

    def request(self, method, path, query=None, body=None, **_):
        from kvmedge.docker import DockerError
        if self.fail:
            raise DockerError("Docker isn't running")
        filters = json.loads((query or {}).get("filters") or "{}")
        if path == "/containers/json" and "volume" in filters:
            states = {item["Names"][0].lstrip("/"): item["State"] for item in self.containers}
            return [{"Names": [f"/{name}"], "State": states.get(name, "running" if running else "exited")}
                    for name, running in self.users.get(filters["volume"][0], [])]
        if path == "/containers/json" and not filters:  # Everything, for the ports and projects in use.
            return [dict(item) for item in self.containers] + getattr(self, "others", [])
        if path == "/containers/json":
            [label] = filters["label"]
            project = label.removeprefix("com.docker.compose.project=")
            return [dict(item) for item in self.containers if item["State"] in filters.get("status", [item["State"]])
                    and item["Labels"].get("com.docker.compose.project") == project]
        if path.startswith("/containers/") and method == "POST":
            _, _, container, verb = path.split("/")
            self.actions.append((verb, container[:1]))
            if verb == "stop" and getattr(self, "refuse_stop", False):
                raise DockerError("cannot stop container: permission denied")
            for item in self.containers:
                if item["Id"] == container:
                    item["State"] = "running" if verb == "start" else "exited"
            return None
        if path == "/images/sha256:abc/json":
            return {"RepoDigests": ["nginx@sha256:0123"], "Size": 1000}
        if path == "/volumes" and method == "GET":
            wanted = dict(item.split("=", 1) for item in filters.get("label", []))
            return {"Volumes": [{"Name": name, "Driver": "local", "Labels": labels} for name, labels in self.volumes.items()
                                if all(labels.get(key) == value for key, value in wanted.items())]}
        if path == "/volumes/create":
            self.add_volume(body["Name"], body["Labels"])
            return {"Name": body["Name"]}
        if path.startswith("/volumes/") and method == "DELETE":
            name = path.split("/")[2]
            shutil.rmtree(self.root / "volumes" / name)
            del self.volumes[name]
            return None
        if path.startswith("/volumes/"):
            name = path.split("/")[2]
            if name not in self.volumes:
                raise DockerError(f"get {name}: no such volume")
            return {"Name": name, "Driver": "local", "Labels": self.volumes[name], "Options": None,
                    "Mountpoint": str(self.root / "volumes" / name / "_data")}
        raise AssertionError(path)


@unittest.skipUnless(OPENSSL, "needs openssl")
class StackBackupTests(unittest.TestCase):
    setUp, make, drain, ready = BackupTests.setUp, BackupTests.make, BackupTests.drain, BackupTests.ready

    def stack(self, docker=None):
        from kvmedge.stacks import Stacks
        from tests.test_stacks import FAKE_DOCKER, GOOD
        fake = self.root / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        stacks = Stacks(self.root / "stacks", log=lambda _: None, docker=str(fake))
        stacks.save("shop", GOOD, "TOKEN=sekrit-value", True)
        settings = stacks.settings("shop")
        settings["source"] = {"url": "https://git.example.test/shop.git", "ref": "main", "commit": "a" * 40,
                              "token": "sealed-token-text"}
        stacks.write_settings("shop", settings)
        self.engine = docker or FakeDockerForStacks(root=self.root)
        self.backups.stacks, self.backups.docker = (lambda: stacks), (lambda: self.engine)
        # A restore that starts the stack runs Compose on a thread of its own: it finishes before the
        # temporary directory goes (cleanups run last-added first).
        self.addCleanup(self.settle, stacks)
        return stacks

    def settle(self, stacks):
        deadline = time.monotonic() + 10
        while any(job.state in ("queued", "running") for job in stacks.jobs) and time.monotonic() < deadline:
            time.sleep(0.02)

    def opened(self, name):
        """The members of a backup, decrypted as anyone with the passphrase could."""
        import subprocess
        done = subprocess.run([OPENSSL, "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "1000", "-md", "sha256",
                               "-pass", f"pass:{PASSPHRASE}", "-in", str(self.root / "dest" / name)], capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
            return {member.name: tar.extractfile(member).read().decode() for member in tar.getmembers() if member.isreg()}

    def test_a_stack_is_backed_up_with_its_files_and_the_images_it_runs(self):
        destination = self.ready()
        self.stack()
        self.assertEqual(self.backups.state()["stacks"], ["shop"])
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual((job.state, job.error, job.describe()["workload"]), ("done", None, "stack"))
        self.assertRegex(job.name, r"^shop\.stack\.[0-9]{8}T[0-9]{6}Z\.manual\.kvmbackup$")
        data = (self.root / "dest" / job.name).read_bytes()
        self.assertTrue(data.startswith(b"Salted__"))
        self.assertNotIn(b"sekrit-value", data)
        members = self.opened(job.name)
        self.assertEqual(sorted(members), ["files/.env", "files/compose.yaml", "files/settings.json", "history/revisions.json",
                                           "manifest.json"])
        [revision] = json.loads(members["history/revisions.json"])
        self.assertEqual((revision["id"], revision["envKeys"]), (1, ["TOKEN"]))
        self.assertNotIn("sekrit-value", members["history/revisions.json"])  # Old .env values stay sealed here.
        self.assertEqual(members["files/.env"], "TOKEN=sekrit-value\n")
        self.assertNotIn("sealed-token-text", members["files/settings.json"])  # Only this host could unseal it.
        manifest = json.loads(members["manifest.json"])
        self.assertEqual((manifest["format"], manifest["type"], manifest["version"], manifest["consistency"]),
                         ("kvm-edge-stack-backup/1", "stack", 1, "configuration"))
        self.assertEqual(manifest["images"], [{"service": "web", "image": "nginx:1.27", "imageId": "sha256:abc",
                                               "digests": ["nginx@sha256:0123"]}])
        self.assertEqual(manifest["source"]["commit"], "a" * 40)
        # In the catalog beside VMs' backups, with what it holds.
        vm = self.backup(destination)
        listing = self.backups.list(destination)["backups"]
        self.assertEqual(sorted((item["workload"], item["stack"] if item["workload"] == "stack" else item["vm"])
                                for item in listing), [("stack", "shop"), ("vm", "web")])
        info = self.backups.info(destination, job.name)
        self.assertTrue(info["passphraseMatches"])
        self.assertEqual((info["backup"]["workload"], info["backup"]["stack"], info["backup"]["files"]),
                         ("stack", {"name": "shop"}, [".env", "compose.yaml", "settings.json"]))
        self.assertEqual(info["chain"], [])
        self.assertEqual([item["workload"] for item in self.backups.state()["history"]], ["vm", "stack"])  # Newest first.
        with self.assertRaisesRegex(VmError, "This backup isn't a VM's"):
            self.backups.restore(destination, job.name, "x", "default", "")
        self.backups.delete(destination, job.name)
        self.assertEqual(sorted(os.listdir(self.root / "dest")), [vm.name, vm.name + ".json"])

    def backup(self, destination):
        self.backups.run_now([WEB], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        return job

    def test_without_docker_the_files_are_still_backed_up(self):
        destination = self.ready()
        self.stack(FakeDockerForStacks(fail=True, root=self.root))
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        self.assertEqual(job.notes, ["Docker didn't answer (Docker isn't running), so the images it runs aren't recorded.",
                                     "Docker didn't answer (Docker isn't running), so the stack's volumes aren't in the backup."])
        self.assertEqual(json.loads(self.opened(job.name)["manifest.json"])["images"], [])

    def test_schedules_back_up_stacks_keep_their_last_and_alert(self):
        destination = self.ready()
        stacks = self.stack()
        stacks.save("blog", "services:\n  web:\n    image: nginx:1.27\n", "", True)
        noon = datetime(2026, 12, 21, 12, 0).timestamp()
        self.backups.clock = lambda: noon
        schedule = self.backups.save_schedule({"name": "Nightly", "destination": destination, "all": False, "vms": [],
                                               "allStacks": False, "stacks": ["shop"], "frequency": "daily",
                                               "time": "03:30", "keep": 2})["id"]
        self.assertEqual(self.backups.data["schedules"][schedule]["stacks"], ["shop"])
        clock = iter(datetime(2026, 12, 22, 3, 31).timestamp() + minute * 60 for minute in range(100))
        self.backups.clock = lambda: next(clock)
        self.backups.due()
        self.assertEqual([(job.workload, job.vm["name"]) for job in self.backups.queue], [("stack", "shop")])
        made = self.drain()
        for _ in range(2):
            self.backups.enqueue_stack("shop", self.backups.destination(destination), schedule=schedule, keep=2)
            made += self.drain()
        names = sorted(name for name in os.listdir(self.root / "dest") if name.endswith(".kvmbackup"))
        self.assertEqual(names, sorted(job.name for job in made[1:]))
        self.assertIn(f"Deleted the older backup {made[0].name}.", made[2].notes)
        # All stacks, including ones added later.
        self.backups.save_schedule({"id": schedule, "name": "Nightly", "destination": destination, "all": False,
                                    "allStacks": True, "frequency": "daily", "time": "03:30", "keep": 2})
        self.backups.clock = lambda: datetime(2026, 12, 23, 3, 31).timestamp()
        self.backups.due()
        self.assertEqual(sorted(job.vm["name"] for job in self.backups.queue), ["blog", "shop"])
        self.backups.queue.clear()
        # A failed one alerts, naming the stack.
        sent = []

        class Recorder:
            def send(self, settings, event, retries=()):
                sent.append(event)
                return {"webhook": None}
        self.backups.alerts = Recorder()
        self.backups.save_alerts({"webhook": {"format": "json", "url": "https://hooks.example.com/x"}})
        shutil.rmtree(self.root / "dest")
        self.backups.enqueue_stack("shop", self.backups.destination(destination), schedule=schedule, keep=2)
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.backups.notify(job).join()
        self.assertEqual((sent[-1]["kind"], sent[-1]["vm"]), ("failed", "stack shop"))

    def test_what_can_be_backed_up_is_checked(self):
        destination = self.ready()
        stacks = self.stack()
        with self.assertRaisesRegex(VmError, "no stack named nope"):
            self.backups.run_stacks(["nope"], destination)
        with self.assertRaisesRegex(VmError, "Choose the stacks"):
            self.backups.run_stacks([], destination)
        with self.assertRaisesRegex(VmError, "stacks to back up by their names"):
            self.backups.save_schedule({"name": "x", "destination": destination, "stacks": ["../etc"], "frequency": "daily",
                                        "time": "03:30", "keep": 2})
        # A stack busy with a job of its own isn't backed up meanwhile.
        from kvmedge.tasks import EXCLUSIVE, Task
        self.backups.tasks.add(Task("Updating stack shop", {"stack:shop": EXCLUSIVE}, {"type": "stack", "id": "shop"}))
        with self.assertRaisesRegex(VmError, "Stack shop is busy"):
            self.backups.run_stacks(["shop"], destination)
        self.assertTrue(stacks.names())

    # ---------- volumes

    def fill(self, root):
        (root / "pgdata").mkdir(mode=0o700)
        (root / "pgdata" / "PG_VERSION").write_text("16\n")
        (root / "pgdata" / "base.bin").write_bytes(os.urandom(200_000))
        os.chmod(root / "pgdata" / "PG_VERSION", 0o600)
        (root / "current").symlink_to("pgdata/PG_VERSION")
        (root / "outside").symlink_to("/etc/passwd")  # Data, never followed.
        os.mkfifo(root / "pipe")

    def restored(self, destination, name, volume, new_name="restored", passphrase=""):
        self.backups.restore_volume(destination, name, volume, new_name, passphrase)
        [job] = self.drain()
        return job

    def test_a_volume_is_backed_up_and_restored_as_a_new_one_with_its_modes_and_links(self):
        destination = self.ready()
        self.stack()
        root = self.engine.add_volume("pgdata")
        self.fill(root)
        self.engine.users["pgdata"] = [("db", True), ("old", False)]
        self.backups.run_volumes(["pgdata"], destination)
        [job] = self.drain()
        self.assertEqual((job.state, job.error, job.describe()["workload"]), ("done", None, "volume"))
        self.assertRegex(job.name, r"^pgdata\.volume\.[0-9]{8}T[0-9]{6}Z\.manual\.kvmbackup$")
        self.assertIn("db kept running while volume pgdata was copied", " ".join(job.notes))
        self.assertIn("pipe", " ".join(job.notes))  # Left out, and said so.
        info = self.backups.info(destination, job.name)["backup"]
        [record] = info["volumes"]
        self.assertEqual((info["workload"], info["consistency"], record["files"], record["usedBy"], record["runningDuringCopy"]),
                         ("volume", "live", 2, ["db", "old"], ["db"]))
        self.assertEqual([item["workload"] for item in self.backups.list(destination)["backups"]], ["volume"])
        restore = self.restored(destination, job.name, "pgdata")
        self.assertEqual((restore.state, restore.error), ("done", None))
        self.assertIn("Restored 6 files, directories and links into the new volume restored.", " ".join(restore.notes))
        new = self.root / "volumes" / "restored" / "_data"
        self.assertEqual((new / "pgdata" / "base.bin").read_bytes(), (root / "pgdata" / "base.bin").read_bytes())
        self.assertEqual(oct(os.stat(new / "pgdata").st_mode & 0o777), "0o700")
        self.assertEqual(oct(os.stat(new / "pgdata" / "PG_VERSION").st_mode & 0o777), "0o600")
        self.assertEqual((os.readlink(new / "current"), os.readlink(new / "outside")), ("pgdata/PG_VERSION", "/etc/passwd"))
        self.assertFalse((new / "pipe").exists())
        self.assertEqual(self.engine.volumes["restored"]["kvm-edge.restored-from"], job.name)
        with self.assertRaisesRegex(VmError, "already a volume named restored"):
            self.backups.restore_volume(destination, job.name, "pgdata", "restored", "")
        with self.assertRaisesRegex(VmError, "holds no volume named other"):
            self.backups.restore_volume(destination, job.name, "other", "x", "")
        with self.assertRaisesRegex(VmError, "isn't the passphrase"):
            self.backups.restore_volume(destination, job.name, "pgdata", "x", "a wrong passphrase here")

    def test_a_stacks_backup_holds_its_volumes_and_one_can_be_restored(self):
        destination = self.ready()
        self.stack()
        root = self.engine.add_volume("shop_data", {"com.docker.compose.project": "shop"})
        (root / "orders.db").write_bytes(b"orders")
        self.engine.add_volume("unrelated")
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        info = self.backups.info(destination, job.name)["backup"]
        self.assertEqual([(item["name"], item["files"], item["consistency"]) for item in info["volumes"]],
                         [("shop_data", 1, "stopped")])
        self.assertEqual(info["consistency"], "stopped")
        restore = self.restored(destination, job.name, "shop_data", "shop_data_copy")
        self.assertEqual((restore.state, restore.error), ("done", None))
        self.assertEqual((self.root / "volumes" / "shop_data_copy" / "_data" / "orders.db").read_bytes(), b"orders")

    def test_a_damaged_backup_leaves_no_volume_behind(self):
        destination = self.ready()
        self.stack()
        root = self.engine.add_volume("pgdata")
        (root / "data.bin").write_bytes(os.urandom(300_000))
        self.backups.run_volumes(["pgdata"], destination)
        [job] = self.drain()
        path = self.root / "dest" / job.name
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 0xFF
        path.write_bytes(bytes(data))
        restore = self.restored(destination, job.name, "pgdata")
        self.assertEqual(restore.state, "failed")
        self.assertIn("The new volume restored was deleted, so nothing changed.", restore.notes)
        self.assertNotIn("restored", self.engine.volumes)
        # A truncated one too.
        path.write_bytes(bytes(data[:len(data) // 3]))
        restore = self.restored(destination, job.name, "pgdata")
        self.assertEqual(restore.state, "failed")
        self.assertNotIn("restored", self.engine.volumes)

    def test_an_archive_that_reaches_outside_the_volume_is_refused(self):
        from kvmedge import volumedata
        evil = self.root / "evil"
        evil.mkdir()
        for members in ([("volumes/v/data", tarfile.DIRTYPE, ""), ("volumes/v/data/up", tarfile.SYMTYPE, str(self.root)),
                         ("volumes/v/data/up/planted", tarfile.REGTYPE, "")],
                        [("volumes/v/data", tarfile.DIRTYPE, ""), ("volumes/v/data/../planted", tarfile.REGTYPE, "")],
                        [("volumes/v/data", tarfile.DIRTYPE, ""), ("volumes/v/data/dev", tarfile.CHRTYPE, "")]):
            target = self.root / "target"
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir()
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as tar:
                for name, kind, link in members:
                    item = tarfile.TarInfo(name)
                    item.type, item.linkname = kind, link
                    item.size, item.mode = (1 if kind == tarfile.REGTYPE else 0), 0o755
                    tar.addfile(item, io.BytesIO(b"x") if kind == tarfile.REGTYPE else None)
            buffer.seek(0)
            extractor = volumedata.Extractor("volumes/v", str(target), as_root=False)
            with self.subTest(members[-1][0]), self.assertRaises(volumedata.DataError):
                with tarfile.open(fileobj=buffer, mode="r|") as tar:
                    for member in tar:
                        extractor.add(tar, member)
            extractor.close()
            self.assertFalse((self.root / "planted").exists())

    def test_volumes_that_arent_plain_local_ones_are_refused(self):
        destination = self.ready()
        self.stack()
        with self.assertRaisesRegex(VmError, "no such volume"):
            self.backups.run_volumes(["missing"], destination)
        with self.assertRaisesRegex(VmError, "Choose the volumes"):
            self.backups.run_volumes(["../x"], destination)
        self.engine.add_volume("nfs")
        request = self.engine.request
        self.engine.request = lambda method, path, *rest, **options: (
            {**request(method, path, *rest, **options), "Options": {"type": "nfs"}} if path == "/volumes/nfs"
            else request(method, path, *rest, **options))
        with self.assertRaisesRegex(VmError, "isn't a plain local volume"):
            self.backups.run_volumes(["nfs"], destination)

    def test_a_volume_restore_the_agent_stopped_during_leaves_no_volume(self):
        self.ready()
        self.stack()
        self.engine.add_volume("half")
        note = self.backups.recover({"id": "j1", "kind": "restore", "state": "running",
                                     "resource": {"type": "volume", "id": "half", "name": "half"},
                                     "recovery": {"vm": "half", "destination": "NAS", "workload": "volume",
                                                  "createdVolume": "half"}})
        self.assertIn("The volume half it had begun restoring into was deleted.", note)
        self.assertNotIn("half", self.engine.volumes)
        self.assertEqual(self.backups.state()["history"][0]["workload"], "volume")

    # ---------- bind mounts and images (18c)

    def test_chosen_bind_mounts_and_the_images_go_in_a_stacks_backup(self):
        from kvmedge import stacks as stacks_module
        from kvmedge.docker import DockerError
        patch = mock.patch.object(stacks_module, "SYSTEM_TREES", backups.SYSTEM_TREES)  # Without /tmp, as above.
        patch.start()
        self.addCleanup(patch.stop)
        destination = self.ready()
        stacks = self.stack()
        site = self.root / "site"
        (site / "html").mkdir(parents=True)
        (site / "html" / "index.html").write_text("<h1>shop</h1>")
        own = self.root / "stacks" / "shop" / "nginx.conf"
        own.write_text("worker_processes 1;\n")
        config = {"services": {"web": {"image": "nginx:1.27", "volumes": [
            {"type": "bind", "source": str(site), "target": "/usr/share/nginx/html"},
            {"type": "bind", "source": str(own), "target": "/etc/nginx/nginx.conf"},
            {"type": "bind", "source": "/etc/ssl", "target": "/ssl"},
            {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]}}}
        from tests.test_stacks import compose_with
        stacks.save("shop", compose_with(config["services"]), "TOKEN=sekrit-value", False)
        binds = {item["source"]: item["problem"] for item in stacks.inspect("shop")["binds"]}
        self.assertEqual(binds, {str(site): None, str(own): None, "/etc/ssl": "it's in a system directory",
                                 "/var/run/docker.sock": "a socket isn't data"})
        for chosen, message in [(["/etc/ssl"], "it's in a system directory"), (["/srv/other"], "isn't a bind mount of shop")]:
            with self.subTest(message), self.assertRaisesRegex(DockerError, message):
                stacks.set_backup_settings("shop", chosen, False)
        answer = stacks.set_backup_settings("shop", [str(site), str(own)], True)
        self.assertEqual(answer["message"], "shop's backups will hold its files, named volumes, 2 bind mounts and its images.")
        # Saving the stack again keeps what its backups hold.
        stacks.save("shop", compose_with(config["services"]) + "# again\n", "TOKEN=sekrit-value", False)
        self.assertEqual(stacks.backup_settings("shop"), {"binds": sorted([str(site), str(own)]), "images": True,
                                                          "stop": False, "dumps": []})
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        members = self.opened(job.name)
        self.assertEqual(members["images/images.tar"], "docker save of nginx:1.27")
        self.assertEqual(members[f"binds/{sorted([str(site), str(own)]).index(str(site))}/data/html/index.html"], "<h1>shop</h1>")
        self.assertEqual(members[f"binds/{sorted([str(site), str(own)]).index(str(own))}/data"], "worker_processes 1;\n")
        info = self.backups.info(destination, job.name)["backup"]
        self.assertEqual([(item["source"], item["files"]) for item in info["binds"]], [(str(site), 1), (str(own), 1)]
                         if str(site) < str(own) else [(str(own), 1), (str(site), 1)])
        self.assertEqual(info["imageArchive"], {"images": ["nginx:1.27"], "bytes": 25})
        self.assertEqual(info["revisions"], 3)  # The first save, this test's, and the one again.
        self.assertFalse(any((self.root / "agent" / "backup-work").iterdir()))  # The saved images are gone.
        # A chosen bind mount that's no longer one is left out, with a note.
        stacks.save("shop", compose_with({"web": {"image": "nginx:1.27"}}), "TOKEN=sekrit-value", False)
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        self.assertIn(f"{site} isn't in the backup: it isn't one of its bind mounts any more.", job.notes)

    # ---------- consistency (18d)

    def running_db(self, stacks, name="/shop-db-1"):
        from tests.test_stacks import compose_with
        stacks.save("shop", compose_with({"web": {"image": "nginx:1.27", "depends_on": {"db": {"condition": "service_started"}}},
                                          "db": {"image": "postgres:16-alpine"}}), "TOKEN=sekrit-value", False)
        self.engine.containers[0]["State"] = "running"
        self.engine.containers.append({"Id": "d" * 64, "Names": [name], "State": "running", "Image": "postgres:16-alpine",
                                       "ImageID": "sha256:abc", "Labels": {"com.docker.compose.project": "shop",
                                                                          "com.docker.compose.service": "db"}})
        root = self.engine.add_volume("shop_pgdata", {"com.docker.compose.project": "shop"})
        (root / "PG_VERSION").write_text("16\n")
        self.engine.users["shop_pgdata"] = [("shop-db-1", True)]

    def test_dumps_and_stopping_make_a_consistent_copy_and_the_stack_starts_again(self):
        from kvmedge.docker import DockerError
        destination = self.ready()
        stacks = self.stack()
        self.running_db(stacks)
        self.assertEqual(stacks.inspect("shop")["dumpable"], [{"service": "db", "profile": "postgres"}])
        with self.assertRaisesRegex(DockerError, "Choose how to dump db"):
            stacks.set_backup_settings("shop", [], False, True, [{"service": "db", "profile": "oracle"}])
        with self.assertRaisesRegex(DockerError, "no service cache"):
            stacks.set_backup_settings("shop", [], False, True, [{"service": "cache", "profile": "redis"}])
        answer = stacks.set_backup_settings("shop", [], False, True, [{"service": "db", "profile": "postgres"}])
        self.assertEqual(answer["message"], "shop's backups will hold its files, named volumes, dumps of db. It's stopped "
                                            "while its data is copied, and started again.")
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        # Dumped while it ran; then stopped (the app first, the database last), copied, and started in the other order.
        [(container, argv)] = self.engine.ran
        self.assertEqual((container, argv[:2]), ("d" * 64, ["sh", "-c"]))
        self.assertIn("pg_dumpall", argv[2])
        self.assertEqual(self.engine.actions, [("stop", "c"), ("stop", "d"), ("start", "d"), ("start", "c")])
        self.assertEqual([item["State"] for item in self.engine.containers], ["running", "running"])
        members = self.opened(job.name)
        self.assertEqual(members["dumps/db.sql"], "-- PostgreSQL database cluster dump\n")
        info = self.backups.info(destination, job.name)["backup"]
        self.assertEqual((info["consistency"], info["stoppedDuringCopy"], [item["consistency"] for item in info["volumes"]]),
                         ("stopped", True, ["stopped"]))
        self.assertEqual([(item["service"], item["profile"], item["member"]) for item in info["dumps"]],
                         [("db", "postgres", "dumps/db.sql")])
        self.assertIn("shop-db-1, shop-web-1 were stopped while the data was copied, and started again.", job.notes)

    def test_a_failed_dump_backs_up_nothing_and_a_failure_while_stopped_still_starts_it_again(self):
        destination = self.ready()
        stacks = self.stack()
        self.running_db(stacks, name="/shop-db-fail")
        stacks.set_backup_settings("shop", [], False, False, [{"service": "db", "profile": "postgres"}])
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertIn("Dumping db's database failed (exit 1): pg_dumpall: error: connection refused", job.error)
        self.assertEqual([name for name in os.listdir(self.root / "dest")], [])
        # Stopped, then the destination fails: started again all the same.
        stacks.set_backup_settings("shop", [], False, True, [])
        shutil.rmtree(self.root / "dest")
        self.backups.run_stacks(["shop"], self.backups.data["destinations"][destination]["id"])
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertEqual([item["State"] for item in self.engine.containers], ["running", "running"])
        self.assertEqual(self.engine.actions[-2:], [("start", "d"), ("start", "c")])
        # A container that won't stop: what was stopped is started again, and nothing is backed up.
        (self.root / "dest").mkdir()
        self.engine.actions.clear()
        self.engine.refuse_stop = True
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertIn("Couldn't stop shop-web-1", job.error)
        self.assertEqual([item["State"] for item in self.engine.containers], ["running", "running"])

    def test_containers_a_backup_stopped_start_again_after_a_restart(self):
        self.ready()
        self.stack()
        self.engine.containers[0]["State"] = "exited"
        note = self.backups.recover({"id": "j2", "kind": "backup", "state": "running",
                                     "resource": {"type": "stack", "id": "shop", "name": "shop"},
                                     "recovery": {"vm": "shop", "destination": "NAS", "workload": "stack",
                                                  "stopped": ["c" * 64]}})
        self.assertIn("The stack's containers it had stopped were started again.", note)
        self.assertEqual(self.engine.containers[0]["State"], "running")

    def test_images_are_matched_to_dump_profiles(self):
        from kvmedge import dumps
        for image, profile in [("postgres:16", "postgres"), ("docker.io/library/postgres:16-alpine@sha256:abc", "postgres"),
                               ("postgis/postgis:16-3.4", "postgres"), ("mariadb:11", "mysql"), ("mysql", "mysql"),
                               ("mongo:7", "mongodb"), ("redis:7-alpine", "redis"), ("valkey/valkey:8", "redis"),
                               ("nginx:1.27", None), ("my-postgres-exporter", None), (None, None)]:
            with self.subTest(image):
                self.assertEqual(dumps.suggest(image), profile)

    # ---------- verifying, and restoring a stack as a new one (18e)

    def full_stack(self):
        """shop with a volume, a bind in its directory and one outside, a database dump and its images."""
        from kvmedge import stacks as stacks_module
        patch = mock.patch.object(stacks_module, "SYSTEM_TREES", backups.SYSTEM_TREES)
        patch.start()
        self.addCleanup(patch.stop)
        destination = self.ready()
        stacks = self.stack()
        self.running_db(stacks)
        site = self.root / "site"
        site.mkdir()
        (site / "index.html").write_text("<h1>shop</h1>")
        conf = self.root / "stacks" / "shop" / "nginx.conf"
        conf.write_text("worker_processes 1;\n")
        self.engine.volumes["shop_pgdata"]["com.docker.compose.volume"] = "pgdata"
        from tests.test_stacks import compose_with
        stacks.save("shop", compose_with({
            "web": {"image": "nginx:1.27", "ports": [{"target": 80, "published": "8080", "host_ip": "127.0.0.1",
                                                      "protocol": "tcp"}],
                    "volumes": [{"type": "bind", "source": str(conf), "target": "/etc/nginx/nginx.conf"},
                                {"type": "bind", "source": str(site), "target": "/usr/share/nginx/html"}]},
            "db": {"image": "postgres:16-alpine"}}), "TOKEN=sekrit-value", False)
        stacks.set_backup_settings("shop", [str(conf), str(site)], True, False, [{"service": "db", "profile": "postgres"}])
        self.backups.run_stacks(["shop"], destination)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        return destination, stacks, job.name, conf, site

    def test_any_backup_can_be_verified_without_writing_anything(self):
        destination, stacks, name, _, _ = self.full_stack()
        self.backups.verify(destination, name)
        [job] = self.drain()
        self.assertEqual((job.state, job.error, job.describe()["kind"]), ("done", None, "verify"))
        self.assertIn("It's whole: its HMAC matches", " ".join(job.notes))
        self.assertIn("shop_pgdata: 2 entries", " ".join(job.notes))
        vm = self.backup(destination)
        self.backups.verify(destination, vm.name)
        [job] = self.drain()
        self.assertEqual(job.state, "done", job.error)
        # Damaged: refused.
        path = self.root / "dest" / name
        data = bytearray(path.read_bytes())
        data[-100] ^= 0xFF
        path.write_bytes(bytes(data))
        self.backups.verify(destination, name)
        [job] = self.drain()
        self.assertEqual(job.state, "failed")

    def test_a_stack_is_restored_as_a_new_one_beside_it(self):
        destination, stacks, name, conf, site = self.full_stack()
        self.engine.others = [{"Names": ["/elsewhere"], "State": "running", "Labels": {},
                               "Ports": [{"PublicPort": 8080, "PrivatePort": 80, "Type": "tcp"}]}]
        seen = self.backups.restore_stack_preview(destination, name, "shop-copy")
        plan = seen["plan"]
        self.assertEqual([(item["name"], item["target"]) for item in plan["volumes"]], [("shop_pgdata", "shop-copy_pgdata")])
        targets = {item["source"]: (item["target"], item["followsTheStack"]) for item in plan["binds"]}
        new = self.root / "stacks" / "shop-copy"
        self.assertEqual(targets[str(conf)], (str(new / "nginx.conf"), True))
        self.assertEqual(targets[str(site)][1], False)
        self.assertTrue(targets[str(site)][0].startswith(str(new / "restored-binds")))
        self.assertEqual([(item["key"], item["published"], item["inUse"]) for item in seen["ports"]],
                         [("web:80/tcp", "8080", True)])
        self.assertFalse(new.exists())  # A preview changes nothing.
        with self.assertRaisesRegex(VmError, "already a stack or Compose project named shop"):
            self.backups.restore_stack_preview(destination, name, "shop")
        with self.assertRaisesRegex(VmError, "from 1 to 65535"):
            self.backups.restore_stack(destination, name, "shop-copy", "", {"web:80/tcp": "99999"})
        self.backups.restore_stack(destination, name, "shop-copy", "", {"web:80/tcp": "18080"}, [], True)
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        self.assertEqual((new / "compose.yaml").read_text(), (self.root / "stacks" / "shop" / "compose.yaml").read_text())
        self.assertEqual((new / ".env").read_text(), "TOKEN=sekrit-value\n")
        self.assertIn('ports: !override\n      - "127.0.0.1:18080:80/tcp"', (new / "compose.override.yaml").read_text())
        self.assertEqual((self.root / "volumes" / "shop-copy_pgdata" / "_data" / "PG_VERSION").read_text(), "16\n")
        self.assertEqual(self.engine.volumes["shop-copy_pgdata"]["com.docker.compose.project"], "shop-copy")
        self.assertEqual((new / "nginx.conf").read_text(), "worker_processes 1;\n")
        self.assertEqual((Path(targets[str(site)][0]) / "index.html").read_text(), "<h1>shop</h1>")
        self.assertEqual((site / "index.html").read_text(), "<h1>shop</h1>")  # The original is untouched.
        self.assertEqual((new / "dumps" / "db.sql").read_text(), "-- PostgreSQL database cluster dump\n")
        self.assertEqual(self.engine.loaded[0], "/images/load")
        self.assertEqual(stacks.stack_history("shop-copy")["revisions"][0]["reason"], f"Restored from {name}")
        notes = " ".join(job.notes)
        self.assertIn("Restored shop as the new stack shop-copy, with volumes shop-copy_pgdata.", notes)
        self.assertIn(f"{site}'s data is in", notes)
        self.assertIn("Starting it.", notes)
        with self.assertRaisesRegex(VmError, "already a volume named shop-copy_pgdata|already a stack"):
            self.backups.restore_stack(destination, name, "shop-copy", "", {}, [], False)

    def test_a_damaged_stack_backup_restores_nothing(self):
        destination, stacks, name, _, _ = self.full_stack()
        path = self.root / "dest" / name
        data = bytearray(path.read_bytes())
        data[len(data) - 200] ^= 0xFF
        path.write_bytes(bytes(data))
        before = set(self.engine.volumes)
        self.backups.restore_stack(destination, name, "shop-copy", "", {}, [], False)
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertFalse((self.root / "stacks" / "shop-copy").exists())
        self.assertEqual(set(self.engine.volumes), before)

    def test_a_stack_restore_the_agent_stopped_during_is_undone(self):
        self.ready()
        stacks = self.stack()
        stacks.save("half", "services:\n  web:\n    image: nginx:1.27\n", "", True)
        self.engine.add_volume("half_data")
        note = self.backups.recover({"id": "j3", "kind": "restore", "state": "running",
                                     "resource": {"type": "stack", "id": "half", "name": "half"},
                                     "recovery": {"vm": "half", "destination": "NAS", "workload": "stack",
                                                  "createdStack": "half", "createdVolumes": ["half_data"]}})
        self.assertIn("The stack half it had begun restoring, and its volumes, were deleted.", note)
        self.assertFalse((self.root / "stacks" / "half").exists())
        self.assertNotIn("half_data", self.engine.volumes)

    def test_a_verify_the_agent_stopped_during_isnt_a_failed_backup(self):
        self.ready()
        with mock.patch.object(self.backups, "notify") as notify:
            self.backups.recover({"id": "j4", "kind": "verify", "state": "running",
                                  "resource": {"type": "backup", "id": "web.x.kvmbackup", "name": "web.x.kvmbackup"},
                                  "recovery": {"destination": "NAS"}})
        notify.assert_not_called()
        self.assertEqual(self.backups.state()["history"][0]["kind"], "verify")

    # ---------- replacing a stack with its backup, and rehearsals (18f)

    def changed_since(self, stacks, conf, site):
        """shop, changed since its backup: its .env, its volume's files, and both bind mounts' data."""
        current = stacks.get("shop")
        stacks.save("shop", current["compose"], "TOKEN=changed", False)
        data = self.root / "volumes" / "shop_pgdata" / "_data"
        (data / "PG_VERSION").write_text("17\n")
        (data / "postmaster.pid").write_text("42\n")
        conf.write_text("worker_processes 8;\n")
        (site / "index.html").write_text("<h1>changed</h1>")
        (site / "new.html").write_text("new")
        return data

    def test_a_stack_is_replaced_with_its_backup_in_place(self):
        destination, stacks, name, conf, site = self.full_stack()
        data = self.changed_since(stacks, conf, site)
        seen = self.backups.replace_stack_preview(destination, name)
        self.assertEqual([(item["target"], item["replaces"]) for item in seen["plan"]["volumes"]], [("shop_pgdata", True)])
        self.assertEqual(sorted((item["target"], item["inPlace"]) for item in seen["plan"]["binds"]),
                         sorted([(str(conf), True), (str(site), True)]))
        self.assertEqual(sorted(seen["running"]), ["shop-db-1", "shop-web-1"])
        with self.assertRaisesRegex(VmError, "Type the stack's name, shop, to confirm"):
            self.backups.replace_stack(destination, name, "", "shop-typo")
        self.backups.replace_stack(destination, name, "", "shop")
        [job] = self.drain()
        self.assertEqual((job.state, job.error), ("done", None))
        self.assertEqual((data / "PG_VERSION").read_text(), "16\n")
        self.assertFalse((data / "postmaster.pid").exists())
        self.assertEqual(conf.read_text(), "worker_processes 1;\n")
        self.assertEqual((site / "index.html").read_text(), "<h1>shop</h1>")
        self.assertFalse((site / "new.html").exists())
        self.assertEqual((self.root / "stacks" / "shop" / ".env").read_text(), "TOKEN=sekrit-value\n")
        dump = (self.root / "stacks" / "shop" / "dumps" / "db.sql").read_text()
        self.assertEqual(dump, "-- PostgreSQL database cluster dump\n")
        leftovers = [str(path) for path in self.root.rglob("*") if path.name.endswith((".kvm-edge-new", ".kvm-edge-old"))]
        self.assertEqual(leftovers, [])
        history = stacks.stack_history("shop")["revisions"]
        self.assertEqual(history[0]["reason"], f"Restored from {name}")
        notes = " ".join(job.notes)
        self.assertIn("Replaced shop with its backup", notes)
        self.assertIn("It was started again.", notes)

    def test_a_replace_that_fails_puts_the_stack_back_as_it_was(self):
        destination, stacks, name, conf, site = self.full_stack()
        data = self.changed_since(stacks, conf, site)
        from kvmedge.docker import DockerError

        def refuse(*_):
            raise DockerError("no space left on device")
        self.engine.upload = refuse  # After every swap: the last step.
        self.backups.replace_stack(destination, name, "", "shop")
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertIn("Couldn't load its images: no space left on device", job.error)
        self.assertEqual((data / "PG_VERSION").read_text(), "17\n")
        self.assertTrue((data / "postmaster.pid").exists())
        self.assertEqual(conf.read_text(), "worker_processes 8;\n")
        self.assertEqual((site / "index.html").read_text(), "<h1>changed</h1>")
        self.assertEqual((self.root / "stacks" / "shop" / ".env").read_text(), "TOKEN=changed\n")
        self.assertEqual([str(path) for path in self.root.rglob("*")
                          if path.name.endswith((".kvm-edge-new", ".kvm-edge-old"))], [])
        notes = " ".join(job.notes)
        self.assertIn("shop was put back as it was before.", notes)
        self.assertIn("It was started again.", notes)

    def test_a_replace_the_agent_stopped_during_is_put_back(self):
        self.ready()
        stacks = self.stack()
        live = self.root / "volumes" / "shop_pgdata" / "_data"
        old, new = Path(f"{live}.kvm-edge-old"), Path(f"{live}.kvm-edge-new")
        old.mkdir(parents=True)
        (old / "PG_VERSION").write_text("17\n")
        new.mkdir()  # Cut short between setting the live one aside and moving the new one in.
        note = self.backups.recover({"id": "j5", "kind": "restore", "state": "running",
                                     "resource": {"type": "stack", "id": "shop", "name": "shop"},
                                     "recovery": {"vm": "shop", "destination": "NAS", "workload": "stack", "replacing": {
                                         "stack": "shop", "revisionBefore": stacks.stack_history("shop")["current"],
                                         "accepted": [], "wasRunning": False, "filesSaved": False,
                                         "swaps": [[str(live), str(old), str(new)]], "newPaths": [str(new)],
                                         "createdVolumes": []}}})
        self.assertIn("It had begun replacing stack shop with its backup. shop was put back as it was before.", note)
        self.assertEqual((live / "PG_VERSION").read_text(), "17\n")
        self.assertFalse(old.exists() or new.exists())

    def rehearsal_containers(self, state="running", status="Up 3 seconds (healthy)"):
        """Containers for the rehearsal, once Compose starts it."""
        stacks = self.backups.stacks()
        real = stacks.compose_now

        def compose_now(name, *subcommand, **options):
            if subcommand[0] == "up":
                self.add_rehearsal_containers(state, status)
            return real(name, *subcommand, **options)
        stacks.compose_now = compose_now

    def add_rehearsal_containers(self, state, status):
        for service in ("web", "db"):
            self.engine.containers.append({"Id": service[0] * 63 + "f", "Names": [f"/shop-rehearsal-{service}-1"],
                                           "State": state, "Status": status, "Image": "nginx:1.27", "ImageID": "sha256:abc",
                                           "Labels": {"com.docker.compose.project": "shop-rehearsal",
                                                      "com.docker.compose.service": service}})

    def test_a_rehearsal_restores_starts_checks_and_deletes(self):
        destination, stacks, name, _, _ = self.full_stack()
        self.backups.rehearse_stack(destination, name)
        self.rehearsal_containers()
        [job] = self.drain()
        self.assertEqual((job.state, job.error, job.describe()["kind"]), ("done", None, "rehearse"))
        notes = " ".join(job.notes)
        self.assertIn("The rehearsal passed: the backup restored, and it ran (web healthy, db healthy).", notes)
        self.assertIn("The rehearsal stack shop-rehearsal and its volumes were deleted.", notes)
        self.assertFalse((self.root / "stacks" / "shop-rehearsal").exists())
        self.assertNotIn("shop-rehearsal_pgdata", self.engine.volumes)
        self.assertEqual(stacks.names(), ["shop"])

    def test_a_rehearsal_that_doesnt_come_up_fails_and_is_still_deleted(self):
        destination, stacks, name, _, _ = self.full_stack()
        self.backups.rehearse_stack(destination, name)
        self.rehearsal_containers("exited", "Exited (1) 2 seconds ago")
        [job] = self.drain()
        self.assertEqual(job.state, "failed")
        self.assertIn("It didn't come up cleanly: web exited, db exited.", job.error)
        self.assertFalse((self.root / "stacks" / "shop-rehearsal").exists())
        self.assertNotIn("shop-rehearsal_pgdata", self.engine.volumes)
