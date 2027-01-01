"""Storage pools, volumes, files brought in, and VM disks, CD-ROMs, and interfaces."""

from http.client import HTTPConnection
import grp
import hashlib
import xml.etree.ElementTree as ET
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
from xml.etree import ElementTree as ET

import app
from kvmedge import storage, vms, volumes
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.machines import Machines, VmError
from kvmedge.safehttp import HttpsRedirects
from kvmedge.volumes import Storage, check_url
from tests.fakes import FakeHost, FakeLibvirt


WEB = "11111111-2222-3333-4444-555555555555"
DB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def wait(job_list, job_id):
    for _ in range(200):
        job = next(item for item in job_list()["jobs"] if item["id"] == job_id)
        if job["state"] != "running":
            return job
        time.sleep(0.01)
    raise AssertionError("The job didn't finish.")


class Response(io.BytesIO):
    def __init__(self, data, length=True):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))} if length else {}

    def __enter__(self):
        return self

    def __exit__(self, *details):
        self.close()


class Opener:
    def __init__(self, data):
        self.data = data
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request.full_url)
        return Response(self.data)


class ReadingTests(unittest.TestCase):
    def test_pools_list_volumes_with_their_users_and_bases(self):
        libvirt = FakeLibvirt()
        libvirt.add_volume("/images/base.qcow2")
        libvirt.add_volume("/images/web.qcow2", backing="/images/base.qcow2")
        libvirt.add_volume("/isos/debian.iso", pool="isos", format="iso")
        libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2"), ("sda", "/isos/debian.iso", "cdrom", "raw")])
        listing = storage.gather(vms.gather(libvirt.read)["vms"], libvirt.read)
        pools = {pool["name"]: pool for pool in listing["pools"]}
        self.assertEqual(set(pools), {"default", "isos"})
        self.assertEqual((pools["default"]["path"], pools["default"]["capacity"], pools["default"]["active"]),
                         ("/images", 100 * 2 ** 30, True))
        volumes = {volume["name"]: volume for volume in pools["default"]["volumes"]}
        self.assertEqual(volumes["web.qcow2"]["usedBy"], ["web"])
        self.assertEqual(volumes["base.qcow2"]["baseOf"], ["default/web.qcow2"])
        self.assertEqual((volumes["web.qcow2"]["iso"], pools["isos"]["volumes"][0]["iso"]), (False, True))
        self.assertEqual(pools["isos"]["volumes"][0]["usedBy"], ["web"])
        self.assertIn("isos", listing["standard"])

    def test_without_libvirt_storage_says_so(self):
        self.assertFalse(storage.gather([], lambda *arguments: None)["available"])


class PoolAndVolumeTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.libvirt = FakeLibvirt()
        self.storage = Storage(self.libvirt.run, Path(self.handle.name) / "uploads", log=lambda _: None)
        # Temporary directories live in /tmp, which pools otherwise can't use.
        trees = mock.patch.object(volumes, "SYSTEM_TREES", tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp"))
        trees.start()
        self.addCleanup(trees.stop)

    def tearDown(self):
        self.handle.cleanup()

    def test_only_the_standard_pools_can_be_created(self):
        self.storage.pool_create("isos")
        self.assertEqual(self.libvirt.pools["isos"], {"path": "/var/lib/libvirt/isos", "type": "dir", "active": True,
                                                     "autostart": True})
        with self.assertRaisesRegex(VmError, "already exists"):
            self.storage.pool_create("isos")
        with self.assertRaisesRegex(VmError, "standard pools are"):
            self.storage.pool_create("etc")

    def test_a_directory_you_choose_becomes_a_pool(self):
        root = Path(self.handle.name) / "disk"
        (root / "vms").mkdir(parents=True)
        answer = self.storage.pool_create("vms", "dir", f"{root}/vms/", "", "")
        self.assertEqual(self.libvirt.pools["vms"], {"path": f"{root}/vms", "type": "dir", "active": True, "autostart": True})
        self.assertIn("show up as its volumes", answer["notes"][0])
        self.assertNotIn(["pool-build", "vms"], self.libvirt.commands)  # An existing directory is used as it is.
        self.storage.pool_create("fresh", "dir", f"{root}/fresh", "", "")
        self.assertIn(["pool-build", "fresh"], self.libvirt.commands)
        for path, message in [(f"{root}/vms/inner", "overlaps pool vms"), (f"{root}/missing/x", "doesn't exist"),
                              ("relative/dir", "absolute path"), (f"{root}/../etc", "without //"),
                              (f"{root}/.hidden", "Hidden directories")]:
            with self.subTest(path=path), self.assertRaisesRegex(VmError, message):
                self.storage.pool_create("other", "dir", path, "", "")
        self.assertNotIn("other", self.libvirt.pools)

    def test_system_directories_cant_be_pools(self):
        for path, message in [("/", "too broad"), ("/etc", "system or KVM Edge"), ("/usr/share/x", "system or KVM Edge"),
                              ("/var/lib/kvm-edge", "system or KVM Edge"), ("/home", "too broad"),
                              ("/home/aaron/vms", "home directories"), ("/srv", "too broad"), ("/var/log/vms", "Under /var"),
                              ("/var/lib/libvirt/qemu", "Under /var"), ("/var/lib/libvirt", "too broad"),
                              ("/var/tmp/vms", "system or KVM Edge"), ("/root/vms", "system or KVM Edge")]:
            with self.subTest(path=path), self.assertRaisesRegex(VmError, message):
                volumes.pool_dir(path)
        for path in ("/srv/vms", "/var/lib/libvirt/images2", "/mnt/disk/vms", "/data/vms"):
            self.assertEqual(volumes.pool_dir(path), path)

    def test_links_into_system_directories_are_followed(self):
        link = Path(self.handle.name) / "sneaky"
        link.symlink_to("/etc")
        with self.assertRaisesRegex(VmError, "/etc holds files the system"):
            self.storage.pool_create("sneaky", "dir", str(link), "", "")

    def test_an_nfs_share_is_mounted_by_libvirt(self):
        mount = Path(self.handle.name) / "nas"
        with mock.patch.object(volumes, "nfs_client", return_value=True):
            self.storage.pool_create("nas", "netfs", str(mount), "nas.lan", "/export/vms/")
        pool = self.libvirt.pools["nas"]
        self.assertEqual((pool["type"], pool["path"], pool["source"]), ("netfs", str(mount), ("nas.lan", "/export/vms", "nfs")))
        self.assertTrue(pool["active"] and pool["autostart"])
        with mock.patch.object(volumes, "nfs_client", return_value=True):
            for host, export, message in [("", "/x", "server's name"), ("bad host", "/x", "hostname or an IP"),
                                          ("nas.lan", "export", "share's path"), ("nas.lan", "/a/../b", "share's path")]:
                with self.subTest(host=host, export=export), self.assertRaisesRegex(VmError, message):
                    self.storage.pool_create("nas2", "netfs", "", host, export)
            full = Path(self.handle.name) / "full"
            full.mkdir()
            (full / "keep").write_text("x")
            with self.assertRaisesRegex(VmError, "isn't empty"):
                self.storage.pool_create("nas2", "netfs", str(full), "192.168.1.20", "/export")
        with mock.patch.object(volumes, "nfs_client", return_value=False), self.assertRaisesRegex(VmError, "nfs-common"):
            self.storage.pool_create("nas2", "netfs", str(Path(self.handle.name) / "nas2"), "nas.lan", "/export")

    def test_a_pool_that_wont_start_is_not_left_behind(self):
        self.libvirt.refuse["pool-start"] = "mount.nfs: access denied by server"
        with mock.patch.object(volumes, "nfs_client", return_value=True), self.assertRaisesRegex(VmError, "access denied"):
            self.storage.pool_create("nas", "netfs", str(Path(self.handle.name) / "nas"), "nas.lan", "/export")
        self.assertNotIn("nas", self.libvirt.pools)
        del self.libvirt.refuse["pool-start"]
        with mock.patch.object(volumes, "nfs_client", return_value=True):
            self.storage.pool_create("nas", "netfs", str(Path(self.handle.name) / "nas"), "nas.lan", "/export")
        self.assertEqual(self.storage.pool_remove("nas")["notes"], ["Its files are still on nas.lan."])

    def test_removing_a_pool_keeps_its_files_and_waits_for_vms(self):
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add_volume("/spare/old.qcow2", pool="spare")
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        with self.assertRaisesRegex(VmError, "web uses disks"):
            self.storage.pool_remove("default")
        answer = self.storage.pool_remove("spare")
        self.assertNotIn("spare", self.libvirt.pools)
        self.assertIn(["pool-destroy", "spare"], self.libvirt.commands)
        self.assertEqual(answer["notes"], ["Its files are still in /spare."])
        self.assertFalse(any(words[0] == "vol-delete" for words in self.libvirt.commands))
        with self.assertRaisesRegex(VmError, "no storage pool called"):
            self.storage.pool_remove("spare")

    def test_volumes_are_created_and_deleted_by_name(self):
        self.libvirt.add_volume("/images/keep.qcow2")
        self.storage.volume_create("default", "data.qcow2", 20, "qcow2")
        self.assertEqual(self.libvirt.volumes["/images/data.qcow2"]["capacity"], 20 * 2 ** 30)
        for arguments, message in [(("default", "data.qcow2", 20, "qcow2"), "already has"),
                                   (("default", "../../etc/x", 1, "qcow2"), "Name volumes"),
                                   (("default", "x.img", 0, "raw"), "between 1 and"),
                                   (("default", "x.img", 1, "vmdk"), "qcow2"),
                                   (("nope", "x.img", 1, "raw"), "no storage pool called nope")]:
            with self.subTest(arguments), self.assertRaisesRegex(VmError, message):
                self.storage.volume_create(*arguments)
        self.storage.volume_delete("default", "data.qcow2")
        self.assertNotIn("/images/data.qcow2", self.libvirt.volumes)

    def test_volumes_in_use_stay(self):
        self.libvirt.add_volume("/images/base.qcow2")
        self.libvirt.add_volume("/images/web.qcow2", backing="/images/base.qcow2")
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        with self.assertRaisesRegex(VmError, "used by web"):
            self.storage.volume_delete("default", "web.qcow2")
        with self.assertRaisesRegex(VmError, "base image of default/web.qcow2"):
            self.storage.volume_delete("default", "base.qcow2")


class BringingFilesInTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.pool = root / "isos"
        self.pool.mkdir()
        self.uploads = root / "uploads"
        self.uploads.mkdir()
        self.libvirt = FakeLibvirt()
        self.libvirt.pools["isos"] = {"path": str(self.pool), "type": "dir", "active": True, "autostart": True}
        self.data = b"installer" * 1000
        self.opener = Opener(self.data)
        self.storage = Storage(self.libvirt.run, self.uploads, opener=self.opener, log=lambda _: None)

    def tearDown(self):
        self.handle.cleanup()

    def test_a_download_lands_in_the_pool_after_its_checksum_matches(self):
        job = self.storage.download("isos", "https://example.org/d/debian.iso", None,
                                    hashlib.sha256(self.data).hexdigest())["job"]
        done = wait(self.storage.list_jobs, job["id"])
        self.assertEqual((done["state"], done["done"], done["total"], done["name"]), ("done", 9000, 9000, "debian.iso"))
        self.assertEqual((self.pool / "debian.iso").read_bytes(), self.data)
        self.assertEqual(oct((self.pool / "debian.iso").stat().st_mode & 0o777), "0o644")
        self.assertIn(["pool-refresh", "isos"], self.libvirt.commands)

    def test_downloaded_disk_images_stay_private(self):
        job = self.storage.download("isos", "https://example.org/cloud.qcow2", None, None)["job"]
        self.assertEqual(wait(self.storage.list_jobs, job["id"])["state"], "done")
        self.assertEqual(oct((self.pool / "cloud.qcow2").stat().st_mode & 0o777), "0o600")

    def test_a_volumes_checksum_is_worked_out_and_kept_while_the_file_is_unchanged(self):
        job = self.storage.download("isos", "https://example.org/d/debian.iso", None, None)["job"]
        wait(self.storage.list_jobs, job["id"])
        path = str(self.pool / "debian.iso")
        expected = hashlib.sha256(self.data).hexdigest()
        self.assertEqual(self.storage.list_jobs()["checksums"][path],
                         {"sha256": expected, "how": "worked out while downloading"})
        (self.pool / "other.iso").write_bytes(b"other")
        self.libvirt.add_volume(str(self.pool / "other.iso"), pool="isos", format="iso")
        job = self.storage.checksum("isos", "other.iso")["job"]
        done = wait(self.storage.list_jobs, job["id"])
        self.assertEqual((done["state"], done["kind"], done["done"]), ("done", "checksum", 5))
        self.assertEqual(self.storage.list_jobs()["checksums"][str(self.pool / "other.iso")]["sha256"],
                         hashlib.sha256(b"other").hexdigest())
        # Once the file changes, the checksum no longer describes it.
        (self.pool / "other.iso").write_bytes(b"changed!")
        self.assertNotIn(str(self.pool / "other.iso"), self.storage.list_jobs()["checksums"])
        with self.assertRaisesRegex(VmError, "no volume called missing.iso"):
            self.storage.checksum("isos", "missing.iso")

    def test_redirects_must_stay_on_https(self):
        handler = HttpsRedirects()
        request = urllib.request.Request("https://example.org/debian.iso")
        with self.assertRaisesRegex(urllib.error.URLError, "non-HTTPS"):
            handler.redirect_request(request, None, 302, "Found", {}, "http://example.org/debian.iso")
        self.assertEqual(handler.redirect_request(request, None, 302, "Found", {}, "https://cdn.example.org/d.iso").full_url,
                         "https://cdn.example.org/d.iso")

    def test_a_wrong_checksum_deletes_the_download(self):
        job = self.storage.download("isos", "https://example.org/debian.iso", "debian.iso", "0" * 64)["job"]
        done = wait(self.storage.list_jobs, job["id"])
        self.assertEqual(done["state"], "failed")
        self.assertIn("SHA-256 checksum doesn't match", done["error"])
        self.assertEqual(list(self.pool.iterdir()), [])

    def test_addresses_and_names_are_checked(self):
        for url, message in [("http://example.org/x.iso", "https://"), ("file:///etc/shadow", "https://"),
                             ("https://127.0.0.1/x.iso", "public"), ("https://10.0.0.5/x.iso", "public")]:
            with self.subTest(url), self.assertRaisesRegex(VmError, message):
                check_url(url)
        with self.assertRaisesRegex(VmError, "Name the file"):
            self.storage.download("isos", "https://example.org/", None, None)
        (self.pool / "taken.iso").write_bytes(b"")
        with self.assertRaisesRegex(VmError, "already has a file called taken.iso"):
            self.storage.download("isos", "https://example.org/taken.iso", None, None)
        self.libvirt.pools["default"] = {"path": "/images", "type": "logical", "active": True, "autostart": True}
        with self.assertRaisesRegex(VmError, "directory pools"):
            self.storage.download("default", "https://example.org/x.iso", None, None)

    def test_an_upload_is_taken_from_the_uis_directory(self):
        (self.uploads / f"{'a' * 32}.part").write_bytes(self.data)
        job = self.storage.import_upload("a" * 32, "isos", "win.iso")["job"]
        done = wait(self.storage.list_jobs, job["id"])
        self.assertEqual(done["state"], "done", done["error"])
        self.assertEqual((self.pool / "win.iso").read_bytes(), self.data)
        self.assertFalse((self.uploads / f"{'a' * 32}.part").exists())

    def test_an_upload_that_is_a_link_is_refused(self):
        secret = Path(self.handle.name) / "secret"
        secret.write_text("root's file")
        (self.uploads / f"{'b' * 32}.part").symlink_to(secret)
        with self.assertRaisesRegex(VmError, "isn't there any more"):
            self.storage.import_upload("b" * 32, "isos", "x.iso")
        os.link(secret, self.uploads / f"{'c' * 32}.part")
        with self.assertRaisesRegex(VmError, "isn't a plain file"):
            self.storage.import_upload("c" * 32, "isos", "x.iso")
        with self.assertRaisesRegex(VmError, "isn't an upload"):
            self.storage.import_upload("../../etc/shadow", "isos", "x.iso")
        self.assertEqual(list(self.pool.iterdir()), [])


class HardwareTests(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add_volume("/isos/debian.iso", pool="isos", format="iso")
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")],
                         interfaces=[("52:54:00:00:00:01", "default")])
        self.nvram = tempfile.TemporaryDirectory()
        self.addCleanup(self.nvram.cleanup)
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None,
                                 nvram_dir=self.nvram.name)

    def saved(self):
        return vms.parse_domain(self.libvirt.domains[WEB]["xml"])

    def test_a_new_disk_is_created_and_attached(self):
        result = self.machines.disk_add(WEB, "default", None, 30)
        self.assertEqual(result["target"], "vdb")
        self.assertEqual(self.libvirt.volumes["/images/web-vdb.qcow2"]["capacity"], 30 * 2 ** 30)
        self.assertIn(("vdb", "/images/web-vdb.qcow2"), [(d["target"], d["source"]["path"]) for d in self.saved()["disks"]])

    def test_an_existing_volume_can_be_attached_once(self):
        self.libvirt.add_volume("/images/data.qcow2")
        self.machines.disk_add(WEB, "default", "data.qcow2", None)
        with self.assertRaisesRegex(VmError, "already used by web"):
            self.machines.disk_add(WEB, "default", "data.qcow2", None)
        with self.assertRaisesRegex(VmError, "is an ISO"):
            self.machines.disk_add(WEB, "isos", "debian.iso", None)

    def test_a_volume_built_on_a_file_outside_the_pools_is_refused(self):
        self.libvirt.add_volume("/images/evil.qcow2", backing="/etc/shadow")
        with self.assertRaisesRegex(VmError, "isn't in a storage pool"):
            self.machines.disk_add(WEB, "default", "evil.qcow2", None)
        self.libvirt.add_volume("/images/base.qcow2")
        self.libvirt.add_volume("/images/overlay.qcow2", backing="/images/base.qcow2")
        self.machines.disk_add(WEB, "default", "overlay.qcow2", None)  # A chain within the pools is fine.

    def test_a_running_vm_that_cant_take_a_disk_gets_it_at_next_start(self):
        self.libvirt.domains[WEB]["state"] = "running"
        self.libvirt.no_live.add("attach-disk")
        result = self.machines.disk_add(WEB, "default", None, 5)
        self.assertIn("when it next starts", result["notes"][0])
        self.assertEqual(len(self.saved()["disks"]), 2)

    def test_disks_only_grow(self):
        result = self.machines.disk_resize(WEB, "vda", 40)
        self.assertEqual(self.libvirt.volumes["/images/web.qcow2"]["capacity"], 40 * 2 ** 30)
        self.assertIn("Grow its partition", result["notes"][0])
        with self.assertRaisesRegex(VmError, "can only grow"):
            self.machines.disk_resize(WEB, "vda", 40)
        self.libvirt.domains[WEB]["state"] = "running"
        self.machines.disk_resize(WEB, "vda", 50)
        self.assertIn(["blockresize", WEB, "vda", "50G"], self.libvirt.commands)

    def test_detaching_keeps_the_volume(self):
        result = self.machines.disk_detach(WEB, "vda")
        self.assertEqual(self.saved()["disks"], [])
        self.assertIn("/images/web.qcow2", self.libvirt.volumes)
        self.assertIn("is kept", result["notes"][0])
        with self.assertRaisesRegex(VmError, "no disk called vdz"):
            self.machines.disk_detach(WEB, "vdz")

    def test_a_cdrom_drive_is_added_then_used(self):
        result = self.machines.cdrom(WEB, None, "isos", "debian.iso")
        self.assertEqual(result["target"], "sda")  # The VM is q35, so the drive is SATA.
        cdrom = next(d for d in self.saved()["disks"] if d["device"] == "cdrom")
        self.assertEqual(cdrom["source"]["path"], "/isos/debian.iso")
        self.machines.cdrom(WEB, "sda", None, None)
        cdrom = next(d for d in self.saved()["disks"] if d["device"] == "cdrom")
        self.assertIsNone(cdrom["source"]["path"])
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut down web to add a CD-ROM drive"):
            self.machines.cdrom(WEB, None, "isos", "debian.iso")

    def test_a_vm_can_have_several_cdrom_drives_and_lose_one(self):
        self.machines.cdrom(WEB, None, "isos", "debian.iso")
        self.libvirt.add_volume("/isos/virtio-win.iso", pool="isos", format="iso")
        self.assertEqual(self.machines.cdrom(WEB, None, "isos", "virtio-win.iso")["target"], "sdb")
        self.machines.cdrom_remove(WEB, "sda")
        self.assertEqual([d["target"] for d in self.saved()["disks"] if d["device"] == "cdrom"], ["sdb"])
        with self.assertRaisesRegex(VmError, "no drive called vda"):
            self.machines.cdrom_remove(WEB, "vda")
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut down web to remove a CD-ROM drive"):
            self.machines.cdrom_remove(WEB, "sdb")

    def test_the_boot_order_is_set_per_device(self):
        self.machines.cdrom(WEB, None, "isos", "debian.iso")
        result = self.machines.boot(WEB, ["disk:sda", "disk:vda"])
        self.assertEqual(result["notes"], [])
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["xml"])),
                         ["disk:sda", "disk:vda"])
        self.assertIsNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("os/boot"))
        self.machines.boot(WEB, ["nic:52:54:00:00:00:01", "disk:vda"])
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["xml"])),
                         ["nic:52:54:00:00:00:01", "disk:vda"])
        for order, message in [([], "up to eight"), (["disk:vda", "disk:vda"], "each once"), (["disk:vdz"], "no disk or drive vdz"),
                               (["nic:52:54:00:00:00:99"], "no interface 52:54:00:00:00:99"), ("disk:vda", "up to eight")]:
            with self.subTest(order), self.assertRaisesRegex(VmError, message):
                self.machines.boot(WEB, order)
        self.libvirt.domains[WEB]["state"] = "running"
        self.assertIn("from its next start", self.machines.boot(WEB, ["disk:vda"])["notes"][0])

    def settings(self, target="vda", **changes):
        values = {"bus": "virtio", "cache": "default", "io": "default", "discard": "default", "readonly": False,
                  "serial": None, "iops": None, "bytesPerSec": None}
        values.update(changes)
        return self.machines.disk_settings(WEB, target, **values)

    def test_a_disks_cache_discard_serial_and_limits_are_saved(self):
        result = self.settings(cache="none", io="native", discard="unmap", serial="data-01", iops=500,
                               bytesPerSec=100 * 1024 * 1024)
        self.assertEqual((result["target"], result["notes"]), ("vda", []))
        disk = self.saved()["disks"][0]
        self.assertEqual({key: disk[key] for key in ("cache", "io", "discard", "serial", "iops", "bytesPerSec", "readonly")},
                         {"cache": "none", "io": "native", "discard": "unmap", "serial": "data-01", "iops": 500,
                          "bytesPerSec": 100 * 1024 * 1024, "readonly": False})
        # Back to the defaults: the attributes and elements go.
        self.settings(readonly=True)
        disk = self.saved()["disks"][0]
        self.assertEqual((disk["cache"], disk["discard"], disk["serial"], disk["iops"], disk["readonly"]),
                         (None, None, None, None, True))
        self.assertIsNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/disk/iotune"))

    def test_a_running_vm_gets_new_limits_at_once_and_the_rest_later(self):
        self.libvirt.domains[WEB]["state"] = "running"
        self.assertEqual(self.settings(iops=200)["notes"], ["The new I/O limits apply already."])
        self.assertIn(["blkdeviotune", WEB, "vda", "--total-iops-sec", "200", "--total-bytes-sec", "0", "--live"],
                      self.libvirt.commands)
        self.assertIn("when it next starts", self.settings(iops=200, cache="writeback")["notes"][0])
        with self.assertRaisesRegex(VmError, "Shut down web to move vda to another bus"):
            self.settings(bus="sata")

    def test_a_new_bus_renames_the_disk_and_adds_a_scsi_controller(self):
        xml = self.libvirt.domains[WEB]["xml"].replace("bus='virtio'/>", "bus='virtio'/><boot order='1'/>"
                                                       "<address type='pci' bus='0x04' slot='0x00'/>", 1)
        self.libvirt.domains[WEB]["xml"] = xml
        result = self.settings(bus="scsi")
        self.assertEqual(result["target"], "sda")
        self.assertIn("vda is now sda on the scsi bus", result["notes"][0])
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        disk = root.find("devices/disk")
        self.assertEqual((disk.find("target").get("dev"), disk.find("target").get("bus")), ("sda", "scsi"))
        self.assertIsNone(disk.find("address"))
        self.assertEqual(disk.find("boot").get("order"), "1")  # The boot order follows the disk.
        self.assertEqual([c.get("model") for c in root.findall("devices/controller") if c.get("type") == "scsi"], ["virtio-scsi"])
        self.settings("sda", bus="sata")
        self.assertEqual(len([c for c in ET.fromstring(self.libvirt.domains[WEB]["xml"]).findall("devices/controller")
                              if c.get("type") == "scsi"]), 1)

    def test_disk_settings_are_checked(self):
        cases = [({"bus": "ide"}, "Choose a bus for vda: virtio, scsi, sata"),
                 ({"cache": "unsafe"}, "Choose a cache mode"), ({"io": "native"}, "Native I/O needs"),
                 ({"discard": "yes"}, "discard setting"), ({"readonly": "no"}, "read-only"),
                 ({"serial": "x" * 21}, "serial"), ({"serial": "a b"}, "serial"), ({"iops": 0}, "IOPS limit"),
                 ({"bytesPerSec": True}, "throughput limit")]
        for changes, message in cases:
            with self.subTest(changes), self.assertRaisesRegex(VmError, message):
                self.settings(**changes)
        with self.assertRaisesRegex(VmError, "no disk or drive called vdz"):
            self.settings("vdz")
        self.machines.cdrom(WEB, None, "isos", "debian.iso")
        with self.assertRaisesRegex(VmError, "Choose a bus for sda: sata, scsi"):
            self.settings("sda", bus="virtio", readonly=True)
        with self.assertRaisesRegex(VmError, "always read-only"):
            self.settings("sda", bus="sata")
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        ET.SubElement(ET.SubElement(root.find("devices/disk"), "iotune"), "read_iops_sec").text = "10"
        self.libvirt.domains[WEB]["xml"] = ET.tostring(root, encoding="unicode")
        with self.assertRaisesRegex(VmError, "limits KVM Edge doesn't edit \\(read_iops_sec\\)"):
            self.settings(iops=5)
        self.settings(cache="none")  # Leaving the limits alone is fine.

    def nic(self, mac="52:54:00:00:00:01", **changes):
        values = {"model": "virtio", "link": "up", "newMac": None, "inboundMbps": None, "outboundMbps": None, "mtu": None}
        values.update(changes)
        return self.machines.nic_settings(WEB, mac, **values)

    def test_an_interfaces_model_cable_limits_and_mtu_are_saved(self):
        self.nic(model="e1000e", link="down", inboundMbps=100, outboundMbps=20, mtu=9000)
        nic = self.saved()["interfaces"][0]
        self.assertEqual({key: nic[key] for key in ("model", "link", "inboundKBps", "outboundKBps", "mtu")},
                         {"model": "e1000e", "link": "down", "inboundKBps": 12500, "outboundKBps": 2500, "mtu": 9000})
        self.nic()
        nic = self.saved()["interfaces"][0]
        self.assertEqual((nic["model"], nic["link"], nic["inboundKBps"], nic["mtu"]), ("virtio", None, None, None))
        self.assertIsNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/interface/bandwidth"))

    def test_a_new_mac_address_is_checked_and_saved(self):
        other = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.libvirt.add("db", other, interfaces=[("52:54:00:00:00:02", "default")])
        result = self.nic(newMac="52:54:00:AB:CD:EF")
        self.assertEqual(result["mac"], "52:54:00:ab:cd:ef")
        self.assertIn("now 52:54:00:ab:cd:ef", result["notes"][0])
        self.assertEqual(self.saved()["interfaces"][0]["mac"], "52:54:00:ab:cd:ef")
        for mac, message in [("52:54:00:00:00:02", "already uses"), ("01:00:5e:00:00:01", "multicast"),
                             ("52-54-00-00-00-03", "six pairs")]:
            with self.subTest(mac), self.assertRaisesRegex(VmError, message):
                self.nic("52:54:00:ab:cd:ef", newMac=mac)

    def test_a_running_vm_gets_the_cable_and_limits_at_once(self):
        self.libvirt.domains[WEB]["state"] = "running"
        self.assertEqual(self.nic(link="down", inboundMbps=50)["notes"], [])
        self.assertIn(["domif-setlink", WEB, "52:54:00:00:00:01", "down"], self.libvirt.commands)
        self.assertIn(["domiftune", WEB, "52:54:00:00:00:01", "--inbound", "6250", "--outbound", "0", "--live"],
                      self.libvirt.commands)
        self.assertIn("gets the MTU when it next starts", self.nic(link="down", inboundMbps=50, mtu=1400)["notes"][0])
        for changes, message in [({"model": "e1000e"}, "to change the interface's model"),
                                 ({"newMac": "52:54:00:00:00:09"}, "to change the interface's MAC")]:
            with self.subTest(changes), self.assertRaisesRegex(VmError, message):
                self.nic(**changes)

    def test_interface_settings_are_checked(self):
        for changes, message in [({"model": "ne2k"}, "Choose a model"), ({"link": "off"}, "virtual cable"),
                                 ({"inboundMbps": 0}, "download limit"), ({"outboundMbps": 1.5}, "upload limit"),
                                 ({"mtu": 100}, "MTU from 576")]:
            with self.subTest(changes), self.assertRaisesRegex(VmError, message):
                self.nic(**changes)
        with self.assertRaisesRegex(VmError, "no interface with MAC address 52:54:00:00:00:99"):
            self.nic("52:54:00:00:00:99")

    def test_the_clipboard_agent_is_added_and_removed(self):
        result = self.machines.clipboard(WEB, True)
        self.assertIn("spice-vdagent", result["notes"][0])
        channel = ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/channel")
        self.assertEqual((channel.get("type"), channel.find("source/clipboard").get("copypaste")), ("qemu-vdagent", "yes"))
        clipboard = [item for item in self.saved()["devices"] if item["label"] == "Clipboard agent"]
        self.assertEqual([item["clipboard"] for item in clipboard], [True])
        self.assertEqual(self.machines.clipboard(WEB, True)["notes"], [])  # Already there.
        self.machines.clipboard(WEB, False)
        self.assertIsNone(ET.fromstring(self.libvirt.domains[WEB]["xml"]).find("devices/channel"))
        with self.assertRaisesRegex(VmError, "share the clipboard"):
            self.machines.clipboard(WEB, "yes")

    def test_a_vm_starts_once_from_another_device_and_keeps_its_boot_order(self):
        self.machines.cdrom(WEB, None, "isos", "debian.iso")
        self.machines.boot(WEB, ["disk:vda", "disk:sda"])
        result = self.machines.boot_once(WEB, "disk:sda")
        self.assertIn("usual boot order again, from vda", result["notes"][0])
        self.assertEqual(self.libvirt.domains[WEB]["state"], "running")
        root = lambda key: ET.fromstring(self.libvirt.domains[WEB][key])  # noqa: E731
        self.assertEqual(vms.boot_order(root("live")), ["disk:sda", "disk:vda"])  # Started from the installer...
        self.assertEqual(vms.boot_order(root("xml")), ["disk:vda", "disk:sda"])  # ...and saved as before.
        with self.assertRaisesRegex(VmError, "is running"):
            self.machines.boot_once(WEB, "disk:sda")

    def test_a_failed_start_still_puts_the_boot_order_back(self):
        self.machines.cdrom(WEB, None, "isos", "debian.iso")
        before = self.libvirt.domains[WEB]["xml"]
        self.libvirt.refuse["start"] = "not enough memory"
        with self.assertRaisesRegex(VmError, "not enough memory"):
            self.machines.boot_once(WEB, "disk:sda")
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["xml"])),
                         vms.boot_order(ET.fromstring(before)))
        with self.assertRaisesRegex(VmError, "no disk, drive or interface disk:vdz"):
            self.machines.boot_once(WEB, "disk:vdz")

    def test_firmware_secure_boot_and_machine_type(self):
        nvram = Path(self.nvram.name) / "web_VARS.fd"
        nvram.write_bytes(b"vars")
        self.libvirt.domains[WEB]["xml"] = self.libvirt.domains[WEB]["xml"].replace(
            "</os>", f"<loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader><nvram>{nvram}</nvram></os>")
        self.assertEqual((self.saved()["firmware"], self.saved()["secureBoot"], self.saved()["nvram"]), ("UEFI", False, str(nvram)))
        result = self.machines.firmware(WEB, "uefi", True, "keep")
        saved = self.saved()
        self.assertEqual((saved["firmware"], saved["secureBoot"], saved["nvram"]), ("UEFI", True, None))
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        self.assertIsNone(root.find("os/loader"))
        self.assertIsNotNone(root.find("features/smm"))
        self.assertFalse(nvram.exists())
        self.assertTrue(any(path.name.startswith("web_VARS.fd.") for path in nvram.parent.iterdir()))
        self.assertIn("old firmware variables are kept", result["notes"][0])
        # To BIOS: a warning that an installed system won't start.
        notes = self.machines.firmware(WEB, "bios", False, "latest")["notes"]
        self.assertIn("won't start with BIOS", " ".join(notes))
        self.assertIn("machine type is now q35 (was pc-q35-9.2)", " ".join(notes))
        self.assertEqual((self.saved()["firmware"], self.saved()["secureBoot"]), ("BIOS", False))
        for arguments, message in [(("uefi", "yes", "keep"), "Secure Boot is a choice"), (("bios", True, "keep"), "UEFI firmware only"),
                                   (("efi", False, "keep"), "BIOS or UEFI"), (("bios", False, "newest"), "newest version")]:
            with self.subTest(arguments), self.assertRaisesRegex(VmError, message):
                self.machines.firmware(WEB, *arguments)
        self.libvirt.domains[WEB]["state"] = "running"
        with self.assertRaisesRegex(VmError, "Shut down web"):
            self.machines.firmware(WEB, "uefi", False, "keep")

    def test_cpu_model_topology_ceiling_and_pinning(self):
        self.libvirt.domcaps = (
            "<domainCapabilities><cpu><mode name='host-passthrough' supported='yes'/>"
            "<mode name='host-model' supported='yes'><model fallback='forbid'>Skylake-Client</model></mode>"
            "<mode name='custom' supported='yes'><model usable='yes'>Haswell</model><model usable='no'>EPYC</model>"
            "</mode></cpu></domainCapabilities>")
        self.machines.settings(WEB, None, 2, None, None)
        result = self.machines.cpu(WEB, "custom", "Haswell", {"sockets": 1, "cores": 2, "threads": 2}, 4, "", False)
        saved = self.saved()
        self.assertEqual((saved["vcpus"], saved["maxVcpus"]), (2, 4))
        self.assertEqual((saved["cpu"]["mode"], saved["cpu"]["model"]), ("custom", "Haswell"))
        self.assertEqual(saved["cpu"]["topology"], {"sockets": 1, "dies": 1, "cores": 2, "threads": 2})
        self.assertIn("raise the count up to 4", result["notes"][0])
        # A count up to the ceiling keeps it, and so does the topology.
        self.machines.settings(WEB, None, 3, None, None)
        self.assertEqual((self.saved()["vcpus"], self.saved()["maxVcpus"]), (3, 4))
        self.assertEqual(self.saved()["cpu"]["topology"]["cores"], 2)
        # Pinned, each vCPU to its own host CPU; then a plain set.
        self.machines.cpu(WEB, "host-passthrough", None, None, 4, "2-5", True)
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        self.assertEqual([pin.get("cpuset") for pin in root.findall("cputune/vcpupin")], ["2", "3", "4", "5"])
        self.assertEqual((root.find("cpu").get("mode"), root.find("cpu/model"), root.find("cpu/topology")),
                         ("host-passthrough", None, None))
        self.machines.cpu(WEB, "host-model", None, None, 4, "0-1", False)
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        self.assertIsNone(root.find("cputune"))
        self.assertEqual(root.find("vcpu").get("cpuset"), "0-1")
        self.assertEqual(vms.cpu_words(self.saved()["cpu"]), "a copy of the host's CPU model, on host CPUs 0-1")
        for arguments, message in [
                (("custom", "EPYC", None, 4, "", False), "can't run the CPU model EPYC"),
                (("custom", None, None, 4, "", False), "Choose a CPU model"),
                (("turbo", None, None, 4, "", False), "Choose the host's CPU"),
                (("host-model", None, None, 2, "", False), "Lower the vCPU count first"),
                (("host-model", None, None, 9, "", False), "to 8"),
                (("host-model", None, {"sockets": 1, "cores": 3, "threads": 1}, 4, "", False), "must equal"),
                (("host-model", None, None, 4, "1-9", False), "from 0 to 7"),
                (("host-model", None, None, 4, "a", False), "numbers and ranges"),
                (("host-model", None, None, 4, "0-2", True), "at least 4 host CPUs")]:
            with self.subTest(arguments), self.assertRaisesRegex(VmError, message):
                self.machines.cpu(WEB, *arguments)

    def test_memory_ceiling_balloon_and_free_page_reporting(self):
        self.machines.settings(WEB, None, None, 2048, None)
        self.machines.memory(WEB, 4096, True, True)
        saved = self.saved()
        self.assertEqual((saved["memoryMiB"], saved["maxMemoryMiB"], saved["balloon"], saved["freePageReporting"]),
                         (2048, 4096, "virtio", True))
        self.machines.settings(WEB, None, None, 3072, None)  # Up to the ceiling, which stays.
        self.assertEqual((self.saved()["memoryMiB"], self.saved()["maxMemoryMiB"]), (3072, 4096))
        self.machines.settings(WEB, None, None, 6144, None)  # Past it: both, as before.
        self.assertEqual((self.saved()["memoryMiB"], self.saved()["maxMemoryMiB"]), (6144, 6144))
        self.machines.memory(WEB, 6144, False, False)
        self.assertEqual(self.saved()["balloon"], "none")
        for arguments, message in [((8192, False, False), "turn it on"), ((6144, False, True), "through the balloon"),
                                   ((1024, True, False), "Lower its memory first"), ((99999, True, False), "16384"),
                                   ((6144, "yes", False), "on or off")]:
            with self.subTest(arguments), self.assertRaisesRegex(VmError, message):
                self.machines.memory(WEB, *arguments)
        self.libvirt.domains[WEB]["state"] = "running"
        self.assertIn("when it's shut down and started again", self.machines.memory(WEB, 8192, True, False)["notes"][0])

    def test_secure_boot_needs_q35_and_nvram_outside_libvirts_directory_stays(self):
        self.libvirt.domains[WEB]["xml"] = self.libvirt.domains[WEB]["xml"].replace("pc-q35-9.2", "pc-i440fx-9.2")
        with self.assertRaisesRegex(VmError, "needs a q35 machine"):
            self.machines.firmware(WEB, "uefi", True, "keep")
        self.assertIsNone(self.machines.set_aside_nvram("/etc/shadow"))
        self.assertIsNone(self.machines.set_aside_nvram(f"{self.nvram.name}/../escape"))

    def test_interfaces_are_added_moved_and_removed(self):
        mac = self.machines.nic_add(WEB, "kvm-edge")["mac"]
        self.assertRegex(mac, r"52:54:00(:[0-9a-f]{2}){3}")
        self.machines.nic_move(WEB, "52:54:00:00:00:01", "kvm-edge")
        self.assertEqual([(n["mac"], n["network"]) for n in self.saved()["interfaces"]],
                         [("52:54:00:00:00:01", "kvm-edge"), (mac, "kvm-edge")])
        self.machines.nic_remove(WEB, mac)
        self.assertEqual(len(self.saved()["interfaces"]), 1)
        with self.assertRaisesRegex(VmError, "no libvirt network called lan"):
            self.machines.nic_add(WEB, "lan")
        with self.assertRaisesRegex(VmError, "no interface with MAC"):
            self.machines.nic_remove(WEB, "52:54:00:99:99:99")

    def test_moving_a_bridged_interface_keeps_its_mac_and_model(self):
        root = ET.fromstring(self.libvirt.domains[WEB]["xml"])
        nic = root.find("devices/interface")
        nic.set("type", "bridge")
        nic.find("source").attrib = {"bridge": "br0"}
        nic.find("model").set("type", "e1000")
        self.libvirt.domains[WEB]["xml"] = self.libvirt.domains[WEB]["live"] = ET.tostring(root, encoding="unicode")
        self.machines.nic_move(WEB, "52:54:00:00:00:01", "kvm-edge")
        moved = self.saved()["interfaces"][0]
        self.assertEqual((moved["type"], moved["network"], moved["bridge"], moved["model"]),
                         ("network", "kvm-edge", None, "e1000"))


class UploadEndpointTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.pool = root / "isos"
        self.pool.mkdir()
        self.libvirt = FakeLibvirt()
        self.libvirt.pools["isos"] = {"path": str(self.pool), "type": "dir", "active": True, "autostart": True}
        machines = Machines(self.libvirt.run, log=lambda _: None)
        volumes = Storage(self.libvirt.run, root / "ui" / "uploads", log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent.json", 60,
                           machines=machines, storage=volumes)
        self.agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=self.agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "agent.sock")
        self.server.vms = vms.Reader(self.libvirt.read)
        self.server.storage = storage.Reader(self.server.vms, self.libvirt.read)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.quiet = mock.patch.object(app.Handler, "log_message")
        self.quiet.start()

    def tearDown(self):
        self.quiet.stop()
        self.agent.stop()
        self.agent_server.shutdown()
        self.agent_server.server_close()
        self.server.shutdown()
        self.server.server_close()
        self.handle.cleanup()

    def post(self, path, data, kind="application/octet-stream", origin=True):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Host": f"127.0.0.1:{port}", "Content-Type": kind}
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{port}"
        connection.request("POST", path, body=data, headers=headers)
        response = connection.getresponse()
        answer = json.loads(response.read())
        connection.close()
        return response.status, answer

    def test_an_upload_ends_up_in_the_pool(self):
        status, answer = self.post("/api/storage/upload?pool=isos&name=win.iso", b"x" * 5000)
        self.assertEqual(status, 200, answer)
        done = wait(lambda: self.agent.handle({"command": "storage-jobs"}), answer["job"]["id"])
        self.assertEqual(done["state"], "done", done["error"])
        self.assertEqual((self.pool / "win.iso").read_bytes(), b"x" * 5000)

    def test_uploads_from_elsewhere_or_as_forms_are_refused(self):
        self.assertEqual(self.post("/api/storage/upload?pool=isos&name=a.iso", b"x", origin=False)[0], 403)
        self.assertEqual(self.post("/api/storage/upload?pool=isos&name=a.iso", b"x", kind="text/plain")[0], 415)
        self.assertEqual(self.post("/api/storage/upload?pool=isos&name=../a", b"x")[0], 422)
        self.assertEqual(list(self.pool.iterdir()), [])

    def test_storage_actions_answer_with_storage(self):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("POST", "/api/storage/pools", body=json.dumps({"name": "default"}), headers={
            "Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
        response = connection.getresponse()
        answer = json.loads(response.read())
        self.assertEqual(response.status, 200, answer)
        self.assertIn("default", [pool["name"] for pool in answer["storage"]["pools"]])
        self.assertNotIn("applied", answer)


if __name__ == "__main__":
    unittest.main()
