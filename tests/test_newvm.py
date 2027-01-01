"""New VMs: the seed ISO writer, cloud-init settings, cloud images, and creating VMs."""

import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest
from xml.etree import ElementTree as ET

from kvmedge import cloudinit, seediso, storage, vms
from kvmedge.machines import Machines, VmError
from kvmedge.newvm import Creator, domain_xml
from kvmedge.volumes import Storage
from tests.fakes import FakeLibvirt

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl aaron@laptop"


def read_iso(image):
    """{name: bytes} from an ISO's Joliet directory, plus its primary label: an
    independent reader, so the writer isn't only checked against itself."""
    def sector(number):
        return image[number * 2048:(number + 1) * 2048]
    primary, joliet = sector(16), sector(17)
    assert primary[:6] == b"\x01CD001" and joliet[:6] == b"\x02CD001" and joliet[88:91] == b"%/E"
    assert sector(18)[:6] == b"\xffCD001"
    total = struct.unpack("<I", primary[80:84])[0]
    assert total * 2048 == len(image) and struct.unpack(">I", primary[84:88])[0] == total
    root = struct.unpack("<I", joliet[158:162])[0]
    listing, files, offset = sector(root), {}, 0
    while offset < len(listing) and listing[offset]:
        length = listing[offset]
        extent, size = struct.unpack("<I", listing[offset + 2:offset + 6])[0], struct.unpack("<I", listing[offset + 10:offset + 14])[0]
        name_length = listing[offset + 32]
        name = listing[offset + 33:offset + 33 + name_length]
        if name not in (b"\x00", b"\x01"):
            files[name.decode("utf-16-be")] = image[extent * 2048:extent * 2048 + size]
        offset += length
    return primary[40:72].decode().strip(), files


def wait(job_list, job_id):
    for _ in range(300):
        job = next(item for item in job_list()["jobs"] if item["id"] == job_id)
        if job["state"] != "running":
            return job
        time.sleep(0.01)
    raise AssertionError("The job didn't finish.")


class SeedTests(unittest.TestCase):
    def test_the_iso_holds_the_files_under_their_own_names(self):
        files = {"user-data": b"#cloud-config\n{}\n", "meta-data": b"x" * 5000, "network-config": b""}
        label, found = read_iso(seediso.build(files))
        self.assertEqual((label, found), ("cidata", files))

    def test_short_names_stay_unique(self):
        taken = set()
        self.assertEqual([seediso.short_name(name, taken) for name in ("user-data", "user-data2", "user_dat")],
                         [b"USER_DAT.;1", b"USER_DA2.;1", b"USER_DA3.;1"])
        with self.assertRaises(ValueError):
            seediso.build({"../etc": b""})

    def test_password_hashes_match_shadows_format(self):
        # The examples from the SHA-crypt specification.
        self.assertEqual(cloudinit.sha512_crypt("Hello world!", "saltstring"),
                         "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1")
        self.assertEqual(cloudinit.sha512_crypt("Hello world!", "saltstringsaltstring", rounds=10000),
                         "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.")
        self.assertNotEqual(cloudinit.sha512_crypt("same"), cloudinit.sha512_crypt("same"))  # Random salts.

    def test_user_data_is_json_after_the_cloud_config_line(self):
        label, files = read_iso(cloudinit.seed("Web Server", "admin", [KEY + "\n", ""], "a long password"))
        text = files["user-data"].decode()
        self.assertTrue(text.startswith("#cloud-config\n"))
        config = json.loads(text.split("\n", 1)[1])
        user = config["users"][0]
        self.assertEqual((config["hostname"], user["name"], user["ssh_authorized_keys"], user["lock_passwd"]),
                         ("web-server", "admin", [KEY], False))
        self.assertTrue(user["passwd"].startswith("$6$"))
        self.assertNotIn("a long password", text)
        self.assertFalse(config["ssh_pwauth"])
        meta = json.loads(files["meta-data"])
        self.assertEqual(meta["local-hostname"], "web-server")

    def test_settings_are_checked(self):
        for user, keys, password, message in [
                ("root", [KEY], None, "user name"), ("Admin", [KEY], None, "user name"),
                ("admin", ["ssh-ed25519 AAAA\nruncmd: [reboot]"], None, "isn't an SSH public key"),
                ("admin", ["not a key"], None, "isn't an SSH public key"),
                ("admin", [], "short", "8 to 128"), ("admin", [], "line\nbreak", "8 to 128"),
                ("admin", [], None, "SSH key or a password"), ("admin", [KEY] * 11, None, "up to 10")]:
            with self.subTest(user=user, keys=keys, password=password), self.assertRaisesRegex(cloudinit.SeedError, message):
                cloudinit.check(user, keys, password)
        self.assertEqual(cloudinit.hostname("..."), "vm")


class Opener:
    def __init__(self, files):
        self.files = files
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request.full_url)
        return Response(self.files[request.full_url])


class Response(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *details):
        self.close()


class CloudImageTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.images = Path(self.handle.name) / "images"
        self.images.mkdir()
        self.libvirt = FakeLibvirt()
        self.original = storage.STANDARD_POOLS["default"]["path"]
        storage.STANDARD_POOLS["default"]["path"] = str(self.images)
        self.image = b"qcow2 image" * 500
        entry = storage.CLOUD_IMAGES["debian-13"]
        self.sums = entry["base"] + entry["sums"]
        self.opener = Opener({
            self.sums: f"{'1' * 128}  other.qcow2\n{hashlib.sha512(self.image).hexdigest()}  {entry['file']}\n".encode(),
            entry["base"] + entry["file"]: self.image,
        })
        self.storage = Storage(self.libvirt.run, Path(self.handle.name) / "uploads", opener=self.opener, log=lambda _: None)

    def tearDown(self):
        storage.STANDARD_POOLS["default"]["path"] = self.original
        self.handle.cleanup()

    def test_an_image_is_checked_against_the_published_list(self):
        job = self.storage.cloud_image("debian-13")["job"]
        self.assertEqual(wait(self.storage.list_jobs, job["id"])["state"], "done")
        self.assertEqual((self.images / "debian-13-genericcloud-amd64.qcow2").read_bytes(), self.image)
        self.assertTrue(self.libvirt.pools["default"]["active"])  # Created on the way.
        self.assertEqual(self.opener.requests[0], self.sums)

    def test_a_changed_image_is_deleted(self):
        entry = storage.CLOUD_IMAGES["debian-13"]
        self.opener.files[entry["base"] + entry["file"]] = b"tampered"
        job = self.storage.cloud_image("debian-13")["job"]
        done = wait(self.storage.list_jobs, job["id"])
        self.assertEqual(done["state"], "failed")
        self.assertIn("SHA-512 checksum doesn't match", done["error"])
        self.assertEqual(list(self.images.iterdir()), [])

    def test_unknown_images_and_missing_checksums_are_refused(self):
        with self.assertRaisesRegex(VmError, "offers these cloud images"):
            self.storage.cloud_image("https://example.org/evil.qcow2")
        self.opener.files[self.sums] = b"nothing here\n"
        with self.assertRaisesRegex(VmError, "doesn't mention"):
            self.storage.cloud_image("debian-13")


class CreateTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.images = Path(self.handle.name) / "images"
        self.images.mkdir()
        self.libvirt = FakeLibvirt()
        self.libvirt.pools["default"] = {"path": str(self.images), "type": "dir", "active": True, "autostart": True}
        self.libvirt.add_volume(f"{self.images}/debian-13-genericcloud-amd64.qcow2", capacity=3 * 2 ** 30)
        self.libvirt.add_volume("/isos/win11.iso", pool="isos", format="iso")
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)
        self.storage = Storage(self.libvirt.run, Path(self.handle.name) / "uploads", log=lambda _: None)
        self.which = {"swtpm": "/usr/bin/swtpm"}
        self.creator = Creator(self.machines, self.storage, which=self.which.get, arch=lambda: "x86_64",
                               log=lambda _: None)

    def tearDown(self):
        self.handle.cleanup()

    def cloud(self, **changes):
        arguments = {"name": "web", "vcpus": 2, "memoryMiB": 2048, "firmware": "bios",
                     "disk": {"pool": "default", "sizeGiB": 20},
                     "install": {"kind": "cloud", "pool": "default", "name": "debian-13-genericcloud-amd64.qcow2",
                                 "user": "admin", "sshKeys": [KEY], "password": None},
                     "network": "kvm-edge", "mac": "52:54:00:aa:bb:cc", "autostart": True, "start": True}
        arguments.update(changes)
        return arguments

    def test_a_vm_from_a_cloud_image(self):
        result = self.creator.create(**self.cloud())
        uuid = result["vm"]["uuid"]
        domain = self.libvirt.domains[uuid]
        self.assertEqual((domain["name"], domain["state"], domain["autostart"]), ("web", "running", True))
        parsed = vms.parse_domain(domain["xml"])
        self.assertEqual((parsed["vcpus"], parsed["memoryMiB"], parsed["firmware"]), (2, 2048, "BIOS"))
        self.assertEqual([(d["target"], d["device"], d["source"]["path"]) for d in parsed["disks"]],
                         [("vda", "disk", f"{self.images}/web.qcow2"), ("sda", "cdrom", f"{self.images}/web-cidata.iso")])
        self.assertEqual([(n["mac"], n["network"], n["model"]) for n in parsed["interfaces"]],
                         [("52:54:00:aa:bb:cc", "kvm-edge", "virtio")])
        overlay = self.libvirt.volumes[f"{self.images}/web.qcow2"]
        self.assertEqual((overlay["backing"], overlay["capacity"]),
                         (f"{self.images}/debian-13-genericcloud-amd64.qcow2", 20 * 2 ** 30))
        seed = self.images / "web-cidata.iso"
        self.assertEqual(oct(seed.stat().st_mode & 0o777), "0o600")
        label, files = read_iso(seed.read_bytes())
        self.assertIn(KEY, files["user-data"].decode())
        self.assertIn("Sign in as admin", result["notes"][-1])

    def test_deleting_it_can_take_its_seed_but_not_shared_isos(self):
        uuid = self.creator.create(**self.cloud(start=False))["vm"]["uuid"]
        self.libvirt.domains[uuid]["xml"] = self.libvirt.domains[uuid]["live"] = self.libvirt.domains[uuid]["xml"].replace(
            "</devices>", "<disk type='file' device='cdrom'><source file='/isos/win11.iso'/><target dev='sdb' bus='sata'/>"
            "</disk></devices>")
        listing = vms.gather(self.libvirt.read)["vms"]
        offered = {disk["target"]: disk["removable"] for disk in vms.removable_disks(uuid, listing, self.libvirt.read)}
        self.assertEqual(offered, {"vda": True, "sda": True})  # Not the shared installer ISO.
        result = self.machines.delete(uuid, ["vda", "sda"])
        self.assertEqual(sorted(result["deletedDisks"]), sorted([f"{self.images}/web.qcow2", f"{self.images}/web-cidata.iso"]))
        self.assertFalse((self.images / "web-cidata.iso").exists())
        self.assertIn("/isos/win11.iso", self.libvirt.volumes)
        with self.assertRaisesRegex(VmError, "no disk called sdb"):
            other = self.creator.create(**self.cloud(name="db", mac="52:54:00:aa:bb:cd", start=False))["vm"]["uuid"]
            self.libvirt.domains[other]["xml"] = self.libvirt.domains[other]["xml"].replace(
                "</devices>", "<disk type='file' device='cdrom'><source file='/isos/win11.iso'/><target dev='sdb' bus='sata'/>"
                "</disk></devices>")
            self.machines.delete(other, ["sdb"])

    def test_a_windows_vm_from_an_iso(self):
        result = self.creator.create(**self.cloud(
            name="win11", vcpus=4, memoryMiB=8192, firmware="uefi", disk={"pool": "default", "sizeGiB": 64},
            install={"kind": "iso", "pool": "isos", "name": "win11.iso", "guest": "windows"}, start=False))
        domain = self.libvirt.domains[result["vm"]["uuid"]]
        self.assertEqual(domain["state"], "shut off")
        root = ET.fromstring(domain["xml"])
        self.assertEqual(root.find("os").get("firmware"), "efi")
        self.assertEqual([d.find("target").get("dev") for d in root.findall("devices/disk")], ["sda", "sdb"])
        self.assertEqual(root.find("devices/interface/model").get("type"), "e1000e")
        self.assertIsNotNone(root.find("devices/tpm"))
        self.assertIsNotNone(root.find("features/hyperv"))
        self.assertEqual(self.libvirt.volumes[f"{self.images}/win11.qcow2"]["backing"], None)

    def test_a_windows_vm_can_get_the_virtio_drivers_in_a_second_drive(self):
        self.libvirt.add_volume("/isos/virtio-win.iso", pool="isos", format="iso")
        install = {"kind": "iso", "pool": "isos", "name": "win11.iso", "guest": "windows",
                   "drivers": {"pool": "isos", "name": "virtio-win.iso"}}
        result = self.creator.create(**self.cloud(name="win11", firmware="uefi", install=install, start=False))
        root = ET.fromstring(self.libvirt.domains[result["vm"]["uuid"]]["xml"])
        self.assertEqual([(d.get("device"), d.find("source").get("file").rsplit("/", 1)[-1])
                          for d in root.findall("devices/disk")[1:]], [("cdrom", "win11.iso"), ("cdrom", "virtio-win.iso")])
        for drivers, message in [({"pool": "isos", "name": "win11.iso"}, "other than the installer"),
                                 ({"pool": "isos"}, "the drivers ISO"), ({"pool": "isos", "name": "nope.iso"}, "no volume")]:
            with self.subTest(drivers), self.assertRaisesRegex(VmError, message):
                self.creator.create(**self.cloud(name="win12", firmware="uefi", mac="52:54:00:aa:bb:cd",
                                                 install={**install, "drivers": drivers}))
        self.assertNotIn("win12", [d["name"] for d in self.libvirt.domains.values()])

    def test_windows_without_swtpm_says_how_to_get_it(self):
        del self.which["swtpm"]
        result = self.creator.create(**self.cloud(
            name="win11", firmware="uefi", install={"kind": "iso", "pool": "isos", "name": "win11.iso", "guest": "windows"}))
        self.assertIsNone(ET.fromstring(self.libvirt.domains[result["vm"]["uuid"]]["xml"]).find("devices/tpm"))
        self.assertIn("swtpm", result["notes"][0])

    def test_requests_are_checked_before_anything_is_made(self):
        self.libvirt.add("db", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", interfaces=[("52:54:00:00:00:02", "kvm-edge")])
        cases = [
            ({"name": "db"}, "already a VM called db"),
            ({"name": "../x"}, "Name the VM"),
            ({"vcpus": 64}, "between 1 and 8 vCPUs"),
            ({"mac": "52:54:00:00:00:02"}, "already uses MAC"),
            ({"mac": "02:00:00:00:00:01"}, "starting 52:54:00"),
            ({"network": "lan"}, "no libvirt network called lan"),
            ({"disk": {"pool": "default", "sizeGiB": 2}}, "needs at least 3 GiB"),
            ({"disk": {"pool": "default"}}, "the disk"),
            ({"install": {"kind": "url", "url": "https://x"}}, "cloud image or an installer ISO"),
            ({"install": {"kind": "iso", "pool": "isos", "name": "win11.iso", "guest": "windows"}}, "needs UEFI"),
            ({"install": {"kind": "cloud", "pool": "default", "name": "debian-13-genericcloud-amd64.qcow2",
                          "user": "root", "sshKeys": [KEY], "password": None}}, "user name"),
            ({"install": {"kind": "cloud", "pool": "isos", "name": "win11.iso", "user": "admin", "sshKeys": [KEY],
                          "password": None}}, "isn't a disk image"),
            ({"firmware": "coreboot"}, "BIOS or UEFI"),
        ]
        before = set(self.libvirt.volumes)
        for changes, message in cases:
            with self.subTest(changes), self.assertRaisesRegex(VmError, message):
                self.creator.create(**self.cloud(**changes))
        self.assertEqual(set(self.libvirt.volumes), before)
        self.assertEqual(list(self.images.iterdir()), [])

    def test_an_image_built_on_a_host_file_is_refused(self):
        self.libvirt.add_volume(f"{self.images}/evil.qcow2", backing="/dev/sda")
        install = self.cloud()["install"] | {"name": "evil.qcow2"}
        with self.assertRaisesRegex(VmError, "isn't in a storage pool"):
            self.creator.create(**self.cloud(install=install))
        self.assertNotIn(f"{self.images}/web.qcow2", self.libvirt.volumes)

    def test_a_refused_definition_removes_the_disk_and_seed(self):
        self.libvirt.refuse["define"] = "error: unsupported configuration: Domain requires KVM, but it is not available"
        with self.assertRaisesRegex(VmError, "requires KVM"):
            self.creator.create(**self.cloud())
        self.assertNotIn(f"{self.images}/web.qcow2", self.libvirt.volumes)
        self.assertNotIn(f"{self.images}/web-cidata.iso", self.libvirt.volumes)
        self.assertFalse((self.images / "web-cidata.iso").exists())

    def test_leftover_volumes_get_new_names(self):
        self.libvirt.add_volume(f"{self.images}/web.qcow2")
        self.creator.create(**self.cloud())
        self.assertIn(f"{self.images}/web-2.qcow2", self.libvirt.volumes)

    def test_other_hosts_are_told_plainly(self):
        self.creator.arch = lambda: "aarch64"
        with self.assertRaisesRegex(VmError, "x86-64"):
            self.creator.create(**self.cloud())

    def test_definitions_are_ones_libvirt_reads_back(self):
        xml = domain_xml("web", 2, 2048, "uefi", ("/i/web.qcow2", "qcow2"), ["/i/seed.iso"], "kvm-edge", "52:54:00:aa:bb:cc")
        parsed = vms.parse_domain(xml.replace("<name>", "<uuid>11111111-2222-3333-4444-555555555555</uuid><name>"))
        self.assertEqual((parsed["firmware"], parsed["graphics"]), ("UEFI", ["vnc"]))
        root = ET.fromstring(xml)
        self.assertEqual(root.find("devices/graphics/listen").get("type"), "socket")  # Never a network port.
        self.assertEqual(len(root.findall("devices/controller[@model='pcie-root-port']")), 8)

    def test_the_q35_root_is_pci_controller_zero(self):
        xml = domain_xml("web", 2, 2048, "bios", ("/i/web.qcow2", "qcow2"), [], "kvm-edge", "52:54:00:aa:bb:cc")
        pci = [(c.get("index"), c.get("model")) for c in ET.fromstring(xml).findall("devices/controller[@type='pci']")]
        self.assertEqual(pci[0], ("0", "pcie-root"))
        self.assertEqual(pci[1:], [(str(index), "pcie-root-port") for index in range(1, 9)])


if __name__ == "__main__":
    unittest.main()
