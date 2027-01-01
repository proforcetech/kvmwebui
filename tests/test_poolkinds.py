import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree as ET

from kvmedge import poolkinds, storage, volumes
from kvmedge.machines import VmError
from kvmedge.poolkinds import smb_credentials, volume_groups
from kvmedge.tasks import Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeLibvirt, Result


WEB = "11111111-1111-1111-1111-111111111111"
GIB = 2 ** 30


class FakeLvm:
    """vgs and lvs as the agent runs them: groups, and each group's volumes with lv_attr."""

    def __init__(self):
        self.groups = {"vmdata": 500 * GIB, "ubuntu-vg": 100 * GIB, "thin": 50 * GIB}
        self.volumes = [("ubuntu-vg", "ubuntu-lv", "-wi-ao----"), ("ubuntu-vg", "swap", "-wi-ao----"),
                        ("vmdata", "web-disk", "-wi-ao----"), ("vmdata", "spare", "-wi-a-----"),
                        ("thin", "pool0", "twi-a-tz--")]
        self.calls = []

    def __call__(self, *command, check=True):
        self.calls.append(command)
        if command[0] == "vgs":
            return Result(0, "".join(f"  {name}|{size}|{size // 2}\n" for name, size in self.groups.items()))
        if command[0] == "lvs" and "lv_attr" == command[-2]:
            path = command[-1]
            found = [attr for group, name, attr in self.volumes if f"/dev/{group}/{name}" == path]
            return Result(0, f"  {found[0]}\n") if found else Result(5, stderr="not found")
        if command[0] == "lvs":
            return Result(0, "".join(f"  {group}|{name}|/dev/{group}/{name}|{attr}\n" for group, name, attr in self.volumes))
        raise AssertionError(command)


class Fixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/dev/vmdata/web-disk", "disk", "raw")])
        self.lvm = FakeLvm()
        self.storage = Storage(self.libvirt.run, self.root / "uploads", tasks=Tasks(log=lambda _: None), log=lambda _: None)
        self.storage.system = self.lvm
        # The host has ubuntu-lv mounted and swaps on swap.
        self.storage.devices = lambda: {"/dev/ubuntu-vg/ubuntu-lv", "/dev/ubuntu-vg/swap"}
        self.storage.smb_dir = self.root / "smb"
        # Temporary directories live in /tmp, which pools otherwise can't use.
        trees = mock.patch.object(volumes, "SYSTEM_TREES", tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp"))
        trees.start()
        self.addCleanup(trees.stop)
        patch = mock.patch("kvmedge.poolkinds.host_devices", self.storage.devices)
        patch.start()
        self.addCleanup(patch.stop)


class LvmTests(Fixture):
    def test_which_groups_can_be_pools(self):
        groups = volume_groups(self.lvm, {"/dev/vmdata/web-disk"}, self.storage.devices)["groups"]
        found = {group["name"]: group for group in groups}
        self.assertTrue(found["vmdata"]["usable"])  # web-disk is open, but by a VM.
        self.assertEqual((found["vmdata"]["size"], found["vmdata"]["volumes"]), (500 * GIB, 2))
        self.assertIn("The host uses ubuntu-lv, swap in it", found["ubuntu-vg"]["reason"])
        self.assertIn("thin volumes", found["thin"]["reason"])
        # Open by something other than a VM: the host's.
        found = {group["name"]: group for group in volume_groups(self.lvm, set(), self.storage.devices)["groups"]}
        self.assertIn("web-disk", found["vmdata"]["reason"])
        failing = lambda *command, check=True: (_ for _ in ()).throw(OSError("vgs isn't installed"))  # noqa: E731
        self.assertFalse(volume_groups(failing, set(), set)["available"])

    def test_adopting_a_group_formats_nothing(self):
        answer = self.storage.pool_create("fast", "lvm", group="vmdata")
        self.assertIn("logical volumes in vmdata", answer["notes"][0])
        self.assertIn("The 2 already in it", answer["notes"][1])
        self.assertIn(["pool-define-as", "fast", "logical", "--source-name", "vmdata", "--target", "/dev/vmdata"],
                      self.libvirt.commands)
        self.assertNotIn("pool-build", [words[0] for words in self.libvirt.commands])
        self.assertTrue(self.libvirt.pools["fast"]["active"])
        for group, message in [("ubuntu-vg", "can't be a pool. The host uses"), ("nope", "no volume group called nope"),
                               ("../x", "Choose a volume group"), ("vmdata", "already pool fast")]:
            with self.subTest(group=group), self.assertRaisesRegex(VmError, message):
                self.storage.pool_create(f"other-{len(group)}", "lvm", group=group)

    def test_volumes_in_an_lvm_pool(self):
        self.storage.pool_create("fast", "lvm", group="vmdata")
        with self.assertRaisesRegex(VmError, "LVM pool are raw"):
            self.storage.volume_create("fast", "db", 10, "qcow2")
        self.storage.volume_create("fast", "db", 10, "raw")
        self.assertIn(["vol-create-as", "fast", "db", "10G"], self.libvirt.commands)
        self.libvirt.add_volume("/dev/vmdata/spare", "fast", format="raw")
        self.lvm.volumes[3] = ("vmdata", "spare", "-wi-ao----")  # Opened on the host meanwhile.
        with self.assertRaisesRegex(VmError, "has spare open or mounted"):
            self.storage.volume_delete("fast", "spare")
        with self.assertRaisesRegex(VmError, "web uses disks or ISOs in fast"):
            self.storage.pool_remove("fast")
        del self.libvirt.domains[WEB]
        answer = self.storage.pool_remove("fast")
        self.assertEqual(answer["notes"], ["Its logical volumes are still in volume group vmdata."])


class SmbTests(Fixture):
    def test_a_share_with_a_password(self):
        with mock.patch("kvmedge.poolkinds.smb_client", return_value=True):
            answer = self.storage.pool_create("nas", "smb", str(self.root / "mnt"), "nas.lan", "/vms/kvm/", username="kvm",
                                              password="s3cret, with comma", domain="WORKGROUP")
        self.assertIn("read and write", answer["notes"][0])
        credentials = self.root / "smb" / "nas.credentials"
        self.assertEqual(credentials.read_text(), "username=kvm\npassword=s3cret, with comma\ndomain=WORKGROUP\n")
        self.assertEqual((credentials.stat().st_mode & 0o777, credentials.parent.stat().st_mode & 0o777), (0o600, 0o700))
        definition = self.libvirt.defined_pool
        self.assertNotIn("s3cret", definition)  # libvirt readers never see it.
        root = ET.fromstring(definition)
        self.assertEqual((root.find("source/dir").get("path"), root.find("source/format").get("type")), ("vms/kvm", "cifs"))
        options = [option.get("name") for option in root.iter(f"{{{poolkinds.FS_NAMESPACE}}}option")]
        self.assertEqual(options[:4], [f"credentials={credentials}", "nobrl", "file_mode=0660", "dir_mode=0770"])
        self.assertTrue(self.libvirt.pools["nas"]["active"])
        self.storage.pool_remove("nas")
        self.assertFalse(credentials.exists())

    def test_guests_and_refusals(self):
        with mock.patch("kvmedge.poolkinds.smb_client", return_value=True):
            self.storage.pool_create("public", "smb", str(self.root / "pub"), "192.168.1.20", "isos")
            self.assertIn("name=\"guest\"", self.libvirt.defined_pool.replace("'", '"'))
            self.assertFalse((self.root / "smb" / "public.credentials").exists())
            for arguments, options, message in [
                (("nas", "smb", "", "", "vms"), {}, "Enter the SMB server"),
                (("nas", "smb", "", "nas.lan", "../etc"), {}, "share's name"),
                (("nas", "smb", "", "nas.lan", "vms"), {"username": "a", "password": "x\nusername=root"}, "line breaks"),
                (("nas", "smb", "", "nas.lan", "vms"), {"username": "a", "domain": "bad domain"}, "workgroup"),
            ]:
                with self.subTest(arguments=arguments, options=options), self.assertRaisesRegex(VmError, message):
                    self.storage.pool_create(*arguments, **options)
        with mock.patch("kvmedge.poolkinds.smb_client", return_value=False), self.assertRaisesRegex(VmError, "cifs-utils"):
            self.storage.pool_create("nas", "smb", "", "nas.lan", "vms")

    def test_a_share_that_wont_mount_leaves_nothing(self):
        self.libvirt.refuse["pool-start"] = "mount error(13): Permission denied"
        with mock.patch("kvmedge.poolkinds.smb_client", return_value=True), self.assertRaisesRegex(VmError, "Permission denied"):
            self.storage.pool_create("nas", "smb", str(self.root / "mnt"), "nas.lan", "vms", username="kvm", password="x")
        self.assertNotIn("nas", self.libvirt.pools)
        self.assertFalse((self.root / "smb" / "nas.credentials").exists())

    def test_credentials(self):
        self.assertIsNone(smb_credentials("", "", ""))
        self.assertEqual(smb_credentials("a", "", ""), "username=a\npassword=\n")


class LifecycleTests(Fixture):
    def test_stopping_and_rescanning(self):
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.domains[WEB].update(state="running")
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["xml"].replace("/dev/vmdata/web-disk", "/images/web.qcow2")
        with self.assertRaisesRegex(VmError, "web is running from default"):
            self.storage.pool_stop("default")
        self.libvirt.domains[WEB].update(state="shut off")
        self.storage.pool_stop("default")
        self.assertFalse(self.libvirt.pools["default"]["active"])
        self.libvirt.pools["default"]["active"] = True
        self.storage.pool_refresh("default")
        self.assertIn(["pool-refresh", "default"], self.libvirt.commands)
        with self.assertRaisesRegex(VmError, "no storage pool called nope"):
            self.storage.pool_refresh("nope")

    def test_how_much_volumes_could_grow_to(self):
        self.libvirt.add_volume("/images/a.qcow2", capacity=80 * GIB)
        self.libvirt.add_volume("/images/b.qcow2", capacity=40 * GIB)
        pool = storage.gather([], self.libvirt.read)["pools"][0]
        self.assertEqual(pool["provisioned"], 120 * GIB)


if __name__ == "__main__":
    unittest.main()
