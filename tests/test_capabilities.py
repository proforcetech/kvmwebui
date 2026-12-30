"""What the host can do: reading libvirt, Docker, Caddy and the rest, on newer and older
systems, and the features the UI offers or holds back because of it."""

import copy
import os
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET

from kvmedge import capabilities
from kvmedge.capabilities import Capabilities, gather, parse_domcaps, parse_pool_types, parse_virsh_version, report
from kvmedge.docker import DockerError

HERE = Path(__file__).resolve().parent
DOMCAPS = (HERE / "domcapabilities-q35.xml").read_text()
POOLCAPS = (HERE / "pool-capabilities.xml").read_text()
VIRSH = "virsh -c qemu:///system "
MODERN_VERSION = ("Compiled against library: libvirt 12.0.0\nUsing library: libvirt 12.0.0\nUsing API: QEMU 12.0.0\n"
                  "Running hypervisor: QEMU 10.2.1\nRunning against daemon: 12.0.0\n")
# Ubuntu 22.04's libvirt and QEMU.
JAMMY_VERSION = ("Compiled against library: libvirt 8.0.0\nUsing library: libvirt 8.0.0\nUsing API: QEMU 8.0.0\n"
                 "Running hypervisor: QEMU 6.2.0\nRunning against daemon: 8.0.0\n")


def older_domcaps(backup=None):
    """The real output, as a host without the ovmf and swtpm packages, and with an older libvirt,
    shows it: no UEFI firmware, no TPM emulator, and backup support said or not said."""
    root = ET.fromstring(DOMCAPS)
    os_ = root.find("os")
    os_.remove(os_.find("enum[@name='firmware']"))
    loader = os_.find("loader")
    for value in loader.findall("value"):
        loader.remove(value)
    secure = loader.find("enum[@name='secure']")
    for value in secure.findall("value"):
        if value.text == "yes":
            secure.remove(value)
    backends = root.find("devices/tpm/enum[@name='backendModel']")
    for value in backends.findall("value"):
        if value.text == "emulator":
            backends.remove(value)
    features = root.find("features")
    features.remove(features.find("backup"))
    if backup is not None:
        ET.SubElement(features, "backup", supported="yes" if backup else "no")
    return ET.tostring(root, encoding="unicode")


class FakeProbe:
    def __init__(self, outputs, commands=(), paths=(), files=None, entries=None):
        self.outputs, self.commands, self.paths = outputs, set(commands), set(paths)
        self.files, self.counts = files or {}, entries or {}
        self.ran = []

    def run(self, *command, timeout=20):
        self.ran.append(" ".join(command))
        return self.outputs.get(" ".join(command))

    def which(self, name):
        return name in self.commands

    def exists(self, path):
        return path in self.paths

    def read(self, path):
        return self.files.get(path, "")

    def entries(self, path):
        return self.counts.get(path)


def modern_probe():
    return FakeProbe({
        VIRSH + "version --daemon": MODERN_VERSION,
        VIRSH + "domcapabilities --virttype kvm --machine q35": DOMCAPS.replace("<domain>qemu", "<domain>kvm"),
        VIRSH + "pool-capabilities": POOLCAPS,
        "nft --version": "nftables v1.1.6 (Commodore Bullmoose #7)\n",
        "iptables --version": "iptables v1.8.11 (nf_tables)\n",
        "caddy version": "v2.11.9 h1:ab12=\n",
    }, commands={"swtpm", "openssl", "qemu-img", "zstd", "ssh", "caddy", "virsh", "nft", "iptables"},
        paths={"/dev/kvm", "/usr/sbin/mount.nfs"}, files={"/proc/cpuinfo": "flags : fpu vmx lm\n"},
        entries={"/sys/kernel/iommu_groups": 24})


def jammy_probe():
    """Ubuntu 22.04 without ovmf, swtpm, nfs-common or zstd, with Ubuntu's Caddy."""
    return FakeProbe({
        VIRSH + "version --daemon": JAMMY_VERSION,
        VIRSH + "domcapabilities --virttype kvm --machine q35": older_domcaps(),
        "nft --version": "nftables v1.0.2 (Lester Gooch)\n",
        "iptables --version": "iptables v1.8.7 (legacy)\n",
        "caddy version": "2.6.2\n",
    }, commands={"openssl", "qemu-img", "ssh", "caddy", "virsh", "nft", "iptables"}, paths={"/dev/kvm"},
        files={"/proc/cpuinfo": "flags : fpu svm lm\n"})


def by_id(result):
    return {item["id"]: item for item in result["items"]}


class ParseTests(unittest.TestCase):
    def test_libvirts_version(self):
        self.assertEqual(parse_virsh_version(MODERN_VERSION), {"library": "12.0.0", "daemon": "12.0.0",
                                                               "hypervisor": "QEMU", "hypervisorVersion": "10.2.1"})
        self.assertEqual(parse_virsh_version(JAMMY_VERSION)["hypervisorVersion"], "6.2.0")
        for text in ("", None, "error: failed to connect to the hypervisor"):
            self.assertIsNone(parse_virsh_version(text))

    def test_domain_capabilities(self):
        found = parse_domcaps(DOMCAPS)
        self.assertEqual((found["machine"], found["maxVcpus"], found["efi"], found["secureBoot"], found["backup"]),
                         ("pc-q35-10.2", 4096, True, True, True))
        self.assertEqual(found["tpm"], {"supported": True, "models": ["tpm-tis", "tpm-crb"], "emulator": True,
                                        "versions": ["1.2", "2.0"]})
        old = parse_domcaps(older_domcaps())
        self.assertEqual((old["efi"], old["secureBoot"], old["tpm"]["emulator"], old["backup"]), (False, False, False, None))
        self.assertFalse(parse_domcaps(older_domcaps(backup=False))["backup"])
        # An older libvirt without firmware autoselection still lists the OVMF loaders.
        loaders_only = ET.fromstring(DOMCAPS)
        loaders_only.find("os").remove(loaders_only.find("os/enum[@name='firmware']"))
        self.assertTrue(parse_domcaps(ET.tostring(loaders_only, encoding="unicode"))["efi"])
        for text in ("", None, "<capabilities/>", "not xml"):
            self.assertIsNone(parse_domcaps(text))
        self.assertEqual(found["cpu"], {"hostPassthrough": False, "hostModel": None, "models": []})  # Not listed.
        cpu = parse_domcaps("<domainCapabilities><cpu><mode name='host-passthrough' supported='yes'/>"
                            "<mode name='host-model' supported='no'/><mode name='custom' supported='yes'>"
                            "<model usable='yes'>qemu64</model><model usable='no'>EPYC</model><model>Haswell</model>"
                            "</mode></cpu></domainCapabilities>")["cpu"]
        self.assertEqual(cpu, {"hostPassthrough": True, "hostModel": None, "models": ["Haswell", "qemu64"]})

    def test_pool_types(self):
        self.assertEqual(parse_pool_types(POOLCAPS), ["dir", "fs", "netfs"])
        self.assertIsNone(parse_pool_types(None))


class ReportTests(unittest.TestCase):
    def test_a_modern_host_has_everything(self):
        probe = modern_probe()
        result = report(gather(probe, docker=lambda: {"Version": "28.3.1", "ApiVersion": "1.51"},
                               compose=lambda: "2.37.1"), clock=lambda: 0)
        self.assertEqual(result["checkedAt"], "1970-01-01T00:00:00Z")
        items = by_id(result)
        self.assertEqual({key: item["status"] for key, item in items.items()}, {
            "kvm": "ok", "libvirt": "ok", "qemu": "ok", "uefi": "ok", "secureBoot": "ok", "tpm": "ok",
            "liveBackup": "ok", "nfs": "ok", "pools": "info", "backupTools": "ok", "docker": "ok", "compose": "ok",
            "nftables": "ok", "dockerFirewall": "info", "caddy": "ok", "iommu": "info"})
        self.assertEqual([items[key]["version"] for key in ("libvirt", "qemu", "tpm", "docker", "compose", "nftables",
                                                              "caddy", "iommu")],
                         ["12.0.0", "10.2.1", "2.0", "28.3.1", "2.37.1", "1.1.6", "2.11.9", "24"])
        self.assertEqual(items["dockerFirewall"]["version"], "nf_tables")
        self.assertTrue(all(value["available"] is True for value in result["features"].values()), result["features"])
        self.assertEqual(set(result["features"]), {"vm.create", "vm.uefi", "vm.secureBoot", "vm.tpm", "backups.live",
                                                   "storage.nfs", "docker", "compose", "websites", "cloudflareProxy",
                                                   "vm.clipboard"})
        # Asked with KVM first; QEMU's emulation only if that fails.
        self.assertNotIn(VIRSH + "domcapabilities --virttype qemu --machine q35", probe.ran)

    def test_an_older_host_says_what_to_install(self):
        result = report(gather(jammy_probe(), docker=lambda: {"Version": "20.10.12", "ApiVersion": "1.41"},
                               compose=lambda: None))
        items, features = by_id(result), result["features"]
        self.assertEqual((items["libvirt"]["version"], items["qemu"]["version"]), ("8.0.0", "6.2.0"))
        for key, fix in (("uefi", "sudo apt install ovmf"), ("secureBoot", "sudo apt install ovmf"),
                         ("tpm", "sudo apt install swtpm swtpm-tools"), ("nfs", "sudo apt install nfs-common"),
                         ("compose", "sudo apt install docker-compose-v2")):
            with self.subTest(key=key):
                self.assertEqual((items[key]["status"], items[key]["fix"]), ("missing", fix))
        self.assertEqual((features["vm.uefi"]["available"], features["vm.tpm"]["available"]), (False, False))
        self.assertIn("sudo apt install ovmf", features["vm.uefi"]["reason"])
        # libvirt 8.0 can't add QEMU's clipboard agent.
        self.assertEqual(features["vm.clipboard"]["available"], False)
        self.assertIn("libvirt 8.4", features["vm.clipboard"]["reason"])
        self.assertEqual(features["storage.nfs"], {"available": False, "reason": "This host can't mount NFS shares yet. "
                                                   "Install its NFS client: sudo apt install nfs-common"})
        # This libvirt doesn't say whether it can back up running VMs: that's left to the backup to find out.
        self.assertEqual((items["liveBackup"]["status"], features["backups.live"]["available"]), ("unknown", None))
        self.assertEqual((items["backupTools"]["status"], items["backupTools"]["fix"]), ("limited", "sudo apt install zstd"))
        self.assertEqual((items["caddy"]["status"], items["caddy"]["version"]), ("limited", "2.6.2"))
        self.assertFalse(features["cloudflareProxy"]["available"])
        self.assertTrue(features["websites"]["available"])
        self.assertEqual(items["dockerFirewall"]["version"], "legacy")
        self.assertEqual(items["iommu"]["status"], "info")
        self.assertEqual((items["docker"]["version"], features["compose"]["available"]), ("20.10.12", False))

    def test_a_libvirt_that_says_it_cant_back_up_running_vms(self):
        probe = jammy_probe()
        probe.outputs[VIRSH + "domcapabilities --virttype kvm --machine q35"] = older_domcaps(backup=False)
        result = report(gather(probe))
        self.assertEqual(by_id(result)["liveBackup"]["status"], "missing")
        self.assertEqual(result["features"]["backups.live"]["available"], False)
        self.assertIn("shut it down first", result["features"]["backups.live"]["reason"])

    def test_a_bare_host(self):
        result = report(gather(FakeProbe({})))
        items, features = by_id(result), result["features"]
        self.assertEqual([items[key]["status"] for key in ("kvm", "libvirt", "nftables", "docker", "caddy")],
                         ["missing"] * 5)
        self.assertIn("Intel VT-x or AMD-V", items["kvm"]["fix"])
        self.assertEqual(features["vm.create"]["available"], False)
        # Nothing to ask about firmware without libvirt: unknown, not missing.
        self.assertEqual([features[key]["available"] for key in ("vm.uefi", "vm.tpm", "backups.live")], [None] * 3)
        self.assertEqual((features["docker"]["available"], features["compose"]["available"]), (False, False))
        self.assertEqual((features["websites"]["available"], features["cloudflareProxy"]["available"]), (False, False))
        self.assertNotIn("dockerFirewall", items)
        self.assertEqual(items["backupTools"]["status"], "missing")

    def test_without_kvm_acceleration_qemu_still_describes_the_firmware(self):
        probe = modern_probe()
        del probe.outputs[VIRSH + "domcapabilities --virttype kvm --machine q35"]
        probe.outputs[VIRSH + "domcapabilities --virttype qemu --machine q35"] = DOMCAPS
        result = report(gather(probe))
        self.assertEqual(by_id(result)["kvm"]["status"], "unknown")
        self.assertTrue(result["features"]["vm.uefi"]["available"])

    def test_docker_that_doesnt_answer(self):
        def refuses():
            raise DockerError("Cannot connect to the Docker daemon")

        result = report(gather(modern_probe(), docker=refuses, compose=lambda: "2.37.1"))
        self.assertEqual(by_id(result)["docker"]["status"], "missing")
        self.assertIn("Cannot connect", result["features"]["docker"]["reason"])
        self.assertEqual(result["features"]["compose"], {"available": False, "reason": "Compose needs Docker."})
        self.assertEqual(report(gather(modern_probe(), docker=lambda: None))["features"]["docker"]["available"], False)

    def test_a_caddy_that_doesnt_say_its_version(self):
        probe = modern_probe()
        probe.outputs["caddy version"] = "something else\n"
        result = report(gather(probe))
        self.assertEqual(by_id(result)["caddy"]["status"], "unknown")
        self.assertIsNone(result["features"]["cloudflareProxy"]["available"])

    def test_every_item_is_well_formed(self):
        for probe in (modern_probe(), jammy_probe(), FakeProbe({})):
            for item in report(gather(probe))["items"]:
                self.assertIn(item["status"], capabilities.STATUSES)
                self.assertTrue(item["label"] and item["detail"] and item["area"], item)
                if item["status"] in ("ok", "info"):
                    self.assertIsNone(item["fix"], item)


class CacheTests(unittest.TestCase):
    def test_kept_for_a_while_unless_asked_again(self):
        calls, now = [], [0.0]

        def counted():
            calls.append(1)
            return gather(FakeProbe({}))

        cache = Capabilities(gather=counted, clock=lambda: now[0], seconds=300)
        first = cache.get()
        self.assertIs(cache.get(), first)
        cache.get(refresh=True)
        now[0] += 301
        cache.get()
        self.assertEqual(len(calls), 3)


class ProbeTests(unittest.TestCase):
    def test_the_real_probe_never_raises(self):
        probe = capabilities.Probe()
        self.assertIsNone(probe.run("kvm-edge-no-such-command"))
        self.assertIsNone(probe.run("false"))
        self.assertEqual(probe.run("echo", "hi"), "hi\n")
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "a").touch()
            self.assertEqual(probe.entries(directory), 1)
            self.assertIsNone(probe.entries(os.path.join(directory, "missing")))
            self.assertEqual(probe.read(os.path.join(directory, "missing")), "")


class AgentTests(unittest.TestCase):
    def test_the_agent_command(self):
        from kvmedge.agent import Agent
        from kvmedge.applier import Applier
        from tests.fakes import FakeHost
        from tests.test_agent import Clock

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            asked = []
            cache = Capabilities(gather=lambda: asked.append(1) or gather(modern_probe()))
            agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "state.json",
                          clock=Clock(), capabilities=cache)
            self.addCleanup(agent.stop)
            reply = agent.handle({"command": "capabilities", "refresh": False})
            self.assertTrue(reply["ok"], reply)
            self.assertTrue(reply["capabilities"]["features"]["vm.uefi"]["available"])
            agent.handle({"command": "capabilities", "refresh": True})
            self.assertEqual(len(asked), 2)
            self.assertFalse(agent.handle({"command": "capabilities", "refresh": "yes"})["ok"])
            self.assertFalse(agent.handle({"command": "capabilities"})["ok"])


if __name__ == "__main__":
    unittest.main()
