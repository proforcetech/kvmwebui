"""install.sh's look at the host: what it finds, and what it installs or leaves alone."""

import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

from kvmedge import hostsetup
from kvmedge.hostsetup import parse_candidates, parse_listeners, plan


ROOT = Path(__file__).resolve().parent.parent
UBUNTU_2404 = 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n'


def facts(**changes):
    """A fresh Ubuntu 24.04 server with hardware virtualization and nothing else installed."""
    found = {"os": hostsetup.parse_os_release(UBUNTU_2404), "arch": "x86_64", "port": 8080, "virtualization": ["vmx"],
             "devKvm": True, "otherHypervisors": [], "dpkg": True,
             "packages": {"iproute2": "6.1", "openssl": "3.0", "openssh-client": "9.6"}, "snaps": [],
             "commands": {"apt-get": True, "systemctl": True}, "active": {}, "composeV2": False, "vms": None,
             "networks": None, "bridges": [], "listeners": {"22": ["sshd"]}, "ufw": False, "ufwForward": None}
    found.update(changes)
    return found


class PlanTests(unittest.TestCase):
    def test_a_fresh_server_gets_kvm_docker_and_caddy(self):
        result = plan(facts())
        self.assertEqual(result["required"], ["nftables", "libvirt-daemon-system", "libvirt-clients", "dnsmasq-base",
                                              "qemu-system-x86", "qemu-utils", "ovmf"])
        self.assertEqual(result["optional"], ["swtpm", "swtpm-tools", "zstd", "docker.io", "docker-compose-v2", "git", "caddy"])
        self.assertEqual((result["warnings"], result["errors"]), ([], []))
        self.assertIn("Ubuntu 24.04.3 LTS, x86_64", result["notes"])

    def test_choices_leave_parts_out(self):
        result = plan(facts(), kvm=False, docker=False, caddy=False)
        self.assertEqual(result["required"], ["nftables", "libvirt-daemon-system", "libvirt-clients", "dnsmasq-base"])
        self.assertEqual(result["optional"], ["qemu-utils", "zstd"])  # Backups still need qemu-img.

    def test_what_is_installed_is_left_alone(self):
        installed = {name: "1" for name in hostsetup.BASE + hostsetup.KVM_X86 + hostsetup.TPM + hostsetup.BACKUP_TOOLS
                     + ["docker-ce", "docker-compose-plugin"]}
        result = plan(facts(packages=installed, composeV2=True, vms=3, networks=["default"],
                            commands={"apt-get": True, "systemctl": True, "virsh": True, "docker": True, "caddy": True},
                            active={"caddy": True}))
        self.assertEqual(result["required"] + result["optional"], [])
        notes = "\n".join(result["notes"])
        self.assertIn("libvirt: installed, with 3 VMs and networks default, left as they are", notes)
        self.assertIn("Docker: installed (docker-ce 1), left as it is", notes)
        self.assertIn("Caddy: installed", notes)

    def test_compose_comes_from_where_docker_did(self):
        ubuntu = plan(facts(packages={"docker.io": "27"}, commands={"apt-get": True, "systemctl": True, "docker": True}))
        self.assertIn("docker-compose-v2", ubuntu["optional"])
        self.assertNotIn("docker.io", ubuntu["optional"])
        docker = plan(facts(packages={"docker-ce": "29"}, commands={"apt-get": True, "systemctl": True, "docker": True}))
        self.assertIn("docker-compose-plugin", docker["optional"])
        self.assertNotIn("docker-compose-v2", docker["optional"])

    def test_docker_from_elsewhere_is_never_installed_over(self):
        for found in (facts(snaps=["docker"]), facts(packages={"podman-docker": "4"}),
                      facts(commands={"apt-get": True, "systemctl": True, "docker": True})):
            result = plan(found)
            self.assertNotIn("docker.io", result["optional"])
            self.assertNotIn("docker-compose-v2", result["optional"] if found["snaps"] or "podman-docker" in found["packages"] else [])
        self.assertIn("not the snap", " ".join(plan(facts(snaps=["docker"]))["warnings"]))
        self.assertIn("Podman's isn't supported", " ".join(plan(facts(packages={"podman-docker": "4"}))["warnings"]))

    def test_caddy_is_installed_stopped_where_another_web_server_has_the_ports(self):
        result = plan(facts(listeners={"80": ["nginx"], "443": ["nginx"]}))
        self.assertIn("caddy", result["optional"])
        self.assertEqual(result["stopped"], ["caddy"])
        self.assertIn("Caddy will be installed but kept stopped, because port 80 is in use by nginx; port 443 is in "
                      "use by nginx.", " ".join(result["warnings"]))
        self.assertIn("nginx: running on port 80 or 443, left as it is", result["notes"])
        # Installed and stopped already, the next run says how to start it once the ports are free.
        installed = facts(commands={"apt-get": True, "systemctl": True, "caddy": True})
        self.assertIn("Caddy isn't running", " ".join(plan(installed)["warnings"]))
        busy = facts(commands={"apt-get": True, "systemctl": True, "caddy": True}, listeners={"80": ["nginx"]})
        self.assertIn("Caddy can't serve websites while port 80 is in use by nginx", " ".join(plan(busy)["warnings"]))
        self.assertEqual(plan(installed)["optional"].count("caddy"), 0)

    def test_caddy_comes_from_its_own_source_where_the_system_has_none(self):
        available = {name: True for name in hostsetup.BASE + hostsetup.KVM_X86 + hostsetup.TPM + hostsetup.BACKUP_TOOLS
                     + ["docker.io", "docker-compose-v2", "git"]}
        jammy = facts(os=hostsetup.parse_os_release(UBUNTU_2404.replace("24.04", "22.04")))
        result = plan(jammy, available=available)
        self.assertEqual((result["sources"], result["optional"][-1]), (["caddy"], "caddy"))
        self.assertIn("Caddy: from Caddy's own package source, as Ubuntu 22.04.3 LTS has none", result["notes"])
        self.assertEqual(plan(jammy, available=available, caddy=False)["sources"], [])

    def test_caddy_comes_from_its_own_source_where_the_systems_is_too_old(self):
        # Ubuntu's and Debian's Caddy 2.6 can't take Cloudflare's post-quantum key exchange.
        result = plan(facts(), available={"caddy": True})
        self.assertEqual((result["sources"], result["upgrades"], result["optional"][-1]), (["caddy"], [], "caddy"))
        self.assertIn("Caddy: from Caddy's own package source, as Ubuntu 24.04.3 LTS's is too old for websites "
                      "behind Cloudflare's proxy", result["notes"])
        self.assertEqual(plan(facts(commands={"systemctl": True}), packages=False)["sources"], [])

    def test_an_old_caddy_package_is_upgraded(self):
        def caddy(package=None, running=None, **changes):
            return facts(commands={"apt-get": True, "systemctl": True, "caddy": True}, active={"caddy": True},
                         packages={"caddy": package} if package else {}, caddyVersion=running, **changes)

        result = plan(caddy("2.6.2-6", "2.6.2"))
        self.assertEqual((result["sources"], result["upgrades"]), (["caddy"], ["caddy"]))
        self.assertNotIn("caddy", result["optional"])  # It's there; it's only upgraded.
        self.assertIn("Caddy: 2.6.2-6 installed, to be upgraded from Caddy's own package source, as Caddy before "
                      "2.10 can't serve websites behind Cloudflare's proxy", result["notes"])
        for new in ("2.10.0", "2.11.1", "1:2.10.2-1"):
            with self.subTest(version=new):
                result = plan(caddy(new))
                self.assertEqual((result["sources"], result["upgrades"]), ([], []))
                self.assertIn(f"Caddy: {new} installed", result["notes"])
        # Not a package: the installer leaves it alone, and says why it matters.
        result = plan(caddy(running="v2.9.1 h1:OEYiZ7DbCzAWVb6TNEkjRcSCRGHVoZsJinoDR/n9oaY="))
        self.assertEqual(result["upgrades"], [])
        self.assertIn("Caddy 2.9.1 can't serve websites behind Cloudflare's proxy, which needs Caddy 2.10 or later. "
                      "It isn't from a package, so upgrade it yourself.", result["warnings"])
        for options in ({"caddy": False}, {"packages": False}):
            with self.subTest(**options):
                result = plan(caddy("2.6.2-6"), **options)
                self.assertEqual(result["upgrades"], [])
                self.assertIn("Rerun without --no-packages or --no-caddy to upgrade it", result["warnings"][-1])
        self.assertEqual(plan(caddy())["upgrades"], [])  # Version unknown: left alone.

    def test_caddy_versions(self):
        for text, version in (("2.6.2-6", (2, 6)), ("v2.10.0 h1:abc=", (2, 10)), ("1:2.10.2-1", (2, 10)),
                              ("", None), ("unknown", None), (None, None)):
            with self.subTest(text=text):
                self.assertEqual(hostsetup.caddy_version(text), version)

    def test_caddys_key_is_checked_by_its_fingerprint(self):
        pinned = re.search(r"^CADDY_FINGERPRINT=([0-9A-F]{40})$", (ROOT / "install.sh").read_text(), re.M).group(1)
        key = (ROOT / "tests" / "caddy-stable-key.asc").read_text()
        self.assertEqual(hostsetup.fingerprint(key), pinned)
        out = io.StringIO()
        self.assertEqual(hostsetup.main(["fingerprint", str(ROOT / "tests" / "caddy-stable-key.asc")], out=out), 0)
        self.assertEqual(out.getvalue(), pinned + "\n")
        lines = key.splitlines()
        body = next(index for index, line in enumerate(lines) if not line.strip()) + 1
        lines[body] = "A" + lines[body][1:]  # Another key, or a damaged one, gives another answer.
        try:
            self.assertNotEqual(hostsetup.fingerprint("\n".join(lines)), pinned)
        except ValueError:
            pass
        for bad in ("", "hello", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----"):
            with self.assertRaises(ValueError):
                hostsetup.fingerprint(bad)
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(hostsetup.main(["fingerprint", "/nonexistent"], out=io.StringIO()), 1)

    def test_packages_apt_cant_find_are_reported(self):
        available = {name: True for name in hostsetup.BASE + hostsetup.KVM_X86 + hostsetup.TPM + hostsetup.BACKUP_TOOLS
                     + ["docker.io", "docker-compose-v2", "git"]}
        jammy = facts(os=hostsetup.parse_os_release(UBUNTU_2404.replace("24.04", "22.04")))
        available.update({"qemu-system-x86": False, "qemu-utils": False, "zstd": False})
        result = plan(jammy, available=available)
        # Said once each, in one line per kind, though qemu-utils is wanted twice.
        self.assertEqual(result["errors"], [
            "KVM Edge needs these, which aren't in this host's package sources: qemu-system-x86 (running VMs), "
            "qemu-utils (running VMs). Is Ubuntu's universe component turned on? sudo add-apt-repository universe"])
        self.assertIn("These would be installed but aren't in this host's package sources: zstd (backups).",
                      " ".join(result["warnings"]))

    def test_the_hosts_situation_is_described(self):
        result = plan(facts(virtualization=[], otherHypervisors=["VirtualBox"], snaps=["lxd"], ufw=True, ufwForward="DROP",
                            active={"firewalld": True}, bridges=["lxdbr0 10.10.10.1/24", "virbr0 192.168.122.1/24"]))
        warnings = " ".join(result["warnings"])
        self.assertIn("no vmx or svm flag", warnings)
        self.assertIn("VirtualBox is loaded", warnings)
        self.assertIn("ufw is on and drops forwarded traffic", warnings)
        self.assertIn("firewalld is running", warnings)
        notes = " ".join(result["notes"])
        self.assertIn("LXD: installed, left as it is, with its own bridge (lxdbr0)", notes)
        self.assertIn("lxdbr0 10.10.10.1/24; virbr0 192.168.122.1/24", notes)

    def test_the_uis_port_must_be_free(self):
        self.assertIn("Port 8080 is already in use by java", plan(facts(listeners={"8080": ["java"]}))["errors"][0])
        self.assertEqual(plan(facts(listeners={"8080": ["python3"]}, active={"kvm-edge-ui": True}))["errors"], [])

    def test_other_systems_are_warned_about_and_apt_is_needed(self):
        result = plan(facts(os=hostsetup.parse_os_release('ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n'),
                            commands={"systemctl": True}))
        self.assertIn("not Fedora Linux 41", result["warnings"][0])
        self.assertIn("no apt-get", result["errors"][0])
        self.assertEqual(plan(facts(os=hostsetup.parse_os_release('ID=ubuntu\nVERSION_ID="25.10"\n')))["warnings"][0],
                         "KVM Edge is tested on Ubuntu LTS releases (22.04, 24.04, 26.04), not Ubuntu 25.10.")


class ParsingTests(unittest.TestCase):
    def test_listeners(self):
        text = ('LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=10,fd=6),("nginx",pid=11,fd=6))\n'
                'LISTEN 0 4096 [::]:443 [::]:* users:(("caddy",pid=12,fd=7))\n'
                'LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n')
        self.assertEqual(parse_listeners(text), {80: ["nginx"], 443: ["caddy"], 8080: ["another program"]})

    def test_candidates(self):
        text = ("caddy:\n  Installed: (none)\n  Candidate: (none)\n  Version table:\n"
                "docker.io:\n  Installed: (none)\n  Candidate: 27.5.1-0ubuntu3\n")
        self.assertEqual(parse_candidates(text), {"caddy": False, "docker.io": True})


class FakeRunner(hostsetup.Runner):
    def __init__(self, root, outputs):
        super().__init__(root)
        self.outputs = outputs

    def run(self, *arguments, timeout=20):
        return self.outputs.get(" ".join(arguments), (127, ""))

    def which(self, name):
        return name in ("apt-get", "systemctl", "virsh", "docker")


class DetectTests(unittest.TestCase):
    def test_what_is_read_from_the_host(self):
        with tempfile.TemporaryDirectory() as root:
            for path, text in (("etc/os-release", UBUNTU_2404), ("proc/cpuinfo", "flags : fpu svm lm\n"),
                               ("proc/modules", "vboxdrv 1 0 - Live 0x0\nkvm 1 0 - Live 0x0\n"),
                               ("etc/ufw/ufw.conf", "ENABLED=yes\n"), ("etc/default/ufw", 'DEFAULT_FORWARD_POLICY="DROP"\n')):
                (Path(root) / path).parent.mkdir(parents=True, exist_ok=True)
                (Path(root) / path).write_text(text)
            runner = FakeRunner(root, {
                "dpkg-query -W -f ${Package}\t${db:Status-Status}\t${Version}\n":
                    (0, "docker.io\tinstalled\t27.5\nlibvirt0:amd64\tinstalled\t10.0\nnginx\tconfig-files\t1.24\n"),
                "snap list": (0, "Name Version Rev\nlxd 5.21 1\n"),
                "systemctl is-active docker": (0, "active\n"),
                "docker compose version --short": (0, "2.40.3\n"),
                "virsh -c qemu:///system list --all --name": (0, "web\ndb\n\n"),
                "virsh -c qemu:///system net-list --all --name": (0, "default\n"),
                "ip -j -4 addr show type bridge": (0, json.dumps([{"ifname": "virbr0", "addr_info": [
                    {"local": "192.168.122.1", "prefixlen": 24}]}])),
                "ss -Hltnp": (0, 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n'),
            })
            found = hostsetup.detect(runner, 8080)
        self.assertEqual(found["os"]["VERSION_ID"], "24.04")
        self.assertEqual((found["virtualization"], found["devKvm"], found["otherHypervisors"]), (["svm"], False, ["VirtualBox"]))
        self.assertEqual(found["packages"], {"docker.io": "27.5", "libvirt0": "10.0"})  # Removed packages don't count.
        self.assertEqual((found["snaps"], found["composeV2"], found["vms"], found["networks"]), (["lxd"], True, 2, ["default"]))
        self.assertTrue(found["active"]["docker"])
        self.assertEqual(found["bridges"], ["virbr0 192.168.122.1/24"])
        self.assertEqual(found["listeners"], {"80": ["nginx"]})
        self.assertEqual((found["ufw"], found["ufwForward"]), (True, "DROP"))

    def test_the_command_writes_the_packages_and_fails_on_errors(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "etc").mkdir()
            (Path(root) / "etc/os-release").write_text(UBUNTU_2404)
            # Before apt-get update has ever run, nothing can be said about what apt has.
            out = io.StringIO()
            self.assertEqual(hostsetup.main(["plan"], runner=FakeRunner(root, {}), out=out), 0)
            self.assertIn("apt's package lists are empty", out.getvalue())
            self.assertNotIn("package sources", out.getvalue())
            (Path(root) / "var/lib/apt/lists").mkdir(parents=True)
            (Path(root) / "var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages").write_text("")
            runner = FakeRunner(root, {"apt-cache policy " + " ".join(
                name for name in hostsetup.BASE + hostsetup.KVM_X86 + hostsetup.TPM + hostsetup.BACKUP_TOOLS
                + ["docker.io", "docker-compose-v2", "docker-compose-plugin", "git", "caddy"]):
                (0, "".join(f"{name}:\n  Candidate: 1\n" for name in hostsetup.BASE + hostsetup.KVM_X86 + ["openssl"]))})
            out = io.StringIO()
            plan_file = Path(root) / "plan"
            code = hostsetup.main(["plan", "--docker", "no", "--out", str(plan_file)], runner=runner, out=out)
            self.assertEqual(code, 0)
            lines = plan_file.read_text().splitlines()
            # Caddy's own source comes first, since apt here has no Caddy; then the packages, required ones first.
            self.assertEqual(lines[:3], ["source caddy", "required iproute2", "required nftables"])
            self.assertEqual(lines[-1], "optional caddy")
            self.assertIn("aren't in this host's package sources: swtpm (a TPM for Windows 11 VMs), swtpm-tools (a TPM "
                          "for Windows 11 VMs), zstd (backups)", out.getvalue())
            runner.which = lambda name: False  # No apt-get, no systemctl.
            self.assertEqual(hostsetup.main(["plan", "--out", str(plan_file)], runner=runner, out=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
