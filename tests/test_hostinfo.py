"""The host as a system: release, uptime, memory, temperatures, services and packages, from a
host built in a directory, and what libvirt-guests does to VMs when the host stops."""

from pathlib import Path
import tempfile
import unittest

from kvmedge import hostinfo
from kvmedge.hardware import Tree

SHOW = """Id=kvm-edge-ui.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled

Id=kvm-edge-agent.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled

Id=kvm-edge-firewall.service
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=enabled

Id=libvirtd.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled

Id=virtqemud.service
LoadState=not-found
ActiveState=inactive
SubState=dead
UnitFileState=

Id=libvirt-guests.service
LoadState=loaded
ActiveState=active
SubState=exited
UnitFileState=enabled

Id=docker.service
LoadState=loaded
ActiveState=failed
SubState=failed
UnitFileState=enabled
"""


class HostInfoTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        files = {
            "etc/os-release": 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n',
            "proc/sys/kernel/osrelease": "6.8.0-45-generic\n",
            "proc/uptime": "93784.52 350000.10\n",
            "proc/loadavg": "0.52 0.48 0.40 2/900 12345\n",
            "proc/cpuinfo": "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i5-9500 CPU @ 3.00GHz\n\n"
                            "processor\t: 1\nmodel name\t: Intel(R) Core(TM) i5-9500 CPU @ 3.00GHz\n",
            "proc/meminfo": "MemTotal:       16303428 kB\nMemFree:         1000000 kB\nMemAvailable:   12000000 kB\n"
                            "SwapTotal:       4194300 kB\nSwapFree:        4194300 kB\n",
            "run/reboot-required": "*** System restart required ***\n",
            "run/reboot-required.pkgs": "linux-image-6.8.0-47-generic\nlibc6\nlibc6\n",
            "var/lib/update-notifier/updates-available": "\n12 updates can be applied immediately.\n"
                                                         "5 of these updates are standard security updates.\n",
            "sys/class/hwmon/hwmon0/name": "coretemp\n",
            "sys/class/hwmon/hwmon0/temp1_input": "48000\n", "sys/class/hwmon/hwmon0/temp1_label": "Package id 0\n",
            "sys/class/hwmon/hwmon0/temp1_max": "84000\n", "sys/class/hwmon/hwmon0/temp1_crit": "100000\n",
            "sys/class/hwmon/hwmon1/name": "nvme\n", "sys/class/hwmon/hwmon1/temp1_input": "71850\n",
            "sys/class/hwmon/hwmon1/temp1_max": "74850\n",
        }
        for path, text in files.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        self.tree = Tree(self.root)

    def run_command(self, *command):
        if command[0] == "systemctl":
            return SHOW
        if command[0] == "dpkg-query":
            return ("qemu-system-x86\t1:8.2.2+ds-0ubuntu1.4\tinstalled\nlibvirt-daemon-system\t10.0.0-2ubuntu8.3\tinstalled\n"
                    "docker.io\t\tnot-installed\n")
        return None

    def test_the_system(self):
        found = hostinfo.gather(self.tree, self.run_command, hostname="edge1", machine="x86_64")
        system = found["system"]
        self.assertEqual((system["hostname"], system["os"], system["kernel"], system["arch"]),
                         ("edge1", "Ubuntu 24.04.1 LTS", "6.8.0-45-generic", "x86_64"))
        self.assertEqual((system["uptimeSeconds"], system["load"], system["cpus"]), (93784, [0.52, 0.48, 0.40], 2))
        self.assertEqual(system["cpuModel"], "Intel(R) Core(TM) i5-9500 CPU @ 3.00GHz")
        self.assertEqual(system["memory"]["total"], 16303428 * 1024)
        self.assertEqual(system["memory"]["available"], 12000000 * 1024)
        self.assertTrue(system["rebootRequired"])
        self.assertEqual(system["rebootPackages"], ["libc6", "linux-image-6.8.0-47-generic"])
        self.assertEqual(system["updates"], {"total": 12, "security": 5})

    def test_temperatures_and_how_near_their_limit(self):
        found = hostinfo.temperatures(self.tree)
        self.assertEqual([(item["sensor"], item["label"], item["celsius"], item["high"], item["hot"]) for item in found],
                         [("coretemp", "Package id 0", 48.0, 84.0, False), ("nvme", "temp1", 71.8, 74.8, True)])
        # Without hwmon, thermal zones.
        for path in sorted((self.root / "sys/class/hwmon").rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        (self.root / "sys/class/thermal/thermal_zone0").mkdir(parents=True)
        (self.root / "sys/class/thermal/thermal_zone0/type").write_text("x86_pkg_temp\n")
        (self.root / "sys/class/thermal/thermal_zone0/temp").write_text("51000\n")
        self.assertEqual([(item["sensor"], item["celsius"]) for item in hostinfo.temperatures(self.tree)],
                         [("x86_pkg_temp", 51.0)])

    def test_services_and_packages(self):
        found = hostinfo.gather(self.tree, self.run_command)
        services = {item["name"]: item for item in found["services"]}
        self.assertNotIn("virtqemud", services)  # Not installed on this host.
        self.assertNotIn("caddy", services)  # systemctl didn't mention it.
        self.assertEqual((services["docker"]["active"], services["kvm-edge-firewall"]["active"]), ("failed", "inactive"))
        self.assertEqual(services["libvirt-guests"]["enabled"], "enabled")
        self.assertTrue(found["available"])
        self.assertEqual(found["packages"], [{"name": "qemu-system-x86", "version": "1:8.2.2+ds-0ubuntu1.4"},
                                             {"name": "libvirt-daemon-system", "version": "10.0.0-2ubuntu8.3"}])

    def test_without_systemd_dpkg_or_the_files(self):
        with tempfile.TemporaryDirectory() as empty:
            found = hostinfo.gather(Tree(empty), lambda *command: None, hostname="edge1")
        self.assertEqual((found["available"], found["services"], found["packages"], found["temperatures"]),
                         (False, [], [], []))
        self.assertIsNone(found["system"]["updates"])
        self.assertFalse(found["system"]["rebootRequired"])
        self.assertIsNone(found["system"]["uptimeSeconds"])

    def test_what_libvirt_guests_does(self):
        self.assertEqual(hostinfo.libvirt_guests(self.tree, True), {"enabled": True, "onShutdown": "suspend", "onBoot": "start"})
        (self.root / "etc/default").mkdir(parents=True)
        (self.root / "etc/default/libvirt-guests").write_text("# ON_SHUTDOWN=suspend\nON_SHUTDOWN=shutdown\n"
                                                               "ON_BOOT='ignore'  # only autostart\n")
        self.assertEqual(hostinfo.libvirt_guests(self.tree, False),
                         {"enabled": False, "onShutdown": "shutdown", "onBoot": "ignore"})


if __name__ == "__main__":
    unittest.main()
