from pathlib import Path
import subprocess
import tempfile
import unittest

from kvmedge.host import Host, parse_network


NET_INFO = """Name:           kvm-edge
UUID:           1b4e28ba-2fa1-11d2-883f-0016d3cca427
Active:         yes
Persistent:     yes
Autostart:      no
Bridge:         virbr-kvm
"""
DOMAIN = """<domain><name>web</name><devices>
<interface type='network'><mac address='52:54:00:00:00:01'/><source network='kvm-edge'/><target dev='vnet7'/></interface>
<interface type='network'><mac address='52:54:00:00:00:02'/><source network='default'/><target dev='vnet8'/></interface>
</devices></domain>"""


class ScriptedHost(Host):
    """A Host whose commands return canned output instead of running."""

    def __init__(self, outputs, **kwargs):
        super().__init__(**kwargs)
        self.outputs = outputs
        self.commands = []

    def run(self, *command, check=True, env=None):
        self.commands.append(command)
        key = " ".join(command)
        stdout = next((value for prefix, value in self.outputs.items() if key.startswith(prefix)), "")
        return subprocess.CompletedProcess(command, 0, stdout, "")


class HostTests(unittest.TestCase):
    def test_network_state_reads_flags_and_inactive_xml(self):
        host = ScriptedHost({
            "virsh -q -c qemu:///system net-list": "default\nkvm-edge\n",
            "virsh -q -c qemu:///system net-info": NET_INFO,
            "virsh -q -c qemu:///system net-dumpxml --inactive kvm-edge": "<network/>",
        })
        self.assertEqual(host.network_state("kvm-edge"), {"xml": "<network/>", "active": True, "autostart": False})
        self.assertIsNone(host.network_state("missing"))

    def test_dhcp_update_arguments(self):
        host = ScriptedHost({})
        host.update_dhcp_host("kvm-edge", "add-last", "<host mac='52:54:00:00:00:01'/>", live=True)
        host.update_dhcp_host("kvm-edge", "delete", "<host mac='52:54:00:00:00:01'/>", live=False)
        self.assertEqual(host.commands[0][4:], ("net-update", "kvm-edge", "add-last", "ip-dhcp-host",
                                                "<host mac='52:54:00:00:00:01'/>", "--live", "--config"))
        self.assertEqual(host.commands[1][-1], "--config")
        self.assertNotIn("--live", host.commands[1])

    def test_running_interfaces_finds_taps_on_the_network(self):
        host = ScriptedHost({
            "virsh -q -c qemu:///system list --name": "web\n",
            "virsh -q -c qemu:///system dumpxml web": DOMAIN,
        })
        self.assertEqual(host.running_interfaces("kvm-edge"),
                         [{"domain": "web", "mac": "52:54:00:00:00:01", "tap": "vnet7"}])

    def test_link_kind(self):
        host = ScriptedHost({
            "ip -j -d link show dev br0": '[{"ifname":"br0","linkinfo":{"info_kind":"bridge"}}]',
            "ip -j -d link show dev eno1": '[{"ifname":"eno1"}]',
        })
        self.assertEqual(host.link_kind("br0"), "bridge")
        self.assertEqual(host.link_kind("eno1"), "device")
        self.assertIsNone(host.link_kind("missing"))  # Empty output, as when ip fails.

    def test_detects_caddy_import_line(self):
        with tempfile.TemporaryDirectory() as handle:
            caddyfile = Path(handle) / "Caddyfile"
            host = Host(caddyfile=caddyfile, caddy_dir="/etc/kvm-edge/caddy")
            caddyfile.write_text(":80 {\n\tfile_server\n}\n# import /etc/kvm-edge/caddy/*.caddy\n")
            self.assertFalse(host.caddy_imports_managed_sites())
            caddyfile.write_text(":80 {\n}\n\nimport   /etc/kvm-edge/caddy/*.caddy\n")
            self.assertTrue(host.caddy_imports_managed_sites())

    def test_write_file_is_atomic_and_world_readable(self):
        with tempfile.TemporaryDirectory() as handle:
            target = Path(handle) / "sub" / "rules.nft"
            Host().write_file(target, "table ip kvmwebui {}\n")
            self.assertEqual(target.read_text(), "table ip kvmwebui {}\n")
            self.assertEqual(oct(target.stat().st_mode & 0o777), "0o644")
            self.assertEqual([p.name for p in target.parent.iterdir()], ["rules.nft"])

    def test_parse_network_accepts_netmask_and_libvirt_extras(self):
        parsed = parse_network("""<network><name>kvm-edge</name><uuid>ABC</uuid><forward mode='open'/>
            <bridge name='virbr-kvm' stp='on' delay='0'/><mac address='52:54:00:aa:aa:aa'/>
            <ip address='192.168.120.1' netmask='255.255.255.0'><dhcp>
            <host mac='52:54:00:00:00:01' name='web' ip='192.168.120.10'/></dhcp></ip></network>""")
        self.assertEqual(parsed["uuid"], "abc")
        self.assertEqual(parsed["structure"], {"forward": "open", "bridge": "virbr-kvm",
                                               "address": "192.168.120.1", "prefix": 24, "dhcp": True,
                                               "domain": None, "address6": None})
        self.assertEqual(parsed["dns"], {"hosts": {}, "txt": {}})
        self.assertEqual(parsed["hosts"], {"52:54:00:00:00:01": {"name": "web", "ip": "192.168.120.10"}})


if __name__ == "__main__":
    unittest.main()
