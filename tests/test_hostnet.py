"""Phase 17c: the host's bridges, VLANs and bonds through netplan, with a timed rollback."""

import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from kvmedge import hostnet
from kvmedge.hostnet import HostNetError, HostNetwork, check_spec, parse_own, read_facts, render

CLOUD = """network:
  version: 2
  ethernets:
    eno1:
      match:
        macaddress: "aa:bb:cc:00:00:01"
      set-name: eno1
      dhcp4: true
"""


def done(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class FakeHost:
    """ip -j and netplan, as a host with eno1 (DHCP, the default route) and eno2 (unused)."""

    def __init__(self, root):
        self.root = Path(root)
        self.commands = []
        self.links = {"eno1": {"mac": "aa:bb:cc:00:00:01", "kind": None}, "eno2": {"mac": "aa:bb:cc:00:00:02", "kind": None},
                      "eno3": {"mac": "aa:bb:cc:00:00:03", "kind": None}}
        self.addresses = {"eno1": [("192.168.1.20", 24, True)]}
        self.route = "eno1"
        self.fail = {}  # netplan subcommand -> stderr, to fail it
        self.applied = None  # Called on netplan apply with the host, to change what ip shows.
        for name in self.links:
            (self.root / "sys/class/net" / name / "device").mkdir(parents=True)
        (self.root / "etc/netplan").mkdir(parents=True)
        (self.root / "usr/sbin").mkdir(parents=True)
        (self.root / "usr/sbin/netplan").touch()
        (self.root / "etc/netplan/50-cloud-init.yaml").write_text(CLOUD)

    def run(self, *command, check=False, timeout=None):
        self.commands.append(command)
        if command[:2] == ("ip", "-j"):
            rest = command[2:]
            if rest == ("-d", "link", "show"):
                return done(json.dumps([{"ifname": "lo", "flags": ["LOOPBACK"]}] + [
                    {"ifname": name, "address": link["mac"], "flags": ["UP"],
                     **({"linkinfo": {"info_kind": link["kind"]}} if link["kind"] else {})} for name, link in self.links.items()]))
            if rest == ("addr", "show"):
                return done(json.dumps([{"ifname": name, "addr_info": [
                    {"family": "inet", "local": address, "prefixlen": prefix, "scope": "global",
                     **({"dynamic": True} if dynamic else {})} for address, prefix, dynamic in found]}
                    for name, found in self.addresses.items()]))
            if rest == ("-4", "route", "show", "default"):
                return done(json.dumps([{"dev": self.route, "gateway": "192.168.1.1"}] if self.route else []))
            return done("[]")
        if command[:3] == ("ip", "link", "delete"):
            self.links.pop(command[3], None)
            self.addresses.pop(command[3], None)
            return done()
        if command[0] == "netplan":
            action = command[1]
            if action in self.fail:
                return done(code=1, stderr=self.fail[action])
            if action == "set" and command[2] == "ethernets.eno1=null":
                (self.root / "etc/netplan/50-cloud-init.yaml").write_text("network:\n  version: 2\n")
            if action == "apply" and self.applied:
                self.applied(self)
            return done()
        raise AssertionError(command)


def bridged(host):
    """What netplan does with br0 over eno1, keeping eno1's MAC: the same address, on br0."""
    spec = parse_own((host.root / "etc/netplan" / hostnet.OWN_FILE).read_text())
    if spec and spec["bridges"]:
        host.links["br0"] = {"mac": "aa:bb:cc:00:00:01", "kind": "bridge"}
        host.addresses["br0"] = host.addresses.pop("eno1", [("192.168.1.20", 24, True)])
        host.route = "br0"
    else:
        host.links.pop("br0", None)
        host.addresses["eno1"] = host.addresses.pop("br0", [("192.168.1.20", 24, True)])
        host.route = "eno1"


BRIDGE = {"bridges": [{"name": "br0", "interfaces": ["eno1"], "mac": "aa:bb:cc:00:00:01", "dhcp4": True}],
          "adopted": [{"name": "eno1"}]}


class SpecTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.host = FakeHost(handle.name)
        self.facts = read_facts(self.host.run, handle.name)

    def test_facts(self):
        names = {item["name"]: item for item in self.facts["interfaces"]}
        self.assertEqual(set(names), {"eno1", "eno2", "eno3"})
        self.assertTrue(names["eno1"]["physical"] and names["eno1"]["dynamic"])
        self.assertEqual(self.facts["routes"]["4"], {"dev": "eno1", "via": "192.168.1.1"})
        self.assertEqual(self.facts["definedIn"], {"eno1": ["50-cloud-init.yaml"]})

    def test_an_interface_set_up_elsewhere_is_only_used_when_taken_over(self):
        with self.assertRaises(HostNetError) as caught:
            check_spec({"bridges": [{"name": "br0", "interfaces": ["eno1"], "dhcp4": True}]}, self.facts)
        self.assertIn("50-cloud-init.yaml", str(caught.exception))
        spec = check_spec(BRIDGE, self.facts)
        self.assertEqual(spec["adopted"][0]["mac"], "aa:bb:cc:00:00:01")
        text = render(spec)
        self.assertEqual(parse_own(text), spec)
        for line in ('    "eno1":', '        macaddress: "aa:bb:cc:00:00:01"', '      set-name: "eno1"', '    "br0":',
                     '      interfaces: ["eno1"]', "      dhcp4: true", "        forward-delay: 0"):
            self.assertIn(line, text.splitlines())

    def test_refusals(self):
        bad = [
            ({"bridges": [{"name": "eno2", "interfaces": []}]}, "already an interface"),
            ({"bridges": [{"name": "1br", "interfaces": []}]}, "Name it"),
            ({"bridges": [{"name": "br0", "interfaces": ["eth9"]}]}, "isn't an interface"),
            ({"bridges": [{"name": "br0", "interfaces": ["eno2"]}, {"name": "br1", "interfaces": ["eno2"]}]}, "already in"),
            ({"bonds": [{"name": "bond0", "interfaces": ["eno2"], "mode": "fastest"}]}, "Choose a mode"),
            ({"vlans": [{"name": "v5", "id": 5000, "link": "eno2"}]}, "1 to 4094"),
            ({"bridges": [{"name": "br0", "interfaces": [], "addresses": ["10.0.0.1"]}]}, "prefix"),
            ({"bridges": [{"name": "br0", "interfaces": [], "addresses": ["10.0.0.2/24"], "gateway4": "10.9.0.1"}]},
             "gateway goes with"),
            ({"bonds": [{"name": "bond0", "interfaces": ["eno2", "eno3"], "dhcp4": True}],
              "bridges": [{"name": "br0", "interfaces": ["bond0"], "dhcp4": True}]}, "put its addresses"),
            ({"bridges": [{"name": "br0", "interfaces": ["eno1"]}], "adopted": [{"name": "eno1", "dhcp4": True}]},
             "its addresses go on br0"),
            ({"vlans": [{"name": "v1", "id": 1, "link": "eno2"}], "bonds": [{"name": "bond0", "interfaces": ["v1"]}]},
             "can't be used here"),
            ({"routes": []}, "Send bridges"),
        ]
        for spec, words in bad:
            with self.assertRaises(HostNetError, msg=spec) as caught:
                check_spec(spec, self.facts)
            self.assertIn(words, str(caught.exception), spec)
        ok = check_spec({"bonds": [{"name": "bond0", "interfaces": ["eno2", "eno3"]}],
                         "vlans": [{"name": "vlan20", "id": 20, "link": "bond0", "addresses": ["10.20.0.2/24"]}]}, self.facts)
        text = render(ok)
        self.assertIn('        mode: "active-backup"', text)
        self.assertIn('      addresses: ["10.20.0.2/24"]', text)
        self.assertIn('    "eno2":\n      dhcp4: false', text)

    def test_a_bridge_in_use_by_a_bridged_network_stays(self):
        self.facts["own"] = check_spec(BRIDGE, self.facts)
        with self.assertRaises(HostNetError):
            check_spec({"adopted": BRIDGE["adopted"]}, self.facts, in_use=("br0",))
        check_spec(BRIDGE, self.facts, in_use=("br0",))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.host = FakeHost(self.root / "host")
        self.audited = []
        self.network = self.make()

    def make(self):
        network = HostNetwork(self.root / "agent" / "hostnet.json", self.host.run, root=self.root / "host",
                              sleep=lambda _: None, audit=lambda *item: self.audited.append(item), health_seconds=0,
                              spawn=lambda target: target(), log=lambda _: None)
        self.addCleanup(network.disarm)
        return network

    def netplan(self):
        return [command[1:] for command in self.host.commands if command[0] == "netplan"]

    def test_a_bridge_is_applied_checked_and_confirmed(self):
        self.host.applied = bridged
        state = self.network.apply(BRIDGE, 60)
        self.assertEqual(state["pending"]["health"], "ok")
        self.assertEqual(self.netplan()[0][:2], ("set", "ethernets.eno1=null"))
        self.assertEqual([command[0] for command in self.netplan()], ["set", "generate", "apply"])
        own = self.root / "host/etc/netplan" / hostnet.OWN_FILE
        self.assertEqual(oct(own.stat().st_mode & 0o777), "0o600")
        backups = list((self.root / "agent/netplan-backups").iterdir())
        self.assertEqual((backups[0] / "50-cloud-init.yaml").read_text(), CLOUD)
        self.network.confirm()
        self.assertIsNone(self.network.state()["pending"])
        self.assertEqual(self.network.state()["spec"]["bridges"][0]["name"], "br0")
        with self.assertRaises(HostNetError):
            self.network.apply(json.loads(json.dumps(self.network.state()["spec"])), 60)  # Nothing to change.

    def test_a_change_that_loses_the_route_rolls_back_at_once(self):
        def broken(host):
            host.route = None
            host.addresses.pop("eno1", None)
        self.host.applied = broken
        state = self.network.apply(BRIDGE, 60)
        self.assertIsNone(state["pending"])
        self.assertIn("no default route", state["last"]["message"])
        self.assertEqual((self.root / "host/etc/netplan/50-cloud-init.yaml").read_text(), CLOUD)
        self.assertFalse((self.root / "host/etc/netplan" / hostnet.OWN_FILE).exists())
        self.assertEqual(self.netplan()[-1][0], "apply")  # The old files applied again.
        self.assertEqual(self.audited[0][0], "host.network-rollback")

    def test_unconfirmed_changes_roll_back_on_time_and_after_a_restart(self):
        self.host.applied = bridged
        self.network.apply(BRIDGE, 30)
        self.network.expire(self.network.data["pending"]["startedAt"])
        self.assertIn("wasn't confirmed in time", self.network.state()["last"]["message"])
        self.assertNotIn("br0", self.host.links)  # The bridge went with the files.
        self.assertEqual((self.root / "host/etc/netplan/50-cloud-init.yaml").read_text(), CLOUD)
        self.network.apply(BRIDGE, 30)
        self.network.disarm()
        restarted = self.make()
        restarted.recover()
        self.assertIn("agent restarted", restarted.state()["last"]["message"])
        self.assertIsNone(restarted.state()["pending"])

    def test_a_file_netplan_refuses_changes_nothing(self):
        self.host.fail["generate"] = "Error in network definition: unknown key"
        with self.assertRaises(HostNetError) as caught:
            self.network.apply(BRIDGE, 60)
        self.assertIn("Nothing changed", str(caught.exception))
        self.assertEqual((self.root / "host/etc/netplan/50-cloud-init.yaml").read_text(), CLOUD)
        self.assertFalse((self.root / "host/etc/netplan" / hostnet.OWN_FILE).exists())
        self.assertNotIn("apply", [command[0] for command in self.netplan()])
        self.assertIsNone(self.network.state()["pending"])

    def test_confirming_waits_for_the_check_and_one_change_at_a_time(self):
        held = []
        self.network.spawn = held.append  # The check hasn't run yet.
        self.host.applied = bridged
        self.network.apply(BRIDGE, 60)
        with self.assertRaises(HostNetError):
            self.network.confirm()
        with self.assertRaises(HostNetError):
            self.network.apply({"bridges": [{"name": "br9", "interfaces": []}]}, 60)
        held[0]()
        self.network.confirm()
        with self.assertRaises(HostNetError):
            self.network.apply(BRIDGE, 5)  # Too short to confirm in.

    def test_without_netplan_nothing_is_tried(self):
        (self.root / "host/usr/sbin/netplan").unlink()
        self.assertFalse(self.network.state()["netplan"]["available"])
        with self.assertRaises(HostNetError) as caught:
            self.network.apply(BRIDGE, 60)
        self.assertIn("netplan isn't installed", str(caught.exception))
        self.assertEqual(self.netplan(), [])

    def test_preview_says_what_changes_and_warns(self):
        found = self.network.preview({"bridges": [{"name": "br0", "interfaces": ["eno1"], "addresses": ["192.168.1.30/24"],
                                                   "gateway4": "192.168.1.1"}], "adopted": [{"name": "eno1"}]})
        self.assertIn("Bridge br0 added", found["changes"])
        self.assertTrue(any("taken over" in change and "50-cloud-init.yaml" in change for change in found["changes"]))
        self.assertTrue(any("192.168.1.20 on eno1 goes away" in warning for warning in found["warnings"]), found["warnings"])
        self.assertIn("routes:", found["yaml"])
        self.assertEqual(self.host.commands.count(("netplan", "apply")), 0)


if __name__ == "__main__":
    unittest.main()
