"""Docker's firewall drops forwarded traffic; KVM Edge lets its bridge through DOCKER-USER."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from kvmedge.agent import AgentState, boot_firewall
from kvmedge.applier import Applier, Desired
from kvmedge.host import Host, parse_docker_rule
from tests.fakes import FakeHost
from tests.test_applier import CADDY, NFT
from tests.test_model import example_config
from tests.test_network_types import bridged, isolated

NAT_RULES = ["-i virbr-kvm", "-o virbr-kvm"]


class ParsingTests(unittest.TestCase):
    def test_only_kvm_edge_rules_are_read(self):
        lines = {
            "-N DOCKER-USER": None,
            "-A DOCKER-USER -j RETURN": None,
            "-A DOCKER-USER -i virbr-kvm -m comment --comment kvm-edge -j ACCEPT": "-i virbr-kvm",
            "-A DOCKER-USER -o virbr-kvm -m comment --comment kvm-edge -j ACCEPT": "-o virbr-kvm",
            '-A DOCKER-USER -i br0 -o br0 -m comment --comment "kvm-edge" -j ACCEPT': "-i br0 -o br0",
            "-A DOCKER-USER -i virbr-kvm -j ACCEPT": None,  # Someone else's, without our comment.
            "-A DOCKER-USER -i eth9 -m comment --comment mine -j ACCEPT": None,
        }
        for line, expected in lines.items():
            self.assertEqual(parse_docker_rule(line), expected, line)

    def test_forward_drop_chains_from_nft_json(self):
        listing = {"nftables": [
            {"metainfo": {"version": "1.1.1"}},
            {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER"}},
            {"chain": {"family": "inet", "table": "filter", "name": "forward", "hook": "forward", "policy": "accept"}},
            {"chain": {"family": "ip", "table": "kvmwebui", "name": "forward", "hook": "forward", "policy": "drop"}},
        ]}
        reply = subprocess.CompletedProcess([], 0, json.dumps(listing), "")
        with mock.patch.object(Host, "run", return_value=reply):
            self.assertEqual(Host().forward_drop_chains(), [("ip", "filter", "FORWARD")])


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)

    def plan(self, config):
        return self.applier.plan(Desired.from_config(config)).describe()

    def test_without_docker_nothing_changes(self):
        self.applier.apply(Desired.from_config(example_config()))
        self.assertFalse([call for call in self.host.calls if "docker" in call[0]])

    def test_nat_bridge_is_let_through_and_rolled_back(self):
        self.host.docker = []
        plan = self.plan(example_config())
        self.assertIn("Let VM traffic through Docker's firewall (accept rules in its DOCKER-USER chain)",
                      [step["summary"] for step in plan["steps"]])
        snapshot, _ = self.applier.apply(Desired.from_config(example_config()))
        self.assertEqual(sorted(self.host.docker), NAT_RULES)
        self.assertEqual(self.plan(example_config())["steps"], [])
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertEqual(self.host.docker, [])

    def test_missing_rules_show_as_drift(self):
        self.host.docker = []
        self.applier.apply(Desired.from_config(example_config()))
        self.host.docker = []  # Docker restarted with a fresh chain, say.
        self.assertEqual([step["component"] for step in self.plan(example_config())["steps"]], ["firewall"])

    def test_other_types(self):
        self.host.docker = []
        self.applier.apply(Desired.from_config(bridged()))
        self.assertEqual(self.host.docker, ["-i br0 -o br0"])
        self.host.docker = list(NAT_RULES)
        self.assertIn("Remove KVM Edge's rules from Docker's firewall",
                      [step["summary"] for step in self.plan(isolated())["steps"]])

    def test_other_firewalls_that_drop_forwarding_get_a_note(self):
        self.host.drop_chains = [("ip", "filter", "FORWARD"), ("inet", "filter", "forward")]
        notes = self.plan(example_config())["notes"]
        self.assertEqual(len(notes), 2)  # Without Docker's chain, its policy can't be handled.
        self.host.docker = []
        notes = self.plan(example_config())["notes"]
        self.assertEqual(len(notes), 1)
        self.assertIn('The inet filter table drops forwarded traffic by default (chain forward)', notes[0])
        self.assertIn('iifname "virbr-kvm" accept', notes[0])
        self.assertEqual(self.plan(isolated())["notes"], [])  # Nothing is forwarded.


class BootTests(unittest.TestCase):
    def test_load_restores_table_and_docker_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            state = AgentState(Path(directory) / "state.json")
            state.data["applied"] = {"revision": 3, "appliedAt": "", "config": example_config()}
            state.save()
            host = FakeHost()
            host.docker = []
            applier = Applier(host, NFT, CADDY)
            host.files[NFT] = "table"
            boot_firewall("load", host, applier, state.path)
            self.assertTrue(host.table)
            self.assertEqual(sorted(host.docker), NAT_RULES)
            boot_firewall("load", host, applier, state.path)
            self.assertEqual(sorted(host.docker), NAT_RULES)  # Running again changes nothing.
            boot_firewall("unload", host, applier, state.path)
            self.assertFalse(host.table)
            self.assertEqual(host.docker, [])

    def test_load_before_anything_was_applied(self):
        with tempfile.TemporaryDirectory() as directory:
            host = FakeHost()
            host.docker = []
            boot_firewall("load", host, Applier(host, NFT, CADDY), Path(directory) / "missing.json")
            self.assertEqual((host.table, host.docker), (False, []))


if __name__ == "__main__":
    unittest.main()
