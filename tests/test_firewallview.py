import json
import unittest

import app
from kvmedge import firewall, firewallview
from kvmedge.firewallview import docker_backend, drops, inventory, owner
from kvmedge.model import upgrade
from tests.test_firewall import config


def ruleset(*tables):
    """`nft -j list ruleset` for tables given as (family, name, [(chain, hook, policy)], rules)."""
    items = [{"metainfo": {"version": "1.0.9"}}]
    for family, name, chains, rules in tables:
        items.append({"table": {"family": family, "name": name, "handle": 1}})
        for chain, hook, policy in chains:
            items.append({"chain": {"family": family, "table": name, "name": chain,
                                    **({"hook": hook, "policy": policy, "prio": 0, "type": "filter"} if hook else {})}})
        for _ in range(rules):
            items.append({"rule": {"family": family, "table": name, "chain": chains[0][0], "expr": []}})
    return json.dumps({"nftables": items})


LISTING = ruleset(("inet", "kvmwebui_host", [("input", "input", "accept")], 9),
                  ("ip", "filter", [("INPUT", "input", "accept"), ("FORWARD", "forward", "drop"), ("DOCKER-USER", None, None)], 4),
                  ("ip", "nat", [("ufw-before-input", None, None), ("PREROUTING", "prerouting", "accept")], 2),
                  ("inet", "firewalld", [("filter_INPUT", "input", "drop")], 30),
                  ("ip", "libvirt_network", [("forward", "forward", "accept")], 6),
                  ("inet", "mystery", [("in", "input", "drop")], 1))


class InventoryTests(unittest.TestCase):
    def test_who_keeps_each_table(self):
        found = {(table["family"], table["name"]): table for table in inventory(LISTING)}
        self.assertEqual([table["ownerText"] for table in found.values()],
                         ["KVM Edge", "Docker and others, through iptables", "ufw, through iptables", "firewalld",
                          "libvirt, for its own networks", "Not known"])
        self.assertTrue(found[("inet", "kvmwebui_host")]["managed"])
        self.assertFalse(found[("inet", "firewalld")]["managed"])
        self.assertEqual(found[("ip", "filter")]["drops"], ["forward"])
        self.assertEqual(found[("inet", "firewalld")]["drops"], ["input"])
        self.assertEqual((found[("inet", "firewalld")]["rules"], found[("ip", "filter")]["rules"]), (30, 4))
        self.assertEqual(found[("ip", "filter")]["hooks"][0],
                         {"chain": "INPUT", "hook": "input", "policy": "accept", "priority": 0})
        self.assertIsNone(inventory("not json"))
        self.assertEqual(inventory(""), [])
        self.assertEqual(owner("ip", "docker-bridges", []), ("docker", "Docker (its nftables backend)"))

    def test_dockers_firewall(self):
        self.assertEqual(docker_backend(None, None, False), {"present": False})
        plain = docker_backend({"FirewallBackend": {"Driver": "iptables"}}, "iptables v1.8.10 (nf_tables)", True)
        self.assertEqual((plain["backend"], plain["legacy"], plain["notes"]), ("iptables", False, []))
        self.assertIn("before this host's input firewall", plain["published"])
        legacy = docker_backend({}, "iptables v1.8.7 (legacy)", True)
        self.assertIn("legacy kind", legacy["notes"][0])
        missing = docker_backend({}, "iptables v1.8.10 (nf_tables)", False)
        self.assertIn("DOCKER-USER chain isn't there", missing["notes"][0])
        nft = docker_backend({"FirewallBackend": {"Driver": "nftables"}}, None, False)
        self.assertEqual(len(nft["notes"]), 1)
        self.assertIn("nftables tables of its own", nft["notes"][0])

    def test_logged_drops(self):
        log = "\n".join([
            "2026-12-29T10:00:01+0000 edge kernel: kvm-edge-drop: IN=eth0 OUT= MAC=aa SRC=203.0.113.9 DST=192.168.1.5 "
            "LEN=60 PROTO=TCP SPT=51515 DPT=22 WINDOW=64240 SYN",
            "2026-12-29T10:00:02+0000 edge kernel: usb 1-1: new device",
            "2026-12-29T10:00:03+0000 edge kernel: kvm-edge-drop: IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 "
            "PROTO=UDP SPT=5 DPT=161",
            "2026-12-29T10:00:04+0000 edge kernel: kvm-edge-drop: IN=eth0 OUT= SRC=198.51.100.1 DST=192.168.1.5 PROTO=ICMP TYPE=8",
        ])
        found = drops(log)
        self.assertEqual([item["src"] for item in found], ["198.51.100.1", "2001:db8::1", "203.0.113.9"])  # Newest first.
        self.assertEqual(found[2], {"at": "2026-12-29T10:00:01+0000", "in": "eth0", "src": "203.0.113.9", "dst": "192.168.1.5",
                                    "protocol": "tcp", "port": 22, "sourcePort": 51515})
        self.assertIsNone(found[0]["port"])
        self.assertEqual(len(drops("\n".join(["kvm-edge-drop: SRC=1.1.1.1"] * 500))), firewallview.MAX_DROPS)
        self.assertEqual(drops(None), [])


class LoggingTests(unittest.TestCase):
    def test_the_host_firewall_logs_drops_only_when_asked(self):
        data = upgrade(config())
        self.assertNotIn("log prefix", firewall.host_table(data))
        data["firewall"]["logDrops"] = True
        table = firewall.host_table(data)
        logged = 'limit rate 10/minute burst 20 packets log prefix "kvm-edge-drop: " level info'
        self.assertIn(logged, table)
        self.assertLess(table.index(logged), table.index('counter drop comment "kvm-edge:dropped"'))


class PendingTests(unittest.TestCase):
    def test_only_the_firewalls_changes_are_listed(self):
        applied = upgrade(config())
        saved = upgrade(json.loads(json.dumps(applied)))
        saved["firewall"]["logDrops"] = True
        saved["hostRules"].append({"id": "web", "name": "Web", "protocol": "tcp", "ports": "8080", "from": []})
        saved["guests"] = []  # Not the firewall's: not listed.
        found = [item["text"] for item in app.firewall_changes(applied, saved)]
        self.assertEqual(len(found), 2)
        self.assertIn("Logging connections the host firewall drops: off → on", found)
        self.assertTrue(any("8080" in text for text in found))
        self.assertEqual(app.firewall_changes(applied, upgrade(json.loads(json.dumps(applied)))), [])


if __name__ == "__main__":
    unittest.main()
