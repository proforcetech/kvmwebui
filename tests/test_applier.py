from copy import deepcopy
import unittest

from kvmedge.applier import ApplyFailed, Applier, Blocked, Desired
from kvmedge.host import parse_network
from tests.fakes import FakeHost
from tests.test_model import GUEST_ID, NETWORK_ID, example_config


NFT, CADDY = "/etc/kvm-edge/kvmwebui.nft", "/etc/kvm-edge/caddy/kvm-edge.caddy"


class ApplierTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.applier = Applier(self.host, NFT, CADDY)
        self.config = example_config()

    def apply(self, config=None):
        return self.applier.apply(Desired.from_config(config or self.config))

    def summaries(self, config=None):
        return [step["summary"] for step in self.applier.plan(Desired.from_config(config or self.config)).describe()["steps"]]

    def live_hosts(self):
        return parse_network(self.host.networks["kvm-edge"]["xml"])["hosts"]

    def test_first_apply_sets_everything_up(self):
        _, steps = self.apply()
        self.assertEqual([step.component for step in steps], ["system", "firewall", "network", "websites"])
        network = self.host.networks["kvm-edge"]
        self.assertTrue(network["active"] and network["autostart"])
        self.assertTrue(self.host.table and self.host.forwarding)
        self.assertIn("app.example.com", self.host.files[CADDY])
        self.assertEqual(self.host.reloads, 1)
        self.assertEqual(self.summaries(), [])  # Applying again changes nothing.

    def test_new_reservation_updates_dhcp_live_without_restart(self):
        self.apply()
        self.config["guests"].append({"id": "9" * 32, "networkId": NETWORK_ID, "name": "db", "mac": "52:54:00:00:00:09", "ip": "192.168.120.20", "ip6": ""})
        self.host.calls.clear()
        _, steps = self.apply()
        self.assertEqual([s.summary for s in steps], ["Reserve 192.168.120.20 for db (52:54:00:00:00:09)",
                                                      "Update internal DNS names: db.internal → 192.168.120.20"])
        self.assertFalse(any(step.disruptive for step in steps))
        self.assertNotIn("stop_network", [call[0] for call in self.host.calls])
        self.assertTrue(all(call[3] for call in self.host.calls if call[0] == "update_dhcp_host"))  # --live
        self.assertTrue(all(call[4] for call in self.host.calls if call[0] == "update_network"))
        self.assertIn("52:54:00:00:00:09", self.live_hosts())

    def test_changed_and_removed_reservations(self):
        self.config["guests"].append({"id": "9" * 32, "networkId": NETWORK_ID, "name": "db", "mac": "52:54:00:00:00:09", "ip": "192.168.120.20", "ip6": ""})
        self.apply()
        self.config["guests"][0]["ip"] = "192.168.120.30"
        del self.config["guests"][1]
        plan = self.applier.plan(Desired.from_config(self.config)).describe()
        summaries = [step["summary"] for step in plan["steps"] if step["component"] == "network"]
        self.assertEqual(summaries[0], "Remove the reservation for db (192.168.120.20)")
        self.assertIn("Change the reservation for web: 192.168.120.10 → 192.168.120.30", summaries)
        self.apply()
        self.assertEqual(self.live_hosts(), {"52:54:00:00:00:01": {"name": "web", "ip": "192.168.120.30"}})

    def test_subnet_change_restarts_and_reattaches_running_vms(self):
        self.apply()
        self.host.interfaces["kvm-edge"] = [{"domain": "web-vm", "mac": "52:54:00:00:00:01", "tap": "vnet3"}]
        self.config["networks"][0].update(subnet="10.20.0.0/24", gateway="10.20.0.1")
        self.config["guests"][0]["ip"] = "10.20.0.10"
        plan = self.applier.plan(Desired.from_config(self.config)).describe()
        network_step = next(step for step in plan["steps"] if step["component"] == "network")
        self.assertTrue(network_step["disruptive"])
        self.assertEqual(network_step["affects"], ["web-vm"])
        self.assertIn("renew their DHCP lease", network_step["summary"])
        self.apply()
        self.assertEqual(self.host.attached, [("vnet3", "virbr-kvm")])
        self.assertTrue(self.host.networks["kvm-edge"]["active"])

    def test_first_reservation_restarts_to_turn_on_dhcp(self):
        no_guests = deepcopy(self.config)
        no_guests.update(guests=[], forwards=[], routes=[])
        self.apply(no_guests)
        summaries = self.summaries()
        self.assertTrue(any("change its DHCP" in summary for summary in summaries))

    def test_foreign_network_with_same_name_blocks(self):
        self.host.networks["kvm-edge"] = {"active": True, "autostart": True, "xml": (
            "<network><name>kvm-edge</name><uuid>11111111-2222-3333-4444-555555555555</uuid>"
            "<bridge name='virbr9'/><ip address='192.168.120.1' prefix='24'/></network>")}
        with self.assertRaises(Blocked) as caught:
            self.apply()
        self.assertIn("wasn't created by KVM Edge", caught.exception.blockers[0])
        self.assertEqual(self.host.calls, [("nft_check",)])  # Nothing was changed.

    def test_websites_need_caddy(self):
        self.host.caddy = False
        with self.assertRaises(Blocked) as caught:
            self.apply()
        self.assertIn("sudo apt install caddy", caught.exception.blockers[0])
        self.host.caddy = True
        self.host.caddy_imports = False
        with self.assertRaises(Blocked) as caught:
            self.apply()
        self.assertIn("import /etc/kvm-edge/caddy/*.caddy", caught.exception.blockers[0])

    def test_port_forwarding_alone_works_without_caddy(self):
        self.host.caddy = False
        self.config["routes"].clear()
        _, steps = self.apply()
        self.assertNotIn("caddy_reload", [call[0] for call in self.host.calls])
        self.assertNotIn("websites", [step.component for step in steps])
        self.assertNotIn(CADDY, self.host.files)

    def test_failure_restores_everything_already_changed(self):
        self.apply()
        before = (deepcopy(self.host.files), deepcopy(self.host.networks))
        self.config["guests"][0]["ip"] = "192.168.120.44"
        self.config["routes"][0]["domain"] = "new.example.com"
        self.host.caddy_valid = False
        with self.assertRaises(ApplyFailed) as caught:
            self.apply()
        self.assertIn("restored to how it was before", str(caught.exception))
        self.assertEqual(self.host.files, before[0])
        self.assertEqual(parse_network(self.host.networks["kvm-edge"]["xml"])["hosts"],
                         parse_network(before[1]["kvm-edge"]["xml"])["hosts"])

    def test_restore_after_first_apply_removes_everything(self):
        snapshot, _ = self.apply()
        self.assertEqual(self.applier.restore(snapshot), [])
        self.assertEqual(self.host.networks, {})
        self.assertFalse(self.host.table)
        self.assertNotIn(NFT, self.host.files)
        self.assertNotIn(CADDY, self.host.files)

    def test_removing_the_last_website_empties_caddy_file(self):
        self.apply()
        self.config["routes"].clear()
        self.assertEqual(self.summaries(), ["Remove all websites from Caddy"])
        self.apply()
        self.assertIn("No websites configured", self.host.files[CADDY])
        self.assertEqual(self.host.reloads, 2)

    def test_firewall_reloads_when_table_was_flushed(self):
        self.apply()
        self.host.table = False
        self.assertEqual(self.summaries(), ["Load firewall rules: NAT for guests and 2 port forwards"])

    def test_snapshot_round_trips_through_json(self):
        snapshot, _ = self.apply()
        self.assertEqual(Desired.from_dict(snapshot.to_dict()), snapshot)

    def test_guest_id_is_unchanged_by_planning(self):
        self.applier.plan(Desired.from_config(self.config))
        self.assertEqual(self.config["guests"][0]["id"], GUEST_ID)


if __name__ == "__main__":
    unittest.main()
