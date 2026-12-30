import json
import tempfile
import unittest
from pathlib import Path

from kvmedge import vms
from kvmedge.machines import Machines, VmError
from kvmedge.startorder import StartOrder
from tests.fakes import FakeLibvirt


WEB = "11111111-1111-1111-1111-111111111111"
DB = "22222222-2222-2222-2222-222222222222"
TEMP = "33333333-3333-3333-3333-333333333333"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, autostart=True)
        self.libvirt.add("db", DB)
        self.libvirt.add("temp", TEMP, state="running", persistent=False)
        self.machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 8, "memoryMiB": 16384}, log=lambda _: None)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "start-order.json"
        self.boot = "boot-1"
        self.slept = []
        self.order = self.make()

    def make(self):
        return StartOrder(self.path, self.machines, boot_id=lambda: self.boot, sleep=self.slept.append,
                          clock=lambda: 1_800_000_000, log=lambda _: None)


class StartOrderTests(Fixture):
    def test_set_turns_off_libvirts_autostart(self):
        answer = self.order.set([{"uuid": DB, "delay": 30}, {"uuid": WEB, "delay": 0}])
        self.assertEqual([item["uuid"] for item in answer["startOrder"]["items"]], [DB, WEB])
        self.assertIn("web no longer starts with libvirt's autostart", answer["notes"][0])
        self.assertFalse(self.libvirt.domains[WEB]["autostart"])
        self.assertEqual(json.loads(self.path.read_text())["items"][0], {"uuid": DB, "delay": 30})
        for items, message in [("x", "up to 64"), ([{"uuid": "x", "delay": 0}], "UUID"),
                               ([{"uuid": DB, "delay": 601}], "0 to 600"), ([{"uuid": DB, "delay": True}], "0 to 600"),
                               ([{"uuid": DB, "delay": 0}] * 2, "twice"), ([{"uuid": TEMP, "delay": 0}], "only exists")]:
            with self.subTest(items=items), self.assertRaisesRegex(VmError, message):
                self.order.set(items)

    def test_once_per_boot_in_order_with_delays(self):
        self.order.set([{"uuid": DB, "delay": 30}, {"uuid": WEB, "delay": 45}])
        self.order.at_boot().join()
        self.assertEqual(self.libvirt.domains[DB]["state"], "running")
        self.assertEqual(self.libvirt.domains[WEB]["state"], "running")
        starts = [words[1] for words in self.libvirt.commands if words[0] == "start"]
        self.assertEqual(starts, [DB, WEB])
        self.assertEqual(self.slept, [30])  # Not after the last.
        self.assertEqual([item["result"] for item in self.order.state()["lastRun"]["results"]], ["started", "started"])
        # The agent restarting doesn't start them again; the next boot does.
        self.libvirt.domains[DB]["state"] = "shut off"
        self.assertIsNone(self.make().at_boot())
        self.boot = "boot-2"
        self.make().at_boot().join()
        self.assertEqual(self.libvirt.domains[DB]["state"], "running")

    def test_a_vm_that_fails_or_runs_already_doesnt_stop_the_rest(self):
        self.order.set([{"uuid": DB, "delay": 5}, {"uuid": WEB, "delay": 0}])
        self.libvirt.domains[DB]["state"] = "running"
        self.libvirt.refuse["start"] = "not enough memory"
        self.order.at_boot().join()
        results = self.order.state()["lastRun"]["results"]
        self.assertEqual([item["result"] for item in results], ["already running", "failed"])
        self.assertIn("not enough memory", results[1]["error"])
        self.assertEqual(self.slept, [])

    def test_forgetting_and_a_damaged_file(self):
        self.order.set([{"uuid": DB, "delay": 0}])
        self.order.forget(DB)
        self.assertEqual(self.make().state()["items"], [])
        self.path.write_text('{"items": [{"uuid": "../x", "delay": 1}, 5], "boot": 3}')
        self.assertEqual(self.make().state()["items"], [])


class PowerTests(Fixture):
    def test_several_at_once_each_on_its_own(self):
        self.libvirt.domains[DB]["state"] = "running"
        answer = self.machines.power_many([WEB, DB], "start")
        self.assertEqual([(item["name"], item["error"]) for item in answer["results"]],
                         [("web", None), (None, "db is already running.")])
        held = self.machines.power_many([WEB], "shutdown", check=lambda uuid: (_ for _ in ()).throw(VmError("A task has it.")))
        self.assertEqual(held["results"][0]["error"], "A task has it.")
        for uuids, action, message in [([], "start", "1 to 64"), ([WEB, WEB], "start", "different"),
                                       ([WEB], "explode", "Unknown action")]:
            with self.subTest(uuids=uuids, action=action), self.assertRaisesRegex(VmError, message):
                self.machines.power_many(uuids, action)

    def test_saving_a_vms_state(self):
        self.libvirt.domains[WEB]["state"] = "running"
        self.machines.power(WEB, "save")
        self.assertEqual((self.libvirt.domains[WEB]["state"], self.libvirt.domains[WEB]["saved"]), ("shut off", True))
        web = next(vm for vm in vms.gather(self.libvirt.read)["vms"] if vm["name"] == "web")
        self.assertTrue(web["savedState"])
        self.machines.power(WEB, "discard-save")
        self.assertFalse(next(vm for vm in vms.gather(self.libvirt.read)["vms"] if vm["name"] == "web")["savedState"])
        with self.assertRaisesRegex(VmError, "web isn't running"):
            self.machines.power(WEB, "save")


if __name__ == "__main__":
    unittest.main()
