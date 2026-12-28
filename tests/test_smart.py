"""Disk health: smartctl's JSON for healthy, worn, failing, sleeping and silent disks, the reading
kept between requests, and the health checks it adds."""

import json
from pathlib import Path
import tempfile
import threading
import unittest

from kvmedge import checks, hardware, smart
from tests import fakehardware
from tests.fakes import Result


def ata(attributes=(), passed=True, exit_status=0, **extra):
    return {"smartctl": {"exit_status": exit_status, "messages": []}, "device": {"protocol": "ATA"},
            "model_name": "WDC WD40EFRX", "serial_number": "WD-1", "smart_support": {"available": True, "enabled": True},
            "smart_status": {"passed": passed}, "temperature": {"current": 34}, "power_on_time": {"hours": 31000},
            "ata_smart_attributes": {"table": [
                {"id": ident, "name": name, "value": value, "worst": value, "thresh": 10, "when_failed": failed,
                 "raw": {"value": raw}} for ident, name, value, raw, failed in attributes]}, **extra}


def nvme(**log):
    return {"smartctl": {"exit_status": 0}, "device": {"protocol": "NVMe"}, "model_name": "Samsung SSD 980",
            "smart_status": {"passed": True}, "temperature": {"current": 41}, "power_on_time": {"hours": 900},
            "nvme_smart_health_information_log": {"critical_warning": 0, "available_spare": 100,
                                                  "available_spare_threshold": 10, "percentage_used": 3,
                                                  "media_errors": 0, **log}}


class ParseTests(unittest.TestCase):
    def test_a_healthy_disk(self):
        found = smart.parse("sdb", ata([(5, "Reallocated_Sector_Ct", 100, 0, "")]))
        self.assertEqual((found["status"], found["problems"]), ("ok", []))
        self.assertEqual((found["model"], found["temperature"], found["hours"], found["wear"]), ("WDC WD40EFRX", 34, 31000, None))

    def test_sectors_and_past_failures_warn(self):
        found = smart.parse("sdb", ata([(5, "Reallocated_Sector_Ct", 98, 8, ""), (197, "Current_Pending_Sector", 100, 2, ""),
                                        (190, "Airflow_Temperature_Cel", 40, 60, "past")]))
        self.assertEqual(found["status"], "warning")
        self.assertEqual(found["problems"], ["8 reallocated sectors.", "2 sectors waiting to be reallocated.",
                                             "Airflow_Temperature_Cel was below its failure threshold in the past."])

    def test_a_failing_disk(self):
        found = smart.parse("sdb", ata([(5, "Reallocated_Sector_Ct", 5, 3000, "now")], passed=False, exit_status=8 | 16))
        self.assertEqual(found["status"], "problem")
        self.assertEqual(found["problems"][:2], ["It reports that it's failing. Copy what's on it somewhere else, and replace it.",
                                                 "Reallocated_Sector_Ct is below its failure threshold."])
        found = smart.parse("sdb", {"smartctl": {"exit_status": 8}, "smart_support": {"available": True}})
        self.assertEqual((found["status"], found["problems"]), ("problem", ["smartctl reports that it's failing."]))

    def test_a_worn_ssd_and_a_failed_self_test(self):
        found = smart.parse("sda", ata([(177, "Wear_Leveling_Count", 8, 3100, "")],
                                       ata_smart_self_test_log={"standard": {"table": [
                                           {"status": {"passed": False, "string": "Completed: read failure"}}]}}))
        self.assertEqual((found["status"], found["wear"]), ("warning", 92))
        self.assertEqual(found["problems"], ["Its last self-test failed: Completed: read failure.",
                                             "It has used 92% of its rated endurance: plan to replace it."])

    def test_nvme(self):
        self.assertEqual(smart.parse("nvme0n1", nvme())["status"], "ok")
        self.assertEqual(smart.parse("nvme0n1", nvme())["wear"], 3)
        found = smart.parse("nvme0n1", nvme(critical_warning=0x01 | 0x08, available_spare=5, media_errors=2, percentage_used=104))
        self.assertEqual(found["status"], "problem")
        self.assertEqual(found["problems"], ["It warns that its spare blocks are below their threshold.",
                                             "It warns that it has gone read-only.",
                                             "2 media errors: data it couldn't read back intact.",
                                             "It has used 104% of its rated endurance."])
        found = smart.parse("nvme0n1", nvme(available_spare=5))
        self.assertEqual(found["problems"], ["Its spare blocks are at 5%, below its threshold of 10%."])

    def test_disks_that_dont_say(self):
        asleep = {"smartctl": {"exit_status": 2, "messages": [{"string": "Device is in STANDBY mode, exit(2)",
                                                                "severity": "information"}]}}
        self.assertEqual(smart.parse("sdb", asleep, 2)["status"], "standby")
        bridge = {"smartctl": {"exit_status": 1, "messages": [{"string": "/dev/sdc: Unknown USB bridge [0x152d:0x0578]",
                                                                "severity": "error"}]}}
        self.assertEqual(smart.parse("sdc", bridge, 1)["problems"], ["/dev/sdc: Unknown USB bridge [0x152d:0x0578]"])
        self.assertEqual(smart.parse("sdc", {}, 1)["status"], "unknown")
        self.assertEqual(smart.parse("sdc", None, 0)["status"], "unknown")
        found = smart.parse("sdc", {"smartctl": {"exit_status": 4}, "smart_support": {"available": False}})
        self.assertEqual(found["status"], "unsupported")
        found = smart.parse("sdb", {"smartctl": {"exit_status": 4}, "smart_support": {"available": True, "enabled": False}})
        self.assertEqual(found["problems"], ["SMART is turned off on it. Turn it on with: sudo smartctl -s on /dev/sdb"])

    def test_odd_values_are_ignored(self):
        data = ata([(5, "Reallocated_Sector_Ct", "x", "8", "")], temperature={"current": "hot"})
        data["ata_smart_attributes"]["table"].append("junk")
        data["nvme_smart_health_information_log"] = {"critical_warning": "1", "media_errors": True}
        found = smart.parse("sdb", data)
        self.assertEqual((found["status"], found["temperature"]), ("ok", None))


class ReadingTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.tree = hardware.Tree(fakehardware.build(Path(handle.name) / "host"))
        self.calls = []

    def run_smartctl(self, *command, check=True):
        self.calls.append(command)
        name = command[-1].rsplit("/", 1)[-1]
        answers = {"nvme0n1": (0, nvme()), "sda": (0, ata()), "sdb": (8, ata(passed=False, exit_status=8)),
                   "sdc": (1, {"smartctl": {"exit_status": 1, "messages": [{"string": "Unknown USB bridge"}]}})}
        code, data = answers[name]
        return Result(code, json.dumps(data) if name != "sda" else "not json")

    def test_every_physical_disk_is_read_without_waking_it(self):
        found = smart.read_all(self.tree, self.run_smartctl, now=lambda: 1000)
        self.assertEqual(found["checked"], 1000)
        self.assertEqual([(disk["name"], disk["kind"], disk["status"]) for disk in found["disks"]],
                         [("nvme0n1", "NVMe", "ok"), ("sda", "SSD", "unknown"), ("sdb", "HDD", "problem"),
                          ("sdc", "USB", "unknown")])
        self.assertEqual(self.calls[0], ("smartctl", "--json", "-a", "-n", "standby", "/dev/nvme0n1"))
        made = smart.checks(found, checks.check)
        self.assertEqual([(item["id"], item["status"], item["label"]) for item in made],
                         [("disk-sdb", "problem", "Disk sdb (WDC WD40EFRX)")])
        self.assertEqual(smart.checks({"available": False, "reason": "no smartctl", "disks": []}, checks.check), [])
        self.assertEqual(smart.checks(None, checks.check), [])

    def test_the_reading_is_kept(self):
        clock, reads = [10_000.0], []
        health = smart.Health(lambda: reads.append(clock[0]) or {"available": True, "checked": clock[0], "disks": []},
                              now=lambda: clock[0])
        first = health.get()
        self.assertIs(health.get(), first)
        self.assertIs(health.get(refresh=True), first)  # Asked again too soon.
        clock[0] += smart.MIN_GAP
        self.assertIsNot(health.get(refresh=True), first)
        clock[0] += smart.MAX_AGE
        health.get()
        self.assertEqual(len(reads), 3)

    def test_a_failure_is_the_answer(self):
        def missing():
            raise OSError("smartctl isn't installed")
        found = smart.Health(missing, now=lambda: 5).get()
        self.assertEqual(found, {"available": False, "reason": "smartctl isn't installed", "checked": 5, "disks": []})

    def test_cached_reads_in_the_background(self):
        started = threading.Event()
        health = smart.Health(lambda: started.set() or {"available": True, "checked": 1, "disks": []})
        self.assertIsNone(health.cached())
        self.assertTrue(started.wait(5))
        for _ in range(100):
            if health.cached() is not None:
                break
            threading.Event().wait(0.02)
        self.assertEqual(health.cached()["checked"], 1)


class AgentTests(unittest.TestCase):
    def test_the_agent_reads_and_reports(self):
        from kvmedge.agent import Agent
        from kvmedge.applier import Applier
        from kvmedge.tasks import Tasks
        from tests.fakes import FakeHost
        reading = {"available": True, "checked": 1, "disks": [
            {"name": "sdb", "model": "WDC", "status": "warning", "problems": ["8 reallocated sectors."]}]}
        asked = []

        class Fixed:
            def get(self, refresh=False):
                asked.append(refresh)
                return reading

            def cached(self):
                return reading

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "state.json", 60,
                          tasks=Tasks(log=lambda _: None), disk_health=Fixed())
            self.addCleanup(agent.stop)
            agent.file_pools = lambda: {}
            reply = agent.handle({"command": "host-disk-health", "refresh": True})
            self.assertEqual((reply["health"], asked), (reading, [True]))
            reply = agent.handle({"command": "host-disk-health", "refresh": "yes"})
            self.assertFalse(reply["ok"])
            item = next(check for check in agent.handle({"command": "health"})["checks"] if check["id"] == "disk-sdb")
            self.assertEqual((item["status"], item["detail"]), ("warning", "8 reallocated sectors."))


if __name__ == "__main__":
    unittest.main()
