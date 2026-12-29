"""Usage over time: reading the host and containers, rates, tiers, gaps, and keeping it across restarts."""

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from kvmedge import metrics
from kvmedge.hardware import Tree
from kvmedge.metrics import Metrics, Timeline

UUID = "0b6f6a8e-6f0e-4a9e-9a43-6d1f7f0c1a11"
CONTAINER = "a" * 64


def put(root, path, text=""):
    target = Path(root) / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def host_tree(root, busy=100, idle=900, read_sectors=10, written_sectors=20, received=1000, sent=2000):
    put(root, "/proc/stat", f"cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\ncpu0 1 2 3 4\n")
    put(root, "/proc/meminfo", "MemTotal:       8000000 kB\nMemFree:        1000000 kB\nMemAvailable:   6000000 kB\n")
    put(root, "/proc/diskstats",
        f"   8       0 sda 5 0 {read_sectors} 0 7 0 {written_sectors} 0 0 0 0\n"
        f"   8       1 sda1 5 0 999 0 7 0 999 0 0 0 0\n   7       0 loop0 1 0 555 0 1 0 555 0 0 0 0\n")
    put(root, "/proc/net/dev", "Inter-|   Receive\n face |bytes\n"
        f"    lo: 50 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n  eth0: {received} 10 0 0 0 0 0 0 {sent} 20 0 0 0 0 0 0\n"
        "virbr0: 777 1 0 0 0 0 0 0 888 1 0 0 0 0 0 0\n")
    for path in ("/sys/block/sda/device/x", "/sys/block/loop0/x", "/sys/class/net/eth0/device/x", "/sys/class/net/virbr0/x"):
        put(root, path)
    return Tree(root)


class Clock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.clock = Clock()
        self.host = {"cpu": (100, 1000), "memory": 2 * 1024 ** 3, "memoryTotal": 8 * 1024 ** 3, "read": 0,
                     "written": 0, "received": 0, "sent": 0}
        self.vms = []
        self.stats = {}
        self.listing = {"available": False, "reason": "No agent.", "containers": []}
        self.logged = []

    def make(self):
        return Metrics(self.root / "metrics.json", host=lambda: dict(self.host), vms=lambda: self.vms,
                       domstats=lambda: self.stats, containers=lambda: self.listing, clock=self.clock,
                       monotonic=self.clock, cpus=4, log=self.logged.append)

    def step(self, metrics_, seconds=15, **host):
        self.clock.now += seconds
        self.host.update(host)
        metrics_.sample()


class HostTests(Base):
    def test_reading_the_host(self):
        found = metrics.host_counters(host_tree(self.root / "h"))
        self.assertEqual(found["cpu"], (100, 1000))
        self.assertEqual(found["memory"], 2_000_000 * 1024)
        self.assertEqual(found["memoryTotal"], 8_000_000 * 1024)
        self.assertEqual((found["read"], found["written"]), (10 * 512, 20 * 512))  # Not partitions or loop devices.
        self.assertEqual((found["received"], found["sent"]), (1000, 2000))  # Not lo, nor bridges.

    def test_nothing_readable_is_none_not_zero(self):
        found = metrics.host_counters(Tree(self.root / "empty"))
        self.assertEqual(set(found.values()), {None})

    def test_rates_start_from_the_second_reading(self):
        recorder = self.make()
        recorder.sample()
        self.assertIsNone(recorder.timelines["host"].latest(self.clock.now))
        self.step(recorder, cpu=(400, 2000), read=15 * 1000, received=15 * 2000)
        latest = recorder.timelines["host"].latest(self.clock.now)
        self.assertAlmostEqual(latest["cpu"], 30.0)  # 300 busy of 1000 jiffies.
        self.assertAlmostEqual(latest["read"], 1000.0)
        self.assertAlmostEqual(latest["received"], 2000.0)
        self.assertEqual(latest["memory"], 2 * 1024 ** 3)
        self.assertEqual(recorder.timelines["host"].total, 8 * 1024 ** 3)

    def test_a_counter_that_went_back_is_no_rate(self):
        recorder = self.make()
        recorder.sample()
        self.step(recorder, read=5000)
        self.step(recorder, read=100)
        self.assertIsNone(recorder.timelines["host"].latest(self.clock.now)["read"])


class SeriesTests(Base):
    def test_an_hour_in_fifteen_second_buckets_with_gaps(self):
        recorder = self.make()
        recorder.sample()
        for _ in range(4):
            self.step(recorder, cpu=(self.host["cpu"][0] + 150, self.host["cpu"][1] + 1000))
        self.clock.now += 600  # KVM Edge wasn't running.
        found = recorder.series("host", "1h")
        self.assertEqual(found["step"], 15)
        self.assertEqual(len(found["metrics"]["cpu"]), 240)
        self.assertEqual(found["start"] % 15, 0)
        self.assertEqual([value for value in found["metrics"]["cpu"] if value is not None], [15.0] * 4)
        self.assertEqual(found["metrics"]["cpu"][-1], None)
        self.assertEqual(found["kind"], "host")

    def test_longer_ranges_average_into_bigger_buckets(self):
        recorder = self.make()
        self.clock.now = 1_800_000_000 - 1_800_000_000 % 300  # The start of a 5-minute bucket.
        recorder.sample()
        busy, total = self.host["cpu"]
        for index in range(19):  # 10% then 50%, inside one 5-minute bucket.
            busy += 100 if index < 9 else 500
            total += 1000
            self.step(recorder, cpu=(busy, total))
        day = recorder.series("host", "24h")
        self.assertEqual((day["step"], len(day["metrics"]["cpu"])), (300, 288))
        filled = [value for value in day["metrics"]["cpu"] if value is not None]
        self.assertEqual(len(filled), 1)
        self.assertAlmostEqual(filled[0], (9 * 10 + 10 * 50) / 19, places=1)
        month = recorder.series("host", "30d")
        self.assertEqual((month["step"], len(month["metrics"]["cpu"])), (3600, 720))
        self.assertEqual(recorder.series("vm:" + UUID, "1h"), None)
        with self.assertRaises(ValueError):
            recorder.series("host", "2h")

    def test_memory_stays_bounded(self):
        timeline = Timeline("host", "x")
        size = sum(buffer.itemsize * len(buffer) for tier in timeline.sums for buffer in tier.values()) \
            + sum(buffer.itemsize * len(buffer) for tier in timeline.counts for buffer in tier.values()) \
            + sum(buffer.itemsize * len(buffer) for buffer in timeline.buckets)
        self.assertLess(size, 48 * 1024)
        clock = 0.0
        for _ in range(100_000):  # Three weeks of 15-second samples: the rings wrap, and nothing grows.
            clock += 15
            timeline.add(clock, {"cpu": 1.0})
        self.assertEqual(sum(len(tier["cpu"]) for tier in timeline.sums), sum(size for _step, size in metrics.TIERS))


class GuestTests(Base):
    def test_vms_while_running(self):
        self.vms = [{"uuid": UUID, "name": "web", "vcpus": 2, "memoryMiB": 2048, "state": "running"},
                    {"uuid": "1" * 8 + "-1111-1111-1111-" + "1" * 12, "name": "off", "vcpus": 1, "state": "shut-off"}]
        recorder = self.make()
        self.stats = {"web": {"cpu.time": 0, "balloon.rss": 1024 * 1024, "block.count": 1, "block.0.rd.bytes": 0,
                              "block.0.wr.bytes": 0, "net.count": 1, "net.0.rx.bytes": 0, "net.0.tx.bytes": 0}}
        recorder.sample()
        self.stats["web"].update({"cpu.time": 15 * 10 ** 9, "block.0.wr.bytes": 30_000, "net.0.tx.bytes": 1500})
        self.step(recorder)
        latest = recorder.timelines[f"vm:{UUID}"].latest(self.clock.now)
        self.assertAlmostEqual(latest["cpu"], 50.0)  # One second a second, of two vCPUs.
        self.assertEqual(latest["memory"], 1024 ** 3)
        self.assertAlmostEqual(latest["written"], 2000.0)
        self.assertAlmostEqual(latest["sent"], 100.0)
        self.assertEqual(recorder.timelines[f"vm:{UUID}"].total, 2 * 1024 ** 3)
        self.assertNotIn("vm:11111111-1111-1111-1111-111111111111", recorder.timelines)
        # Shut off: no samples, so a gap; started again, the first reading has no rate.
        self.vms[0]["state"] = "shut-off"
        self.step(recorder)
        self.vms[0]["state"] = "running"
        self.stats["web"]["cpu.time"] = 1
        self.step(recorder)
        self.assertEqual(recorder.series(f"vm:{UUID}", "1h")["metrics"]["cpu"][-3:], [50.0, None, None])

    def test_containers_by_name(self):
        self.listing = {"available": True, "cpus": 4, "containers": [
            {"name": "shop-db-1", "cpuUsec": 0, "memory": 50_000_000, "memoryLimit": None, "read": 0, "written": 0,
             "received": None, "sent": None}]}
        recorder = self.make()
        recorder.sample()
        self.listing["containers"][0].update({"cpuUsec": 30_000_000, "read": 4500})
        self.step(recorder)
        latest = recorder.timelines["container:shop-db-1"].latest(self.clock.now)
        self.assertAlmostEqual(latest["cpu"], 50.0)  # Two CPUs' worth of the host's four.
        self.assertEqual(latest["memory"], 50_000_000)
        self.assertAlmostEqual(latest["read"], 300.0)
        self.assertIsNone(latest["received"])  # On the host's network: not its own.
        self.assertIsNone(recorder.overview()["sources"]["containers"])

    def test_why_a_kind_has_nothing(self):
        recorder = self.make()
        recorder.sample()
        overview = recorder.overview()
        self.assertEqual(overview["sources"]["containers"], "No agent.")
        self.assertEqual([item["key"] for item in overview["objects"]], ["host"])

    def test_at_most_so_many_objects(self):
        self.listing = {"available": True, "containers": [
            {"name": f"c{index}", "cpuUsec": 0, "memory": 1} for index in range(metrics.MAX_OBJECTS + 20)]}
        recorder = self.make()
        recorder.sample()
        self.assertEqual(len(recorder.timelines), metrics.MAX_OBJECTS)

    def test_odd_names_are_passed_over(self):
        self.listing = {"available": True, "containers": [{"name": "../x", "cpuUsec": 0}, {"name": None}]}
        recorder = self.make()
        recorder.sample()
        self.assertEqual(list(recorder.timelines), ["host"])


class KeepingTests(Base):
    def test_the_coarse_tiers_survive_a_restart(self):
        recorder = self.make()
        recorder.sample()
        self.step(recorder, cpu=(400, 2000))
        recorder.save()
        self.assertEqual(os.stat(self.root / "metrics.json").st_mode & 0o077, 0)
        again = self.make()
        self.assertEqual([value for value in again.series("host", "24h")["metrics"]["cpu"] if value is not None], [30.0])
        self.assertEqual([value for value in again.series("host", "1h")["metrics"]["cpu"] if value is not None], [])
        self.assertEqual(again.timelines["host"].total, 8 * 1024 ** 3)

    def test_what_has_nothing_left_is_forgotten(self):
        recorder = self.make()
        recorder.sample()
        self.step(recorder)
        self.clock.now += 31 * 86400
        recorder.save()
        self.assertEqual(json.loads((self.root / "metrics.json").read_text())["objects"], {})

    def test_a_damaged_file_starts_afresh(self):
        (self.root / "metrics.json").write_text("{not json")
        recorder = self.make()
        self.assertEqual(recorder.timelines, {})
        self.assertIn("starts afresh", self.logged[0])
        odd_tiers = [{"first": "x"}, {"first": 5, "metrics": {"cpu": ["a", True, 1e999]}}]
        (self.root / "metrics.json").write_text(json.dumps({"objects": {
            "../../x": {"kind": "host", "name": "x"}, "host": {"kind": "host", "name": "This host", "tiers": odd_tiers}}}))
        recorder = self.make()
        self.assertEqual(list(recorder.timelines), ["host"])

    def test_it_saves_every_so_often_by_itself(self):
        recorder = self.make()
        recorder.sample()
        self.assertFalse((self.root / "metrics.json").exists())
        self.step(recorder, seconds=metrics.SAVE_SECONDS)
        self.assertTrue((self.root / "metrics.json").exists())


class ContainerCountersTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        put(self.root, "/run/docker.sock")
        put(self.root, "/sys/fs/cgroup/cgroup.controllers", "cpu io memory")
        scope = f"/sys/fs/cgroup/system.slice/docker-{CONTAINER}.scope"
        put(self.root, f"{scope}/cgroup.controllers", "cpu io memory")
        put(self.root, f"{scope}/cpu.stat", "usage_usec 123456\nuser_usec 1\n")
        put(self.root, f"{scope}/memory.current", "1000000\n")
        put(self.root, f"{scope}/memory.stat", "anon 1\ninactive_file 250000\n")
        put(self.root, f"{scope}/memory.max", "max\n")
        put(self.root, f"{scope}/io.stat", "8:0 rbytes=100 wbytes=200 rios=1\n8:16 rbytes=1 wbytes=2\n")
        put(self.root, f"{scope}/cgroup.procs", "4242\n4243\n")
        put(self.root, "/proc/4242/net/dev", "  lo: 9 0 0 0 0 0 0 0 9 0\n eth0: 500 0 0 0 0 0 0 0 700 0\n")
        self.listed = [{"Id": CONTAINER, "Names": ["/shop-web-1"], "HostConfig": {"NetworkMode": "bridge"}},
                       {"Id": "b" * 64, "Names": ["/gone"]}, {"Id": "not-an-id"}]
        root, listed = self.root, self.listed

        class FakeDocker:
            socket_path = str(root / "run/docker.sock")

            def request(self, method, path, query=None, timeout=30):
                return listed
        self.docker = FakeDocker()

    def test_read_from_cgroups(self):
        found = metrics.container_counters(self.docker, Tree(self.root))
        self.assertTrue(found["available"])
        web, gone = found["containers"]
        self.assertEqual((web["name"], web["cpuUsec"], web["memory"], web["memoryLimit"]), ("shop-web-1", 123456, 750000, None))
        self.assertEqual((web["read"], web["written"], web["received"], web["sent"]), (101, 202, 500, 700))
        self.assertEqual((gone["name"], gone["cpuUsec"], gone["memory"]), ("gone", None, None))  # No cgroup found.

    def test_the_hosts_network_is_not_a_containers_own(self):
        self.listed[0]["HostConfig"]["NetworkMode"] = "host"
        web = metrics.container_counters(self.docker, Tree(self.root))["containers"][0]
        self.assertEqual((web["received"], web["sent"]), (None, None))

    def test_when_there_is_nothing_to_read(self):
        (self.root / "sys/fs/cgroup/cgroup.controllers").unlink()
        self.assertIn("cgroup v1", metrics.container_counters(self.docker, Tree(self.root))["reason"])
        self.docker.socket_path = str(self.root / "missing.sock")
        self.assertIn("isn't running", metrics.container_counters(self.docker, Tree(self.root))["reason"])


if __name__ == "__main__":
    unittest.main()
