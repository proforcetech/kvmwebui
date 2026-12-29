import json
import tempfile
import unittest
from pathlib import Path

from kvmedge import alerting, alerts
from kvmedge.alerting import Alerting, AlertError, check_settings


GIB = 1024 ** 3
WEB = "vm:" + "1" * 8 + "-1111-1111-1111-" + "1" * 12


def host(cpu=10.0, memory=4 * GIB, received=0, sent=0):
    return {"key": "host", "kind": "host", "name": "This host", "total": 16 * GIB,
            "latest": {"cpu": cpu, "memory": memory, "read": 0, "written": 0, "received": received, "sent": sent}}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "alerts.json"
        self.now = 1_800_000_000.0
        self.objects = [host()]
        self.checks = []
        self.maintenance = None
        self.reach = []
        self.sent = []
        self.answer = None  # None: every channel works; else {channel: error} or an exception.
        self.alerting = self.make()

    def make(self):
        return Alerting(self.path, lambda: {"objects": self.objects}, self.health, lambda: self.reach, self.send,
                        clock=lambda: self.now, log=lambda _: None)

    def health(self):
        return {"maintenance": self.maintenance, "checks": self.checks}

    def send(self, items, channels):
        if isinstance(self.answer, Exception):
            raise self.answer
        self.sent.append((items, channels))
        return self.answer if self.answer is not None else {"webhook": None}

    def minutes(self, count):
        for _ in range(count):
            self.now += 60
            self.alerting.evaluate()

    def rule(self, **values):
        rule = {"metric": "cpu", "target": "host", "above": 80, "minutes": 5, **values}
        settings = {**self.alerting.data["settings"], "rules": [*self.alerting.data["settings"]["rules"], rule]}
        self.alerting.save_settings(settings)
        return self.alerting.data["settings"]["rules"][-1]

    def whats(self):
        return [event["what"] for event in self.alerting.data["events"] if event["what"] != "settings"]


class SettingsTests(unittest.TestCase):
    def test_defaults_and_checks(self):
        self.assertEqual(check_settings({}), {"checks": "problems", "reachability": True, "rules": []})
        clean = check_settings({"checks": "warnings", "reachability": False, "rules": [
            {"metric": "memory", "target": "vms", "above": 90, "minutes": 10, "id": "zz"},
            {"metric": "network", "target": "container:shop-db-1", "above": 12.55, "minutes": 1, "enabled": False}]})
        self.assertEqual(clean["checks"], "warnings")
        self.assertFalse(clean["reachability"])
        self.assertRegex(clean["rules"][0]["id"], "^[0-9a-f]{8}$")  # Made up for one that isn't an ID.
        self.assertEqual(clean["rules"][1]["above"], 12.6)
        self.assertFalse(clean["rules"][1]["enabled"])
        for bad, message in [({"checks": "all"}, "health checks"),
                             ({"rules": [{"metric": "temperature"}]}, "CPU, memory"),
                             ({"rules": [{"metric": "cpu", "target": "../x", "above": 1, "minutes": 1}]}, "watches"),
                             ({"rules": [{"metric": "cpu", "target": "host", "above": 120, "minutes": 1}]}, "level"),
                             ({"rules": [{"metric": "cpu", "target": "host", "above": True, "minutes": 1}]}, "level"),
                             ({"rules": [{"metric": "cpu", "target": "host", "above": 50, "minutes": 0}]}, "minutes"),
                             ({"rules": [{"metric": "cpu", "target": "host", "above": 50, "minutes": 1}] * 51},
                              "up to 50")]:
            with self.subTest(bad=bad), self.assertRaisesRegex(AlertError, message):
                check_settings(bad)

    def test_ids_are_kept_and_unique(self):
        rule = {"metric": "cpu", "target": "host", "above": 50, "minutes": 1, "id": "0123abcd"}
        clean = check_settings({"rules": [rule, rule]})
        self.assertEqual(clean["rules"][0]["id"], "0123abcd")
        self.assertNotEqual(clean["rules"][1]["id"], "0123abcd")


class ThresholdTests(Fixture):
    def test_fires_after_its_minutes_and_resolves(self):
        rule = self.rule()
        self.objects = [host(cpu=95.0)]
        self.minutes(4)
        key = f"rule:{rule['id']}:host"
        self.assertFalse(self.alerting.data["active"][key]["firing"])  # Waiting: four minutes of five.
        self.assertEqual(self.sent, [])
        self.minutes(1)
        self.assertTrue(self.alerting.data["active"][key]["firing"])
        [(items, channels)] = self.sent
        self.assertIsNone(channels)
        self.assertEqual(items[0]["state"], "firing")
        self.assertEqual(items[0]["title"], "CPU of this host is high")
        self.assertIn("95% now. The threshold is CPU of this host above 80% for 5 minutes.", items[0]["detail"])
        self.minutes(3)
        self.assertEqual(len(self.sent), 1)  # Once, not every minute.
        self.objects = [host(cpu=20.0)]
        self.minutes(1)
        self.assertEqual(self.alerting.data["active"], {})
        self.assertEqual(self.sent[-1][0][0]["state"], "resolved")
        self.assertEqual(self.whats(), ["fired", "sent", "resolved", "sent"])

    def test_a_dip_starts_the_wait_again(self):
        self.rule(minutes=3)
        for cpu in (95.0, 95.0, 50.0, 95.0, 95.0):
            self.objects = [host(cpu=cpu)]
            self.minutes(1)
        self.assertEqual(self.sent, [])
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)

    def test_every_vm_memory_and_network(self):
        self.rule(metric="memory", target="vms", above=90, minutes=1)
        self.rule(metric="network", target="host", above=10, minutes=1)
        self.objects = [host(received=8 * 1024 ** 2, sent=4 * 1024 ** 2),
                        {"key": WEB, "kind": "vm", "name": "web", "total": 2 * GIB,
                         "latest": {"cpu": 1.0, "memory": 1.9 * GIB}},
                        {"key": "vm:other", "kind": "vm", "name": "quiet", "total": 2 * GIB,
                         "latest": {"cpu": 1.0, "memory": 0.5 * GIB}}]
        self.minutes(2)
        titles = sorted(item["title"] for item in self.sent[0][0])
        self.assertEqual(titles, ["Memory of web is high", "Network of this host is high"])  # In one message.
        self.assertIn("12.0 MiB/s now", next(item["detail"] for item in self.sent[0][0] if "Network" in item["title"]))

    def test_unknown_figures_wait_then_resolve(self):
        self.rule(minutes=1)
        self.objects = [host(cpu=95.0)]
        self.minutes(2)
        self.objects = [{**host(), "latest": None}]  # Restarted, or the VM stopped.
        self.minutes(5)
        self.assertEqual(len(self.alerting.data["active"]), 1)
        self.minutes(6)
        self.assertEqual(self.alerting.data["active"], {})
        self.assertEqual(self.sent[-1][0][0]["state"], "resolved")

    def test_removing_a_rule_drops_its_alerts_quietly(self):
        self.rule(minutes=1)
        self.objects = [host(cpu=95.0)]
        self.minutes(2)
        self.alerting.save_settings({**self.alerting.data["settings"], "rules": []})
        self.assertEqual(self.alerting.data["active"], {})
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)


class ChecksAndReachTests(Fixture):
    def problem(self, status="problem"):
        return {"id": "space-agent", "area": "Disk space", "label": "The agent's records", "status": status,
                "detail": "Only 80 MiB free.", "fix": "sudo apt clean"}

    def test_health_checks_by_level(self):
        self.checks = [self.problem("warning")]
        self.minutes(1)
        self.assertEqual(self.sent, [])  # Problems only, by default.
        self.alerting.save_settings({**self.alerting.data["settings"], "checks": "warnings"})
        self.minutes(1)
        [item] = self.sent[0][0]
        self.assertEqual(item["title"], "Disk space: The agent's records")
        self.assertEqual(item["detail"], "Only 80 MiB free. Fix: sudo apt clean")
        self.checks = [{**self.problem(), "status": "ok"}]
        self.minutes(1)
        self.assertEqual(self.sent[-1][0][0]["state"], "resolved")

    def test_health_that_cant_be_read_changes_nothing(self):
        self.checks = [self.problem()]
        self.minutes(1)
        self.alerting.health = lambda: (_ for _ in ()).throw(RuntimeError("no agent"))
        self.minutes(3)
        self.assertEqual(len(self.alerting.data["active"]), 1)
        self.assertIn("no agent", self.alerting.state()["problems"][0])

    def test_reachability_twice_in_a_row_every_five_minutes(self):
        self.reach = [("reach:site:1", "Site shop.example: No answer", "Port 443 timed out.", True)]
        self.minutes(5)
        self.assertEqual(self.sent, [])
        self.assertFalse(self.alerting.data["active"]["reach:site:1"]["firing"])
        self.minutes(1)  # The second check, five minutes on.
        self.assertEqual(self.sent[0][0][0]["title"], "Site shop.example: No answer")
        self.reach = [("reach:site:1", "Site shop.example: Answering", "", False)]
        self.minutes(5)
        self.assertEqual(self.sent[-1][0][0]["state"], "resolved")
        self.alerting.save_settings({**self.alerting.data["settings"], "reachability": False})
        self.alerting.reachability = lambda: self.fail("Not asked when it's off.")
        self.minutes(10)

    def test_whats_removed_is_gone(self):
        self.reach = [("reach:forward:9", "Port forward 22/tcp to web: No answer", "", True)]
        self.minutes(6)
        self.assertEqual(len(self.sent), 1)
        self.reach = []
        self.minutes(5)
        self.assertEqual(self.alerting.data["active"], {})


class HoldingTests(Fixture):
    def setUp(self):
        super().setUp()
        self.checks = [{"id": "agent", "area": "KVM Edge", "label": "The agent", "status": "problem", "detail": "Down."}]

    def test_maintenance_holds_and_then_sends(self):
        self.maintenance = {"reason": "Disk swap", "until": "later"}
        self.minutes(3)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.whats(), ["fired", "held"])
        self.assertEqual(self.alerting.state()["maintenance"]["reason"], "Disk swap")
        self.maintenance = None
        self.minutes(1)
        self.assertEqual(self.sent[0][0][0]["state"], "firing")  # Still firing when it ended.

    def test_gone_while_held_is_never_sent(self):
        self.maintenance = {"reason": "x"}
        self.minutes(1)
        self.checks = []
        self.minutes(1)
        self.maintenance = None
        self.minutes(2)
        self.assertEqual(self.sent, [])

    def test_silences(self):
        self.alerting.silence(None, 2)
        self.minutes(1)
        self.assertEqual(self.sent, [])
        self.assertIsNotNone(self.alerting.state()["silencedUntil"])
        self.now += 2 * 3600
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)
        # One alert, for a while; ending it early.
        self.checks.append({"id": "disk", "area": "Disk health", "label": "sda", "status": "problem", "detail": "Failing."})
        with self.assertRaisesRegex(AlertError, "gone"):
            self.alerting.silence("check:disk", 4)
        self.minutes(1)
        self.assertEqual(len(self.sent), 2)
        self.alerting.silence("check:agent", 4)
        self.assertIsNotNone(next(item for item in self.alerting.state()["active"]
                                  if item["key"] == "check:agent")["silencedUntil"])
        with self.assertRaisesRegex(AlertError, "hours"):
            self.alerting.silence(None, 500)


class DeliveryTests(Fixture):
    def setUp(self):
        super().setUp()
        self.checks = [{"id": "agent", "area": "KVM Edge", "label": "The agent", "status": "problem", "detail": "Down."}]

    def test_a_failed_channel_is_tried_again_alone_then_given_up(self):
        self.answer = {"webhook": None, "email": "The mail server refused."}
        self.minutes(1)
        self.assertEqual(self.whats(), ["fired", "sent", "failed"])
        self.answer = {"email": "Still no."}
        self.minutes(1)
        self.assertEqual(self.sent[1][1], ["email"])  # Only the channel that failed.
        for _ in range(30):
            self.minutes(10)
        self.assertEqual(len(self.sent), 1 + len(alerting.RETRIES))
        self.assertEqual(self.whats()[-1], "gave-up")
        self.assertEqual(self.alerting.data["outbox"], [])

    def test_no_agent_keeps_it_for_later(self):
        self.answer = RuntimeError("The agent isn't running.")
        self.minutes(1)
        self.assertEqual(len(self.alerting.data["outbox"]), 1)
        self.answer = None
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(self.sent[0][1])  # Every channel: it never reached any.

    def test_no_channels_set_up(self):
        self.answer = {}
        self.minutes(1)
        self.assertEqual(self.whats(), ["fired", "unsent"])
        self.assertEqual(self.alerting.data["outbox"], [])


class KeepingTests(Fixture):
    def test_restart_keeps_alerts_without_sending_again(self):
        self.checks = [{"id": "agent", "area": "KVM Edge", "label": "The agent", "status": "problem", "detail": "Down."}]
        self.rule()
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.alerting = self.make()
        self.assertEqual(len(self.alerting.data["settings"]["rules"]), 1)
        self.minutes(1)
        self.assertEqual(len(self.sent), 1)

    def test_damaged_file(self):
        self.path.write_text("{not json")
        self.assertEqual(self.make().data["active"], {})
        self.path.write_text(json.dumps({"settings": {"checks": "loud"}, "active": {"x": 5, "y": {"since": 1}},
                                         "events": [1, {"what": "fired"}]}))
        loaded = self.make()
        self.assertEqual(loaded.data["settings"]["checks"], "problems")
        self.assertEqual(loaded.data["active"], {})
        self.assertEqual(loaded.data["events"], [{"what": "fired"}])

    def test_state_names_rules(self):
        self.rule(target=WEB, metric="disk", above=50)
        self.objects.append({"key": WEB, "kind": "vm", "name": "web", "total": None, "latest": None})
        state = self.alerting.state({"objects": self.objects})
        self.assertEqual(state["settings"]["rules"][0]["text"], "Disk of web above 50 MiB/s for 5 minutes")
        self.assertEqual(state["targets"], [{"key": WEB, "kind": "vm", "name": "web"}])


class MessageTests(unittest.TestCase):
    def test_alert_messages(self):
        items = alerts.check_items([{"state": "firing", "title": "Site  a.example:\nNo answer", "detail": "Timed out.",
                                     "since": "2027-01-01T00:00:00Z"}])
        subject, text = alerts.describe({"kind": "alerts", "host": "edge", "items": items})
        self.assertEqual(subject, "[KVM Edge] Site a.example: No answer on edge")
        self.assertIn("FIRING: Site a.example: No answer\nTimed out.\nSince 2027-01-01T00:00:00Z.", text)
        both = items + [{"state": "resolved", "title": "Disk", "detail": "", "since": None}]
        self.assertEqual(alerts.describe({"kind": "alerts", "host": "edge", "items": both})[0],
                         "[KVM Edge] 1 alert and 1 resolved on edge")
        for bad in ([], [{"state": "odd", "title": "x"}], [{"state": "firing", "title": ""}],
                    [{"state": "firing", "title": "x" * 301}], [{"state": "firing", "title": "x"}] * 21):
            with self.subTest(bad=bad), self.assertRaises(alerts.AlertError):
                alerts.check_items(bad)

    def test_webhook_formats(self):
        bodies = []

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _size):
                return b""

        def opener(request, timeout):
            bodies.append((request.data, dict(request.header_items())))
            return Response()
        sender = alerts.Alerts(opener=opener)
        event = {"kind": "alerts", "host": "edge", "items": [{"state": "firing", "title": "T", "detail": "D",
                                                               "since": None}]}
        sender.webhook({"format": "json", "url": "https://hook.example/x"}, event)
        body = json.loads(bodies[0][0])
        self.assertEqual((body["event"], body["alerts"][0]["title"]), ("alerts", "T"))
        sender.webhook({"format": "ntfy", "url": "https://ntfy.example/x"}, event)
        self.assertEqual(bodies[1][1]["Priority"], "high")
        event["items"][0]["state"] = "resolved"
        sender.webhook({"format": "ntfy", "url": "https://ntfy.example/x"}, event)
        self.assertEqual((bodies[2][1]["Priority"], bodies[2][1]["Tags"]), ("default", "white_check_mark"))


if __name__ == "__main__":
    unittest.main()
