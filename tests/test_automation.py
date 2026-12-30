"""Phase 19e: scheduled actions, the configuration as a file, and signed webhooks."""

from copy import deepcopy
from datetime import datetime
import hashlib
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import app
from kvmedge import configfile, model
from kvmedge.alerting import Alerting
from kvmedge.alerts import Alerts, signature
from kvmedge.schedules import GRACE, ScheduleError, Schedules, check_schedule, most_recent, next_run

UUID = "0b5e3c2a-1f4d-4e6b-9a7c-2d8e9f0a1b2c"
# A Wednesday, 08:00 in the host's time zone.
WEDNESDAY = datetime(2026, 12, 30, 8, 0).timestamp()


def schedule(**extra):
    return {"kind": "vm", "target": UUID, "targetName": "build", "action": "start", "days": [0, 1, 2, 3, 4],
            "time": "07:30", **extra}


class ScheduleCheckTests(unittest.TestCase):
    def test_a_schedule_is_checked(self):
        checked = check_schedule(schedule(days=[4, 0, 2]))
        self.assertEqual((checked["days"], checked["enabled"], len(checked["id"])), ([0, 2, 4], True, 12))
        bad = [({"kind": "host"}, "kind"), ({"action": "forceoff"}, "action"), ({"target": "../etc"}, "target"),
               ({"days": []}, "days"), ({"days": [7]}, "days"), ({"days": [1, 1]}, "days"), ({"time": "24:00"}, "time"),
               ({"time": "7:30"}, "time"), ({"name": "x\ny"}, "name"), ({"command": "rm -rf /"}, None),
               ({"kind": "stack", "action": "start", "target": "shop"}, "action")]
        for change, field in bad:
            with self.assertRaises(ScheduleError, msg=change) as caught:
                check_schedule(schedule(**change))
            self.assertEqual(caught.exception.field, f"schedules[0].{field}" if field else "schedules[0]", change)
        self.assertEqual(check_schedule(schedule(kind="stack", action="restart", target="shop"))["action"], "restart")

    def test_when_it_comes_due(self):
        weekdays = check_schedule(schedule())
        self.assertEqual(datetime.fromtimestamp(most_recent(weekdays, WEDNESDAY)), datetime(2026, 12, 30, 7, 30))
        self.assertEqual(datetime.fromtimestamp(next_run(weekdays, WEDNESDAY)), datetime(2026, 12, 31, 7, 30))
        saturday = datetime(2027, 1, 2, 9, 0).timestamp()
        self.assertEqual(datetime.fromtimestamp(most_recent(weekdays, saturday)), datetime(2027, 1, 1, 7, 30))
        self.assertEqual(datetime.fromtimestamp(next_run(weekdays, saturday)), datetime(2027, 1, 4, 7, 30))


class SchedulesTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.path = Path(handle.name) / "schedules.json"
        self.now = WEDNESDAY - 3600  # 07:00: before today's 07:30.
        self.ran, self.recorded, self.failure = [], [], None
        self.schedules = self.make()

    def make(self):
        return Schedules(self.path, self.fake_run, lambda item, outcome, message: self.recorded.append((item["id"], outcome)),
                         clock=lambda: self.now, log=lambda _: None)

    def fake_run(self, item):
        self.ran.append(item["id"])
        if self.failure:
            raise RuntimeError(self.failure)
        return "Started build."

    def test_it_runs_once_when_due_and_not_before_it_was_saved(self):
        state = self.schedules.replace([schedule()])
        item = state["schedules"][0]
        self.assertEqual(oct(self.path.stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.schedules.tick(), {})  # Yesterday's 07:30 came before it was saved.
        self.now = WEDNESDAY - 1800 + 30
        self.assertEqual(self.schedules.tick(), {item["id"]: "done"})
        self.assertEqual(self.schedules.tick(), {})
        self.assertEqual((self.ran, self.recorded), ([item["id"]], [(item["id"], "done")]))
        # Kept across a restart, with what it did.
        again = self.make()
        self.assertEqual(again.tick(), {})
        self.assertEqual(again.state()["schedules"][0]["last"]["outcome"], "done")

    def test_late_runs_are_skipped_and_failures_alert(self):
        item = self.schedules.replace([schedule()])["schedules"][0]
        self.now = WEDNESDAY - 1800 + GRACE + 60  # The web UI was down at 07:30.
        self.assertEqual(self.schedules.tick(), {item["id"]: "missed"})
        self.assertEqual(self.ran, [])
        [(key, title, detail)] = self.schedules.failures()
        self.assertEqual(key, f"schedule:{item['id']}")
        self.assertIn("skipped", detail)
        self.failure = "The VM is already running."
        answer = self.schedules.run_now(item["id"])
        self.assertEqual((answer["outcome"], answer["message"]), ("failed", "The VM is already running."))
        self.assertIn("already running", self.schedules.failures()[0][2])
        self.failure = None
        self.schedules.run_now(item["id"])
        self.assertEqual(self.schedules.failures(), [])
        with self.assertRaises(ScheduleError):
            self.schedules.run_now("ffffffffffff")

    def test_changing_a_schedule_starts_it_afresh(self):
        item = self.schedules.replace([schedule()])["schedules"][0]
        self.now = WEDNESDAY - 1500  # 07:35.
        unchanged = {key: item[key] for key in ("id", "name", "enabled", "kind", "target", "targetName", "action", "days",
                                                "time")}
        self.schedules.replace([unchanged])
        self.assertEqual(self.schedules.tick(), {item["id"]: "done"})  # Unchanged: still due from 07:30.
        self.schedules.replace([{**unchanged, "time": "07:32"}])
        self.assertEqual(self.schedules.tick(), {})  # Changed at 07:35: its next 07:32 is tomorrow's.
        self.schedules.replace([])
        self.assertEqual(self.schedules.state()["schedules"], [])


class AlertingTests(unittest.TestCase):
    def test_failed_schedules_are_alerts_until_they_work(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        failing = [("schedule:abc", "Scheduled action didn't run: Start build", "Refused.")]
        sent = []
        alerting = Alerting(Path(handle.name) / "alerts.json", lambda: {"objects": []},
                            lambda: {"maintenance": None, "checks": []}, lambda: [],
                            lambda items, channels: sent.append(items) or {"webhook": None},
                            clock=lambda: 1_800_000_000.0, log=lambda _: None, schedules=lambda: failing)
        alerting.evaluate()
        self.assertIn("schedule:abc", alerting.data["active"])
        self.assertEqual(sent[0][0]["title"], "Scheduled action didn't run: Start build")
        failing.clear()
        alerting.evaluate()
        self.assertNotIn("schedule:abc", alerting.data["active"])


HASH = "$2a$14$" + "a" * 53


def config_with_site():
    config = deepcopy(model.DEFAULT_STATE)
    config["routes"] = [{**deepcopy(model.ROUTE_DEFAULTS), "id": "r1", "guestId": "host", "domain": "a.example.com",
                         "targetPort": 8080, "basicAuth": {"username": "u", "passwordHash": HASH}}]
    return config


class ConfigFileTests(unittest.TestCase):
    def test_hashes_are_left_out_and_kept_from_this_host(self):
        config = config_with_site()
        exported = configfile.export({"revision": 3, "config": config}, host="kvm1")
        self.assertEqual((exported["format"], exported["revision"], exported["passwordHashes"]), (configfile.FORMAT, 3, False))
        self.assertNotIn(HASH, json.dumps(exported))
        self.assertEqual(configfile.restore(exported, config)["routes"][0]["basicAuth"]["passwordHash"], HASH)
        # Another host, or another user: refused rather than left open.
        other_user = {**config["routes"][0], "basicAuth": {"username": "v", "passwordHash": HASH}}
        for current in (deepcopy(model.DEFAULT_STATE), {**config, "routes": [other_user]}):
            with self.assertRaises(configfile.ConfigFileError) as caught:
                configfile.restore(exported, current)
            self.assertIn("a.example.com", str(caught.exception))
        with_hashes = configfile.export({"revision": 3, "config": config}, hashes=True)
        self.assertEqual(configfile.restore(with_hashes, deepcopy(model.DEFAULT_STATE))["routes"][0]["basicAuth"]["passwordHash"],
                         HASH)

    def test_only_exports_are_read(self):
        for file in (None, [], {"config": {}}, {"format": "kvm-edge-template/1", "config": {}}):
            with self.assertRaises(configfile.ConfigFileError):
                configfile.restore(file, deepcopy(model.DEFAULT_STATE))


class SigningTests(unittest.TestCase):
    def test_signed_webhooks_carry_a_timestamp_and_an_hmac(self):
        requests = []

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _size):
                return b""

        def opener(request, timeout):
            requests.append(request)
            return Response()
        sender = Alerts(opener=opener, clock=lambda: 1_800_000_000)
        event = {"kind": "test", "host": "kvm1"}
        sender.webhook({"format": "json", "url": "https://hooks.example.com/x", "secret": "s3cret"}, event)
        sender.webhook({"format": "json", "url": "https://hooks.example.com/x"}, event)
        signed, plain = (dict(request.header_items()) for request in requests)
        self.assertEqual(signed["X-kvm-edge-timestamp"], "1800000000")
        expected = hmac.new(b"s3cret", b"1800000000." + requests[0].data, hashlib.sha256).hexdigest()
        self.assertEqual(signed["X-kvm-edge-signature"], f"sha256={expected}")
        self.assertEqual(signature("s3cret", "1800000000", requests[0].data), f"sha256={expected}")
        self.assertNotIn("X-kvm-edge-signature", plain)


class AppTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, self.root / "ui", self.root / "missing.sock")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)

    def call(self, method, path, body=None):
        host = f"127.0.0.1:{self.server.server_port}"
        headers = {"Host": host}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Origin": f"http://{host}"})
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        connection.close()
        return response.status, payload

    def events(self):
        return [json.loads(line) for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]

    def test_schedules_are_saved_and_run_as_the_schedule(self):
        status, state = self.call("POST", "/api/schedules", {"schedules": [schedule(name="Morning")]})
        self.assertEqual((status, state["schedules"][0]["summary"]), (200, "Start VM build at 07:30, weekdays"))
        status, answer = self.call("POST", "/api/schedules", {"schedules": [schedule(days=[])]})
        self.assertEqual((status, answer["field"]), (422, "schedules[0].days"))
        item = self.call("GET", "/api/schedules")[1]["schedules"][0]
        status, answer = self.call("POST", "/api/schedules/run", {"id": item["id"]})
        self.assertEqual((status, answer["outcome"]), (200, "failed"))  # No agent here.
        self.assertIn("agent", answer["message"])
        actions = [(event["action"], event["actor"]["kind"]) for event in self.events()]
        self.assertEqual(actions, [("schedules.save", "local"), ("schedules.save", "local"), ("schedule.run", "schedule"),
                                   ("schedule.run-now", "local")])
        self.assertEqual(self.events()[1]["outcome"], "refused")
        run = self.events()[2]
        self.assertEqual((run["outcome"], run["resource"]["id"], run["actor"]["name"]), ("failed", UUID, "Morning"))

    def test_the_configuration_is_exported_and_imported_as_a_revision(self):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request("GET", "/api/config/export", headers={"Host": f"127.0.0.1:{self.server.server_port}"})
        response = connection.getresponse()
        exported = json.loads(response.read())
        self.assertIn(".kvm-edge-config.json", response.getheader("Content-Disposition"))
        connection.close()
        self.assertEqual(exported["format"], configfile.FORMAT)
        exported["config"]["access"]["idleMinutes"] = 60
        status, found = self.call("POST", "/api/config/import/check", {"file": exported})
        self.assertEqual(status, 200)
        self.assertTrue(any("idle" in change["text"] for change in found["changes"]), found["changes"])
        self.assertEqual(self.server.store.get()["config"]["access"]["idleMinutes"], 720)  # Checking saves nothing.
        status, saved = self.call("POST", "/api/config/import", {"file": exported, "revision": found["revision"]})
        self.assertEqual((status, saved["config"]["access"]["idleMinutes"]), (200, 60))
        self.assertEqual(self.call("POST", "/api/config/import", {"file": exported, "revision": found["revision"]})[0], 409)
        broken = deepcopy(exported)
        broken["config"]["access"]["idleMinutes"] = 1
        status, answer = self.call("POST", "/api/config/import/check", {"file": broken})
        self.assertEqual(status, 422)
        self.assertIn("doesn't pass", answer["error"])
        actions = [event["action"] for event in self.events()]
        self.assertEqual(actions[:2], ["config.export", "config.import"])


if __name__ == "__main__":
    unittest.main()
