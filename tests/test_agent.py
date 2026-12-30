import grp
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from kvmedge.agent import Agent, AgentError, AgentServer, call, read_saved
from kvmedge.applier import Applier
from kvmedge.store import Store
from tests.fakes import FakeHost
from tests.test_model import example_config


class Clock:
    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        root = Path(self.handle.name)
        self.state_dir = root / "ui"
        self.store = Store(self.state_dir)
        self.config = example_config()
        self.store.update({"revision": 0, "config": self.config})
        self.host = FakeHost()
        self.clock = Clock()
        self.agent_state = root / "agent" / "state.json"
        self.agent = self.make_agent()

    def make_agent(self, confirm_seconds=60):
        applier = Applier(self.host, "/etc/kvm-edge/kvmwebui.nft", "/etc/kvm-edge/caddy/kvm-edge.caddy")
        return Agent(applier, self.state_dir, self.agent_state, confirm_seconds, clock=self.clock)

    def tearDown(self):
        self.agent.stop()
        self.handle.cleanup()

    def save(self):
        current = self.store.get()["revision"]
        return self.store.update({"revision": current, "config": self.config})["revision"]

    def test_apply_waits_for_confirmation(self):
        status = self.agent.handle({"command": "apply", "revision": 1})
        self.assertTrue(status["ok"])
        self.assertEqual(status["pending"]["revision"], 1)
        self.assertEqual(status["pending"]["secondsLeft"], 60)
        self.assertIsNone(status["applied"])
        status = self.agent.handle({"command": "confirm", "revision": 1})
        self.assertEqual(status["applied"]["revision"], 1)
        self.assertIsNone(status["pending"])

    def test_rollback_restores_the_host_and_previous_applied_revision(self):
        self.agent.handle({"command": "apply", "revision": 1})
        self.agent.handle({"command": "confirm", "revision": 1})
        self.config["forwards"].clear()
        revision = self.save()
        self.agent.handle({"command": "apply", "revision": revision})
        self.assertNotIn("dport 2222", self.host.files["/etc/kvm-edge/kvmwebui.nft"])
        status = self.agent.handle({"command": "rollback"})
        self.assertIn("dport 2222", self.host.files["/etc/kvm-edge/kvmwebui.nft"])
        self.assertEqual(status["applied"]["revision"], 1)
        self.assertEqual(status["lastResult"]["kind"], "rolled-back")

    def test_unconfirmed_change_rolls_back_by_itself(self):
        agent = self.make_agent(confirm_seconds=0.05)
        agent.handle({"command": "apply", "revision": 1})
        timer = agent.timer
        deadline = time.time() + 2
        while agent.state.data["pending"] and time.time() < deadline:
            time.sleep(0.02)
        # The rollback finishes writing its state before the directory is cleaned up.
        timer.join(5)
        self.assertIsNone(agent.state.data["pending"])
        self.assertIn("wasn't confirmed in time", agent.state.data["lastResult"]["message"])
        self.assertEqual(self.host.networks, {})

    def test_restart_with_unconfirmed_change_rolls_back(self):
        self.agent.handle({"command": "apply", "revision": 1})
        self.agent.stop()
        restarted = self.make_agent()
        restarted.start()
        self.assertIsNone(restarted.state.data["pending"])
        self.assertIn("agent restarted", restarted.state.data["lastResult"]["message"])
        self.assertFalse(self.host.table)

    def test_refuses_stale_revision_and_overlapping_applies(self):
        self.config["routes"].clear()
        self.save()
        reply = self.agent.handle({"command": "apply", "revision": 1})
        self.assertFalse(reply["ok"])
        self.assertIn("no longer the latest", reply["error"])
        self.assertTrue(self.agent.handle({"command": "apply", "revision": 2})["ok"])
        reply = self.agent.handle({"command": "apply", "revision": 2})
        self.assertIn("Keep or roll back", reply["error"])

    def test_nothing_to_change_needs_no_confirmation(self):
        self.agent.handle({"command": "apply", "revision": 1})
        self.agent.handle({"command": "confirm", "revision": 1})
        self.save()  # Same configuration, new revision.
        status = self.agent.handle({"command": "apply", "revision": 2})
        self.assertIsNone(status["pending"])
        self.assertEqual(status["applied"]["revision"], 2)
        self.assertEqual(status["lastResult"]["kind"], "unchanged")

    def test_failed_apply_is_reported(self):
        self.host.caddy_valid = False
        reply = self.agent.handle({"command": "apply", "revision": 1})
        self.assertFalse(reply["ok"])
        self.assertIn("Update Caddy", reply["error"])
        self.assertEqual(reply["lastResult"]["kind"], "failed")
        self.assertIsNone(reply["pending"])

    def test_plan_describes_steps(self):
        reply = self.agent.handle({"command": "plan"})
        self.assertEqual(reply["revision"], 1)
        self.assertEqual(len(reply["steps"]), 4)
        self.assertEqual(reply["blockers"], [])

    def test_rejects_malformed_requests(self):
        for request in ({"command": "format-disk"}, {"command": "apply"}, {"command": "apply", "revision": "1"},
                        {"command": "status", "extra": 1}, ["status"]):
            self.assertFalse(self.agent.handle(request)["ok"], request)

    def test_read_saved_refuses_symlinks_and_fifos(self):
        config = self.state_dir / "config.json"
        target = Path(self.handle.name) / "secret"
        target.write_text("{}")
        config.unlink()
        config.symlink_to(target)
        with self.assertRaises(AgentError):
            read_saved(self.state_dir)
        config.unlink()
        os.mkfifo(config)
        with self.assertRaises(AgentError):
            read_saved(self.state_dir)

    def test_socket_round_trip(self):
        path = Path(self.handle.name) / "agent.sock"
        server = AgentServer(path, self.agent, grp.getgrgid(os.getgid()).gr_name)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o660")
            reply = call(path, {"command": "status"})
            self.assertTrue(reply["ok"])
            self.assertEqual(reply["confirmSeconds"], 60)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
