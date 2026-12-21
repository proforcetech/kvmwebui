"""Compose stacks: files kept by the agent, checked by Compose, and run in the background."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

from kvmedge.docker import DockerError
from kvmedge.stacks import Stacks


# A stand-in for `docker compose` that records what it was asked and answers like Compose v2.
FAKE_DOCKER = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
argv = sys.argv[1:]
with open(os.environ["HOME"] + "/calls.jsonl", "a") as log:
    log.write(json.dumps({{"argv": argv, "config": os.environ.get("DOCKER_CONFIG"), "cwd": os.getcwd()}}) + "\\n")
if argv[:3] == ["compose", "version", "--short"]:
    print("2.29.7"); sys.exit(0)
options = dict(zip(argv[1::2], argv[2::2]))
text = Path(options["--file"]).read_text()
command = argv[1 + 8:]
if command[0] == "config":
    if "bad:" in text:
        print("yaml: line 2: mapping values are not allowed in this context", file=sys.stderr); sys.exit(15)
    sys.exit(0)
for line in ("Network demo_default  Creating", "Container demo-web-1  Started"):
    print(line, flush=True)
sys.exit(1 if command[0] in text.split("fail-on: ")[-1].split() and "fail-on" in text else 0)
"""

GOOD = "services:\n  web:\n    image: nginx:1.27\n    ports: ['127.0.0.1:8080:80']\n"


class StackTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        docker = self.root / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
        self.stacks = Stacks(self.root / "stacks", log=lambda _: None, docker=str(docker))

    def calls(self):
        return [json.loads(line) for line in (self.root / "calls.jsonl").read_text().splitlines()]

    def wait(self, job_id):
        for _ in range(250):
            job = next(item for item in self.stacks.describe_jobs() if item["id"] == job_id)
            if job["state"] != "running":
                return job
            time.sleep(0.02)
        self.fail("The job didn't finish.")

    def test_a_stack_is_checked_by_compose_then_saved(self):
        self.assertEqual(self.stacks.save("demo", GOOD, "TOKEN=abc", True)["message"], "Created stack demo.")
        directory = self.root / "stacks" / "demo"
        self.assertEqual((directory / "compose.yaml").read_text(), GOOD)
        self.assertEqual((directory / ".env").read_text(), "TOKEN=abc\n")
        self.assertEqual(stat.S_IMODE((directory / ".env").stat().st_mode), 0o600)
        check = self.calls()[-1]
        draft = Path(check["argv"][8])
        self.assertEqual(check["argv"], ["compose", "--ansi", "never", "--project-name", "demo",
                                         "--project-directory", str(draft.parent), "--file", str(draft), "config", "--quiet"])
        self.assertEqual((draft.parent.parent, draft.name), (self.root / "stacks", "compose.yaml"))
        self.assertEqual(check["config"], str(self.root / "docker-config"))  # Not /root, which the agent can't read.
        self.assertEqual(self.stacks.get("demo"), {"name": "demo", "directory": str(directory), "compose": GOOD,
                                                   "env": "TOKEN=abc\n"})
        # A file Compose refuses is reported, and the saved one is kept.
        with self.assertRaisesRegex(DockerError, "Compose can't use this file: yaml: line 2"):
            self.stacks.save("demo", "services:\n  bad: [\n", "", False)
        self.assertEqual((directory / "compose.yaml").read_text(), GOOD)
        self.assertEqual([path.name for path in (self.root / "stacks").iterdir()], ["demo"])  # No drafts left.

    def test_names_and_files_are_checked(self):
        for name in ("Demo", "../x", "-x", "", "a" * 64, None):
            with self.subTest(name=name), self.assertRaisesRegex(DockerError, "Name the stack"):
                self.stacks.save(name, GOOD, "", True)
        self.stacks.save("demo", GOOD, "", True)
        for args, message in [(("demo", GOOD, "", True), "already a stack"), (("other", GOOD, "", False), "no stack named"),
                              (("other", GOOD, "", True, {"other"}), "started elsewhere"),
                              (("other", "  \n", "", True), "empty"), (("other", "x" * 300_000, "", True), "over 256 KiB"),
                              (("other", GOOD, "A=\0", True), "has to be text")]:
            with self.subTest(message=message), self.assertRaisesRegex(DockerError, message):
                self.stacks.save(*args)

    def test_actions_run_in_the_background_with_their_output(self):
        self.stacks.save("demo", GOOD, "", True)
        job = self.wait(self.stacks.act("demo", "update")["job"]["id"])
        self.assertEqual(job["state"], "done", job)
        self.assertIn("$ docker compose pull", job["output"])
        self.assertIn("$ docker compose up --detach --remove-orphans", job["output"])
        self.assertIn("Container demo-web-1  Started", job["output"])
        self.assertEqual([call["cwd"] for call in self.calls()[-2:]], [str(self.root / "stacks" / "demo")] * 2)
        with self.assertRaisesRegex(DockerError, "Choose one of"):
            self.stacks.act("demo", "exec")
        with self.assertRaisesRegex(DockerError, "no stack named"):
            self.stacks.act("other", "up")

    def test_a_failing_step_is_reported(self):
        self.stacks.save("demo", GOOD + "# fail-on: up\n", "", True)
        job = self.wait(self.stacks.act("demo", "up")["job"]["id"])
        self.assertEqual((job["state"], job["error"]), ("failed", "docker compose up failed (exit 1). See its output."))

    def test_removing_takes_it_down_and_deletes_its_files(self):
        self.stacks.save("demo", GOOD, "", True)
        job = self.wait(self.stacks.remove("demo", True)["job"]["id"])
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(self.calls()[-1]["argv"][9:], ["down", "--remove-orphans", "--volumes"])
        self.assertFalse((self.root / "stacks" / "demo").exists())

    def test_state_lists_its_stacks_and_others(self):
        self.stacks.save("demo", GOOD, "", True)
        containers = [{"project": "demo", "state": "running"}, {"project": "demo", "state": "exited"},
                      {"project": "old", "state": "running", "projectDirectory": "/srv/old"}, {"project": None, "state": "running"}]
        state = self.stacks.state(containers)
        self.assertEqual(state["compose"], "2.29.7")
        self.assertEqual([(item["name"], item["managed"], item["running"], item["containers"]) for item in state["stacks"]],
                         [("demo", True, 1, 2), ("old", False, 1, 1)])
        self.assertEqual(state["stacks"][1]["directory"], "/srv/old")

    def test_without_compose(self):
        stacks = Stacks(self.root / "stacks", log=lambda _: None, docker=str(self.root / "missing"), compose=())
        self.assertIsNone(stacks.state([])["compose"])
        with self.assertRaisesRegex(DockerError, "Docker Compose isn't installed"):
            stacks.save("demo", GOOD, "", True)


if __name__ == "__main__":
    unittest.main()
