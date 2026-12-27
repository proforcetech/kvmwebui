"""Compose stacks: files kept by the agent, checked by Compose, and run in the background."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

from kvmedge import stacks as stacks_module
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
    if "--format" in command:
        if "# old compose" in text:
            print("unknown flag: --format", file=sys.stderr); sys.exit(1)
        # What Compose would make of the file: given in the file, after "# config: ".
        print(text.split("# config: ", 1)[1].splitlines()[0] if "# config: " in text else '{{"services": {{}}}}')
    sys.exit(0)
for line in ("Network demo_default  Creating", "Container demo-web-1  Started"):
    print(line, flush=True)
sys.exit(1 if command[0] in text.split("fail-on: ")[-1].split() and "fail-on" in text else 0)
"""

GOOD = "services:\n  web:\n    image: nginx:1.27\n    ports: ['127.0.0.1:8080:80']\n"


def compose_with(services, networks=None):
    """A compose file, and what the fake Compose reads in it."""
    config = {"services": services, **({"networks": networks} if networks else {})}
    return f"services:\n  web:\n    image: nginx:1.27\n# config: {json.dumps(config)}\n"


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
                                         "--project-directory", str(draft.parent), "--file", str(draft),
                                         "config", "--format", "json"])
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

    def test_removing_keeps_its_data_unless_asked(self):
        self.stacks.save("demo", GOOD, "TOKEN=abc", True)
        (self.root / "stacks" / "demo" / "data").mkdir()
        job = self.wait(self.stacks.remove("demo", False, False)["job"]["id"])
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(self.calls()[-1]["argv"][9:], ["down", "--remove-orphans"])  # Named volumes stay.
        self.assertFalse((self.root / "stacks" / "demo").exists())
        [kept] = self.stacks.kept()
        self.assertRegex(kept["id"], r"^demo\.[0-9]{8}T[0-9]{6}Z$")
        self.assertEqual((kept["name"], kept["files"]), ("demo", [".env", "compose.yaml", "data"]))
        self.assertIn(f"Kept its files in {kept['directory']}", job["output"])
        self.assertEqual(self.stacks.state([])["keptStacks"], [kept])
        self.assertEqual([item["name"] for item in self.stacks.state([])["stacks"]], [])
        # Restored, stopped, with its files and .env as they were.
        self.assertIn("Restored demo", self.stacks.restore(kept["id"])["message"])
        self.assertEqual((self.root / "stacks" / "demo" / ".env").read_text(), "TOKEN=abc\n")
        self.assertEqual(self.stacks.kept(), [])

    def test_removing_twice_in_a_second_keeps_both(self):
        for _ in range(2):
            self.stacks.save("demo", GOOD, "", True)
            self.wait(self.stacks.remove("demo", False, False)["job"]["id"])
        first, second = self.stacks.kept()
        self.assertNotEqual(first["id"], second["id"])

    def test_deleting_data_is_asked_for(self):
        for volumes, files, down in [(True, False, ["down", "--remove-orphans", "--volumes"]),
                                     (False, True, ["down", "--remove-orphans"]),
                                     (True, True, ["down", "--remove-orphans", "--volumes"])]:
            with self.subTest(volumes=volumes, files=files):
                self.stacks.save("demo", GOOD, "", True)
                job = self.wait(self.stacks.remove("demo", volumes, files)["job"]["id"])
                self.assertEqual(job["state"], "done", job)
                self.assertEqual(self.calls()[-1]["argv"][9:], down)
                self.assertFalse((self.root / "stacks" / "demo").exists())
                self.assertEqual(len(self.stacks.kept()), 0 if files else 1)
                for item in self.stacks.kept():
                    self.wait(self.stacks.delete_kept(item["id"])["job"]["id"])
        for volumes, files in [("yes", False), (False, None)]:
            with self.subTest(volumes=volumes, files=files), self.assertRaisesRegex(DockerError, "Say whether"):
                self.stacks.remove("demo", volumes, files)

    def test_what_was_kept_is_deleted_separately(self):
        self.stacks.save("demo", GOOD, "", True)
        self.wait(self.stacks.remove("demo", False, False)["job"]["id"])
        [kept] = self.stacks.kept()
        job = self.wait(self.stacks.delete_kept(kept["id"])["job"]["id"])
        self.assertEqual(job["state"], "done", job)
        self.assertFalse(Path(kept["directory"]).exists())
        for bad in (kept["id"], "../demo", "demo", ".removed", None):
            with self.subTest(bad=bad), self.assertRaises(DockerError):
                self.stacks.delete_kept(bad)

    def test_restoring_needs_the_name_free(self):
        self.stacks.save("demo", GOOD, "", True)
        self.wait(self.stacks.remove("demo", False, False)["job"]["id"])
        [kept] = self.stacks.kept()
        self.stacks.save("demo", GOOD, "", True)
        with self.assertRaisesRegex(DockerError, "There's a stack named demo again"):
            self.stacks.restore(kept["id"])
        self.wait(self.stacks.remove("demo", False, True)["job"]["id"])
        with self.assertRaisesRegex(DockerError, "started elsewhere since"):
            self.stacks.restore(kept["id"], {"demo"})
        self.stacks.restore(kept["id"])

    def test_ports_open_to_other_networks_are_accepted_by_name(self):
        web = {"image": "nginx", "ports": [
            {"mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp"},
            {"mode": "ingress", "host_ip": "127.0.0.1", "target": 443, "published": "8443", "protocol": "tcp"},
            {"mode": "ingress", "host_ip": "192.168.1.5", "target": 53, "published": "53", "protocol": "udp"},
            {"mode": "ingress", "target": 9000, "protocol": "tcp"}]}
        compose = compose_with({"web": web, "metrics": {"image": "x", "network_mode": "host"},
                                "dhcp": {"image": "y", "networks": {"lan": None}}}, {"lan": {"driver": "macvlan"}})
        with self.assertRaises(stacks_module.Exposed) as caught:
            self.stacks.save("demo", compose, "", True)
        exposed = {item["key"]: item for item in caught.exception.exposures}
        self.assertEqual(set(exposed), {"web *:8080->80/tcp", "web *:random->9000/tcp", "metrics host-network", "dhcp lan"})
        self.assertEqual(exposed["web *:8080->80/tcp"]["text"], "web publishes 8080 → 80/tcp, on every address of this host")
        self.assertEqual(exposed["web *:random->9000/tcp"]["text"],
                         "web publishes 9000/tcp on a random port, on every address of this host")
        self.assertIn("has an address of its own on the LAN", exposed["dhcp lan"]["text"])
        self.assertFalse((self.root / "stacks" / "demo" / "compose.yaml").exists())  # Nothing saved.
        # Accepting some isn't enough.
        with self.assertRaises(stacks_module.Exposed) as caught:
            self.stacks.save("demo", compose, "", True, public=["web *:8080->80/tcp"])
        self.assertEqual(len(caught.exception.exposures), 3)
        saved = self.stacks.save("demo", compose, "", True, public=list(exposed))
        self.assertIn("Reachable from your LAN: web publishes 53 → 53/udp, on 192.168.1.5, a LAN address.", saved["notes"])
        # Once accepted, saving again doesn't ask; a new public port does.
        self.stacks.save("demo", compose, "", False)
        web["ports"].append({"mode": "ingress", "host_ip": "203.0.113.4", "target": 22, "published": "2222", "protocol": "tcp"})
        with self.assertRaises(stacks_module.Exposed) as caught:
            self.stacks.save("demo", compose_with({"web": web}), "", False)
        self.assertEqual([item["key"] for item in caught.exception.exposures], ["web 203.0.113.4:2222->22/tcp"])
        self.assertIn("on 203.0.113.4, a public address", caught.exception.exposures[0]["text"])
        # Taking a port away forgets that it was accepted.
        web["ports"] = web["ports"][1:2]
        self.stacks.save("demo", compose_with({"web": web}), "", False)
        self.assertEqual(json.loads((self.root / "stacks" / "demo" / ".kvm-edge.json").read_text()), {"public": []})
        for public in ("all", [1], ["x" * 301], ["k"] * 201):
            with self.subTest(public=public), self.assertRaisesRegex(DockerError, "Say which public ports"):
                self.stacks.save("demo", compose, "", False, public=public)

    def test_a_compose_that_cant_say_what_it_publishes(self):
        saved = self.stacks.save("demo", GOOD + "# old compose\n", "", True)
        self.assertEqual(saved["notes"], ["This Compose can't say which ports the stack publishes, so they weren't checked."])
        self.assertEqual(self.calls()[-1]["argv"][9:], ["config", "--quiet"])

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
