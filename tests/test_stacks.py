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
# compose, then pairs of global flags (--file and --profile may come more than once), then the subcommand.
options, files, profiles, at = {{}}, [], [], 1
while at < len(argv) and argv[at].startswith("--"):
    options[argv[at]] = argv[at + 1]
    files += [argv[at + 1]] if argv[at] == "--file" else []
    profiles += [argv[at + 1]] if argv[at] == "--profile" else []
    at += 2
text = "".join(Path(file).read_text() for file in files)
command = argv[at:]
if command[:2] == ["config", "--profiles"]:
    if "# old compose" in text:
        print("unknown flag: --profiles", file=sys.stderr); sys.exit(1)
    # The profiles the files name: given after "# profiles: ".
    for line in text.split("# profiles: ")[1:]:
        print("\\n".join(line.splitlines()[0].split()))
    sys.exit(0)
if command[0] == "config":
    if "bad:" in text:
        print("yaml: line 2: mapping values are not allowed in this context", file=sys.stderr); sys.exit(15)
    if "--format" in command:
        if "# old compose" in text:
            print("unknown flag: --format", file=sys.stderr); sys.exit(1)
        # What Compose would make of the files: given in the last one that says, after "# config: ".
        print(text.split("# config: ")[-1].splitlines()[0] if "# config: " in text else '{{"services": {{}}}}')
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


class StackCase(unittest.TestCase):
    """Stacks in a scratch directory, with the stand-in Compose."""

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



class StackTests(StackCase):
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
                                                   "override": "", "env": "TOKEN=abc\n", "profiles": []})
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


THREE = {
    "services": {
        "web": {"image": "nginx:1.27", "depends_on": {"app": {"condition": "service_healthy"}},
                "ports": [{"host_ip": "127.0.0.1", "published": "8080", "target": 80, "protocol": "tcp"}]},
        "app": {"build": {"context": "./app", "args": {"VERSION": "1"}}, "depends_on": {"db": {"condition": "service_started"}},
                "environment": {"DATABASE_URL": "postgres://app:hunter2@db/app", "DEBUG": ""},
                "labels": {"backup.password": "hunter2", "team": "web"}, "healthcheck": {"test": ["CMD", "true"]}},
        "db": {"image": "postgres", "volumes": [{"type": "volume", "source": "data", "target": "/var/lib/postgresql/data"},
                                                {"type": "bind", "source": "/etc", "target": "/host-etc", "read_only": True}],
               "privileged": True},
        "tools": {"image": "busybox:1.36", "profiles": ["debug"],
                  "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]},
    },
    "secrets": {"token": {"environment": "TOKEN"}},
}


class StackFileTests(StackCase):
    """An override file and profiles, and what Compose makes of a stack, before and after it's saved."""

    def test_an_override_file_and_profiles_go_to_every_command(self):
        override = "services:\n  web:\n    restart: always\n# profiles: debug\n"
        self.stacks.save("demo", GOOD, "", True, override=override, profiles=["debug"])
        directory = self.root / "stacks" / "demo"
        self.assertEqual((directory / "compose.override.yaml").read_text(), override)
        self.assertEqual(stat.S_IMODE((directory / "compose.override.yaml").stat().st_mode), 0o600)
        self.assertEqual(self.stacks.get("demo")["profiles"], ["debug"])
        self.wait(self.stacks.act("demo", "up")["job"]["id"])
        argv = self.calls()[-1]["argv"]
        self.assertEqual(argv[argv.index("--project-directory"):], [
            "--project-directory", str(directory), "--file", str(directory / "compose.yaml"),
            "--file", str(directory / "compose.override.yaml"), "--profile", "debug", "up", "--detach", "--remove-orphans"])
        # Saved again without profiles named, they're kept; saved with no override, the file goes.
        self.stacks.save("demo", GOOD, "", False)
        self.assertEqual(self.stacks.get("demo")["profiles"], ["debug"])
        self.assertFalse((directory / "compose.override.yaml").exists())
        self.stacks.save("demo", GOOD, "", False, profiles=[])
        self.assertEqual(self.stacks.get("demo")["profiles"], [])
        for profiles in (["bad profile"], "debug", ["x"] * 21):
            with self.subTest(profiles), self.assertRaisesRegex(DockerError, "profiles"):
                self.stacks.save("demo", GOOD, "", False, profiles=profiles)

    def test_a_draft_is_checked_without_saving_it(self):
        compose = f"services:\n  web:\n    image: nginx\n# config: {json.dumps(THREE)}\n# profiles: debug\n"
        found = self.stacks.check("demo", compose, "", "", ["debug"], True)
        self.assertFalse((self.root / "stacks" / "demo").exists())
        self.assertEqual(found["levels"], [["db", "tools"], ["app"], ["web"]])
        self.assertEqual(found["available"], ["debug"])
        app = next(service for service in found["services"] if service["name"] == "app")
        self.assertEqual((app["build"], app["dependsOn"], app["healthcheck"]),
                         ("./app", [{"service": "db", "condition": "service_started"}], True))
        self.assertEqual(found["warnings"], [
            "db runs privileged: it has the host's devices and can take the host over.",
            "db mounts /etc from the host.",
            "db uses postgres, without a fixed version: an update can bring anything. Name a version, such as :1.27.",
            "tools mounts Docker's socket: it can control Docker, and so the host."])
        shown = json.dumps(found["config"])
        self.assertNotIn("hunter2", shown)
        self.assertEqual(found["config"]["services"]["app"]["environment"], {"DATABASE_URL": "•••", "DEBUG": ""})
        self.assertEqual(found["config"]["services"]["app"]["labels"], {"backup.password": "•••", "team": "web"})
        self.assertEqual(found["config"]["services"]["app"]["build"]["args"], {"VERSION": "•••"})
        self.assertEqual(found["config"]["secrets"]["token"], {"environment": "•••"})
        self.assertEqual((found["unaccepted"], found["message"]), ([], "Compose can use it."))
        with self.assertRaisesRegex(DockerError, "mapping values are not allowed"):
            self.stacks.check("demo", "bad: [\n", "", "", [], True)
        with self.assertRaisesRegex(DockerError, "no stack named other"):
            self.stacks.check("other", GOOD, "", "", [], False)

    def test_open_ports_in_a_draft_are_flagged_before_saving(self):
        compose = compose_with({"web": {"ports": [{"host_ip": "", "published": "80", "target": 80, "protocol": "tcp"}]}})
        found = self.stacks.check("demo", compose, "", "", [], True)
        self.assertEqual([item["key"] for item in found["unaccepted"]], ["web *:80->80/tcp"])
        self.assertIn("once what it opens is accepted", found["message"])

    def test_a_saved_stack_in_detail(self):
        compose = f"services:\n  web:\n    image: nginx\n# config: {json.dumps(THREE)}\n"
        self.stacks.save("demo", compose, "TOKEN=abc", True, public=[])
        found = self.stacks.inspect("demo")
        self.assertEqual((found["stack"]["env"], found["levels"][-1], found["available"]), ("TOKEN=abc\n", ["web"], []))
        self.assertNotIn("hunter2", json.dumps(found["config"]))
        argv = self.calls()[-2]["argv"]
        self.assertEqual(argv[argv.index("--file") + 1], str(self.root / "stacks" / "demo" / "compose.yaml"))

    def test_a_compose_that_cant_list_profiles(self):
        found = self.stacks.check("demo", "services: {}\n# old compose\n", "", "", [], True)
        self.assertEqual((found["available"], found["services"]), ([], []))
        self.assertIn("can't say which ports", found["notes"][0])


if __name__ == "__main__":
    unittest.main()
