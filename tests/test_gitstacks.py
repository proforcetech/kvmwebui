"""Stacks deployed from a Git repository: reviewed, then deployed exactly as reviewed."""

import json
import os
from pathlib import Path
import subprocess
import unittest

from kvmedge import gitsource
from kvmedge.docker import DockerError
from kvmedge.gitsource import Git
from kvmedge.gitstacks import GitStacks
from tests.test_stacks import StackCase

URL = "https://git.example.test/team/shop.git"


class LocalGit(Git):
    """git as KVM Edge runs it, but with the https repository being a directory here."""

    def __init__(self, repository):
        super().__init__()
        self.repository = repository

    def environment(self, home, username="", token=""):
        env = super().environment(home, username, token)
        count = int(env["GIT_CONFIG_COUNT"])
        extra = [("protocol.file.allow", "always"), (f"url.{self.repository}.insteadOf", URL)]
        for index, (key, value) in enumerate(extra, count):
            env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"] = key, value
        env["GIT_CONFIG_COUNT"], env["GIT_ALLOW_PROTOCOL"] = str(count + len(extra)), "https:file"
        return env


@unittest.skipUnless(Git().git, "git isn't installed")
class GitStackTests(StackCase):
    def setUp(self):
        super().setUp()
        self.repository = self.root / "repository"
        (self.repository / "deploy").mkdir(parents=True)
        self.git("init", "--quiet", "--initial-branch", "main")
        self.commit("web: nginx 1.27", {"services": {"web": {"image": "nginx:1.27", "volumes": [
            {"type": "bind", "source": "PROJECT/nginx.conf", "target": "/etc/nginx/nginx.conf"}]}}})
        self.stacks.history.openssl = self.stacks.history.openssl or ""
        self.gits = GitStacks(self.stacks, LocalGit(self.repository))

    def git(self, *arguments):
        env = {"PATH": os.environ["PATH"], "HOME": str(self.root), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        done = subprocess.run(["git", "-C", str(self.repository), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                               *arguments], capture_output=True, text=True, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def commit(self, subject, config, extra=""):
        (self.repository / "deploy" / "compose.yaml").write_text(
            f"services:\n  web:\n    image: nginx\n{extra}# config: {json.dumps(config)}\n")
        (self.repository / "deploy" / "nginx.conf").write_text(f"# {subject}\n")
        self.git("add", "-A")
        self.git("commit", "--quiet", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def review(self, create=True, **changes):
        return self.gits.review("shop", changes.get("url", URL), changes.get("ref", "main"), changes.get("path", "deploy"),
                                "", "", create)

    def test_a_new_stack_is_reviewed_then_deployed_from_its_commit(self):
        found = self.review()
        head = self.git("rev-parse", "HEAD")
        self.assertEqual((found["commit"], found["subject"], found["author"], found["upToDate"]),
                         (head, "web: nginx 1.27", "Test", False))
        self.assertTrue(all(line.startswith(("+", "@@")) for line in found["diff"]["compose"][2:]))  # After its headers.
        self.assertFalse((self.root / "stacks" / "shop").exists())  # Reviewing changes nothing.
        answer = self.gits.deploy("shop", URL, "main", "deploy", "", "", head, True, [], False)
        self.assertEqual(answer["message"], f"Created shop from {head[:12]} (web: nginx 1.27). Start or update it to run it.")
        directory = self.root / "stacks" / "shop"
        checkout = directory / ".kvm-edge-git" / "deploy"
        self.assertEqual((directory / "compose.yaml").read_text(), (self.repository / "deploy" / "compose.yaml").read_text())
        self.assertEqual(((checkout / "nginx.conf").read_text(), self.stacks.project_directory("shop")),
                         ("# web: nginx 1.27\n", str(checkout)))
        source = self.stacks.inspect("shop")["source"]
        self.assertEqual((source["url"], source["ref"], source["path"], source["commit"], source["token"]),
                         (URL, "main", "deploy", head, False))
        self.assertEqual(self.stacks.stack_history("shop")["revisions"][0]["reason"], f"From Git {head[:12]}: web: nginx 1.27")
        # Started, its commands run in the checkout, with KVM Edge's .env.
        self.wait(self.stacks.act("shop", "up")["job"]["id"])
        argv = self.calls()[-1]["argv"]
        self.assertEqual(argv[argv.index("--project-directory") + 1:argv.index("--project-directory") + 4],
                         [str(checkout), "--env-file", str(directory / ".env")])

    def test_updates_are_reviewed_and_a_moved_branch_needs_a_new_review(self):
        first = self.review()["commit"]
        self.gits.deploy("shop", URL, "main", "deploy", "", "", first, True, [], False)
        self.assertTrue(self.gits.check("shop")["upToDate"])
        second = self.commit("web: nginx 1.28", {"services": {"web": {"image": "nginx:1.28"}}}, "    restart: always\n")
        found = self.gits.check("shop")
        self.assertEqual((found["current"], found["commit"], found["upToDate"]), (first, second, False))
        self.assertIn("+    restart: always", found["diff"]["compose"])
        # Reviewing didn't touch the running stack's files.
        checkout = self.root / "stacks" / "shop" / ".kvm-edge-git" / "deploy"
        self.assertEqual((checkout / "nginx.conf").read_text(), "# web: nginx 1.27\n")
        third = self.commit("web: nginx 1.29", {"services": {"web": {"image": "nginx:1.29"}}})
        with self.assertRaisesRegex(DockerError, f"main has moved on since you reviewed it \\(it's at {third[:12]}"):
            self.gits.deploy("shop", URL, "main", "deploy", "", "", second, False, [], False)
        self.assertEqual((checkout / "nginx.conf").read_text(), "# web: nginx 1.27\n")
        self.gits.deploy("shop", URL, "main", "deploy", "", "", third, False, [], False)
        self.assertEqual((checkout / "nginx.conf").read_text(), "# web: nginx 1.29\n")

    def test_a_commit_compose_refuses_leaves_the_checkout_as_it_was(self):
        first = self.review()["commit"]
        self.gits.deploy("shop", URL, "main", "deploy", "", "", first, True, [], False)
        (self.repository / "deploy" / "compose.yaml").write_text("bad: [\n")
        self.git("commit", "--quiet", "-am", "broken")
        broken = self.git("rev-parse", "HEAD")
        with self.assertRaisesRegex(DockerError, "Compose can't use this file"):
            self.gits.deploy("shop", URL, "main", "deploy", "", "", broken, False, [], False)
        checkout = self.root / "stacks" / "shop" / ".kvm-edge-git"
        self.assertEqual(LocalGit(self.repository).call(checkout, "rev-parse", "HEAD", env=LocalGit(self.repository)
                                                        .environment(checkout.parent), what="read").strip(), first)
        # A new stack that can't be saved leaves nothing behind.
        with self.assertRaisesRegex(DockerError, "Compose can't use this file"):
            self.gits.deploy("other", URL, "main", "deploy", "", "", broken, True, [], False)
        self.assertFalse((self.root / "stacks" / "other").exists())

    def test_what_a_source_can_be(self):
        for url in ("http://git.example.test/a.git", "file:///srv/repo", "ext::sh -c id", "https://user:pw@example.test/a",
                    "git@example.test:team/a.git"):
            with self.subTest(url), self.assertRaisesRegex(DockerError, "https:// address"):
                self.review(url=url)
        for ref in ("-c", "a..b", ""):
            with self.subTest(ref), self.assertRaisesRegex(DockerError, "branch or tag"):
                self.review(ref=ref)
        for path in ("../up", "/etc", "a/../../b"):
            with self.subTest(path), self.assertRaisesRegex(DockerError, "path in the repository"):
                self.review(path=path)
        with self.assertRaisesRegex(DockerError, "no directory elsewhere"):
            self.review(path="elsewhere")
        with self.assertRaisesRegex(DockerError, "git couldn't fetch nope"):
            self.review(ref="nope")

    def test_git_runs_with_https_only_and_the_token_out_of_sight(self):
        env = Git(git="git").environment(Path("/tmp"), "robot", "t0ken")
        settings = {env[f"GIT_CONFIG_KEY_{index}"]: env[f"GIT_CONFIG_VALUE_{index}"]
                    for index in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual((env["GIT_ALLOW_PROTOCOL"], env["GIT_TERMINAL_PROMPT"], settings["protocol.allow"],
                          settings["http.followRedirects"], settings["core.hooksPath"]),
                         ("https", "0", "never", "false", os.devnull))
        self.assertEqual(settings["http.extraHeader"], "Authorization: Basic cm9ib3Q6dDBrZW4=")

    @unittest.skipUnless(gitsource.shutil.which("openssl"), "openssl isn't installed")
    def test_a_token_is_kept_sealed_and_used_again(self):
        head = self.review()["commit"]
        self.gits.deploy("shop", URL, "main", "deploy", "robot", "t0ken-sekrit", head, True, [], False)
        settings = (self.root / "stacks" / "shop" / ".kvm-edge.json").read_text()
        self.assertNotIn("t0ken-sekrit", settings)
        self.assertTrue(self.stacks.inspect("shop")["source"]["token"])
        self.assertEqual(self.gits.token("shop", URL, ""), "t0ken-sekrit")
        self.assertEqual(self.gits.token("shop", "https://other.example.test/x.git", ""), "")

    def test_unlinking_keeps_it_running_from_its_checkout(self):
        head = self.review()["commit"]
        self.gits.deploy("shop", URL, "main", "deploy", "", "", head, True, [], False)
        self.assertEqual(self.gits.unlink("shop")["message"], "shop isn't deployed from its repository any more.")
        self.assertIsNone(self.stacks.inspect("shop")["source"])
        self.assertTrue(self.stacks.project_directory("shop").endswith(".kvm-edge-git/deploy"))
        with self.assertRaisesRegex(DockerError, "isn't deployed from a repository"):
            self.gits.check("shop")


if __name__ == "__main__":
    unittest.main()
