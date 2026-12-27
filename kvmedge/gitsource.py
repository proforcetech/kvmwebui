"""Stacks deployed from a Git repository, by hand: review a commit, then deploy exactly that commit.

A stack's source is an https:// repository, a branch or tag, and the
directory in it with the compose file. KVM Edge fetches it into the stack's
own directory (NAME/.kvm-edge-git), one commit deep, and shows what that
commit would change before anything is saved: the compose files against the
stack's, Compose's reading of them, and what it opens. Deploying checks out
the reviewed commit, by its ID, so a branch that moved on since isn't taken;
the stack's project directory is the checkout, so the files the compose file
uses (./nginx.conf, a Dockerfile) are there, and .env stays KVM Edge's.
Nothing deploys by itself: Check for updates fetches again and shows the new
commit, to deploy or not.

git runs with only https allowed, no prompts, no system or user settings, no
redirects, and hooks pointed at nothing. A token for a private repository is
kept encrypted, as the history keeps a .env (stackhistory.History.seal), and
given to git as an HTTP header through its environment, never on a command
line or in the URL.
"""

import base64
import os
from pathlib import Path
import re
import shutil
import subprocess

from .docker import DockerError

CHECKOUT = ".kvm-edge-git"
URL = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+@/-]*)?")
REF = re.compile(r"(?!-)(?!.*\.\.)[A-Za-z0-9._/+-]{1,200}")
SUBPATH = re.compile(r"(?!/)(?!.*(^|/)\.\.?(/|$))[A-Za-z0-9._ +@/-]{0,200}")
COMMIT = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
USERNAME = re.compile(r"[^\s:\x00-\x1f]{1,255}")
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
OVERRIDE_NAMES = ("compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml",
                  "docker-compose.override.yml")
MAX_CHECKOUT = 512 * 1024 * 1024
MAX_TOKEN = 4096
TIMEOUT = 300


def need(condition, message):
    if not condition:
        raise DockerError(message)


def check_source(url, ref, path, username, token):
    need(isinstance(url, str) and URL.fullmatch(url) and "@" not in url.split("/")[2],
         "Give the repository as an https:// address, such as https://github.com/team/app.git, without a user name or "
         "password in it: give a token below instead.")
    need(isinstance(ref, str) and REF.fullmatch(ref), "Name the branch or tag, such as main or v2.1.")
    need(isinstance(path, str) and SUBPATH.fullmatch(path), "Give the directory with the compose file as a path in the "
                                                           "repository, such as deploy/prod, or leave it empty.")
    need(isinstance(username, str) and (not username or USERNAME.fullmatch(username)), "Give the user name the token is for.")
    need(isinstance(token, str) and len(token) <= MAX_TOKEN and "\n" not in token and "\0" not in token,
         "Give the token on one line.")
    return url, ref, path.strip("/"), username, token


class Git:
    def __init__(self, run=subprocess.run, git=None):
        self.run = run
        self.git = git if git is not None else shutil.which("git")

    def need_git(self):
        need(self.git, "This host has no git, which stacks from a repository need. Install it (apt install git).")
        return self.git

    def environment(self, home, username="", token=""):
        """git's environment: https only, no prompts, no settings but these, no redirects, no hooks; the token as a header."""
        settings = [("protocol.allow", "never"), ("protocol.https.allow", "always"), ("http.followRedirects", "false"),
                    ("core.hooksPath", os.devnull), ("advice.detachedHead", "false"), ("safe.directory", "*")]
        if token:
            credential = base64.b64encode(f"{username or 'x-access-token'}:{token}".encode()).decode()
            settings.append(("http.extraHeader", f"Authorization: Basic {credential}"))
        env = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
               "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": "https", "GIT_CONFIG_COUNT": str(len(settings))}
        for index, (key, value) in enumerate(settings):
            env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"] = key, value
        return env

    def call(self, workdir, *arguments, env, what):
        try:
            done = self.run([self.need_git(), "-C", str(workdir), *arguments], capture_output=True, text=True,
                            timeout=TIMEOUT, env=env, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise DockerError(f"git took too long to {what}.") from None
        if done.returncode != 0:
            problem = (done.stderr or done.stdout or "").strip().splitlines()
            raise DockerError(f"git couldn't {what}: {problem[-1] if problem else 'it gave no reason'}")
        return done.stdout

    def fetch(self, workdir, url, ref, username="", token=""):
        """Fetch a branch or tag one commit deep into workdir; the commit's ID."""
        workdir = Path(workdir)
        env = self.environment(workdir.parent, username, token)
        if not (workdir / ".git").is_dir():
            workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.call(workdir, "init", "--quiet", env=env, what="start a checkout")
        self.call(workdir, "fetch", "--depth", "1", "--no-tags", "--quiet", "--", url, ref, env=env,
                  what=f"fetch {ref} from {url}")
        commit = self.call(workdir, "rev-parse", "FETCH_HEAD^{commit}", env=env, what="read the commit").strip()
        need(COMMIT.fullmatch(commit), "git gave a commit KVM Edge can't read.")
        return commit

    def has(self, workdir, commit):
        if not (Path(workdir) / ".git").is_dir():
            return False
        done = self.run([self.need_git(), "-C", str(workdir), "cat-file", "-e", f"{commit}^{{commit}}"], capture_output=True,
                        timeout=60, env=self.environment(Path(workdir).parent), stdin=subprocess.DEVNULL)
        return done.returncode == 0

    def checkout(self, workdir, commit):
        """Check out a commit, keeping files that aren't in the repository, such as ./data."""
        need(COMMIT.fullmatch(commit or ""), "Choose a commit by its ID.")
        env = self.environment(Path(workdir).parent)
        self.call(workdir, "checkout", "--quiet", "--force", "--detach", commit, env=env, what=f"check out {commit[:12]}")
        size = 0
        for root, _, files in os.walk(workdir):
            for name in files:
                try:
                    size += os.lstat(os.path.join(root, name)).st_size
                except OSError:
                    continue
            if size > MAX_CHECKOUT:
                raise DockerError(f"The repository is over {MAX_CHECKOUT // 1024 ** 2} MiB checked out: keep the "
                                  "deployment files in a smaller one.")

    def describe(self, workdir, commit):
        out = self.call(workdir, "log", "-1", "--format=%H%x00%s%x00%an%x00%cI", commit,
                        env=self.environment(Path(workdir).parent), what="read the commit")
        full, subject, author, date = (out.strip().split("\0") + ["", "", "", ""])[:4]
        return {"commit": full, "subject": subject[:300], "author": author[:200], "date": date}

    @staticmethod
    def files(workdir, path):
        """The compose file, and an override file if there is one, in a directory of the checkout."""
        base = Path(workdir) / path
        real, root = os.path.realpath(base), os.path.realpath(workdir)
        need(real == root or real.startswith(root + os.sep), f"{path} leads out of the repository.")
        need(os.path.isdir(real), f"The repository has no directory {path or '/'} at that commit.")
        compose = next((base / name for name in COMPOSE_NAMES if (base / name).is_file()), None)
        need(compose, f"There's no compose file ({', '.join(COMPOSE_NAMES)}) in {path or 'the repository'}'s top directory.")
        override = next((base / name for name in OVERRIDE_NAMES if (base / name).is_file()), None)
        for file in (compose, override):
            if file is not None:
                found = os.path.realpath(file)
                need(found.startswith(root + os.sep), f"{file.name} is a link out of the repository.")
        return compose, override
