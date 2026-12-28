"""Reviewing and deploying a stack's files from a Git repository (see gitsource for how git is run).

A review fetches into a directory of its own (stacks/.git-review/NAME), so the
files a running stack uses don't change until a commit is deployed. Deploying
fetches into the stack's checkout (NAME/.kvm-edge-git), checks out the
reviewed commit by its ID, and saves the compose files from it through the
usual checks, with the checkout as the project directory. If saving fails,
the checkout goes back to the commit it was on.
"""

import difflib
import shutil
import tempfile

from .docker import DockerError
from .gitsource import CHECKOUT, COMMIT, Git, check_source
from .stacks import OPEN, check_name, drafts

REVIEWS = ".git-review"


def need(condition, message):
    if not condition:
        raise DockerError(message)


def lines(before, after, label):
    return list(difflib.unified_diff(before.splitlines(), after.splitlines(), f"{label} (now)", f"{label} (from Git)",
                                     lineterm="", n=3))[:2000]


class GitStacks:
    def __init__(self, stacks, git=None):
        self.stacks = stacks
        self.git = git or Git()

    def source(self, name):
        found = self.stacks.settings(name).get("source")
        return found if isinstance(found, dict) else None

    def token(self, name, url, token):
        """The token given, or the one kept for the same repository when none is."""
        source = self.source(name)
        if token or not source or source.get("url") != url or not source.get("token"):
            return token
        return self.stacks.history.unseal(source["token"])

    def read(self, workdir, path):
        compose, override = self.git.files(workdir, path)
        return compose.read_text(errors="replace"), override.read_text(errors="replace") if override else ""

    def review(self, name, url, ref, path, username, token, create, projects=()):
        """What deploying the head of a branch or tag would change, without changing the stack."""
        check_name(name)
        url, ref, path, username, token = check_source(url, ref, path, username, token)
        if type(create) is not bool:
            raise DockerError("Say whether this is a new stack.")
        exists = (self.stacks.directory / name / "compose.yaml").is_file()
        need(not create or not exists and name not in projects, f"There's already a stack or Compose project named {name}.")
        need(create or exists, f"KVM Edge has no stack named {name}.")
        token = self.token(name, url, token) if exists else token
        workdir = self.stacks.directory / REVIEWS / name
        commit = self.git.fetch(workdir, url, ref, username, token)
        self.git.checkout(workdir, commit)
        compose, override = self.read(workdir, path)
        current = self.stacks.get(name) if exists else {"compose": "", "override": "", "env": "", "profiles": []}
        project = workdir / path
        with tempfile.TemporaryDirectory(dir=self.stacks.directory, prefix=".check-") as scratch:
            copies = drafts(scratch, compose, override, current["env"])
            config, notes = self.stacks.read_config(name, scratch, copies, project, current["profiles"], project=str(project))
            found = self.stacks.described(name, config, notes, scratch, copies, project=str(project))
        accepted = self.stacks.accepted(name) if exists else set()
        source = self.source(name) if exists else None
        moved = []
        if exists and not source:
            # A stack's relative paths were in its own directory; from Git they're in the checkout.
            old = self.stacks.directory / name
            moved = sorted({mount["source"] for service in self.stacks.inspect(name)["services"] for mount in service["mounts"]
                            if mount["type"] == "bind" and (mount["source"] or "").startswith(f"{old}/")
                            and CHECKOUT not in mount["source"]})
        if moved:
            found["warnings"].insert(0, "Its relative paths will be in the checkout instead of its own directory, so data "
                                        f"bind-mounted from {', '.join(moved)} won't be used: move it, or mount it by its "
                                        "full path, first.")
        return {**found, **self.git.describe(workdir, commit), "url": url, "ref": ref, "path": path,
                "current": source.get("commit") if source else None, "upToDate": bool(source and source.get("commit") == commit),
                "diff": {"compose": lines(current["compose"], compose, "compose.yaml"),
                         "override": lines(current["override"], override, "compose.override.yaml")},
                "unaccepted": [item for item in found["exposures"] if item["kind"] in OPEN and item["key"] not in accepted],
                "build": any(service["build"] for service in found["services"])}

    def check(self, name):
        """Fetch a stack's branch or tag again, and review its head."""
        check_name(name)
        source = self.source(name)
        need(source, f"{name} isn't deployed from a repository.")
        return self.review(name, source["url"], source["ref"], source.get("path", ""), source.get("username", ""), "", False)

    def deploy(self, name, url, ref, path, username, token, commit, create, public, start, projects=()):
        """Deploy exactly the reviewed commit; with start, run it (building what has to be built)."""
        check_name(name)
        url, ref, path, username, token = check_source(url, ref, path, username, token)
        need(isinstance(commit, str) and COMMIT.fullmatch(commit), "Review the repository first: deploy a commit by its ID.")
        if type(create) is not bool or type(start) is not bool:
            raise DockerError("Say whether this is a new stack, and whether to start it.")
        directory = self.stacks.directory / name
        exists = (directory / "compose.yaml").is_file()
        need(not create or not exists and name not in projects, f"There's already a stack or Compose project named {name}.")
        need(create or exists, f"KVM Edge has no stack named {name}.")
        token = self.token(name, url, token) if exists else token
        sealed = self.stacks.history.seal(token) if token else None
        need(not token or sealed, "This host has no openssl, which a token is kept encrypted with. Install it "
                                  "(apt install openssl), or use a public repository.")
        live = directory / CHECKOUT
        made = not directory.exists()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        before = None
        try:
            if live.is_dir() and self.git.has(live, "HEAD"):
                before = self.git.call(live, "rev-parse", "HEAD", env=self.git.environment(directory),
                                       what="read the commit").strip()
            if not self.git.has(live, commit):
                fetched = self.git.fetch(live, url, ref, username, token)
                need(fetched == commit or self.git.has(live, commit),
                     f"{ref} has moved on since you reviewed it (it's at {fetched[:12]} now). Review it again.")
            self.git.checkout(live, commit)
            info = self.git.describe(live, commit)
            compose, override = self.read(live, path)
            current = self.stacks.get(name) if exists else {"env": ""}
            saved = self.stacks.save(name, compose, current["env"], create, projects, public, override, None,
                                     reason=f"From Git {commit[:12]}: {info['subject']}"[:200], project=str(live / path))
        except BaseException:
            if made:
                shutil.rmtree(directory, ignore_errors=True)
            elif before:
                try:
                    self.git.checkout(live, before)
                except DockerError:
                    pass
            raise
        settings = self.stacks.settings(name)
        kept = self.source(name) or {}
        settings["source"] = {"url": url, "ref": ref, "path": path, "username": username,
                              "token": sealed or (kept.get("token") if kept.get("url") == url else None),
                              "commit": commit, "subject": info["subject"], "date": info["date"]}
        self.stacks.write_settings(name, settings)
        self.stacks.log(f"Docker stack {name}: deployed {commit[:12]} from {url}")
        message = f"{'Created' if create else 'Deployed'} {name} from {commit[:12]} ({info['subject']})."
        if not start:
            return {**saved, "message": f"{message} Start or update it to run it."}
        self.stacks.need_compose()
        building = any(service["build"] for service in self.stacks.inspect(name)["services"])
        job = self.stacks.enqueue(name, "build" if building else "update")
        return {**saved, "job": job.describe(), "message": f"{message} {'Building and starting' if building else 'Updating'} it."}

    def unlink(self, name):
        check_name(name)
        need(self.source(name), f"{name} isn't deployed from a repository.")
        settings = self.stacks.settings(name)
        del settings["source"]
        self.stacks.write_settings(name, settings)
        shutil.rmtree(self.stacks.directory / REVIEWS / name, ignore_errors=True)
        return {"notes": ["It keeps running from the files checked out, which aren't updated any more."],
                "message": f"{name} isn't deployed from its repository any more."}
