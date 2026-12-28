"""A stack's history: every version of its files that was saved, and every time it was deployed.

Revisions are kept beside the stack, in NAME/.kvm-edge-history/, so they go
where the stack goes when it's removed and kept, or restored. Each holds the
compose file, the override file and the profiles as they were. The .env is
never kept as text: its values are encrypted by the host's openssl
(AES-256-CBC) with a random key only root can read (stacks/.history.key),
and authenticated with an HMAC, so the history can be copied, by a backup
say, without the secrets in it. Each variable's value is also kept as an HMAC
under that key, which says which variables changed between two revisions
without decrypting either.

Deployments (starting or updating the stack) are kept as lines of
deployments.jsonl: which revision, how it ended, and the image each service
ran, by ID and registry digest, so a rollback can put the same images back
while they're still on the host.
"""

import base64
import difflib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import threading
import time

from .docker import DockerError

HISTORY = ".kvm-edge-history"
KEY_FILE = ".history.key"
MAX_REVISIONS = 50
MAX_DEPLOYMENTS = 100
MAX_DIFF_LINES = 2000
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", "10000", "-md", "sha256"]  # The key is random: few iterations are enough.
ENV_LINE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)")


def env_values(text):
    """A .env's variables, as {name: value}, the last one of a name winning, as Compose reads it."""
    found = {}
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = ENV_LINE.fullmatch(line)
        if match:
            found[match.group(1)] = match.group(2).strip()
    return found


def stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class History:
    def __init__(self, directory, run=subprocess.run, openssl=None):
        self.directory = Path(directory)  # The stacks directory.
        self.run = run
        self.openssl = openssl if openssl is not None else shutil.which("openssl")
        self.lock = threading.Lock()

    # ---------- the key, and sealing a .env

    def key_path(self):
        return self.directory / KEY_FILE

    def key(self):
        path = self.key_path()
        if not path.is_file():
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w") as file:
                file.write(secrets.token_hex(32) + "\n")
        return path.read_text().strip().encode()

    def mac(self, *parts):
        return hmac.new(self.key(), b"\0".join(part.encode() for part in parts), hashlib.sha256).hexdigest()

    def seal(self, text):
        """The .env encrypted and authenticated, or None when the host has no openssl."""
        if not self.openssl:
            return None
        self.key()
        done = self.run([self.openssl, "enc", "-e", *CIPHER, "-salt", "-pass", f"file:{self.key_path()}", "-base64", "-A"],
                        input=text.encode(), capture_output=True, timeout=30)
        if done.returncode != 0:
            raise DockerError(f"openssl couldn't encrypt the .env: {done.stderr.decode(errors='replace').strip()[-300:]}")
        sealed = done.stdout.decode().strip()
        return {"sealed": sealed, "mac": self.mac("env", sealed)}

    def unseal(self, box):
        if not box or not hmac.compare_digest(self.mac("env", box["sealed"]), str(box.get("mac"))):
            raise DockerError("This revision's .env can't be read: it was changed, or the history key was replaced.")
        if not self.openssl:
            raise DockerError("This host has no openssl, which the history's .env files are encrypted with. "
                              "Install it (apt install openssl).")
        done = self.run([self.openssl, "enc", "-d", *CIPHER, "-pass", f"file:{self.key_path()}", "-base64", "-A"],
                        input=box["sealed"].encode(), capture_output=True, timeout=30)
        if done.returncode != 0:
            raise DockerError("openssl couldn't decrypt this revision's .env.")
        return done.stdout.decode()

    # ---------- revisions

    def place(self, name):
        return self.directory / name / HISTORY

    def write(self, path, data):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        draft = path.with_name(f".{path.name}.new")
        draft.write_text(json.dumps(data, indent=1) + "\n")
        os.chmod(draft, 0o600)
        os.replace(draft, path)

    def ids(self, name):
        place = self.place(name)
        if not place.is_dir():
            return []
        return sorted(int(path.stem) for path in place.glob("[0-9]*.json") if path.stem.isdigit())

    def load(self, name, revision):
        if type(revision) is not int or revision < 1:
            raise DockerError("Choose a revision by its number.")
        try:
            return json.loads((self.place(name) / f"{revision:06d}.json").read_text())
        except FileNotFoundError:
            raise DockerError(f"{name} has no revision {revision}. Old ones are let go after {MAX_REVISIONS}.") from None
        except ValueError:
            raise DockerError(f"Revision {revision} of {name} can't be read.") from None

    def latest(self, name):
        found = self.ids(name)
        return self.load(name, found[-1]) if found else None

    def record(self, name, files, reason, actor=None):
        """Keep the files as a new revision, unless they're the same as the latest. Returns its number."""
        envs = env_values(files["env"])
        fingerprint = {"compose": files["compose"], "override": files["override"], "profiles": files["profiles"],
                       "env": self.mac("env-text", files["env"])}
        with self.lock:
            latest = self.latest(name)
            if latest and latest.get("fingerprint") == fingerprint:
                return latest["id"]
            number = (latest["id"] if latest else 0) + 1
            self.write(self.place(name) / f"{number:06d}.json", {
                "id": number, "time": stamp(), "reason": reason, "actor": actor,
                "compose": files["compose"], "override": files["override"], "profiles": files["profiles"],
                "envKeys": {key: self.mac("value", key, value)[:24] for key, value in envs.items()},
                "env": self.seal(files["env"]), "fingerprint": fingerprint,
            })
            for old in self.ids(name)[:-MAX_REVISIONS]:
                (self.place(name) / f"{old:06d}.json").unlink(missing_ok=True)
        return number

    def summary(self, item):
        return {"id": item["id"], "time": item["time"], "reason": item["reason"], "actor": item.get("actor"),
                "profiles": item["profiles"], "override": bool(item["override"].strip()),
                "envKeys": sorted(item["envKeys"]), "envKept": bool(item.get("env"))}

    def revisions(self, name):
        return [self.summary(self.load(name, number)) for number in reversed(self.ids(name))]

    def files(self, name, revision):
        """A revision's files, its .env decrypted, for a rollback."""
        item = self.load(name, revision)
        return {"compose": item["compose"], "override": item["override"], "profiles": item["profiles"],
                "env": self.unseal(item["env"]) if item.get("env") else None}

    def diff(self, name, older, newer):
        """What changed from one revision to another: the files line by line, the profiles, and the .env's
        variables by name; values aren't shown, only whether each changed."""
        before, after = self.load(name, older), self.load(name, newer)

        def lines(field, label):
            found = list(difflib.unified_diff(before[field].splitlines(), after[field].splitlines(),
                                              f"{label} (revision {older})", f"{label} (revision {newer})", lineterm="", n=3))
            return found[:MAX_DIFF_LINES]

        keys_before, keys_after = before["envKeys"], after["envKeys"]
        return {"from": older, "to": newer, "compose": lines("compose", "compose.yaml"),
                "override": lines("override", "compose.override.yaml"),
                "profiles": {"added": sorted(set(after["profiles"]) - set(before["profiles"])),
                             "removed": sorted(set(before["profiles"]) - set(after["profiles"]))},
                "env": {"added": sorted(set(keys_after) - set(keys_before)),
                        "removed": sorted(set(keys_before) - set(keys_after)),
                        "changed": sorted(key for key in set(keys_before) & set(keys_after)
                                          if keys_before[key] != keys_after[key])}}

    # ---------- deployments

    def deployments(self, name):
        try:
            text = (self.place(name) / "deployments.jsonl").read_text()
        except FileNotFoundError:
            return []
        found = []
        for line in text.splitlines():
            try:
                found.append(json.loads(line))
            except ValueError:
                continue
        # One line when it starts and another when it ends: the last word on each wins.
        merged = {}
        for item in found:
            merged[item["id"]] = {**merged.get(item["id"], {}), **item}
        # Newest first, in the order they started (times are to the second, so not by time).
        return list(reversed(merged.values()))[:MAX_DEPLOYMENTS]

    def deployed(self, name, item):
        """Add to a deployment's record: its start, then how it ended."""
        with self.lock:
            place = self.place(name)
            place.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = place / "deployments.jsonl"
            with open(path, "a") as file:
                file.write(json.dumps(item) + "\n")
            os.chmod(path, 0o600)
            lines = path.read_text().splitlines()
            if len(lines) > MAX_DEPLOYMENTS * 4:
                keep = {entry["id"] for entry in self.deployments(name)}
                self.write_lines(path, [line for line in lines if self.id_of(line) in keep])

    @staticmethod
    def id_of(line):
        try:
            return json.loads(line).get("id")
        except (ValueError, AttributeError):
            return None

    def write_lines(self, path, lines):
        draft = path.with_name(f".{path.name}.new")
        draft.write_text("".join(line + "\n" for line in lines))
        os.chmod(draft, 0o600)
        os.replace(draft, path)

    def last_good(self, name, revision):
        """The images a revision last ran with, from its latest deployment that ended well, or None."""
        return next((item.get("images") for item in self.deployments(name)
                     if item.get("revision") == revision and item.get("state") == "done" and item.get("images")), None)
