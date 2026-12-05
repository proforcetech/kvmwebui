"""Durable configuration storage with revision history.

Layout of the state directory:
    config.json            {"revision": N, "config": {...}}  (current revision)
    revisions/00000012.json {"revision": 12, "savedAt": "...", "config": {...}}
"""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import tempfile

from .model import DEFAULT_STATE, InvalidConfig, changes, fields, upgrade, validate


MAX_HISTORY = 200


class StaleRevision(ValueError):
    pass


class UnknownRevision(LookupError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Store:
    def __init__(self, directory, max_history=MAX_HISTORY):
        self.directory = Path(directory)
        self.history_dir = self.directory / "revisions"
        self.max_history = max_history
        self.history_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def lock(self, mode):
        with (self.directory / "config.lock").open("a") as lock:
            fcntl.flock(lock, mode)
            yield

    def write(self, path, data):
        fd, pending = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
        try:
            with os.fdopen(fd, "w") as destination:
                json.dump(data, destination, indent=2)
                destination.write("\n")
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, path)
            dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            Path(pending).unlink(missing_ok=True)

    def load(self, path, *extra):
        with path.open() as source:
            saved = json.load(source)
        if isinstance(saved, dict):
            upgrade(saved.get("config"))
            if "by" in extra and "by" not in saved:
                saved["by"] = None  # Saved by a person, or before revisions recorded who saved them.
        fields(saved, "revision", "config", *extra)
        if type(saved["revision"]) is not int or saved["revision"] < 1:
            raise InvalidConfig("Saved revision is invalid.")
        validate(saved["config"])
        return saved

    def read(self):
        try:
            return self.load(self.directory / "config.json")
        except FileNotFoundError:
            return {"revision": 0, "config": deepcopy(DEFAULT_STATE)}

    def get(self):
        with self.lock(fcntl.LOCK_SH):
            return self.read()

    def history_path(self, revision):
        return self.history_dir / f"{revision:08d}.json"

    def revisions(self):
        numbers = []
        for path in self.history_dir.glob("*.json"):
            if path.stem.isdigit():
                numbers.append(int(path.stem))
        return sorted(numbers)

    def update(self, payload):
        fields(payload, "revision", "config")
        revision = payload["revision"]
        if type(revision) is not int or revision < 0:
            raise InvalidConfig("Invalid configuration revision.")
        validate(payload["config"])
        return self.commit(revision, payload["config"])

    def commit(self, revision, config, by=None):
        """Save config as the next revision. by names what saved it when it wasn't a
        person, such as "detected" for a public address KVM Edge looked up."""
        with self.lock(fcntl.LOCK_EX):
            current = self.read()
            if revision != current["revision"]:
                raise StaleRevision("Another session saved changes. Reload and retry.")
            # Configurations saved before history existed still deserve an entry.
            if current["revision"] and not self.history_path(current["revision"]).exists():
                self.write(self.history_path(current["revision"]), {**current, "savedAt": None})
            saved = {"revision": revision + 1, "config": config}
            self.write(self.history_path(saved["revision"]), {**saved, "savedAt": now(), **({"by": by} if by else {})})
            self.write(self.directory / "config.json", saved)
            for old in self.revisions()[:-self.max_history]:
                self.history_path(old).unlink(missing_ok=True)
            return saved

    def revision(self, number):
        with self.lock(fcntl.LOCK_SH):
            try:
                return self.load(self.history_path(number), "savedAt", "by")
            except FileNotFoundError as error:
                raise UnknownRevision(f"Revision {number} is not in the history.") from error

    def history(self, limit=50):
        """Newest first: revision, savedAt, and what changed from the one before."""
        with self.lock(fcntl.LOCK_SH):
            numbers = self.revisions()[-(limit + 1):]
            loaded = []
            for number in numbers:
                try:
                    loaded.append(self.load(self.history_path(number), "savedAt", "by"))
                except (OSError, ValueError):
                    continue
        entries = []
        for index, saved in enumerate(loaded):
            previous = loaded[index - 1] if index else None
            if previous and previous["revision"] == saved["revision"] - 1:
                summary = changes(previous["config"], saved["config"])
            elif saved["revision"] == 1:
                summary = changes(None, saved["config"])
            else:
                summary = None  # The revision before it is no longer in the history.
            entries.append({"revision": saved["revision"], "savedAt": saved["savedAt"], "by": saved["by"],
                            "changes": summary})
        # One extra revision was loaded only as the base for the oldest entry's changes.
        return entries[::-1][:limit]

    def restore(self, number, current_revision):
        """Save an earlier revision's configuration as a new revision."""
        if type(current_revision) is not int or current_revision < 0:
            raise InvalidConfig("Invalid configuration revision.")
        config = self.revision(number)["config"]
        return self.commit(current_revision, config)
