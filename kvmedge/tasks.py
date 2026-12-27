"""Work the agent does in the background, whichever part of it does the work.

Image pulls, stack actions, downloads and uploads, and backups and restores each
run in their own module, as a Task. The registry here:

- keeps every task that hasn't finished, and the last HISTORY that have, in
  tasks.json in the agent's state directory, so they're still listed after a restart;
- marks the tasks a restart interrupted, and has their module clean up after them;
- holds what each task uses, so a task or an operation that would break it is
  refused, rather than racing it;
- cancels the tasks that can be cancelled.

A task's recovery data, which its module reads after a restart, holds paths and
names, never a secret.

Each task keeps who started it, and the request that did, from acting(). How it
ends goes into the audit log.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone

from kvmedge.audit import AGENT

ACTIVE = ("queued", "running")
FINISHED = ("done", "failed", "cancelled", "interrupted")
HISTORY = 200
SHOWN = 100
SHARED, EXCLUSIVE = "shared", "exclusive"


class TaskError(Exception):
    """A request about tasks that can't be done."""


def iso(when):
    if when is None:
        return None
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Task:
    """One piece of background work. Modules subclass it, set its kind, title and locks,
    and report its progress in phase, done and total."""

    kind = "task"

    def __init__(self, title="", locks=None, resource=None, state="running"):
        self.id = secrets.token_hex(8)
        self.title = title
        self.locks = dict(locks or {})  # Resource key -> SHARED or EXCLUSIVE.
        self.resource = resource  # What it's about, for the task list: {"type", "id", "name"}.
        self.state, self.error, self.phase, self.notes = state, None, None, []
        self.done, self.total = 0, None
        self.created = time.time()
        self.started = self.created if state == "running" else None
        self.finished = None
        self.cancelled = threading.Event()
        self.canceller = None  # Called with the task to cancel it; None if it can't be.
        self.recovery = {}
        self.actor, self.request = None, None  # Who started it, and the UI request that did; set by Tasks.add.

    def progress(self):
        """(phase, done, total) for the task list."""
        return self.phase, self.done, self.total

    def summary(self):
        phase, done, total = self.progress()
        active = self.state in ACTIVE
        return {"id": self.id, "kind": self.kind, "title": self.title, "resource": self.resource, "state": self.state,
                "phase": phase, "done": done, "total": total, "error": self.error, "notes": list(self.notes),
                "created": iso(self.created), "started": iso(self.started), "finished": iso(self.finished),
                "cancellable": active and self.canceller is not None and not self.cancelled.is_set(),
                "cancelling": active and self.cancelled.is_set(), "actor": self.actor, "request": self.request}


class Tasks:
    def __init__(self, path=None, clock=time.time, log=print, audit=None):
        self.path = Path(path) if path else None
        self.clock, self.log = clock, log
        self.audit = audit  # An audit.Audit, told how each task ended.
        self.context = threading.local()  # Who's asking, on the thread handling their request.
        self.lock = threading.RLock()
        self.active = []  # Task objects, oldest first.
        self.history = []  # Finished tasks' records, oldest first.
        self.left = []  # Records of tasks that were queued or running when the agent stopped.
        self.recoverers = {}
        # Maintenance, as before an update or restart: {"reason", "since", "until"}. New tasks are refused
        # until it ends, or until "until", so a command that stopped waiting can't leave the agent idle forever.
        self.maintenance = None
        self.load()

    # ---------- the file

    def load(self):
        if not self.path or not self.path.exists():
            return
        try:
            records = json.loads(self.path.read_text()).get("tasks", [])
            if not isinstance(records, list):
                raise ValueError("no list of tasks")
        except (OSError, ValueError, AttributeError) as error:
            self.log(f"Couldn't read the task history in {self.path}, so it starts again: {error}")
            return
        records = [record for record in records if isinstance(record, dict) and record.get("id")]
        self.left = [record for record in records if record.get("state") in ACTIVE]
        self.history = [record for record in records if record.get("state") not in ACTIVE][-HISTORY:]

    def save(self):
        if not self.path:
            return
        records = self.history + self.left + [self.record(task) for task in self.active]
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".tasks-")
        try:
            with os.fdopen(fd, "w") as destination:
                json.dump({"tasks": records}, destination, indent=1)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        except OSError as error:
            self.log(f"Couldn't save the task history: {error}")
        finally:
            Path(pending).unlink(missing_ok=True)

    @staticmethod
    def record(task):
        return {**task.summary(), "cancellable": False, "cancelling": False, "recovery": task.recovery}

    # ---------- what tasks hold

    def holder(self, locks, ignore=None):
        """The first unfinished task holding any of these in a way that clashes, or None."""
        for task in self.active:
            if task is ignore:
                continue
            for key, mode in locks.items():
                held = task.locks.get(key)
                if held and EXCLUSIVE in (held, mode):
                    return task
        return None

    def check(self, locks, error=TaskError, doing="do that"):
        """Refuse an operation that would clash with an unfinished task."""
        with self.lock:
            task = self.holder(locks)
        if task:
            raise error(f"Can't {doing} while a task uses it: {task.title} ({'waiting' if task.state == 'queued' else 'running'}). "
                        "Let it finish, or cancel it on the Tasks page.")

    # ---------- who's asking

    @contextmanager
    def acting(self, actor, request=None):
        """Tasks added on this thread inside the block are started by actor, for request.
        Yields the list of the IDs of the tasks added."""
        saved = getattr(self.context, "current", None)
        started = []
        self.context.current = (actor, request, started)
        try:
            yield started
        finally:
            self.context.current = saved

    # ---------- a task's life

    def add(self, task, error=TaskError, busy=None):
        """Take on a task, unless what it needs is held, or maintenance is under way. Its state is queued or running."""
        actor, request, started = getattr(self.context, "current", None) or (None, None, [])
        with self.lock:
            paused = self.paused()
            if paused:
                raise error(f"{paused['reason']} New tasks can start once that's done.")
            other = self.holder(task.locks)
            if other:
                raise error(busy or f"{other.title} is using what this needs. Let it finish, or cancel it on the Tasks page.")
            task.actor, task.request = actor or dict(AGENT), request
            self.active.append(task)
            self.save()
        started.append(task.id)
        return task

    def start(self, task, when=None):
        """A queued task begins."""
        with self.lock:
            task.state, task.started = "running", when or self.clock()
            self.save()

    def remember(self, task, **recovery):
        """Note what the module needs to clean up after the task if the agent stops during it."""
        with self.lock:
            task.recovery.update(recovery)
            self.save()

    def finish(self, task, state, error=None):
        with self.lock:
            task.state = state
            if error is not None:
                task.error = error
            task.finished = task.finished or self.clock()
            if task not in self.active:
                return
            self.active.remove(task)
            self.history = (self.history + [self.record(task)])[-HISTORY:]
            self.save()
        self.ended(task.summary())

    def cancel(self, task_id):
        with self.lock:
            task = next((item for item in self.active if item.id == task_id), None)
        if task is None:
            raise TaskError("That task has finished, or isn't one KVM Edge knows.")
        if task.canceller is None:
            raise TaskError(f"{task.title} can't be cancelled.")
        if not task.cancelled.is_set():
            task.canceller(task)
        return task.summary()

    # ---------- after a restart

    def recovering(self, kind, recover):
        """Have recover(record) clean up after a task of this kind that a restart interrupted.
        It returns a sentence for the task's notes, or None."""
        self.recoverers[kind] = recover

    def recover(self):
        """Mark what was queued or running when the agent stopped, cleaning up after each."""
        with self.lock:
            left, self.left = self.left, []
        for record in left:
            waiting = record.get("state") == "queued"
            notes = list(record.get("notes") or [])
            recover = self.recoverers.get(record.get("kind"))
            if recover:
                try:
                    note = recover(record)
                except Exception as error:  # Starting the agent matters more than tidying up.
                    note = f"Couldn't clean up after it: {error}"
                if note:
                    notes.append(note)
            record.update(state="interrupted", finished=iso(self.clock()), notes=notes, cancellable=False,
                          cancelling=False, error=f"KVM Edge's agent stopped while it was {'waiting' if waiting else 'running'}.")
            self.log(f"Task {record.get('title')} was interrupted by a restart. {' '.join(notes)}".strip())
            with self.lock:
                self.history = (self.history + [record])[-HISTORY:]
            self.ended(record)
        if left:
            with self.lock:
                self.save()

    def ended(self, summary):
        """Record how a task ended in the audit log."""
        if self.audit is None:
            return
        error = summary.get("error") if summary.get("state") != "cancelled" else None
        self.audit.record(f"task.{summary.get('kind')}", summary.get("state"), summary.get("actor") or AGENT,
                          summary.get("resource"), error=error, request=summary.get("request"), task=summary.get("id"),
                          details={"title": summary.get("title"), "notes": summary.get("notes") or []})

    # ---------- maintenance

    def pause(self, reason, seconds):
        """Refuse new tasks for up to seconds; what's queued or running carries on."""
        now = self.clock()
        with self.lock:
            since = self.maintenance["since"] if self.maintenance else now
            self.maintenance = {"reason": reason, "since": since, "until": now + seconds}
            return self.paused()

    def resume(self):
        with self.lock:
            self.maintenance = None

    def paused(self):
        """The maintenance under way, or None: {"reason", "since", "until"} as ISO times."""
        with self.lock:
            if self.maintenance and self.clock() >= self.maintenance["until"]:
                self.maintenance = None
            if not self.maintenance:
                return None
            return {"reason": self.maintenance["reason"], "since": iso(self.maintenance["since"]),
                    "until": iso(self.maintenance["until"])}

    def busy(self):
        """Titles of the tasks queued or running."""
        with self.lock:
            return [task.title for task in self.active if task.state in ACTIVE]

    # ---------- the list

    def list(self, limit=SHOWN):
        with self.lock:
            running = [task.summary() for task in reversed(self.active)]
            finished = [{key: value for key, value in record.items() if key != "recovery"}
                        for record in reversed(self.history)]
        return {"tasks": (running + finished)[:max(limit, len(running))]}
