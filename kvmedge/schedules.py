"""Scheduled actions (Phase 19e): start, stop or restart a VM or a stack at set times.

The web UI runs them, as the alerts are, by asking the agent exactly what a
person would through the UI: the agent checks each one again, and records it
with a "schedule" actor. Only the actions listed in ACTIONS can be scheduled;
nothing runs a command or script of anyone's choosing.

A schedule is a time of day and the days of the week it's on, in the host's
time zone. Each minute's check runs what came due since the last check. A
schedule due while the web UI wasn't running is run on start if it came due in
the last GRACE seconds, and otherwise marked missed: a VM shouldn't start hours
late. A schedule saved or changed only runs from its next time on.
"""

from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time

ACTIONS = {
    "vm": {"start": "Start", "shutdown": "Shut down", "reboot": "Reboot"},
    "stack": {"up": "Start", "stop": "Stop", "restart": "Restart", "update": "Update (pull images, then start)"},
}
KINDS = {"vm": "VM", "stack": "Stack"}
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MAX_SCHEDULES = 64
GRACE = 15 * 60
CHECK_SECONDS = 30
TIME = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STACK = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
ID = re.compile(r"[0-9a-f]{12}")
KEYS = {"id", "name", "enabled", "kind", "target", "targetName", "action", "days", "time"}


class ScheduleError(ValueError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def need(condition, message, field=None):
    if not condition:
        raise ScheduleError(message, field)


def check_schedule(entry, index=0):
    """A schedule as sent, checked: an id is kept if given, and made if not."""
    where = f"schedules[{index}]"
    need(isinstance(entry, dict) and set(entry) <= KEYS, f"Each schedule has only: {', '.join(sorted(KEYS))}.", where)
    kind = entry.get("kind")
    need(kind in ACTIONS, "Schedule a VM or a stack.", f"{where}.kind")
    action = entry.get("action")
    need(action in ACTIONS[kind], f"Choose one of: {', '.join(ACTIONS[kind])}.", f"{where}.action")
    target = entry.get("target")
    need(isinstance(target, str) and (UUID if kind == "vm" else STACK).fullmatch(target),
         "Choose the VM." if kind == "vm" else "Choose the stack.", f"{where}.target")
    days = entry.get("days")
    need(isinstance(days, list) and days and all(type(day) is int and 0 <= day <= 6 for day in days)
         and len(set(days)) == len(days), "Choose at least one day.", f"{where}.days")
    need(isinstance(entry.get("time"), str) and TIME.fullmatch(entry["time"]), "Enter the time as HH:MM, such as 07:30.",
         f"{where}.time")
    name = entry.get("name", "")
    need(isinstance(name, str) and len(name) <= 80 and not any(ord(char) < 32 for char in name),
         "Name it in up to 80 characters.", f"{where}.name")
    target_name = entry.get("targetName", "")
    need(isinstance(target_name, str) and len(target_name) <= 100, "targetName is text.", f"{where}.targetName")
    need("enabled" not in entry or type(entry["enabled"]) is bool, "enabled is true or false.", f"{where}.enabled")
    schedule_id = entry.get("id") or secrets.token_hex(6)
    need(isinstance(schedule_id, str) and ID.fullmatch(schedule_id), "Unknown schedule.", f"{where}.id")
    return {"id": schedule_id, "name": name.strip(), "enabled": entry.get("enabled") is not False, "kind": kind,
            "target": target, "targetName": target_name.strip() or target, "action": action, "days": sorted(days),
            "time": entry["time"]}


def most_recent(schedule, now):
    """The latest moment at or before now (epoch seconds) the schedule asks for, in the host's time zone."""
    hour, minute = (int(part) for part in schedule["time"].split(":"))
    day = datetime.fromtimestamp(now).replace(hour=hour, minute=minute, second=0, microsecond=0)
    for _ in range(8):
        if day.weekday() in schedule["days"] and day.timestamp() <= now:
            return day.timestamp()
        day -= timedelta(days=1)
        day = day.replace(hour=hour, minute=minute)  # Across a clock change, the same wall-clock time.
    return None


def next_run(schedule, now):
    hour, minute = (int(part) for part in schedule["time"].split(":"))
    day = datetime.fromtimestamp(now).replace(hour=hour, minute=minute, second=0, microsecond=0)
    for _ in range(8):
        if day.weekday() in schedule["days"] and day.timestamp() > now:
            return day.timestamp()
        day = (day + timedelta(days=1)).replace(hour=hour, minute=minute)
    return None


def iso(seconds):
    return datetime.fromtimestamp(seconds).astimezone().isoformat(timespec="seconds") if seconds else None


def describe(schedule):
    days = schedule["days"]
    when = ("every day" if len(days) == 7 else "weekdays" if days == [0, 1, 2, 3, 4] else
            "weekends" if days == [5, 6] else ", ".join(DAY_NAMES[day] for day in days))
    return f"{ACTIONS[schedule['kind']][schedule['action']]} {'VM' if schedule['kind'] == 'vm' else 'stack'} " \
           f"{schedule['targetName']} at {schedule['time']}, {when}"


class Schedules:
    """The schedules, kept in schedules.json (0600) with what each last did.

    run(schedule) does the action and returns a message, or raises with the reason.
    record(schedule, outcome, message) notes a run for the audit log."""

    def __init__(self, path, run, record=lambda schedule, outcome, message: None, clock=time.time, log=print):
        self.path = Path(path)
        self.run, self.record, self.clock, self.log = run, record, clock, log
        self.lock = threading.Lock()
        self.running = threading.Lock()  # One run at a time: the check, or a person's "Run now".
        self.stop = threading.Event()
        self.data = self.load()

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            data = {}
        schedules, last = [], {}
        for index, item in enumerate(data.get("schedules", []) if isinstance(data, dict) else []):
            try:
                schedules.append({**check_schedule({key: item[key] for key in KEYS if key in item}, index),
                                  "since": float(item.get("since") or 0)})
            except (ScheduleError, TypeError, ValueError):
                continue
        for key, value in (data.get("last") or {}).items() if isinstance(data, dict) else ():
            if isinstance(value, dict):
                last[key] = value
        return {"schedules": schedules, "last": last}

    def save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".schedules-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                json.dump(self.data, destination, indent=2)
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def state(self):
        now = self.clock()
        with self.lock:
            return {"schedules": [{**{key: item[key] for key in KEYS}, "summary": describe(item),
                                   "next": iso(next_run(item, now)) if item["enabled"] else None,
                                   "last": self.data["last"].get(item["id"])} for item in self.data["schedules"]],
                    "actions": ACTIONS, "max": MAX_SCHEDULES}

    def replace(self, entries):
        """Save the whole list. A schedule that's new or changed runs from its next time on."""
        need(isinstance(entries, list) and len(entries) <= MAX_SCHEDULES, f"Up to {MAX_SCHEDULES} schedules.")
        checked = [check_schedule(entry, index) for index, entry in enumerate(entries)]
        need(len({item["id"] for item in checked}) == len(checked), "Each schedule once.")
        now = self.clock()
        with self.lock:
            old = {item["id"]: item for item in self.data["schedules"]}
            kept = []
            for item in checked:
                before = old.get(item["id"])
                unchanged = before and all(before[key] == item[key] for key in KEYS)
                kept.append({**item, "since": before["since"] if unchanged else now})
            self.data["schedules"] = kept
            self.data["last"] = {key: value for key, value in self.data["last"].items() if key in {i["id"] for i in kept}}
            self.save()
        return self.state()

    def failures(self):
        """[(key, title, detail)] for enabled schedules whose last run failed or was missed, for the alerts."""
        with self.lock:
            found = []
            for item in self.data["schedules"]:
                last = self.data["last"].get(item["id"])
                if item["enabled"] and last and last.get("outcome") in ("failed", "missed"):
                    title = f"Scheduled action didn't run: {item['name'] or describe(item)}"
                    found.append((f"schedule:{item['id']}", title, last.get("message") or ""))
            return found

    def finish(self, schedule, due, outcome, message):
        with self.lock:
            self.data["last"][schedule["id"]] = {"at": iso(self.clock()), "due": due, "outcome": outcome,
                                                 "message": message}
            self.save()
        self.record(schedule, outcome, message)

    def execute(self, schedule, due):
        with self.running:
            try:
                message = self.run(schedule)
                outcome = "done"
            except Exception as error:  # Whatever the agent said, or that it isn't there: recorded, not raised.
                message, outcome = str(error) or error.__class__.__name__, "failed"
            self.finish(schedule, due, outcome, message)
        return outcome, message

    def run_now(self, schedule_id):
        with self.lock:
            schedule = next((dict(item) for item in self.data["schedules"] if item["id"] == schedule_id), None)
        need(schedule is not None, "There's no such schedule.", "id")
        outcome, message = self.execute(schedule, None)
        return {"outcome": outcome, "message": message, **self.state()}

    def tick(self):
        """Run what came due. Returns the schedules looked at that ran or were missed, by id."""
        now = self.clock()
        with self.lock:
            wanted = []
            for item in self.data["schedules"]:
                due = most_recent(item, now) if item["enabled"] else None
                last = self.data["last"].get(item["id"]) or {}
                if due is None or due <= item["since"] or (last.get("due") or 0) >= due:
                    continue
                wanted.append((dict(item), due))
        done = {}
        for schedule, due in wanted:
            if now - due > GRACE:
                late = round((now - due) / 60)
                message = f"Due at {iso(due)}, when KVM Edge's web UI wasn't running; {late} minutes late, so it was skipped."
                self.finish(schedule, due, "missed", message)
                done[schedule["id"]] = "missed"
            else:
                done[schedule["id"]] = self.execute(schedule, due)[0]
        return done

    def start(self):
        def loop():
            while not self.stop.wait(CHECK_SECONDS):
                try:
                    self.tick()
                except Exception as error:  # Never let the thread die: the next check may do better.
                    self.log(f"Schedules: {error}")
        threading.Thread(target=loop, name="schedules", daemon=True).start()
