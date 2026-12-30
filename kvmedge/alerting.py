"""Alerts: telling someone when the host needs them, and again when it no longer does.

The web UI looks once a minute at three kinds of thing:

- thresholds on usage over time (metrics.py): CPU, memory, disk or network of the host, a VM or a
  container, or of every VM or every container, above a level for some minutes;
- the health checks on the Host page (the agent, disk space, disk health, ...), at problems or warnings;
- reachability, every five minutes: VMs, port forwards and sites that stop answering, twice in a row.

Each thing found is an alert, kept by a key. It's waiting until it has lasted long enough, then
firing, then gone (resolved). Firing and resolving are sent through the agent, which holds the
webhook and email settings (the backups' alerts); a send that fails is tried again later. While
maintenance is on, or a silence lasts, alerts are still tracked, but nothing is sent: an alert still
firing when it ends is sent then, and one that went away while silenced is never sent at all. An
alert sent before a silence still sends its resolution, so nothing is left looking broken.
"""

import json
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone

from . import metrics


METRICS = {"cpu": "CPU", "memory": "Memory", "disk": "Disk", "network": "Network"}
UNITS = {"cpu": "%", "memory": "%", "disk": "MiB/s", "network": "MiB/s"}
LIMITS = {"cpu": (1, 100), "memory": (1, 100), "disk": (0.1, 100000), "network": (0.1, 100000)}
CHECK_LEVELS = {"problems": ("problem",), "warnings": ("problem", "warning"), "off": ()}
ALL = {"host": "This host", "vms": "Every VM", "containers": "Every container"}
ALL_TEXT = {"host": "this host", "vms": "every VM", "containers": "every container"}
DEFAULT_SETTINGS = {"checks": "problems", "reachability": True, "rules": []}
RULE_ID = re.compile(r"[0-9a-f]{8}")
MAX_RULES = 50
MAX_MINUTES = 1440
MAX_SILENCE_HOURS = 168
MAX_EVENTS = 200
MAX_OUTBOX = 100
MAX_ITEMS = 20  # In one message.
EVALUATE_SECONDS = 60
REACH_SECONDS = 300
REACH_TIMES = 2  # Bad this many checks in a row before it fires: one lost probe isn't an outage.
UNKNOWN_SECONDS = 600  # A threshold alert with no figures this long is taken as gone (the VM stopped).
RETRIES = (60, 300, 900, 3600)  # Seconds before each try after the first.
MIB = 1024 ** 2


class AlertError(ValueError):
    """Something to tell the user about alert settings."""


def iso(seconds):
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def number(value, low, high, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise AlertError(f"Enter {what} from {low:g} to {high:g}.")
    return round(float(value), 1) if isinstance(value, float) else value


def check_rule(entry, known_ids):
    if not isinstance(entry, dict):
        raise AlertError("Send each threshold as an object.")
    metric = entry.get("metric")
    if metric not in METRICS:
        raise AlertError("Choose CPU, memory, disk or network.")
    target = entry.get("target")
    if not isinstance(target, str) or not (target in ALL or (metrics.KEY.fullmatch(target) and target != "host")):
        raise AlertError("Choose what the threshold watches.")
    low, high = LIMITS[metric]
    above = number(entry.get("above"), low, high, f"the level in {UNITS[metric]}")
    minutes = entry.get("minutes")
    if type(minutes) is not int or not 1 <= minutes <= MAX_MINUTES:
        raise AlertError(f"Enter the minutes as a whole number from 1 to {MAX_MINUTES}.")
    rule_id = entry.get("id")
    if not (isinstance(rule_id, str) and RULE_ID.fullmatch(rule_id) and rule_id not in known_ids):
        rule_id = secrets.token_hex(4)
    return {"id": rule_id, "metric": metric, "target": target, "above": above, "minutes": minutes,
            "enabled": entry.get("enabled") is not False}


def check_settings(entry):
    if not isinstance(entry, dict):
        raise AlertError("Send the alert settings.")
    checks = entry.get("checks", "problems")
    if checks not in CHECK_LEVELS:
        raise AlertError("Choose problems, problems and warnings, or off for the health checks.")
    rules = entry.get("rules") or []
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise AlertError(f"Send up to {MAX_RULES} thresholds.")
    clean = []
    for rule in rules:
        clean.append(check_rule(rule, {item["id"] for item in clean}))
    return {"checks": checks, "reachability": entry.get("reachability") is not False, "rules": clean}


def measure(item, metric):
    """A metrics.overview() object's latest figure for a threshold, in the threshold's units, or None."""
    latest = item.get("latest") or {}
    if metric == "cpu":
        return latest.get("cpu")
    if metric == "memory":
        used, total = latest.get("memory"), item.get("total")
        return used / total * 100 if used is not None and total else None
    pair = ("read", "written") if metric == "disk" else ("received", "sent")
    values = [latest.get(name) for name in pair]
    if all(value is None for value in values):
        return None
    return sum(value or 0 for value in values) / MIB


def rule_text(rule, name):
    return f"{METRICS[rule['metric']]} of {name} above {rule['above']:g}{' ' if UNITS[rule['metric']] != '%' else ''}" \
           f"{UNITS[rule['metric']]} for {rule['minutes']} minute{'' if rule['minutes'] == 1 else 's'}"


def figure(value, metric):
    unit = UNITS[metric]
    return f"{value:.0f}%" if unit == "%" else f"{value:.1f} {unit}"


class Alerting:
    def __init__(self, path, metrics_source, health, reachability, send, clock=time.time, log=print, schedules=None):
        """metrics_source() is metrics.Metrics.overview(); health() is the Host page's health state, or
        raises; reachability() lists (key, title, detail, bad) for each VM, forward, site and service;
        send(items, channels) sends one message through the agent and gives {channel: None or error};
        schedules() lists (key, title, detail) for scheduled actions that failed or were missed."""
        self.path = path
        self.metrics, self.health, self.reachability, self.send = metrics_source, health, reachability, send
        self.schedules = schedules or (lambda: [])
        self.clock, self.log = clock, log
        self.lock = threading.RLock()
        self.data = self.load()
        self.maintenance = None
        self.evaluated = None
        self.reached = None  # When reachability was last checked.
        self.reach_error = None
        self.health_error = None
        self.stop = threading.Event()

    # ---------- keeping

    def fresh(self):
        return {"settings": json.loads(json.dumps(DEFAULT_SETTINGS)), "silencedUntil": None, "silences": {},
                "active": {}, "outbox": [], "events": []}

    def load(self):
        data = self.fresh()
        try:
            saved = json.loads(self.path.read_text())
        except FileNotFoundError:
            return data
        except (OSError, ValueError) as error:
            self.log(f"Alerts: couldn't read {self.path}, starting afresh: {error}")
            return data
        if not isinstance(saved, dict):
            return data
        try:
            data["settings"] = check_settings(saved.get("settings"))
        except AlertError:
            pass
        if isinstance(saved.get("silencedUntil"), (int, float)):
            data["silencedUntil"] = saved["silencedUntil"]
        for name in ("silences", "active"):
            if isinstance(saved.get(name), dict):
                data[name] = {key: value for key, value in saved[name].items()
                              if isinstance(key, str) and len(key) <= 300 and isinstance(value, (dict, int, float))}
        data["active"] = {key: value for key, value in data["active"].items() if isinstance(value, dict)
                          and isinstance(value.get("since"), (int, float)) and isinstance(value.get("title"), str)}
        for name, limit in (("outbox", MAX_OUTBOX), ("events", MAX_EVENTS)):
            if isinstance(saved.get(name), list):
                data[name] = [item for item in saved[name] if isinstance(item, dict)][-limit:]
        return data

    def save(self):
        with self.lock:
            text = json.dumps(self.data, sort_keys=True)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=self.path.parent, prefix=".alerts-")
        try:
            with os.fdopen(handle, "w") as file:
                file.write(text)
            os.chmod(name, 0o600)
            os.replace(name, self.path)
        except BaseException:
            os.unlink(name)
            raise

    def event(self, what, title, detail="", key=None):
        self.data["events"] = (self.data["events"] + [{"at": iso(self.clock()), "what": what, "title": title,
                                                         "detail": detail, "key": key}])[-MAX_EVENTS:]

    # ---------- what the user asks

    def state(self, overview=None):
        now = self.clock()
        with self.lock:
            active = [{**alert, "key": key, "since": iso(alert["since"]), "firedAt": iso(alert.get("firedAt")),
                       "silencedUntil": iso(self.silenced_until(key, now))}
                      for key, alert in self.data["active"].items()]
            active.sort(key=lambda item: (not item.get("firing"), item["since"]))
            settings = json.loads(json.dumps(self.data["settings"]))
            outbox = len(self.data["outbox"])
            events = self.data["events"][::-1][:100]
            silenced = self.data["silencedUntil"] if (self.data["silencedUntil"] or 0) > now else None
        names = {item["key"]: item["name"] for item in (overview or {}).get("objects", [])}
        for rule in settings["rules"]:
            rule["text"] = rule_text(rule, ALL_TEXT.get(rule["target"]) or names.get(rule["target"]) or rule["target"])
        return {"settings": settings, "active": active, "events": events, "silencedUntil": iso(silenced),
                "maintenance": self.maintenance, "waiting": outbox, "evaluated": iso(self.evaluated),
                "reached": iso(self.reached), "problems": [problem for problem in (self.health_error, self.reach_error)
                                                           if problem],
                "everySeconds": EVALUATE_SECONDS, "reachSeconds": REACH_SECONDS,
                "targets": [{"key": item["key"], "kind": item["kind"], "name": item["name"]}
                            for item in (overview or {}).get("objects", []) if item["kind"] != "host"]}

    def save_settings(self, entry):
        clean = check_settings(entry)
        with self.lock:
            self.data["settings"] = clean
            # Alerts from what's no longer watched go, without a message: nothing resolved them.
            watched = self.watched(clean)
            for key in [key for key in self.data["active"] if not watched(key)]:
                del self.data["active"][key]
            self.event("settings", "Alert settings changed")
        self.save()
        self.log("Alert settings saved")
        return self

    @staticmethod
    def watched(settings):
        rules = {rule["id"] for rule in settings["rules"] if rule["enabled"]}

        def watched(key):
            kind, _, rest = key.partition(":")
            if kind == "rule":
                return rest.partition(":")[0] in rules
            if kind == "check":
                return settings["checks"] != "off"
            if kind == "schedule":
                return settings["checks"] != "off"
            return kind == "reach" and settings["reachability"]
        return watched

    def silence(self, key, hours):
        """Hold messages for one alert (key) or all (key None) for hours; 0 ends the silence."""
        if type(hours) is not int or not 0 <= hours <= MAX_SILENCE_HOURS:
            raise AlertError(f"Enter the hours as a whole number from 0 to {MAX_SILENCE_HOURS}.")
        now = self.clock()
        with self.lock:
            if key is None:
                self.data["silencedUntil"] = now + hours * 3600 if hours else None
                self.event("silenced" if hours else "unsilenced",
                           f"All alerts silenced for {hours} hour{'' if hours == 1 else 's'}" if hours
                           else "The silence on all alerts ended")
            else:
                if not isinstance(key, str) or key not in self.data["active"]:
                    raise AlertError("That alert has gone.")
                title = self.data["active"][key]["title"]
                if hours:
                    self.data["silences"][key] = now + hours * 3600
                else:
                    self.data["silences"].pop(key, None)
                self.event("silenced" if hours else "unsilenced", title,
                           f"For {hours} hour{'' if hours == 1 else 's'}" if hours else "Silence ended", key)
            self.release(now)
        self.save()
        return self

    # ---------- looking

    def silenced_until(self, key, now):
        until = max(self.data["silencedUntil"] or 0, self.data["silences"].get(key) or 0)
        return until if until > now else None

    def held(self, key, now):
        """Why messages about key wait now, or None."""
        if self.maintenance:
            return "maintenance"
        return "silenced" if self.silenced_until(key, now) else None

    def findings(self, settings, now):
        """{key: (title, detail, source, rule)} for what's wrong now, and the set of keys looked at."""
        found, looked = {}, set()
        try:
            overview = self.metrics()
        except Exception as error:  # The figures are the UI's own; a fault there mustn't stop the rest.
            self.log(f"Alerts: couldn't read usage: {error}")
            overview = {"objects": []}
        for rule in settings["rules"]:
            if not rule["enabled"]:
                continue
            for item in overview["objects"]:
                if not (item["key"] == rule["target"] or (rule["target"] == "vms" and item["kind"] == "vm")
                        or (rule["target"] == "containers" and item["kind"] == "container")
                        or (rule["target"] == "host" and item["kind"] == "host")):
                    continue
                key = f"rule:{rule['id']}:{item['key']}"
                value = measure(item, rule["metric"])
                if value is None:
                    continue  # Unknown: kept as it is, for a while (see evaluate).
                looked.add(key)
                if value > rule["above"]:
                    name = ALL_TEXT["host"] if item["kind"] == "host" else item["name"]
                    found[key] = (f"{METRICS[rule['metric']]} of {name} is high",
                                  f"{figure(value, rule['metric'])} now. The threshold is {rule_text(rule, name)}.",
                                  "rule", rule)
        levels = CHECK_LEVELS[settings["checks"]]
        try:
            health = self.health()
            self.health_error = None
        except Exception as error:  # As above: a fault in one source mustn't stop the others.
            health, self.health_error = None, f"The health checks couldn't be read: {error}"
        if health is not None:
            self.maintenance = health.get("maintenance")
            if levels:  # A check that's no longer listed (a pool removed) is gone.
                with self.lock:
                    looked |= {key for key in self.data["active"] if key.startswith("check:")}
            for item in health.get("checks") or [] if levels else []:
                key = f"check:{item['id']}"
                looked.add(key)
                if item["status"] in levels:
                    fix = f" Fix: {item['fix']}" if item.get("fix") else ""
                    found[key] = (f"{item['area']}: {item['label']}", f"{item['detail']}{fix}", "check", None)
        if settings["checks"] != "off":
            try:
                failing = self.schedules()
            except Exception as error:  # As above.
                self.log(f"Alerts: couldn't read the schedules: {error}")
            else:
                with self.lock:  # A schedule that runs again, or is removed, is fine again.
                    looked |= {key for key in self.data["active"] if key.startswith("schedule:")}
                for key, title, detail in failing:
                    looked.add(key)
                    found[key] = (title, detail, "schedule", None)
        return found, looked

    def reach(self, settings, now):
        if not settings["reachability"] or (self.reached is not None and now - self.reached < REACH_SECONDS - 5):
            return None
        self.reached = now
        try:
            items = self.reachability()
            self.reach_error = None
        except Exception as error:  # Probing is best effort.
            self.reach_error = f"VMs, forwards and sites couldn't be checked: {error}"
            return None
        return items

    def evaluate(self):
        now = self.clock()
        with self.lock:
            settings = json.loads(json.dumps(self.data["settings"]))
        found, looked = self.findings(settings, now)
        reached = self.reach(settings, now)
        if reached is not None:  # As above: a forward or site that was removed is gone.
            with self.lock:
                looked |= {key for key in self.data["active"] if key.startswith("reach:")}
        for key, title, detail, bad in reached or []:
            looked.add(key)
            if bad:
                found[key] = (title, detail, "reach", None)
        with self.lock:
            active = self.data["active"]
            for key in looked:
                if key not in found:
                    if key in active:
                        self.resolve(key, now)
                    continue
                title, detail, source, rule = found[key]
                alert = active.get(key)
                if alert is None:
                    alert = active[key] = {"title": title, "since": now, "source": source, "firing": False, "times": 0}
                alert.update(title=title, detail=detail, seen=now)
                alert["times"] = alert.get("times", 0) + 1
                # Checked once a minute: a threshold is over at as many checks in a row as its minutes.
                needed = {"rule": rule and rule["minutes"], "check": 1, "reach": REACH_TIMES, "schedule": 1}[source]
                ready = alert["times"] >= needed
                if source == "rule":
                    alert["minutes"] = rule["minutes"]
                if not alert["firing"] and ready:
                    alert.update(firing=True, firedAt=now)
                    self.event("fired", title, detail, key)
                    self.announce(key, alert, "firing", now)
            # Threshold alerts with no figures for long (a VM that stopped) go too.
            for key, alert in list(active.items()):
                if alert.get("source") == "rule" and key not in looked and now - alert.get("seen", now) > UNKNOWN_SECONDS:
                    self.resolve(key, now, "No figures for ten minutes")
            watched = self.watched(settings)
            for key in [key for key in active if not watched(key)]:
                del active[key]
            self.data["silences"] = {key: until for key, until in self.data["silences"].items()
                                     if key in active and until > now}
            self.release(now)
            self.evaluated = now
        self.flush(now)
        self.save()

    def resolve(self, key, now, why=""):
        alert = self.data["active"].pop(key)
        if not alert.get("firing"):
            return
        self.event("resolved", alert["title"], why, key)
        if alert.get("announced"):  # Only what was sent is resolved by a message.
            self.announce(key, alert, "resolved", now)

    def announce(self, key, alert, state, now):
        """Queue a message about an alert, unless it's held; held firing alerts are sent by release()."""
        if state == "firing":
            why = self.held(key, now)
            if why:
                alert["announced"] = False
                self.event("held", alert["title"], "Maintenance is on" if why == "maintenance" else "Silenced", key)
                return
            alert["announced"] = True
        self.data["outbox"] = (self.data["outbox"] + [{
            "key": key, "state": state, "title": alert["title"], "detail": alert.get("detail") or "",
            "since": iso(alert["since"]), "tries": 0, "due": now, "channels": None}])[-MAX_OUTBOX:]

    def release(self, now):
        """Send firing alerts that were held, once nothing holds them."""
        for key, alert in self.data["active"].items():
            if alert.get("firing") and not alert.get("announced") and not self.held(key, now):
                self.announce(key, alert, "firing", now)

    def flush(self, now):
        """Send what's due, at most MAX_ITEMS in a message, and keep what failed for another try."""
        with self.lock:
            due = [item for item in self.data["outbox"] if item["due"] <= now]
            if not due:
                return
            groups = {}
            for item in due:
                groups.setdefault(tuple(item["channels"] or ()), []).append(item)
        for channels, items in groups.items():
            for start in range(0, len(items), MAX_ITEMS):
                self.deliver(list(channels) or None, items[start:start + MAX_ITEMS], now)

    def deliver(self, channels, items, now):
        message = [{key: item[key] for key in ("state", "title", "detail", "since")} for item in items]
        try:
            results = self.send(message, channels)
        except Exception as error:  # The agent isn't there, or refused: try again later.
            results = {channel: str(error) for channel in channels or ("agent",)}
        with self.lock:
            failed = [channel for channel, error in results.items() if error]
            sent = [channel for channel, error in results.items() if not error]
            summary = ", ".join(item["title"] for item in items)
            if not results:
                self.event("unsent", summary, "No webhook or email is set up: set one up on this page.")
            if sent:
                self.event("sent", summary, f"By {' and '.join(sent)}.")
            for item in items:
                self.data["outbox"].remove(item)
            for item in items if failed else []:
                errors = "; ".join(f"{channel}: {results[channel]}" for channel in failed)
                if item["tries"] >= len(RETRIES):
                    self.event("gave-up", item["title"], f"Couldn't send it after {item['tries'] + 1} tries. {errors}",
                               item["key"])
                    continue
                again = {**item, "tries": item["tries"] + 1, "due": now + RETRIES[item["tries"]],
                         "channels": None if "agent" in failed else failed}
                self.data["outbox"].append(again)
                if item["tries"] == 0:
                    self.event("failed", item["title"], f"{errors}. It's tried again in a minute, then less often.",
                               item["key"])

    def start(self):
        def loop():
            while not self.stop.wait(EVALUATE_SECONDS):
                try:
                    self.evaluate()
                except Exception as error:  # Never let the thread die: the next minute may do better.
                    self.log(f"Alerts: {error}")
        threading.Thread(target=loop, name="alerts", daemon=True).start()
