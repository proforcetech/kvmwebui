"""`kvm-edge status|start|stop|restart`: KVM Edge's own services, from the command line.

    kvm-edge status
    kvm-edge start
    kvm-edge stop [--force | --wait [MINUTES]]
    kvm-edge restart [--force | --wait [MINUTES]]

KVM Edge is two services: the agent (root, which applies changes) and the web
UI. Stopping them stops only KVM Edge. VMs, containers and websites carry on, and
so do KVM Edge's firewall rules and port forwards, which a third unit
(kvm-edge-firewall) keeps loaded; restarting it would drop them for a moment, so
it's only ever started here. Stopped services start again at boot.

Stopping or restarting interrupts what the agent is doing: a backup or restore,
a download, an image pull, a stack being brought up, and the wait for a change
to be confirmed, which is then rolled back when the agent starts again. These
are listed and the stop refused, unless --force. With --wait, the agent is put in
maintenance instead: it refuses new tasks and applies and holds scheduled backups
back, and the stop waits for what's under way to finish, up to MINUTES (60 by
default). Maintenance ends when the agent restarts, or by itself after that.

Standalone, like the updater: it reads the agent's socket and calls systemctl,
but imports nothing else from KVM Edge.
"""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request


AGENT, UI, FIREWALL = "kvm-edge-agent.service", "kvm-edge-ui.service", "kvm-edge-firewall.service"
AGENT_SOCKET = Path("/run/kvm-edge/agent.sock")
DEFAULTS = Path("/etc/default/kvm-edge")
DEFAULT_PORT = 8080
HEALTHY_SECONDS = 30
WAIT_MINUTES = 60
POLL_SECONDS = 10
DOING = {"stop": ("Stopping", "stopped", "stop"), "restart": ("Restarting", "restarted", "restart"),
         "update": ("Updating", "updated", "update"), "restore": ("Restoring", "restored", "restore"),
         "rollback": ("Rolling back", "rolled back", "roll back")}


class ServiceError(Exception):
    pass


def read_port(path=DEFAULTS):
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return DEFAULT_PORT
    for line in lines:
        key, _, value = line.partition("=")
        if key.strip() == "KVM_EDGE_PORT" and value.strip().strip("\"'").isdigit():
            return int(value.strip().strip("\"'"))
    return DEFAULT_PORT


# Who's asking, for the agent's audit log: someone on the host itself, with this command.
ACTOR = {"kind": "local", "name": "kvm-edge command", "via": "command line", "address": None, "session": None}


def ask_agent(path, command, timeout=10, arguments=None):
    """One request to the agent, as the UI makes them: a line of JSON each way."""
    request = {"command": command, **(arguments or {})}
    if arguments is not None:
        request["context"] = {"actor": ACTOR}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(str(path))
        connection.sendall(json.dumps(request).encode() + b"\n")
        reply = b""
        while not reply.endswith(b"\n") and len(reply) < 16 * 1024 * 1024:
            chunk = connection.recv(65536)
            if not chunk:
                break
            reply += chunk
    return json.loads(reply)


def answers(port, timeout=3):
    """Whether the UI answers HTTP on its port: any answer, even an error page, means it's up."""
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=timeout).close()
    except urllib.error.HTTPError:
        pass
    except (OSError, ValueError):
        return False
    return True


class Service:
    def __init__(self, run=subprocess.run, agent=AGENT_SOCKET, defaults=DEFAULTS, prefix=Path("/opt/kvm-edge"),
                 ask=ask_agent, answers=answers, sleep=time.sleep, clock=time.monotonic, out=sys.stdout,
                 euid=os.geteuid):
        self.run, self.agent, self.prefix = run, Path(agent), Path(prefix)
        self.port = read_port(defaults)
        self.ask, self.answers, self.sleep, self.clock, self.out, self.euid = ask, answers, sleep, clock, out, euid

    def say(self, text=""):
        print(text, file=self.out, flush=True)

    def systemctl(self, *arguments):
        try:
            return self.run(["systemctl", *arguments], capture_output=True, text=True)
        except OSError as error:
            raise ServiceError(f"Couldn't run systemctl: {error.strerror or error}.") from None

    def active(self, unit):
        return self.systemctl("is-active", "--quiet", unit).returncode == 0

    def installed(self):
        return self.systemctl("cat", AGENT).returncode == 0

    def need_root(self, command):
        if self.euid() != 0:
            raise ServiceError(f"Run it as root: sudo kvm-edge {command}")
        if not self.installed():
            raise ServiceError("KVM Edge's services aren't installed here. Install them with: sudo ./install.sh")

    # ---------- what a stop would interrupt

    def busy(self):
        """What the agent is doing that a stop would interrupt, in words; None if the agent can't be asked."""
        try:
            status = self.ask(self.agent, "status")
            listing = self.ask(self.agent, "task-list")
            if listing.get("ok") is False:  # An agent from before the task list, such as one being updated.
                return self.busy_before_tasks(status)
        except (OSError, ValueError, AttributeError):
            return None
        found = self.pending(status)
        for task in listing.get("tasks") or []:
            if task.get("state") in ("queued", "running"):
                found.append(f"{task.get('title')} ({'waiting' if task.get('state') == 'queued' else 'running'})")
        return found

    @staticmethod
    def pending(status):
        pending = status.get("pending")
        if not pending:
            return []
        return [f"change {pending.get('revision')}, waiting to be confirmed ({pending.get('secondsLeft')}s "
                "left). It's rolled back when the agent starts again."]

    def busy_before_tasks(self, status):
        """busy(), asking each part of an older agent for its jobs."""
        try:
            backups = self.ask(self.agent, "backup-state").get("backups") or {}
            downloads = self.ask(self.agent, "storage-jobs")
            docker = self.ask(self.agent, "docker-state").get("docker") or {}
        except (OSError, ValueError, AttributeError):
            return None
        found = self.pending(status)
        for job in backups.get("jobs") or []:
            if job.get("state") in ("queued", "running"):
                what = "restore" if job.get("kind") == "restore" else "backup"
                found.append(f"{what} of {job.get('vm')} ({job.get('state')})")
        for job in downloads.get("jobs") or []:
            if job.get("state") == "running":
                found.append(f"{job.get('kind') or 'download'} of {job.get('name')} to pool {job.get('pool')}")
        for job in docker.get("jobs") or []:
            if job.get("state") == "running":
                found.append(f"pull of {job.get('reference')}")
        for job in docker.get("stackJobs") or []:
            if job.get("state") == "running":
                found.append(f"stack {job.get('stack')}: {job.get('action')}")
        return found

    def check_idle(self, command, force, wait=None):
        """Refuse to interrupt work under way, unless forced; with wait, let it finish first.
        True when the agent was put in maintenance, which the caller ends with resume() if it stops short."""
        if wait is not None and not force:
            return self.drain(command, wait)
        found = self.busy()
        if found and not force:
            doing, _done, verb = DOING[command]
            raise ServiceError(f"{doing} KVM Edge now would interrupt:\n" + "".join(f"  - {item}\n" for item in found)
                               + f"Wait for them to finish, which --wait does, or {verb} anyway with --force.")
        for item in found or []:
            self.say(f"Interrupting: {item}")
        return False

    def drain(self, command, minutes):
        """Put the agent in maintenance and wait up to minutes for what's under way."""
        doing, done, verb = DOING[command]
        reason = f"KVM Edge is about to {verb}."
        try:
            reply = self.ask(self.agent, "maintenance",
                             arguments={"on": True, "reason": reason, "minutes": minutes + 15})
        except (OSError, ValueError, AttributeError):
            return False  # The agent isn't running, or can't be asked: there's nothing to wait for.
        paused = reply.get("ok") is not False
        if not paused:  # An agent from before maintenance: it can't hold new work back.
            self.say("This agent can't hold new tasks back, so waiting only for what's under way now.")
        deadline, reported = self.clock() + minutes * 60, None
        while True:
            found = self.busy()
            if not found:
                if reported:
                    self.say("Everything under way has finished.")
                return paused
            if self.clock() >= deadline:
                if paused:
                    self.resume()
                raise ServiceError(f"After {minutes} minutes, these are still under way:\n"
                                   + "".join(f"  - {item}\n" for item in found)
                                   + f"KVM Edge wasn't {done}, and takes on new tasks again. Wait longer with "
                                     f"--wait MINUTES, or {verb} anyway with --force.")
            if found != reported:
                self.say(f"Waiting{' (new tasks wait too)' if paused else ''} for:")
                for item in found:
                    self.say(f"  - {item}")
                reported = found
            self.sleep(POLL_SECONDS)

    def resume(self):
        """End maintenance, as when a stop or update didn't go ahead after all."""
        try:
            self.ask(self.agent, "maintenance", arguments={"on": False, "reason": None, "minutes": None})
        except (OSError, ValueError, AttributeError):
            pass

    # ---------- commands

    def healthy(self):
        deadline = self.clock() + HEALTHY_SECONDS
        while True:
            if self.active(AGENT) and self.active(UI) and self.answers(self.port):
                return True
            if self.clock() >= deadline:
                return False
            self.sleep(1)

    def started(self, verb):
        if not self.healthy():
            raise ServiceError(f"KVM Edge didn't come up within {HEALTHY_SECONDS} seconds of being {verb}. Check: "
                               "journalctl -u kvm-edge-agent -u kvm-edge-ui -n 50")
        self.say(f"KVM Edge is running on 127.0.0.1:{self.port}.")

    def start(self):
        self.need_root("start")
        if self.active(AGENT) and self.active(UI):
            self.say(f"KVM Edge is already running on 127.0.0.1:{self.port}.")
            return 0
        # The firewall unit first, should it have been stopped: it keeps port forwards and VM rules loaded.
        result = self.systemctl("start", FIREWALL, AGENT, UI)
        if result.returncode != 0:
            raise ServiceError(f"systemctl couldn't start KVM Edge: {result.stderr.strip() or 'no reason given'}. "
                               "Check: journalctl -u kvm-edge-agent -u kvm-edge-ui -n 50")
        self.started("started")
        return 0

    def stop(self, force=False, wait=None):
        self.need_root("stop")
        if not self.active(AGENT) and not self.active(UI):
            self.say("KVM Edge isn't running.")
            return 0
        paused = self.check_idle("stop", force, wait)
        result = self.systemctl("stop", UI, AGENT)
        if result.returncode != 0:
            if paused:
                self.resume()
            raise ServiceError(f"systemctl couldn't stop KVM Edge: {result.stderr.strip() or 'no reason given'}.")
        self.say("KVM Edge is stopped. VMs, containers, websites and port forwards carry on.\n"
                 "It starts again at boot, or now with: sudo kvm-edge start")
        return 0

    def restart(self, force=False, wait=None):
        self.need_root("restart")
        paused = self.check_idle("restart", force, wait)
        # Not the firewall unit: restarting it would take KVM Edge's rules away and back.
        result = self.systemctl("restart", AGENT, UI)
        if result.returncode != 0:
            if paused:
                self.resume()
            raise ServiceError(f"systemctl couldn't restart KVM Edge: {result.stderr.strip() or 'no reason given'}. "
                               "Check: journalctl -u kvm-edge-agent -u kvm-edge-ui -n 50")
        self.started("restarted")
        return 0

    def health(self):
        """Maintenance, and the agent's health checks that aren't ok, if it has them."""
        try:
            reply = self.ask(self.agent, "health")
        except (OSError, ValueError, AttributeError):
            return
        if reply.get("ok") is False:
            return  # An agent from before health checks.
        maintenance = reply.get("maintenance")
        if maintenance:
            self.say(f"  Paused:    {maintenance.get('reason')} New tasks wait, until {maintenance.get('until')} at the latest.")
        wrong = [item for item in reply.get("checks") or [] if item.get("status") in ("warning", "problem")]
        for index, item in enumerate(wrong):
            self.say(f"  {'Health:' if index == 0 else '':<10} {'Problem' if item['status'] == 'problem' else 'Warning'}: "
                     f"{item.get('label')}: {item.get('detail')}")
        if not wrong:
            self.say("  Health:    no problems found")

    def status(self):
        """Exits 0 when KVM Edge is running and answering, 3 when it isn't (as systemctl status does)."""
        try:
            version = (self.prefix / "VERSION").read_text().strip() or "unknown"
        except OSError:
            version = "not installed here"
        agent, ui, rules = self.active(AGENT), self.active(UI), self.active(FIREWALL)
        answering = ui and self.answers(self.port)
        self.say(f"KVM Edge {version}")
        self.say(f"  Web UI:    {'running' if ui else 'stopped'}"
                 + (f", answering on 127.0.0.1:{self.port}" if answering else
                    f", but not answering on 127.0.0.1:{self.port}" if ui else ""))
        self.say(f"  Agent:     {'running' if agent else 'stopped'}")
        self.say(f"  Firewall:  {'KVM Edge rules loaded' if rules else 'KVM Edge rules not loaded'}")
        if agent:
            found = self.busy()
            if found is None:
                self.say("  Working:   (run as root to see what the agent is doing and how it is)")
            for index, item in enumerate(found or []):
                self.say(f"  {'Working:' if index == 0 else '':<10} {item}")
            if found is not None:
                self.health()
        if not (agent and ui):
            self.say("Start it with: sudo kvm-edge start")
        return 0 if agent and answering else 3
