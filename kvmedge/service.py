"""`kvm-edge status|start|stop|restart`: KVM Edge's own services, from the command line.

    kvm-edge status
    kvm-edge start
    kvm-edge stop [--force]
    kvm-edge restart [--force]

KVM Edge is two services: the agent (root, which applies changes) and the web
UI. Stopping them stops only KVM Edge. VMs, containers and websites carry on, and
so do KVM Edge's firewall rules and port forwards, which a third unit
(kvm-edge-firewall) keeps loaded; restarting it would drop them for a moment, so
it's only ever started here. Stopped services start again at boot.

Stopping or restarting interrupts what the agent is doing: a backup or restore,
a download, an image pull, a stack being brought up, and the wait for a change
to be confirmed, which is then rolled back when the agent starts again. These
are listed and the stop refused, unless --force.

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


def ask_agent(path, command, timeout=10):
    """One request to the agent, as the UI makes them: a line of JSON each way."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(str(path))
        connection.sendall(json.dumps({"command": command}).encode() + b"\n")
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

    def check_idle(self, command, force):
        found = self.busy()
        if found and not force:
            doing = {"stop": "Stopping", "restart": "Restarting"}[command]
            raise ServiceError(f"{doing} KVM Edge now would interrupt:\n" + "".join(f"  - {item}\n" for item in found)
                               + f"Wait for them to finish, or {command} anyway with --force.")
        for item in found or []:
            self.say(f"Interrupting: {item}")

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

    def stop(self, force=False):
        self.need_root("stop")
        if not self.active(AGENT) and not self.active(UI):
            self.say("KVM Edge isn't running.")
            return 0
        self.check_idle("stop", force)
        result = self.systemctl("stop", UI, AGENT)
        if result.returncode != 0:
            raise ServiceError(f"systemctl couldn't stop KVM Edge: {result.stderr.strip() or 'no reason given'}.")
        self.say("KVM Edge is stopped. VMs, containers, websites and port forwards carry on.\n"
                 "It starts again at boot, or now with: sudo kvm-edge start")
        return 0

    def restart(self, force=False):
        self.need_root("restart")
        self.check_idle("restart", force)
        # Not the firewall unit: restarting it would take KVM Edge's rules away and back.
        result = self.systemctl("restart", AGENT, UI)
        if result.returncode != 0:
            raise ServiceError(f"systemctl couldn't restart KVM Edge: {result.stderr.strip() or 'no reason given'}. "
                               "Check: journalctl -u kvm-edge-agent -u kvm-edge-ui -n 50")
        self.started("restarted")
        return 0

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
                self.say("  Working:   (run as root to see what the agent is doing)")
            for index, item in enumerate(found or []):
                self.say(f"  {'Working:' if index == 0 else '':<10} {item}")
        if not (agent and ui):
            self.say("Start it with: sudo kvm-edge start")
        return 0 if agent and answering else 3
