"""What a running VM's guest says about itself through the QEMU guest agent, and the few safe
things asked of it: shut down or reboot from inside, set its clock, thaw its filesystems.

Everything goes through virsh with fixed arguments; the one raw agent command, asking whether
the filesystems are frozen, is a constant.
"""

import json
from xml.etree import ElementTree as ET

from .machines import VmError
from .snapshots import guest_agent


ACTIONS = {
    "shutdown": (("shutdown", "--mode", "agent"), "shut down"),
    "reboot": (("reboot", "--mode", "agent"), "reboot"),
    "sync-time": (("domtime", "--sync"), "set the clock of"),
    "thaw": (("domfsthaw",), "thaw the filesystems of"),
}
FREEZE_STATUS = '{"execute":"guest-fsfreeze-status"}'
RUNNING = {"running", "idle", "blocked"}
MAX_ITEMS = 64  # Filesystems, users or interfaces listed.


def number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_guestinfo(text):
    """`virsh guestinfo` (key : value lines) as the parts the UI shows."""
    fields = {}
    for line in (text or "").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            fields[key.strip()] = value.strip()

    def items(prefix, keys):
        count = min(number(fields.get(f"{prefix}.count")) or 0, MAX_ITEMS)
        return [{name: fields.get(f"{prefix}.{index}.{key}") for name, key in keys.items()} for index in range(count)]
    filesystems = items("fs", {"name": "name", "mountpoint": "mountpoint", "type": "fstype",
                               "totalBytes": "total-bytes", "usedBytes": "used-bytes"})
    for item in filesystems:
        item["totalBytes"], item["usedBytes"] = number(item["totalBytes"]), number(item["usedBytes"])
    users = items("user", {"name": "name", "domain": "domain", "since": "login-time"})
    for item in users:
        item["since"] = number(item["since"])  # Milliseconds since 1970.
    os = {name: fields.get(f"os.{key}") for name, key in (("id", "id"), ("name", "name"), ("prettyName", "pretty-name"),
                                                            ("version", "version"), ("kernel", "kernel-release"),
                                                            ("machine", "machine"))}
    return {"os": os if any(os.values()) else None, "hostname": fields.get("hostname"),
            "timezone": {"name": fields.get("timezone.name"), "offset": number(fields.get("timezone.offset"))}
            if "timezone.offset" in fields or "timezone.name" in fields else None,
            "filesystems": filesystems, "users": users}


def parse_domifaddr(text):
    """`virsh domifaddr --source agent` as [{name, mac, addresses: [{family, address}]}], without loopback."""
    found = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) != 4 or parts[0] == "Name" or set(line.strip()) <= {"-"}:
            continue
        name, mac, family, address = parts
        if name != "-" or not found:
            found.append({"name": name, "mac": mac.lower() if mac != "-" else None, "addresses": []})
        found[-1]["addresses"].append({"family": family, "address": address})
    return [item for item in found if item["name"] != "lo" and item["mac"] != "00:00:00:00:00:00"][:MAX_ITEMS]


class Guest:
    def __init__(self, machines):
        self.machines = machines

    def agent_state(self, vm):
        """connected, disconnected, or None (no agent channel), from the running definition."""
        if vm["state"] not in RUNNING:
            return None
        text = self.machines.must(f"Couldn't read {vm['name']}'s settings", "dumpxml", vm["uuid"])
        return guest_agent(ET.fromstring(text))

    def info(self, uuid):
        vm = self.machines.find(uuid)
        found = {"running": vm["state"] in RUNNING, "agent": None, "os": None, "hostname": None, "timezone": None,
                 "filesystems": [], "users": [], "interfaces": [], "frozen": None, "problem": None}
        state = found["agent"] = self.agent_state(vm)
        if state != "connected":
            return found
        result = self.machines.virsh("guestinfo", uuid)
        if result.returncode == 0:
            found.update(parse_guestinfo(result.stdout))
        else:
            found["problem"] = "The guest agent didn't answer: it may be starting, or too old to describe the guest."
        result = self.machines.virsh("domifaddr", uuid, "--source", "agent")
        if result.returncode == 0:
            found["interfaces"] = parse_domifaddr(result.stdout)
        result = self.machines.virsh("qemu-agent-command", uuid, FREEZE_STATUS, "--timeout", "5")
        if result.returncode == 0:
            try:
                found["frozen"] = json.loads(result.stdout).get("return") == "frozen"
            except (ValueError, AttributeError):
                pass
        return found

    def act(self, uuid, action):
        if not isinstance(action, str) or action not in ACTIONS:
            raise VmError(f"Ask the guest to: {', '.join(ACTIONS)}.")
        vm = self.machines.find(uuid)
        command, verb = ACTIONS[action]
        if vm["state"] not in RUNNING:
            raise VmError(f"{vm['name']} isn't running.")
        state = self.agent_state(vm)
        if state is None:
            raise VmError(f"{vm['name']} has no guest agent channel. Add one with the QEMU guest agent device.")
        if state != "connected":
            raise VmError(f"{vm['name']}'s guest agent isn't answering. Install and start qemu-guest-agent in it.")
        self.machines.must(f"Couldn't {verb} {vm['name']}", command[0], uuid, *command[1:])
        self.machines.log(f"VM {vm['name']} ({uuid}): guest {action}")
        notes = {"shutdown": f"{vm['name']}'s guest is shutting down.", "reboot": f"{vm['name']}'s guest is restarting.",
                 "sync-time": f"{vm['name']}'s clock is set from the host's.",
                 "thaw": f"{vm['name']}'s filesystems are thawed: writes go ahead again."}
        return {"vm": {"uuid": uuid, "name": vm["name"]}, "notes": [notes[action]]}
