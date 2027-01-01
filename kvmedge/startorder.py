"""Starting VMs in order when the host boots, with a pause after each, for the agent.

libvirt's own autostart starts every VM at once. A VM in KVM Edge's start order has libvirt's
autostart turned off instead, and the agent starts it once per boot (it compares the kernel's boot
ID, so restarting the agent never starts VMs again), after the one before it, waiting that one's
delay first: a database before the application that needs it, say.
"""

import json
import os
from pathlib import Path
import tempfile
import threading
import time
from datetime import datetime, timezone

from .machines import INACTIVE, VmError
from .vms import UUID


BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
MAX_ITEMS = 64
MAX_DELAY = 600  # Seconds to wait after starting one VM.
LIBVIRT_WAIT = 120  # Seconds to wait for libvirt to answer after boot.


def read_boot_id():
    try:
        return BOOT_ID.read_text().strip() or None
    except OSError:
        return None


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class StartOrder:
    def __init__(self, path, machines, boot_id=read_boot_id, sleep=time.sleep, clock=time.time, log=print):
        self.path = Path(path)
        self.machines = machines
        self.boot_id, self.sleep, self.clock, self.log = boot_id, sleep, clock, log
        self.lock = threading.Lock()
        self.data = self.load()

    def load(self):
        data = {"items": [], "boot": None, "lastRun": None}
        try:
            saved = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return data
        if isinstance(saved, dict):
            items = saved.get("items") if isinstance(saved.get("items"), list) else []
            data["items"] = [{"uuid": item["uuid"], "delay": item["delay"]} for item in items
                             if isinstance(item, dict) and isinstance(item.get("uuid"), str) and UUID.fullmatch(item["uuid"])
                             and type(item.get("delay")) is int and 0 <= item["delay"] <= MAX_DELAY][:MAX_ITEMS]
            data["boot"] = saved.get("boot") if isinstance(saved.get("boot"), str) else None
            data["lastRun"] = saved.get("lastRun") if isinstance(saved.get("lastRun"), dict) else None
        return data

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=self.path.parent, prefix=".start-order-")
        try:
            with os.fdopen(handle, "w") as file:
                json.dump(self.data, file)
            os.replace(name, self.path)
        except BaseException:
            os.unlink(name)
            raise

    def state(self):
        with self.lock:
            return {"items": [dict(item) for item in self.data["items"]], "lastRun": self.data["lastRun"],
                    "maxDelay": MAX_DELAY}

    def set(self, items):
        """Replace the order. Each VM in it has libvirt's autostart turned off, as the agent starts it."""
        if not isinstance(items, list) or len(items) > MAX_ITEMS:
            raise VmError(f"Send up to {MAX_ITEMS} VMs, in the order they start.")
        clean, seen = [], set()
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("uuid"), str) or not UUID.fullmatch(item["uuid"]):
                raise VmError("Each VM in the order needs its UUID.")
            if type(item.get("delay")) is not int or not 0 <= item["delay"] <= MAX_DELAY:
                raise VmError(f"Wait from 0 to {MAX_DELAY} seconds after a VM starts.")
            if item["uuid"] in seen:
                raise VmError("A VM is in the order twice.")
            seen.add(item["uuid"])
            clean.append({"uuid": item["uuid"], "delay": item["delay"]})
        notes, found = [], []
        for item in clean:
            vm = self.machines.find(item["uuid"])
            if not vm["persistent"]:
                raise VmError(f"{vm['name']} only exists while it runs, so it can't start at boot.")
            found.append(vm)
        for vm in found:
            if vm["autostart"]:
                self.machines.must(f"Couldn't turn off libvirt's autostart for {vm['name']}", "autostart", "--disable",
                                   vm["uuid"])
                notes.append(f"{vm['name']} no longer starts with libvirt's autostart: KVM Edge starts it, in order.")
        with self.lock:
            self.data["items"] = clean
            self.save()
        self.log(f"Start order: {', '.join(vm['name'] for vm in found) or 'none'}")
        return {"startOrder": self.state(), "notes": notes}

    def forget(self, uuid):
        with self.lock:
            kept = [item for item in self.data["items"] if item["uuid"] != uuid]
            if len(kept) != len(self.data["items"]):
                self.data["items"] = kept
                self.save()

    def at_boot(self):
        """Start the VMs in order, in a thread, if this is the first time since the host booted."""
        boot = self.boot_id()
        with self.lock:
            if boot is None or boot == self.data["boot"] or not self.data["items"]:
                if boot and boot != self.data["boot"]:
                    self.data["boot"] = boot
                    self.save()
                return None
            self.data["boot"] = boot
            self.save()
        thread = threading.Thread(target=self.run, args=(boot,), name="start-order", daemon=True)
        thread.start()
        return thread

    def run(self, boot):
        waited = 0
        while self.machines.virsh("list").returncode != 0 and waited < LIBVIRT_WAIT:
            self.sleep(5)
            waited += 5
        with self.lock:
            items = [dict(item) for item in self.data["items"]]
        results = []
        for index, item in enumerate(items):
            try:
                vm = self.machines.find(item["uuid"])
                if vm["state"] not in INACTIVE:
                    results.append({"uuid": item["uuid"], "name": vm["name"], "result": "already running"})
                    continue
                self.machines.power(item["uuid"], "start")
                results.append({"uuid": item["uuid"], "name": vm["name"], "result": "started"})
                self.log(f"Start order: started {vm['name']}")
            except VmError as error:
                results.append({"uuid": item["uuid"], "name": None, "result": "failed", "error": str(error)})
                self.log(f"Start order: {error}")
                continue
            if item["delay"] and index < len(items) - 1:
                self.sleep(item["delay"])
        with self.lock:
            self.data["lastRun"] = {"boot": boot, "at": iso(self.clock()), "results": results}
            self.save()
