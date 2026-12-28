"""The health of the host's physical disks, as their SMART and NVMe logs report it.

smartmontools is optional: without smartctl, health() says so and nothing else changes. Each
disk is read with `smartctl --json -a -n standby`, so a disk that's spun down is left asleep
and reported as such. parse() turns one disk's JSON into a short verdict; Health keeps the
last reading, since reading every disk takes a while and wakes nothing that sleeps.
"""

import json
import threading
import time

from . import hardware

CHECKED = ("HDD", "SSD", "NVMe", "USB")  # Kinds that may answer; optical, virtio and SD cards don't.
MAX_AGE = 6 * 3600  # A reading older than this is read again when health is next asked for.
MIN_GAP = 60  # A refresh asked for sooner than this after the last one gets the last one.
# ATA attributes whose raw count means sectors the disk couldn't read or had to move.
SECTORS = {5: "reallocated sectors", 197: "sectors waiting to be reallocated", 198: "sectors it couldn't read"}
# ATA attributes that count down from 100 as an SSD wears.
WEAR = (231, 233, 177, 202)
NVME_WARNINGS = ((0x01, "its spare blocks are below their threshold"), (0x02, "it's too hot or too cold"),
                 (0x04, "its reliability is degraded by media errors"), (0x08, "it has gone read-only"),
                 (0x10, "its volatile memory backup failed"))


def number(value):
    return value if type(value) is int else None


def parse(name, data, returncode=0):
    """One disk's verdict from smartctl's JSON: {name, status, model, temperature, hours, wear,
    problems}, where status is ok, warning, problem, standby, unsupported or unknown."""
    data = data if isinstance(data, dict) else {}
    found = {"name": name, "status": "ok", "protocol": (data.get("device") or {}).get("protocol"),
             "model": data.get("model_name") or data.get("scsi_model_name"), "serial": data.get("serial_number"),
             "firmware": data.get("firmware_version"), "temperature": None, "hours": None, "wear": None, "problems": []}
    messages = [item.get("string", "") for item in (data.get("smartctl") or {}).get("messages") or []
                if isinstance(item, dict)]
    status = number((data.get("smartctl") or {}).get("exit_status"))
    status = returncode if status is None else status
    if any("STANDBY" in message.upper() or "SLEEP" in message.upper() for message in messages):
        return {**found, "status": "standby", "problems": ["It's spun down. It's read when it's next awake."]}
    if status & 0b11 or not data:
        reason = next((message for message in messages if message), "smartctl couldn't read it.")
        return {**found, "status": "unknown", "problems": [reason]}
    support = data.get("smart_support") or {}
    if support.get("available") is False:
        return {**found, "status": "unsupported", "problems": ["It doesn't report SMART."]}

    problems, warnings = [], []
    if support.get("enabled") is False:
        warnings.append(f"SMART is turned off on it. Turn it on with: sudo smartctl -s on /dev/{name}")
    if (data.get("smart_status") or {}).get("passed") is False:
        problems.append("It reports that it's failing. Copy what's on it somewhere else, and replace it.")
    found["temperature"] = number((data.get("temperature") or {}).get("current"))
    found["hours"] = number((data.get("power_on_time") or {}).get("hours"))

    # ATA attributes.
    for attribute in (data.get("ata_smart_attributes") or {}).get("table") or []:
        if not isinstance(attribute, dict):
            continue
        ident, label = attribute.get("id"), attribute.get("name") or f"attribute {attribute.get('id')}"
        raw = number((attribute.get("raw") or {}).get("value"))
        failed = attribute.get("when_failed")
        if failed == "now":
            problems.append(f"{label} is below its failure threshold.")
        elif failed == "past":
            warnings.append(f"{label} was below its failure threshold in the past.")
        if ident in SECTORS and raw:
            warnings.append(f"{raw} {SECTORS[ident]}.")
        if ident in WEAR and found["wear"] is None and number(attribute.get("value")) is not None \
                and 0 <= attribute["value"] <= 100:
            found["wear"] = 100 - attribute["value"]
    tests = ((data.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table") or []
    if tests and isinstance(tests[0], dict) and (tests[0].get("status") or {}).get("passed") is False:
        warnings.append(f"Its last self-test failed: {(tests[0].get('status') or {}).get('string') or 'no reason given'}.")

    # NVMe's health log.
    log = data.get("nvme_smart_health_information_log")
    if isinstance(log, dict):
        critical = number(log.get("critical_warning")) or 0
        problems += [f"It warns that {text}." for bit, text in NVME_WARNINGS if critical & bit]
        spare, threshold = number(log.get("available_spare")), number(log.get("available_spare_threshold"))
        if spare is not None and threshold is not None and spare < threshold and not critical & 0x01:
            problems.append(f"Its spare blocks are at {spare}%, below its threshold of {threshold}%.")
        if number(log.get("media_errors")):
            warnings.append(f"{log['media_errors']} media errors: data it couldn't read back intact.")
        found["wear"] = number(log.get("percentage_used"))
        found["temperature"] = found["temperature"] if found["temperature"] is not None else number(log.get("temperature"))
        found["hours"] = found["hours"] if found["hours"] is not None else number(log.get("power_on_hours"))

    # SCSI and SAS disks.
    defects = number(data.get("scsi_grown_defect_list"))
    if defects:
        warnings.append(f"{defects} grown defects: blocks it had to replace.")
    endurance = number(data.get("scsi_percentage_used_endurance_indicator"))
    if found["wear"] is None and endurance is not None:
        found["wear"] = endurance
    if found["wear"] is None:
        found["wear"] = number((data.get("endurance_used") or {}).get("current_percent"))

    if found["wear"] is not None and found["wear"] >= 100:
        warnings.append(f"It has used {found['wear']}% of its rated endurance.")
    elif found["wear"] is not None and found["wear"] >= 90:
        warnings.append(f"It has used {found['wear']}% of its rated endurance: plan to replace it.")
    if status & 0b1000 and not problems:  # smartctl's "DISK FAILING" bit, without the JSON saying why.
        problems.append("smartctl reports that it's failing.")
    found["problems"] = problems + warnings
    found["status"] = "problem" if problems else "warning" if warnings else "ok"
    return found


def disks(tree):
    """(name, kind) of the physical disks worth asking."""
    return [(disk["name"], disk["kind"]) for disk in hardware.disks(tree, hardware.vm_devices([]))
            if disk["kind"] in CHECKED and disk["size"]]


def read_all(tree, run, now=time.time):
    """Every disk's verdict. run is Host.run; it raises when smartctl isn't installed."""
    found = []
    for name, kind in disks(tree):
        result = run("smartctl", "--json", "-a", "-n", "standby", f"/dev/{name}", check=False)
        try:
            data = json.loads(result.stdout or "{}")
        except ValueError:
            data = {}
        found.append({**parse(name, data, result.returncode), "kind": kind})
    return {"available": True, "checked": int(now()), "disks": found}


class Health:
    """The last reading of every disk, read again when it's old or asked for."""

    def __init__(self, read, now=time.time):
        self.read, self.now = read, now  # read() -> read_all's answer; it may raise.
        self.lock, self.reading = threading.Lock(), threading.Lock()
        self.last, self.started = None, 0

    def get(self, refresh=False):
        with self.lock:
            last, started = self.last, self.started
        if last is not None and not (refresh and self.now() - started >= MIN_GAP) and self.now() - started < MAX_AGE:
            return last
        with self.reading:  # One reading at a time; a second caller gets the first's.
            with self.lock:
                if self.last is not last:
                    return self.last
                self.started = self.now()
            try:
                found = self.read()
            except Exception as error:  # smartctl isn't installed, or the disks couldn't be listed.
                found = {"available": False, "reason": str(error), "checked": int(self.now()), "disks": []}
            with self.lock:
                self.last = found
            return found

    def cached(self):
        """The last reading without reading again; a stale one is read again in the background."""
        with self.lock:
            last, stale = self.last, self.now() - self.started >= MAX_AGE
        if stale and not self.reading.locked():
            threading.Thread(target=self.get, daemon=True, name="disk-health").start()
        return last


def checks(reading, check):
    """Health checks (checks.check) for disks that warn or fail; none when smartctl is missing."""
    if not reading or not reading.get("available"):
        return []
    found = []
    for disk in reading["disks"]:
        if disk["status"] in ("warning", "problem"):
            label = f"Disk {disk['name']}" + (f" ({disk['model']})" if disk.get("model") else "")
            found.append(check(f"disk-{disk['name']}", "Disk health", label, disk["status"], " ".join(disk["problems"])))
    return found
