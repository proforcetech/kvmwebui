"""What a dangerous change would do, worked out before it's made.

For each command here, preview() runs the command's own checks without acting,
and lists what the change deletes, changes and keeps. A check that fails is a
blocker, and nothing can go ahead. The digest is a hash of the preview: the UI
hands out a confirmation bound to it, and just before the change is made the
agent works the preview out again. If the host has changed since, and the
change would now do something else, it's refused and reviewed again.

The preview holds names, paths and IDs, never anything that changes by itself,
such as a container's uptime, so a digest only changes when the outcome would.
"""

import hashlib
import json

from .docker import DockerError
from .machines import VmError
from .tasks import EXCLUSIVE, TaskError

DELETE, CHANGE, KEEP = "delete", "change", "keep"
PREVIEWED = ("vm-delete", "vm-snapshot-revert", "volume-delete", "docker-prune", "docker-stack-remove")


class Changed(Exception):
    """What a reviewed change would do is different now."""


def digest(impact):
    return hashlib.sha256(json.dumps(impact, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def item(effect, text):
    return {"effect": effect, "text": text}


class Previews:
    def __init__(self, agent):
        self.agent = agent

    def preview(self, command, arguments):
        """{"impact", "blockers", "digest"}. With a blocker there's no digest, and nothing to confirm."""
        if command not in PREVIEWED:
            raise VmError(f"KVM Edge can't preview {command}.")
        try:
            impact = getattr(self, command.replace("-", "_"))(**arguments)
        except TypeError as error:
            raise VmError(f"{command} takes other details.") from error
        except (VmError, DockerError, TaskError) as error:
            return {"impact": None, "blockers": [str(error)], "digest": None}
        except OSError as error:  # Docker's socket refusing, say.
            return {"impact": None, "blockers": [f"The host refused: {error.strerror or error}"], "digest": None}
        return {"impact": impact, "blockers": [], "digest": digest(impact)}

    def recheck(self, command, arguments, expected):
        """Just before a reviewed change: refuse it if it would now do something else."""
        found = self.preview(command, arguments)
        if found["blockers"]:
            raise Changed(found["blockers"][0])
        if found["digest"] != expected:
            raise Changed("What this changes is different now. Review it again.")

    # ---------- VMs

    def vm_delete(self, uuid, disks):
        agent = self.agent
        agent.need_vm(uuid, "delete the VM", EXCLUSIVE)
        agent.snapshots.check_delete_vm(uuid)
        vm, deleted, kept = agent.machines.delete_plan(uuid, disks)
        snapshots = sorted(agent.snapshots.existing(uuid))
        changes = [item(DELETE, f"{vm['name']}'s definition in libvirt, its firmware variables and saved state")]
        changes += [item(DELETE, f"Disk {target}: {path}") for target, path in deleted]
        changes += [item(DELETE, f"Snapshot {name}") for name in snapshots]
        changes += [item(KEEP, f"Disk {target}: {path}" if path else f"Disk {target}") for target, path in kept]
        warnings = []
        schedules = sorted(schedule["name"] for schedule in agent.backups.data["schedules"].values()
                           if uuid in (schedule.get("vms") or []))
        if schedules:
            warnings.append(f"Backup schedule{'s' if len(schedules) > 1 else ''} {', '.join(schedules)} "
                            f"{'skip' if len(schedules) > 1 else 'skips'} it from now on.")
        changes.append(item(KEEP, "Its backups, wherever they're kept"))
        return {"title": f"Delete {vm['name']}", "changes": changes, "warnings": warnings,
                "state": {"vm": vm["state"]}}

    def vm_snapshot_revert(self, uuid, name):
        agent = self.agent
        agent.need_vm(uuid, "revert to a snapshot", EXCLUSIVE)
        vm, snapshot = agent.snapshots.snapshot(uuid, name)
        what = "disks, memory and settings" if snapshot["memory"] else "disks and settings"
        after = {"running": "running", "paused": "paused"}.get(snapshot["state"], "shut off")
        now = vm["state"]
        changes = [item(CHANGE, f"{vm['name']}'s {what} go back to snapshot {name}"),
                   item(DELETE, f"Everything changed in {vm['name']} since that snapshot, unless you take a snapshot first")]
        if now != after:
            changes.append(item(CHANGE, f"It's {now} now, and will be {after} afterwards"))
        others = sorted(other for other in agent.snapshots.existing(uuid) if other != name)
        changes += [item(KEEP, f"Snapshot {other}") for other in others]
        return {"title": f"Revert {vm['name']} to {name}", "changes": changes, "warnings": [],
                "state": {"vm": now, "current": agent.machines.virsh("snapshot-current", uuid, "--name").stdout.strip()}}

    # ---------- storage

    def volume_delete(self, pool, name):
        storage = self.agent.storage
        path = storage.volume_delete_plan(pool, name)
        return {"title": f"Delete {name}", "changes": [item(DELETE, f"Volume {name} in pool {pool}: {path}")],
                "warnings": [], "state": {}}

    # ---------- Docker

    def docker_prune(self, what):
        docker = self.agent.docker
        containers = docker.request("GET", "/containers/json", {"all": "1"})
        if what == "images":
            used = {container.get("ImageID") for container in containers}
            images = docker.request("GET", "/images/json", {"filters": json.dumps({"dangling": ["true"]})})
            gone = sorted(image["Id"] for image in images if image["Id"] not in used)
            size = sum(image.get("Size") or 0 for image in images if image["Id"] in gone)
            changes = [item(DELETE, f"Unnamed image {image.removeprefix('sha256:')[:12]}") for image in gone]
            changes.append(item(KEEP, "Every image with a name, and every image a container uses"))
            title = "Remove unnamed images"
            warnings = [f"About {size // 1024 ** 2} MiB is freed."] if gone else []
        elif what == "containers":
            stopped = sorted(((docker.name(container), container.get("Image") or "",
                               (container.get("Labels") or {}).get("com.docker.compose.project"))
                              for container in containers if container.get("State") in ("exited", "created", "dead")))
            changes = [item(DELETE, f"Container {name} ({image})" if image else f"Container {name}")
                       for name, image, _ in stopped]
            changes.append(item(KEEP, "Running and paused containers, images and volumes"))
            title = "Remove stopped containers"
            stacks = sorted({stack for _, _, stack in stopped if stack})
            warnings = [f"Stack{'s' if len(stacks) > 1 else ''} {', '.join(stacks)} "
                        f"{'lose' if len(stacks) > 1 else 'loses'} stopped containers. Starting a stack makes them again."] if stacks else []
        else:
            raise DockerError("Choose images or containers to clean up.")
        if len(changes) == 1:
            warnings.append("There's nothing to remove.")
        return {"title": title, "changes": changes, "warnings": warnings, "state": {}}

    def docker_stack_remove(self, name, volumes):
        agent = self.agent
        directory, files = agent.stacks.remove_plan(name, volumes)
        agent.tasks.check({f"stack:{name}": EXCLUSIVE}, error=DockerError, doing=f"remove {name}")
        label = json.dumps({"label": [f"com.docker.compose.project={name}"]})
        containers = sorted(agent.docker.name(container)
                            for container in agent.docker.request("GET", "/containers/json", {"all": "1", "filters": label}))
        found = agent.docker.request("GET", "/volumes", {"filters": label}).get("Volumes") or []
        named = sorted(volume["Name"] for volume in found)
        changes = [item(DELETE, f"Container {container}") for container in containers]
        changes.append(item(DELETE, "Its networks"))
        changes.append(item(DELETE, f"Its directory {directory}, with {', '.join(files)}"))
        changes += [item(DELETE if volumes else KEEP, f"Volume {volume}") for volume in named]
        return {"title": f"Remove {name}", "changes": changes, "warnings": [], "state": {}}
