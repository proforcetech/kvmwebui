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
from pathlib import Path

import os
import socket

from . import dockerobjects, hostinfo
from .docker import DockerError
from .machines import VmError
from .tasks import EXCLUSIVE, TaskError

DELETE, CHANGE, KEEP = "delete", "change", "keep"
PREVIEWED = ("vm-delete", "vm-snapshot-revert", "volume-delete", "docker-prune", "docker-stack-remove",
             "docker-stack-delete-kept", "docker-volume-remove", "host-power")
COMES_BACK = ("always", "unless-stopped")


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
        elif what == "unused-images":
            used = {container.get("ImageID") for container in containers}
            images = docker.request("GET", "/images/json")
            gone = sorted((image["Id"], ", ".join(tag for tag in image.get("RepoTags") or [] if tag != "<none>:<none>"))
                          for image in images if image["Id"] not in used)
            size = sum(image.get("Size") or 0 for image in images if image["Id"] not in used)
            changes = [item(DELETE, f"Image {tags}" if tags else f"Unnamed image {image.removeprefix('sha256:')[:12]}")
                       for image, tags in gone]
            changes.append(item(KEEP, "Every image a container uses, even a stopped one"))
            title = "Remove unused images"
            warnings = [f"About {size // 1024 ** 2} MiB is freed. Images you need again are pulled again."] if gone else []
        elif what == "build-cache":
            cache = (docker.request("GET", "/system/df", timeout=120) or {}).get("BuildCache") or []
            unused = [entry for entry in cache if not entry.get("InUse")]
            size = sum(entry.get("Size") or 0 for entry in unused)
            changes = ([item(DELETE, f"{len(unused)} build cache entr{'y' if len(unused) == 1 else 'ies'}, about "
                                     f"{size // 1024 ** 2} MiB")] if unused else [])
            changes.append(item(KEEP, "Images, and cache a build is using now"))
            title = "Clear the build cache"
            warnings = ["The next builds start from scratch, and take longer."] if unused else []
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
            raise DockerError("Choose what to clean up: images, unused-images, build-cache or containers.")
        if len(changes) == 1:
            warnings.append("There's nothing to remove.")
        return {"title": title, "changes": changes, "warnings": warnings, "state": {}}

    def docker_stack_remove(self, name, volumes, files):
        """Containers and networks go. Named volumes, the stack's directory and data bind-mounted from it
        go only if asked; data bind-mounted from elsewhere is never deleted."""
        agent = self.agent
        directory, listed = agent.stacks.remove_plan(name, volumes, files)
        agent.tasks.check({f"stack:{name}": EXCLUSIVE}, error=DockerError, doing=f"remove {name}")
        label = json.dumps({"label": [f"com.docker.compose.project={name}"]})
        found = agent.docker.request("GET", "/containers/json", {"all": "1", "filters": label})
        containers = sorted(agent.docker.name(container) for container in found)
        inside, outside = set(), set()
        root = directory.resolve()
        for container in found:
            for mount in container.get("Mounts") or []:
                if mount.get("Type") != "bind" or not mount.get("Source"):
                    continue
                source = Path(mount["Source"])
                try:
                    inside.add(str(source.resolve().relative_to(root)))
                except ValueError:
                    outside.add(str(source))
        named = sorted(volume["Name"] for volume in agent.docker.request("GET", "/volumes", {"filters": label})
                       .get("Volumes") or [])
        changes = [item(DELETE, f"Container {container}") for container in containers]
        changes.append(item(DELETE, "Its networks"))
        if files:
            changes.append(item(DELETE, f"Its directory {directory}, with {', '.join(listed)}"))
        else:
            changes.append(item(KEEP, f"Its compose file, .env and directory ({', '.join(listed)}), set aside "
                                      f"in {directory.parent / '.removed'}, to restore or delete later"))
        changes += [item(DELETE if files else KEEP, f"Data bind-mounted from ./{path}, in its directory")
                    for path in sorted(inside) if path != "."]
        changes += [item(KEEP, f"Data bind-mounted from {path}: KVM Edge never deletes files outside the stack's directory")
                    for path in sorted(outside)]
        project = agent.stacks.project_directory(name)
        if project and not Path(project).resolve().is_relative_to(root):
            changes.append(item(KEEP, f"Its project directory {project}, with the files it was adopted from: KVM Edge "
                                      "never deletes files outside the stack's directory"))
        changes += [item(DELETE if volumes else KEEP, f"Volume {volume}") for volume in named]
        warnings = (["Deleted data can't be got back. Back up anything you'll need first."]
                    if (volumes and named) or files else [])
        return {"title": f"Remove {name}", "changes": changes, "warnings": warnings, "state": {}}

    def docker_volume_remove(self, name):
        found = dockerobjects.volume_plan(self.agent.docker, name)
        project = (found.get("Labels") or {}).get("com.docker.compose.project")
        warnings = ["Deleted data can't be got back. Back up anything you'll need first."]
        if project:
            warnings.append(f"It belongs to the stack {project}, which makes it again, empty, when it next starts.")
        return {"title": f"Delete the volume {name}", "changes": [item(DELETE, f"Volume {name}, with every file in it")],
                "warnings": warnings, "state": {}}

    def docker_stack_delete_kept(self, id):
        agent = self.agent
        path, name = agent.stacks.kept_path(id)
        agent.tasks.check({f"stack:{name}": EXCLUSIVE}, error=DockerError, doing=f"delete what was kept of {name}")
        listed = sorted(entry.name for entry in path.iterdir())
        return {"title": f"Delete what was kept of {name}",
                "changes": [item(DELETE, f"{path}, with {', '.join(listed) or 'nothing in it'}")],
                "warnings": ["Deleted data can't be got back. Back up anything you'll need first."], "state": {}}

    # ---------- the host

    def host_power(self, action, hostname):
        """What restarting or shutting down the host stops, and what comes back by itself."""
        agent = self.agent
        if action not in ("reboot", "poweroff"):
            raise VmError("The host can be restarted (reboot) or shut down (poweroff).")
        name = socket.gethostname()
        if not isinstance(hostname, str) or hostname.strip() != name:
            raise VmError(f"Type this host's name, {name}, to confirm.")
        busy = agent.tasks.busy()
        if busy:
            raise VmError(f"Wait for {', '.join(busy)} to finish, or cancel it, first.")
        if agent.state.data["pending"]:
            raise VmError("A network change is waiting to be confirmed. Confirm it or roll it back first.")
        restart = action == "reboot"
        changes = [item(CHANGE, f"{name} {'restarts' if restart else 'shuts down'}. KVM Edge, its web UI and SSH are "
                                + ("unavailable until it's back, usually in a minute or two." if restart else
                                   "unavailable until it's powered on again, at the machine or through its management "
                                   "controller."))]
        warnings = []
        listed = agent.machines.virsh("list", "--name")
        running = sorted(line.strip() for line in listed.stdout.splitlines() if line.strip()) if listed.returncode == 0 else []
        autostart = agent.machines.virsh("list", "--all", "--name", "--autostart")
        autostart = {line.strip() for line in autostart.stdout.splitlines()} if autostart.returncode == 0 else set()
        guests = hostinfo.libvirt_guests(agent.host_tree, agent.unit_enabled("libvirt-guests")) if running else None
        back = " when the host is back" if restart else " when the host is next started"
        for vm in running:
            if guests["enabled"]:
                again = guests["onBoot"] == "start" or vm in autostart
                if guests["onShutdown"] == "suspend":
                    text = f"VM {vm} is saved to disk with its memory" + (f", and carries on where it was{back}" if again
                                                                          else ", and stays saved until it's started")
                else:
                    text = f"VM {vm} is shut down from inside, as with its power button" + (
                        f", and started again{back}" if again else ", and stays off")
            else:
                text = f"VM {vm} is stopped without shutting down, like pulling its plug" + (
                    f", and started again{back}, as it starts with the host" if vm in autostart else ", and stays off")
            changes.append(item(CHANGE, text))
        if running and not guests["enabled"]:
            warnings.append("libvirt-guests isn't enabled, so running VMs aren't shut down cleanly, and may lose what they "
                            "hadn't written to disk. Shut them down first, or enable it: "
                            "sudo systemctl enable --now libvirt-guests")
        if os.path.exists(agent.docker.socket_path):
            try:
                for found in agent.docker.request("GET", "/containers/json") or []:
                    detail = agent.docker.request("GET", f"/containers/{found['Id']}/json") or {}
                    policy = ((detail.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no"
                    container = (found.get("Names") or ["/" + found["Id"][:12]])[0].lstrip("/")
                    changes.append(item(CHANGE, f"Container {container} stops, " + (
                        f"and Docker starts it again{back}" if policy in COMES_BACK else
                        f"and stays stopped: its restart policy is {policy}")))
            except (DockerError, OSError):
                warnings.append("Docker didn't answer, so its containers aren't listed. They stop with the host.")
        return {"title": f"{'Restart' if restart else 'Shut down'} {name}", "changes": changes, "warnings": warnings,
                "state": {}}

