"""What a stack's backup holds, and the names its backups have (see backups for how they're encrypted and sent).

A stack's backup is the same kind of file as a VM's (a tar archive, through
zstd when the host has it, encrypted with the backup passphrase, with an index
beside it), with a manifest of its own type:

- the stack's files as KVM Edge keeps them: compose.yaml, the override file,
  the .env (in the clear inside the encrypted archive, so a restore elsewhere
  can use it), and its settings without the Git token, which is sealed with a
  key only this host has;
- the images its containers run, by ID and registry digest, so a restore can
  ask for exactly those.

This is the stack's configuration, not its data: named volumes and bind
mounts aren't in it yet, and a registry image or a container's writable layer
is never a backup of anything.
"""

import json
import re

from .docker import DockerError

STACK_FORMAT = "kvm-edge-stack-backup/1"
STAMP = re.compile(r"[0-9]{8}T[0-9]{6}Z")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
TAG = re.compile(r"manual|[0-9a-f]{8}")
SUFFIX = ".kvmbackup"
MARK = "stack"
MEMBER_FILES = ("compose.yaml", "compose.override.yaml", ".env", "settings.json")


def stack_backup_name(name, stamp, tag):
    """`shop.stack.20261220T031500Z.manual.kvmbackup`: never a VM backup's name, whose second part is 8 hex digits."""
    return f"{name}.{MARK}.{stamp}.{tag}{SUFFIX}"


def parse_stack_backup_name(name):
    """{stack, stamp, tag, schedule8} from a stack backup's file name, or None."""
    if not isinstance(name, str) or not name.endswith(SUFFIX):
        return None
    parts = name[:-len(SUFFIX)].rsplit(".", 3)
    if len(parts) != 4 or not NAME.fullmatch(parts[0]) or parts[1] != MARK or not STAMP.fullmatch(parts[2]) \
            or not TAG.fullmatch(parts[3]):
        return None
    return {"stack": parts[0], "stamp": parts[2], "tag": parts[3], "schedule8": parts[3][:8]}


def images(docker, name):
    """The images a stack's containers run: by service, with the image's ID and registry digests."""
    containers = docker.request("GET", "/containers/json", {
        "all": "1", "filters": json.dumps({"label": [f"com.docker.compose.project={name}"]})}) or []
    found, seen = [], {}
    for container in containers:
        image_id = container.get("ImageID")
        if image_id not in seen:
            try:
                seen[image_id] = sorted((docker.request("GET", f"/images/{image_id}/json") or {}).get("RepoDigests") or [])
            except DockerError:
                seen[image_id] = []
        found.append({"service": (container.get("Labels") or {}).get("com.docker.compose.service"),
                      "image": container.get("Image"), "imageId": image_id, "digests": seen[image_id]})
    return sorted(found, key=lambda item: (item["service"] or "", item["imageId"] or ""))


def collect(stacks, docker, name):
    """(manifest, {member: bytes}, notes) for a stack's backup."""
    stack = stacks.get(name)
    settings = stacks.settings(name)
    if isinstance(settings.get("source"), dict):
        settings["source"] = {key: value for key, value in settings["source"].items() if key != "token"}
    files = {"compose.yaml": stack["compose"], "compose.override.yaml": stack["override"], ".env": stack["env"],
             "settings.json": json.dumps(settings, indent=2) + "\n" if settings else ""}
    members = {f"files/{key}": value.encode() for key, value in files.items() if value}
    notes, running = [], []
    if docker is None:
        notes.append("Docker isn't available, so the images it runs aren't recorded.")
    else:
        try:
            running = images(docker, name)
        except DockerError as error:
            notes.append(f"Docker didn't answer ({error}), so the images it runs aren't recorded.")
    # Its history's revisions, for what it was before; their .env values stay on this host, sealed.
    revisions = []
    for number in stacks.history.ids(name):
        item = stacks.history.load(name, number)
        revisions.append({**{key: item.get(key) for key in ("id", "time", "reason", "actor", "compose", "override", "profiles")},
                          "envKeys": sorted(item.get("envKeys") or [])})  # Names only: the values' HMACs stay here.
    if revisions:
        members["history/revisions.json"] = json.dumps(revisions, indent=2).encode()
    latest = stacks.history.latest(name)
    source = settings.get("source") if isinstance(settings.get("source"), dict) else None
    manifest = {
        "format": STACK_FORMAT, "type": "stack", "version": 1, "stack": {"name": name},
        "consistency": "configuration",
        "files": sorted(member.removeprefix("files/") for member in members if member.startswith("files/")),
        "profiles": stack["profiles"], "projectDirectory": stacks.project_directory(name),
        "revision": latest.get("id") if latest else None,
        "source": {key: source.get(key) for key in ("url", "ref", "path", "commit")} if source else None,
        "images": running, "revisions": len(revisions),
    }
    return manifest, members, notes
