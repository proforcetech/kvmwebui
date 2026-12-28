"""Verifying a backup, and restoring a stack's backup as a new stack beside the original.

Verifying downloads a backup, checks its HMAC, decrypts it, and checks every
entry: names, kinds and, for volumes and bind mounts, each file against the
manifest that came with it. Nothing is written.

Restoring a stack as a new one makes a new stack under a new name: a separate Compose
project, with its own network and volumes. The backup is verified in full
first, so nothing changes if it's damaged, then read again to write:
- the stack's files, through the usual checks, with published ports remapped
  in its override file if asked (Compose's `!override`, so a copy can run
  beside the original);
- its Compose volumes, as the new project's (`NEW_KEY`), made new;
- bind mounts' data, under the new stack's directory: in the same place
  relative to it for ones that were in the original's directory, and in
  restored-binds/N for the others, which are never written over where they
  were;
- dumps, in its dumps directory, to import by hand;
- images from an image archive, with `docker load`.
The second read is checked against the HMAC again. If anything fails, the new
stack and its volumes are deleted.

Replacing a stack with its backup works on the stack itself, so every change
can be undone until the end: the backup is verified, the stack taken down, its
files saved as a new revision, and each volume's and bind mount's data written
beside the live one (`.kvm-edge-new`). Only when all of it is written and
checked is each swapped in, the live one set aside (`.kvm-edge-old`) and
deleted at the end. A failure, or an agent restart, puts back what was set
aside and the previous revision's files, and starts it again if it was running.

A rehearsal restores a backup as a new stack with no published ports, starts
it, waits for its containers to run (and be healthy, where they say), and
deletes it all again.
"""

import hmac
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import time

from . import volumedata
from .docker import DockerError
from .machines import VmError

TREE = re.compile(r"(volumes/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|binds/[0-9]{1,3})(/.*)?")
MEMBER_FILE = re.compile(r"[A-Za-z0-9_.+-]{1,128}")
HEAD_LIMIT = 8 * 1024 * 1024
PORT_KEY = "{service}:{target}/{protocol}"


def port_key(service, port):
    return PORT_KEY.format(service=service, target=port["target"], protocol=port.get("protocol") or "tcp")


def tree_of(name):
    """`volumes/NAME` or `binds/N` for an entry in one of those, else None; a malformed one is refused."""
    if not name.startswith(("volumes/", "binds/")):
        return None
    match = TREE.fullmatch(name)
    if not match:
        raise volumedata.DataError(f"The backup has an entry named {name[:200]!r}, which isn't one it can hold.")
    return match.group(1)


def walk(backups, job, index, key, passphrase, handle):
    """Stream a backup through its HMAC, openssl and zstd, calling handle(tar, member) for each entry; then check
    the HMAC against its index."""
    from .backups import HmacReader, limited
    target = backups.open_destination(job.destination)
    try:
        stream = target.get(index["name"])
        try:
            hashed = HmacReader(limited(stream, job.destination), key, job)
            output, wait = backups.decrypting(job, passphrase, index.get("compression"), hashed)
            try:
                with tarfile.open(fileobj=output, mode="r|") as tar:
                    for member in tar:
                        if job.cancelled.is_set():
                            raise VmError("Cancelled.")
                        handle(tar, member)
            except BaseException:
                for process in job.processes:
                    if process.poll() is None:
                        process.kill()
                raise
            wait()
        finally:
            stream.close()
    finally:
        target.close()
    if not hmac.compare_digest(hashed.mac.hexdigest(), index["hmac"]):
        raise VmError(f"{index['name']}'s contents don't match its index: it was damaged or altered.")


def checked_trees(backups, job, index, key, passphrase):
    """Read a whole backup without writing anything: every tree's entries against its manifest. Returns the trees."""
    trees = {}

    def handle(tar, member):
        base = tree_of(member.name)
        if base:
            extractor = trees.get(base) or trees.setdefault(base, volumedata.Extractor(base, dry=True, file_name="file"))
            extractor.add(tar, member)
        elif member.isreg():
            source = tar.extractfile(member)
            while source.read(volumedata.CHUNK):
                pass

    walk(backups, job, index, key, passphrase, handle)
    for extractor in trees.values():
        extractor.check()
    expected = {f"volumes/{item['name']}" for item in index.get("volumes") or []} | \
        {item["member"] for item in index.get("binds") or [] if item.get("member")}
    if expected - trees.keys():
        raise VmError(f"The backup should hold {', '.join(sorted(expected - trees.keys()))}, and doesn't.")
    return trees


def verify_job(backups, job, index, key, passphrase):
    job.phase = "Downloading, decrypting and checking"
    trees = checked_trees(backups, job, index, key, passphrase)
    held = [f"{name.split('/', 1)[1] if name.startswith('volumes/') else name}: {len(tree.written)} entries"
            for name, tree in sorted(trees.items())]
    job.notes.append("It's whole: its HMAC matches, it decrypts, and every entry is as its index and manifests say"
                     + (f" ({'; '.join(held)})." if held else "."))
    if index.get("base"):
        job.notes.append("It holds only the changes since an earlier backup, which is checked on its own.")


def read_head(backups, job, index, passphrase):
    """The manifest, files and revisions at the start of a stack's backup, without downloading the rest. Not yet
    checked against the HMAC: only for a preview, which changes nothing."""
    from .backups import limited
    found = {}
    target = backups.open_destination(job.destination)
    try:
        stream = target.get(index["name"])
        try:
            output, _ = backups.decrypting(job, passphrase, index.get("compression"), limited(stream, job.destination))
            with tarfile.open(fileobj=output, mode="r|") as tar:
                for member in tar:
                    if member.name != "manifest.json" and not member.name.startswith(("files/", "history/")):
                        break
                    if member.isreg() and member.size <= HEAD_LIMIT:
                        found[member.name] = tar.extractfile(member).read()
        except tarfile.TarError as error:
            raise VmError(f"Couldn't read the backup: {error}") from error
        finally:
            for process in job.processes:
                if process.poll() is None:
                    process.kill()
            stream.close()
    finally:
        target.close()
    if "manifest.json" not in found or "files/compose.yaml" not in found:
        raise VmError("The backup doesn't start with a stack's manifest and files.")
    return found


def plan(backups, index, head, new_name):
    """What restoring the backup as new_name would make, from its index and first entries."""
    stacks = backups.stacks()
    manifest = json.loads(head["manifest.json"])
    old = (index.get("stack") or {}).get("name")
    text = {key: head.get(f"files/{key}", b"").decode(errors="replace")
            for key in ("compose.yaml", "compose.override.yaml", ".env")}
    volumes = []
    for record in index.get("volumes") or []:
        labels = record.get("labels") or {}
        key = labels.get("com.docker.compose.volume") if labels.get("com.docker.compose.project") == old else None
        volumes.append({"name": record["name"], "key": key, "target": f"{new_name}_{key}" if key else None,
                        "files": record.get("files"), "bytes": record.get("bytes")})
    originals = [str(stacks.directory / old)] + ([manifest["projectDirectory"]] if manifest.get("projectDirectory") else [])
    new_dir = stacks.directory / new_name
    binds = []
    for number, record in enumerate(index.get("binds") or []):
        source = record["source"]
        relative = next((os.path.relpath(source, item) for item in originals
                         if source.startswith(item.rstrip("/") + "/")), None)
        inside = relative and not relative.startswith((".", "/")) and ".." not in relative.split("/")
        target = new_dir / relative if inside else new_dir / "restored-binds" / str(number) / (os.path.basename(source) or "data")
        binds.append({"source": source, "member": record.get("member") or f"binds/{number}", "target": str(target),
                      "followsTheStack": bool(inside), "files": record.get("files"), "bytes": record.get("bytes")})
    dumps = [{**item, "target": str(new_dir / "dumps" / os.path.basename(item["member"]))}
             for item in index.get("dumps") or [] if item.get("member")]
    return {"stack": old, "name": new_name, "files": text, "profiles": manifest.get("profiles") or [],
            "volumes": volumes, "binds": binds, "dumps": dumps, "images": index.get("imageArchive"),
            "revisions": manifest.get("revisions"), "created": index.get("created")}


def port_spec(port, published):
    address = port.get("address") or ""
    address = f"[{address}]" if ":" in address else address
    target = f"{port['target']}/{port.get('protocol') or 'tcp'}"
    if not published and not address:
        return target
    return f"{address + ':' if address else ''}{published or ''}:{target}"


def port_override(services, ports):
    """An override file publishing services' ports as remapped ("" for not at all), or "" when none are."""
    lines = ["services:"]
    for service in services:
        mine = service.get("ports") or []
        if not any(port_key(service["name"], port) in ports for port in mine):
            continue
        specs = []
        for port in mine:
            key = port_key(service["name"], port)
            published = ports.get(key, port.get("published"))
            if key in ports and not published:
                continue
            specs.append(port_spec(port, published))
        lines.append(f"  {json.dumps(service['name'])}:")
        lines += ["    ports: !override", *[f"      - {json.dumps(spec)}" for spec in specs]] if specs \
            else ["    ports: !reset []"]
    return "\n".join(lines) + "\n" if len(lines) > 1 else ""


def in_use(docker):
    """Host ports Docker's containers publish now, as {(port, protocol)}, and the Compose projects there are."""
    try:
        containers = docker.request("GET", "/containers/json", {"all": "1"}) or []
    except DockerError:
        return set(), set()
    ports = {(item.get("PublicPort"), item.get("Type") or "tcp") for container in containers
             for item in container.get("Ports") or [] if item.get("PublicPort") and container.get("State") == "running"}
    projects = {(container.get("Labels") or {}).get("com.docker.compose.project") for container in containers} - {None}
    return ports, projects


def check_ports(ports):
    if not isinstance(ports, dict) or len(ports) > 200:
        raise VmError("Send the ports to change as an object of their keys and new host ports.")
    for key, value in ports.items():
        good = value == "" or (isinstance(value, str) and value.isdigit() and 1 <= int(value) <= 65535)
        if not isinstance(key, str) or not good:
            raise VmError(f"Choose a host port from 1 to 65535 for {key}, or leave it empty not to publish it.")
    return ports


def checked(backups, new_name, found, ports):
    """Compose's reading of the stack the restore would make: (check, override), refusing what can't be."""
    stacks = backups.stacks()
    if not isinstance(new_name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", new_name):
        raise VmError("Name the new stack with lowercase letters, digits, - and _.")
    used, projects = in_use(backups.docker())
    if new_name in stacks.names() or new_name in projects:
        raise VmError(f"There's already a stack or Compose project named {new_name}. Restore it under a new name.")
    try:
        existing = {item["Name"] for item in (backups.docker().request("GET", "/volumes") or {}).get("Volumes") or []}
    except DockerError as error:
        raise VmError(f"Couldn't read Docker's volumes: {error}") from error
    taken = [item["target"] for item in found["volumes"] if item["target"] in existing]
    if taken:
        raise VmError(f"There's already a volume named {taken[0]}. Restore the stack under another name.")
    override = found["files"]["compose.override.yaml"]
    files = found["files"]
    try:
        first = stacks.check(new_name, files["compose.yaml"], files[".env"], override, found["profiles"], True, projects)
        if ports:
            if override.strip():
                raise VmError("This backup has an override file, so its ports can't be changed here. Restore it without "
                              "changing them, unstarted, then edit them.")
            override = port_override(first["services"], ports)
            first = stacks.check(new_name, files["compose.yaml"], files[".env"], override, found["profiles"], True, projects)
    except DockerError as error:
        raise VmError(str(error)) from error
    listed = [{"key": port_key(service["name"], port), "service": service["name"], "target": port["target"],
               "protocol": port.get("protocol") or "tcp", "address": port.get("address"), "published": port.get("published"),
               "inUse": bool(port.get("published")) and (int(port["published"]), port.get("protocol") or "tcp") in used}
              for service in first["services"] for port in service.get("ports") or []
              if str(port.get("published") or "").isdigit()]
    return first, override, listed


def preview(backups, destination_id, name, new_name, passphrase, ports):
    from .backups import Job
    destination, index, key, passphrase = prepared(backups, destination_id, name, passphrase)
    holder = Job("verify", {"name": name}, destination, backup=name)
    found = plan(backups, index, read_head(backups, holder, index, passphrase), new_name)
    check, override, listed = checked(backups, new_name, found, check_ports(ports))
    return {"plan": {key: value for key, value in found.items() if key != "files"}, "ports": listed,
            "services": check["services"], "warnings": check["warnings"], "unaccepted": check["unaccepted"],
            "override": bool(override.strip()), "notes": []}


def prepared(backups, destination_id, name, passphrase):
    from .backups import derive, key_check
    from .stackbackups import parse_stack_backup_name
    destination = backups.destination(destination_id)
    if not backups.tools.get("openssl"):
        raise VmError("This host has no openssl, which backups are decrypted with. Install it (apt install openssl).")
    if not parse_stack_backup_name(name):
        raise VmError("Only a stack's backup can be restored as a stack.")
    if backups.stacks() is None or backups.docker() is None:
        raise VmError("Docker and Compose stacks aren't available on this host.")
    target = backups.open_destination(destination)
    try:
        index = backups.index(target, name)
    finally:
        target.close()
    passphrase = passphrase or backups.data["passphrase"]
    if not isinstance(passphrase, str) or not passphrase:
        raise VmError("Enter the passphrase the backup was made with.")
    key = derive(passphrase, bytes.fromhex(index["salt"]))
    if not hmac.compare_digest(key_check(key), index["keyCheck"]):
        raise VmError("That isn't the passphrase this backup was made with.")
    return destination, index, key, passphrase


def restore(backups, destination_id, name, new_name, passphrase, ports, public, start):
    """Restore a stack's backup as a new stack, in the background, once it's checked it can be."""
    from .backups import Job
    if not isinstance(public, list) or not all(isinstance(item, str) for item in public) or type(start) is not bool:
        raise VmError("Say which public ports to accept, and whether to start it.")
    destination, index, key, passphrase = prepared(backups, destination_id, name, passphrase)
    holder = Job("verify", {"name": name}, destination, backup=name)
    found = plan(backups, index, read_head(backups, holder, index, passphrase), new_name)
    check, override, _ = checked(backups, new_name, found, check_ports(ports))
    missing = [item for item in check["unaccepted"] if item["key"] not in public]
    if missing:
        raise VmError(f"The restored stack would be reachable from other networks: {missing[0]['text']}. Accept it, or "
                      "change its port.")
    job = Job("restore", {"name": new_name}, destination, workload="stack", source=found["stack"], restoreAs=new_name)
    backups.enqueue(job, lambda job: restore_job(backups, job, index, key, passphrase, found, override, public, start),
                    busy=f"Stack {new_name} is being made by another job.")
    return {"notes": [], "backups": backups.state()}


def restore_job(backups, job, index, key, passphrase, found, override, public, start, rehearsal=False):
    stacks, docker, new_name = backups.stacks(), backups.docker(), found["name"]
    job.phase = "Checking the whole backup first"
    checked_trees(backups, job, index, key, passphrase)
    job.phase = "Making the stack"
    job.done = 0
    files = found["files"]
    _, projects = in_use(docker)
    try:
        stacks.save(new_name, files["compose.yaml"], files[".env"], True, projects, public, override, found["profiles"],
                    reason=f"Restored from {index['name']}")
    except DockerError as error:
        raise VmError(f"Couldn't make the stack: {error}") from error
    made = []
    backups.tasks.remember(job, createdStack=new_name, createdVolumes=made)
    work = backups.work_dir(job) if found["images"] else None
    try:
        roots = {}
        for item in found["volumes"]:
            if not item["target"]:
                job.notes.append(f"Volume {item['name']} isn't one of the stack's own, so it wasn't restored: use "
                                 "Restore a volume for it.")
                continue
            try:
                docker.request("POST", "/volumes/create", body={"Name": item["target"], "Labels": {
                    "com.docker.compose.project": new_name, "com.docker.compose.volume": item["key"],
                    "kvm-edge.restored-from": index["name"]}})
            except DockerError as error:
                raise VmError(f"Couldn't make volume {item['target']}: {error}") from error
            made.append(item["target"])
            backups.tasks.remember(job, createdVolumes=made)
            roots[f"volumes/{item['name']}"] = backups.volume_root(item["target"])[0]
        targets = {item["member"]: Path(item["target"]) for item in found["binds"]}
        trees = {}
        new_dir = stacks.directory / new_name

        def tree(base, member):
            if base in trees:
                return trees[base]
            if base in roots:
                trees[base] = volumedata.Extractor(base, roots[base])
            elif base in targets:
                place = targets[base]
                if not place.resolve().is_relative_to(new_dir.resolve()):
                    raise VmError(f"{place} isn't in the new stack's directory.")
                if member.isdir():
                    place.mkdir(mode=0o755, parents=True, exist_ok=False)
                    trees[base] = volumedata.Extractor(base, str(place))
                else:
                    place.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    trees[base] = volumedata.Extractor(base, str(place.parent), file_name=place.name)
            else:
                trees[base] = volumedata.Extractor(base, dry=True, file_name="file")  # Not restored; read past.
            return trees[base]

        def handle(tar, member):
            base = tree_of(member.name)
            if base:
                tree(base, member).add(tar, member)
                return
            if member.name.startswith("dumps/") and member.isreg():
                leaf = member.name.split("/", 1)[1]
                if not MEMBER_FILE.fullmatch(leaf):
                    raise volumedata.DataError(f"The backup has a dump named {leaf[:100]!r}.")
                (new_dir / "dumps").mkdir(mode=0o700, exist_ok=True)
                fd = os.open(new_dir / "dumps" / leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as target:
                    shutil.copyfileobj(tar.extractfile(member), target, volumedata.CHUNK)
            elif member.name == "images/images.tar" and member.isreg() and work:
                with open(work / "images.tar", "wb") as target:
                    shutil.copyfileobj(tar.extractfile(member), target, volumedata.CHUNK)
            elif member.isreg():
                source = tar.extractfile(member)
                while source.read(volumedata.CHUNK):
                    pass

        job.phase = "Writing its volumes and files"
        try:
            walk(backups, job, index, key, passphrase, handle)
        finally:
            for extractor in trees.values():
                extractor.close()
        for extractor in trees.values():
            extractor.check()
        if work and (work / "images.tar").exists():
            job.phase = "Loading its images"
            try:
                with open(work / "images.tar", "rb") as source:
                    docker.upload("/images/load", source, (work / "images.tar").stat().st_size)
            except DockerError as error:
                raise VmError(f"Couldn't load its images: {error}") from error
            job.notes.append(f"Loaded its images: {', '.join(found['images']['images'])}.")
    except BaseException:
        for volume in made:
            try:
                docker.request("DELETE", f"/volumes/{volume}")
            except DockerError:
                job.notes.append(f"Couldn't delete volume {volume}: delete it.")
        shutil.rmtree(stacks.directory / new_name, ignore_errors=True)
        job.notes.append(f"The new stack {new_name} and its volumes were deleted, so nothing changed.")
        raise
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    if rehearsal:
        return made
    backups.tasks.remember(job, createdStack=None, createdVolumes=[])
    job.notes.append(f"Restored {found['stack']} as the new stack {new_name}"
                     + (f", with volumes {', '.join(made)}." if made else "."))
    for item in found["binds"]:
        if not item["followsTheStack"]:
            job.notes.append(f"{item['source']}'s data is in {item['target']}; the compose file still mounts "
                             f"{item['source']}: edit it to use the restored copy.")
    if found["dumps"]:
        job.notes.append(f"Its database dumps are in {new_dir / 'dumps'}, to import if its volumes' data isn't enough.")
    if start:
        try:
            stacks.enqueue(new_name, "up")
            job.notes.append("Starting it.")
        except DockerError as error:
            job.notes.append(f"Couldn't start it: {error}")
    backups.log(f"Restored stack {found['stack']} from {index['name']} as {new_name}")


# ---------- replacing a stack with its backup, in place

NEW, OLD = ".kvm-edge-new", ".kvm-edge-old"


def replace_plan(backups, index, head, name):
    """plan() for the stack itself: its own volumes and bind mounts are replaced, each written beside the live one
    first. A bind mount that's no longer one of the stack's, or can't be backed up, is restored beside it instead."""
    found = plan(backups, index, head, name)
    stacks = backups.stacks()
    current = {item["source"] for item in stacks.inspect(name).get("binds") or [] if not item.get("problem")}
    for item in found["binds"]:
        item["inPlace"] = item["followsTheStack"] or item["source"] in current
        if item["inPlace"] and not item["followsTheStack"]:
            item["target"] = item["source"]
    return found


def replace_checked(backups, name, found):
    stacks = backups.stacks()
    if name not in stacks.names():
        raise VmError(f"There's no stack named {name} to replace. Restore it as a new stack instead.")
    if found["stack"] != name:
        raise VmError(f"This is {found['stack']}'s backup, not {name}'s.")
    _, projects = in_use(backups.docker())
    try:
        existing = {item["Name"] for item in (backups.docker().request("GET", "/volumes") or {}).get("Volumes") or []}
        files = found["files"]
        check = stacks.check(name, files["compose.yaml"], files[".env"], files["compose.override.yaml"], found["profiles"],
                             False, projects - {name})
        running = [(item.get("Names") or ["?"])[0].lstrip("/") for item in backups.stack_containers(name)]
    except DockerError as error:
        raise VmError(str(error)) from error
    for item in found["volumes"]:
        item["replaces"] = bool(item["target"]) and item["target"] in existing
    return check, running, projects


def replace_preview(backups, destination_id, name, passphrase):
    from .backups import Job
    destination, index, key, passphrase = prepared(backups, destination_id, name, passphrase)
    holder = Job("verify", {"name": name}, destination, backup=name)
    stack = (index.get("stack") or {}).get("name")
    found = replace_plan(backups, index, read_head(backups, holder, index, passphrase), stack)
    check, running, _ = replace_checked(backups, stack, found)
    return {"plan": {key: value for key, value in found.items() if key != "files"}, "running": running,
            "services": check["services"], "warnings": check["warnings"], "unaccepted": check["unaccepted"],
            "revision": backups.stacks().stack_history(stack)["current"], "notes": []}


def replace(backups, destination_id, name, passphrase, confirm, public, start):
    """Replace a stack with its backup, in the background, once it's checked it can be."""
    from .backups import Job
    if not isinstance(public, list) or not all(isinstance(item, str) for item in public) or type(start) is not bool:
        raise VmError("Say which public ports to accept, and whether to start it.")
    destination, index, key, passphrase = prepared(backups, destination_id, name, passphrase)
    stack = (index.get("stack") or {}).get("name")
    if confirm != stack:
        raise VmError(f"Type the stack's name, {stack}, to confirm that it's replaced.")
    holder = Job("verify", {"name": name}, destination, backup=name)
    found = replace_plan(backups, index, read_head(backups, holder, index, passphrase), stack)
    check, _, _ = replace_checked(backups, stack, found)
    missing = [item for item in check["unaccepted"] if item["key"] not in public]
    if missing:
        raise VmError(f"The restored stack would be reachable from other networks: {missing[0]['text']}. Accept it first.")
    job = Job("restore", {"name": stack}, destination, workload="stack", source=stack, restoreAs=stack, replace=True)
    backups.enqueue(job, lambda job: replace_job(backups, job, index, key, passphrase, found, public, start),
                    busy=f"Stack {stack} is busy. Wait for it to finish.")
    return {"notes": [], "backups": backups.state()}


def remove_path(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def undo_replace(backups, state, notes):
    """Put a stack back as it was before a replace that failed or was cut short: what was set aside, the files of
    the revision before, and started again if it was running."""
    stacks, docker, name = backups.stacks(), backups.docker(), state.get("stack")
    for live, old, _ in reversed(state.get("swaps") or []):
        try:
            if os.path.lexists(old):
                if os.path.lexists(live):
                    remove_path(live)
                os.rename(old, live)
        except OSError as error:
            notes.append(f"Couldn't put {live} back from {old}: {error.strerror}. Put it back by hand.")
    for path in state.get("newPaths") or []:
        try:
            remove_path(path)
        except OSError as error:
            notes.append(f"Couldn't delete {path}: {error.strerror}.")
    for volume in state.get("createdVolumes") or []:
        try:
            docker.request("DELETE", f"/volumes/{volume}")
        except DockerError:
            notes.append(f"Couldn't delete volume {volume}: delete it.")
    if state.get("filesSaved") and state.get("revisionBefore"):
        try:
            stacks.rollback(name, state["revisionBefore"], list(state.get("accepted") or []), False)
        except DockerError as error:
            notes.append(f"Couldn't put back its files from revision {state['revisionBefore']}: {error}")
    notes.append(f"{name} was put back as it was before.")
    if state.get("wasRunning"):
        try:
            stacks.compose_now(name, "up", "--detach", "--remove-orphans")
            notes.append("It was started again.")
        except DockerError as error:
            notes.append(f"Couldn't start it again: {error}")


def replace_job(backups, job, index, key, passphrase, found, public, start):
    stacks, docker, name = backups.stacks(), backups.docker(), found["stack"]
    job.phase = "Checking the whole backup first"
    checked_trees(backups, job, index, key, passphrase)
    _, projects = in_use(docker)
    state = {"stack": name, "revisionBefore": stacks.stack_history(name)["current"], "accepted": sorted(stacks.accepted(name)),
             "wasRunning": bool(backups.stack_containers(name)), "swaps": [], "newPaths": [], "createdVolumes": [],
             "filesSaved": False}

    def keep():
        backups.tasks.remember(job, replacing=state)

    keep()
    stack_dir = stacks.directory / name
    pending, trees, work = [], {}, None
    try:
        job.phase = "Taking it down"
        try:
            stacks.compose_now(name, "down", "--remove-orphans")
        except DockerError as error:
            raise VmError(f"Couldn't take {name} down: {error}") from error
        job.phase = "Saving its files"
        files = found["files"]
        try:
            stacks.save(name, files["compose.yaml"], files[".env"], False, projects - {name}, public,
                        files["compose.override.yaml"], found["profiles"], reason=f"Restored from {index['name']}")
        except DockerError as error:
            raise VmError(f"Couldn't save its files: {error}") from error
        state["filesSaved"] = True
        keep()

        def beside(live):
            new = f"{live}{NEW}" if live.endswith("/_data") else str(Path(live).parent / f".{Path(live).name}{NEW}")
            if os.path.lexists(new):
                remove_path(new)  # Left by a replace cut short before.
            state["newPaths"].append(new)
            keep()
            return new

        places = {}
        for item in found["volumes"]:
            if not item["target"]:
                job.notes.append(f"Volume {item['name']} isn't one of the stack's own, so it wasn't restored.")
                continue
            if not item["replaces"]:
                try:
                    docker.request("POST", "/volumes/create", body={"Name": item["target"], "Labels": {
                        "com.docker.compose.project": name, "com.docker.compose.volume": item["key"]}})
                except DockerError as error:
                    raise VmError(f"Couldn't make volume {item['target']}: {error}") from error
                state["createdVolumes"].append(item["target"])
                keep()
                places[f"volumes/{item['name']}"] = ("dir", backups.volume_root(item["target"])[0], None)
                continue
            live = str(backups.volume_root(item["target"])[0])
            new = beside(live)
            places[f"volumes/{item['name']}"] = ("dir", new, live)
        for item in found["binds"]:
            target = item["target"]
            if not item["inPlace"]:
                places[item["member"]] = ("dir", target, None)
                continue
            if os.path.islink(target):
                raise VmError(f"{target} is a symbolic link now, so it wasn't replaced. Nothing was changed.")
            places[item["member"]] = ("in place", target, target if os.path.lexists(target) else None)

        def tree(base, member):
            if base in trees:
                return trees[base]
            kind, target, live = places.get(base, (None, None, None))
            if kind is None:
                trees[base] = volumedata.Extractor(base, dry=True, file_name="file")
                return trees[base]
            if kind == "dir" and live is None and not os.path.isdir(target):  # A new volume's, or beside the stack.
                if not Path(target).resolve().is_relative_to(stack_dir.resolve()) and not base.startswith("volumes/"):
                    raise VmError(f"{target} isn't in the stack's directory.")
                Path(target).mkdir(mode=0o755, parents=True, exist_ok=False)
                if not base.startswith("volumes/"):
                    state["newPaths"].append(target)
                    keep()
            if kind == "in place":
                destination = beside(target) if live else target
                if live is None:
                    state["newPaths"].append(target)
                    keep()
                if live:
                    pending.append((live, destination))
                if member.isdir():
                    os.mkdir(destination, 0o755)
                    trees[base] = volumedata.Extractor(base, destination)
                else:
                    Path(destination).parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    trees[base] = volumedata.Extractor(base, str(Path(destination).parent), file_name=Path(destination).name)
                return trees[base]
            if live:
                pending.append((live, target))
                os.mkdir(target, 0o700)
            trees[base] = volumedata.Extractor(base, str(target))
            return trees[base]

        def handle(tar, member):
            base = tree_of(member.name)
            if base:
                tree(base, member).add(tar, member)
            elif member.name.startswith("dumps/") and member.isreg():
                leaf = member.name.split("/", 1)[1]
                if not MEMBER_FILE.fullmatch(leaf):
                    raise volumedata.DataError(f"The backup has a dump named {leaf[:100]!r}.")
                (stack_dir / "dumps").mkdir(mode=0o700, exist_ok=True)
                partial = stack_dir / "dumps" / f".{leaf}{NEW}"
                if os.path.lexists(partial):
                    os.unlink(partial)
                fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as target:
                    shutil.copyfileobj(tar.extractfile(member), target, volumedata.CHUNK)
                os.replace(partial, stack_dir / "dumps" / leaf)
            elif member.name == "images/images.tar" and member.isreg() and work:
                with open(work / "images.tar", "wb") as target:
                    shutil.copyfileobj(tar.extractfile(member), target, volumedata.CHUNK)
            elif member.isreg():
                source = tar.extractfile(member)
                while source.read(volumedata.CHUNK):
                    pass

        work = backups.work_dir(job) if found["images"] else None
        job.phase = "Writing its data beside what's there"
        try:
            walk(backups, job, index, key, passphrase, handle)
        finally:
            for extractor in trees.values():
                extractor.close()
        for extractor in trees.values():
            extractor.check()
        job.phase = "Putting the restored data in place"
        for live, new in pending:
            old = f"{live}{OLD}" if live.endswith("/_data") else str(Path(live).parent / f".{Path(live).name}{OLD}")
            if os.path.lexists(old):
                remove_path(old)
            state["swaps"].append([live, old, new])
            keep()
            os.rename(live, old)
            os.rename(new, live)
        if work and (work / "images.tar").exists():
            job.phase = "Loading its images"
            try:
                with open(work / "images.tar", "rb") as source:
                    docker.upload("/images/load", source, (work / "images.tar").stat().st_size)
            except DockerError as error:
                raise VmError(f"Couldn't load its images: {error}") from error
            job.notes.append(f"Loaded its images: {', '.join(found['images']['images'])}.")
    except BaseException:
        undo_replace(backups, state, job.notes)
        backups.tasks.remember(job, replacing=None)
        raise
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    for _, old, _ in state["swaps"]:
        try:
            remove_path(old)
        except OSError as error:
            job.notes.append(f"Couldn't delete {old}, what was there before: {error.strerror}.")
    backups.tasks.remember(job, replacing=None)
    replaced = [item["target"] for item in found["volumes"] if item["target"]]
    job.notes.append(f"Replaced {name} with its backup from {found['created'] or index['name']}: its files (revision "
                     f"{stacks.stack_history(name)['current']}; revision {state['revisionBefore']} is what it had)"
                     + (f", volumes {', '.join(replaced)}" if replaced else "")
                     + (f", {len([item for item in found['binds'] if item['inPlace']])} bind mount(s)" if found["binds"] else "")
                     + ".")
    for item in found["binds"]:
        if not item["inPlace"]:
            job.notes.append(f"{item['source']} is no longer one of its bind mounts, so its data is in {item['target']}.")
    if found["dumps"]:
        job.notes.append(f"Its database dumps are in {stack_dir / 'dumps'}.")
    if start or state["wasRunning"]:
        try:
            stacks.compose_now(name, "up", "--detach", "--remove-orphans")
            job.notes.append("It was started again." if state["wasRunning"] else "It was started.")
        except DockerError as error:
            job.notes.append(f"Couldn't start it: {error}")
    backups.log(f"Replaced stack {name} with {index['name']}")


# ---------- rehearsals

REHEARSAL_WAIT = 180
REHEARSAL_POLL = 3


def rehearse(backups, destination_id, name, passphrase):
    """Restore a stack's backup as a throwaway stack with no published ports, start it, see that it runs, and
    delete it, in the background."""
    from .backups import Job
    destination, index, key, passphrase = prepared(backups, destination_id, name, passphrase)
    holder = Job("verify", {"name": name}, destination, backup=name)
    head = read_head(backups, holder, index, passphrase)
    stack = (index.get("stack") or {}).get("name")
    names, (_, projects) = set(backups.stacks().names()), in_use(backups.docker())
    new_name = next((candidate for candidate in [f"{stack}-rehearsal"] + [f"{stack}-rehearsal-{n}" for n in range(2, 20)]
                     if candidate not in names and candidate not in projects and len(candidate) <= 63), None)
    if new_name is None:
        raise VmError(f"There are too many rehearsals of {stack} already. Delete them first.")
    found = plan(backups, index, head, new_name)
    first, _, _ = checked(backups, new_name, found, {})
    hidden = {port_key(service["name"], port): "" for service in first["services"] for port in service.get("ports") or []}
    try:
        check, override, _ = checked(backups, new_name, found, hidden)
    except VmError as error:
        raise VmError(f"It can't be rehearsed with its ports closed: {error}") from None
    if check["unaccepted"]:
        raise VmError(f"It can't be rehearsed on its own, as it would still be reachable: {check['unaccepted'][0]['text']}.")
    job = Job("rehearse", {"name": new_name}, destination, workload="stack", source=stack, backup=index["name"])
    backups.enqueue(job, lambda job: rehearse_job(backups, job, index, key, passphrase, found, override),
                    busy=f"Stack {new_name} is being made by another job.")
    return {"notes": [], "backups": backups.state()}


def settled(backups, project, clock=time.monotonic, sleep=time.sleep):
    """Wait for a project's containers to run, healthy where they have a health check. Returns (ok, what each is):
    not ok as soon as one exits or is unhealthy, or when they haven't all settled in time."""
    deadline = clock() + REHEARSAL_WAIT
    while True:
        states = [((item.get("Labels") or {}).get("com.docker.compose.service") or (item.get("Names") or ["?"])[0].lstrip("/"),
                   item.get("State"), docker_health(item.get("Status")))
                  for item in backups.stack_containers(project, running=False)]
        if any(state in ("exited", "dead") or health == "unhealthy" for _, state, health in states):
            return False, states
        if states and all(state == "running" and health != "starting" for _, state, health in states):
            return True, states
        if clock() >= deadline:
            return False, states
        sleep(REHEARSAL_POLL)


def docker_health(status):
    from .docker import health_of
    return health_of(status)


def rehearse_job(backups, job, index, key, passphrase, found, override):
    stacks, docker, new_name = backups.stacks(), backups.docker(), found["name"]
    made = restore_job(backups, job, index, key, passphrase, found, override, [], False, rehearsal=True)
    backups.tasks.remember(job, createdStack=new_name, createdVolumes=made, rehearsal=True)
    verdict = None
    try:
        job.phase = "Starting it"
        try:
            stacks.compose_now(new_name, "up", "--detach", "--remove-orphans")
        except DockerError as error:
            verdict = f"It didn't start: {error}"
        if verdict is None:
            job.phase = "Waiting for its containers"
            ok, states = settled(backups, new_name)
            words = ", ".join(f"{service} {health or state}" for service, state, health in states) or "no containers"
            verdict = None if ok else f"It didn't come up cleanly: {words}."
            if ok:
                job.notes.append(f"The rehearsal passed: the backup restored, and it ran ({words}).")
    finally:
        job.phase = "Deleting the rehearsal"
        try:
            stacks.compose_now(new_name, "down", "--volumes", "--remove-orphans")
        except DockerError as error:
            job.notes.append(f"Couldn't take the rehearsal down: {error}")
        for volume in made:
            try:
                docker.request("DELETE", f"/volumes/{volume}")
            except DockerError:
                pass  # Compose's down --volumes deleted it.
        shutil.rmtree(stacks.directory / new_name, ignore_errors=True)
        backups.tasks.remember(job, createdStack=None, createdVolumes=[])
        job.notes.append(f"The rehearsal stack {new_name} and its volumes were deleted.")
    backups.log(f"Rehearsed restoring {found['stack']} from {index['name']}: {'passed' if verdict is None else 'failed'}")
    if verdict:
        raise VmError(verdict)
