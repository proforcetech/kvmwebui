"""Verifying a backup, and restoring a stack's backup as a new stack beside the original.

Verifying downloads a backup, checks its HMAC, decrypts it, and checks every
entry: names, kinds and, for volumes and bind mounts, each file against the
manifest that came with it. Nothing is written.

Restoring a stack makes a new stack under a new name: a separate Compose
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
"""

import hmac
import json
import os
from pathlib import Path
import re
import shutil
import tarfile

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


def restore_job(backups, job, index, key, passphrase, found, override, public, start):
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
