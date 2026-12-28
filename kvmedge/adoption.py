"""Adopting a Compose project started elsewhere, so KVM Edge manages it as one of its stacks.

Only when asked, one project at a time, and only from its exact source: the
compose files and .env its containers' labels name (com.docker.compose.project
.config_files, .working_dir and .environment_file), read where they are when
the agent can read them. Nothing is guessed or rewritten.

The plan checks that every container of the project agrees on where it came
from, that the files are there and Compose can read them, and compares them
with what runs: each container's service, image and mounts. Differences are
shown as warnings, since the files may have changed since the project was
started; adopting then makes the files what KVM Edge deploys.

Adopting copies the files into the stack's own directory, stacks/NAME/. The
project keeps its directory, so relative paths such as ./data, and the data
in them, stay where they are; the original files aren't changed, and later
changes made in KVM Edge don't change them. Removing the stack later sets
aside KVM Edge's copy only.
"""

import hashlib
import json
import os
from pathlib import Path
import tempfile

from .docker import DockerError
from .stacks import COMPOSE_FILE, ENV_FILE, MAX_COMPOSE, MAX_ENV, OPEN, OVERRIDE_FILE, Exposed, check_accepted, \
    check_name, drafts, exposures
from .stackhistory import env_values, stamp
from .tasks import EXCLUSIVE

PROJECT = "com.docker.compose.project"
WORKING_DIR = "com.docker.compose.project.working_dir"
CONFIG_FILES = "com.docker.compose.project.config_files"
ENVIRONMENT_FILE = "com.docker.compose.project.environment_file"
SERVICE = "com.docker.compose.service"
MAX_FILES = 2


def need(condition, message):
    if not condition:
        raise DockerError(message)


def read(path, limit, what):
    """A file the project names, as text: it has to be a plain file the agent can read, within the limit."""
    need(path.startswith("/"), f"The project names {what} {path}, which isn't an absolute path.")
    real = os.path.realpath(path)
    try:
        if not os.path.isfile(real):
            raise DockerError(f"{what.capitalize()} {path} isn't there any more, so the project can't be adopted as it was "
                              "started. Start it again where it is, or copy its files into a new stack.")
        need(os.path.getsize(real) <= limit, f"{what.capitalize()} {path} is over {limit // 1024} KiB.")
        with open(real, encoding="utf-8", errors="replace") as file:
            return file.read()
    except PermissionError:
        raise DockerError(f"KVM Edge's agent can't read {path}: it doesn't read home directories or /root. Move the project "
                          "to a directory such as /srv or /opt, start it there, and adopt it then.") from None


def members(docker, name):
    """The project's containers, each with its inspect data (for its mounts)."""
    found = []
    for item in docker.request("GET", "/containers/json", {"all": "1"}) or []:
        if (item.get("Labels") or {}).get(PROJECT) == name:
            found.append({**item, "inspect": docker.request("GET", f"/containers/{item['Id']}/json")})
    return found


def one(values, what):
    values = {value for value in values if value}
    need(values, f"The project's containers don't say {what}, so its source can't be found. Compose v2 labels it; a "
                 "project from the old docker-compose can be copied into a new stack instead.")
    need(len(values) == 1, f"The project's containers disagree about {what} ({', '.join(sorted(values))}): it was started "
                           "from more than one place. Take it down and start it again from one.")
    return values.pop()


def volume_name(config, project, source):
    declared = ((config.get("volumes") or {}).get(source) or {}) if isinstance(config.get("volumes"), dict) else {}
    return declared.get("name") or f"{project}_{source}"


def compare(name, config, containers):
    """Where what runs differs from the files: services the files don't have, other images, other mounts."""
    services = config.get("services") or {}
    notes = []
    for container in sorted(containers, key=lambda item: (item.get("Names") or [""])[0]):
        labels = container.get("Labels") or {}
        service, shown = labels.get(SERVICE), ((container.get("Names") or ["?"])[0]).lstrip("/")
        spec = services.get(service)
        if not isinstance(spec, dict):
            notes.append(f"{shown} runs service {service}, which the files don't have (or only in a profile not chosen).")
            continue
        image = (container.get("inspect") or {}).get("Config", {}).get("Image") or container.get("Image")
        if spec.get("image") and image and spec["image"] != image:
            notes.append(f"{shown} runs {image}, but the files say {spec['image']}: deploying it would change that.")
        wanted = set()
        for volume in spec.get("volumes") or []:
            if not isinstance(volume, dict) or volume.get("type") not in ("bind", "volume") or not volume.get("source"):
                continue
            source = volume["source"] if volume["type"] == "bind" else volume_name(config, name, volume["source"])
            wanted.add((volume["type"], source, volume.get("target")))
        running = {(mount.get("Type"), mount.get("Source") if mount.get("Type") == "bind" else mount.get("Name"),
                    mount.get("Destination")) for mount in (container.get("inspect") or {}).get("Mounts") or []
                   if mount.get("Type") in ("bind", "volume")}
        running = {item for item in running if not (item[0] == "volume" and len(str(item[1])) == 64)}  # Anonymous ones.
        for kind, source, target in sorted(wanted - running):
            notes.append(f"The files mount {source} at {target} in {service}, but {shown} doesn't.")
        for kind, source, target in sorted(running - wanted):
            notes.append(f"{shown} mounts {source} at {target}, but the files don't.")
    return notes


def plan(stacks, name):
    """What adopting a project would take in, and what's worth knowing first. Its digest is what adopt() confirms."""
    check_name(name)
    need(not (stacks.directory / name).exists(), f"There's already a stack named {name} in KVM Edge.")
    docker = stacks.engine() if stacks.engine else None
    need(docker is not None, "Docker isn't available.")
    containers = members(docker, name)
    need(containers, f"No containers belong to Compose project {name}, so there's nothing to adopt.")
    labels = [container.get("Labels") or {} for container in containers]
    working = one((item.get(WORKING_DIR) for item in labels), "which directory it was started in")
    files = one((item.get(CONFIG_FILES) for item in labels), "which compose files it was started with").split(",")
    need(len(files) <= MAX_FILES, f"It was started with {len(files)} compose files; KVM Edge keeps a compose file and an "
                                  "override file. Merge them, start it again, and adopt it then.")
    need(os.path.isdir(working), f"It was started in {working}, which isn't there any more.")
    texts = [read(path, MAX_COMPOSE, "compose file") for path in files]
    environment = {item.get(ENVIRONMENT_FILE) for item in labels if item.get(ENVIRONMENT_FILE)}
    env_path = environment.pop() if len(environment) == 1 else os.path.join(working, ENV_FILE)
    need("," not in env_path, "It was started with more than one environment file, which KVM Edge doesn't keep.")
    env = read(env_path, MAX_ENV, "environment file") if os.path.isfile(os.path.realpath(env_path)) else ""
    stacks.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=stacks.directory, prefix=".adopt-") as scratch:
        copies = drafts(scratch, texts[0], texts[1] if len(texts) > 1 else "", env)
        config, notes = stacks.read_config(name, scratch, copies, Path(working), [], project=working)
        found = stacks.described(name, config, notes, scratch, copies, project=working)
    differences = compare(name, config, containers) if config is not None else []
    digest = hashlib.sha256(json.dumps([working, files, texts, env_path, env]).encode()).hexdigest()
    return {**found, "name": name, "workingDir": working, "envFile": env_path if env else None,
            "envKeys": sorted(env_values(env)), "containers": len(containers), "differences": differences,
            "files": [{"path": path, "as": target, "size": len(text.encode())}
                      for path, target, text in zip(files, (COMPOSE_FILE, OVERRIDE_FILE), texts)],
            "unaccepted": [item for item in found["exposures"] if item["kind"] in OPEN], "digest": digest,
            "texts": texts, "env": env}


def adopt(stacks, name, digest, public):
    """Take a project in as planned: digest is the plan's, so files that changed since are refused."""
    accepted = check_accepted(public)
    found = plan(stacks, name)
    need(isinstance(digest, str) and digest == found["digest"],
         "The project's files changed since you reviewed them. Review adopting it again.")
    missing = [item for item in found["unaccepted"] if item["key"] not in accepted]
    if missing:
        raise Exposed(missing, what=f"Project {name}")
    stacks.tasks.check({f"stack:{name}": EXCLUSIVE}, error=DockerError, doing=f"adopt {name}")
    directory = stacks.directory / name
    directory.mkdir(mode=0o700)
    try:
        for target, text in zip((COMPOSE_FILE, OVERRIDE_FILE), found["texts"]):
            (directory / target).write_text(text)
            os.chmod(directory / target, 0o600)
        (directory / ENV_FILE).write_text(found["env"])
        os.chmod(directory / ENV_FILE, 0o600)
        stacks.write_settings(name, {
            "public": sorted(item["key"] for item in found["exposures"] if item["kind"] in OPEN),
            "projectDirectory": found["workingDir"],
            "adopted": {"time": stamp(), "from": [item["path"] for item in found["files"]], "envFile": found["envFile"]}})
    except BaseException:
        for path in directory.iterdir():
            path.unlink()
        directory.rmdir()
        raise
    revision = stacks.history.record(name, {"compose": found["texts"][0], "override": found["texts"][1] if len(found["texts"]) > 1
                                            else "", "env": found["env"], "profiles": []},
                                     f"Adopted from {found['files'][0]['path']}", stacks.actor())
    stacks.log(f"Docker stack {name}: adopted from {found['workingDir']}")
    return {"notes": [f"Its files are copied to {directory}. Its data stays in {found['workingDir']}; the files there aren't "
                      "changed, and changes made here don't change them."],
            "revision": revision, "message": f"Adopted {name}. KVM Edge manages it now."}


def public_plan(found):
    """A plan as the UI sees it: the files' texts and the .env stay in the agent."""
    return {key: value for key, value in found.items() if key not in ("texts", "env")}
