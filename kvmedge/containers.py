"""One container in detail, and new standalone containers, for the root agent.

The detail is Docker's inspect, put in words the UI shows: image and digest,
state and health, restart policy, command, environment, labels, ports, mounts,
networks and limits. Environment values are left out unless asked for, and
labels and command-line arguments that look like secrets are masked, since a
password set by environment is a common way to configure an image.

A new container comes from a typed spec, each field checked here before
Docker sees it: image, name, command, environment, published ports (on
127.0.0.1 unless said otherwise), named volumes, bind paths outside the
host's system directories, tmpfs, a network, memory and CPU limits, a health
check and a restart policy. A port open to other networks, or the host's own
network, is refused until accepted by name, as for a stack.
"""

import ipaddress
import json
import os
import re
import shlex
import threading
import time

from . import containerdevices
from .docker import IMAGE_ID, MAX_JOBS, DockerError, check_container, check_image, reach, split_reference
from .stacks import Exposed, where
from .tasks import EXCLUSIVE, Task
from .volumes import SYSTEM_TREES, TOO_BROAD, under

HIDDEN = "•••"
SENSITIVE = re.compile(r"pass|secret|token|key|private|credential|auth|cookie|salt|session|signature|dsn|cert", re.IGNORECASE)
URL_CREDENTIALS = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s]+@")
MAX_HEALTH_OUTPUT = 2000

NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
VOLUME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}")
NETWORK = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
PATH = re.compile(r"/[A-Za-z0-9._@+/ -]{0,254}")
RESTART = ("no", "on-failure", "unless-stopped", "always")
PROTOCOLS = ("tcp", "udp")
MOUNT_TYPES = ("volume", "bind", "tmpfs")
MAX_PORTS = MAX_MOUNTS = 32
MAX_COMMAND = 4096
MAX_ENV = 64 * 1024
# Besides the host's system directories: Docker's and libvirt's own data, and /var/run with Docker's socket.
PRIVATE_TREES = ("/var/lib/docker", "/var/lib/containerd", "/var/lib/libvirt", "/var/run")
SPEC_FIELDS = {"name", "image", "command", "env", "ports", "mounts", "network", "memoryMiB", "cpus", "restart", "health",
               "start", "devices", "gpus", "capAdd", "privileged"}
NS = 1_000_000_000


# ---------- the detail


def mask(text):
    return URL_CREDENTIALS.sub(rf"\1{HIDDEN}@", text)


def mask_arguments(arguments):
    """Command-line arguments with secret-looking values masked: --password=x, TOKEN=x, or the value after --token."""
    shown, hide_next = [], False
    for argument in arguments or []:
        argument = str(argument)
        if hide_next and not argument.startswith("-"):
            shown.append(HIDDEN)
            hide_next = False
            continue
        hide_next = False
        name, equals, _ = argument.partition("=")
        if equals and SENSITIVE.search(name):
            shown.append(f"{name}={HIDDEN}")
        elif argument.startswith("-") and SENSITIVE.search(argument):
            shown.append(argument)
            hide_next = True
        else:
            shown.append(mask(argument))
    return shown


def nanoseconds(value):
    return round(value / NS) if value else None


def describe_ports(host_config, settings):
    """Published ports from the container's own settings (so a stopped one shows them too), and exposed ones.
    A port on every address, which Docker lists for 0.0.0.0 and :: apart, is one, with both families."""
    found, seen = [], {}
    for key, bindings in sorted(((host_config.get("PortBindings") or {}) | (settings.get("Ports") or {})).items()):
        private, _, protocol = key.partition("/")
        for binding in bindings or []:
            address = binding.get("HostIp") or ""
            exposure = reach(address)
            item = (None if exposure == "everywhere" else address, binding.get("HostPort") or "", private, protocol or "tcp")
            family = "IPv6" if ":" in address else "IPv4"
            if item in seen:
                if family not in seen[item]["families"]:
                    seen[item]["families"] = sorted(seen[item]["families"] + [family])
                continue
            seen[item] = {"address": address or None, "public": item[1] or None, "private": private,
                          "protocol": item[3], "exposure": exposure, "families": [family]}
            found.append(seen[item])
        if not bindings and (private, protocol) not in {(item["private"], item["protocol"]) for item in found}:
            found.append({"address": None, "public": None, "private": private, "protocol": protocol or "tcp",
                          "exposure": "internal"})
    return found


def detail(inspect, image=None, reveal=False):
    """Docker's inspect of a container, and of its image, as the UI shows them."""
    config = inspect.get("Config") or {}
    state = inspect.get("State") or {}
    host = inspect.get("HostConfig") or {}
    settings = inspect.get("NetworkSettings") or {}
    labels = config.get("Labels") or {}
    redacted = False

    def arguments(items):
        nonlocal redacted
        if items is None:
            return None
        shown = [str(item) for item in items] if reveal else mask_arguments(items)
        redacted = redacted or shown != [str(item) for item in items]
        return shown

    env = []
    for item in config.get("Env") or []:
        name, _, value = item.partition("=")
        env.append({"name": name, "value": value if reveal else None})
    redacted = redacted or (not reveal and bool(env))
    shown_labels = []
    for name, value in sorted(labels.items()):
        hidden = not reveal and (SENSITIVE.search(name) or mask(value) != value)
        redacted = redacted or bool(hidden)
        shown_labels.append({"name": name, "value": (HIDDEN if SENSITIVE.search(name) else mask(value)) if hidden else value})
    health = state.get("Health")
    check = config.get("Healthcheck")
    last = (health or {}).get("Log") or []
    restart = host.get("RestartPolicy") or {}
    networks = []
    for name, value in sorted((settings.get("Networks") or {}).items()):
        value = value or {}
        networks.append({"name": name, "ipv4": value.get("IPAddress") or None, "ipv6": value.get("GlobalIPv6Address") or None,
                         "mac": value.get("MacAddress") or None, "gateway": value.get("Gateway") or None,
                         "aliases": [alias for alias in value.get("Aliases") or [] if alias != inspect.get("Id", "")[:12]]})
    return {
        "id": inspect.get("Id"), "name": (inspect.get("Name") or "").lstrip("/"),
        "created": inspect.get("Created"),
        "image": config.get("Image"), "imageId": inspect.get("Image"),
        "digests": (image or {}).get("RepoDigests") or [],
        "platform": "/".join(part for part in ((image or {}).get("Os"), (image or {}).get("Architecture")) if part) or None,
        "state": {"status": state.get("Status"), "startedAt": state.get("StartedAt"), "finishedAt": state.get("FinishedAt"),
                  "exitCode": state.get("ExitCode"), "error": state.get("Error") or None,
                  "oomKilled": bool(state.get("OOMKilled")), "restarts": inspect.get("RestartCount") or 0},
        "health": {"status": health.get("Status"), "failingStreak": health.get("FailingStreak") or 0,
                   "last": {"exitCode": last[-1].get("ExitCode"), "end": last[-1].get("End"),
                            "output": mask((last[-1].get("Output") or "")[-MAX_HEALTH_OUTPUT:])} if last else None}
        if health else None,
        "healthcheck": {"test": arguments(check.get("Test")), "interval": nanoseconds(check.get("Interval")),
                        "timeout": nanoseconds(check.get("Timeout")), "retries": check.get("Retries"),
                        "startPeriod": nanoseconds(check.get("StartPeriod"))}
        if check and check.get("Test") and check["Test"] != ["NONE"] else None,
        "restart": {"policy": restart.get("Name") or "no", "maximumRetries": restart.get("MaximumRetryCount") or 0},
        "entrypoint": arguments(config.get("Entrypoint")), "command": arguments(config.get("Cmd")),
        "workdir": config.get("WorkingDir") or None, "user": config.get("User") or None, "tty": bool(config.get("Tty")),
        "env": env, "labels": shown_labels, "redacted": redacted, "revealed": reveal,
        "ports": describe_ports(host, settings), "networkMode": host.get("NetworkMode"),
        "mounts": [{"type": mount.get("Type"), "name": mount.get("Name") or None, "source": mount.get("Source") or None,
                    "destination": mount.get("Destination"), "readOnly": not mount.get("RW", True)}
                   for mount in inspect.get("Mounts") or []],
        "networks": networks,
        "limits": {"memory": host.get("Memory") or None, "memoryReservation": host.get("MemoryReservation") or None,
                   "cpus": host.get("NanoCpus") / NS if host.get("NanoCpus") else
                   (host["CpuQuota"] / host["CpuPeriod"] if host.get("CpuQuota") and host.get("CpuPeriod") else None),
                   "cpuShares": host.get("CpuShares") or None, "pids": host.get("PidsLimit") or None,
                   "cpuset": host.get("CpusetCpus") or None},
        "privileged": bool(host.get("Privileged")), "capAdd": host.get("CapAdd") or [],
        "readOnlyRoot": bool(host.get("ReadonlyRootfs")), "devices": len(host.get("Devices") or []),
        "project": labels.get("com.docker.compose.project"), "service": labels.get("com.docker.compose.service"),
        "managed": labels.get("kvm-edge.managed") == "1",
    }


def inspect(docker, container_id, reveal=False):
    check_container(container_id)
    if type(reveal) is not bool:
        raise DockerError("Say whether to show the environment's values, as true or false.")
    found = docker.request("GET", f"/containers/{container_id}/json")
    try:
        image = docker.request("GET", f"/images/{found.get('Image')}/json") if found.get("Image") else None
    except DockerError:
        image = None  # Removed since, or a dangling layer: the rest still shows.
    shown = detail(found, image, reveal)
    if reveal:
        docker.log(f"Docker container {shown['name']} ({container_id[:12]}): environment shown")
    return {"container": shown}


# ---------- a new container


def need(condition, message):
    if not condition:
        raise DockerError(message)


def whole(value, low, high, what):
    need(type(value) is int and low <= value <= high, f"Give {what} as a whole number from {low} to {high}.")
    return value


def check_path(path, what):
    need(isinstance(path, str) and PATH.fullmatch(path) and os.path.normpath(path) == path and "/." not in path,
         f"Give {what} as an absolute path, such as /srv/app/data, without .. or a trailing /.")
    return path


def check_bind(path):
    """A host directory or file to mount: it has to exist, and not be in a system directory, wherever its links lead."""
    check_path(path, "the host path")
    real = os.path.realpath(path)
    for candidate in {path, real}:
        need(candidate not in TOO_BROAD, f"{candidate} is too broad to mount into a container: choose a directory in it.")
        refused = next((tree for tree in SYSTEM_TREES + PRIVATE_TREES if under(candidate, tree)), None)
        need(refused is None, f"{candidate} is in {refused}, which containers don't get: choose a directory of your own, "
                              "or a named volume.")
    need(os.path.exists(real), f"{path} doesn't exist on this host. Create it first, or use a named volume.")
    return path


def check_ports(ports):
    need(isinstance(ports, list) and len(ports) <= MAX_PORTS, f"Give up to {MAX_PORTS} ports, as a list.")
    checked, seen = [], set()
    for port in ports:
        need(isinstance(port, dict) and set(port) <= {"address", "host", "container", "protocol"},
             "Give each port as its address, host port, container port and protocol.")
        address = port.get("address", "127.0.0.1")
        need(isinstance(address, str), "Give each port's address as text, such as 127.0.0.1.")
        try:
            address = str(ipaddress.ip_address(address.strip("[]")))
        except ValueError:
            raise DockerError(f"{address} isn't an IP address to publish on. Use 127.0.0.1 for this host only.") from None
        host = whole(port.get("host", 0), 0, 65535, "the host port (0 for any free one)")
        container = whole(port.get("container"), 1, 65535, "the container port")
        protocol = port.get("protocol", "tcp")
        need(protocol in PROTOCOLS, "Choose tcp or udp for each port.")
        key = (address, host, protocol)
        need(not host or key not in seen, f"Port {host}/{protocol} on {address} is published twice.")
        seen.add(key)
        checked.append({"address": address, "host": host, "container": container, "protocol": protocol})
    return checked


def check_mounts(mounts):
    need(isinstance(mounts, list) and len(mounts) <= MAX_MOUNTS, f"Give up to {MAX_MOUNTS} mounts, as a list.")
    checked, targets = [], set()
    for mount in mounts:
        need(isinstance(mount, dict) and set(mount) <= {"type", "source", "target", "readonly", "sizeMiB"},
             "Give each mount as its type, source, target, and whether it's read-only.")
        kind = mount.get("type")
        need(kind in MOUNT_TYPES, "Choose a named volume, a host path or tmpfs for each mount.")
        target = check_path(mount.get("target"), "where it's mounted in the container")
        need(target != "/", "A mount can't replace the container's whole file system.")
        need(target not in targets, f"Two mounts are at {target}.")
        targets.add(target)
        readonly = mount.get("readonly", False)
        need(type(readonly) is bool, "Say whether each mount is read-only, as true or false.")
        item = {"Type": kind, "Target": target, "ReadOnly": readonly}
        if kind == "volume":
            source = mount.get("source")
            need(isinstance(source, str) and VOLUME.fullmatch(source),
                 "Name each volume with letters, digits, _, . and -, starting with a letter or digit.")
            item["Source"] = source
        elif kind == "bind":
            item["Source"] = check_bind(mount.get("source"))
        else:
            need(mount.get("source") in (None, ""), "A tmpfs mount has no source.")
            size = mount.get("sizeMiB")
            item.pop("ReadOnly")
            if size is not None:
                item["TmpfsOptions"] = {"SizeBytes": whole(size, 1, 65536, "the tmpfs size in MiB") * 1024 ** 2}
        checked.append(item)
    return checked


def check_env(text):
    need(isinstance(text, str) and "\0" not in text, "Give the environment as text, one NAME=value a line.")
    need(len(text.encode()) <= MAX_ENV, f"The environment is over {MAX_ENV // 1024} KiB.")
    env, names = [], set()
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, equals, _ = line.partition("=")
        need(equals and ENV_NAME.fullmatch(name), f"Line {number} of the environment isn't NAME=value.")
        need(name not in names, f"{name} is set twice in the environment.")
        names.add(name)
        env.append(line)
    return env


def check_health(health):
    if health is None:
        return None
    need(isinstance(health, dict) and set(health) <= {"command", "interval", "timeout", "retries", "startPeriod"},
         "Give the health check as its command, interval, timeout, retries and start period.")
    command = health.get("command")
    need(isinstance(command, str) and command.strip() and len(command) <= MAX_COMMAND and "\0" not in command,
         "Give the health check's command, such as curl -f http://localhost/ || exit 1.")
    return {"Test": ["CMD-SHELL", command.strip()],
            "Interval": whole(health.get("interval", 30), 1, 86400, "the check's interval in seconds") * NS,
            "Timeout": whole(health.get("timeout", 10), 1, 3600, "the check's timeout in seconds") * NS,
            "Retries": whole(health.get("retries", 3), 1, 100, "the retries before it's unhealthy"),
            "StartPeriod": whole(health.get("startPeriod", 0), 0, 86400, "the start period in seconds") * NS}


def exposures(ports, network):
    """What the container makes reachable from more than this host, each with the key it's accepted by."""
    found = []
    if network == "host":
        found.append({"key": "host-network", "kind": "host",
                      "text": "it uses the host's network: every port it listens on is open on the host's addresses"})
    for port in ports:
        kind, text = where(port["address"])
        if kind in ("everywhere", "public"):
            what = f"{port['host']} → {port['container']}/{port['protocol']}" if port["host"] else \
                f"{port['container']}/{port['protocol']} on a random port"
            found.append({"key": f"{port['address']}:{port['host'] or 'random'}->{port['container']}/{port['protocol']}",
                          "kind": kind, "text": f"it publishes {what}, {text}"})
    return found


def build(spec, networks, hardware=None):
    """Docker's create body from a spec, checked: (name, body, ports, network). hardware() gives
    {"tree", "inventory", "runtimes"} for devices and GPUs, read only when the spec has them."""
    need(isinstance(spec, dict), "Describe the container as an object.")
    unknown = sorted(set(spec) - SPEC_FIELDS)
    need(not unknown, f"Unknown setting: {', '.join(unknown)}.")
    name = spec.get("name")
    need(isinstance(name, str) and NAME.fullmatch(name),
         "Name the container with letters, digits, _, . and -, starting with a letter or digit.")
    image = spec.get("image")
    check_image(image)
    command = spec.get("command") or ""
    need(isinstance(command, str) and len(command) <= MAX_COMMAND and "\0" not in command,
         f"Give the command as text, up to {MAX_COMMAND} characters.")
    try:
        argv = shlex.split(command)
    except ValueError as error:
        raise DockerError(f"The command doesn't parse: {error}. Quote it as a shell would.") from None
    env = check_env(spec.get("env") or "")
    ports = check_ports(spec.get("ports") or [])
    mounts = check_mounts(spec.get("mounts") or [])
    network = spec.get("network") or "bridge"
    need(isinstance(network, str) and NETWORK.fullmatch(network), "Choose a network for the container.")
    need(network in ("host", "none") or network in networks, f"There's no Docker network {network}.")
    need(not ports or network not in ("host", "none"),
         "A container on the host's network, or on none, doesn't publish ports: remove them, or choose another network.")
    restart = spec.get("restart", "unless-stopped")
    need(restart in RESTART, f"Choose a restart policy: {', '.join(RESTART)}.")
    host = {"RestartPolicy": {"Name": restart}, "NetworkMode": network, "Mounts": mounts,
            "PortBindings": {}}
    for port in ports:
        host["PortBindings"].setdefault(f"{port['container']}/{port['protocol']}", []).append(
            {"HostIp": port["address"], "HostPort": str(port["host"]) if port["host"] else ""})
    memory = spec.get("memoryMiB")
    if memory is not None:
        host["Memory"] = whole(memory, 6, 1024 * 1024, "the memory limit in MiB") * 1024 ** 2
    cpus = spec.get("cpus")
    if cpus is not None:
        need(type(cpus) in (int, float) and 0.01 <= cpus <= 512, "Give the CPU limit as a number of CPUs, such as 1.5.")
        host["NanoCpus"] = round(cpus * NS)
    devices, gpus = spec.get("devices") or [], spec.get("gpus")
    if devices or gpus not in (None, "", 0):
        need(hardware is not None, "Devices and GPUs are checked against the host's hardware, which isn't available here.")
        context = hardware()
        if devices:
            host["Devices"] = containerdevices.check_devices(devices, context["tree"], context["inventory"],
                                                             context.get("is_char", containerdevices.char_device))
        requests = containerdevices.check_gpus(gpus, context["runtimes"])
        if requests:
            host["DeviceRequests"] = requests
    capabilities = containerdevices.check_privileges(spec.get("capAdd") or [], spec.get("privileged", False))
    if capabilities:
        host["CapAdd"] = capabilities
    if spec.get("privileged"):
        host["Privileged"] = True
    body = {"Image": image, "Env": env, "Labels": {"kvm-edge.managed": "1"}, "HostConfig": host,
            "ExposedPorts": {f"{port['container']}/{port['protocol']}": {} for port in ports}}
    if argv:
        body["Cmd"] = argv
    health = check_health(spec.get("health"))
    if health:
        body["Healthcheck"] = health
    if network not in ("host", "none", "bridge"):
        body["NetworkingConfig"] = {"EndpointsConfig": {network: {}}}
    return name, body, ports, network


def unaccepted(body, ports, network, accepted):
    """Refuse what makes the container reachable from other networks, or gives it more of the host, until accepted."""
    missing = [item for item in exposures(ports, network) if item["key"] not in set(accepted)]
    if missing:
        raise Exposed(missing, "This container")
    host = body["HostConfig"]
    missing = [item for item in containerdevices.elevations(host.get("Devices"), host.get("DeviceRequests"),
                                                            host.get("CapAdd") or [], bool(host.get("Privileged")))
               if item["key"] not in set(accepted)]
    if missing:
        raise containerdevices.Elevated(missing)


def create(docker, spec, accepted, hardware=None):
    """Create a container from a checked spec, and start it if asked."""
    need(isinstance(accepted, list) and all(isinstance(item, str) for item in accepted),
         "Say which public ports and privileges to accept, as a list of their keys.")
    networks = {item.get("Name") for item in docker.request("GET", "/networks") or []}
    name, body, ports, network = build(spec, networks, hardware)
    start = spec.get("start", True)
    need(type(start) is bool, "Say whether to start it, as true or false.")
    unaccepted(body, ports, network, accepted)
    image = body["Image"]
    try:
        docker.request("GET", f"/images/{image}/json")
    except DockerError:
        label = image.removeprefix("sha256:")[:12] if IMAGE_ID.fullmatch(image) else image
        raise DockerError(f"{label} isn't on this host yet. Pull it under Images first.") from None
    created = docker.request("POST", "/containers/create", {"name": name}, body)
    container_id = created["Id"]
    docker.log(f"Docker container {name} ({container_id[:12]}) created from {image}")
    notes = [f"Docker warns: {warning}" for warning in created.get("Warnings") or []]
    volumes = sorted(mount["Source"] for mount in body["HostConfig"]["Mounts"] if mount["Type"] == "volume")
    if volumes:
        notes.append(f"Docker makes the volume{'s' if len(volumes) > 1 else ''} {', '.join(volumes)} if missing; "
                     "removing the container keeps them.")
    if not start:
        return {"id": container_id, "message": f"Created {name}.", "notes": notes}
    try:
        docker.request("POST", f"/containers/{container_id}/start")
    except DockerError as error:
        return {"id": container_id, "message": f"Created {name}, but it didn't start: {error}", "notes": notes}
    return {"id": container_id, "message": f"Created and started {name}.", "notes": notes}


# ---------- changing a container: its spec, rename, recreate and roll back

PREVIOUS = ".previous"  # The container a recreate replaced, kept stopped to roll back to.
MAX_STOP = 300
MAX_HEALTH_WAIT = 300
SETTLE = 5  # Seconds a container without a health check has to keep running to count as started.


def by_name(docker, name):
    """The container with exactly this name, from Docker's list, or None."""
    found = docker.request("GET", "/containers/json", {"all": "1", "filters": json.dumps({"name": [f"^/{re.escape(name)}$"]})})
    return next((item for item in found or [] if f"/{name}" in (item.get("Names") or [])), None)


def standalone(found, doing):
    labels = (found.get("Config") or {}).get("Labels") or {}
    project = labels.get("com.docker.compose.project")
    need(not project, f"It belongs to the Compose project {project}: change it in its compose file, which would {doing} "
                      "it back otherwise.")


def lost_settings(found, image):
    """Settings the spec has no place for, which recreating would drop."""
    config, host = found.get("Config") or {}, found.get("HostConfig") or {}
    image_config = (image or {}).get("Config") or {}
    image_labels = image_config.get("Labels") or {}
    lost = []
    checks = [
        (host.get("ExtraHosts"), "extra hosts"), (host.get("Dns"), "DNS servers"), (host.get("Sysctls"), "sysctls"),
        (host.get("SecurityOpt"), "security options"), (host.get("PidMode"), "the host's process namespace"),
        (host.get("IpcMode") not in (None, "", "private", "shareable"), "a shared IPC namespace"),
        (config.get("Entrypoint") not in (None, image_config.get("Entrypoint")), "its entry point"),
        (config.get("User") not in ("", None, image_config.get("User") or ""), "its user"),
        (config.get("WorkingDir") not in ("", None, image_config.get("WorkingDir") or ""), "its working directory"),
        (len((found.get("NetworkSettings") or {}).get("Networks") or {}) > 1, "networks beyond the first"),
        (any(name not in image_labels and name != "kvm-edge.managed" for name in config.get("Labels") or {}), "its labels"),
    ]
    return containerdevices.spec_fields(host)[1] + [what for present, what in checks if present]


def spec_of(found, image):
    """The spec that makes this container again, as the create dialog takes it; and what it can't carry."""
    config, host = found.get("Config") or {}, found.get("HostConfig") or {}
    image_config = (image or {}).get("Config") or {}
    image_env = set(image_config.get("Env") or [])
    command = config.get("Cmd")
    ports = []
    for key, bindings in sorted((host.get("PortBindings") or {}).items()):
        private, _, protocol = key.partition("/")
        for binding in bindings or []:
            ports.append({"address": binding.get("HostIp") or "0.0.0.0", "host": int(binding.get("HostPort") or 0),
                          "container": int(private), "protocol": protocol or "tcp"})
    mounts = []
    for mount in found.get("Mounts") or []:
        if mount.get("Type") == "volume" and mount.get("Name"):
            mounts.append({"type": "volume", "source": mount["Name"], "target": mount["Destination"],
                           "readonly": not mount.get("RW", True)})
        elif mount.get("Type") == "bind":
            mounts.append({"type": "bind", "source": mount["Source"], "target": mount["Destination"],
                           "readonly": not mount.get("RW", True)})
    for mount in host.get("Mounts") or []:
        if mount.get("Type") == "tmpfs":
            size = (mount.get("TmpfsOptions") or {}).get("SizeBytes")
            mounts.append({"type": "tmpfs", "target": mount["Target"], **({"sizeMiB": size // 1024 ** 2} if size else {})})
    check = config.get("Healthcheck")
    health = None
    if check and check.get("Test") and check != image_config.get("Healthcheck") and check["Test"][0] in ("CMD", "CMD-SHELL"):
        health = {"command": check["Test"][1] if check["Test"][0] == "CMD-SHELL" else shlex.join(check["Test"][1:]),
                  "interval": nanoseconds(check.get("Interval")) or 30, "timeout": nanoseconds(check.get("Timeout")) or 10,
                  "retries": check.get("Retries") or 3, "startPeriod": nanoseconds(check.get("StartPeriod")) or 0}
    network = host.get("NetworkMode") or "bridge"
    spec = {
        "name": (found.get("Name") or "").lstrip("/"), "image": config.get("Image"),
        "command": shlex.join(command) if command and command != image_config.get("Cmd") else "",
        "env": "".join(f"{item}\n" for item in config.get("Env") or [] if item not in image_env),
        "ports": ports, "mounts": mounts, "network": "bridge" if network == "default" else network,
        "memoryMiB": host["Memory"] // 1024 ** 2 if host.get("Memory") else None,
        "cpus": host["NanoCpus"] / NS if host.get("NanoCpus") else None,
        "restart": (host.get("RestartPolicy") or {}).get("Name") or "no", "health": health,
        **containerdevices.spec_fields(host)[0],
    }
    return spec, lost_settings(found, image)


def read_spec(docker, container_id):
    """A container's spec, with its environment's values, to edit or clone it."""
    check_container(container_id)
    found = docker.request("GET", f"/containers/{container_id}/json")
    try:
        image = docker.request("GET", f"/images/{found.get('Image')}/json")
    except DockerError:
        image = None
    spec, lost = spec_of(found, image)
    labels = (found.get("Config") or {}).get("Labels") or {}
    docker.log(f"Docker container {spec['name']} ({container_id[:12]}): settings read to edit")
    return {"spec": spec, "lost": lost, "project": labels.get("com.docker.compose.project"),
            "previous": bool(by_name(docker, spec["name"] + PREVIOUS))}


def rename(docker, container_id, name):
    check_container(container_id)
    need(isinstance(name, str) and NAME.fullmatch(name) and not name.endswith(PREVIOUS),
         "Name the container with letters, digits, _, . and -, starting with a letter or digit.")
    found = docker.request("GET", f"/containers/{container_id}/json")
    standalone(found, "name")
    old = (found.get("Name") or "").lstrip("/")
    if old == name:
        return {"message": f"It's already called {name}.", "notes": []}
    docker.request("POST", f"/containers/{container_id}/rename", {"name": name})
    previous = by_name(docker, old + PREVIOUS)
    if previous:  # Its rollback goes with it.
        docker.request("POST", f"/containers/{previous['Id']}/rename", {"name": name + PREVIOUS})
    docker.log(f"Docker container {old} ({container_id[:12]}) renamed {name}")
    return {"message": f"Renamed {old} to {name}.", "notes": []}


class Recreate(Task):
    kind = "recreate"

    def __init__(self, name):
        super().__init__(f"Recreate {name}", {f"container:{name}": EXCLUSIVE},
                         {"type": "container", "id": name, "name": name})
        self.reference = name
        self.status = "Starting"

    def describe(self):
        return {"id": self.id, "kind": "recreate", "reference": self.reference, "state": self.state, "error": self.error,
                "status": self.status, "done": None, "total": None, "notes": list(self.notes),
                "started": round(self.started), "finished": round(self.finished) if self.finished else None}


def recreate(docker, container_id, spec, accepted, pull, stopTimeout, hardware=None):
    """Make a container again from a changed spec, or a newer image, in the background: the old one is stopped and kept
    as NAME.previous, the new one started and its health awaited, and the old one put back if it doesn't come up."""
    check_container(container_id)
    need(type(pull) is bool, "Say whether to pull the image again, as true or false.")
    stop = whole(stopTimeout, 1, MAX_STOP, "the seconds it has to stop")
    need(isinstance(accepted, list) and all(isinstance(item, str) for item in accepted),
         "Say which public ports to accept, as a list of their keys.")
    found = docker.request("GET", f"/containers/{container_id}/json")
    standalone(found, "change")
    old = (found.get("Name") or "").lstrip("/")
    networks = {item.get("Name") for item in docker.request("GET", "/networks") or []}
    name, body, ports, network = build(spec, networks, hardware)
    need(not name.endswith(PREVIOUS), f"Names ending {PREVIOUS} are kept for the container a recreate replaces.")
    need(name == old or not by_name(docker, name), f"There's a container called {name} already.")
    unaccepted(body, ports, network, accepted)
    try:
        image = docker.request("GET", f"/images/{found.get('Image')}/json")
    except DockerError:
        image = None
    lost = lost_settings(found, image)
    need(not lost, f"Recreating {old} would lose settings KVM Edge doesn't edit: {', '.join(lost)}. Change it as it was made.")
    def effective(created):  # A command that's the image's own is the same as none.
        return {key: value for key, value in created.items()
                if key != "Cmd" or value != ((image or {}).get("Config") or {}).get("Cmd")}
    try:  # Unchanged, it's recreated only if pulling brings a newer image.
        unchanged = effective(build(spec_of(found, image)[0], networks, hardware)[1]) == effective(body)
    except DockerError:
        unchanged = False
    need(pull or not unchanged, "Nothing changed. Tick Pull the image again to update it.")
    if not pull:
        try:
            docker.request("GET", f"/images/{body['Image']}/json")
        except DockerError:
            raise DockerError(f"{body['Image']} isn't on this host yet. Pull it, or tick Pull the image again.") from None
    job = Recreate(old)
    with docker.lock:
        docker.tasks.add(job, error=DockerError, busy=f"{old} is being changed already.")
        docker.jobs = (docker.jobs + [job])[-MAX_JOBS:]
    docker.tasks.remember(job, name=old, renamed=name, running=bool((found.get("State") or {}).get("Running")))
    threading.Thread(target=recreating, args=(docker, job, found, name, body, pull, stop, unchanged), daemon=True).start()
    return {"notes": [], "job": job.describe(), "message": f"Recreating {old}. Its progress shows under the containers."}


def pull_image(docker, reference):
    image, tag = split_reference(reference)
    data = docker.request("POST", "/images/create", {"fromImage": image, **({"tag": tag} if tag else {})}, timeout=900, raw=True)
    for line in data.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        failed = (event.get("errorDetail") or {}).get("message") or event.get("error")
        if failed:
            raise DockerError(failed)


def settled(docker, container_id):
    """Why a started container didn't come up, or None: it has to turn healthy if it has a health check, its own or
    its image's, and otherwise keep running for a few seconds."""
    checks = ((docker.request("GET", f"/containers/{container_id}/json").get("Config") or {}).get("Healthcheck") or {})
    has_check = bool(checks.get("Test")) and checks["Test"] != ["NONE"]
    deadline = time.monotonic() + (MAX_HEALTH_WAIT if has_check else SETTLE)
    while True:
        state = docker.request("GET", f"/containers/{container_id}/json").get("State") or {}
        if not state.get("Running") or state.get("Restarting"):
            return f"it stopped (exit code {state.get('ExitCode')}){': ' + state['Error'] if state.get('Error') else ''}"
        health = (state.get("Health") or {}).get("Status")
        if has_check and health == "healthy":
            return None
        if has_check and health == "unhealthy":
            return "its health check failed"
        if time.monotonic() >= deadline:
            return f"it wasn't healthy after {MAX_HEALTH_WAIT} seconds" if has_check else None
        time.sleep(0.5)


def recreating(docker, job, found, name, body, pull, stop, unchanged):
    old = job.reference
    old_id = found["Id"]
    was_running = bool((found.get("State") or {}).get("Running"))
    state, error, new_id, moved = "failed", "It stopped unexpectedly.", None, False
    try:
        if pull:
            job.status = f"Pulling {body['Image']}"
            pull_image(docker, body["Image"])
            if unchanged and docker.request("GET", f"/images/{body['Image']}/json").get("Id") == found.get("Image"):
                state, error, job.status = "done", None, "Already up to date"
                job.notes.append(f"{body['Image']} has nothing newer, so {old} was left as it is.")
                return
        before = by_name(docker, old + PREVIOUS)
        if before:
            job.status = f"Removing the older {old}{PREVIOUS}"
            docker.request("DELETE", f"/containers/{before['Id']}", {"force": "1"})
        if was_running:
            job.status = f"Stopping {old}"
            docker.request("POST", f"/containers/{old_id}/stop", {"t": str(stop)}, timeout=stop + 30)
        docker.request("POST", f"/containers/{old_id}/rename", {"name": old + PREVIOUS})
        moved = True
        job.status = f"Creating {name}"
        new_id = docker.request("POST", "/containers/create", {"name": name}, body)["Id"]
        job.status = f"Starting {name}"
        docker.request("POST", f"/containers/{new_id}/start")
        job.status = "Checking it comes up"
        problem = settled(docker, new_id)
        if problem:
            raise DockerError(f"{name} didn't come up: {problem}")
        state, error, job.status = "done", None, "Recreated"
        job.notes.append(f"The old container is kept, stopped, as {old}{PREVIOUS}: roll back to it, or remove it once "
                         "you're happy.")
        docker.log(f"Docker container {old} recreated as {name} ({new_id[:12]})")
    except (DockerError, OSError) as failure:
        error = str(failure)
        if moved:
            error += put_back(docker, old, old_id, new_id, was_running)
        job.status = "Failed"
    finally:
        job.finished = time.time()
        docker.tasks.finish(job, state, error)


def put_back(docker, old, old_id, new_id, was_running):
    """After a failed recreate: the new container goes, and the old one is back as it was. Words for the error."""
    try:
        if new_id:
            docker.request("DELETE", f"/containers/{new_id}", {"force": "1"})
        docker.request("POST", f"/containers/{old_id}/rename", {"name": old})
        if was_running:
            docker.request("POST", f"/containers/{old_id}/start")
    except DockerError as error:
        return f" Putting the old one back failed too: {error}. It's {old}{PREVIOUS}; start it by hand."
    return f" The old {old} is back{' and running' if was_running else ''}."


def recover(docker, record):
    """After the agent stopped mid-recreate: if the old container was set aside and no new one took its name, put it back."""
    recovery = record.get("recovery") or {}
    old, renamed = recovery.get("name"), recovery.get("renamed")
    if not old:
        return "The agent stopped while recreating a container. Check it on the Containers page."
    try:
        previous = by_name(docker, old + PREVIOUS)
        if previous and not by_name(docker, renamed or old):
            docker.request("POST", f"/containers/{previous['Id']}/rename", {"name": old})
            if recovery.get("running"):
                docker.request("POST", f"/containers/{previous['Id']}/start")
            return f"The agent stopped while recreating {old}, so the old container was put back."
    except DockerError as error:
        return f"The agent stopped while recreating {old}, and putting the old one back failed: {error}."
    return f"The agent stopped while recreating {old}. Check it on the Containers page."


def roll_back(docker, container_id, stopTimeout):
    """Swap a recreated container with the one it replaced: the previous runs again, the newer one is kept as previous."""
    check_container(container_id)
    stop = whole(stopTimeout, 1, MAX_STOP, "the seconds it has to stop")
    found = docker.request("GET", f"/containers/{container_id}/json")
    standalone(found, "change")
    name = (found.get("Name") or "").lstrip("/")
    previous = by_name(docker, name + PREVIOUS)
    need(previous, f"There's no earlier {name} to roll back to.")
    running = bool((found.get("State") or {}).get("Running"))
    if running:
        docker.request("POST", f"/containers/{container_id}/stop", {"t": str(stop)}, timeout=stop + 30)
    swap = f"{name}.rolling-back"
    docker.request("POST", f"/containers/{container_id}/rename", {"name": swap})
    docker.request("POST", f"/containers/{previous['Id']}/rename", {"name": name})
    docker.request("POST", f"/containers/{container_id}/rename", {"name": name + PREVIOUS})
    notes = []
    try:
        docker.request("POST", f"/containers/{previous['Id']}/start")
    except DockerError as error:
        notes.append(f"It didn't start: {error}")
    docker.log(f"Docker container {name} rolled back to {previous['Id'][:12]}")
    return {"id": previous["Id"], "message": f"Rolled {name} back to the container it replaced.",
            "notes": notes + [f"The newer one is kept, stopped, as {name}{PREVIOUS}."]}
