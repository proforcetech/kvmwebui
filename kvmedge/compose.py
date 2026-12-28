"""What a Compose project is, from Compose's own reading of it (`compose config --format json`).

Its services, with images, ports, mounts, networks and what each depends on;
the order they start in, as levels of a dependency map; things worth a second
look before it runs; and the reading itself, with values that may be secrets
masked. Compose has already checked the file, so this reads it; it doesn't
judge whether Compose would accept it.
"""

from .volumes import SYSTEM_TREES, TOO_BROAD, under

DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")
WIDE_CAPABILITIES = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "NET_ADMIN", "DAC_READ_SEARCH"}
MAX_SERVICES = 200


def as_list(value):
    if isinstance(value, dict):
        return sorted(value)
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def depends(spec):
    """What a service waits for, as [{service, condition}]."""
    found = spec.get("depends_on") or {}
    if isinstance(found, list):
        return [{"service": item, "condition": "service_started"} for item in found if isinstance(item, str)]
    return [{"service": name, "condition": (value or {}).get("condition", "service_started") if isinstance(value, dict)
             else "service_started"} for name, value in sorted(found.items())]


def mounts(spec):
    found = []
    for volume in spec.get("volumes") or []:
        if isinstance(volume, dict):
            found.append({"type": volume.get("type") or "volume", "source": volume.get("source") or None,
                          "target": volume.get("target"), "readOnly": bool(volume.get("read_only"))})
    return found


def unpinned(image):
    """An image without a fixed version: no tag, or :latest, and no digest."""
    if not isinstance(image, str) or "@" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def unscalable(spec):
    """Why a service can't run as more than one container, or None: a fixed name, or a fixed host port, is one only."""
    if isinstance(spec.get("container_name"), str):
        return f"it has a fixed container name, {spec['container_name']}"
    fixed = [str(port["published"]) for port in spec.get("ports") or []
             if isinstance(port, dict) and port.get("published") and "-" not in str(port["published"])]
    if fixed:
        return f"it publishes host port {', '.join(fixed)}, which only one container can have"
    return None


def services(config):
    found = []
    for name, spec in sorted(((config or {}).get("services") or {}).items())[:MAX_SERVICES]:
        if not isinstance(spec, dict):
            continue
        build = spec.get("build")
        replicas = (spec.get("deploy") or {}).get("replicas") if isinstance(spec.get("deploy"), dict) else None
        found.append({
            "name": name, "image": spec.get("image") if isinstance(spec.get("image"), str) else None,
            "build": (build.get("context") if isinstance(build, dict) else build) if build else None,
            "dependsOn": depends(spec), "profiles": as_list(spec.get("profiles")),
            "ports": [{"address": port.get("host_ip") or None, "published": str(port["published"]) if port.get("published") else None,
                       "target": port.get("target"), "protocol": port.get("protocol") or "tcp"}
                      for port in spec.get("ports") or [] if isinstance(port, dict)],
            "mounts": mounts(spec), "networks": as_list(spec.get("networks")),
            "networkMode": spec.get("network_mode") if isinstance(spec.get("network_mode"), str) else None,
            "restart": spec.get("restart") if isinstance(spec.get("restart"), str) else None,
            "healthcheck": isinstance(spec.get("healthcheck"), dict) and not spec["healthcheck"].get("disable"),
            "replicas": replicas if isinstance(replicas, int) else None,
            "containerName": spec.get("container_name") if isinstance(spec.get("container_name"), str) else None,
            "unscalable": unscalable(spec),
        })
        found[-1]["scalable"] = found[-1]["unscalable"] is None
    return found


def levels(found):
    """Services by how far down the chain of dependencies they are: level 0 waits for nothing."""
    names = {service["name"]: service for service in found}
    depth = {}

    def level(name, seen=()):
        if name in depth:
            return depth[name]
        if name in seen:  # Compose refuses a cycle; this only keeps a bad reading from looping.
            return 0
        needs = [item["service"] for item in names[name]["dependsOn"] if item["service"] in names]
        depth[name] = 1 + max((level(other, (*seen, name)) for other in needs), default=-1)
        return depth[name]

    for name in names:
        level(name)
    return [sorted(name for name, value in depth.items() if value == step) for step in range(max(depth.values(), default=-1) + 1)]


def warnings(found, config):
    """What's worth a second look: as much power over the host as root has, or an image that can change under it."""
    specs = (config or {}).get("services") or {}
    notes = []
    for service in found:
        spec = specs.get(service["name"]) or {}
        name = service["name"]
        if spec.get("privileged"):
            notes.append(f"{name} runs privileged: it has the host's devices and can take the host over.")
        for key, what in (("pid", "processes"), ("ipc", "shared memory")):
            if spec.get(key) == "host":
                notes.append(f"{name} shares the host's {what}.")
        wide = sorted(WIDE_CAPABILITIES & set(as_list(spec.get("cap_add"))))
        if wide:
            notes.append(f"{name} is given {', '.join(wide)}, powers close to root's on the host.")
        for mount in service["mounts"]:
            source = mount["source"] or ""
            if mount["type"] != "bind" or not source.startswith("/"):
                continue
            if source in DOCKER_SOCKETS:
                notes.append(f"{name} mounts Docker's socket: it can control Docker, and so the host.")
            elif source in TOO_BROAD or any(under(source, tree) for tree in SYSTEM_TREES):
                notes.append(f"{name} mounts {source} from the host{'' if mount['readOnly'] else ', writable'}.")
        if service["image"] and not service["build"] and unpinned(service["image"]):
            notes.append(f"{name} uses {service['image']}, without a fixed version: an update can bring anything. "
                         "Name a version, such as :1.27.")
    return notes


def redacted(config):
    """Compose's reading with environment values, build arguments, secret-looking labels and inline
    secret or config contents masked: interpolation puts .env values in it."""
    from .containers import HIDDEN, SENSITIVE

    def masked(values, everything):
        if isinstance(values, dict):
            return {key: (HIDDEN if value not in (None, "") and (everything or SENSITIVE.search(key)) else value)
                    for key, value in values.items()}
        if isinstance(values, list):
            return [item.split("=", 1)[0] + f"={HIDDEN}" if isinstance(item, str) and "=" in item
                    and (everything or SENSITIVE.search(item.split("=", 1)[0])) else item for item in values]
        return values

    if not isinstance(config, dict):
        return config
    shown = dict(config)
    shown["services"] = {}
    for name, spec in ((config.get("services") or {}).items()):
        if not isinstance(spec, dict):
            shown["services"][name] = spec
            continue
        spec = dict(spec)
        if "environment" in spec:
            spec["environment"] = masked(spec["environment"], True)
        if isinstance(spec.get("build"), dict) and "args" in spec["build"]:
            spec["build"] = {**spec["build"], "args": masked(spec["build"]["args"], True)}
        if "labels" in spec:
            spec["labels"] = masked(spec["labels"], False)
        shown["services"][name] = spec
    for section in ("secrets", "configs"):
        if isinstance(config.get(section), dict):
            shown[section] = {key: ({**value, **{field: HIDDEN for field in ("content", "environment") if field in value}}
                                    if isinstance(value, dict) else value) for key, value in config[section].items()}
    return shown


def describe(config):
    found = services(config)
    return {"services": found, "levels": levels(found), "warnings": warnings(found, config), "config": redacted(config)}
