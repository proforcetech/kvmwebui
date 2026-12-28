"""Docker, for the root agent: what's running, and a fixed set of things to do with it.

KVM Edge talks to the Docker Engine API on its unix socket, which only root and
the docker group can open: access to it is as good as root, so the UI never gets
it. The agent offers a small set of calls, each with checked arguments:

- reading the engine's version, containers, images, and each running
  container's CPU and memory use;
- starting, stopping, restarting, pausing, resuming, killing, and removing a
  container, and reading its logs;
- pulling an image (in the background, with progress), removing one, and
  pruning dangling images and stopped containers;
- a shell in a running container: the agent starts it with Docker's exec call
  and passes the connection's socket to the UI, which carries it to the
  browser's terminal the way it carries a VM's serial console.

Containers are named by ID, images by ID or a reference such as nginx:1.27.
The API version is agreed with Docker, as the docker command does: Docker's own
version, up to the newest checked here. API 1.41 (Docker 20.10, Debian 12's) is
the oldest spoken; Docker 29 refuses anything older than 1.44.
"""

from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
import urllib.parse

from .tasks import EXCLUSIVE, Task, Tasks


OLDEST_API = "1.41"
# Docker's API changelog was checked up to this version for every field and call used here.
NEWEST_API = "1.57"
# What Docker answers to a version it won't speak, such as "client version 1.41 is too old.
# Minimum supported API version is 1.44, please upgrade your client to a newer version".
VERSION_REFUSED = re.compile(r"client version \S+ is too (?:old|new)", re.IGNORECASE)
MINIMUM_API = re.compile(r"minimum supported API version is (\d+\.\d+)", re.IGNORECASE)
SOCKET = "/var/run/docker.sock"
CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}")
IMAGE_ID = re.compile(r"(sha256:)?[0-9a-f]{12,64}")
# registry[:port]/path[:tag][@digest], as Docker accepts them.
REFERENCE = re.compile(r"(?:[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
                       r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?")
ACTIONS = {
    "start": ("POST", "start", "Started"),
    "stop": ("POST", "stop", "Stopped"),
    "restart": ("POST", "restart", "Restarted"),
    "pause": ("POST", "pause", "Paused"),
    "unpause": ("POST", "unpause", "Resumed"),
    "kill": ("POST", "kill", "Killed"),
    "remove": ("DELETE", "", "Removed"),
}
MAX_LOG_LINES = 2000
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_JOBS = 10
EXEC_ID = re.compile(r"[0-9a-f]{64}")
# bash where the image has it, sh otherwise. Images without a shell (distroless ones) can't have one.
SHELL = ["/bin/sh", "-c", "if [ -x /bin/bash ]; then exec /bin/bash; fi; exec /bin/sh"]
SHELLS = ("auto", "bash", "sh", "ash", "zsh")
USER = re.compile(r"(?:[a-z_][a-z0-9_.-]{0,31}|[0-9]{1,10})(?::(?:[a-z_][a-z0-9_.-]{0,31}|[0-9]{1,10}))?")
WORKDIR = re.compile(r"/[A-Za-z0-9._@+/ -]{0,254}")
STREAMS = ("both", "out", "err")
MAX_HEADER = 16384


def api_key(version):
    """(1, 44) for "1.44", or None."""
    match = re.fullmatch(r"(\d+)\.(\d+)", str(version or "").strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def health_of(status):
    """healthy, unhealthy or starting, from Docker's status text ("Up 2 hours (healthy)"), or None."""
    match = re.search(r"\((healthy|unhealthy|health: starting)\)", status or "")
    return match and match.group(1).removeprefix("health: ")


class DockerError(RuntimeError):
    """Something to tell the user about Docker."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = path

    def connect(self):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self.timeout)
            connection.connect(self.socket_path)
        except OSError:
            connection.close()
            raise
        # Kept after http.client lets go of sock, as it does once a response is to be read to its end,
        # so a pull can be cancelled by shutting it down.
        self.sock = self.unix_socket = connection


def check_container(container_id):
    if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id):
        raise DockerError("That isn't a container's ID.")
    return container_id


def check_size(cols, rows):
    if type(cols) is not int or type(rows) is not int or not (20 <= cols <= 500 and 5 <= rows <= 200):
        raise DockerError("A terminal is 20 to 500 columns and 5 to 200 rows.")
    return cols, rows


def check_image(image):
    if not isinstance(image, str) or not (IMAGE_ID.fullmatch(image) or (len(image) <= 255 and REFERENCE.fullmatch(image))):
        raise DockerError("That isn't an image's ID or name.")
    return image


def split_reference(reference):
    """(image, tag) for Docker's create-image call: nginx -> (nginx, latest)."""
    if "@" in reference:
        return reference, ""
    last = reference.rsplit("/", 1)[-1]
    if ":" in last:
        image, tag = reference.rsplit(":", 1)
        return image, tag
    return reference, "latest"


def frames(data):
    """[(stream, bytes)] of a non-TTY container's logs, which Docker frames with 8-byte headers: 1 is stdout, 2 stderr.
    None if they aren't framed."""
    out, offset = [], 0
    while offset + 8 <= len(data):
        kind, size = data[offset], struct.unpack(">I", data[offset + 4:offset + 8])[0]
        if kind not in (0, 1, 2) or data[offset + 1:offset + 4] != b"\0\0\0":
            return None
        out.append((kind, data[offset + 8:offset + 8 + size]))
        offset += 8 + size
    return out


def log_lines(data, tty):
    """[{"stream": "out" or "err", "text"}], a line each, from the logs Docker sent."""
    found = None if tty else frames(data)
    lines, partial = [], {}
    for kind, chunk in found if found is not None else [(1, data)]:
        stream = "err" if kind == 2 else "out"
        text = partial.pop(stream, "") + chunk.decode(errors="replace")
        *whole, rest = text.split("\n")
        lines += [{"stream": stream, "text": line.rstrip("\r")} for line in whole]
        if rest:
            partial[stream] = rest
    lines += [{"stream": stream, "text": rest} for stream, rest in partial.items()]
    return lines


def demultiplex(data):
    """The text of a non-TTY container's logs, which Docker frames with 8-byte headers."""
    out, offset = [], 0
    while offset + 8 <= len(data):
        kind, size = data[offset], struct.unpack(">I", data[offset + 4:offset + 8])[0]
        if kind not in (0, 1, 2) or data[offset + 1:offset + 4] != b"\0\0\0":
            return data  # Not framed after all.
        out.append(data[offset + 8:offset + 8 + size])
        offset += 8 + size
    return b"".join(out)


def cpu_percent(stats):
    cpu, before = stats.get("cpu_stats") or {}, stats.get("precpu_stats") or {}
    used = (cpu.get("cpu_usage") or {}).get("total_usage", 0) - (before.get("cpu_usage") or {}).get("total_usage", 0)
    system = cpu.get("system_cpu_usage", 0) - before.get("system_cpu_usage", 0)
    cpus = cpu.get("online_cpus") or len((cpu.get("cpu_usage") or {}).get("percpu_usage") or []) or 1
    return round(used / system * cpus * 100, 1) if used > 0 and system > 0 else 0.0


def memory_used(stats):
    memory = stats.get("memory_stats") or {}
    usage = memory.get("usage")
    if usage is None:
        return None, memory.get("limit")
    details = memory.get("stats") or {}
    # What the kernel could drop at once isn't counted, as `docker stats` does.
    cache = details.get("inactive_file", details.get("total_inactive_file", 0))
    return max(usage - cache, 0), memory.get("limit")


# Addresses that only a LAN reaches: RFC 1918, shared (CGNAT), link-local, and IPv6 unique local and link-local.
LAN = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


def reach(address):
    """Who can reach a port published on an address. Docker's NAT rules come before the host's
    input firewall, so it's the address alone that decides: "everywhere" (every address of the
    host, IPv4 and IPv6), "local" (loopback), "lan" (a private or link-local address), "public"
    (any other address of the host), or "address" if it can't be told."""
    address = (address or "").strip("[]")
    if address in ("", "0.0.0.0", "::"):
        return "everywhere"
    try:
        found = ipaddress.ip_address(address)
    except ValueError:
        return "address"
    if found.is_loopback:
        return "local"
    if any(found in network for network in LAN if network.version == found.version):
        return "lan"
    return "public"


def exposure(port):
    return reach(port.get("IP"))


OWN_ADDRESS_DRIVERS = ("macvlan", "ipvlan")
BUILTIN_NETWORKS = ("bridge", "host", "none")


def short_name(container):
    names = container.get("Names") or []
    return names[0].lstrip("/") if names else container["Id"][:12]


# ---------- what there is

def list_networks(found, containers):
    """Docker's networks, with their subnets and who's on them."""
    joined = {}
    for container in containers:
        for name in ((container.get("NetworkSettings") or {}).get("Networks") or {}):
            joined.setdefault(name, []).append(short_name(container))
    listed = []
    for item in found:
        name = item.get("Name")
        if not name:
            continue
        labels = item.get("Labels") or {}
        listed.append({
            "name": name, "id": item.get("Id"), "driver": item.get("Driver"), "scope": item.get("Scope"),
            "bridge": (item.get("Options") or {}).get("com.docker.network.bridge.name"),
            "internal": bool(item.get("Internal")), "builtin": name in BUILTIN_NETWORKS,
            "subnets": [{"subnet": config.get("Subnet"), "gateway": config.get("Gateway") or None}
                        for config in (item.get("IPAM") or {}).get("Config") or [] if config.get("Subnet")],
            "containers": sorted(joined.get(name, [])), "project": labels.get("com.docker.compose.project"),
        })
    return sorted(listed, key=lambda item: (not item["builtin"], item["name"]))


def list_volumes(found, containers):
    """Docker's volumes, with the containers that mount them; those nothing mounts are orphans."""
    users = {}
    for container in containers:
        for mount in container.get("Mounts") or []:
            if mount.get("Type") == "volume" and mount.get("Name"):
                users.setdefault(mount["Name"], []).append({"container": short_name(container),
                                                            "destination": mount.get("Destination"),
                                                            "readOnly": not mount.get("RW", True),
                                                            "running": container.get("State") == "running"})
    listed = []
    for item in found:
        labels = item.get("Labels") or {}
        used = sorted(users.get(item.get("Name"), []), key=lambda entry: entry["container"])
        listed.append({"name": item.get("Name"), "driver": item.get("Driver"), "created": item.get("CreatedAt"),
                       "project": labels.get("com.docker.compose.project"),
                       "anonymous": labels.get("com.docker.volume.anonymous") is not None
                       or (len(item.get("Name") or "") == 64 and all(c in "0123456789abcdef" for c in item["Name"])),
                       "usedBy": used, "orphan": not used})
    return sorted(listed, key=lambda item: (item["orphan"], item["name"] or ""))


class Job(Task):
    """Pulling an image, or pushing one, in the background."""

    kind = "pull"

    def __init__(self, reference, kind="pull"):
        super().__init__(f"{'Push' if kind == 'push' else 'Pull'} {reference}", {f"image:{reference}": EXCLUSIVE},
                         {"type": "image", "id": reference, "name": reference})
        self.kind = kind
        self.reference = reference
        self.status = "Starting"
        self.layers = {}
        self.connection = None

    def progress(self):
        totals = [layer for layer in self.layers.values() if layer.get("total")]
        return self.status, sum(layer.get("current", 0) for layer in totals), sum(layer["total"] for layer in totals) or None

    def describe(self):
        _, done, total = self.progress()
        return {"id": self.id, "kind": self.kind, "reference": self.reference, "state": self.state, "error": self.error,
                "status": self.status, "done": done, "total": total, "started": round(self.started),
                "finished": round(self.finished) if self.finished else None}


class Docker:
    def __init__(self, socket_path=SOCKET, log=print, tasks=None):
        self.socket_path = socket_path
        self.log = log
        self.tasks = tasks or Tasks()
        self.jobs = []
        self.shells = []  # Exec IDs of shells opened here, which the UI may resize.
        self.auth = None  # reference -> X-Registry-Auth for it, from the registry logins kept (registries.py).
        self.lock = threading.Lock()
        self.agreed = None  # The API version agreed with Docker, until Docker restarts or refuses it.

    # ---------- the wire

    def api(self, minimum=None):
        """The API version to speak: Docker's own, from its ping, no newer than NEWEST_API
        and no older than the minimum Docker last asked for."""
        if self.agreed and not minimum:
            return self.agreed
        status, headers, _ = self.send("GET", "/_ping", timeout=5)
        offered = api_key(headers.get("API-Version"))
        if status >= 400 or offered is None:
            offered = api_key(OLDEST_API)  # Docker from before API 1.25 sent no version.
        chosen = min(offered, api_key(NEWEST_API))
        if minimum and api_key(minimum) and api_key(minimum) > chosen:
            chosen = min(api_key(minimum), offered)  # Newer than checked here, but the only version Docker accepts.
        if chosen < api_key(OLDEST_API):
            raise DockerError(f"Docker here speaks API {offered[0]}.{offered[1]}, older than {OLDEST_API} "
                              f"(Docker 20.10), the oldest KVM Edge speaks. Update Docker.")
        self.agreed = f"{chosen[0]}.{chosen[1]}"
        return self.agreed

    def send(self, method, url, body=None, timeout=30, headers=None):
        connection = UnixConnection(self.socket_path, timeout)
        try:
            headers = {**({"Content-Type": "application/json"} if body is not None else {}), **(headers or {})}
            connection.request(method, url, body=json.dumps(body) if body is not None else None, headers=headers)
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        except (OSError, http.client.HTTPException) as error:
            self.agreed = None  # Docker may have restarted as another version.
            raise DockerError(f"Couldn't reach Docker: {error}.") from error
        finally:
            connection.close()

    def run_to_file(self, container_id, argv, target, timeout=3600):
        """Run a command in a running container, without a terminal, its output written to a file as it comes
        (such as a database dump). Returns (exit code, the end of what it wrote to stderr, bytes written)."""
        if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id):
            raise DockerError("That isn't a container's ID.")
        created = self.request("POST", f"/containers/{container_id}/exec", body={
            "Cmd": argv, "AttachStdin": False, "AttachStdout": True, "AttachStderr": True, "Tty": False})
        exec_id = created["Id"]
        connection = UnixConnection(self.socket_path, timeout)
        errors, size = b"", 0
        try:
            connection.request("POST", f"/v{self.api()}/exec/{exec_id}/start", body=json.dumps({"Detach": False, "Tty": False}),
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status >= 400:
                raise DockerError(self.message(response.status, response.read()))
            while header := response.read(8):
                if len(header) < 8 or header[0] not in (0, 1, 2) or header[1:4] != b"\0\0\0":
                    raise DockerError("Docker's answer to the command wasn't the stream it should be.")
                left = struct.unpack(">I", header[4:])[0]
                while left:
                    chunk = response.read(min(left, 1024 * 1024))
                    if not chunk:
                        raise DockerError("The command's output stopped part-way.")
                    left -= len(chunk)
                    if header[0] == 2:
                        errors = (errors + chunk)[-8192:]
                    else:
                        target.write(chunk)
                        size += len(chunk)
        except (OSError, http.client.HTTPException) as error:
            raise DockerError(f"Couldn't run the command: {error}.") from error
        finally:
            connection.close()
        code = (self.request("GET", f"/exec/{exec_id}/json") or {}).get("ExitCode")
        return code, errors.decode(errors="replace").strip(), size

    def upload(self, path, source, size, timeout=3600):
        """POST a file (such as an image archive to /images/load) as it's read; returns Docker's last message."""
        if not os.path.exists(self.socket_path):
            raise DockerError("Docker isn't running on this host.")
        connection = UnixConnection(self.socket_path, timeout)
        try:
            connection.request("POST", f"/v{self.api()}{path}", body=source,
                               headers={"Content-Type": "application/x-tar", "Content-Length": str(size)})
            response = connection.getresponse()
            if response.status >= 400:
                raise DockerError(self.message(response.status, response.read()))
            last = ""
            for line in response:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                failed = (event.get("errorDetail") or {}).get("message") or event.get("error")
                if failed:
                    raise DockerError(failed)
                last = (event.get("stream") or event.get("status") or last).strip()
            return last
        except (OSError, http.client.HTTPException) as error:
            raise DockerError(f"Couldn't send it to Docker: {error}.") from error
        finally:
            connection.close()

    def download(self, path, query, target, timeout=600):
        """Stream a GET's reply (such as `docker save`'s tar) into a file; returns its size."""
        if not os.path.exists(self.socket_path):
            raise DockerError("Docker isn't running on this host.")
        connection = UnixConnection(self.socket_path, timeout)
        try:
            connection.request("GET", f"/v{self.api()}{path}?{urllib.parse.urlencode(query, doseq=True)}")
            response = connection.getresponse()
            if response.status >= 400:
                raise DockerError(self.message(response.status, response.read()))
            size = 0
            while chunk := response.read(1024 * 1024):
                target.write(chunk)
                size += len(chunk)
            return size
        except (OSError, http.client.HTTPException) as error:
            raise DockerError(f"Couldn't read from Docker: {error}.") from error
        finally:
            connection.close()

    @staticmethod
    def message(status, data):
        try:
            message = json.loads(data).get("message")
        except (ValueError, AttributeError):
            message = data.decode(errors="replace").strip()
        return message or f"Docker answered {status}."

    def request(self, method, path, query=None, body=None, timeout=30, raw=False, headers=None):
        if not os.path.exists(self.socket_path):
            raise DockerError("Docker isn't running on this host.")
        suffix = path + (f"?{urllib.parse.urlencode(query)}" if query else "")
        status, _, data = self.send(method, f"/v{self.api()}{suffix}", body, timeout, headers)
        if status == 400:
            message = self.message(status, data)
            if VERSION_REFUSED.search(message):  # Docker changed since the version was agreed: agree again, once.
                minimum = MINIMUM_API.search(message)
                self.agreed = None
                status, _, data = self.send(method, f"/v{self.api(minimum and minimum.group(1))}{suffix}", body, timeout, headers)
        if status >= 400:
            raise DockerError(self.message(status, data))
        if raw:
            return data
        return json.loads(data) if data.strip() else None

    # ---------- reading

    def state(self):
        if not os.path.exists(self.socket_path):
            return {"available": False, "reason": "missing", "containers": [], "images": [], "jobs": self.describe_jobs()}
        try:
            version = self.request("GET", "/version", timeout=5)
            containers = self.request("GET", "/containers/json", {"all": "1"})
            images = self.request("GET", "/images/json")
            networks = self.request("GET", "/networks") or []
            volumes = (self.request("GET", "/volumes") or {}).get("Volumes") or []
            drivers = {item.get("Name"): item.get("Driver") for item in networks}
        except DockerError as error:
            return {"available": False, "reason": str(error), "containers": [], "images": [], "jobs": self.describe_jobs()}
        used = {}
        for container in containers:
            used.setdefault(container.get("ImageID"), []).append(self.name(container))
        return {
            "available": True,
            "version": version.get("Version"), "apiVersion": version.get("ApiVersion"),
            "containers": sorted((self.container(item, drivers) for item in containers),
                                 key=lambda item: (item["project"] or "~", item["name"])),
            "images": sorted(({"id": item["Id"], "tags": [tag for tag in item.get("RepoTags") or [] if tag != "<none>:<none>"],
                               "size": item.get("Size"), "created": item.get("Created"),
                               "usedBy": used.get(item["Id"], [])} for item in images),
                             key=lambda item: (item["tags"] or ["~"])[0]),
            "networks": list_networks(networks, containers),
            "volumes": list_volumes(volumes, containers),
            "jobs": self.describe_jobs(),
        }

    @staticmethod
    def name(container):
        names = container.get("Names") or []
        return names[0].lstrip("/") if names else container["Id"][:12]

    def container(self, item, drivers=None):
        labels = item.get("Labels") or {}
        ports = {}
        for port in item.get("Ports") or []:
            if port.get("PublicPort"):
                address = port.get("IP") or "0.0.0.0"
                entry = {"address": address, "public": port["PublicPort"], "private": port.get("PrivatePort"),
                         "protocol": port.get("Type", "tcp"), "exposure": exposure(port), "families": []}
            else:
                entry = {"address": None, "public": None, "private": port.get("PrivatePort"),
                         "protocol": port.get("Type", "tcp"), "exposure": "internal", "families": []}
            # Docker lists a port published on both 0.0.0.0 and :: twice: once, with both families.
            key = (entry["public"], entry["private"], entry["protocol"], entry["exposure"],
                   None if entry["exposure"] == "everywhere" else entry["address"])
            entry = ports.setdefault(key, entry)
            if entry["address"]:
                family = "IPv6" if ":" in (port.get("IP") or "0.0.0.0") else "IPv4"
                if family not in entry["families"]:
                    entry["families"] = sorted(entry["families"] + [family])
        unique = list(ports.values())
        settings = item.get("NetworkSettings") or {}
        joined = settings.get("Networks") or {}
        drivers = drivers or {}
        own = sorted(({"network": name, "driver": drivers.get(name), "address": (value or {}).get("IPAddress") or None}
                      for name, value in joined.items() if drivers.get(name) in OWN_ADDRESS_DRIVERS),
                     key=lambda entry: entry["network"])
        return {
            "hostNetwork": (item.get("HostConfig") or {}).get("NetworkMode") == "host",
            "ownAddresses": own,
            "id": item["Id"], "name": self.name(item), "image": item.get("Image"), "imageId": item.get("ImageID"),
            "state": item.get("State"), "status": item.get("Status"), "created": item.get("Created"),
            "health": health_of(item.get("Status")),
            "ports": sorted(unique, key=lambda port: (port["public"] or 0, port["private"] or 0)),
            "project": labels.get("com.docker.compose.project"), "service": labels.get("com.docker.compose.service"),
            "projectDirectory": labels.get("com.docker.compose.project.working_dir"),
            "networks": sorted(((item.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        }

    def stats(self):
        """CPU and memory of each running container. Docker takes about a second per container to measure CPU."""
        containers = self.request("GET", "/containers/json", {"filters": json.dumps({"status": ["running"]})})

        def measure(container):
            try:
                stats = self.request("GET", f"/containers/{container['Id']}/stats", {"stream": "false"}, timeout=10)
            except DockerError:
                return container["Id"], None
            used, limit = memory_used(stats)
            return container["Id"], {"cpu": cpu_percent(stats), "memory": used, "memoryLimit": limit}

        with ThreadPoolExecutor(max_workers=8) as pool:
            return {"stats": {key: value for key, value in pool.map(measure, containers[:64]) if value}}

    def logs(self, container_id, tail, stream="both"):
        """The last lines a container wrote, each marked stdout or stderr (one stream only with a terminal), with
        Docker's timestamps."""
        check_container(container_id)
        if type(tail) is not int or not 1 <= tail <= MAX_LOG_LINES:
            raise DockerError(f"Ask for 1 to {MAX_LOG_LINES} lines.")
        if stream not in STREAMS:
            raise DockerError("Choose both streams, stdout or stderr.")
        inspect = self.request("GET", f"/containers/{container_id}/json")
        data = self.request("GET", f"/containers/{container_id}/logs",
                            {"stdout": "0" if stream == "err" else "1", "stderr": "0" if stream == "out" else "1",
                             "tail": str(tail), "timestamps": "1"}, raw=True)
        tty = bool((inspect.get("Config") or {}).get("Tty"))
        lines, size = [], 0
        for line in reversed(log_lines(data, tty)):  # The newest, up to the size limit.
            size += len(line["text"]) + 1
            if size > MAX_LOG_BYTES:
                break
            lines.append(line)
        lines.reverse()
        return {"name": inspect.get("Name", "").lstrip("/"), "tty": tty, "lines": lines,
                "logs": "".join(f"{line['text']}\n" for line in lines)}

    def processes(self, container_id):
        """What runs in a container, as ps shows it."""
        check_container(container_id)
        inspect = self.request("GET", f"/containers/{container_id}/json")
        name = inspect.get("Name", "").lstrip("/") or container_id[:12]
        if not (inspect.get("State") or {}).get("Running"):
            raise DockerError(f"{name} isn't running, so nothing runs in it.")
        found = self.request("GET", f"/containers/{container_id}/top")
        return {"name": name, "titles": found.get("Titles") or [], "processes": (found.get("Processes") or [])[:500]}

    # ---------- shells

    def shell(self, container_id, cols, rows, shell="auto", user="", workDir=""):
        """({"name", "exec"}, fd): a shell in a running container, on a socket the caller owns: bash if the image has
        it, or the one chosen, as the container's user or another, in its working directory or another."""
        check_container(container_id)
        check_size(cols, rows)
        if shell not in SHELLS:
            raise DockerError(f"Choose a shell: {', '.join(SHELLS)}.")
        if not isinstance(user, str) or (user and not USER.fullmatch(user)):
            raise DockerError("Give the user as a name or number, optionally with :group, or leave it empty.")
        if not isinstance(workDir, str) or (workDir and (not WORKDIR.fullmatch(workDir) or "/.." in workDir)):
            raise DockerError("Give the working directory as an absolute path, or leave it empty.")
        inspect = self.request("GET", f"/containers/{container_id}/json")
        name = inspect.get("Name", "").lstrip("/") or container_id[:12]
        state = inspect.get("State") or {}
        if state.get("Paused"):
            raise DockerError(f"{name} is paused. Resume it to open a shell.")
        if not state.get("Running"):
            raise DockerError(f"{name} isn't running. Start it to open a shell.")
        created = self.request("POST", f"/containers/{container_id}/exec", body={
            "AttachStdin": True, "AttachStdout": True, "AttachStderr": True, "Tty": True,
            "Env": ["TERM=xterm"], "Cmd": SHELL if shell == "auto" else [shell],
            **({"User": user} if user else {}), **({"WorkingDir": workDir} if workDir else {}),
        })
        exec_id = created["Id"]
        connection = self.upgrade(f"/v{self.api()}/exec/{exec_id}/start", {"Detach": False, "Tty": True})
        try:
            with self.lock:
                self.shells = (self.shells + [exec_id])[-64:]
            self.resize(exec_id, cols, rows)
        except DockerError:
            pass  # The shell works at Docker's size.
        except BaseException:
            connection.close()
            raise
        self.log(f"Docker container {name} ({container_id[:12]}): shell opened"
                 f"{f' ({shell})' if shell != 'auto' else ''}{f' as {user}' if user else ''}")
        return {"name": name, "exec": exec_id}, connection.detach()

    def upgrade(self, path, body):
        """A socket carrying a hijacked stream, past Docker's reply. The reply is read a byte
        at a time, so none of the stream's first bytes are left behind in a buffer."""
        data = json.dumps(body).encode()
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(10)
            connection.connect(self.socket_path)
            connection.sendall(f"POST {path} HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n"
                               f"Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                byte = connection.recv(1)
                if not byte or len(head) > MAX_HEADER:
                    raise DockerError("Docker closed the connection before the shell started.")
                head += byte
            status_line, *lines = head.decode("latin-1").split("\r\n")
            parts = status_line.split(" ", 2)
            code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            if code not in (101, 200):
                length = next((int(line.split(":", 1)[1]) for line in lines
                               if line.lower().startswith("content-length:") and line.split(":", 1)[1].strip().isdigit()), 0)
                payload = b""
                while len(payload) < min(length, 65536):
                    chunk = connection.recv(length - len(payload))
                    if not chunk:
                        break
                    payload += chunk
                try:
                    message = json.loads(payload).get("message")
                except ValueError:
                    message = payload.decode(errors="replace").strip()
                raise DockerError(message or f"Docker answered {code or status_line!r}.")
            connection.settimeout(None)
            return connection
        except OSError as error:
            connection.close()
            raise DockerError(f"Couldn't reach Docker: {error}.") from error
        except BaseException:
            connection.close()
            raise

    def resize(self, exec_id, cols, rows):
        if not isinstance(exec_id, str) or not EXEC_ID.fullmatch(exec_id) or exec_id not in self.shells:
            raise DockerError("That isn't a shell KVM Edge opened.")
        check_size(cols, rows)
        self.request("POST", f"/exec/{exec_id}/resize", {"h": str(rows), "w": str(cols)}, timeout=5)
        return {"notes": []}

    # ---------- changing

    def act(self, container_id, action):
        check_container(container_id)
        if action not in ACTIONS:
            raise DockerError(f"Choose one of: {', '.join(ACTIONS)}.")
        method, verb, done = ACTIONS[action]
        inspect = self.request("GET", f"/containers/{container_id}/json")
        name = inspect.get("Name", "").lstrip("/") or container_id[:12]
        running = (inspect.get("State") or {}).get("Running")
        if action == "remove" and running:
            raise DockerError(f"{name} is running. Stop it first.")
        path = f"/containers/{container_id}" + (f"/{verb}" if verb else "")
        self.request(method, path, timeout=90 if action in ("stop", "restart") else 30)
        self.log(f"Docker container {name} ({container_id[:12]}): {action}")
        return {"notes": [], "message": f"{done} {name}."}

    def remove_image(self, image):
        check_image(image)
        self.request("DELETE", f"/images/{urllib.parse.quote(image, safe=':@/')}")
        self.log(f"Docker image {image} removed")
        label = image.removeprefix("sha256:")[:12] if IMAGE_ID.fullmatch(image) else image
        return {"notes": [], "message": f"Removed {label}."}

    def prune(self, what):
        if what == "images":
            answer = self.request("POST", "/images/prune", {"filters": json.dumps({"dangling": ["true"]})}, timeout=300)
            count = len(answer.get("ImagesDeleted") or [])
            noun = "unnamed image layer"
        elif what == "unused-images":
            answer = self.request("POST", "/images/prune", {"filters": json.dumps({"dangling": ["false"]})}, timeout=300)
            count = len(answer.get("ImagesDeleted") or [])
            noun = "image layer"
        elif what == "build-cache":
            answer = self.request("POST", "/build/prune", timeout=300)
            count = len(answer.get("CachesDeleted") or [])
            noun = "build cache entr"
        elif what == "containers":
            answer = self.request("POST", "/containers/prune", timeout=120)
            count = len(answer.get("ContainersDeleted") or [])
            noun = "stopped container"
        else:
            raise DockerError("Choose what to clean up: images, unused-images, build-cache or containers.")
        freed = answer.get("SpaceReclaimed") or 0
        self.log(f"Docker prune {what}: {count} removed, {freed} bytes")
        plural = ("y" if count == 1 else "ies") if noun.endswith("entr") else ("" if count == 1 else "s")
        return {"notes": [], "message": f"Removed {count} {noun}{plural}, freeing {freed // 1024 ** 2} MiB."}

    def pull(self, reference, kind="pull"):
        check_image(reference)
        if IMAGE_ID.fullmatch(reference):
            raise DockerError(f"{kind.capitalize()} an image by its name, such as nginx:1.27.")
        if kind == "push":
            try:
                self.request("GET", f"/images/{urllib.parse.quote(reference, safe=':@/')}/json")
            except DockerError:
                raise DockerError(f"There's no image {reference} on this host to push. Tag one with that name first.") from None
        job = Job(reference, kind)
        job.canceller = self.cancel_pull
        with self.lock:
            doing = "pushed" if kind == "push" else "pulled"
            self.tasks.add(job, error=DockerError, busy=f"{reference} is already being {doing}.")
            self.jobs = (self.jobs + [job])[-MAX_JOBS:]
        threading.Thread(target=self.pulling, args=(job,), daemon=True).start()
        return {"notes": [], "job": job.describe()}

    def cancel_pull(self, job):
        """Docker stops pulling when the connection following the pull closes."""
        job.cancelled.set()
        job.status = "Cancelling"
        unix_socket = getattr(job.connection, "unix_socket", None)
        if unix_socket is not None:
            try:
                unix_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # It closed meanwhile.

    def pulling(self, job):
        """A pull or push, its progress read from Docker's stream of events."""
        image, tag = split_reference(job.reference)
        if job.kind == "push":
            url = f"/images/{urllib.parse.quote(image, safe=':@/')}/push?{urllib.parse.urlencode({'tag': tag or 'latest'})}"
        else:
            url = f"/images/create?{urllib.parse.urlencode({'fromImage': image, **({'tag': tag} if tag else {})})}"
        # The registry login for it, if one is kept; Docker wants the header for every push.
        auth = self.auth(job.reference) if self.auth else None
        headers = {"X-Registry-Auth": auth} if auth else ({"X-Registry-Auth": "e30="} if job.kind == "push" else {})
        connection = UnixConnection(self.socket_path, 600)
        job.connection = connection
        state, error = "failed", "It stopped unexpectedly."
        try:
            if job.cancelled.is_set():
                raise DockerError("Cancelled.")
            connection.request("POST", f"/v{self.api()}{url}", headers=headers)
            response = connection.getresponse()
            if response.status >= 400:
                raise DockerError(self.message(response.status, response.read()))
            for line in response:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                # "error" is deprecated from API 1.48 in favour of errorDetail.
                failed = (event.get("errorDetail") or {}).get("message") or event.get("error")
                if failed:
                    raise DockerError(failed)
                if event.get("id") and event.get("progressDetail") is not None:
                    detail = event["progressDetail"]
                    layer = job.layers.setdefault(event["id"], {})
                    if detail.get("total"):
                        layer.update(current=detail.get("current", 0), total=detail["total"])
                    elif event.get("status") in ("Pull complete", "Already exists") and layer.get("total"):
                        layer["current"] = layer["total"]
                job.status = event.get("status") or job.status
            if job.cancelled.is_set():
                raise DockerError("Cancelled.")
            state, error, job.status = "done", None, "Pushed" if job.kind == "push" else "Pulled"
            self.log(f"Docker image {job.reference} {job.status.lower()}")
        except (DockerError, OSError, http.client.HTTPException) as failure:
            error = str(failure)
        finally:
            connection.close()
            job.connection = None
            if state != "done" and job.cancelled.is_set():
                state, error, job.status = "cancelled", "Cancelled.", "Cancelled"
            job.finished = time.time()
            self.tasks.finish(job, state, error)

    @staticmethod
    def recover(record):
        """After a restart: Docker stopped the pull when the agent did."""
        doing = "pushing" if record.get("kind") == "push" else "pulling"
        return f"Docker stopped {doing} {(record.get('resource') or {}).get('name', 'the image')} then. Try again."

    def describe_jobs(self):
        return [job.describe() for job in self.jobs][::-1]
