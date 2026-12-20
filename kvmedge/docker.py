"""Docker, for the root agent: what's running, and a fixed set of things to do with it.

KVM Edge talks to the Docker Engine API on its unix socket, which only root and
the docker group can open: access to it is as good as root, so the UI never gets
it. The agent offers a small set of calls, each with checked arguments:

- reading the engine's version, containers, images, and each running
  container's CPU and memory use;
- starting, stopping, restarting, pausing, resuming, killing, and removing a
  container, and reading its logs;
- pulling an image (in the background, with progress), removing one, and
  pruning dangling images and stopped containers.

Containers are named by ID, images by ID or a reference such as nginx:1.27.
API version 1.41 (Docker 20.10, Debian 12's) is the oldest spoken.
"""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import re
import secrets
import socket
import struct
import threading
import time
import urllib.parse


API = "1.41"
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


class DockerError(RuntimeError):
    """Something to tell the user about Docker."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = path

    def connect(self):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(self.timeout)
        connection.connect(self.socket_path)
        self.sock = connection


def check_container(container_id):
    if not isinstance(container_id, str) or not CONTAINER_ID.fullmatch(container_id):
        raise DockerError("That isn't a container's ID.")
    return container_id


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


def exposure(port):
    """Who can reach a published port: Docker's NAT rules skip the host's input firewall."""
    address = port.get("IP") or "0.0.0.0"
    if address in ("127.0.0.1", "::1"):
        return "local"
    if address in ("0.0.0.0", "::"):
        return "everywhere"
    return "address"


class Job:
    def __init__(self, reference):
        self.id = secrets.token_hex(8)
        self.reference = reference
        self.state, self.error, self.status = "running", None, "Starting"
        self.layers = {}
        self.started, self.finished = time.time(), None

    def describe(self):
        totals = [layer for layer in self.layers.values() if layer.get("total")]
        done = sum(layer.get("current", 0) for layer in totals)
        total = sum(layer["total"] for layer in totals)
        return {"id": self.id, "kind": "pull", "reference": self.reference, "state": self.state, "error": self.error,
                "status": self.status, "done": done, "total": total or None, "started": round(self.started),
                "finished": round(self.finished) if self.finished else None}


class Docker:
    def __init__(self, socket_path=SOCKET, log=print):
        self.socket_path = socket_path
        self.log = log
        self.jobs = []
        self.lock = threading.Lock()

    # ---------- the wire

    def request(self, method, path, query=None, body=None, timeout=30, raw=False):
        if not os.path.exists(self.socket_path):
            raise DockerError("Docker isn't running on this host.")
        url = f"/v{API}{path}" + (f"?{urllib.parse.urlencode(query)}" if query else "")
        connection = UnixConnection(self.socket_path, timeout)
        try:
            headers = {"Content-Type": "application/json"} if body is not None else {}
            connection.request(method, url, body=json.dumps(body) if body is not None else None, headers=headers)
            response = connection.getresponse()
            data = response.read()
        except (OSError, http.client.HTTPException) as error:
            raise DockerError(f"Couldn't reach Docker: {error}.") from error
        finally:
            connection.close()
        if response.status >= 400:
            try:
                message = json.loads(data).get("message")
            except ValueError:
                message = data.decode(errors="replace").strip()
            raise DockerError(message or f"Docker answered {response.status}.")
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
        except DockerError as error:
            return {"available": False, "reason": str(error), "containers": [], "images": [], "jobs": self.describe_jobs()}
        used = {}
        for container in containers:
            used.setdefault(container.get("ImageID"), []).append(self.name(container))
        return {
            "available": True,
            "version": version.get("Version"), "apiVersion": version.get("ApiVersion"),
            "containers": sorted((self.container(item) for item in containers),
                                 key=lambda item: (item["project"] or "~", item["name"])),
            "images": sorted(({"id": item["Id"], "tags": [tag for tag in item.get("RepoTags") or [] if tag != "<none>:<none>"],
                               "size": item.get("Size"), "created": item.get("Created"),
                               "usedBy": used.get(item["Id"], [])} for item in images),
                             key=lambda item: (item["tags"] or ["~"])[0]),
            "jobs": self.describe_jobs(),
        }

    @staticmethod
    def name(container):
        names = container.get("Names") or []
        return names[0].lstrip("/") if names else container["Id"][:12]

    def container(self, item):
        labels = item.get("Labels") or {}
        ports = []
        for port in item.get("Ports") or []:
            if port.get("PublicPort"):
                ports.append({"address": port.get("IP") or "0.0.0.0", "public": port["PublicPort"],
                              "private": port.get("PrivatePort"), "protocol": port.get("Type", "tcp"),
                              "exposure": exposure(port)})
            else:
                ports.append({"address": None, "public": None, "private": port.get("PrivatePort"),
                              "protocol": port.get("Type", "tcp"), "exposure": "internal"})
        # Docker lists a port published on both 0.0.0.0 and :: twice.
        unique = list({(port["public"], port["private"], port["protocol"], port["exposure"]): port for port in ports}.values())
        return {
            "id": item["Id"], "name": self.name(item), "image": item.get("Image"), "imageId": item.get("ImageID"),
            "state": item.get("State"), "status": item.get("Status"), "created": item.get("Created"),
            "ports": sorted(unique, key=lambda port: (port["public"] or 0, port["private"] or 0)),
            "project": labels.get("com.docker.compose.project"), "service": labels.get("com.docker.compose.service"),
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

    def logs(self, container_id, tail):
        check_container(container_id)
        if type(tail) is not int or not 1 <= tail <= MAX_LOG_LINES:
            raise DockerError(f"Ask for 1 to {MAX_LOG_LINES} lines.")
        inspect = self.request("GET", f"/containers/{container_id}/json")
        data = self.request("GET", f"/containers/{container_id}/logs",
                            {"stdout": "1", "stderr": "1", "tail": str(tail), "timestamps": "1"}, raw=True)
        if not (inspect.get("Config") or {}).get("Tty"):
            data = demultiplex(data)
        text = data[-MAX_LOG_BYTES:].decode(errors="replace")
        return {"name": inspect.get("Name", "").lstrip("/"), "logs": text}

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
        elif what == "containers":
            answer = self.request("POST", "/containers/prune", timeout=120)
            count = len(answer.get("ContainersDeleted") or [])
            noun = "stopped container"
        else:
            raise DockerError("Choose images or containers to clean up.")
        freed = answer.get("SpaceReclaimed") or 0
        self.log(f"Docker prune {what}: {count} removed, {freed} bytes")
        return {"notes": [], "message": f"Removed {count} {noun}{'' if count == 1 else 's'}, freeing {freed // 1024 ** 2} MiB."}

    def pull(self, reference):
        check_image(reference)
        if IMAGE_ID.fullmatch(reference):
            raise DockerError("Pull an image by its name, such as nginx:1.27.")
        with self.lock:
            if any(job.state == "running" and job.reference == reference for job in self.jobs):
                raise DockerError(f"{reference} is already being pulled.")
            job = Job(reference)
            self.jobs = (self.jobs + [job])[-MAX_JOBS:]
        threading.Thread(target=self.pulling, args=(job,), daemon=True).start()
        return {"notes": [], "job": job.describe()}

    def pulling(self, job):
        image, tag = split_reference(job.reference)
        query = {"fromImage": image, **({"tag": tag} if tag else {})}
        connection = UnixConnection(self.socket_path, 600)
        try:
            connection.request("POST", f"/v{API}/images/create?{urllib.parse.urlencode(query)}")
            response = connection.getresponse()
            if response.status >= 400:
                data = response.read()
                try:
                    raise DockerError(json.loads(data).get("message") or f"Docker answered {response.status}.")
                except ValueError:
                    raise DockerError(data.decode(errors="replace").strip()) from None
            for line in response:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if event.get("error"):
                    raise DockerError(event["error"])
                if event.get("id") and event.get("progressDetail") is not None:
                    detail = event["progressDetail"]
                    layer = job.layers.setdefault(event["id"], {})
                    if detail.get("total"):
                        layer.update(current=detail.get("current", 0), total=detail["total"])
                    elif event.get("status") in ("Pull complete", "Already exists") and layer.get("total"):
                        layer["current"] = layer["total"]
                job.status = event.get("status") or job.status
            job.state, job.status = "done", "Pulled"
            self.log(f"Docker image {job.reference} pulled")
        except (DockerError, OSError, http.client.HTTPException) as error:
            job.state, job.error = "failed", str(error)
        finally:
            connection.close()
            job.finished = time.time()

    def describe_jobs(self):
        return [job.describe() for job in self.jobs][::-1]
