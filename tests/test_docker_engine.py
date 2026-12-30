"""Docker containers and images: the agent's client against a fake engine on a real unix socket."""

import base64
import hashlib
import io
import ipaddress
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import re
import socket
import socketserver
import stat
import struct
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.parse
from urllib.parse import parse_qs, urlsplit

from kvmedge import containers, docker, dockerobjects, images
from kvmedge.registries import Registries
from kvmedge.docker import Docker, DockerError, cpu_percent, demultiplex, memory_used, split_reference


WEB = "a" * 64
DB = "b" * 64
NGINX = "sha256:" + "1" * 64
OLD = "sha256:" + "2" * 64


class Engine(BaseHTTPRequestHandler):
    """Enough of the Docker Engine API for KVM Edge."""

    state = {}

    def address_string(self):
        return "docker"

    def log_message(self, *_):
        pass

    def reply(self, code, body=None, raw=None, chunks=None):
        self.send_response(code)
        if chunks is not None:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in chunks:
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        """(path, query) past the API version, or (None, None) when the version was refused, as Docker 29 does."""
        url = urlsplit(self.path)
        version, _, path = url.path[2:].partition("/")
        assert url.path.startswith("/v") and docker.api_key(version), url.path
        self.state["versions"].append(version)
        if docker.api_key(version) < docker.api_key(self.state["minimum"]):
            self.reply(400, {"message": f"client version {version} is too old. Minimum supported API version is "
                                        f"{self.state['minimum']}, please upgrade your client to a newer version"})
            return None, None
        return "/" + path, parse_qs(url.query)

    def networks(self):
        return self.state.setdefault("networks", [{"Name": "bridge", "Driver": "bridge"},
                                                  {"Name": "site_default", "Driver": "bridge"}])

    def network(self, wanted):
        return next((item for item in self.networks() if wanted in (item["Name"], f"net-{item['Name']}")), None)

    def objects(self, method, path, body):
        """Networks and volumes: (handled, ...)."""
        parts = path.split("/")
        if method == "POST" and path == "/networks/create":
            self.networks().append({"Name": body["Name"], "Driver": body["Driver"], "Internal": body["Internal"],
                                    "IPAM": body.get("IPAM", {"Config": []}), "Labels": body.get("Labels", {})})
            self.state["actions"].append((body["Name"], "network create"))
            return self.reply(201, {"Id": f"net-{body['Name']}"})
        if parts[1] == "networks" and len(parts) >= 3:
            network = self.network(parts[2])
            if network is None:
                return self.reply(404, {"message": "network not found"})
            if method == "DELETE":
                self.networks().remove(network)
                self.state["actions"].append((network["Name"], "network remove"))
                return self.reply(204)
            container = self.state["containers"][body["Container"]]
            joined = container["summary"].setdefault("NetworkSettings", {}).setdefault("Networks", {})
            if parts[3] == "connect":
                joined[network["Name"]] = {"Aliases": body["EndpointConfig"].get("Aliases"),
                                           "IPAMConfig": body["EndpointConfig"].get("IPAMConfig")}
            else:
                joined.pop(network["Name"])
            self.state["actions"].append((body["Container"], f"{parts[3]} {network['Name']}"))
            return self.reply(200)
        if method == "POST" and path == "/volumes/create":
            self.state.setdefault("volumes", []).append({"Name": body["Name"], "Driver": "local", "Labels": body["Labels"],
                                                         "CreatedAt": "2026-12-27T10:00:00Z"})
            if "volumeRoot" in self.state:
                Path(self.state["volumeRoot"], "volumes", body["Name"], "_data").mkdir(parents=True)
            return self.reply(201, {"Name": body["Name"]})
        if method == "DELETE" and parts[1] == "volumes":
            self.state["volumes"] = [item for item in self.state.get("volumes", []) if item["Name"] != parts[2]]
            self.state["actions"].append((parts[2], "volume remove"))
            return self.reply(204)
        return None

    def find(self, path):
        parts = path.split("/")
        return self.state["containers"].get(parts[2]) if len(parts) > 2 else None

    def do_GET(self):
        if self.path == "/_ping":
            self.send_response(200)
            self.send_header("API-Version", self.state["api"])
            self.send_header("Content-Length", "2")
            self.end_headers()
            return self.wfile.write(b"OK")
        path, query = self.route()
        if path is None:
            return None
        containers = self.state["containers"]
        if path == "/version":
            return self.reply(200, {"Version": "28.1.1", "ApiVersion": "1.49"})
        if path == "/containers/json":
            filters = json.loads(query["filters"][0]) if "filters" in query else {}
            labels = dict(item.split("=", 1) for item in filters.get("label", []))
            names = [re.compile(pattern) for pattern in filters.get("name", [])]
            return self.reply(200, [c["summary"] for c in containers.values()
                                    if ("status" not in filters or c["summary"]["State"] in filters["status"])
                                    and all((c["summary"].get("Labels") or {}).get(k) == v for k, v in labels.items())
                                    and all(any(n.search(name) for name in c["summary"]["Names"]) for n in names)
                                    and all(any(mount.get("Name") == volume for mount in c["summary"].get("Mounts") or [])
                                            for volume in filters.get("volume", []))])
        if path == "/images/get":  # docker save: a tar of the images named.
            if query.get("names") == ["missing:1"]:
                return self.reply(404, {"message": "reference does not exist"})
            return self.reply(200, raw=("saved " + ",".join(query.get("names", []))).encode() * 100_000)
        if path == "/volumes":
            return self.reply(200, {"Volumes": self.state.get("volumes", [])})
        if path.startswith("/volumes/"):  # A volume, in a directory here when the test gave one (volumeRoot).
            found = next((item for item in self.state.get("volumes", []) if item["Name"] == path.split("/")[2]), None)
            if found is None:
                return self.reply(404, {"message": "no such volume"})
            root = self.state.get("volumeRoot", "/var/lib/docker")
            return self.reply(200, {"Options": None, **found, "Mountpoint": f"{root}/volumes/{found['Name']}/_data"})
        if path == "/images/json":
            return self.reply(200, self.state["images"])
        if path == "/networks":
            return self.reply(200, [{"Id": f"net-{item['Name']}", **item} for item in self.networks()])
        if path == "/system/df":
            return self.reply(200, {"Volumes": [{"Name": item["Name"], "UsageData": {"Size": 2 ** 20, "RefCount": 0}}
                                                for item in self.state.get("volumes", [])],
                                    "BuildCache": [{"Size": 300 * 2 ** 20, "InUse": False}, {"Size": 2 ** 20, "InUse": True}]})
        if path.startswith("/images/") and path.endswith("/history"):
            return self.reply(200, [{"Created": 2, "CreatedBy": "/bin/sh -c #(nop)  CMD [\"nginx\"]", "Size": 0},
                                    {"Created": 1, "CreatedBy": "/bin/sh -c apt-get install nginx", "Size": 50 * 2 ** 20}])
        if path.startswith("/distribution/"):
            reference = urllib.parse.unquote(path[len("/distribution/"):-len("/json")])
            self.state.setdefault("auths", []).append(self.headers.get("X-Registry-Auth"))
            if reference in self.state.get("remote", {}):
                return self.reply(200, {"Descriptor": {"digest": self.state["remote"][reference]}})
            return self.reply(401, {"message": "unauthorized: authentication required"})
        if path.startswith("/exec/") and path.endswith("/json"):
            item = self.state["execs"][path.split("/")[2]]
            return self.reply(200, {"Running": False, "ExitCode": item.get("exit")})
        if path.startswith("/images/") and path.endswith("/json"):
            wanted = path[len("/images/"):-len("/json")]
            image = next((item for item in self.state["images"] if wanted == item["Id"] or wanted in item["RepoTags"]), None)
            if image is None:
                return self.reply(404, {"message": f"No such image: {wanted}"})
            return self.reply(200, {"Id": image["Id"], "RepoTags": image["RepoTags"], "RepoDigests": image.get("RepoDigests", []),
                                    "Os": "linux", "Architecture": "amd64", "Config": image.get("Config", {})})
        container = self.find(path)
        if container is None:
            return self.reply(404, {"message": "No such container"})
        if path.endswith("/json"):
            return self.reply(200, {"Id": container["summary"]["Id"], "Name": "/" + container["summary"]["Names"][0].lstrip("/"),
                                    "Image": container["summary"]["ImageID"],
                                    "State": {"Running": container["summary"]["State"] == "running",
                                              "Status": container["summary"]["State"], "ExitCode": container.get("exit", 0),
                                              **({"Health": {"Status": container["health"]}} if "health" in container else {})},
                                    "Config": {"Tty": container.get("tty", False)},
                                    "NetworkSettings": container["summary"].get("NetworkSettings", {})}
                               | container.get("inspect", {}))
        if path.endswith("/logs"):
            lines = [f"2026-12-20T10:00:0{i}Z line {i}\n".encode() for i in range(5)][-int(query["tail"][0]):]
            if container.get("tty"):
                return self.reply(200, raw=b"".join(lines))
            wanted = {1: query["stdout"][0] == "1", 2: query["stderr"][0] == "1"}
            return self.reply(200, raw=b"".join(struct.pack(">BxxxI", 1 + i % 2, len(line)) + line
                                                for i, line in enumerate(lines) if wanted[1 + i % 2]))
        if path.endswith("/top"):
            return self.reply(200, {"Titles": ["UID", "PID", "CMD"], "Processes": [["root", "1", "nginx: master"],
                                                                                   ["101", "7", "nginx: worker"]]})
        if path.endswith("/stats"):
            return self.reply(200, {"cpu_stats": {"cpu_usage": {"total_usage": 3_000_000}, "system_cpu_usage": 20_000_000,
                                                  "online_cpus": 4},
                                    "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000}, "system_cpu_usage": 10_000_000},
                                    "memory_stats": {"usage": 300 * 2 ** 20, "limit": 8 * 2 ** 30,
                                                     "stats": {"inactive_file": 100 * 2 ** 20}}})
        return self.reply(404, {"message": "page not found"})

    def do_POST(self):
        path, query = self.route()
        if path is None:
            return None
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path.startswith(("/networks", "/volumes")):
            return self.objects("POST", path, json.loads(body or b"{}"))
        if path.startswith("/exec/"):
            return self.exec(path, query, body)
        if path == "/auth":
            login = json.loads(body)
            self.state.setdefault("logins", []).append(login["serveraddress"])
            if login["password"] != "right":
                return self.reply(401, {"message": "Get \"https://ghcr.io/v2/\": unauthorized: bad credentials"})
            return self.reply(200, {"Status": "Login Succeeded"})
        if path.startswith("/images/") and path.endswith("/push"):
            reference = urllib.parse.unquote(path[len("/images/"):-len("/push")]) + ":" + query["tag"][0]
            self.state.setdefault("pushed", []).append((reference, self.headers.get("X-Registry-Auth")))
            events = [{"status": "The push refers to repository [ghcr.io/team/web]"},
                      {"status": "Pushing", "id": "l1", "progressDetail": {"current": 50, "total": 100}},
                      {"status": "Pushed", "id": "l1"}]
            if "denied" in reference:
                events.append({"errorDetail": {"message": "denied: permission_denied"}, "error": "denied"})
            return self.reply(200, chunks=[json.dumps(event).encode() + b"\r\n" for event in events])
        if path == "/images/create":
            reference = query["fromImage"][0] + ":" + query.get("tag", [""])[0]
            self.state.setdefault("pull_auths", []).append(self.headers.get("X-Registry-Auth"))
            if "missing" in reference:
                return self.reply(404, {"message": f"pull access denied for {query['fromImage'][0]}"})
            events = [{"status": "Pulling from library/nginx", "id": "1.27"},
                      {"status": "Downloading", "id": "l1", "progressDetail": {"current": 50, "total": 100}},
                      {"status": "Pull complete", "id": "l1", "progressDetail": {}}]
            self.state["pulled"].append(reference)
            if "after_pull" in self.state:
                self.state.pop("after_pull")()
            return self.reply(200, chunks=[json.dumps(event).encode() + b"\r\n" for event in events])
        if path == "/images/prune":
            self.state["actions"].append(("images", f"prune {query['filters'][0]}"))
            return self.reply(200, {"ImagesDeleted": [{"Deleted": OLD}], "SpaceReclaimed": 50 * 2 ** 20})
        if path == "/build/prune":
            self.state["actions"].append(("build", "prune"))
            return self.reply(200, {"CachesDeleted": ["c1", "c2"], "SpaceReclaimed": 300 * 2 ** 20})
        if path.startswith("/images/") and path.endswith("/tag"):
            image = urllib.parse.unquote(path[len("/images/"):-len("/tag")])
            found = next(item for item in self.state["images"] if image in [item["Id"], *item["RepoTags"]])
            found["RepoTags"] = [tag for tag in found["RepoTags"] if tag != "<none>:<none>"] + [f"{query['repo'][0]}:{query['tag'][0]}"]
            return self.reply(201)
        if path == "/containers/create":
            return self.create(query["name"][0], json.loads(body))
        if path == "/containers/prune":
            return self.reply(200, {"ContainersDeleted": [DB], "SpaceReclaimed": 0})
        container = self.find(path)
        if container is None:
            return self.reply(404, {"message": "No such container"})
        action = path.rsplit("/", 1)[1]
        if action == "rename":
            container["summary"]["Names"] = ["/" + query["name"][0]]
            self.state["actions"].append((path.split("/")[2], f"rename {query['name'][0]}"))
            return self.reply(204)
        if action == "start" and container["summary"]["Names"][0][1:] in self.state.get("crash", ()):
            container["summary"]["State"], container["exit"] = "exited", 1
            self.state["actions"].append((path.split("/")[2], action))
            return self.reply(204)
        if action == "exec":
            exec_id = f"{len(self.state['execs']) + 1:064x}"
            self.state["execs"][exec_id] = {"config": json.loads(body), "container": path.split("/")[2], "sizes": []}
            return self.reply(201, {"Id": exec_id})
        container["summary"]["State"] = {"start": "running", "stop": "exited", "restart": "running", "pause": "paused",
                                         "unpause": "running", "kill": "exited"}[action]
        self.state["actions"].append((path.split("/")[2], action))
        return self.reply(204)

    def create(self, name, body):
        if any(item["summary"]["Names"] == ["/" + name] for item in self.state["containers"].values()):
            return self.reply(409, {"message": f'Conflict. The container name "/{name}" is already in use by container.'})
        new = hashlib.sha256(f"{name} {len(self.state['created'])}".encode()).hexdigest()
        image = next(item["Id"] for item in self.state["images"] if body["Image"] in [item["Id"], *item["RepoTags"]])
        self.state["containers"][new] = {
            "summary": {"Id": new, "Names": ["/" + name], "Image": body["Image"], "ImageID": image, "State": "created",
                        "Status": "Created", "Created": 3, "Labels": body.get("Labels") or {}, "Ports": [],
                        "Mounts": [{"Type": mount["Type"], "Name": mount.get("Source"), "Destination": mount["Target"],
                                    "RW": not mount.get("ReadOnly")} for mount in body["HostConfig"]["Mounts"]],
                        "NetworkSettings": {"Networks": {body["HostConfig"]["NetworkMode"]: {}}}},
            "inspect": {"Config": {key: body.get(key) for key in ("Image", "Cmd", "Env", "Labels", "Healthcheck")},
                        "HostConfig": body["HostConfig"],
                        "Mounts": [{"Type": mount["Type"], "Name": mount["Source"] if mount["Type"] == "volume" else None,
                                    "Source": mount["Source"], "Destination": mount["Target"], "RW": not mount["ReadOnly"]}
                                   for mount in body["HostConfig"]["Mounts"] if mount["Type"] != "tmpfs"],
                        "NetworkSettings": {"Networks": {body["HostConfig"]["NetworkMode"]: {}}}}}
        if body.get("Healthcheck") and "health" in self.state:
            self.state["containers"][new]["health"] = self.state["health"]
        self.state["created"].append((name, body))
        return self.reply(201, {"Id": new, "Warnings": []})

    def exec(self, path, query, body):
        _, _, exec_id, verb = path.split("/")
        item = self.state["execs"].get(exec_id)
        if item is None:
            return self.reply(404, {"message": f"No such exec instance: {exec_id}"})
        if verb == "resize":
            item["sizes"].append((int(query["w"][0]), int(query["h"][0])))
            return self.reply(201)
        if json.loads(body) == {"Detach": False, "Tty": False}:  # A command whose output is read: stdout and stderr framed.
            argv = item["config"]["Cmd"]
            item["exit"] = 1 if "fail" in " ".join(argv) else 0
            frames = [(1, b"-- dump by " + " ".join(argv).encode() + b"\n"), (2, b"a warning\n"), (1, b"x" * 300_000)]
            data = b"".join(bytes([kind, 0, 0, 0]) + struct.pack(">I", len(chunk)) + chunk for kind, chunk in frames)
            return self.reply(200, raw=data)
        assert self.headers["Upgrade"] == "tcp" and json.loads(body) == {"Detach": False, "Tty": True}
        # A shell: the stream starts straight after the reply, in the same write, to catch a client
        # that reads the reply through a buffer and loses the stream's first bytes.
        self.wfile.write(b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n"
                         b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n# ")
        self.wfile.flush()
        self.close_connection = True
        line = b""
        while True:  # Echo as a terminal does, and answer each line in capitals.
            data = self.connection.recv(1024)
            if not data:
                return
            for byte in data:
                if byte != 13:
                    line += bytes([byte])
                    self.connection.sendall(bytes([byte]))
                elif line == b"exit":
                    return
                else:
                    self.connection.sendall(b"\r\n" + line.upper() + b"\r\n# ")
                    line = b""

    def do_DELETE(self):
        path, _ = self.route()
        if path is None:
            return None
        if path.startswith(("/networks", "/volumes")):
            return self.objects("DELETE", path, {})
        if path.startswith("/images/"):
            image = path.split("/", 2)[2]
            if image == NGINX:
                return self.reply(409, {"message": "conflict: unable to delete (image is being used by running container)"})
            return self.reply(200, [{"Untagged": image}, {"Deleted": OLD}])
        container = self.find(path)
        del self.state["containers"][path.split("/")[2]]
        self.state["actions"].append((container["summary"]["Id"], "remove"))
        return self.reply(204)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class EngineCase(unittest.TestCase):
    """A fake engine on a real socket, and the agent's client for it."""

    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.path = Path(handle.name) / "docker.sock"
        Engine.state = {
            "containers": {
                WEB: {"summary": {"Id": WEB, "Names": ["/web"], "Image": "nginx:1.27", "ImageID": NGINX, "State": "running",
                                  "Status": "Up 2 hours", "Created": 1, "Labels": {"com.docker.compose.project": "site"},
                                  "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                                            {"IP": "::", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                                            {"IP": "127.0.0.1", "PrivatePort": 443, "PublicPort": 8443, "Type": "tcp"},
                                            {"PrivatePort": 9000, "Type": "tcp"}],
                                  "NetworkSettings": {"Networks": {"site_default": {}}}}},
                DB: {"summary": {"Id": DB, "Names": ["/db"], "Image": "postgres:17", "ImageID": OLD, "State": "exited",
                                 "Status": "Exited (0) 3 days ago", "Created": 2, "Labels": {}, "Ports": []}, "tty": True},
            },
            "images": [{"Id": NGINX, "RepoTags": ["nginx:1.27"], "Size": 190 * 2 ** 20, "Created": 1,
                        "Config": {"Cmd": ["nginx", "-g", "daemon off;"], "Env": ["PATH=/usr/local/sbin:/usr/bin"]}},
                       {"Id": OLD, "RepoTags": ["<none>:<none>"], "Size": 400 * 2 ** 20, "Created": 1}],
            "actions": [], "pulled": [], "execs": {}, "created": [], "api": "1.49", "minimum": "1.24", "versions": [],
        }
        self.server = Server(str(self.path), Engine)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.docker = Docker(str(self.path), log=lambda _: None)


class DockerTests(EngineCase):
    def test_state_lists_containers_images_and_who_can_reach_their_ports(self):
        state = self.docker.state()
        self.assertTrue(state["available"])
        self.assertEqual(state["version"], "28.1.1")
        web, db = state["containers"]
        self.assertEqual((web["name"], web["project"], web["networks"]), ("web", "site", ["site_default"]))
        self.assertEqual([(port["public"], port["exposure"]) for port in web["ports"]],
                         [(None, "internal"), (8080, "everywhere"), (8443, "local")])  # 0.0.0.0 and :: listed once.
        self.assertEqual(web["ports"][1]["families"], ["IPv4", "IPv6"])
        self.assertEqual((web["hostNetwork"], web["ownAddresses"]), (False, []))
        self.assertEqual(db["state"], "exited")
        images = {image["id"]: image for image in state["images"]}
        self.assertEqual(images[NGINX]["usedBy"], ["web"])
        self.assertEqual(images[OLD]["tags"], [])

    def test_who_can_reach_a_port_is_told_by_its_address(self):
        for address, kind in [(None, "everywhere"), ("0.0.0.0", "everywhere"), ("::", "everywhere"), ("[::]", "everywhere"),
                              ("127.0.0.1", "local"), ("127.0.0.53", "local"), ("::1", "local"),
                              ("192.168.1.5", "lan"), ("10.0.0.2", "lan"), ("fd00::5", "lan"), ("fe80::1", "lan"),
                              ("203.0.113.9", "public"), ("2001:4860::1", "public"), ("host.example", "address")]:
            with self.subTest(address=address):
                self.assertEqual(docker.reach(address), kind)

    def test_host_networking_and_addresses_of_their_own_are_shown(self):
        Engine.state["networks"] = [{"Name": "lan", "Driver": "macvlan"}, {"Name": "bridge", "Driver": "bridge"}]
        Engine.state["containers"][DB]["summary"].update(
            HostConfig={"NetworkMode": "host"}, NetworkSettings={"Networks": {"host": {}}})
        Engine.state["containers"][WEB]["summary"]["NetworkSettings"] = {
            "Networks": {"lan": {"IPAddress": "192.168.1.40"}, "bridge": {"IPAddress": "172.17.0.2"}}}
        web, db = self.docker.state()["containers"]
        self.assertTrue(db["hostNetwork"])
        self.assertEqual(web["ownAddresses"], [{"network": "lan", "driver": "macvlan", "address": "192.168.1.40"}])

    def test_the_api_version_is_agreed_with_docker(self):
        # Docker's own version, once per Docker.
        self.assertTrue(self.docker.state()["available"])
        self.assertEqual(set(Engine.state["versions"]), {"1.49"})
        # Never newer than checked here; never older than KVM Edge speaks.
        for offered, spoken in (("1.99", docker.NEWEST_API), ("1.41", "1.41"), (None, "1.41")):
            with self.subTest(offered=offered):
                Engine.state["api"] = offered or ""
                self.assertEqual(Docker(str(self.path), log=lambda _: None).api(), spoken)
        Engine.state["api"] = "1.40"
        with self.assertRaisesRegex(DockerError, "speaks API 1.40, older than 1.41"):
            Docker(str(self.path), log=lambda _: None).api()

    def test_a_version_docker_refuses_is_agreed_again(self):
        # Docker 29 refuses API versions before 1.44; and Docker can be updated under the agent.
        self.docker.agreed = "1.41"
        Engine.state.update(api="1.52", minimum="1.44")
        state = self.docker.state()
        self.assertTrue(state["available"], state.get("reason"))
        self.assertEqual((self.docker.agreed, Engine.state["versions"][:2]), ("1.52", ["1.41", "1.52"]))
        # A Docker whose minimum is newer than checked here is still spoken to, at its minimum.
        Engine.state.update(api="1.70", minimum="1.60", versions=[])
        self.docker.agreed = "1.41"
        self.assertTrue(self.docker.state()["available"])
        self.assertEqual(self.docker.agreed, "1.60")
        # Pulls and shells use the agreed version too.
        self.docker.pull("nginx:1.27")
        for _ in range(100):
            if self.docker.jobs[-1].state != "running":
                break
            time.sleep(0.02)
        self.assertEqual(self.docker.jobs[-1].state, "done", self.docker.jobs[-1].error)

    def test_without_docker_the_state_says_so(self):
        state = Docker(str(self.path) + ".missing").state()
        self.assertEqual((state["available"], state["reason"]), (False, "missing"))

    def test_containers_are_started_stopped_and_removed_by_id(self):
        self.assertEqual(self.docker.act(WEB, "stop")["message"], "Stopped web.")
        self.docker.act(WEB, "start")
        with self.assertRaisesRegex(DockerError, "web is running. Stop it first"):
            self.docker.act(WEB, "remove")
        self.docker.act(DB, "remove")
        self.assertEqual(Engine.state["actions"], [(WEB, "stop"), (WEB, "start"), (DB, "remove")])
        for container_id, action, message in [("../../etc", "stop", "container's ID"), (WEB, "exec", "Choose one of"),
                                              ("c" * 64, "stop", "No such container")]:
            with self.subTest(action=action), self.assertRaisesRegex(DockerError, message):
                self.docker.act(container_id, action)

    def test_logs_are_unframed_for_containers_without_a_terminal(self):
        logs = self.docker.logs(WEB, 3)
        self.assertEqual(logs["logs"].splitlines(), [f"2026-12-20T10:00:0{i}Z line {i}" for i in (2, 3, 4)])
        self.assertEqual(self.docker.logs(DB, 1)["logs"], "2026-12-20T10:00:04Z line 4\n")
        with self.assertRaisesRegex(DockerError, "1 to 2000"):
            self.docker.logs(WEB, 0)

    def test_logs_say_which_stream_each_line_came_from(self):
        logs = self.docker.logs(WEB, 4)
        self.assertEqual([(line["stream"], line["text"][-6:]) for line in logs["lines"]],
                         [("out", "line 1"), ("err", "line 2"), ("out", "line 3"), ("err", "line 4")])
        self.assertEqual([line["text"][-6:] for line in self.docker.logs(WEB, 4, "err")["lines"]], ["line 2", "line 4"])
        self.assertEqual(self.docker.logs(DB, 2)["tty"], True)
        with self.assertRaisesRegex(DockerError, "both streams"):
            self.docker.logs(WEB, 4, "all")
        # A line split across frames is one line, and the last without a newline still shows.
        framed = b"".join(docker.struct.pack(">BxxxI", kind, len(chunk)) + chunk
                          for kind, chunk in [(1, b"hel"), (2, b"oops\n"), (1, b"lo\nend")])
        self.assertEqual(docker.log_lines(framed, False), [{"stream": "err", "text": "oops"}, {"stream": "out", "text": "hello"},
                                                           {"stream": "out", "text": "end"}])

    def test_processes_of_a_running_container(self):
        found = self.docker.processes(WEB)
        self.assertEqual((found["name"], found["titles"], len(found["processes"])), ("web", ["UID", "PID", "CMD"], 2))
        with self.assertRaisesRegex(DockerError, "db isn't running"):
            self.docker.processes(DB)

    def test_stats_give_cpu_and_memory_of_running_containers(self):
        stats = self.docker.stats()["stats"]
        self.assertEqual(list(stats), [WEB])
        self.assertEqual(stats[WEB]["cpu"], 80.0)
        self.assertEqual(stats[WEB]["memory"], 200 * 2 ** 20)

    def test_images_are_pulled_in_the_background(self):
        job = self.docker.pull("nginx:1.27")["job"]
        for _ in range(100):
            if self.docker.describe_jobs()[0]["state"] != "running":
                break
            time.sleep(0.02)
        done = self.docker.describe_jobs()[0]
        self.assertEqual((done["id"], done["state"], done["status"]), (job["id"], "done", "Pulled"))
        self.assertEqual(Engine.state["pulled"], ["nginx:1.27"])
        self.docker.pull("missing/thing")
        for _ in range(100):
            if self.docker.describe_jobs()[0]["state"] != "running":
                break
            time.sleep(0.02)
        self.assertIn("pull access denied", self.docker.describe_jobs()[0]["error"])
        for reference in ("nginx; rm -rf /", "-v", "a" * 300):
            with self.subTest(reference=reference), self.assertRaisesRegex(DockerError, "image's ID or name"):
                self.docker.pull(reference)

    def test_images_in_use_are_kept_and_unused_ones_cleaned_up(self):
        with self.assertRaisesRegex(DockerError, "being used"):
            self.docker.remove_image(NGINX)
        self.assertEqual(self.docker.remove_image(OLD)["message"], "Removed 222222222222.")
        self.assertEqual(self.docker.prune("images")["message"], "Removed 1 unnamed image layer, freeing 50 MiB.")
        self.assertIn("1 stopped container", self.docker.prune("containers")["message"])
        with self.assertRaisesRegex(DockerError, "Choose what to clean up"):
            self.docker.prune("volumes")


INSPECT = {
    "Created": "2026-12-20T10:00:00Z", "RestartCount": 2,
    "Config": {"Image": "nginx:1.27", "Cmd": ["nginx", "--token", "abc123", "--port=80", "API_KEY=zzz", "https://u:pw@db/x"],
               "Entrypoint": ["/docker-entrypoint.sh"], "Env": ["PATH=/usr/bin", "POSTGRES_PASSWORD=hunter2"],
               "Labels": {"com.docker.compose.project": "site", "traefik.auth.basic": "admin:$apr1$x",
                          "backup.url": "s3://key:secret@bucket/"},
               "WorkingDir": "/srv", "User": "101",
               "Healthcheck": {"Test": ["CMD-SHELL", "curl -f http://localhost/"], "Interval": 30 * 10 ** 9,
                               "Timeout": 5 * 10 ** 9, "Retries": 3}},
    "State": {"Status": "running", "Running": True, "StartedAt": "2026-12-20T10:00:01Z", "ExitCode": 0,
              "Health": {"Status": "unhealthy", "FailingStreak": 4,
                         "Log": [{"ExitCode": 7, "End": "2026-12-20T10:05:00Z", "Output": "curl: (7) refused"}]}},
    "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "NetworkMode": "site_default", "Memory": 512 * 2 ** 20,
                   "NanoCpus": 1_500_000_000, "PidsLimit": 200,
                   "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
                                    "443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}]}},
    "Mounts": [{"Type": "volume", "Name": "site_data", "Source": "/var/lib/docker/volumes/site_data/_data",
                "Destination": "/data", "RW": True},
               {"Type": "bind", "Source": "/srv/site/conf", "Destination": "/etc/nginx/conf.d", "RW": False}],
    "NetworkSettings": {"Networks": {"site_default": {"IPAddress": "172.18.0.2", "Gateway": "172.18.0.1",
                                                      "MacAddress": "02:42:ac:12:00:02", "Aliases": ["web", WEB[:12]]}},
                        "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"},
                                             {"HostIp": "::", "HostPort": "8080"}], "9000/tcp": None}},
}


class DownloadTests(EngineCase):
    def test_a_saved_image_streams_to_a_file(self):
        import io
        target = io.BytesIO()
        size = self.docker.download("/images/get", {"names": ["nginx:1.27", "redis:7"]}, target)
        self.assertEqual((size, target.getvalue()[:24]), (len(target.getvalue()), b"saved nginx:1.27,redis:7"))
        self.assertEqual(size, len(b"saved nginx:1.27,redis:7") * 100_000)
        with self.assertRaisesRegex(DockerError, "reference does not exist"):
            self.docker.download("/images/get", {"names": ["missing:1"]}, io.BytesIO())


class RunToFileTests(EngineCase):
    def test_a_commands_output_streams_to_a_file_and_its_errors_are_kept(self):
        import io
        target = io.BytesIO()
        code, errors, size = self.docker.run_to_file(WEB, ["sh", "-c", "pg_dumpall"], target)
        self.assertEqual((code, errors, size), (0, "a warning", len(target.getvalue())))
        self.assertTrue(target.getvalue().startswith(b"-- dump by sh -c pg_dumpall\n"))
        self.assertEqual(target.getvalue().count(b"x"), 300_000)
        self.assertEqual(self.docker.run_to_file(WEB, ["fail"], io.BytesIO())[0], 1)
        with self.assertRaisesRegex(DockerError, "isn't a container's ID"):
            self.docker.run_to_file("../x", ["true"], io.BytesIO())


class ContainerCase(EngineCase):
    """The engine with a detailed container, a directory to mount, and a spec to create from."""

    def setUp(self):
        super().setUp()
        Engine.state["containers"][WEB]["inspect"] = INSPECT
        Engine.state["images"][0]["RepoDigests"] = ["nginx@sha256:" + "9" * 64]
        Engine.state["networks"] = [{"Name": "bridge", "Driver": "bridge"}, {"Name": "site_default", "Driver": "bridge"}]
        data = tempfile.TemporaryDirectory()
        self.addCleanup(data.cleanup)
        self.data = data.name
        # The temporary directory is under /tmp, which containers don't get: let it through for these tests.
        patch = unittest.mock.patch.object(containers, "SYSTEM_TREES", tuple(tree for tree in containers.SYSTEM_TREES
                                                                             if tree != "/tmp"))
        patch.start()
        self.addCleanup(patch.stop)

    def spec(self, **changes):
        return {"name": "app", "image": "nginx:1.27", "command": "nginx -g 'daemon off;'", "env": "# Settings\nA=1\nB=two words\n",
                "ports": [{"container": 80, "host": 8081}, {"address": "::1", "container": 53, "protocol": "udp"}],
                "mounts": [{"type": "volume", "source": "app_data", "target": "/data"},
                           {"type": "bind", "source": self.data, "target": "/conf", "readonly": True},
                           {"type": "tmpfs", "target": "/run/cache", "sizeMiB": 64}],
                "network": "site_default", "memoryMiB": 256, "cpus": 0.5, "restart": "on-failure",
                "health": {"command": "curl -f http://localhost/", "interval": 15}, **changes}


class ContainerTests(ContainerCase):
    """One container in detail, and new ones from a checked spec."""

    def test_the_detail_hides_secrets_until_asked(self):
        shown = containers.inspect(self.docker, WEB)["container"]
        self.assertEqual((shown["name"], shown["image"], shown["digests"], shown["platform"]),
                         ("web", "nginx:1.27", ["nginx@sha256:" + "9" * 64], "linux/amd64"))
        self.assertEqual(shown["env"], [{"name": "PATH", "value": None}, {"name": "POSTGRES_PASSWORD", "value": None}])
        self.assertEqual(shown["command"], ["nginx", "--token", "•••", "--port=80", "API_KEY=•••", "https://u:•••@db/x"])
        self.assertEqual({item["name"]: item["value"] for item in shown["labels"]},
                         {"backup.url": "s3://key:•••@bucket/", "com.docker.compose.project": "site", "traefik.auth.basic": "•••"})
        self.assertTrue(shown["redacted"])
        self.assertEqual(shown["health"], {"status": "unhealthy", "failingStreak": 4,
                                           "last": {"exitCode": 7, "end": "2026-12-20T10:05:00Z", "output": "curl: (7) refused"}})
        self.assertEqual(shown["healthcheck"], {"test": ["CMD-SHELL", "curl -f http://localhost/"], "interval": 30,
                                                "timeout": 5, "retries": 3, "startPeriod": None})
        self.assertEqual((shown["restart"], shown["state"]["restarts"]), ({"policy": "unless-stopped", "maximumRetries": 0}, 2))
        self.assertEqual(shown["ports"], [
            {"address": "127.0.0.1", "public": "8443", "private": "443", "protocol": "tcp", "exposure": "local", "families": ["IPv4"]},
            {"address": "0.0.0.0", "public": "8080", "private": "80", "protocol": "tcp", "exposure": "everywhere",
             "families": ["IPv4", "IPv6"]},
            {"address": None, "public": None, "private": "9000", "protocol": "tcp", "exposure": "internal"}])
        self.assertEqual([(m["type"], m["destination"], m["readOnly"]) for m in shown["mounts"]],
                         [("volume", "/data", False), ("bind", "/etc/nginx/conf.d", True)])
        self.assertEqual(shown["networks"], [{"name": "site_default", "ipv4": "172.18.0.2", "ipv6": None,
                                              "mac": "02:42:ac:12:00:02", "gateway": "172.18.0.1", "aliases": ["web"]}])
        self.assertEqual(shown["limits"], {"memory": 512 * 2 ** 20, "memoryReservation": None, "cpus": 1.5, "cpuShares": None,
                                           "pids": 200, "cpuset": None})
        revealed = containers.inspect(self.docker, WEB, reveal=True)["container"]
        self.assertEqual(revealed["env"][1], {"name": "POSTGRES_PASSWORD", "value": "hunter2"})
        self.assertEqual(revealed["command"], INSPECT["Config"]["Cmd"])
        # A container whose image went: the rest still shows.
        Engine.state["images"] = Engine.state["images"][1:]
        self.assertEqual(containers.inspect(self.docker, WEB)["container"]["digests"], [])
        with self.assertRaisesRegex(DockerError, "Say whether"):
            containers.inspect(self.docker, WEB, reveal="yes")

    def test_a_container_is_created_from_a_checked_spec_and_started(self):
        answer = containers.create(self.docker, self.spec(), [])
        self.assertEqual(answer["message"], "Created and started app.")
        self.assertIn("volume app_data if missing", answer["notes"][0])
        name, body = Engine.state["created"][0]
        self.assertEqual((name, body["Image"], body["Cmd"], body["Env"]), ("app", "nginx:1.27", ["nginx", "-g", "daemon off;"],
                                                                         ["A=1", "B=two words"]))
        host = body["HostConfig"]
        self.assertEqual(host["PortBindings"], {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8081"}],
                                                "53/udp": [{"HostIp": "::1", "HostPort": ""}]})
        self.assertEqual(host["Mounts"], [{"Type": "volume", "Target": "/data", "ReadOnly": False, "Source": "app_data"},
                                          {"Type": "bind", "Target": "/conf", "ReadOnly": True, "Source": self.data},
                                          {"Type": "tmpfs", "Target": "/run/cache", "TmpfsOptions": {"SizeBytes": 64 * 2 ** 20}}])
        self.assertEqual((host["RestartPolicy"], host["Memory"], host["NanoCpus"], host["NetworkMode"]),
                         ({"Name": "on-failure"}, 256 * 2 ** 20, 500_000_000, "site_default"))
        self.assertEqual(body["NetworkingConfig"], {"EndpointsConfig": {"site_default": {}}})
        self.assertEqual(body["Healthcheck"], {"Test": ["CMD-SHELL", "curl -f http://localhost/"], "Interval": 15 * 10 ** 9,
                                               "Timeout": 10 * 10 ** 9, "Retries": 3, "StartPeriod": 0})
        self.assertEqual(body["Labels"], {"kvm-edge.managed": "1"})
        new = answer["id"]
        self.assertIn((new, "start"), Engine.state["actions"])
        self.assertTrue(containers.inspect(self.docker, new)["container"]["managed"])
        # The same name again: Docker's answer.
        with self.assertRaisesRegex(DockerError, "already in use"):
            containers.create(self.docker, self.spec(start=False), [])

    def test_open_ports_and_the_host_network_are_accepted_by_name(self):
        spec = self.spec(ports=[{"address": "0.0.0.0", "container": 80, "host": 80}], mounts=[])
        with self.assertRaises(containers.Exposed) as caught:
            containers.create(self.docker, spec, [])
        self.assertEqual([item["key"] for item in caught.exception.exposures], ["0.0.0.0:80->80/tcp"])
        self.assertIn("This container would be reachable", str(caught.exception))
        self.assertEqual(Engine.state["created"], [])
        containers.create(self.docker, spec, ["0.0.0.0:80->80/tcp"])
        with self.assertRaises(containers.Exposed) as caught:
            containers.create(self.docker, self.spec(name="other", ports=[], mounts=[], network="host"), [])
        self.assertEqual(caught.exception.exposures[0]["key"], "host-network")
        # A LAN address is the user's choice, without a question.
        containers.create(self.docker, self.spec(name="lan", ports=[{"address": "192.168.1.5", "container": 80}], mounts=[]), [])

    def test_specs_that_are_refused(self):
        for changes, message in [
            ({"name": "-x"}, "Name the container"), ({"image": "Bad Image"}, "image"), ({"command": "echo 'open"}, "doesn't parse"),
            ({"env": "not a pair"}, "Line 1 of the environment"), ({"env": "A=1\nA=2"}, "A is set twice"),
            ({"ports": [{"container": 0}]}, "container port"), ({"ports": [{"address": "localhost", "container": 80}]}, "isn't an IP"),
            ({"ports": [{"container": 80, "host": 81}, {"container": 90, "host": 81}]}, "published twice"),
            ({"ports": [{"container": 80, "protocol": "sctp"}]}, "tcp or udp"),
            ({"mounts": [{"type": "bind", "source": "/etc", "target": "/x"}]}, "/etc is in /etc"),
            ({"mounts": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/x"}]}, "which containers don't get"),
            ({"mounts": [{"type": "bind", "source": "/home", "target": "/x"}]}, "too broad"),
            ({"mounts": [{"type": "bind", "source": "/srv/../etc", "target": "/x"}]}, "absolute path"),
            ({"mounts": [{"type": "bind", "source": f"{self.data}/missing", "target": "/x"}]}, "doesn't exist"),
            ({"mounts": [{"type": "volume", "source": "v", "target": "/"}]}, "whole file system"),
            ({"mounts": [{"type": "volume", "source": "v", "target": "/a"}, {"type": "tmpfs", "target": "/a"}]}, "Two mounts"),
            ({"mounts": [{"type": "nfs", "target": "/a"}]}, "named volume, a host path or tmpfs"),
            ({"network": "nowhere"}, "no Docker network nowhere"), ({"network": "none"}, "doesn't publish ports"),
            ({"restart": "sometimes"}, "restart policy"), ({"memoryMiB": 2}, "memory limit"), ({"cpus": True}, "CPU limit"),
            ({"health": {"command": ""}}, "health check's command"),
            ({"privileged": True}, "more of the host than a container normally does: privileged mode"),
            ({"capAdd": ["SYS_MODULE"]}, "doesn't add SYS_MODULE"), ({"pidMode": "host"}, "Unknown setting: pidMode"),
            ({"devices": [{"path": "/dev/sda"}]}, "hardware, which isn't available here"),
            ({"image": "redis:7"}, "redis:7 isn't on this host yet"),
        ]:
            with self.subTest(changes), self.assertRaisesRegex(DockerError, message):
                containers.create(self.docker, self.spec(**changes), [])
        self.assertEqual(Engine.state["created"], [])


class RecreateTests(ContainerCase):
    """Containers changed by making them again, with the old one kept to roll back to."""

    def setUp(self):
        super().setUp()
        for name, value in (("SETTLE", 0), ("MAX_HEALTH_WAIT", 1)):
            patch = unittest.mock.patch.object(containers, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.app = containers.create(self.docker, self.spec(), [])["id"]

    def wait(self, answer):
        job = next(item for item in self.docker.jobs if item.id == answer["job"]["id"])
        for _ in range(100):
            if job.state != "running":
                return job
            time.sleep(0.05)
        self.fail("The recreate didn't finish.")

    def named(self, name):
        return next((key for key, item in Engine.state["containers"].items() if item["summary"]["Names"] == ["/" + name]), None)

    def test_the_spec_of_a_container_makes_it_again(self):
        answer = containers.read_spec(self.docker, self.app)
        spec = answer["spec"]
        self.assertEqual((answer["lost"], answer["previous"], answer["project"]), ([], False, None))
        expected = self.spec()
        self.assertEqual(spec["command"], "")  # The image's own, so a newer image's applies.
        self.assertEqual(spec["env"], "A=1\nB=two words\n")
        self.assertEqual(spec["ports"], [{"address": "::1", "host": 0, "container": 53, "protocol": "udp"},
                                         {"address": "127.0.0.1", "host": 8081, "container": 80, "protocol": "tcp"}])
        self.assertEqual(spec["mounts"], [{"type": "volume", "source": "app_data", "target": "/data", "readonly": False},
                                          {"type": "bind", "source": self.data, "target": "/conf", "readonly": True},
                                          {"type": "tmpfs", "target": "/run/cache", "sizeMiB": 64}])
        self.assertEqual({key: spec[key] for key in ("name", "image", "network", "memoryMiB", "cpus", "restart")},
                         {key: expected[key] for key in ("name", "image", "network", "memoryMiB", "cpus", "restart")})
        self.assertEqual(spec["health"], {"command": "curl -f http://localhost/", "interval": 15, "timeout": 10, "retries": 3,
                                          "startPeriod": 0})
        # A command of its own is kept; the image's environment isn't copied, for the same reason.
        Engine.state["containers"][self.app]["inspect"]["Config"]["Cmd"] = ["nginx", "-T", "two words"]
        Engine.state["containers"][self.app]["inspect"]["Config"]["Env"] = ["PATH=/usr/local/sbin:/usr/bin", "A=1"]
        spec = containers.read_spec(self.docker, self.app)["spec"]
        self.assertEqual((spec["command"], spec["env"]), ("nginx -T 'two words'", "A=1\n"))

    def test_a_recreated_container_keeps_the_old_one_to_roll_back_to(self):
        Engine.state["health"] = "healthy"
        answer = containers.recreate(self.docker, self.app, self.spec(memoryMiB=512), [], False, 5)
        self.assertEqual(answer["message"], "Recreating app. Its progress shows under the containers.")
        job = self.wait(answer)
        self.assertEqual((job.state, job.error, job.status), ("done", None, "Recreated"), job.error)
        self.assertIn("kept, stopped, as app.previous", job.notes[0])
        new = self.named("app")
        self.assertNotEqual(new, self.app)
        self.assertEqual(self.named("app.previous"), self.app)
        self.assertEqual(Engine.state["containers"][self.app]["summary"]["State"], "exited")
        self.assertEqual(Engine.state["containers"][new]["summary"]["State"], "running")
        self.assertEqual(Engine.state["created"][-1][1]["HostConfig"]["Memory"], 512 * 2 ** 20)
        self.assertTrue(containers.read_spec(self.docker, new)["previous"])
        # Rolled back: the old one runs again as app, and the newer one is kept as app.previous.
        answer = containers.roll_back(self.docker, new, 5)
        self.assertEqual((answer["id"], self.named("app"), self.named("app.previous")), (self.app, self.app, new))
        self.assertEqual(Engine.state["containers"][self.app]["summary"]["State"], "running")
        # Renaming takes the rollback along.
        containers.rename(self.docker, self.app, "site")
        self.assertEqual((self.named("site"), self.named("site.previous")), (self.app, new))
        # A second recreate replaces the older kept one.
        job = self.wait(containers.recreate(self.docker, self.app, self.spec(name="site", memoryMiB=128), [], False, 5))
        self.assertEqual(job.state, "done", job.error)
        self.assertNotIn(new, Engine.state["containers"])
        self.assertEqual(self.named("site.previous"), self.app)

    def test_a_container_that_doesnt_come_up_is_replaced_by_the_old_one(self):
        Engine.state["crash"] = {"app"}
        job = self.wait(containers.recreate(self.docker, self.app, self.spec(cpus=1), [], False, 5))
        self.assertEqual(job.state, "failed")
        self.assertIn("app didn't come up: it stopped (exit code 1)", job.error)
        self.assertIn("The old app is back and running.", job.error)
        self.assertEqual(self.named("app"), self.app)
        self.assertIsNone(self.named("app.previous"))
        self.assertEqual(len(Engine.state["containers"]), 3)  # web, db and app: the new one went.
        Engine.state.pop("crash")
        Engine.state["health"] = "unhealthy"
        job = self.wait(containers.recreate(self.docker, self.app, self.spec(cpus=1), [], False, 5))
        self.assertIn("its health check failed", job.error)
        self.assertEqual(self.named("app"), self.app)

    def test_an_image_update_recreates_only_when_theres_a_newer_image(self):
        Engine.state["health"] = "healthy"
        with self.assertRaisesRegex(DockerError, "Nothing changed"):
            containers.recreate(self.docker, self.app, self.spec(), [], False, 5)
        job = self.wait(containers.recreate(self.docker, self.app, self.spec(), [], True, 5))
        self.assertEqual((job.state, job.status), ("done", "Already up to date"))
        self.assertEqual(self.named("app"), self.app)
        newer = "sha256:" + "3" * 64

        def moved():
            Engine.state["images"][0]["RepoTags"] = []
            Engine.state["images"].append({"Id": newer, "RepoTags": ["nginx:1.27"], "Size": 1, "Created": 2})
        Engine.state["after_pull"] = moved
        job = self.wait(containers.recreate(self.docker, self.app, self.spec(), [], True, 5))
        self.assertEqual((job.state, job.status), ("done", "Recreated"), job.error)
        self.assertEqual(Engine.state["containers"][self.named("app")]["summary"]["ImageID"], newer)
        # The old container keeps the old image, pinned, to roll back to.
        self.assertEqual(Engine.state["containers"][self.named("app.previous")]["summary"]["ImageID"], NGINX)

    def test_what_isnt_recreated(self):
        Engine.state["containers"][WEB]["inspect"] = INSPECT
        for call in (lambda: containers.recreate(self.docker, WEB, self.spec(name="web"), [], False, 5),
                     lambda: containers.rename(self.docker, WEB, "www")):
            with self.subTest(call), self.assertRaisesRegex(DockerError, "Compose project site: change it in its compose file"):
                call()
        Engine.state["containers"][self.app]["inspect"]["HostConfig"]["SecurityOpt"] = ["apparmor=unconfined"]
        with self.assertRaisesRegex(DockerError, "would lose settings KVM Edge doesn't edit: security options"):
            containers.recreate(self.docker, self.app, self.spec(memoryMiB=64), [], False, 5)
        self.assertEqual(containers.read_spec(self.docker, self.app)["lost"], ["security options"])
        del Engine.state["containers"][self.app]["inspect"]["HostConfig"]["SecurityOpt"]
        for spec, message in [(self.spec(name="db"), "There's a container called db already"),
                              (self.spec(name="app.previous"), "kept for the container a recreate replaces"),
                              (self.spec(ports=[{"address": "0.0.0.0", "container": 80}]), "would be reachable")]:
            with self.subTest(spec["name"]), self.assertRaisesRegex(DockerError, message):
                containers.recreate(self.docker, self.app, spec, [], False, 5)
        for timeout in (0, 301, "10"):
            with self.subTest(timeout), self.assertRaisesRegex(DockerError, "seconds it has to stop"):
                containers.recreate(self.docker, self.app, self.spec(cpus=2), [], False, timeout)
        with self.assertRaisesRegex(DockerError, "no earlier app to roll back to"):
            containers.roll_back(self.docker, self.app, 5)
        with self.assertRaisesRegex(DockerError, "Name the container"):
            containers.rename(self.docker, self.app, "x.previous")

    def test_an_interrupted_recreate_puts_the_old_container_back(self):
        self.docker.request("POST", f"/containers/{self.app}/rename", {"name": "app.previous"})
        note = containers.recover(self.docker, {"recovery": {"name": "app", "renamed": "app", "running": True}})
        self.assertIn("the old container was put back", note)
        self.assertEqual(self.named("app"), self.app)


class ObjectTests(ContainerCase):
    """Docker's networks and volumes."""

    def setUp(self):
        super().setUp()
        self.host = [(ipaddress.IPv4Network("192.168.1.0/24"), "eth0 (192.168.1.0/24)"),
                     (ipaddress.IPv4Network("10.10.0.0/24"), "libvirt network kvm (10.10.0.0/24)")]
        Engine.state["volumes"] = [{"Name": "old", "Driver": "local", "Labels": {}}]

    def create(self, name="apps", internal=False, subnet="172.30.0.0/24", gateway="172.30.0.1"):
        return dockerobjects.create_network(self.docker, name, internal, subnet, gateway, host=lambda: self.host)

    def test_networks_and_volumes_are_listed_with_who_uses_them(self):
        app = containers.create(self.docker, self.spec(), [])["id"]
        state = self.docker.state()
        networks = {item["name"]: item for item in state["networks"]}
        self.assertEqual([item["name"] for item in state["networks"]][:1], ["bridge"])
        self.assertTrue(networks["bridge"]["builtin"])
        self.assertEqual(networks["site_default"]["containers"], ["app", "web"])
        Engine.state["volumes"].append({"Name": "app_data", "Driver": "local", "Labels": {}})
        volumes = {item["name"]: item for item in self.docker.state()["volumes"]}
        self.assertEqual(volumes["app_data"]["usedBy"], [{"container": "app", "destination": "/data", "readOnly": False,
                                                          "running": True}])
        self.assertEqual((volumes["app_data"]["orphan"], volumes["old"]["orphan"]), (False, True))
        self.assertEqual(dockerobjects.usage(self.docker)["usage"]["old"], {"size": 2 ** 20, "references": 0})
        self.assertTrue(app)

    def test_a_network_is_made_clear_of_the_others_and_the_hosts(self):
        answer = self.create(internal=True)
        self.assertIn("internal", answer["notes"][0])
        made = next(item for item in Engine.state["networks"] if item["Name"] == "apps")
        self.assertEqual((made["Internal"], made["IPAM"]["Config"]), (True, [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]))
        self.create(name="auto", subnet="", gateway="")  # Docker picks the subnet.
        for arguments, message in [
            ({"subnet": "172.30.0.128/25", "name": "b"}, "overlaps Docker network apps"),
            ({"subnet": "192.168.0.0/16", "name": "b", "gateway": ""}, "overlaps eth0 .192.168.1.0/24. on this host"),
            ({"subnet": "10.10.0.0/25", "name": "b", "gateway": ""}, "overlaps libvirt network kvm"),
            ({"subnet": "8.8.8.0/24", "name": "b", "gateway": ""}, "isn't a private range"),
            ({"subnet": "172.31.0.0/30", "name": "b", "gateway": ""}, "from /8 to /29"),
            ({"subnet": "172.31.0.1/24", "name": "b", "gateway": ""}, "no host bits"),
            ({"subnet": "172.31.0.0/24", "name": "b", "gateway": "172.31.1.1"}, "gateway has to be an address in"),
            ({"subnet": "", "name": "b", "gateway": "172.31.1.1"}, "A gateway needs a subnet"),
            ({"name": "bridge"}, "one of Docker's own"), ({"name": "apps", "subnet": "172.31.0.0/24", "gateway": ""}, "called apps already"),
            ({"name": "-x"}, "Name the network"),
        ]:
            with self.subTest(arguments), self.assertRaisesRegex(DockerError, message):
                self.create(**arguments)

    def test_containers_join_and_leave_networks(self):
        self.create()
        answer = dockerobjects.connect(self.docker, "apps", DB, ["database", "pg"], "172.30.0.10")
        self.assertEqual(answer["message"], "Connected db to apps.")
        joined = Engine.state["containers"][DB]["summary"]["NetworkSettings"]["Networks"]["apps"]
        self.assertEqual(joined, {"Aliases": ["database", "pg"], "IPAMConfig": {"IPv4Address": "172.30.0.10"}})
        for arguments, message in [
            (("apps", DB, [], ""), "db is on apps already"), (("bridge", WEB, ["x"], ""), "default bridge has no aliases"),
            (("host", WEB, [], ""), "can't join host"), (("apps", WEB, [], "172.30.1.5"), "isn't an address in apps"),
            (("apps", WEB, [], "172.30.0.1"), "is apps's gateway"), (("apps", WEB, ["bad_alias"], ""), "aliases"),
            (("nowhere", WEB, [], ""), "no Docker network nowhere"),
        ]:
            with self.subTest(arguments), self.assertRaisesRegex(DockerError, message):
                dockerobjects.connect(self.docker, *arguments)
        self.create(name="auto", subnet="", gateway="")
        with self.assertRaisesRegex(DockerError, "auto has no subnet"):
            dockerobjects.connect(self.docker, "auto", WEB, [], "172.17.0.9")
        with self.assertRaisesRegex(DockerError, "db is on it: disconnect or remove it first"):
            dockerobjects.remove_network(self.docker, "apps")
        answer = dockerobjects.disconnect(self.docker, "apps", DB)
        self.assertEqual((answer["message"], answer["notes"]), ("Disconnected db from apps.", ["db is on no network now: it reaches "
                                                                                              "nothing until it joins one."]))
        with self.assertRaisesRegex(DockerError, "db isn't on apps"):
            dockerobjects.disconnect(self.docker, "apps", DB)
        self.assertEqual(dockerobjects.remove_network(self.docker, "apps")["message"], "Removed the network apps.")
        with self.assertRaisesRegex(DockerError, "Docker's own networks, which stay"):
            dockerobjects.remove_network(self.docker, "bridge")
        Engine.state["networks"].append({"Name": "site_net", "Driver": "bridge", "Labels": {"com.docker.compose.project": "site"}})
        with self.assertRaisesRegex(DockerError, "belongs to the stack site"):
            dockerobjects.remove_network(self.docker, "site_net")

    def test_volumes_are_made_and_deleted_only_when_unused(self):
        self.assertEqual(dockerobjects.create_volume(self.docker, "media")["message"], "Created the volume media.")
        with self.assertRaisesRegex(DockerError, "called media already"):
            dockerobjects.create_volume(self.docker, "media")
        containers.create(self.docker, self.spec(mounts=[{"type": "volume", "source": "media", "target": "/media"}]), [])
        with self.assertRaisesRegex(DockerError, "app mounts it: remove that container first"):
            dockerobjects.remove_volume(self.docker, "media")
        self.assertEqual(dockerobjects.remove_volume(self.docker, "old")["message"], "Deleted the volume old and its data.")
        with self.assertRaisesRegex(DockerError, "no volume old"):
            dockerobjects.remove_volume(self.docker, "old")


class ImageTests(EngineCase):
    """Images in detail, new names, updates and cleaning up."""

    def test_an_image_in_detail(self):
        Engine.state["images"][0]["RepoDigests"] = ["nginx@sha256:" + "9" * 64]
        found = images.detail(self.docker, "nginx:1.27")["image"]
        self.assertEqual((found["tags"], found["platform"], found["usedBy"]), (["nginx:1.27"], "linux/amd64", ["web"]))
        self.assertEqual([layer["step"] for layer in found["layers"]], ['CMD ["nginx"]', "/bin/sh -c apt-get install nginx"])
        with self.assertRaisesRegex(DockerError, "No such image"):
            images.detail(self.docker, "redis:7")

    def test_an_image_gets_another_name(self):
        self.assertEqual(images.tag(self.docker, OLD, "registry.example.com/team/db:17")["message"],
                         "Tagged it registry.example.com/team/db:17.")
        self.assertIn("registry.example.com/team/db:17", Engine.state["images"][1]["RepoTags"])
        images.tag(self.docker, "nginx:1.27", "localhost:5000/nginx")
        self.assertIn("localhost:5000/nginx:latest", Engine.state["images"][0]["RepoTags"])
        for reference in ("Bad Name", "sha256:" + "1" * 64, ""):
            with self.subTest(reference), self.assertRaisesRegex(DockerError, "repository:tag"):
                images.tag(self.docker, "nginx:1.27", reference)

    def test_tags_are_checked_against_their_registry(self):
        Engine.state["images"][0]["RepoDigests"] = ["nginx@sha256:" + "9" * 64]
        Engine.state["images"].append({"Id": "sha256:" + "4" * 64, "RepoTags": ["redis:7", "local/app:1"],
                                       "RepoDigests": ["redis@sha256:" + "5" * 64], "Size": 1, "Created": 1})
        Engine.state["remote"] = {"nginx:1.27": "sha256:" + "9" * 64, "redis:7": "sha256:" + "6" * 64}
        updates = images.check_updates(self.docker)["updates"]
        self.assertEqual(updates["nginx:1.27"]["status"], "current")
        self.assertEqual(updates["redis:7"], {"status": "newer", "digest": "sha256:" + "6" * 64})
        self.assertEqual(updates["local/app:1"]["status"], "unknown")
        self.assertIn("authentication required", updates["local/app:1"]["error"])
        self.assertEqual(images.registry_of("nginx:1.27"), "docker.io")
        self.assertEqual(images.registry_of("ghcr.io/owner/app:2"), "ghcr.io")
        self.assertEqual(images.registry_of("localhost:5000/app"), "localhost:5000")
        self.assertEqual(images.registry_of("library/nginx"), "docker.io")

    def test_unused_images_and_the_build_cache_are_cleaned_up(self):
        self.assertEqual(images.build_cache(self.docker)["buildCache"], {"size": 301 * 2 ** 20, "inUse": 2 ** 20, "items": 2})
        self.assertEqual(self.docker.prune("unused-images")["message"], "Removed 1 image layer, freeing 50 MiB.")
        self.assertIn(("images", 'prune {"dangling": ["false"]}'), Engine.state["actions"])
        self.assertEqual(self.docker.prune("build-cache")["message"], "Removed 2 build cache entries, freeing 300 MiB.")

    def test_what_cleaning_up_would_remove_is_previewed(self):
        from types import SimpleNamespace
        from kvmedge.previews import Previews
        previews = Previews(SimpleNamespace(docker=self.docker))
        Engine.state["images"].append({"Id": "sha256:" + "4" * 64, "RepoTags": ["redis:7"], "Size": 2 ** 20, "Created": 1})
        unused = previews.docker_prune("unused-images")
        # Only redis goes: web uses nginx, and the stopped db the old image.
        self.assertEqual([change["text"] for change in unused["changes"]],
                         ["Image redis:7", "Every image a container uses, even a stopped one"])
        cache = previews.docker_prune("build-cache")
        self.assertEqual(cache["changes"][0]["text"], "1 build cache entry, about 300 MiB")


class Answer:
    """What the fake registry's opener answers."""

    def __init__(self, status, body=b"", headers=None):
        self.status, self.body, self.headers = status, body, headers or {}

    def read(self, limit=-1):
        return self.body[:limit] if limit >= 0 else self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Registry:
    """A registry that wants a bearer token, as Docker Hub and ghcr.io do, from its own auth server."""

    def __init__(self):
        self.asked = []

    def open(self, request, timeout):
        url, authorization = request.full_url, request.get_header("Authorization")
        self.asked.append((url, authorization))
        if url.startswith("https://auth.example.com/token?"):
            if authorization not in (None, "Basic " + base64.b64encode(b"robot:right").decode()):
                return self.refuse(url, 401)
            return Answer(200, json.dumps({"token": "t0ken" if authorization else "anon"}).encode())
        if "/v2/team/private/" in url and authorization != "Bearer t0ken":
            challenge = ('Bearer realm="https://auth.example.com/token",'
                         'service="registry.example.com",scope="repository:team/private:pull"')
            return self.refuse(url, 401, {"WWW-Authenticate": challenge})
        if authorization is None:
            return self.refuse(url, 401, {"WWW-Authenticate": 'Bearer realm="https://auth.example.com/token",service="hub"'})
        if "/v2/team/gone/" in url:
            return self.refuse(url, 404)
        return Answer(200, json.dumps({"name": "x", "tags": ["1.0", "2.0", "latest"]}).encode())

    @staticmethod
    def refuse(url, status, headers=None):
        raise urllib.error.HTTPError(url, status, "no", headers or {}, io.BytesIO(b"{}"))


class RegistryTests(EngineCase):
    """Logins to registries, kept where Docker's client and Compose look, and sent with pulls and pushes."""

    def setUp(self):
        super().setUp()
        self.registry = Registry()
        self.registries = Registries(self.path.parent / "docker-config", lambda: self.docker, log=lambda _: None,
                                     opener=self.registry)
        self.docker.auth = self.registries.auth_header

    def test_a_login_is_checked_kept_privately_and_removed(self):
        with self.assertRaisesRegex(DockerError, "bad credentials"):
            self.registries.login("ghcr.io", "robot", "wrong")
        self.assertFalse(self.registries.path().exists())
        answer = self.registries.login("ghcr.io", "robot", "right")
        self.assertEqual((answer["message"], answer["registries"]), ("Signed in to ghcr.io as robot.",
                                                                     [{"server": "ghcr.io", "username": "robot"}]))
        self.assertNotIn("right", json.dumps(answer))
        self.assertEqual(stat.S_IMODE(self.registries.path().stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.registries.directory.stat().st_mode), 0o700)
        self.registries.login("docker.io", "me", "right")
        config = json.loads(self.registries.path().read_text())
        # As `docker login` keeps them, so Compose finds them.
        self.assertEqual(set(config["auths"]), {"ghcr.io", "https://index.docker.io/v1/"})
        self.assertEqual(base64.b64decode(config["auths"]["ghcr.io"]["auth"]), b"robot:right")
        self.assertEqual(self.registries.test("ghcr.io")["message"], "The login for ghcr.io works: Login Succeeded.")
        self.assertEqual(self.registries.logout("ghcr.io")["registries"], [{"server": "docker.io", "username": "me"}])
        for call, message in [(lambda: self.registries.test("ghcr.io"), "no login kept"),
                              (lambda: self.registries.login("bad host", "a", "b"), "host name"),
                              (lambda: self.registries.login("ghcr.io", "a b", "b"), "user name"),
                              (lambda: self.registries.login("ghcr.io", "a", ""), "password")]:
            with self.subTest(message), self.assertRaisesRegex(DockerError, message):
                call()

    def test_other_settings_in_dockers_config_are_kept(self):
        self.registries.directory.mkdir(parents=True)
        self.registries.path().write_text(json.dumps({"credHelpers": {"123.dkr.ecr.aws": "ecr-login"}, "detachKeys": "ctrl-x"}))
        self.registries.login("ghcr.io", "robot", "right")
        config = json.loads(self.registries.path().read_text())
        self.assertEqual((config["credHelpers"], config["detachKeys"]), ({"123.dkr.ecr.aws": "ecr-login"}, "ctrl-x"))
        self.assertEqual(self.registries.list()["helpers"], ["123.dkr.ecr.aws"])

    def test_pulls_and_pushes_carry_the_login_for_their_registry(self):
        self.registries.login("ghcr.io", "robot", "right")
        self.docker.pull("ghcr.io/team/web:2")
        self.docker.pull("nginx:1.27")
        self.wait_for_jobs()
        # The two pulls run side by side, in either order; Docker Hub has no login here.
        sent = sorted(base64.urlsafe_b64decode(value).decode() for value in Engine.state["pull_auths"])
        self.assertEqual(sent, ['{"username": "robot", "password": "right", "serveraddress": "ghcr.io"}', "{}"])
        images.tag(self.docker, "nginx:1.27", "ghcr.io/team/web:2")
        self.docker.pull("ghcr.io/team/web:2", kind="push")
        self.wait_for_jobs()
        reference, auth = Engine.state["pushed"][0]
        self.assertEqual((reference, json.loads(base64.urlsafe_b64decode(auth))["username"]), ("ghcr.io/team/web:2", "robot"))
        job = next(job for job in self.docker.jobs if job.kind == "push")
        self.assertEqual((job.state, job.status, job.describe()["kind"]), ("done", "Pushed", "push"))
        with self.assertRaisesRegex(DockerError, "no image ghcr.io/team/other:1 on this host"):
            self.docker.pull("ghcr.io/team/other:1", kind="push")

    def test_a_refused_push_says_why(self):
        images.tag(self.docker, "nginx:1.27", "ghcr.io/team/denied:1")
        self.docker.pull("ghcr.io/team/denied:1", kind="push")
        self.wait_for_jobs()
        job = next(job for job in self.docker.jobs if job.kind == "push")
        self.assertEqual((job.state, job.error), ("failed", "denied: permission_denied"))

    def test_tags_are_listed_signing_in_as_the_registry_asks(self):
        found = self.registries.tags("docker.io", "nginx")
        self.assertEqual((found["repository"], found["reference"], found["tags"]),
                         ("library/nginx", "nginx", ["latest", "2.0", "1.0"]))
        self.assertEqual(self.registry.asked[1][0],
                         "https://auth.example.com/token?service=hub&scope=repository%3Alibrary%2Fnginx%3Apull")
        with self.assertRaisesRegex(DockerError, "sign in to it with an account that can read team/private"):
            self.registries.tags("registry.example.com", "team/private")
        self.registry.asked.clear()
        self.registries.login("registry.example.com", "robot", "right")
        found = self.registries.tags("registry.example.com", "team/private")
        self.assertEqual(found["reference"], "registry.example.com/team/private")
        # The login goes to the auth server the registry names, and only a token to the registry.
        self.assertEqual([authorization.split()[0] for _, authorization in self.registry.asked[1:]], ["Basic", "Bearer"])
        with self.assertRaisesRegex(DockerError, "has no repository team/gone"):
            self.registries.tags("registry.example.com", "team/gone")
        with self.assertRaisesRegex(DockerError, "lowercase"):
            self.registries.tags("docker.io", "Team/App")

    def test_redirects_are_not_followed(self):
        from kvmedge.registries import Unfollowed
        self.assertIsNone(Unfollowed().redirect_request(None, None, 302, "Found", {}, "http://elsewhere/"))

    def wait_for_jobs(self):
        deadline = time.monotonic() + 10
        while any(job.state == "running" for job in self.docker.jobs) and time.monotonic() < deadline:
            time.sleep(0.02)


class ShellTests(EngineCase):
    def test_a_shell_is_a_socket_straight_into_the_container(self):
        info, fd = self.docker.shell(WEB, 100, 30)
        shell = socket.socket(fileno=fd)
        self.addCleanup(shell.close)
        shell.settimeout(5)
        self.assertEqual(info["name"], "web")
        self.assertEqual(shell.recv(10), b"# ")  # Sent with Docker's reply, and not lost.
        shell.sendall(b"ls\r")
        received = b""
        while not received.endswith(b"# "):
            received += shell.recv(100)
        self.assertEqual(received, b"ls\r\nLS\r\n# ")
        item = Engine.state["execs"][info["exec"]]
        self.assertEqual((item["container"], item["config"]["Tty"], item["config"]["Cmd"][0]), (WEB, True, "/bin/sh"))
        self.assertEqual(item["sizes"], [(100, 30)])
        self.docker.resize(info["exec"], 120, 40)
        self.assertEqual(item["sizes"][-1], (120, 40))
        shell.sendall(b"exit\r")
        rest = b""
        while chunk := shell.recv(100):
            rest += chunk
        self.assertEqual(rest, b"exit")  # Echoed, then the shell ends and Docker closes the stream.

    def test_shells_only_where_they_can_run(self):
        Engine.state["containers"][WEB]["summary"]["State"] = "paused"
        for container_id, size, message in [(DB, (80, 24), "db isn't running"), (WEB, (80, 2), "5 to 200 rows"),
                                            ("../x", (80, 24), "container's ID")]:
            with self.subTest(message=message), self.assertRaisesRegex(DockerError, message):
                self.docker.shell(container_id, *size)
        with self.assertRaisesRegex(DockerError, "isn't a shell KVM Edge opened"):
            self.docker.resize("f" * 64, 80, 24)

    def test_a_shell_of_your_choice_as_another_user_elsewhere(self):
        info, fd = self.docker.shell(WEB, 80, 24, "ash", "www-data:www-data", "/var/www")
        socket.socket(fileno=fd).close()
        config = Engine.state["execs"][info["exec"]]["config"]
        self.assertEqual((config["Cmd"], config["User"], config["WorkingDir"]), (["ash"], "www-data:www-data", "/var/www"))
        for arguments, message in [(("fish", "", ""), "Choose a shell"), (("sh", "root; rm", ""), "user as a name"),
                                   (("sh", "", "relative"), "absolute path"), (("sh", "", "/a/../b"), "absolute path")]:
            with self.subTest(arguments), self.assertRaisesRegex(DockerError, message):
                self.docker.shell(WEB, 80, 24, *arguments)


class ApiTests(EngineCase):
    """The UI reaches Docker only through the agent, and only with the agent's checks."""

    def setUp(self):
        super().setUp()
        from tests.test_backups import ApiTests as Backed
        self.api = Backed("call")
        self.api.setUp()
        self.addCleanup(self.api.doCleanups)
        self.api.agent.docker = self.docker
        # Compose is a stand-in, as in tests.test_stacks.
        from tests.test_stacks import FAKE_DOCKER
        from kvmedge.stacks import Stacks
        fake = self.path.parent / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        self.api.agent.stacks = Stacks(self.path.parent / "stacks", log=lambda _: None, docker=str(fake))

    def test_state_and_changes_go_through_the_agent(self):
        status, answer = self.api.call("GET", "/api/docker")
        self.assertEqual(status, 200, answer)
        self.assertEqual([item["name"] for item in json.loads(answer)["docker"]["containers"]], ["web", "db"])
        status, answer = self.api.call("POST", "/api/docker/container", {"id": WEB, "action": "stop"})
        self.assertEqual(status, 200, answer)
        answer = json.loads(answer)
        self.assertEqual(answer["message"], "Stopped web.")
        self.assertEqual(answer["docker"]["containers"][0]["state"], "exited")
        status, answer = self.api.call("POST", "/api/docker/logs", {"id": DB})
        self.assertEqual((status, json.loads(answer)["logs"].count("\n")), (200, 5))
        status, answer = self.api.call("POST", "/api/docker/container", {"id": WEB, "action": "exec"})
        self.assertEqual(status, 409, answer)
        self.assertIn("Choose one of", answer)
        status, _ = self.api.call("POST", "/api/docker/container", {"id": WEB, "action": "stop", "cmd": "sh"})
        self.assertNotEqual(status, 200)

    def test_detail_and_create_through_the_agent(self):
        from kvmedge.audit import Audit
        self.api.server.audit = Audit(self.path.parent / "audit.jsonl")
        Engine.state["containers"][WEB]["inspect"] = INSPECT
        status, answer = self.api.call("POST", "/api/docker/inspect", {"id": WEB})
        self.assertEqual(status, 200, answer)
        self.assertIsNone(json.loads(answer)["container"]["env"][1]["value"])
        # Values are shown only by their own request, which the audit log records.
        status, answer = self.api.call("POST", "/api/docker/inspect", {"id": WEB, "reveal": True})
        self.assertNotEqual(status, 200)
        status, answer = self.api.call("POST", "/api/docker/inspect-reveal", {"id": WEB})
        self.assertEqual(json.loads(answer)["container"]["env"][1]["value"], "hunter2")
        spec = {"name": "app", "image": "nginx:1.27", "ports": [{"address": "0.0.0.0", "container": 80, "host": 80}]}
        status, answer = self.api.call("POST", "/api/docker/container-create", {"spec": spec})
        self.assertEqual(status, 409, answer)
        self.assertEqual(json.loads(answer)["exposed"][0]["key"], "0.0.0.0:80->80/tcp")
        status, answer = self.api.call("POST", "/api/docker/container-create", {"spec": spec, "public": ["0.0.0.0:80->80/tcp"]})
        self.assertEqual(status, 200, answer)
        answer = json.loads(answer)
        self.assertEqual(answer["message"], "Created and started app.")
        self.assertIn("app", [item["name"] for item in answer["docker"]["containers"]])
        events = {event["action"]: event for event in self.api.server.audit.events()}
        self.assertEqual(events["container.reveal"]["resource"]["id"], WEB)
        self.assertEqual(events["container.create"]["resource"]["name"], "app")
        self.assertNotIn("env", str(events["container.create"]))

    def test_registry_logins_through_the_agent_keep_their_secret(self):
        from kvmedge.audit import Audit
        self.api.server.audit = Audit(self.path.parent / "audit.jsonl")
        self.docker.auth = self.api.agent.registries.auth_header
        login = {"server": "ghcr.io", "username": "robot", "password": "right"}
        status, answer = self.api.call("POST", "/api/docker/registry-login", login)
        self.assertEqual(status, 200, answer)
        self.assertNotIn("right", answer)
        status, answer = self.api.call("GET", "/api/docker")
        self.assertEqual(json.loads(answer)["docker"]["registries"]["registries"], [{"server": "ghcr.io", "username": "robot"}])
        self.assertNotIn("right", answer)
        status, answer = self.api.call("POST", "/api/docker/push", {"reference": "nginx:1.27"})
        self.assertEqual(status, 200, answer)
        status, answer = self.api.call("POST", "/api/docker/registry-logout", {"server": "ghcr.io"})
        self.assertEqual((status, json.loads(answer)["registries"]), (200, []))
        events = {event["action"]: event for event in self.api.server.audit.events()}
        self.assertEqual(events["registry.login"]["resource"]["name"], "ghcr.io")
        self.assertIn("robot", str(events["registry.login"]))
        self.assertEqual(events["image.push"]["resource"]["name"], "nginx:1.27")
        self.assertIn("registry.logout", events)
        self.assertNotIn("right", self.api.server.audit.path.read_text())

    def test_networks_and_volumes_through_the_agent(self):
        Engine.state["volumes"] = [{"Name": "old", "Driver": "local", "Labels": {}}]
        with unittest.mock.patch.object(dockerobjects, "host_networks", return_value=[]):
            status, answer = self.api.call("POST", "/api/docker/network-create", {"name": "apps", "subnet": "172.30.0.0/24"})
        self.assertEqual(status, 200, answer)
        self.assertIn("apps", [item["name"] for item in json.loads(answer)["docker"]["networks"]])
        status, answer = self.api.call("POST", "/api/docker/network-connect", {"network": "apps", "container": DB,
                                                                              "aliases": ["pg"]})
        self.assertEqual(status, 200, answer)
        # Deleting a volume is reviewed first.
        status, answer = self.api.call("POST", "/api/docker/volume-remove", {"name": "old"})
        self.assertEqual(status, 428, answer)
        status, answer = self.api.call("POST", "/api/preview", {"path": "/api/docker/volume-remove", "payload": {"name": "old"}})
        self.assertEqual(status, 200, answer)
        answer = json.loads(answer)
        self.assertEqual(answer["impact"]["changes"], [{"effect": "delete", "text": "Volume old, with every file in it"}])
        status, answer = self.api.call("POST", "/api/docker/volume-remove", {"name": "old", "confirm": answer["confirm"]})
        self.assertEqual(status, 200, answer)
        self.assertEqual(Engine.state["volumes"], [])
        status, answer = self.api.call("POST", "/api/docker/volume-usage", {})
        self.assertEqual((status, json.loads(answer)["usage"]), (200, {}))

    def test_stacks_through_the_agent(self):
        status, answer = self.api.call("POST", "/api/docker/stack-save", {"name": "site", "compose": "services: {}\n",
                                                                          "create": True})
        self.assertEqual(status, 409, answer)  # The containers' Compose project is named site already.
        self.assertIn("started elsewhere", answer)
        status, answer = self.api.call("POST", "/api/docker/stack-save", {"name": "demo", "compose": "services: {}\n",
                                                                          "env": "A=1", "create": True})
        self.assertEqual(status, 200, answer)
        stacks = json.loads(answer)["docker"]["stacks"]
        self.assertEqual([(item["name"], item["managed"]) for item in stacks], [("demo", True), ("site", False)])
        status, answer = self.api.call("POST", "/api/docker/stack", {"name": "demo"})
        self.assertEqual(json.loads(answer)["stack"]["env"], "A=1\n")
        status, answer = self.api.call("POST", "/api/docker/stack-action", {"name": "demo", "action": "up"})
        self.assertEqual(status, 200, answer)
        self.assertEqual(json.loads(answer)["job"]["action"], "up")
        status, answer = self.api.call("POST", "/api/docker/stack-action", {"name": "demo", "action": "up", "file": "/x"})
        self.assertEqual(status, 422, answer)
        # A stack open to every network says what, so the page can offer to publish on 127.0.0.1 instead.
        config = {"services": {"web": {"ports": [{"target": 80, "published": "8080", "protocol": "tcp"}]}}}
        compose = f"services:\n  web:\n    image: nginx\n# config: {json.dumps(config)}\n"
        status, answer = self.api.call("POST", "/api/docker/stack-save", {"name": "open", "compose": compose, "create": True})
        self.assertEqual(status, 409, answer)
        self.assertEqual([item["key"] for item in json.loads(answer)["exposed"]], ["web *:8080->80/tcp"])
        status, answer = self.api.call("POST", "/api/docker/stack-save", {"name": "open", "compose": compose, "create": True,
                                                                          "public": ["web *:8080->80/tcp"]})
        self.assertEqual(status, 200, answer)
        self.assertEqual(json.loads(answer)["exposures"][0]["kind"], "everywhere")
        # Removing needs a review, and keeps the files by default.
        status, answer = self.api.call("POST", "/api/docker/stack-remove", {"name": "demo"})
        self.assertEqual(status, 428, answer)


    def test_a_shell_through_the_ui_and_its_websocket(self):
        from kvmedge import websocket
        from tests.test_console import masked, read_frame
        status, answer = self.api.call("POST", f"/api/docker/containers/{WEB}/shell", {"cols": 90, "rows": 25})
        self.assertEqual(status, 200, answer)
        answer = json.loads(answer)
        self.assertEqual(answer["shell"]["name"], "web")
        port = self.api.server.server_port
        browser = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(browser.close)
        browser.sendall((f"GET /api/docker/containers/{WEB}/shell?ticket={answer['ticket']} HTTP/1.1\r\n"
                         f"Host: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                         "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         "Sec-WebSocket-Protocol: binary\r\n\r\n").encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += browser.recv(1)
        self.assertIn(b" 101 ", head.split(b"\r\n")[0])
        self.assertEqual(read_frame(browser), (websocket.BINARY, b"# "))
        browser.sendall(masked(websocket.BINARY, b"id\r"))
        received = b""
        while not received.endswith(b"# "):
            received += read_frame(browser)[1]
        self.assertEqual(received, b"id\r\nID\r\n# ")
        status, _ = self.api.call("POST", "/api/docker/shell-resize", {"exec": answer["shell"]["exec"], "cols": 100, "rows": 40})
        self.assertEqual(status, 200)
        self.assertEqual(Engine.state["execs"][answer["shell"]["exec"]]["sizes"], [(90, 25), (100, 40)])
        browser.sendall(masked(websocket.BINARY, b"exit\r"))
        while (frame := read_frame(browser))[0] != websocket.CLOSE:
            self.assertEqual(frame[0], websocket.BINARY)
        # A ticket is for the container it was asked for.
        status, answer = self.api.call("POST", f"/api/docker/containers/{DB}/shell", {"cols": 90, "rows": 25})
        self.assertEqual(status, 409)
        self.assertIn("isn't running", answer)


class HelperTests(unittest.TestCase):
    def test_references(self):
        self.assertEqual(split_reference("nginx"), ("nginx", "latest"))
        self.assertEqual(split_reference("ghcr.io/owner/app:2.1"), ("ghcr.io/owner/app", "2.1"))
        self.assertEqual(split_reference("registry.lan:5000/app"), ("registry.lan:5000/app", "latest"))
        digest = "nginx@sha256:" + "3" * 64
        self.assertEqual(split_reference(digest), (digest, ""))

    def test_numbers(self):
        self.assertEqual(demultiplex(b"plain text"), b"plain text")
        self.assertEqual(cpu_percent({}), 0.0)
        self.assertEqual(memory_used({"memory_stats": {}}), (None, None))


class ConnectionTests(unittest.TestCase):
    def test_a_socket_that_cant_connect_is_closed(self):
        sockets = []
        real = socket.socket

        def tracked(*arguments):
            sockets.append(real(*arguments))
            return sockets[-1]

        with tempfile.TemporaryDirectory() as directory, unittest.mock.patch("kvmedge.docker.socket.socket", tracked):
            with self.assertRaises(OSError):
                docker.UnixConnection(str(Path(directory) / "missing.sock"), 5).connect()
        self.assertEqual([item.fileno() for item in sockets], [-1])


if __name__ == "__main__":
    unittest.main()

