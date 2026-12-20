"""Docker containers and images: the agent's client against a fake engine on a real unix socket."""

from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socketserver
import struct
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit

from kvmedge import docker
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
        url = urlsplit(self.path)
        assert url.path.startswith(f"/v{docker.API}/"), url.path
        return url.path[len(f"/v{docker.API}"):], parse_qs(url.query)

    def find(self, path):
        parts = path.split("/")
        return self.state["containers"].get(parts[2]) if len(parts) > 2 else None

    def do_GET(self):
        path, query = self.route()
        containers = self.state["containers"]
        if path == "/version":
            return self.reply(200, {"Version": "28.1.1", "ApiVersion": "1.49"})
        if path == "/containers/json":
            running = "filters" in query
            return self.reply(200, [c["summary"] for c in containers.values()
                                    if not running or c["summary"]["State"] == "running"])
        if path == "/images/json":
            return self.reply(200, self.state["images"])
        container = self.find(path)
        if container is None:
            return self.reply(404, {"message": "No such container"})
        if path.endswith("/json"):
            return self.reply(200, {"Name": "/" + container["summary"]["Names"][0].lstrip("/"),
                                    "State": {"Running": container["summary"]["State"] == "running"},
                                    "Config": {"Tty": container.get("tty", False)}})
        if path.endswith("/logs"):
            lines = [f"2026-12-20T10:00:0{i}Z line {i}\n".encode() for i in range(5)][-int(query["tail"][0]):]
            if container.get("tty"):
                return self.reply(200, raw=b"".join(lines))
            return self.reply(200, raw=b"".join(struct.pack(">BxxxI", 1 + i % 2, len(line)) + line
                                                for i, line in enumerate(lines)))
        if path.endswith("/stats"):
            return self.reply(200, {"cpu_stats": {"cpu_usage": {"total_usage": 3_000_000}, "system_cpu_usage": 20_000_000,
                                                  "online_cpus": 4},
                                    "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000}, "system_cpu_usage": 10_000_000},
                                    "memory_stats": {"usage": 300 * 2 ** 20, "limit": 8 * 2 ** 30,
                                                     "stats": {"inactive_file": 100 * 2 ** 20}}})
        return self.reply(404, {"message": "page not found"})

    def do_POST(self):
        path, query = self.route()
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path == "/images/create":
            reference = query["fromImage"][0] + ":" + query.get("tag", [""])[0]
            if "missing" in reference:
                return self.reply(404, {"message": f"pull access denied for {query['fromImage'][0]}"})
            events = [{"status": "Pulling from library/nginx", "id": "1.27"},
                      {"status": "Downloading", "id": "l1", "progressDetail": {"current": 50, "total": 100}},
                      {"status": "Pull complete", "id": "l1", "progressDetail": {}}]
            self.state["pulled"].append(reference)
            return self.reply(200, chunks=[json.dumps(event).encode() + b"\r\n" for event in events])
        if path == "/images/prune":
            return self.reply(200, {"ImagesDeleted": [{"Deleted": OLD}], "SpaceReclaimed": 50 * 2 ** 20})
        if path == "/containers/prune":
            return self.reply(200, {"ContainersDeleted": [DB], "SpaceReclaimed": 0})
        container = self.find(path)
        if container is None:
            return self.reply(404, {"message": "No such container"})
        action = path.rsplit("/", 1)[1]
        container["summary"]["State"] = {"start": "running", "stop": "exited", "restart": "running", "pause": "paused",
                                         "unpause": "running", "kill": "exited"}[action]
        self.state["actions"].append((path.split("/")[2], action))
        return self.reply(204)

    def do_DELETE(self):
        path, _ = self.route()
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


class DockerTests(unittest.TestCase):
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
            "images": [{"Id": NGINX, "RepoTags": ["nginx:1.27"], "Size": 190 * 2 ** 20, "Created": 1},
                       {"Id": OLD, "RepoTags": ["<none>:<none>"], "Size": 400 * 2 ** 20, "Created": 1}],
            "actions": [], "pulled": [],
        }
        self.server = Server(str(self.path), Engine)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.docker = Docker(str(self.path), log=lambda _: None)

    def test_state_lists_containers_images_and_who_can_reach_their_ports(self):
        state = self.docker.state()
        self.assertTrue(state["available"])
        self.assertEqual(state["version"], "28.1.1")
        web, db = state["containers"]
        self.assertEqual((web["name"], web["project"], web["networks"]), ("web", "site", ["site_default"]))
        self.assertEqual([(port["public"], port["exposure"]) for port in web["ports"]],
                         [(None, "internal"), (8080, "everywhere"), (8443, "local")])  # 0.0.0.0 and :: listed once.
        self.assertEqual(db["state"], "exited")
        images = {image["id"]: image for image in state["images"]}
        self.assertEqual(images[NGINX]["usedBy"], ["web"])
        self.assertEqual(images[OLD]["tags"], [])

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
        with self.assertRaisesRegex(DockerError, "Choose images or containers"):
            self.docker.prune("volumes")


class ApiTests(DockerTests):
    """The UI reaches Docker only through the agent, and only with the agent's checks."""

    def setUp(self):
        super().setUp()
        from tests.test_backups import ApiTests as Backed
        self.api = Backed("call")
        self.api.setUp()
        self.addCleanup(self.api.doCleanups)
        self.api.agent.docker = self.docker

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

    # The engine tests run once, in DockerTests.
    test_state_lists_containers_images_and_who_can_reach_their_ports = None
    test_without_docker_the_state_says_so = None
    test_containers_are_started_stopped_and_removed_by_id = None
    test_logs_are_unframed_for_containers_without_a_terminal = None
    test_stats_give_cpu_and_memory_of_running_containers = None
    test_images_are_pulled_in_the_background = None
    test_images_in_use_are_kept_and_unused_ones_cleaned_up = None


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


if __name__ == "__main__":
    unittest.main()
