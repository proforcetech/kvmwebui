#!/usr/bin/env python3
"""Local management UI. The web process never needs root or libvirt access."""

import argparse
from contextlib import contextmanager
import fcntl
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile

from config import ARTIFACTS, DEFAULT_STATE, InvalidConfig, fields, render, validate


ROOT = Path(__file__).resolve().parent
MAX_BODY = 512 * 1024
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


class StaleRevision(ValueError):
    pass


class Store:
    def __init__(self, directory):
        self.directory = directory
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def lock(self, mode):
        with (self.directory / "config.lock").open("a") as lock:
            fcntl.flock(lock, mode)
            yield

    def read(self):
        path = self.directory / "config.json"
        try:
            with path.open() as source:
                saved = json.load(source)
        except FileNotFoundError:
            return {"revision": 0, "config": DEFAULT_STATE}
        fields(saved, "revision", "config")
        if type(saved["revision"]) is not int or saved["revision"] < 1:
            raise InvalidConfig("Saved revision is invalid.")
        validate(saved["config"])
        return saved

    def get(self):
        with self.lock(fcntl.LOCK_SH):
            return self.read()

    def update(self, payload):
        fields(payload, "revision", "config")
        revision = payload["revision"]
        if type(revision) is not int or revision < 0:
            raise InvalidConfig("Invalid configuration revision.")
        validate(payload["config"])

        with self.lock(fcntl.LOCK_EX):
            if revision != self.read()["revision"]:
                raise StaleRevision("Another session saved changes. Reload and retry.")
            saved = {"revision": revision + 1, "config": payload["config"]}
            fd, pending = tempfile.mkstemp(dir=self.directory, prefix=".config-")
            try:
                with os.fdopen(fd, "w") as destination:
                    json.dump(saved, destination, indent=2)
                    destination.write("\n")
                    destination.flush()
                    os.fsync(destination.fileno())
                os.replace(pending, self.directory / "config.json")
                dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                Path(pending).unlink(missing_ok=True)
            return saved


class Handler(BaseHTTPRequestHandler):
    server_version = "KVMEdge"

    def respond(self, status, body, content_type, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.respond(status, json.dumps(data).encode(), "application/json; charset=utf-8")

    def local_host(self):
        port = self.server.server_port
        authorities = ("127.0.0.1", "localhost") if port == 80 else (
            f"127.0.0.1:{port}", f"localhost:{port}",
        )
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0] not in authorities:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Use the local server address."})
            return None
        return hosts[0]

    def do_GET(self):
        if not self.local_host():
            return
        try:
            if self.path in STATIC:
                filename, content_type = STATIC[self.path]
                return self.respond(HTTPStatus.OK, (ROOT / "static" / filename).read_bytes(), content_type)
            if self.path == "/api/config":
                return self.send_json(HTTPStatus.OK, self.server.store.get())
            if self.path == "/api/bundle":
                saved = self.server.store.get()
                bundle = BytesIO()
                with ZipFile(bundle, "w", compression=ZIP_DEFLATED) as archive:
                    for name in ARTIFACTS:
                        archive.writestr(name, render(saved["config"], name))
                return self.respond(HTTPStatus.OK, bundle.getvalue(), "application/zip",
                                    f"kvm-edge-r{saved['revision']}.zip")
            prefix = "/api/artifacts/"
            if self.path.startswith(prefix):
                name = self.path.removeprefix(prefix)
                if name in ARTIFACTS:
                    content = render(self.server.store.get()["config"], name)
                    return self.respond(HTTPStatus.OK, content.encode(), "text/plain; charset=utf-8")
        except (OSError, ValueError) as error:
            return self.storage_error(error)
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})

    def do_PUT(self):
        authority = self.local_host()
        if not authority:
            return
        if self.path != "/api/config":
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
        if self.headers.get_all("Origin") != [f"http://{authority}"]:
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Configuration writes require the local UI origin."})
        if self.headers.get_content_type() != "application/json":
            return self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send JSON."})
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10:
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Send a valid Content-Length."})
        size = int(lengths[0])
        if not 0 < size <= MAX_BODY:
            return self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Invalid request size."})
        try:
            payload = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON."})
        try:
            self.send_json(HTTPStatus.OK, self.server.store.update(payload))
        except InvalidConfig as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error)})
        except StaleRevision as error:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        except (OSError, ValueError) as error:
            self.storage_error(error)

    def storage_error(self, error):
        self.log_error("Configuration unavailable: %s", error)
        self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Configuration storage is unavailable."})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.store = Store(args.state_dir)
        print(f"KVM Edge listening on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
