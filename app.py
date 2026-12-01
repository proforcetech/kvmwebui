#!/usr/bin/env python3
"""Local management UI. The web process never needs root or libvirt write access."""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from kvmedge import agent as agent_protocol, discovery, dns
from kvmedge.model import InvalidConfig, SECTIONS, changes, fields, upgrade, validate
from kvmedge.renderers import ARTIFACTS, render
from kvmedge.store import StaleRevision, Store, UnknownRevision


ROOT = Path(__file__).resolve().parent
MAX_BODY = 512 * 1024
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
STATIC_FILE = re.compile(r"/([a-z0-9-]+\.(?:js|css))")
RESTORE = re.compile(r"/api/revisions/([1-9][0-9]{0,8})/restore")
AGENT_ACTIONS = {  # path -> (agent command, takes a revision)
    "/api/apply": ("apply", True),
    "/api/confirm": ("confirm", True),
    "/api/rollback": ("rollback", False),
}
REPLIED = object()  # json_body already sent an error response.


class AgentUnavailable(RuntimeError):
    pass


class AgentRefused(RuntimeError):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


class AgentClient:
    """Talks to the root agent over its Unix socket."""

    def __init__(self, path):
        self.path = Path(path)

    def call(self, command, **arguments):
        try:
            reply = agent_protocol.call(self.path, {"command": command, **arguments})
        except FileNotFoundError as error:
            raise AgentUnavailable("The apply agent isn't installed or isn't running.") from error
        except PermissionError as error:
            raise AgentUnavailable("This UI isn't allowed to use the apply agent's socket.") from error
        except (OSError, ValueError) as error:
            raise AgentUnavailable(f"The apply agent didn't answer: {error}") from error
        if not reply.get("ok"):
            raise AgentRefused(reply.get("error", "The agent refused the request."), reply)
        return reply


def public_status(status):
    """Agent status without the full applied configuration."""
    applied = status.get("applied")
    return {
        "applied": applied and {"revision": applied["revision"], "appliedAt": applied["appliedAt"]},
        "pending": status.get("pending"),
        "lastResult": status.get("lastResult"),
        "confirmSeconds": status.get("confirmSeconds"),
    }


def draft_warnings(config):
    """Best-effort hints for a draft that may not be valid yet."""
    try:
        return discovery.warnings(config, discovery.host_facts())
    except (KeyError, TypeError, ValueError, AttributeError):
        return []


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
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        try:
            if path == "/":
                return self.static("index.html")
            static = STATIC_FILE.fullmatch(path)
            if static and (ROOT / "static" / static.group(1)).is_file():
                return self.static(static.group(1))
            if path == "/api/config":
                return self.send_json(HTTPStatus.OK, self.server.store.get())
            if path == "/api/host":
                return self.send_json(HTTPStatus.OK, discovery.host_facts(refresh="refresh" in query))
            if path == "/api/dns":
                config = self.server.store.get()["config"]
                domains = [route["domain"] for route in config["routes"]]
                return self.send_json(HTTPStatus.OK, {
                    "expected": dns.expected_address(config["network"]),
                    "results": dns.check(domains, dns.expected_address(config["network"]),
                                         refresh="refresh" in query),
                })
            if path == "/api/deploy":
                return self.send_json(HTTPStatus.OK, self.deploy_state(with_plan="plan" in query))
            if path == "/api/revisions":
                return self.send_json(HTTPStatus.OK, {"revisions": self.server.store.history()})
            if path == "/api/bundle":
                saved = self.server.store.get()
                bundle = BytesIO()
                with ZipFile(bundle, "w", compression=ZIP_DEFLATED) as archive:
                    for name in ARTIFACTS:
                        archive.writestr(name, render(saved["config"], name))
                return self.respond(HTTPStatus.OK, bundle.getvalue(), "application/zip",
                                    f"kvm-edge-r{saved['revision']}.zip")
            prefix = "/api/artifacts/"
            if path.startswith(prefix):
                name = path.removeprefix(prefix)
                if name in ARTIFACTS:
                    content = render(self.server.store.get()["config"], name)
                    return self.respond(HTTPStatus.OK, content.encode(), "text/plain; charset=utf-8")
        except (OSError, ValueError) as error:
            return self.storage_error(error)
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})

    def deploy_state(self, with_plan=False):
        saved = self.server.store.get()
        try:
            status = self.server.agent.call("status")
        except AgentUnavailable as error:
            return {"agent": {"available": False, "reason": str(error)}, "revision": saved["revision"]}
        applied = status.get("applied")
        result = {
            "agent": {"available": True},
            "revision": saved["revision"],
            **public_status(status),
            "changes": changes(applied["config"] if applied else None, saved["config"]) if saved["revision"] else [],
        }
        if with_plan and saved["revision"]:
            try:
                result["plan"] = self.server.agent.call("plan")
            except (AgentUnavailable, AgentRefused) as error:
                result["planError"] = str(error)
        return result

    def static(self, filename):
        content_type = CONTENT_TYPES[Path(filename).suffix]
        self.respond(HTTPStatus.OK, (ROOT / "static" / filename).read_bytes(), content_type)

    def json_body(self):
        """Check a write request and return its JSON payload, or REPLIED after an error reply."""
        authority = self.local_host()
        if not authority:
            return REPLIED
        if self.headers.get_all("Origin") != [f"http://{authority}"]:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Configuration writes require the local UI origin."})
            return REPLIED
        if self.headers.get_content_type() != "application/json":
            self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send JSON."})
            return REPLIED
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Send a valid Content-Length."})
            return REPLIED
        size = int(lengths[0])
        if not 0 < size <= MAX_BODY:
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Invalid request size."})
            return REPLIED
        try:
            return json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON."})
            return REPLIED

    def do_PUT(self):
        if urlsplit(self.path).path != "/api/config":
            if self.local_host():
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
            return
        payload = self.json_body()
        if payload is not REPLIED:
            self.save(lambda: self.server.store.update(payload))

    def do_POST(self):
        path = urlsplit(self.path).path
        restore = RESTORE.fullmatch(path)
        if path in AGENT_ACTIONS:
            payload = self.json_body()
            if payload is not REPLIED:
                self.agent_action(path, payload)
            return
        if path != "/api/validate" and not restore:
            if self.local_host():
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
            return
        payload = self.json_body()
        if payload is REPLIED:
            return
        if restore:
            if not isinstance(payload, dict) or "revision" not in payload:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the current revision."})
            return self.save(lambda: self.server.store.restore(int(restore.group(1)), payload["revision"]))
        self.validate_draft(payload)

    def agent_action(self, path, payload):
        command, needs_revision = AGENT_ACTIONS[path]
        arguments = {}
        if needs_revision:
            if not isinstance(payload, dict) or type(payload.get("revision")) is not int:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the revision number."})
            arguments["revision"] = payload["revision"]
        try:
            reply = self.server.agent.call(command, **arguments)
        except AgentUnavailable as error:
            return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            return self.send_json(HTTPStatus.CONFLICT, {"error": str(error), **public_status(error.status)})
        self.send_json(HTTPStatus.OK, public_status(reply))

    def validate_draft(self, payload):
        """Report every error and warning for a draft without saving it."""
        try:
            config = upgrade(fields(payload, "config")["config"])
            fields(config, "network", *SECTIONS)
        except InvalidConfig as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "errors": error.errors})
        try:
            validate(config)
            errors = []
        except InvalidConfig as error:
            errors = error.errors
        self.send_json(HTTPStatus.OK, {"errors": errors, "warnings": draft_warnings(config)})

    def save(self, operation):
        try:
            self.send_json(HTTPStatus.OK, operation())
        except InvalidConfig as error:
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "errors": error.errors})
        except StaleRevision as error:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        except UnknownRevision as error:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": str(error)})
        except (OSError, ValueError) as error:
            self.storage_error(error)

    def storage_error(self, error):
        self.log_error("Configuration unavailable: %s", error)
        self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Configuration storage is unavailable."})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    parser.add_argument("--agent-socket", type=Path, default=Path("/run/kvm-edge/agent.sock"),
                        help="The apply agent's socket. Without an agent, the UI exports bundles instead.")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.store = Store(args.state_dir)
        server.agent = AgentClient(args.agent_socket)
        print(f"KVM Edge listening on http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
