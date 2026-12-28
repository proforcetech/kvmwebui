"""Logins to private registries, for the root agent.

They're kept where Docker's own client keeps them, in the config.json of the
agent's Docker settings (/var/lib/kvm-edge-agent/docker-config, root only,
the file 0600), so Compose uses them for stacks as `docker login` would have
set them up. A login is tested by Docker, which asks the registry, before it's
kept. Pulls, pushes and update checks through the Engine API send the login
for their registry with the request, as the docker command does.

Passwords and tokens never leave the agent: the UI sees registries and user
names. A repository's tags are listed with the registry's own API, over HTTPS
with its certificate checked, signing in as the registry asks (a bearer token
from its auth server, or basic auth).
"""

import base64
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request

from .docker import DockerError
from .images import registry_of

HUB = "docker.io"
HUB_KEY = "https://index.docker.io/v1/"  # The name Docker's client keeps Docker Hub's login under.
HUB_API = "registry-1.docker.io"
LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
SERVER = re.compile(rf"(?=.{{1,253}}(:|$)){LABEL}(\.{LABEL})*(:[0-9]{{1,5}})?")
USERNAME = re.compile(r"[^\s:\x00-\x1f]{1,255}")
REPOSITORY = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*")
MAX_SECRET = 4096
MAX_ANSWER = 1024 * 1024
MAX_TAGS = 500
TIMEOUT = 15


def need(condition, message):
    if not condition:
        raise DockerError(message)


def check_server(server):
    need(isinstance(server, str) and (server == HUB or SERVER.fullmatch(server)),
         "Give the registry as its host name, with a port if it has one, such as registry.example.com:5000; or docker.io.")
    return server


def key_of(server):
    return HUB_KEY if server == HUB else server


def server_of(key):
    """The registry a key of Docker's config names: a host, or a URL with one."""
    if key in (HUB_KEY, "index.docker.io", "registry-1.docker.io"):
        return HUB
    if "://" in key:
        return urllib.parse.urlsplit(key).netloc or key
    return key


class Unfollowed(urllib.request.HTTPRedirectHandler):
    """Redirects aren't followed: urllib would take the Authorization header along, even to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


class Registries:
    def __init__(self, directory, docker, log=print, opener=None):
        self.directory = Path(directory)
        self.docker = docker  # () -> the agent's Docker, which tests may swap.
        self.log = log
        self.opener = opener or urllib.request.build_opener(Unfollowed)
        self.lock = threading.Lock()

    # ---------- Docker's client config

    def path(self):
        return self.directory / "config.json"

    def read(self):
        try:
            found = json.loads(self.path().read_text())
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as error:
            raise DockerError(f"Couldn't read the registry logins in {self.path()}: {error}") from None
        return found if isinstance(found, dict) else {}

    def write(self, config):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        handle, temporary = tempfile.mkstemp(dir=self.directory, prefix=".config.", suffix=".json")
        try:
            with os.fdopen(handle, "w") as file:
                json.dump(config, file, indent=2)
                file.write("\n")
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path())
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    def credentials(self, server):
        """(username, password) kept for a registry, or None."""
        entry = (self.read().get("auths") or {}).get(key_of(server)) or {}
        try:
            username, _, password = base64.b64decode(entry.get("auth") or "").decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            return None
        return (username, password) if username else None

    # ---------- what the UI sees and asks

    def list(self):
        config = self.read()
        logins = []
        for key in sorted(config.get("auths") or {}):
            found = self.credentials(server_of(key))
            logins.append({"server": server_of(key), "username": found[0] if found else None})
        helpers = sorted(set((config.get("credHelpers") or {}).keys()) | ({"*"} if config.get("credsStore") else set()))
        return {"registries": sorted(logins, key=lambda item: item["server"]), "helpers": helpers,
                "path": str(self.path())}

    def check(self, server, username, password):
        """Docker asks the registry whether this login works; DockerError with its words if not."""
        answer = self.docker().request("POST", "/auth", body={"username": username, "password": password,
                                                              "serveraddress": key_of(server)}, timeout=30)
        return (answer or {}).get("Status") or "Login Succeeded"

    def login(self, server, username, password):
        check_server(server)
        need(isinstance(username, str) and USERNAME.fullmatch(username), "Give the user name the registry knows you by.")
        need(isinstance(password, str) and 0 < len(password) <= MAX_SECRET and "\0" not in password,
             "Give the password, or an access token, which is safer: most registries make one with only the rights needed.")
        status = self.check(server, username, password)
        with self.lock:
            config = self.read()
            config.setdefault("auths", {})[key_of(server)] = {
                "auth": base64.b64encode(f"{username}:{password}".encode()).decode()}
            self.write(config)
        self.log(f"Registry login kept for {username} at {server}")
        return {"message": f"Signed in to {server} as {username}.", "notes": [status] if status != "Login Succeeded" else [],
                **self.list()}

    def test(self, server):
        check_server(server)
        found = self.credentials(server)
        need(found, f"There's no login kept for {server}.")
        status = self.check(server, *found)
        return {"message": f"The login for {server} works: {status}.", "notes": []}

    def logout(self, server):
        check_server(server)
        with self.lock:
            config = self.read()
            need(key_of(server) in (config.get("auths") or {}), f"There's no login kept for {server}.")
            del config["auths"][key_of(server)]
            self.write(config)
        self.log(f"Registry login for {server} removed")
        return {"message": f"Signed out of {server}: its login is deleted.", "notes": [], **self.list()}

    # ---------- for Docker's requests

    def auth_header(self, reference):
        """X-Registry-Auth for a pull, push or update check of a reference, as the docker command sends it."""
        server = registry_of(reference)
        found = self.credentials(server)
        value = {"username": found[0], "password": found[1], "serveraddress": key_of(server)} if found else {}
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode()

    # ---------- the registry's own API

    def fetch(self, url, authorization=None):
        """(status, headers, body) of a GET; HTTPS only, the certificate checked, and the answer capped."""
        need(url.startswith("https://"), "Registries are asked over HTTPS only.")
        request = urllib.request.Request(url, headers={"Accept": "application/json",
                                                       **({"Authorization": authorization} if authorization else {})})
        try:
            with self.opener.open(request, timeout=TIMEOUT) as response:
                return response.status, response.headers, response.read(MAX_ANSWER + 1)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.headers, error.read(MAX_ANSWER + 1)
        except (urllib.error.URLError, OSError) as error:
            raise DockerError(f"Couldn't reach the registry: {getattr(error, 'reason', error)}.") from None

    def tags(self, server, repository):
        """A repository's tags, from the registry's v2 API."""
        check_server(server)
        need(isinstance(repository, str) and REPOSITORY.fullmatch(repository),
             "Give the repository as its path, such as team/app, in lowercase.")
        host = HUB_API if server == HUB else server
        if server == HUB and "/" not in repository:
            repository = f"library/{repository}"
        url = f"https://{host}/v2/{repository}/tags/list?n={MAX_TAGS}"
        found = self.credentials(server)
        status, headers, body = self.fetch(url)
        if status == 401:
            status, headers, body = self.fetch(url, self.authorization(headers.get("WWW-Authenticate") or "", found,
                                                                       repository))
        need(status != 401, f"{server} refused: sign in to it with an account that can read {repository}.")
        need(status != 404, f"{server} has no repository {repository}.")
        need(status == 200, f"{server} answered {status}.")
        need(len(body) <= MAX_ANSWER, f"{server} sent more than KVM Edge reads.")
        try:
            tags = json.loads(body).get("tags") or []
        except (ValueError, AttributeError):
            raise DockerError(f"{server} didn't answer as a registry does.") from None
        tags = sorted((tag for tag in tags if isinstance(tag, str)), reverse=True)[:MAX_TAGS]
        reference = repository.removeprefix("library/") if server == HUB else f"{server}/{repository}"
        return {"server": server, "repository": repository, "reference": reference, "tags": tags}

    def authorization(self, challenge, found, repository):
        """The Authorization header a registry's 401 challenge asks for."""
        basic = "Basic " + base64.b64encode(f"{found[0]}:{found[1]}".encode()).decode() if found else None
        scheme, _, rest = challenge.partition(" ")
        if scheme.lower() == "basic":
            need(basic, "The registry needs a login: add one for it first.")
            return basic
        need(scheme.lower() == "bearer", "The registry asks to sign in a way KVM Edge doesn't know.")
        fields = dict(re.findall(r'(\w+)="([^"]*)"', rest))
        realm = fields.get("realm", "")
        need(realm.startswith("https://"), "The registry's sign-in server isn't on HTTPS.")
        query = urllib.parse.urlencode({key: value for key, value in (("service", fields.get("service")),
                                                                      ("scope", fields.get("scope")
                                                                       or f"repository:{repository}:pull")) if value})
        status, _, body = self.fetch(f"{realm}?{query}", basic)
        need(status == 200, "The registry's sign-in server refused: check the login for it.")
        try:
            answer = json.loads(body)
        except ValueError:
            raise DockerError("The registry's sign-in server didn't answer as expected.") from None
        token = answer.get("token") or answer.get("access_token")
        need(isinstance(token, str) and token, "The registry's sign-in server gave no token.")
        return f"Bearer {token}"
