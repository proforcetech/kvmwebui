"""The app catalog (Phase 15g): reusable, parameterized Compose templates.

A template is a compose file and the parameters it takes. Every parameter
becomes a variable in the stack's .env, and the compose file reads it with
Compose's own ${NAME} interpolation, so passwords never sit in the compose
file. Secrets left empty are generated here. Rendering only produces a
compose file and .env: deploying them goes through the usual stack editor,
with its checks and its questions about ports open to other networks.

Built-in templates pin their images and publish ports on 127.0.0.1, for a
website in front of them. Imported templates are checked for shape, kept in the
UI's state directory, and can be exported again.
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading

from .model import InvalidConfig, hostname as check_hostname

FORMAT = "kvm-edge-template/1"
MAX_TEMPLATES = 100
MAX_COMPOSE = 64 * 1024
MAX_PARAMETERS = 32
TEMPLATE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
PARAMETER = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
TYPES = ("text", "port", "secret", "hostname", "choice", "number")
# Variables a compose file reads: ${NAME}, ${NAME:-default}, ${NAME?error} and $NAME, but not $$ (a literal $).
VARIABLE = re.compile(r"(?<!\$)\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*))")
TEMPLATE_KEYS = {"format", "id", "name", "version", "description", "compose", "parameters", "website", "notes"}
PARAMETER_KEYS = {"name", "label", "type", "default", "hint", "choices", "min", "max", "length", "required"}
HEADER = "# kvm-edge-catalog: {id} {version}\n"


class CatalogError(ValueError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def need(condition, message, field=None):
    if not condition:
        raise CatalogError(message, field)


def plain(value, limit=256):
    """A value fit for a .env line in single quotes: one line, no quote, not too long."""
    return isinstance(value, str) and len(value) <= limit and "'" not in value and not any(
        ord(char) < 32 or ord(char) == 127 for char in value)


BUILTIN = [
    {
        "id": "whoami", "name": "whoami", "version": 1,
        "description": "A tiny web server that answers with the request it got. Handy for checking a website and its "
                       "headers before the real app is ready.",
        "compose": "services:\n  whoami:\n    image: traefik/whoami:v1.10.3\n    ports:\n"
                   "      - 127.0.0.1:${HTTP_PORT}:80\n    restart: unless-stopped\n",
        "parameters": [
            {"name": "HTTP_PORT", "label": "Port on 127.0.0.1", "type": "port", "default": 8081},
            {"name": "HOSTNAME", "label": "Website hostname", "type": "hostname", "default": "", "required": False},
        ],
        "website": {"port": "HTTP_PORT", "hostname": "HOSTNAME", "service": "whoami"},
    },
    {
        "id": "uptime-kuma", "name": "Uptime Kuma", "version": 1,
        "description": "Watches websites, ports and services, and alerts when they go down.",
        "compose": "services:\n  kuma:\n    image: louislam/uptime-kuma:1.23.16\n    ports:\n"
                   "      - 127.0.0.1:${HTTP_PORT}:3001\n    volumes:\n      - kuma-data:/app/data\n"
                   "    restart: unless-stopped\nvolumes:\n  kuma-data:\n",
        "parameters": [
            {"name": "HTTP_PORT", "label": "Port on 127.0.0.1", "type": "port", "default": 3001},
            {"name": "HOSTNAME", "label": "Website hostname", "type": "hostname", "default": "", "required": False},
        ],
        "website": {"port": "HTTP_PORT", "hostname": "HOSTNAME", "service": "kuma"},
        "notes": "Create the first account as soon as it starts: until then, anyone who reaches it can.",
    },
    {
        "id": "gitea", "name": "Gitea with PostgreSQL", "version": 1,
        "description": "Git hosting with issues and pull requests, and a PostgreSQL database of its own.",
        "compose": "services:\n  gitea:\n    image: gitea/gitea:1.22.6\n    environment:\n"
                   "      USER_UID: \"1000\"\n      USER_GID: \"1000\"\n      GITEA__database__DB_TYPE: postgres\n"
                   "      GITEA__database__HOST: db:5432\n      GITEA__database__NAME: gitea\n"
                   "      GITEA__database__USER: gitea\n      GITEA__database__PASSWD: ${DB_PASSWORD}\n"
                   "    ports:\n      - 127.0.0.1:${HTTP_PORT}:3000\n    volumes:\n      - gitea-data:/data\n"
                   "    depends_on:\n      - db\n    restart: unless-stopped\n"
                   "  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_USER: gitea\n"
                   "      POSTGRES_PASSWORD: ${DB_PASSWORD}\n      POSTGRES_DB: gitea\n    volumes:\n"
                   "      - gitea-db:/var/lib/postgresql/data\n    restart: unless-stopped\n"
                   "volumes:\n  gitea-data:\n  gitea-db:\n",
        "parameters": [
            {"name": "HTTP_PORT", "label": "Port on 127.0.0.1", "type": "port", "default": 3000},
            {"name": "DB_PASSWORD", "label": "Database password", "type": "secret", "length": 32,
             "hint": "Leave empty to have one made. It's kept in the stack's .env."},
            {"name": "HOSTNAME", "label": "Website hostname", "type": "hostname", "default": "", "required": False},
        ],
        "website": {"port": "HTTP_PORT", "hostname": "HOSTNAME", "service": "gitea"},
        "notes": "Its first page sets it up: give the website's address as its base URL.",
    },
    {
        "id": "wordpress", "name": "WordPress with MariaDB", "version": 1,
        "description": "WordPress, with a MariaDB database of its own.",
        "compose": "services:\n  wordpress:\n    image: wordpress:6.7-apache\n    environment:\n"
                   "      WORDPRESS_DB_HOST: db\n      WORDPRESS_DB_USER: wordpress\n"
                   "      WORDPRESS_DB_PASSWORD: ${DB_PASSWORD}\n      WORDPRESS_DB_NAME: wordpress\n"
                   "    ports:\n      - 127.0.0.1:${HTTP_PORT}:80\n    volumes:\n      - wordpress-files:/var/www/html\n"
                   "    depends_on:\n      - db\n    restart: unless-stopped\n"
                   "  db:\n    image: mariadb:11.4\n    environment:\n      MARIADB_DATABASE: wordpress\n"
                   "      MARIADB_USER: wordpress\n      MARIADB_PASSWORD: ${DB_PASSWORD}\n"
                   "      MARIADB_RANDOM_ROOT_PASSWORD: \"1\"\n    volumes:\n      - wordpress-db:/var/lib/mysql\n"
                   "    restart: unless-stopped\nvolumes:\n  wordpress-files:\n  wordpress-db:\n",
        "parameters": [
            {"name": "HTTP_PORT", "label": "Port on 127.0.0.1", "type": "port", "default": 8080},
            {"name": "DB_PASSWORD", "label": "Database password", "type": "secret", "length": 32,
             "hint": "Leave empty to have one made. It's kept in the stack's .env."},
            {"name": "HOSTNAME", "label": "Website hostname", "type": "hostname", "default": "", "required": False},
        ],
        "website": {"port": "HTTP_PORT", "hostname": "HOSTNAME", "service": "wordpress"},
        "notes": "Finish the setup in its first page soon after it starts: until then, anyone who reaches it can.",
    },
]


def check_parameter(item, index):
    where = f"parameters[{index}]"
    need(isinstance(item, dict) and set(item) <= PARAMETER_KEYS and {"name", "type"} <= set(item),
         f"Each parameter has a name and a type, and only: {', '.join(sorted(PARAMETER_KEYS))}.", where)
    need(isinstance(item["name"], str) and PARAMETER.fullmatch(item["name"]),
         "Name parameters in capitals, digits and underscores, such as DB_PASSWORD.", where)
    kind = item["type"]
    need(kind in TYPES, f"A parameter's type is one of: {', '.join(TYPES)}.", where)
    for key in ("label", "hint"):
        need(key not in item or (isinstance(item[key], str) and len(item[key]) <= 300), f"{key} is text.", where)
    need("required" not in item or type(item["required"]) is bool, "required is true or false.", where)
    if kind == "choice":
        choices = item.get("choices")
        need(isinstance(choices, list) and 0 < len(choices) <= 32 and all(plain(choice, 100) for choice in choices),
             "A choice parameter lists up to 32 choices.", where)
    else:
        need("choices" not in item, "Only a choice parameter has choices.", where)
    if kind == "number":
        for key in ("min", "max"):
            need(key not in item or type(item[key]) is int, f"{key} is a whole number.", where)
    else:
        need("min" not in item and "max" not in item, "Only a number parameter has min and max.", where)
    if kind == "secret":
        need("length" not in item or (type(item["length"]) is int and 16 <= item["length"] <= 64),
             "A secret's length is 16 to 64.", where)
        need("default" not in item, "A secret has no default: it's made when left empty.", where)
    else:
        need("length" not in item, "Only a secret has a length.", where)
    if item.get("default") not in (None, ""):  # An empty default means it's asked for.
        try:
            value(item, item["default"])
        except CatalogError as error:
            raise CatalogError(f"{item['name']}'s default: {error}", where) from None


def check_template(template):
    """A template as imported, checked. Raises CatalogError."""
    need(isinstance(template, dict), "A template is a JSON object.")
    need(set(template) <= TEMPLATE_KEYS and {"id", "name", "version", "compose"} <= set(template),
         f"A template has an id, name, version and compose, and only: {', '.join(sorted(TEMPLATE_KEYS))}.")
    need(template.get("format", FORMAT) == FORMAT, f"KVM Edge reads templates in the {FORMAT} format.", "format")
    need(isinstance(template["id"], str) and TEMPLATE_ID.fullmatch(template["id"]),
         "A template's id is lowercase letters, digits and hyphens.", "id")
    need(isinstance(template["name"], str) and 0 < len(template["name"]) <= 80, "Give the template a name.", "name")
    need(type(template["version"]) is int and 1 <= template["version"] <= 1_000_000,
         "A template's version is a whole number, 1 or more.", "version")
    for key, limit in (("description", 1000), ("notes", 1000)):
        need(key not in template or (isinstance(template[key], str) and len(template[key]) <= limit),
             f"{key} is text, up to {limit} characters.", key)
    compose = template["compose"]
    need(isinstance(compose, str) and 0 < len(compose.encode()) <= MAX_COMPOSE and "services:" in compose,
         "compose is a Compose file, up to 64 KiB.", "compose")
    parameters = template.get("parameters", [])
    need(isinstance(parameters, list) and len(parameters) <= MAX_PARAMETERS, f"Up to {MAX_PARAMETERS} parameters.",
         "parameters")
    for index, item in enumerate(parameters):
        check_parameter(item, index)
    names = [item["name"] for item in parameters]
    need(len(set(names)) == len(names), "Each parameter's name once.", "parameters")
    used = {match.group(1) or match.group(2) for match in VARIABLE.finditer(compose)}
    unknown = sorted(used - set(names))
    need(not unknown, f"The compose file uses {', '.join('$' + name for name in unknown)}, which "
                      f"{'isn' if len(unknown) == 1 else 'aren'}'t parameters. Add them, or write $$ for a literal $.",
         "compose")
    website = template.get("website")
    if website is not None:
        kinds = {item["name"]: item["type"] for item in parameters}
        need(isinstance(website, dict) and set(website) == {"port", "hostname", "service"},
             "website names the port parameter, the hostname parameter and the service.", "website")
        need(kinds.get(website["port"]) == "port", "website's port is a port parameter.", "website")
        need(kinds.get(website["hostname"]) == "hostname", "website's hostname is a hostname parameter.", "website")
        need(isinstance(website["service"], str) and 0 < len(website["service"]) <= 63, "Name the website's service.",
             "website")
    return {key: deepcopy(template[key]) for key in TEMPLATE_KEYS - {"format"} if key in template}


def value(parameter, given):
    """A parameter's value from what was entered, checked, as text for the .env. A secret left empty is made."""
    kind, name = parameter["type"], parameter["name"]
    required = parameter.get("required", kind not in ("hostname",))
    if given in (None, "") and kind != "secret":
        given = parameter.get("default", "")
    if kind == "secret":
        if given in (None, ""):
            return secrets.token_urlsafe(parameter.get("length", 32))[:parameter.get("length", 32)]
        need(plain(given) and len(given) >= 12, "Use 12 characters or more, on one line, without a quote ('), "
                                                "or leave it empty to have one made.", name)
        return given
    if kind in ("port", "number"):
        if isinstance(given, str) and given.strip().isdigit():
            given = int(given.strip())
        if kind == "port":
            need(type(given) is int and 1 <= given <= 65535, "Enter a port from 1 to 65535.", name)
            need(given not in (80, 443), "Caddy uses ports 80 and 443 on this host. Choose another.", name)
        else:
            need(type(given) is int, "Enter a whole number.", name)
            low, high = parameter.get("min"), parameter.get("max")
            need((low is None or given >= low) and (high is None or given <= high),
                 f"Enter a number from {low if low is not None else 'any'} to {high if high is not None else 'any'}.", name)
        return str(given)
    need(isinstance(given, str), "Enter text.", name)
    if kind == "hostname":
        if given == "":
            need(not required, "Enter a hostname, such as app.example.com.", name)
            return ""
        try:
            return check_hostname(given.strip().lower())
        except InvalidConfig as error:
            raise CatalogError(str(error), name) from None
    if kind == "choice":
        need(given in parameter["choices"], f"Choose one of: {', '.join(parameter['choices'])}.", name)
        return given
    need(plain(given), "Enter one line, up to 256 characters, without a quote (').", name)
    need(given or not required, "Fill this in.", name)
    return given


def render(template, values):
    """{"compose", "env", "website", "generated", "notes"} for deploying a template with these values.
    website is {"hostname", "port", "service"} when the template has one and a hostname was given."""
    need(isinstance(values, dict) and all(isinstance(key, str) for key in values), "Send the parameters' values.")
    known = {item["name"] for item in template.get("parameters", [])}
    need(not set(values) - known, f"{template['name']} takes: {', '.join(sorted(known)) or 'nothing'}.")
    lines, found, generated = [f"# Made from KVM Edge's app catalog: {template['name']}, version {template['version']}."], {}, []
    for parameter in template.get("parameters", []):
        entered = values.get(parameter["name"])
        found[parameter["name"]] = value(parameter, entered)
        if parameter["type"] == "secret" and entered in (None, ""):
            generated.append(parameter["name"])
        lines.append(f"{parameter['name']}='{found[parameter['name']]}'")
    website = None
    spec = template.get("website")
    if spec and found.get(spec["hostname"]):
        website = {"hostname": found[spec["hostname"]], "port": int(found[spec["port"]]), "service": spec["service"]}
    compose = HEADER.format(id=template["id"], version=template["version"]) + template["compose"]
    return {"compose": compose, "env": "\n".join(lines) + "\n", "website": website, "generated": generated,
            "notes": [template["notes"]] if template.get("notes") else []}


def made_from(compose):
    """(template id, version) from a compose file the catalog made, or None."""
    found = re.match(r"# kvm-edge-catalog: ([a-z0-9-]{1,63}) ([0-9]{1,7})\n", compose or "")
    return (found.group(1), int(found.group(2))) if found else None


def summary(template, builtin):
    return {**deepcopy(template), "builtin": builtin}


class Catalog:
    """The built-in templates, and those imported, kept in catalog.json (0600)."""

    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def imported(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            return []
        found = []
        for item in data.get("templates", []) if isinstance(data, dict) else []:
            try:
                found.append(check_template(item))
            except CatalogError:
                continue  # Hand-edited into something else: left out, not lost.
        return found

    def list(self):
        builtin = {item["id"] for item in BUILTIN}
        return [summary(item, True) for item in BUILTIN] + [summary(item, False) for item in self.imported()
                                                            if item["id"] not in builtin]

    def get(self, template_id):
        for item in self.list():
            if item["id"] == template_id:
                return item
        raise CatalogError("There's no such template in the catalog.", "id")

    def save(self, templates):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".catalog-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                json.dump({"templates": templates}, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def add(self, template):
        """Import a template, or a new version of one imported before. Returns (template, replaced version)."""
        checked = check_template(template)
        need(checked["id"] not in {item["id"] for item in BUILTIN},
             f"{checked['id']} is one of the built-in templates. Give yours another id.", "id")
        with self.lock:
            current = self.imported()
            old = next((item for item in current if item["id"] == checked["id"]), None)
            need(old is not None or len(current) < MAX_TEMPLATES, f"The catalog holds up to {MAX_TEMPLATES} imported templates.")
            self.save([item for item in current if item["id"] != checked["id"]] + [checked])
        return checked, (old["version"] if old else None)

    def remove(self, template_id):
        with self.lock:
            current = self.imported()
            need(any(item["id"] == template_id for item in current), "Only imported templates can be removed.", "id")
            self.save([item for item in current if item["id"] != template_id])

    def export(self, template_id):
        template = self.get(template_id)
        return {"format": FORMAT, **{key: template[key] for key in TEMPLATE_KEYS - {"format"} if key in template}}
