"""The API's OpenAPI 3.1 description (Phase 19g), made from the web UI's own route tables.

app.py's tables say which paths exist, which fields each takes, and what the audit
log calls them; build() turns them into a description. So the description can't
drift from the code: tests check that every route is in it, and that the copy in
docs/openapi.json is what build() makes.
"""

import re

TITLE = "KVM Edge"
VERSION = "1"  # The description's own version: changes with what the API takes, not with releases.
JSON_TYPES = {str: "string", int: "integer", float: "number", bool: "boolean", list: "array", dict: "object"}
PARAMETER = re.compile(r"\{([a-z]+)\}")
PARAMETERS = {
    "uuid": {"type": "string", "format": "uuid", "description": "The VM's UUID."},
    "action": {"type": "string", "description": "What to do."},
    "revision": {"type": "integer", "minimum": 1, "description": "A saved revision's number."},
    "id": {"type": "string", "description": "The container's ID."},
}
ERROR = {"type": "object", "properties": {"error": {"type": "string"}, "field": {"type": ["string", "null"]}},
         "required": ["error"]}


def schema_for(types):
    """A JSON schema for a field from FIELD_TYPES' tuple of Python types."""
    kinds = []
    for kind in types:
        name = JSON_TYPES.get(kind)
        if name and name not in kinds:
            kinds.append(name)
    if "integer" in kinds and "number" in kinds:
        kinds.remove("integer")
    if not kinds:
        return {}
    return {"type": kinds[0] if len(kinds) == 1 else kinds}


def body_schema(fields, field_types, required=()):
    properties = {}
    for name, default in fields.items():
        schema = dict(schema_for(field_types.get(name, ())))
        if default is not None:
            schema["default"] = default
        properties[name] = schema
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


def parameters(path):
    return [{"name": name, "in": "path", "required": True, "schema": PARAMETERS.get(name, {"type": "string"})}
            for name in PARAMETER.findall(path)]


FAILURES = {
    "401": "Sign in first.",
    "403": "Not from the UI's own origin, a remote view-only session, or a refused address.",
    "409": "The agent refused it, or another session saved first.",
    "422": "A field is missing or wrong: `field` names it.",
    "503": "The agent isn't running.",
}


def responses():
    return {"200": {"description": "Done: the reply's JSON.", "content": {"application/json": {"schema": {"type": "object"}}}},
            **{code: {"$ref": f"#/components/responses/E{code}"} for code in FAILURES}}


def operation(summary, tag, body=None, path="", audited=None, previewed=False, content_type="application/json",
              description=""):
    notes = [description] if description else []
    if audited:
        notes.append(f"Recorded in the audit log as `{audited}`.")
    if previewed:
        notes.append("Ask `POST /api/preview` with this path and body first, and send its `confirm` with the request.")
    found = {"summary": summary, "tags": [tag], "responses": responses()}
    if notes:
        found["description"] = " ".join(notes)
    if path and parameters(path):
        found["parameters"] = parameters(path)
    if body is not None:
        found["requestBody"] = {"required": True, "content": {content_type: {"schema": body}}}
    return found


def tag_of(path):
    parts = path.split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "api" else "metrics"


def label(text):
    return text.replace("-", " ").replace("_", " ").replace(".", ": ").capitalize()


def build(tables):
    """The description. tables holds app.py's route tables, by the names used here."""
    field_types, audited, previewed = tables["FIELD_TYPES"], tables["AUDITED"], set(tables["PREVIEWED"])
    paths = {}

    def add(path, method, item):
        paths.setdefault(path, {})[method] = item

    def action_of(path):
        spec = audited.get(path)
        return spec["action"] if spec else None

    for path, (summary, tag) in tables["GET_ROUTES"].items():
        add(path, "get", operation(summary, tag, path=path))
    for path, (command, needs_revision) in tables["AGENT_ACTIONS"].items():
        body = body_schema({"revision": None}, field_types, ("revision",)) if needs_revision else body_schema({}, field_types)
        add(path, "post", operation(label(command), tag_of(path), body, path, action_of(path)))
    for name in ("STORAGE_ACTIONS", "BACKUP_ACTIONS", "DOCKER_ACTIONS", "HOST_ACTIONS"):
        for path, (command, defaults) in tables[name].items():
            add(path, "post", operation(label(command), tag_of(path), body_schema(defaults, field_types), path, action_of(path),
                                        command in previewed))
    for ending, (command, defaults) in tables["VM_ACTIONS"].items():
        path = f"/api/vms/{{uuid}}/{ending}"
        add(path, "post", operation(label(command), "vms", body_schema(defaults, field_types), path,
                                    f"vm.{ending}", command in previewed))
    for name in ("ACCOUNT_ACTIONS", "LOCAL_ACTIONS", "DNS_ACTIONS"):
        for path, method in tables[name].items():
            add(path, "post", operation(label(method), tag_of(path), {"type": "object"}, path, action_of(path),
                                        description=tables["DOCS"].get(method, "")))
    for path, (method, fields) in tables["ALERT_ACTIONS"].items():
        body = body_schema({field: None for field in fields}, field_types) if fields else {"type": "object"}
        add(path, "post", operation(label(method), "alerts", body, path, action_of(path)))
    for path, method in tables["ROUTER_ACTIONS"].items():
        add(path, "post", operation(label(method), "router", {"type": "object"}, path, action_of(path)))
    for path, (summary, tag, body, content_type) in tables["OTHER_POSTS"].items():
        # The restore route is audited under its last part.
        action = action_of(path) or audited.get(path.split("/")[-1], {}).get("action")
        add(path, "post", operation(summary, tag, body, path, action, content_type=content_type))
    add("/api/config", "put", operation(
        "Save the configuration as the next revision", "config",
        {"type": "object", "properties": {"revision": {"type": "integer"}, "config": {"type": "object"}},
         "required": ["revision", "config"], "additionalProperties": False}, audited=action_of("/api/config")))
    add("/metrics", "get", {
        "summary": "Metrics for Prometheus", "tags": ["metrics"], "security": [{"session": []}, {"metricsToken": []}],
        "description": "Prometheus' text format. A scraper sends the metrics token as a bearer token; it opens nothing else.",
        "responses": {"200": {"description": "The metrics.", "content": {"text/plain": {"schema": {"type": "string"}}}},
                      "401": {"$ref": "#/components/responses/E401"}}})
    return {
        "openapi": "3.1.0",
        "info": {"title": TITLE, "version": VERSION, "description": (
            "The web UI's API, as its own pages use it. It listens on 127.0.0.1: reach it through an SSH tunnel, or through "
            "remote access. With a sign-in account, sign in with `POST /api/session` (and `/api/session/verify` for the "
            "two-factor code) and send the `kvmedge_session` cookie back. Without an account, only local requests are "
            "answered. Writes (POST and PUT) must carry an `Origin` header naming the address used, such as "
            "`http://127.0.0.1:8080`, and a JSON body unless said otherwise. Field values are checked again by the "
            "agent, which may refuse with 409.")},
        "servers": [{"url": "http://127.0.0.1:8080", "description": "Through the SSH tunnel."}],
        "components": {
            "schemas": {"Error": ERROR},
            "responses": {f"E{code}": {"description": text, "content": {"application/json": {"schema": {
                "$ref": "#/components/schemas/Error"}}}} for code, text in FAILURES.items()},
            "securitySchemes": {
            "session": {"type": "apiKey", "in": "cookie", "name": "kvmedge_session"},
            "metricsToken": {"type": "http", "scheme": "bearer", "description": "Only for GET /metrics."}}},
        "security": [{"session": []}],
        "paths": dict(sorted(paths.items())),
    }
