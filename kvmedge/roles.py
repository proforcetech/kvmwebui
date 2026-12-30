"""What each role may do (19c).

- owner: everything, and managing the accounts.
- admin: everything else.
- operator: everything a viewer sees, plus starting, stopping and restarting VMs, containers and stacks,
  VMs' consoles, and snapshots taken (not reverted or deleted).
- backup: everything a viewer sees, plus taking, checking and cancelling backups. Restores, which replace
  or make VMs and stacks, stay with admins.
- viewer: reads what the pages show, without secrets: no environment values, compose files, exports, the
  audit log, tokens, logs, or consoles.

Roles that aren't admins never reach what runs arbitrary code as root on the host: compose files, VM
definitions and devices, image builds, container shells, privileged containers, host network changes.
Checked by the server for every request, by route: a route that isn't listed is for admins, so a new
route is an admin's until it's put here. tests.test_roles checks every route named here exists.

Routes are named as the audit log names them: a path, "vm:<ending>" for /api/vms/<uuid>/<ending>,
"restore" for /api/revisions/<n>/restore and "shell" for a container's shell. GETs are prefixed "GET ".
"""

ROLES = ("owner", "admin", "operator", "backup", "viewer")
LABELS = {"owner": "Owner", "admin": "Admin", "operator": "Operator", "backup": "Backup operator", "viewer": "Viewer"}
ADMINS = ("owner", "admin")

# Every signed-in account, whatever its role: its own sign-in and account.
OWN = {"/api/session", "/api/session/verify", "/api/session/end", "/api/account/password", "/api/account/totp/start",
       "/api/account/totp/finish", "/api/account/recovery", "/api/account/delete", "GET /api/session"}
# Owners only: the other accounts.
OWNERS = {"/api/users/invite", "/api/users/withdraw", "/api/users/role", "/api/users/remove", "GET /api/users"}

# What a viewer reads. GETs that aren't here are for admins.
VIEW = {
    "GET /api/status", "GET /api/config", "GET /api/revisions", "GET /api/host", "GET /api/system", "GET /api/capabilities",
    "GET /api/health", "GET /api/hardware", "GET /api/hardware/health", "GET /api/topology", "GET /api/host/network",
    "GET /api/metrics", "GET /api/metrics/series", "GET /api/openapi.json", "GET /api/dns", "GET /api/dns/public",
    "GET /api/router", "GET /api/firewall", "GET /api/vms", "GET /api/vms/start-order", "GET /api/vms/{uuid}/disks",
    "GET /api/vms/{uuid}/definition", "GET /api/vms/{uuid}/guest", "GET /api/vms/{uuid}/snapshots", "GET /api/storage",
    "GET /api/backups", "GET /api/docker", "GET /api/docker/stats", "GET /api/catalog", "GET /api/schedules",
    "GET /api/tasks", "GET /api/alerts", "GET /api/deploy", "GET /api/own-copies", "GET /api/storage/sources",
    # POSTs that only read, and say nothing secret.
    "/api/validate", "/api/preview", "/api/docker/processes", "/api/docker/inspect",
    "/api/docker/volume-usage", "/api/docker/image-detail", "/api/docker/build-info", "/api/docker/registries",
    "/api/docker/stack-inspect", "/api/backups/list", "/api/backups/info",
}

OPERATE = {
    "vm:power", "vm:console", "vm:boot-once", "vm:snapshot-create", "/api/vms/power-many", "GET /api/vms/{uuid}/console",
    "/api/docker/logs", "/api/tasks/cancel",
}
# Routes an operator may use with only these actions.
OPERATE_ACTIONS = {"/api/docker/container": {"start", "stop", "restart", "pause", "unpause", "kill"},
                   "/api/docker/stack-action": {"up", "stop", "restart"},
                   "/api/docker/stack-service": {"start", "stop", "restart"}}

BACK_UP = {"/api/backups/run", "/api/backups/run-stacks", "/api/backups/run-volumes", "/api/backups/verify",
           "/api/backups/cancel", "/api/tasks/cancel"}

EVERY_ROUTE = OWN | OWNERS | VIEW | OPERATE | set(OPERATE_ACTIONS) | BACK_UP


def permitted(role, route, payload=None):
    """Whether an account with this role may make this request. route as above; payload the JSON body."""
    if role not in ROLES:
        return False
    if route in OWN or role == "owner":
        return True
    if route in OWNERS:
        return False
    if role == "admin":
        return True
    action = payload.get("action") if isinstance(payload, dict) else None
    action = action if isinstance(action, str) else None
    if route in VIEW:
        return True
    if role == "operator":
        return route in OPERATE or action in OPERATE_ACTIONS.get(route, ())
    if role == "backup":
        return route in BACK_UP
    return False


def can(role):
    """What the page needs to know to offer only what works: {"admin", "operate", "backUp", "users"}."""
    return {"admin": role in ADMINS, "operate": role in (*ADMINS, "operator"), "backUp": role in (*ADMINS, "backup"),
            "users": role == "owner"}


def refusal(role):
    return f"Your account is a{'n' if LABELS.get(role, 'x')[0] in 'AEIOU' else ''} {LABELS.get(role, role)}, which can't do that."
