#!/usr/bin/env python3
"""KVM Edge web UI. The web process never needs root or libvirt write access.

It only listens on localhost. People reach it through an SSH tunnel, or, when
remote access is turned on, through Caddy, which proxies a hostname or LAN
address to it. Remote requests are only answered once a sign-in account exists,
and once one does, every request needs a signed-in session.
"""

import argparse
import csv
import io
import os
from copy import deepcopy
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile

from kvmedge import (agent as agent_protocol, audit as auditing, catalog, checks, configfile, discovery, dns, firewall, health,
                     qr, snapshots, storage, vms, websocket)
from kvmedge import alerting, hostinfo, metrics, roles, topology
from kvmedge.audit import Audit, AuditError
from kvmedge.previews import PREVIEWED
from kvmedge.reviews import SECONDS as REVIEW_SECONDS, Reviews
from kvmedge.tickets import Busy, Tickets
from kvmedge.apitokens import ApiTokens
from kvmedge.oidc import Oidc, OidcError
from kvmedge.auth import Accounts, AuthError, Sessions, Throttle, new_secret, totp_uri
from kvmedge.model import (BCRYPT_HASH, InvalidConfig, TOP_LEVEL, access_url, allowed, changes, fields, new_site_passwords,
                           take_site_passwords, upgrade, validate, website_names)
from kvmedge.origincerts import from_cloudflare, old_caddy_message, wanted as origin_wanted
from kvmedge.publicdns import OriginIssuer, ProviderError, PublicDns, Stale
from kvmedge.catalog import Catalog, CatalogError
from kvmedge.configfile import ConfigFileError
from kvmedge.exporter import CONTENT_TYPE as METRICS_TYPE, MetricsToken, render as metrics_text
from kvmedge import openapi
from kvmedge.schedules import Schedules, ScheduleError
from kvmedge.renderers import artifacts, render
from kvmedge.store import StaleRevision, Store, UnknownRevision
from kvmedge.watch import Watcher


ROOT = Path(__file__).resolve().parent
MAX_BODY = 512 * 1024
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
# The SSH tunnel's address: a loopback name, on whatever local port the tunnel chose (ssh -L 9090:127.0.0.1:8080
# arrives as 127.0.0.1:9090). Only the name guards against DNS rebinding; another site's page is still refused,
# as its Origin won't match the Host it sends.
LOOPBACK_HOST = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?", re.IGNORECASE)
STATIC_FILE = re.compile(r"/([a-z0-9-]+\.(?:js|css))")
# noVNC, vendored: only the modules shipped in static/vendor/novnc, by their exact paths.
VENDOR = ROOT / "static" / "vendor" / "novnc"
VENDOR_FILES = {f"/vendor/novnc/{path.relative_to(VENDOR).as_posix()}": path
                for path in sorted(VENDOR.rglob("*.js"))} if VENDOR.is_dir() else {}
RESTORE = re.compile(r"/api/revisions/([1-9][0-9]{0,8})/restore")
SHELL_PATH = re.compile(r"/api/docker/containers/([0-9a-f]{12,64})/shell")
VM_PATH = re.compile(r"/api/vms/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/([a-z-]+)")
ARTIFACT_PATH = re.compile(r"/api/artifacts/[^/]+")


def get_route(path):
    """A GET path as GET_ROUTES and the role table name it: /api/vms/<uuid>/disks is /api/vms/{uuid}/disks."""
    if VM_PATH.fullmatch(path):
        return f"/api/vms/{{uuid}}/{VM_PATH.fullmatch(path).group(2)}"
    if SHELL_PATH.fullmatch(path):
        return "/api/docker/containers/{id}/shell"
    if ARTIFACT_PATH.fullmatch(path):
        return "/api/artifacts/{name}"
    return path
VM_ACTIONS = {  # path ending -> (agent command, the request's fields with their defaults)
    "power": ("vm-power", {"action": None}),
    "guest": ("vm-guest", {"action": None}),
    "disk-move": ("vm-disk-move", {"target": None, "pool": None, "name": None, "format": "qcow2", "removeOld": False}),
    "clone": ("vm-clone", {"name": None}),
    "settings": ("vm-settings", {"name": None, "vcpus": None, "memoryMiB": None, "autostart": None}),
    "delete": ("vm-delete", {"disks": []}),
    "disk-add": ("vm-disk-add", {"pool": None, "name": None, "sizeGiB": None}),
    "disk-resize": ("vm-disk-resize", {"target": None, "sizeGiB": None}),
    "disk-detach": ("vm-disk-detach", {"target": None}),
    "disk-settings": ("vm-disk-settings", {"target": None, "bus": None, "cache": "default", "io": "default",
                                           "discard": "default", "readonly": False, "serial": None, "iops": None,
                                           "bytesPerSec": None}),
    "cdrom": ("vm-cdrom", {"target": None, "pool": None, "name": None}),
    "cdrom-remove": ("vm-cdrom-remove", {"target": None}),
    "boot": ("vm-boot", {"order": None}),
    "device": ("vm-device", {"kind": None, "action": None, "settings": {}}),
    "host-disk": ("vm-host-disk", {"device": None, "readOnly": False}),
    "host-usb": ("vm-host-usb", {"device": None, "byPort": False}),
    "hostdev": ("vm-hostdev", {"action": None, "key": None}),
    "host-pci": ("vm-host-pci", {"device": None}),
    "nic-add": ("vm-nic-add", {"network": None}),
    "nic-remove": ("vm-nic-remove", {"mac": None}),
    "nic-move": ("vm-nic-move", {"mac": None, "network": None}),
    "clipboard": ("vm-clipboard", {"enabled": None}),
    "boot-once": ("vm-boot-once", {"key": None}),
    "firmware": ("vm-firmware", {"firmware": None, "secureBoot": False, "machine": "keep"}),
    "cpu": ("vm-cpu", {"mode": None, "model": None, "topology": None, "maxVcpus": None, "cpuset": "", "pin": False}),
    "memory": ("vm-memory", {"maxMemoryMiB": None, "balloon": True, "freePageReporting": False}),
    "nic-settings": ("vm-nic-settings", {"mac": None, "model": None, "link": "up", "newMac": None, "inboundMbps": None,
                                         "outboundMbps": None, "mtu": None}),
    "snapshot-create": ("vm-snapshot-create", {"name": None, "description": "", "memory": None, "quiesce": None}),
    "snapshot-revert": ("vm-snapshot-revert", {"name": None}),
    "snapshot-delete": ("vm-snapshot-delete", {"name": None}),
}
STORAGE_ACTIONS = {
    "/api/storage/pools": ("pool-create", {"name": None, "kind": "standard", "path": "", "host": "", "export": "",
                                           "group": "", "username": "", "password": "", "domain": ""}),
    "/api/storage/pools/start": ("pool-start", {"name": None}),
    "/api/storage/pools/stop": ("pool-stop", {"name": None}),
    "/api/storage/pools/refresh": ("pool-refresh", {"name": None}),
    "/api/storage/pools/remove": ("pool-remove", {"name": None}),
    "/api/storage/volumes": ("volume-create", {"pool": None, "name": None, "sizeGiB": None, "format": "qcow2"}),
    "/api/storage/volumes/delete": ("volume-delete", {"pool": None, "name": None}),
    "/api/storage/volumes/copy": ("volume-copy", {"pool": None, "name": None, "toPool": None, "toName": None, "format": "qcow2"}),
    "/api/storage/download": ("storage-download", {"pool": None, "url": None, "name": None, "sha256": None}),
    "/api/storage/jobs/cancel": ("storage-cancel", {"job": None}),
    "/api/storage/cloud-image": ("storage-cloud-image", {"image": None}),
    "/api/storage/checksum": ("volume-checksum", {"pool": None, "name": None}),
}
# Backups: the agent keeps their settings and secrets; the UI only passes requests on.
BACKUP_ACTIONS = {
    "/api/backups/passphrase": ("backup-passphrase", {"passphrase": None, "current": ""}),
    "/api/backups/settings": ("backup-settings", {"workDir": ""}),
    "/api/backups/alerts": ("backup-alerts", {"alerts": None}),
    "/api/backups/alerts/test": ("backup-alerts-test", {}),
    "/api/backups/destinations": ("backup-destination-save", {"destination": None}),
    "/api/backups/destinations/remove": ("backup-destination-remove", {"id": None}),
    "/api/backups/destinations/test": ("backup-destination-test", {"id": None}),
    "/api/backups/host-keys": ("backup-host-keys", {"host": None, "port": 22}),
    "/api/backups/schedules": ("backup-schedule-save", {"schedule": None}),
    "/api/backups/schedules/remove": ("backup-schedule-remove", {"id": None}),
    "/api/backups/run": ("backup-run", {"uuids": None, "destination": None}),
    "/api/backups/run-stacks": ("backup-run-stacks", {"stacks": None, "destination": None}),
    "/api/backups/run-volumes": ("backup-run-volumes", {"volumeNames": None, "destination": None}),
    "/api/backups/verify": ("backup-verify", {"destination": None, "name": None, "passphrase": ""}),
    "/api/backups/replace-stack-preview": ("backup-replace-stack-preview", {"destination": None, "name": None, "passphrase": ""}),
    "/api/backups/replace-stack": ("backup-replace-stack", {"destination": None, "name": None, "passphrase": "", "confirm": "",
                                                            "public": [], "start": False}),
    "/api/backups/rehearse-stack": ("backup-rehearse-stack", {"destination": None, "name": None, "passphrase": ""}),
    "/api/backups/restore-stack-preview": ("backup-restore-stack-preview", {"destination": None, "name": None,
                                                                            "newName": None, "passphrase": "", "ports": {}}),
    "/api/backups/restore-stack": ("backup-restore-stack", {"destination": None, "name": None, "newName": None,
                                                            "passphrase": "", "ports": {}, "public": [], "start": False}),
    "/api/backups/restore-volume": ("backup-restore-volume", {"destination": None, "name": None, "volume": None,
                                                              "newName": None, "passphrase": ""}),
    "/api/backups/cancel": ("backup-cancel", {"job": None}),
    "/api/backups/list": ("backup-list", {"destination": None}),
    "/api/backups/info": ("backup-info", {"destination": None, "name": None}),
    "/api/backups/delete": ("backup-delete", {"destination": None, "name": None}),
    "/api/backups/restore": ("backup-restore", {"destination": None, "name": None, "vmName": "", "pool": None,
                                                "passphrase": "", "replace": False}),
}
DOCKER_ACTIONS = {
    "/api/docker/container": ("docker-container", {"id": None, "action": None}),
    "/api/docker/logs": ("docker-logs", {"id": None, "tail": 200, "stream": "both"}),
    "/api/docker/processes": ("docker-processes", {"id": None}),
    "/api/docker/inspect": ("docker-inspect", {"id": None}),
    "/api/docker/inspect-reveal": ("docker-inspect-reveal", {"id": None}),
    "/api/docker/container-create": ("docker-container-create", {"spec": None, "public": []}),
    "/api/docker/container-spec": ("docker-container-spec", {"id": None}),
    "/api/docker/container-rename": ("docker-container-rename", {"id": None, "name": None}),
    "/api/docker/container-recreate": ("docker-container-recreate", {"id": None, "spec": None, "public": [], "pull": False,
                                                                      "stopTimeout": 10}),
    "/api/docker/container-rollback": ("docker-container-rollback", {"id": None, "stopTimeout": 10}),
    "/api/docker/network-create": ("docker-network-create", {"name": None, "internal": False, "subnet": "", "gateway": ""}),
    "/api/docker/network-remove": ("docker-network-remove", {"name": None}),
    "/api/docker/network-connect": ("docker-network-connect", {"network": None, "container": None, "aliases": [],
                                                                "address": ""}),
    "/api/docker/network-disconnect": ("docker-network-disconnect", {"network": None, "container": None}),
    "/api/docker/volume-create": ("docker-volume-create", {"name": None}),
    "/api/docker/volume-remove": ("docker-volume-remove", {"name": None}),
    "/api/docker/volume-usage": ("docker-volume-usage", {}),
    "/api/docker/pull": ("docker-pull", {"reference": None}),
    "/api/docker/image-remove": ("docker-image-remove", {"image": None}),
    "/api/docker/image-detail": ("docker-image-detail", {"image": None}),
    "/api/docker/image-tag": ("docker-image-tag", {"image": None, "reference": None}),
    "/api/docker/image-updates": ("docker-image-updates", {}),
    "/api/docker/build-cache": ("docker-build-cache", {}),
    "/api/docker/build": ("docker-build", {"source": None, "stack": None, "upload": None, "folder": "", "dockerfile": "",
                                           "tag": None, "args": {}, "platforms": [], "pull": False, "noCache": False,
                                           "push": False, "memoryMb": None, "cpus": None, "minutes": None}),
    "/api/docker/build-info": ("docker-build-info", {}),
    "/api/docker/builder-create": ("docker-builder-create", {}),
    "/api/docker/push": ("docker-push", {"reference": None}),
    "/api/docker/registries": ("docker-registries", {}),
    "/api/docker/registry-login": ("docker-registry-login", {"server": None, "username": None, "password": None}),
    "/api/docker/registry-test": ("docker-registry-test", {"server": None}),
    "/api/docker/registry-logout": ("docker-registry-logout", {"server": None}),
    "/api/docker/registry-tags": ("docker-registry-tags", {"server": None, "repository": None}),
    "/api/docker/prune": ("docker-prune", {"what": None}),
    "/api/docker/shell-resize": ("docker-shell-resize", {"exec": None, "cols": None, "rows": None}),
    "/api/docker/stack": ("docker-stack-get", {"name": None}),
    "/api/docker/stack-save": ("docker-stack-save", {"name": None, "compose": None, "env": "", "create": False,
                                                      "public": [], "override": "", "profiles": None}),
    "/api/docker/stack-inspect": ("docker-stack-inspect", {"name": None}),
    "/api/docker/stack-history": ("docker-stack-history", {"name": None}),
    "/api/docker/stack-adopt-plan": ("docker-stack-adopt-plan", {"name": None}),
    "/api/docker/stack-git-review": ("docker-stack-git-review", {"name": None, "url": None, "ref": None, "path": "",
                                                                 "username": "", "token": "", "create": False}),
    "/api/docker/stack-git-deploy": ("docker-stack-git-deploy", {"name": None, "url": None, "ref": None, "path": "",
                                                                 "username": "", "token": "", "commit": None,
                                                                 "create": False, "public": [], "start": False}),
    "/api/docker/stack-git-check": ("docker-stack-git-check", {"name": None}),
    "/api/docker/stack-git-unlink": ("docker-stack-git-unlink", {"name": None}),
    "/api/docker/stack-adopt": ("docker-stack-adopt", {"name": None, "digest": None, "public": []}),
    "/api/docker/stack-diff": ("docker-stack-diff", {"name": None, "older": None, "newer": None}),
    "/api/docker/stack-rollback": ("docker-stack-rollback", {"name": None, "revision": None, "public": [], "deploy": False}),
    "/api/docker/stack-check": ("docker-stack-check", {"name": None, "compose": None, "env": "", "override": "",
                                                        "profiles": [], "create": False}),
    "/api/docker/stack-action": ("docker-stack-action", {"name": None, "action": None}),
    "/api/docker/stack-service": ("docker-stack-service", {"name": None, "service": None, "action": None, "count": None}),
    "/api/docker/stack-backup-settings": ("docker-stack-backup-settings", {"name": None, "binds": [], "images": False,
                                                                           "stop": False, "dumps": []}),
    "/api/docker/stack-remove": ("docker-stack-remove", {"name": None, "volumes": False, "files": False}),
    "/api/docker/stack-restore": ("docker-stack-restore", {"id": None}),
    "/api/docker/stack-delete-kept": ("docker-stack-delete-kept", {"id": None}),
}
VM_CREATE = ("vm-create", {"name": None, "vcpus": None, "memoryMiB": None, "firmware": "bios", "disk": None,
                           "install": None, "network": None, "mac": None, "autostart": False, "start": True})
MAX_UPLOAD = 64 * 1024 ** 3
MAX_BUILD_CONTEXT = 1024 ** 3
UPLOAD_CHUNK = 1024 * 1024
# The host itself: restarting or shutting it down, reviewed first.
HOST_ACTIONS = {"/api/host/power": ("host-power", {"action": None, "hostname": ""}),
                "/api/host/network/preview": ("host-network-preview", {"spec": None}),
                "/api/hardware/pci-reattach": ("host-pci-reattach", {"device": None}),
                "/api/host/network/apply": ("host-network-apply", {"spec": None, "confirmSeconds": 120}),
                "/api/host/network/confirm": ("host-network-confirm", {}),
                "/api/host/network/rollback": ("host-network-rollback", {}),
                "/api/vms/power-many": ("vm-power-many", {"uuids": None, "action": None}),
                "/api/vms/start-order": ("vm-start-order-set", {"items": None})}
AGENT_ACTIONS = {  # path -> (agent command, takes a revision)
    "/api/apply": ("apply", True),
    "/api/confirm": ("confirm", True),
    "/api/rollback": ("rollback", False),
}
# Reachable without a signed-in session; each handler checks what it allows.
OPEN_PATHS = {"/api/session", "/api/session/verify", "/api/session/end", "/api/account/begin", "/api/account",
              "/api/invite/check", "/api/invite/begin", "/api/invite/accept", "/api/oidc/start", "/api/oidc/callback"}
OIDC_COOKIE = "kvmedge_oidc"
COOKIE = "kvmedge_session"
REPLIED = object()  # json_body already sent an error response.
ACTING = threading.local()  # Who the request this thread answers is from, for the agent: {"actor", "request"}.


def audited(action, kind=None, id=None, name=None, keep=(), reply=()):
    """How the audit log records one kind of request: its action; the resource's type, and the
    request fields that hold its ID and name (a tuple of fields is joined with /); the request
    fields kept, by name or dotted path; and the reply fields kept."""
    return {"action": action, "kind": kind, "id": id, "name": name, "keep": keep, "reply": reply}


# What the audit log records of each request that changes something. None: a request that only
# reads or checks, which isn't recorded. Every POST path is listed, so a new one isn't missed.
# Fields that hold secrets (passwords, passphrases, tokens, keys, alerts, Compose files and
# environments, the configuration with its site passwords) are never kept.
AUDITED = {
    "/api/config": audited("config.save", "config", reply=("revision",)),
    "/api/validate": None,
    "/api/apply": audited("config.apply", "config", "revision"),
    "/api/confirm": audited("config.confirm", "config", "revision"),
    "/api/rollback": audited("config.rollback", "config"),
    "/api/session": audited("session.sign-in"),
    "/api/session/verify": audited("session.second-factor", reply=("usedRecovery",)),
    "/api/session/end": audited("session.sign-out"),
    "/api/account/begin": None,
    "/api/account": audited("account.create", reply=("username",)),
    "/api/account/password": audited("account.password"),
    "/api/account/totp/start": audited("account.authenticator-start"),
    "/api/account/totp/finish": audited("account.authenticator"),
    "/api/account/recovery": audited("account.recovery-codes"),
    "/api/account/delete": audited("account.delete"),
    "/api/users/invite": audited("user.invite", "user", "username", keep=("role",)),
    "/api/users/withdraw": audited("user.withdraw", "invitation", "id"),
    "/api/users/role": audited("user.role", "user", "username", keep=("role",)),
    "/api/users/remove": audited("user.remove", "user", "username"),
    "/api/tokens": audited("token.create", "token", name="name", keep=("role", "scope", "days"), reply=("created",)),
    "/api/tokens/rotate": audited("token.rotate", "token", "id", keep=("graceMinutes",)),
    "/api/tokens/revoke": audited("token.revoke", "token", "id"),
    "/api/oidc": audited("oidc.save", keep=("issuer", "clientId", "label")),
    "/api/oidc/remove": audited("oidc.remove"),
    "/api/oidc/start": None,  # What it starts is recorded when the provider sends the browser back.
    "/api/oidc/callback": audited("session.provider"),
    "/api/account/oidc/unlink": audited("account.provider-unlink"),
    "/api/users/oidc-unlink": audited("user.provider-unlink", "user", "username"),
    "/api/invite/check": None,
    "/api/invite/begin": None,
    "/api/invite/accept": audited("user.accept-invite", reply=("username",)),
    "/api/dns/provider": audited("dns.connect"),
    # Rendering only reads: the stack it's for is saved, and recorded, by stack.save.
    "/api/catalog/render": None,
    "/api/catalog/import": audited("catalog.import", "template", "template.id", "template.name", ("template.version",)),
    "/api/catalog/remove": audited("catalog.remove", "template", "id", "id"),
    "/api/schedules": audited("schedules.save"),
    "/api/schedules/run": audited("schedule.run-now", "schedule", "id", "id", reply=("outcome",)),
    "/api/config/import/check": None,  # Only reads: what an import would change.
    "/api/metrics/token": audited("metrics.token", keep=("action",)),
    "/api/host/network/preview": None,  # Only reads: the file a change would write.
    "/api/hardware/pci-reattach": audited("host.pci-reattach", keep=("device",)),
    "/api/host/network/apply": audited("host.network-apply", keep=("confirmSeconds",)),
    "/api/host/network/confirm": audited("host.network-confirm"),
    "/api/host/network/rollback": audited("host.network-rollback"),
    "/api/config/import": audited("config.import", "config", keep=("file.host", "file.revision"), reply=("revision",)),
    "/api/dns/provider/disconnect": audited("dns.disconnect"),
    "/api/dns/provider/follow": audited("dns.follow", keep=("follow",)),
    "/api/dns/public": audited("dns.update", keep=("changes",)),
    "/api/dns/origin/renew": audited("certificate.renew", "hostname", "name", "name"),
    "/api/router/detect": audited("router.detect"),
    "/api/router/check": audited("router.check"),
    "/api/alerts/settings": audited("alerts.settings"),
    "/api/vms/power-many": audited("vm.power-many", keep=("uuids", "action")),
    "/api/vms/start-order": audited("vm.start-order", keep=("items",)),
    "/api/alerts/silence": audited("alerts.silence", keep=("key", "hours")),
    "/api/storage/pools": audited("pool.create", "pool", "name", "name", ("kind", "path", "host", "export", "group", "username")),
    "/api/storage/pools/start": audited("pool.start", "pool", "name", "name"),
    "/api/storage/pools/stop": audited("pool.stop", "pool", "name", "name"),
    "/api/storage/pools/refresh": audited("pool.refresh", "pool", "name", "name"),
    "/api/storage/pools/remove": audited("pool.remove", "pool", "name", "name"),
    "/api/storage/volumes": audited("volume.create", "volume", ("pool", "name"), "name", ("sizeGiB", "format")),
    "/api/storage/volumes/delete": audited("volume.delete", "volume", ("pool", "name"), "name"),
    "/api/storage/volumes/copy": audited("volume.copy", "volume", ("pool", "name"), "name", ("toPool", "toName", "format")),
    "/api/storage/download": audited("volume.download", "volume", ("pool", "name"), "name", ("url", "sha256")),
    "/api/storage/checksum": audited("volume.checksum", "volume", ("pool", "name"), "name"),
    "/api/storage/upload": audited("volume.upload", "volume", ("pool", "name"), "name", ("size",)),
    "/api/storage/jobs/cancel": audited("volume.cancel", "task", "job"),
    "/api/storage/cloud-image": audited("volume.cloud-image", "image", "image", "image"),
    "/api/backups/passphrase": audited("backup.passphrase"),
    "/api/backups/settings": audited("backup.settings", keep=("workDir",)),
    "/api/backups/alerts": audited("backup.alerts"),
    "/api/backups/alerts/test": audited("backup.alerts-test"),
    "/api/backups/destinations": audited("backup.destination-save", "destination", "destination.id", "destination.name",
                                         ("destination.kind", "destination.host"), ("id",)),
    "/api/backups/destinations/remove": audited("backup.destination-remove", "destination", "id"),
    "/api/backups/destinations/test": None,
    "/api/backups/host-keys": None,
    "/api/backups/schedules": audited("backup.schedule-save", "schedule", "schedule.id", "schedule.name",
                                      ("schedule.destination", "schedule.all", "schedule.vms", "schedule.frequency",
                                       "schedule.time", "schedule.keep")),
    "/api/backups/schedules/remove": audited("backup.schedule-remove", "schedule", "id"),
    "/api/backups/run": audited("backup.run", "destination", "destination", keep=("uuids",)),
    "/api/backups/run-stacks": audited("backup.run-stacks", "destination", "destination", keep=("stacks",)),
    "/api/backups/run-volumes": audited("backup.run-volumes", "destination", "destination", keep=("volumeNames",)),
    "/api/backups/verify": audited("backup.verify", "backup", "name", "name", ("destination",)),
    "/api/backups/replace-stack-preview": None,  # Reads the start of the backup; changes nothing.
    "/api/backups/replace-stack": audited("backup.replace-stack", "backup", "name", "name", ("destination", "public", "start")),
    "/api/backups/rehearse-stack": audited("backup.rehearse-stack", "backup", "name", "name", ("destination",)),
    # A preview reads the start of the backup and changes nothing.
    "/api/backups/restore-stack-preview": None,
    "/api/backups/restore-stack": audited("backup.restore-stack", "stack", "newName", "newName",
                                          ("name", "destination", "ports", "public", "start")),
    "/api/backups/restore-volume": audited("backup.restore-volume", "volume", "newName", "newName", ("name", "volume")),
    "/api/backups/cancel": audited("backup.cancel", "task", "job"),
    "/api/backups/list": None,
    "/api/backups/info": None,
    "/api/backups/delete": audited("backup.delete", "backup", "name", "name", ("destination",)),
    "/api/backups/restore": audited("backup.restore", "backup", "name", "name", ("destination", "vmName", "pool", "replace")),
    "/api/docker/container": audited("container.action", "container", "id", keep=("action",)),
    "/api/docker/logs": None,
    "/api/docker/processes": None,
    "/api/docker/inspect": None,
    "/api/docker/inspect-reveal": audited("container.reveal", "container", "id"),
    "/api/docker/container-create": audited("container.create", "container", "spec.name", "spec.name",
                                            ("spec.image", "spec.ports", "spec.mounts", "spec.network", "spec.restart",
                                             "spec.memoryMiB", "spec.cpus", "public"), reply=("id",)),
    "/api/docker/container-spec": audited("container.spec", "container", "id"),
    "/api/docker/container-rename": audited("container.rename", "container", "id", "name"),
    "/api/docker/container-recreate": audited("container.recreate", "container", "id", "spec.name",
                                              ("spec.image", "spec.ports", "spec.mounts", "spec.network", "spec.restart",
                                               "spec.memoryMiB", "spec.cpus", "public", "pull", "stopTimeout")),
    "/api/docker/container-rollback": audited("container.rollback", "container", "id", keep=("stopTimeout",)),
    "/api/docker/network-create": audited("network.create", "docker-network", "name", "name", ("internal", "subnet", "gateway")),
    "/api/docker/network-remove": audited("network.remove", "docker-network", "name", "name"),
    "/api/docker/network-connect": audited("network.connect", "docker-network", "network", "network",
                                           ("container", "aliases", "address")),
    "/api/docker/network-disconnect": audited("network.disconnect", "docker-network", "network", "network", ("container",)),
    "/api/docker/volume-create": audited("docker-volume.create", "docker-volume", "name", "name"),
    "/api/docker/volume-remove": audited("docker-volume.remove", "docker-volume", "name", "name"),
    "/api/docker/volume-usage": None,
    "/api/docker/pull": audited("image.pull", "image", "reference", "reference"),
    "/api/docker/image-remove": audited("image.remove", "image", "image", "image"),
    "/api/docker/image-detail": None,
    "/api/docker/image-tag": audited("image.tag", "image", "image", "image", ("reference",)),
    "/api/docker/image-updates": audited("image.check-updates"),
    "/api/docker/build-cache": None,
    # Build arguments aren't kept: they may hold private values.
    "/api/docker/build": audited("image.build", "image", "tag", "tag", ("source", "stack", "folder", "dockerfile",
                                                                        "platforms", "pull", "noCache", "push", "memoryMb",
                                                                        "cpus", "minutes")),
    "/api/docker/build-context": audited("image.build-context", keep=("size",)),
    "/api/docker/build-info": None,
    "/api/docker/builder-create": audited("docker.builder-create"),
    "/api/docker/push": audited("image.push", "image", "reference", "reference"),
    "/api/docker/registries": None,
    # The password or token is never kept.
    "/api/docker/registry-login": audited("registry.login", "registry", "server", "server", ("username",)),
    "/api/docker/registry-test": None,
    "/api/docker/registry-logout": audited("registry.logout", "registry", "server", "server"),
    "/api/docker/registry-tags": None,
    "/api/docker/prune": audited("docker.prune", keep=("what",)),
    "/api/docker/shell-resize": None,
    "/api/docker/stack": None,
    "/api/docker/stack-save": audited("stack.save", "stack", "name", "name", ("create", "public", "profiles")),
    "/api/docker/stack-inspect": None,
    "/api/docker/stack-history": None,
    "/api/docker/stack-adopt-plan": None,
    # A review fetches but changes nothing; the token is never kept in the log.
    "/api/docker/stack-git-review": None,
    "/api/docker/stack-git-deploy": audited("stack.git-deploy", "stack", "name", "name",
                                            ("url", "ref", "path", "commit", "create", "start", "public")),
    "/api/docker/stack-git-check": None,
    "/api/docker/stack-git-unlink": audited("stack.git-unlink", "stack", "name", "name"),
    "/api/docker/stack-adopt": audited("stack.adopt", "stack", "name", "name", ("public",)),
    "/api/docker/stack-diff": None,
    "/api/docker/stack-rollback": audited("stack.rollback", "stack", "name", "name", ("revision", "deploy", "public")),
    "/api/docker/stack-check": None,
    "/api/docker/stack-action": audited("stack.action", "stack", "name", "name", ("action",)),
    "/api/docker/stack-service": audited("stack.service", "stack", "name", "name", ("service", "action", "count")),
    "/api/docker/stack-backup-settings": audited("stack.backup-settings", "stack", "name", "name",
                                                 ("binds", "images", "stop", "dumps")),
    "/api/docker/stack-remove": audited("stack.remove", "stack", "name", "name", ("volumes", "files")),
    "/api/docker/stack-restore": audited("stack.restore", "stack", "id", "id"),
    "/api/docker/stack-delete-kept": audited("stack.delete-kept", "stack", "id", "id"),
    "/api/vms/create": audited("vm.create", "vm", "name", "name",
                               ("vcpus", "memoryMiB", "firmware", "network", "autostart", "start")),
    "/api/tasks/cancel": audited("task.cancel", "task", "id"),
    "/api/preview": None,
    "/api/host/power": audited("host.power", "host", None, "hostname", keep=("action",)),
    "restore": audited("config.restore", "config", reply=("revision",)),  # /api/revisions/<n>/restore
    "shell": audited("container.shell", "container", keep=("shell", "user", "workDir")),  # /api/docker/containers/<id>/shell
    "/api/bundle": audited("config.export", "config"),  # GET
    "/api/audit": audited("audit.export", keep=("format",) + auditing.FILTERS),  # GET, as a download
}
# Requests about one VM, by the path's ending: /api/vms/<uuid>/<ending>.
VM_AUDITED = {
    "power": ("action",), "guest": ("action",), "clone": ("name",),
    "disk-move": ("target", "pool", "name", "format", "removeOld"),
    "settings": ("name", "vcpus", "memoryMiB", "autostart"), "delete": ("disks",),
    "disk-add": ("pool", "name", "sizeGiB"), "disk-resize": ("target", "sizeGiB"), "disk-detach": ("target",),
    "disk-settings": ("target", "bus", "cache", "io", "discard", "readonly", "serial", "iops", "bytesPerSec"),
    "cdrom": ("target", "pool", "name"), "cdrom-remove": ("target",), "boot": ("order",),
    "nic-add": ("network",), "nic-remove": ("mac",), "nic-move": ("mac", "network"),
    "nic-settings": ("mac", "model", "link", "newMac", "inboundMbps", "outboundMbps", "mtu"), "clipboard": ("enabled",),
    "boot-once": ("key",), "firmware": ("firmware", "secureBoot", "machine"), "device": ("kind", "action", "settings"),
    "host-disk": ("device", "readOnly"), "host-usb": ("device", "byPort"), "hostdev": ("action", "key"),
    "host-pci": ("device",),
    "cpu": ("mode", "model", "topology", "maxVcpus", "cpuset", "pin"),
    "memory": ("maxMemoryMiB", "balloon", "freePageReporting"),
    "snapshot-create": ("name", "memory", "quiesce"), "snapshot-revert": ("name",), "snapshot-delete": ("name",),
    "console": ("kind",),
}
AUDIT_PAGE = 1000  # The most events one page of /api/audit holds.

# The JSON types each field of a request to the agent may have, as well as null; the agent checks
# the values. One table, since a field means the same everywhere, and every field must be in it.
TEXT, NUMBER, BOOL, LIST, OBJECT = (str,), (int,), (bool,), (list,), (dict,)
FIELD_TYPES = {
    "action": TEXT, "hostname": TEXT, "settings": OBJECT,
    "bus": TEXT, "cache": TEXT, "discard": TEXT, "io": TEXT, "serial": TEXT, "link": TEXT, "model": TEXT,
    "key": TEXT, "machine": TEXT,
    "newMac": TEXT, "compose": TEXT, "current": TEXT, "description": TEXT, "env": TEXT, "exec": TEXT, "export": TEXT,
    "firmware": TEXT, "format": TEXT, "host": TEXT, "id": TEXT, "image": TEXT, "job": TEXT, "kind": TEXT, "mac": TEXT,
    "name": TEXT, "network": TEXT, "passphrase": TEXT, "path": TEXT, "pool": TEXT, "reference": TEXT, "sha256": TEXT,
    "target": TEXT, "upload": TEXT, "url": TEXT, "vmName": TEXT, "what": TEXT, "workDir": TEXT,
    "stream": TEXT, "shell": TEXT, "user": TEXT, "server": TEXT, "username": TEXT, "password": TEXT, "repository": TEXT,
    "override": TEXT, "profiles": LIST, "older": NUMBER, "newer": NUMBER, "revision": NUMBER, "digest": TEXT,
    "role": TEXT, "invite": TEXT, "scope": OBJECT, "days": NUMBER, "graceMinutes": NUMBER, "issuer": TEXT, "clientId": TEXT,
    "clientSecret": TEXT, "label": TEXT, "purpose": TEXT,
    "ref": TEXT, "token": TEXT, "service": TEXT, "count": NUMBER, "volume": TEXT, "newName": TEXT, "confirm": TEXT,
    "commit": TEXT,
    "deploy": BOOL,
    "cols": NUMBER, "rows": NUMBER, "memoryMiB": NUMBER, "sizeGiB": NUMBER, "vcpus": NUMBER, "port": NUMBER, "tail": NUMBER,
    "iops": NUMBER, "bytesPerSec": NUMBER, "inboundMbps": NUMBER, "outboundMbps": NUMBER, "mtu": NUMBER, "stopTimeout": NUMBER,
    "autostart": BOOL, "create": BOOL, "enabled": BOOL, "readonly": BOOL, "secureBoot": BOOL, "files": BOOL, "replace": BOOL,
    "start": BOOL, "volumes": BOOL, "pull": BOOL, "internal": BOOL, "images": BOOL, "stop": BOOL, "memory": BOOL, "quiesce": BOOL,
    "subnet": TEXT, "gateway": TEXT, "container": TEXT, "address": TEXT, "aliases": LIST,
    "disks": LIST, "order": LIST, "public": LIST, "uuids": LIST, "stacks": LIST, "volumeNames": LIST, "binds": LIST,
    "dumps": LIST,
    "mode": TEXT, "cpuset": TEXT, "maxVcpus": NUMBER, "maxMemoryMiB": NUMBER, "pin": BOOL, "balloon": BOOL,
    "freePageReporting": BOOL, "topology": OBJECT,
    "source": TEXT, "stack": TEXT, "folder": TEXT, "dockerfile": TEXT, "tag": TEXT, "args": OBJECT, "platforms": LIST,
    "noCache": BOOL, "push": BOOL, "memoryMb": NUMBER, "cpus": NUMBER + (float,), "minutes": NUMBER,
    "items": LIST, "toPool": TEXT, "toName": TEXT, "removeOld": BOOL, "confirmSeconds": NUMBER,
    "group": TEXT, "domain": TEXT, "device": TEXT, "readOnly": BOOL, "byPort": BOOL,
    "alerts": OBJECT, "disk": OBJECT, "install": OBJECT, "schedule": OBJECT, "spec": OBJECT, "ports": OBJECT,
    "destination": TEXT + OBJECT,  # A destination's ID, or its settings when saving one.
}
KINDS = {str: "text", int: "a whole number", float: "a number", bool: "true or false", list: "a list", dict: "an object"}


def type_problem(payload):
    """(field, message) for the first field whose value has the wrong JSON type, or None."""
    for name, value in payload.items():
        allowed = FIELD_TYPES.get(name, ())
        if value is None or not allowed:
            continue
        # Exact types: JSON's true and false aren't numbers, though Python's bool is an int.
        if not any(type(value) is kind for kind in allowed):
            return name, f"{name} must be {' or '.join(KINDS[kind] for kind in allowed)}."
    return None


def field(payload, path):
    """payload's value at a dotted path, or None."""
    value = payload
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def audit_events(server, filters, before, limit):
    """The newest events from the UI's log and the agent's that match, and the cursor of the next page."""
    events = server.audit.search(filters, before, limit + 1)
    agent = {"available": True}
    try:
        events += server.agent.call("audit-list", filters=filters, before=before, limit=limit + 1)["events"]
    except AgentUnavailable as error:
        agent = {"available": False, "reason": str(error)}
    except AgentRefused as error:
        agent = {"available": False, "reason": f"The agent couldn't list its events: {error}"}
    events = auditing.newest(events, limit + 1)
    more = len(events) > limit
    events = events[:limit]
    return {"events": events, "next": auditing.cursor(events[-1]) if more else None, "agent": agent}


def spreadsheet_safe(value):
    """A cell a spreadsheet won't run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def audit_csv(events):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["at", "host", "actor", "actor name", "via", "address", "session", "action", "resource type",
                     "resource id", "resource name", "outcome", "status", "error", "request", "task", "details"])
    for event in events:
        who, where = event.get("actor") or {}, event.get("resource") or {}
        writer.writerow([spreadsheet_safe(value) for value in (
            event.get("at"), event.get("host"), who.get("kind"), who.get("name"), who.get("via"), who.get("address"),
            who.get("session"), event.get("action"), where.get("type"), where.get("id"), where.get("name"),
            event.get("outcome"), event.get("status"), event.get("error"), event.get("request"), event.get("task"),
            json.dumps(event.get("details") or {}, sort_keys=True))])
    return out.getvalue().encode()
STATUS_SECONDS = 20
REMOTE_HOSTS_SECONDS = 5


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

    @staticmethod
    def request(command, arguments):
        context = getattr(ACTING, "context", None)
        return {"command": command, **arguments, **({"context": context} if context else {})}

    def call(self, command, **arguments):
        try:
            reply = agent_protocol.call(self.path, self.request(command, arguments))
            if not reply.get("ok") and str(reply.get("error", "")).startswith(f"{command} takes:"):
                # An agent from before requests said who's asking.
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

    def open_console(self, command, **arguments):
        """The agent's reply and the console's open file, which the caller closes."""
        try:
            reply, fd = agent_protocol.call(self.path, self.request(command, arguments), timeout=30, with_fd=True)
            if fd is None and not reply.get("ok") and str(reply.get("error", "")).startswith(f"{command} takes:"):
                reply, fd = agent_protocol.call(self.path, {"command": command, **arguments}, timeout=30, with_fd=True)
        except FileNotFoundError as error:
            raise AgentUnavailable("The apply agent isn't installed or isn't running.") from error
        except PermissionError as error:
            raise AgentUnavailable("This UI isn't allowed to use the apply agent's socket.") from error
        except (OSError, ValueError) as error:
            raise AgentUnavailable(f"The apply agent didn't answer: {error}") from error
        if not reply.get("ok") or fd is None:
            if fd is not None:
                os.close(fd)
            raise AgentRefused(reply.get("error", "The agent didn't open the console."), reply)
        return reply, fd


def public_status(status):
    """Agent status without the full applied configuration."""
    applied = status.get("applied")
    return {
        "applied": applied and {"revision": applied["revision"], "appliedAt": applied["appliedAt"]},
        "pending": status.get("pending"),
        "lastResult": status.get("lastResult"),
        "confirmSeconds": status.get("confirmSeconds"),
        "maintenance": status.get("maintenance"),
    }


class StatusCache:
    """Live status is slow to gather, so share one recent result between requests."""

    def __init__(self, gather, seconds=STATUS_SECONDS, clock=time.monotonic):
        self.gather = gather
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.value, self.key, self.at = None, None, 0.0

    def get(self, key, refresh=False):
        with self.lock:
            if refresh or self.value is None or key != self.key or self.clock() - self.at > self.seconds:
                self.value, self.key, self.at = self.gather(), key, self.clock()
            return self.value


def agent_drift(agent):
    """Host changes made outside KVM Edge since the applied revision, if the agent can tell."""
    try:
        reply = agent.call("drift")
    except (AgentUnavailable, AgentRefused):
        return None
    if reply.get("revision") is None:
        return None
    return {"revision": reply["revision"], "steps": [step["summary"] for step in reply["steps"]]}


def certificate_reasons(agent, names):
    """Why Caddy has no certificate for these hostnames, from its log, which only the agent can read."""
    if not names:
        return {}
    try:
        return agent.call("certificates", names=names[:agent_protocol.MAX_NAMES]).get("certificates", {})
    except (AgentUnavailable, AgentRefused):
        return {}


def live_status(server):
    saved = server.store.get()
    try:
        origin = {info["name"]: info for info in server.agent.call("origin-list")["certificates"]}
    except (AgentUnavailable, AgentRefused, KeyError, TypeError):
        origin = {}
    status = health.check(saved["config"], discovery.host_facts(refresh=True), origin=origin)
    reasons = certificate_reasons(server.agent, health.certificate_names(status, saved["config"]))
    health.add_certificate_reasons(status, saved["config"], reasons)
    status["revision"] = saved["revision"]
    status["drift"] = agent_drift(server.agent)
    return status


def draft_warnings(config):
    """Best-effort hints for a draft that may not be valid yet."""
    try:
        return discovery.warnings(config, discovery.host_facts())
    except (KeyError, TypeError, ValueError, AttributeError):
        return []


def remote_authorities(access):
    """Host header values that remote access through Caddy arrives with."""
    if access.get("mode") == "hostname" and access.get("hostname"):
        return {access["hostname"], f"{access['hostname']}:443"}
    if access.get("mode") == "address" and access.get("address"):
        authority = f"{access['address']}:{access['port']}"
        return {authority, access["address"]} if access["port"] == 443 else {authority}
    return set()


class RemoteHosts:
    """Host names remote access may arrive with: those in the saved revision, and those
    in the revision applied on the host, which is what Caddy actually serves. Without
    the second, saving "off" through remote access would cut you off before you could
    apply it."""

    def __init__(self, server, seconds=REMOTE_HOSTS_SECONDS, clock=time.monotonic):
        self.server = server
        self.seconds = seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.applied, self.at = None, None  # The applied revision's access settings.

    def settings(self):
        """Remote access settings, saved and applied, of those that aren't off."""
        found = []
        try:
            found.append(self.server.store.get()["config"]["access"])
        except (OSError, ValueError, KeyError):
            pass
        with self.lock:
            if self.at is None or self.clock() - self.at > self.seconds:
                self.applied, self.at = self.read_applied(), self.clock()
            if self.applied:
                found.append(self.applied)
        return [access for access in found if access.get("mode", "off") != "off"]

    def get(self):
        hosts = set()
        for access in self.settings():
            hosts |= remote_authorities(access)
        return hosts

    def allows(self, address):
        """Whether either revision's allow list lets the address in, so neither saving nor
        applying a change shuts out the browser making it."""
        found = self.settings()
        return not found or any(allowed(access, address) for access in found)

    def read_applied(self):
        try:
            applied = self.server.agent.call("status").get("applied")
        except (AgentUnavailable, AgentRefused):
            return None
        return upgrade(applied["config"]).get("access") if applied else None


def caddy_hash_password(password):
    """A bcrypt hash made by Caddy itself, in the form its basicauth expects. The
    password goes in on stdin, so it never shows up in a process listing."""
    caddy = shutil.which("caddy")
    if not caddy:
        raise InvalidConfig("Install Caddy first: KVM Edge uses it to protect websites with a password.")
    try:
        done = subprocess.run([caddy, "hash-password"], input=password + "\n", capture_output=True, text=True,
                              timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InvalidConfig("Caddy couldn't hash the password. Try again.") from error
    hashed = done.stdout.strip()
    if done.returncode or not re.fullmatch(BCRYPT_HASH, hashed):
        raise InvalidConfig("Caddy couldn't hash the password. Try again.")
    return hashed


def with_hashed_passwords(config, hasher):
    """Check a draft first, then hash any newly typed website passwords in place,
    so slow hashing only happens for a draft that can be saved."""
    if not new_site_passwords(config):
        return
    trial = deepcopy(config)
    errors = take_site_passwords(trial)
    try:
        validate(upgrade(trial))
    except InvalidConfig as error:
        errors += error.errors
    errors = errors or take_site_passwords(config, hasher)
    if errors:
        raise InvalidConfig(None, errors=errors)


def applied_config(server):
    """The configuration the host runs. Without an agent, the saved one is applied
    by hand, so it's the best guess."""
    try:
        applied = server.agent.call("status").get("applied")
    except AgentUnavailable:
        return server.store.get()["config"]
    except AgentRefused:
        return None
    return upgrade(deepcopy(applied["config"])) if applied else None


def deploy_detected(server, before, revision):
    """Apply a revision whose only change is a detected public address, if the host
    ran the revision before it. Otherwise it waits to be applied with the rest."""
    wait = {"applied": False, "message": "Apply it on the Deployments page to update the firewall."}
    try:
        status = server.agent.call("status")
        applied = status.get("applied")
        previous = server.store.revision(before)["config"] if before else None
        if status.get("pending") or not applied or previous is None \
                or changes(upgrade(deepcopy(applied["config"])), previous):
            return {**wait, "message": "Apply it along with your other changes on the Deployments page."}
        plan = server.agent.call("plan")
        if plan["revision"] != revision or any(step["component"] != "firewall" or step.get("disruptive")
                                               for step in plan["steps"]):
            return wait
        status = server.agent.call("apply", revision=revision)
        if status.get("pending"):
            server.agent.call("confirm", revision=revision)
    except AgentUnavailable:
        return {"applied": False, "message": "Export the bundle again and load its firewall rules on the host."}
    except (AgentRefused, UnknownRevision, OSError, ValueError, KeyError) as error:
        return {**wait, "message": f"Couldn't update the firewall ({error}). {wait['message']}"}
    return {"applied": True, "message": "The firewall was updated."}


def follow_dns(server, old, new):
    config = server.store.get()["config"]
    return server.public_dns.follow(public_names(config), old, new, proxied_names(config),
                                    dns.expected_address6(config["network"]))


def agent_for_origin(server):
    """The agent's calls for origin certificates, failing as ProviderError."""
    def call(command, **arguments):
        try:
            return server.agent.call(command, **arguments)
        except (AgentUnavailable, AgentRefused) as error:
            raise ProviderError(str(error)) from error
    return call


def default_gateway():
    try:
        return (discovery.host_facts().get("defaultRoute") or {}).get("gateway")
    except (OSError, ValueError):
        return None


def ssh_sessions():
    """sshd's ports, and the addresses SSH sessions to them come from now."""
    ports = firewall.ssh_ports()
    return ports, firewall.established_peers(discovery.run("ss", "-H", "-tn", "state", "established"), ports)


def firewall_lockout(payload, sessions=None):
    """Why saving a configuration would cut off SSH to this host, or None. Problems
    with the configuration itself are left for validation to report."""
    try:
        config = payload["config"]
        if not config["firewall"]["hostInput"]:
            return None
        ports, peers = (sessions or ssh_sessions)()
        return firewall.lockout(config, ports, peers)
    except (KeyError, TypeError, ValueError, AttributeError, InvalidConfig):
        return None


def capabilities_state(agent, refresh=False):
    """What this host can do, from the agent. Without it, nothing is known, and nothing is held back."""
    try:
        return {"available": True, **agent.call("capabilities", refresh=refresh)["capabilities"]}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "items": [], "features": {}}


def topology_state(server, refresh=False):
    """Every network on the host, who is on it, the ports published, and where they collide."""
    try:
        docker = server.agent.call("docker-state")["docker"]
    except (AgentUnavailable, AgentRefused) as error:
        docker = {"available": False, "reason": str(error)}
    return topology.build(server.store.get()["config"], discovery.host_facts(refresh=refresh),
                          server.vms.get(refresh=refresh), docker)


def hardware_state(agent):
    """The host's hardware, as the agent reads it as root, or why it can't be read."""
    try:
        return {"available": True, **agent.call("host-hardware")["hardware"]}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error)}


def container_usage(agent):
    """Running containers' counters, as the agent reads them from their cgroups, or why there are none."""
    try:
        return agent.call("container-usage")
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "containers": []}


def reachability(server):
    """For alerts: (key, title, detail, bad) for each VM, port forward, site and service live status checks."""
    saved = server.store.get()
    status = server.status.get(saved["revision"], refresh=True)
    config = saved["config"]
    guests = {guest["id"]: guest for guest in config["guests"]}
    found = []

    def add(key, what, item):
        if item:
            found.append((key, f"{what}: {item.get('label') or 'not working'}", item.get("message") or "",
                          item.get("status") == "bad"))
    for guest_id, guest in guests.items():
        add(f"reach:vm:{guest_id}", f"VM {guest['name']}", status["guests"].get(guest_id))
    for rule in config["forwards"]:
        to = guests.get(rule["guestId"], {}).get("name", "a VM")
        add(f"reach:forward:{rule['id']}", f"Port forward {rule['externalPort']}/{rule['protocol']} to {to}",
            status["forwards"].get(rule["id"]))
    for route in config["routes"]:
        add(f"reach:site:{route['id']}", f"Site {route['domain']}", status["routes"].get(route["id"]))
    for name, item in status["services"].items():
        add(f"reach:service:{name}", "Caddy" if name == "caddy" else "Caddy's admin API", item)
    return found


SCRAPE_SECONDS = 15  # What /metrics asks the agent for is asked at most this often.


def scrape(server):
    """The text for GET /metrics, from what the web UI keeps, and the agent at most every SCRAPE_SECONDS."""
    problems = {}
    now = time.monotonic()
    cached = server.scraped
    if not cached or now - cached["at"] >= SCRAPE_SECONDS:
        try:
            health = health_state(server)
        except (OSError, ValueError) as error:
            health, problems["health"] = None, str(error)
        try:
            applied = (server.agent.call("status").get("applied") or {}).get("revision")
        except (AgentUnavailable, AgentRefused) as error:
            applied, problems["agent"] = None, str(error)
        cached = server.scraped = {"at": now, "health": health, "applied": applied, "problems": dict(problems)}
    problems = dict(cached["problems"])
    overview = server.metrics.overview()
    for source, why in (overview.get("sources") or {}).items():
        if why:
            problems[f"usage:{source}"] = why
    try:
        vms = server.vms.recent(300)["vms"]
    except (OSError, ValueError, KeyError) as error:
        vms, problems["vms"] = None, str(error)
    return metrics_text(overview=overview, vms=vms, alerts=server.alerting.state(), health=cached["health"],
                        schedules=server.schedules.state(), revision=server.store.get()["revision"],
                        applied=cached["applied"], version=installed_version(), problems=problems)


def schedule_actor(schedule):
    return {"kind": "schedule", "name": schedule["name"] or f"schedule {schedule['id']}", "via": None, "address": None,
            "session": None}


def run_schedule(server, schedule):
    """Do a scheduled action through the agent, as the schedule. Returns what happened, or raises with why not."""
    ACTING.context = {"actor": schedule_actor(schedule), "request": f"schedule-{schedule['id']}"}
    try:
        if schedule["kind"] == "vm":
            reply = server.agent.call("vm-power", uuid=schedule["target"], action=schedule["action"])
            server.vms.cached = None  # The VM list shows the change at its next read.
            return reply.get("message") or f"{schedule['action'].capitalize()}: {schedule['targetName']}."
        server.agent.call("docker-stack-action", name=schedule["target"], action=schedule["action"])
        return f"{schedule['targetName']}: started; its progress shows under Stacks."
    finally:
        ACTING.context = None


def record_schedule(server, schedule, outcome, message):
    server.audit.record("schedule.run", "ok" if outcome == "done" else "failed", schedule_actor(schedule),
                        {"type": schedule["kind"], "id": schedule["target"], "name": schedule["targetName"]},
                        error=None if outcome == "done" else message,
                        details={"action": schedule["action"], "schedule": schedule["id"], "outcome": outcome})


def send_alerts(agent, items, channels):
    """Send alerts in one message through the agent, which holds the webhook and email settings."""
    return agent.call("alert-send", items=items, channels=channels)["results"]


def own_copies_state(agent):
    """KVM Edge's own settings: the copies kept before updates and restores, and the last export, as the agent sees them."""
    try:
        return {"available": True, **agent.call("own-copies")}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error)}


def disk_health_state(agent, refresh=False):
    """The disks' SMART health as the agent last read it, or why it can't say."""
    try:
        return agent.call("host-disk-health", refresh=refresh)["health"]
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "disks": []}


def installed_version():
    try:
        return (ROOT / "VERSION").read_text().strip() or None
    except OSError:
        return None


def health_state(server):
    """How KVM Edge is: the agent, whether it runs the same release as the web UI, maintenance,
    and room on the disks it writes to. Each check is as checks.check makes them."""
    version = installed_version()
    found = [checks.own_space("space-ui-own", "The web UI's records", server.store.directory)]
    state = {"version": version, "agentVersion": None, "maintenance": None, "busy": [], "checks": found}
    try:
        reply = server.agent.call("health")
    except AgentUnavailable as error:
        found.insert(0, checks.check("agent", "KVM Edge", "The agent", "warning",
                                     f"{error} Without it, changes can't be applied, and its checks can't run.",
                                     "sudo kvm-edge start"))
        return state
    except AgentRefused:
        found.insert(0, checks.check("agent", "KVM Edge", "The agent", "warning",
                                     "The agent is from an older release, and can't report how it is.",
                                     "sudo kvm-edge restart"))
        return state
    state.update(agentVersion=reply.get("version"), maintenance=reply.get("maintenance"), busy=reply.get("busy") or [])
    found.insert(0, checks.check("agent", "KVM Edge", "The agent", "ok", "Answering."))
    if version and reply.get("version") and reply["version"] != version:
        found.insert(1, checks.check("versions", "KVM Edge", "Release", "problem",
                                     f"The web UI runs {version} and the agent {reply['version']}, as after an update "
                                     "that restarted only one of them.", "sudo kvm-edge restart"))
    # The agent checks the UI's directory too, as root: the UI's own check is enough.
    found += [item for item in reply.get("checks") or [] if item.get("id") != "space-ui"]
    return state


def tasks_state(agent):
    """Background work, running and finished, from the agent, which does it."""
    try:
        return {"available": True, "tasks": agent.call("task-list")["tasks"]}
    except (AgentUnavailable, AgentRefused) as error:
        return {"available": False, "reason": str(error), "tasks": []}


FIREWALL_PARTS = ("firewall", "hostRules", "vmRules", "networkRules", "forwards")


def firewall_changes(applied, saved):
    """The firewall changes saved since the applied revision, as change lines. Everything else is
    taken from what's saved, so only the firewall's parts can differ."""
    before = upgrade(deepcopy(applied))
    for key, value in saved.items():
        if key not in FIREWALL_PARTS:
            before[key] = value
    return changes(before, saved)


def firewall_state(server, inventory=False):
    """What the Firewall page shows beside the configuration: SSH, each rule's counter, what's saved but
    not applied, and with inventory, every table on the host and the logged drops."""
    agent = server.agent
    ports, peers = ssh_sessions()
    state = {"sshPorts": ports, "sshClients": peers, "loaded": False, "vmLoaded": False, "counters": {},
             "countersError": None, "pending": None}
    try:
        reply = agent.call("firewall-counters")
        state.update(loaded=reply["loaded"], vmLoaded=reply.get("vmLoaded", False), counters=reply["counters"])
        applied = agent.call("status").get("applied")
        if applied:
            state["pending"] = firewall_changes(applied["config"], server.store.get()["config"])
        if inventory:
            state["inventory"] = agent.call("firewall-inventory")
    except (AgentUnavailable, AgentRefused) as error:
        state["countersError"] = str(error)
    return state


def setup(server, state_dir, agent_socket):
    server.store = Store(state_dir)
    server.agent = AgentClient(agent_socket)
    server.status = StatusCache(lambda: live_status(server))
    server.vms = vms.Reader()
    server.storage = storage.Reader(server.vms)
    server.uploads = Path(state_dir) / "uploads"
    clear_uploads(server.uploads)
    server.accounts = Accounts(Path(state_dir) / "auth.json")
    server.audit = Audit(Path(state_dir) / "audit.jsonl")
    server.reviews = Reviews()
    server.sessions = Sessions()

    def remote_limits():
        access = server.store.get()["config"]["access"]
        return access.get("idleMinutes", 720) * 60, access.get("maxHours", 168) * 3600

    server.sessions.remote_limits = remote_limits
    server.tickets = Tickets()
    server.throttle = Throttle()
    server.remote_hosts = RemoteHosts(server)
    server.hash_password = caddy_hash_password
    server.public_dns = PublicDns(Path(state_dir) / "dns-provider.json")
    server.catalog = Catalog(Path(state_dir) / "catalog.json")
    server.metrics_token = MetricsToken(Path(state_dir) / "metrics-token.json")
    server.api_tokens = ApiTokens(Path(state_dir) / "api-tokens.json")
    server.oidc = Oidc(Path(state_dir) / "oidc.json")
    server.scraped = {}  # What /metrics read from the agent lately: {"at", "health", "applied"}.
    server.schedules = Schedules(Path(state_dir) / "schedules.json", run=lambda schedule: run_schedule(server, schedule),
                                 record=lambda schedule, outcome, message: record_schedule(server, schedule, outcome, message))
    server.origin = OriginIssuer(server.public_dns, agent_for_origin(server))
    server.metrics = metrics.Metrics(Path(state_dir) / "metrics.json", vms=lambda: server.vms.recent(300)["vms"],
                                     domstats=lambda: vms.parse_domstats(discovery.virsh(
                                         "domstats", "--list-running", "--cpu-total", "--balloon", "--interface",
                                         "--block")),
                                     containers=lambda: container_usage(server.agent))
    server.alerting = alerting.Alerting(Path(state_dir) / "alerts.json", server.metrics.overview,
                                        health=lambda: health_state(server), reachability=lambda: reachability(server),
                                        send=lambda items, channels: send_alerts(server.agent, items, channels),
                                        schedules=lambda: server.schedules.failures())
    server.watcher = Watcher(server.store, Path(state_dir) / "router.json",
                             applied=lambda: applied_config(server),
                             deploy=lambda before, revision: deploy_detected(server, before, revision),
                             follow_dns=lambda old, new: follow_dns(server, old, new),
                             gateway_address=default_gateway)


def clear_uploads(directory, age=24 * 3600):
    """Remove uploads the agent never took, such as after a closed browser tab."""
    try:
        for item in Path(directory).glob("*.part"):
            if time.time() - item.stat().st_mtime > age:
                item.unlink(missing_ok=True)
    except OSError:
        pass


def storage_jobs(agent):
    """Downloads, uploads and checksums from the agent, and the checksums it has worked out, by path."""
    try:
        reply = agent.call("storage-jobs")
    except (AgentUnavailable, AgentRefused):
        return {"jobs": [], "checksums": {}}
    return {"jobs": reply.get("jobs", []), "checksums": reply.get("checksums") or {}}


def public_names(config):
    """Every hostname that should point at this host in public DNS."""
    names = website_names(config)
    if config["access"]["mode"] == "hostname":
        names.append(config["access"]["hostname"])
    return names


def proxied_names(config):
    """Hostnames that go through Cloudflare's proxy, with their www names."""
    return [name for _, domains in origin_wanted(config) for name in domains]


class Handler(BaseHTTPRequestHandler):
    server_version = "KVMEdge"

    # ---------- responses

    def redirect(self, location):
        self.extra_headers = [("Location", location)]
        self.respond(HTTPStatus.SEE_OTHER, b"", "text/plain; charset=utf-8")

    def respond(self, status, body, content_type, filename=None):
        self.replied = int(status)
        self.audit_end()  # Before the reply, so the event is there for whoever reads the log next.
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if getattr(self, "request_id", None):
            self.send_header("X-Request-Id", self.request_id)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            # data: images are the console's cursors and JPEG screen updates.
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        for cookie in getattr(self, "set_cookies", []):
            self.send_header("Set-Cookie", cookie)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        for name, value in getattr(self, "extra_headers", None) or ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        if getattr(self, "api_token", None) and status < 400:
            data = roles.scoped_reply(self.api_token["scope"], data)  # A limited token sees only its VMs and stacks.
        if status >= 400 and isinstance(data, dict) and getattr(self, "request_id", None):
            data = {**data, "requestId": self.request_id}  # So the problem can be found in the audit log.
        event = getattr(self, "audit_event", None)
        if event is not None and isinstance(data, dict):
            if isinstance(data.get("error"), str):
                event["error"] = data["error"]
            for key in event["spec"]["reply"]:
                if status < 400 and data.get(key) is not None:
                    event["details"][key] = data[key]
        self.respond(status, json.dumps(data).encode(), "application/json; charset=utf-8")

    # ---------- who is asking

    def begin(self, path, method):
        """Check the Host header, and the session where one is needed. False after an error reply."""
        self.set_cookies = []
        self.remote = False
        self.request_id = secrets.token_hex(8)
        self.audit_event = None
        self.replied = None
        self.fresh_token = None
        self.api_token = None
        self.audit_status = None
        ACTING.context = None
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Use the local server address."})
            return False
        self.authority = hosts[0]
        if not LOOPBACK_HOST.fullmatch(self.authority):
            if self.authority.lower() not in self.server.remote_hosts.get():
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Use the local server address."})
                return False
            if not self.server.accounts.ready():
                self.send_json(HTTPStatus.FORBIDDEN, {
                    "error": "Remote access needs a sign-in account with two-factor sign-in. "
                             "Create one through the SSH tunnel first."})
                return False
            self.remote = True
            # Caddy checks the address that connected. Behind Cloudflare's proxy that's Cloudflare's,
            # so there the visitor's own address is checked here.
            if self.through_cloudflare() and not self.server.remote_hosts.allows(self.client()):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Remote access isn't allowed from your address."})
                return False
        if path in OPEN_PATHS or (method == "GET" and (path == "/" or STATIC_FILE.fullmatch(path) or path in VENDOR_FILES)):
            return True
        # A scraper's token opens /metrics, and nothing else.
        if path == "/metrics" and method == "GET" and self.server.metrics_token.allows(self.headers.get("Authorization")):
            return True
        # A script's API token, in place of signing in. Tokens are only made, and only count, once there are accounts.
        bearer = self.headers.get("Authorization", "")
        if bearer.startswith("Bearer ") and self.server.accounts.exists():
            if self.throttled():
                return False
            self.api_token = self.server.api_tokens.check(bearer, self.client())
            if not self.api_token:
                self.server.throttle.failed(self.client())
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "That API token isn't valid: it's wrong, expired or revoked."})
                return False
        if self.server.accounts.exists() and not self.role():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to continue.", "signIn": True})
            return False
        if method != "POST" and not self.allowed(f"GET {get_route(path)}" if method == "GET" else f"{method} {path}",
                                                 uuid=self.path_uuid(path)):
            return False
        if self.remote and method != "GET" and self.view_only():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Remote access is view only. Make changes through the SSH tunnel."})
            return False
        return True

    @staticmethod
    def path_uuid(path):
        found = VM_PATH.fullmatch(path)
        return found.group(1) if found else None

    def username(self):
        """The signed-in account's name, or None. An API token has none."""
        if self.api_token:
            return None
        token = self.fresh_token if self.fresh_token is not None else self.token()
        session = self.server.sessions.get(token)
        return session.get("username") if session and session["stage"] == "full" else None

    def role(self):
        """The signed-in account's role; "owner" when there are no accounts (only the local address answers then).
        None when signed out, or the account was removed."""
        if not self.server.accounts.exists():
            return "owner"
        if self.api_token:
            return self.api_token["role"]
        name = self.username()
        return self.server.accounts.role(name) if name else None

    def allowed(self, route, payload=None, uuid=None):
        """Whether this account's or token's role, and a token's limits, allow the route; if not, the refusal is sent."""
        role = self.role()
        if self.api_token and route in roles.OWN:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "API tokens can't use the account pages. Sign in instead."})
            return False
        if not roles.permitted(role, route, payload):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": roles.refusal(role), "role": role})
            return False
        if self.api_token and not roles.in_scope(self.api_token["scope"], route, uuid, payload):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": roles.SCOPE_REFUSAL})
            return False
        return True

    def view_only(self):
        """Whether the saved remote access policy refuses changes made through remote access."""
        try:
            return self.server.store.get()["config"]["access"].get("viewOnly") is True
        except (OSError, ValueError, KeyError, AttributeError):
            return True  # Can't tell: refuse, as a change through the SSH tunnel still works.

    def origin(self):
        return f"{'https' if self.remote else 'http'}://{self.authority}"

    def client(self):
        """The visitor's address, for throttling and the allow list. Caddy puts the address that
        connected last in X-Forwarded-For. When that's Cloudflare's proxy, the visitor is in the
        CF-Connecting-IP header Cloudflare sets; anyone else's copy of that header is ignored."""
        if not self.remote:
            return "local"
        return self.through_cloudflare() or self.headers.get("X-Forwarded-For", "").rsplit(",", 1)[-1].strip() or "remote"

    def through_cloudflare(self):
        """The visitor's address when the request came through Cloudflare's proxy, else None."""
        connected = self.headers.get("X-Forwarded-For", "").rsplit(",", 1)[-1].strip()
        visitor = self.headers.get_all("CF-Connecting-IP", [])
        if not self.remote or not from_cloudflare(connected) or len(visitor) != 1:
            return None
        try:
            return str(ipaddress.ip_address(visitor[0].strip()))
        except ValueError:
            return None

    def save_refusal(self, payload):
        """Why a configuration can't be saved from this browser, as a reply, or None: remote access
        without a sign-in account, or rules that would shut this browser or the SSH tunnel out."""
        try:
            remote_wanted = payload["config"]["access"]["mode"] != "off"
        except (KeyError, TypeError):
            remote_wanted = False
        for message, section, field_name in (
                (remote_wanted and not self.server.accounts.ready()
                 and "Create a sign-in account, with two-factor sign-in, before turning on remote access.", "access", "mode"),
                (self.lockout(payload), "access", "allowFrom"),
                (firewall_lockout(payload), "firewall", "hostInput")):
            if message:
                return {"error": message, "errors": [{"section": section, "id": None, "field": field_name, "message": message}]}
        return None

    def lockout(self, payload):
        """Why a configuration would shut out the browser saving it through remote
        access, or None. The SSH tunnel doesn't go through Caddy, so it's never shut out."""
        try:
            access = payload["config"]["access"]
            wanted = access["mode"] != "off" and isinstance(access["allowFrom"], list)
        except (KeyError, TypeError):
            return None
        if not self.remote or not wanted:
            return None
        address = self.client()
        try:
            if allowed(access, address):
                return None
        except (TypeError, ValueError):
            return None  # Validation explains a malformed list.
        return (f"You're connecting from {address}, which isn't in the list, so this browser would lose access. "
                "Add it, or make this change through the SSH tunnel.")

    def token(self):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return cookies[COOKIE].value if COOKIE in cookies else None

    def session(self, stage=None):
        session = self.server.sessions.get(self.token())
        return session if session and (stage is None or session["stage"] == stage) else None

    def set_session(self, token):
        self.fresh_token = token or ""
        secure = "; Secure" if self.remote else ""
        if token:
            self.set_cookies.append(f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}")
        else:
            self.set_cookies.append(f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{secure}")

    # ---------- the audit log

    def actor(self):
        """Who's asking, for the audit log. Without an account, only the local address is
        answered, which is the SSH tunnel or someone on the host itself."""
        via = "remote" if self.remote else "local"
        address = self.client() if self.remote else None
        if not self.server.accounts.exists():
            return {"kind": "local", "name": None, "via": via, "address": address, "session": None}
        if self.api_token:
            return {"kind": "token", "name": self.api_token["name"], "via": via, "address": address,
                    "session": self.api_token["id"]}
        # A session this request began counts: signing in, or making the account.
        token = self.fresh_token if self.fresh_token is not None else self.token()
        session = self.server.sessions.get(token)
        if session and session["stage"] == "full" and session.get("username"):
            return {"kind": "user", "name": session["username"], "via": via, "address": address,
                    "session": Sessions.key(token)[:12]}
        return {"kind": "visitor", "name": None, "via": via, "address": address, "session": None}

    def audit_begin(self, key, resource_id=None):
        """Start recording this request, if it's one the log keeps. The agent hears who's asking."""
        spec = AUDITED.get(key)
        if spec is None:
            return
        who = self.actor()
        self.audit_event = {"spec": spec, "actor": who, "resource": None, "details": {}, "tasks": [], "error": None,
                            "id": resource_id}
        if spec["kind"]:
            self.audit_event["resource"] = {"type": spec["kind"], "id": resource_id, "name": None}
        ACTING.context = {"actor": who, "request": self.request_id}

    def audit_vm(self, uuid, ending):
        known = (getattr(self.server.vms, "cached", None) or {}).get("vms") or []
        name = next((vm.get("name") for vm in known if isinstance(vm, dict) and vm.get("uuid") == uuid), None)
        who = self.actor()
        self.audit_event = {"spec": audited(f"vm.{ending}", "vm", keep=VM_AUDITED.get(ending, ())), "actor": who,
                            "resource": {"type": "vm", "id": uuid, "name": name}, "details": {}, "tasks": [],
                            "error": None, "id": uuid}
        ACTING.context = {"actor": who, "request": self.request_id}

    def audit_payload(self, payload):
        """Note the resource and the fields kept from the request's payload."""
        event = self.audit_event
        if event is None or not isinstance(payload, dict):
            return
        spec = event["spec"]

        def value(fields):
            if fields is None:
                return None
            parts = [field(payload, name) for name in (fields if isinstance(fields, tuple) else (fields,))]
            return "/".join(str(part) for part in parts) if all(part is not None for part in parts) else None

        if event["resource"] is not None:
            if event["resource"]["id"] is None:
                event["resource"]["id"] = value(spec["id"])
            if event["resource"]["name"] is None:
                event["resource"]["name"] = value(spec["name"])
        for name in spec["keep"]:
            found = field(payload, name)
            if found is not None:
                event["details"][name] = found

    def audit_end(self):
        """Record the request, now it's answered."""
        event, self.audit_event = getattr(self, "audit_event", None), None
        ACTING.context = None
        if event is None:
            return
        status = self.audit_status or self.replied or 500  # No reply: the handler failed.
        if status < 400:
            outcome = "ok"
        elif status in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
            outcome = "denied"
        elif status < 500:
            outcome = "refused"
        else:
            outcome = "failed"
        # Signing in, or making the account, makes the visitor a user; signing out, the other way round.
        after = self.actor()
        who = after if after["kind"] == "user" else event["actor"]
        tasks = event["tasks"]
        details = event["details"]
        where = event["resource"]
        if where and where["type"] == "config" and where["id"] is None and type(details.get("revision")) is int:
            where["id"] = details.pop("revision")  # The revision a save or restore made.
        if len(tasks) > 1:
            details["tasks"] = tasks
        self.server.audit.record(event["spec"]["action"], outcome, who, event["resource"],
                                 error=event["error"] if outcome != "ok" else None, request=self.request_id,
                                 task=tasks[0] if tasks else None, details=details, status=status)

    def audit_query(self, query):
        """Filters, page and size from GET /api/audit's query."""
        filters = auditing.check_filters({name: query.get(name, [""])[0] for name in auditing.FILTERS})
        before = auditing.check_cursor(query.get("before", [""])[0])
        limit = query.get("limit", [""])[0]
        if limit and (not limit.isdigit() or not 1 <= int(limit) <= AUDIT_PAGE):
            raise AuditError(f"limit must be a whole number from 1 to {AUDIT_PAGE}.")
        return filters, before, int(limit) if limit else auditing.SHOWN

    def alert_action(self, method, fields, payload):
        if not isinstance(payload, dict):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
        try:
            arguments = (payload,) if fields is None else tuple(payload.get(name) for name in fields)
            getattr(self.server.alerting, method)(*arguments)
        except alerting.AlertError as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error)})
        except OSError as error:
            return self.storage_error(error)
        return self.send_json(HTTPStatus.OK, self.server.alerting.state(self.server.metrics.overview()))

    def metrics_series(self, query):
        """One object's usage over a range: ?key=host|vm:UUID|container:NAME&range=1h|6h|24h|7d|30d."""
        key, span = query.get("key", [""])[0], query.get("range", ["1h"])[0]
        if not metrics.KEY.fullmatch(key) or span not in metrics.RANGES:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY,
                                  {"error": f"Ask for a key, and a range of {', '.join(metrics.RANGES)}."})
        found = self.server.metrics.series(key, span)
        if found is None:
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "There's no usage recorded for that yet."})
        return self.send_json(HTTPStatus.OK, found)

    def audit_page(self, query):
        try:
            filters, before, limit = self.audit_query(query)
        except AuditError as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error)})
        kind = query.get("format", [""])[0]
        if not kind:
            return self.send_json(HTTPStatus.OK, audit_events(self.server, filters, before, limit))
        if kind not in ("csv", "jsonl"):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Export as csv or jsonl."})
        self.audit_begin("/api/audit")
        self.audit_payload({"format": kind, **filters})
        try:
            events = audit_events(self.server, filters, None, auditing.MOST)["events"]
            stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
            if kind == "csv":
                return self.respond(HTTPStatus.OK, audit_csv(events), "text/csv; charset=utf-8",
                                    f"kvm-edge-audit-{stamp}.csv")
            body = "".join(json.dumps(event, sort_keys=True) + "\n" for event in events).encode()
            return self.respond(HTTPStatus.OK, body, "application/x-ndjson", f"kvm-edge-audit-{stamp}.jsonl")
        finally:
            self.audit_end()

    # ---------- reading

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if not self.begin(path, "GET"):
            return
        try:
            if path == "/":
                return self.static("index.html")
            static = STATIC_FILE.fullmatch(path)
            if static and (ROOT / "static" / static.group(1)).is_file():
                return self.static(static.group(1))
            if path in VENDOR_FILES:
                return self.respond(HTTPStatus.OK, VENDOR_FILES[path].read_bytes(), CONTENT_TYPES[".js"])
            console = VM_PATH.fullmatch(path)
            if console and console.group(2) == "console":
                return self.console(console.group(1), query.get("ticket", [None])[0])
            shell = SHELL_PATH.fullmatch(path)
            if shell:
                return self.console(shell.group(1), query.get("ticket", [None])[0])
            if path == "/api/session":
                return self.send_json(HTTPStatus.OK, self.session_state())
            if path == "/api/config":
                saved = self.server.store.get()
                if self.role() in roles.ADMINS:
                    return self.send_json(HTTPStatus.OK, saved)
                # Websites' password hashes are for admins.
                return self.send_json(HTTPStatus.OK, {**saved, "config": configfile.export(saved)["config"]})
            if path == "/api/users":
                return self.send_json(HTTPStatus.OK, self.users_state())
            if path == "/api/tokens":
                return self.send_json(HTTPStatus.OK, self.tokens_state())
            if path == "/api/oidc":
                return self.send_json(HTTPStatus.OK, self.oidc_state())
            if path == "/api/oidc/callback":
                return self.oidc_callback(query)
            if path == "/api/host":
                return self.send_json(HTTPStatus.OK, discovery.host_facts(refresh="refresh" in query))
            if path == "/api/dns":
                config = self.server.store.get()["config"]
                domains = public_names(config)
                return self.send_json(HTTPStatus.OK, {
                    "expected": dns.expected_address(config["network"]),
                    "expected6": dns.expected_address6(config["network"]),
                    "results": dns.check(domains, dns.expected_address(config["network"]), refresh="refresh" in query,
                                         expected6=dns.expected_address6(config["network"])),
                })
            if path == "/api/dns/public":
                return self.send_json(HTTPStatus.OK, self.public_dns_state(refresh="refresh" in query))
            if path == "/api/schedules":
                return self.send_json(HTTPStatus.OK, self.server.schedules.state())
            if path == "/api/host/network":
                try:
                    return self.send_json(HTTPStatus.OK, {"available": True, **self.server.agent.call("host-network")["network"]})
                except (AgentUnavailable, AgentRefused) as error:
                    return self.send_json(HTTPStatus.OK, {"available": False, "reason": str(error)})
            if path == "/metrics":
                return self.respond(HTTPStatus.OK, scrape(self.server).encode(), METRICS_TYPE)
            if path == "/api/metrics/token":
                return self.send_json(HTTPStatus.OK, self.server.metrics_token.state())
            if path == "/api/openapi.json":
                return self.send_json(HTTPStatus.OK, openapi_document())
            if path == "/api/config/export":
                return self.config_export("hashes" in query)
            if path == "/api/catalog":
                return self.send_json(HTTPStatus.OK, {"templates": self.server.catalog.list()})
            if path == "/api/catalog/export":
                try:
                    template = self.server.catalog.export(query.get("id", [""])[0])
                except CatalogError as error:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": str(error)})
                return self.respond(HTTPStatus.OK, (json.dumps(template, indent=2) + "\n").encode(), "application/json",
                                    filename=f"{template['id']}.kvm-edge-template.json")
            if path == "/api/firewall":
                return self.send_json(HTTPStatus.OK, firewall_state(self.server, inventory="inventory" in query))
            if path == "/api/router":
                return self.send_json(HTTPStatus.OK, self.server.watcher.state())
            if path == "/api/health":
                return self.send_json(HTTPStatus.OK, health_state(self.server))
            if path == "/api/capabilities":
                return self.send_json(HTTPStatus.OK, capabilities_state(self.server.agent, "refresh" in query))
            if path == "/api/system":
                return self.send_json(HTTPStatus.OK, hostinfo.gather())
            if path == "/api/topology":
                return self.send_json(HTTPStatus.OK, topology_state(self.server, refresh="refresh" in query))
            if path == "/api/hardware":
                return self.send_json(HTTPStatus.OK, hardware_state(self.server.agent))
            if path == "/api/metrics":
                return self.send_json(HTTPStatus.OK, self.server.metrics.overview())
            if path == "/api/metrics/series":
                return self.metrics_series(query)
            if path == "/api/vms/start-order":
                try:
                    return self.send_json(HTTPStatus.OK, {"available": True, **self.server.agent.call("vm-start-order")})
                except (AgentUnavailable, AgentRefused) as error:
                    return self.send_json(HTTPStatus.OK, {"available": False, "reason": str(error), "items": []})
            if path == "/api/alerts":
                return self.send_json(HTTPStatus.OK, self.server.alerting.state(self.server.metrics.overview()))
            if path == "/api/own-copies":
                return self.send_json(HTTPStatus.OK, own_copies_state(self.server.agent))
            if path == "/api/hardware/health":
                return self.send_json(HTTPStatus.OK, disk_health_state(self.server.agent, "refresh" in query))
            if path == "/api/tasks":
                return self.send_json(HTTPStatus.OK, tasks_state(self.server.agent))
            if path == "/api/audit":
                return self.audit_page(query)
            if path == "/api/status":
                saved = self.server.store.get()
                return self.send_json(HTTPStatus.OK, self.server.status.get(saved["revision"], "refresh" in query))
            if path == "/api/deploy":
                # The plan has the files applying writes, websites' password hashes among them: for admins.
                plan = "plan" in query and self.role() in roles.ADMINS
                return self.send_json(HTTPStatus.OK, self.deploy_state(with_plan=plan))
            if path == "/api/vms":
                return self.send_json(HTTPStatus.OK, self.server.vms.get(refresh="refresh" in query))
            if path == "/api/docker":
                return self.docker_action("docker-state", {}, {})
            if path == "/api/docker/stats":
                return self.docker_action("docker-stats", {}, {})
            if path == "/api/backups":
                return self.backup_action("backup-state", {}, {})
            if path == "/api/storage/sources":
                try:
                    return self.send_json(HTTPStatus.OK, {"available": True, **self.server.agent.call("pool-sources")})
                except (AgentUnavailable, AgentRefused) as error:
                    return self.send_json(HTTPStatus.OK, {"available": False, "reason": str(error)})
            if path == "/api/storage":
                return self.send_json(HTTPStatus.OK, {**self.server.storage.get(refresh="refresh" in query),
                                                      **storage_jobs(self.server.agent)})
            vm = VM_PATH.fullmatch(path)
            if vm and vm.group(2) == "disks":
                disks = self.server.vms.disks(vm.group(1))
                if disks is None:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "That VM doesn't exist any more."})
                return self.send_json(HTTPStatus.OK, {"disks": disks})
            if vm and vm.group(2) == "definition":
                found = self.server.vms.definition(vm.group(1))
                if found is None:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "That VM doesn't exist any more."})
                return self.send_json(HTTPStatus.OK, found)
            if vm and vm.group(2) in ("host-disks", "host-usb", "host-pci"):
                command = {"host-disks": "vm-host-disk-choices", "host-usb": "vm-host-usb-choices",
                           "host-pci": "vm-host-pci-choices"}[vm.group(2)]
                try:
                    return self.send_json(HTTPStatus.OK, {"available": True, **self.server.agent.call(command, uuid=vm.group(1))})
                except (AgentUnavailable, AgentRefused) as error:
                    return self.send_json(HTTPStatus.OK, {"available": False, "reason": str(error)})
            if vm and vm.group(2) == "guest":
                try:
                    return self.send_json(HTTPStatus.OK, {"available": True,
                                                          **self.server.agent.call("vm-guest-info", uuid=vm.group(1))})
                except (AgentUnavailable, AgentRefused) as error:
                    return self.send_json(HTTPStatus.OK, {"available": False, "reason": str(error)})
            if vm and vm.group(2) == "snapshots":
                found = self.snapshot_list(vm.group(1))
                if found is None:
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "That VM doesn't exist any more."})
                return self.send_json(HTTPStatus.OK, found)
            if path == "/api/revisions":
                return self.send_json(HTTPStatus.OK, {"revisions": self.server.store.history()})
            if path == "/api/bundle":
                self.audit_begin("/api/bundle")
                try:
                    saved = self.server.store.get()
                    self.audit_event["resource"]["id"] = saved["revision"]
                    bundle = BytesIO()
                    with ZipFile(bundle, "w", compression=ZIP_DEFLATED) as archive:
                        for name in artifacts(saved["config"]):
                            archive.writestr(name, render(saved["config"], name, self.server.server_port))
                    return self.respond(HTTPStatus.OK, bundle.getvalue(), "application/zip",
                                        f"kvm-edge-r{saved['revision']}.zip")
                finally:
                    self.audit_end()
            prefix = "/api/artifacts/"
            if path.startswith(prefix):
                name = path.removeprefix(prefix)
                config = self.server.store.get()["config"]
                if name in artifacts(config):
                    content = render(config, name, self.server.server_port)
                    return self.respond(HTTPStatus.OK, content.encode(), "text/plain; charset=utf-8")
        except (OSError, ValueError) as error:
            return self.storage_error(error)
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})

    def session_state(self):
        accounts = self.server.accounts.exists()
        session = self.session()
        account = self.server.accounts.summary(session.get("username")) if session else None
        signed_in = not accounts or bool(session and session["stage"] == "full" and account)
        try:
            url = access_url(self.server.store.get()["config"]["access"])
        except (OSError, ValueError, KeyError):
            url = None
        return {
            "account": accounts,
            "signedIn": signed_in,
            "stage": "second-factor" if accounts and session and session["stage"] == "password" else None,
            "role": self.role() if signed_in else None, "can": roles.can(self.role()) if signed_in else None,
            "oidc": {"label": label} if accounts and (label := self.server.oidc.label()) else None,
            "remote": self.remote,
            "viewOnly": self.remote and self.view_only(),
            "clientAddress": self.client() if self.remote else None,
            "accessUrl": url,
            **({"username": account["username"], "totp": account["totp"], "recoveryLeft": account["recoveryLeft"],
                "linked": account["linked"]} if account and signed_in else {}),
        }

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
            # The applied revision may predate fields added since; upgrade it so they don't look changed.
            "changes": (changes(upgrade(deepcopy(applied["config"])) if applied else None, saved["config"])
                        if saved["revision"] else []),
        }
        if with_plan and saved["revision"]:
            # Websites behind Cloudflare's proxy need their origin certificates before Caddy can use them.
            problems = self.server.origin.ensure(saved["config"])
            try:
                result["plan"] = self.server.agent.call("plan")
            except (AgentUnavailable, AgentRefused) as error:
                result["planError"] = str(error)
            if problems and "plan" in result:
                # Say why, in place of the agent's "there's no certificate yet".
                blockers = [item for item in result["plan"]["blockers"]
                            if not item.startswith("There's no Cloudflare origin certificate for ")]
                result["plan"]["blockers"] = problems + blockers
            if "plan" in result:
                old_caddy = old_caddy_message(discovery.host_facts().get("caddyVersion"))
                # Applying still works; Cloudflare just can't reach those websites until Caddy is upgraded.
                result["plan"]["warnings"] = [old_caddy] if old_caddy and origin_wanted(saved["config"]) else []
        return result

    def static(self, filename):
        content_type = CONTENT_TYPES[Path(filename).suffix]
        self.respond(HTTPStatus.OK, (ROOT / "static" / filename).read_bytes(), content_type)

    # ---------- writing

    def json_body(self):
        """Check a write request and return its JSON payload, or REPLIED after an error reply."""
        # A browser can't send another site's Authorization header, so a token's requests needn't come from this origin.
        if not self.api_token and self.headers.get_all("Origin") != [self.origin()]:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Configuration writes require the UI's own origin."})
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
        path = urlsplit(self.path).path
        if not self.begin(path, "PUT"):
            return
        if path != "/api/config":
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
        self.audit_begin(path)
        try:
            self.put()
        finally:
            self.audit_end()

    def put(self):
        payload = self.json_body()
        if payload is REPLIED:
            return
        if isinstance(payload, dict) and type(payload.get("revision")) is int:
            self.audit_event["details"]["base"] = payload["revision"]
        refused = self.save_refusal(payload)
        if refused:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, refused)

        def update():
            if isinstance(payload, dict):
                with_hashed_passwords(payload.get("config"), self.server.hash_password)
            return self.server.store.update(payload)
        self.save(update)

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self.begin(path, "POST"):
            return
        restore = RESTORE.fullmatch(path)
        vm = VM_PATH.fullmatch(path)
        vm = vm if vm and (vm.group(2) in VM_ACTIONS or vm.group(2) == "console") else None
        shell = SHELL_PATH.fullmatch(path)
        known = shell or (path in AGENT_ACTIONS or path in ACCOUNT_ACTIONS or path in DNS_ACTIONS or path in STORAGE_ACTIONS
                 or path in BACKUP_ACTIONS or path in DOCKER_ACTIONS or path in ROUTER_ACTIONS or path in HOST_ACTIONS
                 or path in ALERT_ACTIONS or path in LOCAL_ACTIONS
                 or path in ("/api/validate", "/api/vms/create", "/api/tasks/cancel", "/api/storage/upload",
                             "/api/docker/build-context", "/api/preview")
                 or restore or vm)
        if not known:
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found."})
        if vm:
            self.audit_vm(vm.group(1), vm.group(2))
        elif restore:
            self.audit_begin("restore", int(restore.group(1)))
        elif shell:
            self.audit_begin("shell", shell.group(1))
        else:
            self.audit_begin(path)
        route = f"vm:{vm.group(2)}" if vm else "restore" if restore else "shell" if shell else path
        try:
            self.post(path, restore, vm, shell, route)
        finally:
            self.audit_end()

    def post(self, path, restore, vm, shell, route):
        if path in ("/api/storage/upload", "/api/docker/build-context"):
            if not self.allowed(route):
                return None
            return self.upload() if path == "/api/storage/upload" else self.build_context()
        payload = self.json_body()
        if payload is REPLIED:
            return
        self.audit_payload(payload)
        if path not in OPEN_PATHS and not self.allowed(route, payload, uuid=vm.group(1) if vm else None):
            return None
        if path in AGENT_ACTIONS:
            return self.agent_action(path, payload)
        if vm and vm.group(2) == "console":
            return self.open_console(vm.group(1), payload)
        if shell:
            return self.open_shell(shell.group(1), payload)
        if vm:
            return self.vm_action(vm.group(1), vm.group(2), payload)
        if path in STORAGE_ACTIONS:
            return self.storage_action(*STORAGE_ACTIONS[path], payload)
        if path in BACKUP_ACTIONS:
            return self.backup_action(*BACKUP_ACTIONS[path], payload)
        if path in DOCKER_ACTIONS:
            return self.docker_action(*DOCKER_ACTIONS[path], payload)
        if path in HOST_ACTIONS:
            reply = self.call_agent(*HOST_ACTIONS[path], payload)
            if reply is not None:
                self.send_json(HTTPStatus.OK, {key: value for key, value in reply.items()
                                               if key not in agent_protocol.STATUS_KEYS})
            return None
        if path == "/api/vms/create":
            return self.vm_create(payload)
        if path == "/api/preview":
            return self.preview(payload)
        if path == "/api/tasks/cancel":
            reply = self.call_agent("task-cancel", {"id": None}, payload)
            if reply is not None:
                self.send_json(HTTPStatus.OK, {"available": True, "task": reply["task"], "tasks": reply["tasks"]})
            return
        if path in ALERT_ACTIONS:
            return self.alert_action(*ALERT_ACTIONS[path], payload)
        if path in ROUTER_ACTIONS:
            try:
                return self.send_json(HTTPStatus.OK, getattr(self.server.watcher, ROUTER_ACTIONS[path])())
            except (OSError, ValueError) as error:
                return self.storage_error(error)
        if path in ACCOUNT_ACTIONS:
            if not isinstance(payload, dict):
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
            try:
                return getattr(self, ACCOUNT_ACTIONS[path])(payload)
            except AuthError as error:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "field": error.field})
            except (OSError, ValueError) as error:
                return self.storage_error(error)
        if path in LOCAL_ACTIONS:
            if not isinstance(payload, dict):
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
            try:
                return getattr(self, LOCAL_ACTIONS[path])(payload)
            except (CatalogError, ScheduleError) as error:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "field": error.field})
            except ConfigFileError as error:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error)})
            except OSError as error:
                return self.storage_error(error)
        if path in DNS_ACTIONS:
            if not isinstance(payload, dict):
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object."})
            try:
                return getattr(self, DNS_ACTIONS[path])(payload)
            except ProviderError as error:
                status = HTTPStatus.UNPROCESSABLE_ENTITY if error.field else HTTPStatus.BAD_GATEWAY
                return self.send_json(status, {"error": str(error), "field": error.field})
            except Stale as error:
                return self.send_json(HTTPStatus.CONFLICT, {"error": str(error), "state": error.state})
            except OSError as error:
                return self.storage_error(error)
        if restore:
            if not isinstance(payload, dict) or "revision" not in payload:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the current revision."})
            try:
                old = {"config": self.server.store.revision(int(restore.group(1)))["config"]}
                message = self.lockout(old) or firewall_lockout({"config": upgrade(old["config"])})
            except (UnknownRevision, OSError, ValueError):
                message = None  # Saving reports these.
            if message:
                return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": message})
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
        self.server.watcher.wake()  # The router may need to forward different ports now.
        self.send_json(HTTPStatus.OK, public_status(reply))

    def arguments(self, command, defaults, payload, fixed):
        """The agent's arguments from a request's fields, or None after answering with the problem."""
        if not isinstance(payload, dict) or set(payload) - set(defaults):
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"Send a JSON object with: {', '.join(defaults)}."})
            return None
        problem = type_problem(payload)
        if problem:
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": problem[1], "field": problem[0]})
            return None
        return {**fixed, **defaults, **payload}

    def call_agent(self, command, defaults, payload, **fixed):
        """Pass a request's fields to the agent, which checks every value again. Returns
        its reply, or None after answering with the problem. A change the agent previews
        needs the confirmation POST /api/preview handed out for it."""
        confirm = None
        if command in PREVIEWED and isinstance(payload, dict):
            payload = dict(payload)
            confirm = payload.pop("confirm", None)
        arguments = self.arguments(command, defaults, payload, fixed)
        if arguments is None:
            return None
        if command in PREVIEWED:
            if confirm is None:
                self.send_json(HTTPStatus.PRECONDITION_REQUIRED, {
                    "error": "Review what this changes first: ask POST /api/preview, then send its confirmation.",
                    "review": True})
                return None
            digest = self.server.reviews.redeem(confirm, self.session_key(), command, arguments)
            if digest is None:
                self.send_json(HTTPStatus.CONFLICT, {"error": "That review has expired, or was for something else. "
                                                              "Review the change again.", "review": True})
                return None
            ACTING.context = {**(getattr(ACTING, "context", None) or {}), "expect": digest}
            if self.audit_event is not None:
                self.audit_event["details"]["reviewed"] = True
        try:
            reply = self.server.agent.call(command, **arguments)
        except AgentUnavailable as error:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
            return None
        except AgentRefused as error:
            changed = bool(error.status.get("changed"))
            exposed = error.status.get("exposed")
            self.send_json(HTTPStatus.CONFLICT, {"error": str(error), **({"review": True} if changed else {}),
                                                 **({"exposed": exposed} if isinstance(exposed, list) else {})})
            return None
        if self.audit_event is not None and isinstance(reply.get("taskIds"), list):
            self.audit_event["tasks"] += [item for item in reply["taskIds"] if isinstance(item, str)]
        return reply

    def preview(self, payload):
        """What a dangerous change would do, and a confirmation for exactly that change.
        Send {"path": the change's path, "payload": its fields}."""
        if not isinstance(payload, dict) or set(payload) != {"path", "payload"} or not isinstance(payload["path"], str):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object with: path, payload."})
        found = self.previewable(payload["path"])
        if found is None:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "That change has no preview."})
        command, defaults, fixed = found
        arguments = self.arguments(command, defaults, payload["payload"], fixed)
        if arguments is None:
            return None
        try:
            reply = self.server.agent.call("preview", action=command, arguments=arguments)
        except AgentUnavailable as error:
            return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            return self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        token = (self.server.reviews.issue(self.session_key(), command, arguments, reply["digest"])
                 if reply.get("digest") else None)
        self.send_json(HTTPStatus.OK, {"impact": reply.get("impact"), "blockers": reply.get("blockers", []),
                                       "confirm": token, "seconds": REVIEW_SECONDS if token else None})

    @staticmethod
    def previewable(path):
        """(command, defaults, fixed arguments) for a change's path that has a preview, or None."""
        vm = VM_PATH.fullmatch(path)
        if vm and vm.group(2) in VM_ACTIONS:
            command, defaults = VM_ACTIONS[vm.group(2)]
            fixed = {"uuid": vm.group(1)}
        else:
            command, defaults = (STORAGE_ACTIONS.get(path) or BACKUP_ACTIONS.get(path) or DOCKER_ACTIONS.get(path)
                                 or HOST_ACTIONS.get(path) or (None, None))
            fixed = {}
        return (command, defaults, fixed) if command in PREVIEWED else None

    def docker_action(self, command, defaults, payload):
        """A Docker request; changes are answered with Docker's state afterwards."""
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        answer = {key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS}
        if command in ("docker-container", "docker-container-create", "docker-container-rename", "docker-container-recreate",
                       "docker-container-rollback", "docker-network-create", "docker-network-remove",
                       "docker-network-connect", "docker-network-disconnect", "docker-volume-create", "docker-volume-remove",
                       "docker-pull", "docker-push", "docker-image-remove", "docker-image-tag", "docker-prune",
                       "docker-stack-save", "docker-stack-rollback", "docker-stack-adopt", "docker-stack-git-deploy",
                       "docker-stack-action", "docker-stack-service", "docker-stack-remove", "docker-stack-restore",
                       "docker-stack-delete-kept", "docker-build"):
            try:
                answer["docker"] = self.server.agent.call("docker-state")["docker"]
            except (AgentUnavailable, AgentRefused):
                pass
        self.send_json(HTTPStatus.OK, answer)

    def backup_action(self, command, defaults, payload):
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        if command == "backup-restore":
            discovery.forget()
        self.send_json(HTTPStatus.OK, {key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS})

    def vm_action(self, uuid, action, payload):
        """A VM change, answered with the VM list as it is afterwards."""
        reply = self.call_agent(*VM_ACTIONS[action], payload, uuid=uuid)
        discovery.forget()  # VM cards show libvirt's state from the host facts.
        if reply is None:
            return
        extra = {"snapshots": self.snapshot_list(uuid)} if action.startswith("snapshot-") else {}
        self.send_json(HTTPStatus.OK, {**{key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS},
                                       **self.server.vms.get(refresh=True), **extra})

    def snapshot_list(self, uuid):
        try:
            return snapshots.read(uuid, self.server.vms.virsh)
        except ET.ParseError:
            return None

    def vm_create(self, payload):
        """A new VM, answered with the VM list and storage as they are afterwards."""
        reply = self.call_agent(*VM_CREATE, payload)
        discovery.forget()
        if reply is None:
            return
        self.send_json(HTTPStatus.OK, {"vm": reply.get("vm"), "notes": reply.get("notes", []),
                                       **self.server.vms.get(refresh=True),
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   **storage_jobs(self.server.agent)}})

    # ---------- consoles

    def session_key(self):
        """Who a console ticket belongs to: the signed-in session, or "" with no accounts."""
        if self.api_token:
            return f"token:{self.api_token['id']}"
        return Sessions.key(self.token()) if self.server.accounts.exists() else ""

    def open_console(self, uuid, payload):
        """Have the agent open a VM's console, and hand back a ticket for the WebSocket."""
        if not isinstance(payload, dict) or set(payload) != {"kind"}:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send a JSON object with: kind."})
        self.issue_console(uuid, "console", lambda reply: reply["console"]["kind"],
                           "vm-console", uuid=uuid, kind=payload["kind"])

    def open_shell(self, container_id, payload):
        """Have the agent start a shell in a container, and hand back a ticket for the WebSocket. The shell, user
        and working directory are optional; the agent checks each."""
        if not isinstance(payload, dict) or not {"cols", "rows"} <= set(payload) <= {"cols", "rows", "shell", "user", "workDir"}:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY,
                                  {"error": "Send a JSON object with: cols, rows, and optionally shell, user, workDir."})
        self.issue_console(container_id, "shell", lambda reply: "shell", "docker-shell", id=container_id,
                           cols=payload["cols"], rows=payload["rows"], shell=payload.get("shell", "auto"),
                           user=payload.get("user", ""), workDir=payload.get("workDir", ""))

    def issue_console(self, target, key, kind_of, command, **arguments):
        try:
            reply, fd = self.server.agent.open_console(command, **arguments)
        except AgentUnavailable as error:
            return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
        except AgentRefused as error:
            return self.send_json(HTTPStatus.CONFLICT, {"error": str(error)})
        kind = kind_of(reply)
        try:
            ticket = self.server.tickets.issue(fd, target, kind, self.session_key())
        except Busy as error:
            return self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(error)})
        # Others watching the same screen see what this one types, and the reverse.
        self.send_json(HTTPStatus.OK, {"ticket": ticket, key: reply[key], "others": self.server.tickets.viewers(target, kind)})

    def console(self, uuid, ticket):
        """Carry a console's bytes over a WebSocket until either side closes it."""
        # Browsers always send Origin with a WebSocket; another site's page mustn't open one.
        if self.headers.get_all("Origin") != [self.origin()]:
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "Consoles open only from the UI's own pages."})
        try:
            accept = websocket.handshake(self.headers)
        except ValueError as error:
            return self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        redeemed = self.server.tickets.redeem(ticket, uuid, self.session_key())
        if redeemed is None:
            return self.send_json(HTTPStatus.FORBIDDEN, {"error": "That console ticket isn't valid. Open the console again."})
        fd, kind, live = redeemed
        token = self.token()
        accounts, sessions = self.server.accounts, self.server.sessions

        def signed_in():
            if accounts.exists() and not (sessions.get(token) or {}).get("stage") == "full":
                return (4002, "You were signed out.")
            return None

        try:
            # RFC 6455 answers an upgrade with an HTTP/1.1 status line. Firefox refuses any other (Chromium doesn't),
            # and the server's default is HTTP/1.0. The connection closes when the console does, so nothing else changes.
            self.protocol_version = "HTTP/1.1"
            self.send_response(HTTPStatus.SWITCHING_PROTOCOLS)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            if websocket.offered(self.headers, "binary"):
                self.send_header("Sec-WebSocket-Protocol", "binary")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            websocket.bridge(self.connection, fd, stopped=live.stopped, every=(15, signed_in))
        except OSError:
            pass  # The browser went away.
        finally:
            os.close(fd)
            self.server.tickets.finish(live)

    def storage_action(self, command, defaults, payload):
        """A storage change, answered with storage as it is afterwards."""
        reply = self.call_agent(command, defaults, payload)
        if reply is None:
            return
        self.send_json(HTTPStatus.OK, {**{key: value for key, value in reply.items() if key not in agent_protocol.STATUS_KEYS},
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   **storage_jobs(self.server.agent)}})

    def upload(self):
        """Receive a file from the browser into the UI's own state directory, then
        ask the agent to take it into a storage pool."""
        query = parse_qs(urlsplit(self.path).query)
        pool, name = query.get("pool", [""])[0], query.get("name", [""])[0]
        self.audit_payload({"pool": pool, "name": name})
        if not self.upload_allowed(MAX_UPLOAD, f"Upload files up to {MAX_UPLOAD // 1024 ** 3} GiB."):
            return
        if not storage.POOL_NAME.fullmatch(pool) or not storage.VOLUME_NAME.fullmatch(name):
            self.close_connection = True
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {
                "error": "Name the file with letters, numbers, dots, hyphens, underscores, or plus signs."})
        upload = self.receive_upload()
        if upload is None:
            return
        reply = self.call_agent("storage-import", {"upload": None, "pool": None, "name": None},
                                {"upload": upload, "pool": pool, "name": name})
        if reply is None:
            (self.server.uploads / f"{upload}.part").unlink(missing_ok=True)
            return
        self.send_json(HTTPStatus.OK, {"job": reply.get("job"),
                                       "storage": {**self.server.storage.get(refresh=True),
                                                   **storage_jobs(self.server.agent)}})

    def build_context(self):
        """Receive an image's build context, a tar archive, for a build to use next."""
        self.audit_payload({})
        if not self.upload_allowed(MAX_BUILD_CONTEXT, "Upload a build context of up to 1 GiB."):
            return
        upload = self.receive_upload()
        if upload is not None:
            self.send_json(HTTPStatus.OK, {"upload": upload})

    def upload_allowed(self, limit, too_large):
        """Check an upload's origin, type and length before reading it. False after an error reply."""
        # The same checks as JSON writes: another site can't make a browser send this,
        # and octet-stream isn't a type a cross-site form can post without asking first.
        if self.headers.get_all("Origin") != [self.origin()]:
            self.close_connection = True
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Uploads require the UI's own origin."})
            return False
        if self.headers.get_content_type() != "application/octet-stream":
            self.close_connection = True
            self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Send the file as application/octet-stream."})
            return False
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 12:
            self.close_connection = True
            self.send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Send the file's length."})
            return False
        self.upload_length = int(lengths[0])
        self.audit_event["details"]["size"] = self.upload_length
        if not 0 < self.upload_length <= limit:
            self.close_connection = True
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": too_large})
            return False
        return True

    def receive_upload(self):
        """Read the checked upload into the upload directory. Its ID, or None after an error reply."""
        length = self.upload_length
        self.server.uploads.mkdir(mode=0o700, exist_ok=True)
        if shutil.disk_usage(self.server.uploads).free < length:
            self.close_connection = True
            self.send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": "This host doesn't have room for the file."})
            return None
        upload = secrets.token_hex(16)
        target = self.server.uploads / f"{upload}.part"
        self.connection.settimeout(60)  # A browser that stops sending mustn't hold this thread forever.
        try:
            with open(target, "xb") as destination:
                left = length
                while left:
                    chunk = self.rfile.read(min(UPLOAD_CHUNK, left))
                    if not chunk:
                        raise OSError("the upload stopped before the whole file arrived")
                    destination.write(chunk)
                    left -= len(chunk)
        except OSError as error:
            target.unlink(missing_ok=True)
            self.close_connection = True
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"The upload failed: {error}"})
            return None
        return upload

    def validate_draft(self, payload):
        """Report every error and warning for a draft without saving it."""
        try:
            config = upgrade(fields(payload, "config")["config"])
            fields(config, *TOP_LEVEL)
        except InvalidConfig as error:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(error), "errors": error.errors})
        errors = take_site_passwords(config)  # Checked only; nothing is hashed or kept.
        try:
            validate(config)
        except InvalidConfig as error:
            errors += error.errors
        self.send_json(HTTPStatus.OK, {"errors": errors, "warnings": draft_warnings(config)})

    def save(self, operation):
        try:
            self.send_json(HTTPStatus.OK, operation())
            self.server.watcher.wake()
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

    # ---------- public DNS

    # ---------- scheduled actions, and the configuration as a file

    def schedules_save(self, payload):
        self.send_json(HTTPStatus.OK, self.server.schedules.replace(payload.get("schedules")))

    def schedule_run(self, payload):
        self.send_json(HTTPStatus.OK, self.server.schedules.run_now(payload.get("id")))

    def metrics_token_change(self, payload):
        """Make a new token for scraping /metrics, shown this once, or revoke it: {"action": "create" or "revoke"}."""
        if payload.get("action") == "create":
            token = self.server.metrics_token.create()
            return self.send_json(HTTPStatus.OK, {"token": token, **self.server.metrics_token.state()})
        if payload.get("action") == "revoke":
            self.server.metrics_token.revoke()
            return self.send_json(HTTPStatus.OK, self.server.metrics_token.state())
        return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send action: create or revoke.", "field": "action"})

    def config_export(self, hashes):
        saved = self.server.store.get()
        exported = configfile.export(saved, hashes=hashes, host=socket.gethostname())
        self.server.audit.record("config.export", "ok", self.actor(), {"type": "config", "id": None, "name": None},
                                 request=self.request_id, details={"revision": saved["revision"], "passwordHashes": hashes})
        body = (json.dumps(exported, indent=2) + "\n").encode()
        self.respond(HTTPStatus.OK, body, "application/json",
                     filename=f"{socket.gethostname()}-r{saved['revision']}.kvm-edge-config.json")

    def imported(self, payload):
        """(the current saved configuration, the one in the file), or None after answering with the problem."""
        current = self.server.store.get()
        config = configfile.restore(payload.get("file"), current["config"])
        try:
            validate(config)
        except InvalidConfig as error:
            self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {
                "error": f"The file's configuration doesn't pass this host's checks: {error}", "errors": error.errors})
            return None
        return current, config

    def config_import_check(self, payload):
        found = self.imported(payload)
        if found is None:
            return None
        current, config = found
        file = payload["file"]
        return self.send_json(HTTPStatus.OK, {
            "changes": changes(current["config"], config), "revision": current["revision"],
            "host": file.get("host") if isinstance(file.get("host"), str) else None,
            "exportedAt": file.get("exportedAt") if isinstance(file.get("exportedAt"), str) else None})

    def config_import(self, payload):
        if type(payload.get("revision")) is not int:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the current revision."})
        found = self.imported(payload)
        if found is None:
            return None
        refused = self.save_refusal({"config": found[1]})
        if refused:
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, refused)
        return self.save(lambda: self.server.store.commit(payload["revision"], found[1]))

    # ---------- the app catalog

    def catalog_render(self, payload):
        template = self.server.catalog.get(payload.get("id"))
        self.send_json(HTTPStatus.OK, catalog.render(template, payload.get("values", {})))

    def catalog_import(self, payload):
        template, replaced = self.server.catalog.add(payload.get("template"))
        self.send_json(HTTPStatus.OK, {"template": template, "replaced": replaced,
                                       "templates": self.server.catalog.list()})

    def catalog_remove(self, payload):
        self.server.catalog.remove(payload.get("id"))
        self.send_json(HTTPStatus.OK, {"templates": self.server.catalog.list()})

    def public_dns_state(self, refresh=False):
        config = self.server.store.get()["config"]
        return self.server.public_dns.state(public_names(config), dns.expected_address(config["network"]),
                                            refresh=refresh, proxied=proxied_names(config),
                                            expected6=dns.expected_address6(config["network"]))

    def connect_dns(self, payload):
        self.server.public_dns.connect(payload.get("token"))
        self.send_json(HTTPStatus.OK, self.public_dns_state(refresh=True))

    def follow_dns_setting(self, payload):
        self.server.public_dns.set_follow(payload.get("follow"))
        self.send_json(HTTPStatus.OK, self.public_dns_state())

    def disconnect_dns(self, payload):
        self.server.public_dns.disconnect()
        self.send_json(HTTPStatus.OK, {"connected": False})

    def update_dns(self, payload):
        keys = payload.get("changes")
        if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the changes you reviewed."})
        config = self.server.store.get()["config"]
        result = self.server.public_dns.apply(public_names(config), dns.expected_address(config["network"]), keys,
                                              proxied_names(config), dns.expected_address6(config["network"]))
        self.send_json(HTTPStatus.OK, {**result, "state": self.public_dns_state()})

    def renew_origin(self, payload):
        name = payload.get("name")
        if not isinstance(name, str):
            return self.send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Send the hostname."})
        result = self.server.origin.renew(self.server.store.get()["config"], name)
        self.send_json(HTTPStatus.OK, result)

    # ---------- signing in

    def throttled(self):
        wait = self.server.throttle.wait(self.client())
        if wait:
            # Not recorded: anyone could send these by the thousand, and push older events out of the log.
            self.audit_event = None
            minutes = max(1, round(wait / 60))
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {
                "error": f"Too many attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}."})
        return bool(wait)

    def sign_in(self, payload):
        if self.throttled():
            return
        accounts = self.server.accounts
        username = accounts.check_password(payload.get("username"), payload.get("password"))
        if not username:
            self.server.throttle.failed(self.client())
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "That username or password isn't right."})
        # Every account has two-factor sign-in, so a password alone never signs in.
        self.server.sessions.revoke(self.token())
        self.set_session(self.server.sessions.create("password", self.remote, username))
        self.send_json(HTTPStatus.OK, {"stage": "second-factor"})

    def verify(self, payload):
        if not self.session("password"):
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in again: that took too long.",
                                                           "signIn": True})
        if self.throttled():
            return
        username = self.session("password").get("username")
        used = self.server.accounts.check_second_factor(username, str(payload.get("code", "")))
        if not used:
            self.server.throttle.failed(self.client())
            return self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "That code isn't right. Enter the code your "
                                                           "authenticator app shows now, or a recovery code."})
        self.server.throttle.succeeded(self.client())
        self.set_session(self.server.sessions.promote(self.token(), self.remote))
        left = self.server.accounts.summary(username)["recoveryLeft"]
        self.send_json(HTTPStatus.OK, {"signedIn": True, "usedRecovery": used == "recovery", "recoveryLeft": left})

    def sign_out(self, payload):
        self.server.sessions.revoke(self.token())
        self.set_session(None)
        self.send_json(HTTPStatus.OK, {"signedIn": False})

    def new_account_allowed(self):
        if self.server.accounts.exists():
            self.send_json(HTTPStatus.CONFLICT, {"error": "An account already exists."})
            return False
        if self.remote:
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Create the account through the SSH tunnel."})
            return False
        return True

    def begin_account(self, payload):
        """Check the username and password, and hand out an authenticator secret to set up."""
        if not self.new_account_allowed():
            return
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        username = self.server.accounts.check_new(payload.get("username"), payload.get("password"))
        self.send_json(HTTPStatus.OK, self.totp_setup(new_secret(), username))

    def create_account(self, payload):
        """Create the account once the authenticator app has produced a valid code."""
        if not self.new_account_allowed():
            return
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        codes = self.server.accounts.create(payload.get("username"), payload.get("password"),
                                            payload.get("secret"), str(payload.get("code", "")))
        self.server.sessions.revoke_all()
        self.set_session(self.server.sessions.create("full", self.remote, payload.get("username").strip().lower()))
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    @staticmethod
    def totp_setup(secret, username):
        uri = totp_uri(secret, username)
        return {"secret": secret, "uri": uri, "qr": qr.svg(uri)}

    def session_state_after(self):
        """Session state for the reply that also sets a new cookie."""
        account = self.server.accounts.summary(self.username())
        return {"account": account is not None, "signedIn": True, "stage": None, "remote": self.remote,
                "role": self.role(), "can": roles.can(self.role()),
                **({"username": account["username"], "totp": account["totp"],
                    "recoveryLeft": account["recoveryLeft"], "linked": account["linked"]} if account else {})}

    def require_signed_in(self):
        """The signed-in account's name."""
        if not self.server.accounts.exists():
            raise AuthError("Create an account first.")
        name = self.username()
        if not name:
            raise AuthError("Sign in again.")
        return name

    def change_password(self, payload):
        name = self.require_signed_in()
        if payload.get("newPassword") != payload.get("confirm"):
            raise AuthError("The new passwords don't match.", "confirm")
        self.server.accounts.change_password(name, payload.get("password"), payload.get("newPassword"))
        self.rotate_session()
        self.send_json(HTTPStatus.OK, self.session_state_after())

    def rotate_session(self):
        """After a security change, sign this account out of every other browser and renew this one's cookie."""
        name = self.username()
        self.server.sessions.revoke_user(name)
        self.set_session(self.server.sessions.create("full", self.remote, name))

    def start_new_phone(self, payload):
        """Step one of moving two-factor sign-in to a new phone: a new secret to scan."""
        name = self.require_signed_in()
        self.server.accounts.check_password_only(name, payload.get("password"))
        secret = new_secret()
        self.session()["pendingSecret"] = secret
        self.send_json(HTTPStatus.OK, self.totp_setup(secret, name))

    def finish_new_phone(self, payload):
        name = self.require_signed_in()
        session = self.session()
        if not session.get("pendingSecret"):
            raise AuthError("Start again.")
        codes = self.server.accounts.replace_totp(name, session["pendingSecret"], str(payload.get("code", "")))
        self.rotate_session()
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    def recovery_codes(self, payload):
        name = self.require_signed_in()
        codes = self.server.accounts.replace_recovery_codes(name, payload.get("password"))
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})

    def delete_account(self, payload):
        name = self.require_signed_in()
        last = len(self.server.accounts.users()["users"]) == 1
        if last and self.server.store.get()["config"]["access"]["mode"] != "off":
            raise AuthError("Turn off remote access first, so KVM Edge isn't reachable without signing in.")
        self.server.accounts.delete(name, payload.get("password"))
        if last:
            self.server.sessions.revoke_all()
            self.set_session(None)
            return self.send_json(HTTPStatus.OK, {"account": False, "signedIn": True, "stage": None, "remote": self.remote})
        self.server.sessions.revoke_user(name)
        self.set_session(None)
        self.send_json(HTTPStatus.OK, {"account": True, "signedIn": False, "stage": None, "remote": self.remote})

    # ---------- other people's accounts (owners), and invitations

    def users_state(self):
        return {**self.server.accounts.users(), "roles": [{"id": role, "label": roles.LABELS[role]} for role in roles.ROLES],
                "me": self.username()}

    def user_invite(self, payload):
        code, name = self.server.accounts.invite(self.username(), payload.get("username"), payload.get("role"))
        self.send_json(HTTPStatus.OK, {**self.users_state(), "invite": code, "username": name,
                                       "link": f"{self.origin()}/#invite={code}"})

    def user_withdraw(self, payload):
        self.server.accounts.withdraw(payload.get("id"))
        self.send_json(HTTPStatus.OK, self.users_state())

    def user_role(self, payload):
        name = payload.get("username")
        self.server.accounts.set_role(name, payload.get("role"))
        # Their pages change with the role: they sign in again. One's own session stays.
        self.server.sessions.revoke_user(name, keep=self.token() if name == self.username() else None)
        self.send_json(HTTPStatus.OK, self.users_state())

    def user_remove(self, payload):
        name = payload.get("username")
        if name == self.username():
            raise AuthError("Delete your own account under Account instead.")
        self.server.accounts.remove(name)
        self.server.sessions.revoke_user(name)
        self.send_json(HTTPStatus.OK, self.users_state())

    def tokens_state(self):
        return {"tokens": self.server.api_tokens.list(), "roles": [{"id": role, "label": roles.LABELS[role]}
                                                                   for role in roles.ROLES if role != "owner"]}

    def token_create(self, payload):
        token, item = self.server.api_tokens.create(self.username(), payload.get("name"), payload.get("role"),
                                                    payload.get("scope"), payload.get("days"))
        self.send_json(HTTPStatus.OK, {**self.tokens_state(), "token": token, "created": item})

    def token_rotate(self, payload):
        token, item = self.server.api_tokens.rotate(payload.get("id"), payload.get("graceMinutes", 0))
        self.send_json(HTTPStatus.OK, {**self.tokens_state(), "token": token, "rotated": item})

    def token_revoke(self, payload):
        self.server.api_tokens.revoke(payload.get("id"))
        self.send_json(HTTPStatus.OK, self.tokens_state())

    # ---------- a sign-in provider (19f)

    def oidc_state(self):
        urls = [f"{self.origin()}/api/oidc/callback"]
        try:
            remote = access_url(self.server.store.get()["config"]["access"])
        except (OSError, ValueError, KeyError):
            remote = None
        if remote and f"{remote.rstrip('/')}/api/oidc/callback" not in urls:
            urls.append(f"{remote.rstrip('/')}/api/oidc/callback")
        return {"provider": self.server.oidc.public(), "redirectUris": urls}

    def oidc_save(self, payload):
        self.server.oidc.save(payload.get("issuer"), payload.get("clientId"), payload.get("clientSecret"), payload.get("label"))
        self.send_json(HTTPStatus.OK, self.oidc_state())

    def oidc_remove(self, payload):
        self.server.oidc.remove()
        self.send_json(HTTPStatus.OK, self.oidc_state())

    def oidc_start(self, payload):
        """Where to send the browser to sign in with the provider, or to link this account to it."""
        purpose = payload.get("purpose")
        if purpose not in ("signin", "link"):
            raise AuthError("Sign in, or link your account.")
        if not self.server.accounts.exists():
            raise AuthError("Create an account first.")
        if purpose == "signin" and self.throttled():
            return None
        name = self.require_signed_in() if purpose == "link" else None
        url, binding = self.server.oidc.start(purpose, f"{self.origin()}/api/oidc/callback", name)
        # Lax, unlike the session cookie: the provider sends the browser back from its own site.
        secure = "; Secure" if self.remote else ""
        self.set_cookies.append(f"{OIDC_COOKIE}={binding}; Path=/api/oidc; Max-Age=600; HttpOnly; SameSite=Lax{secure}")
        self.send_json(HTTPStatus.OK, {"url": url})

    def oidc_callback(self, query):
        """The provider sent the browser back. Off to the page again, with what happened as a code it explains."""
        self.audit_begin("/api/oidc/callback")
        secure = "; Secure" if self.remote else ""
        self.set_cookies.append(f"{OIDC_COOKIE}=; Path=/api/oidc; Max-Age=0; HttpOnly; SameSite=Lax{secure}")

        def back(code, error=None, status=None):
            if error and self.audit_event is not None:
                self.audit_event["error"] = error
            self.audit_status = status
            return self.redirect(f"/?oidc={code}" + ("#access" if code == "linked" else ""))

        if self.server.throttle.wait(self.client()):
            return back("throttled", "Too many attempts.", HTTPStatus.TOO_MANY_REQUESTS)

        def one(name):
            return query.get(name, [None])[0]

        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            cookies = {}
        binding = cookies[OIDC_COOKIE].value if OIDC_COOKIE in cookies else None
        if one("error"):
            # The person cancelled, or the provider refused them. The state is used up either way.
            self.server.oidc.pending.pop(one("state") or "", None)
            return back("refused", f"The provider answered {one('error')[:100]}.", HTTPStatus.UNAUTHORIZED)
        try:
            found = self.server.oidc.finish(one("state"), binding, one("code"))
        except OidcError as error:
            self.server.throttle.failed(self.client())
            return back(error.code, str(error), HTTPStatus.UNAUTHORIZED)
        if self.audit_event is not None:
            self.audit_event["details"].update({"purpose": found["purpose"], "identity": found["display"]})
        if found["purpose"] == "link":
            try:
                self.server.accounts.link(found["username"], found["issuer"], found["subject"], found["display"])
            except AuthError as error:
                return back("taken", str(error), HTTPStatus.CONFLICT)
            if self.audit_event is not None:
                self.audit_event["details"]["username"] = found["username"]
            return back("linked")
        username = self.server.accounts.find_linked(found["issuer"], found["subject"])
        if not username:
            self.server.throttle.failed(self.client())
            return back("unknown", f"No account is linked to {found['display']}.", HTTPStatus.UNAUTHORIZED)
        if self.audit_event is not None:
            self.audit_event["details"]["username"] = username
        # The provider stands in for the password: KVM Edge's own code comes next, as after a password.
        self.server.sessions.revoke(self.token())
        self.set_session(self.server.sessions.create("password", self.remote, username))
        return back("code")

    def oidc_unlink_own(self, payload):
        name = self.require_signed_in()
        self.server.accounts.unlink(name)
        self.send_json(HTTPStatus.OK, self.session_state_after())

    def oidc_unlink_user(self, payload):
        self.server.accounts.unlink(payload.get("username"))
        self.send_json(HTTPStatus.OK, self.users_state())

    def invite_check(self, payload):
        if self.throttled():
            return None
        try:
            found = self.server.accounts.invitation(payload.get("invite"))
        except AuthError:
            self.server.throttle.failed(self.client())
            raise
        self.send_json(HTTPStatus.OK, {**found, "roleLabel": roles.LABELS[found["role"]]})

    def invite_begin(self, payload):
        """Check the invitation and password, and hand out an authenticator secret to set up."""
        if self.throttled():
            return None
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        try:
            found = self.server.accounts.invitation(payload.get("invite"))
        except AuthError:
            self.server.throttle.failed(self.client())
            raise
        self.server.accounts.check_new(found["username"], payload.get("password"))
        self.send_json(HTTPStatus.OK, self.totp_setup(new_secret(), found["username"]))

    def invite_accept(self, payload):
        if self.throttled():
            return None
        if payload.get("password") != payload.get("confirm"):
            raise AuthError("The passwords don't match.", "confirm")
        name, codes = self.server.accounts.accept(payload.get("invite"), payload.get("password"), payload.get("secret"),
                                                  str(payload.get("code", "")))
        self.server.sessions.revoke(self.token())
        self.set_session(self.server.sessions.create("full", self.remote, name))
        self.send_json(HTTPStatus.OK, {**self.session_state_after(), "recoveryCodes": codes})


ACCOUNT_ACTIONS = {  # path -> Handler method
    "/api/session": "sign_in",
    "/api/session/verify": "verify",
    "/api/session/end": "sign_out",
    "/api/account/begin": "begin_account",
    "/api/account": "create_account",
    "/api/account/password": "change_password",
    "/api/account/totp/start": "start_new_phone",
    "/api/account/totp/finish": "finish_new_phone",
    "/api/account/recovery": "recovery_codes",
    "/api/account/delete": "delete_account",
    "/api/users/invite": "user_invite",
    "/api/users/withdraw": "user_withdraw",
    "/api/users/role": "user_role",
    "/api/users/remove": "user_remove",
    "/api/tokens": "token_create",
    "/api/tokens/rotate": "token_rotate",
    "/api/tokens/revoke": "token_revoke",
    "/api/oidc": "oidc_save",
    "/api/oidc/remove": "oidc_remove",
    "/api/oidc/start": "oidc_start",
    "/api/account/oidc/unlink": "oidc_unlink_own",
    "/api/users/oidc-unlink": "oidc_unlink_user",
    "/api/invite/check": "invite_check",
    "/api/invite/begin": "invite_begin",
    "/api/invite/accept": "invite_accept",
}


LOCAL_ACTIONS = {  # path -> Handler method, for what the UI keeps itself: these don't call the agent directly.
    "/api/catalog/render": "catalog_render",
    "/api/schedules": "schedules_save",
    "/api/schedules/run": "schedule_run",
    "/api/config/import/check": "config_import_check",
    "/api/config/import": "config_import",
    "/api/metrics/token": "metrics_token_change",
    "/api/catalog/import": "catalog_import",
    "/api/catalog/remove": "catalog_remove",
}

DNS_ACTIONS = {  # path -> Handler method
    "/api/dns/provider": "connect_dns",
    "/api/dns/provider/disconnect": "disconnect_dns",
    "/api/dns/provider/follow": "follow_dns_setting",
    "/api/dns/public": "update_dns",
    "/api/dns/origin/renew": "renew_origin",
}
ALERT_ACTIONS = {  # path -> (Alerting method, the payload's fields it takes)
    "/api/alerts/settings": ("save_settings", None),
    "/api/alerts/silence": ("silence", ("key", "hours")),
}
ROUTER_ACTIONS = {  # path -> Watcher method, each run now rather than when it's due
    "/api/router/detect": "detect_now",
    "/api/router/check": "sync_router",
}


# GET routes for the API's description: path -> (summary, tag). tests.test_openapi checks it lists every one.
GET_ROUTES = {
    "/api/status": ("The agent's state, and what's applied", "status"),
    "/api/session": ("Whether this browser is signed in, and the account's state", "session"),
    "/api/users": ("The accounts, their roles, and open invitations (owners)", "session"),
    "/api/tokens": ("API tokens: their roles, limits, expiry and last use, never their secrets (owners)", "session"),
    "/api/oidc": ("The sign-in provider's settings, without the client secret, and the redirect URIs to register (owners)",
                  "session"),
    "/api/oidc/callback": ("Where the sign-in provider sends the browser back (redirects to the page)", "session"),
    "/api/config": ("The saved configuration and its revision", "config"),
    "/api/config/export": ("The configuration as a file (?hashes=1 keeps website password hashes)", "config"),
    "/api/revisions": ("Every saved revision, with what changed", "config"),
    "/api/deploy": ("What applying would change (?plan=1 for the agent's plan)", "deploy"),
    "/api/bundle": ("The generated files as a zip", "deploy"),
    "/api/artifacts/{name}": ("One generated file", "deploy"),
    "/api/host": ("The host's interfaces and addresses", "host"),
    "/api/system": ("The host's system: release, kernel, time and updates", "host"),
    "/api/capabilities": ("What this host can do, and what to install", "host"),
    "/api/health": ("KVM Edge's own health checks", "host"),
    "/api/hardware": ("Disks, network interfaces, PCI and USB devices", "host"),
    "/api/hardware/health": ("The disks' SMART health", "host"),
    "/api/topology": ("Every network, who's on it and the ports published", "host"),
    "/api/host/network": ("The host's interfaces, KVM Edge's bridges, VLANs and bonds, and a change waiting", "host"),
    "/api/own-copies": ("KVM Edge's own settings: copies kept before updates and restores", "host"),
    "/api/metrics": ("Usage now: the host, each VM and container", "metrics"),
    "/api/metrics/series": ("Usage over time for one object (?key=…&range=1h|6h|24h|7d|30d)", "metrics"),
    "/api/metrics/token": ("Whether a token for scraping /metrics is set", "metrics"),
    "/api/openapi.json": ("This description", "meta"),
    "/api/dns": ("Whether each public name resolves to this host", "dns"),
    "/api/dns/public": ("The DNS provider's records for this host's names", "dns"),
    "/api/router": ("The router: UPnP forwards and the public address", "router"),
    "/api/firewall": ("The firewall's rules and what's applied (?inventory=1 for every rule)", "firewall"),
    "/api/vms": ("Every VM, with its state (?refresh=1 reads it again)", "vms"),
    "/api/vms/start-order": ("The order VMs start in at boot", "vms"),
    "/api/vms/{uuid}/disks": ("A VM's disks", "vms"),
    "/api/vms/{uuid}/definition": ("A VM's libvirt definition", "vms"),
    "/api/vms/{uuid}/host-disks": ("The host's disks and partitions, and whether this VM can have each", "vms"),
    "/api/vms/{uuid}/host-usb": ("The USB devices plugged into the host, and whether this VM can have each", "vms"),
    "/api/vms/{uuid}/host-pci": ("The host's PCI devices, and whether this VM can have each with its IOMMU group", "vms"),
    "/api/vms/{uuid}/guest": ("What the guest agent says", "vms"),
    "/api/vms/{uuid}/snapshots": ("A VM's snapshots", "vms"),
    "/api/vms/{uuid}/console": ("A VM's console, as a WebSocket (with a ticket from POST /api/vms/{uuid}/console)", "vms"),
    "/api/storage": ("Storage pools and volumes, with their jobs", "storage"),
    "/api/storage/sources": ("Disks, volume groups and shares a pool can be made from", "storage"),
    "/api/backups": ("Backup settings, destinations, schedules and jobs", "backups"),
    "/api/docker": ("Containers, images, volumes, networks and stacks", "docker"),
    "/api/docker/stats": ("Each container's CPU and memory", "docker"),
    "/api/docker/containers/{id}/shell": ("A shell in a container, as a WebSocket (with a ticket)", "docker"),
    "/api/catalog": ("The app catalog's templates", "catalog"),
    "/api/catalog/export": ("One template as a file (?id=…)", "catalog"),
    "/api/schedules": ("Scheduled actions, with their next and last runs", "schedules"),
    "/api/tasks": ("Running and recent tasks", "tasks"),
    "/api/alerts": ("Alerts, their settings and what happened", "alerts"),
    "/api/audit": ("The audit log, filtered (?actor=…&action=…&outcome=…&before=…)", "audit"),
}
UPLOAD = {"type": "string", "format": "binary"}
OTHER_POSTS = {  # path -> (summary, tag, body schema, content type)
    "/api/validate": ("Check a draft configuration without saving it", "config", {"type": "object"}, "application/json"),
    "/api/revisions/{revision}/restore": ("Save an earlier revision as the next one", "config",
                                          {"type": "object", "properties": {"revision": {"type": "integer"}}},
                                          "application/json"),
    "/api/preview": ("What a dangerous change would do, and its confirmation", "preview",
                     {"type": "object", "properties": {"path": {"type": "string"}, "payload": {"type": "object"}},
                      "required": ["path", "payload"]}, "application/json"),
    "/api/vms/create": ("Create a VM", "vms", {"type": "object"}, "application/json"),
    "/api/tasks/cancel": ("Cancel a task", "tasks", {"type": "object", "properties": {"id": {"type": "string"}}},
                          "application/json"),
    "/api/storage/upload": ("Upload an ISO or disk image (?name=…)", "storage", UPLOAD, "application/octet-stream"),
    "/api/docker/build-context": ("Upload a tar archive to build an image from", "docker", UPLOAD, "application/octet-stream"),
}


def openapi_document():
    handlers = {method: (getattr(Handler, method).__doc__ or "").strip().split("\n")[0]
                for table in (ACCOUNT_ACTIONS, LOCAL_ACTIONS, DNS_ACTIONS) for method in table.values()}
    return openapi.build({
        "FIELD_TYPES": FIELD_TYPES, "AUDITED": AUDITED, "PREVIEWED": PREVIEWED, "GET_ROUTES": GET_ROUTES,
        "AGENT_ACTIONS": AGENT_ACTIONS, "STORAGE_ACTIONS": STORAGE_ACTIONS, "BACKUP_ACTIONS": BACKUP_ACTIONS,
        "DOCKER_ACTIONS": DOCKER_ACTIONS, "HOST_ACTIONS": HOST_ACTIONS, "VM_ACTIONS": VM_ACTIONS,
        "ACCOUNT_ACTIONS": ACCOUNT_ACTIONS, "LOCAL_ACTIONS": LOCAL_ACTIONS, "DNS_ACTIONS": DNS_ACTIONS,
        "ALERT_ACTIONS": ALERT_ACTIONS, "ROUTER_ACTIONS": ROUTER_ACTIONS, "OTHER_POSTS": OTHER_POSTS, "DOCS": handlers})


def reset_sign_in(state_dir):
    path = Path(state_dir) / "auth.json"
    if not path.exists():
        print(f"There's no sign-in account in {state_dir}.")
        return
    path.unlink()
    # The owners' API tokens go too, so they don't come back to life with the next account.
    (Path(state_dir) / "api-tokens.json").unlink(missing_ok=True)
    print("The sign-in accounts were removed. KVM Edge now answers only on its local address, without sign-in,\n"
          "until you create a new owner account. Restart the UI to end existing sessions:\n"
          "    sudo systemctl restart kvm-edge-ui")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--state-dir", type=Path, default=ROOT / "state")
    parser.add_argument("--agent-socket", type=Path, default=Path("/run/kvm-edge/agent.sock"),
                        help="The apply agent's socket. Without an agent, the UI exports bundles instead.")
    parser.add_argument("--openapi", action="store_true", help="Print the API's OpenAPI description and exit.")
    parser.add_argument("--reset-sign-in", action="store_true",
                        help="Remove every sign-in account (if the owners have lost their passwords or authenticators) and exit.")
    args = parser.parse_args()
    if args.openapi:
        print(json.dumps(openapi_document(), indent=2))
        return
    if args.reset_sign_in:
        reset_sign_in(args.state_dir)
        return
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        setup(server, args.state_dir, args.agent_socket)
        server.watcher.start()
        server.metrics.start()
        server.alerting.start()
        server.schedules.start()
        print(f"KVM Edge listening on http://127.0.0.1:{server.server_port}", flush=True)

        def stopping(_signal, _frame):
            raise KeyboardInterrupt  # systemd's stop: end serving, and keep the usage history.
        signal.signal(signal.SIGTERM, stopping)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            try:
                server.metrics.save()
            except OSError as error:
                print(f"Usage history couldn't be saved: {error}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
