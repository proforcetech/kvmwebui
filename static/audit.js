// The Audit page: who changed what on this host, and how it went. The UI records each change asked
// of it, and the agent how each background task ended; this page shows both, newest first.

import { esc, store } from "./api.js";
import { heading } from "./views.js";

const ACTIONS = {
  "config.save": "Save the configuration", "config.apply": "Apply a revision", "config.confirm": "Confirm a revision",
  "config.rollback": "Roll back a revision", "config.restore": "Restore an earlier revision",
  "config.export": "Download the configuration bundle",
  "session.sign-in": "Sign in: password", "session.second-factor": "Sign in: second factor", "session.sign-out": "Sign out",
  "account.create": "Create the sign-in account", "account.password": "Change the password",
  "account.authenticator-start": "Start moving two-factor sign-in", "account.authenticator": "Move two-factor sign-in to a new phone",
  "account.recovery-codes": "Make new recovery codes", "account.delete": "Delete the sign-in account",
  "user.invite": "Invite someone", "user.withdraw": "Withdraw an invitation", "user.role": "Change someone's role",
  "user.remove": "Remove someone's account", "user.accept-invite": "Make an invited account",
  "token.create": "Make an API token", "token.rotate": "Rotate an API token", "token.revoke": "Revoke an API token",
  "dns.connect": "Connect the DNS provider", "dns.disconnect": "Disconnect the DNS provider",
  "dns.follow": "Change following the public address", "dns.update": "Update public DNS records",
  "certificate.renew": "Renew an origin certificate",
  "host.power": "Restart or shut down the host",
  "router.detect": "Detect the router", "router.check": "Check the router's port forwards",
  "pool.create": "Create a storage pool", "pool.start": "Start a storage pool", "pool.remove": "Remove a storage pool",
  "volume.create": "Create a volume", "volume.delete": "Delete a volume", "volume.download": "Download into storage",
  "volume.checksum": "Work out a checksum",
  "volume.upload": "Upload into storage", "volume.cancel": "Cancel a download or upload",
  "volume.cloud-image": "Download a cloud image",
  "backup.passphrase": "Set the backup passphrase", "backup.settings": "Change backup settings",
  "backup.alerts": "Change backup alerts", "backup.alerts-test": "Send a test alert",
  "backup.destination-save": "Save a backup destination", "backup.destination-remove": "Remove a backup destination",
  "backup.schedule-save": "Save a backup schedule", "backup.schedule-remove": "Remove a backup schedule",
  "backup.run": "Back up now", "backup.run-stacks": "Back up stacks now", "backup.run-volumes": "Back up volumes now",
  "backup.restore-volume": "Restore a volume", "backup.verify": "Verify a backup",
  "backup.restore-stack": "Restore a stack as a new one", "backup.replace-stack": "Replace a stack with its backup",
  "backup.rehearse-stack": "Rehearse a stack's restore", "backup.cancel": "Cancel a backup or restore", "backup.delete": "Delete a backup",
  "backup.restore": "Restore a backup",
  "container.action": "Change a container", "container.create": "Create a container",
  "container.reveal": "Show a container's environment", "container.spec": "Read a container's settings to change them",
  "network.create": "Create a Docker network", "network.remove": "Remove a Docker network",
  "network.connect": "Connect a container to a network", "network.disconnect": "Disconnect a container from a network",
  "docker-volume.create": "Create a Docker volume", "docker-volume.remove": "Delete a Docker volume",
  "container.rename": "Rename a container", "container.recreate": "Recreate a container", "container.rollback": "Roll a container back", "container.shell": "Open a shell in a container",
  "image.pull": "Pull an image", "image.remove": "Remove an image", "docker.prune": "Prune Docker",
  "stack.rollback": "Roll a stack back", "stack.adopt": "Adopt a Compose project",
  "stack.service": "Act on a stack's service", "stack.backup-settings": "Choose what a stack's backups hold",
  "stack.git-deploy": "Deploy a stack from Git", "stack.git-unlink": "Unlink a stack from Git", "image.tag": "Tag an image", "image.check-updates": "Check images for updates", "image.push": "Push an image",
  "registry.login": "Sign in to a registry", "registry.logout": "Sign out of a registry",
  "stack.save": "Save a stack", "stack.action": "Change a stack", "stack.remove": "Remove a stack",
  "stack.restore": "Restore a removed stack", "stack.delete-kept": "Delete a removed stack's kept files",
  "agent.maintenance": "Hold new tasks back, or let them start",
  "vm.create": "Create a VM", "vm.power": "Start or stop a VM", "vm.settings": "Change a VM's settings",
  "vm.delete": "Delete a VM", "vm.disk-add": "Add a disk", "vm.disk-resize": "Resize a disk", "vm.disk-detach": "Detach a disk", "vm.host-disk": "Give a VM a host disk", "vm.host-usb": "Give a VM a USB device", "vm.host-pci": "Give a VM a PCI device", "host.pci-reattach": "Give a PCI device back to the host", "vm.hostdev": "Remove or reconnect a host device",
  "vm.disk-settings": "Change a disk's settings", "vm.cdrom": "Change a CD-ROM", "vm.cdrom-remove": "Remove a CD-ROM drive", "vm.boot": "Change the boot order", "vm.device": "Change a VM's device",
  "vm.nic-add": "Add a network card", "vm.nic-remove": "Remove a network card",
  "vm.nic-move": "Move a network card", "vm.nic-settings": "Change a network card's settings",
  "vm.clipboard": "Turn console copy and paste on or off", "vm.boot-once": "Start a VM once from a device",
  "vm.firmware": "Change a VM's firmware or machine type", "vm.snapshot-create": "Take a snapshot", "vm.snapshot-revert": "Revert to a snapshot",
  "vm.snapshot-delete": "Delete a snapshot", "vm.console": "Open a VM's console",
  "task.cancel": "Cancel a task", "audit.export": "Export the audit log",
};
const TASKS = {
  pull: "Image pull", stack: "Stack", download: "Download", upload: "Upload", backup: "Backup", restore: "Restore",
};
const RESULTS = {
  ok: ["good", "Done"], refused: ["warning", "Refused"], denied: ["bad", "Denied"], failed: ["bad", "Failed"],
  done: ["good", "Done"], cancelled: ["warning", "Cancelled"], interrupted: ["warning", "Interrupted"],
};
const PLACES = { vm: id => `#guests/${id}`, task: () => "#tasks", destination: () => "#backups", schedule: () => "#backups",
  backup: () => "#backups", container: () => "#containers", stack: () => "#containers", image: () => "#containers",
  pool: () => "#storage", volume: () => "#storage", config: () => "#deploy" };
const TYPES = { vm: "VM", config: "Revision", pool: "Pool", volume: "Volume", destination: "Destination",
  schedule: "Schedule", backup: "Backup", container: "Container", stack: "Stack", image: "Image", task: "Task",
  hostname: "Hostname" };

export const AUDIT_FILTERS = ["q", "outcome", "actor", "action", "resource", "since", "until"];

// Who did it, in words. The local address is the SSH tunnel, or someone on the host itself.
export function actorLabel(actor) {
  if (!actor) return "";
  const via = actor.via === "remote" ? `remote access${actor.address ? `, ${actor.address}` : ""}`
    : actor.via === "local" ? "SSH tunnel or on the host" : "";
  if (actor.kind === "user") return `${actor.name}${via ? ` (${via})` : ""}`;
  if (actor.kind === "token") return `API token ${actor.name || ""}${via ? ` (${via})` : ""}`;
  if (actor.kind === "local") return "Local address (SSH tunnel or on the host)";
  if (actor.kind === "visitor") return `Not signed in${via ? ` (${via})` : ""}`;
  if (actor.kind === "schedule") return `Schedule ${actor.name || ""}`.trim();
  return "KVM Edge";
}

function when(text) {
  return new Date(text).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

function what(event) {
  if (event.action.startsWith("task.") && event.action !== "task.cancel") {
    const kind = TASKS[event.action.slice(5)] || "Task";
    return `<strong>${esc(event.details?.title || kind)}</strong><br><small class="muted">${esc(kind)} finished</small>`;
  }
  const label = ACTIONS[event.action] || event.action;
  return `<strong>${esc(label)}</strong><br><small class="muted">${esc(event.action)}</small>`;
}

function resource(event) {
  const item = event.resource;
  if (!item || (!item.id && !item.name)) return "";
  const text = `${TYPES[item.type] || item.type} ${item.name || item.id}`;
  const place = PLACES[item.type]?.(item.id);
  return place && item.id ? `<a href="${esc(place)}">${esc(text)}</a>` : esc(text);
}

function details(event) {
  const shown = Object.entries(event.details || {}).filter(([key]) => key !== "title" && key !== "notes");
  const parts = shown.map(([key, value]) => `${key.replace(/^[a-z]+\./, "")}: ${typeof value === "object" ? JSON.stringify(value) : value}`);
  return parts.length ? `<br><small class="muted">${esc(parts.join(" · "))}</small>` : "";
}

function result(event) {
  const [tone, label] = event.task && event.outcome === "ok" ? ["neutral", "Started"] : RESULTS[event.outcome] || ["neutral", event.outcome];
  const notes = event.details?.notes?.length ? `<br><small class="muted">${esc(event.details.notes.join(" "))}</small>` : "";
  const why = event.error ? ` <small>${esc(event.error)}</small>` : "";
  const task = event.task && !event.action.startsWith("task.") ? ' <a href="#tasks"><small>Tasks</small></a>' : "";
  return `<span class="badge ${tone}">${esc(label)}</span>${task}${why}${notes}`;
}

function related(event) {
  const id = event.request || event.task;
  if (!id) return "";
  return `<button class="text-button" type="button" data-action="audit-related" data-id="${esc(id)}"
    title="Show the events for this request and the task it started">Related</button>`;
}

function filtersForm(filters) {
  const value = name => esc(filters[name] || "");
  const outcomes = [["", "Any result"], ["ok", "Done"], ["refused", "Refused"], ["denied", "Denied"], ["failed", "Failed"],
    ["done", "Task done"], ["cancelled", "Cancelled"], ["interrupted", "Interrupted"]];
  return `<form id="audit-filters" class="panel audit-filters">
    <div class="field"><label for="audit-q">Search</label>
      <input id="audit-q" name="q" type="search" value="${value("q")}" placeholder="VM name, action, address…" spellcheck="false"></div>
    <div class="field"><label for="audit-actor">Who</label>
      <input id="audit-actor" name="actor" value="${value("actor")}" placeholder="A username or token, or user, token, local…" spellcheck="false"></div>
    <div class="field"><label for="audit-action">Action</label>
      <input id="audit-action" name="action" value="${value("action")}" placeholder="vm, or vm.power…" spellcheck="false"></div>
    <div class="field"><label for="audit-resource">On</label>
      <input id="audit-resource" name="resource" value="${value("resource")}" placeholder="A VM's name or ID, or vm, stack…" spellcheck="false"></div>
    <div class="field"><label for="audit-outcome">Result</label>
      <select id="audit-outcome" name="outcome">${outcomes.map(([option, text]) =>
        `<option value="${option}"${option === (filters.outcome || "") ? " selected" : ""}>${text}</option>`).join("")}</select></div>
    <div class="field"><label for="audit-since">From</label><input id="audit-since" name="since" type="date" value="${value("since")}"></div>
    <div class="field"><label for="audit-until">To</label><input id="audit-until" name="until" type="date" value="${value("until")}"></div>
    <div class="audit-buttons"><button class="button primary" type="submit">Filter</button>
      <button class="button" type="button" data-action="audit-clear">Clear</button></div>
  </form>`;
}

// The query for /api/audit: dates are the browser's days, sent as the times they start and end.
export function auditQuery(filters, extra = {}) {
  const query = new URLSearchParams();
  for (const name of AUDIT_FILTERS) {
    const value = (filters[name] || "").trim();
    if (!value) continue;
    if (name === "since") query.set(name, new Date(`${value}T00:00:00`).toISOString());
    else if (name === "until") query.set(name, new Date(`${value}T23:59:59.999`).toISOString());
    else query.set(name, value);
  }
  for (const [name, value] of Object.entries(extra)) if (value) query.set(name, value);
  return query.toString();
}

function table(events) {
  const rows = events.map(event => `<tr>
      <td>${esc(when(event.at))}</td>
      <td>${esc(actorLabel(event.actor))}</td>
      <td>${what(event)}${details(event)}</td>
      <td>${resource(event)}</td>
      <td>${result(event)}</td>
      <td class="row-actions">${related(event)}</td>
    </tr>`).join("");
  return `<div class="table-wrap"><table class="audit"><thead><tr><th scope="col">When</th><th scope="col">Who</th>
    <th scope="col">What</th><th scope="col">On</th><th scope="col">Result</th><th scope="col"><span class="sr-only">Related</span></th>
    </tr></thead><tbody>${rows}</tbody></table></div>`;
}

export function auditPage() {
  const filters = store.auditFilters || {};
  const exportLink = kind => `<a class="button" href="/api/audit?${esc(auditQuery(filters, { format: kind }))}">Export ${kind === "csv" ? "CSV" : "JSON lines"}</a>`;
  const title = heading("Audit log", "Who changed what on this host, and how it went: each change asked of KVM Edge, sign-ins, "
    + "and how each background task ended. Passwords, keys, tokens, Compose files and environment values are never recorded.",
  `${exportLink("csv")} ${exportLink("jsonl")}`);
  const state = store.audit;
  if (!state) return `${title}${filtersForm(filters)}<p class="state-line muted">Loading the audit log…</p>`;
  const agentNote = state.agent && !state.agent.available
    ? `<div class="callout warn">Only the UI's own events are shown: ${esc(state.agent.reason)} How tasks ended is kept by KVM Edge's agent.</div>` : "";
  const error = state.error ? `<div class="callout bad">${esc(state.error)}</div>` : "";
  const filtered = AUDIT_FILTERS.some(name => filters[name]);
  const events = state.events || [];
  const body = events.length ? table(events)
    : `<p class="muted-pad">${filtered ? "No events match these filters." : "Nothing has been recorded yet."}</p>`;
  return `${title}${filtersForm(filters)}${error}${agentNote}
    <section class="panel"><div class="panel-head"><div><h2>Events</h2><p>Newest first${filtered ? ", filtered" : ""}.</p></div>
      <button class="text-button" type="button" data-action="audit-refresh">Refresh</button></div>
      ${body}
      ${state.next ? `<div class="panel-foot"><button class="button" type="button" data-action="audit-more"${state.loading ? " disabled" : ""}>Older events</button></div>` : ""}
    </section>`;
}
