// Backups: the passphrase, destinations, schedules, and what's running, plus each destination's backups.
// Every value from the agent or a destination passes through esc().

import { esc, feature, lacks, store } from "./api.js";
import { button, heading } from "./views.js";
import { formatBytes } from "./vms.js";

export const DESTINATION_KINDS = {
  local: "Directory on this host",
  sftp: "SFTP server",
  ftp: "FTP server",
  s3: "S3-compatible storage",
};

// Endpoints and regions people commonly use, to fill in for them.
export const S3_PROVIDERS = {
  aws: { label: "Amazon S3", endpoint: "https://s3.us-east-1.amazonaws.com", region: "us-east-1" },
  wasabi: { label: "Wasabi", endpoint: "https://s3.us-east-1.wasabisys.com", region: "us-east-1" },
  linode: { label: "Akamai (Linode) Object Storage", endpoint: "https://us-east-1.linodeobjects.com", region: "us-east-1" },
  b2: { label: "Backblaze B2", endpoint: "https://s3.us-west-004.backblazeb2.com", region: "us-west-004" },
  r2: { label: "Cloudflare R2", endpoint: "https://ACCOUNT_ID.r2.cloudflarestorage.com", region: "auto" },
  other: { label: "Other (MinIO, Ceph, …)", endpoint: "", region: "us-east-1" },
};

export const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

export function destinationById(id) {
  return store.backups?.destinations.find(item => item.id === id);
}

export function where(destination) {
  if (!destination) return "a removed destination";
  const port = (standard) => (destination.port && destination.port !== standard ? `:${destination.port}` : "");
  switch (destination.kind) {
    case "local": return destination.path;
    case "sftp": return `${destination.user}@${destination.host}${port(22)}:${destination.path || "~"}`;
    case "ftp": return `${destination.tls ? "ftps" : "ftp"}://${destination.user}@${destination.host}${port(21)}/${destination.path}`;
    default: return `${destination.bucket}/${destination.prefix || ""} at ${destination.endpoint.replace(/^https?:\/\//, "")}`;
  }
}

function when(text) {
  return text ? new Date(text).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";
}

export function scheduleWhen(schedule) {
  const day = schedule.frequency === "weekly" ? `${WEEKDAYS[schedule.weekday]}s` : "Daily";
  return `${day} at ${schedule.time}`;
}

function vmNames(uuids) {
  const byUuid = new Map((store.vms?.vms || []).map(vm => [vm.uuid, vm.name]));
  return uuids.map(uuid => byUuid.get(uuid) || `${uuid.slice(0, 8)} (removed)`);
}

// What a job or backup is of: a VM by its name, or "Stack shop".
function what(item) {
  const name = item.workload === "stack" ? `Stack ${item.stack || item.vm}`
    : item.workload === "volume" ? `Volume ${item.volume || item.vm}` : item.vm;
  if (item.kind === "verify") return `Verify ${item.vm}`;
  if (item.kind === "rehearse") return `Rehearse ${name}`;
  return item.kind === "restore" ? `Restore ${name}` : name;
}

function jobState(job) {
  if (job.state === "running") {
    const amount = job.done ? `${formatBytes(job.done)}${job.kind === "backup" ? " sent" : " received"}` : "";
    return `<span class="badge neutral">Running</span> ${esc(job.phase)}${amount ? ` · ${esc(amount)}` : ""}`;
  }
  if (job.state === "queued") return '<span class="badge neutral">Waiting</span>';
  if (job.state === "done") return `<span class="badge good">Done</span>${job.size ? ` ${esc(formatBytes(job.size))}` : ""}`;
  if (job.state === "cancelled") return '<span class="badge warning">Cancelled</span>';
  if (job.state === "interrupted") {
    return `<span class="badge warning">Interrupted</span> <small>${esc([job.error, ...(job.notes || [])].filter(Boolean).join(" "))}</small>`;
  }
  return `<span class="badge bad">Failed</span> <small>${esc(job.error || "")}</small>`;
}

export function runningBackups() {
  return (store.backups?.jobs || []).filter(job => ["queued", "running"].includes(job.state));
}

function toolsNotice(tools) {
  const lines = [];
  if (!tools.openssl) lines.push("<strong>openssl</strong> isn't installed, and backups are encrypted with it: <code>sudo apt install openssl</code>.");
  if (!tools.qemuImg) lines.push("<strong>qemu-img</strong> isn't installed, so shut-off VMs can't be backed up: <code>sudo apt install qemu-utils</code>.");
  if (!tools.zstd) lines.push("<strong>zstd</strong> isn't installed, so backups aren't compressed: <code>sudo apt install zstd</code>.");
  if (!tools.ssh) lines.push("<strong>ssh</strong> isn't installed, which SFTP destinations need: <code>sudo apt install openssh-client</code>.");
  if (lacks("backups.live")) lines.push(esc(feature("backups.live").reason));
  return lines.length ? `<div class="callout warning"><p>${lines.join("<br>")}</p></div>` : "";
}

function passphrasePanel(state) {
  if (!state.passphraseSet) {
    return `<div class="callout warning backup-passphrase"><p><strong>Set a passphrase to start.</strong> Every backup is
      encrypted with it before it leaves this host, so backups are safe on any storage. Restoring needs it, on this host or
      a new one. <strong>Keep a copy somewhere other than this host</strong>, such as a password manager: if it's lost, so
      are the backups.</p>
      <div class="heading-actions">${button("Set passphrase", "backup-passphrase", {}, "primary small")}</div></div>`;
  }
  return "";
}

function jobsPanel(state) {
  const jobs = state.jobs.filter(job => ["queued", "running"].includes(job.state) || job.finished);
  if (!jobs.length) return "";
  const rows = jobs.slice(0, 8).map(job => `<tr>
      <td><strong>${esc(what(job))}</strong>${job.name ? `<br><small class="muted">${esc(job.name)}</small>` : ""}</td>
      <td>${esc(job.destination)}</td>
      <td>${jobState(job)}${job.notes?.length ? `<br><small class="muted">${esc(job.notes.join(" "))}</small>` : ""}</td>
      <td class="row-actions">${["queued", "running"].includes(job.state)
        ? `<button class="text-button remove" type="button" data-action="backup-cancel" data-job="${esc(job.id)}">Cancel</button>` : ""}</td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Now</h2>
      <p>Backups and restores run one at a time, in the order they were asked for.</p></div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">What</th><th scope="col">Destination</th><th scope="col">State</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

function destinationsPanel(state) {
  const rows = state.destinations.map(item => `<tr>
      <td><a href="#backups/${esc(item.id)}"><strong>${esc(item.name)}</strong></a></td>
      <td>${esc(DESTINATION_KINDS[item.kind])}<br><small class="muted"><code>${esc(where(item))}</code>${item.limitMbps
        ? ` · up to ${esc(item.limitMbps)} Mbit/s` : ""}</small></td>
      <td class="row-actions"><a class="text-button" href="#backups/${esc(item.id)}">Backups</a>
        <button class="text-button" type="button" data-action="backup-destination-test" data-id="${esc(item.id)}">Test</button>
        <button class="text-button" type="button" data-action="backup-destination" data-id="${esc(item.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="backup-destination-remove" data-id="${esc(item.id)}">Remove</button></td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Destinations</h2>
      <p>Where backups go. Each backup is one encrypted file, with a small index beside it.</p></div>
      <div class="heading-actions">${button("Add destination", "backup-destination", {}, "small")}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Name</th><th scope="col">Where</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="3">No destinations yet. Add one: another disk, a NAS, an SFTP or FTP server, or S3-compatible storage.</td></tr>'}</tbody></table></div></section>`;
}

function schedulesPanel(state) {
  const rows = state.schedules.map(item => `<tr>
      <td><strong>${esc(item.name)}</strong><br><small class="muted">${esc(scheduleCovers(item))}</small></td>
      <td>${esc(scheduleWhen(item))}<br><small class="muted">Next ${esc(when(item.nextRun))}</small></td>
      <td>${esc(destinationById(item.destination)?.name || "—")}</td>
      <td>Last ${esc(item.keep)}${(item.fullEvery || 1) > 1 ? `<br><small class="muted">Full every ${esc(item.fullEvery)}</small>` : ""}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="backup-schedule" data-id="${esc(item.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="backup-schedule-remove" data-id="${esc(item.id)}">Remove</button></td>
    </tr>`).join("");
  const canAdd = state.passphraseSet && state.destinations.length;
  return `<section class="panel"><div class="panel-head"><div><h2>Schedules</h2>
      <p>Times are this host's. A backup the host was off for runs when it's back.</p></div>
      <div class="heading-actions">${canAdd ? button("Add schedule", "backup-schedule", {}, "small") : ""}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Schedule</th><th scope="col">When</th><th scope="col">To</th>
      <th scope="col">Keeps</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="5">${canAdd ? "No schedules yet." : "Set a passphrase and add a destination first."}</td></tr>`}</tbody></table></div></section>`;
}

function historyPanel(state) {
  const rows = state.history.slice(0, 15).map(item => `<tr>
      <td>${esc(when(item.finished || item.started))}</td>
      <td>${esc(what(item))}</td>
      <td>${esc(item.destination)}</td>
      <td>${jobState(item)}</td>
    </tr>`).join("");
  if (!rows) return "";
  return `<section class="panel"><div class="panel-head"><div><h2>History</h2></div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">When</th><th scope="col">What</th><th scope="col">Destination</th>
      <th scope="col">Result</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

export const ALERT_FORMATS = { json: "JSON", slack: "Slack or Mattermost", discord: "Discord", ntfy: "ntfy" };

// "a", "a and b", "a, b and c".
function listed(items) {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

function lastAlert(last) {
  const problems = Object.entries(last.results).filter(([, error]) => error);
  const outcome = problems.length
    ? problems.map(([channel, error]) => `${channel === "webhook" ? "the webhook" : "the email"} failed: ${esc(error)}`).join(" ")
    : "sent.";
  return `<p class="${problems.length ? "error-text" : "muted"}">Last alert, about ${esc(last.vm)}, ${esc(when(last.at))}: ${outcome}</p>`;
}

function alertsPanel(state) {
  const { webhook, email, manual, successes, last } = state.alerts;
  const channels = [webhook && `a ${ALERT_FORMATS[webhook.format]} webhook at ${webhook.host}`,
    email && `email to ${email.to.join(", ")}`].filter(Boolean);
  const which = ["failed scheduled backups", manual && "failed backups made by hand",
    successes && "every scheduled backup that finishes"].filter(Boolean);
  const lastLine = last ? lastAlert(last) : "";
  return `<section class="panel"><div class="panel-head"><div><h2>Alerts</h2>
      <p>${channels.length ? `Alerts go to ${esc(channels.join(" and "))}, for ${esc(listed(which))}.`
        : "Get a message when a scheduled backup fails: by webhook (Slack, Discord, ntfy, or your own), by email, or both."}</p>
      ${lastLine}</div>
      <div class="heading-actions">${channels.length ? button("Send a test", "backup-alerts-test", {}, "small") : ""}
        ${button(channels.length ? "Change alerts" : "Set up alerts", "backup-alerts", {}, "small")}</div></div></section>`;
}

export function alertsBody(field, selectField, checkField, alerts) {
  const webhook = alerts.webhook, email = alerts.email;
  return `${checkField({ scope: "ba", name: "webhookOn", label: "Send to a webhook", checked: Boolean(webhook) })}
    <div class="wide field-group" data-alert="webhook"${webhook ? "" : " hidden"}>
      ${selectField({ scope: "ba", name: "format", label: "Format", value: webhook?.format || "slack",
        options: Object.entries(ALERT_FORMATS) })}
      ${field({ scope: "ba", name: "url", label: "Webhook URL", wide: true, maxlength: 1024, optional: Boolean(webhook),
        placeholder: webhook ? `Unchanged (${webhook.host})` : "https://hooks.slack.com/services/…",
        hint: "Slack, Mattermost and Discord give one when you add an incoming webhook to a channel; for ntfy, it's the topic's URL, such as https://ntfy.sh/your-topic. Kept on this host: the page only shows its server." })}
      ${checkField({ scope: "ba", name: "signed", label: "Sign each message", checked: Boolean(webhook?.signed),
        hint: "For a receiver of your own: each message carries <code>X-KVM-Edge-Timestamp</code> and <code>X-KVM-Edge-Signature</code>, an HMAC-SHA256 of the timestamp, a dot and the body, with a secret made here and shown once." })}
      ${webhook?.signed ? checkField({ scope: "ba", name: "newSecret", label: "Make a new signing secret",
        hint: "The old one stops working at once." }) : ""}
    </div>
    ${checkField({ scope: "ba", name: "emailOn", label: "Send an email", checked: Boolean(email) })}
    <div class="wide field-group" data-alert="email"${email ? "" : " hidden"}>
      ${field({ scope: "ba", name: "host", label: "Mail server", value: email?.host || "", placeholder: "smtp.example.com" })}
      ${selectField({ scope: "ba", name: "security", label: "Encryption", value: email?.security || "starttls",
        options: [["starttls", "STARTTLS (port 587)"], ["tls", "TLS (port 465)"], ["none", "None (your own network only)"]] })}
      ${field({ scope: "ba", name: "port", label: "Port", type: "number", value: email?.port || "", optional: true, placeholder: "Usual for the encryption" })}
      ${field({ scope: "ba", name: "user", label: "User", value: email?.user || "", optional: true, maxlength: 128, autocomplete: "off" })}
      ${field({ scope: "ba", name: "password", label: "Password", type: "password", optional: true, maxlength: 256,
        placeholder: email?.passwordSet ? "Unchanged" : "", autocomplete: "new-password",
        hint: "With Gmail or Microsoft 365, an app password." })}
      ${field({ scope: "ba", name: "sender", label: "From", value: email?.sender || "", placeholder: "kvm-edge@example.com", maxlength: 254 })}
      ${field({ scope: "ba", name: "to", label: "To", value: (email?.to || []).join(", "), wide: true, maxlength: 1300,
        placeholder: "you@example.com", hint: "Up to 5 addresses, separated by commas." })}
    </div>
    <p class="wide dialog-note">Failed scheduled backups always send an alert.</p>
    ${checkField({ scope: "ba", name: "manual", label: "Also when a backup made by hand fails", checked: alerts.manual })}
    ${checkField({ scope: "ba", name: "successes", label: "Also when a scheduled backup finishes",
      checked: alerts.successes, hint: "A daily message that all is well, so you notice if they stop." })}`;
}

export function showAlertFields(root) {
  for (const group of root.querySelectorAll("[data-alert]")) {
    group.hidden = !root.querySelector(`[name="${group.dataset.alert}On"]`).checked;
  }
}

function settingsPanel(state) {
  return `<section class="panel"><div class="panel-head"><div><h2>Settings</h2>
      <p>Disks are copied to the work directory first, then sent: it needs room for the largest VM's disks.
        Work directory: <code>${esc(state.workDir)}</code>.</p></div>
      <div class="heading-actions">${state.passphraseSet ? button("Change passphrase", "backup-passphrase", {}, "small") : ""}
        ${button("Change work directory", "backup-workdir", {}, "small")}</div></div></section>`;
}

export function backupsPage(destinationId) {
  const intro = "Full copies of your VMs, their disks and settings, encrypted on this host before they leave it.";
  const state = store.backups;
  if (!state) return `${heading("Backups", intro)}<p>Loading backups…</p>`;
  if (destinationId) return destinationPage(state, destinationId);
  const ready = state.passphraseSet && state.destinations.length;
  return `${heading("Backups", intro, ready ? button("Back up now", "backup-run", {}, "primary") : "")}
    ${toolsNotice(state.tools)}
    <div class="page-panels">
      ${passphrasePanel(state)}
      ${jobsPanel(state)}
      ${destinationsPanel(state)}
      ${schedulesPanel(state)}
      ${alertsPanel(state)}
      ${historyPanel(state)}
      ${settingsPanel(state)}
    </div>`;
}

function destinationPage(state, id) {
  const back = '<a class="back-link" href="#backups"><span aria-hidden="true">←</span> Backups</a>';
  const destination = destinationById(id);
  if (!destination) return `${back}${heading("Destination not found", "It may have been removed.")}`;
  const listing = store.backupList?.destination === id ? store.backupList : null;
  const scheduleName = tag => state.schedules.find(item => item.id.startsWith(tag))?.name || "A removed schedule";
  const rows = (listing?.backups || []).map(item => `<tr>
      <td><strong>${esc(what(item))}</strong></td>
      <td>${esc(when(item.created))}</td>
      <td>${item.schedule ? esc(scheduleName(item.schedule)) : "By hand"}${item.incremental
        ? '<br><small class="muted">Changes only</small>' : ""}</td>
      <td>${item.complete ? "" : '<span class="badge warning">Unfinished</span>'}</td>
      <td class="row-actions">${!item.complete ? "" : item.workload === "stack" ? `<button class="text-button" type="button"
        data-action="backup-stack-info" data-destination="${esc(id)}" data-name="${esc(item.name)}">Details</button>
        <button class="text-button" type="button" data-action="backup-restore-stack" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Restore as a new stack</button>
        <button class="text-button" type="button" data-action="backup-replace-stack" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Replace ${esc(item.stack || "")}</button>
        <button class="text-button" type="button" data-action="backup-rehearse-stack" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Rehearse</button>
        <button class="text-button" type="button" data-action="backup-restore-volume" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Restore a volume</button>`
        : item.workload === "volume" ? `<button class="text-button" type="button" data-action="backup-restore-volume"
        data-destination="${esc(id)}" data-name="${esc(item.name)}">Restore</button>`
        : `<button class="text-button" type="button" data-action="backup-restore"
        data-destination="${esc(id)}" data-name="${esc(item.name)}">Restore</button>`}
        ${item.complete ? `<button class="text-button" type="button" data-action="backup-verify" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Verify</button>` : ""}
        <button class="text-button remove" type="button" data-action="backup-delete" data-destination="${esc(id)}"
        data-name="${esc(item.name)}">Delete</button></td>
    </tr>`).join("");
  const body = store.backupList?.error && store.backupList.destination === id
    ? `<p class="muted-pad">${esc(store.backupList.error)}</p>`
    : !listing ? '<p class="muted-pad">Reading the destination…</p>'
      : `<div class="table-wrap"><table><thead><tr><th scope="col">What</th><th scope="col">Made</th><th scope="col">By</th>
          <th scope="col"><span class="sr-only">State</span></th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${rows || '<tr><td colspan="5">No backups here yet.</td></tr>'}</tbody></table></div>`;
  return `${back}${heading(esc(destination.name), `${esc(DESTINATION_KINDS[destination.kind])}: <code>${esc(where(destination))}</code>`,
    button("Refresh", "backup-list", { id }, "small"))}
    <section class="panel"><div class="panel-head"><div><h2>Backups here</h2>
      <p>Restoring makes a new VM from a backup, shut off, with its disks in a storage pool you choose. Unfinished backups
        stopped part-way and can't be restored. A volume's backup, or one of a stack's volumes, restores as a new
        volume; restoring whole stacks comes in a later version.</p></div></div>${body}</section>`;
}

// ---------- dialogs' contents

export function passphraseBody(field, set) {
  return `${set ? field({ scope: "bp", name: "current", label: "Current passphrase", type: "password", wide: true,
      autocomplete: "current-password" }) : ""}
    ${field({ scope: "bp", name: "passphrase", label: set ? "New passphrase" : "Passphrase", type: "password", wide: true,
      autocomplete: "new-password", maxlength: 1024, hint: "At least 12 characters. Several unrelated words are easy to remember and hard to guess." })}
    ${field({ scope: "bp", name: "confirm", label: "Type it again", type: "password", wide: true, autocomplete: "new-password", maxlength: 1024 })}
    <p class="wide dialog-note">This host keeps the passphrase, readable by root only, so scheduled backups can run.
      ${set ? "Backups already made still need the old passphrase to restore." : ""}
      <strong>Store a copy elsewhere:</strong> restoring on a new host needs it, and nobody can recover it.</p>`;
}

export function destinationBody(field, selectField, checkField, destination) {
  const value = key => destination?.[key] ?? "";
  const kind = destination?.kind || "local";
  return `${selectField({ scope: "bd", name: "kind", label: "Kind", wide: true, value: kind,
      options: Object.entries(DESTINATION_KINDS).filter(([key]) => !destination || key === kind) })}
    ${field({ scope: "bd", name: "name", label: "Name", value: value("name"), wide: true, placeholder: "NAS, Offsite…", maxlength: 64 })}
    <div class="wide field-group" data-kind="local">
      ${field({ scope: "bd", name: "path", label: "Directory", value: destination?.kind === "local" ? value("path") : "",
        placeholder: "/mnt/backups", wide: true, maxlength: 255,
        hint: "Another disk, or a network share (NFS, SMB) mounted on this host, so backups survive this host's disk failing. Not a home directory." })}
    </div>
    <div class="wide field-group" data-kind="sftp ftp">
      ${field({ scope: "bd", name: "host", label: "Server", value: value("host"), placeholder: "backup.example.com" })}
      ${field({ scope: "bd", name: "port", label: "Port", type: "number", value: value("port"), optional: true,
        placeholder: kind === "ftp" ? "21" : "22" })}
      ${field({ scope: "bd", name: "user", label: "User", value: value("user"), maxlength: 128 })}
      ${field({ scope: "bd", name: "remote", label: "Directory on the server", value: destination?.kind !== "local" ? value("path") : "",
        optional: true, placeholder: "backups/kvm", hint: "Relative to the user's home, unless it starts with /. It must exist." })}
    </div>
    <div class="wide field-group" data-kind="sftp">
      <div class="wide sftp-key" data-host-key>${destination?.hostKeys ? `<p class="dialog-note">Server key confirmed:
        <code>${esc(destination.hostKeys[0].split(" ")[0])}</code>. Check again if the server was reinstalled.</p>` : ""}
        ${button(destination?.hostKeys ? "Check the server's key again" : "Check the server's key", "backup-host-keys", {}, "small")}</div>
      <p class="wide dialog-note">KVM Edge logs in with a key of its own, which it shows you once the destination is saved.
        Add it to the user's <code>~/.ssh/authorized_keys</code> on the server.</p>
    </div>
    <div class="wide field-group" data-kind="ftp">
      ${field({ scope: "bd", name: "password", label: "Password", type: "password", optional: Boolean(destination?.passwordSet),
        placeholder: destination?.passwordSet ? "Unchanged" : "", autocomplete: "new-password", maxlength: 256 })}
      ${checkField({ scope: "bd", name: "tls", label: "Use TLS (FTPS)", checked: destination ? destination.tls : true,
        hint: "Without it, the password crosses the network readable. The backups are encrypted either way." })}
      ${checkField({ scope: "bd", name: "verify", label: "Check the server's certificate", checked: destination ? destination.verify : true,
        hint: "Turn off only for your own server with a self-signed certificate." })}
    </div>
    <div class="wide field-group" data-kind="s3">
      ${destination ? "" : selectField({ scope: "bd", name: "provider", label: "Provider", wide: true, value: "aws",
        options: Object.entries(S3_PROVIDERS).map(([key, item]) => [key, item.label]),
        hint: "Fills in a typical endpoint and region: change them to your bucket's." })}
      ${field({ scope: "bd", name: "endpoint", label: "Endpoint", value: value("endpoint") || S3_PROVIDERS.aws.endpoint, wide: true,
        maxlength: 255, hint: "https://, or http:// for storage on your own network such as MinIO." })}
      ${field({ scope: "bd", name: "region", label: "Region", value: value("region") || S3_PROVIDERS.aws.region, maxlength: 40 })}
      ${field({ scope: "bd", name: "bucket", label: "Bucket", value: value("bucket"), maxlength: 63, placeholder: "my-kvm-backups" })}
      ${field({ scope: "bd", name: "prefix", label: "Folder in the bucket", value: value("prefix"), optional: true, placeholder: "kvm-edge" })}
      ${selectField({ scope: "bd", name: "addressing", label: "Addressing", value: value("addressing") || "auto",
        options: [["auto", "Automatic"], ["path", "Path-style"], ["virtual", "Virtual-hosted"]],
        hint: "Automatic uses virtual-hosted for Amazon, path-style for the rest." })}
      ${field({ scope: "bd", name: "accessKey", label: "Access key ID", value: value("accessKey"), maxlength: 128 })}
      ${field({ scope: "bd", name: "secretKey", label: "Secret access key", type: "password", optional: Boolean(destination?.secretKeySet),
        placeholder: destination?.secretKeySet ? "Unchanged" : "", autocomplete: "new-password", maxlength: 256,
        hint: "Use keys for this bucket only, allowed to list, read, write and delete objects." })}
    </div>
    ${field({ scope: "bd", name: "limitMbps", label: "Speed limit", type: "number", value: value("limitMbps"), optional: true,
      min: 0.1, max: 100000, step: 0.1, placeholder: "No limit", after: '<span class="input-suffix">Mbit/s</span>',
      hint: "Backups to and restores from here go no faster, on average, so they leave room for other traffic. Your connection's upload speed is a guide: use about half of it to keep the rest usable." })}`;
}

export function showDestinationKind(root) {
  const kind = root.querySelector('[name="kind"]').value;
  for (const group of root.querySelectorAll("[data-kind]")) {
    const shown = group.dataset.kind.split(" ").includes(kind);
    group.hidden = !shown;
  }
}

export function hostKeysBody(keys) {
  return `<p class="wide">The server answered with ${keys.length > 1 ? "these keys" : "this key"}. Compare the fingerprint with
      the one your provider shows, or with <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> on the server.</p>
    <ul class="wide key-list">${keys.map(key => `<li><code>${esc(key.type)}</code> <code>${esc(key.fingerprint)}</code></li>`).join("")}</ul>
    <label class="wide check-inline"><input type="checkbox" name="trust"> <span>This is the server's key</span></label>`;
}

export function scheduleBody(field, selectField, checkField, schedule, vms) {
  const chosen = new Set(schedule?.vms || []);
  return `${field({ scope: "bs", name: "name", label: "Name", value: schedule?.name || "Nightly", wide: true, maxlength: 64 })}
    ${selectField({ scope: "bs", name: "destination", label: "Back up to", wide: true, value: schedule?.destination,
      options: store.backups.destinations.map(item => [item.id, item.name]) })}
    ${checkField({ scope: "bs", name: "all", label: "All VMs, including ones added later", checked: schedule ? schedule.all : true })}
    <fieldset class="wide vm-choices" data-vms><legend>VMs</legend>
      ${vms.map(vm => `<label class="check-inline"><input type="checkbox" name="vm" value="${esc(vm.uuid)}"${chosen.has(vm.uuid) ? " checked" : ""}>
        <span>${esc(vm.name)}</span></label>`).join("") || '<p class="muted">No VMs on this host.</p>'}</fieldset>
    ${checkField({ scope: "bs", name: "allStacks", label: "All Compose stacks, including ones added later", checked: Boolean(schedule?.allStacks) })}
    ${stackChoices(store.backups.stacks || [], schedule?.stacks || [], "data-stacks")}
    ${selectField({ scope: "bs", name: "frequency", label: "How often", value: schedule?.frequency || "daily",
      options: [["daily", "Every day"], ["weekly", "Once a week"]] })}
    ${selectField({ scope: "bs", name: "weekday", label: "On", value: String(schedule?.weekday ?? 6),
      options: WEEKDAYS.map((day, index) => [String(index), day]) })}
    ${field({ scope: "bs", name: "time", label: "At", type: "time", value: schedule?.time || "03:30",
      hint: "This host's time." })}
    ${field({ scope: "bs", name: "keep", label: "Keep the last", type: "number", value: schedule?.keep ?? 7, min: 1, max: 100,
      hint: "Backups of each VM this schedule made. Older ones are deleted, unless a newer one holds only the changes since them; ones made by hand are kept." })}
    ${field({ scope: "bs", name: "fullEvery", label: "A full backup every", type: "number", value: schedule?.fullEvery ?? 1, min: 1, max: 60,
      after: '<span class="input-suffix">backups</span>', hint: "1 makes each backup a full one. With more, the backups between hold only what changed since the one before: faster and smaller, but restoring one needs every backup back to the full one. Only for running VMs with qcow2 disks; others get full backups." })}`;
}

export function runBody(selectField, vms, chosen) {
  return `${selectField({ scope: "br", name: "destination", label: "Back up to", wide: true,
      value: store.backups.destinations[0]?.id, options: store.backups.destinations.map(item => [item.id, item.name]) })}
    <fieldset class="wide vm-choices"><legend>VMs</legend>
      ${vms.map(vm => `<label class="check-inline"><input type="checkbox" name="vm" value="${esc(vm.uuid)}"${chosen.includes(vm.uuid) ? " checked" : ""}>
        <span>${esc(vm.name)}</span></label>`).join("") || '<p class="muted">No VMs on this host.</p>'}</fieldset>
    ${(store.backups.stacks || []).length ? stackChoices(store.backups.stacks, chosen, "") : ""}
    <p class="wide dialog-note">Running VMs keep running: libvirt copies their disks as they were when the backup starts,
      with the guest's filesystems frozen for that moment when the QEMU guest agent answers. A shut-off VM can't be started
      while its disks are copied. A stack's backup is its files, the images it runs and its named volumes' files.</p>`;
}

// existing is the VM the backup was made from, when it's still on this host.
export function restoreBody(field, selectField, info, pools, name, existing = null) {
  const backup = info.backup;
  const size = backup.disks.reduce((total, disk) => total + (disk.size || 0), 0);
  const running = existing && !["shut-off", "crashed"].includes(existing.state);
  return `<p class="wide">${esc(backup.vm.name)}, backed up ${esc(when(backup.created))} from ${esc(backup.host)}
      (${esc(backup.consistency)}). Disks: ${backup.disks.map(disk => `<code>${esc(disk.target)}</code>`).join(", ")},
      ${esc(formatBytes(size))} in all.</p>
    ${existing ? `<fieldset class="wide choice-list"><legend>${esc(existing.name)} is still on this host</legend>
      <label class="check-inline"><input type="radio" name="how" value="new" checked> Restore a copy beside it, as a new VM</label>
      <label class="check-inline"><input type="radio" name="how" value="replace"> Replace ${esc(existing.name)} with the backup</label>
    </fieldset>
    <div class="wide callout warning" data-restore="replace" hidden>
      <p><strong>${esc(existing.name)}'s disks and settings are replaced by the backup's, and what changed since
        ${esc(when(backup.created))} is lost.</strong> They're only touched once the whole backup has been downloaded and checked.</p>
      ${running ? `<p><strong>Shut ${esc(existing.name)} off first.</strong> It's ${esc(existing.state.replace("-", " "))} now.</p>` : ""}
      <p>A VM with snapshots can't be replaced: delete them first.</p></div>` : ""}
    <div class="wide" data-restore="new">${field({ scope: "rs", name: "vmName", label: "Restore as", value: name, wide: true, maxlength: 64,
      hint: existing ? "The copy gets a new UUID and new MAC addresses, so both can run." : "It keeps the original's UUID and MAC addresses." })}</div>
    ${selectField({ scope: "rs", name: "pool", label: existing ? "New disks go into pool" : "Disks go into pool", wide: true, value: pools[0]?.name,
      options: pools.map(pool => [pool.name, `${pool.name} · ${pool.path} · ${formatBytes(pool.available)} free`]) })}
    ${info.chainProblem ? `<div class="wide callout bad">${esc(info.chainProblem)}</div>`
      : info.chain?.length ? `<p class="wide dialog-note">It holds only the changes since the backup before it. Restoring it downloads
      ${esc(info.chain.length + 1)} backups, ${esc(formatBytes(info.chain.reduce((total, item) => total + (item.size || 0), 0) + (backup.size || 0)))}
      in all, starting with the full one from ${esc(when(info.chain[0].created))}.</p>` : ""}
    ${info.passphraseMatches ? "" : field({ scope: "rs", name: "passphrase", label: "Passphrase it was made with", type: "password",
      wide: true, autocomplete: "off", hint: "This backup was made with a different passphrase from the current one." })}`;
}

function scheduleCovers(schedule) {
  const vms = schedule.all ? "All VMs" : schedule.vms.length ? vmNames(schedule.vms).join(", ") : "";
  const stacks = schedule.allStacks ? "all stacks" : (schedule.stacks || []).length ? `stacks ${schedule.stacks.join(", ")}` : "";
  const both = [vms, stacks].filter(Boolean).join("; ");
  return both.charAt(0).toUpperCase() + both.slice(1);
}

function stackChoices(stacks, chosen, mark) {
  return `<fieldset class="wide vm-choices" ${mark}><legend>Stacks</legend>
    ${stacks.map(name => `<label class="check-inline"><input type="checkbox" name="stack" value="${esc(name)}"${chosen.includes(name) ? " checked" : ""}>
      <span>${esc(name)}</span></label>`).join("") || '<p class="muted">No Compose stacks on this host.</p>'}</fieldset>`;
}

// What a stack's backup holds.
export function stackBackupBody(info) {
  const backup = info.backup;
  const images = (backup.images || []).map(item => `<tr><td>${esc(item.service || "—")}</td><td><code>${esc(item.image || "")}</code></td>
      <td>${item.digests.length ? item.digests.map(digest => `<code>${esc(digest)}</code>`).join("<br>") : '<span class="muted">Built here, or not from a registry</span>'}</td></tr>`).join("");
  return `<div class="wide"><p>Made ${esc(when(backup.created))} on ${esc(backup.host || "?")}, ${esc(formatBytes(backup.size || 0))} encrypted.
      ${info.passphraseMatches ? "" : "<strong>It was made with another passphrase.</strong>"}</p>
    <p><strong>Files:</strong> ${backup.files.map(name => `<code>${esc(name)}</code>`).join(", ")}${backup.profiles?.length ? ` · profiles ${backup.profiles.map(esc).join(", ")}` : ""}
      ${backup.revision ? ` · revision ${esc(backup.revision)}` : ""}</p>
    ${backup.source ? `<p><strong>From Git:</strong> <code>${esc(backup.source.url)}</code>, ${esc(backup.source.ref)} at <code>${esc((backup.source.commit || "").slice(0, 12))}</code></p>` : ""}
    ${images ? `<div class="table-wrap"><table><thead><tr><th scope="col">Service</th><th scope="col">Image</th><th scope="col">Digests</th></tr></thead><tbody>${images}</tbody></table></div>`
      : '<p class="muted">No containers were running from it, so no images are recorded.</p>'}
    ${backup.stoppedDuringCopy ? '<p><span class="badge good">Stopped while copied</span> Its containers were stopped while its data was copied.</p>' : ""}
    ${(backup.dumps || []).length ? `<p><strong>Database dumps:</strong> ${backup.dumps.map(item => `${esc(item.service)}
      <small class="muted">(${esc(item.label)}${item.member ? `, <code>${esc(item.member)}</code>, ${esc(formatBytes(item.bytes))}` : ""})</small>`).join(", ")}</p>` : ""}
    ${volumeRecords(backup.volumes || [])}
    ${(backup.binds || []).length ? `<p><strong>Bind mounts:</strong> ${backup.binds.map(item => `<code>${esc(item.source)}</code>
      <small class="muted">(${esc(item.files)} file${item.files === 1 ? "" : "s"}, ${esc(formatBytes(item.bytes || 0))})</small>`).join(", ")}</p>` : ""}
    ${backup.imageArchive ? `<p><strong>Images saved:</strong> ${backup.imageArchive.images.map(image => `<code>${esc(image)}</code>`).join(", ")}
      <small class="muted">(${esc(formatBytes(backup.imageArchive.bytes))})</small></p>` : ""}
    ${backup.revisions ? `<p class="muted">With its history's ${esc(backup.revisions)} revision${backup.revisions === 1 ? "" : "s"}, without their .env values.</p>` : ""}
    <p class="dialog-note">Restore one of its volumes as a new volume with <strong>Restore a volume</strong>. Restoring whole
      stacks comes in a later version.</p></div>`;
}

const COPIES = { live: "Copied while in use: its files may be from different moments, so not a consistent copy of a database",
  stopped: "No container was running from it" };

function volumeRecords(volumes) {
  if (!volumes.length) return '<p class="muted">No volumes\' data is in it.</p>';
  return `<div class="table-wrap"><table><thead><tr><th scope="col">Volume</th><th scope="col">Files</th><th scope="col">Copy</th></tr></thead><tbody>
    ${volumes.map(item => `<tr><td><strong>${esc(item.name)}</strong>${item.usedBy?.length ? `<br><small class="muted">used by ${esc(item.usedBy.join(", "))}</small>` : ""}</td>
      <td>${esc(item.files)} file${item.files === 1 ? "" : "s"} · ${esc(formatBytes(item.bytes || 0))}${item.changed ? `<br><small class="error-text">${esc(item.changed)} changed during the copy</small>` : ""}</td>
      <td><span class="badge ${item.consistency === "live" ? "warning" : "good"}">${item.consistency === "live" ? "Live" : "Not in use"}</span>
        <br><small class="muted">${esc(COPIES[item.consistency] || "")}</small></td></tr>`).join("")}</tbody></table></div>`;
}

// Restoring a stack's backup as a new stack beside the original: the name first, then what a preview shows.
export function stackRestoreBody(field, info) {
  const stack = info.backup.stack?.name || "stack";
  return `${field({ scope: "sr", name: "newName", label: "As the new stack", value: `${stack}-restored`, maxlength: 63,
      hint: "A new Compose project, with its own network and volumes. The original isn't touched." })}
    ${info.passphraseMatches ? "" : field({ scope: "sr", name: "passphrase", label: "Passphrase it was made with",
      type: "password", wide: true, hint: "It was made with another passphrase than this host's." })}
    <div class="wide" data-restore-preview><p class="dialog-note">Preview first: it reads the start of the backup and
      shows what the new stack would have, changing nothing.</p></div>`;
}

// rows: the ports of the first preview, before any change; asked: the host ports changed since, by key.
export function stackRestorePreview(seen, rows, asked) {
  const plan = seen.plan;
  const now = Object.fromEntries(seen.ports.map(item => [item.key, item]));
  const list = (items, show) => items.length ? `<ul>${items.map(item => `<li>${show(item)}</li>`).join("")}</ul>` : "";
  const ports = rows.length ? `<p><strong>Published ports</strong></p>
    <div class="table-wrap"><table><thead><tr><th scope="col">Service</th><th scope="col">Container port</th>
      <th scope="col">Host port</th><th scope="col"><span class="sr-only">State</span></th></tr></thead><tbody>
      ${rows.map(item => `<tr><td>${esc(item.service)}</td><td>${esc(item.target)}/${esc(item.protocol)}</td>
        <td><input name="restorePort" data-key="${esc(item.key)}" data-original="${esc(item.published)}"
          value="${esc(asked[item.key] ?? item.published)}" inputmode="numeric" size="6"
          aria-label="${esc(item.service)}'s host port for ${esc(item.target)}" ${seen.override ? "readonly" : ""}></td>
        <td>${now[item.key]?.inUse ? '<span class="badge warning">In use</span>' : ""}</td></tr>`).join("")}
    </tbody></table></div>
    <p><small class="muted">${seen.override ? "It has an override file, so restore it unstarted and change its ports there."
      : "Change a host port so the copy can run beside the original, or empty it not to publish it."}</small></p>` : "";
  const accept = seen.unaccepted.length ? `<p><strong>Reachable from other networks</strong></p>
    ${seen.unaccepted.map(item => `<label class="check-inline"><input type="checkbox" name="restoreAccept" value="${esc(item.key)}">
      ${esc(item.text)}</label>`).join("")}` : "";
  return `<p><strong>What it makes</strong></p>
    ${list([`Stack <strong>${esc(plan.name)}</strong> from ${esc(plan.stack)}'s files${plan.profiles.length
      ? `, with profiles ${esc(plan.profiles.join(", "))}` : ""}`,
      ...plan.volumes.map(item => item.target ? `Volume <code>${esc(item.target)}</code> from ${esc(item.name)}
        <small class="muted">(${esc(item.files)} file${item.files === 1 ? "" : "s"} · ${esc(formatBytes(item.bytes || 0))})</small>`
        : `${esc(item.name)} isn't the stack's own volume, so it isn't restored here`),
      ...plan.binds.map(item => `<code>${esc(item.source)}</code>'s data in <code>${esc(item.target)}</code>${item.followsTheStack
        ? "" : ' <small class="muted">(its compose file still mounts the original: edit it)</small>'}`),
      ...plan.dumps.map(item => `${esc(item.service)}'s dump in <code>${esc(item.target)}</code>`),
      ...(plan.images ? [`Its images, loaded: ${esc(plan.images.images.join(", "))}`] : [])], item => item)}
    ${ports}${accept}
    ${seen.warnings.length ? `<p class="error-text">${seen.warnings.map(esc).join("<br>")}</p>` : ""}
    <p><label class="check-inline"><input type="checkbox" name="restoreStart"> Start it once it's restored</label></p>
    <p class="dialog-note">The whole backup is checked before anything is written. If it's damaged, or anything fails,
      the new stack and its volumes are deleted.</p>`;
}

// Replacing a stack with its backup, in place: what changes, then the stack's name typed to confirm.
export function stackReplacePreview(seen) {
  const plan = seen.plan;
  const list = items => items.length ? `<ul>${items.map(item => `<li>${item}</li>`).join("")}</ul>` : "";
  return `<p><strong>What's replaced</strong></p>
    ${list([`Its files, saved as a new revision: revision ${esc(seen.revision)}, what it has now, stays in its history`,
      ...plan.volumes.map(item => item.target ? `Volume <code>${esc(item.target)}</code>: ${item.replaces
        ? "<strong>its files are replaced</strong>" : "made new"} <small class="muted">(${esc(item.files)} file${item.files === 1
        ? "" : "s"} · ${esc(formatBytes(item.bytes || 0))})</small>` : `${esc(item.name)} isn't the stack's own volume, so it's left`),
      ...plan.binds.map(item => item.inPlace ? `<code>${esc(item.target)}</code>: <strong>replaced</strong>`
        : `<code>${esc(item.source)}</code> is no longer one of its bind mounts: its data goes in <code>${esc(item.target)}</code>`),
      ...plan.dumps.map(item => `${esc(item.service)}'s dump, in its <code>dumps</code> directory`),
      ...(plan.images ? [`Its images, loaded: ${esc(plan.images.images.join(", "))}`] : [])])}
    <p>${seen.running.length ? `<span class="badge warning">Taken down</span> ${esc(seen.running.join(", "))} stop while it's
      restored, and start again after.` : "It isn't running."}</p>
    ${seen.unaccepted.length ? `<p><strong>Reachable from other networks</strong></p>
      ${seen.unaccepted.map(item => `<label class="check-inline"><input type="checkbox" name="restoreAccept" value="${esc(item.key)}">
        ${esc(item.text)}</label>`).join("")}` : ""}
    ${seen.warnings.length ? `<p class="error-text">${seen.warnings.map(esc).join("<br>")}</p>` : ""}
    ${seen.running.length ? "" : '<p><label class="check-inline"><input type="checkbox" name="restoreStart"> Start it once it\'s restored</label></p>'}
    <p class="dialog-note">The whole backup is checked first. Each volume's and bind mount's data is written beside what's
      there, and swapped in only when all of it is written. If anything fails, or the agent restarts, the stack is put back
      as it was.</p>
    <div class="field wide"><label for="f-rp-confirm">Type <strong>${esc(plan.stack)}</strong> to replace it</label>
      <input id="f-rp-confirm" name="confirm" autocomplete="off" spellcheck="false"></div>`;
}

// Restoring one volume from a volume's or a stack's backup, as a new volume.
export function volumeRestoreBody(field, selectField, info) {
  const volumes = info.backup.volumes || [];
  if (!volumes.length) return '<p class="wide">This backup holds no volumes\' data.</p>';
  return `<div class="wide">${volumeRecords(volumes)}</div>
    ${volumes.length > 1 ? selectField({ scope: "vr", name: "volume", label: "Volume", value: volumes[0].name,
      options: volumes.map(item => [item.name, item.name]) }) : `<input type="hidden" name="volume" value="${esc(volumes[0].name)}">`}
    ${field({ scope: "vr", name: "newName", label: "As the new volume", value: `${volumes[0].name}-restored`, maxlength: 128,
      hint: "A volume that doesn't exist yet: restoring never writes over one. Mount it in a container to use it." })}
    ${info.passphraseMatches ? "" : field({ scope: "vr", name: "passphrase", label: "Passphrase it was made with", type: "password",
      wide: true, hint: "It was made with another passphrase than this host's." })}
    <p class="wide dialog-note">Files keep their owners, modes and links. Setuid and setgid bits are dropped. If the backup
      is damaged, or anything fails, the new volume is deleted.</p>`;
}
