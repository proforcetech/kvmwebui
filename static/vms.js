// Virtual machines as libvirt runs them: power, settings, disks, interfaces, and
// live use. Every value from libvirt passes through esc().

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";

const STATE_BADGES = {
  running: ["Running", "good"], paused: ["Paused", "warning"], "shutting-down": ["Shutting down", "neutral"],
  "shut-off": ["Shut off", "neutral"], crashed: ["Crashed", "bad"], suspended: ["Suspended", "warning"],
  unknown: ["Unknown", "neutral"],
};
// A shutdown request older than this, with the VM still running, offers force off.
export const SHUTDOWN_PATIENCE = 30_000;

export function formatBytes(bytes, digits = 1) {
  if (bytes === null || bytes === undefined) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  let shown = unit === 0 ? String(Math.round(value)) : value.toFixed(value >= 100 ? 0 : digits);
  if (shown.includes(".")) shown = shown.replace(/\.?0+$/, "");
  return `${shown} ${units[unit]}`;
}

export function formatMemory(mib) {
  return mib === null || mib === undefined ? "—" : formatBytes(mib * 1024 * 1024, 2);
}

function rate(bytes) {
  return bytes === null || bytes === undefined ? "—" : `${formatBytes(bytes)}/s`;
}

export function stateBadge(vm) {
  const [label, tone] = STATE_BADGES[vm.state] || STATE_BADGES.unknown;
  return `<span class="badge ${tone}">${label}</span>`;
}

export function vmByUuid(uuid) {
  return store.vms?.vms.find(vm => vm.uuid === uuid);
}

// The libvirt VM with this KVM Edge VM's MAC address.
export function vmForGuest(guest) {
  return store.vms?.vms.find(vm => vm.interfaces.some(nic => nic.mac === guest.mac));
}

// KVM Edge VMs (address reservations) whose MAC address this libvirt VM uses.
export function guestsOf(vm, config = store.saved.config) {
  const macs = new Set(vm.interfaces.map(nic => nic.mac));
  return config.guests.filter(guest => macs.has(guest.mac));
}

export function shutdownStalled(vm) {
  const asked = store.vmShutdowns[vm.uuid];
  return Boolean(asked) && vm.state === "running" && Date.now() - asked > SHUTDOWN_PATIENCE;
}

// Values that change on every reading. Pages mark them with data-usage so they
// update in place, without redrawing the page under the person's cursor.
export function usageValue(vm, key) {
  const usage = vm.usage;
  if (!usage) return "—";
  if (key === "cpu") return usage.cpuPercent === null ? "Measuring…" : `${usage.cpuPercent}%`;
  if (key === "memory") return usage.memory ? formatMemory(usage.memory.mib) : "—";
  if (key === "read") return rate(usage.readPerSecond);
  if (key === "written") return rate(usage.writtenPerSecond);
  if (key === "received") return rate(usage.receivedPerSecond);
  if (key === "sent") return rate(usage.sentPerSecond);
  if (key === "summary") {
    const parts = [];
    if (usage.cpuPercent !== null) parts.push(`CPU ${usage.cpuPercent}%`);
    if (usage.memory) parts.push(`${formatMemory(usage.memory.mib)} used`);
    return parts.join(" · ") || "Measuring…";
  }
  if (key === "cpu-bar") return String(usage.cpuPercent ?? 0);
  if (key === "memory-bar") return String(usage.memory && vm.memoryMiB ? Math.min(100, usage.memory.mib / vm.memoryMiB * 100) : 0);
  return "—";
}

function usageSpan(vm, key) {
  return `<span data-usage="${esc(vm.uuid)}:${key}">${esc(usageValue(vm, key))}</span>`;
}

function bar(vm, key, label) {
  // The width is set from script: the page's security policy refuses inline styles.
  return `<div class="meter" role="presentation"><i data-usage="${esc(vm.uuid)}:${key}" data-bar aria-label="${label}"></i></div>`;
}

// Everything on the page except live use, so a change in it means a redraw.
export function vmShape() {
  if (!store.vms) return "none";
  return JSON.stringify([store.vms.available, store.vms.vms.map(vm => ({ ...vm, usage: Boolean(vm.usage), stalled: shutdownStalled(vm) }))]);
}

// ---------- power

export function powerButtons(vm, compact = false) {
  const data = { uuid: vm.uuid };
  const small = compact ? "small" : "";
  const text = (label, power, tone = "") => `<button class="text-button${tone}" type="button" data-action="vm-power"
    data-uuid="${esc(vm.uuid)}" data-power="${power}">${label}</button>`;
  switch (vm.state) {
    case "shut-off":
    case "crashed":
      return button("Start", "vm-power", { ...data, power: "start" }, `primary ${small}`);
    case "running":
      if (compact) return button("Shut down", "vm-power", { ...data, power: "shutdown" }, small);
      return `${button("Shut down", "vm-power", { ...data, power: "shutdown" })}
        ${button("Reboot", "vm-power", { ...data, power: "reboot" })}
        ${button("Pause", "vm-power", { ...data, power: "pause" })}
        <span class="power-more">${text("Force reset", "reset", " remove")}${text("Force off", "forceoff", " remove")}</span>`;
    case "paused":
      return `${button("Resume", "vm-power", { ...data, power: "resume" }, `primary ${small}`)}
        ${compact ? "" : `<span class="power-more">${text("Force off", "forceoff", " remove")}</span>`}`;
    case "suspended":
      return `${button("Wake up", "vm-power", { ...data, power: "resume" }, `primary ${small}`)}
        ${compact ? "" : `<span class="power-more">${text("Force off", "forceoff", " remove")}</span>`}`;
    case "shutting-down":
      return compact ? "" : `<span class="power-more">${text("Force off", "forceoff", " remove")}</span>`;
    default:
      return "";
  }
}

// The line on a KVM Edge VM's card: libvirt's state, use, and the main power action.
export function cardPower(guest) {
  if (!store.vms?.available) return "";
  const vm = vmForGuest(guest);
  if (!vm) return "";
  return `<div class="vm-power">
    ${stateBadge(vm)}
    <span class="vm-use">${vm.usage ? usageSpan(vm, "summary") : `${esc(vm.vcpus)} vCPU${vm.vcpus === 1 ? "" : "s"} · ${esc(formatMemory(vm.memoryMiB))}`}</span>
    <span class="vm-power-actions">${powerButtons(vm, true)}
      <a class="text-button" href="#guests/${esc(vm.uuid)}">Manage<span class="sr-only"> ${esc(vm.name)}</span></a></span>
  </div>`;
}

function connections(vm) {
  return vm.interfaces.map(nic => nic.network ? `network ${esc(nic.network)}` : nic.bridge ? `bridge ${esc(nic.bridge)}` : esc(nic.type))
    .join(", ") || "No network";
}

// libvirt VMs with no KVM Edge address yet, on the Virtual machines page.
export function otherVmsSection() {
  if (!store.vms) return "";
  if (!store.vms.available) {
    return `<section class="panel other-vms"><div class="panel-head"><div><h2>Other VMs on this host</h2>
      <p>KVM Edge can't read libvirt here, so it can't list or manage the host's VMs. Check that libvirt is installed and running.</p></div></div></section>`;
  }
  const reserved = new Set(store.saved.config.guests.map(guest => guest.mac));
  const others = store.vms.vms.filter(vm => !vm.interfaces.some(nic => reserved.has(nic.mac)));
  if (!others.length) return "";
  const rows = others.map(vm => `<tr>
    <td><a href="#guests/${esc(vm.uuid)}"><strong>${esc(vm.name)}</strong></a>${vm.title ? `<br><small class="muted">${esc(vm.title)}</small>` : ""}</td>
    <td>${stateBadge(vm)}</td>
    <td>${esc(vm.vcpus)} vCPU${vm.vcpus === 1 ? "" : "s"} · ${esc(formatMemory(vm.memoryMiB))}</td>
    <td>${vm.usage ? usageSpan(vm, "summary") : '<span class="muted">—</span>'}</td>
    <td>${connections(vm)}</td>
    <td class="row-actions">${powerButtons(vm, true)}
      ${vm.interfaces.length && store.saved.config.networks.length ? `<button class="text-button" type="button" data-action="vm-reserve" data-uuid="${esc(vm.uuid)}">Bring onto KVM Edge</button>` : ""}
      <a class="text-button" href="#guests/${esc(vm.uuid)}">Manage</a></td>
  </tr>`).join("");
  return `<section class="panel other-vms" aria-labelledby="other-vms">
    <div class="panel-head"><div><h2 id="other-vms">Other VMs on this host</h2>
      <p>VMs on libvirt without a KVM Edge address, such as ones made in virt-manager or Cockpit. Bring one onto KVM Edge to give it a fixed address, connect it to a KVM Edge network, and expose its services.</p></div></div>
    <div class="table-wrap"><table>
      <thead><tr><th scope="col">Name</th><th scope="col">State</th><th scope="col">Size</th><th scope="col">Use</th>
        <th scope="col">Connected to</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows}</tbody></table></div>
  </section>`;
}

// ---------- one VM's page

function pending(vm, key, format = value => value) {
  return Object.hasOwn(vm.next, key)
    ? ` <small class="pending-value" title="Shut the VM down and start it again for this to take effect.">${esc(format(vm.next[key]))} at next start</small>` : "";
}

function usagePanel(vm) {
  if (!vm.usage) {
    return `<section class="panel"><div class="panel-head"><div><h2>Use</h2>
      <p>${vm.state === "crashed" ? "The VM crashed. Start it again, and check its logs in /var/log/libvirt/qemu if it keeps happening."
        : "Shown while the VM runs."}</p></div></div></section>`;
  }
  const memoryBy = vm.usage.memory?.by === "guest" ? "As the guest counts it"
    : "Held by the VM on this host. The guest's own count needs its balloon driver.";
  return `<section class="panel"><div class="panel-head"><div><h2>Use</h2><p>Updated every few seconds</p></div></div>
    <div class="usage-grid">
      <div class="usage"><span>CPU</span><strong>${usageSpan(vm, "cpu")}</strong>${bar(vm, "cpu-bar", "CPU use")}
        <small>Of its ${esc(vm.vcpus)} vCPU${vm.vcpus === 1 ? "" : "s"}</small></div>
      <div class="usage"><span>Memory</span><strong>${usageSpan(vm, "memory")}</strong>${bar(vm, "memory-bar", "Memory use")}
        <small>Of ${esc(formatMemory(vm.memoryMiB))}. ${memoryBy}</small></div>
      <div class="usage"><span>Disks</span><p class="usage-rate"><strong>${usageSpan(vm, "read")}</strong> read<br>
        <strong>${usageSpan(vm, "written")}</strong> written</p></div>
      <div class="usage"><span>Network</span><p class="usage-rate"><strong>${usageSpan(vm, "received")}</strong> in<br>
        <strong>${usageSpan(vm, "sent")}</strong> out</p></div>
    </div></section>`;
}

function settingsPanel(vm) {
  const edit = vm.persistent ? button("Edit", "vm-settings", { uuid: vm.uuid }, "small") : "";
  return `<section class="panel"><div class="panel-head"><div><h2>Settings</h2>
      <p>${vm.persistent ? "Saved in libvirt" : "This VM only exists while it runs, so libvirt keeps no settings for it"}</p></div>${edit}</div>
    <dl class="details">
      <div><dt>vCPUs</dt><dd>${esc(vm.vcpus)}${pending(vm, "vcpus")}</dd></div>
      <div><dt>Memory</dt><dd>${esc(formatMemory(vm.memoryMiB))}${pending(vm, "memoryMiB", formatMemory)}</dd></div>
      <div><dt>Start with the host</dt><dd>${vm.autostart ? "Yes" : "No"}</dd></div>
      <div><dt>Firmware</dt><dd>${esc(vm.firmware)}</dd></div>
      ${vm.machine ? `<div><dt>Machine</dt><dd><code>${esc(vm.machine)}</code></dd></div>` : ""}
      <div><dt>UUID</dt><dd><code>${esc(vm.uuid)}</code></dd></div>
    </dl></section>`;
}

function diskSource(disk) {
  const source = disk.source;
  if (source.kind === "volume") return `<code>${esc(source.pool)}/${esc(source.volume)}</code>`;
  if (source.kind === "network") return `${esc(source.protocol)} <code>${esc(source.name)}</code>`;
  if (!source.path) return disk.device === "cdrom" ? '<span class="muted">Empty</span>' : '<span class="muted">None</span>';
  return `<code>${esc(source.path)}</code>`;
}

function diskActions(vm, disk) {
  if (!vm.persistent) return "";
  const data = `data-uuid="${esc(vm.uuid)}" data-target="${esc(disk.target)}"`;
  if (disk.device === "cdrom") {
    return `<button class="text-button" type="button" data-action="vm-cdrom" ${data}>${disk.source.path ? "Change" : "Insert"}</button>
      ${disk.source.path ? `<button class="text-button" type="button" data-action="vm-eject" ${data}>Eject</button>` : ""}`;
  }
  if (disk.device !== "disk") return "";
  return `<button class="text-button" type="button" data-action="vm-disk-resize" ${data}>Grow</button>
    <button class="text-button remove" type="button" data-action="vm-disk-detach" ${data}>Detach</button>`;
}

function disksPanel(vm) {
  const kinds = { disk: "Disk", cdrom: "CD-ROM", floppy: "Floppy", lun: "LUN" };
  const off = vm.state === "shut-off" || vm.state === "crashed";
  const hasDrive = vm.disks.some(disk => disk.device === "cdrom");
  const actions = vm.persistent ? `${button("Add disk", "vm-disk-add", { uuid: vm.uuid }, "small")}
    ${!hasDrive && off ? button("Add CD-ROM drive", "vm-cdrom", { uuid: vm.uuid, target: "" }, "small") : ""}` : "";
  const rows = vm.disks.map(disk => `<tr>
    <td><code>${esc(disk.target)}</code></td>
    <td>${esc(kinds[disk.device] || disk.device)}${disk.readonly && disk.device !== "cdrom" ? " (read-only)" : ""}</td>
    <td>${diskSource(disk)}</td>
    <td>${disk.capacity ? `${esc(formatBytes(disk.capacity))}${disk.allocation !== undefined && disk.device === "disk"
      ? `<br><small class="muted">${esc(formatBytes(disk.allocation))} used on the host</small>` : ""}` : '<span class="muted">—</span>'}</td>
    <td>${esc(disk.bus || "")}${disk.format ? ` <small class="muted">${esc(disk.format)}</small>` : ""}</td>
    <td class="row-actions">${diskActions(vm, disk)}</td>
  </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Disks</h2>
      <p>${!hasDrive && !off && vm.persistent ? "Shut the VM down to add a CD-ROM drive." : "Disks come from your storage pools."}</p></div>
      <div class="heading-actions">${actions}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Device</th><th scope="col">Kind</th><th scope="col">Source</th>
      <th scope="col">Size</th><th scope="col">Bus</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6">No disks.</td></tr>'}</tbody></table></div></section>`;
}

function interfacesPanel(vm) {
  const guests = store.saved.config.guests;
  const rows = vm.interfaces.map(nic => {
    const guest = guests.find(item => item.mac === nic.mac);
    return `<tr>
      <td><code>${esc(nic.mac)}</code></td>
      <td>${nic.network ? `Network <code>${esc(nic.network)}</code>` : nic.bridge ? `Bridge <code>${esc(nic.bridge)}</code>` : esc(nic.type)}</td>
      <td>${guest ? `<a href="#guests"><strong>${esc(guest.name)}</strong></a> <code>${esc(guest.ip)}</code>`
        : store.saved.config.networks.length ? `<button class="text-button" type="button" data-action="vm-reserve" data-uuid="${esc(vm.uuid)}" data-mac="${esc(nic.mac)}">Give it an address</button>` : "—"}</td>
      <td>${esc(nic.model || "")}</td>
      <td class="row-actions">${vm.persistent && nic.mac ? `<button class="text-button" type="button" data-action="vm-nic-move"
        data-uuid="${esc(vm.uuid)}" data-mac="${esc(nic.mac)}">Move</button>
        <button class="text-button remove" type="button" data-action="vm-nic-remove" data-uuid="${esc(vm.uuid)}"
        data-mac="${esc(nic.mac)}">Remove</button>` : ""}</td>
    </tr>`;
  }).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Network interfaces</h2>
      <p>A KVM Edge address gives an interface a fixed IP, port forwards, and websites.</p></div>
      <div class="heading-actions">${vm.persistent ? button("Add interface", "vm-nic-add", { uuid: vm.uuid }, "small") : ""}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">MAC address</th><th scope="col">Connected to</th>
      <th scope="col">KVM Edge address</th><th scope="col">Model</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No network interfaces.</td></tr>'}</tbody></table></div></section>`;
}

function stalledNotice(vm) {
  return shutdownStalled(vm) ? `<div class="callout warning" role="status"><p><strong>${esc(vm.name)} is still running.</strong>
    Its guest may not act on shutdown requests (it needs ACPI support, or the QEMU guest agent), or it's still finishing.
    Force off cuts its power, like pulling the plug.</p>
    ${button("Force off", "vm-power", { uuid: vm.uuid, power: "forceoff" }, "danger small")}</div>` : "";
}

export function vmPage(uuid) {
  const back = '<a class="back-link" href="#guests"><span aria-hidden="true">←</span> Virtual machines</a>';
  if (!store.vms) return `${back}<p>Loading the VM…</p>`;
  const vm = vmByUuid(uuid);
  if (!vm) {
    return `${back}${heading("VM not found", "It may have been deleted or renamed outside KVM Edge.")}`;
  }
  const subtitle = [vm.title, `${vm.vcpus} vCPU${vm.vcpus === 1 ? "" : "s"}`, formatMemory(vm.memoryMiB), vm.firmware]
    .filter(Boolean).map(esc).join(" · ");
  return `${back}
    <div class="page-heading vm-heading"><div><h1>${esc(vm.name)} ${stateBadge(vm)}</h1><p>${subtitle}</p></div>
      <div class="heading-actions power-actions">${["running", "paused", "shutting-down"].includes(vm.state)
        ? `<a class="button" href="#guests/${esc(vm.uuid)}/console">Console</a>` : ""}${powerButtons(vm)}</div></div>
    ${stalledNotice(vm)}
    <div class="vm-detail">
      ${usagePanel(vm)}
      ${settingsPanel(vm)}
      ${disksPanel(vm)}
      ${interfacesPanel(vm)}
      ${snapshotsPanel(vm)}
      ${backupsPanel(vm)}
      ${vm.persistent ? `<section class="panel danger-zone"><div class="panel-head"><div><h2>Delete this VM</h2>
        <p>${vm.state === "shut-off" || vm.state === "crashed" ? "Removes it from libvirt. You choose which of its disks go too."
          : "Shut it down first."}</p></div>
        ${vm.state === "shut-off" || vm.state === "crashed" ? button("Delete VM", "vm-delete", { uuid: vm.uuid }, "danger small") : ""}</div></section>` : ""}
    </div>`;
}

// ---------- snapshots

export function formatTime(seconds) {
  return seconds ? new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
}

function snapshotState(item) {
  if (item.state === "running" || item.state === "paused") {
    return item.memory ? `${item.state === "paused" ? "Paused" : "Running"}, with memory` : "Running, disks only";
  }
  return item.state === "disk-only" ? "Disks only" : "Shut off";
}

function snapshotsPanel(vm) {
  const listing = store.snapshots[vm.uuid];
  const how = !listing ? "Loading…"
    : listing.method === "internal" ? "Kept inside the VM's qcow2 disks. A snapshot of a running VM includes its memory."
      : listing.method === "external" ? "Kept in new files next to the VM's disks, because it uses UEFI or raw disks. A snapshot of a running VM includes its memory."
        : esc(listing.reason);
  const rows = (listing?.snapshots || []).slice().reverse().map(item => `<tr>
      <td><strong>${esc(item.name)}</strong>${item.name === listing.current ? ' <span class="badge neutral">Current</span>' : ""}
        ${item.description ? `<br><small class="muted snapshot-description">${esc(item.description)}</small>` : ""}</td>
      <td>${esc(formatTime(item.created))}</td>
      <td>${esc(snapshotState(item))}${item.external ? ' <small class="muted">separate files</small>' : ""}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="snapshot-revert" data-uuid="${esc(vm.uuid)}"
        data-name="${esc(item.name)}">Revert</button>
        <button class="text-button remove" type="button" data-action="snapshot-delete" data-uuid="${esc(vm.uuid)}"
        data-name="${esc(item.name)}">Delete</button></td>
    </tr>`).join("");
  const canTake = listing?.method && vm.persistent && ["running", "paused", "shut-off", "crashed"].includes(vm.state);
  return `<section class="panel snapshots"><div class="panel-head"><div><h2>Snapshots</h2><p>${how}</p></div>
      <div class="heading-actions">${canTake ? button("Take snapshot", "snapshot-create", { uuid: vm.uuid }, "small") : ""}</div></div>
    ${listing ? `<div class="table-wrap"><table><thead><tr><th scope="col">Snapshot</th><th scope="col">Taken</th>
      <th scope="col">State</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No snapshots yet.</td></tr>'}</tbody></table></div>` : ""}</section>`;
}

function backupsPanel(vm) {
  const state = store.backups;
  const mine = (state?.history || []).filter(item => item.kind === "backup" && item.vmUuid === vm.uuid);
  const running = (state?.jobs || []).find(job => job.vmUuid === vm.uuid && ["queued", "running"].includes(job.state));
  const last = mine.find(item => item.state === "done");
  const failed = mine[0]?.state === "failed" ? mine[0] : null;
  const scheduled = (state?.schedules || []).filter(item => item.all || item.vms.includes(vm.uuid));
  const text = !state ? "Loading…"
    : running ? `${running.state === "queued" ? "Waiting to back up" : esc(running.phase)} to ${esc(running.destination)}.`
      : `${last ? `Last backed up ${esc(new Date(last.finished).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }))}
          to ${esc(last.destination)}.` : "Not backed up by KVM Edge yet."}
        ${scheduled.length ? `Scheduled: ${scheduled.map(item => esc(item.name)).join(", ")}.` : "No schedule includes it."}`;
  return `<section class="panel"><div class="panel-head"><div><h2>Backups</h2><p>${text}</p>
      ${failed ? `<p class="error-text">The last backup failed: ${esc(failed.error)}</p>` : ""}</div>
      <div class="heading-actions">${vm.persistent && !running ? button("Back up now", "backup-run", { uuid: vm.uuid }, "small") : ""}
        <a class="text-button" href="#backups">All backups</a></div></div></section>`;
}

// ---------- dialogs' contents

export function settingsBody(vm, host, field, checkField) {
  const vcpus = vm.next.vcpus ?? vm.vcpus;
  const memory = vm.next.memoryMiB ?? vm.memoryMiB;
  const running = vm.state !== "shut-off" && vm.state !== "crashed";
  return `${field({ scope: "vms", name: "name", label: "Name", value: vm.next.name ?? vm.name, wide: true, readonly: running,
      hint: running ? "Shut the VM down to rename it." : "Letters, numbers, dots, hyphens, and underscores." })}
    ${field({ scope: "vms", name: "vcpus", label: "vCPUs", type: "number", value: vcpus, min: 1, max: host.cpus,
      hint: `Up to ${esc(host.cpus)}, this host's CPU count.` })}
    ${field({ scope: "vms", name: "memory", label: "Memory, GiB", type: "number", value: +(memory / 1024).toFixed(3),
      min: 0.125, max: host.memoryMiB ? +(host.memoryMiB / 1024).toFixed(2) : 1024, step: 0.125,
      hint: host.memoryMiB ? `This host has ${esc(formatMemory(host.memoryMiB))}.` : "" })}
    ${checkField({ scope: "vms", name: "autostart", label: "Start with the host", checked: vm.autostart,
      hint: "libvirt starts this VM when the host boots." })}
    ${running ? `<p class="wide dialog-note">${esc(vm.name)} is running. KVM Edge changes vCPUs and memory at once when the VM
      allows it; otherwise they take effect when you shut it down and start it again.</p>` : ""}`;
}

export function deleteBody(vm, disks, guests) {
  const config = store.saved.config;
  const linked = guests.flatMap(guest => [
    ...config.routes.filter(route => route.guestId === guest.id).map(route => `website ${route.domain}`),
    ...config.forwards.filter(rule => rule.guestId === guest.id).map(rule => `${rule.protocol.toUpperCase()} port ${rule.externalPort}`),
  ]);
  const removable = disks.filter(disk => disk.removable);
  const kept = disks.filter(disk => !disk.removable);
  return `<div class="wide"><p>This removes <strong>${esc(vm.name)}</strong> from libvirt, with its firmware variables,
      saved state, and snapshot list. It can't be undone.</p></div>
    ${removable.length ? `<fieldset class="wide disk-choices"><legend>Also delete these disks</legend>
      ${removable.map(disk => `<label class="check-row"><input type="checkbox" name="disk" value="${esc(disk.target)}">
        <span><code>${esc(disk.target)}</code> ${esc(disk.path)}${disk.capacity ? ` · ${esc(formatBytes(disk.capacity))}` : ""}</span></label>`).join("")}
      <small class="hint">Unchecked disks stay on the host, and you can attach them to another VM.</small></fieldset>` : ""}
    ${kept.length ? `<div class="wide"><p class="muted">These disks stay:</p><ul class="linked">${kept.map(disk => `<li><code>${esc(disk.target)}</code>
      ${disk.path ? esc(disk.path) : ""}: ${esc(disk.reason)}</li>`).join("")}</ul></div>` : ""}
    ${guests.length ? `<label class="check-row wide"><input type="checkbox" name="forget" checked>
      <span>Also remove its KVM Edge address${guests.length > 1 ? "es" : ""} (${guests.map(guest => `<code>${esc(guest.ip)}</code>`).join(", ")})${linked.length
        ? ` and ${esc(linked.join(", "))}` : ""}. You apply that from Deployments.</span></label>` : ""}`;
}
