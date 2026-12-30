// The Host page: how KVM Edge is, what this host can do, and how to fix what's missing.

import { esc, store } from "./api.js";
import { button, checkField, field, heading, selectField } from "./views.js";
import { formatBytes } from "./vms.js";

const BADGES = {
  ok: ["good", "Ready"], limited: ["warning", "Limited"], missing: ["bad", "Missing"],
  unknown: ["neutral", "Unknown"], info: ["neutral", "Info"],
};
const AREAS = ["Virtualization", "Storage", "Backups", "Containers", "Networking", "Websites"];
const HEALTH = { ok: ["good", "OK"], warning: ["warning", "Warning"], problem: ["bad", "Problem"] };
const WORST_FIRST = { problem: 0, warning: 1, ok: 2 };

// Health checks that need a look, worst first, for the Overview.
function healthProblems() {
  return (store.health?.checks || []).filter(item => item.status !== "ok")
    .sort((a, b) => WORST_FIRST[a.status] - WORST_FIRST[b.status]);
}

function fixText(fix) {
  return fix ? `<p class="capability-fix">${fix.startsWith("sudo ") ? `<code>${esc(fix)}</code>` : esc(fix)}</p>` : "";
}

function healthRow(item) {
  const [tone, label] = HEALTH[item.status] || HEALTH.warning;
  return `<tr>
    <td><strong>${esc(item.label)}</strong></td>
    <td><span class="badge ${tone}">${label}</span></td>
    <td>${esc(item.detail)}${item.status === "ok" ? "" : fixText(item.fix)}</td>
  </tr>`;
}

export function maintenanceNote(health) {
  const paused = health?.maintenance;
  if (!paused) return "";
  const until = new Date(paused.until).toLocaleString();
  const busy = health.busy?.length ? ` Still under way: ${health.busy.map(esc).join(", ")}.` : "";
  return `<div class="callout warn">${esc(paused.reason)} New tasks and applies wait until it's done, or until ${esc(until)} at the latest.${busy}</div>`;
}

function healthSection() {
  const health = store.health;
  const head = text => `<div class="panel-head"><div><h2>KVM Edge</h2><p>${text}</p></div></div>`;
  if (!health) return `<section class="panel">${head("Checking…")}</section>`;
  const rows = [...health.checks].sort((a, b) => WORST_FIRST[a.status] - WORST_FIRST[b.status]);
  const release = health.version ? `Release ${esc(health.version)}` : "Run from a checkout";
  const note = maintenanceNote(health);
  return `<section class="panel">
    ${head(`${release}. ${healthProblems().length ? "Its agent, and room on the disks it writes to." : "Nothing needs a look."}`)}
    ${note ? `<div class="panel-note">${note}</div>` : ""}
    <div class="table-wrap"><table class="capabilities">
      <thead><tr><th scope="col">What</th><th scope="col">Status</th><th scope="col">Details</th></tr></thead>
      <tbody>${rows.map(healthRow).join("")}</tbody></table></div></section>`;
}

// ---------- the host as a system: release, uptime, load, memory, temperatures, services, and restarting it

function duration(seconds) {
  const days = Math.floor(seconds / 86400), hours = Math.floor((seconds % 86400) / 3600), minutes = Math.floor((seconds % 3600) / 60);
  return days ? `${days} day${days === 1 ? "" : "s"}, ${hours} h` : hours ? `${hours} h ${minutes} min` : `${minutes} min`;
}

function serviceRow(service) {
  const running = service.active === "active";
  const tone = running ? "good" : service.active === "failed" ? "bad" : "neutral";
  const label = running ? "Running" : service.active === "failed" ? "Failed" : "Stopped";
  const boot = { enabled: "Starts at boot", disabled: "Not at boot", static: "Started by others", masked: "Masked" }[service.enabled]
    || esc(service.enabled || "—");
  return `<tr data-service="${esc(service.name)}"><td><code>${esc(service.name)}</code></td>
    <td><span class="badge ${tone}">${label}</span></td><td>${boot}</td><td>${esc(service.purpose)}</td></tr>`;
}

function systemSection() {
  const info = store.system;
  if (!info) return '<section class="panel"><div class="panel-head"><div><h2>System</h2><p>Reading…</p></div></div></section>';
  if (info.error) return `<div class="callout warn">The system can't be read: ${esc(info.error)}</div>`;
  const system = info.system;
  const memory = system.memory;
  const used = memory.total && memory.available != null ? memory.total - memory.available : null;
  const row = (label, value) => value ? `<div><dt>${label}</dt><dd>${value}</dd></div>` : "";
  const updates = system.updates
    ? `${system.updates.total} waiting${system.updates.security ? `, ${system.updates.security} for security` : ""}` : null;
  const restart = system.rebootRequired
    ? `<div class="panel-note"><div class="callout warn" data-reboot-required>This host needs a restart to finish installing updates${
      system.rebootPackages.length ? ` (${system.rebootPackages.map(esc).join(", ")})` : ""}.</div></div>` : "";
  const temperatures = info.temperatures.length ? `<div class="table-wrap"><table class="hardware">
      <thead><tr><th scope="col">Sensor</th><th scope="col">Temperature</th><th scope="col">High</th></tr></thead>
      <tbody>${info.temperatures.map(item => `<tr data-sensor="${esc(`${item.sensor}/${item.label}`)}"><td>${esc(item.sensor)} <span class="muted">${esc(item.label)}</span></td>
        <td>${item.hot ? '<span class="badge bad">Hot</span> ' : ""}${item.celsius} °C</td>
        <td>${item.high ?? item.critical ?? '<span class="muted">—</span>'}${item.high ?? item.critical ? " °C" : ""}</td></tr>`).join("")}</tbody></table></div>` : "";
  const services = info.available ? `<div class="table-wrap"><table class="hardware">
      <thead><tr><th scope="col">Service</th><th scope="col">Now</th><th scope="col">At boot</th><th scope="col">What it's for</th></tr></thead>
      <tbody>${info.services.map(serviceRow).join("")}</tbody></table></div>`
    : '<p class="panel-note muted">systemd didn\'t answer, so services aren\'t shown.</p>';
  const versions = info.packages.length
    ? `<p class="panel-note muted">Packages: ${info.packages.map(item => `${esc(item.name)} <code>${esc(item.version)}</code>`).join(" · ")}</p>` : "";
  return `<section class="panel" data-system>
    <div class="panel-head"><div><h2>${esc(system.hostname)}</h2><p>${esc([system.os, system.kernel && `Linux ${system.kernel}`, system.arch].filter(Boolean).join(" · "))}</p></div>
      <div class="heading-actions">${button("Restart…", "host-power", { power: "reboot" })}${button("Shut down…", "host-power", { power: "poweroff" }, "danger")}</div></div>
    ${restart}
    <dl class="details">
      ${row("Up for", system.uptimeSeconds != null && esc(duration(system.uptimeSeconds)))}
      ${row("Load", system.load && `${system.load.map(value => value.toFixed(2)).join(" · ")} <small class="muted">over 1, 5 and 15 minutes, on ${system.cpus} CPUs</small>`)}
      ${row("CPU", system.cpuModel && esc(system.cpuModel))}
      ${row("Memory", used != null && `${formatBytes(used)} of ${formatBytes(memory.total)} in use`)}
      ${row("Swap", memory.swapTotal ? `${formatBytes(memory.swapTotal - (memory.swapFree || 0))} of ${formatBytes(memory.swapTotal)} in use` : "None")}
      ${row("Updates", updates && esc(updates))}
    </dl>
    ${temperatures}${services}${versions}</section>`;
}

// KVM Edge's own settings: exported by hand to keep off the host, and copied by the installer before each update.
const COPY_WHY = { "before-update": "Before an update", "before-restore": "Before a restore", "before-rollback": "Before a rollback" };

function ownSettingsSection() {
  const info = store.ownCopies;
  const head = `<div class="panel-head"><div><h2>KVM Edge's own settings</h2>
    <p>Its configuration, audit logs and backup settings: exported to keep off this host, and copied before each update.</p></div></div>`;
  if (!info) return `<section class="panel" data-own-settings>${head}<p class="panel-note muted">Reading…</p></section>`;
  if (!info.available) {
    return `<section class="panel" data-own-settings>${head}<p class="panel-note muted">The agent can't say: ${esc(info.reason)}</p></section>`;
  }
  const last = info.lastExport;
  const exported = last
    ? `<p class="panel-note" data-last-export>Last exported ${esc(new Date(last.when).toLocaleString())} to <code>${esc(last.file)}</code>,
        ${last.secrets ? "with" : "without"} secrets. Keep it, or a newer one, off this host.</p>`
    : `<div class="panel-note"><div class="callout warn" data-last-export>KVM Edge's settings have never been exported:
        if this host is lost, so are they. VMs and stacks are in their backups, but not the settings that reach them.</div></div>`;
  const row = (label, command, note) => `<tr><td>${label}</td><td class="nowrap"><code>${command}</code></td><td>${note}</td></tr>`;
  const commands = `<div class="table-wrap"><table class="hardware" data-own-commands>
      <thead><tr><th scope="col">To</th><th scope="col">Run, as root on this host</th><th scope="col">What it does</th></tr></thead>
      <tbody>${row("Export", "sudo kvm-edge export", "Writes one file, encrypted with a passphrase. Add <code>--secrets</code> for the sign-in account, passwords and keys.")}
      ${row("Restore", "sudo kvm-edge restore FILE", "On this host or a new one. What it replaces is copied first, and nothing on the host changes until you apply.")}
      ${row("Undo an update", "sudo kvm-edge rollback", "Puts back the release and settings from before the last update.")}</tbody></table></div>`;
  const copies = info.copies.length ? `<div class="table-wrap"><table class="hardware">
      <thead><tr><th scope="col">Copy</th><th scope="col">Made</th><th scope="col">Of</th><th scope="col">Why</th><th scope="col">Size</th></tr></thead>
      <tbody>${info.copies.map(item => `<tr data-copy="${esc(item.name)}"><td><code>${esc(item.name)}</code></td><td class="nowrap">${esc(item.made)}</td>
        <td>${esc(item.version)}</td><td>${COPY_WHY[item.why] || esc(item.why)}</td><td class="nowrap">${formatBytes(item.size)}</td></tr>`).join("")}</tbody></table></div>
      <p class="panel-note muted">In <code>${esc(info.directory)}</code>, readable only by root, and not encrypted. Put one back with
        <code>sudo kvm-edge rollback --to COPY</code>.</p>`
    : `<p class="panel-note muted">No copies yet: the installer makes one in <code>${esc(info.directory)}</code> before each update.</p>`;
  return `<section class="panel" data-own-settings>${head}${exported}${commands}${copies}</section>`;
}

function itemRow(item) {
  const [tone, label] = BADGES[item.status] || BADGES.unknown;
  return `<tr>
    <td><strong>${esc(item.label)}</strong></td>
    <td><span class="badge ${tone}">${label}</span></td>
    <td>${item.version ? `<code>${esc(item.version)}</code>` : '<span class="muted">—</span>'}</td>
    <td>${esc(item.detail)}${fixText(item.fix)}</td>
  </tr>`;
}

// The Host page's tabs: #host, and #host/hardware.
export const HOST_TABS = { "": "Software and health", usage: "Usage", hardware: "Hardware", network: "Network map",
  interfaces: "Bridges and VLANs" };

function hostTabs(tab) {
  const link = ([key, label]) => `<a role="tab" href="#host${key ? `/${key}` : ""}" aria-selected="${key === tab}"${
    key === tab ? ' aria-current="page"' : ""}>${label}</a>`;
  return `<nav class="console-tabs vm-tabs" role="tablist" aria-label="Host">${Object.entries(HOST_TABS).map(link).join("")}</nav>`;
}

// ---------- the Hardware tab: what's in the host, and what uses each part of it

// Who has a device: the host (and why), VMs, or no one. Without the VMs' definitions, "free" isn't said.
function useCell(item, known = store.hardware?.vmsKnown) {
  const parts = [];
  if (item.host?.length) {
    parts.push(`<span class="badge neutral">Host</span> ${item.host.map(esc).join("; ")}`);
  }
  if (item.vms?.length) parts.push(`<span class="badge warning">VM</span> ${item.vms.map(esc).join(", ")}`);
  if (item.groupHeld?.length) parts.push(`<span class="muted">Shares its IOMMU group with ${item.groupHeld.map(esc).join(", ")}</span>`);
  if (!parts.length) {
    return known ? '<span class="badge good">Free</span>' : '<span class="badge neutral">Unknown</span> <span class="muted">libvirt didn\'t list the VMs</span>';
  }
  return parts.join("<br>");
}

function names(item) {
  return item.stableId ? `<br><code class="muted">${esc(item.stableId)}</code>` : "";
}

// A disk's SMART health, as the agent last read it with smartctl.
const HEALTH_BADGES = {
  ok: ["good", "Healthy"], warning: ["warning", "Warning"], problem: ["bad", "Failing"], standby: ["neutral", "Asleep"],
  unsupported: ["neutral", "No SMART"], unknown: ["neutral", "Unknown"],
};

function healthCell(disk) {
  const reading = store.diskHealth;
  if (!reading) return '<span class="muted">Reading…</span>';
  if (!reading.available) return '<span class="muted">—</span>';
  const found = reading.disks.find(item => item.name === disk.name);
  if (!found) return '<span class="muted">—</span>';
  const [tone, label] = HEALTH_BADGES[found.status] || HEALTH_BADGES.unknown;
  const facts = [found.temperature !== null && `${found.temperature} °C`,
    found.hours !== null && `${found.hours.toLocaleString()} hours on`, found.wear !== null && `${found.wear}% worn`].filter(Boolean);
  return `<span class="badge ${tone}">${label}</span>${facts.length ? `<br><span class="muted">${esc(facts.join(", "))}</span>` : ""}${
    found.problems.length ? `<ul class="health-problems">${found.problems.map(text => `<li>${esc(text)}</li>`).join("")}</ul>` : ""}`;
}

function diskHealthNote() {
  const reading = store.diskHealth;
  if (!reading) return "";
  if (!reading.available) return `<p class="panel-note muted">Health: ${esc(reading.reason)}</p>`;
  return `<p class="panel-note muted">Health read with smartctl ${esc(new Date(reading.checked * 1000).toLocaleString())}, without waking disks that sleep.
    ${button("Read again", "disk-health-refresh", {}, "small")}</p>`;
}

function diskRows(disk) {
  const what = [disk.model, disk.serial && `serial ${disk.serial}`].filter(Boolean).map(esc).join(", ");
  const rows = [`<tr data-disk="${esc(disk.name)}">
    <td><strong>${esc(disk.name)}</strong>${what ? `<br><span class="muted">${what}</span>` : ""}${names(disk)}</td>
    <td>${esc(disk.kind)}${disk.removable ? " (removable)" : ""}</td>
    <td class="nowrap">${disk.size ? formatBytes(disk.size) : '<span class="muted">No media</span>'}</td>
    <td>${useCell(disk)}</td><td data-health>${healthCell(disk)}</td></tr>`];
  for (const part of disk.partitions) {
    const filesystem = [part.fsType, part.label && `“${part.label}”`].filter(Boolean).map(esc).join(" ");
    rows.push(`<tr class="sub-row" data-disk="${esc(part.name)}">
      <td>↳ ${esc(part.name)}${names(part)}</td><td>${filesystem || '<span class="muted">—</span>'}</td>
      <td class="nowrap">${formatBytes(part.size)}</td><td>${useCell(part)}</td><td></td></tr>`);
  }
  return rows.join("");
}

function nicRow(nic) {
  const state = [nic.state, nic.speedMbps && `${nic.speedMbps >= 1000 ? `${nic.speedMbps / 1000} Gb/s` : `${nic.speedMbps} Mb/s`}`]
    .filter(Boolean).map(esc).join(", ");
  const kind = [nic.kind, nic.owner && `(${nic.owner})`, nic.driver && `· ${nic.driver}`].filter(Boolean).map(esc).join(" ");
  const ports = nic.ports.length ? `<br><span class="muted">Ports: ${nic.ports.map(esc).join(", ")}</span>` : "";
  return `<tr data-nic="${esc(nic.name)}">
    <td><strong>${esc(nic.name)}</strong>${nic.master ? `<br><span class="muted">in ${esc(nic.master)}</span>` : ""}${ports}</td>
    <td>${kind}</td><td>${nic.mac ? `<code>${esc(nic.mac)}</code>` : ""}${nic.addresses.length ? `<br>${nic.addresses.map(esc).join("<br>")}` : ""}</td>
    <td>${state}${nic.traffic ? `<br><span class="muted">↓ ${formatBytes(nic.traffic.rxBytes || 0)} ↑ ${formatBytes(nic.traffic.txBytes || 0)}${
      nic.traffic.errors || nic.traffic.dropped ? `, ${nic.traffic.errors} errors, ${nic.traffic.dropped} dropped` : ""}</span>` : ""}</td>
    <td>${useCell(nic)}</td></tr>`;
}

function pciRow(device) {
  const name = device.device || device.className;
  return `<tr data-pci="${esc(device.address)}"${device.bridge ? ' class="sub-row"' : ""}>
    <td><code>${esc(device.address)}</code></td><td>${device.group ?? '<span class="muted">—</span>'}</td>
    <td><strong>${esc(name)}</strong>${device.gpu ? ' <span class="badge neutral">GPU</span>' : ""}<br>
      <span class="muted">${esc([device.vendor, device.className].filter(Boolean).join(" · "))} · <code>${esc(device.vendorId)}:${esc(device.deviceId)}</code></span></td>
    <td>${device.driver ? `<code>${esc(device.driver)}</code>` : '<span class="muted">None</span>'}${device.driver === "vfio-pci"
      && !device.bridge ? `<br>${button("Give back to the host", "pci-reattach", { address: device.address }, "small")}` : ""}</td>
    <td>${useCell(device)}</td></tr>`;
}

function usbRow(device) {
  const name = device.product || "USB device";
  return `<tr data-usb="${esc(device.name)}">
    <td><strong>${esc(name)}</strong><br><span class="muted">${esc(device.manufacturer || "")}</span></td>
    <td><code>${esc(device.vendorId)}:${esc(device.productId)}</code><br><span class="muted">Bus ${device.bus ?? "?"}, device ${device.device ?? "?"}</span></td>
    <td>${esc(device.kind)}</td><td>${useCell(device)}</td></tr>`;
}

function hardwareTable(title, note, head, rows, empty, after = "") {
  return `<section class="panel"><div class="panel-head"><div><h2>${title}</h2>${note ? `<p>${note}</p>` : ""}</div></div>
    ${rows ? `<div class="table-wrap"><table class="hardware">
      <thead><tr>${head.map(cell => `<th scope="col">${cell}</th>`).join("")}</tr></thead>
      <tbody>${rows}</tbody></table></div>` : `<p class="panel-note muted">${empty}</p>`}${after}</section>`;
}

function hardwareTab() {
  const found = store.hardware;
  if (!found) return '<p class="state-line muted">Reading the host\'s hardware…</p>';
  if (!found.available) return `<div class="callout warn">The host's hardware can't be read without KVM Edge's agent: ${esc(found.reason)}</div>`;
  const iommu = found.iommu.on
    ? `The IOMMU is on: ${found.iommu.groups} device groups. A device goes to a VM with the others in its group, bridges aside.${found.iommu.vfio ? " vfio-pci is loaded." : ""}`
    : `The IOMMU is off, or this host has none, so PCI devices can't be given to VMs. ${esc(found.iommu.hint || "")}`;
  const unknown = found.vmsKnown ? "" : '<div class="callout warn">libvirt didn\'t list the VMs, so what they use isn\'t shown, and nothing is called free.</div>';
  return `${unknown}
    <p class="state-line muted">Read only: nothing here changes the host. <strong>Host</strong> marks what the host itself needs, which won't be given to a VM.</p>
    ${hardwareTable("Disks", "Physical disks and their partitions. A VM should be given a disk by its stable name, shown under it, which stays the same when disks are added.",
    ["Disk", "Type", "Size", "In use", "Health"], found.disks.map(diskRows).join(""), "No disks found.", diskHealthNote())}
    ${hardwareTable("Network interfaces", "", ["Interface", "Kind", "Address", "State", "In use"], found.nics.map(nicRow).join(""), "No interfaces found.")}
    ${hardwareTable("PCI devices", iommu, ["Address", "IOMMU group", "Device", "Driver", "In use"], found.pci.map(pciRow).join(""), "No PCI devices found.")}
    ${hardwareTable("USB devices", "", ["Device", "ID", "Kind", "In use"], found.usb.map(usbRow).join(""), "No USB devices found.")}`;
}

// ---------- the Network map tab: every network, who's on it, what's published, and what collides

const SEGMENT_KINDS = { "kvm-edge": "KVM Edge", libvirt: "libvirt", docker: "Docker", host: "Host interface" };
const PORT_OWNERS = { forward: "Port forward", caddy: "Caddy", docker: "Docker", host: "Host" };

function memberText(member) {
  const href = member.kind === "vm" && member.uuid ? `#guests/${esc(member.uuid)}`
    : member.kind === "container" && member.id ? `#containers/${esc(member.id)}` : null;
  const kind = { vm: "VM", container: "Container", reservation: "Reserved" }[member.kind];
  const name = href ? `<a href="${href}">${esc(member.name)}</a>` : esc(member.name);
  const where = member.hostNetwork ? "the host's network" : member.address;
  const state = member.state && member.state !== "running" ? ` <span class="muted">(${esc(member.state)})</span>` : "";
  return `<span class="muted">${kind}</span> ${name}${where ? ` · <code>${esc(where)}</code>` : ""}${state}`;
}

function segmentRow(segment) {
  const badges = [`<span class="badge ${segment.managed ? "good" : "neutral"}">${SEGMENT_KINDS[segment.kind]}</span>`,
    segment.uplink ? '<span class="badge neutral">Default route</span>' : ""].join(" ");
  const type = [segment.type, segment.project && `stack ${segment.project}`].filter(Boolean).map(esc).join(", ");
  return `<tr data-segment="${esc(segment.id)}">
    <td><strong>${esc(segment.name)}</strong><br>${badges}</td>
    <td>${segment.subnets.map(subnet => `<code>${esc(subnet)}</code>`).join("<br>") || '<span class="muted">—</span>'}</td>
    <td>${segment.bridge ? `<code>${esc(segment.bridge)}</code>` : ""}${type ? `<br><span class="muted">${type}</span>` : ""}</td>
    <td>${segment.members.map(memberText).join("<br>") || '<span class="muted">Nothing on it</span>'}</td></tr>`;
}

function portRow(entry) {
  const address = ["0.0.0.0", "::", "*", null, ""].includes(entry.address) ? "Every address" : entry.address;
  return `<tr data-port="${esc(`${entry.protocol}/${entry.port}`)}">
    <td><strong>${entry.port}</strong> <span class="muted">${esc(entry.protocol.toUpperCase())}</span></td>
    <td>${esc(address)}</td>
    <td><span class="badge neutral">${PORT_OWNERS[entry.owner]}</span> ${esc(entry.name)}</td>
    <td>${entry.target ? esc(entry.target) : '<span class="muted">—</span>'}</td></tr>`;
}

function networkTab() {
  const map = store.topology;
  if (!map) return '<p class="state-line muted">Reading the host\'s networks…</p>';
  if (map.error) return `<div class="callout warn">The networks can't be read: ${esc(map.error)}</div>`;
  const missing = [
    !map.sources.host && "the host's own interfaces and routes",
    !map.sources.libvirt && "libvirt's networks",
    !map.sources.vms && "the VMs",
    !map.sources.docker && "Docker's networks and ports",
  ].filter(Boolean);
  const unread = missing.length ? `<div class="callout warn">Couldn't read ${missing.join(", ")}, so they aren't included.</div>` : "";
  const conflicts = map.conflicts.length
    ? `<div class="callout bad" role="status"><p><strong>${map.conflicts.length} conflict${map.conflicts.length === 1 ? "" : "s"}.</strong></p>
        <ul>${map.conflicts.map(item => `<li data-conflict="${esc(item.kind)}">${esc(item.message)}</li>`).join("")}</ul></div>`
    : '<p class="state-line">No subnets overlap, no port is claimed twice, and no MAC or IP address is used twice.</p>';
  const free = `Free for something new: subnets ${map.free.subnets.map(item => `<code>${esc(item)}</code>`).join(", ") || "none"};
    TCP ports ${map.free.tcpPorts.map(item => `<code>${item}</code>`).join(", ")}.`;
  return `${unread}${conflicts}
    <p class="state-line muted">Read only. Networks KVM Edge doesn't manage are shown as found, and never changed.</p>
    ${hardwareTable("Networks", "KVM Edge's networks, libvirt's and Docker's, and the host's own interfaces with addresses, with what's on each.",
    ["Network", "Subnets", "Bridge", "On it"], map.segments.map(segmentRow).join(""), "No networks found.")}
    ${hardwareTable("Published ports", "Ports reachable from outside the host: port forwards, Caddy, containers' published ports, and other services listening.",
    ["Port", "On", "By", "Leads to"], map.ports.map(portRow).join(""), "Nothing is published.")}
    <p class="state-line muted">${free}</p>`;
}

// ---------- the Usage tab: the host's, VMs' and containers' CPU, memory, disk and network over time

const RANGES = { "1h": "Hour", "6h": "6 hours", "24h": "Day", "7d": "Week", "30d": "30 days" };
// Categorical slots 1 and 2, validated together on the white surface (orange is below 3:1, so values are also text).
const SERIES_COLORS = ["#257de0", "#f47230"];
const CHART = { width: 640, height: 210, left: 58, right: 14, top: 12, bottom: 26 };
// The data each drawn chart was made from, for its hover readout: id -> { times, series, format }.
export const CHARTS = new Map();

const percent = value => `${value === 0 ? 0 : value.toFixed(value < 10 ? 1 : 0)}%`;
const rate = value => `${formatBytes(value)}/s`;

// A round number at or above value, for an axis's top, whose quarters are round too: 1, 2, 4, 8 or 10 times a
// power of ten (of 1024, then ten, for bytes).
function niceTop(value, bytes) {
  if (!(value > 0)) return bytes ? 1024 : 1;
  const base = bytes ? 1024 ** Math.floor(Math.log(value) / Math.log(1024)) : 1;
  const scaled = value / base;
  const power = 10 ** Math.floor(Math.log10(scaled));
  const step = [1, 2, 4, 8, 10].find(item => item * power >= scaled) * power;
  return step * base;
}

function timeLabel(seconds, span) {
  const date = new Date(seconds * 1000);
  return ["7d", "30d"].includes(span)
    ? date.toLocaleDateString(undefined, { month: "short", day: "numeric" })
    : date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function pathOf(values, x, y) {
  let path = "";
  let open = false;
  values.forEach((value, index) => {
    if (value === null || value === undefined) {
      open = false;
      return;
    }
    path += `${open ? "L" : "M"}${x(index).toFixed(1)} ${y(value).toFixed(1)}`;
    // A lone sample between gaps is drawn as a dot (a zero-length segment with round caps).
    if (!open && (values[index + 1] === null || values[index + 1] === undefined)) path += "h0.01";
    open = true;
  });
  return path;
}

function lastIndex(values) {
  for (let index = values.length - 1; index >= 0; index -= 1) if (values[index] !== null && values[index] !== undefined) return index;
  return -1;
}

// One line chart: a title, a legend for two series (a single series is named by its title), the plot, and the
// numbers as a table. Gaps are left as gaps.
function lineChart({ id, title, series, data, format, top, note = "" }) {
  const count = data.metrics[series[0].metric].length;
  const times = Array.from({ length: count }, (_, index) => data.start + index * data.step);
  const lines = series.map((item, index) => ({ ...item, color: SERIES_COLORS[index], values: data.metrics[item.metric] }));
  const highest = Math.max(0, ...lines.flatMap(item => item.values.filter(value => value !== null)));
  const ceiling = top ?? niceTop(highest, format !== percent);
  const { width, height, left, right, top: above, bottom } = CHART;
  const plotWidth = width - left - right, plotHeight = height - above - bottom;
  const x = index => left + (count > 1 ? index / (count - 1) : 0.5) * plotWidth;
  const y = value => above + plotHeight - Math.min(value, ceiling) / ceiling * plotHeight;
  CHARTS.set(id, { times, lines, format, span: data.range, x, count });
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(share => share * ceiling);
  const grid = ticks.map(value => `<line x1="${left}" x2="${width - right}" y1="${y(value).toFixed(1)}" y2="${y(value).toFixed(1)}" class="usage-gridline"/>
    <text x="${left - 8}" y="${(y(value) + 4).toFixed(1)}" text-anchor="end" class="usage-axis">${esc(format(value))}</text>`).join("");
  const labelled = [0, Math.round((count - 1) / 3), Math.round(2 * (count - 1) / 3), count - 1];
  const xLabels = labelled.map((index, position) => `<text x="${x(index).toFixed(1)}" y="${height - 7}" class="usage-axis"
    text-anchor="${position === 0 ? "start" : position === 3 ? "end" : "middle"}">${esc(timeLabel(times[index], data.range))}</text>`).join("");
  const area = lines.length === 1 ? (() => {
    // A wash under a single series, closed down to the baseline under each run of samples.
    const runs = pathOf(lines[0].values, x, y).split("M").filter(Boolean).map(run => {
      const points = run.split("L").map(point => point.replace("h0.01", "").trim().split(" ").map(Number));
      return `M${points[0][0]} ${y(0)}L${points.map(point => point.join(" ")).join("L")}L${points.at(-1)[0]} ${y(0)}Z`;
    }).join("");
    return runs ? `<path d="${runs}" fill="${lines[0].color}" fill-opacity="0.1" stroke="none"/>` : "";
  })() : "";
  const marks = lines.map(item => {
    const end = lastIndex(item.values);
    return `<path d="${pathOf(item.values, x, y)}" fill="none" stroke="${item.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
      ${end >= 0 ? `<circle cx="${x(end).toFixed(1)}" cy="${y(item.values[end]).toFixed(1)}" r="4" fill="${item.color}" stroke="#fff" stroke-width="2"/>` : ""}`;
  }).join("");
  const latest = item => {
    const end = lastIndex(item.values);
    return end >= 0 ? format(item.values[end]) : "—";
  };
  const empty = lines.every(item => lastIndex(item.values) < 0);
  const legend = lines.length > 1
    ? `<ul class="usage-legend">${lines.map(item => `<li><svg width="16" height="8" aria-hidden="true"><line x1="1" x2="15" y1="4" y2="4" stroke="${item.color}" stroke-width="2" stroke-linecap="round"/></svg>
        ${esc(item.label)} <strong>${latest(item)}</strong></li>`).join("")}</ul>`
    : `<p class="usage-latest"><strong>${latest(lines[0])}</strong> now${note ? ` <span class="muted">${esc(note)}</span>` : ""}</p>`;
  const rows = times.map((time, index) => ({ time, values: lines.map(item => item.values[index]) }))
    .filter(row => row.values.some(value => value !== null)).reverse();
  const table = `<details class="usage-numbers"><summary>The numbers</summary><div class="table-wrap"><table class="hardware">
      <thead><tr><th scope="col">Time</th>${lines.map(item => `<th scope="col">${esc(item.label)}</th>`).join("")}</tr></thead>
      <tbody>${rows.map(row => `<tr><td>${esc(new Date(row.time * 1000).toLocaleString())}</td>${row.values.map(value => `<td>${value === null ? "—" : esc(format(value))}</td>`).join("")}</tr>`).join("")
        || `<tr><td colspan="${lines.length + 1}" class="muted">No samples in this range.</td></tr>`}</tbody></table></div></details>`;
  return `<figure class="usage-chart" data-chart="${esc(id)}">
    <figcaption><h3>${esc(title)}</h3>${legend}</figcaption>
    <div class="usage-plot" tabindex="0" aria-label="${esc(title)} over the last ${esc(RANGES[data.range].toLowerCase())}. Arrow keys read the values; the numbers are also in the table below.">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-hidden="true">${grid}${xLabels}${area}${marks}
        <line class="usage-crosshair" x1="0" x2="0" y1="${above}" y2="${above + plotHeight}" hidden/></svg>
      ${empty ? '<p class="usage-empty">Nothing sampled in this range yet.</p>' : ""}
      <div class="usage-tooltip" role="status" hidden></div>
    </div>
    ${table}</figure>`;
}

// The hover and keyboard readout: the crosshair snaps to the nearest sample, and every series' value is listed.
export function chartReadout(plot, index) {
  const figure = plot.closest("[data-chart]");
  const chart = CHARTS.get(figure?.dataset.chart);
  const tooltip = plot.querySelector(".usage-tooltip");
  const crosshair = plot.querySelector(".usage-crosshair");
  if (!chart || !tooltip || !crosshair) return;
  if (index === null) {
    tooltip.hidden = true;
    crosshair.setAttribute("hidden", "");
    delete plot.dataset.index;
    return;
  }
  const at = Math.max(0, Math.min(chart.count - 1, index));
  plot.dataset.index = String(at);
  const position = chart.x(at);
  crosshair.setAttribute("x1", position);
  crosshair.setAttribute("x2", position);
  crosshair.removeAttribute("hidden");
  tooltip.replaceChildren();
  const when = document.createElement("div");
  when.className = "usage-tooltip-time";
  when.textContent = new Date(chart.times[at] * 1000).toLocaleString();
  tooltip.append(when);
  for (const line of chart.lines) {
    const row = document.createElement("div");
    const key = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    key.setAttribute("width", "14");
    key.setAttribute("height", "8");
    key.innerHTML = `<line x1="1" x2="13" y1="4" y2="4" stroke="${line.color}" stroke-width="2" stroke-linecap="round"/>`;
    const value = document.createElement("strong");
    const sampled = line.values[at];
    value.textContent = sampled === null || sampled === undefined ? "No sample" : chart.format(sampled);
    const name = document.createElement("span");
    name.textContent = ` ${line.label}`;
    row.append(key, value, name);
    tooltip.append(row);
  }
  tooltip.hidden = false;
  const box = plot.getBoundingClientRect();
  const share = position / CHART.width;
  tooltip.style.left = `${Math.round(share * box.width)}px`;
  tooltip.classList.toggle("flip", share > 0.6);
}

export function chartIndexAt(plot, clientX) {
  const chart = CHARTS.get(plot.closest("[data-chart]")?.dataset.chart);
  if (!chart) return null;
  const box = plot.getBoundingClientRect();
  const viewX = (clientX - box.left) / box.width * CHART.width;
  const share = (viewX - CHART.left) / (CHART.width - CHART.left - CHART.right);
  return Math.round(Math.max(0, Math.min(1, share)) * (chart.count - 1));
}

function usageRow(item, chosen) {
  const latest = item.latest;
  const cell = (value, format) => value === null || value === undefined ? '<span class="muted">—</span>' : esc(format(value));
  const sum = (a, b) => (a === null || a === undefined) && (b === null || b === undefined) ? null : (a || 0) + (b || 0);
  const kind = { host: "Host", vm: "VM", container: "Container" }[item.kind];
  return `<tr data-usage="${esc(item.key)}"${item.key === chosen ? ' class="chosen"' : ""}>
    <td><strong>${esc(item.name)}</strong> <span class="muted">${kind}</span></td>
    <td class="nowrap">${latest ? cell(latest.cpu, percent) : '<span class="muted">Not running</span>'}</td>
    <td class="nowrap">${latest ? cell(latest.memory, formatBytes) : ""}</td>
    <td class="nowrap">${latest ? cell(sum(latest.read, latest.written), rate) : ""}</td>
    <td class="nowrap">${latest ? cell(sum(latest.received, latest.sent), rate) : ""}</td>
    <td>${item.key === chosen ? '<span class="muted">Shown</span>' : button("Show", "usage-show", { key: item.key }, "small")}</td></tr>`;
}

function usageTab() {
  const overview = store.metrics;
  if (!overview) return '<p class="state-line muted">Reading usage…</p>';
  if (overview.error) return `<div class="callout warn">Usage can't be read: ${esc(overview.error)}</div>`;
  const chosen = store.usageKey;
  const span = store.usageRange;
  const objects = overview.objects;
  const group = (kind, label) => {
    const items = objects.filter(item => item.kind === kind);
    return items.length ? `<optgroup label="${label}">${items.map(item => `<option value="${esc(item.key)}"${item.key === chosen ? " selected" : ""}>${esc(item.name)}</option>`).join("")}</optgroup>` : "";
  };
  const controls = `<div class="usage-controls">
      <label class="usage-select">Show <select name="usageOf" aria-label="Whose usage">
        ${group("host", "Host")}${group("vm", "VMs")}${group("container", "Containers")}</select></label>
      <div class="usage-ranges" role="group" aria-label="Range">${Object.entries(RANGES).map(([key, label]) =>
        `<button type="button" class="button small" data-action="usage-range" data-range="${key}" aria-pressed="${key === span}">${label}</button>`).join("")}</div>
    </div>`;
  const sources = Object.entries({ vms: "VMs", containers: "Containers" })
    .filter(([key]) => overview.sources[key])
    .map(([key, label]) => `<li>${label}: ${esc(overview.sources[key])}</li>`).join("");
  const data = store.usageSeries;
  const stale = !data || data.key !== chosen || data.range !== span;
  let charts;
  if (data?.error && !stale) {
    charts = `<div class="callout warn">${esc(data.error)}</div>`;
  } else if (!data || data.error) {
    charts = '<p class="state-line muted">Reading…</p>';
  } else {  // While another object or range is read, the last charts stay, faded.
    const shown = objects.find(item => item.key === chosen);
    const cpuNote = data.kind === "vm" ? "of its vCPUs" : `of the host's ${data.cpus} CPUs`;
    charts = `<div class="usage-charts${stale ? " loading" : ""}">
      ${lineChart({ id: "cpu", title: "CPU", series: [{ metric: "cpu", label: "CPU" }], data, format: percent, top: 100, note: cpuNote })}
      ${lineChart({ id: "memory", title: "Memory", series: [{ metric: "memory", label: "Memory" }], data, format: formatBytes,
        top: data.total || undefined, note: data.total ? `of ${formatBytes(data.total)}` : "" })}
      ${lineChart({ id: "disk", title: "Disk", series: [{ metric: "read", label: "Read" }, { metric: "written", label: "Written" }], data, format: rate })}
      ${lineChart({ id: "network", title: "Network", series: [{ metric: "received", label: "Received" }, { metric: "sent", label: "Sent" }], data, format: rate })}
    </div>
    <p class="state-line muted">${shown?.kind === "container" && data.metrics.received.every(value => value === null) && data.metrics.cpu.some(value => value !== null)
      ? "This container has no network of its own (it's on the host's network), so its traffic is the host's. " : ""}Averages of a sample every ${overview.sampleSeconds} seconds${
      span === "1h" ? "" : `, over ${data.step === 300 ? "5 minutes" : "an hour"} each`}. Gaps are times nothing was sampled: KVM Edge wasn't running, or the ${
      data.kind === "host" ? "host was down" : `${data.kind === "vm" ? "VM" : "container"} was off`}.</p>`;
  }
  const table = `<section class="panel"><div class="panel-head"><div><h2>Now</h2><p>Over the last ${overview.sampleSeconds} seconds. Disk and network add up both ways.</p></div></div>
    <div class="table-wrap"><table class="hardware usage-now">
      <thead><tr><th scope="col">What</th><th scope="col">CPU</th><th scope="col">Memory</th><th scope="col">Disk</th><th scope="col">Network</th><th scope="col"></th></tr></thead>
      <tbody>${objects.map(item => usageRow(item, chosen)).join("")}</tbody></table></div></section>`;
  return `${controls}${sources ? `<div class="callout warn"><p>Not sampled:</p><ul>${sources}</ul></div>` : ""}${charts}${table}${scrapePanel()}`;
}

// ---------- bridges, VLANs and bonds

const DEVICE_KINDS = { bridges: "Bridge", bonds: "Bond", vlans: "VLAN" };

export function hostNetDraft() {
  return store.hostNetDraft || store.hostNetwork?.spec;
}

function addressing(entry) {
  const parts = [entry.dhcp4 && "DHCP", entry.dhcp6 && "DHCPv6", ...(entry.addresses || [])].filter(Boolean);
  return parts.length ? parts.map(esc).join(", ") : '<span class="muted">No address</span>';
}

function pendingPanel(pending) {
  const checking = pending.health === "checking" || pending.health === "applying";
  return `<div class="callout ${checking ? "" : "warn"} host-net-pending" data-host-net-pending>
      <p><strong>${checking ? "Checking the host's network…" : "Keep this change?"}</strong>
        ${checking ? "The host's addresses and default route are being checked." : `It's rolled back in <strong data-seconds-left>${pending.secondsLeft}</strong> seconds unless you keep it.
        Check that SSH and this page still work, in a new connection if you can.`}</p>
      <ul>${pending.changes.map(change => `<li>${esc(change)}</li>`).join("")}</ul>
      <div class="row-actions">${checking ? "" : button("Keep it", "host-network-confirm", {}, "primary")}
        ${button("Roll back now", "host-network-rollback", {}, "danger-text")}</div></div>`;
}

function interfacesTab() {
  const state = store.hostNetwork;
  if (!state) return '<p class="state-line muted">Reading the host\'s network…</p>';
  if (!state.available) return `<div class="callout warn">The host's network can't be read without KVM Edge's agent: ${esc(state.reason)}</div>`;
  if (!state.netplan.available) {
    return `<div class="callout warn">netplan isn't installed, and KVM Edge sets up the host's own network with it. On Debian,
      set up a bridge by hand as the README's bridged networks section says, or install <code>netplan.io</code>.</div>`;
  }
  const draft = hostNetDraft();
  const owned = new Set(Object.keys(DEVICE_KINDS).flatMap(kind => draft[kind].map(entry => entry.name)));
  const adopted = new Set(draft.adopted.map(item => item.name));
  const changed = store.hostNetDraft && JSON.stringify(store.hostNetDraft) !== JSON.stringify(state.spec);
  const rows = state.interfaces.map(item => `<tr><td><strong>${esc(item.name)}</strong>${item.master ? `<small class="muted">in ${esc(item.master)}</small>` : ""}</td>
      <td>${esc(item.physical ? "Physical" : item.kind || "Virtual")}</td><td><code>${esc(item.mac)}</code></td>
      <td>${item.addresses.map(esc).join(", ") || '<span class="muted">—</span>'}${item.dynamic ? ' <span class="badge neutral">DHCP</span>' : ""}</td>
      <td>${owned.has(item.name) || adopted.has(item.name) ? '<span class="badge good">KVM Edge</span>'
        : (state.definedIn[item.name] || []).map(esc).join(", ") || '<span class="muted">Nothing</span>'}</td></tr>`).join("");
  const devices = Object.entries(DEVICE_KINDS).flatMap(([kind, label]) => draft[kind].map(entry => `<tr>
      <td><strong>${esc(entry.name)}</strong></td><td>${label}${kind === "vlans" ? ` ${entry.id} on ${esc(entry.link)}`
        : entry.interfaces.length ? ` of ${entry.interfaces.map(esc).join(", ")}` : ""}${kind === "bonds" ? `, ${esc(entry.mode)}` : ""}</td>
      <td>${addressing(entry)}</td>
      <td class="row-actions">${button("Edit", "host-net-edit", { kind, name: entry.name }, "small")}
        ${button("Remove", "host-net-remove", { kind, name: entry.name }, "small danger-text")}</td></tr>`)).join("");
  const route = state.routes["4"];
  return `${state.pending ? pendingPanel(state.pending) : ""}
    ${state.last && !state.pending ? `<div class="callout${state.last.outcome === "rolled-back" || state.last.outcome === "refused" ? " warn" : ""}">${esc(state.last.message)}</div>` : ""}
    <section class="panel"><div class="panel-head"><div><h2>Set up by KVM Edge</h2>
        <p>In <code>/etc/netplan/90-kvm-edge.yaml</code>. Other netplan files are left alone, except for an interface you take over.</p></div>
        <div class="heading-actions">${button("Add a bridge", "host-net-edit", { kind: "bridges" }, "small")}
          ${button("Add a VLAN", "host-net-edit", { kind: "vlans" }, "small")}${button("Add a bond", "host-net-edit", { kind: "bonds" }, "small")}</div></div>
      ${devices ? `<div class="table-wrap"><table><thead><tr><th scope="col">Name</th><th scope="col">What</th><th scope="col">Addresses</th>
        <th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${devices}</tbody></table></div>`
        : '<p class="muted-pad">Nothing yet. A bridge over the wired interface lets bridged networks put VMs on the LAN.</p>'}
      ${draft.adopted.length ? `<p class="panel-note">Taken over: ${draft.adopted.map(item => `<strong>${esc(item.name)}</strong>`).join(", ")}.</p>` : ""}
      ${changed ? `<div class="panel-note row-actions"><span>Not applied yet.</span>${button("Review and apply", "host-net-review", {}, "primary")}
        ${button("Discard changes", "host-net-discard", {}, "small")}</div>` : ""}
    </section>
    <section class="panel"><div class="panel-head"><div><h2>Interfaces</h2><p>${route ? `The default route is through
        <strong>${esc(route.dev)}</strong>${route.via ? `, via ${esc(route.via)}` : ""}.` : "There's no default route."}</p></div></div>
      <div class="table-wrap"><table><thead><tr><th scope="col">Name</th><th scope="col">Kind</th><th scope="col">MAC</th>
        <th scope="col">Addresses</th><th scope="col">Set up in</th></tr></thead><tbody>${rows}</tbody></table></div>
      <p class="panel-note">A change is checked by netplan first, then applied. If the host loses its default route or the
        addresses asked for, it's rolled back at once; if it isn't kept in time, as when it cuts off the SSH tunnel, it's
        rolled back then. The files from before each change are kept in the agent's <code>netplan-backups</code> folder.</p>
    </section>`;
}

function addressingFields(entry) {
  return `${checkField({ scope: "hn", name: "dhcp4", label: "IPv4 address by DHCP", checked: entry.dhcp4 })}
    ${checkField({ scope: "hn", name: "dhcp6", label: "IPv6 by DHCPv6 and router advertisements", checked: entry.dhcp6 })}
    <div class="field wide"><label for="f-hn-addresses">Fixed addresses <span class="optional">optional</span></label>
      <textarea id="f-hn-addresses" name="addresses" rows="2" spellcheck="false" placeholder="192.168.1.10/24">${esc((entry.addresses || []).join("\n"))}</textarea>
      <small class="hint">One a line, with the prefix.</small></div>
    ${field({ scope: "hn", name: "gateway4", label: "IPv4 gateway", value: entry.gateway4 || "", optional: true, placeholder: "192.168.1.1" })}
    ${field({ scope: "hn", name: "gateway6", label: "IPv6 gateway", value: entry.gateway6 || "", optional: true })}
    ${field({ scope: "hn", name: "nameservers", label: "Name servers", value: (entry.nameservers || []).join(", "), optional: true,
      wide: true, placeholder: "1.1.1.1, 9.9.9.9", hint: "Separated by commas." })}`;
}

// The dialog for one of KVM Edge's devices. Interfaces set up elsewhere are taken over when chosen.
export function hostNetDeviceBody(kind, entry) {
  const state = store.hostNetwork;
  const draft = hostNetDraft();
  const own = Object.keys(DEVICE_KINDS).flatMap(other => draft[other].map(item => ({ ...item, kind: other })));
  const value = entry || { name: "", interfaces: [], dhcp4: false, dhcp6: false, addresses: [], nameservers: [], mode: "active-backup",
    id: 10, link: "", stp: false, mac: null };
  const physical = state.interfaces.filter(item => item.physical);
  const candidates = kind === "vlans"
    ? [...physical, ...own.filter(item => item.kind !== "vlans" && item.name !== value.name)]
    : [...physical, ...(kind === "bridges" ? own.filter(item => item.kind === "bonds") : [])];
  const note = item => {
    const files = state.definedIn[item.name];
    if (draft.adopted.some(other => other.name === item.name)) return "taken over";
    if (files) return `set up in ${files.join(", ")}: choosing it takes it over`;
    if (item.addresses?.length) return `has ${item.addresses.join(", ")}: choosing it takes it over`;
    return "";
  };
  const members = kind === "vlans"
    ? selectField({ scope: "hn", name: "link", label: "On", value: value.link,
      options: candidates.map(item => [item.name, `${item.name}${note(item) ? ` (${note(item)})` : ""}`]) })
    : `<fieldset class="wide many-vms"><legend>Interfaces in it</legend>${candidates.map(item => `<label>
        <input type="checkbox" name="member" value="${esc(item.name)}"${value.interfaces.includes(item.name) ? " checked" : ""}>
        <strong>${esc(item.name)}</strong> <small class="muted">${esc(note(item))}</small></label>`).join("")
        || '<p class="muted">No free interfaces.</p>'}</fieldset>`;
  return `${field({ scope: "hn", name: "deviceName", label: "Name", value: value.name, placeholder: kind === "bridges" ? "br0" : kind === "bonds" ? "bond0" : "vlan10",
      readonly: Boolean(entry), maxlength: 15 })}
    ${kind === "vlans" ? field({ scope: "hn", name: "vlanId", label: "VLAN ID", type: "number", value: value.id, min: 1, max: 4094 }) : ""}
    ${kind === "bonds" ? selectField({ scope: "hn", name: "mode", label: "Mode", value: value.mode,
      options: ["active-backup", "balance-rr", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"].map(mode => [mode, mode]),
      hint: "active-backup works with any switch; 802.3ad needs LACP on the switch." }) : ""}
    ${members}
    ${kind === "bridges" ? checkField({ scope: "hn", name: "keepMac", label: "Use the first interface's MAC address",
      checked: entry ? Boolean(entry.mac) : true, hint: "So DHCP gives the bridge the address the interface had." }) : ""}
    <p class="wide dialog-note">An interface taken over brings its addresses here. A device inside a bridge or bond has none of its own.</p>
    ${addressingFields(value)}`;
}

// Metrics for Prometheus: GET /metrics, with a token that opens nothing else.
function scrapePanel() {
  const token = store.metricsToken;
  const actions = token?.set
    ? `${button("Make a new token", "metrics-token", { change: "create" }, "small")}${button("Revoke", "metrics-token", { change: "revoke" }, "small danger-text")}`
    : button("Make a token", "metrics-token", { change: "create" }, "small");
  return `<section class="panel"><div class="panel-head"><div><h2>Metrics for Prometheus</h2>
      <p>These figures, and VMs' states, alerts, health checks and scheduled actions, at <code>/metrics</code> in Prometheus'
        format. A signed-in browser can read it; a scraper uses a token, which opens <code>/metrics</code> and nothing else.</p></div>
      <div class="heading-actions">${token ? actions : ""}</div></div>
    <p class="panel-note">${!token ? "Checking…" : token.set ? `A token is set, made ${esc(new Date(token.createdAt).toLocaleString())}.`
      : "No token yet."} See <code>docs/API.md</code> for a scrape configuration.</p></section>`;
}

export function hostPage(tab = "") {
  const chosen = Object.hasOwn(HOST_TABS, tab) ? tab : "";
  if (chosen === "usage") {
    return `${heading("Host", "CPU, memory, disk and network over time: the host's, each VM's and each container's.")}${hostTabs(chosen)}${usageTab()}`;
  }
  if (chosen === "network") {
    return `${heading("Host", "Every network on this host, who is on it, the ports published, and where they collide.",
      store.topology ? button("Check again", "topology-refresh") : "")}${hostTabs(chosen)}${networkTab()}`;
  }
  if (chosen === "interfaces") {
    return `${heading("Host", "The host's own bridges, VLANs and bonds, set up through netplan, with a timed rollback.",
      store.hostNetwork?.available ? button("Check again", "host-network-refresh") : "")}${hostTabs(chosen)}${interfacesTab()}`;
  }
  if (chosen === "hardware") {
    return `${heading("Host", "The disks, network interfaces, PCI and USB devices in this host, and what uses each.",
      store.hardware?.available ? button("Check again", "hardware-refresh") : "")}${hostTabs(chosen)}${hardwareTab()}`;
  }
  const report = store.capabilities;
  const refresh = button("Check again", "capabilities-refresh");
  const title = `${heading("Host", "How KVM Edge is, and what this host can do: the software KVM Edge relies on, and what to install for what's missing.",
    report?.available ? refresh : "")}${hostTabs(chosen)}`;
  if (!report) return `${title}${systemSection()}${healthSection()}${ownSettingsSection()}<p class="state-line muted">Checking the host…</p>`;
  if (!report.available) {
    return `${title}${systemSection()}${healthSection()}${ownSettingsSection()}<div class="callout warn">The host can't be checked without KVM Edge's agent: ${esc(report.reason)}</div>`;
  }
  const problems = report.items.filter(item => item.status === "missing" || item.status === "limited").length;
  const sections = AREAS.map(area => {
    const items = report.items.filter(item => item.area === area);
    if (!items.length) return "";
    return `<section class="panel"><h2>${area}</h2><div class="table-wrap"><table class="capabilities">
      <thead><tr><th scope="col">What</th><th scope="col">Status</th><th scope="col">Version</th><th scope="col">Details</th></tr></thead>
      <tbody>${items.map(itemRow).join("")}</tbody></table></div></section>`;
  }).join("");
  return `${title}
    ${systemSection()}
    ${healthSection()}
    ${ownSettingsSection()}
    <p class="state-line">${problems ? `${problems} thing${problems === 1 ? "" : "s"} to look at.` : "Everything KVM Edge uses is here."}
      <span class="muted">Checked ${esc(new Date(report.checkedAt).toLocaleString())}.</span></p>
    ${sections}`;
}
