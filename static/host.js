// The Host page: how KVM Edge is, what this host can do, and how to fix what's missing.

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";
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
export const HOST_TABS = { "": "Software and health", hardware: "Hardware", network: "Network map" };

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
    <td>${device.driver ? `<code>${esc(device.driver)}</code>` : '<span class="muted">None</span>'}</td>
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

export function hostPage(tab = "") {
  const chosen = Object.hasOwn(HOST_TABS, tab) ? tab : "";
  if (chosen === "network") {
    return `${heading("Host", "Every network on this host, who is on it, the ports published, and where they collide.",
      store.topology ? button("Check again", "topology-refresh") : "")}${hostTabs(chosen)}${networkTab()}`;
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
