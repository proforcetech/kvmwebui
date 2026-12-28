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
export const HOST_TABS = { "": "Software and health", hardware: "Hardware" };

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

function diskRows(disk) {
  const what = [disk.model, disk.serial && `serial ${disk.serial}`].filter(Boolean).map(esc).join(", ");
  const rows = [`<tr data-disk="${esc(disk.name)}">
    <td><strong>${esc(disk.name)}</strong>${what ? `<br><span class="muted">${what}</span>` : ""}${names(disk)}</td>
    <td>${esc(disk.kind)}${disk.removable ? " (removable)" : ""}</td>
    <td class="nowrap">${disk.size ? formatBytes(disk.size) : '<span class="muted">No media</span>'}</td>
    <td>${useCell(disk)}</td></tr>`];
  for (const part of disk.partitions) {
    const filesystem = [part.fsType, part.label && `“${part.label}”`].filter(Boolean).map(esc).join(" ");
    rows.push(`<tr class="sub-row" data-disk="${esc(part.name)}">
      <td>↳ ${esc(part.name)}${names(part)}</td><td>${filesystem || '<span class="muted">—</span>'}</td>
      <td class="nowrap">${formatBytes(part.size)}</td><td>${useCell(part)}</td></tr>`);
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
    <td>${state}</td><td>${useCell(nic)}</td></tr>`;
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

function hardwareTable(title, note, head, rows, empty) {
  return `<section class="panel"><div class="panel-head"><div><h2>${title}</h2>${note ? `<p>${note}</p>` : ""}</div></div>
    ${rows ? `<div class="table-wrap"><table class="hardware">
      <thead><tr>${head.map(cell => `<th scope="col">${cell}</th>`).join("")}</tr></thead>
      <tbody>${rows}</tbody></table></div>` : `<p class="panel-note muted">${empty}</p>`}</section>`;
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
    ["Disk", "Type", "Size", "In use"], found.disks.map(diskRows).join(""), "No disks found.")}
    ${hardwareTable("Network interfaces", "", ["Interface", "Kind", "Address", "State", "In use"], found.nics.map(nicRow).join(""), "No interfaces found.")}
    ${hardwareTable("PCI devices", iommu, ["Address", "IOMMU group", "Device", "Driver", "In use"], found.pci.map(pciRow).join(""), "No PCI devices found.")}
    ${hardwareTable("USB devices", "", ["Device", "ID", "Kind", "In use"], found.usb.map(usbRow).join(""), "No USB devices found.")}`;
}

export function hostPage(tab = "") {
  const chosen = Object.hasOwn(HOST_TABS, tab) ? tab : "";
  if (chosen === "hardware") {
    return `${heading("Host", "The disks, network interfaces, PCI and USB devices in this host, and what uses each.",
      store.hardware?.available ? button("Check again", "hardware-refresh") : "")}${hostTabs(chosen)}${hardwareTab()}`;
  }
  const report = store.capabilities;
  const refresh = button("Check again", "capabilities-refresh");
  const title = `${heading("Host", "How KVM Edge is, and what this host can do: the software KVM Edge relies on, and what to install for what's missing.",
    report?.available ? refresh : "")}${hostTabs(chosen)}`;
  if (!report) return `${title}${healthSection()}<p class="state-line muted">Checking the host…</p>`;
  if (!report.available) {
    return `${title}${healthSection()}<div class="callout warn">The host can't be checked without KVM Edge's agent: ${esc(report.reason)}</div>`;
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
    ${healthSection()}
    <p class="state-line">${problems ? `${problems} thing${problems === 1 ? "" : "s"} to look at.` : "Everything KVM Edge uses is here."}
      <span class="muted">Checked ${esc(new Date(report.checkedAt).toLocaleString())}.</span></p>
    ${sections}`;
}
