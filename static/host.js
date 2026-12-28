// The Host page: how KVM Edge is, what this host can do, and how to fix what's missing.

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";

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

export function hostPage() {
  const report = store.capabilities;
  const refresh = button("Check again", "capabilities-refresh");
  const title = heading("Host", "How KVM Edge is, and what this host can do: the software KVM Edge relies on, and what to install for what's missing.",
    report?.available ? refresh : "");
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
