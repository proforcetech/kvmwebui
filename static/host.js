// The Host page: what this host can do, and how to fix what's missing.

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";

const BADGES = {
  ok: ["good", "Ready"], limited: ["warning", "Limited"], missing: ["bad", "Missing"],
  unknown: ["neutral", "Unknown"], info: ["neutral", "Info"],
};
const AREAS = ["Virtualization", "Storage", "Backups", "Containers", "Networking", "Websites"];

function itemRow(item) {
  const [tone, label] = BADGES[item.status] || BADGES.unknown;
  return `<tr>
    <td><strong>${esc(item.label)}</strong></td>
    <td><span class="badge ${tone}">${label}</span></td>
    <td>${item.version ? `<code>${esc(item.version)}</code>` : '<span class="muted">—</span>'}</td>
    <td>${esc(item.detail)}${item.fix ? `<p class="capability-fix">${item.fix.startsWith("sudo ")
      ? `<code>${esc(item.fix)}</code>` : esc(item.fix)}</p>` : ""}</td>
  </tr>`;
}

export function hostPage() {
  const report = store.capabilities;
  const refresh = button("Check again", "capabilities-refresh");
  const title = heading("Host", "What this host can do: the software KVM Edge relies on, and what to install for what's missing.",
    report?.available ? refresh : "");
  if (!report) return `${title}<p class="state-line muted">Checking the host…</p>`;
  if (!report.available) {
    return `${title}<div class="callout warn">The host can't be checked without KVM Edge's agent: ${esc(report.reason)}</div>`;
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
    <p class="state-line">${problems ? `${problems} thing${problems === 1 ? "" : "s"} to look at.` : "Everything KVM Edge uses is here."}
      <span class="muted">Checked ${esc(new Date(report.checkedAt).toLocaleString())}.</span></p>
    ${sections}`;
}
