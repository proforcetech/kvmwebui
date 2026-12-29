// The Alerts page: what needs attention now, what's watched, where messages go, and what happened.

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";
import { ALERT_FORMATS } from "./backups.js";

export const METRICS = { cpu: "CPU", memory: "Memory", disk: "Disk", network: "Network" };
export const UNITS = { cpu: "%", memory: "%", disk: "MiB/s", network: "MiB/s" };
export const CHECK_LEVELS = { problems: "Problems", warnings: "Problems and warnings", off: "Off" };
export const ALL_TARGETS = { host: "This host", vms: "Every VM", containers: "Every container" };
const SILENCES = [[1, "1 hour"], [4, "4 hours"], [24, "1 day"]];
const EVENTS = {
  fired: ["bad", "Fired"], resolved: ["good", "Resolved"], sent: ["neutral", "Sent"], failed: ["warning", "Not sent yet"],
  "gave-up": ["bad", "Not sent"], unsent: ["warning", "Not sent"], held: ["neutral", "Held"], silenced: ["neutral", "Silenced"],
  unsilenced: ["neutral", "Silence ended"], settings: ["neutral", "Settings"],
};

function when(text) {
  return text ? new Date(text).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";
}

function minutesAgo(text) {
  const minutes = Math.max(0, Math.round((Date.now() - Date.parse(text)) / 60000));
  if (minutes < 1) return "just now";
  if (minutes < 120) return `${minutes} min ago`;
  if (minutes < 2880) return `${Math.round(minutes / 60)} hours ago`;
  return `${Math.round(minutes / 1440)} days ago`;
}

function stateCell(alert) {
  if (alert.firing) return '<span class="badge bad">Firing</span>';
  const need = alert.source === "rule" ? alert.minutes : 2;
  const so = alert.source === "rule" ? `${alert.times} of ${need} minutes` : `${alert.times} of ${need} checks`;
  return `<span class="badge warning">Waiting</span> <small class="muted">${esc(so)}</small>`;
}

function sentCell(alert, state) {
  if (!alert.firing) return '<span class="muted">Not yet</span>';
  if (alert.silencedUntil) return `Silenced until ${esc(when(alert.silencedUntil))}`;
  if (!alert.announced) return state.maintenance ? "Held for maintenance" : "Held";
  return "Sent";
}

function activePanel(state) {
  const silenceAll = SILENCES.map(([hours, label]) => button(label, "alerts-silence", { hours }, "small")).join("");
  const rows = state.active.map(alert => `<tr data-alert="${esc(alert.key)}">
      <td><strong>${esc(alert.title)}</strong>${alert.detail ? `<br><small class="muted">${esc(alert.detail)}</small>` : ""}</td>
      <td>${stateCell(alert)}</td>
      <td title="${esc(when(alert.since))}">${esc(minutesAgo(alert.since))}</td>
      <td>${sentCell(alert, state)}</td>
      <td class="row-actions">${alert.silencedUntil
        ? button("End silence", "alerts-silence", { key: alert.key, hours: 0 }, "small")
        : button("Silence 1 day", "alerts-silence", { key: alert.key, hours: 24 }, "small")}</td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Now</h2>
      <p>${state.evaluated ? `Checked ${esc(minutesAgo(state.evaluated))}, every minute.` : "First checked a minute after KVM Edge starts."}</p></div>
      <div class="heading-actions alerts-silence-all"><span class="muted">Silence all for</span>${silenceAll}</div></div>
    ${rows ? `<div class="table-wrap"><table class="alerts-now"><thead><tr><th scope="col">Alert</th><th scope="col">State</th>
      <th scope="col">Since</th><th scope="col">Message</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : '<p class="muted">Nothing needs you.</p>'}</section>`;
}

export function ruleTarget(target, targets) {
  return ALL_TARGETS[target] || targets.find(item => item.key === target)?.name || target;
}

function rulesPanel(state) {
  const { settings } = state;
  const rows = settings.rules.map((rule, index) => `<tr data-rule="${esc(rule.id)}">
      <td>${esc(rule.text)}</td>
      <td>${rule.enabled ? '<span class="badge good">On</span>' : '<span class="badge neutral">Off</span>'}</td>
      <td class="row-actions">${button("Edit", "alerts-rule", { index }, "small")}
        <button class="text-button remove" type="button" data-action="alerts-rule-remove" data-index="${index}">Remove</button></td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>What's watched</h2>
      <p>Changes take effect at the next minute's check.</p></div>
      <div class="heading-actions">${button("Change", "alerts-watch", {}, "small")}</div></div>
    <ul class="alerts-watched">
      <li><strong>Health checks:</strong> ${esc(CHECK_LEVELS[settings.checks])}.
        <small class="muted">The checks on the <a href="#host">Host page</a>: the agent, disk space, disk health, KVM Edge's files.</small></li>
      <li><strong>Reachability:</strong> ${settings.reachability ? "On" : "Off"}.
        <small class="muted">VMs, port forwards and sites that don't answer twice in a row, five minutes apart, as the
          <a href="#overview">Overview</a> checks them.</small></li>
    </ul>
    <div class="panel-head alerts-subhead"><div><h3>Thresholds</h3>
      <p>On <a href="#host/usage">usage</a>: over the level at each minute's check, for as many minutes in a row.</p></div>
      <div class="heading-actions">${button("Add a threshold", "alerts-rule", {}, "small")}</div></div>
    ${rows ? `<div class="table-wrap"><table class="alerts-rules"><thead><tr><th scope="col">Threshold</th><th scope="col">State</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div>`
      : '<p class="muted">None yet. For example: CPU of every VM above 90% for 10 minutes.</p>'}</section>`;
}

function channelsPanel() {
  const alerts = store.backups?.alerts;
  if (!alerts) {
    return `<section class="panel"><div class="panel-head"><div><h2>Where alerts go</h2>
      <p>${store.backupsError ? `The agent keeps these settings, and they can't be read: ${esc(store.backupsError)}` : "Loading…"}</p></div></div></section>`;
  }
  const channels = [alerts.webhook && `a ${ALERT_FORMATS[alerts.webhook.format]} webhook at ${alerts.webhook.host}`,
    alerts.email && `email to ${alerts.email.to.join(", ")}`].filter(Boolean);
  return `<section class="panel"><div class="panel-head"><div><h2>Where alerts go</h2>
      <p>${channels.length ? `To ${esc(channels.join(" and "))}. Backup alerts go there too.`
        : "Nowhere yet: set up a webhook (Slack, Discord, ntfy, or your own), an email, or both."}
        A message that can't be sent is tried again after 1, 5, 15 and 60 minutes.</p></div>
      <div class="heading-actions">${channels.length ? button("Send a test", "backup-alerts-test", {}, "small") : ""}
        ${button(channels.length ? "Change" : "Set up", "backup-alerts", {}, "small")}</div></div></section>`;
}

function eventsPanel(state) {
  const rows = state.events.map(event => {
    const [tone, label] = EVENTS[event.what] || ["neutral", event.what];
    return `<tr><td>${esc(when(event.at))}</td><td><span class="badge ${tone}">${esc(label)}</span></td>
      <td>${esc(event.title)}${event.detail ? `<br><small class="muted">${esc(event.detail)}</small>` : ""}</td></tr>`;
  }).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>What happened</h2><p>The last 100 events.</p></div></div>
    ${rows ? `<div class="table-wrap"><table class="alerts-events"><thead><tr><th scope="col">When</th><th scope="col">Event</th>
      <th scope="col">Alert</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="muted">Nothing yet.</p>'}</section>`;
}

export function alertsPage() {
  const title = heading("Alerts", "A message when something on this host needs you, and another when it's fixed: "
    + "health checks, VMs and sites that stop answering, and usage over a threshold.");
  const state = store.alerts;
  if (!state) return `${title}<p class="state-line muted">Loading alerts…</p>`;
  if (state.error) return `${title}<div class="callout bad">${esc(state.error)}</div>`;
  const channels = store.backups?.alerts;
  const notes = [
    channels && !channels.webhook && !channels.email
      ? '<div class="callout warn">Alerts are tracked here, but no message is sent until a webhook or email is set up below.</div>' : "",
    state.maintenance ? `<div class="callout warn">Maintenance is on: ${esc(state.maintenance.reason)} Alerts are tracked, `
      + `but messages wait until it ends, at ${esc(when(state.maintenance.until))} at the latest. One still firing then is sent.</div>` : "",
    state.silencedUntil ? `<div class="callout warn alerts-silenced">Every alert is silenced until ${esc(when(state.silencedUntil))}.
      ${button("End the silence", "alerts-silence", { hours: 0 }, "small")}</div>` : "",
    ...state.problems.map(problem => `<div class="callout warn">${esc(problem)}</div>`),
    state.waiting ? `<p class="muted">${state.waiting} message${state.waiting === 1 ? "" : "s"} waiting to be sent again.</p>` : "",
  ].join("");
  return `${title}${notes}<div class="alerts-page">${activePanel(state)}${rulesPanel(state)}${channelsPanel()}${eventsPanel(state)}</div>`;
}

export function watchBody(selectField, checkField, settings) {
  return `${selectField({ scope: "aw", name: "checks", label: "Health checks", value: settings.checks, wide: true,
    options: Object.entries(CHECK_LEVELS), hint: "Which of the Host page's checks send an alert." })}
    ${checkField({ scope: "aw", name: "reachability", label: "VMs, port forwards and sites that stop answering",
      checked: settings.reachability, hint: "Checked every five minutes; an alert after two failed checks in a row." })}`;
}

export function thresholdBody(field, selectField, checkField, rule, targets) {
  const groups = [["vm", "VMs"], ["container", "Containers"]];
  const options = Object.entries(ALL_TARGETS)
    .concat(groups.flatMap(([kind, label]) => targets.filter(item => item.kind === kind)
      .map(item => [item.key, `${label.slice(0, -1)} ${item.name}`])));
  if (rule && !options.some(([key]) => key === rule.target)) options.push([rule.target, rule.target]);
  const metric = rule?.metric || "cpu";
  return `${selectField({ scope: "ar", name: "metric", label: "Watch", value: metric,
    options: Object.entries(METRICS) })}
    ${selectField({ scope: "ar", name: "target", label: "Of", value: rule?.target || "host", options })}
    ${field({ scope: "ar", name: "above", label: "Above", type: "number", value: rule?.above ?? 90, min: 0.1, max: 100000, step: "any",
      after: `<span class="input-suffix" data-unit>${esc(UNITS[metric])}</span>`,
      hint: "Percent of its CPUs or memory; disk is read and written together, network received and sent together, in MiB/s." })}
    ${field({ scope: "ar", name: "minutes", label: "For minutes", type: "number", value: rule?.minutes ?? 5, min: 1, max: 1440,
      hint: "In a row, checked once a minute." })}
    ${checkField({ scope: "ar", name: "enabled", label: "On", checked: rule ? rule.enabled : true })}`;
}
