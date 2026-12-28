// The Tasks page: work the agent does in the background, which carries on with the browser closed.

import { esc, store } from "./api.js";
import { heading } from "./views.js";
import { actorLabel } from "./audit.js";
import { formatBytes } from "./vms.js";
import { maintenanceNote } from "./host.js";

const KINDS = {
  pull: ["Image pull", "#containers"], stack: ["Stack", "#containers"], download: ["Download", "#storage"],
  upload: ["Upload", "#storage"], backup: ["Backup", "#backups"], restore: ["Restore", "#backups"],
  "snapshot-delete": ["Snapshot", "#guests"],
};
const RESULTS = {
  done: ["good", "Done"], failed: ["bad", "Failed"], cancelled: ["warning", "Cancelled"], interrupted: ["warning", "Interrupted"],
};

export function tasksActive() {
  return (store.tasks?.tasks || []).filter(task => task.state === "queued" || task.state === "running");
}

function when(text) {
  return text ? new Date(text).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";
}

// How long it ran. Not for an interrupted task: it ended when the agent stopped, which isn't known.
function took(task) {
  if (!task.started || !task.finished || task.state === "interrupted") return "";
  const seconds = Math.max(0, Math.round((Date.parse(task.finished) - Date.parse(task.started)) / 1000));
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)} h ${Math.floor(seconds % 3600 / 60)} min`;
}

function what(task) {
  const [label, page] = KINDS[task.kind] || ["Task", null];
  const link = ["backup", "restore", "snapshot-delete"].includes(task.kind)
    ? (task.resource?.id && task.state !== "queued" ? `#guests/${task.resource.id}` : page) : page;
  const by = task.actor ? ` · ${esc(actorLabel(task.actor))}` : "";
  return `<strong>${esc(task.title)}</strong><br><small class="muted">${link ? `<a href="${esc(link)}">${label}</a>` : label}${by}</small>`;
}

function progress(task) {
  if (task.state === "queued") return '<span class="badge neutral">Waiting</span>';
  const badge = task.cancelling ? '<span class="badge warning">Cancelling</span>' : '<span class="badge neutral">Running</span>';
  const share = task.total ? Math.min(100, Math.round(task.done / task.total * 100)) : null;
  const amount = task.total ? `${share}% · ${formatBytes(task.done)} of ${formatBytes(task.total)}`
    : task.done ? formatBytes(task.done) : "";
  return `${badge} ${task.phase ? esc(task.phase) : ""}${amount ? `<br><small class="muted">${esc(amount)}</small>` : ""}
    ${share !== null ? `<div class="meter" role="presentation"><i data-width="${share}"></i></div>` : ""}`;
}

function result(task) {
  const [tone, label] = RESULTS[task.state] || ["neutral", task.state];
  const notes = task.notes?.length ? `<br><small class="muted">${esc(task.notes.join(" "))}</small>` : "";
  return `<span class="badge ${tone}">${label}</span>${task.error && task.state !== "cancelled"
    ? ` <small>${esc(task.error)}</small>` : ""}${notes}`;
}

function runningPanel(running) {
  const rows = running.map(task => `<tr>
      <td>${what(task)}</td>
      <td>${progress(task)}</td>
      <td>${esc(when(task.started || task.created))}</td>
      <td class="row-actions">${task.cancellable
        ? `<button class="text-button remove" type="button" data-action="task-cancel" data-task="${esc(task.id)}">Cancel</button>` : ""}</td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Running and waiting</h2></div></div>
    ${rows ? `<div class="table-wrap"><table class="tasks"><thead><tr><th scope="col">Task</th><th scope="col">Progress</th>
      <th scope="col">Started</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div>`
      : '<p class="muted">Nothing is running.</p>'}</section>`;
}

function finishedPanel(finished) {
  if (!finished.length) return "";
  const rows = finished.map(task => `<tr>
      <td>${esc(when(task.finished))}</td>
      <td>${what(task)}</td>
      <td>${result(task)}</td>
      <td>${esc(took(task))}</td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Finished</h2></div></div>
    <div class="table-wrap"><table class="tasks"><thead><tr><th scope="col">When</th><th scope="col">Task</th>
      <th scope="col">Result</th><th scope="col">Took</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

export function tasksPage() {
  const title = heading("Tasks", "Work KVM Edge does in the background: image pulls, stack actions, downloads and uploads, "
    + "backups and restores. It carries on with the browser closed, and what a restart interrupts is listed here.");
  const state = store.tasks;
  if (!state) return `${title}<p class="state-line muted">Loading tasks…</p>`;
  if (!state.available) {
    return `${title}<div class="callout warn">KVM Edge's agent keeps the tasks, and it can't be reached: ${esc(state.reason)}</div>`;
  }
  const running = tasksActive();
  const finished = state.tasks.filter(task => !running.includes(task));
  // Interrupted in the last day: a restart's leftovers are worth pointing out once, not for ever.
  const interrupted = finished.filter(task => task.state === "interrupted"
    && Date.now() - Date.parse(task.finished) < 86_400_000).length;
  return `${title}
    ${maintenanceNote(store.health)}
    ${interrupted ? `<div class="callout warn">${interrupted === 1 ? "A task was" : `${interrupted} tasks were`} interrupted when `
      + "KVM Edge's agent stopped. Each says what was cleaned up, and what to do next.</div>" : ""}
    ${runningPanel(running)}
    ${finishedPanel(finished)}`;
}
