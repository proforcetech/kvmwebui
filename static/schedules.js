// Scheduled actions: start, stop or restart a VM or a stack at set times. The web UI runs them.

import { esc, store } from "./api.js";
import { button, checkField, field, heading, selectField } from "./views.js";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const OUTCOMES = { done: ["good", "Done"], failed: ["bad", "Failed"], missed: ["warning", "Missed"] };

function when(value) {
  // dateStyle can't be mixed with weekday: the parts are named instead.
  return value ? new Date(value).toLocaleString(undefined, { weekday: "short", month: "short", day: "numeric", hour: "numeric",
    minute: "2-digit" }) : "";
}

function lastRun(last) {
  if (!last) return '<span class="muted">Not yet</span>';
  const [tone, label] = OUTCOMES[last.outcome] || ["neutral", last.outcome];
  return `<span class="badge ${tone}">${label}</span> <small>${esc(when(last.at))}</small>
    ${last.message ? `<small class="muted schedule-message">${esc(last.message)}</small>` : ""}`;
}

function row(item) {
  return `<tr${item.enabled ? "" : ' class="muted"'}>
    <td><strong>${esc(item.name || item.summary)}</strong>${item.name ? `<small class="muted">${esc(item.summary)}</small>` : ""}</td>
    <td>${item.enabled ? esc(when(item.next)) : '<span class="badge neutral">Off</span>'}</td>
    <td>${lastRun(item.last)}</td>
    <td class="row-actions">${button("Run now", "schedule-run", { id: item.id }, "small")}
      ${button("Edit", "schedule-edit", { id: item.id }, "small")}
      ${button("Remove", "schedule-remove", { id: item.id }, "small danger-text")}</td></tr>`;
}

export function schedulesPage() {
  const state = store.schedules;
  const add = state && state.schedules.length < state.max ? button("Add a schedule", "schedule-edit", {}, "primary") : "";
  const intro = heading("Scheduled actions", "Start, stop or restart VMs and stacks at set times, in this host's time zone.", add);
  if (!state) return `${intro}<p class="state-line muted">Loading…</p>`;
  const list = state.schedules.length
    ? `<div class="table-wrap"><table class="schedules"><thead><tr><th scope="col">What</th><th scope="col">Next</th>
        <th scope="col">Last time</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${state.schedules.map(row).join("")}</tbody></table></div>`
    : '<p class="muted-pad">No schedules yet. Add one to start a VM each morning, or restart a stack each night.</p>';
  return `${intro}<section class="panel">${list}
      <p class="panel-note">KVM Edge's web UI runs them, as you would, so they're in the audit log as the schedule. One due
        while the web UI wasn't running is run if it's less than 15 minutes late, and otherwise skipped. A schedule that
        fails or is skipped is an alert, sent as other alerts are. Backups have their own schedules, under Backups.</p>
    </section>`;
}

// What can be chosen for a kind: [value, label] pairs.
export function scheduleTargets(kind) {
  if (kind === "vm") return (store.vms?.vms || []).map(vm => [vm.uuid, vm.name]);
  return (store.docker?.stacks || []).map(stack => [stack.name, stack.name]);
}

export function actionTargetBody(kind, item = null) {
  const targets = scheduleTargets(kind);
  const actions = Object.entries(store.schedules.actions[kind]);
  const missing = item && item.kind === kind && !targets.some(([value]) => value === item.target)
    ? [[item.target, `${item.targetName} (not found now)`]] : [];
  const options = [...missing, ...targets];
  return `${options.length
      ? selectField({ scope: "sch", name: "target", label: kind === "vm" ? "VM" : "Stack", options, value: item?.target })
      : `<p class="wide callout warn">${kind === "vm" ? "No VMs to choose from." : "No stacks to choose from: KVM Edge only runs stacks it keeps."}</p>`}
    ${selectField({ scope: "sch", name: "action", label: "Do", options: actions, value: item?.action || actions[0][0] })}`;
}

export function actionScheduleBody(item) {
  const kind = item?.kind || "vm";
  const days = item?.days || [0, 1, 2, 3, 4];
  return `${selectField({ scope: "sch", name: "kind", label: "For", options: [["vm", "A VM"], ["stack", "A stack"]], value: kind })}
    <div class="wide form-grid nested" data-schedule-target>${actionTargetBody(kind, item)}</div>
    ${field({ scope: "sch", name: "time", label: "At", type: "time", value: item?.time || "07:00",
      hint: "In this host's time zone." })}
    <fieldset class="wide schedule-days"><legend>On</legend>
      ${DAYS.map((label, day) => `<label><input type="checkbox" name="day" value="${day}"${days.includes(day) ? " checked" : ""}> ${label}</label>`).join("")}
    </fieldset>
    ${field({ scope: "sch", name: "name", label: "Name", value: item?.name || "", optional: true, wide: true, maxlength: 80,
      placeholder: "Start the build VM each morning" })}
    ${checkField({ scope: "sch", name: "enabled", label: "On", checked: item ? item.enabled : true,
      hint: "Off keeps it, without running it." })}`;
}

// The stacks, for one action on several.
export const STACK_MANY_ACTIONS = [["up", "Start"], ["stop", "Stop"], ["restart", "Restart"], ["update", "Update (pull images, then start)"],
  ["pull", "Pull images"]];

export function stacksManyBody(stacks) {
  return `<div class="field wide"><label for="f-stmany-action">Do</label><select id="f-stmany-action" name="action">
      ${STACK_MANY_ACTIONS.map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}</select></div>
    <fieldset class="wide many-vms"><legend>To</legend>
      ${stacks.map(stack => `<label><input type="checkbox" name="stack" value="${esc(stack.name)}"> <strong>${esc(stack.name)}</strong></label>`).join("")}
    </fieldset>
    <p class="wide dialog-note">Each stack is its own job, with its progress under Stacks: one that fails doesn't stop the rest.</p>`;
}
