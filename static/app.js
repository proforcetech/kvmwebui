// Controller: loading, routing, dialogs, and live validation.

import { esc, getJSON, guestById, request, sendJSON, store } from "./api.js";
import {
  SERVICES, firstHost, hostListening, inSubnet6, intToIp, ipToInt, moveIp6, newId, nextFreeIp, nextFreePort, normalizeDomain,
  normalizeMac, overlaps, parseCidr, randomMac, suggestIp6, toHostname, wwwAlias,
} from "./net.js";
import {
  accessPage, behindRouter, changeList, checkField, datalist, deployPage, dnsChangesBody, dnsPage, domainBody, drift, field, forwardable,
  forwardsPage, guestsPage, heading, networkById, networkEditPage, networkOf, networkPage, outsideText, overview, pages,
  problemLabel, publicHint, routerPanel, routesPage, recoveryCodesBody, selectField, setupPage, several, signInPage,
  totpSetupBody, upstreamVia, HOST_TARGET, inviteLinkBody, invitePage, peopleSection, roleLabel, roleOptions, ROLE_NOTES,
  tokenCreateBody, tokenShownBody, tokensSection, providerBody, providerSection, PROVIDER_MESSAGES,
} from "./views.js";
import {
  VM_TABS, bootDevices, bootKeys, bootOrderBody, deleteBody, diskSettingsBody, hostDiskBody, hostPciBody, hostUsbBody, firmwareBody, cpuBody, memoryBody, manyBody, startOrderBody, nicSettingsBody, formatBytes, formatTime, guestsOf, settingsBody, usageValue, vmByUuid, vmPage, vmShape,
} from "./vms.js";
import { NEW_VM, imageStatus, networkNote, newVmPage, reserves } from "./newvm.js";
import { firewallPage, hostFirewallOn, networkRuleBody, packets, portRange, restricted, ruleBody, sshAllowed, sshPorts,
  trafficText, turnOnBody, vmRuleBody } from "./firewall.js";
import { CONSOLE, ConsoleSession, consoleHeading, consoleKey, consoleLive, consolePage } from "./console.js";
import { HOST_TABS, chartIndexAt, chartReadout, hostNetDeviceBody, hostNetDraft, hostPage } from "./host.js";
import { actionScheduleBody, actionTargetBody, schedulesPage, stacksManyBody } from "./schedules.js";
import { tasksActive, tasksPage } from "./tasks.js";
import { auditPage, auditQuery } from "./audit.js";
import { UNITS, alertsPage, thresholdBody, watchBody } from "./alerting.js";
import { REVIEW_LOADING, impactHtml } from "./review.js";
import {
  connectBody, containerBody, containerById, containerSpec, containersPage, adoptBody, diffBody, exposedBody, gitReviewBody, gitSourceFields, imageBody, serviceBody, logLines, logsBody, networkBody, registryTagList, registryTagsBody,
  openOutputs, portsLocally, processesBody, publishLocally, pullsRunning, shellHeading, shellKey, shellOptions, shellTarget,
  specChanges, stackBody, buildBody, catalogBody, catalogFormBody,
} from "./containers.js";
import {
  alertsBody, backupsPage, destinationBody, showAlertFields, destinationById, hostKeysBody, passphraseBody, restoreBody, runBody, runningBackups, stackBackupBody, stackReplacePreview, stackRestoreBody, stackRestorePreview, volumeRestoreBody,
  scheduleBody, showDestinationKind, S3_PROVIDERS,
} from "./backups.js";
import {
  copyBody, copyName, copyPools, directoryPools, downloadBody, isoVolumes, poolBody, poolByName, runningJobs, showPoolKind, spareVolumes, storagePage, uploadBody, volumeBody,
  volumeFilter, volumeShown,
} from "./storage.js";

const $ = selector => document.querySelector(selector);
// A console popped out into its own window: the same page, without the sidebar (see console.js).
if (new URLSearchParams(location.search).has("popout")) document.body.classList.add("popout");
const view = $("#view");
const notice = $("#notice");
const dialog = $("#editor");
const dialogForm = $("#editor-form");
const dialogFields = $("#dialog-fields");
const dialogError = $("#dialog-error");
const dialogSubmit = $("#dialog-submit");
const dialogBack = $("#dialog-back");

let active = null;          // the open dialog's behaviour
let pageValidator = null;   // live validation for the network or setup form
let keepNotice = false;     // keep the notice across the next navigation
let loadingRevisions = false;
let loadingPlan = false;
let countdown = null;       // ticks the confirm-or-roll-back banner
let typeMemory = {};        // bridge, subnet, and gateway typed for each kind of addressing
let newNetwork = null;      // the defaults behind the "Add a network" page while it's open

// ---------- notices

function setNoticeHTML(html = "", error = false) {
  notice.innerHTML = html;
  notice.classList.toggle("error", error);
  notice.hidden = !html;
}

function setNotice(text = "", error = false) {
  setNoticeHTML(esc(text), error);
}

// A failed change's request ID, which finds it in the audit log.
function reference(error) {
  const id = error?.answer?.requestId;
  return id && error.method && error.method !== "GET"
    ? ` <button class="text-button" type="button" data-action="audit-related" data-id="${esc(id)}"
        title="Find this request in the audit log">Reference ${esc(id.slice(0, 8))}</button>` : "";
}

function showError(error) {
  setNoticeHTML(`${esc(error.message)}${reference(error)}`, true);
}

// ---------- loading

async function refreshWarnings() {
  const result = await sendJSON("/api/validate", "POST", { config: store.saved.config });
  store.warnings = result.warnings;
}

async function refreshDns(force = false) {
  const query = force ? "?refresh=1" : "";
  const { routes, access } = store.saved.config;
  const [checks, cloud] = await Promise.allSettled([
    routes.length || access.mode === "hostname" ? getJSON(`/api/dns${query}`) : { results: [], expected: null },
    getJSON(`/api/dns/public${query}`),
  ]);
  // Cloudflare can be slow or unreachable; lookups from this host still show.
  store.publicDns = cloud.status === "fulfilled" ? cloud.value : null;
  if (checks.status === "rejected") throw checks.reason;
  store.dns = Object.fromEntries(checks.value.results.map(item => [item.domain, item]));
  store.dnsExpected = checks.value.expected;
}

const STATUS_EVERY = 60_000;
let statusTimer = null;
let checkingStatus = false;
let statusQueued = false;

// ---------- virtual machines

// libvirt's VMs, read every few seconds while the Virtual machines page is open.
const VMS_EVERY = 3000;
let vmTimer = null;
let loadingVms = false;
let renderedVms = null;  // the VM list's shape when the page was last drawn
let activeConsole = null;  // the console being shown, kept across redraws of its page
let firewallTimer = null;
let loadingFirewall = false;
const FIREWALL_EVERY = 5000;
const COUNTED = ["firewall", "forwards"];  // Pages that show rules' packet counters.
const loadingSnapshots = new Set();

async function refreshVms(force = false) {
  if (loadingVms) return;
  loadingVms = true;
  clearTimeout(vmTimer);
  try {
    store.vms = await getJSON(`/api/vms${force ? "?refresh=1" : ""}`);
  } catch {
    // Keep showing the last reading; the next one may work.
  } finally {
    loadingVms = false;
  }
  showVms();
  scheduleVms();
}

function scheduleVms() {
  clearTimeout(vmTimer);
  vmTimer = currentPage() === "guests" && !document.hidden ? setTimeout(refreshVms, VMS_EVERY) : null;
}

// A new reading: update use figures in place, or redraw when anything else changed.
function showVms() {
  for (const uuid of Object.keys(store.vmShutdowns)) {
    if (vmByUuid(uuid)?.state !== "running") delete store.vmShutdowns[uuid];
  }
  if (currentPage() !== "guests") return;
  if (vmShape() !== renderedVms) {
    if (safeToRender()) render();
    return;
  }
  showUsage();
}

function showUsage() {
  for (const element of view.querySelectorAll("[data-usage]")) {
    const [uuid, key] = element.dataset.usage.split(":");
    const vm = vmByUuid(uuid);
    if (!vm) continue;
    const shown = usageValue(vm, key);
    if (element.hasAttribute("data-bar")) element.style.width = `${Number(shown)}%`;
    else if (element.textContent !== shown) element.textContent = shown;
  }
}

async function sendVm(uuid, action, body) {
  const answer = await sendJSON(`/api/vms/${encodeURIComponent(uuid)}/${action}`, "POST", body);
  store.vms = { available: answer.available, host: answer.host, vms: answer.vms };
  return answer;
}

const POWER_DONE = {
  start: name => `Started ${name}.`,
  shutdown: name => `Asked ${name} to shut down. Its guest operating system decides when.`,
  reboot: name => `Asked ${name} to reboot.`,
  reset: name => `Reset ${name}.`,
  forceoff: name => `Turned ${name} off.`,
  pause: name => `Paused ${name}. It keeps its memory, but gets no CPU time until you resume it.`,
  save: name => `Saved ${name}'s state and stopped it. Starting it carries on where it was.`,
  "discard-save": name => `Discarded ${name}'s saved state. Its next start boots afresh.`,
  resume: name => `Resumed ${name}.`,
};

async function runPower(vm, power) {
  const answer = await sendVm(vm.uuid, "power", { action: power });
  if (power === "shutdown") store.vmShutdowns[vm.uuid] = Date.now();
  else delete store.vmShutdowns[vm.uuid];
  setNotice(POWER_DONE[power](answer.vm?.name || vm.name));
  render();
  scheduleVms();
}

function vmPower(uuid, power) {
  const vm = vmByUuid(uuid);
  if (!vm || !Object.hasOwn(POWER_DONE, power)) return;
  if (power === "forceoff" || power === "reset") {
    const force = power === "forceoff";
    openDialog({
      title: force ? `Force ${vm.name} off?` : `Reset ${vm.name}?`,
      body: `<p class="wide">${force ? "This cuts the VM's power at once, like pulling the plug."
        : "This restarts the VM at once, like pressing its reset button."}
        Anything its guest hasn't written to disk is lost, and its file systems may need checking.
        ${vm.state === "running" ? "Try <strong>Shut down</strong> first if the guest still responds." : ""}</p>`,
      submitLabel: force ? "Force off" : "Reset",
      danger: true,
      submit: async () => {
        try {
          await runPower(vm, power);
          return true;
        } catch (error) {
          failure(dialogError, error);
          return false;
        }
      },
    });
    return;
  }
  runPower(vm, power).catch(error => showError(error));
}

// The same power action for several VMs.
function manyDialog() {
  const list = store.vms?.vms || [];
  openDialog({
    title: "Several VMs", submitLabel: "Go", body: manyBody(list),
    submit: async () => {
      const uuids = [...dialogFields.querySelectorAll('[name="vm"]:checked')].map(box => box.value);
      if (!uuids.length) {
        failure(dialogError, new Error("Tick at least one VM."), false);
        return false;
      }
      try {
        const answer = await sendJSON("/api/vms/power-many", "POST", { uuids, action: value(dialogFields, "action") });
        const done = answer.results.filter(item => !item.error);
        const failed = answer.results.filter(item => item.error);
        setNotice([`Done for ${done.length} of ${answer.results.length}.`, ...failed.map(item => item.error)].join(" "), failed.length > 0);
        refreshVms();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

let loadingStartOrder = false;
async function refreshStartOrder() {
  if (loadingStartOrder) return;
  loadingStartOrder = true;
  try {
    store.startOrder = await getJSON("/api/vms/start-order");
  } catch (error) {
    store.startOrder = { available: false, reason: error.message, items: [] };
  } finally {
    loadingStartOrder = false;
  }
  if (currentPage() === "guests" && safeToRender()) render();
}

function startOrderDialog() {
  const list = (store.vms?.vms || []).filter(vm => vm.persistent);
  if (store.startOrder && !store.startOrder.available) {
    showError(new Error(store.startOrder.reason));
    return;
  }
  const last = store.startOrder?.lastRun;
  const lastLine = last ? `<p class="wide dialog-note">At the last boot: ${last.results.map(item => esc(`${item.name || item.uuid} ${item.result}`
    + (item.error ? ` (${item.error})` : ""))).join(", ") || "nothing to start"}.</p>` : "";
  openDialog({
    title: "Start order at boot", submitLabel: "Save", body: `${startOrderBody(list, store.startOrder?.items || [])}${lastLine}`,
    submit: async () => {
      const items = [...dialogFields.querySelectorAll("[data-order-item]")]
        .filter(row => row.querySelector("[data-order-on]").checked)
        .map(row => ({ uuid: row.dataset.orderItem, delay: Number(row.querySelector("[data-order-delay]").value || 0) }));
      try {
        const answer = await sendJSON("/api/vms/start-order", "POST", { items });
        store.startOrder = { available: true, ...answer.startOrder };
        setNotice([items.length ? `Saved the start order: ${items.length} VM${items.length === 1 ? "" : "s"}.` : "No VMs start in order now.",
          ...(answer.notes || [])].join(" "));
        refreshVms();
        render();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

function vmSettingsDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const host = store.vms.host;
  const before = { name: vm.next.name ?? vm.name, vcpus: vm.next.vcpus ?? vm.vcpus,
    memoryMiB: vm.next.memoryMiB ?? vm.memoryMiB, autostart: vm.autostart };
  openDialog({
    title: `${vm.name} settings`,
    body: settingsBody(vm, host, field, checkField),
    submit: async () => {
      const after = {
        name: value(dialogFields, "name"),
        vcpus: number(dialogFields, "vcpus"),
        memoryMiB: number(dialogFields, "memory") === null ? null : Math.round(number(dialogFields, "memory") * 1024),
        autostart: checked(dialogFields, "autostart"),
      };
      const problem = !after.name ? "Give the VM a name."
        : !Number.isInteger(after.vcpus) || after.vcpus < 1 || after.vcpus > host.cpus ? `Choose between 1 and ${host.cpus} vCPUs.`
          : !Number.isFinite(after.memoryMiB) || after.memoryMiB < 128 ? "Give the VM at least 0.125 GiB (128 MiB) of memory."
            : null;
      if (problem) {
        failure(dialogError, { message: problem });
        return false;
      }
      const changed = Object.fromEntries(Object.entries(after).filter(([key, item]) => item !== before[key]));
      if (!Object.keys(changed).length) return true;
      try {
        const answer = await sendVm(uuid, "settings", changed);
        if (changed.name) store.vmShutdowns = {};
        setNotice([`Saved ${answer.vm.name}.`, ...answer.notes].join(" "));
        render();
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

async function vmDeleteDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const title = `Delete ${vm.name}?`;
  openDialog({ title, body: '<p class="wide">Checking its disks…</p>' });
  let disks;
  try {
    disks = (await getJSON(`/api/vms/${encodeURIComponent(uuid)}/disks`)).disks;
  } catch (error) {
    if (dialog.open) failure(dialogError, error);
    return;
  }
  if (!dialog.open) return;
  const guests = guestsOf(vm);
  const chosenDisks = () => [...dialogFields.querySelectorAll('input[name="disk"]:checked')].map(input => input.value);
  openDialog({
    title, body: `${deleteBody(vm, disks, guests)}${REVIEW_LOADING}`, submitLabel: "Delete VM", danger: true,
    submit: async () => {
      const chosen = chosenDisks();
      const forget = guests.length && checked(dialogFields, "forget");
      let answer;
      try {
        answer = await sendVm(uuid, "delete", reviewed({ disks: chosen }));
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
      const count = answer.deletedDisks.length;
      const message = [`Deleted ${vm.name}${count ? ` and ${count} disk${count > 1 ? "s" : ""}` : ""}.`, ...answer.notes].join(" ");
      keepNotice = location.hash !== "#guests";
      if (forget) {
        const ids = new Set(guests.map(guest => guest.id));
        const next = structuredClone(store.saved.config);
        dropGuests(next, ids);
        try {
          await save(next, `${message} Its KVM Edge address was removed too.`);
        } catch (error) {
          setNotice(`${message} Its KVM Edge address couldn't be removed: ${error.message}`, true);
        }
      } else {
        setNotice(message);
      }
      location.hash = "#guests";
      render();
      return true;
    },
  });
  startReview(`/api/vms/${encodeURIComponent(uuid)}/delete`, () => ({ disks: chosenDisks() }));
}

// Give one of a libvirt VM's interfaces a KVM Edge address, on the network it's attached to.
function reserveVm(uuid, mac) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const { config } = store.saved;
  const reserved = new Set(config.guests.map(guest => guest.mac));
  const nic = vm.interfaces.find(item => item.mac === mac) || vm.interfaces.find(item => !reserved.has(item.mac));
  if (!nic) return;
  const network = config.networks.find(item => item.name === nic.network || (nic.bridge && item.bridge === nic.bridge));
  vmDialog(null, network?.id || null, { name: vm.name, mac: nic.mac });
}

// ---------- Docker

let dockerTimer = null;
let statsTimer = null;
let loadingDocker = false;
let loadingDetail = null;  // The container whose detail is being read.
let shownDocker = "";

// Background tasks, followed closely on the Tasks page while any run.
let tasksTimer = null;
let loadingTasks = false;

async function refreshTasks() {
  if (loadingTasks) return;
  loadingTasks = true;
  clearTimeout(tasksTimer);
  try {
    store.tasks = await getJSON("/api/tasks");
  } catch (error) {
    store.tasks = { available: false, reason: error.message, tasks: [] };
  } finally {
    loadingTasks = false;
  }
  scheduleTasks();
  if (currentPage() === "tasks" && safeToRender()) render();
}

function scheduleTasks() {
  clearTimeout(tasksTimer);
  tasksTimer = currentPage() === "tasks" && !document.hidden
    ? setTimeout(() => { tasksTimer = null; refreshTasks(); }, tasksActive().length ? 2000 : 15_000) : null;
}

// The audit log, read when its page opens and when asked; it isn't polled.
let loadingAudit = false;

// ---------- alerts

let loadingAlerts = false;

// Every minute with the status, for the count beside Alerts; and when its page opens.
async function refreshAlerts() {
  if (loadingAlerts) return;
  loadingAlerts = true;
  try {
    store.alerts = await getJSON("/api/alerts");
  } catch (error) {
    if (!store.alerts || store.alerts.error) store.alerts = { error: error.message };
  } finally {
    loadingAlerts = false;
  }
  showAlertCount();
  if (currentPage() === "alerts" && !dialog.open && safeToRender()) render();
}

function showAlertCount() {
  const count = (store.alerts?.active || []).filter(alert => alert.firing).length;
  const badge = document.querySelector("[data-alert-count]");
  if (!badge) return;
  badge.hidden = !count;
  badge.textContent = String(count);
  badge.setAttribute("aria-label", `${count} firing`);
}

async function sendAlerts(path, body, message) {
  store.alerts = await sendJSON(`/api/alerts/${path}`, "POST", body);
  showAlertCount();
  if (message) setNotice(message);
  render();
}

function alertSettings(changes) {
  const { checks, reachability, rules } = store.alerts.settings;
  return { checks, reachability, rules, ...changes };
}

function alertDialog({ title, body, submitLabel = "Save", context = {}, send, message }) {
  openDialog({
    title, body, submitLabel, context,
    submit: async () => {
      try {
        await sendAlerts("settings", send(), message);
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

function watchDialog() {
  alertDialog({
    title: "What's watched", body: watchBody(selectField, checkField, store.alerts.settings),
    send: () => alertSettings({ checks: value(dialogFields, "checks"), reachability: checked(dialogFields, "reachability") }),
    message: "Saved. It takes effect at the next minute's check.",
  });
}

function ruleDialog(index) {
  const rules = store.alerts.settings.rules;
  const rule = index === undefined ? null : rules[Number(index)];
  alertDialog({
    title: rule ? "Edit the threshold" : "Add a threshold", submitLabel: rule ? "Save" : "Add",
    body: thresholdBody(field, selectField, checkField, rule, store.alerts.targets), context: { alertRule: true },
    send: () => {
      const entry = { id: rule?.id, metric: value(dialogFields, "metric"), target: value(dialogFields, "target"),
        above: Number(value(dialogFields, "above")), minutes: Number(value(dialogFields, "minutes")),
        enabled: checked(dialogFields, "enabled") };
      return alertSettings({ rules: rule ? rules.map(item => (item === rule ? entry : item)) : [...rules, entry] });
    },
    message: rule ? "Saved the threshold." : "Added the threshold. It's checked every minute.",
  });
}

async function refreshAudit(more = false) {
  if (loadingAudit) return;
  loadingAudit = true;
  const before = more ? store.audit?.next : null;
  if (store.audit) store.audit.loading = true;
  try {
    const page = await getJSON(`/api/audit?${auditQuery(store.auditFilters, { before })}`);
    store.audit = { ...page, events: more ? [...(store.audit?.events || []), ...page.events] : page.events };
  } catch (error) {
    store.audit = { events: more ? store.audit?.events || [] : [], next: null, agent: null, error: error.message };
  } finally {
    loadingAudit = false;
    if (store.audit) store.audit.loading = false;
  }
  if (currentPage() === "audit") render();
}

function filterAudit(filters) {
  store.auditFilters = filters;
  store.audit = null;
  render();
  refreshAudit();
}

// How KVM Edge is: read with live status, and whenever the Host page opens. Problems show on the Overview.
let loadingHealth = false;

async function refreshHealth() {
  if (loadingHealth) return;
  loadingHealth = true;
  try {
    store.health = await getJSON("/api/health");
  } catch {
    store.health = null;
  } finally {
    loadingHealth = false;
  }
  if (["overview", "host"].includes(currentPage()) && safeToRender()) render();
}

// What this host can do. The pages it gates redraw once it's known, unless a form is being filled in.
const GATED_PAGES = ["host", "guests", "storage", "backups"];
let loadingCapabilities = false;
let loadingHardware = false;
let loadingDiskHealth = false;

let loadingTopology = false;
let loadingSystem = false;
let loadingOwnCopies = false;
let usageTimer = null;

// The host as a system, read by the UI itself: on the Host page's first tab, and again on request.
async function refreshSystem() {
  if (loadingSystem) return;
  loadingSystem = true;
  try {
    store.system = await getJSON("/api/system");
  } catch (error) {
    store.system = { error: error.message };
  } finally {
    loadingSystem = false;
  }
  if (currentPage() === "host" && !pageArgument() && safeToRender()) render();
}

// KVM Edge's own settings, as the agent sees them: the copies kept before updates, and the last export.
let loadingUsers = false;

async function refreshUsers() {
  loadingUsers = true;
  try {
    store.users = await getJSON("/api/users");
  } catch (error) {
    store.users = { error: error.message };
  } finally {
    loadingUsers = false;
  }
  showPeople();
}

// Only the People section is drawn again: the rest of the page may have remote access settings being edited.
function showPeople() {
  const section = view.querySelector("#people");
  if (section && store.session) section.outerHTML = peopleSection(store.session);
}

function usersChanged(answer, message) {
  store.users = answer;
  setNotice(message);
  showPeople();
}

let loadingOidc = false;

async function refreshOidc() {
  loadingOidc = true;
  try {
    store.oidc = await getJSON("/api/oidc");
  } catch (error) {
    store.oidc = { error: error.message };
  } finally {
    loadingOidc = false;
  }
  showOidc();
}

function showOidc() {
  const section = view.querySelector("#oidc");
  if (section) section.outerHTML = providerSection();
}

// Off to the provider: it sends the browser back to /api/oidc/callback, which comes back here.
async function providerGo(purpose) {
  try {
    const { url } = await sendJSON("/api/oidc/start", "POST", { purpose });
    location.assign(url);
  } catch (error) {
    const box = view.querySelector("#sign-in-form .form-error");
    if (box) failure(box, error);
    else showError(error);
  }
}

function providerDialog() {
  openDialog({
    title: "Sign-in provider", submitLabel: "Check and save", body: providerBody(store.oidc),
    submit: async () => {
      for (const message of dialogFields.querySelectorAll(".field-msg")) message.hidden = true;
      const secret = dialogFields.querySelector('[name="clientSecret"]').value;
      try {
        store.oidc = await sendJSON("/api/oidc", "POST", {
          issuer: value(dialogFields, "issuer"), clientId: value(dialogFields, "clientId"), label: value(dialogFields, "label"),
          clientSecret: secret || (store.oidc.provider?.hasSecret ? null : "") });
        await refreshSession();
        showOidc();
        setNotice(`KVM Edge can reach ${store.oidc.provider.label}. People can link their accounts to it under Remote access.`);
        return true;
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
        return false;
      }
    },
  });
}

function providerRemoveDialog() {
  openDialog({
    title: "Remove the sign-in provider?", submitLabel: "Remove", danger: true,
    body: '<p class="wide">Signing in through it stops. Everyone can still sign in with their password. Links to it are kept, in case you set it up again.</p>',
    submit: async () => {
      try {
        store.oidc = await sendJSON("/api/oidc/remove", "POST", {});
        await refreshSession();
        showOidc();
        setNotice("Removed the sign-in provider.");
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

async function providerUnlink(username) {
  try {
    if (username) {
      usersChanged(await sendJSON("/api/users/oidc-unlink", "POST", { username }), `${username} can no longer sign in with the provider.`);
    } else {
      await sendJSON("/api/account/oidc/unlink", "POST", {});
      await refreshSession();
      render();
      setNotice("Your account is unlinked from the provider.");
    }
  } catch (error) {
    showError(error);
  }
}

let loadingTokens = false;

async function refreshTokens() {
  loadingTokens = true;
  try {
    store.tokens = await getJSON("/api/tokens");
  } catch (error) {
    store.tokens = { error: error.message };
  } finally {
    loadingTokens = false;
  }
  showTokens();
}

function showTokens() {
  const section = view.querySelector("#api-tokens");
  if (section) section.outerHTML = tokensSection();
}

function tokenShown(answer, name, message) {
  store.tokens = answer;
  showTokens();
  setNotice(message);
  openDialog({ title: `The token ${name}`, submitLabel: "Done", body: tokenShownBody(answer.token, name, location.origin),
    submit: () => true });
}

async function tokenCreateDialog() {
  // What it could be limited to: read now, as this page doesn't otherwise list them.
  const [machines, docker] = await Promise.allSettled([getJSON("/api/vms"), getJSON("/api/docker")]);
  const vmChoices = machines.status === "fulfilled" ? (machines.value.vms || []).map(vm => [vm.uuid, vm.name]) : [];
  const stackChoices = docker.status === "fulfilled"
    ? (docker.value.docker?.stacks || []).map(stack => [stack.name, stack.name]) : [];
  openDialog({
    title: "Make an API token", submitLabel: "Make token", body: tokenCreateBody(vmChoices, stackChoices),
    submit: async () => {
      for (const message of dialogFields.querySelectorAll(".field-msg")) message.hidden = true;
      const ticked = kind => [...dialogFields.querySelectorAll(`[name="scope-${kind}"]:checked`)].map(input => input.value);
      const scope = { vms: ticked("vms"), stacks: ticked("stacks") };
      const days = dialogFields.querySelector('[name="days"]').value;
      const name = value(dialogFields, "name");
      try {
        const answer = await sendJSON("/api/tokens", "POST", {
          name, role: dialogFields.querySelector('[name="role"]').value, days: days ? Number(days) : null,
          scope: scope.vms.length || scope.stacks.length ? scope : null });
        tokenShown(answer, answer.created.name, `Made the token ${answer.created.name}.`);
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
      }
      return false;
    },
  });
}

function tokenRotateDialog(id, name) {
  openDialog({
    title: `Rotate ${name}?`, submitLabel: "Rotate",
    body: `<p class="wide">The token gets a new secret. Whatever uses it needs the new one.</p>
      ${selectField({ scope: "rotate", name: "graceMinutes", label: "The old secret", value: "60", wide: true,
        options: [["0", "Stops working now"], ["60", "Works for another hour"], ["1440", "Works for another day"],
          ["10080", "Works for another week"]] })}`,
    submit: async () => {
      try {
        const answer = await sendJSON("/api/tokens/rotate", "POST", {
          id, graceMinutes: Number(dialogFields.querySelector('[name="graceMinutes"]').value) });
        tokenShown(answer, name, `Rotated ${name}.`);
      } catch (error) {
        failure(dialogError, error);
      }
      return false;
    },
  });
}

function tokenRevokeDialog(id, name) {
  openDialog({
    title: `Revoke ${name}?`, submitLabel: "Revoke", danger: true,
    body: `<p class="wide">Whatever uses it is refused from now on. The audit log keeps what it did.</p>`,
    submit: async () => {
      try {
        store.tokens = await sendJSON("/api/tokens/revoke", "POST", { id });
        showTokens();
        setNotice(`Revoked ${name}.`);
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

function inviteDialog() {
  openDialog({
    title: "Invite someone", submitLabel: "Make invitation link",
    body: `<p class="wide">They get a link that makes their own account, with a password and authenticator app they set up. Choose
        what they can do; you can change it later.</p>
      ${field({ scope: "invite", name: "username", label: "Their username", wide: true,
        hint: "Lowercase letters, numbers, dots, hyphens, or underscores, starting with a letter." })}
      ${selectField({ scope: "invite", name: "role", label: "Role", options: roleOptions(), value: "viewer", wide: true })}`,
    submit: async () => {
      for (const message of dialogFields.querySelectorAll(".field-msg")) message.hidden = true;
      try {
        const answer = await sendJSON("/api/users/invite", "POST", {
          username: value(dialogFields, "username"), role: dialogFields.querySelector('[name="role"]').value });
        usersChanged(answer, `Invited ${answer.username}.`);
        openDialog({ title: `The invitation for ${answer.username}`, submitLabel: "Done", body: inviteLinkBody(answer), submit: () => true });
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
      }
      return false;
    },
  });
}

function userRoleDialog(username, role) {
  const self = username === store.session?.username;
  openDialog({
    title: `${username}'s role`, submitLabel: "Change role",
    body: `<p class="wide">${self ? "You stay signed in, with the new role." : `${esc(username)} is signed out everywhere, and signs in again with the new role.`}</p>
      ${selectField({ scope: "user", name: "role", label: "Role", options: roleOptions(), value: role, wide: true })}`,
    submit: async () => {
      const chosen = dialogFields.querySelector('[name="role"]').value;
      try {
        const answer = await sendJSON("/api/users/role", "POST", { username, role: chosen });
        if (self) {
          await load();
          setNotice(`You're now ${roleLabel(chosen)}.`);
        } else {
          usersChanged(answer, `${username} is now ${roleLabel(chosen)}.`);
        }
        return true;
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
        return false;
      }
    },
  });
}

function userRemoveDialog(username) {
  openDialog({
    title: `Remove ${username}?`, submitLabel: "Remove account", danger: true,
    body: `<p class="wide">${esc(username)} is signed out everywhere and can't sign in again. The audit log keeps what they did.</p>`,
    submit: async () => {
      try {
        usersChanged(await sendJSON("/api/users/remove", "POST", { username }), `Removed ${username}.`);
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

async function withdrawInvite(id, username) {
  try {
    usersChanged(await sendJSON("/api/users/withdraw", "POST", { id }), `Withdrew the invitation for ${username}.`);
  } catch (error) {
    showError(error);
  }
}

// Accepting an invitation: the link's code, then a password, then the authenticator app.
async function showInvite(code) {
  document.body.classList.add("signed-out");
  clearTimeout(statusTimer);
  let invite;
  try {
    invite = { ...(await sendJSON("/api/invite/check", "POST", { invite: code })), code };
  } catch (error) {
    invite = { error: error.message };
  }
  view.innerHTML = invitePage(invite);
  view.querySelector('input[name="password"]')?.focus();
}

function leaveInvite() {
  history.replaceState(null, "", location.pathname + location.search);
  load();
}

async function submitInvite(form) {
  const box = form.querySelector(".form-error");
  const submit = form.querySelector('[type="submit"]');
  for (const message of form.querySelectorAll(".field-msg")) message.hidden = true;
  box.hidden = true;
  submit.disabled = true;
  const code = decodeURIComponent(location.hash.slice("#invite=".length));
  const password = name => form.querySelector(`[name="${name}"]`).value;
  const details = { invite: code, password: password("password"), confirm: password("confirm") };
  let setup;
  try {
    setup = await sendJSON("/api/invite/begin", "POST", details);
  } catch (error) {
    accountFailure(form, box, error);
    return;
  } finally {
    if (submit.isConnected) submit.disabled = false;
  }
  openDialog({
    title: "Set up two-factor sign-in", submitLabel: "Make my account", body: totpSetupBody(setup),
    submit: async () => {
      for (const item of dialogFields.querySelectorAll(".field-msg")) item.hidden = true;
      try {
        const result = await sendJSON("/api/invite/accept", "POST", { ...details, secret: setup.secret, code: value(dialogFields, "code") });
        history.replaceState(null, "", location.pathname + location.search);
        await load();
        showRecoveryCodes(result.recoveryCodes);
        setNotice(`Your account ${result.username} is ready. You're signed in.`);
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
      }
      return false;
    },
  });
}

async function refreshOwnCopies() {
  if (loadingOwnCopies) return;
  loadingOwnCopies = true;
  try {
    store.ownCopies = await getJSON("/api/own-copies");
  } catch (error) {
    store.ownCopies = { available: false, reason: error.message };
  } finally {
    loadingOwnCopies = false;
  }
  if (currentPage() === "host" && !pageArgument() && safeToRender()) render();
}

// Usage over time, on the Host page's Usage tab: read again every 15 seconds for the last hour, every minute otherwise.
const onUsage = () => currentPage() === "host" && pageArgument() === "usage";

function scheduleUsage() {
  clearTimeout(usageTimer);
  usageTimer = onUsage() ? setTimeout(refreshUsage, store.usageRange === "1h" ? 15000 : 60000) : null;
}

async function refreshUsage() {
  if (!onUsage()) {
    usageTimer = null;
    return;
  }
  if (store.usageLoading) return;
  store.usageLoading = true;
  const key = store.usageKey, span = store.usageRange;
  try {
    const [overview, series] = await Promise.all([getJSON("/api/metrics"),
      getJSON(`/api/metrics/series?key=${encodeURIComponent(key)}&range=${encodeURIComponent(span)}`)
        .catch(error => ({ error: error.message, key, range: span }))]);
    store.metrics = overview;
    if (store.usageKey === key && store.usageRange === span) store.usageSeries = series;
  } catch (error) {
    store.metrics = { error: error.message };
  } finally {
    store.usageLoading = false;
  }
  if (store.usageKey !== key || store.usageRange !== span) return refreshUsage();  // Changed while reading.
  if (onUsage() && safeToRender()) render();
  scheduleUsage();
}

function chooseUsage(changes) {
  Object.assign(store, changes);
  render();
  refreshUsage();
}

// Restart or shut down the host: what stops is reviewed, and its name typed to confirm.
function hostPowerDialog(action) {
  const name = store.system?.system?.hostname || "this host";
  const restart = action === "reboot";
  openDialog({
    title: `${restart ? "Restart" : "Shut down"} ${name}?`, submitLabel: restart ? "Restart" : "Shut down", danger: true,
    body: `<p class="wide">${restart ? "The host restarts, and KVM Edge with it. Reconnect once it's back."
      : "The host shuts down. KVM Edge can't start it again: that takes the machine's power button or its management controller."}</p>
      ${field({ scope: "hp", name: "hostname", label: `Type <code>${esc(name)}</code> to confirm`, wide: true, maxlength: 253 })}
      ${REVIEW_LOADING}`,
    context: { hostPower: true },
    submit: async () => {
      try {
        const answer = await sendJSON("/api/host/power", "POST", reviewed({ action, hostname: dialogFields.querySelector("#f-hp-hostname").value }));
        setNotice(answer.message);
        render();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
  startReview("/api/host/power", () => ({ action, hostname: dialogFields.querySelector("#f-hp-hostname")?.value || "" }));
}

// The host's networks, read when their tab is opened, and again on request.
async function refreshTopology(force = false) {
  if (loadingTopology) return;
  loadingTopology = true;
  try {
    store.topology = await getJSON(`/api/topology${force ? "?refresh=1" : ""}`);
  } catch (error) {
    store.topology = { error: error.message };
  } finally {
    loadingTopology = false;
  }
  if (currentPage() === "host" && pageArgument() === "network") render();
}

// The host's hardware, read when its tab is opened, and again on request.
async function refreshHardware() {
  if (loadingHardware) return;
  loadingHardware = true;
  try {
    store.hardware = await getJSON("/api/hardware");
  } catch (error) {
    store.hardware = { available: false, reason: error.message };
  } finally {
    loadingHardware = false;
  }
  if (currentPage() === "host" && pageArgument() === "hardware") render();
}

// The disks' SMART health, which the agent keeps for a while: read with the hardware.
async function refreshDiskHealth(force = false) {
  if (loadingDiskHealth) return;
  loadingDiskHealth = true;
  try {
    store.diskHealth = await getJSON(`/api/hardware/health${force ? "?refresh=1" : ""}`);
  } catch (error) {
    store.diskHealth = { available: false, reason: error.message, disks: [] };
  } finally {
    loadingDiskHealth = false;
  }
  if (currentPage() === "host" && pageArgument() === "hardware") render();
}

async function refreshCapabilities(force = false) {
  if (loadingCapabilities) return;
  loadingCapabilities = true;
  try {
    store.capabilities = await getJSON(`/api/capabilities${force ? "?refresh=1" : ""}`);
  } catch (error) {
    store.capabilities = { available: false, reason: error.message, items: [], features: {} };
  } finally {
    loadingCapabilities = false;
  }
  if (GATED_PAGES.includes(currentPage()) && (currentPage() === "host" || safeToRender())) render();
}

async function refreshDocker() {
  if (loadingDocker) return;
  loadingDocker = true;
  clearTimeout(dockerTimer);
  dockerTimer = null;
  try {
    store.docker = (await getJSON("/api/docker")).docker;
  } catch (error) {
    if (!store.docker && currentPage() === "containers") showError(error);
  } finally {
    loadingDocker = false;
  }
  showDocker();
  if (currentPage() === "containers" && !document.hidden) {
    dockerTimer = setTimeout(refreshDocker, pullsRunning() ? 1500 : 10_000);
    if (store.docker?.available && !statsTimer && !pageArgument()) refreshStats();
  }
}

// Docker measures each container's CPU over a second, so use is read on its own, more slowly.
async function refreshStats() {
  clearTimeout(statsTimer);
  statsTimer = null;
  try {
    store.dockerStats = (await getJSON("/api/docker/stats")).stats;
    showDocker();
  } catch {
    // Keep the last reading.
  }
  statsTimer = currentPage() === "containers" && !pageArgument() && !document.hidden ? setTimeout(refreshStats, 5000) : null;
}

// A stack's files and Compose's reading of them, for its page.
const STACK_DRAFT_FIELDS = { compose: true, override: true, env: true };

async function loadStackHistory(name) {
  try {
    store.stackHistory = { name, ...(await sendJSON("/api/docker/stack-history", "POST", { name })) };
  } catch (error) {
    store.stackHistory = { name, error: error.message };
  }
  if (currentPage() === "containers" && pageArgument() === `stack/${name}` && !dialog.open && safeToRender()) render();
}

async function stackDiffDialog(name, older, newer, title = `Changes in revision ${newer}`) {
  let answer;
  try {
    answer = await sendJSON("/api/docker/stack-diff", "POST", { name, older, newer });
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({ title, submitLabel: "Close", body: diffBody(answer.diff), submit: () => true });
  wideDialog();
}

// Deploy a stack from a repository: a first press reviews the branch's head, a second deploys that commit.
function gitDialog(name = null) {
  const source = name && store.stackDetail?.name === name ? store.stackDetail.detail?.source : null;
  const controller = new AbortController();
  let review = null;
  const fields = () => ({ name: name || value(dialogFields, "name").trim(), url: value(dialogFields, "url").trim(),
    ref: value(dialogFields, "ref").trim(), path: value(dialogFields, "path").trim(), username: value(dialogFields, "username").trim(),
    token: dialogFields.querySelector('[name="token"]').value, create: !name });
  dockerDialog({
    title: name ? `Deploy ${name} from Git` : "New stack from Git", submitLabel: "Review",
    body: gitSourceFields(name, source),
    send: async () => {
      if (!review) {
        review = (await sendDocker("stack-git-review", fields())).review;
        dialogFields.querySelector("[data-git-review]").innerHTML = gitReviewBody(review, diffBody);
        document.getElementById("dialog-submit").textContent = name ? "Deploy" : "Create";
        return null;
      }
      const accept = checked(dialogFields, "acceptExposed");
      if (review.unaccepted.length && !accept) throw new Error("This commit opens ports to other networks: tick the box to deploy it with them open.");
      const answer = await sendDocker("stack-git-deploy", { ...fields(), commit: review.commit, start: checked(dialogFields, "start"),
        public: accept ? review.unaccepted.map(item => item.key) : [] });
      controller.abort();
      const target = fields().name;
      if (!name) {
        keepNotice = true;
        location.hash = `#containers/stack/${target}`;
      } else loadStackDetail(name);
      return answer;
    },
  });
  wideDialog();
  // A change to the source after a review needs a new one.
  dialogFields.addEventListener("input", event => {
    if (!review || event.target.closest("[data-git-review]")) return;
    review = null;
    dialogFields.querySelector("[data-git-review]").innerHTML = "";
    document.getElementById("dialog-submit").textContent = "Review";
  }, { signal: controller.signal });
  dialog.addEventListener("close", () => controller.abort(), { once: true });
}

async function gitCheckDialog(name) {
  let review;
  try {
    review = (await sendDocker("stack-git-check", { name })).review;
  } catch (error) {
    showError(error);
    return;
  }
  if (review.upToDate) {
    setNotice(`${name} is up to date with ${review.ref}: ${review.commit.slice(0, 12)} ${review.subject}`);
    render();
    return;
  }
  dockerDialog({
    title: `Deploy ${review.commit.slice(0, 12)} to ${name}?`, submitLabel: "Deploy", body: `<div class="wide">${gitReviewBody(review, diffBody)}</div>`,
    send: async () => {
      const accept = checked(dialogFields, "acceptExposed");
      if (review.unaccepted.length && !accept) throw new Error("This commit opens ports to other networks: tick the box to deploy it with them open.");
      const answer = await sendDocker("stack-git-deploy", { name, url: review.url, ref: review.ref, path: review.path, username: "",
        token: "", commit: review.commit, create: false, start: checked(dialogFields, "start"),
        public: accept ? review.unaccepted.map(item => item.key) : [] });
      loadStackDetail(name);
      return answer;
    },
  });
  wideDialog();
}

function serviceDialog(name, service) {
  const detail = store.stackDetail?.name === name ? store.stackDetail.detail : null;
  const spec = detail?.services.find(item => item.name === service);
  if (!spec) return;
  const members = (store.docker?.containers || []).filter(item => item.project === name && item.service === service);
  dockerDialog({
    title: `${service} in ${name}`, submitLabel: "Go",
    body: serviceBody(spec, members),
    send: async () => {
      const action = dialogFields.querySelector('[name="serviceAction"]:checked')?.value;
      const count = action === "scale" ? Number(value(dialogFields, "count")) : null;
      return sendDocker("stack-service", { name, service, action, count });
    },
  });
}

function gitUnlinkDialog(name) {
  dockerDialog({
    title: `Unlink ${name} from its repository?`, submitLabel: "Unlink",
    body: '<p class="wide">It keeps running from the files checked out now, which aren\'t updated any more. Its compose file stays as it is, to edit here.</p>',
    send: async () => {
      const answer = await sendDocker("stack-git-unlink", { name });
      loadStackDetail(name);
      return answer;
    },
  });
}

async function stackAdoptDialog(name) {
  let plan;
  try {
    plan = (await sendDocker("stack-adopt-plan", { name })).plan;
  } catch (error) {
    showError(error);
    return;
  }
  dockerDialog({
    title: `Adopt ${name}?`, submitLabel: "Adopt", body: adoptBody(plan),
    send: async () => {
      const accept = checked(dialogFields, "acceptExposed");
      if (plan.unaccepted.length && !accept) {
        throw new Error("It opens ports to other networks: tick the box to adopt it with them open, or publish them on 127.0.0.1 where it was started first.");
      }
      const answer = await sendDocker("stack-adopt", { name, digest: plan.digest, public: accept ? plan.unaccepted.map(item => item.key) : [] });
      keepNotice = true;  // The notice says it was adopted, on its page.
      location.hash = `#containers/stack/${name}`;
      return answer;
    },
  });
  wideDialog();
}

async function stackRollbackDialog(name, revision) {
  const current = store.stackHistory?.current;
  let diff = null;
  try {
    diff = current ? (await sendJSON("/api/docker/stack-diff", "POST", { name, older: current, newer: revision })).diff : null;
  } catch (error) {
    showError(error);
    return;
  }
  dockerDialog({
    title: `Roll ${name} back to revision ${revision}?`, submitLabel: "Roll back",
    body: `<p class="wide">Its files are saved again as they were in revision ${revision}, as a new revision. What changes from now:</p>
      ${diff ? diffBody(diff) : ""}
      <label class="check-inline wide"><input type="checkbox" name="deploy" checked> Start it now, with the images it last ran with where
        they're still on this host (their tags are moved back to them)</label>
      <div class="wide" data-exposed></div>`,
    send: async () => {
      const accepted = checked(dialogFields, "acceptExposed") ? (active.context.exposed || []).map(item => item.key) : [];
      try {
        const answer = await sendDocker("stack-rollback", { name, revision, deploy: checked(dialogFields, "deploy"), public: accepted });
        loadStackDetail(name);
        return answer;
      } catch (error) {
        if (!error.answer?.exposed) throw error;
        active.context.exposed = error.answer.exposed;
        dialogFields.querySelector("[data-exposed]").innerHTML = exposedBody(error.answer.exposed, `Revision ${revision}`, null);
        return null;
      }
    },
  });
  wideDialog();
}

async function loadStackDetail(name) {
  if (store.stackDetail?.name === name && store.stackDetail.loading) return;
  loadStackHistory(name);
  store.stackDetail = { name, loading: true, detail: store.stackDetail?.name === name ? store.stackDetail.detail : null };
  try {
    store.stackDetail = { name, detail: await sendJSON("/api/docker/stack-inspect", "POST", { name }) };
  } catch (error) {
    store.stackDetail = { name, error: error.message };
  }
  if (currentPage() === "containers" && pageArgument() === `stack/${name}` && !dialog.open) render();
}

function editStack(name) {
  const stack = store.stackDetail?.name === name && store.stackDetail.detail?.stack;
  if (!stack) return;
  store.stackDraft = { name, tab: "compose", compose: stack.compose, override: stack.override, env: stack.env,
    profiles: [...stack.profiles], available: null, result: null };
  render();
  view.querySelector("[data-stack-editor] textarea:not([hidden])")?.focus();
}

function stackDraftBody(draft) {
  return { name: draft.name, compose: draft.compose, override: draft.override, env: draft.env, profiles: draft.profiles };
}

async function checkStack() {
  const draft = store.stackDraft;
  try {
    const result = await sendDocker("stack-check", { ...stackDraftBody(draft), create: false });
    draft.result = result;
    draft.available = result.available;
  } catch (error) {
    draft.result = { error: error.message };
  }
  render();
}

async function saveStack(then) {
  const draft = store.stackDraft;
  const accept = view.querySelector('[data-stack-editor] [name="acceptExposed"]')?.checked;
  const accepted = accept ? (draft.result?.unaccepted || []).map(item => item.key) : [];
  let saved;
  try {
    saved = await sendDocker("stack-save", { ...stackDraftBody(draft), create: false, public: accepted });
  } catch (error) {
    draft.result = error.answer?.exposed ? { unaccepted: error.answer.exposed, message: error.message } : { error: error.message };
    render();
    return;
  }
  store.stackDraft = null;
  let message = [saved.message, ...(saved.notes || [])].join(" ");
  if (then === "update") {
    try {
      await sendDocker("stack-action", { name: draft.name, action: "update" });
      message += " Updating it: its progress shows above.";
    } catch (error) {
      message += ` It didn't update: ${error.message}`;
    }
  }
  setNotice(message);
  await loadStackDetail(draft.name);
  refreshDocker();
}

function stackPagePublishLocally() {
  const draft = store.stackDraft;
  const { text, changed } = publishLocally(draft.compose);
  draft.compose = text;
  draft.tab = "compose";
  draft.result = { message: changed ? `${changed} port${changed === 1 ? " is" : "s are"} now published on 127.0.0.1. Check or save again.`
    : "No short-form ports to change. Add host_ip: 127.0.0.1 to long-form ports yourself." };
  render();
}

// A container's detail: Docker's inspect, with the environment's values left out unless reveal.
async function loadContainerDetail(id, reveal = false) {
  if (loadingDetail === id) return;
  loadingDetail = id;
  store.containerDetail = { id, container: store.containerDetail?.id === id ? store.containerDetail.container : null };
  try {
    store.containerDetail = { id, container: (await sendJSON(`/api/docker/${reveal ? "inspect-reveal" : "inspect"}`, "POST", { id })).container };
  } catch (error) {
    store.containerDetail = { id, error: error.message };
  } finally {
    loadingDetail = null;
  }
  if (currentPage() === "containers" && pageArgument() === id && !dialog.open && safeToRender()) render();
}

// A stack's jobs, as last seen on its page: when one ends, its deployment's outcome is read again.
let shownStackJobs = "";

function showDocker() {
  const [part, stackName] = currentPage() === "containers" ? pageArgument().split("/") : [];
  if (part === "stack" && stackName) {
    const jobs = JSON.stringify((store.docker?.stackJobs || []).filter(job => job.stack === stackName).map(job => [job.id, job.state]));
    if (jobs !== shownStackJobs) {
      if (shownStackJobs) loadStackHistory(stackName);
      shownStackJobs = jobs;
    }
  }
  // The detail is read again once the container's state changes, by an action here or elsewhere.
  const detail = store.containerDetail;
  const now = detail?.container && containerById(detail.id);
  if (now && now.state !== detail.container.state.status && currentPage() === "containers" && pageArgument() === detail.id) {
    loadContainerDetail(detail.id, detail.container.revealed);
  }
  const shown = JSON.stringify([store.docker, store.dockerStats]);
  if (shown !== shownDocker && currentPage() === "containers" && !dialog.open && safeToRender()) {
    shownDocker = shown;
    render();
  }
}

async function sendDocker(path, body) {
  const answer = await sendJSON(`/api/docker/${path}`, "POST", body);
  if (answer.docker) store.docker = answer.docker;
  return answer;
}

function dockerDialog({ title, body, submitLabel, danger = false, send }) {
  openDialog({
    title, body, submitLabel, danger,
    submit: async () => {
      try {
        const answer = await send();
        if (answer === null) return false;
        setNotice([answer.message, ...(answer.notes || [])].filter(Boolean).join(" "));
        render();
        refreshDocker();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

function containerAction(id, action) {
  const container = containerById(id);
  if (!container) return;
  if (action === "remove" || action === "kill" || action === "stop") {
    const words = {
      stop: ["Stop", `Docker asks ${container.name} to stop, and ends it after 10 seconds if it hasn't.`],
      kill: ["Kill", `${container.name} is ended at once, losing anything it hasn't saved.`],
      remove: ["Remove", `${container.name} is deleted with its own files. Volumes it used are kept.${container.project
        ? " It belongs to a Compose project, which will make it again when the project next starts." : ""}`],
    }[action];
    dockerDialog({
      title: `${words[0]} ${container.name}?`, submitLabel: words[0], danger: action !== "stop",
      body: `<p class="wide">${esc(words[1])}</p>`,
      send: () => sendDocker("container", { id, action }),
    });
    return;
  }
  sendDocker("container", { id, action })
    .then(answer => { setNotice(answer.message); render(); })
    .catch(error => showError(error));
}

// A container's logs: how many lines, which stream, with times or not, searched, followed, and downloaded.
async function logsDialog(id) {
  const container = containerById(id);
  let answer;
  try {
    answer = await sendDocker("logs", { id, tail: 200 });
  } catch (error) {
    showError(error);
    return;
  }
  let lines = answer.lines;
  let timer = null;
  const option = name => dialogFields.querySelector(`[name="${name}"]`);
  const show = () => {
    const pre = dialogFields.querySelector("[data-logs]");
    if (!pre) return;
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 4;
    const shown = logLines(lines, { timestamps: option("timestamps").checked, search: option("search").value });
    pre.innerHTML = shown.html;
    dialogFields.querySelector("[data-log-count]").textContent = option("search").value.trim()
      ? `${shown.count} of ${lines.length} lines` : "";
    if (atEnd || !pre.dataset.shown) pre.scrollTop = pre.scrollHeight;
    pre.dataset.shown = "1";
  };
  const fetchLines = async () => {
    try {
      const again = await sendDocker("logs", { id, tail: Number(option("tail").value), stream: option("stream")?.value || "both" });
      lines = again.lines;
      dialogError.hidden = true;
      show();
    } catch (error) {
      failure(dialogError, error, false);
    }
  };
  openDialog({
    title: `${container?.name || answer.name}: logs`, submitLabel: "Refresh",
    body: logsBody(answer),
    submit: async () => {
      await fetchLines();
      return false;  // Stay open.
    },
  });
  active.context.logs = { name: container?.name || answer.name, lines: () => lines };
  const listening = new AbortController();  // The dialog's fields are shared: these go when it closes.
  dialogFields.addEventListener("change", event => {
    if (["tail", "stream"].includes(event.target.name)) fetchLines();
    if (event.target.name === "timestamps") show();
    if (event.target.name === "follow") {
      clearInterval(timer);
      timer = event.target.checked ? setInterval(() => { if (!document.hidden) fetchLines(); }, 2000) : null;
    }
  }, { signal: listening.signal });
  dialogFields.querySelector('[name="search"]').addEventListener("input", show, { signal: listening.signal });
  dialog.addEventListener("close", () => {
    clearInterval(timer);
    listening.abort();
  }, { once: true });
  wideDialog();
  show();
}

function downloadLogs() {
  const logs = active?.context?.logs;
  if (!logs) return;
  const text = logs.lines().map(line => `${line.stream === "err" ? "[stderr] " : ""}${line.text}`).join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([`${text}\n`], { type: "text/plain" }));
  link.download = `${logs.name}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.log`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function imageDetailDialog(image) {
  let answer;
  try {
    answer = await sendDocker("image-detail", { image });
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({ title: answer.image.tags[0] || image.replace(/^sha256:/, "").slice(0, 12), submitLabel: "Close",
    body: imageBody(answer.image), submit: () => true });
  wideDialog();
}

function imageTagDialog(image, label) {
  dockerDialog({
    title: `Tag ${label}`, submitLabel: "Tag",
    body: field({ scope: "it", name: "reference", label: "New name", wide: true, placeholder: "registry.example.com/team/app:2.1",
      maxlength: 255, hint: "Another name for the same image: to push it to a registry, or keep this version under a name of its own." }),
    send: () => sendDocker("image-tag", { image, reference: value(dialogFields, "reference").trim() }),
  });
}

function pushDialog(id) {
  const image = store.docker.images.find(item => item.id === id);
  dockerDialog({
    title: "Push an image", submitLabel: "Push",
    body: `<div class="field wide"><label for="f-push-reference">Name to push</label>
        <select id="f-push-reference" name="reference">${image.tags.map(tag => `<option>${esc(tag)}</option>`).join("")}</select>
        <small class="hint">The registry is the name's first part, or Docker Hub. To push somewhere else, <strong>Tag</strong> it with that
          registry's name first. A registry that needs a login needs one under <strong>Registries</strong>.</small></div>`,
    send: async () => {
      const reference = dialogFields.querySelector("[name=reference]").value;
      await sendDocker("push", { reference });
      return { message: `Pushing ${reference}. Its progress shows under Images.` };
    },
  });
}

function registryLoginDialog() {
  dockerDialog({
    title: "Add a registry login", submitLabel: "Sign in",
    body: `${field({ scope: "rg", name: "server", label: "Registry", placeholder: "ghcr.io, or registry.example.com:5000", maxlength: 255,
        hint: "Its host name, with the port if it has one. docker.io for Docker Hub." })}
      ${field({ scope: "rg", name: "username", label: "User name", maxlength: 255 })}
      ${field({ scope: "rg", name: "password", label: "Password or access token", type: "password", wide: true, maxlength: 4096,
        hint: "An access token with only pull (and push, if needed) rights is safer than a password. Docker checks it with the registry before it's kept." })}`,
    send: () => sendDocker("registry-login", { server: value(dialogFields, "server").trim(), username: value(dialogFields, "username").trim(),
      password: dialogFields.querySelector("[name=password]").value }),
  });
}

function registryLogoutDialog(server) {
  dockerDialog({
    title: `Sign out of ${server}?`, submitLabel: "Sign out", danger: true,
    body: `<p class="wide">The login is deleted from this host. Pulls of private images from ${esc(server)}, by containers and stacks alike, fail until one is added again.</p>`,
    send: () => sendDocker("registry-logout", { server }),
  });
}

function registryTagsDialog(server) {
  openDialog({ title: "Browse a registry's tags", submitLabel: "Close", body: registryTagsBody(store.docker, server), submit: () => true });
  wideDialog();
  const list = async () => {
    const shown = dialogFields.querySelector("[data-registry-tags]");
    shown.innerHTML = '<p class="muted">Asking the registry…</p>';
    try {
      shown.innerHTML = registryTagList(await sendDocker("registry-tags", { server: dialogFields.querySelector("[name=server]").value,
        repository: dialogFields.querySelector("[name=repository]").value.trim() }));
    } catch (error) {
      shown.innerHTML = `<p class="callout bad">${esc(error.message)}</p>`;
    }
  };
  dialogFields.querySelector("[data-registry-list]").addEventListener("click", list);
  dialogFields.querySelector("[name=repository]").addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      list();
    }
  });
  dialogFields.querySelector("[data-registry-tags]").addEventListener("click", async event => {
    const reference = event.target.closest("[data-registry-pull]")?.dataset.registryPull;
    if (!reference) return;
    try {
      await sendDocker("pull", { reference });
      dialog.close();
      setNotice(`Pulling ${reference}. Its progress shows under Images.`);
      render();
      refreshDocker();
    } catch (error) {
      showError(error);
    }
  });
}

async function checkImageUpdates() {
  setNotice("Asking each image's registry which image its tag names now…");
  try {
    store.dockerUpdates = (await sendDocker("image-updates", {})).updates;
    const newer = Object.values(store.dockerUpdates).filter(update => update.status === "newer").length;
    setNotice(newer ? `${newer} tag${newer === 1 ? " has a newer image" : "s have newer images"}. Pull to update the image;
      containers using it change once recreated.` : "Every tag that could be checked is up to date.");
  } catch (error) {
    showError(error);
  }
  render();
}

async function processesDialog(id) {
  const load = () => sendDocker("processes", { id });
  let answer;
  try {
    answer = await load();
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({
    title: `What runs in ${answer.name}`, submitLabel: "Refresh", body: processesBody(answer),
    submit: async () => {
      try {
        dialogFields.querySelector(".processes").outerHTML = processesBody(await load()).replace(/^<div[^>]*>|<\/div>$/g, "");
      } catch (error) {
        failure(dialogError, error, false);
      }
      return false;
    },
  });
  wideDialog();
}

function scrollLogs() {
  const pre = dialogFields.querySelector(".container-logs");
  if (pre) pre.scrollTop = pre.scrollHeight;
}

// Build an image: from a stack's folder, or from an archive uploaded first.
async function buildDialog() {
  let info;
  try {
    info = (await sendDocker("build-info", {})).info;
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({
    title: "Build an image", submitLabel: "Build",
    body: buildBody(info, store.docker?.stacks || []),
    submit: async () => {
      const stack = value(dialogFields, "stack");
      const file = dialogFields.querySelector('[name="file"]').files[0];
      if (!stack && !file) {
        failure(dialogError, { message: "Choose an archive to build from." });
        return false;
      }
      const number = name => (value(dialogFields, name) === "" ? null : Number(value(dialogFields, name)));
      const args = {};
      for (const line of lines(dialogFields, "args")) {
        const at = line.indexOf("=");
        args[at < 0 ? line : line.slice(0, at).trim()] = at < 0 ? "" : line.slice(at + 1);
      }
      const request = {
        source: stack ? "stack" : "upload", ...(stack ? { stack } : {}),
        folder: value(dialogFields, "folder"), dockerfile: value(dialogFields, "dockerfile"), tag: value(dialogFields, "tag"),
        args, platforms: [...dialogFields.querySelectorAll('[name="platform"]:checked')].map(box => box.value),
        push: checked(dialogFields, "push"), pull: checked(dialogFields, "pull"), noCache: checked(dialogFields, "noCache"),
        memoryMb: number("memoryMb"), cpus: number("cpus"), minutes: number("minutes"),
      };
      try {
        if (!stack) request.upload = await uploadContext(file);
        const answer = await sendDocker("build", request);
        setNotice(`Building ${answer.job.tag}. Its output shows under Images.`);
        render();
        refreshDocker();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
  wideDialog();
  const source = dialogFields.querySelector('[name="stack"]');
  source.addEventListener("change", () => {
    dialogFields.querySelector("[data-build-upload]").hidden = Boolean(source.value);
  });
}

// Send a build context to the UI, which keeps it for the agent. Its upload ID.
function uploadContext(file) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/docker/build-context");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.onload = () => {
      let answer = {};
      try { answer = JSON.parse(xhr.responseText); } catch { /* reported below */ }
      if (xhr.status === 200 && answer.upload) resolve(answer.upload);
      else reject(new Error(answer.error || "The upload failed."));
    };
    xhr.onerror = () => reject(new Error("The upload stopped. Check your connection to KVM Edge and try again."));
    xhr.send(file);
  });
}

function pullDialog() {
  dockerDialog({
    title: "Pull an image", submitLabel: "Pull",
    body: field({ scope: "dk", name: "reference", label: "Image", wide: true, placeholder: "nginx:1.27", maxlength: 255,
      hint: "From Docker Hub by name (<code>nginx</code>, <code>postgres:17</code>), or from another registry with its address (<code>ghcr.io/owner/app:2.1</code>). Without a tag, the latest." }),
    send: () => sendDocker("pull", { reference: value(dialogFields, "reference") })
      .then(answer => ({ ...answer, message: `Pulling ${answer.job.reference}. Its progress shows under Images.` })),
  });
  active.context.freeText = true;
}

// Send a container's spec; ports open to other networks, or the host's network, go only once accepted, each by name.
// Null after showing what needs accepting.
async function sendSpec(path, fields) {
  const accepted = checked(dialogFields, "acceptExposed") ? (active.context.exposed || []).map(item => item.key) : [];
  try {
    return await sendDocker(path, { ...fields, public: accepted });
  } catch (error) {
    if (!error.answer?.exposed) throw error;
    active.context.exposed = error.answer.exposed;
    const box = dialogFields.querySelector("[data-exposed]");
    box.innerHTML = exposedBody(error.answer.exposed, "This container", "container-publish-locally");
    box.scrollIntoView({ block: "nearest" });
    return null;
  }
}

function wideDialog() {
  active.context.freeText = true;
  dialog.classList.add("wide-dialog");
  dialog.addEventListener("close", () => dialog.classList.remove("wide-dialog"), { once: true });
}

// A container's settings, with its environment's values: reading them is noted in the audit log.
async function containerSettings(id) {
  try {
    return await sendDocker("container-spec", { id });
  } catch (error) {
    showError(error);
    return null;
  }
}

function containerCreateDialog(spec = null, lost = []) {
  if (!store.docker?.available) return;
  dockerDialog({
    title: spec ? `Clone ${spec.name}` : "New container", submitLabel: "Create",
    body: `${spec ? `<p class="wide dialog-note">A new container with the same settings. Its published ports are left out, as they'd
        clash; named volumes and host paths are shared with ${esc(spec.name)}, so both see the same data.
        ${lost.length ? `It won't have: ${esc(lost.join(", "))}.` : ""}</p>` : ""}
      ${containerBody(store.docker, spec ? { ...spec, name: `${spec.name}-copy`, ports: [] } : null)}`,
    send: async () => {
      const created = await sendSpec("container-create", { spec: containerSpec(dialogFields) });
      if (!created) return null;
      keepNotice = true;  // The notice says what was created, on its page.
      location.hash = `#containers/${created.id}`;
      return created;
    },
  });
  wideDialog();
}

async function containerCloneDialog(id) {
  const settings = await containerSettings(id);
  if (settings) containerCreateDialog(settings.spec, settings.lost);
}

async function containerEditDialog(id) {
  const settings = await containerSettings(id);
  if (!settings) return;
  if (settings.lost.length) {
    showError({ message: `KVM Edge can't recreate ${settings.spec.name} without losing: ${settings.lost.join(", ")}. `
      + "Change it the way it was made, or clone it to start a copy without them." });
    return;
  }
  const before = settings.spec;
  dockerDialog({
    title: `Edit ${before.name}`, submitLabel: "Recreate",
    body: containerBody(store.docker, before, "edit"),
    send: async () => {
      const spec = containerSpec(dialogFields);
      const pull = checked(dialogFields, "pull");
      const changes = specChanges(before, spec);
      // What changes is shown first, and sent once it's been seen as it is.
      const seen = JSON.stringify([spec, pull]);
      if (active.context.reviewed !== seen) {
        active.context.reviewed = seen;
        const box = dialogFields.querySelector("[data-diff]");
        box.innerHTML = changes.length || pull ? `<div class="callout"><p><strong>Recreating changes:</strong></p><ul>
            ${changes.map(change => `<li>${esc(change)}</li>`).join("")}${pull ? "<li>The image, if there's a newer one</li>" : ""}</ul>
            <p>Select Recreate again to go ahead.</p></div>`
          : '<div class="callout warn">Nothing changed. Tick Pull the image again to update it.</div>';
        box.scrollIntoView({ block: "nearest" });
        return null;
      }
      const stopTimeout = Number(value(dialogFields, "stopTimeout") || 10);
      const started = await sendSpec("container-recreate", { id, spec, pull, stopTimeout });
      if (!started) return null;
      keepNotice = true;
      location.hash = "#containers";
      return started;
    },
  });
  wideDialog();
}

function numberField(name, label, initial, hint) {
  return `<div class="field" data-field="${name}"><label for="f-n-${name}">${label}</label>
    <input id="f-n-${name}" name="${name}" type="number" min="1" max="300" step="1" value="${initial}" aria-describedby="f-n-${name}-hint">
    <small class="hint" id="f-n-${name}-hint">${hint}</small></div>`;
}

function containerUpdateDialog(id) {
  const container = containerById(id);
  if (!container) return;
  dockerDialog({
    title: `Update ${container.name}?`, submitLabel: "Update",
    body: `<p class="wide">KVM Edge pulls <code>${esc(container.image)}</code> again. If there's a newer image, it stops
        ${esc(container.name)}, makes it again from the newer image with the same settings, and checks it comes up. The old one is
        kept, stopped, as <code>${esc(container.name)}.previous</code>, still with the old image, to roll back to.</p>
      ${numberField("stopTimeout", "Time to stop", 10, "Seconds before Docker ends it.")}`,
    send: async () => {
      const settings = await sendDocker("container-spec", { id });
      const started = await sendSpec("container-recreate", { id, spec: settings.spec, pull: true,
        stopTimeout: Number(value(dialogFields, "stopTimeout") || 10) });
      if (!started) return null;
      keepNotice = true;
      location.hash = "#containers";
      return started;
    },
  });
}

function containerRenameDialog(id) {
  const container = containerById(id);
  if (!container) return;
  dockerDialog({
    title: `Rename ${container.name}`, submitLabel: "Rename",
    body: `<div class="field wide"><label for="f-cr-name">New name</label>
      <input id="f-cr-name" name="name" maxlength="63" value="${esc(container.name)}" data-required autocomplete="off" spellcheck="false"></div>
      <p class="wide dialog-note">Other containers that reach it by name on a Docker network need the new one.</p>`,
    send: async () => {
      const answer = await sendDocker("container-rename", { id, name: value(dialogFields, "name").trim() });
      store.containerDetail = null;  // Read again, with its new name.
      return answer;
    },
  });
}

function containerRollbackDialog(id) {
  const container = containerById(id);
  if (!container) return;
  const previous = store.docker.containers.find(other => other.name === `${container.name}.previous`);
  dockerDialog({
    title: `Roll ${container.name} back?`, submitLabel: "Roll back", danger: true,
    body: `<p class="wide">${esc(container.name)} stops, and the container it replaced starts again in its place
        (<code>${esc(previous?.image || "")}</code>), with the settings it had. The newer one is kept, stopped, as
        <code>${esc(container.name)}.previous</code>.</p>
      ${numberField("stopTimeout", "Time to stop", 10, "Seconds before Docker ends it.")}`,
    send: async () => {
      const answer = await sendDocker("container-rollback", { id, stopTimeout: Number(value(dialogFields, "stopTimeout") || 10) });
      keepNotice = true;
      location.hash = `#containers/${answer.id}`;
      return answer;
    },
  });
}

function networkCreateDialog() {
  dockerDialog({
    title: "New network", submitLabel: "Create", body: networkBody(),
    send: () => sendDocker("network-create", { name: value(dialogFields, "name").trim(), internal: checked(dialogFields, "internal"),
      subnet: value(dialogFields, "subnet").trim(), gateway: value(dialogFields, "gateway").trim() }),
  });
}

function networkConnectDialog(network) {
  dockerDialog({
    title: `Connect a container to ${network}`, submitLabel: "Connect", body: connectBody(store.docker, network),
    send: () => sendDocker("network-connect", { network, container: value(dialogFields, "container"),
      aliases: (dialogFields.querySelector('[name="aliases"]')?.value || "").split(/[\s,]+/).filter(Boolean),
      address: (dialogFields.querySelector('[name="address"]')?.value || "").trim() }),
  });
}

function volumeCreateDialog() {
  dockerDialog({
    title: "New volume", submitLabel: "Create",
    body: `<div class="field wide"><label for="f-dv-name">Name</label>
      <input id="f-dv-name" name="name" maxlength="128" placeholder="media" data-required autocomplete="off" spellcheck="false"></div>
      <p class="wide dialog-note">Storage that Docker keeps apart from any container, to mount in one: it stays when the container goes.</p>`,
    send: () => sendDocker("volume-create", { name: value(dialogFields, "name").trim() }),
  });
}

async function measureVolumes() {
  setNotice("Measuring volumes: Docker reads every file, which can take a while.");
  try {
    store.dockerUsage = (await sendDocker("volume-usage", {})).usage;
    setNotice("");
  } catch (error) {
    showError(error);
  }
  render();
}

function containerPublishLocally() {
  const area = dialogFields.querySelector('[name="ports"]');
  const { text, changed } = portsLocally(area.value);
  area.value = text;
  active.context.exposed = null;
  const host = dialogFields.querySelector('[name="network"]').value === "host";
  dialogFields.querySelector("[data-exposed]").innerHTML = `<div class="callout${changed && !host ? "" : " warn"}">${changed
    ? `${changed} port${changed === 1 ? " is" : "s are"} now published on 127.0.0.1.` : "No ports to change."}
    ${host ? " The host's network can't be kept to this host: choose another network." : " Create it to check again."}</div>`;
  area.focus();
}

// The app catalog: its templates, and importing one.
async function catalogDialog() {
  let templates;
  try {
    templates = (await sendJSON("/api/catalog", "GET")).templates;
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({ title: "App catalog", body: "" });
  showCatalog(templates);
  wideDialog();
}

// The catalog's list in the open dialog, with its import field ready.
function showCatalog(templates) {
  store.catalog = templates;
  dialogFields.innerHTML = catalogBody(templates);
  dialogFields.querySelector('[name="import"]').addEventListener("change", async event => {
    const file = event.target.files[0];
    if (!file) return;
    try {
      const template = JSON.parse(await file.text());
      const answer = await sendJSON("/api/catalog/import", "POST", { template });
      showCatalog(answer.templates);
      dialogError.hidden = true;
      setNotice(answer.replaced ? `Imported ${answer.template.name} version ${answer.template.version}, in place of version ${answer.replaced}.`
        : `Imported ${answer.template.name}.`);
    } catch (error) {
      failure(dialogError, error instanceof SyntaxError ? new Error("That file isn't JSON.") : error, false);
    }
  });
}

// One template's parameters, then the stack it makes, to check and save.
function catalogUseDialog(id) {
  const template = (store.catalog || []).find(item => item.id === id);
  if (!template) return;
  openDialog({
    title: `Start ${template.name}`, submitLabel: "Continue",
    body: `<div class="field wide" data-field="stackName"><label for="f-cat-stackName">Stack name</label>
        <input id="f-cat-stackName" name="stackName" value="${esc(template.id.replace(/[^a-z0-9_-]/g, "-"))}" maxlength="63"
          autocomplete="off" spellcheck="false"></div>${catalogFormBody(template)}`,
    submit: async () => {
      const values = {};
      for (const parameter of template.parameters || []) {
        const raw = value(dialogFields, parameter.name);
        values[parameter.name] = ["port", "number"].includes(parameter.type) && raw !== "" ? Number(raw) : raw;
      }
      let made;
      try {
        made = await sendJSON("/api/catalog/render", "POST", { id, values });
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
      const stackName = value(dialogFields, "stackName");
      dialog.addEventListener("close", () => stackDialog(null, { name: stackName, ...made }), { once: true });
      return true;
    },
  });
  active.context.freeText = true;
}

async function stackDialog(name = null, made = null) {
  let stack = made;
  if (name) {
    try {
      stack = (await sendDocker("stack", { name })).stack;
    } catch (error) {
      showError(error);
      return;
    }
  }
  dockerDialog({
    title: name ? `Edit ${name}` : made ? "Check the new stack" : "New stack", submitLabel: name ? "Save" : "Create",
    body: `${made ? `<div class="wide callout">${[made.generated.length ? `Made ${made.generated.join(", ")}: kept in the .env below.` : "",
      ...made.notes].filter(Boolean).map(esc).join(" ") || "Made from the app catalog."}${made.website
      ? ` Once it's saved, a website for <strong>${esc(made.website.hostname)}</strong> is offered.` : ""}</div>` : ""}${stackBody(stack, !name, made?.name || "")}`,
    send: async () => {
      const stackName = name || dialogFields.querySelector('[name="name"]').value.trim();
      const start = checked(dialogFields, "start");
      // Ports and networks open to other networks are saved only once accepted, each by name.
      const accepted = checked(dialogFields, "acceptExposed") ? (active.context.exposed || []).map(item => item.key) : [];
      let saved;
      try {
        saved = await sendDocker("stack-save", {
          name: stackName, compose: dialogFields.querySelector('[name="compose"]').value,
          env: dialogFields.querySelector('[name="env"]').value, create: !name, public: accepted,
        });
      } catch (error) {
        if (!error.answer?.exposed) throw error;
        active.context.exposed = error.answer.exposed;
        const box = dialogFields.querySelector("[data-exposed]");
        box.innerHTML = exposedBody(error.answer.exposed);
        box.scrollIntoView({ block: "nearest" });
        return null;
      }
      if (made?.website) {
        // The website for it, in its own dialog once this one closes.
        const { hostname, port } = made.website;
        dialog.addEventListener("close", () => exposeForm({ guestId: HOST_TARGET, service: "web", port, domain: hostname }), { once: true });
      }
      if (!start) return saved;
      try {
        await sendDocker("stack-action", { name: stackName, action: "up" });
      } catch (error) {
        return { ...saved, message: `${saved.message} It didn't start: ${error.message}` };
      }
      return { ...saved, message: `${saved.message} Starting it: its progress shows under Stacks.` };
    },
  });
  active.context.freeText = true;
  dialog.classList.add("wide-dialog");
  dialog.addEventListener("close", () => dialog.classList.remove("wide-dialog"), { once: true });
}

// Which stack jobs' output is shown, so a redraw keeps it open. Toggle events don't bubble.
view.addEventListener("toggle", event => {
  const job = event.target.closest?.("[data-job-output]")?.dataset.jobOutput;
  if (!job) return;
  if (event.target.open) openOutputs.add(job);
  else openOutputs.delete(job);
}, true);

// Publish the stack being edited on 127.0.0.1, where its short-form ports allow it.
function stackPublishLocally() {
  const area = dialogFields.querySelector('[name="compose"]');
  const { text, changed } = publishLocally(area.value);
  area.value = text;
  active.context.exposed = null;
  const box = dialogFields.querySelector("[data-exposed]");
  box.innerHTML = `<div class="callout${changed ? "" : " warn"}">${changed
    ? `${changed} port${changed === 1 ? " is" : "s are"} now published on 127.0.0.1. Save to check the file again.`
    : "No short-form ports to change. Add <code>host_ip: 127.0.0.1</code> to long-form ports yourself."}
    Host networking and macvlan networks can't be changed this way.</div>`;
  area.focus();
}

function stackRemoveDialog(name) {
  const fields = () => ({ name, volumes: checked(dialogFields, "volumes"), files: checked(dialogFields, "files") });
  dockerDialog({
    title: `Remove ${name}?`, submitLabel: "Remove", danger: true,
    body: `<p class="wide">Its containers and networks are removed. Its data is kept unless you choose otherwise: named
        volumes stay in Docker, and its compose file, .env and directory, with any <code>./data</code> folders, are set
        aside under <strong>Kept from removed stacks</strong>, to restore or delete later.</p>
      <label class="check-inline wide"><input type="checkbox" name="volumes"> Also delete its named volumes, and the data in them</label>
      <label class="check-inline wide"><input type="checkbox" name="files"> Also delete its directory, and the data bind-mounted from it</label>
      <div class="field wide" data-field="confirmName" hidden><label for="f-st-confirm">Type <strong>${esc(name)}</strong> to delete its data</label>
        <input id="f-st-confirm" name="confirmName" autocomplete="off" spellcheck="false"></div>
      ${REVIEW_LOADING}`,
    send: () => {
      const wanted = fields();
      if ((wanted.volumes || wanted.files) && value(dialogFields, "confirmName") !== name) {
        throw new Error(`Type ${name} to delete its data, or untick what's to be deleted.`);
      }
      return sendDocker("stack-remove", reviewed(wanted));
    },
  });
  active.context.stackRemove = true;
  startReview("/api/docker/stack-remove", fields);
}

function stackDeleteKeptDialog(id, name) {
  dockerDialog({
    title: `Delete what was kept of ${name}?`, submitLabel: "Delete", danger: true,
    body: `<p class="wide">Its compose file, .env and directory are deleted, with any data that was bind-mounted from it.
        Named volumes it left aren't touched.</p>
      <div class="field wide"><label for="f-kept-confirm">Type <strong>${esc(name)}</strong> to delete it</label>
        <input id="f-kept-confirm" name="confirmName" autocomplete="off" spellcheck="false"></div>
      ${REVIEW_LOADING}`,
    send: () => {
      if (value(dialogFields, "confirmName") !== name) throw new Error(`Type ${name} to delete it.`);
      return sendDocker("stack-delete-kept", reviewed({ id }));
    },
  });
  startReview("/api/docker/stack-delete-kept", () => ({ id }));
}

// ---------- backups

let backupsTimer = null;
let loadingBackups = false;
let loadingList = false;
let shownBackups = "";

async function refreshBackups() {
  if (loadingBackups) return;
  loadingBackups = true;
  clearTimeout(backupsTimer);
  backupsTimer = null;
  const before = runningBackups().length;
  try {
    store.backups = (await getJSON("/api/backups")).backups;
    store.backupsError = null;
  } catch (error) {
    store.backupsError = error.message;
    if (!store.backups && currentPage() === "backups") showError(error);
    if (!store.backups && currentPage() === "alerts" && safeToRender()) render();
  } finally {
    loadingBackups = false;
  }
  // Something finished: what a destination holds may have changed.
  if (before > runningBackups().length) store.backupList = null;
  const shown = JSON.stringify(store.backups);
  if (shown !== shownBackups && ["backups", "guests", "alerts"].includes(currentPage()) && !dialog.open && safeToRender()) {
    shownBackups = shown;
    render();
  }
  scheduleBackups();
}

function scheduleBackups() {
  clearTimeout(backupsTimer);
  backupsTimer = currentPage() === "backups" && !document.hidden
    ? setTimeout(() => { backupsTimer = null; refreshBackups(); }, runningBackups().length ? 2000 : 20_000) : null;
}

async function sendBackups(path, body) {
  const answer = await sendJSON(`/api/backups/${path}`, "POST", body);
  // Listing and deleting answer with a destination's backups (a list); everything else with the backup state.
  if (answer.backups && !Array.isArray(answer.backups)) store.backups = answer.backups;
  return answer;
}

async function listBackups(destination) {
  loadingList = true;
  store.backupList = { destination, backups: null };
  try {
    const answer = await sendBackups("list", { destination });
    store.backupList = { destination, backups: answer.backups };
  } catch (error) {
    store.backupList = { destination, error: error.message };
  } finally {
    loadingList = false;
  }
  if (currentPage() === "backups" && pageArgument() === destination) render();
}

function backupDialog({ title, body, submitLabel = "Save", danger = false, send, done, after = null, context = {} }) {
  openDialog({
    title, body, submitLabel, danger, context,
    submit: async () => {
      try {
        const answer = await send();
        if (answer === null) return false;
        setNotice([done(answer), ...(answer.notes || [])].join(" "));
        render();
        scheduleBackups();
        if (after) setTimeout(() => after(answer));
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

function passphraseDialog() {
  const set = store.backups.passphraseSet;
  backupDialog({
    title: set ? "Change the backup passphrase" : "Set the backup passphrase", submitLabel: set ? "Change" : "Set passphrase",
    body: passphraseBody(field, set),
    send: () => {
      if (value(dialogFields, "passphrase") !== value(dialogFields, "confirm")) {
        failure(dialogError, { message: "The two passphrases are different." }, false);
        return Promise.resolve(null);
      }
      return sendBackups("passphrase", { passphrase: dialogFields.querySelector('[name="passphrase"]').value,
        current: set ? dialogFields.querySelector('[name="current"]').value : "" });
    },
    done: () => (set ? "Changed the passphrase." : "Set the passphrase. Now add a destination."),
  });
}

function destinationDialog(id) {
  const existing = id ? destinationById(id) : null;
  backupDialog({
    title: existing ? `Edit ${existing.name}` : "Add a backup destination", submitLabel: existing ? "Save" : "Add destination",
    body: destinationBody(field, selectField, checkField, existing),
    context: { destination: { hostKeys: existing?.hostKeys || null }, freeText: true },
    send: () => {
      const kind = value(dialogFields, "kind");
      const limit = value(dialogFields, "limitMbps");
      const entry = { id: existing?.id || null, kind, name: value(dialogFields, "name"), limitMbps: limit ? Number(limit) : null };
      if (kind === "local") entry.path = value(dialogFields, "path");
      if (kind === "sftp" || kind === "ftp") {
        Object.assign(entry, { host: value(dialogFields, "host"), port: number(dialogFields, "port"),
          user: value(dialogFields, "user"), path: value(dialogFields, "remote") });
      }
      if (kind === "sftp") entry.hostKeys = active.context.destination.hostKeys;
      if (kind === "ftp") {
        Object.assign(entry, { password: dialogFields.querySelector('[name="password"]').value, tls: checked(dialogFields, "tls"),
          verify: checked(dialogFields, "verify") });
      }
      if (kind === "s3") {
        Object.assign(entry, { endpoint: value(dialogFields, "endpoint"), region: value(dialogFields, "region"),
          bucket: value(dialogFields, "bucket"), prefix: value(dialogFields, "prefix"),
          addressing: value(dialogFields, "addressing"), accessKey: value(dialogFields, "accessKey"),
          secretKey: dialogFields.querySelector('[name="secretKey"]').value });
      }
      return sendBackups("destinations", { destination: entry });
    },
    done: () => (existing ? `Saved ${value(dialogFields, "name")}.` : `Added ${value(dialogFields, "name")}.`),
    after: answer => {
      const saved = destinationById(answer.id);
      if (saved?.kind === "sftp" && !existing) publicKeyDialog(saved);
    },
  });
  active.context.backupDestination = true;
  showDestinationKind(dialogFields);
}

function publicKeyDialog(destination) {
  openDialog({
    title: `Let KVM Edge into ${destination.host}`, submitLabel: "Test it",
    body: `<p class="wide">Add this key to <code>~/.ssh/authorized_keys</code> for <strong>${esc(destination.user)}</strong> on
        ${esc(destination.host)}. It's KVM Edge's own key for this destination; its private half never leaves this host.</p>
      <textarea class="wide public-key" readonly rows="3">${esc(destination.publicKey)}</textarea>
      <p class="wide dialog-note">Storage boxes that only offer SFTP usually take keys in their control panel, or through
        <code>ssh-copy-id</code>. Then test the destination.</p>`,
    submit: async () => {
      try {
        const answer = await sendBackups("destinations/test", { id: destination.id });
        setNotice(answer.notes.join(" "));
        render();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

async function hostKeysCheck() {
  const host = value(dialogFields, "host");
  const port = number(dialogFields, "port") || 22;
  const holder = dialogFields.querySelector("[data-host-key]");
  holder.querySelector("button").disabled = true;
  try {
    const answer = await sendBackups("host-keys", { host, port });
    holder.innerHTML = hostKeysBody(answer.keys);
    holder.querySelector('[name="trust"]').addEventListener("change", event => {
      active.context.destination.hostKeys = event.target.checked ? answer.keys.map(key => key.line) : null;
    });
    active.context.destination.hostKeys = null;
  } catch (error) {
    failure(dialogError, error, false);
    holder.querySelector("button").disabled = false;
  }
}

function scheduleDialog(id) {
  const existing = id ? store.backups.schedules.find(item => item.id === id) : null;
  const vms = (store.vms?.vms || []).filter(vm => vm.persistent);
  backupDialog({
    title: existing ? `Edit ${existing.name}` : "Add a backup schedule", submitLabel: existing ? "Save" : "Add schedule",
    body: scheduleBody(field, selectField, checkField, existing, vms),
    context: { schedule: true, freeText: true },
    send: () => sendBackups("schedules", { schedule: {
      id: existing?.id || null, name: value(dialogFields, "name"), destination: value(dialogFields, "destination"),
      all: checked(dialogFields, "all"), vms: [...dialogFields.querySelectorAll('[name="vm"]:checked')].map(input => input.value),
      allStacks: checked(dialogFields, "allStacks"),
      stacks: [...dialogFields.querySelectorAll('[name="stack"]:checked')].map(input => input.value),
      frequency: value(dialogFields, "frequency"), weekday: Number(value(dialogFields, "weekday")),
      time: value(dialogFields, "time"), keep: number(dialogFields, "keep"), fullEvery: number(dialogFields, "fullEvery"),
    } }),
    done: () => `Saved schedule ${value(dialogFields, "name")}.`,
  });
  showScheduleFields();
}

function showScheduleFields() {
  dialogFields.querySelector("[data-vms]").hidden = checked(dialogFields, "all");
  dialogFields.querySelector("[data-stacks]").hidden = checked(dialogFields, "allStacks");
  dialogFields.querySelector('[data-field="weekday"]').hidden = value(dialogFields, "frequency") !== "weekly";
}

async function runBackupDialog(uuid = null, stack = null) {
  if (!store.backups) await refreshBackups();
  if (!store.vms) await refreshVms();
  if (!store.backups?.passphraseSet || !store.backups.destinations.length) {
    openDialog({ title: "Back up", body: `<p class="wide">Set a passphrase and add a destination on the
      <a href="#backups">Backups page</a> first.</p>` });
    return;
  }
  const vms = (store.vms?.vms || []).filter(vm => vm.persistent);
  backupDialog({
    title: uuid ? `Back up ${vmByUuid(uuid)?.name || "the VM"}` : stack ? `Back up stack ${stack}` : "Back up now", submitLabel: "Back up",
    body: runBody(selectField, vms, uuid ? [uuid] : stack ? [stack] : []),
    send: async () => {
      const uuids = [...dialogFields.querySelectorAll('[name="vm"]:checked')].map(input => input.value);
      const stacks = [...dialogFields.querySelectorAll('[name="stack"]:checked')].map(input => input.value);
      if (!uuids.length && !stacks.length) {
        failure(dialogError, { message: "Choose at least one VM or stack." }, false);
        return null;
      }
      const destination = value(dialogFields, "destination");
      const answers = [];
      if (uuids.length) answers.push(await sendBackups("run", { uuids, destination }));
      if (stacks.length) answers.push(await sendBackups("run-stacks", { stacks, destination }));
      return answers.at(-1);
    },
    done: () => (currentPage() === "backups" ? "Backing up. Progress shows below."
      : "Backing up. Follow it on the Backups page."),
  });
}

async function saveStackBackupSettings(name) {
  const panel = document.querySelector("[data-stack-backup]");
  try {
    const answer = await sendDocker("stack-backup-settings", { name,
      binds: [...panel.querySelectorAll('[name="backupBind"]:checked')].map(input => input.value),
      images: panel.querySelector('[name="backupImages"]').checked,
      stop: panel.querySelector('[name="backupStop"]:checked')?.value === "stop",
      dumps: [...panel.querySelectorAll('[name="backupDump"]:checked')].map(input => ({ service: input.value, profile: input.dataset.profile })) });
    setNotice(answer.message);
    loadStackDetail(name);
  } catch (error) {
    showError(error);
  }
}

async function backupVolumeDialog(name) {
  if (!store.backups) await refreshBackups();
  if (!store.backups?.passphraseSet || !store.backups.destinations.length) {
    openDialog({ title: "Back up", body: `<p class="wide">Set a passphrase and add a destination on the
      <a href="#backups">Backups page</a> first.</p>` });
    return;
  }
  backupDialog({
    title: `Back up volume ${name}`, submitLabel: "Back up",
    body: `${selectField({ scope: "bv", name: "destination", label: "Back up to", wide: true,
      value: store.backups.destinations[0]?.id, options: store.backups.destinations.map(item => [item.id, item.name]) })}
      <p class="wide dialog-note">Its files are copied with their owners and modes. Containers using it keep running, so a
        database's files may be from different moments: stop it first for a consistent copy.</p>`,
    send: () => sendBackups("run-volumes", { volumeNames: [name], destination: value(dialogFields, "destination") }),
    done: () => "Backing up. Follow it on the Backups page.",
  });
}

async function backupRestoreVolumeDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  const volumes = info.backup.volumes || [];
  backupDialog({
    title: "Restore a volume", submitLabel: volumes.length ? "Restore" : "Close",
    body: volumeRestoreBody(field, selectField, info),
    send: () => (volumes.length ? sendBackups("restore-volume", { destination, name,
      volume: dialogFields.querySelector('[name="volume"]').value, newName: value(dialogFields, "newName").trim(),
      passphrase: dialogFields.querySelector('[name="passphrase"]')?.value || "" }) : Promise.resolve({ notes: [] })),
    done: () => (volumes.length ? "Restoring. Progress shows on the Backups page." : ""),
  });
  wideDialog();
}

async function backupVerifyDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  backupDialog({
    title: "Verify a backup", submitLabel: "Verify",
    body: `<p class="wide">Downloads <code>${esc(name)}</code>, checks its HMAC, decrypts it and checks every entry against
      its index and manifests. Nothing is written or restored.</p>
      ${info.passphraseMatches ? "" : field({ scope: "vf", name: "passphrase", label: "Passphrase it was made with",
        type: "password", wide: true, hint: "It was made with another passphrase than this host's." })}`,
    send: () => sendBackups("verify", { destination, name,
      passphrase: dialogFields.querySelector('[name="passphrase"]')?.value || "" }),
    done: () => "Verifying. The result shows on the Backups page.",
  });
}

async function backupRestoreStackDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  let previewed = null;
  let rows = null;
  const ports = () => Object.fromEntries([...dialogFields.querySelectorAll('[name="restorePort"]')]
    .filter(input => input.value.trim() !== input.dataset.original).map(input => [input.dataset.key, input.value.trim()]));
  const request = () => ({ destination, name, newName: value(dialogFields, "newName").trim(),
    passphrase: dialogFields.querySelector('[name="passphrase"]')?.value || "", ports: ports() });
  backupDialog({
    title: `Restore ${info.backup.stack?.name || "a stack"} as a new stack`, submitLabel: "Preview",
    body: stackRestoreBody(field, info),
    send: async () => {
      const asked = request();
      const key = JSON.stringify([asked.newName, asked.ports]);
      if (previewed !== key) {
        const seen = await sendBackups("restore-stack-preview", asked);
        rows ||= seen.ports;
        dialogFields.querySelector("[data-restore-preview]").innerHTML = stackRestorePreview(seen, rows, asked.ports);
        previewed = key;
        dialogSubmit.textContent = "Restore";
        return null;
      }
      return sendBackups("restore-stack", { ...asked,
        public: [...dialogFields.querySelectorAll('[name="restoreAccept"]:checked')].map(input => input.value),
        start: dialogFields.querySelector('[name="restoreStart"]').checked });
    },
    done: () => "Restoring as a new stack. Progress shows on the Backups page.",
  });
  wideDialog();
}

function passphraseField(info, scope) {
  return info.passphraseMatches ? "" : field({ scope, name: "passphrase", label: "Passphrase it was made with",
    type: "password", wide: true, hint: "It was made with another passphrase than this host's." });
}

async function backupReplaceStackDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  const stack = info.backup.stack?.name || "the stack";
  const passphrase = () => dialogFields.querySelector('[name="passphrase"]')?.value || "";
  let seen = null;
  backupDialog({
    title: `Replace ${stack} with this backup`, submitLabel: "Preview",
    body: `${passphraseField(info, "rp")}<div class="wide" data-replace-preview><p class="dialog-note">Preview first: it
      shows what would be replaced, changing nothing.</p></div>`,
    send: async () => {
      if (!seen) {
        seen = await sendBackups("replace-stack-preview", { destination, name, passphrase: passphrase() });
        dialogFields.querySelector("[data-replace-preview]").innerHTML = stackReplacePreview(seen);
        dialogSubmit.textContent = `Replace ${stack}`;
        dialogSubmit.classList.add("danger");
        dialogFields.querySelector('[name="confirm"]').focus();
        return null;
      }
      return sendBackups("replace-stack", { destination, name, passphrase: passphrase(),
        confirm: value(dialogFields, "confirm").trim(),
        public: [...dialogFields.querySelectorAll('[name="restoreAccept"]:checked')].map(input => input.value),
        start: Boolean(dialogFields.querySelector('[name="restoreStart"]')?.checked) });
    },
    done: () => `Replacing ${stack}. Progress shows on the Backups page.`,
  });
  wideDialog();
}

async function backupRehearseStackDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  backupDialog({
    title: `Rehearse restoring ${info.backup.stack?.name || "a stack"}`, submitLabel: "Rehearse",
    body: `<p class="wide">Restores this backup as a throwaway stack with no published ports, starts it, waits for its
      containers to run (and be healthy, where they check), then deletes it and its volumes. The stack itself isn't
      touched. It needs room for a copy of its volumes.</p>${passphraseField(info, "rh")}`,
    send: () => sendBackups("rehearse-stack", { destination, name,
      passphrase: dialogFields.querySelector('[name="passphrase"]')?.value || "" }),
    done: () => "Rehearsing. The result shows on the Backups page.",
  });
}

async function backupStackInfoDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  openDialog({ title: `Stack ${info.backup.stack.name}'s backup`, body: stackBackupBody(info) });
  wideDialog();
}

async function backupRestoreDialog(destination, name) {
  let info;
  try {
    info = await sendBackups("info", { destination, name });
  } catch (error) {
    showError(error);
    return;
  }
  await withStorage();
  const pools = directoryPools();
  const taken = new Set((store.vms?.vms || []).map(vm => vm.name));
  const original = info.backup.vm.name;
  const suggested = taken.has(original) ? `${original}-restored` : original;
  const existing = (store.vms?.vms || []).find(vm => vm.uuid === info.backup.vm.uuid) || null;
  const replacing = () => dialogFields.querySelector('[name="how"]:checked')?.value === "replace";
  if (!pools.length) {
    openDialog({ title: "Restore", body: `<p class="wide">There's no running directory pool to restore the disks into.
      Add one on the <a href="#storage">Storage page</a>.</p>` });
    return;
  }
  backupDialog({
    title: `Restore ${original}`, submitLabel: "Restore",
    body: restoreBody(field, selectField, info, pools, suggested, existing),
    context: { restore: true },
    send: () => sendBackups("restore", { destination, name, vmName: replacing() ? "" : value(dialogFields, "vmName"),
      pool: value(dialogFields, "pool"), passphrase: dialogFields.querySelector('[name="passphrase"]')?.value || "",
      replace: replacing() }),
    done: () => (replacing() ? `Replacing ${existing.name} with the backup. Its progress shows under Now.`
      : `Restoring as ${value(dialogFields, "vmName")}. It appears under Virtual machines, shut off, when it's done.`),
    after: () => {
      keepNotice = true;
      location.hash = "#backups";
    },
  });
}

function backupDeleteDialog(destination, name) {
  backupDialog({
    title: "Delete this backup?", danger: true, submitLabel: "Delete",
    body: `<p class="wide"><code>${esc(name)}</code> is deleted from ${esc(destinationById(destination)?.name || "the destination")}.
      It can't be undone.</p>`,
    send: async () => {
      const answer = await sendBackups("delete", { destination, name });
      store.backupList = { destination, backups: answer.backups };
      return answer;
    },
    done: () => "Deleted the backup.",
  });
}

function alertsDialog() {
  const current = store.backups.alerts;
  backupDialog({
    title: "Where alerts go", submitLabel: "Save",
    body: alertsBody(field, selectField, checkField, current),
    context: { alerts: true, freeText: true },
    send: () => {
      const port = value(dialogFields, "port");
      return sendBackups("alerts", { alerts: {
        webhook: checked(dialogFields, "webhookOn") ? {
          format: value(dialogFields, "format"), url: value(dialogFields, "url"),
          signed: checked(dialogFields, "signed"), newSecret: checked(dialogFields, "newSecret"),
        } : null,
        email: checked(dialogFields, "emailOn") ? {
          host: value(dialogFields, "host"), security: value(dialogFields, "security"), port: port ? Number(port) : null,
          user: value(dialogFields, "user"), password: dialogFields.querySelector('[name="password"]').value,
          sender: value(dialogFields, "sender"), to: value(dialogFields, "to"),
        } : null,
        manual: checked(dialogFields, "manual"), successes: checked(dialogFields, "successes"),
      } });
    },
    done: answer => (answer.backups.alerts.webhook || answer.backups.alerts.email
      ? "Saved the alerts. Send a test to check them." : "No webhook or email: alerts aren't sent."),
    after: answer => answer.signingSecret && signingSecretDialog(answer.signingSecret),
  });
}

// A webhook's new signing secret, shown this once.
function signingSecretDialog(secret) {
  openDialog({
    title: "The webhook's signing secret", submitLabel: "I've copied it",
    body: `<p class="wide">Set your receiver up with this secret now: it isn't shown again. Making a new one replaces it.</p>
      <div class="field wide"><label for="f-sig-secret">Secret</label>
        <input id="f-sig-secret" value="${esc(secret)}" readonly spellcheck="false" autocomplete="off"></div>
      <p class="wide dialog-note">To check a message, compute the HMAC-SHA256 of the <code>X-KVM-Edge-Timestamp</code> header,
        a dot and the request body with this secret, compare it with <code>X-KVM-Edge-Signature</code> (after
        <code>sha256=</code>), and refuse a timestamp more than five minutes old.</p>`,
    submit: () => true,
  });
  dialogFields.querySelector("#f-sig-secret").select();
}

function workDirDialog() {
  backupDialog({
    title: "Work directory", submitLabel: "Save",
    body: field({ scope: "bw", name: "workDir", label: "Directory", value: store.backups.workDir, wide: true, maxlength: 255,
      optional: true, hint: "Disk copies wait here while they're sent, so it needs room for the largest VM's disks. Leave empty for the default." }),
    send: () => sendBackups("settings", { workDir: value(dialogFields, "workDir") }),
    done: () => "Saved the work directory.",
  });
}

// ---------- storage

let storageTimer = null;
let loadingStorage = false;
let runningJobIds = new Set();

// Whether a download or upload seen running has ended, so its file is now in a pool.
function jobsEnded() {
  const now = new Set(runningJobs().map(job => job.id));
  const ended = [...runningJobIds].some(id => !now.has(id));
  runningJobIds = now;
  return ended;
}

async function refreshStorage(force = false) {
  if (loadingStorage) return;
  loadingStorage = true;
  clearTimeout(storageTimer);
  let ended = false;
  try {
    store.storage = await getJSON(`/api/storage${force ? "?refresh=1" : ""}`);
    ended = jobsEnded();
  } catch (error) {
    if (!store.storage) showError(error);
  } finally {
    loadingStorage = false;
  }
  if (ended && !force) {
    refreshStorage(true);  // Past the server's short cache, so the new file shows.
    return;
  }
  scheduleStorage();  // First, so the render below doesn't start another load.
  if ((currentPage() === "storage" || onNewVm()) && safeToRender()) render();
  if (onNewVm()) showImages();
}

function onNewVm() {
  return currentPage() === "guests" && pageArgument() === NEW_VM;
}

// Follow downloads and uploads closely; otherwise look again now and then.
function scheduleStorage() {
  clearTimeout(storageTimer);
  storageTimer = (currentPage() === "storage" || onNewVm()) && !document.hidden
    ? setTimeout(() => { storageTimer = null; refreshStorage(); }, runningJobs().length ? 1500 : 15_000) : null;
}

async function sendStorage(path, body) {
  const answer = await sendJSON(path, "POST", body);
  store.storage = answer.storage;
  for (const job of runningJobs()) runningJobIds.add(job.id);
  if (answer.job) runningJobIds.add(answer.job.id);
  return answer;
}

function storageDialog({ title, body, submitLabel = "Save", danger = false, send, done }) {
  openDialog({
    title, body, submitLabel, danger,
    submit: async () => {
      try {
        const answer = await send();
        if (answer === null) return false;
        setNotice(done(answer));
        render();
        scheduleStorage();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

function downloadDialog(pool) {
  storageDialog({
    title: "Download a file to the host", body: downloadBody(pool, field, selectField), submitLabel: "Download",
    send: () => sendStorage("/api/storage/download", {
      pool: value(dialogFields, "pool"), url: value(dialogFields, "url"),
      name: value(dialogFields, "filename") || null, sha256: value(dialogFields, "sha256").toLowerCase() || null,
    }),
    done: answer => `Downloading ${answer.job.name}. Its progress shows on this page.`,
  });
}

function uploadDialog(pool) {
  openDialog({
    title: "Upload a file to the host", body: uploadBody(pool, selectField), submitLabel: "Upload",
    submit: () => new Promise(resolve => {
      const file = dialogFields.querySelector('[name="file"]').files[0];
      if (!file) {
        failure(dialogError, { message: "Choose a file." });
        resolve(false);
        return;
      }
      const name = file.name.replace(/[^A-Za-z0-9_.+-]/g, "-").replace(/^[^A-Za-z0-9]+/, "");
      const progress = dialogFields.querySelector(".upload-progress");
      const bar = progress.querySelector("i");
      const label = progress.querySelector("small");
      progress.hidden = false;
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/api/storage/upload?pool=${encodeURIComponent(value(dialogFields, "pool"))}&name=${encodeURIComponent(name)}`);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = event => {
        if (!event.lengthComputable) return;
        bar.style.width = `${Math.round(event.loaded / event.total * 100)}%`;
        label.textContent = `${formatBytes(event.loaded)} of ${formatBytes(event.total)}`;
      };
      xhr.onload = () => {
        let answer = {};
        try { answer = JSON.parse(xhr.responseText); } catch { /* reported below */ }
        if (xhr.status !== 200) {
          failure(dialogError, { message: answer.error || "The upload failed." });
          resolve(false);
          return;
        }
        store.storage = answer.storage;
        if (answer.job) runningJobIds.add(answer.job.id);
        setNotice(`Uploaded ${name}. It's being added to ${value(dialogFields, "pool")}.`);
        render();
        scheduleStorage();
        resolve(true);
      };
      dialog.addEventListener("close", () => xhr.abort(), { once: true });
      xhr.onabort = () => resolve(false);
      xhr.onerror = () => {
        failure(dialogError, { message: "The upload stopped. Check your connection to KVM Edge and try again." });
        resolve(false);
      };
      label.textContent = "Starting…";
      xhr.send(file);
    }),
  });
}

function volumeDialog(pool) {
  storageDialog({
    title: "New volume", body: volumeBody(pool, field, selectField), submitLabel: "Create",
    send: () => sendStorage("/api/storage/volumes", {
      pool: value(dialogFields, "pool"), name: value(dialogFields, "volume"),
      sizeGiB: number(dialogFields, "size"), format: value(dialogFields, "format"),
    }),
    done: answer => `Created ${answer.name}.`,
  });
}

async function poolDialog() {
  // What the host has to offer: LVM volume groups, and whether it can mount SMB shares.
  let sources = null;
  try {
    sources = await getJSON("/api/storage/sources");
  } catch {
    // Directories and NFS are still offered.
  }
  storageDialog({
    title: "Add a storage pool", body: poolBody(field, selectField, sources?.available ? sources : null), submitLabel: "Add pool",
    send: () => {
      if (requiredMissing(dialogFields)) {
        failure(dialogError, { message: "Fill in the fields above." });
        return Promise.resolve(null);
      }
      const kind = value(dialogFields, "kind");
      const shared = kind === "netfs" || kind === "smb";
      return sendStorage("/api/storage/pools", {
        name: value(dialogFields, "name"), kind,
        path: kind === "dir" ? value(dialogFields, "path") : shared ? value(dialogFields, "mount") : "",
        host: shared ? value(dialogFields, "host") : "",
        export: kind === "netfs" ? value(dialogFields, "export") : kind === "smb" ? value(dialogFields, "share") : "",
        group: kind === "lvm" ? value(dialogFields, "group") : "",
        username: kind === "smb" ? value(dialogFields, "username") : "",
        password: kind === "smb" ? dialogFields.querySelector('[name="password"]').value : "",
        domain: kind === "smb" ? value(dialogFields, "domain") : "",
      });
    },
    done: answer => [`Added storage pool ${answer.pool}.`, ...answer.notes].join(" "),
  });
  active.context.pool = true;
  showPoolKind(dialogFields);
}

function poolRemoveDialog(name) {
  const pool = poolByName(name);
  storageDialog({
    title: `Remove pool ${name}?`, danger: true, submitLabel: "Remove pool",
    body: `<p class="wide">libvirt stops using <strong>${esc(name)}</strong>${pool?.type === "netfs" ? " and unmounts the share" : ""}.
      Its files stay${pool?.sourceHost ? ` on <code>${esc(pool.sourceHost)}</code>` : pool?.path ? ` in <code>${esc(pool.path)}</code>` : ""},
      and you can add it again later.</p>`,
    send: () => sendStorage("/api/storage/pools/remove", { name }),
    done: answer => [`Removed pool ${name}.`, ...answer.notes].join(" "),
  });
}

// Copying a volume, maybe converting it; moving a VM's disk; cloning a VM. Each runs as a task.
async function needPools() {
  if (!store.storage) await refreshStorage();
  if (!copyPools().length) {
    showError(new Error("There's no running directory pool to copy into. Add one on the Storage page."));
    return false;
  }
  return true;
}

// Keeps the name's extension in step with the format; an LVM pool takes raw volumes, named without one.
function copyForm(format) {
  const formats = dialogFields.querySelector('[name="format"]');
  const name = dialogFields.querySelector('[name="toName"]');
  const pool = dialogFields.querySelector('[name="toPool"]');
  const sync = () => {
    const logical = poolByName(pool.value)?.type === "logical";
    if (logical) formats.value = "raw";
    for (const option of formats.options) option.disabled = logical && option.value !== "raw";
    const stem = name.value.replace(/\.(qcow2|raw|img|vmdk|vdi|vhdx|vhd)$/i, "") || name.value;
    if (logical) name.value = stem;
    else if (name.value === stem || /\.(qcow2|raw)$/i.test(name.value)) name.value = copyName(name.value, formats.value);
  };
  formats?.addEventListener("change", sync);
  pool?.addEventListener("change", sync);
  if (pool) sync();
  return format;
}

async function volumeCopyDialog(pool, name, format) {
  if (!await needPools()) return;
  storageDialog({
    title: `Copy ${name}`, submitLabel: "Copy",
    body: copyBody({ name, pool, format, selectField, field, checkField }),
    send: () => sendStorage("/api/storage/volumes/copy", {
      pool, name, toPool: value(dialogFields, "toPool"), toName: value(dialogFields, "toName"), format: value(dialogFields, "format"),
    }),
    done: answer => [`Copying ${name}.`, ...(answer.notes || [])].join(" "),
  });
  copyForm(format);
}

async function diskMoveDialog(uuid, target) {
  const vm = vmByUuid(uuid);
  const disk = vm?.disks.find(item => item.target === target);
  if (!disk || !await needPools()) return;
  const file = (disk.source.path || disk.source.volume || target).split("/").pop();
  const here = store.storage.pools.find(pool => disk.source.path?.startsWith(`${pool.path}/`))?.name;
  const other = copyPools().find(pool => pool.name !== here)?.name || here;
  hardwareDialog({
    uuid, title: `Move ${target} of ${vm.name}`, submitLabel: "Move",
    body: `${copyBody({ name: file, pool: other, format: disk.format, selectField, field, checkField, removable: true })}
      <p class="wide dialog-note">${esc(vm.name)} stays shut off while its disk is copied, then uses the copy.</p>`,
    request: () => ["disk-move", { target, pool: value(dialogFields, "toPool"), name: value(dialogFields, "toName"),
      format: value(dialogFields, "format"), removeOld: dialogFields.querySelector('[name="removeOld"]').checked }],
    done: () => `Moving ${target} of ${vm.name}.`,
  });
  copyForm(disk.format);
}

function cloneDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  hardwareDialog({
    uuid, title: `Clone ${vm.name}`, submitLabel: "Clone",
    body: `${field({ scope: "clone", name: "name", label: "Name of the clone", value: `${vm.name}-copy`, maxlength: 64, wide: true })}
      <p class="wide dialog-note">A new VM with the same settings and full copies of its disks, beside them in their pools.
        It gets a new UUID and new MAC addresses; CD-ROMs and read-only disks are shared, and its cloud-init seed is left
        out. Inside, it's still a copy: the same host name, machine ID and SSH host keys.</p>`,
    request: () => ["clone", { name: value(dialogFields, "name") }],
    done: () => `Cloning ${vm.name}.`,
  });
}

function volumeDeleteDialog(pool, name) {
  storageDialog({
    title: `Delete ${name}?`, danger: true, submitLabel: "Delete",
    body: `<p class="wide">This deletes <strong>${esc(name)}</strong> from pool ${esc(pool)} on the host. It can't be undone.</p>
      ${REVIEW_LOADING}`,
    send: () => sendStorage("/api/storage/volumes/delete", reviewed({ pool, name })),
    done: () => `Deleted ${name}.`,
  });
  startReview("/api/storage/volumes/delete", () => ({ pool, name }));
}

// ---------- a VM's disks, CD-ROMs, and interfaces

async function withStorage() {
  if (!store.storage) await refreshStorage();
  return store.storage;
}

function hardwareDialog({ uuid, title, body, submitLabel = "Save", danger = false, request, done, back = null }) {
  openDialog({
    title, body, submitLabel, danger, back,
    submit: async () => {
      try {
        const [action, payload] = request();
        if (!action) return false;
        const answer = await sendVm(uuid, action, payload);
        if (answer.snapshots) store.snapshots[uuid] = answer.snapshots;
        const message = [done(answer), ...(answer.notes || [])].join(" ");
        store.storage = null;  // Volumes changed users; read them again when needed.
        render();
        if (answer.mac && store.saved.config.networks.some(network => network.name === answer.network)) {
          setNoticeHTML(`${esc(message)} <button class="text-button" type="button" data-action="vm-reserve"
            data-uuid="${esc(uuid)}" data-mac="${esc(answer.mac)}">Give it an address</button>`);
        } else {
          setNotice(message);
        }
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

// ---------- a VM's other devices (vm-device)

const DEVICE_WORDS = {
  video: "the video card", sound: "the sound card", rng: "the random number generator", watchdog: "the watchdog",
  tablet: "the tablet", serial: "the serial console", usb: "the USB controller", scsi: "the SCSI controller",
  tpm: "the TPM", filesystem: "the shared folder", agent: "the guest agent channel",
};
const DEVICE_CHOICES = {
  video: [["virtio", "virtio: fast, resizes with the window (best for Linux)"], ["vga", "VGA: works everywhere"],
    ["qxl", "QXL: for SPICE"], ["bochs", "Bochs: simple, for UEFI guests"], ["ramfb", "ramfb: boot screens only"], ["none", "None"]],
  sound: [["ich9", "Intel HDA (ICH9)"], ["ich6", "Intel HDA (ICH6)"], ["ac97", "AC97: for old guests"], ["usb", "USB audio"]],
  usb: [["qemu-xhci", "USB 3 (qemu-xhci)"], ["nec-xhci", "USB 3 (NEC)"], ["ich9-ehci1", "USB 2 (EHCI)"], ["none", "None"]],
};
const DEVICE_ADDS = [
  ["sound", "Sound card", "For guests that play or pass on audio."],
  ["rng", "Random number generator", "Feeds the guest randomness from the host, so it never waits for it."],
  ["watchdog", "Watchdog", "Resets or stops the VM when its guest stops answering."],
  ["tablet", "Tablet", "Makes the console's pointer follow yours exactly."],
  ["serial", "Serial console", "For the text console, and the guest's boot messages."],
  ["scsi", "SCSI controller (virtio)", "For disks on the SCSI bus: discard, and many disks."],
  ["tpm", "TPM", "A trusted platform module, emulated: Windows 11 and disk encryption want one. The VM must be shut off."],
  ["filesystem", "Shared folder", "A directory on this host the guest mounts with virtiofs. The VM must be shut off."],
  ["agent", "Guest agent channel", "Lets the QEMU guest agent in the VM report its system and addresses, and freeze its disks for backups."],
];

function deviceAddDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  openDialog({
    title: `Add a device to ${vm.name}`,
    body: `<div class="wide device-choices">${DEVICE_ADDS.map(([kind, label, text]) => `<button class="tile" type="button"
      data-action="vm-device" data-uuid="${esc(uuid)}" data-kind="${kind}" data-do="add"><strong>${label}</strong><span>${text}</span></button>`).join("")}</div>`,
  });
}

function deviceDialog(uuid, kind, action, current = {}) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const words = DEVICE_WORDS[kind];
  const verb = { add: "Add", change: "Change", remove: "Remove" }[action];
  let body = "";
  if (action === "remove") {
    body = `<p class="wide">${esc(vm.name)} loses ${words}${vm.state === "running" ? " when it next starts" : ""}.</p>`;
  } else if (DEVICE_CHOICES[kind]) {
    body = selectField({ scope: "dev", name: "model", label: "Model", options: DEVICE_CHOICES[kind], value: current.model || DEVICE_CHOICES[kind][0][0], wide: true });
  } else if (kind === "watchdog") {
    body = `${selectField({ scope: "dev", name: "model", label: "Model", value: current.model || "i6300esb",
      options: [["i6300esb", "i6300esb: any machine type"], ["itco", "iTCO: q35 machines"]] })}
      ${selectField({ scope: "dev", name: "watchdogAction", label: "When the guest stops answering", value: "reset",
        options: [["reset", "Reset the VM"], ["shutdown", "Shut it down"], ["poweroff", "Turn it off"], ["pause", "Pause it"], ["none", "Only record it"]] })}`;
  } else if (kind === "filesystem") {
    body = `${field({ scope: "dev", name: "folder", label: "Folder on this host", placeholder: "/srv/shared", wide: true,
      hint: "A directory of its own, outside storage pools and system directories. The VM can change anything in it." })}
      ${field({ scope: "dev", name: "tag", label: "Tag", placeholder: "shared", maxlength: 36, hint: "The name the guest mounts it by." })}`;
  } else {
    body = `<p class="wide">${esc(DEVICE_ADDS.find(([item]) => item === kind)?.[2] || "")}</p>`;
  }
  const value = name => dialogFields.querySelector(`[name="${name}"]`)?.value;
  hardwareDialog({
    uuid, title: `${verb} ${words}`, submitLabel: verb, danger: action === "remove",
    back: action === "add" ? () => deviceAddDialog(uuid) : null,
    body: `${body}${vm.state === "running" && !["tpm", "filesystem"].includes(kind) ? '<p class="wide dialog-note">It takes effect when the VM next starts.</p>' : ""}`,
    request: () => {
      const settings = action === "remove" ? (kind === "filesystem" ? { tag: current.tag } : {})
        : DEVICE_CHOICES[kind] ? { model: value("model") }
          : kind === "watchdog" ? { model: value("model"), action: value("watchdogAction") }
            : kind === "filesystem" ? { source: value("folder"), tag: value("tag") } : {};
      return ["device", { kind, action, settings }];
    },
    done: () => `${{ add: "Added", change: "Changed", remove: "Removed" }[action]} ${words}.`,
  });
}

async function diskAddDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  await withStorage();
  const pools = (store.storage?.pools || []).filter(pool => pool.active);
  if (!pools.length) {
    openDialog({ title: "Add a disk", body: `<p class="wide">There's no storage pool to put a disk in yet.
      <a href="#storage">Create one on the Storage page.</a></p>` });
    return;
  }
  const spare = spareVolumes();
  hardwareDialog({
    uuid, title: `Add a disk to ${vm.name}`, submitLabel: "Add disk",
    body: `${selectField({ scope: "disk", name: "source", label: "Disk", wide: true, value: "new",
        options: [["new", "A new, empty disk"], ...spare.map(volume => [`${volume.pool}/${volume.name}`,
          `${volume.pool}/${volume.name} · ${formatBytes(volume.capacity)}`])] })}
      <div class="form-grid wide nested" data-new>
        ${selectField({ scope: "disk", name: "pool", label: "In pool", value: pools.find(pool => pool.name === "default")?.name || pools[0].name,
          options: pools.map(pool => [pool.name, `${pool.name} · ${formatBytes(pool.available)} free`]) })}
        ${field({ scope: "disk", name: "size", label: "Size, GiB", type: "number", value: 20, min: 1, max: 65536 })}
      </div>
      <p class="wide dialog-note">New disks are qcow2 files that only take space as the guest fills them. The guest
        sees an empty disk to partition and format.</p>`,
    request: () => {
      const source = value(dialogFields, "source");
      if (source === "new") return ["disk-add", { pool: value(dialogFields, "pool"), name: null, sizeGiB: number(dialogFields, "size") }];
      const [pool, ...rest] = source.split("/");
      return ["disk-add", { pool, name: rest.join("/"), sizeGiB: null }];
    },
    done: answer => `Added disk ${answer.target} to ${vm.name}.`,
  });
}

function diskResizeDialog(uuid, target) {
  const vm = vmByUuid(uuid);
  const disk = vm?.disks.find(item => item.target === target);
  if (!disk) return;
  const current = disk.capacity ? Math.ceil(disk.capacity / 1024 ** 3) : 1;
  hardwareDialog({
    uuid, title: `Grow ${target}`, submitLabel: "Grow disk",
    body: `${field({ scope: "grow", name: "size", label: "New size, GiB", type: "number", value: current + 10, min: current + 1, max: 65536,
        hint: disk.capacity ? `Now ${esc(formatBytes(disk.capacity))}. Disks can only grow.` : "Disks can only grow." })}
      <p class="wide dialog-note">Afterwards, grow the partition and file system inside the guest to use the space.
        Cloud images do that themselves at their next boot.</p>`,
    request: () => ["disk-resize", { target, sizeGiB: number(dialogFields, "size") }],
    done: () => "",
  });
}

// ---------- the host firewall

// SSH sessions and rule counters, read again every few seconds while the Firewall page is open.
let inventoryTried = 0;
async function refreshFirewall() {
  if (loadingFirewall) return;
  loadingFirewall = true;
  clearTimeout(firewallTimer);
  const first = !store.firewall;
  try {
    // Every table on the host and the logged drops: read when the Everything tab opens, then every half minute.
    const overview = currentPage() === "firewall" && pageArgument() === "all";
    const deep = overview && Date.now() - inventoryTried > 30_000;
    if (deep) inventoryTried = Date.now();  // Also when it fails, so a failure isn't retried at every render.
    const found = await getJSON(`/api/firewall${deep ? "?inventory=1" : ""}`);
    store.firewall = deep ? { ...found, inventoryAt: Date.now() }
      : { ...found, inventory: store.firewall?.inventory, inventoryAt: store.firewall?.inventoryAt };
    if (overview && !store.docker && !loadingDocker) refreshDocker().then(() => { if (currentPage() === "firewall" && safeToRender()) render(); });
  } catch {
    // Keep the last reading.
  } finally {
    loadingFirewall = false;
  }
  if (COUNTED.includes(currentPage())) {
    const overview = currentPage() === "firewall" && pageArgument() === "all";
    if ((first || overview) && safeToRender() && !dialog.open) render();
    for (const element of view.querySelectorAll("[data-counter]")) {
      const shown = packets(element.dataset.counter);
      if (element.textContent !== shown) element.textContent = shown;
    }
  }
  firewallTimer = COUNTED.includes(currentPage()) && !document.hidden ? setTimeout(refreshFirewall, FIREWALL_EVERY) : null;
}

function firewallLogging(on) {
  const config = structuredClone(store.saved.config);
  config.firewall.logDrops = on === "true";
  openDialog({
    title: on === "true" ? "Log dropped connections?" : "Stop logging dropped connections?", submitLabel: on === "true" ? "Log drops" : "Stop logging",
    body: `<p class="wide">${on === "true" ? "Once you apply it, the host firewall writes up to 10 dropped connections a minute to the kernel log, with where they came from and the port they tried. They show on this page."
      : "Once you apply it, the host firewall stops writing dropped connections to the kernel log."}</p>`,
    submit: () => submitDraft(dialogFields, { config, section: "firewall", ids: [], box: dialogError },
      on === "true" ? "Turned on logging of dropped connections." : "Turned off logging of dropped connections."),
  });
}

function firewallToggle(on) {
  const config = structuredClone(store.saved.config);
  if (on !== "true") {
    config.firewall.hostInput = false;
    confirmDialog({
      title: "Turn the host firewall off?",
      body: `<p class="wide">Once you apply it, every port a service on this host listens on can be reached again, unless another
        firewall stops it. Your rules stay, ready for when you turn it back on.</p>`,
      submitLabel: "Turn off", config, message: "Turned the host firewall off.",
    });
    return;
  }
  openDialog({
    title: "Turn the host firewall on", submitLabel: "Turn on", body: turnOnBody(config),
    submit: () => {
      const next = structuredClone(store.saved.config);
      next.firewall.hostInput = true;
      if (checked(dialogFields, "addSsh")) {
        next.hostRules.unshift({ id: newId(), name: "SSH", protocol: "tcp", ports: String(sshPorts()[0]), from: [] });
      }
      return submitDraft(dialogFields, { config: next, section: "firewall", ids: [], box: dialogError },
        "Turned the host firewall on.");
    },
  });
}

function firewallRuleDialog({ id = null, protocol = null, port = null }) {
  const existing = id ? store.saved.config.hostRules.find(rule => rule.id === id) : null;
  if (id && !existing) return;
  const ruleId = id || newId();
  const start = existing || { name: "", protocol: protocol || "tcp", ports: port ? String(port) : "", from: [] };
  const build = () => {
    const rule = {
      id: ruleId, name: value(dialogFields, "name").trim(), protocol: value(dialogFields, "protocol"),
      ports: value(dialogFields, "ports").trim(), from: value(dialogFields, "from").split(/[\s,]+/).filter(Boolean),
    };
    return { config: withEntries("hostRules", [rule], [ruleId]), section: "hostRules", ids: [ruleId], box: dialogError, rule };
  };
  openDialog({
    title: existing ? "Edit firewall rule" : "Add a firewall rule", submitLabel: existing ? "Save rule" : "Add rule",
    body: ruleBody(start, field, selectField), build, context: { freeText: true },
    message: draft => `${existing ? "Saved" : "Added"} the rule for ${draft.rule.protocol === "both" ? "TCP and UDP"
      : draft.rule.protocol.toUpperCase()} ${draft.rule.ports}.`,
  });
}

function firewallRuleRemove(id) {
  const config = structuredClone(store.saved.config);
  const rule = config.hostRules.find(item => item.id === id);
  if (!rule) return;
  config.hostRules = config.hostRules.filter(item => item.id !== id);
  const ssh = sshPorts().some(port => portRange(rule.ports)[0] <= port && port <= portRange(rule.ports)[1]);
  confirmDialog({
    title: `Remove the rule for ${rule.name || `port ${rule.ports}`}?`,
    body: `<p class="wide">${hostFirewallOn(config) ? "Once you apply it, new connections to" : "The firewall will no longer let in"}
      ${rule.protocol === "both" ? "TCP and UDP" : esc(rule.protocol.toUpperCase())} ${esc(rule.ports)} from
      ${rule.from.length ? esc(rule.from.join(", ")) : "anywhere"}${hostFirewallOn(config) ? " are dropped" : ""}.
      ${ssh && hostFirewallOn(config) && !sshAllowed(config) ? "<strong>This is the rule that lets SSH in.</strong> KVM Edge won't save it if that cuts off an SSH session." : ""}</p>`,
    submitLabel: "Remove", config, message: "Removed the firewall rule.",
  });
}

function firewallRestrict(id, on) {
  const config = structuredClone(store.saved.config);
  const guest = config.guests.find(item => item.id === id);
  if (!guest) return;
  const rules = config.vmRules.filter(rule => rule.guestId === id && rule.direction === "out");
  if (on === "true") {
    config.firewall.restrictOutbound.push(id);
    confirmDialog({
      title: `Restrict ${guest.name}'s outgoing traffic?`,
      body: `<div class="wide"><p>Once you apply it, <strong>${esc(guest.name)}</strong> can only open the outgoing connections
        ${rules.length ? `its ${rules.length} outgoing rule${rules.length > 1 ? "s" : ""} allow${rules.length > 1 ? "" : "s"}`
          : "its outgoing rules allow. It has none yet, so it can't connect to anything outside its network"}:
        no updates, no time servers, nothing else unless a rule allows it.</p>
        <p>Replies still go out, so its port forwards and websites keep working, and it still gets DHCP and DNS from this host.</p></div>`,
      submitLabel: "Restrict", config, message: `Restricted ${guest.name}'s outgoing traffic.`,
    });
    return;
  }
  config.firewall.restrictOutbound = config.firewall.restrictOutbound.filter(item => item !== id);
  confirmDialog({
    title: `Let ${guest.name} connect anywhere?`,
    body: `<p class="wide">Once you apply it, ${esc(guest.name)} can open connections to anywhere again.
      ${rules.length ? "Its outgoing rules stay, ready for when you restrict it again." : ""}</p>`,
    submitLabel: "Allow all outgoing", config, message: `${guest.name} can connect anywhere.`,
  });
}

const addressList = name => value(dialogFields, name).split(/[\s,]+/).filter(Boolean);

function firewallVmRuleDialog({ id = null, guest = null }) {
  const config = store.saved.config;
  const existing = id ? config.vmRules.find(rule => rule.id === id) : null;
  if (id && !existing) return;
  const ruleId = id || newId();
  const start = existing || { name: "", guestId: guest || "", direction: "out", protocol: "tcp", ports: "", addresses: [] };
  const build = () => {
    const rule = {
      id: ruleId, name: value(dialogFields, "name").trim(), guestId: value(dialogFields, "guestId"),
      direction: value(dialogFields, "direction"), protocol: value(dialogFields, "protocol"),
      ports: value(dialogFields, "ports").trim(), addresses: addressList("addresses"),
    };
    const next = withEntries("vmRules", [rule], [ruleId]);
    // A VM's first outgoing rule restricts it: the rule only means something then.
    if (rule.direction === "out" && !existing && !restricted(rule.guestId, next)) next.firewall.restrictOutbound.push(rule.guestId);
    return { config: next, section: "vmRules", ids: [ruleId], box: dialogError, rule };
  };
  openDialog({
    title: existing ? "Edit VM rule" : "Add a rule for a VM", submitLabel: existing ? "Save rule" : "Add rule",
    body: vmRuleBody(start, config, field, selectField), build, context: { freeText: true },
    message: draft => `${existing ? "Saved" : "Added"} the rule for ${guestById(draft.rule.guestId)?.name || "the VM"}.`,
  });
}

function firewallNetworkRuleDialog({ id = null }) {
  const config = store.saved.config;
  const existing = id ? config.networkRules.find(rule => rule.id === id) : null;
  if (id && !existing) return;
  const ruleId = id || newId();
  const filtered = config.networks.filter(network => ["nat", "routed"].includes(network.type));
  const start = existing || { name: "", fromNetworkId: filtered[0]?.id || "", toNetworkId: filtered[1]?.id || "",
    protocol: "tcp", ports: "" };
  const build = () => {
    const rule = {
      id: ruleId, name: value(dialogFields, "name").trim(), fromNetworkId: value(dialogFields, "fromNetworkId"),
      toNetworkId: value(dialogFields, "toNetworkId"), protocol: value(dialogFields, "protocol"),
      ports: value(dialogFields, "ports").trim(),
    };
    return { config: withEntries("networkRules", [rule], [ruleId]), section: "networkRules", ids: [ruleId], box: dialogError, rule };
  };
  openDialog({
    title: existing ? "Edit rule between networks" : "Allow traffic between networks", submitLabel: existing ? "Save rule" : "Add rule",
    body: networkRuleBody(start, config, field, selectField), build, context: { freeText: true },
    message: () => `${existing ? "Saved" : "Added"} the rule between networks.`,
  });
}

function firewallRemove(section, id) {
  const config = structuredClone(store.saved.config);
  const rule = config[section].find(item => item.id === id);
  if (!rule) return;
  config[section] = config[section].filter(item => item.id !== id);
  const what = trafficText(rule.protocol, rule.ports).replace(/^All traffic$/, "all traffic");
  const text = section === "vmRules"
    ? (rule.direction === "in" ? `${what} from ${rule.addresses.join(", ") || "anywhere"} to ${guestById(rule.guestId)?.name || "the VM"}`
      : `${guestById(rule.guestId)?.name || "the VM"}'s ${what} to ${rule.addresses.join(", ") || "anywhere"}`)
    : `${what} from network ${networkById(rule.fromNetworkId)?.name || ""} to network ${networkById(rule.toNetworkId)?.name || ""}`;
  confirmDialog({
    title: `Remove the rule${rule.name ? ` ${rule.name}` : ""}?`,
    body: `<p class="wide">Once you apply it, the firewall no longer allows ${esc(text)}.</p>`,
    submitLabel: "Remove", config, message: "Removed the firewall rule.",
  });
}

// ---------- snapshots

// What a running VM's guest agent reports: read when its page shows, and again after half a minute.
const loadingGuest = new Set();
async function loadGuest(uuid) {
  if (loadingGuest.has(uuid)) return;
  loadingGuest.add(uuid);
  try {
    store.guestInfo[uuid] = { ...await getJSON(`/api/vms/${encodeURIComponent(uuid)}/guest`), readAt: Date.now() };
  } catch (error) {
    store.guestInfo[uuid] = { available: false, reason: error.message, readAt: Date.now() };
  } finally {
    loadingGuest.delete(uuid);
  }
  if (currentPage() === "guests" && pageArgument() === uuid && safeToRender()) render();
}

async function loadSnapshots(uuid) {
  if (loadingSnapshots.has(uuid) || !vmByUuid(uuid)) return;
  loadingSnapshots.add(uuid);
  try {
    store.snapshots[uuid] = await getJSON(`/api/vms/${encodeURIComponent(uuid)}/snapshots`);
  } catch (error) {
    store.snapshots[uuid] = { snapshots: [], current: null, method: null, reason: error.message };
  } finally {
    loadingSnapshots.delete(uuid);
  }
  if (currentPage() === "guests" && pageArgument() === uuid && safeToRender()) render();
}

function snapshotName() {
  const now = new Date();
  const pad = number => String(number).padStart(2, "0");
  return `snapshot-${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
}

function snapshotCreateDialog(uuid) {
  const vm = vmByUuid(uuid);
  const listing = store.snapshots[uuid];
  if (!vm || !listing?.method) return;
  const running = vm.state === "running" || vm.state === "paused";
  // An external snapshot of a running VM may leave its memory out, and then freeze its filesystems first.
  const choose = running && listing.method === "external";
  const agent = listing.guestAgent === "connected";
  const choices = choose ? `${selectField({ scope: "snap", name: "snapshotKeeps", label: "What it keeps", wide: true, value: "memory",
      options: [["memory", "Disks and memory: reverting resumes it where it was"], ["disks", "Disks only: reverting starts it from them, shut off"]],
      hint: "Memory takes room on the host, as much as the VM's memory, and pauses the VM while it's saved." })}
    ${checkField({ scope: "snap", name: "quiesce", label: "Freeze the guest's filesystems while it's taken", checked: agent,
      hint: agent ? "The guest agent flushes and freezes them for a moment, so they're consistent."
        : "Needs the guest agent running in the VM (qemu-guest-agent); it isn't answering now." })}` : "";
  hardwareDialog({
    uuid, title: `Take a snapshot of ${vm.name}`, submitLabel: "Take snapshot",
    body: `${field({ scope: "snap", name: "snapshot", label: "Name", value: snapshotName(), wide: true, maxlength: 64,
        hint: "Letters, numbers, dots, hyphens, and underscores." })}
      ${field({ scope: "snap", name: "description", label: "Description", optional: true, wide: true, maxlength: 500,
        placeholder: "Before upgrading to Debian 13" })}
      ${choices}
      <p class="wide dialog-note">${choose ? `${esc(vm.name)} is running.`
        : running ? `${esc(vm.name)} is running, so the snapshot includes its memory. The VM pauses while that's saved, for a few seconds per GiB.`
        : `${esc(vm.name)} is shut off, so the snapshot holds its disks and settings.`}${listing.method === "external"
        ? " Each disk continues in a new file next to it, so the disks' pool needs room for what changes from now on." : ""}</p>`,
    request: () => {
      const name = value(dialogFields, "snapshot").trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) {
        failure(dialogError, new Error("Name the snapshot with letters, numbers, dots, hyphens, and underscores, starting with a letter or number."));
        return [null];
      }
      const disksOnly = choose && value(dialogFields, "snapshotKeeps") === "disks";
      return ["snapshot-create", { name, description: value(dialogFields, "description").trim(),
        memory: choose ? !disksOnly : null, quiesce: disksOnly ? dialogFields.querySelector('[name="quiesce"]').checked : null }];
    },
    done: answer => `Took snapshot ${answer.snapshot.name} of ${vm.name}${answer.snapshot.memory ? ", with its memory" : running ? ", disks only" : ""}.`,
  });
  const freeze = dialogFields.querySelector('[data-field="quiesce"]');
  if (freeze) freeze.hidden = true;  // Only for disks only.
}

function snapshotRevertDialog(uuid, name) {
  const vm = vmByUuid(uuid);
  const item = store.snapshots[uuid]?.snapshots.find(snapshot => snapshot.name === name);
  if (!vm || !item) return;
  const afterwards = item.state === "running" ? "It will be running afterwards, from the moment the snapshot was taken."
    : item.state === "paused" ? "It will be paused afterwards; resume it to carry on."
      : "It will be shut off afterwards.";
  hardwareDialog({
    uuid, title: `Revert ${vm.name} to ${name}?`, submitLabel: "Revert", danger: true,
    body: `<p class="wide">${esc(vm.name)} goes back to how it was on ${esc(formatTime(item.created))}: its disks${item.memory ? ", memory," : ""}
      and settings. Everything since then is lost, unless you take a snapshot of it first. ${afterwards}</p>${REVIEW_LOADING}`,
    request: () => ["snapshot-revert", reviewed({ name })],
    done: () => `Reverted ${vm.name} to ${name}.`,
  });
  startReview(`/api/vms/${encodeURIComponent(uuid)}/snapshot-revert`, () => ({ name }));
}

// A snapshot whose files libvirt is merging: its row says so until the task ends, then the list is read again.
async function followMerge(uuid, name, id) {
  store.snapshotMerges[uuid] = { ...(store.snapshotMerges[uuid] || {}), [name]: id };
  let task = null;
  for (;;) {
    await new Promise(resolve => setTimeout(resolve, 2000));
    try {
      task = (await getJSON("/api/tasks")).tasks.find(item => item.id === id) || null;
    } catch {
      continue;  // The agent may be restarting: ask again.
    }
    if (!task || !["queued", "running"].includes(task.state)) break;
  }
  delete store.snapshotMerges[uuid][name];
  await loadSnapshots(uuid);
  if (task?.state === "done") setNotice(`Deleted snapshot ${name} of ${task.resource?.name || "the VM"}.`);
  else if (task) setNotice(`Snapshot ${name} wasn't deleted: ${task.error || task.state}`);
  if (currentPage() === "guests" && pageArgument() === uuid && safeToRender()) render();
}

function snapshotDeleteDialog(uuid, name) {
  const vm = vmByUuid(uuid);
  const item = store.snapshots[uuid]?.snapshots.find(snapshot => snapshot.name === name);
  if (!vm || !item) return;
  hardwareDialog({
    uuid, title: `Delete snapshot ${name}?`, submitLabel: "Delete snapshot", danger: true,
    body: `<p class="wide">${esc(vm.name)} stays as it is now; you just can't go back to ${esc(name)} any more.${item.children
      ? ` The ${item.children === 1 ? "snapshot that follows from it stays" : `${item.children} snapshots that follow from it stay`}${
        item.parent ? `, and follow from ${esc(item.parent)} instead` : ""}.` : ""}${item.external
      ? " libvirt merges the snapshot's files into the disks, which takes a while for large disks: it runs as a task, on the Tasks page." : ""}</p>`,
    request: () => ["snapshot-delete", { name }],
    done: answer => {
      if (!answer.task) return `Deleted snapshot ${name} of ${vm.name}.`;
      followMerge(uuid, name, answer.task.id);
      return `Deleting snapshot ${name} of ${vm.name}.`;
    },
  });
}

async function hostDiskDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  let found;
  try {
    found = await getJSON(`/api/vms/${encodeURIComponent(uuid)}/host-disks`);
  } catch (error) {
    showError(error);
    return;
  }
  if (!found.available) {
    openDialog({ title: "Add a host disk", body: `<p class="wide callout warn">${esc(found.reason)}</p>` });
    return;
  }
  hardwareDialog({
    uuid, title: `Give ${vm.name} one of the host's disks`, submitLabel: "Give it", body: hostDiskBody(found.choices),
    request: () => {
      const chosen = dialogFields.querySelector('[name="hostDisk"]:checked');
      if (!chosen) {
        failure(dialogError, new Error("Choose a disk or partition."), false);
        return [null];
      }
      return ["host-disk", { device: chosen.value, readOnly: checked(dialogFields, "readOnly") }];
    },
    done: answer => `${vm.name} has ${answer.device.split("/").at(-1)} as ${answer.target}.`,
  });
  wideDialog();
}

async function hostUsbDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  let found;
  try {
    found = await getJSON(`/api/vms/${encodeURIComponent(uuid)}/host-usb`);
  } catch (error) {
    showError(error);
    return;
  }
  if (!found.available) {
    openDialog({ title: "Add a USB device", body: `<p class="wide callout warn">${esc(found.reason)}</p>` });
    return;
  }
  hardwareDialog({
    uuid, title: `Give ${vm.name} a USB device`, submitLabel: "Give it", body: hostUsbBody(found.choices),
    request: () => {
      const chosen = dialogFields.querySelector('[name="hostUsb"]:checked');
      if (!chosen) {
        failure(dialogError, new Error("Choose a USB device."), false);
        return [null];
      }
      return ["host-usb", { device: chosen.value, byPort: checked(dialogFields, "byPort") }];
    },
    done: answer => `${vm.name} has ${answer.label}.`,
  });
  // Matching by port can make a device possible (two alike) or impossible (no numbers): say which.
  const byPort = dialogFields.querySelector('[name="byPort"]');
  const update = () => {
    for (const radio of dialogFields.querySelectorAll('[name="hostUsb"]')) {
      const reason = byPort.checked ? radio.dataset.refusedPort : radio.dataset.refused;
      radio.disabled = Boolean(reason);
      if (reason) radio.checked = false;
      radio.closest(".choice-row").classList.toggle("disabled", Boolean(reason));
      radio.closest(".choice-row").querySelector("[data-reason]").textContent = reason;
    }
  };
  byPort.addEventListener("change", update);
  wideDialog();
}

async function hostPciDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  let found;
  try {
    found = await getJSON(`/api/vms/${encodeURIComponent(uuid)}/host-pci`);
  } catch (error) {
    showError(error);
    return;
  }
  if (!found.available) {
    openDialog({ title: "Add a PCI device", body: `<p class="wide callout warn">${esc(found.reason)}</p>` });
    return;
  }
  hardwareDialog({
    uuid, title: `Give ${vm.name} a PCI device`, submitLabel: "Give it", danger: true,
    body: hostPciBody(found.choices, found.iommu, vm.state !== "shut-off" && vm.state !== "crashed"),
    request: () => {
      const chosen = dialogFields.querySelector('[name="hostPci"]:checked');
      if (!chosen) {
        failure(dialogError, new Error("Choose a PCI device."), false);
        return [null];
      }
      return ["host-pci", { device: chosen.value }];
    },
    done: answer => `${vm.name} has ${answer.label}${answer.addresses.length > 1 ? `, with ${answer.addresses.slice(1).join(", ")}` : ""}.`,
  });
  wideDialog();
}

async function pciReattach(address) {
  try {
    const answer = await sendJSON("/api/hardware/pci-reattach", "POST", { device: address });
    setNotice(`Gave ${answer.label} back to the host's own driver.`);
    store.hardware = null;
    await refreshHardware();
  } catch (error) {
    showError(error);
  }
}

async function hostdevChange(uuid, action, key) {
  const vm = vmByUuid(uuid);
  try {
    const answer = await sendVm(uuid, "hostdev", { action, key });
    render();
    setNotice([action === "remove" ? `Removed the device from ${vm?.name || "the VM"}.` : "Reconnected it.", ...answer.notes].join(" "));
  } catch (error) {
    showError(error);
  }
}

function diskDetachDialog(uuid, target) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const hostDisk = vm.disks.find(disk => disk.target === target)?.source.path?.startsWith("/dev/disk/");
  hardwareDialog({
    uuid, title: `Detach ${target} from ${vm.name}?`, submitLabel: "Detach", danger: true,
    body: `<p class="wide">${esc(vm.name)} loses this disk${vm.state === "running" ? " (unmount it inside the guest first)" : ""}.
      ${hostDisk ? "It's one of the host's own disks: it's left as it is, free for the host or another VM."
        : "The volume itself stays in its pool, so you can attach it again or delete it from Storage."}</p>
      ${bootKeys(vm)[0] === `disk:${target}` || (!bootKeys(vm).length && vm.disks.find(disk => disk.device === "disk")?.target === target)
        ? `<p class="wide callout warn">${esc(vm.name)} boots from ${esc(target)}. Without it, it won't start its system.</p>` : ""}`,
    request: () => ["disk-detach", { target }],
    done: () => `Detached ${target} from ${vm.name}.`,
  });
}

async function cdromDialog(uuid, target) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  await withStorage();
  const isos = isoVolumes();
  if (!isos.length) {
    openDialog({ title: "Insert an ISO", body: `<p class="wide">There are no ISOs on this host yet.
      <a href="#storage">Download or upload one on the Storage page.</a></p>` });
    return;
  }
  hardwareDialog({
    uuid, title: target ? `Insert an ISO in ${target}` : `Add a CD-ROM drive to ${vm.name}`, submitLabel: "Insert",
    body: selectField({ scope: "cd", name: "iso", label: "ISO", wide: true, value: "",
      options: isos.map(volume => [`${volume.pool}/${volume.name}`, `${volume.name} · ${volume.pool}${volume.usedBy.length
        ? ` · in ${volume.usedBy.join(", ")}` : ""}`]) }),
    request: () => {
      const [pool, ...rest] = value(dialogFields, "iso").split("/");
      return ["cdrom", { target: target || null, pool, name: rest.join("/") }];
    },
    done: answer => `Inserted it in ${answer.target}.`,
  });
}

function diskSettingsDialog(uuid, target) {
  const vm = vmByUuid(uuid);
  const disk = vm?.disks.find(item => item.target === target);
  if (!disk) return;
  hardwareDialog({
    uuid, title: `${target} settings`, submitLabel: "Save",
    body: diskSettingsBody(vm, disk, field, selectField, checkField),
    request: () => {
      const iops = dialogFields.querySelector('[name="iops"]');
      const mbps = dialogFields.querySelector('[name="mbps"]');
      const limits = iops ? { iops: number(dialogFields, "iops"), bytesPerSec: number(dialogFields, "mbps") === null ? null
        : Math.round(number(dialogFields, "mbps") * 1024 ** 2) } : { iops: disk.iops, bytesPerSec: disk.bytesPerSec };
      for (const [input, limit] of [[iops, limits.iops], [mbps, limits.bytesPerSec]]) {
        if (input && limit !== null && (!Number.isInteger(limit) || limit < 1)) {
          failure(dialogError, { message: "Limits are whole numbers above zero, or empty for none." });
          input.focus();
          return [null];
        }
      }
      return ["disk-settings", {
        target, bus: value(dialogFields, "bus"), cache: value(dialogFields, "cache"), io: value(dialogFields, "io"),
        discard: value(dialogFields, "discard"), serial: value(dialogFields, "serial") || null,
        readonly: disk.device === "cdrom" ? true : checked(dialogFields, "readonly"), ...limits,
      }];
    },
    done: answer => answer.target !== target ? `Saved; ${target} is now ${answer.target}.` : `Saved ${target}'s settings.`,
  });
}

function networkChoices() {
  const names = new Set([...(store.host?.libvirt?.networks || []).map(network => network.name),
    ...store.saved.config.networks.map(network => network.name)]);
  return [...names].sort().map(name => [name, store.saved.config.networks.some(network => network.name === name)
    ? `${name} (KVM Edge)` : name]);
}

function nicDialog(uuid, mac = null) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const choices = networkChoices();
  const current = mac && vm.interfaces.find(nic => nic.mac === mac)?.network;
  const guest = mac && store.saved.config.guests.find(item => item.mac === mac);
  hardwareDialog({
    uuid, title: mac ? `Move ${mac}` : `Add an interface to ${vm.name}`, submitLabel: mac ? "Move" : "Add interface",
    body: `${selectField({ scope: "nic", name: "network", label: "libvirt network", wide: true,
        value: choices.find(([name]) => name !== current && store.saved.config.networks.some(n => n.name === name))?.[0] || choices[0]?.[0],
        options: choices, hint: "A KVM Edge network appears here once you've applied it." })}
      ${mac ? '<p class="wide dialog-note">The guest keeps its MAC address. It needs to renew its DHCP lease (or reboot) to get an address on the new network.</p>' : ""}
      ${guest ? `<div class="wide callout warning"><p>Its KVM Edge address (<code>${esc(guest.ip)}</code>, ${esc(guest.name)}) belongs to
        ${esc(networkById(guest.networkId)?.name || "its network")}. Moved elsewhere, it stops getting that address, its port
        forwards, and its websites until you move it back or remove the address from the VM's card.</p></div>` : ""}`,
    request: () => [mac ? "nic-move" : "nic-add", mac ? { mac, network: value(dialogFields, "network") } : { network: value(dialogFields, "network") }],
    done: answer => {
      answer.network = value(dialogFields, "network");
      if (mac && !guest) answer.mac = mac;
      return mac ? `Moved ${mac} to ${answer.network}.` : `Added interface ${answer.mac} on ${answer.network}.`;
    },
  });
}

function bootOrderDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  hardwareDialog({
    uuid, title: `${vm.name}'s boot order`, submitLabel: "Save",
    body: bootOrderBody(vm),
    request: () => {
      const order = [...dialogFields.querySelectorAll("[data-boot-key]:checked")].map(input => input.dataset.bootKey);
      if (!order.length || order.length > 8) {
        failure(dialogError, { message: "Tick between one and eight devices to boot from." });
        return [null];
      }
      return ["boot", { order }];
    },
    done: () => "Saved the boot order.",
  });
}

function bootOnceDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const devices = bootDevices(vm).filter(item => !item.key.startsWith("disk:") || item.detail !== "empty");
  const installer = devices.find(item => item.label.startsWith("CD-ROM"));
  hardwareDialog({
    uuid, title: `Start ${vm.name} once from…`, submitLabel: "Start",
    body: `${selectField({ scope: "bo", name: "key", label: "Device", wide: true, value: (installer || devices[0])?.key,
        options: devices.map(item => [item.key, `${item.label}${item.detail ? ` · ${item.detail}` : ""}`]) })}
      <p class="wide dialog-note">${esc(vm.name)} starts from it this time only, as with a boot menu; its boot order stays as it is.
        Use it to start an installer or a rescue disc.</p>`,
    request: () => ["boot-once", { key: value(dialogFields, "key") }],
    done: () => `Started ${vm.name}.`,
  });
}

function firmwareDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  hardwareDialog({
    uuid, title: `${vm.name}'s firmware`, submitLabel: "Save",
    body: firmwareBody(vm),
    request: () => {
      const firmware = value(dialogFields, "firmware");
      return ["firmware", { firmware, secureBoot: firmware === "uefi" && checked(dialogFields, "secureBoot"),
        machine: checked(dialogFields, "machine") ? "latest" : "keep" }];
    },
    done: () => `Saved ${vm.name}'s firmware.`,
  });
  syncFirmware(vm);
}

function cpuDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  hardwareDialog({
    uuid, title: `${vm.name}'s CPU`, submitLabel: "Save",
    body: cpuBody(vm, store.capabilities?.cpu || {}, store.vms?.host?.cpus || vm.maxVcpus),
    request: () => {
      const mode = value(dialogFields, "mode");
      const number = name => Number(value(dialogFields, name));
      const manual = !vm.fixedLayout?.vcpus && !vm.cpu?.numa && value(dialogFields, "layout") === "manual";
      return ["cpu", { mode, model: mode === "custom" ? value(dialogFields, "model") : null, maxVcpus: number("maxVcpus"),
        topology: manual ? { sockets: number("sockets"), cores: number("cores"), threads: number("threads") }
          : (vm.fixedLayout?.vcpus || vm.cpu?.numa) ? vm.cpu?.topology && { ...vm.cpu.topology } : null,
        cpuset: value(dialogFields, "cpuset"), pin: checked(dialogFields, "pin") }];
    },
    done: () => `Saved ${vm.name}'s CPU settings.`,
  });
  active.context.cpu = true;
}

function syncCpu() {
  const mode = dialogFields.querySelector('[name="mode"]')?.value;
  const layout = dialogFields.querySelector('[name="layout"]')?.value;
  for (const part of dialogFields.querySelectorAll("[data-cpu-part]")) {
    part.hidden = part.dataset.cpuPart === "custom" ? mode !== "custom" : layout !== "manual";
  }
}

function memoryDialog(uuid) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  hardwareDialog({
    uuid, title: `${vm.name}'s memory`, submitLabel: "Save",
    body: memoryBody(vm, store.vms?.host?.memoryMiB),
    request: () => ["memory", { maxMemoryMiB: Math.round(Number(value(dialogFields, "maxMemory")) * 1024),
      balloon: checked(dialogFields, "balloon"), freePageReporting: checked(dialogFields, "freePageReporting") }],
    done: () => `Saved ${vm.name}'s memory settings.`,
  });
}

// The firmware dialog's warning shows once the firmware differs from what the system was installed with.
function syncFirmware(vm) {
  const firmware = dialogFields.querySelector('[name="firmware"]');
  if (!firmware) return;
  const uefi = firmware.value === "uefi";
  dialogFields.querySelector("[data-firmware-warning]").hidden = firmware.value === vm.firmware.toLowerCase();
  const secure = dialogFields.querySelector('[name="secureBoot"]');
  if (!uefi) secure.checked = false;
  secure.closest(".field").hidden = !uefi;
}

function nicSettingsDialog(uuid, mac) {
  const vm = vmByUuid(uuid);
  const nic = vm?.interfaces.find(item => item.mac === mac);
  if (!nic) return;
  const guest = store.saved.config.guests.find(item => item.mac === mac);
  hardwareDialog({
    uuid, title: `Interface ${mac}`, submitLabel: "Save",
    body: nicSettingsBody(vm, nic, field, selectField, checkField),
    request: () => {
      const newMac = value(dialogFields, "newMac").toLowerCase();
      const mtu = dialogFields.querySelector('[name="mtu"]') ? number(dialogFields, "mtu") : null;
      const payload = { mac, model: value(dialogFields, "model"), link: checked(dialogFields, "link") ? "up" : "down",
        newMac: newMac && newMac !== mac ? newMac : null, inboundMbps: number(dialogFields, "inbound"),
        outboundMbps: number(dialogFields, "outbound"), mtu };
      const problem = payload.newMac && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(payload.newMac) ? ["newMac", "A MAC address is six pairs of hexadecimal digits, such as 52:54:00:12:34:56."]
        : payload.newMac && vmMacs(uuid).has(payload.newMac) ? ["newMac", `Another VM already uses ${payload.newMac}.`]
          : [["inbound", payload.inboundMbps], ["outbound", payload.outboundMbps]].find(([, limit]) => limit !== null
            && (!Number.isInteger(limit) || limit < 1)) ? [null, "Limits are whole numbers of Mbit/s, or empty for none."] : null;
      if (problem) {
        failure(dialogError, { message: problem[1] });
        if (problem[0]) dialogFields.querySelector(`[name="${problem[0]}"]`)?.focus();
        return [null];
      }
      return ["nic-settings", payload];
    },
    done: answer => {
      if (guest && answer.mac !== mac) followMac(guest, answer.mac);
      return `Saved interface ${answer.mac}.`;
    },
  });
}

// The port forwards and websites that reach a KVM Edge address.
function reachedThrough(guest) {
  if (!guest) return [];
  const config = store.saved.config;
  return [...config.forwards.filter(rule => rule.guestId === guest.id).map(rule => `${rule.protocol.toUpperCase()} port ${rule.externalPort}`),
    ...config.routes.filter(route => route.guestId === guest.id).map(route => route.domain)];
}

// Every MAC address the VMs on this host use, but the one being edited.
function vmMacs(exceptUuid) {
  return new Set((store.vms?.vms || []).filter(vm => vm.uuid !== exceptUuid).flatMap(vm => vm.interfaces.map(nic => nic.mac)));
}

// A KVM Edge address is reserved by MAC address, so it follows an interface's new one.
async function followMac(guest, mac) {
  try {
    await save(withEntries("guests", [{ ...guest, mac }], [guest.id]), "");
    setNotice(`Saved interface ${mac}. Its KVM Edge address ${guest.ip} follows it in revision ${store.saved.revision}: apply it, then renew the guest's DHCP lease.`);
  } catch (error) {
    setNotice(`Saved interface ${mac}, but its KVM Edge address wasn't moved to it: ${error.message}`, true);
  }
}

function nicRemoveDialog(uuid, mac) {
  const vm = vmByUuid(uuid);
  if (!vm) return;
  const guest = store.saved.config.guests.find(item => item.mac === mac);
  hardwareDialog({
    uuid, title: `Remove interface ${mac}?`, submitLabel: "Remove", danger: true,
    body: `<p class="wide">${esc(vm.name)} loses this network interface.${guest ? ` Its KVM Edge address
      (<code>${esc(guest.ip)}</code>, ${esc(guest.name)}) stays until you remove it from the VM's card.` : ""}</p>
      ${reachedThrough(guest).length ? `<p class="wide callout warn">${esc(reachedThrough(guest).join(", "))} reach${reachedThrough(guest).length === 1
        ? "es" : ""} ${esc(vm.name)} through this interface, and stop${reachedThrough(guest).length === 1 ? "s" : ""} working until it has the address again.</p>` : ""}`,
    request: () => ["nic-remove", { mac }],
    done: () => `Removed interface ${mac} from ${vm.name}.`,
  });
}

// ---------- new VMs

// Download progress and finished images, updated in place so typing isn't lost.
function showImages() {
  for (const image of store.storage?.catalog || []) {
    const option = view.querySelector(`[data-image="${CSS.escape(image.id)}"]`);
    if (!option) continue;
    const status = imageStatus(image);
    option.querySelector("[data-image-status]").textContent = status.text;
    option.querySelector("button").hidden = status.ready || status.busy;
    const radio = option.querySelector("input");
    radio.disabled = !status.ready;
    if (status.ready && !view.querySelector('[name="image"]:checked')) radio.checked = true;
  }
}

function syncNewVm(form, changed) {
  const kind = form.querySelector('[name="kind"]:checked').value;
  form.dataset.kind = kind;
  for (const section of form.querySelectorAll("[data-section]")) section.hidden = section.dataset.section !== kind;
  const windows = kind === "iso" && value(form, "guest") === "windows";
  form.querySelector("[data-drivers]").hidden = !windows;
  if (changed === "guest" || changed === "kind") {
    form.querySelector('[name="firmware"]').value = windows ? "uefi" : "bios";
    if (windows) {
      if (number(form, "memory") < 4) form.querySelector('[name="memory"]').value = 4;
      if (number(form, "disk") < 64) form.querySelector('[name="disk"]').value = 64;
    }
  }
  if (changed === "network") {
    const network = store.saved.config.networks.find(item => item.name === value(form, "network")) || null;
    form.querySelector("[data-reserve]").hidden = !reserves(network);
    if (reserves(network)) form.querySelector('[name="ip"]').value = suggestedIp(network, null);
    form.querySelector("[data-network-note]").textContent = networkNote(network);
  }
}

function newVmProblem(form, payload) {
  if (!payload.name) return ["vmname", "Give the VM a name."];
  if (payload.install.kind === "cloud") {
    if (!payload.install.name) return [null, "Choose a cloud image, and download it if it isn't ready yet."];
    if (!payload.install.sshKeys.length && !payload.install.password) {
      return ["keys", "Give an SSH public key or a password, or you won't be able to sign in."];
    }
  } else if (!payload.install.name) {
    return ["iso", "Choose an ISO. Download or upload one on the Storage page."];
  }
  if (!payload.vcpus || !payload.memoryMiB || !payload.disk.sizeGiB) return ["vcpus", "Fill in the VM's size."];
  return null;
}

async function createVm(form) {
  const box = form.querySelector(".form-error");
  box.hidden = true;
  const kind = form.querySelector('[name="kind"]:checked').value;
  const networkName = value(form, "network");
  const network = store.saved.config.networks.find(item => item.name === networkName) || null;
  const mac = randomMac();
  const image = (store.storage?.catalog || []).find(item => item.id === form.querySelector('[name="image"]:checked')?.value);
  const [isoPool, ...isoName] = value(form, "iso").split("/");
  const [driversPool, ...driversName] = value(form, "drivers").split("/");
  const drivers = value(form, "guest") === "windows" && driversPool ? { pool: driversPool, name: driversName.join("/") } : null;
  const payload = {
    name: value(form, "vmname"),
    vcpus: number(form, "vcpus"),
    memoryMiB: Math.round((number(form, "memory") || 0) * 1024),
    firmware: value(form, "firmware"),
    disk: { pool: value(form, "pool"), sizeGiB: number(form, "disk") },
    install: kind === "cloud"
      ? { kind, pool: image?.volume?.pool || null, name: image?.volume?.name || null, user: value(form, "user"),
        sshKeys: form.querySelector('[name="keys"]').value.split("\n").map(line => line.trim()).filter(Boolean),
        password: form.querySelector('[name="password"]').value || null }
      : { kind, pool: isoPool || null, name: isoName.join("/") || null, guest: value(form, "guest"), ...(drivers ? { drivers } : {}) },
    network: networkName, mac,
    autostart: checked(form, "autostart"),
    start: !reserves(network),
  };
  const problem = newVmProblem(form, payload);
  if (problem) {
    failure(box, { message: problem[1] });
    if (problem[0]) form.querySelector(`[name="${problem[0]}"]`)?.focus();
    return;
  }
  let answer;
  try {
    answer = await sendJSON("/api/vms/create", "POST", payload);
  } catch (error) {
    failure(box, error);
    return;
  }
  store.vms = { available: answer.available, host: answer.host, vms: answer.vms };
  store.storage = answer.storage;
  const { uuid, name } = answer.vm;
  form.removeAttribute("data-form");  // Leaving the page; nothing left to keep.
  const notes = answer.notes.join(" ");
  keepNotice = true;
  if (!reserves(network)) setNotice(`Created ${name}. ${notes}`);
  location.hash = `#guests/${uuid}`;
  if (!reserves(network)) return;
  const guest = { id: newId(), networkId: network.id, name: toHostname(name), mac, ip: value(form, "ip") };
  guest.ip6 = suggestedIp6(network, guest.ip, guest.id);
  try {
    await save(withEntries("guests", [guest]), "");
  } catch (error) {
    setNotice(`Created ${name}, but its address wasn't saved: ${error.message} Give it one from its card, apply, then start it.`, true);
    return;
  }
  setNoticeHTML(`Created ${esc(name)} with address <code>${esc(guest.ip)}</code>, saved as revision ${store.saved.revision}.
    It starts once you apply. ${esc(notes)}
    <button class="button primary small" type="button" data-action="apply-start" data-uuid="${esc(uuid)}">Apply and start ${esc(name)}</button>`);
}

view.addEventListener("change", event => {
  const form = event.target.closest("#new-vm-form");
  if (form && ["kind", "guest", "network"].includes(event.target.name)) syncNewVm(form, event.target.name);
});

// Live status takes a few seconds to gather, so it never holds up the page.
async function refreshStatus(force = false) {
  if (!store.saved?.revision) return;
  if (checkingStatus) {
    statusQueued ||= force;  // Check again afterwards: something changed since this one started.
    return;
  }
  checkingStatus = true;
  clearTimeout(statusTimer);
  refreshHealth();
  refreshAlerts();
  try {
    store.status = await getJSON(`/api/status${force ? "?refresh=1" : ""}`);
  } catch {
    store.status = null;
  }
  try {
    await followServer();
  } finally {
    checkingStatus = false;
    statusTimer = setTimeout(() => { if (!document.hidden) refreshStatus(); }, STATUS_EVERY);
  }
  if (safeToRender()) render();
  if (statusQueued) {
    statusQueued = false;
    refreshStatus(true);
  }
}

// Re-rendering a form would discard typing and focus, so background updates
// only redraw pages without one.
function safeToRender() {
  // A stack's files being edited keep their draft in store.stackDraft, but a redraw would still move the cursor.
  // Choices changed in a stack's Backups panel wait for Save, whose answer redraws it.
  return !view.querySelector("form[data-form]") && !view.querySelector("[data-stack-editor]")
    && !view.querySelector("[data-stack-backup][data-changed]");
}

view.addEventListener("change", event => {
  const panel = event.target.closest("[data-stack-backup]");
  if (panel) panel.dataset.changed = "1";
});

// Behind a router, KVM Edge looks up the public address and saves it itself, so
// the server can be a revision ahead of this page. Catch up unless that would
// throw away something being typed.
async function followServer() {
  try {
    await catchUp();
  } catch {
    // Background catching up is a convenience; the next save reports any conflict.
  }
}

async function catchUp() {
  const [router, latest] = await Promise.allSettled([
    behindRouter(store.saved.config.network) ? getJSON("/api/router") : null,
    getJSON("/api/config"),
  ]);
  if (router.status === "fulfilled") store.router = router.value;
  if (latest.status === "fulfilled" && latest.value.revision > store.saved.revision && untouched()) {
    store.saved = latest.value;
    store.revisions = null;
    forgetPlan();
    await refreshDeploy();
    render();
  }
}

// The public address is looked up right after a save; show it once it's in.
function soonFollowServer() {
  if (!behindRouter(store.saved.config.network) || !store.saved.config.network.publicAddressAuto) return;
  for (const delay of [2500, 8000]) setTimeout(() => followServer().then(showRouter).catch(() => {}), delay);
}

// Whether the page holds nothing typed that a redraw would lose.
function untouched() {
  const form = view.querySelector("form[data-form]");
  if (!form) return true;
  if (form.dataset.form !== "ingress") return false;
  return JSON.stringify(ingressDraft(form).config.network) === JSON.stringify(store.saved.config.network);
}

// Redraw the router panel and the ingress hints in place, keeping the form as typed.
function showRouter() {
  const panel = view.querySelector(".router-panel");
  if (panel) panel.outerHTML = routerPanel();
  const form = view.querySelector("form[data-form]");
  if (form) syncRouterFields(form);
}

async function refreshRouter() {
  if (!behindRouter(store.saved.config.network)) {
    store.router = null;
    return;
  }
  store.router = await getJSON("/api/router");
}

async function refreshContext() {
  await Promise.allSettled([refreshWarnings(), refreshDns(), refreshRouter()]);
  // Re-rendering a form would discard typing and focus; forms validate themselves.
  if (safeToRender()) render();
}

// Agent status, and the plan for the latest revision when asked.
async function refreshDeploy({ plan = false } = {}) {
  if (plan) loadingPlan = true;
  try {
    const previous = store.deploy;
    store.deploy = await getJSON(`/api/deploy${plan ? "?plan=1" : ""}`);
    // Keep showing the last plan while a status-only refresh is for the same revision.
    if (!plan && previous?.plan && previous.revision === store.deploy.revision && !store.deploy.pending) {
      store.deploy.plan = previous.plan;
    }
  } catch {
    store.deploy ??= null;
  } finally {
    if (plan) loadingPlan = false;
  }
  syncPending();
}

function forgetPlan() {
  if (!store.deploy) return;
  store.deploy.plan = null;
  delete store.deploy.planError;
}

function agentReady() {
  return Boolean(store.deploy?.agent?.available);
}

// What the sign-in provider's return means, from ?oidc=<code>: shown once, then taken out of the address.
function providerMessage() {
  const params = new URLSearchParams(location.search);
  const code = params.get("oidc");
  if (!code) return null;
  params.delete("oidc");
  history.replaceState(null, "", `${location.pathname}${params.size ? `?${params}` : ""}${location.hash}`);
  return PROVIDER_MESSAGES[code] || PROVIDER_MESSAGES.failed;
}

async function load() {
  view.setAttribute("aria-busy", "true");
  const fromProvider = providerMessage();
  try {
    if (location.hash.startsWith("#invite=")) {
      await showInvite(decodeURIComponent(location.hash.slice("#invite=".length)));
      return;
    }
    store.session = await getJSON("/api/session");
    store.users = null;
    store.tokens = null;
    store.oidc = null;
    if (!store.session.signedIn) {
      showSignIn(store.session.stage);
      if (fromProvider) setNotice(...fromProvider);
      return;
    }
    document.body.classList.remove("signed-out");
    const [saved, host] = await Promise.allSettled([getJSON("/api/config"), getJSON("/api/host"), refreshDeploy()]);
    if (saved.status === "rejected") throw saved.reason;
    store.saved = saved.value;
    store.host = host.status === "fulfilled" ? host.value : null;
    setNotice();
    render();
    if (fromProvider) setNotice(...fromProvider);
    refreshContext();
    refreshStatus();
    refreshCapabilities();
  } catch (error) {
    view.innerHTML = '<button class="button" type="button" data-action="reload">Retry connection</button>';
    showError(error);
  } finally {
    view.removeAttribute("aria-busy");
  }
}

async function loadRevisions() {
  loadingRevisions = true;
  try {
    store.revisions = (await getJSON("/api/revisions")).revisions;
  } catch (error) {
    store.revisions = [];
    showError(error);
  } finally {
    loadingRevisions = false;
  }
  if (currentPage() === "deploy") render();
}

// ---------- saving

function applySaved(saved, message) {
  store.saved = saved;
  store.revisions = null;
  forgetPlan();
  render();
  setNoticeHTML(`${esc(message)} <span class="notice-meta">Revision ${saved.revision} · ${agentReady()
    ? '<a href="#deploy">review and apply it</a> when you\'re ready.'
    : '<a href="#deploy">export the bundle</a> to apply it on the host.'}</span>`);
  refreshContext();
  refreshStatus();
  refreshDeploy({ plan: currentPage() === "deploy" }).then(() => { if (safeToRender()) render(); });
}

async function save(config, message = "Saved.") {
  const saved = await sendJSON("/api/config", "PUT", { revision: store.saved.revision, config });
  applySaved(saved, message);
}

// A 409 from a config save means someone else saved first; from the agent, it's just a refusal.
function failure(box, error, reload = true) {
  const review = box === dialogError && error.answer?.review && active?.context?.review;
  box.innerHTML = `<p>${esc(error.message)}${reference(error)}</p>${reload && error.status === 409 && !review
    ? '<button class="button" type="button" data-action="reload">Reload latest</button>' : ""}`;
  box.hidden = false;
  if (review) runReview();  // The change was refused as reviewed: show what it would do now.
  // The server named the field that's wrong: point at it.
  const input = box === dialogError && error.field && dialogFields.querySelector(`[name="${CSS.escape(error.field)}"]`);
  if (input) {
    input.setAttribute("aria-invalid", "true");
    input.dataset.serverInvalid = "";
    input.focus();
  }
}

// Whether an input is in use: fields for other network types are hidden and ignored.
function applies(input) {
  if (input.closest("[hidden]")) return false;
  const only = input.closest("[data-only]");
  const form = input.closest("form[data-type]");
  return !only || !form || only.dataset.only.split(" ").includes(form.dataset.type);
}

function requiredMissing(root) {
  return [...root.querySelectorAll("[data-required]")].some(input => applies(input) && !input.value.trim());
}

// Save a draft, showing any problems next to the inputs that caused them.
async function submitDraft(root, draft, message) {
  if (requiredMissing(root)) {
    showProblems(root, {}, { ...draft, touched: null });
    return false;
  }
  try {
    await save(draft.config, message);
    return true;
  } catch (error) {
    if (error.errors?.length) showProblems(root, { errors: error.errors }, { ...draft, touched: null });
    else failure(draft.box, error);
    return false;
  }
}

// ---------- problems shown beside fields

function slot(root, name) {
  return root.querySelector(`[data-field="${CSS.escape(name)}"]`);
}

function setFieldMessage(target, messages, tone) {
  const message = target.querySelector(".field-msg");
  message.textContent = [...new Set(messages)].join(" ");
  message.className = `field-msg ${tone}`;
  message.hidden = false;
  if (tone === "error") {
    target.querySelector("input, select")?.setAttribute("aria-invalid", "true");
    const details = target.closest("details");
    if (details) details.open = true;
  }
}

// Show errors and warnings for one draft. With `touched`, errors only appear on
// inputs the person has already used, so a fresh form isn't covered in red.
function showProblems(root, { errors = [], warnings = [] }, { section, ids = [], singles = null, touched = null, box, config }) {
  for (const message of root.querySelectorAll(".field-msg")) message.hidden = true;
  for (const input of root.querySelectorAll("[aria-invalid]")) input.removeAttribute("aria-invalid");
  const fieldErrors = new Map();
  const fieldWarnings = new Map();
  let general = [];
  const add = (map, name, message) => map.set(name, [...(map.get(name) || []), message]);
  // The input a problem belongs to, if this form has it. Sections without ids
  // (ingress, remote access) match by field alone. The network form can also
  // hold new addresses for VMs, as guest-ip-<id>.
  const shared = singles || (["network", "access"].includes(section) ? [section] : []);
  const inputFor = problem => {
    if (((problem.section === section && ids.includes(problem.id)) || shared.includes(problem.section))
        && problem.field && slot(root, problem.field)) return problem.field;
    const readdress = `guest-ip-${problem.id}`;
    if (section === "networks" && problem.section === "guests" && problem.field === "ip" && slot(root, readdress)) {
      return readdress;
    }
    return null;
  };

  for (const input of root.querySelectorAll("[data-required]")) {
    if (applies(input) && !input.value.trim()) add(fieldErrors, input.name, "Required.");
  }
  for (const problem of errors) {
    const name = inputFor(problem);
    if (!name) general.push(problem);
    else if (!fieldErrors.get(name)?.includes("Required.")) add(fieldErrors, name, problem.message);
  }
  for (const problem of warnings) {
    const name = inputFor(problem);
    if (name) add(fieldWarnings, name, problem.message);
  }
  // A duplicate is reported on both records; the copy beside the field is enough.
  const besideFields = new Set([...fieldErrors.values()].flat());
  general = general.filter(problem => !besideFields.has(problem.message));

  const shown = name => !touched || touched.has(name);
  for (const [name, messages] of fieldErrors) if (shown(name)) setFieldMessage(slot(root, name), messages, "error");
  for (const [name, messages] of fieldWarnings) {
    if (!(fieldErrors.has(name) && shown(name))) setFieldMessage(slot(root, name), messages, "warning");
  }
  box.hidden = !general.length;
  box.innerHTML = general.map(problem => {
    const label = problemLabel(problem, config);
    return `<p>${label ? `<strong>${esc(label)}:</strong> ` : ""}${esc(problem.message)}</p>`;
  }).join("");
}

function liveValidator(root, build) {
  let sequence = 0;
  let timer = null;
  const touched = new Set();
  async function run() {
    const ticket = ++sequence;
    const draft = build();
    try {
      const result = await sendJSON("/api/validate", "POST", { config: draft.config });
      if (ticket === sequence && root.isConnected) showProblems(root, result, { ...draft, touched });
    } catch {
      // Live hints are a convenience; saving reports any problem as well.
    }
  }
  return {
    run,
    schedule(name) {
      if (name) touched.add(name);
      sequence += 1;  // Any answer still in flight describes an older draft.
      clearTimeout(timer);
      timer = setTimeout(run, 300);
    },
    cancel() {
      sequence += 1;
      clearTimeout(timer);
    },
  };
}

// ---------- rendering

// The page, and what follows it after a slash: #network/<id> edits one network.
function currentPage() {
  const requested = location.hash.slice(1).split("/")[0];
  return Object.hasOwn(pages, requested) ? requested : "overview";
}

function pageArgument() {
  return location.hash.slice(1).split("/").slice(1).join("/");
}

// The Network settings page, or one network's page when the hash names it.
function networkView() {
  const id = pageArgument();
  if (!id) return networkPage();
  if (id === "new") {
    newNetwork ??= suggestNetwork(store.saved.config);
    return networkEditPage(newNetwork, true);
  }
  const network = networkById(id);
  return network ? networkEditPage(network, false) : networkPage();
}

function render() {
  const page = currentPage();
  const setup = store.saved.revision === 0 && page === "overview";
  const editing = page === "network" && pageArgument();
  const network = editing && networkById(pageArgument());
  // #guests/<uuid> is a VM's page, and #guests/<uuid>/console[/text] its console.
  const [machine, sub, mode] = page === "guests" ? pageArgument().split("/") : [];
  const onConsole = Boolean(machine) && machine !== NEW_VM && sub === CONSOLE;
  // #containers/<id>/shell is a shell in a container.
  const [containerId, containerSub] = page === "containers" ? pageArgument().split("/") : [];
  const onShell = Boolean(containerId) && containerSub === "shell";
  $("#breadcrumb").textContent = setup ? "Get started"
    : editing ? `${pages[page]} / ${network ? network.name : "New network"}`
      : machine === NEW_VM ? `${pages[page]} / New VM`
        : machine ? `${pages[page]} / ${vmByUuid(machine)?.name || "VM"}${onConsole ? " / Console" : VM_TABS[sub] ? ` / ${VM_TABS[sub]}` : ""}`
          : onShell ? `${pages[page]} / ${containerById(containerId)?.name || "Container"} / Shell`
            : containerId === "stack" && containerSub ? `${pages[page]} / Stacks / ${containerSub}`
            : containerId ? `${pages[page]} / ${containerById(containerId)?.name || store.containerDetail?.container?.name || "Container"}`
            : page === "firewall" && pageArgument() === "vms" ? `${pages[page]} / VM traffic`
            : page === "firewall" && pageArgument() === "all" ? `${pages[page]} / Everything`
              : page === "host" && pageArgument() && HOST_TABS[pageArgument()] ? `${pages[page]} / ${HOST_TABS[pageArgument()]}` : pages[page];
  $("#view-only").hidden = !store.session?.viewOnly;
  const roleNote = ROLE_NOTES[store.session?.role];
  $("#role-note").hidden = !roleNote;
  $("#role-note").textContent = roleNote || "";
  // The audit log and deployments are for admins: they hold who did what, and the files applying writes.
  for (const link of document.querySelectorAll('[data-page="audit"], [data-page="deploy"]')) {
    link.hidden = store.session?.can ? !store.session.can.admin : false;
  }
  renderRevisionChip();
  document.querySelectorAll("[data-page]").forEach(link => {
    if (link.dataset.page === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  pageValidator?.cancel();
  pageValidator = null;
  typeMemory = {};
  const renderers = {
    overview: setup ? setupPage : overview,
    guests: () => (machine === NEW_VM ? newVmPage(network => suggestedIp(network, null))
      : onConsole ? consoleView(machine, mode) : machine ? vmPage(machine, sub || "") : guestsPage()), forwards: forwardsPage, routes: routesPage, dns: dnsPage, network: networkView,
    access: accessPage, deploy: deployPage, storage: storagePage, firewall: () => firewallPage(pageArgument()),
    host: () => hostPage(pageArgument()),
    tasks: tasksPage,
    audit: auditPage,
    alerts: alertsPage,
    schedules: schedulesPage,
    backups: () => backupsPage(pageArgument()),
    containers: () => containersPage(pageArgument()),
  };
  // A console stays connected while its page redraws, so only its heading is redrawn.
  const consoleVm = onConsole && vmByUuid(machine);
  const shellContainer = onShell && containerById(containerId);
  const wanted = onConsole ? consoleKey(machine, mode) : onShell ? shellKey(containerId) : null;
  const live = onConsole ? consoleLive(consoleVm) : onShell && shellContainer?.state === "running";
  const keep = Boolean(wanted) && activeConsole?.key === wanted && live && activeConsole.element.isConnected;
  if (activeConsole && !keep) {
    activeConsole.stop();
    activeConsole = null;
  }
  // A search box keeps its focus and cursor through redraws, so typing in it isn't cut off.
  const typing = view.contains(document.activeElement) && document.activeElement.matches("[data-keep-focus]")
    ? { id: document.activeElement.id, start: document.activeElement.selectionStart, end: document.activeElement.selectionEnd } : null;
  if (keep) {
    view.querySelector(".console-heading").outerHTML = onShell ? shellHeading(shellContainer) : consoleHeading(consoleVm, mode);
  } else view.innerHTML = renderers[page]();
  if (typing) {
    const again = document.getElementById(typing.id);
    again?.focus();
    again?.setSelectionRange?.(typing.start, typing.end);
  }
  const panel = !keep && view.querySelector("[data-console]");
  if (panel) activeConsole = new ConsoleSession(panel, onShell ? shellTarget(shellContainer) : consoleVm, mode);
  // Bar widths come from script: the page's security policy refuses inline styles.
  for (const element of view.querySelectorAll("[data-width]")) element.style.width = `${element.dataset.width}%`;
  if (page === "host" && pageArgument() === "hardware" && !store.hardware) refreshHardware();
  if (page === "host" && pageArgument() === "hardware" && !store.diskHealth) refreshDiskHealth();
  if (page === "host" && pageArgument() === "network" && !store.topology) refreshTopology();
  if (page === "host" && !pageArgument() && !store.system) refreshSystem();
  if (page === "host" && !pageArgument() && !store.ownCopies) refreshOwnCopies();
  if (page === "host" && pageArgument() === "usage" && !usageTimer && !store.usageLoading) refreshUsage();
  if (page === "access" && store.session?.can?.users && !store.users && !loadingUsers) refreshUsers();
  if (page === "access" && store.session?.can?.users && !store.tokens && !loadingTokens) refreshTokens();
  if (page === "access" && store.session?.can?.users && !store.oidc && !loadingOidc) refreshOidc();
  if (page === "host" && pageArgument() === "usage" && !store.metricsToken && store.session?.can?.admin !== false) {
    getJSON("/api/metrics/token").then(state => {
      store.metricsToken = state;
      if (onUsage() && !dialog.open && safeToRender()) render();
    }).catch(() => {});
  }
  const storageShown = page === "storage" || machine === NEW_VM;
  if (storageShown && !store.storage && !storageTimer && !loadingStorage) refreshStorage();
  else if (storageShown && !storageTimer) scheduleStorage();
  renderedVms = vmShape();
  if (page === "guests" && machine && machine !== NEW_VM && !onConsole && !store.snapshots[machine]) loadSnapshots(machine);
  if (page === "guests" && machine && machine !== NEW_VM && !onConsole && !sub
    && ["running", "paused", "shutting-down"].includes(vmByUuid(machine)?.state)
    && Date.now() - (store.guestInfo[machine]?.readAt || 0) > 30_000) loadGuest(machine);
  if (containerId && containerId !== "stack" && !containerSub && store.docker?.available && store.containerDetail?.id !== containerId) {
    loadContainerDetail(containerId);
  }
  if (containerId === "stack" && containerSub && store.docker?.available && store.stackDetail?.name !== containerSub) {
    loadStackDetail(containerSub);
  }
  if (page === "backups" || (page === "guests" && machine && machine !== NEW_VM)) {
    if (!store.backups && !loadingBackups) refreshBackups();
    else if (page === "backups" && !backupsTimer) scheduleBackups();
  }
  if (page === "backups" && !store.vms && !loadingVms) refreshVms();
  if (page === "containers" && !dockerTimer && !loadingDocker) refreshDocker();
  if (page === "tasks" && !tasksTimer && !loadingTasks) refreshTasks();
  if (page === "audit" && !store.audit && !loadingAudit) refreshAudit();
  if (page === "alerts" && !store.alerts && !loadingAlerts) refreshAlerts();
  if (page === "host" && pageArgument() === "interfaces" && !store.hostNetwork && !loadingHostNet) refreshHostNetwork();
  if (page === "schedules") {
    if (!store.schedules && !loadingSchedules) refreshSchedules();
    if (!store.vms && !loadingVms) refreshVms();
    if (!store.docker && !loadingDocker) refreshDocker();
  }
  if (page === "alerts" && !store.backups && !loadingBackups) refreshBackups();
  showAlertCount();
  if (page === "host" && !store.health && !loadingHealth) refreshHealth();
  if (page === "backups" && pageArgument() && store.backupList?.destination !== pageArgument() && !loadingList) {
    listBackups(pageArgument());
  }
  if (page === "guests" && !store.startOrder && !loadingStartOrder) refreshStartOrder();
  if (page === "guests") {
    showUsage();
    if (!vmTimer && !loadingVms) refreshVms();
  }
  renderSidebarFoot();
  const form = view.querySelector("form[data-form]");
  const drafts = { network: networkDraft, ingress: ingressDraft, access: accessDraft };
  if (form && drafts[form.dataset.form]) {
    pageValidator = liveValidator(form, () => drafts[form.dataset.form](form));
    syncRouterFields(form);
    pageValidator.run();
  }
  if (COUNTED.includes(page) && !loadingFirewall && (!firewallTimer
    || (page === "firewall" && pageArgument() === "all" && Date.now() - inventoryTried > 30_000))) refreshFirewall();
  if (page === "deploy" && store.revisions === null && !loadingRevisions) loadRevisions();
  if (page === "deploy" && agentReady() && store.saved.revision && !store.deploy.plan && !store.deploy.planError
      && !store.deploy.pending && !loadingPlan) {
    refreshDeploy({ plan: true }).then(() => { if (currentPage() === "deploy") render(); });
  }
}

function consoleView(uuid, mode) {
  const back = '<a class="back-link" href="#guests"><span aria-hidden="true">←</span> Virtual machines</a>';
  if (!store.vms) return `${back}<p>Loading the VM…</p>`;
  const vm = vmByUuid(uuid);
  if (!vm) return `${back}${heading("VM not found", "It may have been deleted or renamed outside KVM Edge.")}`;
  return consolePage(vm, mode);
}

function renderRevisionChip() {
  const chip = $("#revision");
  const { revision } = store.saved;
  chip.className = "revision";
  if (!revision) {
    chip.textContent = "Not saved yet";
    return;
  }
  if (!agentReady()) {
    chip.textContent = `Revision ${revision}`;
    return;
  }
  const { applied, pending } = store.deploy;
  let state = "Not applied";
  let tone = "warning";
  if (pending) [state, tone] = ["Waiting for you to keep it", "warning"];
  else if (applied?.revision === revision && drift()) [state, tone] = ["Changed outside KVM Edge", "warning"];
  else if (applied?.revision === revision) [state, tone] = ["Applied", "good"];
  chip.textContent = `Revision ${revision} · ${state}`;
  chip.classList.add(tone);
}

// ---------- confirm-or-roll-back banner

function syncPending() {
  const pending = store.deploy?.pending;
  const banner = $("#pending");
  clearInterval(countdown);
  countdown = null;
  if (!pending) {
    banner.hidden = true;
    banner.innerHTML = "";
    return;
  }
  store.pendingDeadline = Date.now() + pending.secondsLeft * 1000;
  banner.innerHTML = `<div><strong>Revision ${pending.revision} is live on the host.</strong>
      Check that your VMs and websites still work, then keep the changes.
      Otherwise they roll back in <span class="countdown"></span>.</div>
    <div class="pending-actions">
      <button class="button" type="button" data-action="rollback">Roll back now</button>
      <button class="button primary" type="button" data-action="confirm" data-revision="${pending.revision}">Keep changes</button>
    </div>`;
  banner.hidden = false;
  tick();
  countdown = setInterval(tick, 1000);
}

function tick() {
  const left = Math.max(0, Math.round((store.pendingDeadline - Date.now()) / 1000));
  const label = $("#pending .countdown");
  if (label) label.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  if (left === 0) {
    clearInterval(countdown);
    countdown = null;
    // Give the agent a moment to finish its rollback, then show the outcome.
    setTimeout(async () => {
      await refreshDeploy({ plan: currentPage() === "deploy" });
      const result = store.deploy?.lastResult;
      if (result?.kind === "rolled-back") reportOutcome(result.message, true);
      if (safeToRender()) render();
    }, 1500);
  }
}

// The Deployments page shows the last outcome itself; elsewhere a notice reports it.
function reportOutcome(message, error = false) {
  if (currentPage() === "deploy") setNotice();
  else setNotice(message, error);
}

async function agentAction(path, body, success) {
  try {
    const status = await sendJSON(path, "POST", body);
    store.deploy = { ...store.deploy, ...status, plan: null };
    success(status);
  } catch (error) {
    showError(error);
  }
  await refreshDeploy({ plan: currentPage() === "deploy" });
  if (safeToRender()) render();
  refreshStatus(true);
}

async function apply() {
  const revision = store.saved.revision;
  store.applying = true;
  render();
  let applied = false;
  await agentAction("/api/apply", { revision }, status => {
    applied = true;
    // While a change is pending, the banner at the top says what to do next.
    setNotice(status.pending ? "" : status.lastResult?.message || `Revision ${revision} is applied.`);
  });
  store.applying = false;
  if (safeToRender()) render();
  // A new VM waiting for its address starts now that the network hands it out.
  const waiting = store.startAfterApply;
  store.startAfterApply = null;
  const vm = waiting && vmByUuid(waiting);
  if (applied && vm?.state === "shut-off") runPower(vm, "start").catch(error => showError(error));
}

function applyDialog() {
  const steps = store.deploy?.plan?.steps || [];
  const disruptive = steps.filter(step => step.disruptive);
  // Through remote access, a change to remote access cuts this page off before it can be kept.
  const leaving = store.session?.remote && store.session.accessUrl !== location.origin;
  if (!disruptive.length && !leaving) {
    apply();
    return;
  }
  const seconds = store.deploy?.confirmSeconds || 60;
  const elsewhere = store.session?.accessUrl
    ? `open <code>${esc(store.session.accessUrl)}</code>, sign in, and keep it there, or use the SSH tunnel`
    : "keep it through the SSH tunnel";
  openDialog({
    title: `Apply revision ${store.saved.revision}?`,
    body: `<div class="wide">
      ${leaving ? `<div class="callout warn"><strong>This page will lose its connection.</strong> You're using remote access at
        <code>${esc(location.origin)}</code>, and this revision ${store.session.accessUrl ? "moves" : "turns off"} remote access.
        To keep the change, ${elsewhere} within ${seconds} seconds. Otherwise it rolls back by itself.</div>` : ""}
      ${disruptive.length ? `<p>Some of these changes briefly interrupt running VMs:</p>
      <ul class="linked">${disruptive.map(step => `<li>${esc(step.summary)}${step.affects.length
        ? ` <em>(${esc(step.affects.join(", "))})</em>` : ""}</li>`).join("")}</ul>` : ""}
      <p>If anything stops working, choose <strong>Roll back now</strong>, or wait and it rolls back automatically.</p></div>`,
    submitLabel: "Apply",
    submit: async () => {
      dialog.close();
      apply();
      return false;
    },
  });
}

// ---------- form helpers

function value(root, name) {
  return root.querySelector(`[name="${CSS.escape(name)}"]`)?.value.trim() ?? "";
}

function checked(root, name) {
  return Boolean(root.querySelector(`[name="${CSS.escape(name)}"]`)?.checked);
}

function number(root, name) {
  const text = value(root, name);
  return text === "" ? null : Number(text);
}

// Replace the records with ids in `replacing` by `entries`, keeping their place in the list.
// A textarea's non-empty lines.
function lines(root, name) {
  return (root.querySelector(`[name="${name}"]`)?.value || "").split("\n").map(line => line.trim()).filter(Boolean);
}

function withEntries(section, entries, replacing = []) {
  const config = structuredClone(store.saved.config);
  const position = config[section].findIndex(entry => replacing.includes(entry.id));
  const kept = config[section].filter(entry => !replacing.includes(entry.id));
  kept.splice(position < 0 ? kept.length : position, 0, ...entries);
  config[section] = kept;
  return config;
}

const NETWORK_KEYS = ["name", "type", "inbound", "bridge", "subnet", "gateway", "domain", "subnet6"];
const INGRESS_KEYS = ["wanInterface", "ingressAddress", "publicAddress", "publicAddress6"];
const INGRESS_SWITCHES = ["publicAddressAuto", "upnp"];

// The ingress settings in a form, on top of the saved ones.
function formIngress(form) {
  const ingress = { ...store.saved.config.network };
  for (const key of INGRESS_KEYS) {
    if (form.querySelector(`[name="${CSS.escape(key)}"]`)) ingress[key] = value(form, key);
  }
  for (const key of INGRESS_SWITCHES) {
    if (form.querySelector(`[name="${CSS.escape(key)}"]`)) ingress[key] = checked(form, key);
  }
  return ingress;
}

// Behind a router the public address is looked up, so its field follows the switch.
function syncRouterFields(form) {
  const address = form.querySelector('[name="ingressAddress"]');
  const input = form.querySelector('[name="publicAddress"]');
  if (!address || !input) return;
  const behind = behindRouter({ ingressAddress: address.value.trim() });
  form.querySelectorAll("[data-router]").forEach(item => { item.hidden = !behind; });
  const auto = behind && checked(form, "publicAddressAuto");
  input.readOnly = auto;
  const found = store.router?.public?.address;
  if (auto && found) input.value = found;
  const hint = form.querySelector('[data-field="publicAddress"] .hint');
  if (hint) hint.innerHTML = publicHint(behind, auto);
}

// The network a network form edits, as saved (or the defaults for a new one).
function formNetwork(form) {
  return networkById(form.dataset.network) || (newNetwork?.id === form.dataset.network ? newNetwork : null)
    || store.saved.config.networks[0];
}

// A network form: one network's settings, plus the ingress on the setup page,
// plus new addresses for its VMs when they no longer fit.
function networkDraft(form) {
  const saved = store.saved.config;
  const base = formNetwork(form);
  const network = { ...base };
  for (const key of NETWORK_KEYS) {
    if (form.querySelector(`[name="${CSS.escape(key)}"]`)) network[key] = value(form, key);
  }
  network.type = form.querySelector('[name="type"]:checked')?.value || "nat";
  network.inbound = form.querySelector('[name="inbound"]:checked')?.value || "open";
  // A new network's suggested domain follows its name: backend.internal for backend.
  if (form.dataset.new !== undefined && base.domain === `${base.name}.internal` && toHostname(network.name)) {
    network.domain = `${toHostname(network.name)}.internal`;
  }
  const ingress = formIngress(form);
  const exists = saved.networks.some(item => item.id === network.id);
  const networks = exists ? saved.networks.map(item => item.id === network.id ? network : item) : [...saved.networks, network];
  if (!["nat", "routed"].includes(network.type)) network.subnet6 = "";
  network.subnet6 = (network.subnet6 || "").trim().toLowerCase();
  let guests = saved.guests.map(guest => {
    const input = form.querySelector(`[name="guest-ip-${guest.id}"]`);
    return input ? { ...guest, ip: input.value.trim() } : guest;
  });
  guests = withIp6(guests, network);
  const config = { ...saved, network: ingress, networks, guests };
  return { config, section: "networks", ids: [network.id], singles: ["network"], box: form.querySelector(".form-error"), network };
}

// VMs' IPv6 addresses follow their network's subnet: suggested when it gets one, moved
// to a new one keeping their last 64 bits, and dropped when it goes.
function withIp6(guests, network) {
  const taken = guests.map(guest => guest.ip6);
  return guests.map(guest => {
    if (guest.networkId !== network.id) return guest;
    if (!network.subnet6) return { ...guest, ip6: "" };
    if (guest.ip6 && inSubnet6(guest.ip6, network.subnet6)) return guest;
    const ip6 = guest.ip6 ? moveIp6(guest.ip6, network.subnet6) : suggestIp6(network.subnet6, guest.ip, taken);
    taken.push(ip6);
    return { ...guest, ip6 };
  });
}

// A new VM's IPv6 address on a network, if it has a subnet.
function suggestedIp6(network, ip, exceptId) {
  if (!network?.subnet6) return "";
  return suggestIp6(network.subnet6, ip, store.saved.config.guests.filter(guest => guest.id !== exceptId).map(guest => guest.ip6));
}

function ingressDraft(form) {
  const ingress = formIngress(form);
  return { config: { ...store.saved.config, network: ingress }, section: "network", ids: [], box: form.querySelector(".form-error") };
}

function accessDraft(form) {
  const access = {
    mode: form.querySelector('[name="mode"]:checked')?.value || "off",
    hostname: value(form, "hostname").toLowerCase(),
    address: value(form, "address"),
    port: number(form, "port"),
    allowFrom: value(form, "allowFrom").split(/[\s,]+/).filter(Boolean),
    cloudflareProxy: checked(form, "cloudflareProxy"),
    idleMinutes: number(form, "idleMinutes"), maxHours: number(form, "maxHours"), viewOnly: checked(form, "viewOnly"),
  };
  return { config: { ...store.saved.config, access }, section: "access", ids: [], box: form.querySelector(".form-error") };
}

// Settings for another network that don't clash with the ones already there,
// preferring values the host has free.
function suggestNetwork(config) {
  const candidates = store.host?.suggestion?.candidates || {};
  const names = new Set(config.networks.map(network => network.name));
  const bridges = new Set(config.networks.map(network => network.bridge));
  const free = subnet => !config.networks.some(network => overlaps(subnet, network.subnet));
  const counted = (make, from = 2) => Array.from({ length: 98 }, (_, index) => make(index + from));
  const name = [...(candidates.names || []), ...counted(n => `kvm-edge-${n}`)].find(item => !names.has(item)) || "";
  const bridge = [...(candidates.bridges || []), ...counted(n => `virbr-kvm${n}`, 1)].find(item => !bridges.has(item)) || "";
  const subnet = [...(candidates.subnets || []), ...counted(n => `192.168.${119 + n}.0/24`, 1)].find(free) || "";
  const domains = new Set(config.networks.map(network => network.domain));
  return {
    id: newId(), name, type: "nat", inbound: "open", bridge, subnet, gateway: firstHost(subnet),
    domain: domains.has("internal") ? `${name}.internal` : "internal", subnet6: "", websiteNames: false,
  };
}

// Keep the gateway on the subnet's first host while the subnet is being edited.
function followGateway(form, subnetInput) {
  const gateway = form.querySelector('[name="gateway"]');
  const previous = subnetInput.dataset.previous ?? subnetInput.defaultValue;
  if (gateway && (!gateway.value.trim() || gateway.value.trim() === firstHost(previous))) {
    const next = firstHost(subnetInput.value);
    if (next) gateway.value = next;
  }
  subnetInput.dataset.previous = subnetInput.value;
}

// ---------- network type

function addressing(type) {
  return type === "bridged" ? "lan" : "private";
}

// What to fill in the first time someone switches to a kind of addressing.
function addressingDefaults(form, kind) {
  const saved = formNetwork(form);
  const config = store.saved.config;
  if (addressing(saved.type) === kind && (store.saved.revision || form.dataset.new !== undefined)) {
    return { bridge: saved.bridge, subnet: saved.subnet, gateway: saved.gateway };
  }
  if (kind === "lan") {
    const used = new Set(config.networks.filter(network => network.id !== saved.id).map(network => network.bridge));
    const bridge = (store.host?.bridges || []).find(item => !used.has(item.name));
    return { bridge: bridge?.name || "", subnet: bridge?.subnet || "" };
  }
  if (!store.saved.revision) {
    const suggestion = store.host?.suggestion || {};
    return {
      bridge: suggestion.bridge || "virbr-kvm",
      subnet: suggestion.subnet || "192.168.120.0/24",
      gateway: suggestion.gateway || "192.168.120.1",
    };
  }
  const others = { ...config, networks: config.networks.filter(network => network.id !== saved.id) };
  const fresh = suggestNetwork(others);
  return { bridge: fresh.bridge, subnet: fresh.subnet, gateway: fresh.gateway };
}

// Show the fields and wording for a type, without touching values.
function showType(form, type) {
  form.dataset.type = type;
  const radio = form.querySelector(`[name="type"][value="${CSS.escape(type)}"]`);
  if (radio) radio.checked = true;
  const bridge = form.querySelector('[name="bridge"]');
  if (type === "bridged") bridge.setAttribute("list", "bridges");
  else bridge.removeAttribute("list");
  form.querySelector('[name="subnet"]').placeholder = type === "bridged" ? "192.168.1.0/24" : "192.168.120.0/24";
}

// NAT and isolated share private addressing; bridged uses the LAN's. Switching
// between them swaps in what was typed for the other kind, so nothing is lost.
function switchType(form, type) {
  const before = addressing(form.dataset.type);
  const after = addressing(type);
  showType(form, type);
  if (before !== after) {
    const names = ["bridge", "subnet", "gateway"];
    const input = name => form.querySelector(`[name="${name}"]`);
    typeMemory[before] = Object.fromEntries(names.map(name => [name, input(name).value]));
    const next = typeMemory[after] || addressingDefaults(form, after);
    for (const name of names) {
      if (next[name] !== undefined) {
        input(name).value = next[name];
        input(name).dataset.previous = next[name];
      }
    }
    if (after === "lan") form.querySelector("details")?.setAttribute("open", "");
  }
  // Which subnets and bridges are allowed depends on the type, so check them again.
  for (const name of ["bridge", "subnet", "gateway"]) pageValidator?.schedule(name);
  // A routed subnet is often a block from a provider, so show where to enter it.
  if (type === "routed") form.querySelector("details")?.setAttribute("open", "");
  refreshSummary(form);
  updateReaddress(form);
  pageValidator?.schedule("type");
}

// A VM's address on a new subnet: the same host number if it fits, else the next free one.
function movedAddress(ip, from, to, gateway, taken) {
  const old = parseCidr(from);
  const next = parseCidr(to);
  const value = ipToInt(ip);
  if (!next || next.size < 4) return "";
  if (old && value !== null) {
    const candidate = next.network + ((value - old.network) % next.size);
    const text = intToIp(candidate);
    if (candidate > next.network && candidate < next.broadcast && text !== gateway && !taken.includes(text)) return text;
  }
  return nextFreeIp(to, gateway, taken);
}

// When the subnet or type changes, VMs whose addresses no longer fit need new
// ones. Asking here lets both change in one save.
function updateReaddress(form) {
  const panel = form.querySelector("#readdress");
  if (!panel) return;
  const subnetText = value(form, "subnet");
  const subnet = parseCidr(subnetText);
  if (!subnet || !subnetText.includes("/")) return;  // Wait until the subnet makes sense.
  const bridged = form.dataset.type === "bridged";
  const gateway = bridged ? "" : value(form, "gateway");
  const network = formNetwork(form);
  const members = store.saved.config.guests.filter(guest => guest.networkId === network.id);
  const inside = ip => {
    const number = ipToInt(ip);
    return number !== null && number > subnet.network && number < subnet.broadcast && ip !== gateway;
  };
  const typed = Object.fromEntries([...panel.querySelectorAll("input")].map(input => [input.name, input.value]));
  const moving = members.filter(guest => !inside(guest.ip));
  const taken = members.filter(guest => inside(guest.ip)).map(guest => guest.ip);
  const grid = panel.querySelector(".form-grid");
  grid.innerHTML = moving.map(guest => {
    const name = `guest-ip-${guest.id}`;
    // On a LAN, other devices use addresses KVM Edge can't see, so don't guess.
    const suggestion = typed[name] ?? (bridged ? "" : movedAddress(guest.ip, network.subnet, subnetText, gateway, taken));
    if (suggestion) taken.push(suggestion);
    return field({ scope: "net", name, label: `VM ${esc(guest.name)}`, value: suggestion,
      placeholder: bridged ? "192.168.1.50" : "", hint: `Currently <code>${esc(guest.ip)}</code>.` });
  }).join("");
  panel.querySelector(".section-note").textContent = bridged
    ? "These VMs need addresses on your LAN. Reserve each one in your router for the VM's MAC address, or set it statically in the VM."
    : "These VMs' addresses are outside the new subnet. The suggestions keep the same host number where possible.";
  panel.hidden = !moving.length;
}

// On a bridged network, picking a detected bridge fills in its subnet.
function followBridge(form, bridgeInput) {
  if (form.dataset.type !== "bridged") return;
  const bridges = store.host?.bridges || [];
  const match = bridges.find(item => item.name === bridgeInput.value.trim());
  const subnet = form.querySelector('[name="subnet"]');
  const known = !subnet.value.trim() || bridges.some(item => item.subnet === subnet.value.trim());
  if (match?.subnet && known) {
    subnet.value = match.subnet;
    pageValidator?.schedule("subnet");
  }
}

// The setup page's collapsed summary of the network's name, bridge, and subnet,
// and the upstream route a routed network needs.
function refreshSummary(form) {
  const codes = form.querySelectorAll("details summary code");
  ["name", "bridge", "subnet"].forEach((name, index) => {
    if (codes[index]) codes[index].textContent = value(form, name);
  });
  const route = form.querySelector(".route-hint");
  if (route) {
    route.querySelector('[data-route="subnet"]').textContent = value(form, "subnet") || "the guest subnet";
    // The setup page has the ingress fields; elsewhere they're saved already.
    const typed = name => form.querySelector(`[name="${name}"]`) ? value(form, name) : store.saved.config.network[name];
    route.querySelector('[data-route="via"]').textContent = upstreamVia({
      ingressAddress: typed("ingressAddress"), wanInterface: typed("wanInterface") || "its ingress interface",
    });
  }
}

// ---------- dialogs

function openDialog({ title, body, submitLabel = "Save", danger = false, build = null, submit = null,
  message = null, back = null, context = {} }) {
  $("#dialog-title").textContent = title;
  dialogFields.innerHTML = body;
  dialogError.hidden = true;
  dialogSubmit.hidden = !(build || submit);
  dialogSubmit.textContent = submitLabel;
  dialogSubmit.classList.toggle("danger", danger);
  dialogBack.hidden = !back;
  active = { build, back, context, validator: build ? liveValidator(dialogFields, build) : null };
  active.submit = submit || (build && (() => {
    active.validator.cancel();
    const draft = build();
    return submitDraft(dialogFields, draft, message ? message(draft) : "Saved.");
  }));
  if (!dialog.open) dialog.showModal();
  (dialogFields.querySelector("input, select, .tile") || dialogSubmit).focus();
  active.validator?.run();
}

// ---------- reviewed changes

// Have the open dialog review a dangerous change before it's made. payload() gives the change's
// fields as the dialog stands; the agent's preview of it goes in the dialog's [data-impact] box,
// and Submit waits for the confirmation that comes with it, which reviewed() adds to the fields.
function startReview(path, payload) {
  if (!active) return;
  active.context.review = { path, payload, token: null, asked: 0, last: null };
  runReview();
}

async function runReview() {
  const review = active?.context?.review;
  if (!review) return;
  const asked = ++review.asked;
  const fields = review.payload();
  review.last = JSON.stringify(fields);
  review.token = null;
  dialogSubmit.disabled = true;
  let html;
  let token = null;
  try {
    const answer = await sendJSON("/api/preview", "POST", { path: review.path, payload: fields });
    html = impactHtml(answer);
    token = answer.confirm;
  } catch (error) {
    html = `<div class="callout bad">${esc(error.message)}</div>`;
  }
  if (active?.context?.review !== review || review.asked !== asked) return;
  const box = dialogFields.querySelector("[data-impact]");
  if (box) box.innerHTML = html;
  review.token = token;
  dialogSubmit.disabled = !token;
}

function reviewed(payload) {
  return { ...payload, confirm: active?.context?.review?.token || null };
}

function confirmDialog({ title, body, submitLabel, config, message }) {
  openDialog({
    title, body, submitLabel, danger: true,
    submit: () => submitDraft(dialogFields, { config, section: null, ids: [], box: dialogError }, message),
  });
}

function libvirtCandidates(exceptId) {
  const reserved = new Set(store.saved.config.guests.filter(guest => guest.id !== exceptId).map(guest => guest.mac));
  return (store.host?.libvirt?.domains || []).flatMap(domain => domain.interfaces
    .filter(nic => !reserved.has(nic.mac))
    .map(nic => ({ domain: domain.name, ...nic })));
}

// Wording in the VM dialog that depends on the VM's network.
function vmNetworkText(network, editing) {
  const bridged = network.type === "bridged";
  const subnet = `<code>${esc(network.subnet)}</code>`;
  return {
    ipLabel: bridged ? "LAN IPv4 address" : "Fixed IPv4 address",
    ipPlaceholder: bridged ? "192.168.1.50" : firstHost(network.subnet).replace(/\.1$/, ".10") || "192.168.120.10",
    ipHint: bridged
      ? `The address this VM uses on your LAN, inside ${subnet}. Reserve it for this MAC address in your router, or set it statically in the VM.`
      : editing ? `Inside ${subnet}.` : `The next free address in ${subnet}.`,
    note: bridged
      ? `In the VM's settings, attach this network interface to <code>${esc(network.name)}</code>. It joins your LAN through <code>${esc(network.bridge)}</code>.`
      : `In the VM's settings, attach this network interface to <code>${esc(network.name)}</code>
        and set the guest operating system to use DHCP.${network.type === "isolated" ? " The VM won't have internet access."
          : network.type === "routed" ? " Outside hosts reach it directly at this address." : ""}`,
  };
}

// The next free address on a network; on a LAN, other devices use addresses KVM Edge can't see, so none.
function suggestedIp(network, exceptId) {
  if (network.type === "bridged") return "";
  const used = store.saved.config.guests.filter(guest => guest.id !== exceptId).map(guest => guest.ip);
  return nextFreeIp(network.subnet, network.gateway, used);
}

function vmDialog(id, networkId = null, prefill = null) {
  const { config } = store.saved;
  const guest = id ? guestById(id) : null;
  const guestId = id || newId();
  const candidates = id || prefill ? [] : libvirtCandidates(id);
  const network = guest ? networkOf(guest) : networkById(networkId) || config.networks[0];
  const text = vmNetworkText(network, Boolean(guest));
  const ip = guest?.ip || suggestedIp(network, guestId);
  const ip6 = guest ? guest.ip6 : suggestedIp6(network, ip, guestId);
  const networkSelect = several() ? selectField({
    scope: "vm", name: "networkId", label: "Network", wide: true, value: network.id,
    options: config.networks.map(item => [item.id, `${item.name} · ${item.subnet}`]),
  }) : "";
  const picker = candidates.length ? selectField({
    scope: "vm", name: "libvirt", label: "Pick a VM from libvirt", wide: true, value: "",
    options: [["", "Choose a VM, or fill in the fields below"], ...candidates.map((nic, index) => [String(index),
      `${nic.domain} — ${nic.mac}${nic.network ? ` (on ${nic.network})` : nic.bridge ? ` (on ${nic.bridge})` : ""}`])],
    hint: "Fills in the hostname and MAC address for you.",
  }) : "";
  const body = `${picker}${networkSelect}
    ${field({ scope: "vm", name: "name", label: "Hostname", value: guest?.name ?? (prefill ? toHostname(prefill.name) : ""), placeholder: "app-server", wide: true,
      hint: "Lowercase letters, numbers, and hyphens. Spaces are converted for you." })}
    ${field({ scope: "vm", name: "mac", label: "MAC address", value: guest?.mac ?? prefill?.mac ?? "", placeholder: "52:54:00:12:34:56",
      after: '<button class="button" type="button" data-action="generate-mac">Generate</button>',
      hint: "Find it with <code>virsh domiflist VM</code>, or generate one to use when you create the VM." })}
    ${field({ scope: "vm", name: "ip", label: text.ipLabel, value: ip, placeholder: text.ipPlaceholder, hint: text.ipHint })}
    ${field({ scope: "vm", name: "ip6", label: "IPv6 address", value: ip6, optional: true, maxlength: 39,
      placeholder: suggestedIp6(network, ip, guestId) || "2001:db8:1:2::10",
      hint: "Reserved by hostname: the VM gets it when it asks for an address with its name, as most do. Leave empty for any free one." })}
    <p class="wide dialog-note" data-vm-note>${text.note}</p>
    <div class="wide" data-vm-move></div>`;
  const build = () => {
      const networkId = value(dialogFields, "networkId") || network.id;
      const entry = {
        id: guestId,
        networkId,
        name: toHostname(value(dialogFields, "name")),
        mac: normalizeMac(value(dialogFields, "mac")),
        ip: value(dialogFields, "ip"),
        ip6: networkById(networkId)?.subnet6 ? value(dialogFields, "ip6").trim().toLowerCase() : "",
      };
      return { config: withEntries("guests", [entry], [guestId]), section: "guests", ids: [guestId], box: dialogError, entry };
  };
  openDialog({
    title: guest ? `Edit ${guest.name}` : prefill ? `Bring ${prefill.name} onto KVM Edge` : "Add a VM",
    body,
    context: { candidates, vm: { guestId, editing: Boolean(guest), suggested: guest ? null : ip, suggested6: guest ? null : ip6, move: true, networkId: network.id } },
    build,
    submit: async () => {
      active.validator.cancel();
      const draft = build();
      const move = vmMove(draft.entry.mac, networkById(draft.entry.networkId));
      const moving = move?.possible && dialogFields.querySelector('[name="move"]')?.checked;
      const saved = guest ? `Saved ${draft.entry.name}.` : `Added ${draft.entry.name}. Next, expose a service on it.`;
      if (!await submitDraft(dialogFields, draft, saved)) return false;
      if (moving) await moveAfterSave(move, draft.entry, saved);
      return true;
    },
  });
  slot(dialogFields, "ip6").hidden = !network.subnet6;
  showVmMove();
}

// The libvirt interface with this MAC address, and its VM: where it's connected, and whether
// KVM Edge can move it to the network (the VM must be defined, and the network on the host).
function vmMove(mac, network) {
  mac = normalizeMac(mac || "");
  if (!network || !mac) return null;
  const vm = (store.vms?.vms || []).find(item => item.interfaces.some(nic => nic.mac === mac));
  const domain = vm || (store.host?.libvirt?.domains || []).find(item => item.interfaces.some(nic => nic.mac === mac));
  if (!domain) return null;
  const nic = domain.interfaces.find(item => item.mac === mac);
  if (nic.network === network.name || (nic.bridge && nic.bridge === network.bridge)) return null;
  const onHost = (store.host?.libvirt?.networks || []).some(item => item.name === network.name);
  return {
    name: domain.name, uuid: vm?.uuid || null, mac, network: network.name,
    from: nic.network ? `network ${nic.network}` : nic.bridge ? `bridge ${nic.bridge}` : "no network",
    possible: onHost && (!vm || vm.persistent),
    reason: !onHost ? `Network ${network.name} isn't on the host yet. Apply your changes, then use Move on ${domain.name}'s page.`
      : vm && !vm.persistent ? `${domain.name} is a temporary VM, so KVM Edge can't change its definition. Attach it to ${network.name} where it was created.` : "",
  };
}

// Offers to connect the VM's interface to the chosen network, when it's somewhere else.
function showVmMove() {
  const state = active?.context?.vm;
  const holder = dialogFields.querySelector("[data-vm-move]");
  if (!state || !holder) return;
  const move = vmMove(value(dialogFields, "mac"), networkById(value(dialogFields, "networkId") || state.networkId));
  if (!move) {
    holder.innerHTML = "";
    return;
  }
  holder.innerHTML = move.possible
    ? checkField({ scope: "vm", name: "move", checked: state.move,
      label: `Also connect ${esc(move.name)}'s interface to ${esc(move.network)} now`,
      hint: `It's on ${esc(move.from)}. KVM Edge moves it after saving, keeping its MAC address; a running VM switches
        at once if libvirt allows, or when it next starts. The guest then needs a new DHCP lease, or a reboot.` })
    : `<p class="dialog-note">${esc(move.name)}'s interface is on ${esc(move.from)}. ${esc(move.reason)}</p>`;
}

async function moveAfterSave(move, entry, saved) {
  try {
    if (!move.uuid) await refreshVms(true);
    const uuid = move.uuid || (store.vms?.vms || []).find(vm => vm.name === move.name)?.uuid;
    if (!uuid) throw new Error(`Couldn't find ${move.name} in libvirt.`);
    const answer = await sendVm(uuid, "nic-move", { mac: entry.mac, network: move.network });
    render();
    setNotice([saved, `Connected ${move.name} to ${move.network}.`, ...(answer.notes || [])].join(" "));
  } catch (error) {
    setNotice(`${saved} But moving ${move.name} to ${move.network} didn't work: ${error.message} Use Move on its page to try again.`, true);
  }
}

// Choosing another network in the VM dialog: new wording, and a new suggested
// address unless the person typed their own.
function vmNetworkChanged(networkId) {
  const network = networkById(networkId);
  const state = active?.context?.vm;
  if (!network || !state) return;
  const text = vmNetworkText(network, state.editing);
  const input = dialogFields.querySelector('[name="ip"]');
  const slotIp = slot(dialogFields, "ip");
  slotIp.querySelector("label").textContent = text.ipLabel;
  slotIp.querySelector(".hint").innerHTML = text.ipHint;
  input.placeholder = text.ipPlaceholder;
  dialogFields.querySelector("[data-vm-note]").innerHTML = text.note;
  if (!input.value.trim() || input.value.trim() === state.suggested) {
    state.suggested = suggestedIp(network, state.guestId);
    input.value = state.suggested;
  }
  const input6 = dialogFields.querySelector('[name="ip6"]');
  slot(dialogFields, "ip6").hidden = !network.subnet6;
  if (!input6.value.trim() || input6.value.trim() === state.suggested6 || !inSubnet6(input6.value.trim(), network.subnet6)) {
    state.suggested6 = suggestedIp6(network, input.value.trim(), state.guestId);
    input6.value = state.suggested6;
  }
  showVmMove();
  active.validator?.schedule("ip");
}

function removeNetworkDialog(id) {
  const { config } = store.saved;
  const network = networkById(id);
  const members = config.guests.filter(guest => guest.networkId === id);
  const ids = new Set(members.map(guest => guest.id));
  const forwards = config.forwards.filter(rule => ids.has(rule.guestId));
  const routes = config.routes.filter(route => ids.has(route.guestId));
  const records = config.dnsRecords.filter(record => record.networkId === id);
  const linked = [
    ...members.map(guest => `VM <strong>${esc(guest.name)}</strong> (<code>${esc(guest.ip)}</code>)`),
    ...routes.map(route => `Website <strong>${esc(route.domain)}</strong>`),
    ...forwards.map(rule => `${esc(rule.protocol.toUpperCase())} port <strong>${esc(rule.externalPort)}</strong>`),
    ...records.map(record => `DNS record <strong>${esc(record.name)}</strong>`),
  ];
  const next = structuredClone(config);
  next.networks = next.networks.filter(item => item.id !== id);
  dropGuests(next, ids);
  next.networkRules = next.networkRules.filter(rule => rule.fromNetworkId !== id && rule.toNetworkId !== id);
  next.dnsRecords = next.dnsRecords.filter(record => record.networkId !== id);
  confirmDialog({
    title: `Remove network ${network.name}?`,
    body: `<div class="wide"><p>When you apply this, KVM Edge stops and removes the libvirt network <strong>${esc(network.name)}</strong>.
      VMs attached to it lose that connection, but the VMs themselves aren't touched.</p>
      ${linked.length ? `<p>It also removes:</p><ul class="linked">${linked.map(item => `<li>${item}</li>`).join("")}</ul>` : ""}</div>`,
    submitLabel: linked.length ? `Remove network and ${linked.length} item${linked.length > 1 ? "s" : ""}` : "Remove network",
    config: next,
    message: `Removed network ${network.name}.`,
  });
}

// Removes VMs' reservations and everything that refers to them.
function dropGuests(config, ids) {
  config.guests = config.guests.filter(guest => !ids.has(guest.id));
  config.forwards = config.forwards.filter(rule => !ids.has(rule.guestId));
  config.routes = config.routes.filter(route => !ids.has(route.guestId));
  // A website keeps its other upstreams when one VM goes.
  for (const route of config.routes) route.targets = (route.targets || []).filter(target => !ids.has(target.guestId));
  config.vmRules = config.vmRules.filter(rule => !ids.has(rule.guestId));
  config.firewall.restrictOutbound = config.firewall.restrictOutbound.filter(id => !ids.has(id));
}

function removeVmDialog(id) {
  const { config } = store.saved;
  const guest = guestById(id);
  const forwards = config.forwards.filter(rule => rule.guestId === id);
  const routes = config.routes.filter(route => route.guestId === id);
  const linked = [
    ...routes.map(route => `Website <strong>${esc(route.domain)}</strong>`),
    ...forwards.map(rule => `${esc(rule.protocol.toUpperCase())} port <strong>${esc(rule.externalPort)}</strong>`),
  ];
  const vmRules = config.vmRules.filter(rule => rule.guestId === id);
  if (vmRules.length) linked.push(`${vmRules.length} firewall rule${vmRules.length > 1 ? "s" : ""}`);
  const next = structuredClone(config);
  dropGuests(next, new Set([id]));
  confirmDialog({
    title: `Remove ${guest.name}?`,
    body: `<div class="wide"><p>This removes the address reservation for <strong>${esc(guest.name)}</strong>
      (<code>${esc(guest.ip)}</code>). The VM itself isn't touched.</p>
      ${linked.length ? `<p>It also removes:</p><ul class="linked">${linked.map(item => `<li>${item}</li>`).join("")}</ul>` : ""}</div>`,
    submitLabel: linked.length ? `Remove VM and ${linked.length} rule${linked.length > 1 ? "s" : ""}` : "Remove VM",
    config: next,
    message: `Removed ${guest.name}.`,
  });
}

function removeRuleDialog(kind, id) {
  const config = structuredClone(store.saved.config);
  const entry = config[kind].find(item => item.id === id);
  config[kind] = config[kind].filter(item => item.id !== id);
  const label = kind === "routes" ? entry.domain : `${entry.protocol.toUpperCase()} port ${entry.externalPort}`;
  confirmDialog({
    title: `Remove ${label}?`,
    body: `<p class="wide">Outside traffic for <strong>${esc(label)}</strong> will no longer reach
      ${esc(guestById(entry.guestId)?.name || "the VM")} once you apply the new configuration.</p>`,
    submitLabel: "Remove",
    config,
    message: `Removed ${label}.`,
  });
}

// Websites can also send to a service on this host, so they don't need a VM.
function canExpose(service = "") {
  const { config } = store.saved;
  if (!config.guests.length && service !== "web") {
    setNotice("Add a VM first, then expose its services.");
    vmDialog();
    return false;
  }
  if (!config.network.ingressAddress) {
    setNoticeHTML('Set the ingress IPv4 address in <a href="#network">Network settings</a> before exposing services.', true);
    return false;
  }
  return true;
}

// Whether port forwards can reach a VM, or any VM when none is given.
function portsReach(guestId) {
  const guest = guestId && guestById(guestId);
  if (guest) return ["nat", "routed"].includes(networkOf(guest).type);
  return store.saved.config.guests.some(item => ["nat", "routed"].includes(networkOf(item).type));
}

function exposeDialog(context = {}) {
  if (!canExpose()) return;
  if (!portsReach(context.guestId)) {
    // Without NAT or routing, websites are the only way in from outside.
    if (context.mode === "ports") {
      setNoticeHTML(`Port forwards need a VM on a NAT or routed network. <a href="#network">Network settings</a>`, true);
      return;
    }
    exposeForm({ guestId: context.guestId, service: "web" });
    return;
  }
  const guest = context.guestId && guestById(context.guestId);
  const keys = Object.keys(SERVICES).filter(key => context.mode !== "ports" || key !== "web");
  openDialog({
    title: guest ? `Expose a service on ${guest.name}` : "Expose a service",
    context,
    body: `<p class="wide dialog-lead">What should people be able to reach from outside?</p>
      <div class="tiles wide">${keys.map(key => `<button type="button" class="tile" data-action="pick-service" data-service="${key}">
        <span class="tile-icon" aria-hidden="true">${SERVICES[key].icon}</span>
        <strong>${SERVICES[key].label}</strong><small>${SERVICES[key].detail}</small></button>`).join("")}</div>`,
  });
}

function exposeForm({ guestId = "", service, editKind = null, editId = null, back = null, port = null, domain = "" }) {
  if (!editKind && !canExpose(service)) return;
  const { config } = store.saved;
  const { network } = config;
  const entry = editKind ? config[editKind].find(item => item.id === editId) : null;
  if (editKind) service = editKind === "routes" ? "web" : "custom";
  const preset = SERVICES[service];
  const behind = behindRouter(network);
  // Behind a router without UPnP, its own forwards have to be set up by hand too.
  const byHand = what => behind && !network.upnp
    ? ` Also forward ${what} in your router's settings to <code>${esc(network.ingressAddress)}</code>.`
    : behind ? ` KVM Edge asks your router to forward ${what} with UPnP when you apply.` : "";
  // Port forwards only reach VMs on NAT and routed networks; websites reach any VM.
  const reachable = new Set(forwardable().map(item => item.id));
  const choices = service === "web" ? config.guests
    : config.guests.filter(guest => reachable.has(networkOf(guest).id) || guest.id === entry?.guestId);
  const chosenGuest = entry?.guestId || (choices.some(guest => guest.id === guestId) ? guestId : "")
    || (choices.length === 1 ? choices[0].id : "");
  const label = guest => `${guest.name} · ${guest.ip}${several() ? ` · ${networkOf(guest).name}` : ""}`;
  const vmSelect = selectField({
    scope: "svc", name: "guestId", label: "Virtual machine", wide: true, value: chosenGuest,
    options: [["", "Choose a VM"], ...choices.map(guest => [guest.id, label(guest)])],
  });
  // A website can send to this host's loopback instead, where containers publish ports privately.
  const webTarget = entry?.guestId || guestId || (config.guests.length === 1 ? config.guests[0].id : "");
  const targetSelect = selectField({
    scope: "svc", name: "guestId", label: "Sends visitors to", wide: true, value: webTarget,
    options: [["", "Choose a VM or this host"], ...config.guests.map(guest => [guest.id, label(guest)]),
      [HOST_TARGET, "This host · 127.0.0.1 (containers and other local services)"]],
    hint: "For a container, publish its port on 127.0.0.1, such as <code>-p 127.0.0.1:3000:3000</code>, so it's reached only through the website.",
  });

  if (service === "web") {
    const routeId = editId || newId();
    const auth = entry?.basicAuth;
    const options = Boolean(entry?.upstreamHttps || entry?.redirectWww || auth || entry?.cloudflareProxy);
    const routing = Boolean(entry?.path || entry?.targets?.length || entry?.healthPath || entry?.headers?.length || entry?.container);
    const area = (name, label, text, hint) => `<div class="field wide" data-field="${name}"><label for="f-svc-${name}">${label}
        <span class="optional">optional</span></label><textarea id="f-svc-${name}" name="${name}" rows="2" spellcheck="false"
        autocomplete="off" aria-describedby="f-svc-${name}-hint f-svc-${name}-msg">${esc(text)}</textarea>
      <small class="hint" id="f-svc-${name}-hint">${hint}</small><small class="field-msg" id="f-svc-${name}-msg" hidden></small></div>`;
    const guestNamed = id => id === HOST_TARGET ? "host" : config.guests.find(guest => guest.id === id)?.name || id;
    const headerLines = direction => (entry?.headers || []).filter(header => header.direction === direction)
      .map(header => `${header.name}: ${header.value}`).join("\n");
    const containers = [...new Set([...(store.docker?.containers || []).filter(item => item.ports.some(port => port.public))
      .map(item => item.name), ...(entry?.container ? [entry.container] : [])])];
    openDialog({
      title: entry ? `Edit ${entry.domain}` : "Add a website",
      back,
      body: `${targetSelect}
        ${field({ scope: "svc", name: "domain", label: "Hostname", value: entry?.domain ?? domain, wide: true,
          placeholder: "app.example.com", hint: "You can paste a full URL; only the hostname is kept." })}
        ${field({ scope: "svc", name: "targetPort", label: "Web server port", type: "number", value: entry?.targetPort ?? port ?? 80,
          hint: "The port the web server listens on, on the VM or on 127.0.0.1. Caddy adds HTTPS in front of it." })}
        <details class="wide website-options"${options ? " open" : ""}>
          <summary>Options <small>HTTPS to the web server, www redirect, password, Cloudflare's proxy</small><span>Show</span></summary>
          <div class="form-grid">
            ${checkField({ scope: "svc", name: "upstreamHttps", label: "The web server serves HTTPS", checked: entry?.upstreamHttps,
              hint: "For web servers that only offer HTTPS, such as Proxmox or Cockpit. Caddy accepts their own certificate, even a self-signed one." })}
            ${checkField({ scope: "svc", name: "redirectWww", label: `Also redirect <span data-alias>${esc(wwwAlias(entry?.domain || "") || "the www name")}</span> here`,
              checked: entry?.redirectWww, hint: "Visitors to the other name are sent to this one. It needs its own DNS record too." })}
            ${checkField({ scope: "svc", name: "basicAuth", label: "Require a password", checked: Boolean(auth),
              hint: "Visitors sign in with this username and password before reaching the site." })}
            <div class="form-grid wide auth-fields"${auth ? "" : " hidden"}>
              ${field({ scope: "svc", name: "basicAuthUser", label: "Username", value: auth?.username || "", autocomplete: "off" })}
              ${field({ scope: "svc", name: "basicAuthPassword", label: auth ? "New password" : "Password", type: "password",
                optional: Boolean(auth), autocomplete: "new-password",
                hint: auth ? "Leave empty to keep the current password." : "At least 8 characters. Only a hash is saved." })}
            </div>
            ${checkField({ scope: "svc", name: "cloudflareProxy", label: "Behind Cloudflare's proxy", checked: entry?.cloudflareProxy,
              hint: "Let's Encrypt often can't reach Caddy through Cloudflare's proxy, so KVM Edge gets a Cloudflare origin certificate instead, and turns the proxy on for the hostname's DNS record. Needs Cloudflare connected, with a token that can edit SSL and Certificates. Set the zone's SSL/TLS mode to Full (strict)." })}
          </div>
        </details>
        <details class="wide website-options"${routing ? " open" : ""}>
          <summary>Routing <small>part of the site, more upstreams, health check, headers, container</small><span>Show</span></summary>
          <div class="form-grid">
            ${field({ scope: "svc", name: "path", label: "Only this part of the site", value: entry?.path || "", optional: true,
              placeholder: "/api", maxlength: 200, hint: "A path such as <code>/api</code>, for it and everything under it. Another website for the same hostname can take the rest." })}
            ${checkField({ scope: "svc", name: "stripPath", label: "Send it without the path", checked: entry?.stripPath,
              hint: "The web server gets <code>/users</code> for <code>/api/users</code>." })}
            ${area("targets", "More upstreams", (entry?.targets || []).map(item => `${guestNamed(item.guestId)}:${item.targetPort}`).join("\n"),
              "One per line, a VM's name or <code>host</code> and the port: <code>web2:8080</code>. Requests are shared between them all.")}
            ${selectField({ scope: "svc", name: "lbPolicy", label: "Share requests", value: entry?.lbPolicy || "round_robin",
              options: [["round_robin", "In turn"], ["least_conn", "To the least busy"], ["ip_hash", "By visitor address (sticky)"],
                ["first", "To the first that's up"], ["random", "At random"]] })}
            ${field({ scope: "svc", name: "healthPath", label: "Health check path", value: entry?.healthPath || "", optional: true,
              placeholder: "/health", maxlength: 200, hint: "Caddy asks each upstream for it every 30 seconds, and stops sending visitors to one that doesn't answer with success." })}
            ${area("headers", "Headers to the web server", headerLines("up"), "One per line: <code>X-Forwarded-Prefix: /api</code>. Caddy placeholders such as <code>{remote_host}</code> work.")}
            ${area("headersDown", "Headers to visitors", headerLines("down"), "One per line: <code>Strict-Transport-Security: max-age=31536000</code>.")}
            ${selectField({ scope: "svc", name: "container", label: "The container behind it", value: entry?.container || "",
              options: [["", "None, or not a container"], ...containers.map(name => [name, name])],
              hint: "For a website on this host: the container publishing the port, so the page can say which it is." })}
            <p class="wide dialog-note">WebSocket connections need nothing more: Caddy passes them through.</p>
          </div>
        </details>
        <div class="callout wide">After saving, create a DNS <code>A</code> record pointing the hostname to
          ${outsideText(network)}. Caddy gets the HTTPS certificate once DNS resolves.${byHand("TCP ports 80 and 443")}</div>`,
      build: () => {
        let basicAuth = null;
        if (checked(dialogFields, "basicAuth")) {
          const username = value(dialogFields, "basicAuthUser");
          const password = dialogFields.querySelector('[name="basicAuthPassword"]').value;
          // An empty password field keeps the saved password; the server never sends it back.
          basicAuth = password || !auth ? { username, password } : { username, passwordHash: auth.passwordHash };
        }
        const route = {
          id: routeId, guestId: value(dialogFields, "guestId"),
          domain: normalizeDomain(value(dialogFields, "domain")), targetPort: number(dialogFields, "targetPort"),
          upstreamHttps: checked(dialogFields, "upstreamHttps"), redirectWww: checked(dialogFields, "redirectWww"),
          basicAuth, cloudflareProxy: checked(dialogFields, "cloudflareProxy"),
          path: value(dialogFields, "path").replace(/\/+$/, ""), stripPath: checked(dialogFields, "stripPath"),
          targets: lines(dialogFields, "targets").map(line => {
            const at = line.lastIndexOf(":");
            const name = line.slice(0, at).trim();
            const guest = name === "host" ? HOST_TARGET : config.guests.find(item => item.name === name)?.id || name;
            return { guestId: guest, targetPort: Number(line.slice(at + 1)) || 0 };
          }),
          lbPolicy: value(dialogFields, "lbPolicy"), healthPath: value(dialogFields, "healthPath"),
          headers: [["up", "headers"], ["down", "headersDown"]].flatMap(([direction, name]) => lines(dialogFields, name).map(line => {
            const at = line.indexOf(":");
            return { direction, name: (at < 0 ? line : line.slice(0, at)).trim(), value: at < 0 ? "" : line.slice(at + 1).trim() };
          })),
          container: value(dialogFields, "container") || null,
        };
        return { config: withEntries("routes", [route], [routeId]), section: "routes", ids: [routeId], box: dialogError, route };
      },
      message: draft => `Saved ${draft.route.domain}.`,
    });
    return;
  }

  const listening = hostListening(store.host, network.ingressAddress);
  const external = entry?.externalPort
    ?? (preset.externalPort ? nextFreePort(preset.externalPort, [preset.protocol], config, listening) : "");
  const ids = editId ? [editId] : [newId(), newId()];
  const protocolField = service === "custom"
    ? selectField({
      scope: "svc", name: "protocol", label: "Protocol", wide: true, value: entry?.protocol || "tcp",
      options: [["tcp", "TCP"], ["udp", "UDP"], ...(entry ? [] : [["both", "TCP and UDP"]])],
    })
    : `<p class="wide fixed-protocol">Protocol <span class="pill">${preset.protocol.toUpperCase()}</span></p>`;
  openDialog({
    title: entry ? `Edit ${entry.protocol.toUpperCase()} port ${entry.externalPort}` : `Expose ${preset.label}`,
    back,
    body: `${vmSelect}${protocolField}
      ${field({ scope: "svc", name: "externalPort", label: "Outside port", type: "number", value: external,
        hint: `People connect to ${outsideText(network)} on this port.${preset.externalPort && external !== preset.externalPort
          ? ` ${preset.externalPort} is taken, so the next free port is suggested.` : ""}${byHand("this port")}` })}
      ${field({ scope: "svc", name: "targetPort", label: "Port on the VM", type: "number", value: entry?.targetPort ?? preset.guestPort ?? "" })}
      ${field({ scope: "svc", name: "from", label: "Allow only from", value: (entry?.from || []).join(", "), optional: true, wide: true,
        maxlength: 800, placeholder: "203.0.113.7, 198.51.100.0/24",
        hint: "IPv4 addresses or subnets. Leave empty to let anyone connect. VMs and this host can always use the forward." })}`,
    build: () => {
      const choice = service === "custom" ? value(dialogFields, "protocol") : preset.protocol;
      const protocols = choice === "both" ? ["tcp", "udp"] : [choice];
      const rules = protocols.map((protocol, index) => ({
        id: ids[index], guestId: value(dialogFields, "guestId"), protocol,
        externalPort: number(dialogFields, "externalPort"), targetPort: number(dialogFields, "targetPort"),
        from: value(dialogFields, "from").split(/[\s,]+/).filter(Boolean),
      }));
      return { config: withEntries("forwards", rules, ids), section: "forwards", ids, box: dialogError, rules };
    },
    message: draft => `Forwarding ${draft.rules.map(rule => rule.protocol.toUpperCase()).join(" and ")} port ${draft.rules[0].externalPort}.`,
  });
}

// ---------- DNS

const RECORD_VALUE = {
  A: { label: "IPv4 address", placeholder: "192.168.120.50", hint: "Any address VMs can reach, such as a NAS on your LAN or this host." },
  alias: { label: "Points to", placeholder: "web", hint: "A VM or A record. The alias answers with its address, and follows it when it changes." },
  TXT: { label: "Text", placeholder: "v=spf1 -all", hint: "Up to 255 characters, without commas or quotes." },
};

// Match the value field's wording to the chosen record type.
function recordType(type) {
  const input = dialogFields.querySelector('[name="value"]');
  const wording = RECORD_VALUE[type] || RECORD_VALUE.A;
  dialogFields.querySelector('[data-field="value"] label').textContent = wording.label;
  dialogFields.querySelector('[data-field="value"] .hint').textContent = wording.hint;
  input.placeholder = wording.placeholder;
  if (type === "alias") input.setAttribute("list", "record-targets");
  else input.removeAttribute("list");
}

function withoutDomain(name, domain) {
  const text = name.trim().toLowerCase().replace(/\.+$/, "");
  return domain && text.endsWith(`.${domain}`) ? text.slice(0, -domain.length - 1) : text;
}

function recordDialog(networkId, id) {
  const { config } = store.saved;
  const record = id ? config.dnsRecords.find(item => item.id === id) : null;
  const recordId = id || newId();
  const network = networkById(record?.networkId || networkId) || config.networks[0];
  const domain = network.domain;
  const type = record?.type || "A";
  const targets = [...config.guests.filter(guest => networkOf(guest).id === network.id).map(guest => guest.name),
    ...config.dnsRecords.filter(item => item.networkId === network.id && item.type === "A" && item.id !== recordId)
      .map(item => item.name)];
  const body = `
    ${selectField({ scope: "record", name: "type", label: "Type", value: type, wide: true, options: [
      ["A", "A: a name for an IPv4 address"], ["alias", "Alias: another name for a VM or A record"], ["TXT", "TXT: text, such as a verification code"]] })}
    ${field({ scope: "record", name: "name", label: "Name", value: record?.name, placeholder: "nas", wide: true,
      after: `<span class="input-suffix">.${esc(domain)}</span>`, hint: "Lowercase letters, numbers, and hyphens, with dots between parts." })}
    ${field({ scope: "record", name: "value", label: RECORD_VALUE[type].label, value: record?.value, wide: true,
      placeholder: RECORD_VALUE[type].placeholder, hint: RECORD_VALUE[type].hint, list: type === "alias" ? "record-targets" : "" })}
    ${datalist("record-targets", targets)}`;
  openDialog({
    title: record ? `Edit ${record.name}.${domain}` : "Add a DNS record",
    body,
    context: { record: true },
    build: () => {
      const kind = value(dialogFields, "type");
      const raw = value(dialogFields, "value");
      const entry = {
        id: recordId, networkId: network.id, type: kind, name: withoutDomain(value(dialogFields, "name"), domain),
        value: kind === "alias" ? withoutDomain(raw, domain) : raw,
      };
      return { config: withEntries("dnsRecords", [entry], [recordId]), section: "dnsRecords", ids: [recordId], box: dialogError, entry };
    },
    message: draft => `${record ? "Saved" : "Added"} ${draft.entry.name}.${domain}.`,
  });
}

function removeRecordDialog(id) {
  const config = structuredClone(store.saved.config);
  const record = config.dnsRecords.find(item => item.id === id);
  config.dnsRecords = config.dnsRecords.filter(item => item.id !== id);
  const domain = networkById(record.networkId, config)?.domain;
  const name = domain ? `${record.name}.${domain}` : record.name;
  const aliases = config.dnsRecords.filter(item => item.networkId === record.networkId && item.type === "alias"
    && item.value === record.name);
  confirmDialog({
    title: `Remove ${name}?`,
    body: `<p class="wide">VMs will no longer find <strong>${esc(name)}</strong> once you apply the new configuration.${aliases.length
      ? ` Remove ${aliases.length === 1 ? "the alias that points" : "the aliases that point"} to it first: ${aliases.map(item => `<code>${esc(item.name)}</code>`).join(", ")}.` : ""}</p>`,
    submitLabel: "Remove",
    config,
    message: `Removed ${name}.`,
  });
}

function domainDialog(networkId) {
  const network = networkById(networkId);
  openDialog({
    title: several() ? `VM names on ${network.name}` : "VM names",
    body: domainBody(network),
    context: { record: true },  // Keep the dialog from tidying the domain like a website hostname.
    build: () => {
      const domain = normalizeDomain(value(dialogFields, "domain"));
      const websiteNames = checked(dialogFields, "websiteNames");
      const config = structuredClone(store.saved.config);
      config.networks = config.networks.map(item => item.id === networkId ? { ...item, domain, websiteNames } : item);
      return { config, section: "networks", ids: [networkId], box: dialogError, domain };
    },
    message: draft => draft.domain ? `VMs${several() ? ` on ${network.name}` : ""} will be named name.${draft.domain}.` : "VM names turned off.",
  });
}

function connectDnsDialog() {
  openDialog({
    title: "Connect Cloudflare",
    body: `<div class="wide"><p class="dialog-lead">KVM Edge uses a Cloudflare API token to create and update your websites' <code>A</code> records.</p>
      <ol class="linked">
        <li>In Cloudflare, open <strong>My Profile → API Tokens</strong> and choose <strong>Create Token</strong>.</li>
        <li>Use the <strong>Edit zone DNS</strong> template. Under Zone Resources, pick the domains your websites use.</li>
        <li>For websites behind Cloudflare's proxy, also add <strong>Zone → SSL and Certificates → Edit</strong>, so KVM Edge can get their origin certificates, and <strong>Zone → Zone Settings → Read</strong>, so it can check the zone's SSL/TLS mode.</li>
        <li>Create the token and paste it below. Cloudflare shows it only once.</li>
      </ol></div>
      ${field({ scope: "cloudflare", name: "token", label: "API token", type: "password", wide: true,
        hint: "Kept on this host, readable only by KVM Edge, and never shown again. Disconnect any time to delete it." })}`,
    submitLabel: "Connect",
    submit: async () => {
      if (!value(dialogFields, "token")) {
        setFieldMessage(slot(dialogFields, "token"), ["Paste the token."], "error");
        return false;
      }
      try {
        store.publicDns = await sendJSON("/api/dns/provider", "POST", { token: value(dialogFields, "token") });
        render();
        setNotice(store.publicDns.changes?.length ? "Connected to Cloudflare. Review the changes it needs below." : "Connected to Cloudflare.");
        return true;
      } catch (error) {
        if (error.field === "token") setFieldMessage(slot(dialogFields, "token"), [error.message], "error");
        else failure(dialogError, error);
        return false;
      }
    },
  });
}

function disconnectDnsDialog() {
  openDialog({
    title: "Disconnect Cloudflare?",
    body: `<p class="wide">KVM Edge deletes its copy of the API token. Records at Cloudflare stay as they are. To stop the token
      working anywhere, also delete it in Cloudflare under <strong>My Profile → API Tokens</strong>.</p>`,
    submitLabel: "Disconnect", danger: true,
    submit: async () => {
      try {
        store.publicDns = await sendJSON("/api/dns/provider/disconnect", "POST", {});
        render();
        setNotice("Disconnected from Cloudflare.");
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

function renewOriginDialog(name) {
  openDialog({
    title: `New certificate for ${name}?`,
    body: `<p class="wide">KVM Edge makes a new private key, has Cloudflare sign a new origin certificate for it, and has Caddy
      serve it. Then it revokes the old certificate at Cloudflare, so a copy of the old key is no use to anyone.
      Visitors don't notice: they see Cloudflare's own certificate.</p>`,
    submitLabel: "Get a new certificate",
    submit: async () => {
      try {
        const result = await sendJSON("/api/dns/origin/renew", "POST", { name });
        setNotice(result.message);
        refreshStatus(true);
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

function dnsChangesDialog() {
  const changes = store.publicDns?.changes || [];
  if (!changes.length) return;
  openDialog({
    title: "Update DNS records",
    body: dnsChangesBody(changes),
    submitLabel: changes.length === 1 ? "Make this change" : `Make ${changes.length} changes`,
    submit: async () => {
      try {
        const result = await sendJSON("/api/dns/public", "POST", { changes: changes.map(item => item.key) });
        store.publicDns = result.state;
        render();
        if (result.error) setNotice(`${result.error}${result.done.length ? ` ${result.done.length} earlier change${result.done.length === 1 ? " was" : "s were"} made.` : ""}`, true);
        else setNotice(`Updated DNS: ${result.done.length} change${result.done.length === 1 ? "" : "s"} made at Cloudflare.`);
        refreshDns().then(() => { if (safeToRender()) render(); }).catch(() => {});
        return true;
      } catch (error) {
        if (error.status === 409 && error.answer?.state) {
          store.publicDns = error.answer.state;
          render();
          if (store.publicDns.changes?.length) {
            dnsChangesDialog();
            failure(dialogError, error);
            return false;
          }
          setNotice("Cloudflare already has the right records.");
          return true;
        }
        failure(dialogError, error);
        return false;
      }
    },
  });
}

// ---------- the host's bridges, VLANs and bonds

let loadingHostNet = false;
let hostNetTimer = null;
async function refreshHostNetwork() {
  loadingHostNet = true;
  clearTimeout(hostNetTimer);
  try {
    store.hostNetwork = await getJSON("/api/host/network");
  } catch (error) {
    // While a change is waiting, a lost connection is expected: keep trying, the rollback needs nothing from here.
    if (!store.hostNetwork?.pending) showError(error);
  } finally {
    loadingHostNet = false;
  }
  const onTab = currentPage() === "host" && pageArgument() === "interfaces";
  if (onTab && !dialog.open && safeToRender()) render();
  if (store.hostNetwork?.pending && !document.hidden) hostNetTimer = setTimeout(refreshHostNetwork, 2000);
}

const HOST_NET_KINDS = ["bridges", "bonds", "vlans"];

function changeHostNet(change) {
  const draft = structuredClone(hostNetDraft());
  change(draft);
  store.hostNetDraft = draft;
  render();
}

function hostNetDeviceDialog(kind, name = null) {
  const draft = hostNetDraft();
  const entry = name ? draft[kind].find(item => item.name === name) : null;
  const live = Object.fromEntries(store.hostNetwork.interfaces.map(item => [item.name, item]));
  const labels = { bridges: "bridge", bonds: "bond", vlans: "VLAN" };
  openDialog({
    title: entry ? `Change ${name}` : `Add a ${labels[kind]}`, submitLabel: entry ? "Change" : "Add",
    body: hostNetDeviceBody(kind, entry),
    submit: () => {
      const members = kind === "vlans" ? [value(dialogFields, "link")]
        : [...dialogFields.querySelectorAll('[name="member"]:checked')].map(box => box.value);
      const made = {
        name: value(dialogFields, "deviceName"), dhcp4: checked(dialogFields, "dhcp4"), dhcp6: checked(dialogFields, "dhcp6"),
        addresses: lines(dialogFields, "addresses"), gateway4: value(dialogFields, "gateway4") || null,
        gateway6: value(dialogFields, "gateway6") || null,
        nameservers: value(dialogFields, "nameservers").split(",").map(item => item.trim()).filter(Boolean),
      };
      if (kind === "vlans") Object.assign(made, { id: Number(value(dialogFields, "vlanId")), link: members[0] });
      else made.interfaces = members;
      if (kind === "bonds") made.mode = value(dialogFields, "mode");
      if (kind === "bridges") {
        made.stp = entry?.stp || false;
        made.mac = checked(dialogFields, "keepMac") && members[0] && live[members[0]]?.mac ? live[members[0]].mac : null;
      }
      if (!made.name) {
        failure(dialogError, new Error("Name it."), false);
        return false;
      }
      changeHostNet(next => {
        // Interfaces set up elsewhere, or with addresses of their own, are taken over by choosing them.
        for (const member of members) {
          const item = live[member];
          const taken = next.adopted.some(other => other.name === member);
          if (item?.physical && !taken && (store.hostNetwork.definedIn[member] || item.addresses.length)) {
            next.adopted.push({ name: member, mac: item.mac, dhcp4: false, dhcp6: false, addresses: [], gateway4: null,
              gateway6: null, nameservers: [] });
          }
        }
        const index = next[kind].findIndex(item => item.name === name);
        if (index >= 0) next[kind][index] = made;
        else next[kind].push(made);
      });
      setNotice("Changed in the draft: review and apply it when it's ready.");
      return true;
    },
  });
  active.context.freeText = true;
  // Choosing an interface with addresses brings them, while the device has none yet.
  dialogFields.addEventListener("change", event => {
    const item = live[event.target.value];
    if (!event.target.checked && event.target.name !== "link") return;
    if (!item?.addresses.length || checked(dialogFields, "dhcp4") || lines(dialogFields, "addresses").length) return;
    if (item.dynamic) {
      dialogFields.querySelector('[name="dhcp4"]').checked = true;
    } else {
      dialogFields.querySelector('[name="addresses"]').value = item.addresses.filter(address => !address.includes(":")).join("\n");
      const route = store.hostNetwork.routes["4"];
      if (route?.dev === item.name && route.via) dialogFields.querySelector('[name="gateway4"]').value = route.via;
    }
  });
}

function hostNetRemove(kind, name) {
  const draft = hostNetDraft();
  const entry = draft[kind].find(item => item.name === name);
  const users = HOST_NET_KINDS.flatMap(other => draft[other]).filter(item => item.name !== name
    && ((item.interfaces || []).includes(name) || item.link === name));
  if (users.length) {
    setNotice(`${users.map(item => item.name).join(", ")} ${users.length === 1 ? "uses" : "use"} ${name}: change ${users.length === 1 ? "it" : "them"} first.`, true);
    return;
  }
  changeHostNet(next => {
    next[kind] = next[kind].filter(item => item.name !== name);
    // A taken-over interface in it gets its addresses back.
    const back = next.adopted.find(item => (entry.interfaces || []).includes(item.name));
    if (back) Object.assign(back, { dhcp4: entry.dhcp4, dhcp6: entry.dhcp6, addresses: entry.addresses, gateway4: entry.gateway4,
      gateway6: entry.gateway6, nameservers: entry.nameservers });
  });
  setNotice(`Removed ${name} from the draft: review and apply it when it's ready.`);
}

async function hostNetReview() {
  let found;
  try {
    found = (await sendJSON("/api/host/network/preview", "POST", { spec: hostNetDraft() })).preview;
  } catch (error) {
    showError(error);
    return;
  }
  const limits = store.hostNetwork.confirm;
  openDialog({
    title: "Apply this to the host's network?", submitLabel: "Apply", danger: found.warnings.length > 0,
    body: `<div class="wide"><h3>What changes</h3><ul>${found.changes.map(change => `<li>${esc(change)}</li>`).join("")}</ul></div>
      ${found.warnings.length ? `<div class="wide callout warn"><ul>${found.warnings.map(item => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
      <details class="wide"><summary>The file it writes</summary><pre class="code-block">${esc(found.yaml)}</pre></details>
      ${field({ scope: "hn", name: "confirmSeconds", label: "Roll back unless kept within (seconds)", type: "number",
        value: limits.default, min: limits.min, max: limits.max,
        hint: "Keep it once you've checked SSH and this page still work. If the change cuts you off, wait: it's undone by itself." })}`,
    submit: async () => {
      try {
        const answer = await sendJSON("/api/host/network/apply", "POST", {
          spec: hostNetDraft(), confirmSeconds: Number(value(dialogFields, "confirmSeconds")) });
        store.hostNetwork = { available: true, ...answer.network };
        store.hostNetDraft = null;
        render();
        setNotice("Applied: check that you can still reach the host, then keep it.");
        refreshHostNetwork();
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
  wideDialog();
}

async function hostNetDecide(decision) {
  try {
    const answer = await sendJSON(`/api/host/network/${decision}`, "POST", {});
    store.hostNetwork = { available: true, ...answer.network };
    render();
    setNotice(decision === "confirm" ? "Kept the host network change." : store.hostNetwork.last?.message || "Rolled back.");
  } catch (error) {
    showError(error);
  }
}

// A token for scraping /metrics: made and shown once, or revoked.
function metricsTokenDialog(change) {
  const making = change === "create";
  openDialog({
    title: making ? "Make a token for /metrics" : "Revoke the token?", submitLabel: making ? "Make it" : "Revoke",
    danger: !making,
    body: `<p class="wide">${making
      ? `${store.metricsToken?.set ? "The token in use stops working. " : ""}The new one is shown once: put it in your scraper's settings.`
      : "Scrapers using it are refused from now on."}</p><div class="wide" data-token-shown></div>`,
    submit: async () => {
      if (dialogFields.querySelector("#f-metrics-token")) return true;
      try {
        const answer = await sendJSON("/api/metrics/token", "POST", { action: change });
        store.metricsToken = { set: answer.set, createdAt: answer.createdAt };
        if (!making) {
          setNotice("Revoked the token for /metrics.");
          render();
          return true;
        }
        dialogFields.querySelector("[data-token-shown]").innerHTML = `<div class="field"><label for="f-metrics-token">Token</label>
          <input id="f-metrics-token" value="${esc(answer.token)}" readonly spellcheck="false" autocomplete="off"></div>`;
        dialogFields.querySelector("#f-metrics-token").select();
        dialogSubmit.textContent = "I've copied it";
        render();
        return false;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

// ---------- the configuration as a file

function configExportDialog() {
  openDialog({
    title: "Export the configuration", submitLabel: "Download",
    body: `<p class="wide">A JSON file of revision ${store.saved.revision}: networks, port forwards, websites, DNS records,
        firewall rules and remote-access settings. Import it here or on another KVM Edge host. Accounts, tokens, and backup
        and alert settings are never in it: <code>sudo kvm-edge export</code> makes an encrypted backup of everything.</p>
      ${checkField({ scope: "exp", name: "hashes", label: "Include website passwords' hashes",
        hint: "Without them, an import keeps this host's passwords for the same websites, or is refused. With them, keep the file as you would a password." })}`,
    submit: () => {
      const link = document.createElement("a");
      link.href = `/api/config/export${checked(dialogFields, "hashes") ? "?hashes=1" : ""}`;
      link.download = "";
      document.body.append(link);
      link.click();
      link.remove();
      return true;
    },
  });
}

function configImportDialog() {
  let file = null;
  let found = null;
  openDialog({
    title: "Import a configuration", submitLabel: "Check it",
    body: `<p class="wide">Choose a <code>.kvm-edge-config.json</code> file exported from KVM Edge. What it changes is shown
        first, then it's saved as the next revision. Nothing on the host changes until you apply it.</p>
      <div class="field wide"><label for="f-imp-file">File</label>
        <input id="f-imp-file" name="file" type="file" accept=".json,application/json"></div>
      <div class="wide" data-import-changes></div>`,
    submit: async () => {
      try {
        if (!found) {
          const chosen = dialogFields.querySelector('[name="file"]').files[0];
          if (!chosen) throw new Error("Choose the file.");
          try {
            file = JSON.parse(await chosen.text());
          } catch {
            throw new Error("That file isn't JSON.");
          }
          found = await sendJSON("/api/config/import/check", "POST", { file });
          dialogFields.querySelector("[data-import-changes]").innerHTML = `<h3>What it changes${found.host
            ? ` <small class="muted">from ${esc(found.host)}${found.exportedAt ? `, ${esc(formatTime(found.exportedAt))}` : ""}</small>` : ""}</h3>
            ${found.changes.length ? changeList(found.changes) : "<p>Nothing: it's the same as what's saved.</p>"}`;
          dialogFields.querySelector('[name="file"]').disabled = true;
          dialogError.hidden = true;
          dialogSubmit.textContent = "Import";
          return false;
        }
        const saved = await sendJSON("/api/config/import", "POST", { file, revision: found.revision });
        applySaved(saved, `Imported the configuration as revision ${saved.revision}.`);
        return true;
      } catch (error) {
        failure(dialogError, error, false);
        return false;
      }
    },
  });
}

// ---------- scheduled actions

let loadingSchedules = false;
async function refreshSchedules() {
  loadingSchedules = true;
  try {
    store.schedules = await getJSON("/api/schedules");
  } catch (error) {
    showError(error);
  } finally {
    loadingSchedules = false;
  }
  if (currentPage() === "schedules" && !dialog.open && safeToRender()) render();
}

const SCHEDULE_KEYS = ["id", "name", "enabled", "kind", "target", "targetName", "action", "days", "time"];
const scheduleFields = item => Object.fromEntries(SCHEDULE_KEYS.map(key => [key, item[key]]));

async function saveSchedules(list, message) {
  try {
    store.schedules = await sendJSON("/api/schedules", "POST", { schedules: list });
  } catch (error) {
    failure(dialogError, error, false);
    return false;
  }
  setNotice(message);
  render();
  return true;
}

function actionScheduleDialog(id = null) {
  if (!store.schedules) return;
  const item = id ? store.schedules.schedules.find(entry => entry.id === id) : null;
  openDialog({
    title: item ? "Change the schedule" : "Add a schedule", submitLabel: "Save",
    body: actionScheduleBody(item),
    submit: () => {
      const target = dialogFields.querySelector('[name="target"]');
      if (!target) {
        failure(dialogError, new Error("There's nothing of that kind to schedule."), false);
        return false;
      }
      const entry = {
        ...(item ? { id: item.id } : {}), kind: value(dialogFields, "kind"), target: target.value,
        targetName: (target.selectedOptions[0]?.textContent || target.value).replace(/ \(not found now\)$/, ""),
        action: value(dialogFields, "action"), time: value(dialogFields, "time"),
        days: [...dialogFields.querySelectorAll('[name="day"]:checked')].map(box => Number(box.value)),
        name: value(dialogFields, "name"), enabled: checked(dialogFields, "enabled"),
      };
      const list = store.schedules.schedules.map(scheduleFields);
      const index = item ? list.findIndex(other => other.id === item.id) : -1;
      if (index >= 0) list[index] = entry;
      else list.push(entry);
      return saveSchedules(list, item ? "Saved the schedule." : "Added the schedule. It runs from its next time on.");
    },
  });
  active.context.freeText = true;
  dialogFields.querySelector('[name="kind"]').addEventListener("change", event => {
    dialogFields.querySelector("[data-schedule-target]").innerHTML = actionTargetBody(event.target.value);
  });
}

function scheduleRemoveDialog(id) {
  const item = store.schedules?.schedules.find(entry => entry.id === id);
  if (!item) return;
  openDialog({
    title: "Remove the schedule?", submitLabel: "Remove", danger: true,
    body: `<p class="wide">${esc(item.name || item.summary)} won't run again.</p>`,
    submit: () => saveSchedules(store.schedules.schedules.filter(entry => entry.id !== id).map(scheduleFields), "Removed the schedule."),
  });
}

async function scheduleRun(id) {
  try {
    const answer = await sendJSON("/api/schedules/run", "POST", { id });
    store.schedules = answer;
    render();
    setNotice(answer.message, answer.outcome !== "done");
  } catch (error) {
    showError(error);
  }
}

// One action for several stacks: each is its own job.
function stacksManyDialog() {
  const stacks = store.docker?.stacks || [];
  openDialog({
    title: "Several stacks", submitLabel: "Go", body: stacksManyBody(stacks),
    submit: async () => {
      const names = [...dialogFields.querySelectorAll('[name="stack"]:checked')].map(box => box.value);
      if (!names.length) {
        failure(dialogError, new Error("Tick at least one stack."), false);
        return false;
      }
      const action = value(dialogFields, "action");
      const failed = [];
      for (const name of names) {
        try {
          await sendDocker("stack-action", { name, action });
        } catch (error) {
          failed.push(`${name}: ${error.message}`);
        }
      }
      setNotice([`Started for ${names.length - failed.length} of ${names.length}; their progress shows under Stacks.`, ...failed].join(" "),
        failed.length > 0);
      refreshDocker();
      return true;
    },
  });
}

function restoreDialog(revision) {
  openDialog({
    title: `Restore revision ${revision}?`,
    body: `<p class="wide">This saves revision ${revision}'s configuration as revision ${store.saved.revision + 1}.
      Nothing on the host changes until you ${agentReady() ? "apply it from Deployments" : "export and apply the new bundle"}.</p>`,
    submitLabel: "Restore",
    submit: async () => {
      try {
        const saved = await sendJSON(`/api/revisions/${revision}/restore`, "POST", { revision: store.saved.revision });
        applySaved(saved, `Restored revision ${revision}.`);
        return true;
      } catch (error) {
        failure(dialogError, error);
        return false;
      }
    },
  });
}

async function preview(file) {
  const target = view.querySelector("#preview");
  const buttons = view.querySelectorAll('[data-action="preview"]');
  buttons.forEach(item => { item.disabled = true; });
  try {
    const contents = await (await request(`/api/artifacts/${encodeURIComponent(file)}`)).text();
    const title = document.createElement("h3");
    title.textContent = file;
    const code = document.createElement("pre");
    code.textContent = contents;
    target.replaceChildren(title, code);
    target.hidden = false;
  } catch (error) {
    showError(error);
  } finally {
    buttons.forEach(item => { item.disabled = false; });
  }
}

async function refreshHostPreservingForm() {
  const form = view.querySelector("form[data-form]");
  const values = form ? Object.fromEntries(new FormData(form)) : {};
  try {
    store.host = await getJSON("/api/host?refresh=1");
  } catch (error) {
    showError(error);
    return;
  }
  render();
  const next = view.querySelector("form[data-form]");
  const restore = names => {
    for (const name of names) {
      const input = next?.querySelector(`[name="${CSS.escape(name)}"]`);
      if (input) input.value = values[name];
    }
  };
  const names = Object.keys(values).filter(name => name !== "type" && name !== "inbound");
  restore(names.filter(name => !name.startsWith("guest-ip-")));
  const inbound = values.inbound && next?.querySelector(`[name="inbound"][value="${CSS.escape(values.inbound)}"]`);
  if (inbound) inbound.checked = true;
  if (next && values.type) {
    showType(next, values.type);
    refreshSummary(next);
    updateReaddress(next);
    restore(names.filter(name => name.startsWith("guest-ip-")));
  }
  pageValidator?.run();
  setNotice("Host settings detected again.");
}

function useDetected() {
  const form = view.querySelector("form[data-form]");
  const route = store.host?.defaultRoute;
  if (!form || !route) return;
  form.querySelector('[name="wanInterface"]').value = route.interface;
  if (route.address) form.querySelector('[name="ingressAddress"]').value = route.address;
  refreshSummary(form);
  pageValidator?.schedule("wanInterface");
  pageValidator?.schedule("ingressAddress");
}

// ---------- signing in and the account

function showSignIn(stage) {
  document.body.classList.add("signed-out");
  clearTimeout(statusTimer);
  clearInterval(countdown);
  if (dialog.open) dialog.close();
  $("#pending").hidden = true;
  setNotice();
  pageValidator?.cancel();
  pageValidator = null;
  view.innerHTML = signInPage(stage, store.session?.oidc);
  view.querySelector("input")?.focus();
}

// A request found the session gone: ask to sign in again, keeping nothing on screen.
window.addEventListener("kvmedge:sign-in", () => {
  if (document.body.classList.contains("signed-out")) return;
  store.session = { ...store.session, signedIn: false, stage: null };
  showSignIn(null);
});

async function submitSignIn(form) {
  const box = form.querySelector(".form-error");
  const submit = form.querySelector('[type="submit"]');
  box.hidden = true;
  submit.disabled = true;
  let message = "";
  try {
    if (form.dataset.stage === "password") {
      const result = await sendJSON("/api/session", "POST", {
        username: value(form, "username"), password: form.querySelector('[name="password"]').value,
      });
      if (result.stage === "second-factor") {
        showSignIn("second-factor");
        return;
      }
    } else {
      const result = await sendJSON("/api/session/verify", "POST", { code: value(form, "code") });
      if (result.usedRecovery) {
        message = `You used a recovery code. ${result.recoveryLeft} left; make new ones under Remote access if you're running low.`;
      }
    }
    await load();
    if (message) setNotice(message);
  } catch (error) {
    if (form.isConnected) failure(box, error);
  } finally {
    if (submit.isConnected) submit.disabled = false;
  }
}

async function signOut() {
  await sendJSON("/api/session/end", "POST", {}).catch(() => {});
  await load();
}

async function refreshSession() {
  try {
    store.session = await getJSON("/api/session");
  } catch {
    return;
  }
  if (safeToRender()) render();
  else renderSidebarFoot();
}

function renderSidebarFoot() {
  const foot = $("#sidebar-foot");
  const session = store.session;
  if (!session?.account) {
    foot.innerHTML = '<span class="mini-status"></span><div>Local management<small>Reach it through an SSH tunnel</small></div>';
    return;
  }
  foot.innerHTML = `<span class="mini-status${session.accessUrl ? " remote" : ""}"></span>
    <div>${esc(session.username)}<small>${esc(roleLabel(session.role))} · ${session.accessUrl ? "Remote access on" : "Through an SSH tunnel"}</small></div>
    <button class="text-button" type="button" data-action="sign-out">Sign out</button>`;
}

// Show a server's complaint beside the field it's about, or at the top otherwise.
function accountFailure(root, box, error) {
  const target = error.field && slot(root, error.field);
  if (target) setFieldMessage(target, [error.message], "error");
  else failure(box, error);
}

// Creating the account: check the username and password, then set up the
// authenticator. The account only exists once the app's code works.
async function createAccount(form) {
  const box = form.querySelector(".form-error");
  const submit = form.querySelector('[type="submit"]');
  for (const message of form.querySelectorAll(".field-msg")) message.hidden = true;
  box.hidden = true;
  submit.disabled = true;
  const password = name => form.querySelector(`[name="${name}"]`).value;
  const credentials = { username: value(form, "username"), password: password("password"), confirm: password("confirm") };
  let setup;
  try {
    setup = await sendJSON("/api/account/begin", "POST", credentials);
  } catch (error) {
    accountFailure(form, box, error);
    return;
  } finally {
    if (submit.isConnected) submit.disabled = false;
  }
  totpDialog({
    setup, title: "Set up two-factor sign-in", submitLabel: "Create account",
    send: code => sendJSON("/api/account", "POST", { ...credentials, secret: setup.secret, code }),
    message: "Account created. You're signed in.",
  });
}

// Scan the QR code and enter a code; then show the new recovery codes.
function totpDialog({ setup, title, submitLabel, send, message }) {
  openDialog({
    title, submitLabel, body: totpSetupBody(setup),
    submit: async () => {
      for (const item of dialogFields.querySelectorAll(".field-msg")) item.hidden = true;
      try {
        const result = await send(value(dialogFields, "code"));
        await refreshSession();
        render();
        showRecoveryCodes(result.recoveryCodes);
        setNotice(message);
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
      }
      return false;
    },
  });
}

function accountDialog({ title, submitLabel, path, fields, intro, done, danger = false, keepOpen = false }) {
  openDialog({
    title, submitLabel, danger,
    body: `<p class="wide">${intro}</p>${fields.map(([name, label, autocomplete]) => field({
      scope: "acct", name, label, type: "password", wide: true, autocomplete })).join("")}`,
    submit: async () => {
      for (const message of dialogFields.querySelectorAll(".field-msg")) message.hidden = true;
      const body = Object.fromEntries(fields.map(([name]) => [name, dialogFields.querySelector(`[name="${name}"]`).value]));
      try {
        const result = await sendJSON(path, "POST", body);
        await refreshSession();
        render();
        done(result);
        return !(keepOpen || result.recoveryCodes);  // The next step reuses the dialog.
      } catch (error) {
        accountFailure(dialogFields, dialogError, error);
        return false;
      }
    },
  });
}

function showRecoveryCodes(codes) {
  openDialog({ title: "Save your recovery codes", submitLabel: "I've saved them", body: recoveryCodesBody(codes),
    submit: () => true });
}

// ---------- events

const actions = {
  reload: () => { dialog.close(); load(); },
  close: () => dialog.close(),
  back: () => active?.back?.(),
  "add-vm": ({ network }) => vmDialog(null, network),
  "edit-vm": ({ id }) => vmDialog(id),
  "remove-vm": ({ id }) => removeVmDialog(id),
  "vm-power": ({ uuid, power }) => vmPower(uuid, power),
  "vm-settings": ({ uuid }) => vmSettingsDialog(uuid),
  "vm-delete": ({ uuid }) => vmDeleteDialog(uuid),
  "vm-reserve": ({ uuid, mac }) => reserveVm(uuid, mac),
  "vm-disk-add": ({ uuid }) => diskAddDialog(uuid),
  "vm-host-disk": ({ uuid }) => hostDiskDialog(uuid),
  "vm-host-usb": ({ uuid }) => hostUsbDialog(uuid),
  "vm-host-pci": ({ uuid }) => hostPciDialog(uuid),
  "pci-reattach": ({ address }) => pciReattach(address),
  "vm-hostdev": ({ uuid, do: action, key }) => hostdevChange(uuid, action, key),
  "fw-toggle": ({ on }) => firewallToggle(on),
  "fw-log": ({ on }) => firewallLogging(on),
  "fw-rule": ({ id, protocol, port }) => firewallRuleDialog({ id, protocol, port }),
  "fw-rule-remove": ({ id }) => firewallRuleRemove(id),
  "fw-restrict": ({ id, on }) => firewallRestrict(id, on),
  "fw-vm-rule": ({ id, guest }) => firewallVmRuleDialog({ id, guest }),
  "fw-vm-rule-remove": ({ id }) => firewallRemove("vmRules", id),
  "fw-net-rule": ({ id }) => firewallNetworkRuleDialog({ id }),
  "fw-net-rule-remove": ({ id }) => firewallRemove("networkRules", id),
  "snapshot-create": ({ uuid }) => snapshotCreateDialog(uuid),
  "vm-definition": async ({ uuid }) => {
    try {
      store.vmDefinitions[uuid] = await getJSON(`/api/vms/${encodeURIComponent(uuid)}/definition`);
    } catch (error) {
      store.vmDefinitions[uuid] = { error: error.message };
    }
    if (safeToRender()) render();
  },
  "snapshot-revert": ({ uuid, name }) => snapshotRevertDialog(uuid, name),
  "snapshot-delete": ({ uuid, name }) => snapshotDeleteDialog(uuid, name),
  "vm-disk-resize": ({ uuid, target }) => diskResizeDialog(uuid, target),
  "vm-disk-move": ({ uuid, target }) => diskMoveDialog(uuid, target),
  "vm-clone": ({ uuid }) => cloneDialog(uuid),
  "volume-copy": ({ pool, name, format }) => volumeCopyDialog(pool, name, format),
  "vm-disk-detach": ({ uuid, target }) => diskDetachDialog(uuid, target),
  "vm-cdrom": ({ uuid, target }) => cdromDialog(uuid, target),
  "vm-disk-settings": ({ uuid, target }) => diskSettingsDialog(uuid, target),
  "vm-cdrom-remove": ({ uuid, target }) => sendVm(uuid, "cdrom-remove", { target })
    .then(answer => { store.storage = null; setNotice([`Removed the CD-ROM drive ${target}.`, ...answer.notes].join(" ")); render(); })
    .catch(error => showError(error)),
  "vm-boot-first": ({ uuid, key }) => {
    const vm = vmByUuid(uuid);
    if (!vm) return;
    const order = [key, ...bootKeys(vm).filter(item => item !== key)];
    // A VM booted by kind lists only some devices: its disks follow, so it still starts from one.
    for (const disk of vm.disks.filter(item => item.device === "disk")) {
      if (!order.includes(`disk:${disk.target}`)) order.push(`disk:${disk.target}`);
    }
    const name = vm.disks.find(disk => `disk:${disk.target}` === key)?.source.path?.split("/").at(-1) || key.split(":").slice(1).join(":");
    sendVm(uuid, "boot", { order: order.slice(0, 8) })
      .then(answer => { setNotice([`${vm.name} now boots from ${name} first.`, ...answer.notes].join(" ")); render(); })
      .catch(error => showError(error));
  },
  "vm-eject": ({ uuid, target }) => sendVm(uuid, "cdrom", { target, pool: null, name: null })
    .then(answer => { setNotice([`Ejected the disc from ${target}.`, ...answer.notes].join(" ")); render(); })
    .catch(error => showError(error)),
  "vm-nic-add": ({ uuid }) => nicDialog(uuid),
  "vm-nic-move": ({ uuid, mac }) => nicDialog(uuid, mac),
  "vm-nic-remove": ({ uuid, mac }) => nicRemoveDialog(uuid, mac),
  "vm-nic-settings": ({ uuid, mac }) => nicSettingsDialog(uuid, mac),
  "vm-boot-order": ({ uuid }) => bootOrderDialog(uuid),
  "vm-boot-once": ({ uuid }) => bootOnceDialog(uuid),
  "vm-firmware": ({ uuid }) => firmwareDialog(uuid),
  "vm-cpu": ({ uuid }) => cpuDialog(uuid),
  "vm-guest": async ({ uuid, act }) => {
    const answer = await sendVm(uuid, "guest", { action: act });
    setNotice((answer.notes || []).join(" "));
    delete store.guestInfo[uuid];
    render();
  },
  "vm-memory": ({ uuid }) => memoryDialog(uuid),
  "vm-many": () => manyDialog(),
  "vm-start-order": () => startOrderDialog(),
  "order-move": ({ uuid, by }) => {
    const item = dialogFields.querySelector(`[data-order-item="${CSS.escape(uuid)}"]`);
    const other = Number(by) < 0 ? item?.previousElementSibling : item?.nextElementSibling;
    if (!item || !other) return;
    if (Number(by) < 0) other.before(item);
    else other.after(item);
    item.querySelector(`[data-by="${by}"]`).focus();
  },
  "boot-move": ({ key, by }) => {
    const item = dialogFields.querySelector(`[data-boot-item="${CSS.escape(key)}"]`);
    const other = Number(by) < 0 ? item?.previousElementSibling : item?.nextElementSibling;
    if (!item || !other) return;
    if (Number(by) < 0) other.before(item);
    else other.after(item);
    item.querySelector(`[data-by="${by}"]`).focus();
  },
  "vm-device-add": ({ uuid }) => deviceAddDialog(uuid),
  "vm-device": ({ uuid, kind, do: action, model, tag }) => deviceDialog(uuid, kind, action, { model, tag }),
  "vm-clipboard": ({ uuid, enabled }) => sendVm(uuid, "clipboard", { enabled: enabled !== "false" })
    .then(answer => {
      setNotice([enabled === "false" ? "Removed the clipboard agent." : "Added the clipboard agent.", ...answer.notes].join(" "));
      render();
    })
    .catch(error => showError(error)),
  "nic-generate-mac": () => {
    const input = dialogFields.querySelector('[name="newMac"]');
    if (input) input.value = randomMac();
  },
  "pool-add": () => poolDialog(),
  "docker-refresh": () => refreshDocker(),
  "docker-container": ({ id, do: action }) => containerAction(id, action),
  "docker-logs": ({ id }) => logsDialog(id),
  "docker-logs-download": () => downloadLogs(),
  "docker-processes": ({ id }) => processesDialog(id),
  "docker-image-detail": ({ image }) => imageDetailDialog(image),
  "docker-image-tag": ({ image, label }) => imageTagDialog(image, label),
  "docker-image-updates": () => checkImageUpdates(),
  "docker-push": ({ image }) => pushDialog(image),
  "docker-registry-login": () => registryLoginDialog(),
  "docker-registry-logout": ({ server }) => registryLogoutDialog(server),
  "docker-registry-tags": ({ server }) => registryTagsDialog(server),
  "docker-registry-test": ({ server }) => sendDocker("registry-test", { server })
    .then(answer => setNotice(answer.message)).catch(showError),
  "docker-pull-update": ({ reference }) => sendDocker("pull", { reference })
    .then(() => { setNotice(`Pulling ${reference}. Its progress shows under Images.`); delete store.dockerUpdates?.[reference]; render(); refreshDocker(); })
    .catch(showError),
  "docker-container-new": () => containerCreateDialog(),
  "docker-network-new": () => networkCreateDialog(),
  "docker-network-connect": ({ network }) => networkConnectDialog(network),
  "docker-network-disconnect": ({ network, container }) => {
    const name = containerById(container)?.name || "the container";
    dockerDialog({
      title: `Disconnect ${name} from ${network}?`, submitLabel: "Disconnect",
      body: `<p class="wide">${esc(name)} can no longer reach containers on ${esc(network)}, or be reached by them.</p>`,
      send: () => sendDocker("network-disconnect", { network, container }),
    });
  },
  "docker-network-remove": ({ network }) => dockerDialog({
    title: `Remove ${network}?`, submitLabel: "Remove", danger: true,
    body: `<p class="wide">No container is on it. Containers made later can't choose it.</p>`,
    send: () => sendDocker("network-remove", { name: network }),
  }),
  "docker-volume-new": () => volumeCreateDialog(),
  "docker-volume-usage": () => measureVolumes(),
  "docker-volume-remove": ({ name }) => {
    dockerDialog({
      title: `Delete the volume ${name}?`, submitLabel: "Delete", danger: true,
      body: `<p class="wide">No container uses it. Its files are deleted with it, and can't be got back.</p>${REVIEW_LOADING}`,
      send: () => sendDocker("volume-remove", reviewed({ name })),
    });
    startReview("/api/docker/volume-remove", () => ({ name }));
  },
  "docker-container-clone": ({ id }) => containerCloneDialog(id),
  "docker-container-edit": ({ id }) => containerEditDialog(id),
  "docker-container-update": ({ id }) => containerUpdateDialog(id),
  "docker-container-rename": ({ id }) => containerRenameDialog(id),
  "docker-container-rollback": ({ id }) => containerRollbackDialog(id),
  "container-publish-locally": () => containerPublishLocally(),
  "docker-detail-refresh": ({ id }) => loadContainerDetail(id, store.containerDetail?.container?.revealed),
  "docker-detail-reveal": ({ id }) => loadContainerDetail(id, true),
  "docker-detail-hide": ({ id }) => loadContainerDetail(id),
  "docker-pull": () => pullDialog(),
  "docker-build": () => buildDialog(),
  catalog: () => catalogDialog(),
  "catalog-use": ({ id }) => {
    dialog.addEventListener("close", () => catalogUseDialog(id), { once: true });
    dialog.close();
  },
  "catalog-remove": async ({ id }) => {
    try {
      const answer = await sendJSON("/api/catalog/remove", "POST", { id });
      showCatalog(answer.templates);
      setNotice("Removed the template. Stacks made from it aren't touched.");
    } catch (error) {
      failure(dialogError, error, false);
    }
  },
  "docker-builder-create": async () => {
    try {
      setNotice("Creating a builder for several platforms. This can take a minute.");
      await sendDocker("builder-create", {});
      setNotice("Created a builder for several platforms.");
      if (dialog.open) dialog.close();
      buildDialog();
    } catch (error) {
      showError(error);
    }
  },
  "docker-image-remove": ({ image, label }) => dockerDialog({
    title: `Remove ${label}?`, submitLabel: "Remove", danger: true,
    body: '<p class="wide">The image is deleted from this host. Pull it again to use it.</p>',
    send: () => sendDocker("image-remove", { image }).then(answer => ({ ...answer, message: `Removed ${label}.` })),
  }),
  "docker-prune": ({ what }) => {
    dockerDialog({
      title: { images: "Remove unnamed images?", "unused-images": "Remove unused images?", "build-cache": "Clear the build cache?" }[what]
        || "Remove stopped containers?", submitLabel: "Remove", danger: true,
      body: `<p class="wide">${{
        images: "Images without a name that no container uses are deleted: usually old versions left behind by pulls and builds.",
        "unused-images": "Every image no container uses, even a stopped one, is deleted, named or not. Ones you need again are pulled again.",
        "build-cache": "Docker's cache of build steps is deleted, but for what a build is using now. Later builds take longer.",
      }[what] || "Every stopped container is deleted with its own files. Volumes are kept."}</p>${REVIEW_LOADING}`,
      send: () => sendDocker("prune", reviewed({ what })),
    });
    startReview("/api/docker/prune", () => ({ what }));
  },
  "backup-passphrase": () => passphraseDialog(),
  "backup-destination": ({ id }) => destinationDialog(id || null),
  "backup-host-keys": () => hostKeysCheck(),
  "backup-destination-test": ({ id }) => sendBackups("destinations/test", { id })
    .then(answer => { setNotice(answer.notes.join(" ")); render(); })
    .catch(error => showError(error)),
  "backup-destination-remove": ({ id }) => backupDialog({
    title: `Remove ${destinationById(id)?.name}?`, danger: true, submitLabel: "Remove",
    body: '<p class="wide">KVM Edge stops using this destination and forgets its settings and key. Backups already there stay.</p>',
    send: () => sendBackups("destinations/remove", { id }), done: () => "Removed the destination.",
  }),
  "backup-schedule": ({ id }) => (store.vms ? scheduleDialog(id || null) : refreshVms().then(() => scheduleDialog(id || null))),
  "backup-schedule-remove": ({ id }) => sendBackups("schedules/remove", { id })
    .then(answer => { setNotice(["Removed the schedule.", ...answer.notes].join(" ")); render(); })
    .catch(error => showError(error)),
  "backup-run": ({ uuid, stack }) => runBackupDialog(uuid || null, stack || null),
  "backup-stack-info": ({ destination, name }) => backupStackInfoDialog(destination, name),
  "backup-volume": ({ name }) => backupVolumeDialog(name),
  "docker-stack-backup-settings": ({ name }) => saveStackBackupSettings(name),
  "backup-restore-volume": ({ destination, name }) => backupRestoreVolumeDialog(destination, name),
  "backup-restore-stack": ({ destination, name }) => backupRestoreStackDialog(destination, name),
  "backup-replace-stack": ({ destination, name }) => backupReplaceStackDialog(destination, name),
  "backup-rehearse-stack": ({ destination, name }) => backupRehearseStackDialog(destination, name),
  "backup-verify": ({ destination, name }) => backupVerifyDialog(destination, name),
  "audit-refresh": () => refreshAudit(),
  "audit-more": () => refreshAudit(true),
  "audit-clear": () => filterAudit({}),
  "audit-related": ({ id }) => {
    if (dialog.open) dialog.close();
    if (currentPage() === "audit") return filterAudit({ q: id });
    store.auditFilters = { q: id };
    store.audit = null;
    location.hash = "#audit";
  },
  "task-cancel": async ({ task }) => {
    try {
      store.tasks = await sendJSON("/api/tasks/cancel", "POST", { id: task });
      setNotice("Cancelling.");
    } catch (error) {
      showError(error);
    }
    render();
    scheduleTasks();
  },
  "backup-cancel": ({ job }) => sendBackups("cancel", { job })
    .then(() => { setNotice("Cancelling."); render(); })
    .catch(error => showError(error)),
  "backup-list": ({ id }) => listBackups(id),
  "backup-restore": ({ destination, name }) => backupRestoreDialog(destination, name),
  "backup-delete": ({ destination, name }) => backupDeleteDialog(destination, name),
  "backup-workdir": () => workDirDialog(),
  "backup-alerts": () => alertsDialog(),
  "alerts-watch": () => watchDialog(),
  "alerts-rule": ({ index }) => ruleDialog(index),
  "alerts-rule-remove": ({ index }) => {
    const rules = store.alerts.settings.rules.filter((_, at) => at !== Number(index));
    return sendAlerts("settings", alertSettings({ rules }), "Removed the threshold.");
  },
  "alerts-silence": ({ key, hours }) => sendAlerts("silence", { key: key || null, hours: Number(hours) },
    Number(hours) ? `Silenced for ${hours === "24" ? "a day" : `${hours} hour${hours === "1" ? "" : "s"}`}.` : "The silence ended."),
  "backup-alerts-test": () => sendBackups("alerts/test", {})
    .then(answer => { setNotice(answer.message); render(); })
    .catch(error => { showError(error); refreshBackups(); }),
  "pool-remove": ({ name }) => poolRemoveDialog(name),
  "pool-start": ({ name }) => sendStorage("/api/storage/pools/start", { name })
    .then(() => { setNotice(`Started pool ${name}.`); render(); })
    .catch(error => showError(error)),
  "pool-stop": ({ name }) => sendStorage("/api/storage/pools/stop", { name })
    .then(() => { setNotice(`Stopped pool ${name}. Start it again here, or it starts with the host.`); render(); })
    .catch(error => showError(error)),
  "pool-refresh": ({ name }) => sendStorage("/api/storage/pools/refresh", { name })
    .then(() => { setNotice(`Rescanned pool ${name}.`); render(); })
    .catch(error => showError(error)),
  "pool-create": ({ name }) => sendStorage("/api/storage/pools", { name })
    .then(() => { setNotice(`Created storage pool ${name}.`); render(); })
    .catch(error => showError(error)),
  "volume-new": ({ pool }) => volumeDialog(pool),
  "cloud-image": ({ image }) => sendStorage("/api/storage/cloud-image", { image })
    .then(() => { showImages(); scheduleStorage(); })
    .catch(error => showError(error)),
  "apply-start": ({ uuid }) => {
    store.startAfterApply = uuid;
    applyDialog();
  },
  "volume-delete": ({ pool, name }) => volumeDeleteDialog(pool, name),
  "storage-download": ({ pool }) => downloadDialog(pool),
  "download-virtio": ({ url }) => {
    const input = dialogFields.querySelector('[name="url"]');
    if (!input) return;
    input.value = url;
    dialogFields.querySelector('[name="filename"]').value = "virtio-win.iso";
    input.focus();
  },
  "volume-checksum": ({ pool, name }) => sendStorage("/api/storage/checksum", { pool, name })
    .then(() => { setNotice(`Working out the SHA-256 of ${name}. Compare it with the one its publisher lists.`); render(); })
    .catch(error => showError(error)),
  "volume-checksum-show": ({ path, name }) => {
    const known = store.storage?.checksums?.[path];
    if (!known) return;
    openDialog({ title: `SHA-256 of ${name}`,
      body: `<p class="wide"><code class="checksum-full">${esc(known.sha256)}</code></p>
        <p class="wide dialog-note">${known.how === "checked against the one given"
          ? "It matched the checksum given when it was downloaded."
          : `${esc(known.how[0].toUpperCase() + known.how.slice(1))}. Compare it with the one on the download page.`}</p>` });
  },
  "storage-upload": ({ pool }) => uploadDialog(pool),
  "storage-cancel": ({ job }) => sendStorage("/api/storage/jobs/cancel", { job })
    .then(() => render()).catch(error => showError(error)),
  "docker-stack-new": () => stackDialog(),
  "docker-stack-edit": ({ name }) => editStack(name),
  "docker-stack-edit-cancel": () => { store.stackDraft = null; render(); },
  "docker-stack-check": () => checkStack(),
  "docker-stack-diff": ({ name, older, newer }) => stackDiffDialog(name, Number(older), Number(newer)),
  "docker-stack-rollback": ({ name, revision }) => stackRollbackDialog(name, Number(revision)),
  "docker-stack-adopt": ({ name }) => stackAdoptDialog(name),
  "docker-stack-git": ({ name }) => gitDialog(name || null),
  "docker-stack-git-check": ({ name }) => gitCheckDialog(name),
  "docker-stack-git-unlink": ({ name }) => gitUnlinkDialog(name),
  "docker-stack-service": ({ name, service }) => serviceDialog(name, service),
  "docker-stack-page-save": ({ then }) => saveStack(then),
  "stack-page-publish-locally": () => stackPagePublishLocally(),
  "stack-tab": ({ tab }) => { store.stackDraft.tab = tab; render(); view.querySelector("[data-stack-editor] textarea:not([hidden])")?.focus(); },
  "docker-stack-remove": ({ name }) => stackRemoveDialog(name),
  "docker-stack-delete-kept": ({ id, name }) => stackDeleteKeptDialog(id, name),
  "docker-stack-restore": ({ id }) => {
    sendDocker("stack-restore", { id })
      .then(answer => { setNotice(answer.message); render(); refreshDocker(); })
      .catch(error => showError(error));
  },
  "stack-publish-locally": () => stackPublishLocally(),
  "docker-stack-action": ({ name, do: action }) => {
    if (action === "stop") {
      dockerDialog({
        title: `Stop ${name}?`, submitLabel: "Stop",
        body: `<p class="wide">Its containers stop, and stay until it's started again.</p>`,
        send: () => sendDocker("stack-action", { name, action }),
      });
      return;
    }
    sendDocker("stack-action", { name, action })
      .then(answer => { setNotice(answer.message); render(); refreshDocker(); })
      .catch(error => showError(error));
  },
  "docker-website": ({ port }) => exposeForm({ guestId: HOST_TARGET, service: "web", port: Number(port) }),
  expose: ({ guest, service, mode }) => {
    if (service) exposeForm({ guestId: guest, service });
    else exposeDialog({ guestId: guest, mode });
  },
  "pick-service": ({ service }) => {
    const context = active.context;
    exposeForm({ guestId: context.guestId, service, back: () => exposeDialog(context) });
  },
  "edit-rule": ({ kind, id }) => exposeForm({ editKind: kind, editId: id }),
  "remove-rule": ({ kind, id }) => removeRuleDialog(kind, id),
  "renew-origin": ({ name }) => renewOriginDialog(name),
  "add-record": ({ network }) => {
    if (networkById(network)?.domain) recordDialog(network);
    else domainDialog(network);
  },
  "edit-record": ({ id }) => recordDialog(null, id),
  "edit-domain": ({ network }) => domainDialog(network),
  "add-network": () => {
    newNetwork = null;
    location.hash = "#network/new";
  },
  "remove-network": ({ id }) => removeNetworkDialog(id),
  "remove-record": ({ id }) => removeRecordDialog(id),
  "dns-connect": connectDnsDialog,
  "dns-disconnect": disconnectDnsDialog,
  "dns-update": dnsChangesDialog,
  "generate-mac": () => {
    dialogFields.querySelector('[name="mac"]').value = randomMac();
    active.validator?.schedule("mac");
  },
  "use-detected": useDetected,
  "detect-public": async () => {
    try {
      store.router = await sendJSON("/api/router/detect", "POST", {});
      const lookup = store.router.public;
      setNotice(lookup?.error || (lookup?.address ? `The internet sees this host as ${lookup.address}.` : ""), Boolean(lookup?.error));
      await followServer();
      showRouter();
    } catch (error) {
      showError(error);
    }
  },
  "router-check": async () => {
    try {
      store.router = await sendJSON("/api/router/check", "POST", {});
      const live = store.router.router;
      setNotice(live?.error ? `UPnP: ${live.error}` : "Checked the router.", Boolean(live?.error));
      showRouter();
    } catch (error) {
      showError(error);
    }
  },
  "dns-follow": async () => {
    const box = view.querySelector('[data-action="dns-follow"]');
    try {
      store.publicDns = await sendJSON("/api/dns/provider/follow", "POST", { follow: box.checked });
      setNotice(box.checked ? "Records now follow the public address when it changes." : "Records now wait for your review when the public address changes.");
    } catch (error) {
      box.checked = !box.checked;
      showError(error);
    }
  },
  "host-refresh": refreshHostPreservingForm,
  "status-refresh": async () => {
    await Promise.allSettled([refreshDns(true), refreshStatus(true)]);
    if (safeToRender()) render();
  },
  "host-power": ({ power }) => hostPowerDialog(power),
  "usage-range": ({ range }) => chooseUsage({ usageRange: range }),
  "usage-of": ({ key }) => {  // From a VM's page: its usage over time, on the Host page.
    store.usageKey = key;
    location.hash = "#host/usage";
  },
  "usage-show": ({ key }) => {
    chooseUsage({ usageKey: key });
    view.querySelector(".usage-controls")?.scrollIntoView({ block: "start" });
  },
  "topology-refresh": async () => {
    store.topology = null;
    const reading = refreshTopology(true);  // Started first, so the redraw doesn't start one without refresh.
    render();
    await reading;
  },
  "hardware-refresh": async () => {
    store.hardware = null;
    render();
    await refreshHardware();
  },
  "disk-health-refresh": async () => {
    const reading = refreshDiskHealth(true);  // Before render, which would start an ordinary reading.
    store.diskHealth = null;
    render();
    await reading;
  },
  "capabilities-refresh": async () => {
    store.system = null;
    store.ownCopies = null;
    store.capabilities = null;
    render();
    await Promise.allSettled([refreshCapabilities(true), refreshHealth()]);
  },
  "dns-refresh": async () => {
    try {
      await refreshDns(true);
      render();
    } catch (error) {
      showError(error);
    }
  },
  preview: ({ file }) => preview(file),
  apply: applyDialog,
  confirm: ({ revision }) => agentAction("/api/confirm", { revision: Number(revision) },
    () => setNotice(`Changes kept. Revision ${revision} is applied.`)),
  rollback: () => agentAction("/api/rollback", {}, status => reportOutcome(status.lastResult?.message || "Rolled back.")),
  "plan-refresh": () => {
    forgetPlan();
    render();
  },
  restore: ({ revision }) => restoreDialog(Number(revision)),
  "config-export": () => configExportDialog(),
  "config-import": () => configImportDialog(),
  "schedule-edit": ({ id }) => actionScheduleDialog(id || null),
  "schedule-remove": ({ id }) => scheduleRemoveDialog(id),
  "schedule-run": ({ id }) => scheduleRun(id),
  "stacks-many": () => stacksManyDialog(),
  "host-network-refresh": () => refreshHostNetwork(),
  "host-net-edit": ({ kind, name }) => hostNetDeviceDialog(kind, name || null),
  "host-net-remove": ({ kind, name }) => hostNetRemove(kind, name),
  "host-net-review": () => hostNetReview(),
  "host-net-discard": () => {
    store.hostNetDraft = null;
    render();
  },
  "host-network-confirm": () => hostNetDecide("confirm"),
  "host-network-rollback": () => hostNetDecide("rollback"),
  "metrics-token": ({ change }) => metricsTokenDialog(change),
  "sign-out": signOut,
  "user-invite": () => inviteDialog(),
  "token-create": () => tokenCreateDialog(),
  "oidc-signin": () => providerGo("signin"),
  "oidc-link": () => providerGo("link"),
  "oidc-settings": () => providerDialog(),
  "oidc-remove": () => providerRemoveDialog(),
  "oidc-unlink-own": () => providerUnlink(null),
  "oidc-unlink-user": ({ username }) => providerUnlink(username),
  "token-rotate": ({ id, name }) => tokenRotateDialog(id, name),
  "token-revoke": ({ id, name }) => tokenRevokeDialog(id, name),
  "user-role": ({ username, role }) => userRoleDialog(username, role),
  "user-remove": ({ username }) => userRemoveDialog(username),
  "invite-withdraw": ({ id, username }) => withdrawInvite(id, username),
  "invite-leave": () => leaveInvite(),
  "sign-in-restart": async () => {
    await sendJSON("/api/session/end", "POST", {}).catch(() => {});
    showSignIn(null);
  },
  "change-password": () => accountDialog({
    title: "Change password", submitLabel: "Change password", path: "/api/account/password",
    fields: [["password", "Current password", "current-password"], ["newPassword", "New password", "new-password"],
      ["confirm", "New password again", "new-password"]],
    intro: "Other browsers signed in to KVM Edge will be signed out.",
    done: () => setNotice("Password changed."),
  }),
  "delete-account": () => accountDialog({
    title: "Remove the account?", submitLabel: "Remove account", danger: true, path: "/api/account/delete",
    fields: [["password", "Password", "current-password"]],
    intro: "You're signed out, and can't sign in with it again. If it's the only account, KVM Edge goes back to answering only on its local address, without sign-in.",
    done: result => {
      if (!result.signedIn) load();
      setNotice("Your account is removed.");
    },
  }),
  "totp-move": () => accountDialog({
    title: "Move to a new phone", submitLabel: "Continue", path: "/api/account/totp/start",
    fields: [["password", "Password", "current-password"]],
    intro: "Set up KVM Edge in the authenticator app on your new phone. Until you finish, your current phone keeps working.",
    keepOpen: true,
    done: setup => totpDialog({
      setup, title: "Move to a new phone", submitLabel: "Switch phones",
      send: code => sendJSON("/api/account/totp/finish", "POST", { code }),
      message: "Two-factor sign-in moved to your new phone. Your old phone's codes and the old recovery codes no longer work.",
    }),
  }),
  "recovery-codes": () => accountDialog({
    title: "New recovery codes", submitLabel: "Make new codes", path: "/api/account/recovery",
    fields: [["password", "Password", "current-password"]],
    intro: "Your current recovery codes stop working.",
    done: result => showRecoveryCodes(result.recoveryCodes),
  }),
  "copy-codes": async ({ codes }) => {
    const target = dialogFields.querySelector('[data-action="copy-codes"]');
    try {
      await navigator.clipboard.writeText(codes);
      target.textContent = "Copied";
    } catch {
      target.textContent = "Select and copy them yourself";
    }
  },
};

document.addEventListener("click", event => {
  const target = event.target.closest("[data-action]");
  if (target && Object.hasOwn(actions, target.dataset.action)) actions[target.dataset.action](target.dataset);
});

view.addEventListener("submit", event => {
  const form = event.target.closest?.("[data-shell-options]");
  if (!form) return;
  event.preventDefault();
  const id = form.dataset.shellOptions;
  const field = name => form.querySelector(`[name="${name}"]`).value.trim();
  store.shellOptions = { ...store.shellOptions,
    [id]: { shell: field("shell"), user: field("user"), workDir: field("workDir"), session: shellOptions(id).session + 1 } };
  render();
});

// A stack's files being edited on its page are kept as they're typed, so a redraw doesn't lose them.
view.addEventListener("input", event => {
  const editor = event.target.closest?.("[data-stack-editor]");
  if (!editor || !store.stackDraft || !(event.target.name in STACK_DRAFT_FIELDS)) return;
  store.stackDraft[event.target.name] = event.target.value;
});
view.addEventListener("change", event => {
  const editor = event.target.closest?.("[data-stack-editor]");
  if (!editor || !store.stackDraft || event.target.name !== "profile") return;
  store.stackDraft.profiles = [...editor.querySelectorAll('[name="profile"]:checked')].map(box => box.value);
});

view.addEventListener("change", event => {
  if (event.target.name === "usageOf") chooseUsage({ usageKey: event.target.value });
});

// The usage charts' readout: the crosshair follows the pointer, or the arrow keys once a chart has focus.
view.addEventListener("pointermove", event => {
  const plot = event.target.closest?.(".usage-plot");
  if (plot) chartReadout(plot, chartIndexAt(plot, event.clientX));
});
view.addEventListener("pointerout", event => {
  const plot = event.target.closest?.(".usage-plot");
  if (plot && !plot.contains(event.relatedTarget) && document.activeElement !== plot) chartReadout(plot, null);
});
view.addEventListener("focusin", event => {
  if (event.target.classList?.contains("usage-plot")) chartReadout(event.target, chartIndexAt(event.target, Infinity));
});
view.addEventListener("focusout", event => {
  if (event.target.classList?.contains("usage-plot")) chartReadout(event.target, null);
});
view.addEventListener("keydown", event => {
  const plot = event.target.classList?.contains("usage-plot") ? event.target : null;
  if (!plot) return;
  const now = Number(plot.dataset.index ?? 0);
  const step = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10 }[event.key];
  if (step === undefined && event.key !== "Home" && event.key !== "End") return;
  event.preventDefault();
  chartReadout(plot, event.key === "Home" ? 0 : event.key === "End" ? chartIndexAt(plot, Infinity) : now + step);
});

dialogFields.addEventListener("change", event => {
  if (event.target.name === "firmware") {
    const uuid = currentPage() === "guests" ? pageArgument().split("/")[0] : null;
    const vm = uuid && vmByUuid(uuid);
    if (vm) syncFirmware(vm);
  }
});

dialogFields.addEventListener("input", event => {
  if (event.target.dataset?.serverInvalid !== undefined) {
    event.target.removeAttribute("aria-invalid");
    delete event.target.dataset.serverInvalid;
  }
  if (event.target.name === "domain") showAlias(event.target.value);
  active?.validator?.schedule(event.target.name);
});

// Keep the website dialog's redirect label naming the other hostname.
function showAlias(domain) {
  const label = dialogFields.querySelector("[data-alias]");
  if (label) label.textContent = wwwAlias(normalizeDomain(domain)) || "the www name";
}

// Website options that change other fields in the dialog.
function websiteOption(input) {
  if (input.name === "upstreamHttps") {
    const port = dialogFields.querySelector('[name="targetPort"]');
    const swap = input.checked ? { 80: "443" } : { 443: "80" };
    if (swap[port.value.trim()]) port.value = swap[port.value.trim()];
    active?.validator?.schedule("targetPort");
  }
  if (input.name === "basicAuth") {
    const fields = dialogFields.querySelector(".auth-fields");
    fields.hidden = !input.checked;
    if (input.checked) fields.querySelector("input").focus();
  }
}

// Typing the host's name to restart it: reviewed again a moment after typing stops.
let reviewTyping = null;
dialogFields.addEventListener("input", event => {
  if (!active?.context?.hostPower || event.target.name !== "hostname") return;
  clearTimeout(reviewTyping);
  reviewTyping = setTimeout(() => {
    const review = active?.context?.review;
    if (review && JSON.stringify(review.payload()) !== review.last) runReview();
  }, 300);
});

dialogFields.addEventListener("change", event => {
  // An option that changes what a reviewed change does: preview it again.
  const review = active?.context?.review;
  if (review && JSON.stringify(review.payload()) !== review.last) runReview();
  if (active?.context?.stackRemove && ["volumes", "files"].includes(event.target.name)) {
    dialogFields.querySelector('[data-field="confirmName"]').hidden = !checked(dialogFields, "volumes")
      && !checked(dialogFields, "files");
  }
  if (active?.context?.pool && event.target.name === "kind") showPoolKind(dialogFields);
  if (active?.context?.backupDestination && event.target.name === "kind") showDestinationKind(dialogFields);
  if (active?.context?.backupDestination && event.target.name === "provider") {
    const provider = S3_PROVIDERS[event.target.value];
    dialogFields.querySelector('[name="endpoint"]').value = provider.endpoint;
    dialogFields.querySelector('[name="region"]').value = provider.region;
  }
  if (active?.context?.schedule && ["all", "frequency"].includes(event.target.name)) showScheduleFields();
  if (active?.context?.alerts && ["webhookOn", "emailOn"].includes(event.target.name)) showAlertFields(dialogFields);
  if (active?.context?.cpu && ["mode", "layout"].includes(event.target.name)) syncCpu();
  if (active?.context?.alertRule && event.target.name === "metric") {
    dialogFields.querySelector("[data-unit]").textContent = UNITS[event.target.value];
  }
  if (active?.context?.restore && event.target.name === "how") {
    for (const part of dialogFields.querySelectorAll("[data-restore]")) part.hidden = part.dataset.restore !== event.target.value;
    $("#dialog-submit").textContent = event.target.value === "replace" ? "Replace" : "Restore";
    $("#dialog-submit").classList.toggle("danger", event.target.value === "replace");
  }
  if (event.target.name === "snapshotKeeps") {
    dialogFields.querySelector('[data-field="quiesce"]').hidden = event.target.value !== "disks";
  }
  if (event.target.name === "source") {
    dialogFields.querySelector("[data-new]").hidden = event.target.value !== "new";
  }
  const input = event.target;
  // Names in DNS record and firewall rule dialogs are free text, not hostnames.
  const tidy = active?.context?.record || active?.context?.freeText ? {}
    : { name: toHostname, mac: normalizeMac, domain: normalizeDomain };
  if (tidy[input.name] && input.value.trim()) input.value = tidy[input.name](input.value);
  if (active?.context?.record && input.name === "type") recordType(input.value);
  if (active?.context?.vm && input.name === "networkId") vmNetworkChanged(input.value);
  websiteOption(input);
  if (input.name === "libvirt" && input.value !== "") {
    const nic = active.context.candidates[Number(input.value)];
    dialogFields.querySelector('[name="name"]').value = toHostname(nic.domain);
    dialogFields.querySelector('[name="mac"]').value = nic.mac;
    // A NIC already on one of KVM Edge's networks belongs there.
    const select = dialogFields.querySelector('[name="networkId"]');
    const network = store.saved.config.networks.find(item => item.name === nic.network);
    if (select && network && select.value !== network.id) {
      select.value = network.id;
      vmNetworkChanged(network.id);
    }
    showVmMove();
    active.validator.schedule("name");
    active.validator.schedule("mac");
    return;
  }
  if (active?.context?.vm && input.name === "mac") showVmMove();
  if (active?.context?.vm && input.name === "move") active.context.vm.move = input.checked;
  active?.validator?.schedule(input.name);
});

dialog.addEventListener("cancel", event => {
  if (dialogForm.getAttribute("aria-busy") === "true") event.preventDefault();
});

dialog.addEventListener("close", () => {
  active?.validator?.cancel();
  active = null;
});

dialogForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!active?.submit || dialogForm.getAttribute("aria-busy") === "true") return;
  dialogForm.setAttribute("aria-busy", "true");
  const controls = [...dialogForm.querySelectorAll("button")];
  controls.forEach(item => { item.disabled = true; });
  try {
    if (await active.submit()) dialog.close();
  } finally {
    dialogForm.removeAttribute("aria-busy");
    controls.forEach(item => { item.disabled = false; });
    // A reviewed change waits for its (new) confirmation.
    if (active?.context?.review && !active.context.review.token) dialogSubmit.disabled = true;
  }
});

// The storage library's filter hides rows in place, so typing keeps its focus.
function filterVolumes() {
  for (const panel of view.querySelectorAll(".pool")) {
    let shown = 0;
    for (const row of panel.querySelectorAll("tr[data-volume]")) {
      row.hidden = !volumeShown({ name: row.dataset.volume, iso: Boolean(row.dataset.iso) });
      if (!row.hidden) shown += 1;
    }
    const empty = panel.querySelector(".filter-empty");
    if (empty) empty.hidden = shown > 0;
  }
}

view.addEventListener("input", event => {
  if (event.target.id === "volume-filter" || event.target.id === "volume-filter-isos") {
    volumeFilter.text = view.querySelector("#volume-filter").value;
    volumeFilter.isos = view.querySelector("#volume-filter-isos").checked;
    filterVolumes();
    return;
  }
  const form = event.target.closest("form[data-form]");
  if (!form || !pageValidator) return;
  if (event.target.name === "type") {
    switchType(form, event.target.value);
    return;
  }
  if (["ingressAddress", "publicAddressAuto"].includes(event.target.name)) syncRouterFields(form);
  if (form.dataset.form === "access" || form.dataset.form === "ingress") {
    if (event.target.name === "mode") form.dataset.type = event.target.value;
    pageValidator.schedule(event.target.name);
    return;
  }
  if (event.target.name === "subnet") followGateway(form, event.target);
  if (event.target.name === "bridge") followBridge(form, event.target);
  if (["subnet", "gateway", "bridge"].includes(event.target.name)) updateReaddress(form);
  refreshSummary(form);
  pageValidator.schedule(event.target.name);
});

view.addEventListener("submit", async event => {
  if (event.target.id === "audit-filters") {
    event.preventDefault();
    filterAudit(Object.fromEntries(new FormData(event.target)));
    return;
  }
  if (event.target.id === "sign-in-form") {
    event.preventDefault();
    submitSignIn(event.target);
    return;
  }
  if (event.target.id === "invite-form") {
    event.preventDefault();
    submitInvite(event.target);
    return;
  }
  if (event.target.dataset.account === "create") {
    event.preventDefault();
    createAccount(event.target);
    return;
  }
  const form = event.target.closest("form[data-form]");
  if (!form) return;
  event.preventDefault();
  const submit = form.querySelector('[type="submit"]');
  if (submit.disabled) return;
  submit.disabled = true;
  if (form.dataset.form === "newvm") {
    submit.textContent = "Creating…";
    try {
      await createVm(form);
    } finally {
      if (submit.isConnected) {
        submit.disabled = false;
        submit.textContent = "Create VM";
      }
    }
    return;
  }
  pageValidator?.cancel();
  if (form.dataset.form === "ingress") {
    try {
      if (await submitDraft(form, ingressDraft(form), "Ingress settings saved.")) soonFollowServer();
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
    return;
  }
  if (form.dataset.form === "access") {
    try {
      if (await submitDraft(form, accessDraft(form), "Remote access saved.")) {
        await refreshSession();
        render();  // The session knows the new address.
      }
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
    return;
  }
  const setup = form.dataset.setup !== undefined;
  const isNew = form.dataset.new !== undefined;
  try {
    const draft = networkDraft(form);
    const message = setup ? "Network saved. Next, add your first VM."
      : isNew ? `Added network ${draft.network.name}. Next, add VMs to it.` : `Saved network ${draft.network.name}.`;
    if (await submitDraft(form, draft, message)) {
      if (setup) soonFollowServer();
      if (setup || isNew) newNetwork = null;
      if (setup || isNew || pageArgument()) {
        keepNotice = true;
        location.hash = setup || isNew ? "#guests" : "#network";
      }
    }
  } finally {
    if (submit.isConnected) submit.disabled = false;
  }
});

window.addEventListener("hashchange", () => {
  if (location.hash.startsWith("#invite=")) {
    load();
    return;
  }
  if (!store.saved) return;
  store.vmDefinitions = {};  // Read again when next asked for: the VM may have changed.
  store.containerDetail = null;  // Likewise a container's detail, with any values shown hidden again.
  if (pageArgument() !== "new") newNetwork = null;
  if (keepNotice) keepNotice = false;
  else setNotice();
  render();
});

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && store.saved && currentPage() === "guests") refreshVms();
  if (!document.hidden && store.saved && currentPage() === "storage") refreshStorage();
  if (!document.hidden && store.saved && currentPage() === "backups") refreshBackups();
  if (!document.hidden && store.saved && currentPage() === "containers") refreshDocker();
  if (!document.hidden && store.saved && currentPage() === "tasks") refreshTasks();
  if (!document.hidden && store.saved && Date.now() - Date.parse(store.status?.checkedAt || 0) > STATUS_EVERY) {
    refreshStatus();
  }
});

load();
