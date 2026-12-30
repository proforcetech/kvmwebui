// Virtual machines as libvirt runs them: power, settings, disks, interfaces, and
// live use. Every value from libvirt passes through esc().

import { esc, feature, store } from "./api.js";
import { button, checkField, heading } from "./views.js";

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
  const [label, tone] = vm.savedState ? ["Saved", "warning"] : STATE_BADGES[vm.state] || STATE_BADGES.unknown;
  return `<span class="badge ${tone}"${vm.savedState ? ' title="Its memory is saved on disk: starting it carries on where it was"' : ""}>${label}</span>${vm.restartNeeded
    ? ' <span class="badge warning" title="Some changes take effect when it\'s shut down and started again">Restart needed</span>' : ""}`;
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
      if (vm.savedState) {
        return `${button("Resume", "vm-power", { ...data, power: "start" }, `primary ${small}`)}
          ${compact ? "" : `<span class="power-more">${text("Discard saved state", "discard-save", " remove")}</span>`}`;
      }
      return button("Start", "vm-power", { ...data, power: "start" }, `primary ${small}`);
    case "running":
      if (compact) return button("Shut down", "vm-power", { ...data, power: "shutdown" }, small);
      return `${button("Shut down", "vm-power", { ...data, power: "shutdown" })}
        ${button("Reboot", "vm-power", { ...data, power: "reboot" })}
        ${button("Pause", "vm-power", { ...data, power: "pause" })}
        <span class="power-more">${text("Save and stop", "save")}${text("Force reset", "reset", " remove")}${text("Force off", "forceoff", " remove")}</span>`;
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
  return `<section class="panel"><div class="panel-head"><div><h2>Use</h2><p>Updated every few seconds</p></div>
      ${button("Over time", "usage-of", { key: `vm:${vm.uuid}` }, "small")}</div>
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

// What the guest says about itself through the QEMU guest agent, and what can be asked of it.
function guestPanel(vm) {
  const running = ["running", "paused", "shutting-down"].includes(vm.state);
  const found = store.guestInfo[vm.uuid];
  const head = (text, actions = "") => `<div class="panel-head"><div><h2>Guest</h2><p>${text}</p></div>${actions}</div>`;
  if (!running) return "";
  if (!found) return `<section class="panel">${head("Asking the guest agent…")}</section>`;
  if (!found.available) return `<section class="panel">${head(esc(found.reason))}</section>`;
  if (found.agent === null) {
    return `<section class="panel">${head(`No guest agent channel. With one, and the agent installed in the guest, this shows its
      system, addresses and disks, and backups freeze its filesystems.`,
      vm.persistent ? `<div class="heading-actions">${button("Add the channel", "vm-device", { uuid: vm.uuid, kind: "agent", do: "add" }, "small")}</div>` : "")}</section>`;
  }
  if (found.agent !== "connected") {
    return `<section class="panel">${head(`The guest agent isn't answering. Install and start it in the guest: <code>sudo apt install
      qemu-guest-agent</code> on Debian or Ubuntu, or the VirtIO guest tools on Windows.`)}</section>`;
  }
  const act = (label, action, style = "small") => button(label, "vm-guest", { uuid: vm.uuid, act: action }, style);
  const addresses = found.interfaces.flatMap(nic => nic.addresses.filter(item => !item.address.startsWith("fe80:"))
    .map(item => `<code>${esc(item.address.split("/")[0])}</code> <small class="muted">${esc(nic.name)}</small>`));
  const disks = found.filesystems.filter(item => item.totalBytes).map(item => {
    const share = Math.round(item.usedBytes / item.totalBytes * 100);
    return `<div class="guest-fs"><span><code>${esc(item.mountpoint)}</code> <small class="muted">${esc(item.type || "")}</small></span>
      <span>${esc(formatBytes(item.usedBytes))} of ${esc(formatBytes(item.totalBytes))} (${share}%)</span>
      <div class="meter${share >= 90 ? " full" : ""}" role="presentation"><i data-width="${share}"></i></div></div>`;
  }).join("");
  const users = found.users.map(user => esc(user.domain ? `${user.domain}\\${user.name}` : user.name));
  return `<section class="panel">${head(found.problem ? esc(found.problem) : "As the QEMU guest agent reports it.",
      `<div class="heading-actions">${act("Shut down from inside", "shutdown")}${act("Reboot from inside", "reboot")}</div>`)}
    ${found.frozen ? `<div class="callout warn guest-frozen">Its filesystems are frozen: writes wait until they're thawed. A backup or
      snapshot that stopped part-way can leave them so. ${act("Thaw them", "thaw")}</div>` : ""}
    <dl class="details">
      ${found.os ? `<div><dt>System</dt><dd>${esc(found.os.prettyName || found.os.name || found.os.id)}${found.os.kernel
        ? ` <small class="muted">kernel ${esc(found.os.kernel)}</small>` : ""}</dd></div>` : ""}
      ${found.hostname ? `<div><dt>Host name</dt><dd><code>${esc(found.hostname)}</code></dd></div>` : ""}
      ${addresses.length ? `<div><dt>Addresses</dt><dd>${addresses.join("<br>")}</dd></div>` : ""}
      ${found.timezone ? `<div><dt>Time zone</dt><dd>${esc(found.timezone.name || "")} <small class="muted">UTC${found.timezone.offset >= 0 ? "+" : "−"}${esc(Math.abs(found.timezone.offset / 3600))}</small>
        ${act("Set its clock from the host", "sync-time")}</dd></div>` : ""}
      <div><dt>Signed in</dt><dd>${users.length ? users.join(", ") : "Nobody"}</dd></div>
    </dl>
    ${disks ? `<div class="guest-disks">${disks}</div>` : ""}</section>`;
}

function startsWithHost(vm) {
  const at = (store.startOrder?.items || []).findIndex(item => item.uuid === vm.uuid);
  if (at >= 0) return `Yes, ${at + 1}${["st", "nd", "rd"][at] || "th"} in <a href="#guests" data-action="vm-start-order">the start order</a>`;
  return vm.autostart ? "Yes" : "No";
}

function settingsPanel(vm) {
  const edit = vm.persistent ? button("Edit", "vm-settings", { uuid: vm.uuid }, "small") : "";
  return `<section class="panel"><div class="panel-head"><div><h2>Settings</h2>
      <p>${vm.persistent ? "Saved in libvirt" : "This VM only exists while it runs, so libvirt keeps no settings for it"}</p></div>${edit}</div>
    <dl class="details">
      <div><dt>vCPUs</dt><dd>${esc(vm.vcpus)}${pending(vm, "vcpus")}</dd></div>
      <div><dt>Memory</dt><dd>${esc(formatMemory(vm.memoryMiB))}${pending(vm, "memoryMiB", formatMemory)}</dd></div>
      <div><dt>Start with the host</dt><dd>${startsWithHost(vm)}</dd></div>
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
  if (source.path.startsWith("/dev/disk/")) return `<span class="badge neutral">Host disk</span> <code>${esc(source.path.split("/").at(-1))}</code>`;
  return `<code>${esc(source.path)}</code>`;
}

// Choosing a host disk or partition: free ones can be chosen; the rest say why not.
export function hostDiskBody(choices) {
  const row = item => {
    const name = `${item.partition ? "Partition" : "Disk"} ${item.name}`;
    const about = [formatBytes(item.size), item.kind, item.model, item.fsType && `${item.fsType}${item.label ? ` "${item.label}"` : ""}`]
      .filter(Boolean).map(esc).join(" · ");
    return `<label class="choice-row${item.refused ? " disabled" : ""}${item.partition ? " nested-choice" : ""}">
      <input type="radio" name="hostDisk" value="${esc(item.device)}"${item.refused ? " disabled" : ""}>
      <span><strong>${esc(name)}</strong> <small class="muted">${about}</small>
        ${item.refused ? `<small class="hint">${esc(item.refused)}</small>` : `<small class="hint"><code>${esc(item.device)}</code></small>`}
        ${item.refused ? "" : item.warnings.map(text => `<small class="hint warn-text">${esc(text)}</small>`).join("")}</span></label>`;
  };
  const free = choices.filter(item => !item.refused).length;
  return `<fieldset class="wide host-disks"><legend>Disk or partition</legend>${choices.map(row).join("")
      || '<p class="muted">The host has no disks KVM Edge can see.</p>'}</fieldset>
    ${free ? "" : '<p class="wide callout warn">Nothing is free: every disk is in use by the host or another VM.</p>'}
    ${checkField({ scope: "hd", name: "readOnly", label: "Read-only", hint: "The VM can read it, but not change it." })}
    <p class="wide dialog-note">The VM gets the device itself, by its stable name, with no copy: what it writes is on the disk
      at once, and the host can't use it while the VM has it. It isn't in KVM Edge's backups or snapshots. Detaching gives it
      back as it is.</p>`;
}

// Choosing a USB device: by its IDs (wherever it's plugged in), or by the port it's in now.
export function hostUsbBody(choices) {
  const row = item => `<label class="choice-row${item.refused && item.refusedByPort ? " disabled" : ""}" data-usb="${esc(item.name)}">
      <input type="radio" name="hostUsb" value="${esc(item.name)}" data-refused="${esc(item.refused || "")}"
        data-refused-port="${esc(item.refusedByPort || "")}"${item.refused ? " disabled" : ""}>
      <span><strong>${esc(item.label)}</strong> <small class="muted">${esc([`${item.vendorId}:${item.productId}`, item.kind,
        item.bus && `port ${item.bus}-${item.device}`].filter(Boolean).join(" · "))}</small>
        <small class="hint" data-reason>${esc(item.refused || "")}</small></span></label>`;
  return `<fieldset class="wide host-disks"><legend>USB device</legend>${choices.map(row).join("")
      || '<p class="muted">Nothing is plugged into the host\'s USB ports, apart from hubs.</p>'}</fieldset>
    ${checkField({ scope: "usb", name: "byPort", label: "Only in the port it's in now",
      hint: "Needed when two of the same device are plugged in. It isn't found again if it's moved to another port." })}
    <p class="wide dialog-note">The host stops using the device while the VM has it. If it's unplugged, the VM still starts;
      plug it in again and choose Reconnect, or restart the VM.</p>`;
}

// Choosing a PCI device: it goes with the rest of its IOMMU group, at the VM's next start.
export function hostPciBody(choices, iommu, running) {
  const row = item => `<label class="choice-row${item.refused ? " disabled" : ""}" data-pci-choice="${esc(item.address)}">
      <input type="radio" name="hostPci" value="${esc(item.address)}"${item.refused ? " disabled" : ""}>
      <span><strong>${esc(item.label)}</strong>${item.gpu ? ' <span class="badge neutral">GPU</span>' : ""}
        <small class="muted">${esc([item.address, item.className, item.driver && `driver ${item.driver}`,
          item.group !== null && `IOMMU group ${item.group}`].filter(Boolean).join(" · "))}</small>
        ${item.refused ? `<small class="hint">${esc(item.refused)}</small>`
          : item.warnings.map(text => `<small class="hint warn-text">${esc(text)}</small>`).join("")}</span></label>`;
  return `${iommu && !iommu.on ? `<div class="wide callout warn">The IOMMU is off. ${esc(iommu.hint || "")}</div>` : ""}
    <fieldset class="wide host-disks"><legend>PCI device</legend>${choices.map(row).join("")
      || '<p class="muted">The host has no PCI devices KVM Edge can see.</p>'}</fieldset>
    <p class="wide dialog-note">libvirt moves the device from the host's driver to vfio-pci when the VM starts, and gives it
      back when the VM stops. ${running ? "The VM gets it at its next start: it isn't added while it runs." : ""}
      If the host ever keeps one on vfio-pci, <strong>Give back to the host</strong> on the Host page's Hardware tab returns it.</p>`;
}

// The VM page's tabs: #guests/<uuid>, then /hardware or /snapshots.
export const VM_TABS = { "": "Overview", hardware: "Hardware", snapshots: "Snapshots and backups" };

function vmTabs(vm, tab) {
  const link = ([key, label]) => `<a role="tab" href="#guests/${esc(vm.uuid)}${key ? `/${key}` : ""}"
    aria-selected="${key === tab}"${key === tab ? ' aria-current="page"' : ""}>${label}${key === "hardware" && vm.pending?.length
      ? ` <span class="tab-count" title="Changes waiting for a restart">${vm.pending.length}</span>` : ""}</a>`;
  return `<nav class="console-tabs vm-tabs" role="tablist" aria-label="${esc(vm.name)}">${Object.entries(VM_TABS).map(link).join("")}</nav>`;
}

// Changes saved in libvirt that the running VM doesn't have yet, and devices it has only until it stops.
function restartNotice(vm, tab) {
  if (!vm.pending?.length) return "";
  const shown = tab === "hardware" ? vm.pending : vm.pending.slice(0, 4);
  return `<div class="callout warn" role="status"><p><strong>Restart needed.</strong> ${esc(vm.name)} runs with settings
      that differ from those saved in libvirt. They take effect when it's shut down and started again; a reboot from inside
      the guest isn't enough.</p>
    <ul>${shown.map(item => `<li>${esc(item.text)}</li>`).join("")}</ul>
    ${shown.length < vm.pending.length ? `<p><a href="#guests/${esc(vm.uuid)}/hardware">${vm.pending.length - shown.length} more on the Hardware tab</a></p>` : ""}</div>`;
}

const ORDINALS = ["1st", "2nd", "3rd"];

// The boot sequence as device keys. A definition that boots by kind (<os><boot dev>) is expanded:
// "hd" means its disks, "cdrom" its drives, and "network" its interfaces, each in definition order.
export function bootKeys(vm) {
  const kinds = { hd: vm.disks.filter(disk => disk.device === "disk").map(disk => `disk:${disk.target}`),
    cdrom: vm.disks.filter(disk => disk.device === "cdrom").map(disk => `disk:${disk.target}`),
    network: vm.interfaces.map(nic => `nic:${nic.mac}`) };
  return (vm.boot || []).flatMap(key => key.startsWith("dev:") ? kinds[key.slice(4)] || [] : [key]);
}

// The drive the VM starts from first, when that's a CD-ROM with a disc in it.
export function installerFirst(vm) {
  const first = bootKeys(vm)[0];
  const drive = vm.disks.find(disk => `disk:${disk.target}` === first);
  return drive?.device === "cdrom" && drive.source.path ? drive : null;
}

// While a VM starts from an installer: say so, and offer the disk once the system is installed.
function installNotice(vm) {
  const drive = installerFirst(vm);
  const disk = vm.disks.find(item => item.device === "disk");
  if (!drive || !vm.persistent) return "";
  const name = drive.source.path.split("/").at(-1);
  return `<div class="callout install-boot"><p><strong>Starts from the installer.</strong> ${esc(vm.name)} boots from
      <code>${esc(name)}</code> in ${esc(drive.target)} first. Once the system is installed, start it from its disk instead,
      and eject the disc.</p>
    ${disk ? `<p>${button("Boot from the disk first", "vm-boot-first", { uuid: vm.uuid, key: `disk:${disk.target}` }, "small")}</p>` : ""}
  </div>`;
}

// A VM made from an installer boots from its disk first, and reaches the disc only while the disk has no system.
function fallbackNote(vm) {
  if (installerFirst(vm)) return "";
  const keys = bootKeys(vm);
  const drive = vm.disks.find(disk => disk.device === "cdrom" && disk.source.path && keys.includes(`disk:${disk.target}`));
  if (!drive || keys[0] === `disk:${drive.target}`) return "";
  return `<p class="hint panel-note">It starts from ${esc(keys[0].startsWith("nic:") ? "the network" : keys[0].slice(5))} first, and from
    <code>${esc(drive.source.path.split("/").at(-1))}</code> only when that has nothing to boot. <strong>Boot from it</strong> to start
    the installer again.</p>`;
}

function bootPosition(vm, key) {
  const index = bootKeys(vm).indexOf(key);
  return index < 0 ? "" : ` <span class="badge neutral" title="Boot order">Boots ${ORDINALS[index] || `${index + 1}th`}</span>`;
}

function pendingMark(vm, key) {
  const items = (vm.pending || []).filter(item => item.key === key);
  return items.length ? ` <span class="badge warning" title="${esc(items.map(item => item.text).join("; "))}">At next start</span>` : "";
}

function nicDetail(nic) {
  const guest = store.saved.config.guests.find(item => item.mac === nic.mac);
  const where = nic.network ? `Network <code>${esc(nic.network)}</code>` : nic.bridge ? `Bridge <code>${esc(nic.bridge)}</code>` : esc(nic.type);
  const address = guest ? ` · KVM Edge address <a href="#guests"><strong>${esc(guest.name)}</strong></a> <code>${esc(guest.ip)}</code>` : "";
  const tuned = [nic.mtu && `MTU ${nic.mtu}`, nic.inboundKBps && `down ${mbps(nic.inboundKBps)} Mbit/s`,
    nic.outboundKBps && `up ${mbps(nic.outboundKBps)} Mbit/s`].filter(Boolean);
  return `${where}${address}
    ${nic.link === "down" ? ' <span class="badge neutral" title="The virtual cable is unplugged">Unplugged</span>' : ""}
    ${tuned.length ? `<br><small class="muted">${tuned.map(esc).join(" · ")}</small>` : ""}`;
}

// libvirt keeps bandwidth in kilobytes a second; KVM Edge shows and takes Mbit/s.
const mbps = kilobytes => +(kilobytes * 8 / 1000).toFixed(2);

export const NIC_MODELS = { virtio: "VirtIO, fastest; the guest needs its driver", e1000e: "Intel e1000e, which Windows installers know",
  e1000: "Intel e1000, for older systems", rtl8139: "Realtek RTL8139, for very old systems" };

export function nicSettingsBody(vm, nic, field, selectField, checkField) {
  const running = vm.state !== "shut-off" && vm.state !== "crashed";
  const config = store.saved.config;
  const guest = config.guests.find(item => item.mac === nic.mac);
  const reached = guest ? [
    ...config.forwards.filter(rule => rule.guestId === guest.id).map(rule => `${rule.protocol.toUpperCase()} port ${rule.externalPort}`),
    ...config.routes.filter(route => route.guestId === guest.id).map(route => route.domain)] : [];
  return `${selectField({ scope: "nc", name: "model", label: "Model", wide: true, value: nic.model || "virtio",
      options: (running ? [nic.model || "virtio"] : Object.keys(NIC_MODELS)).map(model => [model, NIC_MODELS[model] || model]),
      hint: running ? `Shut ${esc(vm.name)} down to change the model.` : "The guest sees a new network card, and may name it differently (eth0, enp1s0)." })}
    ${checkField({ scope: "nc", name: "link", label: "Cable plugged in", checked: nic.link !== "down",
      hint: `Unplugged, the guest keeps its network card but sees no network${reached.length
        ? `, so ${esc(reached.join(", "))} stop${reached.length === 1 ? "s" : ""} reaching it` : ""}.` })}
    ${field({ scope: "nc", name: "newMac", label: "MAC address", value: nic.mac, wide: true, maxlength: 17, readonly: running,
      after: running ? "" : '<button class="button small" type="button" data-action="nic-generate-mac">New</button>',
      hint: running ? `Shut ${esc(vm.name)} down to change it.` : guest
        ? `Its KVM Edge address (<code>${esc(guest.ip)}</code>) follows the new MAC address, saved as a revision for you to apply.`
        : "52:54:00 addresses are QEMU's own, so they never clash with real hardware." })}
    ${field({ scope: "nc", name: "inbound", label: "Download limit, Mbit/s", type: "number", optional: true, min: 1, max: 100000,
      value: nic.inboundKBps ? mbps(nic.inboundKBps) : "", hint: "Traffic to the VM. Empty for none." })}
    ${field({ scope: "nc", name: "outbound", label: "Upload limit, Mbit/s", type: "number", optional: true, min: 1, max: 100000,
      value: nic.outboundKBps ? mbps(nic.outboundKBps) : "", hint: "Traffic from the VM. Empty for none." })}
    ${["network", "bridge"].includes(nic.type) ? field({ scope: "nc", name: "mtu", label: "MTU", type: "number", optional: true,
      min: 576, max: 9216, value: nic.mtu || "", hint: "Empty for the network's own (usually 1500). Larger needs the network to carry it." }) : ""}
    <p class="wide dialog-note">VLAN tags aren't offered: libvirt applies them only on Open vSwitch bridges, and KVM Edge's networks are Linux bridges.</p>
    ${running ? `<p class="wide dialog-note">${esc(vm.name)} is running: the cable and limits change at once, and the MTU when it's
      shut down and started again.</p>` : ""}`;
}

function nicActions(vm, nic) {
  const guest = store.saved.config.guests.find(item => item.mac === nic.mac);
  const reserve = !guest && store.saved.config.networks.length
    ? `<button class="text-button" type="button" data-action="vm-reserve" data-uuid="${esc(vm.uuid)}" data-mac="${esc(nic.mac)}">Give it an address</button>` : "";
  return `${reserve}${vm.persistent && nic.mac ? `<button class="text-button" type="button" data-action="vm-nic-settings"
    data-uuid="${esc(vm.uuid)}" data-mac="${esc(nic.mac)}">Settings</button>
    <button class="text-button" type="button" data-action="vm-nic-move"
    data-uuid="${esc(vm.uuid)}" data-mac="${esc(nic.mac)}">Move</button>
    <button class="text-button remove" type="button" data-action="vm-nic-remove" data-uuid="${esc(vm.uuid)}"
    data-mac="${esc(nic.mac)}">Remove</button>` : ""}`;
}

// A disk's settings that differ from the defaults, in a few words.
function tuning(disk) {
  const parts = [disk.cache && `cache ${disk.cache}`, disk.io && `${disk.io} I/O`, disk.discard === "unmap" && "discard",
    disk.serial && `serial ${disk.serial}`, disk.iops && `${disk.iops} IOPS`,
    disk.bytesPerSec && `${Math.round(disk.bytesPerSec / 1024 ** 2)} MiB/s`].filter(Boolean);
  return parts.length ? `<br><small class="muted">${parts.map(esc).join(" · ")}</small>` : "";
}

export const DISK_BUSES = { virtio: "VirtIO, fastest; the guest needs its driver", scsi: "SCSI (virtio-scsi), for many disks or discard on old guests",
  sata: "SATA, which every installer knows", ide: "IDE, for very old systems" };

export function diskSettingsBody(vm, disk, field, selectField, checkField) {
  const running = vm.state !== "shut-off" && vm.state !== "crashed";
  const q35 = (vm.machine || "").includes("q35");
  const buses = (disk.device === "cdrom" ? ["sata", "scsi"] : ["virtio", "scsi", "sata"]).concat(q35 ? [] : ["ide"]);
  return `${selectField({ scope: "dk", name: "bus", label: "Bus", wide: true, value: disk.bus,
      options: (running ? [disk.bus] : buses).map(bus => [bus, DISK_BUSES[bus] || bus]),
      hint: running ? `Shut ${esc(vm.name)} down to move it to another bus.`
        : "A new bus gives the disk a new name (vda becomes sda). The guest needs a driver for it, and has to find its file systems by UUID or label: Windows has no VirtIO driver until you install one." })}
    ${selectField({ scope: "dk", name: "cache", label: "Cache", value: disk.cache || "default", options: [
      ["default", "Default (libvirt's choice)"], ["none", "None: straight to disk, safest with migration"],
      ["writeback", "Write-back: fastest, uses host memory"], ["writethrough", "Write-through: reads cached"],
      ["directsync", "Direct sync: slowest, safest"]] })}
    ${selectField({ scope: "dk", name: "io", label: "I/O mode", value: disk.io || "default", options: [
      ["default", "Default"], ["threads", "Threads"], ["native", "Native (cache none or direct sync)"], ["io_uring", "io_uring"]] })}
    ${selectField({ scope: "dk", name: "discard", label: "Freed space", value: disk.discard || "default", options: [
      ["default", "Default"], ["unmap", "Return it to the host (discard)"], ["ignore", "Keep it allocated"]],
      hint: "With discard, space the guest frees (fstrim) shrinks the file on the host." })}
    ${field({ scope: "dk", name: "serial", label: "Serial", value: disk.serial || "", optional: true, maxlength: 20,
      hint: "Shown to the guest, as in <code>/dev/disk/by-id</code>. Up to 20 letters, numbers, dots, hyphens or underscores." })}
    ${disk.device === "cdrom" ? "" : checkField({ scope: "dk", name: "readonly", label: "Read-only", checked: disk.readonly,
      hint: "The guest can read the disk but not change it." })}
    ${disk.otherLimits?.length ? `<p class="wide dialog-note">${esc(disk.target)} has I/O limits KVM Edge doesn't edit
      (${esc(disk.otherLimits.join(", "))}), so they stay as they are.</p>`
      : `${field({ scope: "dk", name: "iops", label: "IOPS limit", type: "number", value: disk.iops || "", optional: true, min: 1, max: 1000000,
          hint: "Reads and writes a second, together. Empty for none." })}
        ${field({ scope: "dk", name: "mbps", label: "Throughput limit, MiB/s", type: "number", value: disk.bytesPerSec
          ? Math.round(disk.bytesPerSec / 1024 ** 2) : "", optional: true, min: 1, max: 100000, hint: "Empty for none." })}`}
    ${running ? `<p class="wide dialog-note">${esc(vm.name)} is running: new I/O limits apply at once, and the rest when it's
      shut down and started again.</p>` : ""}`;
}

const DISK_KINDS = { disk: "Disk", cdrom: "CD-ROM drive", floppy: "Floppy drive", lun: "LUN" };

// What can be done to one of the other devices: vm-device's kinds, each changed or removed in the saved definition.
function deviceActions(vm, item) {
  if (!vm.persistent) return "";
  const off = vm.state === "shut-off" || vm.state === "crashed";
  const act = (label, kind, action, extra = {}) => `<button class="text-button${action === "remove" ? " remove" : ""}" type="button"
    data-action="vm-device" data-uuid="${esc(vm.uuid)}" data-kind="${kind}" data-do="${action}"${Object.entries(extra)
      .map(([key, value]) => ` data-${key}="${esc(value)}"`).join("")}>${label}</button>`;
  if (item.clipboard !== undefined) {
    return `<button class="text-button remove" type="button" data-action="vm-clipboard" data-uuid="${esc(vm.uuid)}" data-enabled="false">Remove</button>`;
  }
  const kind = item.kind;
  if (kind === "hostdev") {
    const hostdev = (label, action) => `<button class="text-button${action === "remove" ? " remove" : ""}" type="button"
      data-action="vm-hostdev" data-uuid="${esc(vm.uuid)}" data-do="${action}" data-key="${esc(item.key)}">${label}</button>`;
    return `${item.type === "usb" && !off ? hostdev("Reconnect", "reconnect") : ""} ${hostdev("Remove", "remove")}`;
  }
  if (kind === "video") return act("Change", "video", "change", { model: item.model || "" });
  if (kind === "sound") return `${act("Change", "sound", "change", { model: item.model || "" })} ${act("Remove", "sound", "remove")}`;
  if (kind === "rng") return act("Remove", "rng", "remove");
  if (kind === "watchdog") return `${act("Change", "watchdog", "change", { model: item.model || "" })} ${act("Remove", "watchdog", "remove")}`;
  if (kind === "input" && item.type === "tablet") return act("Remove", "tablet", "remove");
  if (kind === "channel" && item.name === "org.qemu.guest_agent.0") return act("Remove", "agent", "remove");
  if (kind === "serial" && item.type === "pty") return act("Remove", "serial", "remove");
  if (kind === "controller" && item.type === "usb") return act("Change", "usb", "change", { model: item.model || "" });
  if (kind === "controller" && item.type === "scsi" && item.model === "virtio-scsi") return act("Remove", "scsi", "remove");
  if (kind === "tpm" && off) return act("Remove", "tpm", "remove");
  if (kind === "filesystem" && item.key.startsWith("filesystem:")) return act("Remove", "filesystem", "remove", { tag: item.key.slice(11) });
  return "";
}

// Every device in one table: disks and drives, network interfaces, then the rest.
function hardwarePanel(vm) {
  const off = vm.state === "shut-off" || vm.state === "crashed";
  const actions = vm.persistent ? `${button("Boot order", "vm-boot-order", { uuid: vm.uuid }, "small")}
    ${off ? button("Start once from…", "vm-boot-once", { uuid: vm.uuid }, "small") : ""}
    ${button("Add disk", "vm-disk-add", { uuid: vm.uuid }, "small")}
    ${button("Add host disk", "vm-host-disk", { uuid: vm.uuid }, "small")}
    ${button("Add USB device", "vm-host-usb", { uuid: vm.uuid }, "small")}
    ${button("Add PCI device", "vm-host-pci", { uuid: vm.uuid }, "small")}
    ${off ? button("Add CD-ROM drive", "vm-cdrom", { uuid: vm.uuid, target: "" }, "small") : ""}
    ${button("Add interface", "vm-nic-add", { uuid: vm.uuid }, "small")}
    ${button("Add device", "vm-device-add", { uuid: vm.uuid }, "small")}` : "";
  const disks = vm.disks.map(disk => `<tr>
    <td><strong>${esc(DISK_KINDS[disk.device] || disk.device)}</strong> <code>${esc(disk.target)}</code>${bootPosition(vm, `disk:${disk.target}`)}${pendingMark(vm, `disk:${disk.target}`)}</td>
    <td>${diskSource(disk)}${disk.capacity ? `<br><small class="muted">${esc(formatBytes(disk.capacity))}${disk.allocation !== undefined
      && disk.device === "disk" ? `, ${esc(formatBytes(disk.allocation))} used on the host` : ""}</small>` : ""}</td>
    <td>${esc(disk.bus || "")}${disk.format ? ` <small class="muted">${esc(disk.format)}</small>` : ""}${disk.readonly
      && disk.device !== "cdrom" ? " <small>read-only</small>" : ""}${tuning(disk)}</td>
    <td class="row-actions">${diskActions(vm, disk)}</td></tr>`);
  const nics = vm.interfaces.map(nic => `<tr>
    <td><strong>Network interface</strong> <code>${esc(nic.mac)}</code>${bootPosition(vm, `nic:${nic.mac}`)}${pendingMark(vm, `nic:${nic.mac}`)}</td>
    <td>${nicDetail(nic)}</td><td>${esc(nic.model || "")}</td><td class="row-actions">${nicActions(vm, nic)}</td></tr>`);
  const others = (vm.devices || []).map(item => `<tr data-device="${esc(item.key)}">
    <td><strong>${esc(item.label)}</strong>${pendingMark(vm, item.key)}</td><td>${esc(item.detail) || '<span class="muted">—</span>'}</td>
    <td></td><td class="row-actions">${deviceActions(vm, item)}</td></tr>`);
  const upcoming = (vm.pending || []).filter(item => / added at next start$/.test(item.text) && !item.key.startsWith("disk:")
    && !item.key.startsWith("nic:"));
  return `<section class="panel"><div class="panel-head"><div><h2>Hardware</h2>
      <p>${vm.persistent ? "What the VM runs with. Disks come from your storage pools."
        : "This VM only exists while it runs, so libvirt keeps no settings for it."}
        ${!off && vm.persistent ? " Shut it down to add or remove a CD-ROM drive." : ""}</p></div>
      <div class="heading-actions">${actions}</div></div>
    <div class="table-wrap"><table class="hardware"><thead><tr><th scope="col">Device</th><th scope="col">Details</th>
      <th scope="col">Bus or model</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${[...disks, ...nics, ...others].join("") || '<tr><td colspan="4">No devices.</td></tr>'}</tbody></table></div>
    ${fallbackNote(vm)}
    ${upcoming.length ? `<p class="hint panel-note">Also added at next start: ${upcoming.map(item => esc(item.text.replace(/: added at next start$/, ""))).join(", ")}.</p>` : ""}
  </section>`;
}

// The VM's libvirt definition, read-only, as libvirt's read-only socket gives it: without passwords.
function definitionPanel(vm) {
  const found = store.vmDefinitions?.[vm.uuid];
  const body = !found ? `<p class="panel-note">${button("Show the definition", "vm-definition", { uuid: vm.uuid }, "small")}</p>`
    : found.error ? `<div class="panel-note"><div class="callout bad">${esc(found.error)}</div></div>`
      : `<div class="panel-note"><h3 class="small-heading">${found.saved ? "Running now" : "Running and saved"}</h3>
          <pre class="container-logs definition" tabindex="0">${esc(found.live)}</pre>
          ${found.saved ? `<h3 class="small-heading">Saved, for its next start</h3><pre class="container-logs definition" tabindex="0">${esc(found.saved)}</pre>` : ""}</div>`;
  return `<section class="panel"><div class="panel-head"><div><h2>Definition</h2>
      <p>libvirt's XML for this VM, for reference. KVM Edge changes it only through the actions above; passwords are left out.</p></div></div>
    ${body}</section>`;
}

function diskActions(vm, disk) {
  if (!vm.persistent) return "";
  const data = `data-uuid="${esc(vm.uuid)}" data-target="${esc(disk.target)}"`;
  if (disk.device === "cdrom") {
    const off = vm.state === "shut-off" || vm.state === "crashed";
    const first = bootKeys(vm)[0] === `disk:${disk.target}`;
    return `${disk.source.path && !first ? `<button class="text-button" type="button" data-action="vm-boot-first" data-uuid="${esc(vm.uuid)}"
        data-key="disk:${esc(disk.target)}">Boot from it</button>` : ""}
      <button class="text-button" type="button" data-action="vm-cdrom" ${data}>${disk.source.path ? "Change" : "Insert"}</button>
      ${disk.source.path ? `<button class="text-button" type="button" data-action="vm-eject" ${data}>Eject</button>` : ""}
      ${off ? `<button class="text-button remove" type="button" data-action="vm-cdrom-remove" ${data}>Remove</button>` : ""}`;
  }
  if (disk.device !== "disk") return "";
  const off = vm.state === "shut-off" || vm.state === "crashed";
  const hostDisk = disk.source.path?.startsWith("/dev/disk/");  // The host's own disk: it can't grow or move.
  return `<button class="text-button" type="button" data-action="vm-disk-settings" ${data}>Settings</button>
    ${hostDisk ? "" : `<button class="text-button" type="button" data-action="vm-disk-resize" ${data}>Grow</button>`}
    ${off && !hostDisk && !vm.savedState && (disk.source.path || disk.source.volume) ? `<button class="text-button" type="button" data-action="vm-disk-move" ${data}>Move</button>` : ""}
    <button class="text-button remove" type="button" data-action="vm-disk-detach" ${data}>Detach</button>`;
}

// Every disk, drive and interface the VM could boot from, with a label for each.
export function bootDevices(vm) {
  const kinds = { disk: "Disk", cdrom: "CD-ROM drive" };
  return [...vm.disks.filter(disk => kinds[disk.device]).map(disk => ({ key: `disk:${disk.target}`,
    label: `${kinds[disk.device]} ${disk.target}`, detail: disk.source.path?.split("/").at(-1)
      || disk.source.volume || (disk.device === "cdrom" ? "empty" : "") })),
  ...vm.interfaces.filter(nic => nic.mac).map(nic => ({ key: `nic:${nic.mac}`, label: `Network ${nic.mac}`,
    detail: nic.network || nic.bridge || "" }))];
}

export function bootOrderBody(vm) {
  const order = bootKeys(vm);
  const devices = bootDevices(vm).sort((a, b) => {
    const [x, y] = [order.indexOf(a.key), order.indexOf(b.key)];
    return (x < 0 ? 99 : x) - (y < 0 ? 99 : y);
  });
  return `<ol class="boot-list wide" data-boot-list>${devices.map(item => `<li data-boot-item="${esc(item.key)}">
      <label><input type="checkbox" data-boot-key="${esc(item.key)}"${order.includes(item.key) ? " checked" : ""}>
        <strong>${esc(item.label)}</strong> <small class="muted">${esc(item.detail)}</small></label>
      <span><button class="text-button" type="button" data-action="boot-move" data-key="${esc(item.key)}" data-by="-1" aria-label="Earlier">↑</button>
        <button class="text-button" type="button" data-action="boot-move" data-key="${esc(item.key)}" data-by="1" aria-label="Later">↓</button></span>
    </li>`).join("")}</ol>
    <p class="wide dialog-note">Ticked devices are tried from the top. A network interface boots over PXE when the network offers it.
      ${vm.state === "shut-off" || vm.state === "crashed" ? "" : `${esc(vm.name)} gets the new order when it next starts.`}</p>`;
}

export function firmwarePanel(vm) {
  const off = vm.state === "shut-off" || vm.state === "crashed";
  return `<section class="panel"><div class="panel-head"><div><h2>Firmware and machine</h2>
      <p>How the VM starts, before its operating system.${off || !vm.persistent ? "" : " Shut it down to change these."}</p></div>
      ${off && vm.persistent ? `<div class="heading-actions">${button("Change", "vm-firmware", { uuid: vm.uuid }, "small")}</div>` : ""}</div>
    <dl class="details">
      <div><dt>Firmware</dt><dd>${esc(vm.firmware)}${vm.firmware === "UEFI" ? `, Secure Boot ${vm.secureBoot ? "on" : "off"}` : ""}</dd></div>
      ${vm.machine ? `<div><dt>Machine type</dt><dd><code>${esc(vm.machine)}</code></dd></div>` : ""}
      ${vm.nvram ? `<div><dt>Firmware variables</dt><dd><code>${esc(vm.nvram)}</code> <small class="muted">boot entries and Secure Boot keys</small></dd></div>` : ""}
      <div><dt>TPM</dt><dd>${vm.tpm ? "Emulated TPM 2.0 <small class=\"muted\">keys such as BitLocker's are kept in it, and go when the VM is deleted</small>" : "None"}</dd></div>
    </dl></section>`;
}

const CPU_MODES = { "host-passthrough": "The host's CPU", "host-model": "A copy of the host's CPU model", custom: "A named model" };

function cpuText(vm) {
  const cpu = vm.cpu || {};
  const model = cpu.mode === "custom" || (!cpu.mode && cpu.model) ? `Model <code>${esc(cpu.model)}</code>`
    : cpu.mode ? esc(CPU_MODES[cpu.mode] || cpu.mode) : "libvirt's default model";
  const shape = cpu.topology ? ` · ${cpu.topology.sockets} socket${cpu.topology.sockets === 1 ? "" : "s"} × ${cpu.topology.cores} cores × ${cpu.topology.threads} thread${cpu.topology.threads === 1 ? "" : "s"}` : "";
  return `${model}${shape}`;
}

export function cpuMemoryPanel(vm) {
  const cpu = vm.cpu || {};
  const editable = vm.persistent;
  const placement = cpu.pinned?.length ? `Each vCPU pinned: ${cpu.pinned.map(esc).join(", ")}`
    : cpu.cpuset ? `On host CPUs ${esc(cpu.cpuset)}` : "Any host CPU";
  const balloon = vm.balloon === "none" ? "Off" : `On${vm.freePageReporting ? ", free memory goes back to the host" : ""}`;
  return `<section class="panel"><div class="panel-head"><div><h2>CPU and memory</h2>
      <p>The CPU the guest sees, and how far vCPUs and memory can grow while it runs.</p></div>
      ${editable ? `<div class="heading-actions">${button("Change CPU", "vm-cpu", { uuid: vm.uuid }, "small")}
        ${button("Change memory", "vm-memory", { uuid: vm.uuid }, "small")}</div>` : ""}</div>
    <dl class="details">
      <div><dt>CPU</dt><dd>${cpuText(vm)}${pendingMark(vm, "cpu")}</dd></div>
      <div><dt>vCPUs</dt><dd>${esc(vm.vcpus)}${vm.maxVcpus > vm.vcpus ? ` <small class="muted">up to ${esc(vm.maxVcpus)} while it runs</small>` : ""}${pendingMark(vm, "maxVcpus")}</dd></div>
      <div><dt>Runs on</dt><dd>${placement}</dd></div>
      <div><dt>Memory</dt><dd>${esc(formatMemory(vm.memoryMiB))}${vm.maxMemoryMiB > vm.memoryMiB ? ` <small class="muted">up to ${esc(formatMemory(vm.maxMemoryMiB))} while it runs</small>` : ""}${pendingMark(vm, "maxMemoryMiB")}</dd></div>
      <div><dt>Memory balloon</dt><dd>${balloon}${pendingMark(vm, "balloon")}</dd></div>
    </dl></section>`;
}

export function cpuBody(vm, choices, hostCpus) {
  const cpu = vm.cpu || {};
  const mode = cpu.mode || (cpu.model ? "custom" : "host-passthrough");
  const models = [...new Set([...(choices.models || []), ...(cpu.model ? [cpu.model] : [])])];
  const topology = cpu.topology;
  const fixed = vm.fixedLayout?.vcpus || cpu.numa;
  const option = (value, label, disabled = false) => `<option value="${esc(value)}"${value === mode ? " selected" : ""}${disabled ? " disabled" : ""}>${esc(label)}</option>`;
  return `<div class="field wide"><label for="f-cpu-mode">CPU</label>
      <select id="f-cpu-mode" name="mode">
        ${option("host-passthrough", "The host's CPU: fastest, with every feature it has", choices.hostPassthrough === false)}
        ${option("host-model", `A copy of the host's CPU model${choices.hostModel ? ` (${choices.hostModel})` : ""}: nearly as fast, and more portable`)}
        ${option("custom", "A named model: the same CPU on any host that can run it", !models.length)}
      </select>
      <small class="hint">Windows may ask to be activated again when the CPU changes.</small></div>
    <div class="field wide" data-cpu-part="custom"${mode === "custom" ? "" : " hidden"}><label for="f-cpu-model">Model</label>
      <select id="f-cpu-model" name="model">${models.map(name => `<option${name === cpu.model ? " selected" : ""}>${esc(name)}</option>`).join("")}</select>
      <small class="hint">The models this host can run, as libvirt reports them.</small></div>
    <div class="field" data-field="maxVcpus"><label for="f-cpu-max">Most vCPUs</label>
      <div class="input-row"><input id="f-cpu-max" name="maxVcpus" type="number" min="${esc(vm.vcpus)}" max="${esc(hostCpus)}"
        value="${esc(vm.maxVcpus)}" inputmode="numeric"${fixed ? " readonly" : ""}></div>
      <small class="hint">It starts with ${esc(vm.vcpus)}. A higher maximum lets vCPUs be added while it runs.</small></div>
    <div class="field"><label for="f-cpu-layout">Topology</label>
      <select id="f-cpu-layout" name="layout"${fixed ? " disabled" : ""}>
        <option value="auto"${topology ? "" : " selected"}>Automatic</option>
        <option value="manual"${topology ? " selected" : ""}>Sockets, cores and threads</option></select>
      <small class="hint">Some software is licensed per socket.</small></div>
    <div class="wide field-group" data-cpu-part="manual"${topology ? "" : " hidden"}>
      ${["sockets", "cores", "threads"].map(name => `<div class="field"><label for="f-cpu-${name}">${name[0].toUpperCase()}${name.slice(1)}</label>
        <div class="input-row"><input id="f-cpu-${name}" name="${name}" type="number" min="1" max="256" inputmode="numeric"
          value="${esc(topology?.[name] ?? (name === "cores" ? vm.maxVcpus : 1))}"></div></div>`).join("")}
      <p class="wide dialog-note">Sockets × cores × threads must equal the most vCPUs.</p></div>
    <div class="field wide"><label for="f-cpu-cpuset">Host CPUs <span class="optional">optional</span></label>
      <div class="input-row"><input id="f-cpu-cpuset" name="cpuset" value="${esc(cpu.pinned?.length ? cpu.pinned.join(",") : cpu.cpuset || "")}"
        placeholder="Any of the host's ${esc(hostCpus)}" maxlength="200" autocomplete="off" spellcheck="false"></div>
      <small class="hint">Numbered from 0, such as 2-5 or 0,2,4. Keeps this VM off the others, or near its devices.</small></div>
    <div class="field check wide"><label for="f-cpu-pin"><input id="f-cpu-pin" name="pin" type="checkbox"${cpu.pinned?.length ? " checked" : ""}>
      <span>Pin each vCPU to its own host CPU from the list</span></label>
      <small class="hint">Steadier timing for latency-sensitive guests; list at least as many host CPUs as the most vCPUs.</small></div>
    ${fixed ? `<p class="wide dialog-note">${esc(vm.name)} sets out its vCPUs or NUMA cells in detail, so its count and topology are kept as they are.</p>` : ""}
    ${vm.state === "shut-off" || vm.state === "crashed" ? "" : `<p class="wide dialog-note">${esc(vm.name)} gets these when it's shut down and started again.</p>`}`;
}

export function memoryBody(vm, hostMiB) {
  const gib = mib => +(mib / 1024).toFixed(3);
  return `<div class="field wide" data-field="maxMemory"><label for="f-mem-max">Most memory</label>
      <div class="input-row"><input id="f-mem-max" name="maxMemory" type="number" min="${gib(vm.memoryMiB)}" max="${hostMiB ? gib(hostMiB) : 1024}"
        step="0.125" inputmode="decimal" value="${gib(vm.maxMemoryMiB)}"><span class="input-suffix">GiB</span></div>
      <small class="hint">It starts with ${esc(formatMemory(vm.memoryMiB))}. More lets it be given memory while it runs, through the balloon.</small></div>
    <div class="field check wide"><label for="f-mem-balloon"><input id="f-mem-balloon" name="balloon" type="checkbox"${vm.balloon === "none" ? "" : " checked"}>
      <span>Memory balloon</span></label>
      <small class="hint">Lets memory be handed to and taken from the running guest, and reports how much it uses. Linux has the driver
        built in; Windows needs the VirtIO drivers.</small></div>
    <div class="field check wide"><label for="f-mem-fpr"><input id="f-mem-fpr" name="freePageReporting" type="checkbox"${vm.freePageReporting ? " checked" : ""}>
      <span>Give free memory back to the host</span></label>
      <small class="hint">The guest reports memory it isn't using, and the host takes it back. Needs a recent guest kernel; costs a little CPU.</small></div>
    ${vm.state === "shut-off" || vm.state === "crashed" ? "" : `<p class="wide dialog-note">${esc(vm.name)} gets these when it's shut down and started again.</p>`}`;
}

export function firmwareBody(vm) {
  const uefi = feature("vm.uefi").available !== false;
  const secure = feature("vm.secureBoot").available !== false;
  const q35 = (vm.machine || "").includes("q35");
  return `<div class="field wide"><label for="f-fw-firmware">Firmware</label>
      <select id="f-fw-firmware" name="firmware">
        <option value="bios"${vm.firmware === "BIOS" ? " selected" : ""}>BIOS</option>
        <option value="uefi"${vm.firmware === "UEFI" ? " selected" : ""}${uefi ? "" : " disabled"}>UEFI${uefi ? "" : " (not on this host)"}</option>
      </select></div>
    <div class="field check wide"><label for="f-fw-secure"><input id="f-fw-secure" name="secureBoot" type="checkbox"${vm.secureBoot ? " checked" : ""}
      ${secure && q35 ? "" : " disabled"}><span>Secure Boot</span></label>
      <small class="hint">${!q35 ? "Needs a q35 machine type." : !secure ? esc(feature("vm.secureBoot").reason || "") : "Only signed boot loaders start, as Windows 11 expects. UEFI only."}</small></div>
    <div class="field check wide"><label for="f-fw-machine"><input id="f-fw-machine" name="machine" type="checkbox">
      <span>Update the machine type to the newest ${q35 ? "q35" : "i440fx (pc)"} version</span></label>
      <small class="hint">Now <code>${esc(vm.machine || "unknown")}</code>. Newer versions fix bugs and add features; Windows may ask to be activated again.</small></div>
    <div class="wide callout warn" data-firmware-warning hidden><p>A system installed with ${esc(vm.firmware)} won't start with other firmware:
      it boots the way it was installed. Change it back to start it again.</p></div>
    ${vm.nvram ? `<p class="wide dialog-note">New firmware, or Secure Boot turned on or off, starts with fresh firmware variables: the old
      file is kept beside it, renamed. Boot entries the installer made are rebuilt from the disk at the next start.</p>` : ""}
    ${vm.tpm ? `<p class="wide dialog-note">${esc(vm.name)} has a TPM. Disk encryption tied to it, such as BitLocker, may ask for its
      recovery key after a firmware change: have it to hand.</p>` : ""}`;
}

// On the Overview tab: the hardware at a glance, with the full table a tab away.
function summaryPanel(vm) {
  const drives = vm.disks.filter(disk => disk.device === "cdrom");
  const disks = vm.disks.filter(disk => disk.device === "disk");
  const size = disks.reduce((total, disk) => total + (disk.capacity || 0), 0);
  return `<section class="panel"><div class="panel-head"><div><h2>Hardware</h2>
      <p>${disks.length} disk${disks.length === 1 ? "" : "s"}${size ? `, ${esc(formatBytes(size))} in all` : ""} ·
        ${vm.interfaces.length} network interface${vm.interfaces.length === 1 ? "" : "s"}
        ${drives.length ? ` · CD-ROM: ${drives.map(disk => disk.source.path ? `<code>${esc(disk.source.path.split("/").at(-1))}</code>` : "empty").join(", ")}` : ""}</p></div>
      <a class="button small" href="#guests/${esc(vm.uuid)}/hardware">All hardware</a></div>
    ${vm.interfaces.length ? `<dl class="details">${vm.interfaces.map(nic => `<div><dt><code>${esc(nic.mac)}</code></dt><dd>${nicDetail(nic)}</dd></div>`).join("")}</dl>` : ""}
  </section>`;
}

function stalledNotice(vm) {
  return shutdownStalled(vm) ? `<div class="callout warning" role="status"><p><strong>${esc(vm.name)} is still running.</strong>
    Its guest may not act on shutdown requests (it needs ACPI support, or the QEMU guest agent), or it's still finishing.
    Force off cuts its power, like pulling the plug.</p>
    ${button("Force off", "vm-power", { uuid: vm.uuid, power: "forceoff" }, "danger small")}</div>` : "";
}

export function vmPage(uuid, tab = "") {
  const back = '<a class="back-link" href="#guests"><span aria-hidden="true">←</span> Virtual machines</a>';
  if (!store.vms) return `${back}<p>Loading the VM…</p>`;
  const vm = vmByUuid(uuid);
  if (!vm) {
    return `${back}${heading("VM not found", "It may have been deleted or renamed outside KVM Edge.")}`;
  }
  const chosen = Object.hasOwn(VM_TABS, tab) ? tab : "";
  const subtitle = [vm.title, `${vm.vcpus} vCPU${vm.vcpus === 1 ? "" : "s"}`, formatMemory(vm.memoryMiB), vm.firmware]
    .filter(Boolean).map(esc).join(" · ");
  const top = `${back}
    <div class="page-heading vm-heading"><div><h1>${esc(vm.name)} ${stateBadge(vm)}</h1><p>${subtitle}</p></div>
      <div class="heading-actions power-actions">${["running", "paused", "shutting-down"].includes(vm.state)
        ? `<a class="button" href="#guests/${esc(vm.uuid)}/console">Console</a>` : ""}${powerButtons(vm)}</div></div>
    ${vmTabs(vm, chosen)}
    ${stalledNotice(vm)}
    ${restartNotice(vm, chosen)}
    ${chosen === "snapshots" ? "" : installNotice(vm)}`;
  if (chosen === "hardware") {
    return `${top}<div class="vm-detail single">${hardwarePanel(vm)}${cpuMemoryPanel(vm)}${firmwarePanel(vm)}${definitionPanel(vm)}</div>`;
  }
  if (chosen === "snapshots") return `${top}<div class="vm-detail single">${snapshotsPanel(vm)}${backupsPanel(vm)}</div>`;
  return `${top}
    <div class="vm-detail">
      ${usagePanel(vm)}
      ${settingsPanel(vm)}
      ${guestPanel(vm)}
      ${summaryPanel(vm)}
      ${vm.persistent && (vm.state === "shut-off" || vm.state === "crashed") && !vm.savedState ? `<section class="panel"><div class="panel-head">
        <div><h2>Clone</h2><p>A new VM with its settings and copies of its disks.</p></div>
        ${button("Clone", "vm-clone", { uuid: vm.uuid }, "small")}</div></section>` : ""}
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
      : listing.method === "external" ? "Kept in new files next to the VM's disks, because it uses UEFI or raw disks. A snapshot of a running VM can include its memory, or hold its disks only."
        : esc(listing.reason);
  const merging = (store.snapshotMerges || {})[vm.uuid] || {};
  // In tree order: each snapshot followed by the ones taken from it, indented under it.
  const rows = (listing?.snapshots || []).map(item => `<tr data-snapshot="${esc(item.name)}">
      <td><div class="snapshot-node" style="--depth: ${Math.min(Number(item.depth) || 0, 8)}">${item.depth ? '<span class="muted" aria-hidden="true">↳ </span>' : ""}<strong>${esc(item.name)}</strong>${item.name === listing.current ? ' <span class="badge neutral">Current</span>' : ""}
        ${merging[item.name] ? ' <span class="badge warning">Merging</span>' : ""}
        ${item.description ? `<br><small class="muted snapshot-description">${esc(item.description)}</small>` : ""}
        ${item.children ? `<br><small class="muted">${item.children === 1 ? "1 snapshot follows from it" : `${item.children} snapshots follow from it`}</small>` : ""}</div></td>
      <td>${esc(formatTime(item.created))}</td>
      <td>${esc(snapshotState(item))}${item.external ? ' <small class="muted">separate files</small>' : ""}</td>
      <td class="row-actions">${merging[item.name] ? "" : `<button class="text-button" type="button" data-action="snapshot-revert" data-uuid="${esc(vm.uuid)}"
        data-name="${esc(item.name)}">Revert</button>
        <button class="text-button remove" type="button" data-action="snapshot-delete" data-uuid="${esc(vm.uuid)}"
        data-name="${esc(item.name)}">Delete</button>`}</td>
    </tr>`).join("");
  const canTake = listing?.method && vm.persistent && ["running", "paused", "shut-off", "crashed"].includes(vm.state);
  const files = path => esc(path.split("/").pop());
  const chains = (listing?.chains || []).filter(chain => chain.files.length > 1);
  const chainNote = chains.length ? `<div class="panel-note"><h3 class="small-heading">What the disks are built on</h3>
      <ul class="snapshot-chains">${chains.map(chain => `<li><code>${esc(chain.target)}</code>: ${chain.files.map(files).join(" → ")}</li>`).join("")}</ul>
      <p class="muted">Each file holds what changed since the one after it. They stay until the snapshots that need them are deleted.</p></div>` : "";
  return `<section class="panel snapshots"><div class="panel-head"><div><h2>Snapshots</h2><p>${how}</p></div>
      <div class="heading-actions">${canTake ? button("Take snapshot", "snapshot-create", { uuid: vm.uuid }, "small") : ""}</div></div>
    ${listing ? `<div class="table-wrap"><table><thead><tr><th scope="col">Snapshot</th><th scope="col">Taken</th>
      <th scope="col">State</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No snapshots yet.</td></tr>'}</tbody></table></div>${chainNote}` : ""}</section>`;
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
      ${vm.tpm ? "its emulated TPM, " : ""}saved state, and snapshot list. It can't be undone.</p>
      ${vm.tpm ? `<p class="callout warn">Keys kept in its TPM go too, such as BitLocker's: a disk you keep and attach elsewhere
        will ask for its recovery key.</p>` : ""}</div>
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

const MANY_ACTIONS = [["start", "Start"], ["shutdown", "Shut down"], ["reboot", "Reboot"], ["save", "Save and stop"],
  ["forceoff", "Force off"]];

export function manyBody(list) {
  return `${`<div class="field wide"><label for="f-many-action">Do</label><select id="f-many-action" name="action">
      ${MANY_ACTIONS.map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}</select></div>`}
    <fieldset class="wide many-vms"><legend>To</legend>
      ${list.map(vm => `<label><input type="checkbox" name="vm" value="${esc(vm.uuid)}"> <strong>${esc(vm.name)}</strong>
        ${stateBadge(vm)}</label>`).join("")}</fieldset>
    <p class="wide dialog-note">Each VM is asked on its own: one that can't do it doesn't stop the rest. Force off cuts their
      power at once.</p>`;
}

// The start order: ticked VMs start at boot from the top, each after the one before and its wait.
export function startOrderBody(list, order) {
  const position = uuid => order.findIndex(item => item.uuid === uuid);
  const sorted = [...list].sort((a, b) => {
    const [x, y] = [position(a.uuid), position(b.uuid)];
    return (x < 0 ? 999 : x) - (y < 0 ? 999 : y) || a.name.localeCompare(b.name);
  });
  return `<ol class="boot-list start-order wide" data-order-list>${sorted.map(vm => {
    const item = order.find(entry => entry.uuid === vm.uuid);
    return `<li data-order-item="${esc(vm.uuid)}">
      <label><input type="checkbox" data-order-on${item ? " checked" : ""}> <strong>${esc(vm.name)}</strong>
        ${vm.autostart && !item ? '<small class="muted">starts with libvirt\'s autostart</small>' : ""}</label>
      <span class="start-order-wait"><label>then wait <input type="number" min="0" max="600" value="${esc(item?.delay ?? 0)}"
        data-order-delay aria-label="Seconds to wait after ${esc(vm.name)} starts"> s</label>
        <button class="text-button" type="button" data-action="order-move" data-uuid="${esc(vm.uuid)}" data-by="-1" aria-label="Earlier">↑</button>
        <button class="text-button" type="button" data-action="order-move" data-uuid="${esc(vm.uuid)}" data-by="1" aria-label="Later">↓</button></span>
    </li>`;
  }).join("")}</ol>
  <p class="wide dialog-note">When the host boots, KVM Edge starts the ticked VMs from the top, waiting after each as set:
    a database before the application that needs it, say. libvirt's own autostart is turned off for them, since it would
    start them all at once.</p>`;
}
