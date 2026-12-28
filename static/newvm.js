// The New VM page: from a cloud image (ready in a minute, set up by cloud-init)
// or from an installer ISO. Every value from libvirt passes through esc().

import { esc, feature, lacks, store } from "./api.js";
import { cardChoice, field, heading, selectField } from "./views.js";
import { isoVolumes, virtioDrivers } from "./storage.js";
import { formatBytes } from "./vms.js";

export const NEW_VM = "new";

// libvirt networks a new VM can join: KVM Edge's (once applied) first, then the others.
export function vmNetworks() {
  const ours = store.saved.config.networks;
  const live = new Set((store.host?.libvirt?.networks || []).map(network => network.name));
  const choices = ours.filter(network => live.has(network.name)).map(network => ({ name: network.name, network }));
  for (const name of [...live].sort()) {
    if (!ours.some(network => network.name === name)) choices.push({ name, network: null });
  }
  return choices;
}

// A KVM Edge network hands out addresses only to reserved MACs, except a bridged
// one, where the LAN's own DHCP server does.
export function reserves(network) {
  return Boolean(network && network.type !== "bridged");
}

export function diskPools() {
  return (store.storage?.pools || []).filter(pool => pool.active && pool.type === "dir");
}

export function imageStatus(image) {
  const job = (store.storage?.jobs || []).find(item => item.name === image.file
    && item.state === "running");
  if (image.volume) return { ready: true, text: `Ready · in ${image.volume.pool}` };
  if (job) {
    const share = job.total ? `${Math.round(job.done / job.total * 100)}%` : formatBytes(job.done);
    return { ready: false, busy: true, text: `Downloading… ${share}` };
  }
  return { ready: false, text: `About ${formatBytes(image.size, 0)} to download` };
}

function imageOption(image, checked) {
  const status = imageStatus(image);
  return `<label class="type-option image-option" data-image="${esc(image.id)}">
    <input type="radio" name="image" value="${esc(image.id)}"${checked ? " checked" : ""}${status.ready ? "" : " disabled"}>
    <span class="tile-icon" aria-hidden="true">${image.id.startsWith("debian") ? "D" : "U"}</span>
    <strong>${esc(image.label)}</strong><small data-image-status>${esc(status.text)}</small>
    <button class="text-button" type="button" data-action="cloud-image" data-image="${esc(image.id)}"${status.ready || status.busy
      ? " hidden" : ""}>Download</button>
  </label>`;
}

function textArea({ scope, name, label, hint = "", rows = 3, placeholder = "" }) {
  const id = `f-${scope}-${name}`;
  return `<div class="field wide" data-field="${name}">
    <label for="${id}">${label}</label>
    <textarea id="${id}" name="${name}" rows="${rows}" spellcheck="false" autocomplete="off"
      placeholder="${esc(placeholder)}" aria-describedby="${id}-hint"></textarea>
    ${hint ? `<small class="hint" id="${id}-hint">${hint}</small>` : ""}
  </div>`;
}

// What this host can't do for a new VM, from the Host page's checks; nothing when it isn't known.
function hostLimits() {
  return lacks("vm.create") ? `<div class="callout warn">${esc(feature("vm.create").reason)} <a href="#host">Host page</a></div>` : "";
}

function windowsHint() {
  const missing = [
    lacks("vm.uefi") && "UEFI, which Windows 11 needs (sudo apt install ovmf)",
    !lacks("vm.uefi") && lacks("vm.secureBoot") && "Secure Boot (sudo apt install ovmf)",
    lacks("vm.tpm") && "a TPM (sudo apt install swtpm swtpm-tools)",
  ].filter(Boolean);
  return missing.length
    ? `Windows gets devices its installer knows. This host can't give it ${esc(missing.join(", or "))}.`
    : "Windows gets devices its installer knows, Secure Boot, and a TPM.";
}

export function newVmPage(suggestIp) {
  const back = '<a class="button" href="#guests"><span aria-hidden="true">←</span> Virtual machines</a>';
  const intro = "From a cloud image, ready to sign in to in about a minute, or from an installer ISO.";
  if (!store.storage || !store.vms) return `${heading("New VM", intro, back)}<p>Loading…</p>`;
  if (!store.storage.available) {
    return `${heading("New VM", intro, back)}<section class="panel"><p class="muted-pad">KVM Edge can't read libvirt here.</p></section>`;
  }
  const pools = diskPools();
  if (!pools.length) {
    return `${heading("New VM", intro, back)}<div class="callout"><p>A new VM's disk goes in a storage pool, and this host
      has none yet. Create libvirt's usual pool for disk images (<code>/var/lib/libvirt/images</code>) to continue.</p>
      <div class="heading-actions"><button class="button primary small" type="button" data-action="pool-create"
        data-name="default">Create pool for disk images</button></div></div>`;
  }
  const networks = vmNetworks();
  if (!networks.length) {
    return `${heading("New VM", intro, back)}<div class="callout"><p>There's no libvirt network to connect a VM to yet.
      Apply KVM Edge's network first, on the <a href="#deploy">Deployments</a> page.</p></div>`;
  }
  const host = store.vms.host || {};
  const catalog = store.storage.catalog || [];
  const ready = catalog.find(image => image.volume);
  const isos = isoVolumes();
  const first = networks[0];
  const ip = reserves(first.network) ? suggestIp(first.network) : "";
  return `${heading("New VM", intro, back)}${hostLimits()}
    <form id="new-vm-form" class="panel config-form" novalidate data-form="newvm" data-kind="cloud">
      <section>
        <h2>Name and system</h2>
        <div class="form-grid">
          ${field({ scope: "nv", name: "vmname", label: "Name", placeholder: "web", maxlength: 64, wide: true,
            hint: "Letters, numbers, dots, hyphens, or underscores. Cloud images also use it as the host name." })}
          ${cardChoice({ scope: "nv", name: "kind", legend: "Install from", value: "cloud", options: {
            cloud: { icon: "☁", label: "Cloud image", detail: "Debian or Ubuntu, ready in about a minute. You sign in with your SSH key." },
            iso: { icon: "◎", label: "Installer ISO", detail: `Any system, installed through the VM's console${isos.length ? ""
              : ". Add an ISO on the Storage page first"}.` },
          } })}
        </div>
      </section>
      <section data-section="cloud">
        <h2>Cloud image</h2>
        <fieldset class="type-choice"><legend class="sr-only">Image</legend>
          <div class="type-options images">${catalog.map(image => imageOption(image, image === ready)).join("")}</div></fieldset>
        <p class="section-note">Downloaded from the distribution over HTTPS and checked against its published checksums.
          Each VM's disk starts as a copy-on-write layer over the image, so the image stays as it is.</p>
        <h3>Sign-in</h3>
        <div class="form-grid">
          ${field({ scope: "nv", name: "user", label: "User name", value: "admin", maxlength: 32,
            hint: "Gets sudo without a password." })}
          ${field({ scope: "nv", name: "password", label: "Password", type: "password", optional: true, maxlength: 128,
            autocomplete: "new-password", hint: "For the console only; SSH accepts keys only." })}
          ${textArea({ scope: "nv", name: "keys", label: "SSH public keys", rows: 3,
            placeholder: "ssh-ed25519 AAAAC3Nza… you@laptop",
            hint: "One per line, from a .pub file such as <code>~/.ssh/id_ed25519.pub</code>." })}
        </div>
      </section>
      <section data-section="iso" hidden>
        <h2>Installer</h2>
        <div class="form-grid">
          ${selectField({ scope: "nv", name: "iso", label: "ISO", wide: true, value: "",
            options: isos.length ? isos.map(volume => [`${volume.pool}/${volume.name}`, `${volume.name} · ${volume.pool}`])
              : [["", "No ISOs yet: download or upload one on the Storage page"]] })}
          ${selectField({ scope: "nv", name: "guest", label: "System", value: "linux",
            options: [["linux", "Linux or BSD (virtio devices)"], ["windows", "Windows 10 or 11"]],
            hint: windowsHint() })}
          <div class="wide" data-drivers hidden>${selectField({ scope: "nv", name: "drivers", label: "Drivers ISO", wide: true,
            value: virtioDrivers() ? `${virtioDrivers().pool}/${virtioDrivers().name}` : "",
            options: [["", "None"], ...isos.map(volume => [`${volume.pool}/${volume.name}`, `${volume.name} · ${volume.pool}`])],
            hint: virtioDrivers() ? "In a second CD-ROM drive, for the VirtIO drivers Windows installs afterwards (balloon, guest agent, faster disks)."
              : "Optional. Download the VirtIO drivers ISO on the Storage page to add it as a second CD-ROM drive." })}</div>
        </div>
      </section>
      <section>
        <h2>Size</h2>
        <div class="form-grid">
          ${field({ scope: "nv", name: "vcpus", label: "vCPUs", type: "number", value: Math.min(2, host.cpus || 2), min: 1,
            max: host.cpus || 64, hint: host.cpus ? `This host has ${host.cpus}.` : "" })}
          ${field({ scope: "nv", name: "memory", label: "Memory, GiB", type: "number", value: 2, min: 0.25, step: 0.25,
            max: Math.floor((host.memoryMiB || 1048576) / 1024), hint: host.memoryMiB ? `This host has ${esc(formatBytes(host.memoryMiB * 1024 ** 2))}.` : "" })}
          ${field({ scope: "nv", name: "disk", label: "Disk, GiB", type: "number", value: 20, min: 1, max: 65536,
            hint: "It only takes space as the VM fills it." })}
          ${selectField({ scope: "nv", name: "pool", label: "Disk in pool", value: pools.find(pool => pool.name === "default")?.name || pools[0].name,
            options: pools.map(pool => [pool.name, `${pool.name} · ${formatBytes(pool.available)} free`]) })}
          ${lacks("vm.uefi")
            ? selectField({ scope: "nv", name: "firmware", label: "Firmware", value: "bios", options: [["bios", "BIOS"]],
              hint: `UEFI isn't offered: ${esc(feature("vm.uefi").reason)}` })
            : selectField({ scope: "nv", name: "firmware", label: "Firmware", value: "bios",
              options: [["bios", "BIOS"], ["uefi", "UEFI"]], hint: feature("vm.uefi").available ? ""
                : "UEFI needs the ovmf package on the host." })}
        </div>
      </section>
      <section>
        <h2>Network</h2>
        <div class="form-grid">
          ${selectField({ scope: "nv", name: "network", label: "Connect to", value: first.name,
            options: networks.map(choice => [choice.name, choice.network ? `${choice.name} (KVM Edge · ${choice.network.subnet})` : choice.name]) })}
          <div data-reserve${ip ? "" : " hidden"}>${field({ scope: "nv", name: "ip", label: "Address", value: ip, maxlength: 15,
            hint: "Reserved for it on this network." })}</div>
          <div class="field check wide"><label for="f-nv-autostart"><input id="f-nv-autostart" name="autostart" type="checkbox">
            <span>Start it whenever the host starts</span></label></div>
        </div>
        <p class="section-note" data-network-note>${networkNote(first.network)}</p>
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions"><a class="button" href="#guests">Cancel</a>
        <button class="button primary" type="submit">Create VM</button></div>
    </form>`;
}

export function networkNote(network) {
  if (reserves(network)) {
    return "KVM Edge saves the address as a revision. The VM starts once you apply it, so its first boot finds its address.";
  }
  if (network) return "On a bridged network, the VM gets its address from your LAN. Give it a KVM Edge address afterwards to forward ports to it.";
  return "A network KVM Edge doesn't manage: the VM gets whatever address it hands out.";
}
