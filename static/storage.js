// Storage pools, their volumes, and files being downloaded or uploaded into them.
// Every value from libvirt passes through esc().

import { esc, feature, lacks, store } from "./api.js";
import { button, heading } from "./views.js";
import { formatBytes } from "./vms.js";

export function poolByName(name) {
  return store.storage?.pools.find(pool => pool.name === name);
}

const FILE_POOLS = ["dir", "netfs"];

// Pools files can be brought into: running directory pools, and NFS shares mounted as directories.
export function directoryPools() {
  return (store.storage?.pools || []).filter(pool => pool.active && FILE_POOLS.includes(pool.type));
}

function poolKind(pool) {
  if (pool.type === "netfs" && pool.sourceFormat === "cifs") {
    return `SMB share${pool.sourceHost ? ` <code>//${esc(pool.sourceHost)}/${esc(pool.sourcePath || "")}</code>` : ""}${pool.path
      ? ` mounted at <code>${esc(pool.path)}</code>` : ""}`;
  }
  if (pool.type === "logical") return `LVM volume group <code>${esc(pool.sourceName || pool.path || "")}</code>`;
  if (pool.type === "netfs") {
    return `NFS share${pool.sourceHost ? ` <code>${esc(pool.sourceHost)}:${esc(pool.sourcePath || "/")}</code>` : ""}${pool.path
      ? ` mounted at <code>${esc(pool.path)}</code>` : ""}`;
  }
  return `${pool.type === "dir" ? "Directory" : `${esc(pool.type)} pool`}${pool.path ? ` <code>${esc(pool.path)}</code>` : ""}`;
}

export function isoVolumes() {
  return (store.storage?.pools || []).flatMap(pool => pool.volumes.filter(volume => volume.iso)
    .map(volume => ({ pool: pool.name, ...volume })));
}

// Volumes a VM could use as another disk: not ISOs, and not in use.
export function spareVolumes() {
  return (store.storage?.pools || []).flatMap(pool => pool.volumes
    .filter(volume => !volume.iso && !volume.usedBy.length && !volume.baseOf.length)
    .map(volume => ({ pool: pool.name, ...volume })));
}

export function runningJobs() {
  return (store.storage?.jobs || []).filter(job => job.state === "running");
}

function meter(used, total) {
  const share = total ? Math.min(100, Math.round(used / total * 100)) : 0;
  return `<div class="meter" role="presentation"><i data-width="${share}"></i></div>`;
}

const JOB_KINDS = { download: "Download into", upload: "Upload into", checksum: "Checksum in" };

function jobRow(job) {
  const share = job.total ? Math.min(100, Math.round(job.done / job.total * 100)) : null;
  const states = { running: share === null ? `${formatBytes(job.done)}` : `${share}% · ${formatBytes(job.done)} of ${formatBytes(job.total)}`,
    done: "Done", failed: "Failed", cancelled: "Cancelled" };
  return `<li class="job ${esc(job.state)}">
    <div class="job-head"><strong>${esc(job.name)}</strong><span class="muted">${esc(JOB_KINDS[job.kind] || job.kind)} ${esc(job.pool)}</span>
      ${job.state === "running" ? `<button class="text-button remove" type="button" data-action="storage-cancel" data-job="${esc(job.id)}">Cancel</button>` : ""}</div>
    ${job.state === "running" ? meter(job.done, job.total || 0) : ""}
    <p class="job-state">${esc(states[job.state] || job.state)}${job.error ? `: ${esc(job.error)}` : ""}</p>
  </li>`;
}

// The library's filter: words to match in a volume's name, and whether to show ISOs only.
export const volumeFilter = { text: "", isos: false };

export function volumeShown(volume) {
  if (volumeFilter.isos && !volume.iso) return false;
  const words = volumeFilter.text.toLowerCase().split(/\s+/).filter(Boolean);
  return words.every(word => volume.name.toLowerCase().includes(word));
}

// A volume's SHA-256, once worked out (or checked while downloading), to compare with the one its publisher lists.
function checksumCell(pool, volume) {
  const known = store.storage?.checksums?.[volume.path];
  if (known) {
    return `<br><small class="muted checksum" title="SHA-256, ${esc(known.how)}">SHA-256 <code>${esc(known.sha256.slice(0, 16))}…</code>
      <button class="text-button" type="button" data-action="volume-checksum-show" data-path="${esc(volume.path)}"
        data-name="${esc(volume.name)}">Show</button></small>`;
  }
  if (!volume.path || volume.format === "dir") return "";
  const running = runningJobs().some(job => job.kind === "checksum" && job.pool === pool.name && job.name === volume.name);
  return running ? '<br><small class="muted">Working out its checksum…</small>'
    : `<br><button class="text-button small-text" type="button" data-action="volume-checksum" data-pool="${esc(pool.name)}"
      data-name="${esc(volume.name)}">Check its SHA-256</button>`;
}

function volumeRow(pool, volume) {
  const users = volume.usedBy.map(name => {
    const vm = store.vms?.vms.find(item => item.name === name);
    return vm ? `<a href="#guests/${esc(vm.uuid)}">${esc(name)}</a>` : esc(name);
  });
  const bases = volume.baseOf.map(name => `base of ${esc(name)}`);
  const busy = users.length || bases.length;
  return `<tr data-volume="${esc(volume.name)}" data-iso="${volume.iso ? "1" : ""}"${volumeShown(volume) ? "" : " hidden"}>
    <td><strong>${esc(volume.name)}</strong>${volume.iso ? ' <span class="pill">ISO</span>' : ""}${volume.iso ? checksumCell(pool, volume) : ""}</td>
    <td>${esc(formatBytes(volume.capacity))}${volume.allocation !== null && !volume.iso
      ? `<br><small class="muted">${esc(formatBytes(volume.allocation))} on disk</small>` : ""}</td>
    <td>${esc(volume.format || "—")}</td>
    <td>${[...users, ...bases].join(", ") || '<span class="muted">Not in use</span>'}</td>
    <td class="row-actions">${volume.iso || volume.seed ? "" : `<button class="text-button" type="button" data-action="volume-copy"
      data-pool="${esc(pool.name)}" data-name="${esc(volume.name)}" data-format="${esc(volume.format || "")}">Copy</button>`}${busy ? ""
      : `<button class="text-button remove" type="button" data-action="volume-delete"
      data-pool="${esc(pool.name)}" data-name="${esc(volume.name)}">Delete</button>`}</td>
  </tr>`;
}

function poolPanel(pool) {
  const directory = pool.active && FILE_POOLS.includes(pool.type);
  const used = pool.volumes.some(volume => volume.usedBy.length);
  const actions = `${pool.active ? `${directory ? `${button("Download", "storage-download", { pool: pool.name }, "small")}
      ${button("Upload", "storage-upload", { pool: pool.name }, "small")}` : ""}
      ${button("New volume", "volume-new", { pool: pool.name }, "small")}`
    : button("Start", "pool-start", { name: pool.name }, "small primary")}
    ${pool.active ? `<button class="text-button" type="button" data-action="pool-refresh" data-name="${esc(pool.name)}"
      title="Look again for files or volumes added outside KVM Edge">Rescan</button>
      <button class="text-button" type="button" data-action="pool-stop" data-name="${esc(pool.name)}">Stop</button>` : ""}
    ${used ? "" : `<button class="text-button remove" type="button" data-action="pool-remove" data-name="${esc(pool.name)}">Remove</button>`}`;
  return `<section class="panel pool">
    <div class="panel-head"><div><h2>${esc(pool.name)} ${pool.active ? "" : '<span class="badge warning">Stopped</span>'}</h2>
      <p>${poolKind(pool)}${pool.autostart ? "" : " · doesn't start with the host"}</p></div>
      <div class="heading-actions">${actions}</div></div>
    ${pool.capacity ? `<div class="pool-space">${meter(pool.allocation, pool.capacity)}
      <small>${esc(formatBytes(pool.available))} free of ${esc(formatBytes(pool.capacity))}${provisioned(pool)}</small></div>` : ""}
    ${pool.active ? `<div class="table-wrap"><table><thead><tr><th scope="col">Volume</th><th scope="col">Size</th>
      <th scope="col">Format</th><th scope="col">Used by</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${pool.volumes.map(volume => volumeRow(pool, volume)).join("")
        || '<tr><td colspan="5" class="muted">No volumes yet.</td></tr>'}
        ${pool.volumes.length ? `<tr class="filter-empty"${pool.volumes.some(volumeShown) ? " hidden" : ""}><td colspan="5"
          class="muted">None match the filter.</td></tr>` : ""}</tbody></table></div>`
      : `<p class="muted-pad">Start it to see its volumes.${pool.type === "netfs" ? " Starting mounts the share, so the NFS server must be reachable." : ""}</p>`}
  </section>`;
}

// Thin-provisioned disks hold less than their size: what they could all grow to, against the pool.
function provisioned(pool) {
  if (!pool.provisioned || pool.provisioned <= pool.allocation) return "";
  const over = pool.provisioned > pool.capacity;
  return ` · <span class="${over ? "provision-over" : ""}" title="The size of all its volumes together, if each filled up">volumes
    could grow to ${esc(formatBytes(pool.provisioned))}${over ? `, ${Math.round(pool.provisioned / pool.capacity * 100)}% of the pool` : ""}</span>`;
}

const lower = text => text.charAt(0).toLowerCase() + text.slice(1);

function missingPools() {
  const names = new Set((store.storage?.pools || []).map(pool => pool.name));
  const missing = Object.entries(store.storage?.standard || {}).filter(([name]) => !names.has(name));
  if (!missing.length) return "";
  return `<div class="callout pools-missing">
    <p>${missing.length === 2 ? "This host has no storage pools for VMs yet." : "Add a place for installer ISOs."}
      KVM Edge can create libvirt's usual ${missing.map(([, pool]) => `pool for <strong>${esc(lower(pool.purpose))}</strong>
      (<code>${esc(pool.path)}</code>)`).join(" and ")}.</p>
    <div class="heading-actions">${missing.map(([name, pool]) => button(`Create pool for ${esc(lower(pool.purpose))}`,
      "pool-create", { name }, "small primary")).join("")}</div>
  </div>`;
}

export function storagePage() {
  const intro = "Where VM disks and installer ISOs live, as libvirt storage pools.";
  if (!store.storage) return `${heading("Storage", intro)}<p>Loading storage…</p>`;
  if (!store.storage.available) {
    return `${heading("Storage", intro)}<section class="panel"><p class="muted-pad">KVM Edge can't read libvirt here.
      Check that libvirt is installed and running.</p></section>`;
  }
  const jobs = store.storage.jobs || [];
  const volumes = store.storage.pools.reduce((total, pool) => total + pool.volumes.length, 0);
  return `${heading("Storage", intro, button("Add pool", "pool-add", {}, "primary"))}
    ${missingPools()}
    ${volumes > 4 ? `<div class="library-filter" role="search">
      <label class="sr-only" for="volume-filter">Find a volume</label>
      <input id="volume-filter" type="search" placeholder="Find a volume by name" value="${esc(volumeFilter.text)}" autocomplete="off" data-keep-focus>
      <label class="check"><input id="volume-filter-isos" type="checkbox"${volumeFilter.isos ? " checked" : ""}> ISOs only</label>
    </div>` : ""}
    ${jobs.length ? `<section class="panel jobs"><div class="panel-head"><div><h2>Downloads, uploads and checksums</h2></div></div>
      <ul class="job-list">${jobs.slice(0, 8).map(jobRow).join("")}</ul></section>` : ""}
    <div class="pools">${store.storage.pools.map(poolPanel).join("")}</div>`;
}

// ---------- dialogs' contents

export function poolBody(field, selectField, sources = null) {
  // NFS is still offered when this host's support isn't known; only a known lack holds it back.
  const nfs = !lacks("storage.nfs");
  const groups = sources?.lvm?.groups || [];
  const usable = groups.filter(group => group.usable);
  const smb = sources?.smb?.available !== false;
  return `${selectField({ scope: "pool", name: "kind", label: "Where", wide: true, value: "dir",
      options: [["dir", "A directory on this host"], ...(nfs ? [["netfs", "An NFS share"]] : []), ...(smb ? [["smb", "An SMB (Windows) share"]] : []),
        ...(usable.length ? [["lvm", "An LVM volume group"]] : [])],
      hint: nfs ? "A directory can be on any disk mounted on this host. libvirt mounts NFS and SMB shares itself, and again when the host starts."
        : `A directory can be on any disk mounted on this host. NFS shares aren't offered: ${esc(feature("storage.nfs").reason)}` })}
    ${selectField({ scope: "pool", name: "group", label: "Volume group", wide: true, value: usable[0]?.name,
      options: usable.map(group => [group.name, `${group.name} · ${formatBytes(group.free)} free of ${formatBytes(group.size)}`]),
      hint: "An existing group, used as it is: nothing is formatted. Its logical volumes show up as volumes." })}
    ${groups.some(group => !group.usable) ? `<p class="wide dialog-note" data-field="groups-unusable">Not offered: ${groups.filter(group => !group.usable)
      .map(group => `<strong>${esc(group.name)}</strong>: ${esc(group.reason)}`).join(" ")}</p>` : ""}
    ${field({ scope: "pool", name: "share", label: "Share", placeholder: "vms", hint: "Its name on the server, optionally with a folder: vms/kvm." })}
    ${field({ scope: "pool", name: "username", label: "User name", optional: true, maxlength: 256, hint: "Empty for guest access." })}
    ${field({ scope: "pool", name: "password", label: "Password", type: "password", optional: true, maxlength: 256,
      hint: "Kept by the agent in a file only root can read, not in libvirt's settings." })}
    ${field({ scope: "pool", name: "domain", label: "Domain or workgroup", optional: true, maxlength: 64 })}
    ${field({ scope: "pool", name: "name", label: "Pool name", placeholder: "vms", maxlength: 64,
      hint: "Letters, numbers, dots, hyphens, underscores." })}
    ${field({ scope: "pool", name: "path", label: "Directory", placeholder: "/srv/vms", wide: true, maxlength: 255,
      hint: "An existing directory, whose disk images and ISOs show up as volumes, or a new one in an existing directory. Not a system directory, and not inside another pool." })}
    ${field({ scope: "pool", name: "host", label: "NFS server", placeholder: "nas.lan or 192.168.1.20" })}
    ${field({ scope: "pool", name: "export", label: "Share", placeholder: "/export/vms",
      hint: "Its path on the server. <code>showmount -e SERVER</code> lists them." })}
    ${field({ scope: "pool", name: "mount", label: "Mount it at", optional: true, wide: true, maxlength: 255,
      placeholder: "/var/lib/libvirt/pools/NAME", hint: "An empty or new directory. The server must let this host read and write, as root (no_root_squash) or as libvirt's qemu user." })}
    <p class="wide dialog-note">KVM Edge never deletes a pool's files: removing a pool only stops libvirt using it.</p>`;
}

const POOL_FIELDS = {
  dir: ["path"], netfs: ["host", "export", "mount"], smb: ["host", "share", "username", "password", "domain", "mount"],
  lvm: ["group", "groups-unusable"],
};
const POOL_REQUIRED = ["path", "host", "export", "share", "group"];

export function showPoolKind(root) {
  const kind = root.querySelector('[name="kind"]').value;
  for (const name of new Set(Object.values(POOL_FIELDS).flat())) {
    const item = root.querySelector(`[data-field="${name}"]`);
    if (item) item.hidden = !POOL_FIELDS[kind].includes(name);
  }
  const server = root.querySelector('[data-field="host"] label');
  if (server) server.textContent = kind === "smb" ? "SMB server" : "NFS server";
  for (const name of POOL_REQUIRED) {
    root.querySelector(`[name="${name}"]`)?.toggleAttribute("data-required", !root.querySelector(`[data-field="${name}"]`).hidden);
  }
}

export function downloadBody(pool, field, selectField) {
  return `${selectField({ scope: "dl", name: "pool", label: "Into pool", wide: true, value: pool,
      options: directoryPools().map(item => [item.name, `${item.name} · ${item.path}`]) })}
    ${field({ scope: "dl", name: "url", label: "HTTPS address", wide: true, maxlength: 2048,
      placeholder: "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.2.0-amd64-netinst.iso",
      hint: "The host downloads it directly, so it doesn't pass through your browser." })}
    ${field({ scope: "dl", name: "filename", label: "Save as", optional: true, wide: true, placeholder: "Taken from the address" })}
    ${field({ scope: "dl", name: "sha256", label: "SHA-256 checksum", optional: true, wide: true, maxlength: 64,
      hint: "From the download page's SHA256SUMS. KVM Edge deletes the file if it doesn't match." })}
    ${virtioDrivers() ? "" : `<p class="wide dialog-note">Installing Windows? Its VirtIO drivers come as an ISO from the
      Fedora project. <button class="text-button" type="button" data-action="download-virtio" data-url="${esc(VIRTIO_WIN_URL)}">Fill in its
      address</button>, then add it to the VM as a second CD-ROM drive.</p>`}`;
}

// The Fedora project's stable VirtIO driver ISO for Windows guests. It publishes no checksum list beside it.
export const VIRTIO_WIN_URL = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso";

// An ISO of Windows VirtIO drivers already in a pool, by its usual name.
export function virtioDrivers() {
  return isoVolumes().find(volume => /^virtio-win/i.test(volume.name)) || null;
}

export function uploadBody(pool, selectField) {
  return `${selectField({ scope: "up", name: "pool", label: "Into pool", wide: true, value: pool,
      options: directoryPools().map(item => [item.name, `${item.name} · ${item.path}`]) })}
    <div class="field wide"><label for="f-up-file">File</label>
      <input id="f-up-file" name="file" type="file" accept=".iso,.img,.qcow2,.raw,application/x-iso9660-image"></div>
    <div class="wide upload-progress" hidden><div class="meter" role="presentation"><i></i></div><small></small></div>
    <p class="wide dialog-note">The file goes from this browser to the host. Over an SSH tunnel that's as fast as your
      connection; for big ISOs, <strong>Download</strong> on the host is usually quicker.</p>`;
}

export function volumeBody(pool, field, selectField) {
  const logical = poolByName(pool)?.type === "logical";
  return `${selectField({ scope: "vol", name: "pool", label: "Pool", value: pool,
      options: (store.storage?.pools || []).filter(item => item.active).map(item => [item.name, item.name]) })}
    ${selectField({ scope: "vol", name: "format", label: "Format", value: logical ? "raw" : "qcow2",
      options: logical ? [["raw", "raw: a logical volume"]] : [["qcow2", "qcow2 (grows as it fills)"], ["raw", "raw (full size at once)"]] })}
    ${field({ scope: "vol", name: "volume", label: "Name", wide: true, placeholder: "data.qcow2" })}
    ${field({ scope: "vol", name: "size", label: "Size, GiB", type: "number", value: 20, min: 1, max: 65536 })}`;
}

// Pools a copy can go into: running directory and LVM pools.
export function copyPools() {
  return (store.storage?.pools || []).filter(pool => pool.active && ["dir", "netfs", "logical"].includes(pool.type));
}

// web.vmdk -> web.qcow2, as the agent names copies in another format.
export function copyName(name, format) {
  const stem = name.replace(/\.(qcow2|raw|img|vmdk|vdi|vhdx|vhd)$/i, "") || name;
  return `${stem}.${format}`;
}

export function copyBody({ name, pool, format, selectField, field, checkField, removable = false }) {
  const pools = copyPools();
  const out = ["qcow2", "raw"].includes(format) ? format : "qcow2";
  return `${selectField({ scope: "copy", name: "toPool", label: "Into pool", value: pools.some(item => item.name === pool) ? pool : pools[0]?.name,
      options: pools.map(item => [item.name, `${item.name}${item.available !== null ? ` (${formatBytes(item.available)} free)` : ""}`]) })}
    ${selectField({ scope: "copy", name: "format", label: "Format", value: out,
      options: [["qcow2", "qcow2: grows as it fills, supports snapshots"], ["raw", "raw: a plain image, a little faster"]] })}
    ${field({ scope: "copy", name: "toName", label: "Name", value: copyName(name, out), maxlength: 128, wide: true,
      hint: "Backing files are folded in, so the copy stands on its own." })}
    ${removable ? checkField({ scope: "copy", name: "removeOld", label: "Delete the disk where it was, once the VM uses the copy",
      hint: "Kept if anything else still uses it." }) : ""}
    ${format && !["qcow2", "raw"].includes(format) ? `<p class="wide dialog-note">It's a ${esc(format)} image, as VMware, VirtualBox or
      Hyper-V make them: the copy is converted, and the original stays as it is.</p>` : ""}`;
}
