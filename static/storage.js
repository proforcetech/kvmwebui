// Storage pools, their volumes, and files being downloaded or uploaded into them.
// Every value from libvirt passes through esc().

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";
import { formatBytes } from "./vms.js";

export function poolByName(name) {
  return store.storage?.pools.find(pool => pool.name === name);
}

// Pools files can be brought into: running directory pools.
export function directoryPools() {
  return (store.storage?.pools || []).filter(pool => pool.active && pool.type === "dir");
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

function jobRow(job) {
  const share = job.total ? Math.min(100, Math.round(job.done / job.total * 100)) : null;
  const states = { running: share === null ? `${formatBytes(job.done)}` : `${share}% · ${formatBytes(job.done)} of ${formatBytes(job.total)}`,
    done: "Done", failed: "Failed", cancelled: "Cancelled" };
  return `<li class="job ${esc(job.state)}">
    <div class="job-head"><strong>${esc(job.name)}</strong><span class="muted">${job.kind === "upload" ? "Upload" : "Download"} into ${esc(job.pool)}</span>
      ${job.state === "running" ? `<button class="text-button remove" type="button" data-action="storage-cancel" data-job="${esc(job.id)}">Cancel</button>` : ""}</div>
    ${job.state === "running" ? meter(job.done, job.total || 0) : ""}
    <p class="job-state">${esc(states[job.state] || job.state)}${job.error ? `: ${esc(job.error)}` : ""}</p>
  </li>`;
}

function volumeRow(pool, volume) {
  const users = volume.usedBy.map(name => {
    const vm = store.vms?.vms.find(item => item.name === name);
    return vm ? `<a href="#guests/${esc(vm.uuid)}">${esc(name)}</a>` : esc(name);
  });
  const bases = volume.baseOf.map(name => `base of ${esc(name)}`);
  const busy = users.length || bases.length;
  return `<tr>
    <td><strong>${esc(volume.name)}</strong>${volume.iso ? ' <span class="pill">ISO</span>' : ""}</td>
    <td>${esc(formatBytes(volume.capacity))}${volume.allocation !== null && !volume.iso
      ? `<br><small class="muted">${esc(formatBytes(volume.allocation))} on disk</small>` : ""}</td>
    <td>${esc(volume.format || "—")}</td>
    <td>${[...users, ...bases].join(", ") || '<span class="muted">Not in use</span>'}</td>
    <td class="row-actions">${busy ? "" : `<button class="text-button remove" type="button" data-action="volume-delete"
      data-pool="${esc(pool.name)}" data-name="${esc(volume.name)}">Delete</button>`}</td>
  </tr>`;
}

function poolPanel(pool) {
  const directory = pool.active && pool.type === "dir";
  const actions = pool.active ? `${directory ? `${button("Download", "storage-download", { pool: pool.name }, "small")}
      ${button("Upload", "storage-upload", { pool: pool.name }, "small")}` : ""}
      ${button("New volume", "volume-new", { pool: pool.name }, "small")}` : "";
  return `<section class="panel pool">
    <div class="panel-head"><div><h2>${esc(pool.name)} ${pool.active ? "" : '<span class="badge warning">Stopped</span>'}</h2>
      <p>${esc(pool.type)} pool${pool.path ? ` at <code>${esc(pool.path)}</code>` : ""}${pool.autostart ? "" : " · doesn't start with the host"}</p></div>
      <div class="heading-actions">${actions}</div></div>
    ${pool.capacity ? `<div class="pool-space">${meter(pool.allocation, pool.capacity)}
      <small>${esc(formatBytes(pool.available))} free of ${esc(formatBytes(pool.capacity))}</small></div>` : ""}
    ${pool.active ? `<div class="table-wrap"><table><thead><tr><th scope="col">Volume</th><th scope="col">Size</th>
      <th scope="col">Format</th><th scope="col">Used by</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${pool.volumes.map(volume => volumeRow(pool, volume)).join("")
        || '<tr><td colspan="5" class="muted">No volumes yet.</td></tr>'}</tbody></table></div>`
      : `<p class="muted-pad">Start it with <code>virsh pool-start ${esc(pool.name)}</code> to see its volumes.</p>`}
  </section>`;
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
  return `${heading("Storage", intro)}
    ${missingPools()}
    ${jobs.length ? `<section class="panel jobs"><div class="panel-head"><div><h2>Downloads and uploads</h2></div></div>
      <ul class="job-list">${jobs.slice(0, 8).map(jobRow).join("")}</ul></section>` : ""}
    <div class="pools">${store.storage.pools.map(poolPanel).join("")}</div>`;
}

// ---------- dialogs' contents

export function downloadBody(pool, field, selectField) {
  return `${selectField({ scope: "dl", name: "pool", label: "Into pool", wide: true, value: pool,
      options: directoryPools().map(item => [item.name, `${item.name} · ${item.path}`]) })}
    ${field({ scope: "dl", name: "url", label: "HTTPS address", wide: true, maxlength: 2048,
      placeholder: "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.2.0-amd64-netinst.iso",
      hint: "The host downloads it directly, so it doesn't pass through your browser." })}
    ${field({ scope: "dl", name: "filename", label: "Save as", optional: true, wide: true, placeholder: "Taken from the address" })}
    ${field({ scope: "dl", name: "sha256", label: "SHA-256 checksum", optional: true, wide: true, maxlength: 64,
      hint: "From the download page's SHA256SUMS. KVM Edge deletes the file if it doesn't match." })}`;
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
  return `${selectField({ scope: "vol", name: "pool", label: "Pool", value: pool,
      options: (store.storage?.pools || []).filter(item => item.active).map(item => [item.name, item.name]) })}
    ${selectField({ scope: "vol", name: "format", label: "Format", value: "qcow2",
      options: [["qcow2", "qcow2 (grows as it fills)"], ["raw", "raw (full size at once)"]] })}
    ${field({ scope: "vol", name: "volume", label: "Name", wide: true, placeholder: "data.qcow2" })}
    ${field({ scope: "vol", name: "size", label: "Size, GiB", type: "number", value: 20, min: 1, max: 65536 })}`;
}
