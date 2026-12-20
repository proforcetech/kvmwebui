// Docker containers and images, read and changed through the agent.
// Every value from Docker passes through esc().

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";
import { formatBytes } from "./vms.js";

const STATES = {
  running: ["good", "Running"], paused: ["warning", "Paused"], restarting: ["warning", "Restarting"],
  exited: ["neutral", "Stopped"], created: ["neutral", "Created"], dead: ["bad", "Dead"], removing: ["neutral", "Removing"],
};

export function containerById(id) {
  return store.docker?.containers.find(item => item.id === id);
}

export function pullsRunning() {
  return (store.docker?.jobs || []).some(job => job.state === "running");
}

function portText(port) {
  if (!port.public) return `<span class="muted">${esc(port.private)}/${esc(port.protocol)} inside</span>`;
  const where = port.exposure === "local" ? "this host only"
    : port.exposure === "everywhere" ? "open to every network" : `on ${port.address}`;
  return `<span class="port ${port.exposure === "everywhere" ? "exposed" : ""}" title="${esc(where)}">
    <code>${esc(port.public)}</code> → ${esc(port.private)}/${esc(port.protocol)}
    ${port.exposure === "everywhere" ? '<span class="badge warning">Public</span>' : port.exposure === "local" ? '<span class="badge neutral">Local</span>' : ""}</span>`;
}

function usage(container) {
  const stats = store.dockerStats?.[container.id];
  if (container.state !== "running") return '<span class="muted">—</span>';
  if (!stats) return '<span class="muted">…</span>';
  return `${esc(stats.cpu.toFixed(1))}% CPU<br><small class="muted">${esc(formatBytes(stats.memory))} memory</small>`;
}

function actions(container) {
  const id = { id: container.id };
  const act = (label, action, style = "") => `<button class="text-button${style}" type="button" data-action="docker-container"
    data-id="${esc(container.id)}" data-do="${action}">${label}</button>`;
  const running = container.state === "running";
  return `${button("Logs", "docker-logs", id, "small")}
    ${running ? `${act("Restart", "restart")}${act("Pause", "pause")}${act("Stop", "stop")}`
      : container.state === "paused" ? `${act("Resume", "unpause")}${act("Stop", "stop")}`
        : `${act("Start", "start")}${act("Remove", "remove", " remove")}`}`;
}

function containerRow(container) {
  const [tone, label] = STATES[container.state] || ["neutral", container.state];
  return `<tr>
    <td><strong>${esc(container.name)}</strong>${container.service ? ` <small class="muted">${esc(container.service)}</small>` : ""}
      <br><small class="muted"><code>${esc(container.image)}</code></small></td>
    <td><span class="badge ${tone}">${esc(label)}</span><br><small class="muted">${esc(container.status)}</small></td>
    <td class="ports">${container.ports.map(portText).join("<br>") || '<span class="muted">None</span>'}</td>
    <td>${usage(container)}</td>
    <td class="row-actions">${actions(container)}</td>
  </tr>`;
}

function containersPanel(docker) {
  const groups = new Map();
  for (const container of docker.containers) {
    const key = container.project || "";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(container);
  }
  const rows = [...groups].map(([project, items]) => `${project ? `<tr class="group-row"><th colspan="5" scope="rowgroup">
      Compose project <strong>${esc(project)}</strong></th></tr>` : ""}${items.map(containerRow).join("")}`).join("");
  const stopped = docker.containers.filter(item => ["exited", "created", "dead"].includes(item.state)).length;
  return `<section class="panel"><div class="panel-head"><div><h2>Containers</h2>
      <p>${docker.containers.length} container${docker.containers.length === 1 ? "" : "s"}, ${docker.containers.filter(item => item.state === "running").length} running.</p></div>
      <div class="heading-actions">${stopped ? button("Remove stopped", "docker-prune", { what: "containers" }, "small") : ""}</div></div>
    <div class="table-wrap"><table class="containers"><thead><tr><th scope="col">Container</th><th scope="col">State</th>
      <th scope="col">Published ports</th><th scope="col">Use</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No containers.</td></tr>'}</tbody></table></div></section>`;
}

function exposedNotice(docker) {
  const exposed = docker.containers.filter(item => item.state === "running" && item.ports.some(port => port.exposure === "everywhere"));
  if (!exposed.length) return "";
  const firewall = store.saved?.config?.firewall?.hostInput;
  return `<div class="callout warning"><p><strong>${exposed.map(item => esc(item.name)).join(", ")}
    ${exposed.length === 1 ? "publishes ports" : "publish ports"} to every network.</strong>
    Docker forwards them with rules of its own${firewall ? ", ahead of KVM Edge's host firewall, which doesn't stop them" : ""},
    so anyone who can reach this host can connect. To keep a port private, publish it on 127.0.0.1
    (<code>-p 127.0.0.1:8080:80</code>, or <code>"127.0.0.1:8080:80"</code> in Compose) and reach it through an SSH tunnel.</p></div>`;
}

function jobsPanel(docker) {
  const jobs = docker.jobs.filter(job => job.state === "running" || Date.now() / 1000 - (job.finished || 0) < 600);
  if (!jobs.length) return "";
  return `<ul class="docker-jobs">${jobs.map(job => `<li><strong>${esc(job.reference)}</strong>
      ${job.state === "running" ? `${esc(job.status)}${job.total ? ` · ${esc(formatBytes(job.done))} of ${esc(formatBytes(job.total))}` : ""}`
        : job.state === "done" ? '<span class="badge good">Pulled</span>' : `<span class="badge bad">Failed</span> ${esc(job.error)}`}</li>`).join("")}</ul>`;
}

function shortId(id) {
  return id.replace("sha256:", "").slice(0, 12);
}

function imagesPanel(docker) {
  const rows = docker.images.map(image => `<tr>
      <td>${image.tags.length ? image.tags.map(tag => `<code>${esc(tag)}</code>`).join("<br>") : '<span class="muted">Unnamed</span>'}
        <br><small class="muted">${esc(shortId(image.id))}</small></td>
      <td>${esc(formatBytes(image.size))}</td>
      <td>${image.usedBy.length ? esc(image.usedBy.join(", ")) : '<span class="muted">Not in use</span>'}</td>
      <td class="row-actions">${image.usedBy.length ? "" : `<button class="text-button remove" type="button" data-action="docker-image-remove"
        data-image="${esc(image.tags[0] || image.id)}" data-label="${esc(image.tags[0] || shortId(image.id))}">Remove</button>`}</td>
    </tr>`).join("");
  const dangling = docker.images.some(image => !image.tags.length && !image.usedBy.length);
  return `<section class="panel"><div class="panel-head"><div><h2>Images</h2>
      <p>${esc(formatBytes(docker.images.reduce((total, image) => total + (image.size || 0), 0)))} in all. Layers images share are counted for each.</p></div>
      <div class="heading-actions">${button("Pull image", "docker-pull", {}, "small")}
        ${dangling ? button("Remove unnamed", "docker-prune", { what: "images" }, "small") : ""}</div></div>
    ${jobsPanel(docker)}
    <div class="table-wrap"><table><thead><tr><th scope="col">Image</th><th scope="col">Size</th><th scope="col">Used by</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No images.</td></tr>'}</tbody></table></div></section>`;
}

export function containersPage() {
  const intro = "Docker containers on this host, and their images.";
  const docker = store.docker;
  if (!docker) return `${heading("Containers", intro)}<p>Loading…</p>`;
  if (!docker.available) {
    const missing = docker.reason === "missing";
    return `${heading("Containers", intro)}<section class="panel"><div class="panel-head"><div>
      <h2>${missing ? "Docker isn't installed" : "Docker isn't answering"}</h2>
      <p>${missing ? `KVM Edge manages Docker when it's on this host. Install it with <code>sudo apt install docker.io</code>
        (Debian's package), or Docker's own <code>docker-ce</code>, then reload this page. KVM Edge already lets VM traffic
        through Docker's firewall.` : `${esc(docker.reason)} Check it with <code>sudo systemctl status docker</code>.`}</p>
      </div></div></section>`;
  }
  return `${heading("Containers", `${intro} Docker ${esc(docker.version)}.`, button("Refresh", "docker-refresh", {}, "small"))}
    ${exposedNotice(docker)}
    <div class="page-panels">${containersPanel(docker)}${imagesPanel(docker)}</div>`;
}

export function logsBody(answer) {
  return `<pre class="wide container-logs" tabindex="0">${esc(answer.logs) || "No output."}</pre>`;
}
