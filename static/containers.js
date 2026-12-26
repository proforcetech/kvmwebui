// Docker containers and images, read and changed through the agent.
// Every value from Docker passes through esc().

import { esc, store } from "./api.js";
import { button, heading, HOST_TARGET } from "./views.js";
import { formatBytes } from "./vms.js";

const STATES = {
  running: ["good", "Running"], paused: ["warning", "Paused"], restarting: ["warning", "Restarting"],
  exited: ["neutral", "Stopped"], created: ["neutral", "Created"], dead: ["bad", "Dead"], removing: ["neutral", "Removing"],
};

export function containerById(id) {
  return store.docker?.containers.find(item => item.id === id);
}

export function pullsRunning() {
  return [...(store.docker?.jobs || []), ...(store.docker?.stackJobs || [])].some(job => job.state === "running");
}

const STACK_ACTIONS = { up: "started", update: "updated", pull: "images pulled", restart: "restarted",
  stop: "stopped", down: "taken down", remove: "removed", "remove-volumes": "removed" };

export const openOutputs = new Set();  // Stack jobs whose output is shown.

// What a stack job is doing, or failed doing.
const STACK_RUNNING = { up: "starting", update: "updating", pull: "pulling images", restart: "restarting",
  stop: "stopping", down: "taking down", remove: "removing", "remove-volumes": "removing" };
function recent(job) {
  return job.state === "running" || Date.now() / 1000 - (job.finished || 0) < 600;
}

function stackJob(job) {
  const badge = job.state === "running" ? '<span class="badge neutral">Running</span>'
    : job.state === "done" ? '<span class="badge good">Done</span>'
      : job.state === "cancelled" ? '<span class="badge warning">Cancelled</span>' : '<span class="badge bad">Failed</span>';
  const lines = job.output.split("\n");
  const words = job.state === "running" ? STACK_RUNNING : job.state === "done" ? STACK_ACTIONS : STACK_RUNNING;
  return `<li><div><strong>${esc(job.stack)}</strong>: ${esc(words[job.action] || job.action)}
      ${badge} ${job.error ? `<small class="error-text">${esc(job.error)}</small>` : job.state === "running" ? `<small class="muted">${esc(lines.at(-1))}</small>` : ""}</div>
    <details data-job-output="${esc(job.id)}"${job.state === "failed" || openOutputs.has(job.id) ? " open" : ""}><summary>Output</summary><pre class="container-logs stack-output">${esc(job.output) || "No output."}</pre></details></li>`;
}

function stackRow(stack, busy) {
  const counts = stack.containers ? `${stack.running} of ${stack.containers} running` : "Not started";
  const tone = !stack.containers ? "neutral" : stack.running === stack.containers ? "good" : stack.running ? "warning" : "neutral";
  const act = (label, action) => `<button class="text-button" type="button" data-action="docker-stack-action"
    data-name="${esc(stack.name)}" data-do="${action}"${busy ? " disabled" : ""}>${label}</button>`;
  if (!stack.managed) {
    return `<tr><td><strong>${esc(stack.name)}</strong><br><small class="muted">Started elsewhere${stack.directory
        ? ` from <code>${esc(stack.directory)}</code>` : ""}</small></td>
      <td><span class="badge ${tone}">${esc(counts)}</span></td>
      <td class="row-actions"><small class="muted">Manage it where it was started</small></td></tr>`;
  }
  return `<tr><td><strong>${esc(stack.name)}</strong><br><small class="muted"><code>${esc(stack.directory)}</code></small></td>
    <td><span class="badge ${tone}">${esc(counts)}</span>${busy ? ' <span class="badge neutral">Working…</span>' : ""}</td>
    <td class="row-actions">${button("Edit", "docker-stack-edit", { name: stack.name }, "small")}
      ${stack.running ? `${act("Update", "update")}${act("Restart", "restart")}${act("Stop", "stop")}` : act("Start", "up")}
      <button class="text-button remove" type="button" data-action="docker-stack-remove" data-name="${esc(stack.name)}"${busy ? " disabled" : ""}>Remove</button></td></tr>`;
}

function stacksPanel(docker) {
  if (!docker.compose) {
    return `<section class="panel"><div class="panel-head"><div><h2>Stacks</h2>
      <p>Groups of containers from a compose file. Docker Compose v2 isn't installed: install it with
        <code>sudo apt install docker-compose-v2</code> (Debian 13, Ubuntu), or <code>docker-compose-plugin</code>
        with Docker's own packages, then reload this page.</p></div></div></section>`;
  }
  const busy = new Set((docker.stackJobs || []).filter(job => job.state === "running").map(job => job.stack));
  const jobs = (docker.stackJobs || []).filter(recent);
  const add = button("New stack", "docker-stack-new", {}, "small primary");
  return `<section class="panel"><div class="panel-head"><div><h2>Stacks</h2>
      <p>Groups of containers from a compose file KVM Edge keeps. Compose ${esc(docker.compose)}.</p></div>
      <div class="heading-actions">${add}</div></div>
    ${jobs.length ? `<ul class="docker-jobs stack-jobs">${jobs.map(stackJob).join("")}</ul>` : ""}
    <div class="table-wrap"><table><thead><tr><th scope="col">Stack</th><th scope="col">Containers</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${docker.stacks.map(stack => stackRow(stack, busy.has(stack.name))).join("")
        || '<tr><td colspan="3">No stacks yet. Paste a compose file to start one.</td></tr>'}</tbody></table></div></section>`;
}

export function stackBody(stack, creating) {
  return `${creating ? `<div class="field wide" data-field="name"><label for="f-st-name">Name</label>
      <div class="input-row"><input id="f-st-name" name="name" maxlength="63" placeholder="grafana" data-required
        autocomplete="off" spellcheck="false" aria-describedby="f-st-name-hint"></div>
      <small class="hint" id="f-st-name-hint">The Compose project's name: lowercase letters, digits, - and _. Containers are named after it.</small></div>` : ""}
    <div class="field wide" data-field="compose"><label for="f-st-compose">compose.yaml</label>
      <textarea id="f-st-compose" name="compose" class="code-editor" rows="18" spellcheck="false" autocomplete="off"
        placeholder="services:&#10;  web:&#10;    image: nginx:1.27&#10;    ports:&#10;      - 127.0.0.1:8080:80&#10;    restart: unless-stopped"
        aria-describedby="f-st-compose-hint">${esc(stack?.compose || "")}</textarea>
      <small class="hint" id="f-st-compose-hint">Compose checks it before it's saved. Publish ports on 127.0.0.1 and add a website
        to reach them with HTTPS; relative paths such as <code>./data</code> are in the stack's directory${stack ? `, <code>${esc(stack.directory)}</code>` : ""}.</small></div>
    <div class="field wide" data-field="env"><label for="f-st-env">.env <span class="optional">optional</span></label>
      <textarea id="f-st-env" name="env" class="code-editor" rows="4" spellcheck="false" autocomplete="off"
        placeholder="POSTGRES_PASSWORD=…" aria-describedby="f-st-env-hint">${esc(stack?.env || "")}</textarea>
      <small class="hint" id="f-st-env-hint">Variables for the compose file, such as passwords, kept beside it readable by root only.</small></div>
    <label class="check-inline wide"><input type="checkbox" name="start" checked> ${creating ? "Start it after saving" : "Apply the changes: make containers again where they changed"}</label>`;
}

// Websites that send to this host's loopback on a port.
function websitesOn(port) {
  return (store.saved?.config?.routes || []).filter(route => route.guestId === HOST_TARGET && route.targetPort === port);
}

function website(port) {
  if (port.protocol !== "tcp" || port.exposure === "address") return "";
  const sites = websitesOn(port.public);
  if (sites.length) {
    return sites.map(route => `<a class="website-link" href="#routes" title="A website on this port">${esc(route.domain)}</a>`).join(" ");
  }
  return `<button class="text-button" type="button" data-action="docker-website" data-port="${esc(port.public)}"
    title="Give this port a hostname with HTTPS, through Caddy">Add website</button>`;
}

function portText(port) {
  if (!port.public) return `<span class="muted">${esc(port.private)}/${esc(port.protocol)} inside</span>`;
  const where = port.exposure === "local" ? "this host only"
    : port.exposure === "everywhere" ? "open to every network" : `on ${port.address}`;
  return `<span class="port ${port.exposure === "everywhere" ? "exposed" : ""}" title="${esc(where)}">
    <code>${esc(port.public)}</code> → ${esc(port.private)}/${esc(port.protocol)}
    ${port.exposure === "everywhere" ? '<span class="badge warning">Public</span>' : port.exposure === "local" ? '<span class="badge neutral">Local</span>' : ""}
    ${website(port)}</span>`;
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
  return `${running ? `<a class="button small" href="#containers/${esc(container.id)}/shell">Shell</a>` : ""}
    ${button("Logs", "docker-logs", id, "small")}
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
        : job.state === "done" ? '<span class="badge good">Pulled</span>'
          : job.state === "cancelled" ? '<span class="badge warning">Cancelled</span>'
            : `<span class="badge bad">Failed</span> ${esc(job.error)}`}</li>`).join("")}</ul>`;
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

export function shellKey(id) {
  return `shell/${id}`;
}

export function shellTarget(container) {
  return { uuid: container.id, key: shellKey(container.id), name: container.name, shell: true,
    endpoint: `/api/docker/containers/${container.id}/shell` };
}

export function shellHeading(container) {
  const [tone, label] = STATES[container.state] || ["neutral", container.state];
  return `<div class="page-heading console-heading"><div><h1>${esc(container.name)} <span class="badge ${tone}">${esc(label)}</span></h1>
    <p>Shell in the container, as root unless its image says otherwise</p></div></div>`;
}

function shellPage(id) {
  const back = '<a class="back-link" href="#containers"><span aria-hidden="true">←</span> Containers</a>';
  const container = containerById(id);
  if (!container) return `${back}${heading("Container not found", "It may have been removed.")}`;
  if (container.state !== "running") {
    return `${back}${shellHeading(container)}<section class="panel console-off"><h2>${esc(container.name)} isn't running</h2>
      <p>Start it to open a shell.</p><div class="power-actions">
      ${container.state === "paused" ? `<button class="button primary" type="button" data-action="docker-container" data-id="${esc(id)}" data-do="unpause">Resume</button>`
        : `<button class="button primary" type="button" data-action="docker-container" data-id="${esc(id)}" data-do="start">Start</button>`}</div></section>`;
  }
  const tool = (label, action, hidden = false) => `<button class="button small" type="button" data-console-do="${action}"${hidden ? " hidden" : ""}>${label}</button>`;
  return `${back}${shellHeading(container)}
    <section class="console-panel" data-console="${esc(shellKey(id))}">
      <div class="console-bar">
        <span class="console-status" data-console-status role="status">Connecting…</span>
        <span class="console-tools"><span class="console-size" data-console-size></span>${tool("Paste", "paste")}
          ${tool("Full screen", "fullscreen")}${tool("Reconnect", "reconnect", true)}</span>
      </div>
      <form class="console-form" data-console-form="credentials" hidden><input name="password" type="hidden"></form>
      <div class="console-screen console-text" data-console-screen></div>
    </section>
    <p class="hint console-hint">Click the shell to type into it. Ctrl+Shift+C and Ctrl+Shift+V copy and paste.
      It's bash when the image has it, sh otherwise; images without a shell can't have one. What you change here is lost
      when the container is made again, as Compose does on updates: keep data in volumes.</p>`;
}

export function containersPage(argument = "") {
  const intro = "Docker containers on this host, and their images.";
  const docker = store.docker;
  if (!docker) return `${heading("Containers", intro)}<p>Loading…</p>`;
  const [id, sub] = argument.split("/");
  if (id && sub === "shell" && docker.available) return shellPage(id);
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
    <div class="page-panels">${stacksPanel(docker)}${containersPanel(docker)}${imagesPanel(docker)}</div>`;
}

export function logsBody(answer) {
  return `<pre class="wide container-logs" tabindex="0">${esc(answer.logs) || "No output."}</pre>`;
}
