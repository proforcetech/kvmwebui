// Docker containers and images, read and changed through the agent.
// Every value from Docker passes through esc().

import { esc, store } from "./api.js";
import { button, checkField, field, heading, HOST_TARGET, selectField } from "./views.js";
import { formatBytes } from "./vms.js";

const STATES = {
  running: ["good", "Running"], paused: ["warning", "Paused"], restarting: ["warning", "Restarting"],
  exited: ["neutral", "Stopped"], created: ["neutral", "Created"], dead: ["bad", "Dead"], removing: ["neutral", "Removing"],
};

export function containerById(id) {
  return store.docker?.containers.find(item => item.id === id);
}

export function pullsRunning() {
  return [...(store.docker?.jobs || []), ...(store.docker?.stackJobs || []), ...(store.docker?.buildJobs || [])]
    .some(job => job.state === "running");
}

const STACK_ACTIONS = { up: "started", update: "updated", build: "built and started", pull: "images pulled", restart: "restarted",
  stop: "stopped", down: "taken down", remove: "removed, data kept", "remove-volumes": "removed with its volumes",
  "remove-files": "removed with its files", "remove-all": "removed with all its data", "delete-kept": "kept data deleted" };

export const openOutputs = new Set();  // Stack jobs whose output is shown.

// What a stack job is doing, or failed doing.
const STACK_RUNNING = { up: "starting", update: "updating", build: "building and starting", pull: "pulling images", restart: "restarting",
  stop: "stopping", down: "taking down", remove: "removing", "remove-volumes": "removing", "remove-files": "removing",
  "remove-all": "removing", "delete-kept": "deleting kept data" };
const SERVICE_WORDS = { start: ["starting", "started"], restart: ["restarting", "restarted"], stop: ["stopping", "stopped"],
  pull: ["pulling the image of", "image pulled for"], rebuild: ["rebuilding", "rebuilt"], recreate: ["recreating", "recreated"],
  scale: ["scaling", "scaled"] };
export const SERVICE_ACTIONS = {
  start: "Start it, with what it waits for", restart: "Restart its containers", stop: "Stop its containers",
  pull: "Pull its image again, without restarting it", rebuild: "Build its image again (pulling the base image), without restarting it",
  recreate: "Recreate its containers from the image they should run, leaving the others alone",
  scale: "Run it as this many containers",
};

function jobWords(job) {
  if (job.service) {
    const [doing, done] = SERVICE_WORDS[job.action] || [job.action, job.action];
    return `${job.state === "done" ? done : doing} ${job.service}${job.action === "scale" ? ` to ${job.count}` : ""}`;
  }
  const words = job.state === "done" ? STACK_ACTIONS : STACK_RUNNING;
  return words[job.action] || job.action;
}

function recent(job) {
  return job.state === "running" || Date.now() / 1000 - (job.finished || 0) < 600;
}

function stackJob(job) {
  const badge = job.state === "running" ? '<span class="badge neutral">Running</span>'
    : job.state === "done" ? '<span class="badge good">Done</span>'
      : job.state === "cancelled" ? '<span class="badge warning">Cancelled</span>' : '<span class="badge bad">Failed</span>';
  const lines = job.output.split("\n");
  return `<li><div><strong>${esc(job.stack)}</strong>: ${esc(jobWords(job))}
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
      <td class="row-actions">${button("Adopt", "docker-stack-adopt", { name: stack.name }, "small")}</td></tr>`;
  }
  return `<tr><td><a class="row-link" href="#containers/stack/${esc(stack.name)}"><strong>${esc(stack.name)}</strong></a>
      <br><small class="muted"><code>${esc(stack.directory)}</code></small></td>
    <td><span class="badge ${tone}">${esc(counts)}</span>${busy ? ' <span class="badge neutral">Working…</span>' : ""}</td>
    <td class="row-actions"><a class="button small" href="#containers/stack/${esc(stack.name)}">Open</a>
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
  const add = `${docker.stacks.length > 1 ? button("Several stacks", "stacks-many", {}, "small") : ""}${button("App catalog", "catalog", {}, "small")}${button("From Git", "docker-stack-git", {}, "small")}${button("New stack", "docker-stack-new", {}, "small primary")}`;
  return `<section class="panel"><div class="panel-head"><div><h2>Stacks</h2>
      <p>Groups of containers from a compose file KVM Edge keeps. Compose ${esc(docker.compose)}.</p></div>
      <div class="heading-actions">${add}</div></div>
    ${jobs.length ? `<ul class="docker-jobs stack-jobs">${jobs.map(stackJob).join("")}</ul>` : ""}
    <div class="table-wrap"><table><thead><tr><th scope="col">Stack</th><th scope="col">Containers</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${docker.stacks.map(stack => stackRow(stack, busy.has(stack.name))).join("")
        || '<tr><td colspan="3">No stacks yet. Paste a compose file to start one.</td></tr>'}</tbody></table></div></section>`;
}

// Stacks removed with their data kept, to restore or delete.
function keptPanel(docker) {
  const kept = docker.keptStacks || [];
  if (!kept.length) return "";
  const rows = kept.map(item => `<tr><td><strong>${esc(item.name)}</strong><br><small class="muted"><code>${esc(item.directory)}</code></small></td>
      <td>${esc(new Date(item.removed).toLocaleString())}</td>
      <td>${item.files.map(name => `<code>${esc(name)}</code>`).join(", ") || '<span class="muted">Nothing</span>'}</td>
      <td class="row-actions">${button("Restore", "docker-stack-restore", { id: item.id }, "small")}
        <button class="text-button remove" type="button" data-action="docker-stack-delete-kept" data-id="${esc(item.id)}"
          data-name="${esc(item.name)}">Delete</button></td></tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Kept from removed stacks</h2>
      <p>A removed stack's compose file, .env and directory, with any data bind-mounted from it. Restore one to start it
        again, or delete it once you're sure. Named volumes are kept by Docker.</p></div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Stack</th><th scope="col">Removed</th><th scope="col">Files</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

// What saving a stack or creating a container would open to other networks, as the agent listed it, with what to do about it.
export function exposedBody(exposed, what = "This stack", fix = "stack-publish-locally") {
  const privileges = exposed.filter(item => item.kind === "privilege");
  if (privileges.length) {
    return `<div class="callout warn"><p><strong>${esc(what)} would have more of the host than a container normally does:</strong></p>
      <ul>${privileges.map(item => `<li>${esc(item.text)}</li>`).join("")}</ul>
      <p>Anything that takes over the container gets these too. Privileged mode in particular is as good as root on the host.</p>
      <label class="check-inline"><input type="checkbox" name="acceptExposed"> Give it these, as asked</label></div>`;
  }
  return `<div class="callout warn"><p><strong>${esc(what)} would be reachable from other networks:</strong></p>
    <ul>${exposed.map(item => `<li>${esc(item.text)}</li>`).join("")}</ul>
    <p>Docker's rules for published ports come before KVM Edge's host firewall, so it doesn't stop them. To keep a port
      on this host, publish it on 127.0.0.1 and add a website for it, or reach it through an SSH tunnel.</p>
    ${fix ? `<div class="power-actions">${button("Publish ports on 127.0.0.1 instead", fix, {}, "small")}</div>` : ""}
    <label class="check-inline"><input type="checkbox" name="acceptExposed"> Save it with these open, as they are</label></div>`;
}

// Rewrite the short-form ports of a compose file to publish on 127.0.0.1: "8080:80" and "0.0.0.0:8080:80" become
// "127.0.0.1:8080:80", and "80" (a random port) "127.0.0.1::80". Long-form ports and anything else are left alone.
function localSpec(spec) {
  const match = /^(?:(?:0\.0\.0\.0|\[::\]|::):)?(?:(\d+(?:-\d+)?):)?(\d+(?:-\d+)?)(\/(?:tcp|udp|sctp))?$/.exec(spec);
  return match ? `127.0.0.1:${match[1] || ""}:${match[2]}${match[3] || ""}` : null;
}

export function publishLocally(text) {
  let block = null;  // The indentation of the ports: key whose list this is in.
  let changed = 0;
  const rewrite = (quote, spec) => {
    const fixed = localSpec(spec);
    if (!fixed) return null;
    changed += 1;
    return `${quote || '"'}${fixed}${quote || '"'}`;
  };
  const lines = text.split("\n").map(line => {
    const indent = line.match(/^ */)[0].length;
    const body = line.trim();
    if (block !== null && body && !body.startsWith("#")) {
      if (indent < block || (indent === block && !body.startsWith("-"))) block = null;
    }
    const flow = /^(\s*ports:\s*\[)([^\]]*)(\].*)$/.exec(line);
    if (flow) {
      const items = flow[2].split(",").map(part => {
        const item = /^(\s*)(["']?)([^"'\s]+)\2(\s*)$/.exec(part);
        const fixed = item && rewrite(item[2], item[3]);
        return fixed ? `${item[1]}${fixed}${item[4]}` : part;
      });
      return `${flow[1]}${items.join(",")}${flow[3]}`;
    }
    if (/^ports:\s*(#.*)?$/.test(body)) {
      block = indent;
      return line;
    }
    if (block === null) return line;
    const item = /^(\s*-\s*)(["']?)([^"'#\s]+)\2(\s*(?:#.*)?)$/.exec(line);
    const fixed = item && rewrite(item[2], item[3]);
    return fixed ? `${item[1]}${fixed}${item[4]}` : line;
  });
  return { text: lines.join("\n"), changed };
}

export function stackBody(stack, creating, name = "") {
  return `${creating ? `<div class="field wide" data-field="name"><label for="f-st-name">Name</label>
      <div class="input-row"><input id="f-st-name" name="name" maxlength="63" placeholder="grafana" value="${esc(name)}" data-required
        autocomplete="off" spellcheck="false" aria-describedby="f-st-name-hint"></div>
      <small class="hint" id="f-st-name-hint">The Compose project's name: lowercase letters, digits, - and _. Containers are named after it.</small></div>` : ""}
    <div class="field wide" data-field="compose"><label for="f-st-compose">compose.yaml</label>
      <textarea id="f-st-compose" name="compose" class="code-editor" rows="18" spellcheck="false" autocomplete="off"
        placeholder="services:&#10;  web:&#10;    image: nginx:1.27&#10;    ports:&#10;      - 127.0.0.1:8080:80&#10;    restart: unless-stopped"
        aria-describedby="f-st-compose-hint">${esc(stack?.compose || "")}</textarea>
      <small class="hint" id="f-st-compose-hint">Compose checks it before it's saved. Publish ports on 127.0.0.1 and add a website
        to reach them with HTTPS; relative paths such as <code>./data</code> are in the stack's directory${stack?.directory ? `, <code>${esc(stack.directory)}</code>` : ""}.</small></div>
    <div class="field wide" data-field="env"><label for="f-st-env">.env <span class="optional">optional</span></label>
      <textarea id="f-st-env" name="env" class="code-editor" rows="4" spellcheck="false" autocomplete="off"
        placeholder="POSTGRES_PASSWORD=…" aria-describedby="f-st-env-hint">${esc(stack?.env || "")}</textarea>
      <small class="hint" id="f-st-env-hint">Variables for the compose file, such as passwords, kept beside it readable by root only.</small></div>
    <div class="wide" data-exposed></div>
    <label class="check-inline wide"><input type="checkbox" name="start" checked> ${creating ? "Start it after saving" : "Apply the changes: make containers again where they changed"}</label>`;
}

// ---------- the app catalog

export function catalogBody(templates) {
  const tile = template => `<li class="catalog-item"><div><strong>${esc(template.name)}</strong>
      <small class="muted">version ${esc(template.version)}${template.builtin ? "" : " · imported"}</small>
      ${template.description ? `<p>${esc(template.description)}</p>` : ""}</div>
    <div class="row-actions">${button("Use", "catalog-use", { id: template.id }, "small primary")}
      <a class="text-button" href="/api/catalog/export?id=${encodeURIComponent(template.id)}" download>Export</a>
      ${template.builtin ? "" : `<button class="text-button remove" type="button" data-action="catalog-remove" data-id="${esc(template.id)}">Remove</button>`}</div></li>`;
  return `<p class="wide dialog-lead">Apps to start as a stack. Built-in ones use pinned image versions and publish their port on
      127.0.0.1 only, for a website in front of them.</p>
    <ul class="catalog-list wide">${templates.map(tile).join("")}</ul>
    <div class="field wide"><label for="f-cat-import">Import a template <span class="optional">optional</span></label>
      <input id="f-cat-import" name="import" type="file" accept=".json,application/json">
      <small class="hint">A <code>.kvm-edge-template.json</code> file, such as one exported here. A newer version of one you imported replaces it.</small></div>`;
}

const PARAMETER_FIELDS = {
  port: (parameter, scope) => field({ scope, name: parameter.name, label: parameter.label || parameter.name, type: "number",
    value: parameter.default ?? "", min: 1, max: 65535, hint: parameter.hint || "Published on 127.0.0.1 only: a website reaches it." }),
  number: (parameter, scope) => field({ scope, name: parameter.name, label: parameter.label || parameter.name, type: "number",
    value: parameter.default ?? "", min: parameter.min ?? -1e9, max: parameter.max ?? 1e9, hint: parameter.hint || "" }),
  secret: (parameter, scope) => field({ scope, name: parameter.name, label: parameter.label || parameter.name, type: "password",
    optional: true, autocomplete: "new-password", hint: parameter.hint || "Leave empty to have one made." }),
  hostname: (parameter, scope) => field({ scope, name: parameter.name, label: parameter.label || parameter.name,
    value: parameter.default || "", optional: parameter.required !== true, placeholder: "app.example.com", wide: true,
    hint: parameter.hint || "With a hostname, a website for it is offered once the stack is saved." }),
  choice: (parameter, scope) => selectField({ scope, name: parameter.name, label: parameter.label || parameter.name,
    value: parameter.default || parameter.choices[0], options: parameter.choices.map(choice => [choice, choice]), hint: parameter.hint || "" }),
  text: (parameter, scope) => field({ scope, name: parameter.name, label: parameter.label || parameter.name,
    value: parameter.default || "", optional: parameter.required === false, hint: parameter.hint || "", maxlength: 256 }),
};

export function catalogFormBody(template) {
  return `${template.description ? `<p class="wide dialog-lead">${esc(template.description)}</p>` : ""}
    ${(template.parameters || []).map(parameter => PARAMETER_FIELDS[parameter.type](parameter, "cat")).join("")}
    <p class="wide dialog-note">Next, the stack's compose file and .env are shown to check, with these values in the .env, before anything is saved.</p>`;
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

const OPEN = ["everywhere", "public"];

function portText(port) {
  if (!port.public) return `<span class="muted">${esc(port.private)}/${esc(port.protocol)} inside</span>`;
  const families = port.families?.length ? ` (${port.families.join(" and ")})` : "";
  const where = {
    local: "This host only", everywhere: `Open to every network, on every address of this host${families}`,
    public: `Open to every network, on ${port.address}, a public address`, lan: `Your LAN, on ${port.address}`,
  }[port.exposure] || `On ${port.address}`;
  const badge = {
    everywhere: '<span class="badge warning">Public</span>', public: '<span class="badge warning">Public</span>',
    lan: '<span class="badge neutral">LAN</span>', local: '<span class="badge neutral">Local</span>',
  }[port.exposure] || "";
  return `<span class="port ${OPEN.includes(port.exposure) ? "exposed" : ""}" title="${esc(where)}">
    ${port.exposure === "lan" || port.exposure === "public" ? `<code>${esc(port.address)}:${esc(port.public)}</code>` : `<code>${esc(port.public)}</code>`}
    → ${esc(port.private)}/${esc(port.protocol)} ${badge}
    ${website(port)}</span>`;
}

// How a container is reached other than through published ports.
function networking(container) {
  const notes = [];
  if (container.hostNetwork) {
    notes.push('<span class="badge warning" title="It listens on the host\'s own addresses">Host network</span>');
  }
  for (const own of container.ownAddresses || []) {
    notes.push(`<span class="badge warning" title="It has an address of its own on the LAN, through ${esc(own.driver)}">
      ${esc(own.address || own.network)}</span>`);
  }
  return notes.join(" ");
}

export function openToNetworks(container) {
  return container.state === "running" && (container.hostNetwork || container.ownAddresses?.length
    || container.ports.some(port => OPEN.includes(port.exposure)));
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
    <td><a class="row-link" href="#containers/${esc(container.id)}"><strong>${esc(container.name)}</strong></a>${container.service ? ` <small class="muted">${esc(container.service)}</small>` : ""}
      <br><small class="muted"><code>${esc(container.image)}</code></small></td>
    <td><span class="badge ${tone}">${esc(label)}</span><br><small class="muted">${esc(container.status)}</small></td>
    <td class="ports">${[networking(container), ...container.ports.map(portText)].filter(Boolean).join("<br>")
      || '<span class="muted">None</span>'}</td>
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
      <div class="heading-actions">${button("New container", "docker-container-new", {}, "small")}
        ${stopped ? button("Remove stopped", "docker-prune", { what: "containers" }, "small") : ""}</div></div>
    <div class="table-wrap"><table class="containers"><thead><tr><th scope="col">Container</th><th scope="col">State</th>
      <th scope="col">Published ports</th><th scope="col">Use</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No containers.</td></tr>'}</tbody></table></div></section>`;
}

function exposedNotice(docker) {
  const running = docker.containers.filter(item => item.state === "running");
  const published = running.filter(item => item.ports.some(port => OPEN.includes(port.exposure)));
  const host = running.filter(item => item.hostNetwork);
  const own = running.filter(item => item.ownAddresses?.length);
  if (!published.length && !host.length && !own.length) return "";
  const names = items => items.map(item => esc(item.name)).join(", ");
  const firewall = store.saved?.config?.firewall?.hostInput;
  const parts = [];
  if (published.length) {
    parts.push(`<p><strong>${names(published)} ${published.length === 1 ? "publishes ports" : "publish ports"} to every network.</strong>
      Docker forwards them with rules of its own${firewall ? ", ahead of KVM Edge's host firewall, which doesn't stop them" : ""},
      so anyone who can reach this host can connect. To keep a port private, publish it on 127.0.0.1
      (<code>-p 127.0.0.1:8080:80</code>, or <code>"127.0.0.1:8080:80"</code> in Compose) and reach it through an SSH tunnel
      or a website.</p>`);
  }
  if (host.length) {
    parts.push(`<p><strong>${names(host)} ${host.length === 1 ? "uses" : "use"} the host's network</strong>: every port
      ${host.length === 1 ? "it listens" : "they listen"} on is open on the host's addresses.${firewall
        ? " KVM Edge's host firewall does apply to these." : " Turn on KVM Edge's host firewall to limit who can connect."}</p>`);
  }
  if (own.length) {
    parts.push(`<p><strong>${names(own)} ${own.length === 1 ? "has an address" : "have addresses"} of ${own.length === 1 ? "its" : "their"}
      own on the LAN</strong> (macvlan or ipvlan). Every port ${own.length === 1 ? "it listens" : "they listen"} on is open
      there, and neither Docker's port publishing nor KVM Edge's firewall controls it.</p>`);
  }
  return `<div class="callout warn">${parts.join("")}</div>`;
}

function jobsPanel(docker) {
  const jobs = docker.jobs.filter(job => job.state === "running" || Date.now() / 1000 - (job.finished || 0) < 600);
  if (!jobs.length) return "";
  const doing = { recreate: "Recreate ", push: "Push " };
  return `<ul class="docker-jobs">${jobs.map(job => `<li><strong>${esc(doing[job.kind] || "")}${esc(job.reference)}</strong>
      ${job.state === "running" ? `${esc(job.status)}${job.total ? ` · ${esc(formatBytes(job.done))} of ${esc(formatBytes(job.total))}` : ""}`
        : job.state === "done" ? `<span class="badge good">${job.kind === "pull" ? "Pulled" : esc(job.status)}</span>
          ${(job.notes || []).map(note => `<small class="muted">${esc(note)}</small>`).join(" ")}`
          : job.state === "cancelled" ? '<span class="badge warning">Cancelled</span>'
            : `<span class="badge bad">Failed</span> ${esc(job.error)}`}</li>`).join("")}</ul>`;
}

// Image builds: running, and those that ended in the last ten minutes, with their output.
function buildJobsPanel(docker) {
  const jobs = (docker.buildJobs || []).filter(recent);
  if (!jobs.length) return "";
  return `<ul class="docker-jobs stack-jobs">${jobs.map(job => {
    const badge = job.state === "running" ? '<span class="badge neutral">Building</span>'
      : job.state === "done" ? '<span class="badge good">Done</span>'
        : job.state === "cancelled" ? '<span class="badge warning">Cancelled</span>' : '<span class="badge bad">Failed</span>';
    const last = job.output.split("\n").at(-1);
    return `<li><div><strong>${esc(job.tag)}</strong> from ${esc(job.source)} ${badge}
        ${job.error ? `<small class="error-text">${esc(job.error)}</small>` : job.state === "running" ? `<small class="muted">${esc(last)}</small>`
          : (job.notes || []).map(note => `<small class="muted">${esc(note)}</small>`).join(" ")}
        ${job.cancellable ? `<button class="text-button remove" type="button" data-action="task-cancel" data-task="${esc(job.id)}">Cancel</button>` : ""}</div>
      <details data-job-output="${esc(job.id)}"${job.state === "failed" || openOutputs.has(job.id) ? " open" : ""}><summary>Output</summary><pre class="container-logs stack-output">${esc(job.output) || "No output yet."}</pre></details></li>`;
  }).join("")}</ul>`;
}

const PLATFORM_NAMES = { "linux/amd64": "x86-64", "linux/arm64": "64-bit Arm", "linux/arm/v7": "32-bit Arm (v7)",
  "linux/arm/v6": "32-bit Arm (v6)", "linux/386": "32-bit x86", "linux/ppc64le": "POWER", "linux/s390x": "IBM Z",
  "linux/riscv64": "RISC-V" };

// The dialog for building an image: where its files come from, its name, and how to build it.
export function buildBody(info, stacks) {
  const managed = stacks.filter(stack => stack.managed).map(stack => stack.name);
  const platforms = (info.platforms || []).filter(item => PLATFORM_NAMES[item.split("/").slice(0, 3).join("/")] || /^linux\//.test(item));
  const area = (name, label, hint) => `<div class="field wide" data-field="${name}"><label for="f-build-${name}">${label}
      <span class="optional">optional</span></label><textarea id="f-build-${name}" name="${name}" rows="3" spellcheck="false"
      autocomplete="off" aria-describedby="f-build-${name}-hint f-build-${name}-msg"></textarea>
    <small class="hint" id="f-build-${name}-hint">${hint}</small><small class="field-msg" id="f-build-${name}-msg" hidden></small></div>`;
  const builder = !info.buildkit
    ? '<p class="wide callout">BuildKit (docker buildx) isn\'t installed, so the classic builder builds, for this host\'s platform only. Install <code>docker-buildx</code> (or <code>docker-buildx-plugin</code>) for BuildKit.</p>'
    : `<p class="wide dialog-note">BuildKit ${esc(info.version || "")} builds, with the ${esc(info.driver || "docker")} driver${info.builder ? ` (builder ${esc(info.builder)})` : ""}.
        ${info.driver === "docker" ? `Several platforms at once need a builder of their own. ${button("Create one", "docker-builder-create", {}, "small")}` : ""}</p>`;
  return `${selectField({ scope: "build", name: "stack", label: "Build from", wide: true, value: managed[0] || "",
      options: [...managed.map(name => [name, `Stack ${name}'s folder`]), ["", "An archive from this computer"]] })}
    <div class="field wide" data-field="file" data-build-upload${managed.length ? " hidden" : ""}><label for="f-build-file">Build context</label>
      <input id="f-build-file" name="file" type="file" accept=".tar,.tar.gz,.tgz,.tar.xz,.tar.bz2,application/x-tar,application/gzip">
      <small class="hint">A tar archive of the folder to build, up to 1 GiB: <code>tar czf app.tar.gz -C app .</code> It's unpacked into a folder only the agent can use, checked first, and deleted after the build.</small>
      <small class="field-msg" id="f-build-file-msg" hidden></small></div>
    ${field({ scope: "build", name: "folder", label: "Folder inside it", optional: true, placeholder: "app", maxlength: 255,
      hint: "Where the build's files are, if not at the top." })}
    ${field({ scope: "build", name: "dockerfile", label: "Dockerfile", optional: true, placeholder: "Dockerfile", maxlength: 255,
      hint: "Its path inside that folder." })}
    ${field({ scope: "build", name: "tag", label: "Image name", wide: true, placeholder: "myapp:1.0", maxlength: 255,
      hint: "With a registry's address to push it there, such as <code>ghcr.io/owner/myapp:1.0</code>." })}
    ${area("args", "Build arguments", "One per line: <code>VERSION=1.2</code>. They're kept in the image's history, so don't pass secrets this way.")}
    ${builder}
    ${info.buildkit && platforms.length ? `<fieldset class="wide plain build-platforms"><legend>Platforms <span class="optional">optional</span></legend>
      ${platforms.map(item => `<label class="check-inline"><input type="checkbox" name="platform" value="${esc(item)}"> ${esc(PLATFORM_NAMES[item] || item)} <code>${esc(item)}</code></label>`).join("")}
      <small class="hint">None chosen builds for this host. Several at once need a push to a registry.</small></fieldset>` : ""}
    ${checkField({ scope: "build", name: "push", label: "Push it to its registry after building", hint: "Using the registry login kept under Registries, if there is one." })}
    ${checkField({ scope: "build", name: "pull", label: "Pull newer base images first" })}
    ${checkField({ scope: "build", name: "noCache", label: "Build every step again, without the cache" })}
    ${field({ scope: "build", name: "memoryMb", label: "Memory limit", type: "number", optional: true, min: 64, max: 1048576,
      after: '<span class="input-suffix">MiB</span>', hint: "With a memory or CPU limit, the classic builder builds: BuildKit can't limit one build." })}
    ${field({ scope: "build", name: "cpus", label: "CPU limit", type: "number", optional: true, min: 0.1, max: 256, step: 0.1,
      after: '<span class="input-suffix">CPUs</span>' })}
    ${field({ scope: "build", name: "minutes", label: "Stop it after", type: "number", value: 60, min: 1, max: 360,
      after: '<span class="input-suffix">minutes</span>' })}`;
}

function shortId(id) {
  return id.replace("sha256:", "").slice(0, 12);
}

// Whether a tag's registry has a newer image, once checked.
function updateBadge(tag) {
  const update = store.dockerUpdates?.[tag];
  if (!update) return "";
  if (update.status === "newer") {
    return ` <span class="badge warning">Newer image</span> <button class="text-button" type="button" data-action="docker-pull-update"
      data-reference="${esc(tag)}">Pull it</button>`;
  }
  if (update.status === "current") return ' <span class="badge good">Up to date</span>';
  return ` <span class="badge neutral" title="${esc(update.error || "")}">Couldn't check</span>`;
}

function imagesPanel(docker) {
  const rows = docker.images.map(image => {
    const label = image.tags[0] || shortId(image.id);
    const ref = image.tags[0] || image.id;
    return `<tr>
      <td>${image.tags.length ? image.tags.map(tag => `<code>${esc(tag)}</code>${updateBadge(tag)}`).join("<br>") : '<span class="muted">Unnamed</span>'}
        <br><small class="muted">${esc(shortId(image.id))}</small></td>
      <td>${esc(formatBytes(image.size))}</td>
      <td>${image.usedBy.length ? esc(image.usedBy.join(", ")) : '<span class="muted">Not in use</span>'}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="docker-image-detail" data-image="${esc(ref)}">Details</button>
        <button class="text-button" type="button" data-action="docker-image-tag" data-image="${esc(ref)}" data-label="${esc(label)}">Tag</button>
        ${image.tags.length ? `<button class="text-button" type="button" data-action="docker-push" data-image="${esc(image.id)}">Push</button>` : ""}
        ${image.usedBy.length ? "" : `<button class="text-button remove" type="button" data-action="docker-image-remove"
        data-image="${esc(ref)}" data-label="${esc(label)}">Remove</button>`}</td>
    </tr>`;
  }).join("");
  const dangling = docker.images.some(image => !image.tags.length && !image.usedBy.length);
  const unused = docker.images.some(image => !image.usedBy.length);
  const tagged = docker.images.some(image => image.tags.length);
  return `<section class="panel"><div class="panel-head"><div><h2>Images</h2>
      <p>${esc(formatBytes(docker.images.reduce((total, image) => total + (image.size || 0), 0)))} in all. Layers images share are counted for each.</p></div>
      <div class="heading-actions">${button("Pull image", "docker-pull", {}, "small")}${button("Build image", "docker-build", {}, "small")}
        ${tagged ? button("Check for updates", "docker-image-updates", {}, "small") : ""}</div></div>
    ${jobsPanel(docker)}${buildJobsPanel(docker)}
    <div class="table-wrap"><table><thead><tr><th scope="col">Image</th><th scope="col">Size</th><th scope="col">Used by</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No images.</td></tr>'}</tbody></table></div>
    <div class="panel-foot power-actions">${dangling ? button("Remove unnamed", "docker-prune", { what: "images" }, "small") : ""}
      ${unused ? button("Remove unused", "docker-prune", { what: "unused-images" }, "small") : ""}
      ${button("Clear build cache", "docker-prune", { what: "build-cache" }, "small")}</div></section>`;
}

export function imageBody(image) {
  const list = items => items.map(item => `<code>${esc(item)}</code>`).join(" ") || '<span class="muted">None</span>';
  return `<dl class="details wide">
      ${row("Tags", list(image.tags))}
      ${row("Digests", image.digests.length ? image.digests.map(digest => `<code class="digest">${esc(digest)}</code>`).join("<br>")
        : '<span class="muted">None: built here, or not pushed or pulled</span>')}
      ${row("Platform", esc(image.platform))}
      ${row("Created", dockerTime(image.created) && esc(dockerTime(image.created)))}
      ${row("Size", esc(formatBytes(image.size)))}
      ${row("Command", argv([...(image.entrypoint || []), ...(image.command || [])]))}
      ${row("Ports", image.ports.length ? list(image.ports) : null)}
      ${row("Volumes", image.volumes.length ? list(image.volumes) : null)}
      ${row("User", image.user && `<code>${esc(image.user)}</code>`)}
      ${row("Used by", image.usedBy.length ? image.usedBy.map(esc).join(", ") : '<span class="muted">No container</span>')}
    </dl>
    ${image.env.length ? `<details class="wide labels"><summary>${image.env.length} environment variable${image.env.length === 1 ? "" : "s"} set by the image</summary>
      <pre class="container-logs">${image.env.map(esc).join("\n")}</pre></details>` : ""}
    <div class="wide table-wrap"><table class="layers"><thead><tr><th scope="col">Layer: how it was made</th><th scope="col">Size</th></tr></thead>
      <tbody>${image.layers.map(layer => `<tr><td><code>${esc(layer.step || "—")}</code></td><td>${layer.size ? esc(formatBytes(layer.size)) : '<span class="muted">—</span>'}</td></tr>`).join("")}</tbody></table></div>`;
}

// A shell's options, as chosen on its page; a new choice is a new session.
export function shellOptions(id) {
  return store.shellOptions?.[id] || { shell: "auto", user: "", workDir: "", session: 0 };
}

export function shellKey(id) {
  return `shell/${id}/${shellOptions(id).session}`;
}

export function shellTarget(container) {
  const { shell, user, workDir } = shellOptions(container.id);
  return { uuid: container.id, key: shellKey(container.id), name: container.name, shell: true,
    endpoint: `/api/docker/containers/${container.id}/shell`, options: { shell, user, workDir } };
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
  const options = shellOptions(id);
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
    <details class="shell-options"><summary>Shell options</summary>
      <form class="shell-options-form" data-shell-options="${esc(id)}">
        <label>Shell <select name="shell">${["auto", "bash", "sh", "ash", "zsh"].map(item => `<option value="${item}"${options.shell === item ? " selected" : ""}>${item === "auto" ? "bash, or sh" : item}</option>`).join("")}</select></label>
        <label>User <input name="user" value="${esc(options.user)}" placeholder="The image's" maxlength="64" autocomplete="off" spellcheck="false"></label>
        <label>Working directory <input name="workDir" value="${esc(options.workDir)}" placeholder="The image's" maxlength="255" autocomplete="off" spellcheck="false"></label>
        <button class="button small" type="submit">Open a new shell</button>
      </form>
      <p class="hint">A user is a name or number in the container, such as <code>www-data</code> or <code>1000:1000</code>.
        Each window has a shell of its own: <a href="?popout#containers/${esc(id)}/shell" target="_blank" rel="noopener">open another in a new window</a>.</p>
    </details>
    <p class="hint console-hint">Click the shell to type into it. Ctrl+Shift+C and Ctrl+Shift+V copy and paste.
      It's bash when the image has it, sh otherwise; images without a shell can't have one. What you change here is lost
      when the container is made again, as Compose does on updates: keep data in volumes.</p>`;
}

export function containersPage(argument = "") {
  const intro = "Docker containers on this host, and their images.";
  const docker = store.docker;
  if (!docker) return `${heading("Containers", intro)}<p>Loading…</p>`;
  const [id, sub] = argument.split("/");
  if (id === "stack" && sub && docker.available) return stackPage(sub);
  if (id && sub === "shell" && docker.available) return shellPage(id);
  if (id && !sub && docker.available) return detailPage(id);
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
    <div class="page-panels">${stacksPanel(docker)}${keptPanel(docker)}${containersPanel(docker)}${imagesPanel(docker)}
      ${networksPanel(docker)}${volumesPanel(docker)}${registriesPanel(docker)}</div>`;
}

// The logs dialog: its controls, then the lines, which logLines() fills.
export function logsBody(answer) {
  return `<div class="wide log-controls">
      <label>Lines <select name="tail">${[100, 200, 1000, 2000].map(n => `<option value="${n}"${n === 200 ? " selected" : ""}>${n}</option>`).join("")}</select></label>
      ${answer.tty ? '<span class="muted" title="A container with a terminal mixes both streams">One stream (terminal)</span>'
        : `<label>Stream <select name="stream"><option value="both">Both</option><option value="out">Output (stdout)</option>
          <option value="err">Errors (stderr)</option></select></label>`}
      <label class="check-inline"><input type="checkbox" name="timestamps" checked> Times</label>
      <label class="check-inline"><input type="checkbox" name="follow"> Follow</label>
      <input type="search" name="search" placeholder="Search" aria-label="Search the logs" autocomplete="off" spellcheck="false">
      <span class="muted" data-log-count></span>
      ${button("Download", "docker-logs-download", {}, "small")}
    </div>
    <pre class="wide container-logs" tabindex="0" data-logs></pre>`;
}

// The lines as shown: errors marked, times hidden if asked, and only those with the search's text.
export function logLines(lines, { timestamps = true, search = "" } = {}) {
  const wanted = search.trim().toLowerCase();
  const shown = lines.map(line => ({ ...line, text: timestamps ? line.text : line.text.replace(/^\S+Z /, "") }))
    .filter(line => !wanted || line.text.toLowerCase().includes(wanted));
  return {
    html: shown.map(line => `<span class="log-line${line.stream === "err" ? " stderr" : ""}">${esc(line.text)}</span>`).join("\n")
      || (wanted ? "Nothing matches." : "No output."),
    count: shown.length,
  };
}

export function processesBody(answer) {
  return `<div class="wide table-wrap"><table class="processes"><thead><tr>${answer.titles.map(title => `<th scope="col">${esc(title)}</th>`).join("")}</tr></thead>
    <tbody>${answer.processes.map(row => `<tr>${row.map(cell => `<td><code>${esc(cell)}</code></td>`).join("")}</tr>`).join("")
      || `<tr><td colspan="${answer.titles.length || 1}">Nothing runs in it.</td></tr>`}</tbody></table></div>`;
}

// ---------- one container in detail

// Docker's times, or null for its "never" (year 1).
function dockerTime(value) {
  if (!value || value.startsWith("0001-")) return null;
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function row(label, value) {
  return value === null || value === undefined || value === "" ? "" : `<div><dt>${label}</dt><dd>${value}</dd></div>`;
}

function argv(items) {
  return items?.length ? `<code>${items.map(item => esc(/[\s"'$]/.test(item) ? JSON.stringify(item) : item)).join(" ")}</code>` : null;
}

const HEALTH = { healthy: "good", unhealthy: "bad", starting: "warning" };

function seconds(value) {
  if (!value) return null;
  return value % 60 ? `${value} s` : `${value / 60} min`;
}

function overviewPanel(item) {
  const state = item.state;
  const restart = { no: "Never", always: "Always", "unless-stopped": "Unless stopped by hand",
    "on-failure": `On failure${item.restart.maximumRetries ? `, up to ${item.restart.maximumRetries} times` : ""}` }[item.restart.policy]
    || item.restart.policy;
  const health = item.health ? `<span class="badge ${HEALTH[item.health.status] || "neutral"}">${esc(item.health.status)}</span>
    ${item.health.failingStreak ? `<small class="muted">failed ${item.health.failingStreak} time${item.health.failingStreak === 1 ? "" : "s"} in a row</small>` : ""}
    ${item.health.last?.output ? `<pre class="health-output">${esc(item.health.last.output.trim())}</pre>` : ""}` : null;
  return `<section class="panel"><div class="panel-head"><div><h2>Overview</h2></div></div><dl class="details">
    ${row("Image", `<code>${esc(item.image)}</code>`)}
    ${row("Digest", item.digests.length ? item.digests.map(digest => `<code class="digest">${esc(digest)}</code>`).join("<br>")
      : '<span class="muted">None: built here, or pulled without one</span>')}
    ${row("Platform", item.platform && esc(item.platform))}
    ${row("Created", dockerTime(item.created) && esc(dockerTime(item.created)))}
    ${row(state.status === "running" ? "Started" : "Last started", dockerTime(state.startedAt) && esc(dockerTime(state.startedAt)))}
    ${state.status !== "running" ? row("Stopped", dockerTime(state.finishedAt) && `${esc(dockerTime(state.finishedAt))}
      <small class="muted">exit code ${esc(state.exitCode)}${state.oomKilled ? ", ended for using too much memory" : ""}</small>`) : ""}
    ${row("Error", state.error && esc(state.error))}
    ${row("Restart policy", `${esc(restart)}${state.restarts ? ` <small class="muted">restarted ${esc(state.restarts)} time${state.restarts === 1 ? "" : "s"}</small>` : ""}`)}
    ${row("Health", health)}
    ${row("Health check", item.healthcheck && `${item.healthcheck.test[0] === "CMD-SHELL"
      ? `<code>${esc(item.healthcheck.test.slice(1).join(" "))}</code>` : argv(item.healthcheck.test.slice(1)) || ""} <small class="muted">${[
      seconds(item.healthcheck.interval) && `every ${seconds(item.healthcheck.interval)}`,
      seconds(item.healthcheck.timeout) && `timeout ${seconds(item.healthcheck.timeout)}`,
      item.healthcheck.retries && `${item.healthcheck.retries} retries`].filter(Boolean).map(esc).join(", ")}</small>`)}
    ${row("Compose", item.project && `${esc(item.project)}${item.service ? ` <small class="muted">service ${esc(item.service)}</small>` : ""}`)}
  </dl></section>`;
}

function commandPanel(item) {
  const rows = [row("Entry point", argv(item.entrypoint)), row("Command", argv(item.command)),
    row("Working directory", item.workdir && `<code>${esc(item.workdir)}</code>`), row("User", item.user && `<code>${esc(item.user)}</code>`),
    row("Terminal", item.tty ? "Yes" : null)].join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Command</h2>
      <p>What runs in it.${item.redacted && !item.revealed ? " Arguments that look like secrets show as •••." : ""}</p></div></div>
    ${rows.trim() ? `<dl class="details">${rows}</dl>` : '<p class="muted">The image\'s own command, as its maker set it.</p>'}</section>`;
}

function portsPanel(item) {
  const host = item.networkMode === "host";
  return `<section class="panel"><div class="panel-head"><div><h2>Ports and networks</h2>
      <p>${host ? "It uses the host's network: every port it listens on is open on the host's addresses." : "Published ports, and the Docker networks it's on."}</p></div></div>
    ${item.ports.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">Port</th><th scope="col">Reachable from</th></tr></thead><tbody>
      ${item.ports.map(port => `<tr><td><code>${esc(port.private)}/${esc(port.protocol)}</code></td><td>${portText(port)}</td></tr>`).join("")}
    </tbody></table></div>` : ""}
    ${item.networks.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">Network</th><th scope="col">Address</th>
      <th scope="col">Also known as</th></tr></thead><tbody>
      ${item.networks.map(net => `<tr><td><strong>${esc(net.name)}</strong></td>
        <td>${[net.ipv4, net.ipv6].filter(Boolean).map(address => `<code>${esc(address)}</code>`).join("<br>") || '<span class="muted">None while stopped</span>'}
          ${net.mac ? `<br><small class="muted">${esc(net.mac)}</small>` : ""}</td>
        <td>${net.aliases.map(esc).join(", ") || '<span class="muted">—</span>'}</td></tr>`).join("")}
    </tbody></table></div>` : `<p class="muted">Network: ${esc(item.networkMode || "none")}.</p>`}
  </section>`;
}

function storagePanel(item) {
  const kinds = { volume: "Volume", bind: "Host path", tmpfs: "tmpfs (memory)" };
  return `<section class="panel"><div class="panel-head"><div><h2>Storage</h2>
      <p>${item.mounts.length ? "What's mounted in it. Its own files go when it's removed; these stay." : "Nothing mounted: everything it writes goes with it when it's removed."}</p></div></div>
    ${item.mounts.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">In the container</th><th scope="col">From</th>
      <th scope="col">Access</th></tr></thead><tbody>
      ${item.mounts.map(mount => `<tr><td><code>${esc(mount.destination)}</code></td>
        <td>${esc(kinds[mount.type] || mount.type)} ${mount.type === "volume" ? `<strong>${esc(mount.name || "")}</strong>`
          : mount.source ? `<code>${esc(mount.source)}</code>` : ""}</td>
        <td>${mount.readOnly ? "Read-only" : "Read and write"}</td></tr>`).join("")}
    </tbody></table></div>` : ""}
  </section>`;
}

function limitsPanel(item) {
  const limits = item.limits;
  const risky = [item.privileged && "Privileged: it has every power root has on the host",
    item.capAdd.length && `Extra capabilities: ${item.capAdd.join(", ")}`,
    item.devices && `${item.devices} host device${item.devices === 1 ? "" : "s"} passed through`].filter(Boolean);
  return `<section class="panel"><div class="panel-head"><div><h2>Limits and privileges</h2></div></div><dl class="details">
    ${row("Memory", limits.memory ? esc(formatBytes(limits.memory)) : '<span class="muted">No limit</span>')}
    ${row("Memory reserved", limits.memoryReservation && esc(formatBytes(limits.memoryReservation)))}
    ${row("CPUs", limits.cpus ? esc(String(Math.round(limits.cpus * 100) / 100)) : '<span class="muted">No limit</span>')}
    ${row("CPU set", limits.cpuset && `<code>${esc(limits.cpuset)}</code>`)}
    ${row("Processes", limits.pids && limits.pids > 0 ? esc(limits.pids) : null)}
    ${row("Root file system", item.readOnlyRoot ? "Read-only" : null)}
    ${risky.length ? row("Privileges", risky.map(text => `<span class="badge warning">${esc(text)}</span>`).join("<br>")) : ""}
  </dl></section>`;
}

function environmentPanel(item) {
  const reveal = item.redacted && !item.revealed;
  const toggle = item.env.length || item.redacted
    ? button(item.revealed ? "Hide values" : "Show values", item.revealed ? "docker-detail-hide" : "docker-detail-reveal", { id: item.id }, "small") : "";
  return `<section class="panel"><div class="panel-head"><div><h2>Environment and labels</h2>
      <p>${reveal ? "Values are hidden, as they often hold passwords. Showing them is noted in the audit log." : "Settings passed to it."}</p></div>
      ${toggle ? `<div class="heading-actions">${toggle}</div>` : ""}</div>
    ${item.env.length ? `<h3 class="sub-heading">Environment</h3><dl class="details env-list">${item.env.map(entry =>
      `<div><dt><code>${esc(entry.name)}</code></dt><dd>${entry.value === null ? '<span class="muted">•••</span>' : `<code>${esc(entry.value)}</code>`}</dd></div>`).join("")}</dl>`
      : '<p class="muted">No environment variables.</p>'}
    ${item.labels.length ? `<details class="labels"><summary>${item.labels.length} label${item.labels.length === 1 ? "" : "s"}</summary>
      <dl class="details env-list">${item.labels.map(label => `<div><dt><code>${esc(label.name)}</code></dt><dd><code>${esc(label.value)}</code></dd></div>`).join("")}</dl></details>` : ""}
  </section>`;
}

// Changing a container: standalone ones are edited, updated, renamed and rolled back here; Compose's in their stack.
function changePanel(item) {
  const jobs = (store.docker.jobs || []).filter(job => job.kind === "recreate" && job.reference === item.name
    && (job.state === "running" || Date.now() / 1000 - (job.finished || 0) < 600));
  const previous = store.docker.containers.find(other => other.name === `${item.name}.previous`);
  const id = { id: item.id };
  if (item.project) {
    return `<div class="callout">It belongs to the Compose project <strong>${esc(item.project)}</strong>: change it in its stack,
      as Compose would make it again otherwise. ${button("Clone", "docker-container-clone", id, "small")}</div>`;
  }
  return `<div class="power-actions container-changes">
      ${button("Edit", "docker-container-edit", id, "small")}${button("Update image", "docker-container-update", id, "small")}
      ${button("Clone", "docker-container-clone", id, "small")}${button("Rename", "docker-container-rename", id, "small")}
      ${previous ? button("Roll back", "docker-container-rollback", id, "small") : ""}
    </div>
    ${previous ? `<p class="dialog-note">The container it replaced is kept, stopped, as <strong>${esc(previous.name)}</strong>
      (<code>${esc(previous.image)}</code>). Roll back to it, or remove it from the containers list once you're happy.</p>` : ""}
    ${jobs.length ? `<ul class="docker-jobs">${jobs.map(job => `<li>${job.state === "running" ? `<strong>Recreating</strong> ${esc(job.status)}`
      : job.state === "done" ? `<span class="badge good">${esc(job.status)}</span> ${(job.notes || []).map(esc).join(" ")}`
        : `<span class="badge bad">Failed</span> ${esc(job.error)}`}</li>`).join("")}</ul>` : ""}`;
}

function detailPage(id) {
  const back = '<a class="back-link" href="#containers"><span aria-hidden="true">←</span> Containers</a>';
  const summary = containerById(id);
  const loaded = store.containerDetail?.id === id ? store.containerDetail : null;
  if (!loaded || (!loaded.container && !loaded.error)) return `${back}<p>Loading the container…</p>`;
  if (loaded.error) return `${back}${heading("Container not found", `${esc(loaded.error)} It may have been removed.`)}`;
  const item = loaded.container;
  const [tone, label] = STATES[item.state.status] || ["neutral", item.state.status];
  return `${back}
    <div class="page-heading"><div><h1>${esc(item.name)} <span class="badge ${tone}">${esc(label)}</span></h1>
      <p><code>${esc(item.image)}</code> · ${esc(shortId(item.id))}${item.managed ? " · Created in KVM Edge" : ""}</p></div>
      <div class="heading-actions power-actions">${summary ? actions(summary) : ""}
        ${item.state.status === "running" ? button("Processes", "docker-processes", { id }, "small") : ""}
        ${button("Refresh", "docker-detail-refresh", { id }, "small")}</div></div>
    ${changePanel(item)}
    <div class="vm-detail">${overviewPanel(item)}${commandPanel(item)}${portsPanel(item)}${storagePanel(item)}${limitsPanel(item)}${environmentPanel(item)}</div>`;
}

// ---------- a new container

const PORT_LINE = /^(?:(\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}):)?(?:(\d*):)?(\d+)(?:\/(tcp|udp))?$/;

// Ports, one a line as docker run -p takes them: "8080:80", "0.0.0.0:8080:80", "[::1]:53:53/udp", or "80" for any free host port.
// Without an address a port is published on 127.0.0.1, this host only.
export function parsePorts(text) {
  return text.split("\n").map((raw, index) => [raw.trim(), index + 1]).filter(([line]) => line && !line.startsWith("#"))
    .map(([line, number]) => {
      const match = PORT_LINE.exec(line);
      if (!match) throw new Error(`Line ${number} of the ports isn't like 8080:80, 0.0.0.0:8080:80 or 53/udp.`);
      return { address: match[1] ? match[1].replace(/^\[|\]$/g, "") : "127.0.0.1", host: Number(match[2] || 0),
        container: Number(match[3]), protocol: match[4] || "tcp" };
    });
}

// The ports text with every port published on 127.0.0.1, and how many changed.
export function portsLocally(text) {
  let changed = 0;
  const lines = text.split("\n").map(raw => {
    const match = PORT_LINE.exec(raw.trim());
    if (!match || !match[1] || ["127.0.0.1", "[::1]"].includes(match[1])) return raw;
    changed += 1;
    return `127.0.0.1:${match[2] || ""}:${match[3]}${match[4] ? `/${match[4]}` : ""}`;
  });
  return { text: lines.join("\n"), changed };
}

// Mounts, one a line: "data:/var/lib/app" (a named volume), "/srv/app:/config:ro" (a host path), or "tmpfs:/cache:64" (MiB).
export function parseMounts(text) {
  return text.split("\n").map((raw, index) => [raw.trim(), index + 1]).filter(([line]) => line && !line.startsWith("#"))
    .map(([line, number]) => {
      const parts = line.split(":");
      const [source, target, option = ""] = parts;
      const wrong = () => new Error(`Line ${number} of the mounts isn't like data:/var/lib/app, /srv/app:/config:ro or tmpfs:/cache.`);
      if (parts.length < 2 || parts.length > 3 || !source || !target) throw wrong();
      if (source === "tmpfs") {
        if (option && !/^\d+$/.test(option)) throw wrong();
        return { type: "tmpfs", target, ...(option ? { sizeMiB: Number(option) } : {}) };
      }
      if (option && !["ro", "rw"].includes(option)) throw wrong();
      return { type: source.startsWith("/") ? "bind" : "volume", source, target, readonly: option === "ro" };
    });
}

// A spec's ports and mounts as the dialog's lines, the way parsePorts and parseMounts read them.
export function formatPorts(ports = []) {
  return ports.map(port => {
    const address = port.address.includes(":") ? `[${port.address}]` : port.address;
    const protocol = port.protocol === "tcp" ? "" : `/${port.protocol}`;
    if (port.address === "127.0.0.1") return `${port.host ? `${port.host}:` : ""}${port.container}${protocol}`;
    return `${address}:${port.host || ""}:${port.container}${protocol}`;
  }).join("\n");
}

export function formatMounts(mounts = []) {
  return mounts.map(mount => (mount.type === "tmpfs" ? `tmpfs:${mount.target}${mount.sizeMiB ? `:${mount.sizeMiB}` : ""}`
    : `${mount.source}:${mount.target}${mount.readonly ? ":ro" : ""}`)).join("\n");
}

export function containerBody(docker, spec = null, mode = "create") {
  const images = docker.images.flatMap(image => image.tags);
  const networks = (docker.networks || []).filter(net => !["host", "none"].includes(net.name));
  const filled = { ports: formatPorts(spec?.ports), mounts: formatMounts(spec?.mounts), env: spec?.env || "",
    devices: formatDevices(spec?.devices) };
  const area = (name, label, rows, placeholder, hint, optional = true) => `<div class="field wide" data-field="${name}">
      <label for="f-ct-${name}">${label}${optional ? ' <span class="optional">optional</span>' : ""}</label>
      <textarea id="f-ct-${name}" name="${name}" class="code-editor" rows="${rows}" spellcheck="false" autocomplete="off"
        placeholder="${placeholder}" aria-describedby="f-ct-${name}-hint">${esc(filled[name])}</textarea>
      <small class="hint" id="f-ct-${name}-hint">${hint}</small></div>`;
  const network = spec?.network || "bridge";
  const restart = spec?.restart || "unless-stopped";
  const chosen = (value, wanted) => (value === wanted ? " selected" : "");
  const attribute = value => (value === null || value === undefined ? "" : ` value="${esc(value)}"`);
  return `<div class="field" data-field="image"><label for="f-ct-image">Image</label>
      <input id="f-ct-image" name="image" list="f-ct-images" placeholder="nginx:1.27" data-required autocomplete="off" spellcheck="false"${attribute(spec?.image)}
        aria-describedby="f-ct-image-hint">
      <datalist id="f-ct-images">${images.map(tag => `<option value="${esc(tag)}">`).join("")}</datalist>
      <small class="hint" id="f-ct-image-hint">One on this host. Pull others under Images first.</small></div>
    <div class="field" data-field="name"><label for="f-ct-name">Name</label>
      <input id="f-ct-name" name="name" maxlength="63" placeholder="web" data-required autocomplete="off" spellcheck="false"${attribute(spec?.name)}></div>
    <div class="field wide" data-field="command"><label for="f-ct-command">Command <span class="optional">optional</span></label>
      <input id="f-ct-command" name="command" placeholder="The image's own" autocomplete="off" spellcheck="false" aria-describedby="f-ct-command-hint"${attribute(spec?.command)}>
      <small class="hint" id="f-ct-command-hint">Instead of the image's command, quoted as a shell would. It isn't run by a shell.</small></div>
    ${area("ports", "Published ports", 3, "8080:80&#10;127.0.0.1:5353:53/udp",
      "One a line, <code>host:container</code>. Without an address they're on 127.0.0.1, this host only: add a website to reach them with HTTPS. <code>0.0.0.0:8080:80</code> opens one to every network.")}
    ${area("mounts", "Storage", 3, "data:/var/lib/app&#10;/srv/app/config:/config:ro&#10;tmpfs:/cache:64",
      "One a line: a named volume, a host path (<code>:ro</code> for read-only), or <code>tmpfs</code> with a size in MiB. Host system directories aren't offered.")}
    ${area("env", "Environment", 3, "TZ=Europe/Berlin&#10;POSTGRES_PASSWORD=…", "One <code>NAME=value</code> a line. Anyone who can inspect the container can read them.")}
    <div class="field" data-field="network"><label for="f-ct-network">Network</label>
      <select id="f-ct-network" name="network">${networks.map(net => `<option value="${esc(net.name)}"${chosen(net.name, network)}>${esc(net.name)}${net.driver && net.driver !== "bridge" ? ` (${esc(net.driver)})` : ""}</option>`).join("")}
        <option value="host"${chosen("host", network)}>The host's network</option><option value="none"${chosen("none", network)}>None</option></select></div>
    <div class="field" data-field="restart"><label for="f-ct-restart">Restart</label>
      <select id="f-ct-restart" name="restart"><option value="unless-stopped"${chosen("unless-stopped", restart)}>Unless stopped by hand</option>
        <option value="always"${chosen("always", restart)}>Always</option><option value="on-failure"${chosen("on-failure", restart)}>On failure</option>
        <option value="no"${chosen("no", restart)}>Never</option></select></div>
    <div class="field" data-field="memoryMiB"><label for="f-ct-memory">Memory limit <span class="optional">MiB, optional</span></label>
      <input id="f-ct-memory" name="memoryMiB" type="number" min="6" step="1" placeholder="No limit"${attribute(spec?.memoryMiB)}></div>
    <div class="field" data-field="cpus"><label for="f-ct-cpus">CPU limit <span class="optional">CPUs, optional</span></label>
      <input id="f-ct-cpus" name="cpus" type="number" min="0.01" step="0.01" placeholder="No limit"${attribute(spec?.cpus)}></div>
    <details class="wide nested-options"${spec?.devices?.length || spec?.gpus || spec?.capAdd?.length || spec?.privileged ? " open" : ""}>
      <summary>Devices and privileges</summary><div class="form-grid">
      ${area("devices", "Host devices", 2, "/dev/dri/renderD128&#10;/dev/serial/by-id/usb-…-if00:ro",
        "One a line, <code>:ro</code> for read-only: a GPU's <code>/dev/dri</code> nodes, serial ports, cameras, sound, HID, I2C, GPIO, <code>/dev/net/tun</code>. Not one whose hardware a VM has, and never a disk.")}
      <div class="field" data-field="gpus"><label for="f-ct-gpus">NVIDIA GPUs</label>
        <select id="f-ct-gpus" name="gpus"><option value=""${chosen("", spec?.gpus ? String(spec.gpus) : "")}>None</option>
          <option value="all"${chosen("all", String(spec?.gpus ?? ""))}>All of them</option>
          ${[1, 2, 3, 4].map(count => `<option value="${count}"${chosen(String(count), String(spec?.gpus ?? ""))}>${count}</option>`).join("")}</select>
        <small class="hint">Needs the NVIDIA Container Toolkit. Intel and AMD GPUs are host devices above.</small></div>
      <div class="field" data-field="capAdd"><label for="f-ct-capAdd">Add capabilities <span class="optional">optional</span></label>
        <input id="f-ct-capAdd" name="capAdd" placeholder="NET_ADMIN, NET_RAW" autocomplete="off" spellcheck="false"${attribute(spec?.capAdd?.join(", "))}>
        <small class="hint">Separated by commas. Each is accepted by name before it's saved.</small></div>
      <label class="check-inline wide"><input type="checkbox" name="privileged"${spec?.privileged ? " checked" : ""}> Privileged: every
        device of the host, and nearly everything root can do on it</label></div></details>
    <div class="field" data-field="healthCommand"><label for="f-ct-health">Health check <span class="optional">optional</span></label>
      <input id="f-ct-health" name="healthCommand" placeholder="curl -f http://localhost/ || exit 1" autocomplete="off" spellcheck="false"${attribute(spec?.health?.command)}></div>
    <div class="field" data-field="healthInterval"><label for="f-ct-interval">Check every <span class="optional">seconds</span></label>
      <input id="f-ct-interval" name="healthInterval" type="number" min="1" step="1" value="${esc(spec?.health?.interval ?? 30)}"></div>
    ${mode === "edit" ? `<div class="field" data-field="stopTimeout"><label for="f-ct-stop">Time to stop <span class="optional">seconds</span></label>
        <input id="f-ct-stop" name="stopTimeout" type="number" min="1" max="300" step="1" value="10"
          aria-describedby="f-ct-stop-hint"><small class="hint" id="f-ct-stop-hint">Before Docker ends it.</small></div>
      <label class="check-inline wide"><input type="checkbox" name="pull"> Pull the image again first, for a newer one with the same tag</label>
      <p class="wide dialog-note">Saving stops it, makes it again with these settings, and checks it comes up: healthy if it has a
        health check, still running after a few seconds if not. If it doesn't, the old one is put back. The old one is kept,
        stopped, as <code>${esc(spec.name)}.previous</code>, to roll back to. Volumes and host paths keep their data; anything else
        written inside it is lost.</p>` : ""}
    <div class="wide" data-diff></div>
    <div class="wide" data-exposed></div>
    ${mode === "edit" ? "" : '<label class="check-inline wide"><input type="checkbox" name="start" checked> Start it once it\'s created</label>'}`;
}

// The spec the agent checks, from the dialog's fields. Throws, with words for the user, when a line doesn't parse.
export function containerSpec(fields) {
  const text = name => fields.querySelector(`[name="${name}"]`).value.trim();
  const number = name => (text(name) === "" ? null : Number(text(name)));
  const health = text("healthCommand");
  return {
    name: text("name"), image: text("image"), command: text("command"),
    env: fields.querySelector('[name="env"]').value, ports: parsePorts(text("ports")), mounts: parseMounts(text("mounts")),
    network: text("network"), restart: text("restart"), memoryMiB: number("memoryMiB"), cpus: number("cpus"),
    health: health ? { command: health, interval: number("healthInterval") ?? 30 } : null,
    ...devicesSpec(fields),
    ...(fields.querySelector('[name="start"]') ? { start: fields.querySelector('[name="start"]').checked } : {}),
  };
}

// Devices and privileges, only when given: a container without them has none of the keys.
function devicesSpec(fields) {
  const extra = {};
  const devices = parseDevices(fields.querySelector('[name="devices"]')?.value || "");
  if (devices.length) extra.devices = devices;
  const gpus = fields.querySelector('[name="gpus"]')?.value || "";
  if (gpus) extra.gpus = gpus === "all" ? "all" : Number(gpus);
  const caps = (fields.querySelector('[name="capAdd"]')?.value || "").split(",").map(item => item.trim().toUpperCase()).filter(Boolean);
  if (caps.length) extra.capAdd = caps;
  if (fields.querySelector('[name="privileged"]')?.checked) extra.privileged = true;
  return extra;
}

export function parseDevices(text) {
  return text.split("\n").map(line => line.trim()).filter(Boolean).map(line => (line.endsWith(":ro")
    ? { path: line.slice(0, -3), readOnly: true } : { path: line, readOnly: false }));
}

export function formatDevices(devices) {
  return (devices || []).map(item => `${item.path}${item.readOnly ? ":ro" : ""}`).join("\n");
}

const SPEC_WORDS = { name: "Name", image: "Image", command: "Command", env: "Environment", ports: "Published ports",
  mounts: "Storage", network: "Network", restart: "Restart", memoryMiB: "Memory limit", cpus: "CPU limit", health: "Health check",
  devices: "Host devices", gpus: "NVIDIA GPUs", capAdd: "Added capabilities", privileged: "Privileged" };

// What an edit changes, field by field, in words; secrets in the environment aren't repeated.
export function specChanges(before, after) {
  const shown = (key, value) => {
    if (value === null || value === undefined || value === "" || (Array.isArray(value) && !value.length)) return "none";
    if (key === "ports") return formatPorts(value).split("\n").join(", ");
    if (key === "mounts") return formatMounts(value).split("\n").join(", ");
    if (key === "health") return value.command;
    if (key === "memoryMiB") return `${value} MiB`;
    if (key === "devices") return formatDevices(value).split("\n").join(", ");
    if (key === "capAdd") return value.join(", ");
    if (key === "privileged") return value ? "yes" : "none";
    return String(value);
  };
  const same = (key) => {
    if (key === "env") return before.env.trim() === after.env.trim();
    if (key === "health") return (before.health?.command || "") === (after.health?.command || "")
      && (!before.health || before.health.interval === after.health?.interval);
    return JSON.stringify(shown(key, before[key])) === JSON.stringify(shown(key, after[key]));
  };
  return Object.keys(SPEC_WORDS).filter(key => !same(key)).map(key => (key === "env"
    ? "Environment: changed" : `${SPEC_WORDS[key]}: ${shown(key, before[key])} → ${shown(key, after[key])}`));
}

// ---------- networks and volumes

function networksPanel(docker) {
  const networks = docker.networks || [];
  const idOf = name => docker.containers.find(item => item.name === name)?.id;
  const rows = networks.map(net => {
    const badges = [net.builtin && '<span class="badge neutral">Docker\'s own</span>',
      net.internal && '<span class="badge neutral" title="No way out to other networks or the internet">Internal</span>',
      net.project && `<span class="badge neutral">Stack ${esc(net.project)}</span>`].filter(Boolean).join(" ");
    const removable = !net.builtin && !net.project && !net.containers.length;
    const joinable = !["host", "none"].includes(net.name);
    return `<tr>
      <td><strong>${esc(net.name)}</strong> ${badges}<br><small class="muted">${esc(net.driver || "")}</small></td>
      <td>${net.subnets.map(item => `<code>${esc(item.subnet)}</code>${item.gateway ? ` <small class="muted">via ${esc(item.gateway)}</small>` : ""}`).join("<br>")
        || '<span class="muted">—</span>'}</td>
      <td>${net.containers.map(name => `<span class="chip">${esc(name)}${joinable && idOf(name)
        ? `<button class="text-button" type="button" data-action="docker-network-disconnect" data-network="${esc(net.name)}"
            data-container="${esc(idOf(name))}" aria-label="Disconnect ${esc(name)} from ${esc(net.name)}" title="Disconnect">×</button>` : ""}</span>`).join(" ")
        || '<span class="muted">None</span>'}</td>
      <td class="row-actions">${joinable ? button("Connect", "docker-network-connect", { network: net.name }, "small") : ""}
        ${removable ? `<button class="text-button remove" type="button" data-action="docker-network-remove" data-network="${esc(net.name)}">Remove</button>` : ""}</td>
    </tr>`;
  }).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Networks</h2>
      <p>Containers on the same network reach each other by name. A network of your own gives aliases and fixed addresses;
        an internal one has no way out.</p></div>
      <div class="heading-actions">${button("New network", "docker-network-new", {}, "small")}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Network</th><th scope="col">Subnet</th><th scope="col">Containers</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No networks.</td></tr>'}</tbody></table></div></section>`;
}

export function networkBody() {
  return `<div class="field wide"><label for="f-dn-name">Name</label>
      <input id="f-dn-name" name="name" maxlength="128" placeholder="apps" data-required autocomplete="off" spellcheck="false"></div>
    <div class="field"><label for="f-dn-subnet">Subnet <span class="optional">optional</span></label>
      <input id="f-dn-subnet" name="subnet" placeholder="Docker picks one" autocomplete="off" spellcheck="false" aria-describedby="f-dn-subnet-hint">
      <small class="hint" id="f-dn-subnet-hint">A private range such as 172.30.0.0/24. It's checked against Docker's other networks,
        and the host's interfaces, routes and libvirt networks. Fixed addresses need one.</small></div>
    <div class="field"><label for="f-dn-gateway">Gateway <span class="optional">optional</span></label>
      <input id="f-dn-gateway" name="gateway" placeholder="The subnet's first address" autocomplete="off" spellcheck="false"></div>
    <label class="check-inline wide"><input type="checkbox" name="internal"> Internal: containers on it reach each other, but nothing else</label>`;
}

export function connectBody(docker, network) {
  const net = (docker.networks || []).find(item => item.name === network);
  const choices = docker.containers.filter(item => !net?.containers.includes(item.name));
  const own = network !== "bridge";
  return `<div class="field wide"><label for="f-dc-container">Container</label>
      <select id="f-dc-container" name="container">${choices.map(item => `<option value="${esc(item.id)}">${esc(item.name)}</option>`).join("")}</select></div>
    ${own ? `<div class="field"><label for="f-dc-aliases">Aliases <span class="optional">optional</span></label>
      <input id="f-dc-aliases" name="aliases" placeholder="db, postgres" autocomplete="off" spellcheck="false" aria-describedby="f-dc-aliases-hint">
      <small class="hint" id="f-dc-aliases-hint">Other names it's reached by on ${esc(network)}, besides its own.</small></div>
    <div class="field"><label for="f-dc-address">Fixed address <span class="optional">optional</span></label>
      <input id="f-dc-address" name="address" placeholder="${net?.subnets.length ? `In ${esc(net.subnets[0].subnet)}` : "Needs a subnet"}"
        ${net?.subnets.length ? "" : "disabled"} autocomplete="off" spellcheck="false"></div>`
      : '<p class="wide dialog-note">Docker\'s default bridge has no aliases or fixed addresses: make a network of your own for them.</p>'}`;
}

function volumesPanel(docker) {
  const volumes = docker.volumes || [];
  const sizes = store.dockerUsage;
  const orphans = volumes.filter(volume => volume.orphan).length;
  const rows = volumes.map(volume => `<tr>
      <td><strong class="volume-name">${esc(volume.anonymous ? `${volume.name.slice(0, 12)}…` : volume.name)}</strong>
        ${volume.anonymous ? '<span class="badge neutral" title="Made by Docker for a container, without a name">Unnamed</span>' : ""}
        ${volume.project ? `<span class="badge neutral">Stack ${esc(volume.project)}</span>` : ""}</td>
      <td>${volume.usedBy.map(use => `${esc(use.container)} <small class="muted">at <code>${esc(use.destination)}</code>${use.readOnly ? ", read-only" : ""}${use.running ? "" : ", stopped"}</small>`).join("<br>")
        || '<span class="badge warning">Not used</span>'}</td>
      <td>${sizes ? (sizes[volume.name]?.size != null ? esc(formatBytes(sizes[volume.name].size)) : '<span class="muted">—</span>') : '<span class="muted">…</span>'}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="backup-volume" data-name="${esc(volume.name)}">Back up</button>
        ${volume.orphan ? `<button class="text-button remove" type="button" data-action="docker-volume-remove" data-name="${esc(volume.name)}">Delete</button>` : ""}</td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Volumes</h2>
      <p>${volumes.length} volume${volumes.length === 1 ? "" : "s"}${orphans ? `, ${orphans} that no container uses: candidates to delete, once you're sure nothing needs their data` : ""}.
        Their files are reached through a container that mounts them.</p></div>
      <div class="heading-actions">${button("Measure sizes", "docker-volume-usage", {}, "small")}${button("New volume", "docker-volume-new", {}, "small")}</div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Volume</th><th scope="col">Used by</th><th scope="col">Size</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No volumes.</td></tr>'}</tbody></table></div></section>`;
}

// Logins to registries, kept by the agent where Docker's client and Compose read them. Only
// registries and user names reach the browser.
function registriesPanel(docker) {
  const found = docker.registries || { registries: [], helpers: [] };
  const rows = found.registries.map(login => `<tr>
      <td><strong>${esc(login.server)}</strong></td>
      <td>${login.username ? esc(login.username) : '<span class="muted">Unreadable</span>'}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="docker-registry-tags" data-server="${esc(login.server)}">Browse</button>
        <button class="text-button" type="button" data-action="docker-registry-test" data-server="${esc(login.server)}">Test</button>
        <button class="text-button remove" type="button" data-action="docker-registry-logout" data-server="${esc(login.server)}">Sign out</button></td>
    </tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Registries</h2>
      <p>Logins Docker uses to pull and push private images, for containers and stacks alike. Passwords and tokens stay on the host.</p></div>
      <div class="heading-actions">${button("Browse tags", "docker-registry-tags", { server: "docker.io" }, "small")}
        ${button("Add login", "docker-registry-login", {}, "small")}</div></div>
    ${found.error ? `<p class="callout bad">${esc(found.error)}</p>` : ""}
    ${found.helpers?.length ? `<p class="muted">Docker's settings also name credential helpers (${found.helpers.map(esc).join(", ")}), which KVM Edge leaves alone.</p>` : ""}
    <div class="table-wrap"><table><thead><tr><th scope="col">Registry</th><th scope="col">User</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="3">No logins: public images need none.</td></tr>'}</tbody></table></div></section>`;
}

export function registryTagsBody(docker, server) {
  const servers = ["docker.io", ...(docker.registries?.registries || []).map(login => login.server).filter(name => name !== "docker.io")];
  return `<div class="field"><label for="f-rt-server">Registry</label>
      <select id="f-rt-server" name="server">${servers.map(name => `<option${name === server ? " selected" : ""}>${esc(name)}</option>`).join("")}</select></div>
    <div class="field"><label for="f-rt-repository">Repository</label>
      <div class="input-row"><input id="f-rt-repository" name="repository" placeholder="team/app, or nginx on Docker Hub" maxlength="255">
        <button class="button secondary small" type="button" data-registry-list>List tags</button></div></div>
    <div class="wide" data-registry-tags></div>`;
}

export function registryTagList(found) {
  if (!found.tags.length) return `<p class="muted">${esc(found.reference)} has no tags.</p>`;
  return `<p class="muted">${found.tags.length} tag${found.tags.length === 1 ? "" : "s"} of <code>${esc(found.reference)}</code>, by name, highest first.</p>
    <ul class="registry-tags">${found.tags.map(tag => `<li><code>${esc(tag)}</code>
      <button class="text-button" type="button" data-registry-pull="${esc(`${found.reference}:${tag}`)}">Pull</button></li>`).join("")}</ul>`;
}

// ---------- a stack's page: its services as Compose reads them, how they depend on each other, and its files

const CONDITIONS = { service_started: "started", service_healthy: "healthy", service_completed_successfully: "finished" };
const STACK_TABS = { compose: "compose.yaml", override: "compose.override.yaml", env: ".env" };

function serviceState(members) {
  if (!members.length) return '<span class="badge neutral">Not created</span>';
  const running = members.filter(item => item.state === "running").length;
  const tone = running === members.length ? "good" : running ? "warning" : "neutral";
  const health = members.map(item => item.health).filter(Boolean);
  const worst = ["unhealthy", "starting", "healthy"].find(item => health.includes(item));
  const healthTone = { unhealthy: "bad", starting: "warning", healthy: "good" }[worst];
  const counted = health.length > 1 ? ` ${health.filter(item => item === worst).length} of ${health.length}` : "";
  return `<span class="badge ${tone}">${members.length === 1 ? esc(STATES[members[0].state]?.[1] || members[0].state)
    : `${running} of ${members.length} running`}</span>${worst ? ` <span class="badge ${healthTone}">${esc(worst)}${counted}</span>` : ""}`;
}

function servicePorts(service) {
  if (service.networkMode === "host") return '<span class="badge warning">Host network</span>';
  return service.ports.map(port => `<code>${esc(port.published ? `${port.address ? `${port.address}:` : ""}${port.published}` : "random")}</code>
    → ${esc(String(port.target))}/${esc(port.protocol)}`).join("<br>") || '<span class="muted">None</span>';
}

function servicesTable(detail, members) {
  const rows = detail.services.map(service => {
    const mine = members.filter(item => item.service === service.name);
    return `<tr><td><strong>${esc(service.name)}</strong>${service.profiles.length
        ? ` ${service.profiles.map(profile => `<span class="badge neutral">${esc(profile)}</span>`).join(" ")}` : ""}
        <br><small class="muted">${service.image ? `<code>${esc(service.image)}</code>` : ""}${service.build ? `${service.image ? " · " : ""}built from <code>${esc(service.build)}</code>` : ""}</small></td>
      <td>${serviceState(mine)}${mine.map(item => `<br><a class="muted" href="#containers/${esc(item.id)}"><small>${esc(item.name)}</small></a>`).join("")}</td>
      <td>${servicePorts(service)}</td>
      <td>${service.dependsOn.map(item => `${esc(item.service)} <small class="muted">${esc(CONDITIONS[item.condition] || item.condition)}</small>`).join("<br>")
        || '<span class="muted">Nothing</span>'}</td>
      <td>${service.mounts.map(mount => `<small><code>${esc(mount.source || "anonymous")}</code> → <code>${esc(mount.target)}</code>${mount.readOnly ? " (read-only)" : ""}</small>`).join("<br>")
        || '<span class="muted">None</span>'}</td>
      <td>${button("Actions", "docker-stack-service", { name: detail.stack.name, service: service.name }, "small")}</td></tr>`;
  }).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Services</h2>
      <p>As Compose reads the files${detail.stack.profiles.length ? `, with profile${detail.stack.profiles.length === 1 ? "" : "s"} ${detail.stack.profiles.map(esc).join(", ")}` : ""}.
        A service in a profile that isn't chosen isn't listed.</p></div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Service</th><th scope="col">State</th><th scope="col">Ports</th>
      <th scope="col">Waits for</th><th scope="col">Mounts</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6">No services.</td></tr>'}</tbody></table></div></section>`;
}

// Services in columns by how far down the chain of dependencies they are, each naming what it waits for.
export function dependencyMap(detail) {
  if (!detail.services.some(service => service.dependsOn.length)) return "";
  const byName = Object.fromEntries(detail.services.map(service => [service.name, service]));
  const columns = detail.levels.map((names, step) => `<div class="map-column"><h3>${step ? `Then, step ${step + 1}` : "Starts first"}</h3>
      ${names.map(name => `<div class="map-node"><strong>${esc(name)}</strong>${byName[name].dependsOn.length
        ? `<small>after ${byName[name].dependsOn.map(item => `${esc(item.service)}${item.condition === "service_started" ? "" : ` is ${esc(CONDITIONS[item.condition] || item.condition)}`}`).join(", ")}</small>` : ""}</div>`).join("")}</div>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Start order</h2>
      <p>What each service waits for, from <code>depends_on</code>. Compose starts each column once the one before is ready.</p></div></div>
    <div class="dependency-map">${columns}</div></section>`;
}

function checkResult(result) {
  if (!result) return "";
  if (result.error) return `<div class="callout bad">${esc(result.error)}</div>`;
  return `${result.message ? `<div class="callout">${esc(result.message)}${result.services ? ` ${result.services.length} service${result.services.length === 1 ? "" : "s"}${result.levels?.length > 1 ? `, starting in ${result.levels.length} steps` : ""}.` : ""}</div>` : ""}
    ${(result.warnings || []).length ? `<div class="callout warn"><p><strong>Worth a second look:</strong></p><ul>${result.warnings.map(item => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
    ${(result.notes || []).map(note => `<p class="muted">${esc(note)}</p>`).join("")}
    ${(result.unaccepted || []).length ? exposedBody(result.unaccepted, "This stack", "stack-page-publish-locally") : ""}`;
}

function stackEditor(draft, detail) {
  const profiles = [...new Set([...(draft.available || detail.available || []), ...draft.profiles])].sort();
  return `<section class="panel stack-editor" data-stack-editor="${esc(draft.name)}"><div class="panel-head"><div><h2>Edit the files</h2>
      <p><strong>Check</strong> asks Compose what it makes of them, without saving. Saving checks them again; the running
        containers change once the stack is updated.</p></div></div>
    <div class="console-tabs stack-tabs" role="tablist" aria-label="Files">${Object.entries(STACK_TABS).map(([tab, label]) => `<button type="button" role="tab"
      aria-selected="${draft.tab === tab}" data-action="stack-tab" data-tab="${tab}">${esc(label)}</button>`).join("")}</div>
    ${Object.keys(STACK_TABS).map(tab => `<textarea class="code-editor" name="${tab}" rows="18" spellcheck="false" aria-label="${esc(STACK_TABS[tab])}"
      ${draft.tab === tab ? "" : "hidden"} placeholder="${tab === "override" ? "Optional: changes read after compose.yaml, such as services:&#10;  web:&#10;    restart: always" : tab === "env" ? "NAME=value, one a line" : ""}">${esc(draft[tab])}</textarea>`).join("")}
    <fieldset class="stack-profiles"><legend>Profiles</legend>${profiles.length ? profiles.map(profile => `<label class="check-inline">
        <input type="checkbox" name="profile" value="${esc(profile)}"${draft.profiles.includes(profile) ? " checked" : ""}> ${esc(profile)}</label>`).join("")
      : '<small class="muted">The files name none. A service with <code>profiles:</code> runs only when one of its profiles is chosen here; Check to list new ones.</small>'}</fieldset>
    <div data-stack-result>${checkResult(draft.result)}</div>
    <div class="power-actions stack-editor-actions">${button("Cancel", "docker-stack-edit-cancel", {}, "small")}
      ${button("Check", "docker-stack-check", {}, "small")}${button("Save", "docker-stack-page-save", {}, "small")}
      ${button("Save and update", "docker-stack-page-save", { then: "update" }, "small primary")}</div></section>`;
}

function stackPage(name) {
  const back = '<a class="back-link" href="#containers"><span aria-hidden="true">←</span> Containers</a>';
  const docker = store.docker;
  const summary = docker.stacks.find(stack => stack.name === name && stack.managed);
  const loaded = store.stackDetail?.name === name ? store.stackDetail : null;
  if (!summary) return `${back}${heading("Stack not found", `KVM Edge has no stack named ${esc(name)}. It may have been removed, or started elsewhere.`)}`;
  if (!loaded || loaded.loading && !loaded.detail) return `${back}<p>Reading the stack…</p>`;
  const busy = (docker.stackJobs || []).some(job => job.stack === name && job.state === "running");
  const jobs = (docker.stackJobs || []).filter(job => job.stack === name).filter(recent);
  const act = (label, action, kind = "small") => `<button class="button ${kind}" type="button" data-action="docker-stack-action"
    data-name="${esc(name)}" data-do="${action}"${busy ? " disabled" : ""}>${label}</button>`;
  const counts = summary.containers ? `${summary.running} of ${summary.containers} running` : "Not started";
  const tone = !summary.containers ? "neutral" : summary.running === summary.containers ? "good" : summary.running ? "warning" : "neutral";
  const draft = store.stackDraft?.name === name ? store.stackDraft : null;
  const detail = loaded.detail;
  const top = `${back}<div class="page-heading"><div><h1>${esc(name)} <span class="badge ${tone}">${esc(counts)}</span></h1>
      <p><code>${esc(summary.directory)}</code>${detail?.stack.override ? " · with an override file" : ""}</p></div>
      <div class="heading-actions power-actions">${draft || !detail ? "" : button("Edit", "docker-stack-edit", { name }, "small primary")}
        ${summary.running ? `${act("Update", "update")}${act("Restart", "restart")}${act("Stop", "stop")}` : act("Start", "up")}
        ${button("Back up", "backup-run", { stack: name }, "small")}
        <button class="text-button remove" type="button" data-action="docker-stack-remove" data-name="${esc(name)}"${busy ? " disabled" : ""}>Remove</button></div></div>
    ${jobs.length ? `<ul class="docker-jobs stack-jobs">${jobs.map(stackJob).join("")}</ul>` : ""}`;
  if (loaded.error) {
    return `${top}<div class="callout bad">${esc(loaded.error)}</div>${draft ? stackEditor(draft, { available: [] }) : ""}`;
  }
  const members = docker.containers.filter(item => item.project === name);
  return `${top}
    ${detail.warnings.length ? `<div class="callout warn"><p><strong>Worth a second look:</strong></p><ul>${detail.warnings.map(item => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
    ${detail.notes.map(note => `<p class="muted">${esc(note)}</p>`).join("")}
    <div class="page-panels">${draft ? stackEditor(draft, detail) : ""}${servicesTable(detail, members)}${dependencyMap(detail)}
      ${gitPanel(name, detail)}${stackBackupPanel(name, detail)}${historyPanel(name, store.stackHistory?.name === name ? store.stackHistory : null)}
      ${detail.config ? `<section class="panel"><details class="compose-reading"><summary><strong>Compose's reading</strong>
        <small class="muted">the files merged, with .env filled in; environment values, build arguments and secret-looking labels hidden</small></summary>
        <pre class="container-logs">${esc(JSON.stringify(detail.config, null, 2))}</pre></details></section>` : ""}</div>`;
}

// ---------- a stack's history: its revisions, and its deployments with the images they ran

const DEPLOY_STATES = { running: ["neutral", "Running"], done: ["good", "Done"], failed: ["bad", "Failed"], cancelled: ["warning", "Cancelled"] };

function deploymentBadge(item) {
  const [tone, label] = DEPLOY_STATES[item.state] || ["neutral", item.state];
  return `<span class="badge ${tone}">${esc(label)}</span>`;
}

function deploymentImages(images) {
  if (!images) return "";
  return Object.entries(images).map(([service, image]) => `<small>${esc(service)}: <code>${esc(image.image || "")}</code>
    <span class="muted">${esc((image.id || "").replace("sha256:", "").slice(0, 12))}</span></small>`).join("<br>");
}

function historyPanel(name, history) {
  if (!history) return '<section class="panel"><div class="panel-head"><div><h2>History</h2><p>Reading it…</p></div></div></section>';
  if (history.error) return `<section class="panel"><div class="panel-head"><div><h2>History</h2><p class="error-text">${esc(history.error)}</p></div></div></section>`;
  const latestOf = id => history.deployments.find(item => item.revision === id);
  const rows = history.revisions.map((revision, index) => {
    const deployed = latestOf(revision.id);
    const previous = history.revisions[index + 1];
    return `<tr><td><strong>${revision.id}</strong>${revision.id === history.current ? ' <span class="badge neutral">Current</span>' : ""}</td>
      <td>${esc(new Date(revision.time).toLocaleString())}${revision.actor ? `<br><small class="muted">by ${esc(revision.actor)}</small>` : ""}</td>
      <td>${esc(revision.reason)}${revision.profiles.length ? `<br><small class="muted">Profiles ${revision.profiles.map(esc).join(", ")}</small>` : ""}
        ${revision.envKept ? "" : '<br><small class="muted">.env values not kept</small>'}</td>
      <td>${deployed ? `${deploymentBadge(deployed)} <small class="muted">${esc(new Date(deployed.started).toLocaleString())}</small>` : '<span class="muted">Not deployed</span>'}</td>
      <td class="row-actions">${previous ? `<button class="text-button" type="button" data-action="docker-stack-diff" data-name="${esc(name)}"
          data-older="${previous.id}" data-newer="${revision.id}">Changes</button>` : ""}
        ${revision.id === history.current ? "" : `<button class="text-button" type="button" data-action="docker-stack-rollback" data-name="${esc(name)}"
          data-revision="${revision.id}">Roll back</button>`}</td></tr>`;
  }).join("");
  const deployments = history.deployments.slice(0, 10).map(item => `<li><div>${deploymentBadge(item)}
      <strong>${item.rollback ? `Roll back to ${item.rollback}` : item.action === "update" ? "Update" : "Start"}</strong>
      with revision ${esc(String(item.revision ?? "?"))} <small class="muted">${esc(new Date(item.started).toLocaleString())}${item.actor ? ` by ${esc(item.actor)}` : ""}</small>
      ${item.error ? `<br><small class="error-text">${esc(item.error)}</small>` : ""}</div>${deploymentImages(item.images)}</li>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>History</h2>
      <p>Each save is a revision. The .env's values are kept encrypted, and only which variables changed is shown.
        Rolling back saves an old revision again; deploying it puts back the images it last ran with, while they're still on this host.</p></div></div>
    <div class="table-wrap"><table><thead><tr><th scope="col">Revision</th><th scope="col">Saved</th><th scope="col">What</th>
      <th scope="col">Last deployed</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No revisions.</td></tr>'}</tbody></table></div>
    ${deployments ? `<div class="panel-body"><h3 class="sub-heading">Deployments</h3><ul class="deployments">${deployments}</ul></div>` : ""}</section>`;
}

export function diffBody(diff) {
  const lines = items => items.length ? `<pre class="diff">${items.map(line => {
    const kind = line.startsWith("@@") ? "hunk" : line.startsWith("+++") || line.startsWith("---") ? "file" : line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : "";
    return `<span class="${kind}">${esc(line)}</span>`;
  }).join("\n")}</pre>` : "";
  const names = (label, items) => items.length ? `<li>${label}: ${items.map(item => `<code>${esc(item)}</code>`).join(", ")}</li>` : "";
  const env = `${names("Added", diff.env.added)}${names("Removed", diff.env.removed)}${names("Changed", diff.env.changed)}`;
  const profiles = `${names("Chosen", diff.profiles.added)}${names("No longer chosen", diff.profiles.removed)}`;
  const nothing = !diff.compose.length && !diff.override.length && !env && !profiles;
  return `<div class="wide">${nothing ? "<p>The files are the same.</p>" : ""}
    ${lines(diff.compose)}${lines(diff.override)}
    ${profiles ? `<h3 class="sub-heading">Profiles</h3><ul>${profiles}</ul>` : ""}
    ${env ? `<h3 class="sub-heading">.env variables</h3><p class="muted">Values aren't shown, only which changed.</p><ul>${env}</ul>` : ""}</div>`;
}

// What adopting a project started elsewhere would take in, as the agent planned it.
export function adoptBody(plan) {
  const list = items => `<ul>${items.map(item => `<li>${esc(item)}</li>`).join("")}</ul>`;
  return `<div class="wide">
    <p>KVM Edge copies the files its containers were started from into a stack of its own. The project keeps its
      directory, <code>${esc(plan.workingDir)}</code>: relative paths such as <code>./data</code>, and the data in them, stay
      there. The files there aren't changed, and changes made in KVM Edge don't change them.</p>
    <dl class="details">
      ${plan.files.map(file => `<div><dt>${esc(file.as)}</dt><dd>from <code>${esc(file.path)}</code></dd></div>`).join("")}
      <div><dt>.env</dt><dd>${plan.envFile ? `from <code>${esc(plan.envFile)}</code>, ${plan.envKeys.length} variable${plan.envKeys.length === 1 ? "" : "s"}`
        : '<span class="muted">None</span>'}</dd></div>
      <div><dt>Services</dt><dd>${plan.services.map(service => `<code>${esc(service.name)}</code>`).join(", ") || "None"}
        <small class="muted">(${plan.containers} container${plan.containers === 1 ? "" : "s"} running or stopped)</small></dd></div>
    </dl>
    ${plan.differences.length ? `<div class="callout warn"><p><strong>What runs differs from the files:</strong> they may have changed
      since it was started. Once adopted, the files are what KVM Edge deploys.</p>${list(plan.differences)}</div>` : ""}
    ${plan.warnings.length ? `<div class="callout warn"><p><strong>Worth a second look:</strong></p>${list(plan.warnings)}</div>` : ""}
    ${plan.notes.map(note => `<p class="muted">${esc(note)}</p>`).join("")}
    ${plan.unaccepted.length ? exposedBody(plan.unaccepted, `Project ${plan.name}`, null).replace("Save it with these open", "Adopt it with these open") : ""}
  </div>`;
}

// ---------- stacks from a Git repository

function gitPanel(name, detail) {
  const source = detail.source;
  if (!source) {
    return `<section class="panel"><div class="panel-head"><div><h2>Git</h2>
        <p>Deploy this stack's compose file from a repository: each commit is reviewed before it's deployed, and nothing deploys by itself.</p></div>
      <div class="heading-actions">${button("Deploy from Git", "docker-stack-git", { name }, "small")}</div></div></section>`;
  }
  return `<section class="panel"><div class="panel-head"><div><h2>Git</h2>
      <p>Deployed from <code>${esc(source.url)}</code>, ${esc(source.ref)}${source.path ? `, in <code>${esc(source.path)}</code>` : ""}${source.token ? ", with a token" : ""}.</p></div>
      <div class="heading-actions">${button("Check for updates", "docker-stack-git-check", { name }, "small")}
        <button class="text-button remove" type="button" data-action="docker-stack-git-unlink" data-name="${esc(name)}">Unlink</button></div></div>
    <div class="panel-body"><p><code>${esc(source.commit.slice(0, 12))}</code> ${esc(source.subject)}
      <small class="muted">${source.date ? esc(new Date(source.date).toLocaleString()) : ""}</small></p></div></section>`;
}

export function gitSourceFields(name, source) {
  return `${name ? "" : field({ scope: "git", name: "name", label: "Stack name", placeholder: "shop", maxlength: 63,
      hint: "Lowercase letters, digits, - and _." })}
    ${field({ scope: "git", name: "url", label: "Repository", value: source?.url || "", wide: true, maxlength: 500,
      placeholder: "https://github.com/team/app.git", hint: "An https:// address. KVM Edge fetches it one commit deep." })}
    ${field({ scope: "git", name: "ref", label: "Branch or tag", value: source?.ref || "main", maxlength: 200 })}
    ${field({ scope: "git", name: "path", label: "Directory", value: source?.path || "", maxlength: 200, optional: true,
      placeholder: "deploy/prod", hint: "Where the compose file is, in the repository." })}
    ${field({ scope: "git", name: "username", label: "User name", value: source?.username || "", maxlength: 255, optional: true })}
    ${field({ scope: "git", name: "token", label: "Token", type: "password", maxlength: 4096, optional: true,
      hint: source?.token ? "Kept for this repository: leave it empty to use it." : "For a private repository: one that can only read it. It's kept encrypted." })}
    <div class="wide" data-git-review></div>`;
}

export function gitReviewBody(review, diffBody) {
  const date = review.date ? new Date(review.date).toLocaleString() : "";
  const diff = { compose: review.diff.compose, override: review.diff.override, profiles: { added: [], removed: [] },
    env: { added: [], removed: [], changed: [] } };
  return `<div class="callout"><strong>${esc(review.commit.slice(0, 12))}</strong> ${esc(review.subject)}
      <br><small class="muted">${esc(review.author)}${date ? `, ${esc(date)}` : ""}</small>
      ${review.upToDate ? "<br>This is the commit deployed now." : review.current ? `<br><small>Deployed now: ${esc(review.current.slice(0, 12))}</small>` : ""}</div>
    ${diffBody(diff)}
    ${review.warnings.length ? `<div class="callout warn"><p><strong>Worth a second look:</strong></p><ul>${review.warnings.map(item => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
    ${review.notes.map(note => `<p class="muted">${esc(note)}</p>`).join("")}
    ${review.unaccepted.length ? exposedBody(review.unaccepted, "This commit", null).replace("Save it with these open", "Deploy it with these open") : ""}
    <label class="check-inline"><input type="checkbox" name="start" checked> Once deployed, ${review.build ? "build and start it" : "start it with its images pulled again"}</label>`;
}

// One service of a stack: what can be done to it, as choices.
export function serviceBody(service, members) {
  const choices = Object.entries(SERVICE_ACTIONS).filter(([action]) => action !== "rebuild" || service.build)
    .filter(([action]) => action !== "pull" || service.image);
  return `<fieldset class="wide choice-list"><legend>What to do with ${esc(service.name)}</legend>
      ${choices.map(([action, words], index) => `<label class="check-inline"><input type="radio" name="serviceAction" value="${action}"${index ? "" : " checked"}
        ${action === "scale" && !service.scalable ? " disabled" : ""}> ${esc(words)}${action === "scale" && !service.scalable
          ? ` <small class="muted">(not this one: ${esc(service.unscalable)})</small>` : ""}</label>`).join("")}
    </fieldset>
    ${service.scalable ? field({ scope: "service", name: "count", label: "Containers", type: "number", value: String(members.length || 1),
      hint: "For scaling: between 0 and 20. The stack's next update puts it back to what the files say." }) : ""}`;
}

// What a stack's backups hold besides its files and named volumes: chosen bind mounts, and its images.
function stackBackupPanel(name, detail) {
  const binds = detail.binds || [];
  const rows = binds.map(item => `<label class="check-inline bind-choice"><input type="checkbox" name="backupBind" value="${esc(item.source)}"
      ${item.chosen ? " checked" : ""}${item.problem ? " disabled" : ""}> <code>${esc(item.source)}</code>
      <small class="muted">${esc(item.services.join(", "))}${item.problem ? `: not this one, ${esc(item.problem)}` : ""}</small></label>`).join("");
  return `<section class="panel" data-stack-backup><div class="panel-head"><div><h2>Backups</h2>
      <p>A backup of this stack holds its files, its history's revisions and its named volumes' files. Choose what else
        goes in, then use <strong>Back up</strong> or a schedule on the Backups page.</p></div>
      <div class="heading-actions">${button("Save", "docker-stack-backup-settings", { name }, "small")}</div></div>
    <div class="panel-body stack-backup-choices">
      ${rows ? `<h3>Bind-mounted files and directories</h3>${rows}` : '<p class="muted">It has no bind mounts.</p>'}
      <h3>While it's copied</h3>
      <label class="check-inline"><input type="radio" name="backupStop" value="live"${detail.backup?.stop ? "" : " checked"}>
        Keep it running: a live copy, whose files may be from different moments</label>
      <label class="check-inline"><input type="radio" name="backupStop" value="stop"${detail.backup?.stop ? " checked" : ""}>
        Stop its containers while its data is copied, then start them again: consistent, with a short outage</label>
      ${(detail.dumpable || []).length ? `<h3>Database dumps, made first while it runs</h3>
        ${detail.dumpable.map(item => `<label class="check-inline"><input type="checkbox" name="backupDump" value="${esc(item.service)}"
          data-profile="${esc(item.profile)}"${(detail.backup?.dumps || []).some(dump => dump.service === item.service) ? " checked" : ""}>
          Dump <strong>${esc(item.service)}</strong> <small class="muted">${esc(detail.dumpProfiles?.[item.profile]?.label || item.profile)}</small></label>`).join("")}
        <small class="muted">A dump is the database's own consistent copy, restorable even from a live backup. It uses the
          credentials in the container's environment (POSTGRES_USER, MYSQL_ROOT_PASSWORD, …). A failed dump fails the backup.</small>` : ""}
      <h3>Images</h3>
      <label class="check-inline"><input type="checkbox" name="backupImages"${detail.backup?.images ? " checked" : ""}>
        Save its images too, to restore on a host that can't pull them (much larger)</label></div></section>`;
}
