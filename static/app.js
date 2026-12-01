"use strict";

const view = document.querySelector("#view");
const notice = document.querySelector("#notice");
const editor = document.querySelector("#editor");
const editorForm = document.querySelector("#editor-form");
const editorError = document.querySelector("#dialog-error");
let state;
let activeEditor;

const pages = {
  overview: "Overview",
  guests: "Virtual machines",
  forwards: "Port forwarding",
  routes: "Domain routes",
  network: "Network settings",
  deploy: "Deployments",
};

const collections = {
  guests: {
    singular: "reservation",
    action: "Add reservation",
    icon: "▤",
    description: "Assign stable IPv4 addresses to VM interfaces using libvirt DHCP.",
    empty: "Reserve an address using the MAC address of a VM’s network interface.",
    columns: ["Virtual machine", "MAC address", "Reserved IP"],
  },
  forwards: {
    singular: "port forward",
    action: "Add port forward",
    icon: "⇄",
    description: "Send incoming TCP or UDP connections to a reserved VM address.",
    empty: "Add a forward to expose a service through a specific ingress port.",
    columns: ["Protocol", "Ingress port", "Virtual machine", "Guest port"],
  },
  routes: {
    singular: "domain route",
    action: "Add domain route",
    icon: "◎",
    description: "Serve multiple hostnames on one ingress IP using Caddy and HTTPS.",
    empty: "Add a hostname and choose the VM that serves its HTTP traffic.",
    columns: ["Public hostname", "Virtual machine", "Guest HTTP port"],
  },
};

const files = {
  "network.xml": ["libvirt", "Virtual network and DHCP reservations"],
  "kvmwebui.nft": ["nftables", "IPv4 masquerading and port forwarding"],
  "Caddyfile": ["Caddy", "Hostname routes and automatic HTTPS"],
};

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

async function request(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    const answer = await response.json().catch(() => ({}));
    throw new Error(answer.error || "The request failed.", { cause: response.status });
  }
  return response;
}

function setNotice(message = "", error = false) {
  notice.textContent = message;
  notice.classList.toggle("error", error);
  notice.hidden = !message;
}

async function load() {
  try {
    state = await (await request("/api/config")).json();
    setNotice();
    render();
  } catch (error) {
    view.innerHTML = '<button class="button" type="button" data-action="reload">Retry connection</button>';
    setNotice(error.message, true);
  } finally {
    view.removeAttribute("aria-busy");
  }
}

async function save(config) {
  const response = await request("/api/config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ revision: state.revision, config }),
  });
  state = await response.json();
  render();
  setNotice("Configuration saved. Export a bundle when you’re ready to apply it.");
}

function addButton(kind) {
  return `<button class="button primary" type="button" data-action="add" data-kind="${kind}"><span aria-hidden="true">+</span> ${collections[kind].action}</button>`;
}

function heading(title, description, action = "") {
  return `<div class="page-heading"><div><h1>${title}</h1><p>${description}</p></div>${action}</div>`;
}

function guestName(id) {
  return state.config.guests.find(guest => guest.id === id)?.name || "";
}

function rowCells(kind, entry) {
  const value = escapeHTML;
  if (kind === "guests") {
    return [`<strong>${value(entry.name)}</strong>`, `<code>${value(entry.mac)}</code>`,
      `<code>${value(entry.ip)}</code>`];
  }
  if (kind === "forwards") {
    return [`<span class="pill">${value(entry.protocol.toUpperCase())}</span>`,
      `<code>${value(entry.externalPort)}</code>`, value(guestName(entry.guestId)),
      `<code>${value(entry.targetPort)}</code>`];
  }
  return [`<strong>${value(entry.domain)}</strong>`, value(guestName(entry.guestId)),
    `<code>${value(entry.targetPort)}</code>`];
}

function table(kind, limit) {
  const { columns, empty, icon } = collections[kind];
  const records = state.config[kind].slice(0, limit);
  const rows = records.map(entry => `<tr>
    ${rowCells(kind, entry).map(cell => `<td>${cell}</td>`).join("")}
    <td class="row-actions">
      <button class="text-button" type="button" data-action="edit" data-kind="${kind}" data-id="${escapeHTML(entry.id)}">Edit</button>
      <button class="text-button remove" type="button" data-action="delete" data-kind="${kind}" data-id="${escapeHTML(entry.id)}">Remove</button>
    </td>
  </tr>`).join("");
  const emptyRow = `<tr><td colspan="${columns.length + 1}"><div class="empty">
    <span class="empty-icon" aria-hidden="true">${icon}</span>
    <strong>No ${kind === "guests" ? "VM reservations" : pages[kind].toLowerCase()} yet</strong>
    <p>${empty}</p>
    ${addButton(kind)}
  </div></td></tr>`;
  return `<div class="table-wrap"><table><thead><tr>${columns.map(label => `<th scope="col">${label}</th>`).join("")}<th scope="col" class="sr-only">Actions</th></tr></thead>
    <tbody>${rows || emptyRow}</tbody></table></div>`;
}

function overview() {
  const { network } = state.config;
  const labels = { guests: "VM reservations", forwards: "Port forwards", routes: "Domain routes" };
  return `
    ${heading("Network overview", "Manage addressing and inbound traffic for your KVM guests.", addButton("guests"))}
    <section class="hero" aria-labelledby="network-name">
      <div class="hero-content">
        <span class="hero-label"><i></i> LIBVIRT NETWORK</span>
        <h2 id="network-name">${escapeHTML(network.name)}</h2>
        <p>Bridge <code>${escapeHTML(network.bridge)}</code><span aria-hidden="true">·</span>Subnet <code>${escapeHTML(network.subnet)}</code></p>
        <a class="hero-link" href="#network">Network settings <span aria-hidden="true">→</span></a>
      </div>
      <div class="topology" aria-hidden="true">
        <div class="topo-node input-node"><span>◎</span>Ingress</div>
        <div class="topo-line"></div>
        <div class="topo-node bridge-node"><span>⇄</span>KVM bridge</div>
        <div class="topo-fan"><i></i><i></i><i></i></div>
        <div class="topo-vms"><span>▤</span><span>▤</span><span>▤</span></div>
      </div>
    </section>
    <div class="metrics">
      ${Object.entries(labels).map(([kind, label]) => `<a class="metric" href="#${kind}">
        <span class="metric-icon ${kind}" aria-hidden="true">${collections[kind].icon}</span>
        <span><strong>${state.config[kind].length}</strong><span>${label}</span></span>
        <span class="metric-arrow" aria-hidden="true">→</span>
      </a>`).join("")}
    </div>
    <div class="overview-grid">
      <section class="panel">
        <div class="panel-head"><div><h2>Virtual machines</h2><p>DHCP reservations by VM interface</p></div><a href="#guests">View all <span aria-hidden="true">→</span></a></div>
        ${table("guests", 5)}
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Ingress</h2><p>Debian host network settings</p></div></div>
        <dl class="details">
          <div><dt>Host interface</dt><dd><code>${escapeHTML(network.wanInterface)}</code></dd></div>
          <div><dt>Ingress IPv4</dt><dd>${network.ingressAddress ? `<code>${escapeHTML(network.ingressAddress)}</code>` : '<span class="pill warning">Unconfigured</span>'}</dd></div>
          <div><dt>Guest gateway</dt><dd><code>${escapeHTML(network.gateway)}</code></dd></div>
        </dl>
        <div class="panel-foot"><a href="#network">Configure ingress <span aria-hidden="true">→</span></a></div>
      </section>
    </div>`;
}

function input(name, label, value, options = {}) {
  const { type = "text", placeholder = "", optional = false, hint = "" } = options;
  const limits = type === "number" ? ' min="1" max="65535"' : ' maxlength="253"';
  const id = `field-${label.toLowerCase().replaceAll(" ", "-")}`;
  return `<div class="field"><label for="${id}">${label}</label>
    <input id="${id}" name="${name}" type="${type}" value="${escapeHTML(value ?? "")}" placeholder="${placeholder}"${limits} ${optional ? "" : "required"} ${hint ? `aria-describedby="${id}-hint"` : ""} autocomplete="off">
    ${hint ? `<small id="${id}-hint">${hint}</small>` : ""}
  </div>`;
}

function networkPage() {
  const network = state.config.network;
  return `${heading("Network settings", "Identify the libvirt network and the Debian interface that receives external traffic.")}
    <form id="network-form" class="panel config-form">
      <section>
        <h2>Virtual network</h2>
        <div class="form-grid">
          ${input("name", "libvirt network name", network.name)}
          ${input("bridge", "Bridge interface", network.bridge)}
          ${input("subnet", "Guest subnet", network.subnet, { placeholder: "192.168.120.0/24" })}
          ${input("gateway", "Guest gateway", network.gateway, { placeholder: "192.168.120.1" })}
        </div>
      </section>
      <section>
        <h2>Ingress settings</h2>
        <div class="form-grid">
          ${input("wanInterface", "Ingress interface", network.wanInterface, { hint: "Use the Debian interface that receives external traffic." })}
          ${input("ingressAddress", "Ingress IPv4 address", network.ingressAddress, { optional: true, hint: "Use the address assigned to that interface, including behind upstream NAT." })}
        </div>
      </section>
      <div class="config-actions"><button class="button primary" type="submit">Save network settings</button></div>
    </form>`;
}

function deployPage() {
  return `${heading("Deployments", "Inspect and export the desired configuration for your Debian host.",
    '<a class="button primary" href="/api/bundle">Download config bundle <span aria-hidden="true">↓</span></a>')}
    <section class="panel deploy-panel">
      <div class="panel-head"><div><h2>Revision ${state.revision}</h2><p>Apply these files on the Debian host using the repository deployment guide.</p></div>
      <span class="pill">Desired state</span></div>
      <div class="artifact-list">
        ${Object.entries(files).map(([file, [service, description]]) => `
          <div class="artifact-row">
            <div><strong>${service}</strong><p>${description}</p><code>${file}</code></div>
            <button class="button" type="button" data-action="preview" data-file="${file}">Preview</button>
          </div>`).join("")}
      </div>
      <div id="preview" class="preview" hidden></div>
    </section>`;
}

function render() {
  const requested = location.hash.slice(1);
  const page = Object.hasOwn(pages, requested) ? requested : "overview";
  document.querySelector("#breadcrumb").textContent = pages[page];
  document.querySelector("#revision").textContent = `Revision ${state.revision}`;
  document.querySelectorAll("[data-page]").forEach(link => {
    if (link.dataset.page === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  if (page === "overview") view.innerHTML = overview();
  else if (page === "network") view.innerHTML = networkPage();
  else if (page === "deploy") view.innerHTML = deployPage();
  else view.innerHTML = `${heading(pages[page], collections[page].description, addButton(page))}
    <section class="panel">${table(page)}</section>`;
}

function guestSelect(id) {
  const options = state.config.guests.map(guest => `<option value="${escapeHTML(guest.id)}" ${guest.id === id ? "selected" : ""}>${escapeHTML(guest.name)} · ${escapeHTML(guest.ip)}</option>`);
  return `<div class="field wide"><label for="field-guest">Virtual machine</label><select id="field-guest" name="guestId" required>
    <option value="">Select a reservation</option>${options.join("")}</select></div>`;
}

function showEditor(kind, id, deleting = false) {
  const entry = state.config[kind].find(item => item.id === id) || {};
  const { singular } = collections[kind];
  if (!id && kind !== "guests") {
    if (!state.config.guests.length || !state.config.network.ingressAddress) {
      setNotice("Add a VM reservation and set the ingress IPv4 address before creating traffic rules.", true);
      return;
    }
  }

  let form;
  if (deleting) {
    const name = entry.name || entry.domain || `${entry.protocol.toUpperCase()} ${entry.externalPort}`;
    const linkedRules = kind === "guests" && [...state.config.forwards, ...state.config.routes]
      .some(rule => rule.guestId === id);
    form = `<p class="wide">Remove <strong>${escapeHTML(name)}</strong> from the desired configuration?${linkedRules ? " Remove its port forwards and domain routes first." : ""}</p>`;
  } else if (kind === "guests") {
    form = input("name", "VM hostname", entry.name, { placeholder: "app-server" })
      + input("mac", "Interface MAC address", entry.mac, { placeholder: "52:54:00:12:34:56" })
      + input("ip", "Reserved IPv4 address", entry.ip, { placeholder: "192.168.120.10" });
  } else if (kind === "forwards") {
    form = guestSelect(entry.guestId)
      + `<div class="field wide"><label for="field-protocol">Protocol</label><select id="field-protocol" name="protocol">
      <option value="tcp">TCP</option><option value="udp" ${entry.protocol === "udp" ? "selected" : ""}>UDP</option>
      </select></div>`
      + input("externalPort", "Ingress port", entry.externalPort, { type: "number", placeholder: "2222" })
      + input("targetPort", "Guest port", entry.targetPort, { type: "number", placeholder: "22" });
  } else {
    form = guestSelect(entry.guestId)
      + input("domain", "Public hostname", entry.domain, { placeholder: "app.example.com" })
      + input("targetPort", "Guest HTTP port", entry.targetPort, { type: "number", placeholder: "8080" });
  }

  activeEditor = { kind, id, deleting };
  document.querySelector("#dialog-title").textContent = `${deleting ? "Remove" : id ? "Edit" : "Add"} ${singular}`;
  document.querySelector("#dialog-fields").innerHTML = form;
  const submit = document.querySelector("#dialog-submit");
  submit.textContent = deleting ? "Remove" : "Save";
  submit.classList.toggle("danger", deleting);
  editorError.hidden = true;
  editor.showModal();
}

function formValues(form) {
  return Object.fromEntries([...new FormData(form)].map(([name, value]) => [name, value.trim()]));
}

document.addEventListener("click", async event => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const { action, kind, id, file } = button.dataset;
  if (action === "reload") return load();
  if (action === "close") return editor.close();
  if (action === "add" || action === "edit" || action === "delete") {
    return showEditor(kind, id, action === "delete");
  }
  if (action === "preview") {
    const preview = view.querySelector("#preview");
    for (const item of view.querySelectorAll('[data-action="preview"]')) item.disabled = true;
    try {
      const response = await request(`/api/artifacts/${file}`);
      const contents = await response.text();
      preview.replaceChildren();
      const title = document.createElement("h3");
      title.textContent = file;
      const code = document.createElement("pre");
      code.textContent = contents;
      preview.append(title, code);
      preview.hidden = false;
    } catch (error) {
      setNotice(error.message, true);
    } finally {
      for (const item of view.querySelectorAll('[data-action="preview"]')) item.disabled = false;
    }
  }
});

editor.addEventListener("cancel", event => {
  if (editorForm.getAttribute("aria-busy") === "true") event.preventDefault();
});

editorForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (editorForm.getAttribute("aria-busy") === "true") return;
  const { kind, id, deleting } = activeEditor;
  const config = structuredClone(state.config);

  editorError.hidden = true;
  editorForm.setAttribute("aria-busy", "true");
  const controls = [...editorForm.querySelectorAll("button")];
  controls.forEach(button => { button.disabled = true; });
  try {
    if (deleting) {
      if (kind === "guests" && [...config.forwards, ...config.routes].some(rule => rule.guestId === id)) {
        throw new Error("Remove the port forwards and domain routes linked to this reservation first.");
      }
      config[kind] = config[kind].filter(entry => entry.id !== id);
    } else {
      const entry = formValues(editorForm);
      entry.id = id || crypto.randomUUID().replaceAll("-", "");
      for (const key of ["domain", "name", "mac"]) if (key in entry) entry[key] = entry[key].toLowerCase();
      for (const key of ["externalPort", "targetPort"]) if (key in entry) entry[key] = Number(entry[key]);
      if (id) config[kind] = config[kind].map(item => item.id === id ? entry : item);
      else config[kind].push(entry);
    }
    await save(config);
    editor.close();
  } catch (error) {
    editorError.textContent = error.message;
    editorError.hidden = false;
  } finally {
    editorForm.removeAttribute("aria-busy");
    controls.forEach(button => { button.disabled = false; });
  }
});

view.addEventListener("submit", async event => {
  const form = event.target.closest("#network-form");
  if (!form) return;
  event.preventDefault();
  const submit = form.querySelector('[type="submit"]');
  if (submit.disabled) return;
  submit.disabled = true;
  try {
    await save({ ...state.config, network: formValues(form) });
  } catch (error) {
    setNotice(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

window.addEventListener("hashchange", () => {
  if (state) {
    setNotice();
    render();
  }
});
load();
