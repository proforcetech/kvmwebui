// Page rendering. Every value from the configuration or host passes through esc().

import { esc, guestById, store } from "./api.js";
import { serviceName } from "./net.js";

export const pages = {
  overview: "Overview",
  guests: "Virtual machines",
  forwards: "Port forwarding",
  routes: "Domain routes",
  network: "Network settings",
  deploy: "Deployments",
};

export const NETWORK_TYPES = {
  nat: {
    label: "NAT", icon: "⇄",
    detail: "VMs share this host's address to reach the internet. Expose them with port forwards and websites.",
  },
  isolated: {
    label: "Isolated", icon: "◇",
    detail: "VMs reach only this host and each other, with no internet access. Websites still work through Caddy.",
  },
  routed: {
    label: "Routed", icon: "↗",
    detail: "VMs keep their own addresses and are reached directly, without NAT. Your router or provider routes the subnet to this host.",
  },
  bridged: {
    label: "Bridged to LAN", icon: "≡",
    detail: "VMs join your LAN and get addresses from your router. Needs a bridge on this host, such as br0.",
  },
};

export function networkType() {
  return store.saved.config.network.type || "nat";
}

// Where the upstream router must send a routed network's subnet.
export function upstreamVia(network) {
  return network.ingressAddress || `this host's address on ${network.wanInterface}`;
}

function files() {
  const type = networkType();
  return {
    "network.xml": ["libvirt", type === "bridged" ? "Virtual network on the host bridge"
      : "Virtual network and DHCP reservations"],
    "kvmwebui.nft": ["nftables", type === "nat" ? "IPv4 masquerading and port forwarding"
      : type === "routed" ? "Forwarding for the routed subnet, and port forwarding"
      : `Not needed for ${type === "bridged" ? "a bridged" : "an isolated"} network; loading it removes KVM Edge's rules`],
    "Caddyfile": ["Caddy", "Hostname routes and automatic HTTPS"],
  };
}

const DNS_LABELS = {
  ok: ["DNS ready", "good"], partial: ["Check DNS", "warning"], mismatch: ["Wrong IP", "bad"],
  missing: ["No DNS record", "bad"], unverified: ["Unverified", "neutral"], unknown: ["Unverified", "neutral"],
  timeout: ["Lookup timed out", "neutral"],
};

export function heading(title, description, action = "") {
  return `<div class="page-heading"><div><h1>${title}</h1><p>${description}</p></div>${action ? `<div class="heading-actions">${action}</div>` : ""}</div>`;
}

export function button(label, action, data = {}, style = "") {
  const attributes = Object.entries(data).map(([key, value]) => ` data-${key}="${esc(value)}"`).join("");
  return `<button class="button ${style}" type="button" data-action="${action}"${attributes}>${label}</button>`;
}

export function field({ scope, name, label, value = "", type = "text", placeholder = "", hint = "",
  optional = false, wide = false, list = "", after = "", only = "" }) {
  const id = `f-${scope}-${name}`;
  const limits = type === "number" ? ' min="1" max="65535" inputmode="numeric"' : ' maxlength="253"';
  return `<div class="field${wide ? " wide" : ""}" data-field="${name}"${only ? ` data-only="${only}"` : ""}>
    <label for="${id}">${label}${optional ? ' <span class="optional">optional</span>' : ""}</label>
    <div class="input-row"><input id="${id}" name="${name}" type="${type}" value="${esc(value)}"
      placeholder="${esc(placeholder)}"${limits}${optional ? "" : " data-required"}${list ? ` list="${list}"` : ""}
      autocomplete="off" spellcheck="false" aria-describedby="${id}-hint ${id}-msg">${after}</div>
    ${hint ? `<small class="hint" id="${id}-hint">${hint}</small>` : ""}
    <small class="field-msg" id="${id}-msg" hidden></small>
  </div>`;
}

export function selectField({ scope, name, label, options, value, wide = false, hint = "" }) {
  const id = `f-${scope}-${name}`;
  return `<div class="field${wide ? " wide" : ""}" data-field="${name}">
    <label for="${id}">${label}</label>
    <select id="${id}" name="${name}" aria-describedby="${id}-hint ${id}-msg">
      ${options.map(([optionValue, text]) => `<option value="${esc(optionValue)}"${optionValue === value ? " selected" : ""}>${esc(text)}</option>`).join("")}
    </select>
    ${hint ? `<small class="hint" id="${id}-hint">${hint}</small>` : ""}
    <small class="field-msg" id="${id}-msg" hidden></small>
  </div>`;
}

export function datalist(id, values) {
  return `<datalist id="${id}">${[...new Set(values)].map(value => `<option value="${esc(value)}"></option>`).join("")}</datalist>`;
}

export function problemLabel(problem, config = store.saved.config) {
  const record = problem.section && problem.section !== "network"
    && config[problem.section]?.find(entry => entry.id === problem.id);
  if (problem.section === "network") return "Network settings";
  if (!record) return "";
  if (problem.section === "guests") return `VM ${record.name}`;
  if (problem.section === "forwards") return `${record.protocol.toUpperCase()} ${record.externalPort}`;
  return record.domain;
}

function warningsFor(section, id) {
  return store.warnings.filter(item => item.section === section && item.id === id);
}

function dnsBadge(domain) {
  const result = store.dns[domain];
  if (!result) return "";
  const [label, tone] = DNS_LABELS[result.status] || ["Unknown", "neutral"];
  return `<span class="badge ${tone}" title="${esc(result.message)}">${label}</span>`;
}

function libvirtStatus(guest) {
  const libvirt = store.host?.libvirt;
  if (!libvirt?.available) return "";
  const domain = libvirt.domains.find(item => item.interfaces.some(nic => nic.mac === guest.mac));
  if (!domain) return '<span class="badge neutral" title="No libvirt VM uses this MAC address yet.">Not in libvirt</span>';
  return domain.running
    ? `<span class="badge good" title="libvirt VM ${esc(domain.name)}">Running</span>`
    : `<span class="badge neutral" title="libvirt VM ${esc(domain.name)}">Stopped</span>`;
}

function emptyState(icon, title, text, action) {
  return `<div class="empty"><span class="empty-icon" aria-hidden="true">${icon}</span>
    <strong>${title}</strong><p>${text}</p>${action}</div>`;
}

function rowActions(kind, id) {
  return `<td class="row-actions">
    <button class="text-button" type="button" data-action="edit-rule" data-kind="${kind}" data-id="${esc(id)}">Edit</button>
    <button class="text-button remove" type="button" data-action="remove-rule" data-kind="${kind}" data-id="${esc(id)}">Remove</button>
  </td>`;
}

function inlineWarnings(section, id) {
  return warningsFor(section, id).map(item => `<p class="inline-warning">${esc(item.message)}</p>`).join("");
}

function table(columns, rows, empty) {
  return `<div class="table-wrap"><table>
    <thead><tr>${columns.map(label => `<th scope="col">${label}</th>`).join("")}<th scope="col" class="sr-only">Actions</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="${columns.length + 1}">${empty}</td></tr>`}</tbody></table></div>`;
}

function guestName(id) {
  return esc(guestById(id)?.name || "removed VM");
}

function attentionItems() {
  const { config } = store.saved;
  const items = store.warnings.map(item => ({
    text: item.message, label: problemLabel(item),
    href: item.section === "network" ? "#network" : `#${item.section}`,
  }));
  for (const route of config.routes) {
    const result = store.dns[route.domain];
    if (result && result.status !== "ok") items.push({ text: result.message, label: route.domain, href: "#routes" });
  }
  if (!config.network.ingressAddress) {
    items.unshift({ text: "Set the ingress IPv4 address before adding port forwards or domains.", label: "Network settings", href: "#network" });
  }
  return items;
}

export function overview() {
  const { config } = store.saved;
  const { network } = config;
  const counts = { guests: "Virtual machines", forwards: "Port forwards", routes: "Domain routes" };
  const icons = { guests: "▤", forwards: "⇄", routes: "◎" };
  const attention = attentionItems();
  const dnsTarget = network.publicAddress || network.ingressAddress;
  const type = networkType();
  return `
    ${heading("Network overview", "Addressing and inbound traffic for your KVM guests.",
      button('<span aria-hidden="true">+</span> Add VM', "add-vm", {}, "primary"))}
    <section class="hero" aria-labelledby="network-name">
      <div class="hero-content">
        <span class="hero-label"><i></i> LIBVIRT NETWORK · ${esc(NETWORK_TYPES[type].label.toUpperCase())}</span>
        <h2 id="network-name">${esc(network.name)}</h2>
        <p>${type === "bridged" ? "Host bridge" : "Bridge"} <code>${esc(network.bridge)}</code><span aria-hidden="true">·</span>${type === "bridged" ? "LAN" : "Subnet"} <code>${esc(network.subnet)}</code></p>
        <a class="hero-link" href="#network">Network settings <span aria-hidden="true">→</span></a>
      </div>
      <div class="topology" aria-hidden="true">
        <div class="topo-node input-node"><span>◎</span>Ingress</div>
        <div class="topo-line"></div>
        <div class="topo-node bridge-node"><span>${NETWORK_TYPES[type].icon}</span>${type === "bridged" ? "LAN bridge" : "KVM bridge"}</div>
        <div class="topo-fan"><i></i><i></i><i></i></div>
        <div class="topo-vms"><span>▤</span><span>▤</span><span>▤</span></div>
      </div>
    </section>
    <div class="metrics">
      ${Object.entries(counts).map(([kind, label]) => `<a class="metric" href="#${kind}">
        <span class="metric-icon ${kind}" aria-hidden="true">${icons[kind]}</span>
        <span><strong>${config[kind].length}</strong><span>${label}</span></span>
        <span class="metric-arrow" aria-hidden="true">→</span>
      </a>`).join("")}
    </div>
    <div class="overview-grid">
      <section class="panel">
        <div class="panel-head"><div><h2>Needs attention</h2><p>Likely problems found on this host and in DNS</p></div></div>
        ${attention.length ? `<ul class="attention">${attention.map(item => `<li>
          <a href="${item.href}">${esc(item.label)}</a><p>${esc(item.text)}</p></li>`).join("")}</ul>`
          : '<p class="all-good"><span aria-hidden="true">✓</span> Nothing needs attention right now.</p>'}
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Ingress</h2><p>Where outside traffic arrives</p></div></div>
        <dl class="details">
          <div><dt>Host interface</dt><dd><code>${esc(network.wanInterface)}</code></dd></div>
          <div><dt>Ingress IPv4</dt><dd>${network.ingressAddress ? `<code>${esc(network.ingressAddress)}</code>` : '<span class="badge warning">Not set</span>'}</dd></div>
          <div><dt>DNS records point to</dt><dd>${dnsTarget ? `<code>${esc(dnsTarget)}</code>` : "—"}</dd></div>
          <div><dt>Guest gateway</dt><dd>${type === "bridged" ? "Your LAN's router" : `<code>${esc(network.gateway)}</code>`}</dd></div>
          ${type === "routed" ? `<div><dt>Upstream route</dt><dd><code>${esc(network.subnet)}</code> → <code>${esc(upstreamVia(network))}</code></dd></div>
          <div><dt>Incoming connections</dt><dd>${network.inbound === "closed" ? "Only replies and port forwards" : "Allowed"}</dd></div>` : ""}
        </dl>
        <div class="panel-foot"><a href="#network">Edit ingress <span aria-hidden="true">→</span></a></div>
      </section>
    </div>`;
}

function serviceList(guest) {
  const { config } = store.saved;
  const forwards = config.forwards.filter(rule => rule.guestId === guest.id);
  const routes = config.routes.filter(route => route.guestId === guest.id);
  if (!forwards.length && !routes.length) return '<p class="no-services">Nothing exposed yet.</p>';
  return `<ul class="services">
    ${routes.map(route => `<li>
      <span class="pill web">HTTPS</span>
      <span class="service-main"><strong>${esc(route.domain)}</strong> → port ${esc(route.targetPort)}</span>
      ${dnsBadge(route.domain)}
      <span class="service-actions">
        <button class="text-button" type="button" data-action="edit-rule" data-kind="routes" data-id="${esc(route.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-rule" data-kind="routes" data-id="${esc(route.id)}">Remove</button>
      </span>
      ${inlineWarnings("routes", route.id)}
    </li>`).join("")}
    ${forwards.map(rule => `<li>
      <span class="pill">${esc(rule.protocol.toUpperCase())}</span>
      <span class="service-main"><strong>${esc(rule.externalPort)}</strong> → ${esc(rule.targetPort)}
        ${serviceName(rule) ? `<span class="service-name">${esc(serviceName(rule))}</span>` : ""}</span>
      <span class="service-actions">
        <button class="text-button" type="button" data-action="edit-rule" data-kind="forwards" data-id="${esc(rule.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-rule" data-kind="forwards" data-id="${esc(rule.id)}">Remove</button>
      </span>
      ${inlineWarnings("forwards", rule.id)}
    </li>`).join("")}
  </ul>`;
}

export function guestsPage() {
  const { guests } = store.saved.config;
  const add = button('<span aria-hidden="true">+</span> Add VM', "add-vm", {}, "primary");
  const cards = guests.map(guest => `<article class="vm-card">
    <header>
      <div><h2>${esc(guest.name)}</h2>
        <p><code>${esc(guest.ip)}</code><span aria-hidden="true">·</span><code>${esc(guest.mac)}</code></p></div>
      ${libvirtStatus(guest)}
    </header>
    ${inlineWarnings("guests", guest.id)}
    ${serviceList(guest)}
    <footer>
      ${button('<span aria-hidden="true">+</span> Expose a service', "expose", { guest: guest.id }, "primary")}
      <span>
        <button class="text-button" type="button" data-action="edit-vm" data-id="${esc(guest.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-vm" data-id="${esc(guest.id)}">Remove</button>
      </span>
    </footer>
  </article>`).join("");
  const description = {
    nat: "Each VM gets a fixed address. Expose its services as ports or websites.",
    isolated: "Each VM gets a fixed address on the isolated network. Expose its web servers as websites.",
    routed: "Each VM gets a fixed address that outside hosts reach directly. Expose its services as ports or websites.",
    bridged: "Record each VM's LAN address so its websites can reach it. Your router hands out the addresses.",
  }[networkType()];
  return `${heading("Virtual machines", description, guests.length ? add : "")}
    ${cards ? `<div class="vm-grid">${cards}</div>` : `<section class="panel">${emptyState("▤", "No VMs yet",
      networkType() === "bridged" ? "Add a VM with the address it uses on your LAN. Then you can give its web server a hostname."
        : "Add a VM to give it a fixed address on this network. Then you can expose its services.", add)}</section>`}`;
}

export function forwardsPage() {
  const { forwards } = store.saved.config;
  const type = networkType();
  if (type !== "nat" && type !== "routed") {
    return `${heading("Port forwarding", "Send outside TCP or UDP connections on a host port to a VM.")}
      <section class="panel">${emptyState("⇄", "Port forwarding needs a NAT or routed network", type === "bridged"
        ? "Your VMs are on the LAN directly, with their own addresses. Forward ports to them on your router instead."
        : "VMs on an isolated network can't be reached from outside. Websites still work through Caddy.",
      '<a class="button" href="#network">Change the network type</a>')}</section>`;
  }
  const add = button('<span aria-hidden="true">+</span> Add port forward', "expose", { mode: "ports" }, "primary");
  const rows = forwards.map(rule => `<tr>
    <td><span class="pill">${esc(rule.protocol.toUpperCase())}</span></td>
    <td><code>${esc(rule.externalPort)}</code></td>
    <td>${guestName(rule.guestId)}</td>
    <td><code>${esc(rule.targetPort)}</code>${serviceName(rule) ? ` <span class="service-name">${esc(serviceName(rule))}</span>` : ""}
      ${inlineWarnings("forwards", rule.id)}</td>
    ${rowActions("forwards", rule.id)}
  </tr>`).join("");
  const routed = type !== "routed" ? ""
    : store.saved.config.network.inbound === "closed"
      ? `<div class="callout">Only replies and port forwards reach VMs on this routed network. To let outside hosts connect to VMs at their own addresses, allow incoming connections in <a href="#network">Network settings</a>.</div>`
      : `<div class="callout">VMs on this routed network are also reachable directly at their own addresses. A port forward is only needed to reach a VM through this host's address.</div>`;
  return `${heading("Port forwarding", "Send outside TCP or UDP connections on a host port to a VM.", add)}
    ${routed}<section class="panel">${table(["Protocol", "Outside port", "Virtual machine", "VM port"], rows,
      emptyState("⇄", "No port forwards yet", "Forward a port for SSH, game servers, VPNs, or anything that isn't a website.", add))}</section>`;
}

export function routesPage() {
  const { routes, network } = store.saved.config;
  const add = button('<span aria-hidden="true">+</span> Add website', "expose", { service: "web" }, "primary");
  const target = network.publicAddress || network.ingressAddress;
  const rows = routes.map(route => {
    const result = store.dns[route.domain];
    return `<tr>
      <td><strong>${esc(route.domain)}</strong>${inlineWarnings("routes", route.id)}</td>
      <td>${guestName(route.guestId)}</td>
      <td><code>${esc(route.targetPort)}</code></td>
      <td>${dnsBadge(route.domain)}${result && result.status !== "ok" ? `<small class="dns-detail">${esc(result.message)}</small>` : ""}</td>
      ${rowActions("routes", route.id)}
    </tr>`;
  }).join("");
  return `${heading("Domain routes", "Serve many websites from one public IP. Caddy handles HTTPS certificates automatically.",
      `${routes.length ? button("Check DNS again", "dns-refresh") : ""}${add}`)}
    ${target ? `<div class="callout"><strong>DNS:</strong> create an <code>A</code> record for each hostname pointing to
      <code>${esc(target)}</code>. ${network.publicAddress ? "" : "If a router forwards traffic to this host from a different public address, enter it in <a href=\"#network\">Network settings</a>."}</div>` : ""}
    <section class="panel">${table(["Hostname", "Virtual machine", "VM HTTP port", "DNS"], rows,
      emptyState("◎", "No websites yet", "Give a VM's web server its own hostname. Many hostnames can share this host's ports 80 and 443.", add))}</section>`;
}

function detectionPanel() {
  const host = store.host;
  if (!host) return "";
  if (!host.available) return '<div class="callout">Couldn\'t read this host\'s network settings, so enter them yourself.</div>';
  const route = host.defaultRoute;
  if (!route) return "";
  return `<div class="callout detect">
    <span>Detected on this host: default route through <code>${esc(route.interface)}</code>${route.address ? ` with address <code>${esc(route.address)}</code>` : ""}.</span>
    ${button("Use detected values", "use-detected")}
  </div>`;
}

function interfaceLists(host) {
  const interfaces = (host?.interfaces || []).filter(item => !item.loopback);
  return datalist("interfaces", interfaces.map(item => item.name))
    + datalist("addresses", interfaces.flatMap(item => item.addresses.map(address => address.split("/")[0])));
}

// A set of radio cards. `only` limits it to some network types.
function cardChoice({ scope, name, legend, options, value, only = "", extra = "" }) {
  return `<fieldset class="type-choice wide${extra}" data-field="${name}"${only ? ` data-only="${only}"` : ""}>
    <legend>${legend}</legend>
    <div class="type-options">${Object.entries(options).map(([key, info]) => `<label class="type-option">
      <input type="radio" name="${name}" value="${key}"${key === value ? " checked" : ""} id="f-${scope}-${name}-${key}">
      <span class="tile-icon" aria-hidden="true">${info.icon}</span>
      <strong>${info.label}</strong><small>${info.detail}</small>
    </label>`).join("")}</div>
    <small class="field-msg" id="f-${scope}-${name}-msg" hidden></small>
  </fieldset>`;
}

const INBOUND = {
  open: {
    label: "Allow", icon: "✓",
    detail: "Anyone who can reach the subnet can connect to the VMs. Protect each VM with its own firewall.",
  },
  closed: {
    label: "Only replies and port forwards", icon: "⊘",
    detail: "VMs can connect out, but nothing outside can start a connection to them except through port forwards.",
  },
};

// Text that differs by network type; CSS shows the part matching the form's data-type.
function byType(lan, own, routed = own) {
  return `<span data-only="bridged">${lan}</span><span data-only="nat isolated">${own}</span><span data-only="routed">${routed}</span>`;
}

// What the upstream router needs for a routed network. app.js keeps the values current.
function routeHint(network) {
  return `<div class="callout route-hint" data-only="routed">
    <strong>Route on your router:</strong> send <code data-route="subnet">${esc(network.subnet)}</code> to this host at
    <code data-route="via">${esc(upstreamVia(network))}</code>. On a home router this is a static route; a hosting provider
    sets it up when it assigns you the block. Without it, the VMs can't be reached and their replies get lost.
  </div>`;
}

function bridgeHint(host) {
  const bridges = host?.bridges || [];
  const lan = bridges.length
    ? `Found on this host: ${bridges.map(item => `<code>${esc(item.name)}</code>${item.members.length
      ? ` (${esc(item.members.join(", "))})` : ""}`).join(", ")}.`
    : "No bridge found on this host yet. See <em>Bridged networks</em> in the README to create one.";
  return byType(`An existing bridge that contains the host's LAN interface. ${lan}`,
    "A new bridge that libvirt creates for this network.");
}

export function networkFields(scope, network, host = store.host) {
  return {
    ingress: `
      ${field({ scope, name: "wanInterface", label: "Ingress interface", value: network.wanInterface, list: "interfaces",
        hint: "The host interface that receives outside traffic, usually the one with the default route." })}
      ${field({ scope, name: "ingressAddress", label: "Ingress IPv4 address", value: network.ingressAddress, list: "addresses",
        hint: "The address on that interface. Behind a home router, this is the host's LAN address." })}
      ${field({ scope, name: "publicAddress", label: "Public IPv4 address", value: network.publicAddress, optional: true, wide: true,
        hint: "Only if a router forwards to this host from a different public address. Used to check your DNS records." })}`,
    type: cardChoice({ scope, name: "type", legend: "Network type", options: NETWORK_TYPES, value: network.type || "nat",
      extra: " network-types" }),
    inbound: cardChoice({ scope, name: "inbound", legend: "Incoming connections to VMs", options: INBOUND,
      value: network.inbound || "open", only: "routed" }),
    route: routeHint(network),
    guest: `
      ${field({ scope, name: "name", label: "libvirt network name", value: network.name })}
      ${field({ scope, name: "bridge", label: byType("Host bridge", "Bridge interface"), value: network.bridge,
        list: network.type === "bridged" ? "bridges" : "", hint: bridgeHint(host) })}
      ${field({ scope, name: "subnet", label: byType("LAN subnet", "Guest subnet"), value: network.subnet,
        placeholder: network.type === "bridged" ? "192.168.1.0/24" : "192.168.120.0/24",
        hint: byType("The subnet your router uses. VM addresses must be inside it.", "Private addresses for your VMs.",
          "Addresses for your VMs: a private subnet, or a block your provider routes to this host.") })}
      ${field({ scope, name: "gateway", label: "Guest gateway", value: network.gateway, placeholder: "192.168.120.1",
        hint: "The host's address on the guest network.", only: "nat isolated routed" })}`,
  };
}

function typeLists(host) {
  return datalist("bridges", (host?.bridges || []).map(item => item.name));
}

export function networkPage() {
  const { network } = store.saved.config;
  const parts = networkFields("net", network);
  return `${heading("Network settings", "The libvirt network your VMs join, and the host interface outside traffic arrives on.")}
    <form id="network-form" class="panel config-form" novalidate data-form="network" data-type="${esc(network.type || "nat")}">
      <section>
        <h2>Ingress</h2>
        ${detectionPanel()}
        <div class="form-grid">${parts.ingress}</div>
      </section>
      <section>
        <h2>Guest network</h2>
        <div class="form-grid">${parts.type}${parts.inbound}${parts.guest}</div>
        ${parts.route}
        <div id="readdress" class="readdress" hidden>
          <h3>New addresses for your VMs</h3>
          <p class="section-note"></p>
          <div class="form-grid"></div>
        </div>
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions">${button("Re-detect host settings", "host-refresh")}<button class="button primary" type="submit">Save network settings</button></div>
      ${interfaceLists(store.host)}${typeLists(store.host)}
    </form>`;
}

export function setupPage() {
  const suggestion = store.host?.suggestion || {};
  const network = { ...store.saved.config.network };
  for (const [key, value] of Object.entries(suggestion)) if (value) network[key] = value;
  const parts = networkFields("setup", network);
  const detected = store.host?.available;
  return `<div class="setup">
    ${heading("Welcome to KVM Edge", detected
      ? "We checked this host and filled in settings that fit it. Review them, then save."
      : "Enter the host's network details to get started.")}
    <form id="setup-form" class="panel config-form" novalidate data-form="network" data-type="${esc(network.type || "nat")}">
      <section>
        <h2><span class="step" aria-hidden="true">1</span>Where outside traffic arrives</h2>
        <div class="form-grid">${parts.ingress}</div>
      </section>
      <section>
        <h2><span class="step" aria-hidden="true">2</span>Network for your VMs</h2>
        <div class="form-grid">${parts.type}${parts.inbound}</div>
        <p class="section-note">
          <span data-only="nat">VMs get private addresses on a new libvirt network. KVM Edge handles NAT so they can reach the internet${detected ? ", and the subnet below doesn't overlap anything already on this host" : ""}.</span>
          <span data-only="isolated">VMs get private addresses on a new libvirt network that has no route to the internet${detected ? ". The subnet below doesn't overlap anything already on this host" : ""}.</span>
          <span data-only="routed">VMs get their own addresses on a new libvirt network, routed through this host without NAT. Change the subnet below if your provider gave you a block.</span>
          <span data-only="bridged">VMs join the host bridge below and get LAN addresses from your router. Check the bridge and subnet.</span>
        </p>
        <details${detected && ["nat", "isolated"].includes(network.type || "nat") ? "" : " open"}>
          <summary><code>${esc(network.name)}</code> · <code>${esc(network.bridge)}</code> · <code>${esc(network.subnet)}</code> <span>Change</span></summary>
          <div class="form-grid">${parts.guest}</div>
        </details>
        ${parts.route}
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions"><button class="button primary" type="submit">Save and continue <span aria-hidden="true">→</span></button></div>
      ${interfaceLists(store.host)}${typeLists(store.host)}
    </form>
  </div>`;
}

export function formatTime(value) {
  if (!value) return "Before history was kept";
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const COMPONENTS = { system: "System", firewall: "Firewall", network: "Network", websites: "Websites" };

function changeList(changes) {
  const marks = { added: "+", removed: "−", changed: "~" };
  return `<ul class="changes">${changes.map(change => `<li class="${change.kind}">
    <span aria-hidden="true">${marks[change.kind]}</span><span class="sr-only">${change.kind}:</span> ${esc(change.text)}</li>`).join("")}</ul>`;
}

function history() {
  if (!store.revisions) return '<p class="muted-pad">Loading history…</p>';
  if (!store.revisions.length) return '<p class="muted-pad">No saved revisions yet.</p>';
  const applied = store.deploy?.applied?.revision;
  return `<ol class="history">${store.revisions.map(entry => `<li>
    <div class="history-head">
      <strong>Revision ${entry.revision}</strong><span>${esc(formatTime(entry.savedAt))}</span>
      ${entry.revision === applied ? '<span class="badge good">On the host</span>' : ""}
      ${entry.revision === store.saved.revision ? '<span class="badge neutral push">Latest</span>'
        : button("Restore", "restore", { revision: entry.revision }, "push")}
    </div>
    ${entry.changes === null ? '<p class="muted">Changes unknown: the revision before it is no longer kept.</p>'
      : entry.changes.length ? changeList(entry.changes) : '<p class="muted">No changes.</p>'}
  </li>`).join("")}</ol>`;
}

function stepList(steps) {
  return `<ol class="steps">${steps.map(step => `<li class="${step.disruptive ? "disruptive" : ""}">
    <span class="step-tag">${COMPONENTS[step.component] || esc(step.component)}</span>
    <span>${esc(step.summary)}${step.affects.length
      ? `<small>Running VMs affected: ${esc(step.affects.join(", "))}</small>` : ""}</span>
  </li>`).join("")}</ol>`;
}

function planBody() {
  const deploy = store.deploy;
  const revision = store.saved.revision;
  const applied = deploy.applied;
  if (!revision) return '<p class="muted-pad">Save a configuration first.</p>';
  if (deploy.pending) {
    return `<p class="state-line">Revision ${deploy.pending.revision} is live. Keep it or roll it back using the bar at the top of the page.</p>`;
  }
  if (deploy.planError) return `<div class="callout bad">${esc(deploy.planError)}</div>`;
  if (!deploy.plan) return '<p class="state-line muted">Checking the host…</p>';
  const { steps, blockers, notes = [] } = deploy.plan;
  const upToDate = applied?.revision === revision;
  if (!steps.length && upToDate) {
    return `<p class="all-good"><span aria-hidden="true">✓</span> The host matches revision ${revision}.</p>`;
  }
  const summary = upToDate
    ? `<div class="callout warn">The host no longer matches revision ${revision}: something was changed outside KVM Edge. Applying puts it back.</div>`
    : deploy.changes.length
      ? `<h3>Changes since ${applied ? `revision ${applied.revision}` : "the last apply (none yet)"}</h3>${changeList(deploy.changes)}`
      : "";
  return `${summary}
    ${steps.length ? `<h3>What happens on the host</h3>${stepList(steps)}`
      : `<p class="state-line">The host already matches. Applying records revision ${revision} as applied.</p>`}
    ${notes.length && steps.length ? notes.map(note => `<div class="callout">${esc(note)}</div>`).join("") : ""}
    ${blockers.length ? `<div class="callout bad"><strong>Fix ${blockers.length === 1 ? "this" : "these"} first:</strong>
      <ul>${blockers.map(item => `<li>${esc(item)}</li>`).join("")}</ul></div>` : ""}
    <div class="apply-actions">
      <p>After applying, you have ${deploy.confirmSeconds} seconds to check that everything still works and keep the changes.
        Otherwise they're rolled back automatically.</p>
      <button class="button primary" type="button" data-action="apply"${blockers.length || store.applying ? " disabled" : ""}>
        ${store.applying ? "Applying…" : `Apply revision ${revision}`}</button>
    </div>`;
}

function lastResult() {
  const result = store.deploy?.lastResult;
  if (!result || !["rolled-back", "failed"].includes(result.kind)) return "";
  return `<div class="callout ${result.kind === "failed" ? "bad" : "warn"}"><strong>${result.kind === "failed" ? "Apply failed" : "Rolled back"}</strong>
    · ${esc(formatTime(result.at))}<br>${esc(result.message)}</div>`;
}

function applyPanel() {
  const applied = store.deploy.applied;
  return `${lastResult()}<section class="panel deploy-panel">
    <div class="panel-head"><div><h2>Apply to this host</h2>
      <p>${applied ? `Revision ${applied.revision} applied ${esc(formatTime(applied.appliedAt))}` : "Nothing applied yet"}</p></div>
      ${store.saved.revision ? button("Check again", "plan-refresh") : ""}</div>
    <div class="apply-body">${planBody()}</div>
  </section>`;
}

function agentMissing() {
  const reason = store.deploy?.agent?.reason;
  return `<div class="callout">To apply changes from this page instead of exporting files, install the apply agent:
    run <code>sudo ./install.sh</code> from the KVM Edge checkout on this host.${reason ? `<small class="dns-detail">${esc(reason)}</small>` : ""}</div>`;
}

export function deployPage() {
  const agent = store.deploy?.agent?.available;
  const download = '<a class="button" href="/api/bundle">Download bundle <span aria-hidden="true">↓</span></a>';
  return `${agent
      ? heading("Deployments", "Review what will change on this host, then apply it.")
      : heading("Deployments", "Review the generated host configuration and export it.",
        '<a class="button primary" href="/api/bundle">Download config bundle <span aria-hidden="true">↓</span></a>')}
    ${agent ? applyPanel() : agentMissing()}
    <section class="panel deploy-panel">
      <div class="panel-head"><div><h2>Generated files</h2><p>${agent
        ? "What the agent applies for the latest revision. Download them to keep a copy or apply by hand."
        : "Apply these files on the Debian host with the steps in the README."}</p></div>${agent ? download : ""}</div>
      <div class="artifact-list">
        ${Object.entries(files()).map(([file, [service, description]]) => `
          <div class="artifact-row">
            <div><strong>${service}</strong><p>${description}</p><code>${file}</code></div>
            ${button("Preview", "preview", { file })}
          </div>`).join("")}
      </div>
      <div id="preview" class="preview" hidden></div>
    </section>
    <section class="panel deploy-panel">
      <div class="panel-head"><div><h2>Revision history</h2><p>Every save is kept. Restoring saves an earlier configuration as a new revision.</p></div></div>
      ${history()}
    </section>`;
}
