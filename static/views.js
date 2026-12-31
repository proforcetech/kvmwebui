// Page rendering. Every value from the configuration or host passes through esc().

import { esc, guestById, store } from "./api.js";
import { isPrivate, serviceName, wwwAlias } from "./net.js";
import { cardPower, otherVmsSection, vmForGuest } from "./vms.js";

export const pages = {
  overview: "Overview",
  guests: "Virtual machines",
  storage: "Storage",
  backups: "Backups",
  containers: "Containers",
  tasks: "Tasks",
  forwards: "Port forwarding",
  routes: "Domain routes",
  dns: "DNS",
  network: "Network settings",
  firewall: "Firewall",
  access: "Remote access",
  host: "Host",
  alerts: "Alerts",
  schedules: "Scheduled actions",
  audit: "Audit log",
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

// ---------- networks

export function networkById(id, config = store.saved.config) {
  return config.networks.find(network => network.id === id);
}

// The network a VM's reservation is on.
export function networkOf(guest, config = store.saved.config) {
  return networkById(guest?.networkId, config) || config.networks[0];
}

// Networks that port forwards can reach: NAT and routed.
export function forwardable(config = store.saved.config) {
  return config.networks.filter(network => ["nat", "routed"].includes(network.type));
}

export function several(config = store.saved.config) {
  return config.networks.length > 1;
}

function typeLabel(network) {
  return NETWORK_TYPES[network.type]?.label || network.type;
}

// Where the upstream router must send a routed network's subnet.
export function upstreamVia(ingress) {
  return ingress.ingressAddress || `this host's address on ${ingress.wanInterface}`;
}

// ---------- behind a router

// Whether outside traffic reaches this host through a router's NAT, because its
// ingress address is private. Matches behind_router in kvmedge/model.py.
export function behindRouter(ingress) {
  return isPrivate(ingress.ingressAddress);
}

// The address people on the internet reach this host at, or "" while it isn't known.
export function outsideAddress(ingress) {
  return ingress.publicAddress || (behindRouter(ingress) ? "" : ingress.ingressAddress);
}

// The outside address for a sentence, or what to call it while it isn't known.
export function outsideText(ingress) {
  const address = outsideAddress(ingress);
  return address ? `<code>${esc(address)}</code>` : "your public IPv4 address";
}

// The outside ports a router in front of this host must forward to it. Matches mappings in kvmedge/upnp.py.
export function routerPorts(config = store.saved.config) {
  const ports = [];
  if (config.routes.length || config.access.mode === "hostname") {
    ports.push({ protocol: "TCP", port: 80, label: "Websites: HTTP, and getting HTTPS certificates" },
      { protocol: "TCP", port: 443, label: "Websites: HTTPS" });
  }
  for (const rule of config.forwards) {
    ports.push({ protocol: rule.protocol.toUpperCase(), port: rule.externalPort,
      label: `${guestById(rule.guestId)?.name || "removed VM"} port ${rule.targetPort}${serviceName(rule) ? ` (${serviceName(rule)})` : ""}` });
  }
  return ports;
}

// What the router does with each port, as KVM Edge last saw it.
function routerStatus(port, ingress) {
  if (!ingress.upnp) return `<span class="muted">To <code>${esc(ingress.ingressAddress)}</code> port ${esc(port.port)}</span>`;
  const live = store.router?.router;
  const result = live?.ports?.[`${port.protocol}:${port.port}`];
  if (!result) return `<span class="badge neutral">${live?.enabled ? "Not yet" : "When you apply"}</span>`;
  const [label, tone] = { ok: ["Forwarded", "good"], conflict: ["Taken", "bad"], error: ["Refused", "warning"] }[result.status]
    || ["Unknown", "neutral"];
  return `<span class="badge ${tone}">${label}</span>${result.status === "ok" ? "" : `<small class="dns-detail">${esc(result.message)}</small>`}`;
}

function lastChangeText(change) {
  const dns = change.dns;
  const parts = [`Changed from <code>${esc(change.from)}</code> to <code>${esc(change.to)}</code> ${esc(formatTime(change.at))}.`];
  if (change.firewall) parts.push(esc(change.firewall.message));
  if (dns?.done?.length) parts.push(`Cloudflare: ${esc(dns.done.join("; "))}.`);
  if (dns?.error) parts.push(`<span class="bad-text">Cloudflare: ${esc(dns.error)}</span>`);
  return parts.join(" ");
}

function publicLine(ingress) {
  const lookup = store.router?.public;
  const address = outsideAddress(ingress);
  const shown = address ? `<code>${esc(address)}</code>` : '<span class="badge warning">Not known yet</span>';
  let detail = "Entered by hand.";
  if (ingress.publicAddressAuto) {
    detail = lookup?.error ? `<span class="bad-text">${esc(lookup.error)}</span>`
      : lookup?.checkedAt ? `Found automatically, checked ${esc(formatClock(lookup.checkedAt))}.`
        : "Found automatically.";
  } else if (lookup?.address && lookup.address !== ingress.publicAddress) {
    detail = `The internet sees this host as <code>${esc(lookup.address)}</code>. Turn on automatic detection, or enter it above.`;
  }
  return `${shown} <small class="muted">${detail}</small>`;
}

export function routerPanel() {
  const { config } = store.saved;
  const ingress = config.network;
  if (!behindRouter(ingress)) return "";
  const live = store.router?.router;
  const change = store.router?.lastChange;
  const ports = routerPorts(config);
  const rows = ports.map(port => `<tr><td><span class="pill">${esc(port.protocol)}</span></td><td><strong>${esc(port.port)}</strong></td>
    <td>${esc(port.label)}</td><td>${routerStatus(port, ingress)}</td><td></td></tr>`).join("");
  const routed = config.networks.filter(network => network.type === "routed");
  const actions = `${button("Detect public address", "detect-public", {}, "small")}${ingress.upnp ? button("Check router now", "router-check", {}, "small") : ""}`;
  return `<section class="panel router-panel" aria-labelledby="router-title">
    <div class="panel-head"><div><h2 id="router-title">Your router</h2><p>This host is behind a router, at its LAN address
      <code>${esc(ingress.ingressAddress)}</code>. Outside connections reach it only on ports the router forwards.</p></div>
      <span class="heading-actions">${actions}</span></div>
    <dl class="details">
      <div><dt>Public IPv4</dt><dd>${publicLine(ingress)}</dd></div>
      ${change?.from ? `<div><dt>Last change</dt><dd>${lastChangeText(change)}</dd></div>` : ""}
      ${ingress.upnp && live?.external ? `<div><dt>Router's internet address</dt><dd><code>${esc(live.external)}</code> <small class="muted">checked ${esc(formatClock(live.checkedAt))}</small></dd></div>` : ""}
    </dl>
    ${live?.note ? `<div class="callout${live.note.status === "bad" ? " bad" : ""}">${esc(live.note.message)}</div>` : ""}
    ${ingress.upnp && live?.error ? `<div class="callout bad"><strong>UPnP:</strong> ${esc(live.error)}</div>` : ""}
    <h3>Ports to forward</h3>
    <p class="section-note">${ingress.upnp
      ? "When you apply, KVM Edge asks the router to forward these ports to this host with UPnP, keeps them renewed, and removes them when you delete them."
      : `In your router's settings, forward each of these ports to <code>${esc(ingress.ingressAddress)}</code>, keeping the same port number. Or turn on UPnP above and KVM Edge asks the router to do it.`}</p>
    ${table(["Protocol", "Outside port", "Used for", "Router"], rows,
      '<span class="muted">Nothing to forward yet. Port forwards and websites you add show up here.</span>')}
    ${routed.map(network => `<div class="callout"><strong>Routed network ${esc(network.name)}:</strong> add a static route on the
      router sending <code>${esc(network.subnet)}</code> to <code>${esc(ingress.ingressAddress)}</code>. Many home routers only
      share their internet connection with their own LAN, so unless yours also does NAT for <code>${esc(network.subnet)}</code>,
      its VMs can't reach the internet. A NAT network avoids this.</div>`).join("")}
    <p class="muted router-foot">Devices on your LAN reach these ports at the public address only if the router supports NAT
      loopback (also called hairpin NAT). VMs and this host always can.</p>
  </section>`;
}

function files() {
  const { networks } = store.saved.config;
  const firewall = forwardable();
  const entries = networks.map(network => [`${network.name}.xml`, ["libvirt", `${several() ? `Network ${network.name}: ` : ""}${network.type === "bridged"
    ? "virtual network on the host bridge" : "virtual network and DHCP reservations"}`]]);
  const kinds = new Set(firewall.map(network => network.type));
  entries.push(["kvmwebui.nft", ["nftables", !firewall.length
    ? "Not needed without a NAT or routed network; loading it removes KVM Edge's rules"
    : kinds.has("routed") && kinds.has("nat") ? "IPv4 masquerading, forwarding for routed subnets, and port forwarding"
    : kinds.has("nat") ? "IPv4 masquerading and port forwarding" : "Forwarding for the routed subnet, and port forwarding"]]);
  entries.push(["Caddyfile", ["Caddy", "Hostname routes and automatic HTTPS"]]);
  return Object.fromEntries(entries.map(([file, [service, text]]) => [file, [service, text.charAt(0).toUpperCase() + text.slice(1)]]));
}

const DNS_LABELS = {
  ok: ["DNS ready", "good"], partial: ["Check DNS", "warning"], mismatch: ["Wrong IP", "bad"],
  missing: ["No DNS record", "bad"], unverified: ["Unverified", "neutral"], unknown: ["Unverified", "neutral"],
  timeout: ["Lookup timed out", "neutral"],
  proxied: ["Cloudflare proxy", "good"], proxyWarning: ["Check Cloudflare", "warning"], propagating: ["Updating", "neutral"],
};

export function heading(title, description, action = "") {
  return `<div class="page-heading"><div><h1>${title}</h1><p>${description}</p></div>${action ? `<div class="heading-actions">${action}</div>` : ""}</div>`;
}

export function button(label, action, data = {}, style = "") {
  const attributes = Object.entries(data).map(([key, value]) => ` data-${key}="${esc(value)}"`).join("");
  return `<button class="button ${style}" type="button" data-action="${action}"${attributes}>${label}</button>`;
}

export function field({ scope, name, label, value = "", type = "text", placeholder = "", hint = "",
  optional = false, wide = false, list = "", after = "", only = "", autocomplete = "off", readonly = false, maxlength = 253,
  min = 1, max = 65535, step = null }) {
  const id = `f-${scope}-${name}`;
  const limits = type === "number"
    ? ` min="${min}" max="${max}"${step ? ` step="${step}" inputmode="decimal"` : ' inputmode="numeric"'}`
    : ` maxlength="${maxlength}"`;
  return `<div class="field${wide ? " wide" : ""}" data-field="${name}"${only ? ` data-only="${only}"` : ""}>
    <label for="${id}">${label}${optional ? ' <span class="optional">optional</span>' : ""}</label>
    <div class="input-row"><input id="${id}" name="${name}" type="${type}" value="${esc(value)}"
      placeholder="${esc(placeholder)}"${limits}${optional ? "" : " data-required"}${list ? ` list="${list}"` : ""}${readonly ? " readonly" : ""}
      autocomplete="${autocomplete}" spellcheck="false" aria-describedby="${id}-hint ${id}-msg">${after}</div>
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

export function checkField({ scope, name, label, checked = false, hint = "", only = "" }) {
  const id = `f-${scope}-${name}`;
  return `<div class="field check wide" data-field="${name}"${only ? ` data-only="${only}"` : ""}>
    <label for="${id}"><input id="${id}" name="${name}" type="checkbox"${checked ? " checked" : ""}
      aria-describedby="${id}-hint ${id}-msg"><span>${label}</span></label>
    ${hint ? `<small class="hint" id="${id}-hint">${hint}</small>` : ""}
    <small class="field-msg" id="${id}-msg" hidden></small>
  </div>`;
}

export function datalist(id, values) {
  return `<datalist id="${id}">${[...new Set(values)].map(value => `<option value="${esc(value)}"></option>`).join("")}</datalist>`;
}

export function problemLabel(problem, config = store.saved.config) {
  const records = problem.section && problem.section !== "network" ? config[problem.section] : null;
  const record = Array.isArray(records) && records.find(entry => entry.id === problem.id);
  if (problem.section === "network") return "Ingress settings";
  if (problem.section === "firewall") return "";
  if (problem.section === "networks" && !record) return "Networks";
  if (problem.section === "routes" && !record) return "Websites";
  if (problem.section === "access") return "Remote access";
  if (!record) return "";
  if (problem.section === "networks") return `Network ${record.name}`;
  if (problem.section === "guests") return `VM ${record.name}`;
  if (problem.section === "forwards") return `${record.protocol.toUpperCase()} ${record.externalPort}`;
  if (problem.section === "dnsRecords") return `DNS ${record.name}`;
  if (problem.section === "hostRules") return `Firewall rule ${record.name || record.ports}`;
  if (problem.section === "vmRules" || problem.section === "networkRules") return `Firewall rule ${record.name || ""}`.trim();
  return record.domain;
}

function warningsFor(section, id) {
  return store.warnings.filter(item => item.section === section && item.id === id);
}

// A lookup from this host, corrected by what Cloudflare holds: a proxied record
// resolves to Cloudflare, and a new record takes a while to be seen here.
function dnsResult(domain) {
  const result = store.dns[domain];
  const cloud = store.publicDns?.items?.find(item => item.name === domain);
  if (cloud?.status === "proxied" || cloud?.status === "proxyWarning") return { domain, status: cloud.status, message: cloud.message };
  if (result && result.status !== "ok" && cloud?.status === "ok") {
    return { ...result, status: "propagating",
      message: "Cloudflare has the right record. Lookups from this host can take a few minutes to see it." };
  }
  return result;
}

function dnsBadge(domain) {
  const result = dnsResult(domain);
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

// ---------- live status

const TONES = { ok: "good", warning: "warning", bad: "bad", neutral: "neutral" };

function live(section, id) {
  return store.status?.[section]?.[id];
}

function liveBadge(result) {
  return result ? `<span class="badge ${TONES[result.status]}" title="${esc(result.message)}">${esc(result.label)}</span>` : "";
}

// The full explanation, shown under an item only when something is wrong.
function liveNote(result) {
  return result && (result.status === "warning" || result.status === "bad")
    ? `<p class="live-note ${result.status}">${esc(result.message)}</p>` : "";
}

// Whether the VM answers, from live status; failing that, libvirt's state, unless
// the card's power line already shows it.
function guestBadge(guest) {
  if (live("guests", guest.id)) return liveBadge(live("guests", guest.id));
  return vmForGuest(guest) ? "" : libvirtStatus(guest);
}

// Replaces a website's Cloudflare origin certificate, and revokes the old one.
function renewOriginButton(name) {
  return `<button class="text-button" type="button" data-action="renew-origin" data-name="${esc(name)}"
    title="Get a new Cloudflare origin certificate, with a new key, and revoke the old one">New certificate</button>`;
}

function routeNotes(route) {
  const result = live("routes", route.id);
  // An old Caddy is explained once, at the top of the page: the badge says enough here.
  const certificate = result?.certificate?.label === "Caddy too old" ? null : result?.certificate;
  return result ? liveNote(result.upstream) + liveNote(certificate) + liveNote(result.ipv6) : "";
}

// The redirect name a website also answers on, if it has one.
function routeAlias(route) {
  return route.redirectWww ? wwwAlias(route.domain) : null;
}

// What's set beyond the hostname and port, as small tags.
function routeOptions(route) {
  const alias = routeAlias(route);
  const tags = [
    alias && `<span class="option-tag">Redirects from ${esc(alias)} ${dnsBadge(alias)}</span>`,
    route.basicAuth && `<span class="option-tag" title="Visitors sign in as ${esc(route.basicAuth.username)}">Password</span>`,
    route.upstreamHttps && '<span class="option-tag" title="Caddy connects to the VM over HTTPS">HTTPS to the VM</span>',
    route.cloudflareProxy && '<span class="option-tag" title="Through Cloudflare\'s proxy, with a Cloudflare origin certificate">Cloudflare proxy</span>',
    route.targets?.length && `<span class="option-tag" title="Requests are shared: ${esc(route.lbPolicy.replace("_", " "))}">${route.targets.length + 1} upstreams</span>`,
    route.healthPath && `<span class="option-tag" title="Caddy checks each upstream every 30 seconds">Checked at ${esc(route.healthPath)}</span>`,
    route.headers?.length && `<span class="option-tag">${route.headers.length} header${route.headers.length === 1 ? "" : "s"}</span>`,
    route.stripPath && route.path && `<span class="option-tag" title="The web server gets the path without ${esc(route.path)}">Strips ${esc(route.path)}</span>`,
  ].filter(Boolean);
  return tags.length ? `<span class="option-tags">${tags.join("")}</span>` : "";
}

export function drift() {
  const result = store.status?.drift;
  return result?.steps.length && result.revision === store.deploy?.applied?.revision ? result : null;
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

export const HOST_TARGET = "host";  // A website sending to a service on this host's 127.0.0.1.

function guestName(id) {
  if (id === HOST_TARGET) return '<span class="muted">This host</span>';
  return esc(guestById(id)?.name || "removed VM");
}

function attentionItems() {
  const { config } = store.saved;
  const items = store.warnings.map(item => ({
    text: item.message, label: problemLabel(item),
    href: item.section === "networks" ? `#network/${item.id}` : `#${item.section}`,
  }));
  for (const name of config.routes.flatMap(route => [route.domain, routeAlias(route)]).filter(Boolean)) {
    const result = dnsResult(name);
    if (result && !["ok", "proxied", "propagating"].includes(result.status)) {
      items.push({ text: result.message, label: name, href: store.publicDns?.connected ? "#dns" : "#routes" });
    }
  }
  const cloud = store.publicDns;
  if (cloud?.connected && (cloud.error || cloud.changes?.length)) {
    items.unshift({ label: "Public DNS", href: "#dns", text: cloud.error || `${plural(cloud.changes.length, "change")} to make at Cloudflare. Review and make ${cloud.changes.length === 1 ? "it" : "them"} on the DNS page.` });
  }
  const status = store.status;
  if (status) {
    const wrong = result => result && ["warning", "bad"].includes(result.status);
    for (const guest of config.guests) {
      if (wrong(live("guests", guest.id))) items.push({ text: live("guests", guest.id).message, label: `VM ${guest.name}`, href: "#guests" });
    }
    for (const rule of config.forwards) {
      if (wrong(live("forwards", rule.id))) {
        items.push({ text: live("forwards", rule.id).message, label: `${rule.protocol.toUpperCase()} ${rule.externalPort}`, href: "#forwards" });
      }
    }
    for (const route of config.routes) {
      const result = live("routes", route.id);
      for (const part of [result?.upstream, result?.certificate]) {
        // An old Caddy is listed once, as a warning, not for every website behind Cloudflare's proxy.
        if (wrong(part) && part.label !== "Caddy too old") items.push({ text: part.message, label: route.domain, href: "#routes" });
      }
    }
    if (wrong(status.services?.caddy)) items.unshift({ text: status.services.caddy.message, label: "Caddy", href: "#routes" });
    if (wrong(status.services?.caddyAdmin)) items.push({ text: status.services.caddyAdmin.message, label: "Caddy admin API", href: "#access" });
  }
  const changed = drift();
  if (changed) {
    items.unshift({
      label: "Changed outside KVM Edge", href: "#deploy",
      text: `The host no longer matches revision ${changed.revision}: ${changed.steps.length === 1 ? "1 thing differs" : `${changed.steps.length} things differ`}. Apply it again to put ${changed.steps.length === 1 ? "it" : "them"} back.`,
    });
  }
  items.unshift(...routerAttention(config));
  items.unshift(...healthAttention());
  if (!config.network.ingressAddress) {
    items.unshift({ text: "Set the ingress IPv4 address before adding port forwards or domains.", label: "Ingress settings", href: "#network" });
  }
  return items;
}

// How KVM Edge is: maintenance first, then problems before warnings, as the Host page lists them.
function healthAttention() {
  const health = store.health;
  if (!health) return [];
  const worst = { problem: 0, warning: 1 };
  const items = health.checks.filter(item => item.status in worst)
    .sort((a, b) => worst[a.status] - worst[b.status])
    .map(item => ({ label: item.label, href: "#host", text: item.fix && item.status === "problem"
      ? `${item.detail} ${item.fix.startsWith("sudo ") ? `Run: ${item.fix}` : item.fix}` : item.detail }));
  if (health.maintenance) {
    items.unshift({ label: "Maintenance", href: "#tasks",
      text: `${health.maintenance.reason} New tasks and applies wait until it's done.` });
  }
  return items;
}

// Problems reaching this host through the router in front of it.
function routerAttention(config) {
  const ingress = config.network;
  if (!behindRouter(ingress)) return [];
  const items = [];
  const label = "Your router";
  const lookup = store.router?.public;
  if (!outsideAddress(ingress) && (config.routes.length || config.forwards.length || config.access.mode === "hostname")) {
    items.push({ label, href: "#network", text: ingress.publicAddressAuto
      ? `This host's public IPv4 address isn't known yet.${lookup?.error ? ` ${lookup.error}` : ""}`
      : "This host is behind a router. Enter its public IPv4 address, or turn on automatic detection, so DNS records point to the right place." });
  } else if (ingress.publicAddressAuto && lookup?.error) {
    items.push({ label, href: "#network", text: lookup.error });
  }
  const live = store.router?.router;
  if (live?.note) items.push({ label, href: "#network", text: live.note.message });
  if (ingress.upnp && live?.error) items.push({ label, href: "#network", text: `UPnP: ${live.error}` });
  for (const [key, result] of Object.entries(live?.ports || {})) {
    if (result.status !== "ok") items.push({ label: `Router ${key.replace(":", " ")}`, href: "#network", text: result.message });
  }
  if (store.router?.lastChange?.dns?.error) items.push({ label: "Cloudflare", href: "#dns", text: store.router.lastChange.dns.error });
  return items;
}

function routerSummary(config) {
  const count = routerPorts(config).length;
  if (!count) return '<a href="#network">Nothing to forward yet</a>';
  if (!config.network.upnp) return `<a href="#network">Forward ${plural(count, "port")} to this host</a>`;
  const ports = Object.values(store.router?.router?.ports || {});
  const done = ports.filter(result => result.status === "ok").length;
  return `<a href="#network">${store.router?.router ? `${done} of ${plural(count, "port")} forwarded with UPnP` : `Forwards ${plural(count, "port")} with UPnP`}</a>`;
}

function heroNetworks(networks) {
  if (networks.length === 1) {
    const [network] = networks;
    const bridged = network.type === "bridged";
    return `<span class="hero-label"><i></i> LIBVIRT NETWORK · ${esc(typeLabel(network).toUpperCase())}</span>
        <h2 id="network-name">${esc(network.name)}</h2>
        <p>${bridged ? "Host bridge" : "Bridge"} <code>${esc(network.bridge)}</code><span aria-hidden="true">·</span>${bridged ? "LAN" : "Subnet"} <code>${esc(network.subnet)}</code></p>`;
  }
  return `<span class="hero-label"><i></i> LIBVIRT NETWORKS · ${networks.length}</span>
      <h2 id="network-name">${networks.length} networks</h2>
      <ul class="hero-networks">${networks.map(network => `<li><a href="#network/${esc(network.id)}">${esc(network.name)}</a>
        <span>${esc(typeLabel(network))}</span><code>${esc(network.subnet)}</code></li>`).join("")}</ul>`;
}

function routedRows(config) {
  const routed = config.networks.filter(network => network.type === "routed");
  return routed.map(network => {
    const name = several(config) ? ` (${esc(network.name)})` : "";
    return `<div><dt>Upstream route${name}</dt><dd><code>${esc(network.subnet)}</code> → <code>${esc(upstreamVia(config.network))}</code></dd></div>
      <div><dt>Incoming connections${name}</dt><dd>${network.inbound === "closed" ? "Only replies and port forwards" : "Allowed"}</dd></div>`;
  }).join("");
}

export function overview() {
  const { config } = store.saved;
  const { network: ingress, networks } = config;
  const counts = { guests: "Virtual machines", forwards: "Port forwards", routes: "Domain routes" };
  const icons = { guests: "▤", forwards: "⇄", routes: "◎" };
  const attention = attentionItems();
  const behind = behindRouter(ingress);
  const [first] = networks;
  const lan = networks.every(network => network.type === "bridged");
  return `
    ${heading("Network overview", "Addressing and inbound traffic for your KVM guests.",
      `${button("Add existing VM", "add-vm")}<a class="button primary" href="#guests/new"><span aria-hidden="true">+</span> New VM</a>`)}
    <section class="hero" aria-labelledby="network-name">
      <div class="hero-content">
        ${heroNetworks(networks)}
        <a class="hero-link" href="#network">Network settings <span aria-hidden="true">→</span></a>
      </div>
      <div class="topology" aria-hidden="true">
        <div class="topo-node input-node"><span>◎</span>Ingress</div>
        <div class="topo-line"></div>
        <div class="topo-node bridge-node"><span>${networks.length === 1 ? NETWORK_TYPES[first.type].icon : "⧉"}</span>${networks.length > 1 ? `${networks.length} bridges` : lan ? "LAN bridge" : "KVM bridge"}</div>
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
        <div class="panel-head"><div><h2>Needs attention</h2><p>${store.status
          ? `Checked ${esc(formatClock(store.status.checkedAt))}: settings, DNS, and whether VMs and services answer`
          : "Likely problems found on this host and in DNS"}</p></div>${button("Check now", "status-refresh", {}, "small")}</div>
        ${attention.length ? `<ul class="attention">${attention.map(item => `<li>
          <a href="${item.href}">${esc(item.label)}</a><p>${esc(item.text)}</p></li>`).join("")}</ul>`
          : '<p class="all-good"><span aria-hidden="true">✓</span> Nothing needs attention right now.</p>'}
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Ingress</h2><p>Where outside traffic arrives</p></div></div>
        <dl class="details">
          <div><dt>Host interface</dt><dd><code>${esc(ingress.wanInterface)}</code></dd></div>
          ${behind ? `<div><dt>Public IPv4</dt><dd>${outsideAddress(ingress) ? `<code>${esc(outsideAddress(ingress))}</code>${ingress.publicAddressAuto ? ' <small class="muted">found automatically</small>' : ""}`
              : '<span class="badge warning">Not known yet</span>'}</dd></div>
            <div><dt>Host LAN address</dt><dd><code>${esc(ingress.ingressAddress)}</code> <small class="muted">behind your router</small></dd></div>
            <div><dt>Router</dt><dd>${routerSummary(config)}</dd></div>`
          : `<div><dt>Ingress IPv4</dt><dd>${ingress.ingressAddress ? `<code>${esc(ingress.ingressAddress)}</code>` : '<span class="badge warning">Not set</span>'}</dd></div>
            <div><dt>DNS records point to</dt><dd>${outsideAddress(ingress) ? `<code>${esc(outsideAddress(ingress))}</code>` : "—"}</dd></div>`}
          ${networks.length === 1 ? `<div><dt>Guest gateway</dt><dd>${first.type === "bridged" ? "Your LAN's router" : `<code>${esc(first.gateway)}</code>`}</dd></div>` : ""}
          <div><dt>KVM Edge remote access</dt><dd>${store.session?.accessUrl ? `<code>${esc(store.session.accessUrl)}</code>${config.access.allowFrom.length ? ' <span class="muted">from listed addresses only</span>' : ""}` : '<a href="#access">Off</a>'}</dd></div>
          ${routedRows(config)}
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
      <span class="service-main"><strong>${esc(route.domain)}</strong> → port ${esc(route.targetPort)}${routeOptions(route)}</span>
      ${dnsBadge(route.domain)}${liveBadge(live("routes", route.id)?.certificate)}
      <span class="service-actions">
        ${route.cloudflareProxy ? renewOriginButton(route.domain) : ""}
        <button class="text-button" type="button" data-action="edit-rule" data-kind="routes" data-id="${esc(route.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-rule" data-kind="routes" data-id="${esc(route.id)}">Remove</button>
      </span>
      ${inlineWarnings("routes", route.id)}${routeNotes(route)}
    </li>`).join("")}
    ${forwards.map(rule => `<li>
      <span class="pill">${esc(rule.protocol.toUpperCase())}</span>
      <span class="service-main"><strong>${esc(rule.externalPort)}</strong> → ${esc(rule.targetPort)}
        ${serviceName(rule) ? `<span class="service-name">${esc(serviceName(rule))}</span>` : ""}</span>
      ${liveBadge(live("forwards", rule.id))}
      <span class="service-actions">
        <button class="text-button" type="button" data-action="edit-rule" data-kind="forwards" data-id="${esc(rule.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-rule" data-kind="forwards" data-id="${esc(rule.id)}">Remove</button>
      </span>
      ${inlineWarnings("forwards", rule.id)}${liveNote(live("forwards", rule.id))}
    </li>`).join("")}
  </ul>`;
}

function vmCard(guest) {
  return `<article class="vm-card">
    <header>
      <div><h2>${esc(guest.name)}</h2>
        <p><code>${esc(guest.ip)}</code>${guest.ip6 ? `<span aria-hidden="true">·</span><code>${esc(guest.ip6)}</code>` : ""}<span aria-hidden="true">·</span><code>${esc(guest.mac)}</code></p></div>
      ${guestBadge(guest)}
    </header>
    ${cardPower(guest)}
    ${inlineWarnings("guests", guest.id)}${liveNote(live("guests", guest.id)) ? `<div class="vm-note">${liveNote(live("guests", guest.id))}</div>` : ""}
    ${serviceList(guest)}
    <footer>
      ${button('<span aria-hidden="true">+</span> Expose a service', "expose", { guest: guest.id }, "primary")}
      <span>
        <button class="text-button" type="button" data-action="edit-vm" data-id="${esc(guest.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="remove-vm" data-id="${esc(guest.id)}">Remove</button>
      </span>
    </footer>
  </article>`;
}

const GUEST_DESCRIPTIONS = {
  nat: "Each VM gets a fixed address. Expose its services as ports or websites.",
  isolated: "Each VM gets a fixed address on the isolated network. Expose its web servers as websites.",
  routed: "Each VM gets a fixed address that outside hosts reach directly. Expose its services as ports or websites.",
  bridged: "Record each VM's LAN address so its websites can reach it. Your router hands out the addresses.",
};

function emptyNetworkText(network) {
  return network.type === "bridged"
    ? "Add a VM with the address it uses on your LAN. Then you can give its web server a hostname."
    : "Add a VM to give it a fixed address on this network. Then you can expose its services.";
}

export function guestsPage() {
  const { guests, networks } = store.saved.config;
  const many = store.vms?.vms?.length ? `${button("Several VMs", "vm-many")}${button("Start order", "vm-start-order")}` : "";
  const add = `${many}${button("Add existing VM", "add-vm")}<a class="button primary" href="#guests/new"><span aria-hidden="true">+</span> New VM</a>`;
  if (networks.length === 1) {
    const cards = guests.map(vmCard).join("");
    return `${heading("Virtual machines", GUEST_DESCRIPTIONS[networks[0].type], guests.length ? add : "")}
      ${cards ? `<div class="vm-grid">${cards}</div>` : `<section class="panel">${emptyState("▤", "No VMs yet",
        emptyNetworkText(networks[0]), add)}</section>`}
      ${otherVmsSection()}`;
  }
  const groups = networks.map(network => {
    const members = guests.filter(guest => networkOf(guest).id === network.id);
    return `<section class="network-group" aria-labelledby="group-${esc(network.id)}">
      <div class="group-head">
        <div><h2 id="group-${esc(network.id)}">${esc(network.name)}</h2>
          <p>${esc(typeLabel(network))} · <code>${esc(network.subnet)}</code></p></div>
        ${button("Add existing VM", "add-vm", { network: network.id }, "small")}
      </div>
      ${members.length ? `<div class="vm-grid">${members.map(vmCard).join("")}</div>`
        : `<p class="group-empty">${emptyNetworkText(network)}</p>`}
    </section>`;
  }).join("");
  return `${heading("Virtual machines", "Each VM gets a fixed address on its network. A VM with an interface on two networks is listed under each.", add)}
    ${groups}
    ${otherVmsSection()}`;
}

export function forwardsPage() {
  const { forwards, networks } = store.saved.config;
  const usable = forwardable();
  if (!usable.length) {
    const kinds = new Set(networks.map(network => network.type));
    const text = kinds.size === 1 && kinds.has("bridged")
      ? "Your VMs are on the LAN directly, with their own addresses. Forward ports to them on your router instead."
      : kinds.size === 1 && kinds.has("isolated")
        ? "VMs on an isolated network can't be reached from outside. Websites still work through Caddy."
        : "None of your networks is NAT or routed, so outside connections can't reach a VM's port. Websites still work through Caddy.";
    return `${heading("Port forwarding", "Send outside TCP or UDP connections on a host port to a VM.")}
      <section class="panel">${emptyState("⇄", "Port forwarding needs a NAT or routed network", text,
      `<a class="button" href="#network">${several() ? "Change or add a network" : "Change the network type"}</a>`)}</section>`;
  }
  const add = button('<span aria-hidden="true">+</span> Add port forward', "expose", { mode: "ports" }, "primary");
  const rows = forwards.map(rule => `<tr>
    <td><span class="pill">${esc(rule.protocol.toUpperCase())}</span></td>
    <td><code>${esc(rule.externalPort)}</code>${rule.from.length
      ? `<small class="forward-from">only from ${rule.from.map(entry => `<code>${esc(entry)}</code>`).join(" ")}</small>` : ""}</td>
    <td>${guestName(rule.guestId)}${several() ? ` <span class="muted">on ${esc(networkOf(guestById(rule.guestId))?.name || "")}</span>` : ""}</td>
    <td><code>${esc(rule.targetPort)}</code>${serviceName(rule) ? ` <span class="service-name">${esc(serviceName(rule))}</span>` : ""}
      ${inlineWarnings("forwards", rule.id)}${liveNote(live("forwards", rule.id))}</td>
    <td>${liveBadge(live("forwards", rule.id)) || '<span class="muted">—</span>'}${store.firewall?.counters?.[rule.id]
      ? `<small class="forward-packets muted"><span data-counter="${esc(rule.id)}">${esc(store.firewall.counters[rule.id].packets.toLocaleString())}</span> connections</small>` : ""}</td>
    ${rowActions("forwards", rule.id)}
  </tr>`).join("");
  const routed = usable.filter(network => network.type === "routed").map(network => {
    const which = several() ? `the routed network ${esc(network.name)}` : "this routed network";
    const where = `<a href="#network/${esc(network.id)}">${several() ? "its settings" : "Network settings"}</a>`;
    return network.inbound === "closed"
      ? `<div class="callout">Only replies and port forwards reach VMs on ${which}. To let outside hosts connect to VMs at their own addresses, allow incoming connections in ${where}.</div>`
      : `<div class="callout">VMs on ${which} are also reachable directly at their own addresses. A port forward is only needed to reach a VM through this host's address.</div>`;
  }).join("");
  const ingress = store.saved.config.network;
  const router = behindRouter(ingress) && forwards.length ? `<div class="callout">${ingress.upnp
    ? "KVM Edge asks your router to forward these ports to this host with UPnP when you apply."
    : `This host is behind a router: also forward each outside port in the router's settings to <code>${esc(ingress.ingressAddress)}</code>.`}
    People connect at ${outsideText(ingress)}. <a href="#network">Router status</a></div>` : "";
  return `${heading("Port forwarding", "Send outside TCP or UDP connections on a host port to a VM.", add)}
    ${router}${routed}<section class="panel">${table(["Protocol", "Outside port", "Virtual machine", "VM port", "Status"], rows,
      emptyState("⇄", "No port forwards yet", "Forward a port for SSH, game servers, VPNs, or anything that isn't a website.", add))}</section>`;
}

export function routesPage() {
  const { routes, network } = store.saved.config;
  const add = button('<span aria-hidden="true">+</span> Add website', "expose", { service: "web" }, "primary");
  const target = outsideAddress(network);
  const rows = routes.map(route => {
    const result = dnsResult(route.domain);
    return `<tr>
      <td><strong>${esc(route.domain)}</strong>${route.path ? `<span class="route-path">${esc(route.path)}</span>` : ""}${routeOptions(route)}${inlineWarnings("routes", route.id)}${routeNotes(route)}</td>
      <td>${route.container ? `Container <a href="#containers/${esc(route.container)}">${esc(route.container)}</a>` : guestName(route.guestId)}</td>
      <td><code>${esc(route.targetPort)}</code></td>
      <td>${dnsBadge(route.domain)}${result && !["ok", "proxied"].includes(result.status) ? `<small class="dns-detail">${esc(result.message)}</small>` : ""}</td>
      <td>${liveBadge(live("routes", route.id)?.certificate) || '<span class="muted">—</span>'}</td>
      ${rowActions("routes", route.id)}
    </tr>`;
  }).join("");
  return `${heading("Domain routes", "Serve many websites from one public IP. Caddy handles HTTPS certificates automatically.",
      `${routes.length ? button("Check DNS again", "dns-refresh") : ""}${add}`)}
    ${routes.length ? publicDnsCallout(target, network) : ""}
    ${warningsFor("routes", null).map(item => `<div class="callout warn">${esc(item.message)}</div>`).join("")}
    <section class="panel">${table(["Hostname", "Sends to", "Port", "DNS", "HTTPS"], rows,
      emptyState("◎", "No websites yet", "Give a VM's or a container's web server its own hostname. Many hostnames can share this host's ports 80 and 443.", add))}</section>`;
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function publicDnsCallout(target, network) {
  const cloud = store.publicDns;
  if (cloud?.connected) {
    if (cloud.blocker || cloud.error) return `<div class="callout"><strong>DNS:</strong> ${esc(cloud.blocker || cloud.error)} <a href="#dns">DNS page</a></div>`;
    return cloud.changes?.length
      ? `<div class="callout callout-action"><span><strong>DNS:</strong> ${plural(cloud.changes.length, "change")} to make at Cloudflare.</span>${button("Review DNS changes", "dns-update", {}, "small primary")}</div>`
      : '<div class="callout"><strong>DNS:</strong> Cloudflare holds the right record for every hostname. <a href="#dns">DNS page</a></div>';
  }
  if (!target && behindRouter(network)) {
    return `<div class="callout"><strong>DNS:</strong> this host is behind a router, and its public IPv4 address isn't known yet.
      ${network.publicAddressAuto ? "KVM Edge is looking it up." : "Enter it in <a href=\"#network\">Network settings</a>, or turn on automatic detection."}
      Each hostname's <code>A</code> record needs to point there.</div>`;
  }
  if (!target) return "";
  return `<div class="callout"><strong>DNS:</strong> create an <code>A</code> record for each hostname pointing to
    <code>${esc(target)}</code>, or <a href="#dns">connect Cloudflare</a> and KVM Edge does it for you.
    ${behindRouter(network) ? `Your router must forward TCP 80 and 443 to <code>${esc(network.ingressAddress)}</code>${network.upnp ? ", which KVM Edge asks it to do with UPnP" : ""}.`
      : network.publicAddress ? "" : "If a router forwards traffic to this host from a different public address, enter it in <a href=\"#network\">Network settings</a>."}</div>`;
}

// Every hostname that should point at this host in public DNS, as the server lists them.
function publicNames() {
  const { routes, access } = store.saved.config;
  const names = routes.flatMap(route => [route.domain, routeAlias(route)]).filter(Boolean);
  if (access.mode === "hostname" && access.hostname) names.push(access.hostname);
  return names;
}

const CLOUD_LABELS = {
  ok: ["Correct", "good"], proxied: ["Correct, proxied", "good"], change: ["Needs a change", "warning"],
  outside: ["Not in Cloudflare", "neutral"],
};

function publicSection() {
  const cloud = store.publicDns;
  const names = publicNames();
  if (!cloud?.connected) {
    return `<section>
      <div class="section-head"><h2>Public records</h2>${button("Connect Cloudflare", "dns-connect", {}, "primary")}</div>
      <p class="section-note">Visitors find your websites through an <code>A</code> record for each hostname. Connect
        Cloudflare and KVM Edge creates and updates them for you, including www redirects and remote access. Otherwise,
        create them where your domain's DNS is hosted${dnsTarget() ? `, pointing to <code>${esc(dnsTarget())}</code>` : ""}.</p>
      ${names.length ? `<ul class="name-list">${names.map(name => `<li><code>${esc(name)}</code> ${dnsBadge(name)}</li>`).join("")}</ul>` : ""}
    </section>`;
  }
  const items = new Map((cloud.items || []).map(item => [item.name, item]));
  const rows = names.map(name => {
    const item = items.get(name);
    const [label, tone] = item ? CLOUD_LABELS[item.status] || ["Unknown", "neutral"] : ["—", "neutral"];
    return `<tr><td><strong>${esc(name)}</strong>${item && item.status !== "ok" ? `<small class="dns-detail">${esc(item.message)}</small>` : ""}</td>
      <td>${item ? `<span class="badge ${tone}">${label}</span>` : '<span class="muted">—</span>'}</td>
      <td>${dnsBadge(name) || '<span class="muted">—</span>'}</td><td></td></tr>`;
  }).join("");
  const stale = (cloud.changes || []).filter(item => !names.includes(item.name));
  const zones = cloud.zones?.length ? cloud.zones.map(zone => `<code>${esc(zone)}</code>`).join(", ") : "none";
  return `<section>
    <div class="section-head"><h2>Public records</h2><span class="heading-actions">${button("Check again", "dns-refresh", {}, "small")}${button("Disconnect", "dns-disconnect", {}, "small")}</span></div>
    <p class="section-note">Connected to Cloudflare. Zones this token can edit: ${zones}. Records point to
      ${cloud.expected ? `<code>${esc(cloud.expected)}</code>` : "this host's public address"}. Changes at Cloudflare happen when you make them here, without waiting for a deploy.</p>
    <label class="inline-check"><input type="checkbox" data-action="dns-follow"${cloud.follow === false ? "" : " checked"}>
      <span>When the public address changes, repoint records that pointed at the old one right away
      <small class="muted">Like dynamic DNS. Other changes still wait for you to review them.</small></span></label>
    ${cloud.blocker ? `<div class="callout">${esc(cloud.blocker)} <a href="#network">Network settings</a></div>` : ""}
    ${cloud.error ? `<div class="callout bad">${esc(cloud.error)}</div>` : ""}
    ${cloud.changes?.length ? `<div class="callout callout-action"><span>${plural(cloud.changes.length, "change")} to make at Cloudflare${stale.length ? `, including ${plural(stale.length, "record")} no website uses now` : ""}.</span>${button("Review DNS changes", "dns-update", {}, "small primary")}</div>` : ""}
    ${names.length ? table(["Hostname", "At Cloudflare", "Lookup from this host"], rows, "")
      : '<p class="muted">Add a website, and its record shows up here.</p>'}
  </section>`;
}

function dnsTarget() {
  return outsideAddress(store.saved.config.network);
}

const RECORD_LABELS = { A: "A", alias: "Alias", TXT: "TXT" };

// What a record answers with, for display. Aliases point within their own network.
export function recordValue(record, domain) {
  if (record.type === "alias") {
    const { config } = store.saved;
    const target = config.guests.find(guest => guest.networkId === record.networkId && guest.name === record.value)
      || config.dnsRecords.find(item => item.networkId === record.networkId && item.type === "A" && item.name === record.value);
    const ip = target ? target.ip || target.value : null;
    return `<code>${esc(record.value)}.${esc(domain)}</code>${ip ? ` <span class="muted">(${esc(ip)})</span>` : ""}`;
  }
  return `<code>${esc(record.value)}</code>`;
}

function internalSection(network) {
  const { guests, dnsRecords } = store.saved.config;
  const records = dnsRecords.filter(record => record.networkId === network.id);
  const title = several() ? `Names inside ${esc(network.name)}` : "Names inside the network";
  if (network.type === "bridged") {
    return `<section><h2>${title}</h2>
      <p class="section-note">On a bridged network your VMs use your LAN's DNS, from your router, so KVM Edge doesn't
        answer names for them. Add their names in your router instead.</p>
      ${records.length ? `<div class="callout">${plural(records.length, "DNS record")} can't be used on a bridged network. Remove ${records.length === 1 ? "it" : "them"} below, or <a href="#network/${esc(network.id)}">change the network type</a>.</div>` : ""}
      ${records.length ? recordTable(records, network.domain, "") : ""}</section>`;
  }
  const domain = network.domain;
  const members = guests.filter(guest => networkOf(guest).id === network.id);
  const add = button('<span aria-hidden="true">+</span> Add record', "add-record", { network: network.id }, domain ? "small primary" : "small");
  const automatic = members.map(guest => `<li><code>${esc(guest.name)}.${esc(domain)}</code> → <code>${esc(guest.ip)}</code>${guest.ip6
    ? ` and <code>${esc(guest.ip6)}</code>` : ""}</li>`).join("");
  return `<section>
    <h2>${title}</h2>
    <p class="section-note">libvirt's DNS server on <code>${esc(network.bridge)}</code> answers these names for ${several() ? "VMs on this network" : "your VMs"}.
      They aren't visible from the internet. Changes here take effect when you deploy.</p>
    <div class="domain-line">${domain
      ? `<span>VMs are named <code>name.${esc(domain)}</code></span>${button("Change domain", "edit-domain", { network: network.id }, "small")}`
      : `<span>VM names are off: there's no domain for them.</span>${button("Set a domain", "edit-domain", { network: network.id }, "small primary")}`}
      ${inlineWarnings("networks", network.id)}</div>
    ${domain ? `<h3>VM names</h3>${members.length ? `<ul class="name-list">${automatic}</ul>`
      : '<p class="muted">Each VM you add gets a name here automatically.</p>'}` : ""}
    <div class="section-head"><h3>Extra records</h3>${add}</div>
    ${domain ? "" : '<p class="muted">Set a domain first. Records live under it.</p>'}
    ${recordTable(records, domain, domain ? emptyState("◉", "No extra records", "Add an A record for a device that isn't a VM here, an alias for a VM, or a TXT record.", "") : "")}
  </section>`;
}

export function domainBody(network) {
  return `${field({ scope: "dns", name: "domain", label: "Domain for VM names", value: network.domain, placeholder: "internal", optional: true, wide: true,
    hint: "VMs find each other as <code>name.internal</code>, and can leave out the domain. Use a name that isn't on the internet: <code>internal</code> is reserved for this. Give each network its own, such as <code>lab.internal</code>. Leave empty to turn VM names off." })}
    ${checkField({ scope: "dns", name: "websiteNames", label: "Also answer for your websites", checked: network.websiteNames,
      hint: `VMs here get this host's address on the network (<code>${esc(network.gateway)}</code>) for each website's hostname, so they reach the websites directly instead of through the public address. Websites behind Cloudflare's proxy are left to public DNS: their certificate is only for Cloudflare.` })}`;
}

function recordTable(records, domain, empty) {
  const rows = records.map(record => `<tr>
    <td><span class="pill">${esc(RECORD_LABELS[record.type] || record.type)}</span></td>
    <td><code>${esc(record.name)}${domain ? `.${esc(domain)}` : ""}</code>${inlineWarnings("dnsRecords", record.id)}</td>
    <td>${recordValue(record, domain)}</td>
    <td class="row-actions">
      <button class="text-button" type="button" data-action="edit-record" data-id="${esc(record.id)}">Edit</button>
      <button class="text-button remove" type="button" data-action="remove-record" data-id="${esc(record.id)}">Remove</button>
    </td></tr>`).join("");
  if (!rows && !empty) return "";
  return `<div class="table-wrap"><table>
    <thead><tr><th scope="col">Type</th><th scope="col">Name</th><th scope="col">Answers with</th><th scope="col" class="sr-only">Actions</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="4">${empty}</td></tr>`}</tbody></table></div>`;
}

export function dnsPage() {
  return `${heading("DNS", "Point your websites' hostnames at this host, and give VMs names they can use to find each other.")}
    <div class="panel config-form dns-page">${publicSection()}${store.saved.config.networks.map(internalSection).join("")}</div>`;
}

export function dnsChangesBody(changes) {
  return `<div class="wide"><p>KVM Edge will make these changes at Cloudflare straight away:</p>
    <ul class="linked">${changes.map(item => `<li>${esc(item.text)}</li>`).join("")}</ul>
    <p class="dialog-note">Records it creates are marked "${esc("Managed by KVM Edge")}". Only those are ever removed
      when a website goes away; records that already existed are only pointed at this host.</p></div>`;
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
export function cardChoice({ scope, name, legend, options, value, only = "", extra = "" }) {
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
function routeHint(network, ingress) {
  return `<div class="callout route-hint" data-only="routed">
    <strong>Route on your router:</strong> send <code data-route="subnet">${esc(network.subnet)}</code> to this host at
    <code data-route="via">${esc(upstreamVia(ingress))}</code>. On a home router this is a static route; a hosting provider
    sets it up when it assigns you the block. Without it, the VMs can't be reached and their replies get lost.
    ${behindRouter(ingress) ? `<p>This host is behind a home router. Many only share their internet connection with their own
      LAN, so unless yours also does NAT for this subnet, these VMs can't reach the internet. A NAT network avoids this.</p>` : ""}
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

// The hint under the public address, for where the host sits and whether it's looked up.
export function publicHint(behind, auto) {
  if (!behind) return "Only if a router forwards to this host from a different public address. Used for your DNS records.";
  if (!auto) return "The address your router has on the internet. DNS records point here.";
  const lookup = store.router?.public;
  if (lookup?.error) return `<span class="bad-text">${esc(lookup.error)}</span>`;
  return lookup?.checkedAt ? `Found automatically, checked ${esc(formatClock(lookup.checkedAt))}.`
    : "Found automatically once you save.";
}

export function ingressFields(scope, ingress) {
  const behind = behindRouter(ingress);
  const auto = behind && ingress.publicAddressAuto;
  return `
      ${field({ scope, name: "wanInterface", label: "Ingress interface", value: ingress.wanInterface, list: "interfaces",
        hint: "The host interface that receives outside traffic, usually the one with the default route." })}
      ${field({ scope, name: "ingressAddress", label: "Ingress IPv4 address", value: ingress.ingressAddress, list: "addresses",
        hint: "The address on that interface. Behind a home router, this is the host's LAN address." })}
      <div class="router-only" data-router${behind ? "" : " hidden"}>
        ${checkField({ scope, name: "publicAddressAuto", label: "Find the public address automatically", checked: ingress.publicAddressAuto,
          hint: "This host is behind a router, so the internet sees the router's address instead. KVM Edge asks Cloudflare (1.1.1.1) for it every 10 minutes. When it changes, KVM Edge updates the firewall and your Cloudflare records." })}
      </div>
      ${field({ scope, name: "publicAddress", label: "Public IPv4 address", value: ingress.publicAddress, optional: true, wide: true,
        readonly: auto, hint: publicHint(behind, auto) })}
      ${field({ scope, name: "publicAddress6", label: "Public IPv6 address", value: ingress.publicAddress6 || "", optional: true, wide: true,
        list: "addresses6", placeholder: "2001:db8::10", maxlength: 45,
        hint: "This host's own IPv6 address, if it has one the internet can reach. Websites then get <code>AAAA</code> records too, and IPv6 visitors connect directly. IPv6 has no router port forwarding: allow ports 80 and 443 in any firewall in front of this host." })}
      ${datalist("addresses6", (store.host?.interfaces || []).flatMap(item => (item.addresses6 || []).map(address => address.split("/")[0])))}
      <div class="router-only" data-router${behind ? "" : " hidden"}>
        ${checkField({ scope, name: "upnp", label: "Forward ports on the router automatically (UPnP)", checked: ingress.upnp,
          hint: "When you apply, KVM Edge asks the router to forward your port forwards and websites to this host, and removes them when you delete them. The router needs UPnP turned on in its settings." })}
      </div>`;
}

export function networkFields(scope, network, ingress, host = store.host) {
  return {
    type: cardChoice({ scope, name: "type", legend: "Network type", options: NETWORK_TYPES, value: network.type || "nat",
      extra: " network-types" }),
    inbound: cardChoice({ scope, name: "inbound", legend: "Incoming connections to VMs", options: INBOUND,
      value: network.inbound || "open", only: "routed" }),
    route: routeHint(network, ingress),
    guest: `
      ${field({ scope, name: "name", label: "libvirt network name", value: network.name,
        hint: "VMs attach to the network by this name." })}
      ${field({ scope, name: "bridge", label: byType("Host bridge", "Bridge interface"), value: network.bridge,
        list: network.type === "bridged" ? "bridges" : "", hint: bridgeHint(host) })}
      ${field({ scope, name: "subnet", label: byType("LAN subnet", "Guest subnet"), value: network.subnet,
        placeholder: network.type === "bridged" ? "192.168.1.0/24" : "192.168.120.0/24",
        hint: byType("The subnet your router uses. VM addresses must be inside it.", "Private addresses for your VMs.",
          "Addresses for your VMs: a private subnet, or a block your provider routes to this host.") })}
      ${field({ scope, name: "gateway", label: "Guest gateway", value: network.gateway, placeholder: "192.168.120.1",
        hint: "The host's address on the guest network.", only: "nat isolated routed" })}
      ${field({ scope, name: "subnet6", label: "IPv6 subnet", value: network.subnet6 || "", placeholder: "2001:db8:1:2::/64",
        optional: true, wide: true, only: "nat routed", maxlength: 43,
        hint: "A /64 your provider routes to this host, for public IPv6 addresses. VMs get one each, written like their IPv4 address (.10 gets ::10). IPv6 isn't translated, so the firewall decides what reaches them: on a NAT network only what you allow on the Firewall page." })}`,
  };
}

function typeLists(host) {
  return datalist("bridges", (host?.bridges || []).map(item => item.name));
}

function networkCard(network) {
  const { config } = store.saved;
  const members = config.guests.filter(guest => networkOf(guest).id === network.id);
  const bridged = network.type === "bridged";
  return `<li class="network-row">
    <div class="network-main">
      <span class="tile-icon" aria-hidden="true">${NETWORK_TYPES[network.type]?.icon || "?"}</span>
      <div>
        <h3><a href="#network/${esc(network.id)}">${esc(network.name)}</a> <span class="badge neutral">${esc(typeLabel(network))}</span></h3>
        <p>${bridged ? "Host bridge" : "Bridge"} <code>${esc(network.bridge)}</code><span aria-hidden="true">·</span>${bridged ? "LAN" : "Subnet"} <code>${esc(network.subnet)}</code>${bridged ? "" : `<span aria-hidden="true">·</span>Gateway <code>${esc(network.gateway)}</code>`}${network.subnet6 ? `<span aria-hidden="true">·</span>IPv6 <code>${esc(network.subnet6)}</code>` : ""}</p>
        <p class="muted">${members.length ? `${plural(members.length, "VM")}: ${members.map(guest => esc(guest.name)).join(", ")}` : "No VMs yet"}${network.domain && !bridged ? ` · names under <code>${esc(network.domain)}</code>` : ""}</p>
        ${network.type === "routed" ? `<p class="muted">Your router must send <code>${esc(network.subnet)}</code> to <code>${esc(upstreamVia(config.network))}</code>.</p>` : ""}
        ${network.subnet6 ? `<p class="muted">Your provider must route <code>${esc(network.subnet6)}</code> to this host.</p>` : ""}
        ${inlineWarnings("networks", network.id)}
      </div>
    </div>
    <span class="row-actions">
      <a class="text-button" href="#network/${esc(network.id)}">Edit</a>
      ${several() ? `<button class="text-button remove" type="button" data-action="remove-network" data-id="${esc(network.id)}">Remove</button>` : ""}
    </span>
  </li>`;
}

export function networkPage() {
  const { network: ingress, networks } = store.saved.config;
  const add = button('<span aria-hidden="true">+</span> Add network', "add-network", {}, "small primary");
  return `${heading("Network settings", "Where outside traffic arrives, and the libvirt networks your VMs join.")}
    <form id="ingress-form" class="panel config-form" novalidate data-form="ingress">
      <section>
        <h2>Ingress</h2>
        ${detectionPanel()}
        <div class="form-grid">${ingressFields("net", ingress)}</div>
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions">${button("Re-detect host settings", "host-refresh")}<button class="button primary" type="submit">Save ingress settings</button></div>
      ${interfaceLists(store.host)}
    </form>
    ${routerPanel()}
    <section class="panel networks-panel">
      <div class="panel-head"><div><h2>Networks</h2><p>Each is its own libvirt network, with its own bridge and addresses. VMs on
        different networks can't reach each other directly; give a VM an interface on both instead.</p></div>${add}</div>
      <ul class="network-list">${networks.map(networkCard).join("")}</ul>
    </section>`;
}

// One network's settings. `network` is the saved one, or the defaults for a new one.
export function networkEditPage(network, isNew) {
  const { network: ingress } = store.saved.config;
  const parts = networkFields("net", network, ingress);
  return `${heading(isNew ? "Add a network" : `Network ${esc(network.name)}`,
      isNew ? "A separate libvirt network with its own bridge and addresses." : "Its type, bridge, and addresses.",
      '<a class="button" href="#network"><span aria-hidden="true">←</span> All networks</a>')}
    <form id="network-form" class="panel config-form" novalidate data-form="network" data-network="${esc(network.id)}"${isNew ? " data-new" : ""} data-type="${esc(network.type || "nat")}">
      <section>
        <h2>Type</h2>
        <div class="form-grid">${parts.type}${parts.inbound}</div>
      </section>
      <section>
        <h2>Bridge and addresses</h2>
        <div class="form-grid">${parts.guest}</div>
        ${parts.route}
        <div id="readdress" class="readdress" hidden>
          <h3>New addresses for its VMs</h3>
          <p class="section-note"></p>
          <div class="form-grid"></div>
        </div>
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions">${button("Re-detect host settings", "host-refresh")}<a class="button" href="#network">Cancel</a><button class="button primary" type="submit">${isNew ? "Add network" : "Save network"}</button></div>
      ${typeLists(store.host)}
    </form>`;
}

export function setupPage() {
  const suggestion = store.host?.suggestion || {};
  const ingress = { ...store.saved.config.network };
  const network = { ...store.saved.config.networks[0] };
  for (const key of ["wanInterface", "ingressAddress"]) if (suggestion[key]) ingress[key] = suggestion[key];
  for (const key of ["name", "bridge", "subnet", "gateway"]) if (suggestion[key]) network[key] = suggestion[key];
  const parts = networkFields("setup", network, ingress);
  const detected = store.host?.available;
  return `<div class="setup">
    ${heading("Welcome to KVM Edge", detected
      ? "We checked this host and filled in settings that fit it. Review them, then save."
      : "Enter the host's network details to get started.")}
    <form id="setup-form" class="panel config-form" novalidate data-form="network" data-network="${esc(network.id)}" data-setup data-type="${esc(network.type || "nat")}">
      <section>
        <h2><span class="step" aria-hidden="true">1</span>Where outside traffic arrives</h2>
        <div class="form-grid">${ingressFields("setup", ingress)}</div>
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
        <p class="section-note">You can add more networks later, such as an isolated one for databases.</p>
      </section>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions"><button class="button primary" type="submit">Save and continue <span aria-hidden="true">→</span></button></div>
      ${interfaceLists(store.host)}${typeLists(store.host)}
    </form>
  </div>`;
}

// ---------- sign-in and remote access

const ACCESS_MODES = {
  off: {
    label: "Off", icon: "⊘",
    detail: "Only through an SSH tunnel, which opens no port. Recommended when it's enough.",
  },
  hostname: {
    label: "Public hostname", icon: "◎",
    detail: "Such as https://kvm.example.com, with a free certificate from Let's Encrypt. Needs a DNS record and ports 80 and 443.",
  },
  address: {
    label: "LAN address", icon: "≡",
    detail: "Such as https://192.168.1.5:8443, with Caddy's own certificate. Your browser warns until you trust it.",
  },
};

export function signInPage(stage, provider = null) {
  const second = stage === "second-factor";
  return `<div class="sign-in">
    <div class="brand"><span class="brand-icon" aria-hidden="true"><i></i><i></i><i></i></span><span>KVM Edge<small>Virtual network manager</small></span></div>
    <form id="sign-in-form" class="panel" novalidate data-stage="${second ? "code" : "password"}">
      <h1>${second ? "Two-factor sign-in" : "Sign in"}</h1>
      <p>${second ? "Enter the 6-digit code your authenticator app shows for KVM Edge." : "Sign in to manage this host's VM networking."}</p>
      <div class="form-grid">
        ${second
          ? field({ scope: "signin", name: "code", label: "Code", wide: true, placeholder: "123 456", autocomplete: "one-time-code",
            hint: "Lost your phone? Enter one of your recovery codes instead." })
          : `${field({ scope: "signin", name: "username", label: "Username", wide: true, autocomplete: "username" })}
            ${field({ scope: "signin", name: "password", label: "Password", type: "password", wide: true, autocomplete: "current-password" })}`}
      </div>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions">${second ? button("Start over", "sign-in-restart") : ""}<button class="button primary" type="submit">${second ? "Verify" : "Sign in"}</button></div>
      ${!second && provider ? `<div class="provider-sign-in"><span>or</span>${button(`Sign in with ${esc(provider.label)}`, "oidc-signin")}</div>` : ""}
    </form>
  </div>`;
}

function accountSection(session) {
  if (!session.account) {
    return `<section>
      <h2>Sign-in</h2>
      <p class="section-note">Anyone who can reach KVM Edge can change this host's networking, so remote access needs an account.
        Once you create one, KVM Edge asks you to sign in every time, including through the SSH tunnel. Signing in takes your
        password and a code from an authenticator app on your phone, such as Google Authenticator, Microsoft Authenticator,
        1Password, or Bitwarden; you'll set that up next.</p>
      <form id="account-form" data-account="create" novalidate>
        <div class="form-grid">
          ${field({ scope: "account", name: "username", label: "Username", value: "admin", autocomplete: "username" })}
          <div></div>
          ${field({ scope: "account", name: "password", label: "Password", type: "password", autocomplete: "new-password",
            hint: "At least 10 characters. A few unrelated words work well." })}
          ${field({ scope: "account", name: "confirm", label: "Password again", type: "password", autocomplete: "new-password" })}
        </div>
        <div class="form-error" role="alert" hidden></div>
        <div class="section-actions"><button class="button primary" type="submit">Continue</button></div>
      </form>
    </section>`;
  }
  const remoteOn = store.saved.config.access.mode !== "off";
  // There's always an owner, so only an owner's can be the last account, which remote access needs.
  const removable = !remoteOn || session.role !== "owner";
  return `<section>
    <h2>Sign-in</h2>
    <p class="section-note">Signed in as <strong>${esc(session.username)}</strong>, ${esc(roleLabel(session.role))}.
      Every visit needs an account, including through the SSH tunnel.</p>
    <div class="section-actions">
      ${button("Change password", "change-password")}
      ${button("Sign out", "sign-out")}
      ${removable ? button("Remove my account", "delete-account", {}, "danger-text") : ""}
    </div>
  </section>
  ${session.oidc ? `<section>
    <h2>${esc(session.oidc.label)}</h2>
    <p class="section-note">${session.linked
      ? `Your account is linked to <strong>${esc(session.linked)}</strong> at ${esc(session.oidc.label)}, so you can sign in there instead of with your password. KVM Edge still asks for your authenticator code.`
      : `Link your account to ${esc(session.oidc.label)} to sign in there instead of with your password. KVM Edge still asks for your authenticator code.`}</p>
    <div class="section-actions">${session.linked ? button("Unlink", "oidc-unlink-own", {}, "danger-text") : button(`Link ${esc(session.oidc.label)}`, "oidc-link")}</div>
  </section>` : ""}
  ${session.can?.users ? peopleSection(session) : ""}
  ${session.can?.users ? tokensSection() : ""}
  ${session.can?.users ? providerSection() : ""}
  <section>
    <h2>Two-factor sign-in <span class="badge good">On</span></h2>
    <p class="section-note">Signing in needs your password and a code from your authenticator app, so a leaked password isn't enough.
      ${session.recoveryLeft} recovery code${session.recoveryLeft === 1 ? "" : "s"} left for when you don't have your phone.</p>
    ${session.recoveryLeft <= 2 ? '<div class="callout warn">You\'re running out of recovery codes. Make new ones and save them.</div>' : ""}
    <div class="section-actions">${button("New recovery codes", "recovery-codes")}${button("Move to a new phone", "totp-move")}</div>
  </section>`;
}

// ---------- several accounts (19c)

export const ROLE_LABELS = { owner: "Owner", admin: "Admin", operator: "Operator", backup: "Backup operator", viewer: "Viewer" };
const ROLE_DETAILS = {
  owner: "Everything, and the accounts.",
  admin: "Everything but the accounts.",
  operator: "Starts, stops and restarts VMs, containers and stacks; opens VMs' consoles; takes snapshots.",
  backup: "Takes, checks and cancels backups. Restores are for admins.",
  viewer: "Sees what the pages show, without secrets. Changes nothing.",
};
// What a signed-in account that isn't an admin is told, at the top of every page.
export const ROLE_NOTES = {
  operator: "You're an Operator: you can start, stop and restart VMs, containers and stacks, open VMs' consoles, and take snapshots. Other changes need an admin.",
  backup: "You're a Backup operator: you can take, check and cancel backups. Restores and other changes need an admin.",
  viewer: "You're a Viewer: you can see what's here, but not change it.",
};

export function roleLabel(role) {
  return ROLE_LABELS[role] || role || "";
}

export function roleOptions() {
  return Object.entries(ROLE_LABELS).map(([id, label]) => [id, `${label}: ${ROLE_DETAILS[id]}`]);
}

export function peopleSection(session) {
  const users = store.users;
  if (!users) return '<section id="people"><h2>People</h2><p class="section-note">Loading the accounts…</p></section>';
  if (users.error) return `<section id="people"><h2>People</h2><div class="callout warn">${esc(users.error)}</div></section>`;
  const when = seconds => seconds ? new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
  const rows = users.users.map(user => `<tr data-user="${esc(user.username)}">
      <td><strong>${esc(user.username)}</strong>${user.username === session.username ? ' <span class="badge">You</span>' : ""}</td>
      <td>${esc(roleLabel(user.role))}${user.linked ? `<small class="hint">Signs in as ${esc(user.linked)}</small>` : ""}</td>
      <td>${user.createdBy ? `Invited by ${esc(user.createdBy)}` : "The first account"}${user.created ? `, ${esc(when(user.created))}` : ""}</td>
      <td class="row-actions">${button("Change role", "user-role", { username: user.username, role: user.role })}
        ${user.linked ? button("Unlink", "oidc-unlink-user", { username: user.username }) : ""}
        ${user.username === session.username ? "" : button("Remove", "user-remove", { username: user.username }, "danger-text")}</td>
    </tr>`).join("");
  const invites = users.invites.map(invite => `<tr data-invite="${esc(invite.username)}">
      <td>${esc(invite.username)} <span class="badge warn">Invited</span></td>
      <td>${esc(roleLabel(invite.role))}</td>
      <td>Until ${esc(when(invite.expires))}${invite.by ? `, by ${esc(invite.by)}` : ""}</td>
      <td class="row-actions">${button("Withdraw", "invite-withdraw", { id: invite.id, username: invite.username }, "danger-text")}</td>
    </tr>`).join("");
  return `<section id="people">
    <h2>People</h2>
    <p class="section-note">Each person signs in with their own account, password and authenticator app, so the audit log says who
      did what. Their role decides what they can do; KVM Edge checks it for every request.</p>
    <table class="hardware people">
      <thead><tr><th>Account</th><th>Role</th><th>Since</th><th></th></tr></thead>
      <tbody>${rows}${invites}</tbody>
    </table>
    <div class="section-actions">${button("Invite someone", "user-invite", {}, "primary")}</div>
  </section>`;
}

// ---------- API tokens (19d)

function when(seconds) {
  return seconds ? new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
}

function scopeText(scope) {
  if (!scope) return "Everything its role allows";
  const parts = [];
  if (scope.vms.length) parts.push(`${scope.vms.length} VM${scope.vms.length === 1 ? "" : "s"}`);
  if (scope.stacks.length) parts.push(`stack${scope.stacks.length === 1 ? "" : "s"} ${scope.stacks.join(", ")}`);
  return `Only ${parts.join(" and ")}`;
}

export function tokensSection() {
  const tokens = store.tokens;
  if (!tokens) return '<section id="api-tokens"><h2>API tokens</h2><p class="section-note">Loading the tokens…</p></section>';
  if (tokens.error) return `<section id="api-tokens"><h2>API tokens</h2><div class="callout warn">${esc(tokens.error)}</div></section>`;
  const now = Date.now() / 1000;
  const rows = tokens.tokens.map(token => `<tr data-token="${esc(token.name)}">
      <td><strong>${esc(token.name)}</strong>${token.expires && token.expires <= now ? ' <span class="badge bad">Expired</span>' : ""}
        ${token.graceUntil && token.graceUntil > now ? ` <span class="badge warn">Old secret works until ${esc(when(token.graceUntil))}</span>` : ""}</td>
      <td>${esc(roleLabel(token.role))}<small class="hint">${esc(scopeText(token.scope))}</small></td>
      <td>${token.lastUsed ? `${esc(when(token.lastUsed))}${token.lastAddress ? `, ${esc(token.lastAddress)}` : ""}` : "Never"}</td>
      <td>${token.expires ? esc(when(token.expires)) : "Never"}</td>
      <td class="row-actions">${button("Rotate", "token-rotate", { id: token.id, name: token.name })}
        ${button("Revoke", "token-revoke", { id: token.id, name: token.name }, "danger-text")}</td>
    </tr>`).join("");
  return `<section id="api-tokens">
    <h2>API tokens</h2>
    <p class="section-note">For scripts and services: send <code>Authorization: Bearer &lt;token&gt;</code> with each request to the
      <a href="/api/openapi.json">API</a>. Each token has a role, like an account, and can be limited to some VMs and stacks. The audit log
      names the token. Tokens can't manage accounts or other tokens.</p>
    ${tokens.tokens.length ? `<table class="hardware people">
      <thead><tr><th>Token</th><th>Role</th><th>Last used</th><th>Expires</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>` : '<p class="section-note">No tokens yet.</p>'}
    <div class="section-actions">${button("Make a token", "token-create")}</div>
  </section>`;
}

export function tokenCreateBody(vmsList, stacks) {
  const roles = roleOptions().filter(([id]) => id !== "owner");
  const checks = (kind, items) => items.length
    ? items.map(([id, label]) => `<label class="choice-row"><input type="checkbox" name="scope-${kind}" value="${esc(id)}"> ${esc(label)}</label>`).join("")
    : `<p class="hint">No ${kind === "vms" ? "VMs" : "stacks"}.</p>`;
  return `${field({ scope: "token", name: "name", label: "Name", wide: true, placeholder: "backup-script",
      hint: "What uses it, so you know which to revoke." })}
    ${selectField({ scope: "token", name: "role", label: "Role", options: roles, value: "viewer", wide: true })}
    ${selectField({ scope: "token", name: "days", label: "Expires", value: "90", wide: true,
      options: [["30", "After 30 days"], ["90", "After 90 days"], ["365", "After a year"], ["", "Never"]] })}
    <details class="nested-options wide"><summary>Limit it to some VMs and stacks</summary>
      <p class="hint">A limited token can only ask about, and act on, what you tick here. Lists it reads show only those.</p>
      <fieldset class="token-scope"><legend>VMs</legend>${checks("vms", vmsList)}</fieldset>
      <fieldset class="token-scope"><legend>Stacks</legend>${checks("stacks", stacks)}</fieldset>
    </details>`;
}

export function tokenShownBody(token, name, origin) {
  return `<div class="wide">
    <p>This is the token <strong>${esc(name)}</strong>. Copy it now: it isn't shown again. Keep it like a password.</p>
    <p><code class="secret invite-link">${esc(token)}</code></p>
    <p class="hint">For example: <code>curl -H "Authorization: Bearer $TOKEN" ${esc(origin)}/api/vms</code></p>
    ${button("Copy token", "copy-codes", { codes: token })}
  </div>`;
}

export function invitePage(invite) {
  const brand = '<div class="brand"><span class="brand-icon" aria-hidden="true"><i></i><i></i><i></i></span><span>KVM Edge<small>Virtual network manager</small></span></div>';
  if (invite.error) {
    return `<div class="sign-in">${brand}<div class="panel"><h1>Invitation</h1><div class="callout warn">${esc(invite.error)}</div>
      <div class="config-actions">${button("Go to sign-in", "invite-leave")}</div></div></div>`;
  }
  return `<div class="sign-in">${brand}
    <form id="invite-form" class="panel" novalidate>
      <h1>Make your account</h1>
      <p>You're invited to KVM Edge as <strong>${esc(invite.username)}</strong>, a${/^[AEIOU]/.test(invite.roleLabel) ? "n" : ""}
        ${esc(invite.roleLabel)}: ${esc(ROLE_DETAILS[invite.role] || "")} Choose a password; next you'll set up an authenticator app.</p>
      <div class="form-grid">
        ${field({ scope: "invite", name: "username", label: "Username", value: invite.username, readonly: true, wide: true, autocomplete: "username" })}
        ${field({ scope: "invite", name: "password", label: "Password", type: "password", wide: true, autocomplete: "new-password",
          hint: "At least 10 characters. A few unrelated words work well." })}
        ${field({ scope: "invite", name: "confirm", label: "Password again", type: "password", wide: true, autocomplete: "new-password" })}
      </div>
      <div class="form-error" role="alert" hidden></div>
      <div class="config-actions">${button("Cancel", "invite-leave")}<button class="button primary" type="submit">Continue</button></div>
    </form>
  </div>`;
}

// ---------- a sign-in provider (19f)

export const PROVIDER_MESSAGES = {
  code: ["Signed in with your provider. Now enter the code from your authenticator app.", false],
  linked: ["Your account is linked. Next time you can sign in with your provider; KVM Edge still asks for your code.", false],
  unknown: ["No KVM Edge account is linked to that sign-in. Sign in with your password, then link it under Remote access, or ask an owner for an invitation.", true],
  expired: ["That sign-in took too long or was already used. Try again.", true],
  browser: ["That sign-in was started in another browser. Try again here.", true],
  refused: ["The provider didn't sign you in.", true],
  taken: ["That provider sign-in is already linked to another account. Unlink it there first.", true],
  throttled: ["Too many attempts. Try again in a few minutes.", true],
  failed: ["Signing in with the provider didn't work. An owner can see why in the audit log.", true],
};

export function providerSection() {
  const state = store.oidc;
  if (!state) return '<section id="oidc"><h2>Sign-in provider</h2><p class="section-note">Loading…</p></section>';
  if (state.error) return `<section id="oidc"><h2>Sign-in provider</h2><div class="callout warn">${esc(state.error)}</div></section>`;
  const provider = state.provider;
  return `<section id="oidc">
    <h2>Sign-in provider ${provider ? '<span class="badge good">On</span>' : ""}</h2>
    <p class="section-note">${provider
      ? `People can sign in through <strong>${esc(provider.label)}</strong> (<code>${esc(provider.issuer)}</code>, client <code>${esc(provider.clientId)}</code>) instead of with their password, once they've linked it to their own account. KVM Edge still asks for their authenticator code, and their role is the one you chose here.`
      : "Let people sign in through an OpenID Connect provider such as Authentik, Keycloak, Google or Entra ID, in place of their password. Each person links it to their own account; anyone else the provider lets in is refused."}</p>
    <div class="section-actions">${button(provider ? "Change" : "Set up", "oidc-settings")}
      ${provider ? button("Remove", "oidc-remove", {}, "danger-text") : ""}</div>
  </section>`;
}

export function providerBody(state) {
  const provider = state.provider || {};
  return `<p class="wide">In the provider, make an OpenID Connect client for KVM Edge (the authorization code flow), and register
      ${state.redirectUris.length === 1 ? "this redirect URI" : "these redirect URIs"}:</p>
    <ul class="wide plain-list">${state.redirectUris.map(uri => `<li><code>${esc(uri)}</code></li>`).join("")}</ul>
    ${field({ scope: "oidc", name: "issuer", label: "Issuer URL", value: provider.issuer || "", wide: true,
      placeholder: "https://auth.example.com/application/o/kvm-edge", hint: "KVM Edge reads its settings from <code>/.well-known/openid-configuration</code> there." })}
    ${field({ scope: "oidc", name: "clientId", label: "Client ID", value: provider.clientId || "", wide: true })}
    ${field({ scope: "oidc", name: "clientSecret", label: "Client secret", type: "password", optional: true, wide: true,
      hint: provider.hasSecret ? "Leave empty to keep the saved one." : "Leave empty for a public client, which uses PKCE alone." })}
    ${field({ scope: "oidc", name: "label", label: "Shown as", value: provider.label || "", wide: true, placeholder: "Authentik", optional: true,
      hint: "On the sign-in page: Sign in with …" })}`;
}

export function inviteLinkBody(answer) {
  return `<div class="wide">
    <p>Send this link to the person it's for, through a channel you trust. It works once, for three days, and makes the account
      <strong>${esc(answer.username)}</strong>; they choose its password and set up its authenticator. It isn't shown again.</p>
    <p><code class="secret invite-link">${esc(answer.link)}</code></p>
    <p class="hint">The link uses the address you're on now. If they reach KVM Edge another way, keep the part from
      <code>#invite=</code> on.</p>
    ${button("Copy link", "copy-codes", { codes: answer.link })}
  </div>`;
}

function accessHostnameHint(ingress) {
  const point = `Point its DNS <code>A</code> record at ${outsideText(ingress)}`;
  if (!behindRouter(ingress)) return `${point}.`;
  return `${point}. Your router must forward TCP 80 and 443 to <code>${esc(ingress.ingressAddress)}</code>${ingress.upnp
    ? ", which KVM Edge asks it to do with UPnP" : ""}.`;
}

function allowFromHint(session) {
  const where = session.remote && session.clientAddress
    ? `You're connecting from <code>${esc(session.clientAddress)}</code>, so keep it in the list.`
    : "The SSH tunnel doesn't go through Caddy, so it always works.";
  return `IPv4 or IPv6 addresses or subnets, separated by commas. Leave empty to allow any address; sign-in is still required. ${where}`;
}

export function accessPage() {
  const session = store.session || { account: false };
  const { access } = store.saved.config;
  const addresses = (store.host?.interfaces || []).filter(item => !item.loopback)
    .flatMap(item => item.addresses.map(address => address.split("/")[0]));
  const dns = access.mode === "hostname" ? store.dns[access.hostname] : null;
  const url = session.accessUrl;
  return `${heading("Remote access", "Sign-in for KVM Edge, and whether it can be reached from other machines.")}
    <div class="panel config-form access-page">
      ${accountSection(session)}
      <section>
        <h2>Remote access</h2>
        <p class="section-note">The SSH tunnel is the safest way in, because it opens no port. Remote access serves KVM Edge through
          Caddy instead, so you can use it from a browser without SSH. KVM Edge itself keeps listening only on this host.</p>
        ${url ? `<div class="callout">${store.deploy?.applied?.revision === store.saved.revision ? "KVM Edge is reachable" : "After you apply it, KVM Edge will be reachable"} at
          <code>${esc(url)}</code>.${dns ? ` ${dnsBadge(access.hostname)}` : ""}${access.mode === "hostname" && access.cloudflareProxy
            ? ` Behind Cloudflare's proxy, with a Cloudflare origin certificate. ${renewOriginButton(access.hostname)}` : ""}</div>` : ""}
        <form id="access-form" novalidate data-form="access" data-type="${esc(access.mode)}">
          <fieldset class="plain"${session.account ? "" : " disabled"}>
            ${session.account ? "" : '<p class="callout">Create an account above first.</p>'}
            <div class="form-grid">
              ${cardChoice({ scope: "access", name: "mode", legend: "Reach KVM Edge", options: ACCESS_MODES, value: access.mode, extra: " access-modes" })}
              ${field({ scope: "access", name: "hostname", label: "Hostname", value: access.hostname, placeholder: "kvm.example.com",
                wide: true, only: "hostname", hint: accessHostnameHint(store.saved.config.network) })}
              ${field({ scope: "access", name: "address", label: "Address", value: access.address, list: "access-addresses",
                placeholder: "192.168.1.5", only: "address", hint: "One of this host's addresses, usually its LAN address." })}
              ${field({ scope: "access", name: "port", label: "Port", value: access.port, type: "number", only: "address",
                hint: "KVM Edge's host firewall allows it; allow it in any other firewall the host has." })}
              ${checkField({ scope: "access", name: "cloudflareProxy", label: "Behind Cloudflare's proxy",
                checked: access.cloudflareProxy, only: "hostname",
                hint: "KVM Edge gets a Cloudflare origin certificate for the hostname instead of one from Let's Encrypt, turns the proxy on for its DNS record, and checks the allow list below against each visitor's own address, which Cloudflare passes on." })}
              ${field({ scope: "access", name: "allowFrom", label: "Allow only from", value: access.allowFrom.join(", "),
                placeholder: "203.0.113.7, 198.51.100.0/24", optional: true, wide: true, only: "hostname address", maxlength: 800,
                hint: allowFromHint(session) })}
              ${field({ scope: "access", name: "idleMinutes", label: "Sign out when idle for", type: "number", value: access.idleMinutes ?? 720,
                min: 5, max: 720, only: "hostname address", after: '<span class="input-suffix">minutes</span>',
                hint: "For sessions signed in through remote access. The SSH tunnel keeps 12 hours." })}
              ${field({ scope: "access", name: "maxHours", label: "Sign in again after", type: "number", value: access.maxHours ?? 168,
                min: 1, max: 168, only: "hostname address", after: '<span class="input-suffix">hours</span>', hint: "However active the session is." })}
              ${checkField({ scope: "access", name: "viewOnly", label: "View only", checked: access.viewOnly, only: "hostname address",
                hint: "Remote access can look but not change anything, open consoles or shells. Make changes, and turn this off, through the SSH tunnel." })}
            </div>
            <div class="form-error" role="alert" hidden></div>
            <div class="section-actions"><button class="button primary" type="submit">Save remote access</button></div>
          </fieldset>
          ${datalist("access-addresses", addresses)}
        </form>
      </section>
    </div>`;
}

export function totpSetupBody(setup) {
  const grouped = setup.secret.match(/.{1,4}/g).join(" ");
  return `<div class="wide totp-setup">
      <div class="qr-frame">${setup.qr}</div>
      <div>
        <ol class="steps-plain">
          <li>Open your authenticator app and add an account.</li>
          <li>Scan this QR code. If you can't, enter this key instead: <code class="secret">${esc(grouped)}</code></li>
          <li>Enter the 6-digit code the app shows for KVM Edge.</li>
        </ol>
      </div>
    </div>
    ${field({ scope: "totp", name: "code", label: "Code from the app", placeholder: "123 456", autocomplete: "one-time-code", wide: true })}`;
}

export function recoveryCodesBody(codes) {
  return `<div class="wide">
    <p>If you lose your phone, each of these codes lets you sign in once. Save them somewhere safe now, such as your password manager:
      they won't be shown again.</p>
    <ul class="recovery-codes">${codes.map(code => `<li><code>${esc(code)}</code></li>`).join("")}</ul>
    ${button("Copy codes", "copy-codes", { codes: codes.join("\n") })}
  </div>`;
}

export function formatClock(value) {
  return new Date(value).toLocaleTimeString(undefined, { timeStyle: "short" });
}

export function formatTime(value) {
  if (!value) return "Before history was kept";
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const COMPONENTS = { system: "System", firewall: "Firewall", network: "Network", websites: "Websites" };

export function changeList(changes) {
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
      ${entry.by === "detected" ? '<span class="badge neutral">Found automatically</span>' : ""}
      ${entry.by === "restored" ? '<span class="badge neutral">Restored from an export</span>' : ""}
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
  const { steps, blockers, notes = [], warnings = [] } = deploy.plan;
  const upToDate = applied?.revision === revision;
  const warned = warnings.map(item => `<div class="callout warn">${esc(item)}</div>`).join("");
  if (!steps.length && upToDate) {
    return `<p class="all-good"><span aria-hidden="true">✓</span> The host matches revision ${revision}.</p>${warned}`;
  }
  const summary = upToDate
    ? `<div class="callout warn">The host no longer matches revision ${revision}: something was changed outside KVM Edge. Applying puts it back.</div>`
    : deploy.changes.length
      ? `<h3>Changes since ${applied ? `revision ${applied.revision}` : "the last apply (none yet)"}</h3>${changeList(deploy.changes)}`
      : "";
  return `${summary}
    ${steps.length ? `<h3>What happens on the host</h3>${stepList(steps)}`
      : `<p class="state-line">The host already matches. Applying records revision ${revision} as applied.</p>`}
    ${notes.map(note => `<div class="callout">${esc(note)}</div>`).join("")}${warned}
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
      <div class="panel-head"><div><h2>Revision history</h2><p>Every save is kept. Restoring saves an earlier configuration as a new revision.</p></div>
        <div class="heading-actions">${button("Export", "config-export", {}, "small")}${button("Import", "config-import", {}, "small")}</div></div>
      ${history()}
    </section>`;
}
