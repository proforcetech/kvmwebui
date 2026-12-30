// The Firewall page: which of this host's ports accept new connections.

import { esc, store } from "./api.js";
import { button, changeList, heading } from "./views.js";

const PROTOCOLS = { tcp: "TCP", udp: "UDP", both: "TCP and UDP" };
const VM_PROTOCOLS = { any: "All traffic", ...PROTOCOLS };
const DIRECTIONS = { out: "Outgoing, from the VM", in: "Incoming, from outside" };
const FILTERED = ["nat", "routed"];  // The networks whose traffic passes through KVM Edge's firewall.

export function hostFirewallOn(config = store.saved.config) {
  return Boolean(config.firewall?.hostInput);
}

export function portRange(ports) {
  const [first, last = first] = String(ports).split("-").map(Number);
  return [first, last];
}

function covers(rule, protocol, port) {
  const [first, last] = portRange(rule.ports);
  return (rule.protocol === protocol || rule.protocol === "both") && port >= first && port <= last;
}

export function sshPorts() {
  return store.firewall?.sshPorts?.length ? store.firewall.sshPorts : [22];
}

export function sshAllowed(config = store.saved.config) {
  return sshPorts().some(port => config.hostRules.some(rule => covers(rule, "tcp", port)));
}

// What the host firewall always lets in, as the agent's table does (kvmedge/firewall.py).
export function alwaysAllowed(config = store.saved.config) {
  const items = [
    ["replies", "Replies to connections this host makes, and anything on loopback"],
    ["icmp", "Ping and network error messages (ICMP), which IPv6 can't work without"],
    ["dhcp-client", "DHCP replies, if this host gets its own address that way"],
    ["vms", "DHCP and DNS from VMs on KVM Edge's and libvirt's own networks"],
  ];
  const { access } = config;
  if (config.routes.length || access.mode === "hostname") {
    items.push(["web", "Websites: TCP 80 and 443, and UDP 443 for HTTP/3, served by Caddy"]);
  }
  if (access.mode === "address") {
    items.push(["access", `Remote access to KVM Edge: port ${access.port}, from ${access.allowFrom.join(", ") || "anywhere"}`]);
  }
  return items;
}

// How the saved configuration treats new connections to a listening port.
function serviceStatus(config, protocol, port) {
  if (!hostFirewallOn(config)) return { tone: "neutral", text: "Reachable", allowed: true };
  const { access } = config;
  const web = config.routes.length || access.mode === "hostname";
  if (web && ((protocol === "tcp" && (port === 80 || port === 443)) || (protocol === "udp" && port === 443))) {
    return { tone: "good", text: "Allowed for websites", allowed: true };
  }
  if (access.mode === "address" && port === access.port) {
    return { tone: "good", text: "Allowed for remote access", allowed: true };
  }
  const rule = config.hostRules.find(item => covers(item, protocol, port));
  if (rule) {
    const from = rule.from.length ? `from ${rule.from.join(", ")}` : "from anywhere";
    return { tone: "good", text: `Allowed ${from}${rule.name ? ` (${rule.name})` : ""}`, allowed: true };
  }
  if ((protocol === "udp" && [53, 67, 547].includes(port)) || (protocol === "tcp" && port === 53)) {
    return { tone: "neutral", text: "Only from VMs", allowed: false };
  }
  return { tone: "warning", text: "Blocked", allowed: false };
}

// Services listening on addresses other machines can reach, one row per protocol and port.
function listening() {
  const seen = new Map();
  for (const item of store.host?.listening || []) {
    const address = item.address.replace(/^\[|\]$/g, "").replace(/%.*$/, "");
    if (address.startsWith("127.") || address === "::1") continue;
    const key = `${item.protocol}/${item.port}`;
    if (!seen.has(key)) seen.set(key, { protocol: item.protocol, port: item.port, addresses: [] });
    seen.get(key).addresses.push(address === "0.0.0.0" || address === "*" || address === "::" ? "all addresses" : address);
  }
  return [...seen.values()].sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
}

export function packets(key) {
  const counted = store.firewall?.counters?.[key];
  return counted ? counted.packets.toLocaleString() : "—";
}

function counter(key) {
  return `<span data-counter="${esc(key)}">${esc(packets(key))}</span>`;
}

function tabs(which) {
  const tab = (href, key, label) => `<a href="${href}"${which === key ? ' aria-selected="true"' : ""}>${label}</a>`;
  return `<nav class="console-tabs firewall-tabs" aria-label="Firewall">${tab("#firewall", "", "This host")}
    ${tab("#firewall/vms", "vms", "VM traffic")}${tab("#firewall/all", "all", "Everything")}</nav>`;
}

export function firewallPage(which = "") {
  return which === "vms" ? vmTrafficPage() : which === "all" ? overviewPage() : hostPage();
}

// Every rule in one place, saying whose it is: KVM Edge's own, then containers', then the other firewalls on this host.
function overviewPage() {
  const config = store.saved.config;
  const state = store.firewall;
  const inventory = state?.inventory;
  const on = hostFirewallOn(config);
  const row = (where, traffic, peers, key, edit, idle = "") => `<tr${idle ? ' class="idle"' : ""}>
      <td data-label="Where">${where}${idle ? `<p class="inline-warning">Not in effect. ${esc(idle)}</p>` : ""}</td>
      <td data-label="Traffic">${traffic}</td><td data-label="Addresses">${peers}</td>
      <td class="numeric" data-label="Packets">${key && !idle ? counter(key) : "—"}</td>
      <td class="row-actions">${edit ? `<a class="text-button" href="${edit}">Change</a>` : ""}</td></tr>`;
  const list = entries => entries.length ? entries.map(entry => `<code>${esc(entry)}</code>`).join(" ") : "Anywhere";
  const name = rule => rule.name ? ` <strong>${esc(rule.name)}</strong>` : "";
  const rows = [
    ...(on ? alwaysAllowed(config).filter(([key]) => key !== "replies").map(([key, text]) => row("Into this host, always allowed",
      esc(text), "Anywhere", key, "")) : []),
    ...config.hostRules.map(rule => row(`Into this host${name(rule)}`, esc(trafficText(rule.protocol, rule.ports)), list(rule.from),
      rule.id, "#firewall", on ? "" : "The host firewall is off.")),
    ...config.forwards.map(rule => row(`Port forward to ${esc(guestById(config, rule.guestId)?.name || "")}`,
      esc(`${rule.protocol.toUpperCase()} ${rule.externalPort} → ${rule.targetPort}`), list(rule.from), rule.id, "#forwards")),
    ...config.vmRules.map(rule => row(`${rule.direction === "in" ? "Into" : "Out of"} ${esc(guestById(config, rule.guestId)?.name || "")}${name(rule)}`,
      esc(trafficText(rule.protocol, rule.ports)), list(rule.addresses), rule.id, "#firewall/vms", idleReason(rule, config))),
    ...config.networkRules.map(rule => row(`${esc(networkById(config, rule.fromNetworkId)?.name || "")} → ${esc(networkById(config, rule.toNetworkId)?.name || "")}${name(rule)}`,
      esc(trafficText(rule.protocol, rule.ports)), "Between networks", rule.id, "#firewall/vms", idleReason(rule, config))),
  ].join("");
  const pending = state?.pending?.length ? `<section class="panel"><div class="panel-head"><div><h2>Saved, not applied yet</h2>
      <p>These firewall changes take effect when the latest revision is applied.</p></div>
      <div class="heading-actions"><a class="button small primary" href="#deploy">Review and apply</a></div></div>
    <div class="fw-pending">${changeList(state.pending)}</div></section>` : "";
  const ours = `<section class="panel"><div class="panel-head"><div><h2>KVM Edge's rules</h2>
      <p>Everything KVM Edge's own firewall tables do, as applied, with each rule's packets since it was loaded.
        ${on ? "New connections to this host that no rule allows are dropped." : "The host firewall is off: connections to this host aren't filtered by KVM Edge."}</p></div></div>
    <div class="table-wrap"><table class="fw-all fw-stack"><thead><tr><th scope="col">Where</th><th scope="col">Traffic</th>
      <th scope="col">Addresses</th><th scope="col" class="numeric">Packets</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No rules.</td></tr>'}</tbody></table></div></section>`;
  return `${heading("Firewall", "Every rule that filters this host's traffic, and whose it is.")}${tabs("all")}
    <div class="firewall-page">${pending}${ours}${containersPanel()}${dropsPanel(config, state)}${tablesPanel(inventory, state)}</div>
    <p class="page-foot muted">KVM Edge changes only its own tables. A packet any table drops stays dropped, so another
      firewall's rules can block what KVM Edge allows.</p>`;
}

const REACH = { everywhere: "from anywhere", public: "on a public address", lan: "on a LAN address", local: "only from this host",
  address: "on one address" };

function containersPanel() {
  const docker = store.docker;
  const backend = store.firewall?.inventory?.docker;
  if (!docker?.available && !backend?.present) return "";
  const rows = (docker?.containers || []).map(container => {
    const published = container.ports.filter(port => port.public);
    let text;
    if (container.hostNetwork) text = "Uses this host's network: the ports it listens on are this host's, and the host firewall applies.";
    else if (container.ownAddresses.length) {
      text = `Has its own address on ${container.ownAddresses.map(item => `${esc(item.network)} (${esc(item.driver)})`).join(", ")}:
        KVM Edge's firewall doesn't see that traffic.`;
    } else if (published.length) {
      text = published.map(port => `<span class="pill">${esc(port.protocol.toUpperCase())}</span> <code>${esc(port.public)}</code> →
        <code>${esc(port.private)}</code> ${esc(REACH[port.exposure] || port.exposure)}`).join("<br>");
    } else return "";
    return `<tr><td><a href="#containers/${esc(container.name)}"><strong>${esc(container.name)}</strong></a>
      <span class="muted">${esc(container.state)}</span></td><td>${text}</td></tr>`;
  }).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Containers</h2>
      <p>${esc(backend?.published || "Published container ports are forwarded by Docker's own rules, before this host's input firewall.")}</p></div></div>
    ${backend?.present ? `<p class="muted-pad">Docker's firewall: <strong>${esc(backend.backend)}</strong>${backend.iptables ? `, ${esc(backend.iptables)}` : ""}.
      ${backend.userChain ? "KVM Edge lets VM traffic through its DOCKER-USER chain." : ""}</p>
      ${backend.notes.map(note => `<div class="callout warn fw-note">${esc(note)}</div>`).join("")}` : ""}
    ${rows ? `<div class="table-wrap"><table class="fw-containers"><thead><tr><th scope="col">Container</th><th scope="col">Reachable</th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : '<p class="muted-pad">No container publishes a port or has an address of its own.</p>'}</section>`;
}

function dropsPanel(config, state) {
  if (!hostFirewallOn(config)) return "";
  const logging = config.firewall.logDrops;
  const drops = state?.inventory?.drops || [];
  const rows = drops.map(item => `<tr><td>${esc(item.at ? new Date(item.at).toLocaleString() : "")}</td>
    <td><code>${esc(item.src || "")}</code>${item.sourcePort ? `<span class="muted">:${esc(item.sourcePort)}</span>` : ""}</td>
    <td><span class="pill">${esc((item.protocol || "").toUpperCase())}</span> ${item.port ? `<code>${esc(item.port)}</code>` : ""}</td>
    <td>${esc(item.in || "")}</td></tr>`).join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Dropped connections</h2>
      <p>${logging ? "The host firewall logs up to 10 dropped connections a minute to the kernel log. The latest are below."
        : "Turn on logging to see which connections the host firewall drops, and from where."}</p></div>
      <div class="heading-actions">${button(logging ? "Stop logging" : "Log drops", "fw-log", { on: logging ? "false" : "true" }, "small")}</div></div>
    ${logging ? (rows ? `<div class="table-wrap"><table class="fw-drops"><thead><tr><th scope="col">When</th><th scope="col">From</th>
      <th scope="col">To port</th><th scope="col">Interface</th></tr></thead><tbody>${rows}</tbody></table></div>`
      : '<p class="muted-pad">None logged yet, or the latest revision isn\'t applied.</p>') : ""}</section>`;
}

function tablesPanel(inventory, state) {
  if (!inventory) return `<section class="panel"><div class="panel-head"><div><h2>Firewalls on this host</h2>
    <p>${state?.countersError ? esc(state.countersError) : "Reading…"}</p></div></div></section>`;
  if (!inventory.tablesRead) return `<section class="panel"><div class="panel-head"><div><h2>Firewalls on this host</h2>
    <p>nft couldn't list this host's tables.</p></div></div></section>`;
  const rows = inventory.tables.map(table => `<tr${table.managed ? "" : ' class="unmanaged"'}>
      <td><code>${esc(table.family)} ${esc(table.name)}</code></td>
      <td>${table.managed ? '<span class="badge good">KVM Edge</span>' : `${esc(table.ownerText)} <span class="muted">(a guess, from its names)</span>`}</td>
      <td>${table.hooks.map(hook => `${esc(hook.hook)}${hook.policy === "drop" ? ' <span class="badge warning">drops by default</span>' : ""}`).join(", ") || '<span class="muted">None</span>'}</td>
      <td class="numeric">${esc(table.rules)}</td></tr>`).join("");
  const blocking = inventory.tables.filter(table => !table.managed && table.drops.includes("input"));
  return `<section class="panel"><div class="panel-head"><div><h2>Firewalls on this host</h2>
      <p>Every nftables table, with who keeps it. Only KVM Edge's are changed here.</p></div></div>
    ${blocking.length ? `<div class="callout warn fw-note">${blocking.map(table => `<code>${esc(table.family)} ${esc(table.name)}</code>`).join(", ")}
      ${blocking.length === 1 ? "drops" : "drop"} incoming connections by default too, so a port KVM Edge allows can still be blocked there.</div>` : ""}
    <div class="table-wrap"><table class="fw-tables"><thead><tr><th scope="col">Table</th><th scope="col">Kept by</th>
      <th scope="col">Hooks</th><th scope="col" class="numeric">Rules</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

function hostPage() {
  const config = store.saved.config;
  const on = hostFirewallOn(config);
  const add = button('<span aria-hidden="true">+</span> Add rule', "fw-rule", {}, "primary");
  const applied = store.deploy?.applied?.revision === store.saved.revision;
  const loaded = store.firewall?.loaded;
  const countsNote = !store.firewall ? "" : loaded
    ? "Packet counts are since the rules were last loaded."
    : on ? "Packet counts appear once the firewall is applied." : "";
  const state = `<section class="panel firewall-state">
      <div class="panel-head"><div><h2>Host firewall <span class="badge ${on ? "good" : "neutral"}">${on ? "On" : "Off"}</span></h2>
        <p>${on ? "New connections to this host are dropped unless a rule below, or the list of what's always allowed, lets them in."
          : "Every port a service listens on can be reached from other machines, unless another firewall on the host stops it."}</p></div>
        <div class="heading-actions">${on ? button("Turn off", "fw-toggle", { on: "false" }, "small")
          : button("Turn on…", "fw-toggle", { on: "true" }, "primary small")}</div></div>
      ${on ? `<div class="firewall-always"><h3>Always allowed</h3><ul>${alwaysAllowed(config).map(([key, text]) => `<li>${esc(text)}${key === "replies" ? ""
          : ` <span class="muted counter-inline">${counter(key)} packets</span>`}</li>`).join("")}</ul>
        <p class="muted">Dropped so far: ${counter("dropped")} packets.${applied ? "" : " Apply the latest revision to put the firewall in place."}</p></div>` : ""}
    </section>`;
  const rows = config.hostRules.map(rule => `<tr>
      <td>${rule.name ? `<strong>${esc(rule.name)}</strong>` : '<span class="muted">Unnamed</span>'}</td>
      <td><span class="pill">${esc(PROTOCOLS[rule.protocol] || rule.protocol)}</span></td>
      <td><code>${esc(rule.ports)}</code></td>
      <td>${rule.from.length ? rule.from.map(entry => `<code>${esc(entry)}</code>`).join(" ") : "Anywhere"}</td>
      <td class="numeric">${counter(rule.id)}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="fw-rule" data-id="${esc(rule.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="fw-rule-remove" data-id="${esc(rule.id)}">Remove</button></td>
    </tr>`).join("");
  const rules = `<section class="panel"><div class="panel-head"><div><h2>Rules</h2>
      <p>Each rule lets new connections to a port, or a range of ports, in from anywhere or from the addresses listed.
        ${on ? "" : "They take effect when the host firewall is on."}</p></div></div>
    <div class="table-wrap"><table class="host-rules"><thead><tr><th scope="col">Rule</th><th scope="col">Protocol</th><th scope="col">Ports</th>
      <th scope="col">From</th><th scope="col" class="numeric">Packets</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${rows || `<tr><td colspan="6">No rules yet. ${sshAllowed(config) ? "" : `Start with SSH (TCP ${esc(sshPorts()[0])}), which KVM Edge and you reach this host through.`}</td></tr>`}</tbody>
    </table></div>${countsNote ? `<p class="panel-foot muted">${countsNote}</p>` : ""}</section>`;
  const services = listening();
  const serviceRows = services.map(item => {
    const status = serviceStatus(config, item.protocol, item.port);
    return `<tr><td><span class="pill">${esc(item.protocol.toUpperCase())}</span></td><td><code>${esc(item.port)}</code></td>
      <td>${esc([...new Set(item.addresses)].join(", "))}</td>
      <td><span class="badge ${status.tone}">${esc(status.text)}</span></td>
      <td class="row-actions">${status.allowed || status.text === "Only from VMs" ? ""
        : `<button class="text-button" type="button" data-action="fw-rule" data-protocol="${esc(item.protocol)}"
          data-port="${esc(item.port)}">Allow</button>`}</td></tr>`;
  }).join("");
  const servicesPanel = `<section class="panel"><div class="panel-head"><div><h2>Services listening on this host</h2>
      <p>What other machines could connect to, and what ${on ? "the firewall" : "the firewall would"} do with it, as saved.</p></div></div>
    <div class="table-wrap"><table class="listening"><thead><tr><th scope="col">Protocol</th><th scope="col">Port</th><th scope="col">Address</th>
      <th scope="col">Firewall</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${serviceRows || `<tr><td colspan="5">${store.host ? "Nothing listens on an outside address." : "Loading…"}</td></tr>`}</tbody>
    </table></div></section>`;
  return `${heading("Firewall", "Choose which of this host's ports accept new connections from other machines.", add)}
    ${tabs("")}<div class="firewall-page">${state}${rules}${servicesPanel}</div>
    <p class="page-foot muted">Firewall changes are saved as revisions. When you apply one, you confirm within a minute that you can still reach
      KVM Edge, or the host goes back to how it was. Port forwards and websites for VMs don't need rules here.</p>`;
}

export function ruleBody(rule, field, selectField) {
  return `${field({ scope: "fw", name: "name", label: "Name", value: rule.name, optional: true, wide: true, maxlength: 64,
      placeholder: "SSH" })}
    ${selectField({ scope: "fw", name: "protocol", label: "Protocol", value: rule.protocol,
      options: Object.entries(PROTOCOLS) })}
    ${field({ scope: "fw", name: "ports", label: "Port or range", value: rule.ports, placeholder: "22 or 60000-61000",
      maxlength: 11 })}
    ${field({ scope: "fw", name: "from", label: "Allow only from", value: rule.from.join(", "), optional: true, wide: true,
      maxlength: 1600, placeholder: "203.0.113.7, 198.51.100.0/24, 2001:db8::/48",
      hint: "IPv4 or IPv6 addresses or subnets, separated by commas. Leave empty to allow any address." })}`;
}

export function turnOnBody(config) {
  const ports = sshPorts();
  const clients = store.firewall?.sshClients || [];
  return `<div class="wide"><p>Once you apply it, new connections to this host are dropped unless a rule allows them. These are always allowed:</p>
      <ul class="linked">${alwaysAllowed(config).map(([, text]) => `<li>${esc(text)}</li>`).join("")}</ul>
      ${clients.length ? `<p class="dialog-note">SSH sessions are connected now from ${clients.map(item => `<code>${esc(item)}</code>`).join(", ")}.
        KVM Edge won't save a firewall that cuts them off.</p>` : ""}</div>
    ${sshAllowed(config) ? "" : `<label class="check-row wide"><input type="checkbox" name="addSsh" checked>
      <span>Add a rule allowing SSH (TCP ${esc(ports[0])}) from anywhere. You can narrow it to your addresses afterwards.</span></label>`}`;
}

// ---------- VM traffic

const networkById = (config, id) => config.networks.find(network => network.id === id);
const guestById = (config, id) => config.guests.find(guest => guest.id === id);

export function trafficText(protocol, ports) {
  return protocol === "any" ? "All traffic" : `${PROTOCOLS[protocol] || protocol} ${ports}`;
}

const isIp6 = entry => entry.includes(":");
const applies = (entries, six) => !entries.length || entries.some(entry => isIp6(entry) === six);

// The IP versions a VM traffic rule takes effect for, as kvmedge/firewall.py works them out.
export function ruleVersions(rule, config = store.saved.config) {
  const found = new Set();
  if ("guestId" in rule) {
    const guest = guestById(config, rule.guestId);
    const network = guest && networkById(config, guest.networkId);
    if (!network || !FILTERED.includes(network.type)) return found;
    const ipv6 = Boolean(network.subnet6);
    if (rule.direction === "in") {
      const closed = network.type === "routed" && network.inbound === "closed";
      if (closed && applies(rule.addresses, false)) found.add(4);
      if (ipv6 && guest.ip6 && (closed || network.type === "nat") && applies(rule.addresses, true)) found.add(6);
    } else if (config.firewall.restrictOutbound.includes(guest.id)) {
      if (applies(rule.addresses, false)) found.add(4);
      if (ipv6 && applies(rule.addresses, true)) found.add(6);
    }
    return found;
  }
  const pair = [rule.fromNetworkId, rule.toNetworkId].map(id => networkById(config, id));
  if (pair.every(network => network && FILTERED.includes(network.type))) {
    found.add(4);
    if (pair.every(network => network.subnet6)) found.add(6);
  }
  return found;
}

// Why a VM traffic rule does nothing in this configuration, or "" when it's in effect.
export function idleReason(rule, config = store.saved.config) {
  if (ruleVersions(rule, config).size) return "";
  if (!("guestId" in rule)) return "Only NAT and routed networks pass through KVM Edge's firewall.";
  const guest = guestById(config, rule.guestId);
  const network = guest && networkById(config, guest.networkId);
  if (!network || !FILTERED.includes(network.type)) return "Only VMs on NAT and routed networks pass through KVM Edge's firewall.";
  const only6 = rule.addresses.length && rule.addresses.every(isIp6);
  if (rule.direction === "out") {
    return config.firewall.restrictOutbound.includes(guest.id)
      ? `It lists only IPv6 addresses, and network ${network.name} has no IPv6 subnet.`
      : `${guest.name} can connect anywhere: its outgoing traffic isn't restricted.`;
  }
  if (network.type === "nat") {
    return network.subnet6 && guest.ip6
      ? "On a NAT network only IPv6 connections reach VMs directly. List IPv6 addresses, or use a port forward."
      : "VMs on a NAT network are reached through port forwards, or directly over IPv6 once the network has an IPv6 subnet and the VM an IPv6 address.";
  }
  if (network.inbound === "open") return `Network ${network.name} lets every incoming connection in.`;
  return only6 ? `It lists only IPv6 addresses, and ${guest.name} has no IPv6 address.` : "This rule doesn't match any traffic.";
}

export function restricted(guestId, config = store.saved.config) {
  return config.firewall.restrictOutbound.includes(guestId);
}

function incomingText(config, guest, network) {
  const count = config.vmRules.filter(rule => rule.guestId === guest.id && rule.direction === "in").length;
  if (network.type === "routed" && network.inbound === "open") return "Open to everyone";
  // On a NAT network, rules can only let IPv6 in, at the VM's own address.
  if (network.type === "nat" && !(network.subnet6 && guest.ip6)) return "Port forwards and websites";
  return count ? `Port forwards, websites, and ${count} rule${count > 1 ? "s" : ""}` : "Port forwards and websites";
}

function outgoingBadge(config, guest) {
  if (!restricted(guest.id, config)) return '<span class="badge neutral">Anywhere</span>';
  const count = config.vmRules.filter(rule => rule.guestId === guest.id && rule.direction === "out").length;
  return count ? `<span class="badge warning">Only ${count} rule${count > 1 ? "s" : ""}</span>`
    : '<span class="badge bad">Blocked</span>';
}

function vmTrafficPage() {
  const config = store.saved.config;
  const filtered = config.networks.filter(network => FILTERED.includes(network.type));
  const members = config.guests.filter(guest => filtered.some(network => network.id === guest.networkId));
  const add = members.length ? button('<span aria-hidden="true">+</span> Add rule', "fw-vm-rule", {}, "primary") : "";
  const intro = "Choose what VMs on NAT and routed networks can connect to, and what can connect to them.";
  const several = config.networks.length > 1;
  const others = config.guests.length - members.length;
  const elsewhere = others ? `<p class="page-foot muted">${others === 1 ? "One VM is" : `${others} VMs are`} on isolated or
    bridged networks, whose traffic doesn't pass through KVM Edge's firewall: isolated networks reach nothing outside,
    and bridged VMs are on the LAN like any other machine.</p>` : "";
  if (!members.length) {
    return `${heading("Firewall", intro)}${tabs("vms")}<section class="panel"><div class="empty">
      <span class="empty-icon" aria-hidden="true">▣</span><strong>No VMs on NAT or routed networks</strong>
      <p>Rules for VM traffic apply to VMs on NAT and routed networks, whose traffic passes through this host.</p></div></section>${elsewhere}`;
  }
  const vmRows = members.map(guest => {
    const network = networkById(config, guest.networkId);
    const limited = restricted(guest.id, config);
    return `<tr><td><strong>${esc(guest.name)}</strong> <span class="muted">${esc(guest.ip)}${guest.ip6 ? `, ${esc(guest.ip6)}` : ""}</span></td>
      ${several ? `<td data-label="Network">${esc(network.name)}</td>` : ""}
      <td data-label="Incoming">${esc(incomingText(config, guest, network))}</td>
      <td data-label="Outgoing">${outgoingBadge(config, guest)}</td>
      <td class="row-actions">
        <button class="text-button" type="button" data-action="fw-restrict" data-id="${esc(guest.id)}" data-on="${limited ? "false" : "true"}">${limited ? "Allow all outgoing" : "Restrict outgoing"}</button>
        <button class="text-button" type="button" data-action="fw-vm-rule" data-guest="${esc(guest.id)}">Add rule</button></td></tr>`;
  }).join("");
  const vms = `<section class="panel"><div class="panel-head"><div><h2>Virtual machines</h2>
      <p>Each VM can connect anywhere unless you restrict it; then it opens only the connections its outgoing rules allow.
        Replies, port forwards, websites, and DHCP and DNS from this host keep working either way.</p></div></div>
    <div class="table-wrap"><table class="fw-vms fw-stack"><thead><tr><th scope="col">VM</th>${several ? '<th scope="col">Network</th>' : ""}
      <th scope="col">Incoming</th><th scope="col">Outgoing</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${vmRows}</tbody></table></div></section>`;
  const ruleRows = config.vmRules.map(rule => {
    const guest = guestById(config, rule.guestId);
    const idle = idleReason(rule, config);
    const places = rule.addresses.length ? rule.addresses.map(entry => `<code>${esc(entry)}</code>`).join(" ") : "Anywhere";
    return `<tr${idle ? ' class="idle"' : ""}><td>${rule.name ? `<strong>${esc(rule.name)}</strong>` : '<span class="muted">Unnamed</span>'}
        ${idle ? `<p class="inline-warning">Not in effect. ${esc(idle)}</p>` : ""}</td>
      <td data-label="VM">${esc(guest?.name || "")}</td>
      <td data-label="Direction">${rule.direction === "in" ? "Incoming" : "Outgoing"}</td>
      <td data-label="Traffic">${esc(trafficText(rule.protocol, rule.ports))}</td>
      <td data-label="Addresses"><span class="muted">${rule.direction === "in" ? "from" : "to"}</span> ${places}</td>
      <td class="numeric" data-label="Packets">${idle ? "—" : counter(rule.id)}</td>
      <td class="row-actions"><button class="text-button" type="button" data-action="fw-vm-rule" data-id="${esc(rule.id)}">Edit</button>
        <button class="text-button remove" type="button" data-action="fw-vm-rule-remove" data-id="${esc(rule.id)}">Remove</button></td></tr>`;
  }).join("");
  const rules = `<section class="panel"><div class="panel-head"><div><h2>Rules for VMs</h2>
      <p>Outgoing rules say what a restricted VM may connect to. Incoming rules let outside machines connect to a VM on a
        routed network that's closed to incoming connections.</p></div></div>
    <div class="table-wrap"><table class="vm-rules fw-stack"><thead><tr><th scope="col">Rule</th><th scope="col">VM</th><th scope="col">Direction</th>
      <th scope="col">Traffic</th><th scope="col">Addresses</th><th scope="col" class="numeric">Packets</th>
      <th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>${ruleRows || '<tr><td colspan="7">No rules for VMs yet.</td></tr>'}</tbody></table></div></section>`;
  let between = "";
  if (filtered.length > 1 || config.networkRules.length) {
    const rows = config.networkRules.map(rule => {
      const idle = idleReason(rule, config);
      const name = id => esc(networkById(config, id)?.name || "");
      return `<tr${idle ? ' class="idle"' : ""}><td>${rule.name ? `<strong>${esc(rule.name)}</strong>` : '<span class="muted">Unnamed</span>'}
          ${idle ? `<p class="inline-warning">Not in effect. ${esc(idle)}</p>` : ""}</td>
        <td data-label="Networks">${name(rule.fromNetworkId)} <span aria-label="to">→</span> ${name(rule.toNetworkId)}</td>
        <td data-label="Traffic">${esc(trafficText(rule.protocol, rule.ports))}</td>
        <td class="numeric" data-label="Packets">${idle ? "—" : counter(rule.id)}</td>
        <td class="row-actions"><button class="text-button" type="button" data-action="fw-net-rule" data-id="${esc(rule.id)}">Edit</button>
          <button class="text-button remove" type="button" data-action="fw-net-rule-remove" data-id="${esc(rule.id)}">Remove</button></td></tr>`;
    }).join("");
    between = `<section class="panel"><div class="panel-head"><div><h2>Between networks</h2>
        <p>VMs on different networks can't connect to each other unless a rule here allows it, from one network to the other.
          Replies always get back.</p></div>
        <div class="heading-actions">${button("Add rule", "fw-net-rule", {}, "small")}</div></div>
      <div class="table-wrap"><table class="net-rules fw-stack"><thead><tr><th scope="col">Rule</th><th scope="col">Networks</th>
        <th scope="col">Traffic</th><th scope="col" class="numeric">Packets</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5">No rules: VMs on different networks can\'t connect to each other.</td></tr>'}</tbody></table></div></section>`;
  }
  const forwards = config.forwards.filter(rule => rule.from.length).length;
  const note = `<p class="page-foot muted">Port forwards reach their VM from anywhere unless you limit them${forwards
    ? `; ${forwards} ${forwards === 1 ? "is" : "are"} limited to listed addresses` : ""}. Limit one in its settings on the
    <a href="#forwards">Port forwarding</a> page. Changes here are saved as revisions; apply them on the Deployments page.</p>`;
  return `${heading("Firewall", intro, add)}${tabs("vms")}<div class="firewall-page">${vms}${rules}${between}</div>${note}${elsewhere}`;
}

export function vmRuleBody(rule, config, field, selectField) {
  const members = config.guests.filter(guest => FILTERED.includes(networkById(config, guest.networkId)?.type));
  return `${field({ scope: "fwvm", name: "name", label: "Name", value: rule.name, optional: true, wide: true, maxlength: 64,
      placeholder: "Package updates" })}
    ${selectField({ scope: "fwvm", name: "guestId", label: "VM", value: rule.guestId,
      options: members.map(guest => [guest.id, guest.name]) })}
    ${selectField({ scope: "fwvm", name: "direction", label: "Direction", value: rule.direction, options: Object.entries(DIRECTIONS) })}
    ${selectField({ scope: "fwvm", name: "protocol", label: "Traffic", value: rule.protocol, options: Object.entries(VM_PROTOCOLS) })}
    ${field({ scope: "fwvm", name: "ports", label: "Port or range", value: rule.ports, placeholder: "443 or 60000-61000",
      maxlength: 11, optional: true, hint: "Leave empty for all traffic." })}
    ${field({ scope: "fwvm", name: "addresses", label: "Addresses", value: rule.addresses.join(", "), optional: true, wide: true,
      maxlength: 800, placeholder: "203.0.113.7, 198.51.100.0/24",
      hint: "IPv4 or IPv6 addresses or subnets: where an outgoing connection may go, or where an incoming one may come from. Leave empty for anywhere." })}
    <p class="wide dialog-note">An outgoing rule restricts its VM: once it has one, the VM opens only the connections its outgoing
      rules allow. Incoming rules work for VMs on routed networks that are closed to incoming connections, and for VMs'
      IPv6 addresses on NAT networks.</p>`;
}

export function networkRuleBody(rule, config, field, selectField) {
  const options = config.networks.filter(network => FILTERED.includes(network.type)).map(network => [network.id, network.name]);
  return `${field({ scope: "fwnet", name: "name", label: "Name", value: rule.name, optional: true, wide: true, maxlength: 64,
      placeholder: "Web servers to database" })}
    ${selectField({ scope: "fwnet", name: "fromNetworkId", label: "From VMs on", value: rule.fromNetworkId, options })}
    ${selectField({ scope: "fwnet", name: "toNetworkId", label: "To VMs on", value: rule.toNetworkId, options })}
    ${selectField({ scope: "fwnet", name: "protocol", label: "Traffic", value: rule.protocol, options: Object.entries(VM_PROTOCOLS) })}
    ${field({ scope: "fwnet", name: "ports", label: "Port or range", value: rule.ports, placeholder: "5432", maxlength: 11,
      optional: true, hint: "Leave empty for all traffic." })}`;
}
