// The Firewall page: which of this host's ports accept new connections.

import { esc, store } from "./api.js";
import { button, heading } from "./views.js";

const PROTOCOLS = { tcp: "TCP", udp: "UDP", both: "TCP and UDP" };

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

export function firewallPage() {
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
    <div class="firewall-page">${state}${rules}${servicesPanel}</div>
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
