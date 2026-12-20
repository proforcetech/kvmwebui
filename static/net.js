// Address math, input clean-up, and service presets.

export function ipToInt(text) {
  const parts = String(text).trim().split(".");
  if (parts.length !== 4 || !parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)) return null;
  return parts.reduce((total, part) => total * 256 + Number(part), 0);
}

export function intToIp(value) {
  return [24, 16, 8, 0].map(shift => Math.floor(value / 2 ** shift) % 256).join(".");
}

export function parseCidr(text) {
  const [base, bits, extra] = String(text).trim().split("/");
  const prefix = Number(bits);
  const start = ipToInt(base);
  if (extra !== undefined || start === null || !/^\d{1,2}$/.test(bits ?? "") || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const network = start - (start % size);
  return { network, prefix, size, broadcast: network + size - 1 };
}

export function firstHost(cidr) {
  const subnet = parseCidr(cidr);
  return subnet && subnet.size > 2 ? intToIp(subnet.network + 1) : "";
}

export function nextFreeIp(cidr, gateway, used) {
  const subnet = parseCidr(cidr);
  if (!subnet || subnet.size < 4) return "";
  const taken = new Set([gateway, ...used].map(ipToInt));
  const first = subnet.network + 1;
  const last = subnet.broadcast - 1;
  const preferred = subnet.size >= 64 ? subnet.network + 10 : first;
  for (const start of [preferred, first]) {
    for (let candidate = start; candidate <= last; candidate += 1) {
      if (!taken.has(candidate)) return intToIp(candidate);
    }
  }
  return "";
}

// Addresses a host behind NAT has: private LAN ranges, and an internet provider's
// shared (carrier-grade NAT) range. Matches NAT_RANGES in kvmedge/model.py.
const NAT_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].map(parseCidr);

export function isPrivate(ip) {
  const value = ipToInt(ip);
  return value !== null && NAT_RANGES.some(range => value >= range.network && value <= range.broadcast);
}

export function normalizeMac(text) {
  const hex = String(text).toLowerCase().replace(/[^0-9a-f]/g, "");
  return hex.length === 12 ? hex.match(/../g).join(":") : String(text).trim().toLowerCase();
}

export function randomMac() {
  const bytes = crypto.getRandomValues(new Uint8Array(3));
  return ["52", "54", "00", ...[...bytes].map(byte => byte.toString(16).padStart(2, "0"))].join(":");
}

export function toHostname(text) {
  return String(text).toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^-+/, "")
    .slice(0, 63)
    .replace(/-+$/, "");
}

export function normalizeDomain(text) {
  return String(text).trim().toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .replace(/[/?#:].*$/, "")
    .replace(/\.+$/, "");
}

// The other name a website can redirect from: example.com and www.example.com
// each redirect from the other. Matches www_alias in kvmedge/model.py.
export function wwwAlias(domain) {
  const alias = domain.startsWith("www.") ? domain.slice(4) : `www.${domain}`;
  return alias.includes(".") && /^[a-z0-9.-]+$/.test(alias) ? alias : null;
}

export function newId() {
  return [...crypto.getRandomValues(new Uint8Array(16))]
    .map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export const SERVICES = {
  web: { label: "Website", detail: "HTTPS on its own hostname, sharing ports 80/443", icon: "◎" },
  ssh: { label: "SSH", detail: "Remote shell access", icon: "›_", protocol: "tcp", guestPort: 22, externalPort: 2222 },
  rdp: { label: "Remote Desktop", detail: "Windows RDP", icon: "▣", protocol: "tcp", guestPort: 3389, externalPort: 3389 },
  minecraft: { label: "Minecraft", detail: "Java Edition server", icon: "◆", protocol: "tcp", guestPort: 25565, externalPort: 25565 },
  wireguard: { label: "WireGuard", detail: "VPN endpoint", icon: "◈", protocol: "udp", guestPort: 51820, externalPort: 51820 },
  custom: { label: "Other port", detail: "Any TCP or UDP service", icon: "⇄" },
};

export function serviceName(rule) {
  const match = Object.values(SERVICES)
    .find(service => service.protocol === rule.protocol && service.guestPort === rule.targetPort);
  return match ? match.label : "";
}

// Host ports that outside traffic can reach, so a forward would shadow them.
export function hostListening(host, ingress) {
  const reachable = new Set(["0.0.0.0", "*", "::", ingress]);
  return new Set((host?.listening || [])
    .filter(item => reachable.has(item.address))
    .map(item => `${item.protocol}:${item.port}`));
}

export function nextFreePort(preferred, protocols, config, listening, ignoreIds = []) {
  const used = port => (config.routes.length && (port === 80 || port === 443))
    || protocols.some(protocol => listening.has(`${protocol}:${port}`)
      || config.forwards.some(rule => !ignoreIds.includes(rule.id)
        && rule.protocol === protocol && rule.externalPort === port));
  for (let port = preferred; port <= 65535; port += 1) if (!used(port)) return port;
  return preferred;
}

// Whether two IPv4 subnets in CIDR notation share any address.
export function overlaps(a, b) {
  const first = parseCidr(a);
  const second = parseCidr(b);
  return Boolean(first && second && first.network <= second.broadcast && second.network <= first.broadcast);
}

// ---------- IPv6

// An IPv6 address as eight 16-bit numbers, or null.
export function parseIp6(text) {
  if (typeof text !== "string" || !/^[0-9a-fA-F:]{2,39}$/.test(text) || (text.match(/::/g) || []).length > 1) return null;
  const [head, tail] = text.includes("::") ? text.split("::") : [text, null];
  const part = side => (side ? side.split(":") : []);
  const left = part(head), right = part(tail);
  if ([...left, ...right].some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))) return null;
  const missing = 8 - left.length - right.length;
  if (tail === null ? missing !== 0 : missing < 1) return null;
  return [...left, ...Array(tail === null ? 0 : missing).fill("0"), ...right].map(group => parseInt(group, 16));
}

// The way Python and the RFC write it: lowercase, no leading zeros, the longest run of zeros as ::.
export function formatIp6(groups) {
  let best = [-1, 0];
  for (let start = 0; start < 8;) {
    let end = start;
    while (end < 8 && groups[end] === 0) end += 1;
    if (end - start > best[1] && end - start > 1) best = [start, end - start];
    start = end === start ? start + 1 : end;
  }
  const hex = list => list.map(group => group.toString(16)).join(":");
  if (best[0] < 0) return hex(groups);
  return `${hex(groups.slice(0, best[0]))}::${hex(groups.slice(best[0] + best[1]))}`;
}

// A /64's first four groups, or null.
export function prefix64(subnet6) {
  const [address, length] = String(subnet6 || "").split("/");
  const groups = parseIp6(address);
  return groups && length === "64" ? groups.slice(0, 4) : null;
}

export function inSubnet6(ip6, subnet6) {
  const prefix = prefix64(subnet6), groups = parseIp6(ip6);
  return Boolean(prefix && groups && prefix.every((group, index) => group === groups[index]));
}

// Moves an address to another /64, keeping its last 64 bits.
export function moveIp6(ip6, subnet6) {
  const prefix = prefix64(subnet6), groups = parseIp6(ip6);
  return prefix && groups ? formatIp6([...prefix, ...groups.slice(4)]) : "";
}

// A VM's suggested IPv6 address, written like its IPv4 one: 192.168.120.10 gets ::10, or ::120:10 if
// that's taken. Below ::8000, which DHCPv6 hands out to VMs without a reservation.
export function suggestIp6(subnet6, ip, taken = []) {
  const prefix = prefix64(subnet6);
  if (!prefix) return "";
  const used = new Set(taken.filter(Boolean));
  const octets = String(ip || "").split(".").map(item => parseInt(item, 16));
  const make = (...suffix) => formatIp6([...prefix, ...Array(4 - suffix.length).fill(0), ...suffix]);
  const options = [];
  if (octets.length === 4 && octets.every(Number.isFinite)) options.push(make(octets[3]), make(octets[2], octets[3]));
  for (let n = 0x10; n < 0x8000; n += 1) options.push(make(n));
  return options.find(candidate => candidate !== make(0) && candidate !== make(1) && !used.has(candidate)) || "";
}
