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
