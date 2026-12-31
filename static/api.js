// Shared state and server communication.

export const store = {
  saved: null,      // { revision, config }
  users: null,      // /api/users, for owners: the accounts and invitations
  tokens: null,     // /api/tokens, for owners: API tokens, without their secrets
  oidc: null,       // /api/oidc, for owners: the sign-in provider, without its client secret
  host: null,       // facts from /api/host
  warnings: [],     // non-blocking hints for the saved configuration
  dns: {},          // domain -> DNS check result
  dnsExpected: null,
  publicDns: null,  // Cloudflare connection and the record changes it needs
  router: null,     // behind a router: the looked-up public address and the router's port forwards
  revisions: null,  // revision history, loaded on the Deployments page
  deploy: null,     // apply agent status, pending changes, and (on Deployments) the plan
  status: null,     // live status: whether VMs and services answer, and drift from the applied revision
  session: null,    // { account, signedIn, stage, remote, accessUrl, username, totp, recoveryLeft }
  vms: null,        // libvirt's VMs: { available, host: { cpus, memoryMiB }, vms }
  vmShutdowns: {},
  firewall: null,   // SSH ports and sessions, and each host firewall rule's packet counter
  vmDefinitions: {}, // uuid -> its libvirt XML, read when asked for on its Hardware tab
  startOrder: null,  // KVM Edge's start order at boot, from the agent
  guestInfo: {},    // uuid -> what its guest agent reports, with when it was read
  snapshots: {},    // uuid -> the VM's snapshots, read when its page opens
  storage: null,    // storage pools, their volumes, and downloads and uploads under way
  tasks: null,      // background work from the agent: {available, tasks: running first, then finished}
  audit: null,      // a page of the audit log: {events, next, agent, error, loading}
  auditFilters: {}, // the Audit page's filters: q, outcome, actor, since, until
  backups: null,    // backup settings (no secrets), schedules, jobs, and history, from the agent
  docker: null,     // Docker's containers, images, and image pulls, from the agent
  dockerStats: null, // container ID -> { cpu, memory, memoryLimit } of running containers
  backupList: null, // one destination's backups: { destination, backups } or { destination, error }
  capabilities: null, // what this host can do, from the agent: { available, items, features }
  system: null, // the host as a system: release, uptime, memory, temperatures, services; from /api/system
  topology: null, // every network on the host, what's published, and conflicts: from /api/topology
  hardware: null, // the host's disks, interfaces, PCI and USB devices, from the agent: { available, disks, nics, pci, usb, iommu }
  snapshotMerges: {}, // VM UUID -> { snapshot name: task id } for snapshots whose files are being merged
  metrics: null, // usage over time: { objects: [{ key, kind, name, latest, total }], sources, sampleSeconds }
  usageKey: "host", // whose usage the Usage tab shows: host, vm:UUID or container:NAME
  usageRange: "1h",
  usageSeries: null, // { key, range, step, start, total, metrics: { cpu: [...], ... } }, or { error, key, range }
  usageLoading: false,
  alerts: null,
  backupsError: null,
  ownCopies: null, // KVM Edge's own settings: { available, copies: [{ name, version, why, made, size }], lastExport }
  diskHealth: null, // the disks' SMART health, as the agent last read it: { available, checked, disks: [{ name, status, problems }] }
  health: null,     // how KVM Edge is: { version, agentVersion, maintenance, busy, checks }
  pendingDeadline: 0,
  applying: false,
};

// Whether this host offers a feature: { available: true, false or null, reason }. Only a feature
// known to be missing (false) is held back; unknown (null) is offered as it always was.
export function feature(id) {
  return store.capabilities?.features?.[id] || { available: null, reason: null };
}

export function lacks(id) {
  return feature(id).available === false;
}

export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

export class RequestError extends Error {
  constructor(message, status, errors = [], field = null, answer = {}) {
    super(message);
    this.status = status;
    this.errors = errors;
    this.field = field;
    this.answer = answer;
  }
}

export async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new RequestError("Can't reach KVM Edge. Check that it's still running.", 0);
  }
  if (!response.ok) {
    const answer = await response.json().catch(() => ({}));
    // The session ended (or this browser never signed in): app.js shows the sign-in page.
    if (response.status === 401 && answer.signIn) window.dispatchEvent(new Event("kvmedge:sign-in"));
    const error = new RequestError(answer.error || "The request failed.", response.status, answer.errors || [], answer.field, answer);
    error.method = options.method || "GET";  // A change's request ID is in the audit log; a read's isn't.
    throw error;
  }
  return response;
}

export async function getJSON(path) {
  return (await request(path)).json();
}

export async function sendJSON(path, method, body) {
  const response = await request(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return response.json();
}

export function guestById(id, config = store.saved.config) {
  return config.guests.find(guest => guest.id === id);
}
