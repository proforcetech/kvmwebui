// Shared state and server communication.

export const store = {
  saved: null,      // { revision, config }
  host: null,       // facts from /api/host
  warnings: [],     // non-blocking hints for the saved configuration
  dns: {},          // domain -> DNS check result
  dnsExpected: null,
  revisions: null,  // revision history, loaded on the Deployments page
  deploy: null,     // apply agent status, pending changes, and (on Deployments) the plan
  pendingDeadline: 0,
  applying: false,
};

export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

export class RequestError extends Error {
  constructor(message, status, errors = []) {
    super(message);
    this.status = status;
    this.errors = errors;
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
    throw new RequestError(answer.error || "The request failed.", response.status, answer.errors || []);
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
