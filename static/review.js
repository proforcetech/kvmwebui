// What a dangerous change would do, from POST /api/preview: shown in its dialog before it's confirmed.

import { esc } from "./api.js";

const GROUPS = [["delete", "Deleted", "bad"], ["change", "Changed", "warning"], ["keep", "Kept", "good"]];

export function impactHtml(answer) {
  if (answer.blockers?.length) {
    return `<div class="callout bad"><strong>This can't be done now.</strong>
      ${answer.blockers.map(blocker => `<p>${esc(blocker)}</p>`).join("")}</div>`;
  }
  const changes = answer.impact?.changes || [];
  const groups = GROUPS.map(([effect, label, tone]) => {
    const items = changes.filter(change => change.effect === effect);
    return items.length ? `<div class="impact-group"><span class="badge ${tone}">${label}</span>
      <ul>${items.map(change => `<li>${esc(change.text)}</li>`).join("")}</ul></div>` : "";
  }).join("");
  const warnings = (answer.impact?.warnings || []).map(warning => `<p>${esc(warning)}</p>`).join("");
  return `${groups}${warnings ? `<div class="callout warn">${warnings}</div>` : ""}
    <small class="hint">KVM Edge checks this again just before it acts, and stops if anything has changed.</small>`;
}

export const REVIEW_LOADING = '<div class="impact wide" data-impact><p class="muted">Checking what this changes…</p></div>';
