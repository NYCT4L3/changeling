// Settings drawer (spec 5.1): scoring thresholds and weights in changeling/config/config.yaml.
// The next run uses them; stored runs are never re-scored. An empty field means
// "not tuned" (null in the file), i.e. the built-in default.

import { el } from "./dom.js";
import { getJSON, postJSON } from "./api.js";

export const NOTE = "Applies to the next run. Stored runs are never re-scored.";

export const GROUPS = [
  ["Verdict thresholds", ["min_applicable_checks", "flagged_min_score"]],
  ["Severity points", ["severity_critical", "severity_moderate", "severity_minor"]],
  ["Layer weights", ["tls_weight", "server_tls_weight", "tcp_weight", "http_weight", "certificate_weight", "dns_weight"]],
  ["Behavior", ["drift_event", "behavior_weight"]],
];

const LABELS = {
  min_applicable_checks: "Min applicable checks (fewer → UNCERTAIN)",
  flagged_min_score: "FLAGGED from score",
  severity_critical: "Critical check fails",
  severity_moderate: "Moderate check fails",
  severity_minor: "Minor check fails",
  tls_weight: "TLS (JA4 / ClientHello)",
  server_tls_weight: "Server TLS (JA4S)",
  tcp_weight: "TCP (JA4T / TTL)",
  http_weight: "HTTP (JA4H / Host / UA)",
  certificate_weight: "Certificate",
  dns_weight: "DNS",
  drift_event: "Points per drift event",
  behavior_weight: "Behavior weight (drift + session checks)",
};

// {name: input} -> {values: {name: number|null}, errors: [string]}
export function collectValues(inputs) {
  const values = {};
  const errors = [];
  for (const [name, input] of Object.entries(inputs)) {
    const raw = String(input.value ?? "").trim();
    if (raw === "") { values[name] = null; continue; }
    const num = Number(raw);
    if (!Number.isFinite(num) || num < 0) errors.push(`${name}: must be a non-negative number (or empty for the default)`);
    else values[name] = num;
  }
  return { values, errors };
}

export function renderSettings(root, view, { onSave, onClose }) {
  const byName = Object.fromEntries((view.fields || []).map((f) => [f.name, f]));
  const inputs = {};
  const status = el("p", { class: "muted", role: "status", "aria-live": "polite" });
  const showStatus = (text, bad = false) => {
    status.textContent = text;
    status.className = bad ? "error-text" : "muted";
  };

  const groups = GROUPS.map(([title, names]) => el("fieldset", {},
    el("h3", {}, title),
    names.filter((n) => byName[n]).map((name) => {
      const field = byName[name];
      const input = el("input", { type: "number", step: "any", min: "0", name, placeholder: `default [${field.default}]`,
                                  "aria-label": LABELS[name] || name });
      input.value = field.value === null || field.value === undefined ? "" : String(field.value);
      inputs[name] = input;
      return el("label", { class: "setting" }, el("span", {}, LABELS[name] || name), input);
    })));

  let saving = false;       // one save at a time: a second click must not race the first one's write
  async function save(values) {
    if (saving) return;
    saving = true;
    for (const b of form.querySelectorAll("button")) b.disabled = true;
    showStatus("Saving…");
    try {
      const fresh = await onSave(values);
      renderSettings(root, fresh || view, { onSave, onClose });
      root.querySelector("p").textContent = "Saved. " + NOTE;
    } catch (err) {
      saving = false;
      for (const b of form.querySelectorAll("button")) b.disabled = false;
      showStatus(err.message || String(err), true);
    }
  }

  const form = el("form", {}, groups,
    el("div", { class: "form-row" },
      el("button", { type: "submit", class: "primary" }, "Save"),
      el("button", { type: "button", on: { click: () => save(Object.fromEntries(Object.keys(inputs).map((n) => [n, null]))) } },
        "Reset to defaults")));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const { values, errors } = collectValues(inputs);
    if (errors.length) { showStatus(errors.join("; "), true); return; }
    save(values);
  });

  root.replaceChildren(
    el("div", { class: "drawer-head" },
      el("h2", { id: "settings-title" }, "Settings"),
      el("button", { type: "button", "aria-label": "Close settings", on: { click: () => onClose() } }, "×")),
    el("p", { class: "muted" }, NOTE + " Empty = built-in default."),
    form, status);
}

// ---- wiring (browser only) ----
let opener = null;

export function closeSettings() {
  const drawer = document.getElementById("settings");
  if (!drawer) return;
  drawer.hidden = true;
  drawer.setAttribute("hidden", "");
  if (opener && opener.focus) opener.focus();
}

export async function openSettings(ctx) {
  const drawer = document.getElementById("settings");
  opener = document.getElementById("btn-settings");
  let view;
  try {
    view = await getJSON("/api/config");
  } catch (err) {
    ctx.showError(err.message || String(err));
    return;
  }
  renderSettings(drawer, view, {
    onSave: (values) => postJSON("/api/config", JSON.stringify({ values })),
    onClose: closeSettings,
  });
  drawer.hidden = false;
  drawer.removeAttribute("hidden");
  const first = drawer.querySelector("input");
  if (first && first.focus) first.focus();
}
