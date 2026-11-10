import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { renderSettings, collectValues, NOTE, GROUPS } = await import("../../changeling/gui/static/js/settings.js");
const { ApiError } = await import("../../changeling/gui/static/js/api.js");

const NAMES = ["min_applicable_checks", "flagged_min_score", "severity_critical", "severity_moderate", "severity_minor",
  "drift_event", "behavior_weight", "tls_weight", "server_tls_weight", "tcp_weight", "http_weight",
  "certificate_weight", "dns_weight"];
const DEFAULTS = { min_applicable_checks: 2, flagged_min_score: 40, severity_critical: 40, severity_moderate: 20,
  severity_minor: 10, drift_event: 20, behavior_weight: 1 };
const VIEW = { fields: NAMES.map((name) => ({ name, section: name.includes("applicable") || name.startsWith("flagged") ? "thresholds" : "weights",
  value: name === "tcp_weight" ? 2 : null, default: DEFAULTS[name] ?? 1, effective: name === "tcp_weight" ? 2 : (DEFAULTS[name] ?? 1) })) };

const inputs = (root) => Object.fromEntries(root.querySelectorAll("input").map((i) => [i.getAttribute("name"), i]));
const tick = () => new Promise((r) => setTimeout(r, 0));

function mount(onSave = async () => VIEW) {
  const root = document.createElement("div");
  const saved = [];
  renderSettings(root, VIEW, { onSave: async (v) => { saved.push(v); return onSave(v); }, onClose: () => {} });
  return { root, saved };
}

test("renders all 13 fields grouped, defaults as placeholders", () => {
  const { root } = mount();
  const ins = inputs(root);
  assert.deepEqual(Object.keys(ins).sort(), [...NAMES].sort());
  assert.equal(ins.severity_critical.getAttribute("placeholder"), "default [40]");
  assert.equal(ins.tcp_weight.value, "2");
  assert.equal(ins.dns_weight.value, "");
  const headings = root.querySelectorAll("h3").map((h) => h.textContent);
  assert.deepEqual(headings, ["Verdict thresholds", "Severity points", "Layer weights", "Behavior"]);
  assert.deepEqual(GROUPS.map((g) => g[0]), headings);
});

test("empty input is null, numbers are numbers", () => {
  const { root } = mount();
  const ins = inputs(root);
  ins.dns_weight.value = "0.5";
  const { values, errors } = collectValues(ins);
  assert.equal(values.dns_weight, 0.5);
  assert.equal(values.tls_weight, null);
  assert.equal(values.tcp_weight, 2);
  assert.deepEqual(errors, []);
});

test("non-number blocks save with a message", async () => {
  const { root, saved } = mount();
  inputs(root).tcp_weight.value = "abc";
  root.querySelector("form").dispatch("submit");
  await tick();
  assert.equal(saved.length, 0);
  assert.match(root.textContent, /tcp_weight.*number/);
});

test("server error is shown in the drawer", async () => {
  const { root } = mount(async () => { throw new ApiError(400, "tcp_weight must be a non-negative number or null"); });
  root.querySelector("form").dispatch("submit");
  await tick(); await tick();
  assert.match(root.textContent, /tcp_weight must be a non-negative number/);
});

test("reset sets every field to null", async () => {
  const { root, saved } = mount();
  const reset = root.querySelectorAll("button").find((b) => b.textContent === "Reset to defaults");
  reset.click();
  await tick();
  assert.equal(saved.length, 1);
  assert.ok(Object.values(saved[0]).every((v) => v === null));
  assert.equal(Object.keys(saved[0]).length, 13);
});

test("drawer says past runs are not re-scored", () => {
  const { root } = mount();
  assert.match(root.textContent, /Applies to the next run\. Stored runs are never re-scored\./);
  assert.equal(NOTE, "Applies to the next run. Stored runs are never re-scored.");
});

test("Save is disabled while a save is in flight, and a second click sends nothing", async () => {
  const root = document.createElement("div");
  let release, calls = 0;
  const gate = new Promise((r) => { release = r; });
  renderSettings(root, VIEW, { onSave: async () => { calls++; await gate; return VIEW; }, onClose: () => {} });
  const form = root.querySelectorAll("form")[0];
  form.dispatch("submit");
  form.dispatch("submit");
  assert.equal(calls, 1);
  assert.ok(form.querySelectorAll("button").every((b) => b.disabled));
  release();
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(root.querySelectorAll("button").filter((b) => b.textContent === "Save").every((b) => !b.disabled));
});
