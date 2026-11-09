import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { THEMES, applyTheme, currentTheme } = await import("../../crosslayer/gui/static/js/theme.js");

test("four themes, unknown falls back to dark", () => {
  assert.deepEqual(THEMES, ["light", "dark", "cyberpunk", "matrix"]);
  globalThis.localStorage = { setItem() { throw new Error("blocked"); } };
  assert.equal(applyTheme("neon"), "dark");
  assert.equal(document.documentElement.dataset.theme, "dark");
});
test("applyTheme saves when storage works and survives when it throws", () => {
  const store = {};
  globalThis.localStorage = { setItem(k, v) { store[k] = v; } };
  applyTheme("matrix"); assert.equal(store["fpd-theme"], "matrix"); assert.equal(currentTheme(), "matrix");
  applyTheme("light", { save: false }); assert.equal(store["fpd-theme"], "matrix");
});
