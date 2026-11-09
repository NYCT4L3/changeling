import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { makeScreenRenderer } = await import("../../crosslayer/gui/static/js/render_guard.js");

test("a slow screen never draws into the screen that replaced it", async () => {
  const host = document.createElement("div");
  const show = makeScreenRenderer(host);
  let release;
  const slow = show(async (node) => { await new Promise((r) => { release = r; }); node.append("AUDIT"); });
  await show(async (node) => { node.append("FLOWS"); });
  release();
  assert.equal(await slow, false);
  assert.equal(host.textContent, "FLOWS");
});
test("the current screen is swapped in when done", async () => {
  const host = document.createElement("div");
  host.append("old");
  assert.equal(await makeScreenRenderer(host)(async (node) => node.append("new")), true);
  assert.equal(host.textContent, "new");
});
