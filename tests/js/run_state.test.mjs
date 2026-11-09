import { test } from "node:test";
import assert from "node:assert/strict";
const { switchRun } = await import("../../crosslayer/gui/static/js/run_state.js");

test("failed reopen restores the previously viewed run", async () => {
  const state = { viewedRunId: "good" };
  const seen = [];
  const refresh = async () => { seen.push(state.viewedRunId); if (state.viewedRunId === "bad") throw new Error("unknown run"); };
  await assert.rejects(switchRun(state, "bad", refresh), /unknown run/);
  assert.equal(state.viewedRunId, "good");
  assert.deepEqual(seen, ["bad", "good"]);
});

test("successful switch keeps the new run", async () => {
  const state = { viewedRunId: null };
  await switchRun(state, "x", async () => {});
  assert.equal(state.viewedRunId, "x");
});
