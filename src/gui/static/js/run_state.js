// Which run the screens show. A reopen that fails (unknown or unreadable run)
// must not leave the app pointing at the bad id: the previous run comes back.

export async function switchRun(state, runId, refresh) {
  const previous = state.viewedRunId;
  state.viewedRunId = runId;
  try {
    await refresh();
  } catch (err) {
    state.viewedRunId = previous;
    try { await refresh(); } catch { /* keep the original error */ }
    throw err;
  }
}
