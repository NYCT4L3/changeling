// Screen swapping without races: each screen renders into a detached node,
// which replaces the host's content only if no newer render started
// meanwhile (a slow Audit fetch must never draw into Flows).

export function makeScreenRenderer(host) {
  let current = 0;
  return async function show(renderFn) {
    const token = ++current;
    const node = document.createElement("div");
    await renderFn(node);
    if (token !== current) return false;
    host.replaceChildren(node);
    return true;
  };
}
