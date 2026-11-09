// Theme choice: remembered per browser (localStorage, which can throw in
// private windows or with blocked site data), Dark when unknown.

export const THEMES = ["light", "dark", "cyberpunk", "matrix"];
const KEY = "fpd-theme";

export function currentTheme() {
  const set = document.documentElement.dataset.theme;
  return THEMES.includes(set) ? set : "dark";
}

export function applyTheme(name, { save = true } = {}) {
  const theme = THEMES.includes(name) ? name : "dark";
  document.documentElement.dataset.theme = theme;
  if (save) {
    try { localStorage.setItem(KEY, theme); } catch { /* storage unavailable: still applied */ }
  }
  return theme;
}
