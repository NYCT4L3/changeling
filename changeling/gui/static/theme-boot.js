// Classic (non-module) script in <head>: apply the theme before first paint.
// ?theme=<name> overrides for this page load only (screenshots), never saved.
(function () {
  var themes = ["light", "dark", "cyberpunk", "matrix"];
  var theme = null;
  try { theme = new URLSearchParams(location.search).get("theme"); } catch (e) { theme = null; }
  if (themes.indexOf(theme) < 0) {
    try { theme = localStorage.getItem("fpd-theme"); } catch (e) { theme = null; }
  }
  document.documentElement.setAttribute("data-theme", themes.indexOf(theme) >= 0 ? theme : "dark");
})();
