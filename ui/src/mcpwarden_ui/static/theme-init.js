// Sets the colour theme before the first paint (an own file, because the CSP forbids inline script).
// The setting lives in localStorage only (key mcpwarden-ui.theme: "light", "dark" or "system"); never the token.
(function () {
  var pref = "system";
  try {
    var v = window.localStorage.getItem("mcpwarden-ui.theme");
    if (v === "light" || v === "dark" || v === "system") pref = v;
  } catch { /* storage blocked: system */ }
  var dark = pref === "dark" || (pref === "system" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
})();
