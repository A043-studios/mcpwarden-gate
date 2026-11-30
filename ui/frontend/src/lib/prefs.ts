// The only place that touches localStorage: interface settings (theme, sidebar). Never the token.
// Every access is wrapped: the storage can be blocked or throw (private window, blocked site data).
export type ThemePref = "light" | "dark" | "system";

const THEME_KEY = "mcpwarden-ui.theme";

export function readTheme(): ThemePref {
  try {
    const v = window.localStorage.getItem(THEME_KEY);
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    /* blocked */
  }
  return "system";
}

export function writeTheme(v: ThemePref): void {
  try {
    window.localStorage.setItem(THEME_KEY, v);
  } catch {
    /* blocked: the choice holds for this page only */
  }
}

export function systemPrefersDark(): boolean {
  try {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch {
    return false;
  }
}

export function applyTheme(pref: ThemePref): void {
  const dark = pref === "dark" || (pref === "system" && systemPrefersDark());
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
}
