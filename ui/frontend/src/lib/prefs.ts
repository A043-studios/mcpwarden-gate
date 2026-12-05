// The only place that touches localStorage: interface settings (theme, sidebar, custom UI state). Never the token.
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
  return "dark";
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

// ── Custom clients (non-sensitive UI state: names, descriptions, config paths) ──

const CUSTOM_CLIENTS_KEY = "mcpwarden.custom_clients";

export interface StoredCustomClient {
  id: string;
  name: string;
  description: string;
  configPath: string;
}

export function readCustomClients(): StoredCustomClient[] {
  try {
    const raw = window.localStorage.getItem(CUSTOM_CLIENTS_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is StoredCustomClient =>
        x !== null && typeof x === "object" &&
        typeof (x as StoredCustomClient).id === "string" &&
        typeof (x as StoredCustomClient).name === "string"
    );
  } catch {
    return [];
  }
}

export function writeCustomClients(list: StoredCustomClient[]): void {
  try {
    window.localStorage.setItem(CUSTOM_CLIENTS_KEY, JSON.stringify(list));
  } catch {
    /* blocked */
  }
}
