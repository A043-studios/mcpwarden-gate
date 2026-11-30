// WCAG AA for the colour tokens of src/index.css, light and dark. Text pairs need 4.5, graphics (series colours,
// focus ring, input border) 3. The test reads the two token blocks of the stylesheet itself.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("../index.css", import.meta.url), "utf8");

function tokens(selector: RegExp): Record<string, string> {
  const m = selector.exec(css);
  if (!m?.[1]) throw new Error("token block not found");
  const out: Record<string, string> = {};
  for (const x of m[1].matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[x[1] ?? ""] = x[2] ?? "";
  return out;
}
const light = tokens(/:root\s*\{([^}]*)\}/);
const dark = tokens(/\[data-theme="dark"\]\s*\{([^}]*)\}/);

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * (c[0] ?? 0) + 0.7152 * (c[1] ?? 0) + 0.0722 * (c[2] ?? 0);
}
function ratio(a: string, b: string): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

const TEXT: [string, string][] = [
  ["foreground", "background"], ["foreground", "card"], ["muted-foreground", "background"], ["muted-foreground", "card"],
  ["muted-foreground", "muted"], ["accent-foreground", "accent"], ["primary-foreground", "primary"],
  ["ok", "ok-bg"], ["warn", "warn-bg"], ["bad", "bad-bg"], ["ok", "background"], ["warn", "background"], ["bad", "background"],
  ["ok", "card"], ["warn", "card"], ["bad", "card"],
];
const GRAPHIC: [string, string][] = [
  ["series-allowed", "card"], ["series-blocked", "card"], ["series-asked", "card"], ["series-other", "card"],
  ["input", "background"], ["ring", "background"], ["chart-2", "card"], ["chart-3", "card"], ["chart-4", "card"], ["chart-5", "card"],
];

describe.each([["light", light], ["dark", dark]] as const)("%s theme", (_name, t) => {
  it.each(TEXT)("text %s on %s is at least 4.5:1", (fg, bg) => {
    expect(t[fg], fg).toBeDefined();
    expect(t[bg], bg).toBeDefined();
    expect(ratio(t[fg] ?? "", t[bg] ?? "")).toBeGreaterThanOrEqual(4.5);
  });
  it.each(GRAPHIC)("graphic %s on %s is at least 3:1", (fg, bg) => {
    expect(ratio(t[fg] ?? "", t[bg] ?? "")).toBeGreaterThanOrEqual(3);
  });
});
