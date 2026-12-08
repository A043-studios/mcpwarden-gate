// Formatting and the rules for numbers that must never lie: no "Infinity", no "NaN", no percentage of nothing.
// Pure functions; tested in format.test.ts.

export const DASH = "–";

const intFmt = new Intl.NumberFormat("de-DE", { maximumFractionDigits: 0 });

export function formatInt(n: unknown): string {
  return typeof n === "number" && Number.isFinite(n) ? intFmt.format(n) : DASH;
}

/** Share in percent of a part of a whole: "–" when the whole is 0 (no calls, no quota). One decimal below 10 %. */
export function formatQuota(part: number, whole: number): string {
  if (!Number.isFinite(part) || !Number.isFinite(whole) || whole <= 0 || part < 0) return DASH;
  const p = (part / whole) * 100;
  const text = p > 0 && p < 10 ? p.toFixed(1).replace(".", ",") : String(Math.round(p));
  return `${text} %`;
}

export type Delta =
  | { kind: "none" } // nothing to compare: shown as "–" or not at all
  | { kind: "flat" }
  | { kind: "up" | "down"; percent: number };

/**
 * Change against the previous period. Only when both periods have data (`bothHaveData`) and the previous value is
 * not 0 (a division by 0 is "none", never "Infinity %"). Rounded to whole percent; a change that rounds to 0 is flat.
 */
export function compare(current: number, previous: number | null | undefined, bothHaveData: boolean): Delta {
  if (!bothHaveData || previous === null || previous === undefined) return { kind: "none" };
  if (!Number.isFinite(current) || !Number.isFinite(previous) || previous <= 0 || current < 0) return { kind: "none" };
  const pct = ((current - previous) / previous) * 100;
  if (!Number.isFinite(pct)) return { kind: "none" };
  const r = Math.round(pct);
  if (r === 0) return { kind: "flat" };
  return { kind: r > 0 ? "up" : "down", percent: Math.abs(r) };
}

export function formatDelta(d: Delta): string {
  if (d.kind === "none") return DASH;
  if (d.kind === "flat") return "±0 %";
  return `${d.kind === "up" ? "+" : "−"}${d.percent} %`;
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

export function validDate(ts: unknown): Date | null {
  if (typeof ts !== "number" || !Number.isFinite(ts)) return null;
  const d = new Date(ts * 1000);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** Local time "2026-11-30 14:05:09", "–" for a missing or invalid value. */
export function formatDateTime(ts: unknown): string {
  const d = validDate(ts);
  if (!d) return DASH;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** "YYYY-MM-DD" in local time (value of a date input). */
export function formatDateInput(ts: number): string {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Axis label of a bucket start. Buckets are UTC and whole multiples of the bucket size. */
export function formatBucketLabel(t: number, bucket: "hour" | "day" | "week"): string {
  const d = new Date(t * 1000);
  if (Number.isNaN(d.getTime())) return DASH;
  const date = `${pad(d.getUTCDate())}.${pad(d.getUTCMonth() + 1)}.`;
  return bucket === "hour" ? `${date} ${pad(d.getUTCHours())}:00` : date;
}

export function formatBucketTitle(t: number, bucket: "hour" | "day" | "week"): string {
  const d = new Date(t * 1000);
  if (Number.isNaN(d.getTime())) return DASH;
  const date = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  return bucket === "hour" ? `${date} ${pad(d.getUTCHours())}:00 UTC` : bucket === "week" ? `Woche ab ${date} UTC` : `${date} UTC`;
}

/** Time since the start of a session: "+250 ms", "+3,40 s" (the first interface's fmtRel). */
export function formatRel(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return DASH;
  const sign = ms < 0 ? "−" : "+";
  const a = Math.abs(ms);
  return a < 1000 ? `${sign}${a} ms` : `${sign}${(a / 1000).toFixed(a < 10000 ? 2 : 1).replace(".", ",")} s`;
}

export function shortSid(sid: string): string {
  return sid.length > 8 ? `${sid.slice(0, 8)}…` : sid;
}

/** Cuts a long name in the middle for tight places (the full text stays in a title and in the table). */
export function ellipsize(text: string, max: number): string {
  const chars = Array.from(text);
  if (chars.length <= max) return text;
  const keep = Math.max(1, max - 1);
  const head = Math.ceil(keep * 0.6);
  return `${chars.slice(0, head).join("")}…${chars.slice(chars.length - (keep - head)).join("")}`;
}
