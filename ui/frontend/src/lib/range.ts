// Time ranges of the header and the bucket choice of the chart. Pure; tested in range.test.ts.
import type { Bucket } from "./types";

export type RangePreset = "1h" | "24h" | "7d" | "30d" | "all";
export type RangeChoice = { kind: "preset"; preset: RangePreset } | { kind: "custom"; fromDay: string; toDay: string };

export const MAX_RANGE_S = 366 * 86400;
const SPAN: Record<Exclude<RangePreset, "all">, number> = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400 };

export interface Resolved {
  from: number;
  to: number;
  clamped: boolean; // the range was cut to the 366 days the server allows
  valid: boolean;
}

/** `to` rounded up to a whole minute: the server caches per parameters, a `to` that moves every second would miss. */
export function ceilMinute(nowS: number): number {
  return Math.ceil(nowS / 60) * 60;
}

/** Local midnight of "YYYY-MM-DD" in epoch seconds, NaN for text that is not a day. */
export function dayStart(day: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return NaN;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0);
  return Number.isNaN(d.getTime()) ? NaN : Math.floor(d.getTime() / 1000);
}

/** Range shown before the person chose one: the last 7 days, but "all" when the log's newest record is older than that
 *  (a copied or demo log would otherwise open on an empty overview). */
export function defaultPreset(lastTs: number | null | undefined, nowS: number): RangePreset {
  return typeof lastTs === "number" && Number.isFinite(lastTs) && nowS - lastTs > SPAN["7d"] ? "all" : "7d";
}

/** `firstTs`: first timestamp in the log, for "Alles". */
export function resolveRange(choice: RangeChoice, nowS: number, firstTs: number | null): Resolved {
  const now = ceilMinute(nowS);
  if (choice.kind === "preset") {
    if (choice.preset === "all") {
      const from = firstTs !== null && Number.isFinite(firstTs) ? Math.floor(firstTs / 60) * 60 : now - 30 * 86400;
      return clampRange(from, now);
    }
    return { from: now - SPAN[choice.preset], to: now, clamped: false, valid: true };
  }
  const from = dayStart(choice.fromDay);
  const toStart = dayStart(choice.toDay);
  if (!Number.isFinite(from) || !Number.isFinite(toStart) || toStart < from) return { from: now - 86400, to: now, clamped: false, valid: false };
  return clampRange(from, Math.min(toStart + 86400, now));
}

function clampRange(from: number, to: number): Resolved {
  if (to <= from) return { from: to - 60, to, clamped: false, valid: true };
  if (to - from > MAX_RANGE_S) return { from: to - MAX_RANGE_S, to, clamped: true, valid: true };
  return { from, to, clamped: false, valid: true };
}

/** The bucket that keeps the chart readable: hours up to 2 days, days up to 120 days, else weeks. */
export function defaultBucket(from: number, to: number): Bucket {
  const span = to - from;
  if (span <= 2 * 86400) return "hour";
  if (span <= 120 * 86400) return "day";
  return "week";
}

const SECONDS: Record<Bucket, number> = { hour: 3600, day: 86400, week: 7 * 86400 };

/** Number of buckets of a range (the server coarsens above 500; this is for the warning before the request). */
export function bucketCount(from: number, to: number, bucket: Bucket): number {
  return Math.max(1, Math.ceil((to - from) / SECONDS[bucket]));
}

/** Smallest bucket that stays within 500 buckets. */
export function fitBucket(from: number, to: number, wanted: Bucket): Bucket {
  const order: Bucket[] = ["hour", "day", "week"];
  for (let i = order.indexOf(wanted); i < order.length; i += 1) {
    const b = order[i];
    if (b && bucketCount(from, to, b) <= 500) return b;
  }
  return "week";
}
