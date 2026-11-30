// What the statistics could not say, as short texts: rows without a valid time and every cut the server counted
// (docs/stats-limits.md). A cut or an untimed row must never be invisible (review V2b). Texts only, from de.ts.
import { de } from "@/i18n/de";
import type { Stats } from "@/lib/types";

const N = de.statsNotes;
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : v === true ? 1 : 0);

export function statsNotes(stats: Stats | null): string[] {
  if (!stats) return [];
  const out: string[] = [];
  const u = stats.totals_untimed ?? {};
  const calls = num(u.calls);
  const events = calls + num(u.asked) + num(u.granted) + num(u.denied) + num(u.stamped);
  if (events > 0) {
    const r = stats.untimed_reasons;
    const reasons = r ? N.reasons(num(r.missing), num(r.invalid), num(r.implausible)) : "";
    out.push(calls > 0 ? N.untimed(calls, N.untimedCalls, reasons) : N.untimed(events, N.untimedEvents, reasons));
  }
  const trunc = stats.truncated ?? {};
  for (const key of Object.keys(trunc)) {
    const n = num(trunc[key]);
    if (n <= 0) continue;
    const text = Object.hasOwn(N.truncated, key) ? N.truncated[key] : undefined;
    out.push(text ? text(n) : N.unknownCut(key, n));
  }
  return out;
}
