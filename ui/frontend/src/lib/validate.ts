// Run-time checks of what the server sends. A shape the page does not read is an error page
// ("unlesbare Antwort"), never a half-drawn view. Port of validateModel in the first interface (logic.js).
import type { Health, Model, Stats } from "./types";

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const isStr = (v: unknown): v is string => typeof v === "string";
const isNumOrNull = (v: unknown) => v === null || isNum(v);

function allOf(list: unknown, check: (x: unknown) => string | null, what: string): string | null {
  if (!Array.isArray(list)) return `${what}: no list`;
  for (let i = 0; i < list.length; i += 1) {
    const why = check(list[i]);
    if (why) return `${what}[${i}]: ${why}`;
  }
  return null;
}

function checkSession(s: unknown): string | null {
  if (!isObj(s)) return "no object";
  if (!isStr(s.sid) || !isStr(s.state)) return "sid/state";
  for (const k of ["events", "calls", "blocked", "asked", "stamped", "granted"]) if (!isNum(s[k])) return k;
  if (!isNumOrNull(s.start_ts) || !isNumOrNull(s.end_ts) || !isNumOrNull(s.rule_of_two_seq)) return "times";
  if (s.profile !== undefined && !isStr(s.profile)) return "profile";
  if (s.labels_end !== null && s.labels_end !== undefined && !Array.isArray(s.labels_end)) return "labels_end";
  if (s.flow_trigger_seq !== undefined && !isNumOrNull(s.flow_trigger_seq)) return "flow_trigger_seq";
  if (s.strip !== undefined) {
    if (!isObj(s.strip) || !Array.isArray(s.strip.segments)) return "strip";
    for (const g of s.strip.segments) {
      if (!isObj(g) || !isNum(g.from_seq) || !isNum(g.to_seq) || !isStr(g.state)) return "strip segment";
    }
  }
  return null;
}

/** null when the model has the shape the page reads, else a short reason. Unknown extra fields are fine. */
export function validateModel(m: unknown): string | null {
  if (!isObj(m)) return "model: no object";
  if (m.model_version !== 1) return "model_version";
  const chain = m.chain;
  if (!isObj(chain) || typeof chain.ok !== "boolean" || !Array.isArray(chain.ordered)) return "chain";
  for (const f of chain.ordered) {
    if (!isObj(f) || !isStr(f.code) || !isStr(f.severity) || !isStr(f.text)) return "chain.ordered item";
  }
  const s = m.summary;
  if (!isObj(s)) return "summary";
  for (const k of ["sessions", "calls", "allowed", "blocked", "asked", "stamped", "granted"]) if (!isNum(s[k])) return `summary.${k}`;
  if (!isObj(s.truncated)) return "summary.truncated";
  const why = allOf(m.sessions, checkSession, "sessions");
  if (why) return why;
  for (const k of ["blocks", "egress", "approvals", "quarantine"]) if (!Array.isArray(m[k])) return k;
  return null;
}

const TOTAL_KEYS = ["sessions", "calls", "allowed", "blocked", "asked", "granted", "denied", "stamped", "unknown", "failed", "foreign_destinations"];

function checkTotals(t: unknown, what: string): string | null {
  if (!isObj(t)) return `${what}: no object`;
  for (const k of TOTAL_KEYS) if (!isNum(t[k]) || (t[k] as number) < 0) return `${what}.${k}`;
  return null;
}

/** null when an answer of /api/v1/stats has the shape the page reads (docs/SPEC-ui2.md part 3). */
export function validateStats(x: unknown): string | null {
  if (!isObj(x)) return "stats: no object";
  if (x.stats_version !== 1) return "stats_version";
  const r = x.range;
  if (!isObj(r) || !isNum(r.from) || !isNum(r.to) || !isNum(r.buckets) || !["hour", "day", "week"].includes(r.bucket as string)) return "range";
  let why = checkTotals(x.totals, "totals");
  if (why) return why;
  if (x.previous !== null && x.previous !== undefined) {
    why = checkTotals(x.previous, "previous");
    if (why) return why;
  }
  why = allOf(x.series, (p) => {
    if (!isObj(p) || !isNum(p.t)) return "t";
    for (const k of ["allowed", "blocked", "asked", "unknown", "failed"]) if (!isNum(p[k])) return k;
    return null;
  }, "series");
  if (why) return why;
  why = allOf(x.by_control, (c) => (!isObj(c) || !isStr(c.control) || !isNum(c.count) ? "control/count" : null), "by_control");
  if (why) return why;
  why = allOf(x.tools, (t) => (!isObj(t) || !isStr(t.tool) || !isNum(t.calls) || !isNum(t.blocked) || !isNum(t.asked) ? "tool" : null), "tools");
  if (why) return why;
  why = allOf(x.hosts, (h) => (!isObj(h) || !isStr(h.host) || !isNum(h.count) || (h.allowed !== null && typeof h.allowed !== "boolean") ? "host" : null), "hosts");
  if (why) return why;
  if (!Array.isArray(x.profiles) || !x.profiles.every(isStr)) return "profiles";
  if (!isObj(x.truncated)) return "truncated";
  return null;
}

export function validateHealth(h: unknown): h is Health {
  return isObj(h) && h.ok === true;
}

export function asModel(m: unknown): Model {
  return m as Model;
}
export function asStats(s: unknown): Stats {
  return s as Stats;
}
