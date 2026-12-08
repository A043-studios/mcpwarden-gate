// Development fixtures (Vite dev server only, `?mock=...`). This directory must never reach the production bundle:
// main.tsx imports it behind `import.meta.env.DEV`, and scripts/finalize-build.mjs fails the build when the
// sentinel below is found in dist/. Data is modelled on the E2E run (docs/e2e): a real third-party filesystem
// server and the demo mail server behind the gateway, two sessions, the controls egress_allowlist,
// least_privilege, integrity, pinning, rule_of_two.
import type { Bucket, EgressRow, Model, SessionRow, Stats, StatsParams, StripSegment, Totals } from "@/lib/types";

export const MOCK_FIXTURE_SENTINEL = "MWG_MOCK_FIXTURE_SENTINEL_7f3a";

export type MockMode = "normal" | "hostile" | "empty" | "zero" | "nostats" | "error" | "badshape";

// ---- tiny deterministic generator (the same picture on every load)
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Outcome = "allowed" | "blocked" | "unknown" | "failed";
interface Ev {
  t: number;
  sid: string;
  profile: string;
  tool: string;
  outcome: Outcome;
  control: string;
  host: string;
  hostAllowed: boolean | null;
  approval: "" | "granted" | "denied" | "stamped";
}

const TOOLS = [
  "files.list_directory", "files.get_file_info", "files.read_file", "files.write_file", "files.move_file",
  "files.search_files", "mail.read_inbox", "mail.send_mail", "mail.search", "web.fetch",
];
const CONTROLS = ["egress_allowlist", "least_privilege", "integrity", "pinning", "rule_of_two", "schema"];
const HOSTS: [string, boolean][] = [["api.example.com", true], ["docs.example.com", true], ["evil.example", false], ["images.evil.example", false], ["cdn.unknown.test", false]];

export interface World {
  now: number;
  events: Ev[];
  sessions: SessionRow[];
}

export function buildWorld(now: number, hostile: boolean): World {
  const r = rng(hostile ? 7 : 42);
  const events: Ev[] = [];
  const sessions: SessionRow[] = [];
  const profiles = hostile ? ["<b>inbox</b>", "__proto__", "constructor"] : ["inbox_summary", "files_ops", "default"];
  const sidOf = (i: number) => (i * 2654435761 >>> 0).toString(16).padStart(8, "0") + ((i * 40503 + 12345) >>> 0).toString(16).padStart(8, "0");
  const N = 16;
  for (let i = 0; i < N; i += 1) {
    const sid = sidOf(i + 1).slice(0, 16);
    const start = now - (N - i) * 0.55 * 86400 - r() * 3600;
    const profile = profiles[i % profiles.length] ?? "default";
    const calls = 6 + Math.floor(r() * 90);
    let blocked = 0, asked = 0, granted = 0, stamped = 0;
    const strip: StripSegment[] = [];
    let seq = 0;
    let state = "none";
    for (let c = 0; c < calls; c += 1) {
      const t = start + (c / calls) * (600 + r() * 7200);
      const tool = TOOLS[Math.floor(r() * r() * TOOLS.length)] ?? "files.read_file";
      let outcome: Outcome = "allowed";
      let control = "";
      const x = r();
      if (x < 0.14) { outcome = "blocked"; control = CONTROLS[Math.floor(r() * CONTROLS.length)] ?? "schema"; }
      else if (x < 0.17) outcome = "unknown";
      else if (x < 0.19) outcome = "failed";
      let approval: Ev["approval"] = "";
      if (outcome !== "unknown" && r() < 0.09) {
        const y = r();
        approval = y < 0.6 ? "granted" : y < 0.8 ? "denied" : "stamped";
        asked += 1;
        if (approval === "granted") granted += 1;
        if (approval === "stamped") stamped += 1;
      }
      let host = "";
      let hostAllowed: boolean | null = null;
      if (tool === "mail.send_mail" || tool === "web.fetch") {
        const h = HOSTS[Math.floor(r() * HOSTS.length)];
        if (h) { host = h[0]; hostAllowed = h[1]; if (!h[1]) { outcome = "blocked"; control = "egress_allowlist"; } }
      }
      if (outcome === "blocked") blocked += 1;
      events.push({ t, sid, profile, tool, outcome, control, host, hostAllowed, approval });
      const next = c === 2 ? "D" : c === Math.floor(calls * 0.5) && r() < 0.6 ? "UD" : c === Math.floor(calls * 0.3) && r() < 0.5 ? "U" : state;
      if (next !== state || c === 0) { strip.push({ from_seq: seq, to_seq: seq, state: next, labels: next === "none" ? [] : next.split("") }); state = next; }
      else { const last = strip[strip.length - 1]; if (last) last.to_seq = seq; }
      seq += 1;
    }
    const triggered = state === "UD";
    sessions.push({
      sid, anchor: `s-${sid}`, file: hostile ? "<svg onload=alert(1)>.jsonl" : `session-${sid.slice(0, 8)}.jsonl`,
      state: i === N - 1 ? "open" : i === N - 4 ? "stale" : "ended", start_ts: start, end_ts: i >= N - 4 ? null : start + 3600,
      profile, events: calls * 2, calls, blocked, asked, stamped, granted, labels_end: state === "none" ? [] : state.split(""),
      rule_of_two_seq: triggered ? Math.floor(calls * 0.5) : null,
      flow_trigger_seq: triggered ? Math.floor(calls * 0.5) : null, flow_trigger_control: triggered ? "rule_of_two" : null,
      strip: { known: true, segments: strip, truncated: 0 },
    });
  }
  return { now, events, sessions };
}

const BLANK: Totals = { sessions: 0, calls: 0, allowed: 0, blocked: 0, asked: 0, granted: 0, denied: 0, stamped: 0, unknown: 0, failed: 0, foreign_destinations: 0 };

function totalsOf(evs: Ev[]): Totals {
  const t = { ...BLANK };
  const sids = new Set<string>();
  const hosts = new Set<string>();
  for (const e of evs) {
    sids.add(e.sid);
    t.calls += 1;
    t[e.outcome] += 1;
    if (e.approval) { t.asked += 1; t[e.approval === "granted" ? "granted" : e.approval === "denied" ? "denied" : "stamped"] += 1; }
    if (e.host && e.hostAllowed === false) hosts.add(e.host);
  }
  t.sessions = sids.size;
  t.foreign_destinations = hosts.size;
  return t;
}

const SECS: Record<Bucket, number> = { hour: 3600, day: 86400, week: 604800 };

export function buildStats(world: World, p: StatsParams, mode: MockMode): Stats {
  const inRange = (e: Ev, from: number, to: number) => e.t >= from && e.t < to && (!p.profile || e.profile === p.profile);
  const evs = world.events.filter((e) => inRange(e, p.from, p.to));
  const span = p.to - p.from;
  const prevEvs = world.events.filter((e) => inRange(e, p.from - span, p.from));
  const size = SECS[p.bucket];
  const first = Math.floor(p.from / size) * size;
  const series: Stats["series"] = [];
  for (let t = first; t < p.to; t += size) series.push({ t, allowed: 0, blocked: 0, asked: 0, unknown: 0, failed: 0 });
  for (const e of evs) {
    const row = series[Math.floor((e.t - first) / size)];
    if (!row) continue;
    row[e.outcome] += 1;
    if (e.approval) row.asked += 1;
  }
  const ctl = new Map<string, number>();
  const tools = new Map<string, { tool: string; calls: number; blocked: number; asked: number }>();
  const hosts = new Map<string, { host: string; count: number; allowed: boolean | null }>();
  for (const e of evs) {
    if (e.outcome === "blocked" && e.control) ctl.set(e.control, (ctl.get(e.control) ?? 0) + 1);
    const tl = tools.get(e.tool) ?? { tool: e.tool, calls: 0, blocked: 0, asked: 0 };
    tl.calls += 1;
    if (e.outcome === "blocked") tl.blocked += 1;
    if (e.approval) tl.asked += 1;
    tools.set(e.tool, tl);
    if (e.host) {
      const h = hosts.get(e.host) ?? { host: e.host, count: 0, allowed: e.hostAllowed };
      h.count += 1;
      hosts.set(e.host, h);
    }
  }
  const totals = totalsOf(evs);
  let previous: Totals | null = totalsOf(prevEvs);
  if (mode === "zero") previous = { ...BLANK };
  if (p.from - span < (world.events[0]?.t ?? 0) - 86400 * 2) previous = null; // no data before: the server says null
  return {
    stats_version: 1,
    range: { from: p.from, to: p.to, bucket: p.bucket, buckets: series.length },
    totals, previous, series,
    by_control: Array.from(ctl, ([control, count]) => ({ control, count })).sort((a, b) => b.count - a.count),
    tools: Array.from(tools.values()).sort((a, b) => b.calls - a.calls).slice(0, 20),
    hosts: Array.from(hosts.values()).sort((a, b) => b.count - a.count).slice(0, 20),
    profiles: Array.from(new Set(world.events.map((e) => e.profile))).sort(),
    by_client: [],
    truncated: {},
  };
}

export function buildModel(world: World, mode: MockMode): Model {
  const sessions = mode === "empty" ? [] : world.sessions;
  const sum = (k: "calls" | "blocked" | "asked" | "stamped" | "granted") => sessions.reduce((n, s) => n + s[k], 0);
  const hostile = mode === "hostile";
  const egress: EgressRow[] = HOSTS.map(([host, allowed], i) => ({ host, count: 5 + i, sent: i, allowed }));
  return {
    model_version: 1,
    origin: { kind: "directory", sha256: MOCK_FIXTURE_SENTINEL },
    chain: {
      ok: true,
      ordered: hostile
        ? [{ code: "unterminated", severity: "warning", text: "session <b>x</b> has no session_end", detail: "session x" }]
        : [{ code: "unterminated", severity: "warning", text: "session open", detail: "session open" }],
      policy_hashes: [], live_check: "full", reset_count: 0, loading: false, stale_model: false,
    },
    summary: {
      sessions: sessions.length, calls: sum("calls"), allowed: sum("calls") - sum("blocked"), blocked: sum("blocked"),
      asked: sum("asked"), stamped: sum("stamped"), granted: sum("granted"),
      first_ts: sessions[0]?.start_ts ?? null, last_ts: world.now, truncated: {},
    },
    sessions, blocks: [], egress: mode === "empty" ? [] : egress, approvals: [], quarantine: [],
  };
}

/** Hostile strings for the stats answer: markup, bidi, a prototype name, very long names. */
export function hostilize(s: Stats): Stats {
  const evil = [
    "<img src=x onerror=alert(1)>", "‮gnp.exe", "__proto__", "constructor", "toString",
    // eslint-disable-next-line no-script-url -- a hostile string on purpose
    "javascript:alert(1)", "</script><script>alert(1)</script>", "a".repeat(300), "名前\u0000​⁦x", "\" onmouseover=\"alert(1)",
  ];
  const pick = (i: number) => evil[i % evil.length] ?? "x";
  return {
    ...s,
    by_control: s.by_control.map((c, i) => ({ ...c, control: pick(i + 2) })),
    tools: s.tools.map((t, i) => ({ ...t, tool: pick(i) })),
    hosts: s.hosts.map((h, i) => ({ ...h, host: pick(i + 5) })),
    profiles: s.profiles.map((_, i) => pick(i + 6)),
  };
}
