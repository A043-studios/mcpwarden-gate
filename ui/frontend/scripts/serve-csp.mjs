// Tests the PRODUCTION build the way the real server will deliver it: static files from dist/ (only those in
// manifest.json), the strict CSP as an HTTP header (not a meta tag), the same security headers as
// mcpwarden_ui/server.py, and a small FAKE of /api/v1 (model, health, stats, stream) behind the bearer token.
// The fake lives here, not in the bundle: the production bundle contains no fixtures.
//   node scripts/serve-csp.mjs [--port 4830] [--mode normal|hostile|empty|nostats|error] [--dir dist]
// Open http://127.0.0.1:4830/#t=<token> (the token is printed). Not part of the shipped interface.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const PORT = Number(opt("port", "4830"));
const MODE = opt("mode", "normal");
const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", opt("dir", "dist"));
const TOKEN = "devtoken_0123456789abcdefABCDEF-_xyz";
const CODE = "onetimecode_0123456789abcdef";

export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const SECURITY = {
  "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY",
};

const manifest = JSON.parse(readFileSync(join(DIR, "manifest.json"), "utf8"));
const files = new Map(manifest.files.map((f) => [`/${f.path}`, f]));
files.set("/", files.get("/index.html"));

// ---------------------------------------------------------------- fake data
function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const hostile = MODE === "hostile";
const EVIL = ["<img src=x onerror=alert(1)>", "‮gnp.exe", "__proto__", "constructor", "toString", "</script><script>alert(1)</script>", "a".repeat(300), "名前​⁦x", '" onmouseover="alert(1)'];
const TOOLS = hostile ? EVIL : ["files.list_directory", "files.get_file_info", "files.read_file", "files.write_file", "files.move_file", "mail.read_inbox", "mail.send_mail"];
const CONTROLS = hostile ? EVIL.slice(2) : ["egress_allowlist", "least_privilege", "integrity", "pinning", "rule_of_two"];
const HOSTS = hostile ? EVIL : ["api.example.com", "docs.example.com", "evil.example", "images.evil.example"];
const PROFILES = hostile ? ["<b>x</b>", "__proto__"] : ["inbox_summary", "files_ops"];
const NOW = Math.floor(Date.now() / 1000);
const r = rng(5);
const events = [];
const sessions = [];
for (let i = 0; i < 14; i += 1) {
  const sid = (0x1000000000000000n + BigInt(i) * 0x0123456789abn).toString(16).padStart(16, "0").slice(-16);
  const start = NOW - (14 - i) * 0.6 * 86400;
  const n = 5 + Math.floor(r() * 60);
  let blocked = 0, granted = 0, asked = 0;
  const segs = [];
  let seq = 0, state = "none";
  for (let c = 0; c < n; c += 1) {
    const t = start + c * 40;
    const blockedNow = r() < 0.15;
    const ap = r() < 0.08;
    if (blockedNow) blocked += 1;
    if (ap) { asked += 1; granted += 1; }
    events.push({ t, sid, profile: PROFILES[i % PROFILES.length], tool: TOOLS[Math.floor(r() * TOOLS.length)], blocked: blockedNow, control: CONTROLS[Math.floor(r() * CONTROLS.length)], host: r() < 0.3 ? HOSTS[Math.floor(r() * HOSTS.length)] : "", approval: ap });
    const next = c === 2 ? "D" : c === Math.floor(n / 2) && r() < 0.6 ? "UD" : state;
    if (next !== state || c === 0) { segs.push({ from_seq: seq, to_seq: seq, state: next, labels: next === "none" ? [] : next.split("") }); state = next; } else segs[segs.length - 1].to_seq = seq;
    seq += 1;
  }
  sessions.push({
    sid, anchor: `s-${sid}`, file: hostile ? "<svg onload=alert(1)>.jsonl" : `session-${sid.slice(0, 8)}.jsonl`, state: i === 13 ? "open" : "ended", start_ts: start, end_ts: i === 13 ? null : start + 3600,
    profile: PROFILES[i % PROFILES.length], events: n * 2, calls: n, blocked, asked, stamped: 0, granted, labels_end: state === "none" ? [] : state.split(""),
    rule_of_two_seq: state === "UD" ? Math.floor(n / 2) : null, flow_trigger_seq: state === "UD" ? Math.floor(n / 2) : null, flow_trigger_control: state === "UD" ? "rule_of_two" : null,
    strip: { known: true, segments: segs, truncated: 0 },
  });
}
function model() {
  const s = MODE === "empty" ? [] : sessions;
  const sum = (k) => s.reduce((a, x) => a + x[k], 0);
  return {
    model_version: 1, origin: { kind: "directory" },
    chain: { ok: true, ordered: [], policy_hashes: [], live_check: "full", reset_count: 0, loading: false, stale_model: false },
    summary: { sessions: s.length, calls: sum("calls"), allowed: sum("calls") - sum("blocked"), blocked: sum("blocked"), asked: sum("asked"), stamped: 0, granted: sum("granted"), first_ts: s[0]?.start_ts ?? null, last_ts: NOW, truncated: {} },
    sessions: s, blocks: [], egress: [], approvals: [], quarantine: [],
  };
}
const blank = () => ({ sessions: 0, calls: 0, allowed: 0, blocked: 0, asked: 0, granted: 0, denied: 0, stamped: 0, unknown: 0, failed: 0, foreign_destinations: 0 });
function totals(evs) {
  const t = blank(); const sids = new Set(); const hosts = new Set();
  for (const e of evs) { sids.add(e.sid); t.calls += 1; if (e.blocked) t.blocked += 1; else t.allowed += 1; if (e.approval) { t.asked += 1; t.granted += 1; } if (e.host && /evil|^<|^_/.test(e.host)) hosts.add(e.host); }
  t.sessions = sids.size; t.foreign_destinations = hosts.size; return t;
}
const SECS = { hour: 3600, day: 86400, week: 604800 };
function stats(q) {
  const from = Number(q.get("from")), to = Number(q.get("to")), bucket = q.get("bucket"), profile = q.get("profile") ?? "";
  if (!Number.isFinite(from) || !Number.isFinite(to) || from > to || !(bucket in SECS)) return null;
  const pick = (a, b) => events.filter((e) => e.t >= a && e.t < b && (!profile || e.profile === profile));
  const evs = MODE === "empty" ? [] : pick(from, to);
  const prev = MODE === "empty" ? [] : pick(from - (to - from), from);
  const size = SECS[bucket]; const first = Math.floor(from / size) * size;
  const series = [];
  for (let t = first; t < to; t += size) series.push({ t, allowed: 0, blocked: 0, asked: 0, unknown: 0, failed: 0 });
  for (const e of evs) { const row = series[Math.floor((e.t - first) / size)]; if (row) { row[e.blocked ? "blocked" : "allowed"] += 1; if (e.approval) row.asked += 1; } }
  const by = (key) => { const m = new Map(); for (const e of evs) if (e.blocked) m.set(e[key], (m.get(e[key]) ?? 0) + 1); return m; };
  const tools = new Map();
  for (const e of evs) { const x = tools.get(e.tool) ?? { tool: e.tool, calls: 0, blocked: 0, asked: 0 }; x.calls += 1; if (e.blocked) x.blocked += 1; if (e.approval) x.asked += 1; tools.set(e.tool, x); }
  const hosts = new Map();
  for (const e of evs) if (e.host) { const x = hosts.get(e.host) ?? { host: e.host, count: 0, allowed: !(/evil|^<|^_/.test(e.host)) }; x.count += 1; hosts.set(e.host, x); }
  return {
    stats_version: 1, range: { from, to, bucket, buckets: series.length }, totals: totals(evs), previous: prev.length ? totals(prev) : null, series,
    by_control: [...by("control")].map(([control, count]) => ({ control, count })).sort((a, b) => b.count - a.count),
    tools: [...tools.values()].sort((a, b) => b.calls - a.calls).slice(0, 20), hosts: [...hosts.values()].sort((a, b) => b.count - a.count).slice(0, 20),
    profiles: PROFILES, truncated: {},
  };
}

// ---------------------------------------------------------------- server
function send(res, status, body, type, extra = {}) {
  res.writeHead(status, { "Content-Type": type, ...SECURITY, ...(type.startsWith("text/html") ? { "Content-Security-Policy": CSP } : {}), ...extra });
  res.end(body);
}
const json = (res, status, obj) => send(res, status, JSON.stringify(obj), "application/json");

createServer((req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") return json(res, 405, { error: "method" });
  const url = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);
  const path = url.pathname;
  if (path === "/api/v1/handoff") return req.headers["x-handoff"] === CODE ? json(res, 200, { token: TOKEN }) : json(res, 401, { error: "unauthorized" });
  if (path.startsWith("/api/v1/")) {
    if (req.headers.authorization !== `Bearer ${TOKEN}`) return json(res, 401, { error: "unauthorized" });
    if (MODE === "error" && path !== "/api/v1/health") return json(res, 500, { error: "internal" });
    if (path === "/api/v1/health") return json(res, 200, { ok: true, model_version: 1, version: "fake", read_errors: 0 });
    if (path === "/api/v1/model") return json(res, 200, model());
    if (path === "/api/v1/stats") {
      if (MODE === "nostats") return json(res, 404, { error: "not_found" });
      const s = stats(url.searchParams);
      return s ? json(res, 200, s) : json(res, 400, { error: "bad_request" });
    }
    if (path === "/api/v1/stream") {
      res.writeHead(200, { "Content-Type": "text/event-stream", ...SECURITY });
      res.write(`event: update\ndata: ${JSON.stringify({ changed: true, chain_ok: true, last_seq: {} })}\n\n`);
      const hb = setInterval(() => res.write("event: heartbeat\ndata: {}\n\n"), 15000);
      req.on("close", () => clearInterval(hb));
      return undefined;
    }
    return json(res, 404, { error: "not_found" });
  }
  const f = files.get(path);
  if (!f) return json(res, 404, { error: "not_found" });
  return send(res, 200, req.method === "HEAD" ? "" : readFileSync(join(DIR, f.path)), f.content_type);
}).listen(PORT, "127.0.0.1", () => {
  console.log(`serving ${DIR} with the strict CSP header on http://127.0.0.1:${PORT}/ (mode ${MODE})`);
  console.log(`token URL:   http://127.0.0.1:${PORT}/#t=${TOKEN}`);
  console.log(`handoff URL: http://127.0.0.1:${PORT}/#c=${CODE}`);
});
