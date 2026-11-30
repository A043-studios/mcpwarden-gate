// The page logic that needs no DOM (ports of the node tests of the first interface: prototype names, validation of every
// answer, the banner state, paging by cursor, the inbox rules).
import { describe, expect, it } from "vitest";
import { chainState } from "./chain";
import { parseCredential } from "./credential";
import { cleanEvent, pageStep } from "./events";
import { FAILS, cleanInbox, failEndsRequest, failText, leftText, secondsLeft } from "./inbox";
import { own, stableSig } from "./own";
import type { Model } from "./types";
import { validateModel, validatePage, validatePolicy } from "./validate";
import { de } from "../i18n/de";

const PROTO = ["constructor", "toString", "__proto__", "hasOwnProperty", "valueOf", "isPrototypeOf"];

describe("own(): a log string never reaches the prototype chain", () => {
  it("answers undefined for prototype names and for non-strings", () => {
    for (const n of PROTO) {
      expect(own(de.texts.kinds, n)).toBeUndefined();
      expect(own(de.texts.outcomes, n)).toBeUndefined();
      expect(own(de.texts.groups, n)).toBeUndefined();
      expect(own(de.sessions.stateHint, n)).toBeUndefined();
      expect(own(de.texts.trunc, n)).toBeUndefined();
    }
    expect(own({ a: 1 }, "a")).toBe(1);
    expect(own({ a: 1 }, "toString")).toBeUndefined();
    expect(own({ a: 1 }, 5)).toBeUndefined();
    expect(typeof own(de.texts.kinds, "call_allowed")).toBe("string");
    expect(own(de.texts.outcomes, "blocked")).toBe("blockiert");
  });
  it("stableSig does not depend on the order of keys", () => {
    expect(stableSig({ a: 1, b: [1, { y: 1, x: 2 }] })).toBe(stableSig({ b: [1, { x: 2, y: 1 }], a: 1 }));
    expect(stableSig({ a: 1 })).not.toBe(stableSig({ a: 2 }));
    expect(stableSig(undefined)).toBe("undefined");
  });
});

const model = (): Record<string, unknown> => ({
  model_version: 1,
  chain: { ok: true, ordered: [{ code: "x", severity: "warning", text: "x" }] },
  summary: { sessions: 1, calls: 1, allowed: 1, blocked: 0, asked: 0, stamped: 0, granted: 0, truncated: {} },
  sessions: [{ sid: "0123456789abcdef", state: "ended", events: 3, calls: 1, blocked: 0, asked: 0, stamped: 0, granted: 0, start_ts: 1, end_ts: 2, rule_of_two_seq: null }],
  blocks: [{ control: "c", count: 1, tools: ["a.b"], reasons: [{ text: "t", count: 1 }] }],
  egress: [{ host: "h.example", count: 1 }],
  approvals: [{ control: "c", asked: 1, granted: 1, stamped: 0 }],
  quarantine: [{ sid: "0123456789abcdef" }],
  source: { log_name: "audit.jsonl", policy_name: null },
});
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

describe("validateModel: a real shape passes and every broken one does not", () => {
  it("accepts the shape", () => {
    expect(validateModel(model())).toBeNull();
    expect(validateModel({ ...model(), source: { log_name: "x", policy_name: "gateway.toml" } })).toBeNull();
  });
  it("an older model without the flow fields validates (undefined and null are fine)", () => {
    const m = model() as { sessions: Record<string, unknown>[] };
    expect(validateModel(m)).toBeNull();
    m.sessions[0]!.flow_trigger_seq = null; m.sessions[0]!.flow_trigger_control = null; m.sessions[0]!.flow_trigger_in_view = false;
    expect(validateModel(m)).toBeNull();
    m.sessions[0]!.flow_trigger_seq = 3; m.sessions[0]!.flow_trigger_control = "integrity"; m.sessions[0]!.flow_trigger_in_view = true;
    expect(validateModel(m)).toBeNull();
  });
  const muts: Record<string, (m: Record<string, any>) => void> = { // eslint-disable-line @typescript-eslint/no-explicit-any
    no_sessions: (m) => delete m.sessions, sessions_obj: (m) => (m.sessions = {}), session_null: (m) => (m.sessions[0] = null),
    session_events_str: (m) => (m.sessions[0].events = "3"), session_state_num: (m) => (m.sessions[0].state = 5),
    flow_seq_str: (m) => (m.sessions[0].flow_trigger_seq = "3"), flow_control_num: (m) => (m.sessions[0].flow_trigger_control = 4),
    flow_in_view_str: (m) => (m.sessions[0].flow_trigger_in_view = "yes"),
    no_chain: (m) => delete m.chain, chain_ok_str: (m) => (m.chain.ok = "yes"), chain_no_ok: (m) => delete m.chain.ok,
    ordered_obj: (m) => (m.chain.ordered = {}), ordered_item: (m) => (m.chain.ordered[0] = 5),
    no_summary: (m) => delete m.summary, summary_calls: (m) => (m.summary.calls = "x"), truncated_null: (m) => (m.summary.truncated = null),
    by_kind_arr: (m) => (m.summary.by_kind = []),
    blocks_str: (m) => (m.blocks = "x"), block_tools: (m) => (m.blocks[0].tools = "t"), block_reasons: (m) => (m.blocks[0].reasons = null),
    egress_obj: (m) => (m.egress = {}), egress_host: (m) => (m.egress[0].host = 5),
    approvals_null: (m) => (m.approvals = null), approval_item: (m) => (m.approvals[0].asked = "1"), quarantine_str: (m) => (m.quarantine = "q"),
    version: (m) => (m.model_version = 2), version_missing: (m) => delete m.model_version,
    source_str: (m) => (m.source = "x"), source_name: (m) => (m.source.log_name = 4), source_policy: (m) => (m.source.policy_name = 4),
  };
  for (const [k, f] of Object.entries(muts)) {
    it(`rejects ${k}`, () => {
      const m = clone(model());
      f(m);
      expect(validateModel(m)).not.toBeNull();
    });
  }
  it("rejects what is not an object", () => {
    for (const v of [[], null, "x", 4, undefined]) expect(validateModel(v)).not.toBeNull();
  });
});

describe("chainState: a model that lacks fields is never ok", () => {
  const m = () => model() as unknown as Model;
  it("says ok / warn / broken / unknown", () => {
    const ok = m(); ok.chain.ordered = [];
    expect(chainState(ok)).toBe("ok");
    expect(chainState(m())).toBe("warn"); // one warning
    const a = m(); delete (a.chain as { ok?: boolean }).ok;
    const b = m(); (b.chain as unknown as { ok: unknown }).ok = "true";
    const c = m(); (c as unknown as { chain?: unknown }).chain = undefined;
    for (const x of [a, b, c, null]) expect(chainState(x as Model | null)).toBe("unknown");
    const e = m(); e.chain.ok = false;
    const f = m(); f.chain.ordered = [{ code: "x", severity: "problem", text: "x" }];
    expect(chainState(e)).toBe("broken");
    expect(chainState(f)).toBe("broken");
    const g = m(); g.chain.ordered = [{ code: "unparsable_line", severity: "problem", text: "x" }];
    expect(chainState(g)).toBe("ok"); // an unreadable line is a note, not a broken chain
  });
});

describe("pages of /sessions/<sid>", () => {
  const page = { events: [{ seq: 1 }], next_cursor: 1, truncated: false };
  it("validates", () => {
    expect(validatePage(page)).toBeNull();
    for (const bad of [{ ...page, events: "x" }, { ...page, events: [4] }, { ...page, next_cursor: "3" }, { ...page, next_cursor: -1 }, { events: [], next_cursor: 0 }, null, []]) {
      expect(validatePage(bad)).not.toBeNull();
    }
  });
  it("pageStep: progress, end, and an error when a page that says more brings none", () => {
    expect(pageStep(0, { events: [1, 2], next_cursor: 2, truncated: true })).toEqual({ cursor: 2, more: true, error: false });
    expect(pageStep(2, { events: [], next_cursor: 4, truncated: false })).toEqual({ cursor: 4, more: false, error: false });
    expect(pageStep(5, { events: [], next_cursor: 5, truncated: true }).error).toBe(true); // no progress, says more
    expect(pageStep(5, { events: [], next_cursor: 5, truncated: false }).error).toBe(false); // the end
    for (const bad of [null, {}, { events: [], next_cursor: -1, truncated: false }, { events: "x", next_cursor: 1 }]) expect(pageStep(3, bad).error).toBe(true);
  });
  it("cleanEvent keeps only valid anchors and numbers; strings stay strings", () => {
    const e = cleanEvent({ seq: 2, anchor: "s-0123456789abcdef-2", ts: 1.5, rel_ms: "x", kind: "<b>x</b>", labels: ["U", 4], labels_before: null, tool: null });
    expect(e.seq).toBe(2);
    expect(e.anchor).toBe("s-0123456789abcdef-2");
    expect(e.rel_ms).toBeNull();
    expect(e.kind).toBe("<b>x</b>");
    expect(e.labels).toEqual(["U", "4"]);
    expect(e.labels_before).toBeNull();
    expect(e.tool).toBe("");
    expect(cleanEvent({ seq: -1, anchor: "javascript:alert(1)" })).toMatchObject({ seq: null, anchor: "" });
    expect(cleanEvent(5).kind).toBe("");
  });
});

describe("validatePolicy", () => {
  const good = () => ({
    known: true, egress_allow: ["a.example"], initial_labels: ["D"], controls: { approval: "ask" },
    limits: { max_calls: 1, max_calls_per_tool: 1, max_rejected: 1, approval_timeout: 300 },
    servers: [{ name: "s", trust: "internal", start: ["x"], env_names: [], env_passthrough: [], tools: [{ name: "t", effect: null, labels: null, recipient_args: [] }] }],
    profiles: [{ name: "p", allow: ["s.t"] }],
  });
  it("accepts a policy and the unknown answer", () => {
    expect(validatePolicy(good())).toBeNull();
    expect(validatePolicy({ known: false })).toBeNull();
  });
  it("rejects broken shapes", () => {
    const muts: ((p: Record<string, any>) => void)[] = [ // eslint-disable-line @typescript-eslint/no-explicit-any
      (p) => (p.servers = "x"), (p) => (p.servers[0] = 5), (p) => (p.servers[0].start = "x"), (p) => (p.servers[0].tools[0].recipient_args = null),
      (p) => (p.profiles = {}), (p) => (p.egress_allow = [1]), (p) => (p.limits.max_calls = "5"), (p) => (p.controls = null), (p) => delete p.known,
    ];
    for (const f of muts) { const p = clone(good()); f(p); expect(validatePolicy(p)).not.toBeNull(); }
    for (const v of ["x", null, []]) expect(validatePolicy(v)).not.toBeNull();
  });
});

describe("the fragment", () => {
  it("takes a token or a code, a token first", () => {
    const t = "t".repeat(20), c = "c".repeat(22);
    expect(parseCredential(`#t=${t}`)).toEqual({ kind: "t", value: t });
    expect(parseCredential(`#c=${c}`)).toEqual({ kind: "c", value: c });
    expect(parseCredential(`#c=${c}&t=${t}`)).toEqual({ kind: "t", value: t });
    for (const bad of ["", "#", "#t=short", "#/live", "#t=" + "x".repeat(200), "#t=a b".padEnd(30, "x")]) expect(parseCredential(bad)).toBeNull();
  });
});

describe("the inbox", () => {
  const id = "0123456789abcdef0123456789abcdef";
  const req = (over: Record<string, unknown> = {}) => ({
    id, tool: "mail.send", control: "rule_of_two", reason: "r", labels_before: ["D"], args_names: ["to"], remaining_s: 120,
    form: { message: "Send mail", facts: { destinations: [{ raw: "x", host: "evil.example", flags: ["idn"] }], foreign: ["evil.example"], obfuscated: [], dest_total: 1 } },
    preview: { to: "evil.example" }, preview_more: 0, ...over,
  });
  it("cleans an answer and keeps the time of the answer for the countdown", () => {
    const r = cleanInbox({ requests: [req()], invalid: 1 }, 1000);
    expect(r?.invalid).toBe(1);
    expect(r?.requests[0]).toMatchObject({ id, tool: "mail.send", remaining: 120, at: 1000, destTotal: 1, foreign: ["evil.example"] });
    expect(secondsLeft(r!.requests[0]!, 61000)).toBeCloseTo(60, 5);
    expect(secondsLeft(r!.requests[0]!, 1000 + 130000)).toBeLessThan(0);
  });
  it("rejects what the page does not read (no request that cannot be decided is shown half)", () => {
    for (const bad of [null, [], {}, { requests: "x" }, { requests: [req({ id: "nope" })] }, { requests: [req({ remaining_s: "5" })] }, { requests: Array.from({ length: 101 }, () => req()) }]) {
      expect(cleanInbox(bad, 0)).toBeNull();
    }
  });
  it("hostile strings stay strings and are cut", () => {
    const r = cleanInbox({ requests: [req({ tool: "<img src=x onerror=alert(1)>".repeat(40), preview: JSON.parse(`{"__proto__": "${"x".repeat(1000)}"}`) as unknown })], invalid: 0 }, 0);
    expect(r?.requests[0]?.tool.length).toBeLessThanOrEqual(300);
    expect(r?.requests[0]?.preview[0]?.[1].length).toBeLessThanOrEqual(500);
  });
  it("maps every status of a decision to a German text", () => {
    for (const s of [401, 403, 404, 409, 410, 429, 503, 0]) expect(FAILS[s]).toMatch(/\S/);
    expect(failText(410)).toMatch(/abgelaufen/);
    expect(failText(429)).toMatch(/Zu viele/);
    expect(failText(999)).toMatch(/999/);
    expect(failEndsRequest(410) && failEndsRequest(409) && failEndsRequest(404)).toBe(true);
    expect(failEndsRequest(429) || failEndsRequest(403)).toBe(false);
  });
  it("shows the time left, and says expired at 0", () => {
    expect(leftText(61)).toBe("noch 1:01 min");
    expect(leftText(0)).toBe("abgelaufen");
    expect(leftText(-3)).toBe("abgelaufen");
    expect(leftText(Number.NaN)).toBe("abgelaufen");
  });
});
