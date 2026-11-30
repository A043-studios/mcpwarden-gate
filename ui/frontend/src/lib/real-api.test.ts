// Answers of a REAL server against the validators of the page (a bridge from the Python tests, ui/tests/test_ui_review.py):
// the Python test starts `mcpwarden-ui` over a log written by a real gateway, saves the answers of /model, /sessions/<sid>,
// /policy and /stats in a file and runs this test with MWG_REAL_API=<file>. Without the variable the tests are skipped.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { chainState } from "./chain";
import { cleanEvent } from "./events";
import type { Model } from "./types";
import { validateModel, validatePage, validatePolicy, validateStats } from "./validate";

const file = process.env.MWG_REAL_API;
const real = file ? (JSON.parse(readFileSync(file, "utf8")) as Record<string, any>) : null; // eslint-disable-line @typescript-eslint/no-explicit-any
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

describe.skipIf(!real)("the answers of a real server", () => {
  it("the model, a page of events, the policy and the statistics pass the validators", () => {
    expect(validateModel(real!.model)).toBeNull();
    expect(validatePage(real!.page)).toBeNull();
    expect(validatePolicy(real!.policy)).toBeNull();
    expect(validatePolicy(real!.nopolicy)).toBeNull();
    expect(validateStats(real!.stats)).toBeNull();
  });
  it("the model names its source (file names only)", () => {
    expect(real!.model.source.log_name).toBe(real!.expect.log_name);
    expect(real!.model.source.policy_name).toBe(real!.expect.policy_name);
    expect(real!.nopolicy_model.source.policy_name).toBeNull();
    expect(JSON.stringify(real!.model.source)).not.toContain("/");
  });
  it("every broken shape of the model is rejected", () => {
    const muts: Record<string, (m: any) => void> = { // eslint-disable-line @typescript-eslint/no-explicit-any
      no_sessions: (m) => delete m.sessions, sessions_obj: (m) => (m.sessions = {}), session_null: (m) => (m.sessions[0] = null),
      session_events_str: (m) => (m.sessions[0].events = "3"), session_state_num: (m) => (m.sessions[0].state = 5),
      no_chain: (m) => delete m.chain, chain_ok_str: (m) => (m.chain.ok = "yes"), chain_no_ok: (m) => delete m.chain.ok,
      ordered_obj: (m) => (m.chain.ordered = {}), ordered_item: (m) => (m.chain.ordered[0] = 5),
      no_summary: (m) => delete m.summary, summary_calls: (m) => (m.summary.calls = "x"), truncated_null: (m) => (m.summary.truncated = null),
      blocks_str: (m) => (m.blocks = "x"), block_tools: (m) => (m.blocks[0].tools = "t"), block_reasons: (m) => (m.blocks[0].reasons = null),
      egress_obj: (m) => (m.egress = {}), egress_host: (m) => (m.egress[0].host = 5),
      approvals_null: (m) => (m.approvals = null), quarantine_str: (m) => (m.quarantine = "q"),
      version: (m) => (m.model_version = 2), version_missing: (m) => delete m.model_version, source_name: (m) => (m.source.log_name = 5),
    };
    for (const [k, f] of Object.entries(muts)) {
      const m = clone(real!.model);
      f(m);
      expect(validateModel(m), k).not.toBeNull();
    }
  });
  it("broken pages and policies are rejected", () => {
    const p = [(x: any) => (x.events = "x"), (x: any) => (x.events[0] = 4), (x: any) => (x.next_cursor = "3"), (x: any) => delete x.truncated]; // eslint-disable-line @typescript-eslint/no-explicit-any
    for (const f of p) { const x = clone(real!.page); f(x); expect(validatePage(x)).not.toBeNull(); }
    const q = [(x: any) => (x.servers = "x"), (x: any) => (x.servers[0] = 5), (x: any) => (x.servers[0].start = "x"), (x: any) => (x.profiles = {}), // eslint-disable-line @typescript-eslint/no-explicit-any
      (x: any) => (x.egress_allow = [1]), (x: any) => (x.limits.max_calls = "5"), (x: any) => (x.controls = null), (x: any) => delete x.known]; // eslint-disable-line @typescript-eslint/no-explicit-any
    for (const f of q) { const x = clone(real!.policy); f(x); expect(validatePolicy(x)).not.toBeNull(); }
  });
  it("the chain state is never ok for a model that lacks fields", () => {
    const m = real!.model as Model;
    expect(["ok", "warn"]).toContain(chainState(m));
    const a = clone(m); delete (a.chain as { ok?: boolean }).ok;
    const c = clone(m); (c as { chain?: unknown }).chain = undefined;
    expect(chainState(a)).toBe("unknown");
    expect(chainState(c)).toBe("unknown");
    const e = clone(m); e.chain.ok = false;
    expect(chainState(e)).toBe("broken");
  });
  it("the events of a real page become rows with valid anchors", () => {
    const rows = (real!.page.events as unknown[]).map(cleanEvent);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(r.anchor).toMatch(/^s-[0-9a-f]{16}-\d+/);
      expect(r.seq).not.toBeNull();
    }
  });
});
