import { describe, expect, it } from "vitest";
import { validateModel, validateStats } from "./validate";

const totals = { sessions: 1, calls: 2, allowed: 1, blocked: 1, asked: 0, granted: 0, denied: 0, stamped: 0, unknown: 0, failed: 0, foreign_destinations: 0 };
const stats = () => ({
  stats_version: 1, range: { from: 0, to: 10, bucket: "day", buckets: 1 }, totals: { ...totals }, previous: null,
  series: [{ t: 0, allowed: 1, blocked: 1, asked: 0, unknown: 0, failed: 0 }], by_control: [{ control: "pinning", count: 1 }],
  tools: [{ tool: "files.read_file", calls: 2, blocked: 1, asked: 0 }], hosts: [{ host: "a.example", count: 1, allowed: null }], profiles: ["p"], truncated: {},
});
const model = () => ({
  model_version: 1, chain: { ok: true, ordered: [] },
  summary: { sessions: 0, calls: 0, allowed: 0, blocked: 0, asked: 0, stamped: 0, granted: 0, truncated: {} },
  sessions: [], blocks: [], egress: [], approvals: [], quarantine: [],
});

describe("validateStats", () => {
  it("accepts the documented shape", () => {
    expect(validateStats(stats())).toBeNull();
    expect(validateStats({ ...stats(), previous: { ...totals } })).toBeNull();
  });
  it("rejects what the page does not read", () => {
    expect(validateStats(null)).not.toBeNull();
    expect(validateStats({ ...stats(), stats_version: 2 })).not.toBeNull();
    expect(validateStats({ ...stats(), totals: { ...totals, calls: "2" } })).not.toBeNull();
    expect(validateStats({ ...stats(), totals: { ...totals, calls: -1 } })).not.toBeNull();
    expect(validateStats({ ...stats(), series: [{ t: 0 }] })).not.toBeNull();
    expect(validateStats({ ...stats(), range: { from: 0, to: 1, bucket: "year", buckets: 1 } })).not.toBeNull();
    expect(validateStats({ ...stats(), hosts: [{ host: "x", count: 1, allowed: "yes" }] })).not.toBeNull();
    expect(validateStats({ ...stats(), previous: { calls: 1 } })).not.toBeNull();
  });
  it("hostile strings are fine as data (they are rendered as text)", () => {
    const s = stats();
    s.tools = [{ tool: "<img src=x onerror=alert(1)>", calls: 1, blocked: 0, asked: 0 }];
    s.by_control = [{ control: "__proto__", count: 1 }];
    expect(validateStats(s)).toBeNull();
  });
});

describe("validateModel", () => {
  it("accepts the documented shape and rejects broken ones", () => {
    expect(validateModel(model())).toBeNull();
    expect(validateModel({ ...model(), model_version: 2 })).not.toBeNull();
    expect(validateModel({ ...model(), chain: { ok: "yes", ordered: [] } })).not.toBeNull();
    expect(validateModel({ ...model(), sessions: [{ sid: 1 }] })).not.toBeNull();
    expect(validateModel({ ...model(), blocks: undefined })).not.toBeNull();
    expect(validateModel([])).not.toBeNull();
  });
});
