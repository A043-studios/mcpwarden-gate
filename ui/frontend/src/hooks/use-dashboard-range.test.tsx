// The default range: "7 Tage" for a live log, "Alles" when the newest record is older than 7 days (a copied or demo log
// must not open on an empty overview). A range the person chose is never overwritten.
import TestRenderer, { act } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useDashboard, type Dashboard } from "@/hooks/use-dashboard";
import type { Transport } from "@/lib/api";
import type { Stats } from "@/lib/types";
import "@/test/helpers";

const STATS = { stats_version: 1, range: { from: 0, to: 1, bucket: "day", buckets: 1 }, totals: {}, previous: null, series: [], by_control: [], tools: [], hosts: [], profiles: [], truncated: {} } as unknown as Stats;

function setup(lastAgeDays: number | null, chooseFirst = false) {
  const now = Date.now() / 1000;
  const summary = lastAgeDays === null ? { first_ts: null } : { first_ts: now - (lastAgeDays + 1) * 86400, last_ts: now - lastAgeDays * 86400 };
  const transport = {
    model: vi.fn(() => Promise.resolve({ summary, sessions: [] })),
    health: vi.fn(() => Promise.resolve(null)),
    stats: vi.fn(() => Promise.resolve(STATS)),
    sessionPage: vi.fn(), policy: vi.fn(), inbox: vi.fn(), decide: vi.fn(),
  } as unknown as Transport;
  let d: Dashboard | null = null;
  function Harness() { d = useDashboard(transport, true, true); return null; }
  let r!: TestRenderer.ReactTestRenderer;
  if (chooseFirst) {
    act(() => { r = TestRenderer.create(<Harness />); });
    act(() => { (d as unknown as Dashboard).setRange({ kind: "preset", preset: "24h" }); });
  } else {
    act(() => { r = TestRenderer.create(<Harness />); });
  }
  return { r, get d() { return d as unknown as Dashboard; } };
}

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

describe("default range", () => {
  it("stays on 7 days for a log with a recent record", async () => {
    const t = setup(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    expect(t.d.range).toEqual({ kind: "preset", preset: "7d" });
    act(() => { t.r.unmount(); });
  });

  it("stays on 7 days for an empty log", async () => {
    const t = setup(null);
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    expect(t.d.range).toEqual({ kind: "preset", preset: "7d" });
    act(() => { t.r.unmount(); });
  });

  it("opens on 'all' when the newest record is older than 7 days", async () => {
    const t = setup(40);
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    expect(t.d.range).toEqual({ kind: "preset", preset: "all" });
    act(() => { t.r.unmount(); });
  });

  it("does not overwrite a range the person chose before the model arrived", async () => {
    const t = setup(40, true);
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    expect(t.d.range).toEqual({ kind: "preset", preset: "24h" });
    act(() => { t.r.unmount(); });
  });

  it("judges only once: a later choice of 7 days stays", async () => {
    const t = setup(40);
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    act(() => { t.d.setRange({ kind: "preset", preset: "7d" }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(t.d.range).toEqual({ kind: "preset", preset: "7d" });
    act(() => { t.r.unmount(); });
  });
});
