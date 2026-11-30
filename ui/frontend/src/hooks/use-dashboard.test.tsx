// Review V3: every stream hint used to start a model and a statistics request, without a pause and without a way to
// cancel. Now: the statistics are asked for at most every 3 s (a burst of hints counts as one: the last one), a running
// request is cancelled by a newer one and when the page that needs it is left.
import TestRenderer, { act } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useDashboard, type Dashboard } from "@/hooks/use-dashboard";
import type { Transport } from "@/lib/api";
import type { Stats } from "@/lib/types";
import "@/test/helpers";

const STATS = { stats_version: 1, range: { from: 0, to: 1, bucket: "day", buckets: 1 }, totals: {}, previous: null, series: [], by_control: [], tools: [], hosts: [], profiles: [], truncated: {} } as unknown as Stats;

interface Call { signal: AbortSignal | undefined; at: number }

function setup(statsOn = true, hang = false) {
  const calls: Call[] = [];
  const transport = {
    model: vi.fn(() => Promise.resolve({ summary: { first_ts: null }, sessions: [] })),
    health: vi.fn(() => Promise.resolve(null)),
    stats: vi.fn((_p: unknown, signal?: AbortSignal) => { calls.push({ signal, at: Date.now() }); return hang ? new Promise<Stats>(() => undefined) : Promise.resolve(STATS); }),
    sessionPage: vi.fn(), policy: vi.fn(), inbox: vi.fn(), decide: vi.fn(),
  } as unknown as Transport;
  let d: Dashboard | null = null;
  function Harness({ on }: { on: boolean }) { d = useDashboard(transport, true, on); return null; }
  let r!: TestRenderer.ReactTestRenderer;
  act(() => { r = TestRenderer.create(<Harness on={statsOn} />); });
  return { calls, transport, r, Harness, get d() { return d as unknown as Dashboard; } };
}

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

describe("statistics requests", () => {
  it("asks once at the start", async () => {
    const t = setup();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(1);
    act(() => { t.r.unmount(); });
  });

  it("a burst of hints (reload) gives at most one request per 3 s, the last one counts", async () => {
    const t = setup();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    for (let i = 0; i < 30; i += 1) {                 // 5 hints a second for 6 s
      act(() => { t.d.reload(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(200); });
    }
    const asked = t.calls.length;
    expect(asked).toBeLessThanOrEqual(1 + 2 + 1);     // the first, then one per 3 s (6 s), maybe one more at the edge
    expect(asked).toBeGreaterThanOrEqual(2);          // but the page does follow the log
    const times = t.calls.map((c) => c.at);
    for (let i = 1; i < times.length; i += 1) expect((times[i] as number) - (times[i - 1] as number)).toBeGreaterThanOrEqual(2990);
    act(() => { t.r.unmount(); });
  });

  it("a hint after a quiet time is answered at once", async () => {
    const t = setup();
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    act(() => { t.d.reload(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(2);
    act(() => { t.r.unmount(); });
  });

  it("a request that is still running is cancelled by the next one", async () => {
    const t = setup();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    const first = t.calls[0] as Call;
    expect(first.signal?.aborted).toBe(false);
    act(() => { t.d.setProfile("other"); });          // another set of parameters is asked for at once
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(2);
    expect(first.signal?.aborted).toBe(true);
    expect((t.calls[1] as Call).signal?.aborted).toBe(false);
    act(() => { t.r.unmount(); });
  });

  it("a hint cancels a request of an earlier hint that has not answered yet", async () => {
    const t = setup(true, true);
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    const first = t.calls[0] as Call;
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    act(() => { t.d.reload(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(2);
    expect(first.signal?.aborted).toBe(true);
    act(() => { t.r.unmount(); });
  });

  it("leaving the page (or the component) cancels the running request and the waiting one", async () => {
    const t = setup();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    act(() => { t.d.reload(); });                     // a hint inside the 3 s: it waits
    const running = t.calls[0] as Call;
    act(() => { t.r.update(<t.Harness on={false} />); });
    expect(running.signal?.aborted).toBe(true);
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(t.calls).toHaveLength(1);                   // nothing was asked for after leaving
    act(() => { t.r.unmount(); });
  });

  it("asks again when the page is entered again", async () => {
    const t = setup(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(0);
    act(() => { t.r.update(<t.Harness on />); });
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(t.calls).toHaveLength(1);
    act(() => { t.r.unmount(); });
  });
});
