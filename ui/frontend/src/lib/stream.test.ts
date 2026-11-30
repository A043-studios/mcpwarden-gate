// Review V5: the reconnect backoff is capped at 30 s (it once was: test_app_caps_the_reconnect_backoff_at_30_seconds).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startStream } from "@/lib/stream";

describe("stream reconnect", () => {
  beforeEach(() => { vi.useFakeTimers(); });
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

  it("waits at most 30 s, however many attempts failed, and gets there", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0.999); // the longest jitter
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new Error("down"))));
    const waits: number[] = [];
    const s = startStream({ state: (name, ms) => { if (name === "disconnected") waits.push(ms); }, hint: () => undefined });
    for (let i = 0; i < 12; i += 1) await vi.advanceTimersByTimeAsync(40_000);
    s.stop();
    expect(waits.length).toBeGreaterThanOrEqual(8);
    expect(Math.max(...waits)).toBeLessThanOrEqual(30_000);
    expect(waits.slice(-3)).toEqual([30_000, 30_000, 30_000]);
    expect(waits[0]).toBeGreaterThan(1000);
    expect(waits[0]).toBeLessThan(3000); // the first retry is quick
  });

  it("grows between the first attempts", async () => {
    vi.spyOn(Math, "random").mockReturnValue(0.5);
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new Error("down"))));
    const waits: number[] = [];
    const s = startStream({ state: (name, ms) => { if (name === "disconnected") waits.push(ms); }, hint: () => undefined });
    for (let i = 0; i < 5; i += 1) await vi.advanceTimersByTimeAsync(40_000);
    s.stop();
    expect(waits.slice(0, 4)).toEqual([2000, 4000, 8000, 16000]);
  });
});
