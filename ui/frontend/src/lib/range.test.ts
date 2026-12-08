import { describe, expect, it } from "vitest";
import { bucketCount, ceilMinute, dayStart, defaultBucket, defaultPreset, fitBucket, MAX_RANGE_S, resolveRange } from "./range";

const NOW = 1_796_000_000; // an arbitrary instant

describe("resolveRange", () => {
  it("presets end at the next whole minute and have the preset length", () => {
    const r = resolveRange({ kind: "preset", preset: "24h" }, NOW, null);
    expect(r.to).toBe(ceilMinute(NOW));
    expect(r.to % 60).toBe(0);
    expect(r.to - r.from).toBe(86400);
    expect(r.valid).toBe(true);
  });
  it("'all' starts at the first timestamp of the log, at most 366 days back", () => {
    const first = NOW - 10 * 86400;
    expect(resolveRange({ kind: "preset", preset: "all" }, NOW, first).from).toBe(Math.floor(first / 60) * 60);
    const old = resolveRange({ kind: "preset", preset: "all" }, NOW, NOW - 900 * 86400);
    expect(old.to - old.from).toBe(MAX_RANGE_S);
    expect(old.clamped).toBe(true);
  });
  it("'all' without any timestamp falls back to 30 days", () => {
    const r = resolveRange({ kind: "preset", preset: "all" }, NOW, null);
    expect(r.to - r.from).toBe(30 * 86400);
  });
  it("a custom range covers whole local days including the end day", () => {
    const r = resolveRange({ kind: "custom", fromDay: "2026-11-01", toDay: "2026-11-03" }, NOW, null);
    expect(r.valid).toBe(true);
    expect(r.from).toBe(dayStart("2026-11-01"));
    expect(r.to).toBeGreaterThan(dayStart("2026-11-03"));
  });
  it("an end before the start is invalid (and still returns a usable range)", () => {
    const r = resolveRange({ kind: "custom", fromDay: "2026-11-05", toDay: "2026-11-01" }, NOW, null);
    expect(r.valid).toBe(false);
    expect(r.to).toBeGreaterThan(r.from);
  });
  it("garbage days are invalid, not NaN", () => {
    const r = resolveRange({ kind: "custom", fromDay: "", toDay: "x" }, NOW, null);
    expect(r.valid).toBe(false);
    expect(Number.isFinite(r.from) && Number.isFinite(r.to)).toBe(true);
  });
});

describe("buckets", () => {
  it("chooses hours for short, days for medium, weeks for long ranges", () => {
    expect(defaultBucket(0, 3600)).toBe("hour");
    expect(defaultBucket(0, 7 * 86400)).toBe("day");
    expect(defaultBucket(0, 300 * 86400)).toBe("week");
  });
  it("fitBucket coarsens above 500 buckets", () => {
    expect(bucketCount(0, 30 * 86400, "hour")).toBe(720);
    expect(fitBucket(0, 30 * 86400, "hour")).toBe("day");
    expect(fitBucket(0, 7 * 86400, "hour")).toBe("hour");
    expect(fitBucket(0, 366 * 86400, "day")).toBe("day");
  });
});

describe("defaultPreset", () => {
  it("keeps 7 days for a log that is alive or unknown", () => {
    expect(defaultPreset(NOW - 3600, NOW)).toBe("7d");
    expect(defaultPreset(NOW - 7 * 86400, NOW)).toBe("7d");
    expect(defaultPreset(null, NOW)).toBe("7d");
    expect(defaultPreset(undefined, NOW)).toBe("7d");
    expect(defaultPreset(Number.NaN, NOW)).toBe("7d");
  });
  it("opens on 'all' when the newest record is older than 7 days", () => {
    expect(defaultPreset(NOW - 7 * 86400 - 1, NOW)).toBe("all");
    expect(defaultPreset(NOW - 90 * 86400, NOW)).toBe("all");
  });
});
