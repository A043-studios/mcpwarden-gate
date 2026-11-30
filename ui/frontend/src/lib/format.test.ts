import { describe, expect, it } from "vitest";
import { compare, DASH, ellipsize, formatBucketLabel, formatDelta, formatInt, formatQuota } from "./format";

describe("formatQuota", () => {
  it("is a dash when there are no calls (never NaN or Infinity)", () => {
    expect(formatQuota(0, 0)).toBe(DASH);
    expect(formatQuota(3, 0)).toBe(DASH);
    expect(formatQuota(Number.NaN, 5)).toBe(DASH);
    expect(formatQuota(1, Number.POSITIVE_INFINITY)).not.toContain("Infinity");
  });
  it("uses one decimal below 10 percent and whole percent above", () => {
    expect(formatQuota(1, 20)).toBe("5,0 %");
    expect(formatQuota(1, 3)).toBe("33 %");
    expect(formatQuota(0, 10)).toBe("0 %");
    expect(formatQuota(10, 10)).toBe("100 %");
  });
  it("rejects a negative part", () => {
    expect(formatQuota(-1, 10)).toBe(DASH);
  });
});

describe("compare (change against the previous period)", () => {
  it("shows nothing unless both periods have data", () => {
    expect(compare(10, 5, false)).toEqual({ kind: "none" });
    expect(compare(10, null, true)).toEqual({ kind: "none" });
    expect(compare(10, undefined, true)).toEqual({ kind: "none" });
  });
  it("never divides by zero", () => {
    const d = compare(10, 0, true);
    expect(d).toEqual({ kind: "none" });
    expect(formatDelta(d)).toBe(DASH);
    expect(formatDelta(compare(0, 0, true))).toBe(DASH);
    expect(formatDelta(compare(Number.POSITIVE_INFINITY, 5, true))).toBe(DASH);
    expect(formatDelta(compare(5, Number.NaN, true))).toBe(DASH);
  });
  it("rounds to whole percent, flat when it rounds to zero", () => {
    expect(compare(150, 100, true)).toEqual({ kind: "up", percent: 50 });
    expect(compare(50, 100, true)).toEqual({ kind: "down", percent: 50 });
    expect(compare(1001, 1000, true)).toEqual({ kind: "flat" });
    expect(formatDelta({ kind: "up", percent: 12 })).toBe("+12 %");
    expect(formatDelta({ kind: "down", percent: 3 })).toBe("−3 %");
    expect(formatDelta({ kind: "flat" })).toBe("±0 %");
  });
  it("a zero current value against data is -100 %", () => {
    expect(compare(0, 8, true)).toEqual({ kind: "down", percent: 100 });
  });
});

describe("formatInt", () => {
  it("formats German thousands and refuses non-numbers", () => {
    expect(formatInt(1234567)).toBe("1.234.567");
    expect(formatInt(Number.NaN)).toBe(DASH);
    expect(formatInt("5")).toBe(DASH);
    expect(formatInt(undefined)).toBe(DASH);
  });
});

describe("formatBucketLabel", () => {
  it("is in UTC", () => {
    const t = Date.UTC(2026, 10, 30, 13, 0, 0) / 1000;
    expect(formatBucketLabel(t, "hour")).toBe("30.11. 13:00");
    expect(formatBucketLabel(t, "day")).toBe("30.11.");
  });
  it("survives garbage", () => {
    expect(formatBucketLabel(Number.NaN, "day")).toBe(DASH);
  });
});

describe("ellipsize", () => {
  it("keeps short names and cuts long ones in the middle", () => {
    expect(ellipsize("files.read_file", 26)).toBe("files.read_file");
    const cut = ellipsize("a".repeat(300), 20);
    expect(Array.from(cut)).toHaveLength(20);
    expect(cut).toContain("…");
  });
  it("does not split a surrogate pair", () => {
    const cut = ellipsize("😀".repeat(40), 10);
    expect(cut).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/);
  });
});
