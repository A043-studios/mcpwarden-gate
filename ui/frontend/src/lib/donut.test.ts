// Review V8: a control called "weitere" must not collide with the collective slice, and no two rows share a React key.
import { describe, expect, it } from "vitest";
import { de } from "@/i18n/de";
import { donutRows } from "@/lib/donut";

const many = (n: number, extra: { control: string; count: number }[] = []) =>
  [...Array.from({ length: n }, (_, i) => ({ control: `c${i}`, count: 100 - i })), ...extra];

describe("donutRows", () => {
  it("shows up to 8 controls and sums the rest into one marked row", () => {
    const rows = donutRows(many(12));
    expect(rows).toHaveLength(9);
    const last = rows[8];
    expect(last?.rest).toBe(true);
    expect(last?.count).toBe(many(12).slice(8).reduce((n, c) => n + c.count, 0));
    expect(rows.slice(0, 8).every((r) => !r.rest)).toBe(true);
  });
  it("a control that is really named like the collective slice stays a control and keeps its own row", () => {
    for (const odd of ["weitere", de.controls.more]) {
      const rows = donutRows(many(12, [{ control: odd, count: 99 }]));
      const named = rows.filter((r) => r.name === odd && !r.rest);
      const rest = rows.filter((r) => r.rest);
      expect(named, odd).toHaveLength(1);
      expect(rest, odd).toHaveLength(1);
      expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
    }
    expect(de.controls.more).toMatch(/^\(.*\)$/); // set apart in brackets: not a name that a log carries unmarked
  });
  it("every row has its own key, even for equal names", () => {
    const rows = donutRows([{ control: "x", count: 5 }, { control: "x", count: 4 }, { control: de.controls.more, count: 3 }]);
    expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
  });
  it("leaves out zero counts and sorts by count", () => {
    const rows = donutRows([{ control: "a", count: 0 }, { control: "b", count: 1 }, { control: "c", count: 7 }]);
    expect(rows.map((r) => r.name)).toEqual(["c", "b"]);
  });
  it("names like __proto__ are just text", () => {
    const rows = donutRows([{ control: "__proto__", count: 2 }, { control: "constructor", count: 1 }]);
    expect(rows.map((r) => r.name)).toEqual(["__proto__", "constructor"]);
  });
});
