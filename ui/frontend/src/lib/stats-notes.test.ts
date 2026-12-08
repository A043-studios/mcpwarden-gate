// Review V2b: a cut or an untimed row must never be invisible. Every counter that the server reports has a text.
import { describe, expect, it } from "vitest";
import { de } from "@/i18n/de";
import { statsNotes } from "@/lib/stats-notes";
import type { Stats } from "@/lib/types";

const base = { totals_untimed: { calls: 0 }, untimed_reasons: { missing: 0, invalid: 0, implausible: 0 }, truncated: {} } as unknown as Stats;
const withStats = (o: Record<string, unknown>) => ({ ...base, ...o }) as unknown as Stats;

describe("statsNotes", () => {
  it("says nothing for a clean answer and for no answer", () => {
    expect(statsNotes(base)).toEqual([]);
    expect(statsNotes(null)).toEqual([]);
  });
  it("names the untimed calls", () => {
    const notes = statsNotes(withStats({ totals_untimed: { calls: 7 }, untimed_reasons: { missing: 3, invalid: 1, implausible: 3 } }));
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain("7 Calls without valid time");
    expect(notes[0]).toContain("not in the history");
  });
  it("counts untimed rows that are not calls too (approvals only)", () => {
    const notes = statsNotes(withStats({ totals_untimed: { calls: 0, asked: 2 }, untimed_reasons: { missing: 2, invalid: 0, implausible: 0 } }));
    expect(notes).toHaveLength(1);
  });
  it("a counter greater than zero gives a text; zero gives none", () => {
    for (const key of Object.keys(de.statsNotes.truncated)) {
      expect(statsNotes(withStats({ truncated: { [key]: 1 } })), key).toHaveLength(1);
      expect(statsNotes(withStats({ truncated: { [key]: 0 } })), key).toEqual([]);
    }
  });
  it("knows every counter the server can report", () => {
    const known = ["tools", "hosts", "by_control", "profiles", "tools_untracked", "hosts_untracked", "controls_untracked",
      "foreign_untracked", "buckets_dropped", "range_clamped", "bucket_coarsened"];
    for (const k of known) expect(Object.keys(de.statsNotes.truncated), k).toContain(k);
  });
  it("an unknown counter still shows up (never silent), as text only", () => {
    const notes = statsNotes(withStats({ truncated: { brand_new: 4 } }));
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain("brand_new");
  });
  it("reads the coarsened flag as a number (the server sends 1), not only as true", () => {
    expect(statsNotes(withStats({ truncated: { bucket_coarsened: 1 } }))).toHaveLength(1);
    expect(statsNotes(withStats({ truncated: { bucket_coarsened: true } }))).toHaveLength(1);
  });
});
