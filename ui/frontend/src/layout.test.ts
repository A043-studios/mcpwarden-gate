// Review V4 (layout), V7 (titles, names), V8 (config lookups): checks on our own source, because the layout itself
// needs a browser. The measured values of the real layout are in the report of the fixer (Chromium, 4 widths).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { de } from "@/i18n/de";
import { pageTitle } from "@/lib/title";

const ROOT = join(fileURLToPath(new URL("..", import.meta.url)));
const src = (rel: string) => readFileSync(join(ROOT, "src", rel), "utf8");

describe("V4 layout", () => {
  it("the sessions table of the overview uses the full width and hides the narrow columns below xl", () => {
    expect(src("pages/overview.tsx")).toMatch(/lg:col-span-3[^\n]*\n?[^\n]*<SessionsTable|<div className="lg:col-span-3">\s*\{model \? <SessionsTable/);
    const t = src("components/sessions-table.tsx");
    for (const col of ["granted", "labels"]) {
      expect(t, col).toMatch(new RegExp(`<TableHead className="[^"]*hidden[^"]*xl:table-cell[^"]*">\\{de\\.sessions\\.cols\\.${col}\\}`));
    }
    expect(t).toMatch(/<TableCell className="[^"]*hidden[^"]*xl:table-cell[^"]*">\s*<EndLabels/);
    expect(t).toMatch(/<TableCell className="[^"]*hidden[^"]*xl:table-cell[^"]*">\{formatInt\(s\.granted\)\}/);
  });
  it("the timeline has eight columns: the mode moved into the event column, labels added", () => {
    expect(Object.keys(de.session.timeline.cols)).toHaveLength(8);
    expect(Object.keys(de.session.timeline.cols)).not.toContain("mode");
    const s = src("pages/session.tsx");
    expect(s).not.toMatch(/\{e\.mode \|\| <Dash \/>\}<\/TableCell>/);
    expect(s).toMatch(/<KindCell e=\{e\} \/>/);
  });
  it("tool and result cells of the timeline wrap (no whitespace-nowrap, overflow-wrap anywhere)", () => {
    const s = src("pages/session.tsx");
    const body = s.slice(s.indexOf("<TableBody>", s.indexOf("timeline.tableLabel")));
    expect(body).toMatch(/<TableCell className="[^"]*\[overflow-wrap:anywhere\][^"]*">\{e\.tool \?/);
    expect(body).not.toMatch(/whitespace-nowrap">\{e\.tool/);
    expect(body).not.toMatch(/whitespace-nowrap"><OutcomeCell/);
  });
  it("table heads may wrap, and a wide table shows that it scrolls", () => {
    const t = src("components/ui/table.tsx");
    expect(t).toMatch(/TableHead[\s\S]*whitespace-normal/);
    expect(t).not.toMatch(/label-caps h-9 whitespace-nowrap/);
    expect(t).toMatch(/scroll-shadow|bg-\[linear-gradient/); // a shadow at the edge: more to the side
  });
  it("the cards: smaller figure, wraps anywhere", () => {
    const k = src("components/kpi-cards.tsx");
    expect(k).toMatch(/text-2xl[^"]*xl:text-3xl/);
    expect(k).toMatch(/text-2xl[^"]*\[overflow-wrap:anywhere\]/);
    expect(k).not.toMatch(/text-4xl/);
  });
});

describe("V7 titles and names", () => {
  it("every route has its own title that names the product", () => {
    const titles = [
      pageTitle({ id: "overview" }), pageTitle({ id: "live" }), pageTitle({ id: "sessions" }), pageTitle({ id: "blocks" }),
      pageTitle({ id: "egress" }), pageTitle({ id: "approvals" }), pageTitle({ id: "quarantine" }), pageTitle({ id: "policy" }),
      pageTitle({ id: "inbox" }),
    ];
    expect(new Set(titles).size).toBe(titles.length);
    for (const t of titles) expect(t).toMatch(/ · mcpwarden$/);
    expect(pageTitle({ id: "overview" })).toBe("Overview · mcpwarden");
  });
  it("a session title carries the shortened id", () => {
    expect(pageTitle({ id: "session", sid: "0123456789abcdef" })).toBe("Session 01234567… · mcpwarden");
  });
  it("the shell sets document.title", () => {
    expect(src("App.tsx")).toMatch(/document\.title = pageTitle\(route\)/);
  });
  it("every chart has an accessible name from de.ts", () => {
    for (const f of ["components/calls-chart.tsx", "components/tools-chart.tsx", "components/controls-donut.tsx"]) {
      expect(src(f), f).toMatch(/<(BarChart|PieChart)[^>]*aria-label=\{/);
    }
  });
});

describe("V8 lookups with names from the log", () => {
  it("the chart tooltip looks names up with own()", () => {
    const c = src("components/ui/chart.tsx");
    expect(c).not.toMatch(/config\[key\]/);
    expect(c).toMatch(/own\(config, key\)/);
  });
});
