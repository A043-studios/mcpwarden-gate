// The about page: fixed texts, the version from /api/v1/health (as text), the fixed A+43 link, the full limits text,
// and the license numbers agree with ui/THIRD_PARTY.md.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import TestRenderer, { act, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it } from "vitest";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { A043_URL } from "@/lib/brand";
import { AboutPage } from "@/pages/about";
import { textOf } from "@/test/helpers";

const A = de.aboutPage;
let current: ReactTestRenderer | null = null;
async function mount(health: () => Promise<unknown>, inbox = false): Promise<ReactTestRenderer> {
  const d = { inbox: { enabled: inbox, requests: [], invalid: 0, error: 0 }, transport: { health } } as unknown as Dashboard;
  await act(async () => { current = TestRenderer.create(<AboutPage d={d} />); await Promise.resolve(); });
  return current as unknown as ReactTestRenderer;
}
afterEach(() => { act(() => { current?.unmount(); }); current = null; });

describe("about page", () => {
  it("shows what it is, the version of /api/v1/health as text, the brand note and the license note", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "9.8.7<b>x</b>" }));
    const t = textOf(r.root);
    expect(t).toContain(A.what);
    expect(t).toContain("9.8.7<b>x</b>"); // text, not markup
    expect(r.root.findAll((n) => n.type === "b").length).toBe(0);
    expect(t).toContain(A.brand);
    expect(t).toContain("SIL Open Font License");
    expect(t).toContain("ui/THIRD_PARTY.md");
  });
  it("links A+43 with the fixed constant and rel noopener noreferrer", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1" }));
    const links = r.root.findAll((n) => n.type === "a");
    expect(links.length).toBe(1);
    expect(links[0]?.props.href).toBe(A043_URL);
    expect(links[0]?.props.rel).toBe("noopener noreferrer");
    expect(links[0]?.props.target).toBe("_blank");
  });
  it("shows the whole limits text (read-only, or the inbox variant)", async () => {
    const r = await mount(() => Promise.resolve({ ok: true }));
    const t = textOf(r.root);
    for (const item of de.limits.items) expect(t).toContain(item);
    expect(t).toContain(de.limits.readOnly);
    act(() => { r.unmount(); });
    const r2 = await mount(() => Promise.resolve({ ok: true }), true);
    expect(textOf(r2.root)).toContain(de.limits.writesInbox);
  });
  it("says so when the version is not known (no answer, error, empty)", async () => {
    for (const h of [() => Promise.resolve(null), () => Promise.reject(new Error("x")), () => Promise.resolve({ ok: true, version: "" })]) {
      const r = await mount(h as () => Promise<unknown>);
      expect(textOf(r.root)).toContain(A.versionUnknown);
      act(() => { r.unmount(); });
    }
  });
  it("cuts a very long version", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "v".repeat(500) }));
    expect(textOf(r.root)).toContain("v".repeat(40));
    expect(textOf(r.root)).not.toContain("v".repeat(41));
  });
});

describe("access section", () => {
  it("renders an Access section with role badge when role is returned from health", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1", role: "admin" }));
    const t = textOf(r.root);
    expect(t).toContain(A.accessTitle);
    expect(t).toContain(A.currentRole);
    expect(t).toContain(A.roleAdmin);
  });
  it("shows approver role badge", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1", role: "approver" }));
    expect(textOf(r.root)).toContain(A.roleApprover);
  });
  it("shows viewer role badge", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1", role: "viewer" }));
    expect(textOf(r.root)).toContain(A.roleViewer);
  });
  it("shows unknown when role is absent from health response", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1" }));
    expect(textOf(r.root)).toContain(A.roleUnknown);
  });
  it("shows all three role descriptions", async () => {
    const r = await mount(() => Promise.resolve({ ok: true, version: "1", role: "admin" }));
    const t = textOf(r.root);
    expect(t).toContain(A.roleAdminDesc);
    expect(t).toContain(A.roleApproverDesc);
    expect(t).toContain(A.roleViewerDesc);
  });
});

describe("license numbers", () => {
  const md = readFileSync(join(fileURLToPath(new URL("../../..", import.meta.url)), "THIRD_PARTY.md"), "utf8");
  it("agree with ui/THIRD_PARTY.md", () => {
    const shipped = md.split("\n").filter((l) => /^\| .* \| shipped/.test(l)).length;
    const m = /## Transitive packages that can end up in the bundle \((\d+)\)/.exec(md);
    expect(shipped).toBe(A.shippedDirect);
    expect(Number(m?.[1])).toBe(A.shippedTransitive);
  });
});
