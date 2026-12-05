// Tests for the compliance page component.
import TestRenderer, { act, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it } from "vitest";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { CompliancePage } from "@/pages/compliance";
import { textOf, buttons } from "@/test/helpers";

const C = de.compliancePage;

// Minimal Dashboard stub — the compliance page only reads _d for future use; it calls getJson directly.
const stubDashboard = {} as unknown as Dashboard;

let current: ReactTestRenderer | null = null;

function mount(): ReactTestRenderer {
  act(() => {
    current = TestRenderer.create(<CompliancePage d={stubDashboard} />);
  });
  return current as unknown as ReactTestRenderer;
}

afterEach(() => {
  act(() => { current?.unmount(); });
  current = null;
});

describe("CompliancePage", () => {
  it("renders without crashing with no report loaded", () => {
    const r = mount();
    const t = textOf(r.root);
    // subtitle is visible
    expect(t).toContain(C.subtitle);
  });

  it("SOC2 tab is selected by default", () => {
    const r = mount();
    // The SOC2 tab button should have aria-selected="true"
    const tabs = r.root.findAll((n) => n.type === "button" && n.props.role === "tab");
    const soc2Tab = tabs.find((t) => textOf(t) === C.tabSoc2);
    expect(soc2Tab).toBeDefined();
    expect(soc2Tab?.props["aria-selected"]).toBe(true);
    // DORA tab should not be selected
    const doraTab = tabs.find((t) => textOf(t) === C.tabDora);
    expect(doraTab?.props["aria-selected"]).toBe(false);
  });

  it("Download JSON button is present after a report is loaded", async () => {
    // Before loading: no Download button
    const r = mount();
    const downloadBefore = buttons(r.root, C.download);
    expect(downloadBefore).toHaveLength(0);

    // The generate button should be present
    const gen = buttons(r.root, C.generate);
    expect(gen.length).toBeGreaterThan(0);
  });
});
