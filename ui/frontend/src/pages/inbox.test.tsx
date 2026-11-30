// Review V5: the three rules of the inbox that no test pinned (found by mutation): "Freigeben" is locked when the time is
// up, the dialog of a request that vanished shows nothing of it, and a decision goes to the request that was clicked.
import TestRenderer, { act, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import type { InboxRequest } from "@/lib/types";
import { InboxPage } from "@/pages/inbox";
import { buttons, textOf } from "@/test/helpers";

const I = de.inbox;
const A = "a".repeat(32);
const B = "b".repeat(32);

function req(id: string, tool: string, remaining = 600): InboxRequest {
  return {
    id, tool, control: "rule_of_two", reason: `reason of ${tool}`, labels: ["U"], names: [], message: `message of ${tool}`,
    foreign: [], hidden: [], dests: [], destTotal: 0, preview: [], more: 0, remaining, at: performance.now(),
  };
}

function dash(requests: InboxRequest[], decide = vi.fn(() => Promise.resolve())) {
  const d = {
    inbox: { enabled: true, requests, invalid: 0, error: 0 },
    transport: { decide },
    fail: vi.fn(),
    reload: vi.fn(),
  } as unknown as Dashboard;
  return { d, decide };
}

let current: ReactTestRenderer | null = null;
function mount(d: Dashboard): ReactTestRenderer {
  act(() => { current = TestRenderer.create(<InboxPage d={d} />); });
  return current as unknown as ReactTestRenderer;
}
const click = (node: TestRenderer.ReactTestInstance) => act(() => { (node.props as { onClick(): void }).onClick(); });

afterEach(() => { act(() => { current?.unmount(); }); current = null; });

describe("inbox decisions", () => {
  it("sends nothing without a click", async () => {
    const { d, decide } = dash([req(A, "mail.send")]);
    mount(d);
    await act(async () => { await Promise.resolve(); });
    expect(decide).not.toHaveBeenCalled();
  });

  it("a decision goes to the request whose button was clicked, not to the first one", async () => {
    const { d, decide } = dash([req(A, "first.tool"), req(B, "second.tool")]);
    const r = mount(d);
    const deny = buttons(r.root, I.deny);
    expect(deny).toHaveLength(2);
    click(deny[1] as TestRenderer.ReactTestInstance);
    await act(async () => { await Promise.resolve(); });
    expect(decide).toHaveBeenCalledTimes(1);
    expect(decide).toHaveBeenCalledWith(B, "deny");
  });

  it("grant needs the dialog and goes to the request the dialog was opened for", async () => {
    const { d, decide } = dash([req(A, "first.tool"), req(B, "second.tool")]);
    const r = mount(d);
    click(buttons(r.root, I.grant)[1] as TestRenderer.ReactTestInstance);
    expect(decide).not.toHaveBeenCalled(); // opening the dialog sends nothing
    const dlg = r.root.findByType("dialog");
    expect(textOf(dlg)).toContain("second.tool");
    click(buttons(dlg, I.dlgGrant)[0] as TestRenderer.ReactTestInstance);
    await act(async () => { await Promise.resolve(); });
    expect(decide).toHaveBeenCalledTimes(1);
    expect(decide).toHaveBeenCalledWith(B, "grant");
  });

  it("grant is locked in the dialog when the time is up (and sends nothing)", async () => {
    const expired = { ...req(A, "late.tool", 5), at: performance.now() - 60_000 };
    const { d, decide } = dash([expired]);
    const r = mount(d);
    click(buttons(r.root, I.grant)[0] as TestRenderer.ReactTestInstance);
    const dlg = r.root.findByType("dialog");
    const grant = buttons(dlg, I.dlgGrant)[0] as TestRenderer.ReactTestInstance;
    expect((grant.props as { disabled?: boolean }).disabled).toBe(true);
    expect(decide).not.toHaveBeenCalled(); // (a disabled button cannot be clicked in a browser)
    // "Ablehnen" stays possible
    expect((buttons(dlg, I.deny)[0]?.props as { disabled?: boolean }).disabled).toBeFalsy();
  });

  it("grant is open while there is time left", () => {
    const { d } = dash([req(A, "fine.tool", 600)]);
    const r = mount(d);
    click(buttons(r.root, I.grant)[0] as TestRenderer.ReactTestInstance);
    const grant = buttons(r.root.findByType("dialog"), I.dlgGrant)[0] as TestRenderer.ReactTestInstance;
    expect((grant.props as { disabled?: boolean }).disabled).toBeFalsy();
  });

  it("when the request vanishes the dialog says so and shows nothing of it, with no way to decide", () => {
    const first = dash([req(A, "secret.tool")]);
    const r = mount(first.d);
    click(buttons(r.root, I.grant)[0] as TestRenderer.ReactTestInstance);
    expect(textOf(r.root.findByType("dialog"))).toContain("secret.tool");
    const next = dash([]);
    act(() => { r.update(<InboxPage d={next.d} />); });
    const dlg = r.root.findByType("dialog");
    const text = textOf(dlg);
    expect(text).toContain(I.gone);
    expect(text).not.toContain("secret.tool");
    expect(text).not.toContain("message of secret.tool");
    expect(buttons(dlg, I.dlgGrant)).toHaveLength(0);
    expect(buttons(dlg, I.deny)).toHaveLength(0);
    expect(first.decide).not.toHaveBeenCalled();
  });
});
