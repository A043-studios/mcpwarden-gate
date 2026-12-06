// The failed decisions of the inbox (docs/SPEC-inbox.md, Entscheidungen 5b): one test per status code. `decide` throws the
// error class of the transport; the page shows the German text of lib/inbox.ts in its status line, tells the dashboard
// (fail: a 401 ends in the "no valid token" state), reloads the list, and keeps a sensible state: after 404/409/410 the
// dialog is closed (the request is gone for good); after the others it stays open (nothing was decided, one can retry).
import TestRenderer, { act, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { NetError } from "@/lib/api";
import { FAILS, failEndsRequest, failText } from "@/lib/inbox";
import type { InboxRequest } from "@/lib/types";
import { InboxPage } from "@/pages/inbox";
import { buttons, textOf } from "@/test/helpers";

const I = de.inbox;
const ID = "c".repeat(32);

function req(): InboxRequest {
  return {
    id: ID, tool: "mail.send_email", control: "rule_of_two", reason: "reason", labels: ["U"], names: [], message: "message",
    foreign: [], hidden: [], dests: [], destTotal: 0, preview: [], more: 0, remaining: 600, at: performance.now(),
  };
}

function setup(status: number) {
  const decide = vi.fn(() => Promise.reject(new NetError(status)));
  const fail = vi.fn();
  const reload = vi.fn();
  const d = { inbox: { enabled: true, requests: [req()], invalid: 0, error: 0 }, transport: { decide }, fail, reload } as unknown as Dashboard;
  return { d, decide, fail, reload };
}

let current: ReactTestRenderer | null = null;
function mount(d: Dashboard): ReactTestRenderer {
  act(() => { current = TestRenderer.create(<InboxPage d={d} />); });
  return current as unknown as ReactTestRenderer;
}
const click = (n: TestRenderer.ReactTestInstance) => act(() => { (n.props as { onClick(): void }).onClick(); });
const settle = () => act(async () => { await Promise.resolve(); await Promise.resolve(); });
const statusLine = (r: ReactTestRenderer) => textOf(r.root.findByProps({ role: "status" }));

afterEach(() => { act(() => { current?.unmount(); }); current = null; });

const CODES = [401, 403, 404, 409, 410, 429, 503] as const;
const TEXT: Record<number, string> = {
  401: "Kein gültiger Token",
  403: "CSRF-Wert oder Herkunft",
  404: "nicht (mehr) offen",
  409: "schon entschieden",
  410: "abgelaufen",
  429: "Zu viele Entscheidungen",
  503: "Posteingang ist nicht verfügbar",
};

describe.each(CODES)("failed decision, HTTP %i", (code) => {
  it("shows the German text in the status line, tells the dashboard and reloads (deny on the card)", async () => {
    const { d, decide, fail, reload } = setup(code);
    const r = mount(d);
    click(buttons(r.root, I.deny)[0] as TestRenderer.ReactTestInstance);
    await settle();
    expect(decide).toHaveBeenCalledWith(ID, "deny");
    expect(statusLine(r)).toBe(failText(code));
    expect(statusLine(r)).toContain(TEXT[code]);
    expect(FAILS[code]).toBe(failText(code));
    expect(fail).toHaveBeenCalledTimes(1);
    expect((fail.mock.calls[0] as unknown[])[0]).toBeInstanceOf(NetError);
    expect(reload).toHaveBeenCalledTimes(1);
    // the buttons are usable again (not stuck in "busy")
    expect((buttons(r.root, I.deny)[0]?.props as { disabled?: boolean }).disabled).toBeFalsy();
  });

  it(code === 404 || code === 409 || code === 410 ? "closes the dialog (the request is gone for good)" : "keeps the dialog open (nothing was decided)", async () => {
    const { d, decide } = setup(code);
    const r = mount(d);
    click(buttons(r.root, I.grant)[0] as TestRenderer.ReactTestInstance);
    const dlg = r.root.findByType("dialog");
    click(buttons(dlg, I.dlgGrant)[0] as TestRenderer.ReactTestInstance);
    await settle();
    expect(decide).toHaveBeenCalledWith(ID, "grant");
    expect(statusLine(r)).toBe(failText(code));
    expect(r.root.findAllByType("dialog").length).toBe(failEndsRequest(code) ? 0 : 1);
    expect(failEndsRequest(code)).toBe(code === 404 || code === 409 || code === 410);
  });
});

describe("failed decision, other cases", () => {
  it("a lost connection (status 0) and an unknown code say that nothing was decided", async () => {
    expect(failText(0)).toContain("Es wurde nichts entschieden");
    expect(failText(500)).toContain("Code 500");
    expect(failText(500)).toContain("Es wurde nichts entschieden");
  });
  it("the request disappears from the page when the reload no longer lists it", async () => {
    const { d } = setup(409);
    const r = mount(d);
    click(buttons(r.root, I.deny)[0] as TestRenderer.ReactTestInstance);
    await settle();
    expect(textOf(r.root)).toContain("mail.send_email");
    const gone = { ...d, inbox: { enabled: true, requests: [], invalid: 0, error: 0 } } as Dashboard;
    act(() => { r.update(<InboxPage d={gone} />); });
    expect(textOf(r.root)).not.toContain("mail.send_email");
    expect(textOf(r.root)).toContain(I.empty);
    expect(statusLine(r)).toContain("schon entschieden"); // the reason stays visible
  });
});
