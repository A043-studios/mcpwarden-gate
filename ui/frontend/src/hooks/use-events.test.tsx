// Review V9: the live page loads the events of the 30 newest sessions, and more only when asked (a click).
import TestRenderer, { act } from "react-test-renderer";
import { describe, expect, it, vi } from "vitest";
import { FEED_SESSIONS, useFeed } from "@/hooks/use-events";
import type { Dashboard } from "@/hooks/use-dashboard";
import type { Transport } from "@/lib/api";
import { de } from "@/i18n/de";
import { LivePage } from "@/pages/live";
import { buttons, textOf } from "@/test/helpers";

const sid = (i: number) => i.toString(16).padStart(16, "0");

function world(n: number) {
  const sessions = Array.from({ length: n }, (_, i) => ({ sid: sid(i + 1), start_ts: 1_700_000_000 + i, events: 3, state: "ended", profile: "p" }));
  const page = { events: [], next_cursor: 0, truncated: false };
  const sessionPage = vi.fn(() => Promise.resolve(page));
  const d = { model: { sessions, summary: {} }, transport: { sessionPage } as unknown as Transport, fail: vi.fn(), dataEpoch: 0, version: 0 } as unknown as Dashboard;
  return { d, sessionPage, sessions };
}

const settle = async () => { await act(async () => { await new Promise((r) => setTimeout(r, 20)); }); };

describe("the live feed", () => {
  it("reads only the 30 newest sessions out of 500, with a limited number of requests at once", async () => {
    const { d, sessionPage } = world(500);
    let feed!: ReturnType<typeof useFeed>;
    function H() { feed = useFeed(d); return null; }
    let r!: TestRenderer.ReactTestRenderer;
    act(() => { r = TestRenderer.create(<H />); });
    await settle();
    const sids = new Set(sessionPage.mock.calls.map((c) => (c as unknown as [string])[0]));
    expect(sids.size).toBe(FEED_SESSIONS);
    expect(FEED_SESSIONS).toBe(30);
    expect(feed.sids).toHaveLength(30);
    expect(feed.total).toBe(500);
    expect(sids.has(sid(500))).toBe(true);          // the newest
    expect(sids.has(sid(1))).toBe(false);           // the oldest
    act(() => { r.unmount(); });
  });

  it("loads 30 more only on a click of loadMore", async () => {
    const { d, sessionPage } = world(100);
    let feed!: ReturnType<typeof useFeed>;
    function H() { feed = useFeed(d); return null; }
    let r!: TestRenderer.ReactTestRenderer;
    act(() => { r = TestRenderer.create(<H />); });
    await settle();
    const before = new Set(sessionPage.mock.calls.map((c) => (c as unknown as [string])[0])).size;
    await settle();
    expect(new Set(sessionPage.mock.calls.map((c) => (c as unknown as [string])[0])).size).toBe(before); // nothing on its own
    act(() => { feed.loadMore(); });
    await settle();
    expect(feed.sids).toHaveLength(60);
    expect(new Set(sessionPage.mock.calls.map((c) => (c as unknown as [string])[0])).size).toBe(60);
    act(() => { feed.loadMore(); feed.loadMore(); feed.loadMore(); });
    await settle();
    expect(feed.sids).toHaveLength(100);             // never more than there are
    act(() => { r.unmount(); });
  });

  it("the page says how many sessions it shows and offers the button only while there are more", async () => {
    const { d } = world(100);
    let r!: TestRenderer.ReactTestRenderer;
    act(() => { r = TestRenderer.create(<LivePage d={d} />); });
    await settle();
    const text = textOf(r.root);
    expect(text).toContain(de.live.sessionsNote(30, 100));
    const more = buttons(r.root, de.live.loadMoreSessions);
    expect(more).toHaveLength(1);
    act(() => { (more[0]?.props as { onClick(): void }).onClick(); });
    await settle();
    expect(textOf(r.root)).toContain(de.live.sessionsNote(60, 100));
    act(() => { r.unmount(); });

    const small = world(5);
    act(() => { r = TestRenderer.create(<LivePage d={small.d} />); });
    await settle();
    expect(buttons(r.root, de.live.loadMoreSessions)).toHaveLength(0);
    expect(textOf(r.root)).toContain(de.live.sessionsNote(5, 5));
    act(() => { r.unmount(); });
  });
});

describe("requests of the feed are bounded", () => {
  it("never more than 6 reads run at the same time", async () => {
    const { d } = world(100);
    let running = 0;
    let peak = 0;
    const slow = vi.fn(() => { running += 1; peak = Math.max(peak, running); return new Promise((res) => setTimeout(() => { running -= 1; res({ events: [], next_cursor: 0, truncated: false }); }, 5)); });
    (d.transport as { sessionPage: unknown }).sessionPage = slow;
    function H() { useFeed(d); return null; }
    let r!: TestRenderer.ReactTestRenderer;
    act(() => { r = TestRenderer.create(<H />); });
    await act(async () => { await new Promise((res) => setTimeout(res, 120)); });
    expect(slow).toHaveBeenCalled();
    expect(peak).toBeLessThanOrEqual(6);
    act(() => { r.unmount(); });
  });
});
