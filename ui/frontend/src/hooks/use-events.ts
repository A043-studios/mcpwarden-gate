// The events of sessions, loaded on demand: one session (the detail page) or the newest ones (the live feed).
// Data flow as in the first interface: the stream says "something changed" -> the model -> for the sessions on screen
// the events by cursor. A bucket is kept in a ref and the page redraws only when its signature changed.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { bucketSig, newBucket, syncBucket, type Bucket } from "@/lib/events";
import { validSid } from "@/lib/safe-href";
import type { EventRow, PolicyView, SessionRow } from "@/lib/types";

export const FEED_SESSIONS = 30; // sessions whose latest events make up the feed (more only on a click: loadMore)
export const FEED_PARALLEL = 6; // reads that run at the same time
export const FEED_TAIL = 200; // events loaded per session for the feed at first
export const FEED_KEEP = 300; // events per session that the feed uses

export interface Sessionful {
  sess: SessionRow | undefined;
  bucket: Bucket | null;
  /** Changes when the rows of the bucket changed (use it as a dependency). */
  sig: string;
}

/** The events of one session of the model, all of them (from the first row). */
export function useSessionEvents(d: Dashboard, sid: string): Sessionful {
  const rec = useRef<{ sid: string; epoch: number; bucket: Bucket } | null>(null);
  const [tick, setTick] = useState(0);
  const model = d.model;
  const { transport, fail } = d;
  const sess = model?.sessions.find((x) => x.sid === sid);

  // (re)create the bucket for another session or after the data epoch changed (rewritten log, new credential)
  if (rec.current === null || rec.current.sid !== sid || rec.current.epoch !== d.dataEpoch) {
    rec.current = { sid, epoch: d.dataEpoch, bucket: newBucket(0) };
  }
  const bucket = rec.current.bucket;

  useEffect(() => {
    if (!model || !validSid(sid)) return;
    const s = model.sessions.find((x) => x.sid === sid);
    if (!s) {
      if (!bucket.loaded) { bucket.loaded = true; setTick((t) => t + 1); }
      return;
    }
    if (bucket.modelEvents === s.events && !bucket.error) return;
    const before = bucketSig(bucket);
    void syncBucket(transport, sid, bucket, s.events)
      .catch((e: unknown) => fail(e))
      .finally(() => { if (bucketSig(bucket) !== before) setTick((t) => t + 1); });
  }, [model, transport, fail, sid, bucket]);

  return { sess, bucket, sig: `${bucketSig(bucket)}:${tick}` };
}

export interface FeedRow extends EventRow {
  sid: string;
  key: string;
}

/** The latest events over the newest sessions, newest first. */
export function useFeed(d: Dashboard): { rows: FeedRow[]; sids: SessionRow[]; error: boolean; loaded: boolean; total: number; loadMore(): void } {
  const buckets = useRef<{ epoch: number; map: Map<string, Bucket> }>({ epoch: d.dataEpoch, map: new Map() });
  const [tick, setTick] = useState(0);
  const [limit, setLimit] = useState(FEED_SESSIONS); // grows by FEED_SESSIONS per click, never on its own
  const model = d.model;
  const { transport, fail } = d;
  if (buckets.current.epoch !== d.dataEpoch) buckets.current = { epoch: d.dataEpoch, map: new Map() };

  const all = useMemo(
    () => (model ? model.sessions.filter((s) => validSid(s.sid)).sort((a, b) => (b.start_ts ?? 0) - (a.start_ts ?? 0)) : []),
    [model],
  );
  const newest = useMemo(() => all.slice(0, limit), [all, limit]);
  const loadMore = useCallback(() => setLimit((n) => n + FEED_SESSIONS), []);

  useEffect(() => {
    if (!model) return;
    const map = buckets.current.map;
    const keep = new Set(newest.map((s) => s.sid));
    for (const sid of Array.from(map.keys())) if (!keep.has(sid)) map.delete(sid);
    const jobs: (() => Promise<void>)[] = [];
    const before = new Map<string, string>();
    for (const s of newest) {
      let b = map.get(s.sid);
      if (!b) {
        b = newBucket(Number.isInteger(s.events) && s.events > 0 ? Math.max(0, s.events - FEED_TAIL) : 0);
        map.set(s.sid, b);
        before.set(s.sid, "");
      } else {
        before.set(s.sid, bucketSig(b));
      }
      if (b.modelEvents !== s.events || b.error) {
        const bucket = b;
        jobs.push(() => syncBucket(transport, s.sid, bucket, s.events).catch((e: unknown) => fail(e)));
      }
    }
    if (jobs.length === 0) return;
    let next = 0; // at most FEED_PARALLEL reads at a time (a long list of sessions is not asked for all at once)
    const worker = async () => { while (next < jobs.length) { const job = jobs[next]; next += 1; if (job) await job(); } };
    void Promise.allSettled(Array.from({ length: Math.min(FEED_PARALLEL, jobs.length) }, worker)).then(() => {
      let changed = false;
      for (const [sid, sig] of before) {
        const b = map.get(sid);
        if (b && bucketSig(b) !== sig) changed = true;
      }
      if (changed) setTick((t) => t + 1);
    });
  }, [model, newest, transport, fail]);

  const rows = useMemo(() => {
    const out: FeedRow[] = [];
    for (const s of newest) {
      const b = buckets.current.map.get(s.sid);
      if (!b) continue;
      for (let i = Math.max(0, b.events.length - FEED_KEEP); i < b.events.length; i += 1) {
        const e = b.events[i];
        if (e) out.push({ ...e, sid: s.sid, key: `${s.sid}:${e.anchor || i}` });
      }
    }
    out.sort((a, b) => (b.ts ?? -1) - (a.ts ?? -1) || (a.sid < b.sid ? 1 : a.sid > b.sid ? -1 : 0) || (b.seq ?? -1) - (a.seq ?? -1));
    return out;
    // tick says that a bucket changed; the buckets live in a ref
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [newest, tick, d.dataEpoch]);

  let error = false;
  let loaded = true;
  for (const b of buckets.current.map.values()) { if (b.error) error = true; if (!b.loaded) loaded = false; }
  return { rows, sids: newest, error, loaded, total: all.length, loadMore };
}

/** The policy, read once when a page needs it (the server reads it once at the start too); null while loading. */
export function usePolicy(d: Dashboard, enabled: boolean): PolicyView | { error: true } | null {
  const [state, setState] = useState<{ epoch: number; value: PolicyView | { error: true } } | null>(null);
  const started = useRef(-1);
  const { transport, fail, dataEpoch } = d;
  const ready = !!d.model;
  useEffect(() => {
    if (!enabled || !ready) return;
    if (started.current === dataEpoch) return;
    started.current = dataEpoch;
    const epoch = dataEpoch;
    void transport.policy()
      .then((value) => setState({ epoch, value }))
      .catch((e: unknown) => { fail(e); setState({ epoch, value: { error: true } }); });
  }, [enabled, ready, transport, dataEpoch, fail]);
  return state && state.epoch === d.dataEpoch ? state.value : null;
}
