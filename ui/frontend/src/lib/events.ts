// The events of one session, read page by page by cursor (the index of the next row, not the seq: a log can repeat
// or garble seq). Port of the paging of the first interface (app.js pull, logic.js pageStep).
import { NetError, BAD, type Transport } from "./api";
import { validAnchor } from "./safe-href";
import type { EventRow } from "./types";
import { validatePage } from "./validate";

const SEQ_OK = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 1e9;
const str = (v: unknown): string => (typeof v === "string" ? v : v === null || v === undefined ? "" : String(v));
const labels = (v: unknown): string[] | null => (Array.isArray(v) ? v.map(str) : null);
const fin = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

const durMs = (v: unknown): number | null =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 1e9 ? v : null;

export function cleanEvent(raw: unknown): EventRow {
  const x = raw !== null && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  return {
    seq: SEQ_OK(x.seq) ? x.seq : null,
    anchor: validAnchor(x.anchor) ? x.anchor : "",
    ts: fin(x.ts),
    rel_ms: fin(x.rel_ms),
    kind: str(x.kind),
    group: str(x.group),
    label: str(x.label),
    tool: str(x.tool),
    outcome: str(x.outcome),
    control: str(x.control),
    reason: str(x.reason),
    labels: labels(x.labels),
    labels_before: labels(x.labels_before),
    mode: str(x.mode),
    duration_ms: durMs(x.duration_ms),
  };
}

export interface Step {
  cursor: number;
  more: boolean;
  error: boolean;
}

/** One step of reading by cursor. `error` when the answer cannot be used or a page that says "more" brings no
 * progress (the client would stand still). */
export function pageStep(cursor: number, page: unknown): Step {
  const p = page !== null && typeof page === "object" ? (page as Record<string, unknown>) : null;
  const n = p ? p.next_cursor : undefined;
  if (p === null || typeof n !== "number" || !Number.isInteger(n) || n < 0 || !Array.isArray(p.events)) return { cursor, more: false, error: true };
  const more = p.truncated === true;
  if (more && n <= cursor) return { cursor, more: false, error: true };
  return { cursor: n, more, error: false };
}

export interface Bucket {
  id: number;
  events: EventRow[];
  seen: Set<string>;
  cursor: number;
  loaded: boolean;
  error: boolean;
  modelEvents: number; // the `events` count of the model when this bucket was last read to the end (-1: never)
  busy: boolean; // a read is running (a second one would race on the cursor)
  pending: number | null; // the model said something newer while a read was running
}

let ids = 0;
export function newBucket(cursor: number): Bucket {
  ids += 1;
  return { id: ids, events: [], seen: new Set(), cursor, loaded: false, error: false, modelEvents: -1, busy: false, pending: null };
}

const PAGE_LIMIT = 500;
const MAX_PAGES = 6;

/** Reads the pages of one session. true when it got to the end; false when a page brought no progress or could not be
 * used (the bucket says so and the next refresh tries again). Throws NetError for anything but a 404. */
export async function pullBucket(transport: Transport, sid: string, bucket: Bucket, modelEvents: number): Promise<boolean> {
  try {
    for (let i = 0; i < MAX_PAGES; i += 1) {
      const page = await transport.sessionPage(sid, bucket.cursor, PAGE_LIMIT);
      if (validatePage(page) !== null) throw new NetError(BAD);
      const step = pageStep(bucket.cursor, page);
      for (const raw of page.events) {
        const e = cleanEvent(raw);
        if (e.anchor && bucket.seen.has(e.anchor)) continue; // never twice
        if (e.anchor) bucket.seen.add(e.anchor);
        bucket.events.push(e);
      }
      if (step.error) { bucket.error = true; return false; }
      bucket.cursor = step.cursor;
      bucket.loaded = true;
      if (!step.more) { bucket.error = false; bucket.modelEvents = modelEvents; return true; }
    }
    bucket.error = false;
    bucket.modelEvents = modelEvents;
    return true;
  } catch (e) {
    bucket.error = true;
    if (e instanceof NetError && e.status === 404) { bucket.loaded = true; return false; }
    throw e;
  }
}

/** `pullBucket`, one at a time per bucket: a hint that arrives during a read is remembered and read afterwards. */
export async function syncBucket(transport: Transport, sid: string, bucket: Bucket, modelEvents: number): Promise<void> {
  if (bucket.busy) { bucket.pending = modelEvents; return; }
  bucket.busy = true;
  try {
    let target = modelEvents;
    for (;;) {
      bucket.pending = null;
      await pullBucket(transport, sid, bucket, target);
      if (bucket.pending === null) break;
      target = bucket.pending;
    }
  } finally {
    bucket.busy = false;
  }
}

/** What a view needs to know to redraw: changes when rows, state or error changed. */
export function bucketSig(b: Bucket): string {
  const last = b.events.length ? b.events[b.events.length - 1]?.anchor : "";
  return `${b.id}:${b.events.length}:${last}:${b.loaded ? 1 : 0}:${b.error ? 1 : 0}`;
}
