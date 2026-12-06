// State and data flow of the dashboard: credential -> model + stats -> stream hints -> refetch.
// The model (chain, sessions) and the statistics (numbers of the chosen range) are separate requests, so a server
// without /api/v1/stats still shows the chain status and the sessions.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BAD, NetError, hasToken, realTransport, redeemCode, takeCredential, type Transport } from "@/lib/api";
import { checkManageEnabled } from "@/lib/manage";
import { defaultBucket, defaultPreset, fitBucket, resolveRange, type RangeChoice, type Resolved } from "@/lib/range";
import { startStream } from "@/lib/stream";
import { stableSig } from "@/lib/own";
import type { Bucket, ConnState, Health, InboxState, Model, Stats } from "@/lib/types";
import { de } from "@/i18n/de";

export interface Failure {
  status: number; // HTTP status, 0 = no connection, -1 = not JSON, BAD = unreadable shape
}

export interface Dashboard {
  conn: ConnState;
  retryAt: number;
  fatal: string | null; // no credential at all
  model: Model | null;
  modelError: Failure | null;
  stats: Stats | null;
  statsError: Failure | null;
  statsLoading: boolean;
  readErrors: number;
  inbox: InboxState; // enabled only when the server runs with --inbox
  configEditable: boolean; // true when server was started with --policy (TOML writes enabled)
  transport: Transport;
  /** Rises with every stream hint and with reload(): data that is read on demand (events, policy) reads again. */
  version: number;
  /** Rises when the log was rewritten or a new credential came: what was loaded before is forgotten. */
  dataEpoch: number;
  /** Anything that went wrong with a request made outside this hook: a 401 ends in the "no valid token" state. */
  fail(e: unknown): void;
  range: RangeChoice;
  setRange(r: RangeChoice): void;
  resolved: Resolved;
  bucket: Bucket;
  bucketPref: Bucket | null;
  setBucket(b: Bucket): void;
  profile: string;
  setProfile(p: string): void;
  profiles: string[];
  reload(): void;
  /** True when the server runs with --manage (the write layer is active). */
  manageEnabled: boolean;
  /** Unix ms of the last stream hint (0 = never received). */
  lastHintAt: number;
}

const failure = (e: unknown): Failure => ({ status: e instanceof NetError ? e.status : -1 });

/** The statistics are asked for at most this often because of stream hints (a burst counts as one: the last). A change of
 * the range, the profile or the bucket is asked at once. The server also serves an answer younger than 2 s again. */
export const STATS_MIN_GAP_MS = 3000;

/** `statsOn`: the view that shows the statistics is open; leaving it cancels the running request and the waiting one. */
export function useDashboard(transport: Transport = realTransport, mock = false, statsOn = true): Dashboard {
  const [conn, setConn] = useState<ConnState>("connecting");
  const [retryAt, setRetryAt] = useState(0);
  const [fatal, setFatal] = useState<string | null>(null);
  const [model, setModel] = useState<Model | null>(null);
  const [modelError, setModelError] = useState<Failure | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [statsError, setStatsError] = useState<Failure | null>(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [readErrors, setReadErrors] = useState(0);
  const [configEditable, setConfigEditable] = useState(false);
  const [inbox, setInbox] = useState<InboxState>({ enabled: false, requests: [], invalid: 0, error: 0 });
  // the stream says it: with --inbox every hint carries {inbox: {pending}}. Without it the page never asks (a 404 would
  // show up as an error line in the browser console)
  const inboxOn = useRef(false);
  const [dataEpoch, setDataEpoch] = useState(0);
  const [range, setRangeState] = useState<RangeChoice>({ kind: "preset", preset: "7d" });
  const rangeSettled = useRef(false); // true once the person chose a range or the default was judged against the log
  const setRange = useCallback((r: RangeChoice) => { rangeSettled.current = true; setRangeState(r); }, []);
  const [bucketPref, setBucketPref] = useState<Bucket | null>(null);
  const [profile, setProfile] = useState("");
  const [ready, setReady] = useState(mock);
  const [epoch, setEpoch] = useState(0); // a new credential
  const [nonce, setNonce] = useState(0); // bumped by every stream hint and by reload()
  const [manageEnabled, setManageEnabled] = useState(false);
  const [lastHintAt, setLastHintAt] = useState(0);

  const firstTs = typeof model?.summary.first_ts === "number" ? model.summary.first_ts : null;
  // the first model decides the default range once: a log whose newest record is old would open on an empty overview
  const lastTs = typeof model?.summary.last_ts === "number" ? model.summary.last_ts : null;
  useEffect(() => {
    if (rangeSettled.current || !model) return;
    rangeSettled.current = true;
    const preset = defaultPreset(lastTs, Date.now() / 1000);
    if (preset !== "7d") setRangeState({ kind: "preset", preset });
  }, [model, lastTs]);
  const effBucket = (r: Resolved) => fitBucket(r.from, r.to, bucketPref ?? defaultBucket(r.from, r.to));
  const [resolved, setResolved] = useState<Resolved>(() => resolveRange(range, Date.now() / 1000, null));
  const [bucket, setBucketEff] = useState<Bucket>(() => effBucket(resolved));

  // ---- credential (a token or a one-time code from the address; nothing is stored)
  useEffect(() => {
    if (mock) return;
    let alive = true;
    void (async () => {
      const cred = takeCredential();
      if (cred && cred.kind === "c" && !(await redeemCode(cred.value))) {
        if (alive) { setFatal(de.states.badCode); setConn("unauthorized"); }
        return;
      }
      if (!hasToken()) {
        if (alive) { setFatal(de.states.noToken); setConn("unauthorized"); }
        return;
      }
      if (alive) setReady(true);
    })();
    const onHash = () => {
      // a new URL pasted while the page is open: forget what was loaded with the old credential and start again
      const cred = takeCredential();
      if (!cred) return;
      void (async () => {
        if (cred.kind === "c" && !(await redeemCode(cred.value))) { setFatal(de.states.badCode); setConn("unauthorized"); return; }
        setFatal(null); setModel(null); setStats(null); setModelError(null); setStatsError(null); setConn("connecting");
        setInbox({ enabled: false, requests: [], invalid: 0, error: 0 });
        inboxOn.current = false;
        modelSig.current = "";
        setReady(true);
        setEpoch((e) => e + 1);
        setDataEpoch((e) => e + 1);
      })();
    };
    window.addEventListener("hashchange", onHash);
    return () => { alive = false; window.removeEventListener("hashchange", onHash); };
  }, [mock]);

  // ---- stream: hints only
  useEffect(() => {
    if (!ready || mock) return;
    const s = startStream({
      state: (name, ms) => { setConn(name); setRetryAt(ms ? Date.now() + ms : 0); },
      hint: (hint) => {
        if (typeof hint.read_errors === "number") setReadErrors((n) => Math.max(n, hint.read_errors ?? 0));
        if (hint.inbox) inboxOn.current = true;
        if (hint.rewritten) setDataEpoch((e) => e + 1);
        setLastHintAt(Date.now());
        setNonce((n) => n + 1);
      },
    });
    return () => s.stop();
  }, [ready, mock, epoch]);
  useEffect(() => { if (mock) setConn("connected"); }, [mock]);

  // ---- model (a model that did not change is not set again: the pages keep their focus, scroll and open details)
  const modelSeq = useRef(0);
  const modelSig = useRef("");
  useEffect(() => {
    if (!ready) return;
    const my = ++modelSeq.current;
    void (async () => {
      try {
        const [m, health] = await Promise.all([transport.model(), transport.health()]);
        if (my !== modelSeq.current) return;
        applyHealth(health, setReadErrors, setConfigEditable);
        const sig = stableSig(m);
        if (sig !== modelSig.current) { modelSig.current = sig; setModel(m); }
        setModelError(null);
      } catch (e) {
        if (my !== modelSeq.current) return;
        if (e instanceof NetError && e.status === 401) { setConn("unauthorized"); setFatal(de.states.unauthorized); return; }
        if (e instanceof NetError && e.status === BAD) { modelSig.current = ""; setModel(null); } // nothing of an unreadable answer is shown
        setModelError(failure(e));
      }
    })();
  }, [ready, transport, nonce, epoch]);

  // ---- manage write layer (exists only with --manage: 404 means read-only)
  useEffect(() => {
    if (!ready) return;
    void checkManageEnabled().then(setManageEnabled);
  }, [ready, epoch]);

  // ---- the approvals inbox (exists only with --inbox: a 404 means "not switched on" and nothing of it is shown)
  const inboxSeq = useRef(0);
  useEffect(() => {
    if (!ready) return;
    if (!inboxOn.current) return;
    const my = ++inboxSeq.current;
    void (async () => {
      try {
        const r = await transport.inbox();
        if (my !== inboxSeq.current) return;
        inboxOn.current = true;
        setInbox({ enabled: true, requests: r.requests, invalid: r.invalid, error: 0 });
      } catch (e) {
        if (my !== inboxSeq.current) return;
        if (e instanceof NetError && e.status === 404) { inboxOn.current = false; setInbox({ enabled: false, requests: [], invalid: 0, error: 0 }); return; }
        if (e instanceof NetError && e.status === 401) { setConn("unauthorized"); setFatal(de.states.unauthorized); return; }
        setInbox((old) => ({ ...old, error: e instanceof NetError ? e.status : -1 }));
      }
    })();
  }, [ready, transport, nonce, epoch]);

  const fail = useCallback((e: unknown) => {
    if (e instanceof NetError && e.status === 401) { setConn("unauthorized"); setFatal(de.states.unauthorized); }
  }, []);

  // ---- stats (own request: another range or profile does not reload the model). Another set of parameters asks at once;
  // a stream hint asks at most every STATS_MIN_GAP_MS (the last hint of a burst counts); a newer request cancels the one
  // that is running, and leaving the view (statsOn false) or the page cancels everything.
  const statsSeq = useRef(0);
  const statsAt = useRef(0); // when the last request started
  const statsWait = useRef<ReturnType<typeof setTimeout> | null>(null);
  const statsRun = useRef<() => void>(() => undefined);
  useEffect(() => {
    if (!ready || !statsOn) return;
    let ctl: AbortController | null = null;
    const run = () => {
      if (statsWait.current !== null) { clearTimeout(statsWait.current); statsWait.current = null; }
      ctl?.abort();
      const mine = new AbortController();
      ctl = mine;
      statsAt.current = Date.now();
      const my = ++statsSeq.current;
      setStatsLoading(true);
      const r = resolveRange(range, Date.now() / 1000, firstTs); // the clock is read here, at every request
      const b = effBucket(r);
      setResolved(r);
      setBucketEff(b);
      void (async () => {
        try {
          const s = await transport.stats({ from: r.from, to: r.to, bucket: b, profile }, mine.signal);
          if (my !== statsSeq.current || mine.signal.aborted) return;
          setStats(s);
          setStatsError(null);
        } catch (e) {
          if (my !== statsSeq.current || mine.signal.aborted) return;
          if (e instanceof NetError && e.status === BAD) setStats(null);
          setStatsError(failure(e));
        } finally {
          if (my === statsSeq.current) setStatsLoading(false);
        }
      })();
    };
    statsRun.current = run;
    run();
    return () => {
      statsRun.current = () => undefined;
      if (statsWait.current !== null) { clearTimeout(statsWait.current); statsWait.current = null; }
      ctl?.abort();
      statsSeq.current += 1; // whatever is still running is no longer awaited
    };
    // effBucket reads only bucketPref (listed) and the range just computed
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, statsOn, transport, range, bucketPref, profile, firstTs, epoch]);

  // a stream hint (or reload): ask again, but not more often than every STATS_MIN_GAP_MS
  const hintSeen = useRef(0);
  useEffect(() => {
    if (nonce === hintSeen.current) return;
    hintSeen.current = nonce;
    const wait = statsAt.current + STATS_MIN_GAP_MS - Date.now();
    if (wait <= 0) { statsRun.current(); return; }
    if (statsWait.current === null) statsWait.current = setTimeout(() => { statsWait.current = null; statsRun.current(); }, wait);
  }, [nonce]);

  const profiles = useMemo(() => {
    const set = new Set<string>();
    for (const s of model?.sessions ?? []) if (s.profile) set.add(s.profile);
    for (const p of stats?.profiles ?? []) set.add(p);
    return Array.from(set).sort();
  }, [model, stats]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  return {
    conn, retryAt, fatal, model, modelError, stats, statsError, statsLoading, readErrors, configEditable, inbox, transport, version: nonce, dataEpoch, fail,
    range, setRange, resolved, bucket, bucketPref, setBucket: setBucketPref, profile, setProfile, profiles, reload, manageEnabled, lastHintAt,
  };
}

function applyHealth(h: Health | null, setReadErrors: (f: (n: number) => number) => void, setConfigEditable: (v: boolean) => void): void {
  if (h && Number.isInteger(h.read_errors)) setReadErrors((n) => Math.max(n, h.read_errors ?? 0));
  if (h?.config_editable) setConfigEditable(true);
}
