// State and data flow of the dashboard: credential -> model + stats -> stream hints -> refetch.
// The model (chain, sessions) and the statistics (numbers of the chosen range) are separate requests, so a server
// without /api/v1/stats still shows the chain status and the sessions.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BAD, NetError, hasToken, realTransport, redeemCode, takeCredential, type Transport } from "@/lib/api";
import { defaultBucket, fitBucket, resolveRange, type RangeChoice, type Resolved } from "@/lib/range";
import { startStream } from "@/lib/stream";
import type { Bucket, ConnState, Health, Model, Stats } from "@/lib/types";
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
  inboxPending: number | null; // null: no inbox (the server runs without --inbox)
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
}

const failure = (e: unknown): Failure => ({ status: e instanceof NetError ? e.status : -1 });

export function useDashboard(transport: Transport = realTransport, mock = false): Dashboard {
  const [conn, setConn] = useState<ConnState>("connecting");
  const [retryAt, setRetryAt] = useState(0);
  const [fatal, setFatal] = useState<string | null>(null);
  const [model, setModel] = useState<Model | null>(null);
  const [modelError, setModelError] = useState<Failure | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [statsError, setStatsError] = useState<Failure | null>(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [readErrors, setReadErrors] = useState(0);
  const [inboxPending, setInboxPending] = useState<number | null>(null);
  const [range, setRange] = useState<RangeChoice>({ kind: "preset", preset: "7d" });
  const [bucketPref, setBucketPref] = useState<Bucket | null>(null);
  const [profile, setProfile] = useState("");
  const [ready, setReady] = useState(mock);
  const [epoch, setEpoch] = useState(0); // a new credential
  const [nonce, setNonce] = useState(0); // bumped by every stream hint and by reload()

  const firstTs = typeof model?.summary.first_ts === "number" ? model.summary.first_ts : null;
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
        setReady(true);
        setEpoch((e) => e + 1);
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
        if (hint.inbox) setInboxPending(hint.inbox.pending);
        setNonce((n) => n + 1);
      },
    });
    return () => s.stop();
  }, [ready, mock, epoch]);
  useEffect(() => { if (mock) setConn("connected"); }, [mock]);

  // ---- model
  const modelSeq = useRef(0);
  useEffect(() => {
    if (!ready) return;
    const my = ++modelSeq.current;
    void (async () => {
      try {
        const [m, health] = await Promise.all([transport.model(), transport.health()]);
        if (my !== modelSeq.current) return;
        applyHealth(health, setReadErrors);
        setModel(m);
        setModelError(null);
      } catch (e) {
        if (my !== modelSeq.current) return;
        if (e instanceof NetError && e.status === 401) { setConn("unauthorized"); setFatal(de.states.unauthorized); return; }
        if (e instanceof NetError && e.status === BAD) setModel(null); // nothing of an unreadable answer is shown
        setModelError(failure(e));
      }
    })();
  }, [ready, transport, nonce, epoch]);

  // ---- stats (own request: another range or profile does not reload the model)
  const statsSeq = useRef(0);
  useEffect(() => {
    if (!ready) return;
    const my = ++statsSeq.current;
    setStatsLoading(true);
    const r = resolveRange(range, Date.now() / 1000, firstTs); // the clock is read here, at every request
    const b = effBucket(r);
    setResolved(r);
    setBucketEff(b);
    void (async () => {
      try {
        const s = await transport.stats({ from: r.from, to: r.to, bucket: b, profile });
        if (my !== statsSeq.current) return;
        setStats(s);
        setStatsError(null);
      } catch (e) {
        if (my !== statsSeq.current) return;
        if (e instanceof NetError && e.status === BAD) setStats(null);
        setStatsError(failure(e));
      } finally {
        if (my === statsSeq.current) setStatsLoading(false);
      }
    })();
    // effBucket reads only bucketPref (listed) and the range just computed
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, transport, range, bucketPref, profile, nonce, firstTs, epoch]);

  const profiles = useMemo(() => {
    const set = new Set<string>();
    for (const s of model?.sessions ?? []) if (s.profile) set.add(s.profile);
    for (const p of stats?.profiles ?? []) set.add(p);
    return Array.from(set).sort();
  }, [model, stats]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  return {
    conn, retryAt, fatal, model, modelError, stats, statsError, statsLoading, readErrors, inboxPending,
    range, setRange, resolved, bucket, bucketPref, setBucket: setBucketPref, profile, setProfile, profiles, reload,
  };
}

function applyHealth(h: Health | null, setReadErrors: (f: (n: number) => number) => void): void {
  if (h && Number.isInteger(h.read_errors)) setReadErrors((n) => Math.max(n, h.read_errors ?? 0));
}
