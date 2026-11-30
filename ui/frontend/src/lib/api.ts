// The one place that talks to the server. The token lives in this module's memory only (never in storage,
// a cookie or the address bar: takeCredential removes it from the fragment at once).
// A Transport is the seam for the development fixtures (src/mock, loaded only by the Vite dev server).
import { parseCredential, TOKEN_SHAPE, type Credential } from "./credential";
import type { Health, Model, Stats, StatsParams } from "./types";
import { validateHealth, validateModel, validateStats } from "./validate";

let token = "";

export function hasToken(): boolean {
  return token !== "";
}

/** Takes "#t=" or "#c=" from the address and removes the whole fragment from the address bar. */
export function takeCredential(): Credential | null {
  const cred = parseCredential(window.location.hash);
  if (cred === null) return null;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  if (cred.kind === "t") token = cred.value;
  return cred;
}

export class NetError extends Error {
  status: number;
  constructor(status: number) {
    super("net");
    this.status = status;
  }
}
/** NetError status of an answer that is JSON but not what the page reads. */
export const BAD = -2;

function headers(): Record<string, string> {
  return { Authorization: `Bearer ${token}`, Accept: "application/json" };
}

/** Request init for the event stream (the built-in event-source class cannot send a header). */
export function streamInit(signal: AbortSignal): RequestInit {
  return { headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" }, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal };
}

const FETCH_BASE = { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" } as const;

export async function getJson(path: string, signal?: AbortSignal): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(path, { ...FETCH_BASE, headers: headers(), signal: signal ?? null });
  } catch {
    throw new NetError(0);
  }
  if (!res.ok) throw new NetError(res.status);
  try {
    return await res.json();
  } catch {
    throw new NetError(-1); // not JSON: broken, not retried in a loop
  }
}

/** Trades the one-time code for the token (the one endpoint that needs no bearer token). */
export async function redeemCode(code: string): Promise<boolean> {
  try {
    const res = await fetch("/api/v1/handoff", { ...FETCH_BASE, headers: { "X-Handoff": code, Accept: "application/json" } });
    if (!res.ok) return false;
    const body: unknown = await res.json();
    const t = body && typeof body === "object" ? (body as { token?: unknown }).token : undefined;
    if (typeof t !== "string" || !TOKEN_SHAPE.test(t)) return false;
    token = t;
    return true;
  } catch {
    return false;
  }
}

export function statsQuery(p: StatsParams): string {
  const q = new URLSearchParams();
  q.set("from", String(Math.floor(p.from)));
  q.set("to", String(Math.floor(p.to)));
  q.set("bucket", p.bucket);
  if (p.profile) q.set("profile", p.profile);
  return q.toString();
}

export interface Transport {
  model(): Promise<Model>;
  stats(p: StatsParams): Promise<Stats>;
  health(): Promise<Health | null>;
}

export const realTransport: Transport = {
  async model() {
    const m = await getJson("/api/v1/model");
    if (validateModel(m) !== null) throw new NetError(BAD);
    return m as Model;
  },
  async stats(p) {
    const s = await getJson(`/api/v1/stats?${statsQuery(p)}`);
    if (validateStats(s) !== null) throw new NetError(BAD);
    return s as Stats;
  },
  async health() {
    try {
      const h = await getJson("/api/v1/health");
      return validateHealth(h) ? h : null;
    } catch {
      return null;
    }
  },
};
