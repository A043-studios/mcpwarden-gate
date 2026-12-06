// The one place that talks to the server. The token lives in this module's memory only (never in storage,
// a cookie or the address bar: takeCredential removes it from the fragment at once).
// A Transport is the seam for the development fixtures (src/mock, loaded only by the Vite dev server).
import { parseCredential, TOKEN_SHAPE, type Credential } from "./credential";
import { cleanInbox, validRequestId } from "./inbox";
import { validSid } from "./safe-href";
import type { ClientConfig, ClientsData, EventPage, Health, InboxRequest, Model, PolicyView, Stats, StatsParams } from "./types";
import { validateHealth, validateModel, validatePage, validatePolicy, validateStats } from "./validate";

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

/** POST with bearer token and optional extra headers. On non-ok, attaches `.body` if the response was JSON. */
export async function postJson(path: string, payload: unknown, extraHeaders?: Record<string, string>): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...FETCH_BASE, method: "POST",
      headers: { ...headers(), "Content-Type": "application/json", Accept: "application/json", ...extraHeaders },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new NetError(0);
  }
  if (!res.ok) {
    let errBody: unknown;
    try { errBody = await res.json(); } catch { throw new NetError(res.status); }
    throw Object.assign(new NetError(res.status), { body: errBody });
  }
  try { return await res.json(); } catch { throw new NetError(-1); }
}

/** DELETE with bearer token and optional extra headers. On non-ok, attaches `.body` if the response was JSON. */
export async function deleteJson(path: string, extraHeaders?: Record<string, string>): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...FETCH_BASE, method: "DELETE",
      headers: { ...headers(), Accept: "application/json", ...extraHeaders },
    });
  } catch {
    throw new NetError(0);
  }
  if (!res.ok) {
    let errBody: unknown;
    try { errBody = await res.json(); } catch { throw new NetError(res.status); }
    throw Object.assign(new NetError(res.status), { body: errBody });
  }
  try { return await res.json(); } catch { throw new NetError(-1); }
}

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

export type Decision = "grant" | "deny";
export type TransportType = "stdio" | "http" | "sse";
export interface AddServerArgs { command?: string[]; url?: string; sse_url?: string }

export interface GatewayUpdate {
  owner?: string;
  egress_allow?: string[];
  max_calls?: number;
  max_calls_per_tool?: number;
  initial_labels?: string[];
}

export interface ControlsUpdate {
  pinning?: boolean;
  least_privilege?: boolean;
  egress?: boolean;
  sanitise?: boolean;
  flow?: boolean;
  outbound_filter?: boolean;
  circuit_breaker?: boolean;
  approval?: "elicit" | "deny" | "stamp";
}

export type ToolEffect = "none" | "state" | "destructive" | "communication";

export interface ToolPolicy {
  effect?: ToolEffect;
  labels?: string[];
  recipient_args?: string[];
  path_args?: string[];
  owner_reply_ok?: boolean;
}

export interface Transport {
  model(): Promise<Model>;
  /** `signal` cancels the request (a newer one replaces it, or the page that needs it was left). */
  stats(p: StatsParams, signal?: AbortSignal): Promise<Stats>;
  health(): Promise<Health | null>;
  /** One page of the events of a session, by cursor (the index of the next row). */
  sessionPage(sid: string, cursor: number, limit: number): Promise<EventPage>;
  policy(): Promise<PolicyView>;
  /** The open requests of the inbox; a NetError(404) when the server runs without --inbox. */
  inbox(): Promise<{ requests: InboxRequest[]; invalid: number }>;
  /** The one request of this page that is not a GET. Called only from the click handler of a button. */
  decide(id: string, decision: Decision): Promise<void>;
  /** Append a server block to gateway.toml (only when config_editable). NetError(409) = already exists. */
  addServer(name: string, transport: TransportType, args: AddServerArgs, trust: "third_party" | "internal"): Promise<void>;
  /** Update [gateway] fields in gateway.toml. */
  updateGateway(fields: GatewayUpdate): Promise<void>;
  /** Update [controls] fields in gateway.toml. */
  updateControls(fields: ControlsUpdate): Promise<void>;
  /** Append a [profiles.NAME] block to gateway.toml. NetError(409) = already exists. */
  addProfile(name: string, allow: string[]): Promise<void>;
  /** Replace the allow list of an existing profile. NetError(404) = not found. */
  updateProfile(name: string, allow: string[]): Promise<void>;
  /** Replace a [servers.NAME] block (transport/url/trust), preserving tool subsections. NetError(404) = not found. */
  updateServer(name: string, transport: TransportType, args: AddServerArgs, trust: "third_party" | "internal"): Promise<void>;
  /** Remove a [servers.NAME] block (and all tool subsections). NetError(404) = not found. */
  deleteServer(name: string): Promise<void>;
  /** Remove a [profiles.NAME] block. NetError(404) = not found. */
  deleteProfile(name: string): Promise<void>;
  /** Append a [servers.SERVER.tools.TOOL] block. NetError(409) = already exists. */
  addToolPolicy(server: string, tool: string, policy: ToolPolicy): Promise<void>;
  /** Replace a [servers.SERVER.tools.TOOL] block. */
  updateToolPolicy(server: string, tool: string, policy: ToolPolicy): Promise<void>;
  /** Installed AI-client apps and whether they route through the gateway. */
  clients(): Promise<ClientsData>;
  /** Scan one arbitrary config file path and return its gateway-routing status. */
  checkClientPath(path: string): Promise<ClientConfig>;
  /** Load persisted custom-client entries from the backend sidecar file. NetError(404) = no --policy. */
  loadCustomClients(): Promise<{ id: string; name: string; description: string; configPath: string }[]>;
  /** Save the full custom-client list to the backend sidecar file. Best-effort; ignore errors in UI. */
  saveCustomClients(list: { id: string; name: string; description: string; configPath: string }[]): Promise<void>;
}

// ---- the approvals inbox (only with --inbox): the CSRF value of this server process, kept in memory
const CSRF_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;
let csrf = "";
let configCsrf = "";

async function getCsrf(): Promise<string> {
  if (csrf) return csrf;
  const r = await getJson("/api/v1/inbox/csrf");
  const v = r !== null && typeof r === "object" ? (r as { csrf?: unknown }).csrf : undefined;
  if (typeof v !== "string" || !CSRF_SHAPE.test(v)) throw new NetError(-1);
  csrf = v;
  return csrf;
}

async function postDecision(id: string, decision: Decision): Promise<void> {
  if (!validRequestId(id) || (decision !== "grant" && decision !== "deny")) throw new NetError(BAD);
  const value = await getCsrf();
  let res: Response;
  try {
    res = await fetch(`/api/v1/inbox/${id}/decision`, {
      ...FETCH_BASE, method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-MWG-CSRF": value, Accept: "application/json" },
      body: JSON.stringify({ decision }),
    });
  } catch {
    throw new NetError(0);
  }
  if (res.status === 403) csrf = ""; // the value may be stale (a restarted server): fetch it again next time
  if (!res.ok) throw new NetError(res.status);
}

async function configPost(path: string, body: Record<string, unknown>): Promise<void> {
  if (!configCsrf) {
    const r = await getJson("/api/v1/config/csrf");
    const v = r !== null && typeof r === "object" ? (r as { csrf?: unknown }).csrf : undefined;
    if (typeof v !== "string" || !CSRF_SHAPE.test(v)) throw new NetError(-1);
    configCsrf = v;
  }
  let res: Response;
  try {
    res = await fetch(path, {
      ...FETCH_BASE, method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-MWG-CSRF": configCsrf, Accept: "application/json" },
      body: JSON.stringify(body),
    });
  } catch { throw new NetError(0); }
  if (res.status === 403) configCsrf = "";
  if (!res.ok) throw new NetError(res.status);
}

export const realTransport: Transport = {
  async model() {
    const m = await getJson("/api/v1/model");
    if (validateModel(m) !== null) throw new NetError(BAD);
    return m as Model;
  },
  async stats(p, signal) {
    const s = await getJson(`/api/v1/stats?${statsQuery(p)}`, signal);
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
  async sessionPage(sid, cursor, limit) {
    if (!validSid(sid) || !Number.isInteger(cursor) || cursor < 0) throw new NetError(BAD);
    const p = await getJson(`/api/v1/sessions/${sid}?cursor=${cursor}&limit=${Math.min(500, Math.max(1, Math.floor(limit)))}`);
    if (validatePage(p) !== null) throw new NetError(BAD);
    return p as EventPage;
  },
  async policy() {
    const p = await getJson("/api/v1/policy");
    if (validatePolicy(p) !== null) throw new NetError(BAD);
    return p as PolicyView;
  },
  async inbox() {
    const body = await getJson("/api/v1/inbox");
    const clean = cleanInbox(body, performance.now());
    if (clean === null) throw new NetError(BAD);
    return clean;
  },
  decide: postDecision,
  async addServer(name, transport, args, trust) {
    await configPost("/api/v1/config/servers", { name, transport, trust, ...args });
  },
  async updateGateway(fields) {
    await configPost("/api/v1/config/gateway", fields as Record<string, unknown>);
  },
  async updateControls(fields) {
    await configPost("/api/v1/config/controls", fields as Record<string, unknown>);
  },
  async addProfile(name, allow) {
    await configPost("/api/v1/config/profiles", { name, allow });
  },
  async updateProfile(name, allow) {
    await configPost("/api/v1/config/profiles/update", { name, allow });
  },
  async updateServer(name, transport, args, trust) {
    await configPost("/api/v1/config/servers/update", { name, transport, trust, ...args });
  },
  async deleteServer(name) {
    await configPost("/api/v1/config/servers/delete", { name });
  },
  async deleteProfile(name) {
    await configPost("/api/v1/config/profiles/delete", { name });
  },
  async addToolPolicy(server, tool, policy) {
    await configPost("/api/v1/config/tools", { server, tool, ...policy });
  },
  async updateToolPolicy(server, tool, policy) {
    await configPost("/api/v1/config/tools/update", { server, tool, ...policy });
  },
  async clients() {
    const data = await getJson("/api/v1/clients");
    if (!data || typeof data !== "object" || !Array.isArray((data as { clients?: unknown }).clients))
      throw new NetError(BAD);
    return data as ClientsData;
  },
  async checkClientPath(path: string) {
    const data = await getJson(`/api/v1/clients/check?path=${encodeURIComponent(path)}`);
    const cfg = data && typeof data === "object" ? (data as { config?: unknown }).config : undefined;
    if (!cfg || typeof cfg !== "object") throw new NetError(BAD);
    return cfg as ClientConfig;
  },
  async loadCustomClients() {
    const data = await getJson("/api/v1/config/custom-clients");
    const list = data && typeof data === "object" ? (data as { clients?: unknown }).clients : undefined;
    if (!Array.isArray(list)) throw new NetError(BAD);
    return list as { id: string; name: string; description: string; configPath: string }[];
  },
  async saveCustomClients(list) {
    await configPost("/api/v1/config/custom-clients", { clients: list });
  },
};
