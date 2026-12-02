// Manage API: talks to the manage endpoints (requires --manage on the server).
// Token lives in lib/api; manage CSRF is kept here (separate from inbox CSRF).
// Spec: docs/SPEC-manage.md sections 6.1, 6.2, 4.2, 10.2.
import { getJson, postJson, deleteJson, NetError } from "./api";

const CSRF_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;
const ID_RE = /^[0-9a-f]{32}$/;

// ---- Types (mirror of manage_types.py Proposal / ApplyResult / Escalation)

export interface Change {
  kind: string;
  severity: string;
  path: string;
  old: unknown;
  new: unknown;
  note?: string;
}

export interface Proposal {
  id: string;
  base_sha256: string;
  new_sha256: string;
  changes: readonly Change[];
  notes: readonly Record<string, unknown>[];
  widening: boolean;
  unrated: boolean;
  display_sha256: string;
  confirm: string;        // "click" | "terminal"
  confirm_reason: string; // "policy" | "escalation"
  expires_in_s: number;
  command?: string | null;
}

export interface EscalationState {
  n: number;
  z: number | null;
}

export interface ManageState {
  policy_sha256: string;
  proposals: readonly Proposal[];
  manage_confirm: string;
  manage_escalate_after: number;
  escalation: EscalationState;
}

export interface ApplyResult {
  new_sha256: string;
  log: string;
}

// ---- CSRF (separate cache from inbox CSRF)

let csrfManage = "";

async function getCsrfManage(): Promise<string> {
  if (csrfManage) return csrfManage;
  const r = await getJson("/api/v1/manage/csrf");
  const v = r !== null && typeof r === "object" ? (r as { csrf?: unknown }).csrf : undefined;
  if (typeof v !== "string" || !CSRF_SHAPE.test(v)) throw new NetError(-1);
  csrfManage = v;
  return csrfManage;
}

async function managePost(path: string, payload: unknown): Promise<unknown> {
  const csrf = await getCsrfManage();
  try {
    return await postJson(path, payload, { "X-MWG-CSRF": csrf });
  } catch (e) {
    if (e instanceof NetError && e.status === 403) csrfManage = "";
    throw e;
  }
}

async function manageDelete(path: string): Promise<unknown> {
  const csrf = await getCsrfManage();
  try {
    return await deleteJson(path, { "X-MWG-CSRF": csrf });
  } catch (e) {
    if (e instanceof NetError && e.status === 403) csrfManage = "";
    throw e;
  }
}

// ---- Canonical JSON (matches Python json.dumps(ensure_ascii=True, sort_keys=True, separators=(',',':')))
// Used by computeDisplaySha256: the browser must reproduce exactly what the server hashed.

function canonicalJsonString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += '\\\\';
    else if (code === 0x08) out += '\\b';
    else if (code === 0x0c) out += '\\f';
    else if (code === 0x0a) out += '\\n';
    else if (code === 0x0d) out += '\\r';
    else if (code === 0x09) out += '\\t';
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else if (code >= 0x80) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += s[i];
  }
  return out + '"';
}

function canonicalJson(val: unknown): string {
  if (val === null || val === undefined) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") return String(val);
  if (typeof val === "string") return canonicalJsonString(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalJson).join(",") + "]";
  if (typeof val === "object") {
    const o = val as Record<string, unknown>;
    const keys = Object.keys(o).sort();
    return "{" + keys.map((k) => canonicalJsonString(k) + ":" + canonicalJson(o[k])).join(",") + "}";
  }
  return "null";
}

/** SHA-256 of canonical({v:1, base_sha256, new_sha256, changes, notes}) — must equal the server's display_sha256. */
export async function computeDisplaySha256(p: Proposal): Promise<string> {
  const obj = { v: 1, base_sha256: p.base_sha256, new_sha256: p.new_sha256, changes: p.changes, notes: p.notes };
  const encoded = new TextEncoder().encode(canonicalJson(obj));
  const hashBuf = await crypto.subtle.digest("SHA-256", encoded);
  return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- Validation helpers

function validId(id: unknown): id is string {
  return typeof id === "string" && ID_RE.test(id);
}

function extractProposal(raw: unknown): Proposal | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (!validId(o["id"])) return null;
  if (typeof o["base_sha256"] !== "string" || typeof o["new_sha256"] !== "string") return null;
  if (!Array.isArray(o["changes"]) || !Array.isArray(o["notes"])) return null;
  if (typeof o["widening"] !== "boolean" || typeof o["unrated"] !== "boolean") return null;
  if (typeof o["display_sha256"] !== "string" || typeof o["confirm"] !== "string") return null;
  if (typeof o["confirm_reason"] !== "string" || typeof o["expires_in_s"] !== "number") return null;
  return raw as Proposal;
}

// ---- Public API

/** Returns true (and caches the CSRF) if the server was started with --manage. */
export async function checkManageEnabled(): Promise<boolean> {
  try {
    const r = await getJson("/api/v1/manage/csrf");
    const v = r !== null && typeof r === "object" ? (r as { csrf?: unknown }).csrf : undefined;
    if (typeof v !== "string" || !CSRF_SHAPE.test(v)) return false;
    csrfManage = v;
    return true;
  } catch {
    return false;
  }
}

export async function getManageState(): Promise<ManageState> {
  const r = await getJson("/api/v1/manage/state");
  if (!r || typeof r !== "object") throw new NetError(-1);
  const o = r as Record<string, unknown>;
  if (typeof o["policy_sha256"] !== "string" || !Array.isArray(o["proposals"])) throw new NetError(-1);
  return r as ManageState;
}

export async function postProposal(base_sha256: string, ops: readonly unknown[]): Promise<Proposal> {
  const raw = await managePost("/api/v1/manage/proposals", { base_sha256, ops });
  const p = extractProposal(raw);
  if (!p) throw new NetError(-1);
  return p;
}

export async function applyProposal(id: string, display_sha256: string): Promise<ApplyResult> {
  if (!validId(id)) throw new NetError(-1);
  const raw = await managePost(`/api/v1/manage/proposals/${id}/apply`, { display_sha256 });
  if (!raw || typeof raw !== "object") throw new NetError(-1);
  const o = raw as Record<string, unknown>;
  const sha = o["new_sha256"];
  if (typeof sha !== "string") throw new NetError(-1);
  const log = o["log"];
  return { new_sha256: sha, log: typeof log === "string" ? log : "" };
}

export async function discardProposal(id: string): Promise<void> {
  if (!validId(id)) throw new NetError(-1);
  await manageDelete(`/api/v1/manage/proposals/${id}`);
}

export async function postUndo(): Promise<Proposal> {
  const raw = await managePost("/api/v1/manage/undo", {});
  const p = extractProposal(raw);
  if (!p) throw new NetError(-1);
  return p;
}
