// Talking to the server: the token (kept in memory only), the JSON calls and the event stream.
// The stream is read with fetch and a ReadableStream because the browser's built-in event-source class cannot
// send a header. The stream carries hints only ("something changed"); every datum comes from the checked endpoints.

import { parseCredential } from "./logic.js";

let token = "";

export function hasToken() {
  return token !== "";
}

// What the address brings: "#t=<token>" (from the terminal) or "#c=<one-time code>" (from the browser starter).
// Either is taken and removed from the address bar at once (also when it arrives while the page is open: the
// user pastes a new URL). A token is kept in memory; a code still has to be traded for a token (redeemCode).
// Returns { kind, value } or null when the fragment carries neither.
export function takeCredential() {
  const cred = parseCredential(location.hash);
  if (cred === null) return null;
  history.replaceState(null, "", location.pathname + location.search);
  if (cred.kind === "t") token = cred.value;
  return cred;
}

const TOKEN_SHAPE = /^[A-Za-z0-9_-]{16,128}$/;

// Trades the one-time code for the token (the one endpoint that needs no bearer token). true on success.
export async function redeemCode(code) {
  try {
    const res = await fetch("/api/v1/handoff", { headers: { "X-Handoff": code, Accept: "application/json" },
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
    if (!res.ok) return false;
    const body = await res.json();
    if (!body || typeof body.token !== "string" || !TOKEN_SHAPE.test(body.token)) return false;
    token = body.token;
    return true;
  } catch (e) {
    return false;
  }
}

export class NetError extends Error {
  constructor(status) {
    super("net");
    this.status = status;
  }
}

function headers() {
  return { Authorization: `Bearer ${token}`, Accept: "application/json" };
}

export async function getJson(path) {
  let res;
  try {
    res = await fetch(path, { headers: headers(), cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  } catch (e) {
    throw new NetError(0);
  }
  if (!res.ok) throw new NetError(res.status);
  try {
    return await res.json();
  } catch (e) {
    throw new NetError(-1);                      // an answer that is not JSON: broken, not retried in a loop
  }
}

// ------------------------------------------------------------------ the approvals inbox (only with --inbox)
let csrf = "";
const CSRF_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;
const REQUEST_ID = /^[0-9a-f]{32}$/;

async function getCsrf() {
  if (csrf) return csrf;
  const r = await getJson("/api/v1/inbox/csrf");
  if (!r || typeof r.csrf !== "string" || !CSRF_SHAPE.test(r.csrf)) throw new NetError(-1);
  csrf = r.csrf;
  return csrf;
}

// The one request of this page that is not a GET. Called only from the click handler of a button
// (inbox.js), never by a timer, a stream hint or a load. Throws NetError(status); 403 forgets the CSRF value.
export async function postDecision(id, decision) {
  if (!REQUEST_ID.test(id) || (decision !== "grant" && decision !== "deny")) throw new NetError(-2);
  const value = await getCsrf();
  let res;
  try {
    res = await fetch(`/api/v1/inbox/${id}/decision`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "X-MWG-CSRF": value, Accept: "application/json" },
      body: JSON.stringify({ decision }), cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  } catch (e) {
    throw new NetError(0);
  }
  if (res.status === 403) csrf = "";
  if (!res.ok) throw new NetError(res.status);
  return true;
}

const SID_KEY = /^(?:[0-9a-f]{16}|n1)$/;
function cleanHint(raw) {
  const out = { changed: true, chain_ok: true, rewritten: false, last_seq: {} };
  if (!raw || typeof raw !== "object") return out;
  out.chain_ok = raw.chain_ok !== false;
  out.rewritten = raw.rewritten === true;
  if (raw.inbox && typeof raw.inbox === "object" && Number.isInteger(raw.inbox.pending) && raw.inbox.pending >= 0) {
    out.inbox = { pending: raw.inbox.pending };
  }
  if (raw.last_seq && typeof raw.last_seq === "object") {
    for (const k of Object.keys(raw.last_seq)) {
      const v = raw.last_seq[k];
      if (SID_KEY.test(k) && (v === null || (typeof v === "number" && Number.isFinite(v)))) out.last_seq[k] = v;
    }
  }
  return out;
}

const WATCHDOG_MS = 45000;                       // the server sends a heartbeat every 15 s

// handlers: state(name, retryInMs), hint(hintObject), rewritten()
export function startStream(handlers) {
  let stopped = false;
  let attempt = 0;
  let ctrl = null;
  let dog = null;

  function arm() {
    if (dog !== null) clearTimeout(dog);
    dog = setTimeout(() => { if (ctrl) ctrl.abort(); }, WATCHDOG_MS);
  }

  function block(text) {
    let name = "";
    let data = "";
    for (const line of text.split("\n")) {
      if (line.startsWith("event:")) name = line.slice(6).trim();
      else if (line.startsWith("data:")) data += line.slice(5).trim();
    }
    if (name === "heartbeat") return;
    if (name !== "update" && name !== "rewritten") return;
    let parsed = null;
    try { parsed = JSON.parse(data); } catch (e) { return; }
    attempt = 0;
    handlers.state("connected", 0);
    const hint = cleanHint(parsed);
    if (name === "rewritten") hint.rewritten = true;
    handlers.hint(hint);
  }

  async function once() {
    ctrl = new AbortController();
    handlers.state("connecting", 0);
    const res = await fetch("/api/v1/stream", { headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" },
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: ctrl.signal });
    if (res.status === 401) { stopped = true; handlers.state("unauthorized", 0); return; }
    if (!res.ok || !res.body) throw new Error("status");
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buf = "";
    arm();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      arm();
      buf += decoder.decode(value, { stream: true });
      if (buf.length > 65536) throw new Error("too much");     // no end of event in sight: a broken stream
      let i = buf.indexOf("\n\n");
      while (i >= 0) {
        block(buf.slice(0, i));
        buf = buf.slice(i + 2);
        i = buf.indexOf("\n\n");
      }
    }
  }

  async function loop() {
    while (!stopped) {
      try { await once(); } catch (e) { /* retried below */ }
      if (dog !== null) { clearTimeout(dog); dog = null; }
      if (stopped) return;
      attempt += 1;
      const base = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5));      // 2, 4, 8, 16, 30 s
      const wait = Math.round(base * (0.8 + Math.random() * 0.4));
      handlers.state("disconnected", Math.min(wait, 30000));
      await new Promise((resolve) => setTimeout(resolve, Math.min(wait, 30000)));
    }
  }

  loop();
  return { stop() { stopped = true; if (ctrl) ctrl.abort(); } };
}
