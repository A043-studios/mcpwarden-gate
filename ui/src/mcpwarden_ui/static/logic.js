// Logic of the page that needs no DOM: text tables and their lookups, validation of what the server
// sends, the paging step, fragment parsing, signatures. It loads nothing and touches no page object, so it
// can be tested on its own (node) and read in one sitting.
//
// Every table that is indexed with a string from the log goes through own(): a log can name an event
// "constructor", "toString" or "__proto__", and a plain table[key] would answer with something from the
// prototype chain.

export function own(table, key) {
  return typeof key === "string" && Object.hasOwn(table, key) ? table[key] : undefined;
}

export function num(x) {
  return typeof x === "number" && Number.isFinite(x) ? String(x) : "–";
}

// ------------------------------------------------------------------ text tables
export const GROUPS = {
  session: "Session", call: "Aufruf", decision: "Entscheidung", approval: "Freigabe", result: "Ergebnis",
  egress: "Ziel (Egress)", quarantine: "Quarantäne", server: "Server", limit: "Grenze", other: "Anderes",
};

export const KIND_TEXT = {
  session_start: "Session gestartet", session_end: "Session beendet", call_allowed: "Aufruf erlaubt und weitergeleitet",
  call_blocked: "Aufruf blockiert", call_denied: "Aufruf blockiert (älteres Schema)",
  call_unknown: "Aufruf eines unbekannten Tools", call_failed: "Aufruf fehlgeschlagen",
  approval_requested: "Freigabe angefragt", approval_granted: "Freigabe erteilt",
  approval_stamped: "Freigabe gestempelt, ohne Prüfung durchgelassen", approval_denied: "Freigabe abgelehnt",
  result_cleaned: "Ergebnis bereinigt", result_filtered: "Fremde Links im Ergebnis entfernt",
  result_not_delivered: "Ergebnis nicht ausgeliefert", outbound_filtered: "Fremde Links in Argumenten entfernt",
  server_failed: "Server nicht gestartet oder Tool-Liste nicht lesbar", server_quarantined: "Server in Quarantäne",
  tool_quarantined: "Tool in Quarantäne", circuit_breaker: "Sperre nach zu vielen abgelehnten Aufrufen",
  input_limits: "Grenze für Eingaben verletzt", input_required: "Freigabe verlangt (Rückfrage an den Client)",
  owner_reply: "Antwort an den eingetragenen Besitzer",
};

export const OUTCOME_TEXT = {
  allowed: "erlaubt", blocked: "blockiert", unknown: "unbekanntes Tool", failed: "fehlgeschlagen",
  asked: "gefragt", granted: "freigegeben", stamped: "gestempelt (ohne Prüfung)", denied: "abgelehnt",
};

export const STATE_HINT = {
  ended: "Das Log enthält ein session_end.",
  open: "Offen: kein session_end im Log. Ob die Session läuft oder unterbrochen wurde, steht nicht im Log.",
  stale: "Inaktiv: kein session_end und die letzte Zeile ist älter als die eingestellte Zeit. Ob die Session pausiert, beendet oder unterbrochen wurde oder das Log abgeschnitten ist, steht nicht im Log.",
};

export const TRUNC_TEXT = {
  sessions: "ältere Sessions nicht in der Tabelle", events: "ältere Ereignisse nicht in den Zeitleisten",
  strip_segments: "Abschnitte der Label-Streifen", blocks: "Zeilen der Tabelle Blockierungen",
  egress: "Zeilen der Tabelle Ziele", approvals: "Zeilen der Tabelle Freigaben", quarantine: "Einträge der Quarantäne",
  findings: "Befunde der Prüfung", files: "ältere Dateien nicht gelesen", unread_bytes: "Bytes nicht gelesen",
  skipped_files: "Dateien übersprungen", labels: "Label-Mengen gekürzt", policy_hashes: "Policy-Prüfsummen",
};

export function kindText(kind) { return own(KIND_TEXT, kind); }
export function outcomeText(outcome) { return own(OUTCOME_TEXT, outcome); }
export function stateHint(state) { return own(STATE_HINT, state); }
export function groupLabel(key) { return own(GROUPS, key) ?? key; }
export function truncText(key) { return own(TRUNC_TEXT, key); }

export function stateText(state) {
  if (state === "ended") return "beendet";
  if (state === "stale") return "inaktiv";
  if (state === "open") return "laufend";
  return "?";
}

// ------------------------------------------------------------------ signatures
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === "object") {
    const o = Object.create(null);
    for (const k of Object.keys(v).sort()) o[k] = canon(v[k]);
    return o;
  }
  return v;
}

// A string that is the same for the same content, whatever the order of the keys: a view compares it
// with the last one and rebuilds only when something changed.
export function stableSig(value) {
  return JSON.stringify(canon(value)) ?? "undefined";
}

// ------------------------------------------------------------------ validation of the server's answers
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const isStr = (v) => typeof v === "string";
const isNumOrNull = (v) => v === null || isNum(v);

function allOf(list, check, what) {
  if (!Array.isArray(list)) return `${what}: no list`;
  for (let i = 0; i < list.length; i += 1) {
    const why = check(list[i]);
    if (why) return `${what}[${i}]: ${why}`;
  }
  return null;
}

function checkSession(s) {
  if (!isObj(s)) return "no object";
  if (!isStr(s.sid) || !isStr(s.state)) return "sid/state";
  for (const k of ["events", "calls", "blocked", "asked", "stamped", "granted"]) if (!isNum(s[k])) return k;
  if (!isNumOrNull(s.start_ts) || !isNumOrNull(s.end_ts) || !isNumOrNull(s.rule_of_two_seq)) return "times";
  // the flow fields came with a later version of the model: an older one has none (undefined), which the views
  // show as "keine Angabe"; null is "not triggered"
  if (s.flow_trigger_seq !== undefined && !isNumOrNull(s.flow_trigger_seq)) return "flow_trigger_seq";
  if (s.flow_trigger_control !== undefined && s.flow_trigger_control !== null && !isStr(s.flow_trigger_control)) return "flow_trigger_control";
  if (s.flow_trigger_in_view !== undefined && s.flow_trigger_in_view !== null && typeof s.flow_trigger_in_view !== "boolean") return "flow_trigger_in_view";
  if (s.profile !== undefined && !isStr(s.profile)) return "profile";
  if (s.labels_end !== null && s.labels_end !== undefined && !Array.isArray(s.labels_end)) return "labels_end";
  if (s.strip !== undefined) {
    if (!isObj(s.strip) || !Array.isArray(s.strip.segments)) return "strip";
    for (const g of s.strip.segments) {
      if (!isObj(g) || !isNum(g.from_seq) || !isNum(g.to_seq)) return "strip segment";
    }
  }
  return null;
}

// null when the model has the shape the page reads, else a short reason. Unknown extra fields are fine.
export function validateModel(m) {
  if (!isObj(m)) return "model: no object";
  if (m.model_version !== 1) return "model_version";
  const chain = m.chain;
  if (!isObj(chain) || typeof chain.ok !== "boolean") return "chain";
  if (!Array.isArray(chain.ordered)) return "chain.ordered";
  for (const f of chain.ordered) {
    if (!isObj(f) || !isStr(f.code) || !isStr(f.severity) || !isStr(f.text)) return "chain.ordered item";
  }
  const s = m.summary;
  if (!isObj(s)) return "summary";
  for (const k of ["sessions", "calls", "allowed", "blocked", "asked", "stamped", "granted"]) if (!isNum(s[k])) return `summary.${k}`;
  if (!isObj(s.truncated)) return "summary.truncated";
  if (s.by_kind !== undefined && !isObj(s.by_kind)) return "summary.by_kind";
  let why = allOf(m.sessions, checkSession, "sessions");
  if (why) return why;
  why = allOf(m.blocks, (b) => !isObj(b) ? "no object" : !isStr(b.control) || !isNum(b.count) ? "control/count"
    : !Array.isArray(b.tools) ? "tools" : allOf(b.reasons, (r) => !isObj(r) || !isStr(r.text) || !isNum(r.count) ? "reason" : null, "reasons"), "blocks");
  if (why) return why;
  why = allOf(m.egress, (e) => !isObj(e) || !isStr(e.host) || !isNum(e.count) ? "host/count" : null, "egress");
  if (why) return why;
  why = allOf(m.approvals, (a) => !isObj(a) || !isStr(a.control) || !isNum(a.asked) || !isNum(a.granted) || !isNum(a.stamped) ? "approval" : null, "approvals");
  if (why) return why;
  why = allOf(m.quarantine, (q) => !isObj(q) ? "no object" : null, "quarantine");
  return why;
}

// null when a page of /sessions/<sid> has the shape the page reads, else a short reason
export function validatePage(p) {
  if (!isObj(p)) return "page: no object";
  if (!Array.isArray(p.events)) return "events";
  for (const e of p.events) if (!isObj(e)) return "event";
  if (!Number.isInteger(p.next_cursor) || p.next_cursor < 0) return "next_cursor";
  if (typeof p.truncated !== "boolean") return "truncated";
  return null;
}

// null when the answer of /policy has the shape the policy view reads ({"known": false} is fine), else a reason
export function validatePolicy(p) {
  if (!isObj(p)) return "policy: no object";
  if (p.known === false) return null;
  if (p.known !== true) return "known";
  for (const k of ["servers", "profiles", "egress_allow", "initial_labels"]) if (!Array.isArray(p[k])) return k;
  if (!isObj(p.controls) || !isObj(p.limits)) return "controls/limits";
  for (const k of ["max_calls", "max_calls_per_tool", "max_rejected", "approval_timeout"]) if (!isNum(p.limits[k])) return `limits.${k}`;
  if (!p.egress_allow.every(isStr) || !p.initial_labels.every(isStr)) return "strings";
  let why = allOf(p.servers, (s) => !isObj(s) || !isStr(s.name) || !isStr(s.trust) || !Array.isArray(s.start) || !Array.isArray(s.env_names)
    || !Array.isArray(s.env_passthrough) || !Array.isArray(s.tools) ? "server"
    : allOf(s.tools, (t) => !isObj(t) || !isStr(t.name) || !Array.isArray(t.recipient_args) ? "tool" : null, "tools"), "servers");
  if (why) return why;
  why = allOf(p.profiles, (r) => !isObj(r) || !isStr(r.name) || !Array.isArray(r.allow) ? "profile" : null, "profiles");
  return why;
}

// ------------------------------------------------------------------ the banner
// "ok" | "warn" | "broken" | "unknown". A model that lacks the fields is "unknown", never "ok".
export function bannerNotes(model) {
  const chain = model.chain || {};
  const sum = model.summary || {};
  const notes = [];
  if (Array.isArray(chain.policy_hashes) && chain.policy_hashes.length > 1) notes.push(`Mehrere Policy-Versionen im Log: ${chain.policy_hashes.length} verschiedene policy_sha256.`);
  if (chain.has_v1) notes.push("keine Kette (v1): Zeilen im Schema v1 haben keine Hash-Kette und sind nicht gegen Änderung geschützt.");
  if (sum.unvouched_rows) notes.push(`${num(sum.unvouched_rows)} nicht belegte Zeile(n) ignoriert (v1-Zeilen nach v2-Zeilen oder v2-Zeilen ohne gültige Session-ID).`);
  if (chain.loading) notes.push("Das Log wird noch eingelesen (große Datei); die Zahlen sind noch unvollständig.");
  if (chain.stale_model) notes.push("Bei großen Logs wird das Modell höchstens einmal je Sekunde neu gebaut; die Anzeige kann einen Takt hinter dem Log liegen.");
  if (chain.live_check === "partial") notes.push("Live-Prüfung teilweise: Eine Änderung in der Mitte einer Datei wird erst beim nächsten Vollcheck erkannt (alle 60 Sekunden).");
  if (chain.reset_count) notes.push(`Die Historie wurde ${num(chain.reset_count)}-mal neu gestartet.`);
  const trunc = isObj(sum.truncated) ? sum.truncated : {};
  const cut = Object.keys(trunc).filter((k) => trunc[k]).map((k) => `${num(trunc[k])} ${truncText(k) ?? k}`);
  if (cut.length) notes.push(`Gekürzt (nie still): ${cut.join("; ")}.`);
  return notes;
}

export function bannerState(model) {
  if (!isObj(model)) return "unknown";
  const chain = model.chain;
  if (!isObj(chain) || typeof chain.ok !== "boolean" || !Array.isArray(chain.ordered)) return "unknown";
  const items = chain.ordered.filter(isObj);
  const problems = items.filter((f) => f.severity === "problem" && f.code !== "unparsable_line");
  if (problems.length || chain.ok === false) return "broken";
  const warnings = items.filter((f) => f.severity === "warning");
  if (warnings.length || bannerNotes(model).length) return "warn";
  return "ok";
}

// ------------------------------------------------------------------ paging
// One step of reading the events of a session by cursor. {cursor, more, error}: ``error`` when the answer
// cannot be used or a page that says "more" brings no progress (the client would stand still).
export function pageStep(cursor, page) {
  const n = isObj(page) ? page.next_cursor : undefined;
  if (!Number.isInteger(n) || n < 0 || !Array.isArray(page.events)) return { cursor, more: false, error: true };
  const more = page.truncated === true;
  if (more && n <= cursor) return { cursor, more: false, error: true };
  return { cursor: n, more, error: false };
}

// ------------------------------------------------------------------ the fragment
// "#t=<token>" (long-lived, from the terminal) or "#c=<one-time code>" (from the browser starter), alone or
// among other &-separated parts. A token wins over a code. Anything else is null.
export function parseCredential(hash) {
  if (typeof hash !== "string") return null;
  const body = hash.startsWith("#") ? hash.slice(1) : hash;
  let code = null;
  for (const part of body.split("&")) {
    const m = /^(t|c)=([A-Za-z0-9_-]+)$/.exec(part);
    if (!m) continue;
    if (m[1] === "t" && m[2].length >= 16 && m[2].length <= 128) return { kind: "t", value: m[2] };
    if (m[1] === "c" && m[2].length >= 16 && m[2].length <= 64 && code === null) code = { kind: "c", value: m[2] };
  }
  return code;
}
