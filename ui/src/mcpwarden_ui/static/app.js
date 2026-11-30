// mcpwarden-ui: the dashboard. Reads only (the server has no write path), shows only what the audit
// log says. Data flow: the stream says "something changed" -> /model (overview) -> the events of the
// sessions that are on screen (/sessions/<sid>?cursor=...). All text goes into the page as text.
// What the server sends is checked before the page uses it (validateModel, validatePage): an answer of
// another shape is an error page ("unlesbare Antwort"), never a half-drawn page and never a banner "ok".

import { h, clear, validAnchor, validSid } from "./dom.js";
import { takeCredential, redeemCode, hasToken, getJson, startStream, NetError } from "./net.js";
import { viewInbox, cleanInbox } from "./inbox.js";
import { validateModel, validatePage, validatePolicy, pageStep } from "./logic.js";
import { chainBanner, summaryBar, viewFeed, viewSessions, viewSession, viewBlocks, viewEgress,
  viewApprovals, viewQuarantine, viewPolicy } from "./views.js";

const FEED_SESSIONS = 30;        // sessions whose latest events make up the feed
const FEED_TAIL = 200;           // events loaded per session for the feed at first
const FEED_KEEP = 300;           // events per session that the feed uses
const PAGE_LIMIT = 500;
const MAX_PAGES = 6;
const SEQ_OK = (v) => Number.isInteger(v) && v >= 0 && v <= 1e9;
const BAD = -2;                  // NetError status of an answer that is JSON but not what the page reads

const st = {
  model: null, policy: undefined, conn: "connecting", retryAt: 0,
  paused: false, pausedKeys: new Set(),
  filters: { group: "", outcome: "", tool: "", control: "" },
  sort: { key: "start_ts", dir: -1 },
  inbox: { enabled: false, requests: [], invalid: 0, fetchedAt: 0, error: 0 },
  buckets: new Map(), detail: null, loadError: 0, unauthorized: false, readErrors: 0, dataVersion: 0,
  feedRows: () => feedRows(),
};
let dataVersion = 0;
let bucketSeq = 0;
let feedCache = { v: -1, rows: [] };
let route = { view: "feed" };
let view = null;
let rafPending = false;
let stream = null;
let badShown = false;

const TABS = [
  ["feed", "Live-Feed", "#/live"], ["sessions", "Sessions", "#/sessions"], ["session", "Session", null],
  ["blocks", "Blockierungen", "#/blocks"], ["egress", "Ziele", "#/egress"], ["approvals", "Freigaben", "#/approvals"],
  ["quarantine", "Quarantäne", "#/quarantine"], ["policy", "Policy", "#/policy"], ["inbox", "Freigaben (offen)", "#/inbox"],
];
const TITLES = {
  feed: "Live-Feed", sessions: "Sessions", session: "Session", blocks: "Blockierungen", egress: "Ziele",
  approvals: "Freigaben", quarantine: "Quarantäne", policy: "Policy", inbox: "Freigaben (offen)",
};

const els = {};

// ------------------------------------------------------------------ data
function cleanStr(v) { return typeof v === "string" ? v : v === null || v === undefined ? "" : String(v); }
function cleanLabels(v) { return Array.isArray(v) ? v.map(cleanStr) : null; }

function cleanEvent(e) {
  const x = e && typeof e === "object" ? e : {};
  return {
    seq: SEQ_OK(x.seq) ? x.seq : null, anchor: validAnchor(x.anchor) ? x.anchor : "",
    ts: typeof x.ts === "number" && Number.isFinite(x.ts) ? x.ts : null,
    rel_ms: typeof x.rel_ms === "number" && Number.isFinite(x.rel_ms) ? x.rel_ms : null,
    kind: cleanStr(x.kind), group: cleanStr(x.group), label: cleanStr(x.label), tool: cleanStr(x.tool),
    outcome: cleanStr(x.outcome), control: cleanStr(x.control), reason: cleanStr(x.reason),
    labels: cleanLabels(x.labels), labels_before: cleanLabels(x.labels_before), mode: cleanStr(x.mode),
  };
}

function newBucket(cursor) {
  bucketSeq += 1;
  return { events: [], seen: new Set(), cursor, loaded: false, error: false, modelEvents: -1, id: bucketSeq };
}

// Reads the pages of one session by cursor (the index of the next row, not the seq: a log can repeat or
// garble seq). true when it got to the end; false when a page brought no progress or could not be used (the
// bucket says so and the next refresh tries again).
async function pull(sid, bucket) {
  for (let i = 0; i < MAX_PAGES; i += 1) {
    const page = await getJson(`/api/v1/sessions/${sid}?cursor=${bucket.cursor}&limit=${PAGE_LIMIT}`);
    if (validatePage(page) !== null) throw new NetError(BAD);
    const step = pageStep(bucket.cursor, page);
    for (const raw of page.events) {
      const e = cleanEvent(raw);
      if (e.anchor && bucket.seen.has(e.anchor)) continue;       // never twice
      if (e.anchor) bucket.seen.add(e.anchor);
      bucket.events.push(e);
    }
    if (step.error) { bucket.error = true; return false; }
    bucket.cursor = step.cursor;
    bucket.loaded = true;
    if (!step.more) return true;
  }
  return true;
}

function pulled(bucket, sess) {
  return pull(sess.sid, bucket).then((ok) => {
    bucket.error = !ok;
    if (ok) bucket.modelEvents = sess.events;
  }).catch((e) => {
    bucket.error = true;
    if (e instanceof NetError && e.status === 404) bucket.loaded = true; else throw e;
  });
}

function feedSids() {
  if (!st.model) return [];
  return st.model.sessions.slice().sort((a, b) => (b.start_ts ?? 0) - (a.start_ts ?? 0)).slice(0, FEED_SESSIONS).map((s) => s.sid).filter(validSid);
}

function feedRows() {
  if (feedCache.v === dataVersion) return feedCache.rows;
  const rows = [];
  for (const sid of feedSids()) {
    const b = st.buckets.get(sid);
    if (!b) continue;
    for (let i = Math.max(0, b.events.length - FEED_KEEP); i < b.events.length; i += 1) {
      const e = b.events[i];
      rows.push(Object.assign({ sid, key: `${sid}:${e.anchor || i}` }, e));
    }
  }
  rows.sort((a, b) => (b.ts ?? -1) - (a.ts ?? -1) || (a.sid < b.sid ? 1 : a.sid > b.sid ? -1 : 0) || (b.seq ?? -1) - (a.seq ?? -1));
  feedCache = { v: dataVersion, rows };
  return rows;
}

function fail(e) {
  if (e instanceof NetError && e.status === 401) { st.unauthorized = true; setConn("unauthorized"); return; }
  st.loadError = e instanceof NetError ? e.status : -1;
}

let modelBusy = false;
let modelAgain = false;
async function refreshModel() {
  if (st.unauthorized) return;
  if (modelBusy) { modelAgain = true; return; }
  modelBusy = true;
  try {
    do {
      modelAgain = false;
      try {
        const [m, health] = await Promise.all([getJson("/api/v1/model"), getJson("/api/v1/health").catch(() => null)]);
        if (health && Number.isInteger(health.read_errors)) st.readErrors = Math.max(st.readErrors, health.read_errors);
        if (validateModel(m) !== null) throw new NetError(BAD);
        st.model = m;
        st.loadError = 0;
        await syncData();
      } catch (e) {
        if (e instanceof NetError && e.status === BAD) st.model = null;     // nothing of an unreadable answer is shown
        fail(e);
      }
      dataVersion += 1;
      st.dataVersion = dataVersion;
      scheduleRender();
    } while (modelAgain);
  } finally {
    modelBusy = false;
  }
}

async function syncData() {
  const m = st.model;
  const jobs = [];
  if (route.view === "feed") {
    const keep = new Set(feedSids());
    for (const sid of keep) {
      const sess = m.sessions.find((x) => x.sid === sid);
      let b = st.buckets.get(sid);
      if (!b) {
        b = newBucket(sess && SEQ_OK(sess.events) ? Math.max(0, sess.events - FEED_TAIL) : 0);
        st.buckets.set(sid, b);
      }
      if (sess && b.modelEvents !== sess.events) jobs.push(pulled(b, sess));
    }
    for (const sid of Array.from(st.buckets.keys())) if (!keep.has(sid)) st.buckets.delete(sid);
  }
  if (route.view === "session") {
    const sid = route.sid;
    if (!st.detail || st.detail.sid !== sid) st.detail = Object.assign(newBucket(0), { sid });
    const d = st.detail;
    const sess = m.sessions.find((x) => x.sid === sid);
    if (sess && d.modelEvents !== sess.events) {
      jobs.push(pulled(d, sess));
    } else if (!sess) {
      d.loaded = true;
    }
  }
  if ((route.view === "policy" || route.view === "egress") && st.policy === undefined) {
    jobs.push(getJson("/api/v1/policy").then((p) => { st.policy = validatePolicy(p) === null ? p : { error: true }; }).catch((e) => { st.policy = { error: true }; if (e instanceof NetError && e.status === 401) throw e; }));
  }
  const results = await Promise.allSettled(jobs);
  for (const r of results) if (r.status === "rejected") throw r.reason;
}

// The approvals inbox exists only with --inbox: GET /api/v1/inbox is a 404 otherwise, and then nothing of it is shown.
let inboxBusy = false;
let inboxAgain = false;
async function refreshInbox() {
  if (st.unauthorized) return;
  if (inboxBusy) { inboxAgain = true; return; }
  inboxBusy = true;
  try {
    do {
      inboxAgain = false;
      try {
        const body = await getJson("/api/v1/inbox");
        const clean = cleanInbox(body);
        if (clean === null) { st.inbox.error = BAD; } else {
          st.inbox = Object.assign(st.inbox, clean, { enabled: true, error: 0, fetchedAt: performance.now() });
          showInboxNote();
        }
      } catch (e) {
        if (e instanceof NetError && e.status === 404) st.inbox.enabled = false;
        else if (e instanceof NetError && e.status === 401) fail(e);
        else st.inbox.error = e instanceof NetError ? e.status : -1;
      }
      scheduleRender();
    } while (inboxAgain);
  } finally {
    inboxBusy = false;
  }
}

// With --inbox the dashboard is not read-only: say so on every page.
function showInboxNote() {
  if (els.inboxNote) return;
  els.inboxNote = h("div", { class: "banner warn", role: "note", id: "inbox-note" }, [
    h("h2", null, "Dieses Dashboard ist nicht nur lesend (--inbox)"),
    h("p", null, "Auf der Seite „Freigaben (offen)“ können Sie einzelne Aufrufe freigeben oder ablehnen. Eine Entscheidung gilt für genau einen Aufruf und einmal; nichts wird automatisch gesendet."),
  ]);
  els.banner.before(els.inboxNote);
  const sub = document.querySelector("h1 .sub");
  if (sub) sub.textContent = "lokales Dashboard für das Audit-Log (mit --inbox: auch Freigaben)";
  if (els.readOnlyLi) els.readOnlyLi.textContent = "Mit --inbox schreibt dieses Dashboard genau eines: Ihre Entscheidung über einen offenen Aufruf (eine signierte Datei im Zustandsverzeichnis). Policy, Lock und Log ändert es nicht.";
}

function resetData() {
  st.buckets.clear();
  st.detail = null;
  st.pausedKeys = new Set();
  st.paused = false;
  feedCache = { v: -1, rows: [] };
}

// ------------------------------------------------------------------ the page
function setConn(name, retryMs) {
  st.conn = name;
  st.retryAt = retryMs ? Date.now() + retryMs : 0;
  renderConn();
}

function renderConn() {
  const t = els.conn;
  let text = "verbinde …";
  let cls = "conn-wait";
  if (st.conn === "connected") { text = "verbunden"; cls = "conn-ok"; }
  else if (st.conn === "disconnected") {
    const s = Math.max(0, Math.ceil((st.retryAt - Date.now()) / 1000));
    text = `getrennt, neuer Versuch in ${s} s`;
    cls = "conn-bad";
  } else if (st.conn === "unauthorized") {
    text = "kein gültiger Token: die URL aus dem Terminal erneut öffnen";
    cls = "conn-bad";
  }
  if (st.loadError && st.conn !== "unauthorized") text += `; Daten konnten nicht geladen werden (${st.loadError > 0 ? `HTTP ${st.loadError}` : "unlesbare Antwort (Version?)"})`;
  t.className = `conn ${cls}`;
  if (t.textContent !== text) t.textContent = text;
}

function badPage() {
  badShown = true;
  view = null;
  els.banner.replaceChildren(h("div", { class: "banner broken", role: "alert", id: "chain-status" }, [
    h("h2", null, "Unlesbare Antwort (Version?)"),
    h("p", null, "Die Antwort des Servers hat nicht die Form, die diese Seite liest (andere Version von mcpwarden-ui oder mcpwarden-gate?). Es wird nichts daraus gezeigt, auch kein Chain-Status."),
  ]));
  els.summary.replaceChildren();
  lastBanner = "";
  lastSummary = "";
  clear(els.main).appendChild(h("p", { class: "notice", role: "alert" }, "Unlesbare Antwort (Version?): Server und Seite passen nicht zusammen. Starte mcpwarden-ui neu oder installiere zueinander passende Versionen."));
}

let lastBanner = "";
let lastSummary = "";
function render() {
  rafPending = false;
  renderConn();
  if (st.loadError === BAD && !st.model) {
    if (!badShown) badPage();
    return;
  }
  if (badShown && st.model) {                                  // an answer that can be read again: back to the view
    badShown = false;
    applyRoute(false);
  }
  if (st.model) {
    const banner = chainBanner(st.model, { readErrors: st.readErrors });
    const bt = `${banner.className}|${banner.textContent}`;
    if (bt !== lastBanner) { lastBanner = bt; els.banner.replaceChildren(banner); }
    const sum = summaryBar(st.model);
    if (sum.textContent !== lastSummary) { lastSummary = sum.textContent; els.summary.replaceChildren(sum); }
    updateTabs();
  }
  if (view) {
    try {
      view.refresh();
    } catch (e) {                                              // a shape nobody checked: an error page, not a half-drawn view
      st.loadError = BAD;
      st.model = null;
      badPage();
    }
  }
}

function scheduleRender() {
  if (rafPending) return;
  rafPending = true;
  if (document.hidden) { setTimeout(render, 0); } else { requestAnimationFrame(render); }
}

function updateTabs() {
  const m = st.model;
  const inboxOn = st.inbox.enabled;
  const count = { inbox: inboxOn ? st.inbox.requests.length : undefined, blocks: m ? m.blocks.reduce((n, b) => n + (Number.isFinite(b.count) ? b.count : 0), 0) : 0,
    egress: m ? m.egress.length : 0, approvals: m ? m.approvals.length : 0, quarantine: m ? m.quarantine.length : 0 };
  TABS.forEach(([id, label]) => {
    const b = els.tabs[id];
    const on = route.view === id;
    b.setAttribute("aria-selected", on ? "true" : "false");
    b.setAttribute("tabindex", on ? "0" : "-1");
    if (id === "session") {
      if (route.view === "session") b.removeAttribute("hidden"); else b.setAttribute("hidden", "");
      b.textContent = route.sid ? `Session ${route.sid.slice(0, 8)}…` : label;
    } else if (id === "inbox") {
      if (inboxOn) b.removeAttribute("hidden"); else b.setAttribute("hidden", "");
      b.textContent = `${label} (${st.inbox.requests.length})`;
    } else if (count[id] !== undefined && m) {
      b.textContent = `${label} (${count[id]})`;
    }
  });
}

function buildTabs() {
  const list = els.tablist;
  els.tabs = {};
  TABS.forEach(([id, label, hash]) => {
    const b = h("button", { type: "button", role: "tab", id: `tab-${id}`, "aria-selected": "false", "aria-controls": "main", tabindex: "-1",
      on: { click: () => { if (hash) { fromTab = true; location.hash = hash; setTimeout(() => { fromTab = false; }, 100); } } } }, label);
    if (id === "session" || id === "inbox") b.setAttribute("hidden", "");
    els.tabs[id] = b;
    list.appendChild(b);
  });
  list.addEventListener("keydown", (ev) => {
    const keys = ["ArrowRight", "ArrowLeft", "Home", "End"];
    if (!keys.includes(ev.key)) return;
    const visible = TABS.map(([id]) => els.tabs[id]).filter((b) => !b.hasAttribute("hidden"));
    let i = visible.indexOf(document.activeElement);
    if (i < 0) i = 0;
    if (ev.key === "ArrowRight") i = (i + 1) % visible.length;
    else if (ev.key === "ArrowLeft") i = (i - 1 + visible.length) % visible.length;
    else if (ev.key === "Home") i = 0;
    else i = visible.length - 1;
    ev.preventDefault();
    visible[i].focus();
    visible[i].click();
  });
}

// ------------------------------------------------------------------ routing
let fromTab = false;
function parseRoute() {
  const hash = location.hash;
  if (hash === "" || hash === "#" || hash === "#/" || hash === "#/live") return { view: "feed" };
  let m = /^#\/(sessions|blocks|egress|approvals|quarantine|policy|inbox)$/.exec(hash);
  if (m) return { view: m[1] };
  m = /^#\/session\/([0-9a-f]{16}|n1)$/.exec(hash);
  if (m) return { view: "session", sid: m[1], anchor: null };
  m = /^#(s-([0-9a-f]{16}|n1)(-[A-Za-z0-9-]{1,24})?)$/.exec(hash);
  if (m && validAnchor(m[1])) return { view: "session", sid: m[2], anchor: m[3] ? m[1] : null };
  return null;                                           // another hash (the skip link): keep the view
}

function makeView(r) {
  switch (r.view) {
    case "sessions": return viewSessions(st);
    case "session": return viewSession(st, r.sid, r.anchor);
    case "blocks": return viewBlocks(st);
    case "egress": return viewEgress(st);
    case "approvals": return viewApprovals(st);
    case "quarantine": return viewQuarantine(st);
    case "policy": return viewPolicy(st);
    case "inbox": return viewInbox(st, { reload: refreshInbox });
    default: return viewFeed(st, { togglePause });
  }
}

function applyRoute(moveFocus) {
  const r = parseRoute();
  if (r === null) return;
  route = r;
  if (view && typeof view.destroy === "function") view.destroy();
  view = makeView(r);
  clear(els.main).appendChild(view.el);
  document.title = `mcpwarden-ui: ${TITLES[r.view]}`;
  updateTabs();
  view.refresh();
  if (st.model) refreshModel();                          // loads what the new view needs
  if (r.view === "inbox") refreshInbox();
  if (moveFocus && !fromTab && !r.anchor) {
    const head = els.main.querySelector("h2");
    if (head) head.focus({ preventScroll: false });
  }
  fromTab = false;
}

function togglePause() {
  st.paused = !st.paused;
  st.pausedKeys = st.paused ? new Set(feedRows().map((e) => e.key)) : new Set();
  if (view) view.refresh();
}

// ------------------------------------------------------------------ the limits, shown on every page
function limitsBox() {
  const li = (t) => h("li", null, t);
  return h("details", { class: "limits" }, [
    h("summary", null, "Was dieses Dashboard nicht belegt"),
    h("ul", null, [
      li("Es zeigt nur, was im Log steht. Argument-Werte stehen weder im Log noch hier."),
      li("Chain-Status „ok“ beweist nicht, dass nichts geändert, gekürzt oder gelöscht wurde: es gibt keinen externen Anker."),
      li("„laufend“ heißt nur: kein session_end im Log. Ob eine Session beendet, unterbrochen oder nur langsam ist, steht nicht im Log."),
      li("Die Anzeige ist so aktuell wie das Log (Takt: eine Sekunde, bei sehr großen Logs länger). Eine Änderung in der Mitte einer Datei wird erst beim nächsten Vollcheck (alle 60 Sekunden) bemerkt."),
      (els.readOnlyLi = li("Nur Lesen: keine Freigaben, keine Änderung von Policy oder Log.")),
      li("Zeichenketten sind gekürzt; Steuer-, Bidi- und unsichtbare Zeichen erscheinen als \\uXXXX."),
      li("Die Grenzen im Einzelnen stehen in docs/ui-limits.md und docs/ui-data-limits.md."),
    ]),
  ]);
}

// ------------------------------------------------------------------ start
function noCredentials(text) {
  st.unauthorized = true;
  setConn("unauthorized");
  clear(els.main).appendChild(h("p", { class: "notice", role: "alert" }, text));
}

const NO_TOKEN = "Kein Token in der Adresse. Der Token steht in der URL, die mcpwarden-ui beim Start im Terminal ausgibt (…/#t=…); er wird aus der Adresszeile entfernt und nicht gespeichert. Öffne diese URL erneut.";

// Starts (or restarts) everything after a token or a one-time code was taken from the address.
async function begin(cred) {
  if (cred && cred.kind === "c") {
    setConn("connecting", 0);
    if (!(await redeemCode(cred.value))) {
      noCredentials("Der Einmal-Code aus dem Browser-Start ist ungültig oder abgelaufen (er gilt 30 Sekunden und einmal). Öffne die URL aus dem Terminal (…/#t=…).");
      return;
    }
  }
  if (!hasToken()) { noCredentials(NO_TOKEN); return; }
  st.unauthorized = false;
  setConn("connecting", 0);
  applyRoute(false);
  refreshModel();
  refreshInbox();
  stream = startStream({
    state: (name, ms) => { setConn(name, ms); if (name === "unauthorized") st.unauthorized = true; },
    hint: (hint) => {
      if (Number.isInteger(hint.read_errors)) st.readErrors = Math.max(st.readErrors, hint.read_errors);
      if (hint.rewritten) resetData();
      if (hint.inbox) { st.inbox.enabled = true; refreshInbox(); }
      refreshModel();
    },
  });
}

// A new token or code arrived while the page is open (a new URL from the terminal): forget what was loaded
// with the old one and start again with the new one.
function restartAll(cred) {
  if (stream) { stream.stop(); stream = null; }
  st.model = null;
  st.policy = undefined;
  st.inbox = { enabled: false, requests: [], invalid: 0, fetchedAt: 0, error: 0 };
  st.loadError = 0;
  st.readErrors = 0;
  badShown = false;
  lastBanner = "";
  lastSummary = "";
  els.banner.replaceChildren();
  els.summary.replaceChildren();
  resetData();
  begin(cred);
}

function boot() {
  els.conn = document.getElementById("conn");
  els.banner = document.getElementById("banner");
  els.summary = document.getElementById("summary");
  els.tablist = document.getElementById("tabs");
  els.main = document.getElementById("main");
  document.getElementById("foot").appendChild(limitsBox());
  buildTabs();
  window.addEventListener("hashchange", () => {
    const cred = takeCredential();                       // a new #t=... or #c=... in the address: take it, drop it from the bar
    if (cred) { restartAll(cred); return; }
    applyRoute(true);
  });
  setInterval(() => { if (st.conn === "disconnected") renderConn(); }, 1000);
  const cred = takeCredential();
  if (cred === null && !hasToken()) { noCredentials(NO_TOKEN); return; }
  begin(cred);
}

boot();
