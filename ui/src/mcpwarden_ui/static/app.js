// mcpwarden-ui: the dashboard. Reads only (the server has no write path), shows only what the audit
// log says. Data flow: the stream says "something changed" -> /model (overview) -> the events of the
// sessions that are on screen (/sessions/<sid>?after=...). All text goes into the page as text.

import { h, clear, validAnchor, validSid } from "./dom.js";
import { takeToken, getJson, startStream, NetError } from "./net.js";
import { chainBanner, summaryBar, viewFeed, viewSessions, viewSession, viewBlocks, viewEgress,
  viewApprovals, viewQuarantine, viewPolicy } from "./views.js";

const FEED_SESSIONS = 30;        // sessions whose latest events make up the feed
const FEED_TAIL = 200;           // events loaded per session for the feed at first
const FEED_KEEP = 300;           // events per session that the feed uses
const PAGE_LIMIT = 500;
const MAX_PAGES = 6;
const SEQ_OK = (v) => Number.isInteger(v) && v >= 0 && v <= 1e9;

const st = {
  model: null, policy: undefined, conn: "connecting", retryAt: 0,
  paused: false, pausedKeys: new Set(),
  filters: { group: "", outcome: "", tool: "", control: "" },
  sort: { key: "start_ts", dir: -1 },
  buckets: new Map(), detail: null, loadError: 0, unauthorized: false,
  feedRows: () => feedRows(),
};
let dataVersion = 0;
let feedCache = { v: -1, rows: [] };
let route = { view: "feed" };
let view = null;
let rafPending = false;

const TABS = [
  ["feed", "Live-Feed", "#/live"], ["sessions", "Sessions", "#/sessions"], ["session", "Session", null],
  ["blocks", "Blockierungen", "#/blocks"], ["egress", "Ziele", "#/egress"], ["approvals", "Freigaben", "#/approvals"],
  ["quarantine", "Quarantäne", "#/quarantine"], ["policy", "Policy", "#/policy"],
];
const TITLES = {
  feed: "Live-Feed", sessions: "Sessions", session: "Session", blocks: "Blockierungen", egress: "Ziele",
  approvals: "Freigaben", quarantine: "Quarantäne", policy: "Policy",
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

function newBucket(after) {
  return { events: [], seen: new Set(), after, loaded: false, error: false, modelEvents: -1 };
}

async function pull(sid, bucket) {
  for (let i = 0; i < MAX_PAGES; i += 1) {
    const q = (bucket.after === null ? "" : `after=${bucket.after}&`) + `limit=${PAGE_LIMIT}`;
    const page = await getJson(`/api/v1/sessions/${sid}?${q}`);
    if (!page || !Array.isArray(page.events)) throw new NetError(-1);
    for (const raw of page.events) {
      const e = cleanEvent(raw);
      if (e.anchor && bucket.seen.has(e.anchor)) continue;       // never twice (rows without a seq come again)
      if (e.anchor) bucket.seen.add(e.anchor);
      bucket.events.push(e);
    }
    if (SEQ_OK(page.next_after)) bucket.after = page.next_after;
    bucket.loaded = true;
    if (!page.truncated || page.events.length === 0) break;
  }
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
        const m = await getJson("/api/v1/model");
        if (!m || typeof m !== "object" || !Array.isArray(m.sessions) || !m.chain || !m.summary) throw new NetError(-1);
        st.model = m;
        st.loadError = 0;
        await syncData();
      } catch (e) { fail(e); }
      dataVersion += 1;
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
        const est = sess && SEQ_OK(sess.events - 1) ? sess.events - 1 : null;
        b = newBucket(est === null ? null : Math.max(-1, est - FEED_TAIL));
        st.buckets.set(sid, b);
      }
      if (sess && b.modelEvents !== sess.events) jobs.push(pull(sid, b).then(() => { b.modelEvents = sess.events; b.error = false; }).catch((e) => { b.error = true; if (e instanceof NetError && e.status === 404) b.loaded = true; else throw e; }));
    }
    for (const sid of Array.from(st.buckets.keys())) if (!keep.has(sid)) st.buckets.delete(sid);
  }
  if (route.view === "session") {
    const sid = route.sid;
    if (!st.detail || st.detail.sid !== sid) st.detail = Object.assign(newBucket(null), { sid });
    const d = st.detail;
    const sess = m.sessions.find((x) => x.sid === sid);
    if (sess && d.modelEvents !== sess.events) {
      jobs.push(pull(sid, d).then(() => { d.modelEvents = sess.events; d.error = false; }).catch((e) => { d.error = true; if (e instanceof NetError && e.status === 404) d.loaded = true; else throw e; }));
    } else if (!sess) {
      d.loaded = true;
    }
  }
  if (route.view === "policy" && st.policy === undefined) {
    jobs.push(getJson("/api/v1/policy").then((p) => { st.policy = p; }).catch((e) => { st.policy = { error: true }; if (e instanceof NetError && e.status === 401) throw e; }));
  }
  const results = await Promise.allSettled(jobs);
  for (const r of results) if (r.status === "rejected") throw r.reason;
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
  if (st.loadError && st.conn !== "unauthorized") text += `; Daten konnten nicht geladen werden (${st.loadError > 0 ? `HTTP ${st.loadError}` : "unlesbare Antwort"})`;
  t.className = `conn ${cls}`;
  if (t.textContent !== text) t.textContent = text;
}

let lastBanner = "";
let lastSummary = "";
function render() {
  rafPending = false;
  renderConn();
  if (st.model) {
    const banner = chainBanner(st.model);
    const bt = `${banner.className}|${banner.textContent}`;
    if (bt !== lastBanner) { lastBanner = bt; els.banner.replaceChildren(banner); }
    const sum = summaryBar(st.model);
    if (sum.textContent !== lastSummary) { lastSummary = sum.textContent; els.summary.replaceChildren(sum); }
    updateTabs();
  }
  if (view) view.refresh();
}

function scheduleRender() {
  if (rafPending) return;
  rafPending = true;
  if (document.hidden) { setTimeout(render, 0); } else { requestAnimationFrame(render); }
}

function updateTabs() {
  const m = st.model;
  const count = { blocks: m ? m.blocks.reduce((n, b) => n + (Number.isFinite(b.count) ? b.count : 0), 0) : 0,
    egress: m ? m.egress.length : 0, approvals: m ? m.approvals.length : 0, quarantine: m ? m.quarantine.length : 0 };
  TABS.forEach(([id, label]) => {
    const b = els.tabs[id];
    const on = route.view === id;
    b.setAttribute("aria-selected", on ? "true" : "false");
    b.setAttribute("tabindex", on ? "0" : "-1");
    if (id === "session") {
      if (route.view === "session") b.removeAttribute("hidden"); else b.setAttribute("hidden", "");
      b.textContent = route.sid ? `Session ${route.sid.slice(0, 8)}…` : label;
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
    if (id === "session") b.setAttribute("hidden", "");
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
  let m = /^#\/(sessions|blocks|egress|approvals|quarantine|policy)$/.exec(hash);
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
    default: return viewFeed(st, { togglePause });
  }
}

function applyRoute(moveFocus) {
  const r = parseRoute();
  if (r === null) return;
  route = r;
  view = makeView(r);
  clear(els.main).appendChild(view.el);
  document.title = `mcpwarden-ui: ${TITLES[r.view]}`;
  updateTabs();
  view.refresh();
  if (st.model) refreshModel();                          // loads what the new view needs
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
      li("„laufend“ heißt nur: kein session_end im Log. Ein Absturz ist von einer langsamen oder pausierten Session nicht zu unterscheiden."),
      li("Die Anzeige ist so aktuell wie das Log (Takt: eine Sekunde, bei sehr großen Logs länger). Eine Änderung in der Mitte einer Datei wird erst beim nächsten Vollcheck (alle 60 Sekunden) bemerkt."),
      li("Nur Lesen: keine Freigaben, keine Änderung von Policy oder Log."),
      li("Zeichenketten sind gekürzt; Steuer-, Bidi- und unsichtbare Zeichen erscheinen als \\uXXXX."),
      li("Die Grenzen im Einzelnen stehen in docs/ui-limits.md und docs/ui-data-limits.md."),
    ]),
  ]);
}

// ------------------------------------------------------------------ start
function boot() {
  els.conn = document.getElementById("conn");
  els.banner = document.getElementById("banner");
  els.summary = document.getElementById("summary");
  els.tablist = document.getElementById("tabs");
  els.main = document.getElementById("main");
  document.getElementById("foot").appendChild(limitsBox());
  buildTabs();
  const haveToken = takeToken();
  window.addEventListener("hashchange", () => applyRoute(true));
  if (!haveToken) {
    st.unauthorized = true;
    setConn("unauthorized");
    els.main.appendChild(h("p", { class: "notice", role: "alert" }, "Kein Token in der Adresse. Der Token steht in der URL, die mcpwarden-ui beim Start im Terminal ausgibt (…/#t=…); er wird aus der Adresszeile entfernt und nicht gespeichert. Öffne diese URL erneut."));
    return;
  }
  applyRoute(false);
  refreshModel();
  setInterval(() => { if (st.conn === "disconnected") renderConn(); }, 1000);
  startStream({
    state: (name, ms) => { setConn(name, ms); if (name === "unauthorized") st.unauthorized = true; },
    hint: (hint) => {
      if (hint.rewritten) resetData();
      refreshModel();
    },
  });
}

boot();
