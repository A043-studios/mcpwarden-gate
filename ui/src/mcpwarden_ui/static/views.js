// The views. Each one returns { el, refresh() }: el is built once, refresh() fills in the current
// data. All text from the model goes in as text (h() and s() never parse markup).
//
// A view rebuilds its content only when it changed (a signature of what it shows is compared first) and
// puts back the keyboard focus and the scroll position around the rebuild (keepFocus): a page that
// refreshes every second must not take the focus away from a link or a button.

import { h, clear, num, fmtTime, fmtRel, OUTCOME_TEXT, stateText, labelChips, tableOf, keepFocus,
  sessionHref, anchorHref, validSid } from "./dom.js";
import { labelStrip } from "./strip.js";
import { bannerState, bannerNotes, stableSig, kindText, outcomeText, stateHint, groupLabel, truncText, GROUPS } from "./logic.js";

const NOT_PROVEN = "Die Zeilen passen zueinander. Das beweist nicht, dass nichts geändert oder gekürzt wurde (kein externer Anker).";
const UNREADABLE = "Zeile(n) nicht lesbar (bei laufender Session evtl. halb geschriebene letzte Zeile)";
const MAX_LIST = 100;

// ------------------------------------------------------------------ small pieces
function short(sid) {
  return typeof sid === "string" && sid.length > 8 ? `${sid.slice(0, 8)}…` : String(sid);
}

function sessLink(sid, text, key) {
  const href = sessionHref(sid);
  return href ? h("a", { href, title: `Session ${sid}`, "data-key": key || `sess:${sid}` }, text === undefined ? short(sid) : text) : h("span", null, String(sid));
}

function seqLink(sid, seq, key) {
  if (!validSid(sid) || !Number.isInteger(seq) || seq < 0) return h("span", { class: "muted" }, "–");
  const href = anchorHref(`s-${sid}-${seq}`);
  return href ? h("a", { href, "data-key": key || `seq:${sid}:${seq}` }, `${seq}`) : h("span", null, `${seq}`);
}

function put(parent, node) {
  if (node) parent.appendChild(node);
}

function note(text, cls = "notice") {
  return h("p", { class: cls }, text);
}

function truncNote(trunc, key, label) {
  const n = trunc && trunc[key];
  return n ? note(`${num(n)} ${label || truncText(key) || key} nicht gezeigt.`) : null;
}

function outcomeCell(outcome) {
  const t = outcomeText(outcome);
  return t ? h("span", { class: `out out-${outcome}` }, t) : h("span", { class: "muted" }, "–");
}

function kindCell(e) {
  const known = kindText(e.kind);
  return h("span", null, [e.label || known || e.kind, " ", h("code", { class: "kind" }, e.kind)]);
}

function whyCell(e) {
  const parts = [];
  if (e.control) parts.push(h("code", { class: "ctl" }, e.control));
  if (e.reason) parts.push(" ", e.reason);
  return parts.length ? h("span", null, parts) : h("span", { class: "muted" }, "–");
}

function labelsCell(e) {
  return h("span", { class: "labelpair" }, [labelChips(e.labels_before), h("span", { "aria-label": "danach" }, " → "), labelChips(e.labels, "nicht protokolliert")]);
}

function section(id, title, kids) {
  return h("section", { "aria-labelledby": id }, [h("h2", { id, tabindex: -1 }, title), kids]);
}

function explain(f) {
  const detail = f.detail || "";
  switch (f.code) {
    case "unterminated": {
      const sid = detail.startsWith("session ") ? detail.slice(8) : detail;
      return `Session ${sid}: kein session_end im Log (Ende, Unterbrechung, noch laufende Session oder am Ende abgeschnittenes Log; nicht unterscheidbar).`;
    }
    case "empty_log": return "Das Log enthält keine Session.";
    case "log_rewritten": return "Die Log-Datei wurde seit dem letzten Lesen verändert (ersetzt, gekürzt oder in der Mitte geändert). Die Anzeige beginnt neu; was vorher gezeigt wurde, ist nicht mehr belegt.";
    case "file_removed": return "Eine schon gelesene Datei des Logs ist verschwunden.";
    case "file_replaced": return "Eine schon gelesene Datei wurde durch etwas anderes ersetzt (Link, FIFO, Verzeichnis oder unlesbar).";
    case "too_many_files": return "Das Verzeichnis hat mehr Dateien, als gelesen werden (nur die neuesten 5.000).";
    case "log_limit_reached": return "Die Grenze für gelesene Zeilen oder Bytes ist erreicht; der Rest wird nicht gelesen.";
    case "tail_error": return "Beim Lesen des Logs trat ein interner Fehler auf; die Anzeige kann unvollständig sein.";
    case "foreign_session": return "Eine Zeile gehört zu einer anderen Session als ihre Datei.";
    default: return null;
  }
}

// ------------------------------------------------------------------ banner and summary
// opts.readErrors: how often the reader of the server failed (it keeps running; the display may be stale)
export function chainBanner(model, opts = {}) {
  const chain = model.chain || {};
  const sum = model.summary || {};
  const all = Array.isArray(chain.ordered) ? chain.ordered : [];
  const unreadable = all.filter((f) => f.code === "unparsable_line");
  const problems = all.filter((f) => f.severity === "problem" && f.code !== "unparsable_line");
  const warnings = all.filter((f) => f.severity === "warning" && f.code !== "unparsable_line");
  const rewritten = problems.some((f) => f.code === "log_rewritten");
  const notes = bannerNotes(model);
  const readErrors = Number.isInteger(opts.readErrors) ? opts.readErrors : 0;
  if (readErrors > 0) notes.push(`Lesefehler: Anzeige kann veraltet sein (${readErrors} Lesefehler seit dem Start des Servers; er liest weiter).`);

  const state = bannerState(model);
  let cls = "ok";
  let head = "Chain-Status: ok";
  let lead = NOT_PROVEN;
  if (state === "unknown") {
    cls = "broken";
    head = "Chain-Status: unbekannt";
    lead = "Dem Modell fehlen Angaben zur Kette; es wird nichts als „ok“ gezeigt.";
  } else if (state === "broken") {
    cls = "broken";
    head = "Chain-Status: BROKEN";
    lead = "Die Hash-Kette des Logs ist gebrochen. Diese Anzeige ist nicht belegt.";
  } else if (state === "warn" || readErrors > 0 || unreadable.length) {
    cls = "warn";
    head = "Chain-Status: ok (mit Hinweisen)";
    lead = `${NOT_PROVEN} Es gibt Hinweise.`;
  }
  const el = h("div", { class: `banner ${cls}`, id: "chain-status", role: cls === "broken" ? "alert" : "status", "aria-live": cls === "broken" ? null : "off" }, [
    h("h2", null, head), h("p", null, lead),
  ]);
  if (rewritten) {
    el.appendChild(h("p", { class: "rewrite" }, [h("strong", null, "Achtung: "), "Die Log-Datei wurde seit dem letzten Lesen verändert. Ein Log wird nur angehängt; eine Veränderung ist ein Befund, kein Normalfall."]));
  }
  const list = (items, mapper) => {
    const ul = h("ul", null, items.slice(0, MAX_LIST).map(mapper));
    if (items.length > MAX_LIST) ul.appendChild(h("li", null, `… und ${items.length - MAX_LIST} weitere`));
    return ul;
  };
  const withWhy = (f) => {
    const why = explain(f);
    return h("li", null, why ? [why, " ", h("span", { class: "sub" }, ["(Code: ", h("code", null, f.text), ")"])] : h("code", null, f.text));
  };
  if (problems.length) { el.appendChild(h("p", null, `Probleme (${problems.length}):`)); el.appendChild(list(problems, withWhy)); }
  if (unreadable.length) {
    el.appendChild(h("p", null, `${chain.unparsable || unreadable.length} ${UNREADABLE}:`));
    el.appendChild(list(unreadable, (f) => h("li", null, h("code", null, f.text))));
  }
  if (warnings.length) { el.appendChild(h("p", null, `Warnungen (${warnings.length}):`)); el.appendChild(list(warnings, withWhy)); }
  if (notes.length) el.appendChild(h("ul", null, notes.map((t) => h("li", null, t))));
  void sum;
  return el;
}

export function summaryBar(model) {
  const s = model.summary || {};
  const item = (k, v) => h("div", { class: "stat" }, [h("dt", null, k), h("dd", null, v)]);
  const span = s.first_ts !== null && s.first_ts !== undefined ? `${fmtTime(s.first_ts)} bis ${fmtTime(s.last_ts)}` : "–";
  return h("dl", { class: "stats", "aria-label": "Zusammenfassung" }, [
    item("Sessions", num(s.sessions)), item("Aufrufe", num(s.calls)), item("erlaubt", num(s.allowed)),
    item("blockiert", num(s.blocked)), item("gefragt", num(s.asked)), item("gestempelt", num(s.stamped)),
    item("freigegeben", num(s.granted)), item("Zeitraum", span),
  ]);
}

// ------------------------------------------------------------------ live feed
function newestSessions(model, n) {
  const list = Array.isArray(model.sessions) ? model.sessions.slice() : [];
  list.sort((a, b) => (b.start_ts ?? 0) - (a.start_ts ?? 0));
  return list.slice(0, n);
}

export function viewFeed(st, act) {
  const f = st.filters;
  const el = h("div", null);
  const chips = h("ul", { class: "sesschips", "aria-label": "Sessions, neueste zuerst" });
  const pause = h("button", { type: "button", "aria-pressed": "false", class: "btn", "data-key": "pause", on: { click: () => act.togglePause() } }, "Pause");
  const mkSelect = (id, label, options, key) => {
    const sel = h("select", { id, "data-key": id, on: { change: (e) => { f[key] = e.target.value; refresh(); } } },
      options.map(([v, t]) => h("option", { value: v, selected: f[key] === v }, t)));
    return h("label", { for: id }, [label, " ", sel]);
  };
  const mkText = (id, label, key) => {
    const inp = h("input", { id, "data-key": id, type: "search", value: f[key], maxlength: 80, autocomplete: "off", spellcheck: "false",
      on: { input: (e) => { f[key] = e.target.value; refresh(); } } });
    return h("label", { for: id }, [label, " ", inp]);
  };
  const controls = h("div", { class: "controls", role: "group", "aria-label": "Filter" }, [
    mkSelect("f-group", "Art", [["", "alle"]].concat(Object.keys(GROUPS).map((k) => [k, groupLabel(k)])), "group"),
    mkSelect("f-out", "Ergebnis", [["", "alle"]].concat(Object.keys(OUTCOME_TEXT).map((k) => [k, outcomeText(k)])), "outcome"),
    mkText("f-tool", "Tool", "tool"), mkText("f-ctl", "Kontrolle", "control"), pause,
  ]);
  const status = h("p", { class: "muted", role: "status", "aria-live": "polite" });
  const holder = h("div", null);
  const more = h("div", null);
  const live = h("div", null);
  live.append(chips, status, holder, more);
  el.append(h("h2", { id: "h-feed", tabindex: -1 }, "Live-Feed"),
    h("p", { class: "muted" }, "Neueste Ereignisse über alle Sessions (die letzten Ereignisse der neuesten Sessions). Zahlen und Zustände stammen nur aus dem Log."),
    controls, live);
  let lastSig = null;

  function pass(e) {
    if (f.group && e.group !== f.group) return false;
    if (f.outcome && e.outcome !== f.outcome) return false;
    if (f.tool && !String(e.tool).toLowerCase().includes(f.tool.toLowerCase())) return false;
    if (f.control && !String(e.control).toLowerCase().includes(f.control.toLowerCase())) return false;
    return true;
  }

  function refresh() {
    const model = st.model;
    if (!model) return;
    const newest = newestSessions(model, 8);
    const sig = stableSig([f.group, f.outcome, f.tool, f.control, st.paused, st.pausedKeys.size, st.dataVersion,
      newest.map((x) => [x.sid, x.state])]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(live, () => {
      clear(chips);
      newest.forEach((sess) => {
        chips.appendChild(h("li", null, [sessLink(sess.sid, short(sess.sid), `chip:${sess.sid}`), " ",
          h("span", { class: `state state-${sess.state}`, title: stateHint(sess.state) || "" }, stateText(sess.state))]));
      });
      pause.setAttribute("aria-pressed", st.paused ? "true" : "false");
      pause.textContent = st.paused ? "Fortsetzen" : "Pause";
      const all = st.feedRows();
      const frozen = st.paused ? st.pausedKeys : null;
      const shown = [];
      let pending = 0;
      let matching = 0;
      for (const e of all) {
        if (!pass(e)) continue;
        if (frozen && !frozen.has(e.key)) { pending += 1; continue; }
        matching += 1;
        if (shown.length < 300) shown.push(e);
      }
      status.textContent = st.paused
        ? `Pausiert. ${pending} neue Ereignisse warten (sie werden beim Fortsetzen gezeigt).`
        : `${matching} Ereignisse passen zu den Filtern.`;
      if (!all.length) {
        clear(holder).appendChild(note("Noch keine Ereignisse im Log.", "muted"));
      } else {
        const rows = shown.map((e) => ({
          attrs: { class: `row row-${e.outcome || "none"}`, "data-key": `row:${e.key}` },
          cells: [fmtTime(e.ts), sessLink(e.sid, undefined, `r:${e.key}:s`), seqLink(e.sid, e.seq, `r:${e.key}:q`), kindCell(e), e.tool || h("span", { class: "muted" }, "–"),
            outcomeCell(e.outcome), whyCell(e), labelsCell(e), e.mode || h("span", { class: "muted" }, "–")],
        }));
        clear(holder).appendChild(tableOf(["Zeit", "Session", "seq", "Ereignis", "Tool", "Ergebnis", "Warum", "Labels vorher → nachher", "Modus"], rows, { label: "Live-Feed" }));
      }
      clear(more);
      if (matching > shown.length) more.appendChild(note(`${matching - shown.length} weitere Ereignisse nicht gezeigt (die ältesten).`));
      more.appendChild(note("Je Session reicht der Feed nur so weit zurück, wie geladen wurde (die letzten Ereignisse); die ganze Zeitleiste steht in der Session-Ansicht.", "muted"));
    });
  }
  return { el, refresh };
}

// ------------------------------------------------------------------ sessions
const SORTS = [
  ["sid", "Session"], ["state", "Zustand"], ["start_ts", "Start"], ["end_ts", "Ende"], ["profile", "Profil"],
  ["events", "Ereignisse"], ["calls", "Aufrufe"], ["blocked", "Blockiert"], ["asked", "Gefragt"],
  ["stamped", "Gestempelt"], ["granted", "Freigegeben"], ["flow_trigger_seq", "Flow-Schutz"],
];

// the control names of the flow protection as the log writes them; anything else is shown as "unbekannt"
function flowName(c) { return c === "integrity" || c === "rule_of_two" ? c : "unbekannt"; }

function cmp(a, b) {
  const na = a === null || a === undefined;
  const nb = b === null || b === undefined;
  if (na || nb) return na === nb ? 0 : na ? 1 : -1;     // missing values always last
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0;
}

export function viewSessions(st) {
  const el = h("div", null);
  const holder = h("div", null);
  const kinds = h("div", null);
  const foot = h("div", null);
  const body = h("div", null);
  body.append(holder, foot, kinds);
  el.append(h("h2", { id: "h-sessions", tabindex: -1 }, "Sessions"),
    h("p", { class: "muted" }, "Klick auf eine Spaltenüberschrift sortiert. „laufend“ heißt nur: kein session_end im Log."), body);
  let lastSig = null;

  function refresh() {
    const model = st.model;
    if (!model) return;
    const sig = stableSig([model.sessions, model.summary, st.sort]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(body, () => {
      const list = (model.sessions || []).slice();
      const { key, dir } = st.sort;
      list.sort((a, b) => {
        const missing = a[key] == null || b[key] == null;          // a missing value is always last, whatever the direction
        return cmp(a[key], b[key]) * (missing ? 1 : dir) || cmp(a.start_ts, b.start_ts);
      });
      const head = h("tr", null, SORTS.map(([k, t]) => {
        const active = st.sort.key === k;
        return h("th", { scope: "col", "aria-sort": active ? (st.sort.dir > 0 ? "ascending" : "descending") : "none" },
          h("button", { type: "button", class: "sortbtn", "data-key": `sort:${k}`, on: { click: () => { st.sort = { key: k, dir: active ? -st.sort.dir : (k === "start_ts" ? -1 : 1) }; refresh(); } } },
            [t, active ? (st.sort.dir > 0 ? " ▲" : " ▼") : ""]));
      }));
      const rows = list.map((s) => h("tr", { class: `row row-${s.state}` }, [
        h("td", null, h("a", { href: sessionHref(s.sid) || null, "data-key": `sess:${s.sid}` }, [h("code", null, s.sid)])),
        h("td", null, h("span", { class: `state state-${s.state}`, title: stateHint(s.state) || "" }, stateText(s.state))),
        h("td", null, fmtTime(s.start_ts)), h("td", null, s.end_ts === null ? "–" : fmtTime(s.end_ts)),
        h("td", null, s.profile || "–"), h("td", null, num(s.events)), h("td", null, num(s.calls)),
        h("td", null, num(s.blocked)), h("td", null, num(s.asked)), h("td", null, num(s.stamped)), h("td", null, num(s.granted)),
        h("td", null, s.flow_trigger_seq === null || s.flow_trigger_seq === undefined
          ? h("span", { class: "muted" }, "–")
          : h("a", { href: anchorHref(`s-${s.sid}-${s.flow_trigger_seq}`) || null, class: "r2badge", "data-key": `r2:${s.sid}` }, `Flow-Schutz (${flowName(s.flow_trigger_control)}) ab seq ${s.flow_trigger_seq}`)),
      ]));
      clear(holder).appendChild(h("div", { class: "tablewrap", tabindex: 0, role: "region", "aria-label": "Sessions", "data-key": "wrap:Sessions" },
        h("table", null, [h("caption", null, `${list.length} Sessions`), h("thead", null, head), h("tbody", null, rows)])));
      clear(foot);
      put(foot, truncNote(model.summary.truncated, "sessions", "ältere Sessions"));
      if (model.summary.sessions_unvouched) foot.appendChild(note(`${num(model.summary.sessions_unvouched)} Pseudo-Session(s) ohne Beleg zählen nicht als Session (${num(model.summary.unvouched_rows)} Zeile(n)).`));
      clear(kinds);
      const bk = model.summary.by_kind || {};
      const names = Object.keys(bk).sort();
      if (names.length) {
        kinds.appendChild(h("h3", null, "Ereignisse nach Art"));
        kinds.appendChild(tableOf(["Ereignis", "Bedeutung", "Anzahl"], names.map((k) => ({
          cells: [h("code", null, k), kindText(k) || h("span", { class: "muted" }, "unbekanntes Ereignis"), num(bk[k])] })), { label: "Ereignisse nach Art" }));
      }
    });
  }
  return { el, refresh };
}

// ------------------------------------------------------------------ session detail
const PAGE = 200;

export function viewSession(st, sid, focusAnchor) {
  const el = h("div", null);
  let shown = PAGE;
  let order = "asc";
  const info = h("div", null);
  const stripBox = h("div", null);
  const tl = h("div", null);
  const body = h("div", null);
  body.append(info, stripBox, tl);
  el.append(h("h2", { id: "h-session", tabindex: -1 }, ["Session ", h("code", null, sid)]), body);
  let lastStrip = "";
  let lastSig = null;
  let focused = false;

  function refresh() {
    const model = st.model;
    if (!model) return;
    const sess = (model.sessions || []).find((x) => x.sid === sid);
    const bucket = st.detail && st.detail.sid === sid ? st.detail : null;
    const events = bucket ? bucket.events : [];
    const last = events.length ? events[events.length - 1].anchor : "";
    const sig = stableSig([sess || null, bucket ? [bucket.id, bucket.loaded, bucket.error, events.length, last] : null, order, shown, focused]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(body, () => {
      if (!sess) {
        clear(info).appendChild(note("Diese Session steht nicht im Modell (die Tabelle zeigt die 500 neuesten Sessions) oder das Log kennt sie nicht.", "notice"));
        clear(stripBox); clear(tl);
        return;
      }
      const kv = (k, v) => h("div", { class: "kv" }, [h("dt", null, k), h("dd", null, v)]);
      clear(info).appendChild(h("dl", { class: "kvs" }, [
        kv("Zustand", [h("span", { class: `state state-${sess.state}` }, stateText(sess.state)), " ", h("span", { class: "muted" }, stateHint(sess.state) || "")]),
        kv("Datei", sess.file || "–"), kv("Profil", sess.profile || "–"), kv("Start", fmtTime(sess.start_ts)),
        kv("Ende", sess.end_ts === null ? "–" : fmtTime(sess.end_ts)), kv("Gateway-Version", sess.gateway_version || "–"),
        kv("policy_sha256", sess.policy_sha256 ? h("code", { class: "hash" }, sess.policy_sha256) : "–"),
        kv("lock_sha256", sess.lock_sha256 ? h("code", { class: "hash" }, sess.lock_sha256) : "–"),
        kv("Ereignisse", `${num(sess.events)} (Aufrufe ${num(sess.calls)}, blockiert ${num(sess.blocked)}, gefragt ${num(sess.asked)}, gestempelt ${num(sess.stamped)}, freigegeben ${num(sess.granted)})`),
        kv("Labels am Ende", labelChips(sess.labels_end)),
        kv("Flow-Schutz", sess.flow_trigger_seq === undefined ? "keine Angabe"
          : sess.flow_trigger_seq === null ? "nicht ausgelöst"
          : (sess.flow_trigger_in_view ? h("a", { href: anchorHref(`s-${sid}-${sess.flow_trigger_seq}`) || null, "data-key": "r2" }, `ausgelöst bei seq ${sess.flow_trigger_seq} (Kontrolle ${flowName(sess.flow_trigger_control)})`) : `ausgelöst bei seq ${sess.flow_trigger_seq} (Kontrolle ${flowName(sess.flow_trigger_control)}; älter als die gezeigte Zeitleiste)`)),
      ]));
      const stripSig = stableSig([sess.strip, sess.flow_trigger_seq, sess.flow_trigger_control]);
      if (stripSig !== lastStrip) { lastStrip = stripSig; clear(stripBox).appendChild(labelStrip(sess)); }

      clear(tl);
      tl.appendChild(h("h3", null, "Zeitleiste"));
      if (!bucket || !bucket.loaded) {
        tl.appendChild(note("Lade die Ereignisse …", "muted"));
        return;
      }
      if (sess.events_truncated) tl.appendChild(note(`${num(sess.events_truncated)} ältere Ereignisse nicht gezeigt (die Zeitleiste behält die letzten 2.000).`));
      if (bucket.error) tl.appendChild(note("Die Ereignisse konnten nicht vollständig geladen werden. Es kommt ein neuer Versuch.", "notice"));
      const ordered = order === "asc" ? events : events.slice().reverse();
      if (focusAnchor && !focused) {
        const i = ordered.findIndex((e) => e.anchor === focusAnchor);
        if (i >= shown) shown = i + 1;
      }
      tl.appendChild(h("div", { class: "controls" }, [
        h("button", { type: "button", class: "btn", "data-key": "order", on: { click: () => { order = order === "asc" ? "desc" : "asc"; refresh(); } } },
          order === "asc" ? "Neueste zuerst" : "Älteste zuerst"),
      ]));
      const rows = ordered.slice(0, shown).map((e) => ({
        attrs: { id: e.anchor, tabindex: -1, "data-key": e.anchor ? `ev:${e.anchor}` : null, class: `row row-${e.outcome || "none"}${e.anchor === focusAnchor ? " target" : ""}` },
        cells: [e.seq === null || e.seq === undefined ? "–" : num(e.seq), fmtRel(e.rel_ms), kindCell(e), e.tool || h("span", { class: "muted" }, "–"),
          outcomeCell(e.outcome), whyCell(e), labelsCell(e), e.mode || h("span", { class: "muted" }, "–")],
      }));
      tl.appendChild(tableOf(["seq", "Zeit seit Start", "Ereignis", "Tool", "Ergebnis", "Warum", "Labels vorher → nachher", "Modus"], rows, { label: "Zeitleiste der Session" }));
      if (ordered.length > shown) {
        tl.appendChild(h("p", null, [`${ordered.length - shown} weitere Ereignisse nicht gezeigt. `,
          h("button", { type: "button", class: "btn", "data-key": "more", on: { click: () => { shown += PAGE; refresh(); } } }, `${Math.min(PAGE, ordered.length - shown)} weitere zeigen`)]));
      }
    });
    if (focusAnchor && !focused && bucket && bucket.loaded && events.some((e) => e.anchor === focusAnchor)) {
      focused = true;                                  // once: go to the row an anchor named (after the rebuild, so the scroll stays)
      const row = el.querySelector(".row.target");
      if (row) { row.scrollIntoView({ block: "center" }); row.focus({ preventScroll: true }); }
    }
  }
  return { el, refresh };
}

// ------------------------------------------------------------------ tables: blocks, egress, approvals, quarantine
export function viewBlocks(st) {
  const el = h("div", null);
  const holder = h("div", null);
  el.append(h("h2", { id: "h-blocks", tabindex: -1 }, "Blockierungen"),
    h("p", { class: "muted" }, "Je Kontrolle: wie oft sie einen Aufruf blockiert hat, bei welchen Tools und mit welcher Begründung (so wie sie im Log steht)."), holder);
  let lastSig = null;
  function refresh() {
    const m = st.model;
    if (!m) return;
    const sig = stableSig([m.blocks, m.summary.truncated]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(holder, () => {
      clear(holder);
      if (!m.blocks.length) { holder.appendChild(note("Keine Blockierungen im Log.", "muted")); return; }
      holder.appendChild(tableOf(["Kontrolle", "Anzahl", "Tools", "Begründungen"], m.blocks.map((b) => ({ cells: [
        h("code", { class: "ctl" }, b.control || "(leer)"), num(b.count),
        h("span", null, [b.tools.join(", ") || "–", b.tools_truncated ? ` … ${b.tools_truncated} weitere nicht gezeigt` : ""]),
        h("ul", { class: "plain" }, [b.reasons.map((r) => h("li", null, [r.text || "(keine Begründung)", " ", h("span", { class: "muted" }, `(${num(r.count)}×)`)])),
          b.reasons_truncated ? h("li", { class: "muted" }, `${b.reasons_truncated} weitere nicht gezeigt`) : null]),
      ] })), { label: "Blockierungen" }));
      put(holder, truncNote(m.summary.truncated, "blocks"));
    });
  }
  return { el, refresh };
}

export function viewEgress(st) {
  const el = h("div", null);
  const holder = h("div", null);
  el.append(h("h2", { id: "h-egress", tabindex: -1 }, "Ziele (Egress)"),
    h("p", { class: "muted" }, "Hosts, die in Aufrufen als Ziel vorkamen. „weitergeleitet“ zählt nur erlaubte Aufrufe. Ob ein Host auf der Allowlist steht, wird nur mit --policy verglichen."), holder);
  let lastSig = null;
  function refresh() {
    const m = st.model;
    if (!m) return;
    const cutAllow = st.policy && st.policy.known ? st.policy.egress_allow_truncated : 0;
    const sig = stableSig([m.egress, m.summary.truncated, cutAllow]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(holder, () => {
      clear(holder);
      if (!m.egress.length) { holder.appendChild(note("Keine Ziele im Log.", "muted")); return; }
      holder.appendChild(tableOf(["Ziel", "Aufrufe mit Ziel", "davon weitergeleitet", "Allowlist", "Zuerst gesehen"], m.egress.map((e) => ({
        attrs: { class: e.allowed === false ? "row row-blocked" : "row" },
        cells: [h("code", null, e.host), num(e.count), num(e.sent),
          e.allowed === true ? "auf der Allowlist" : e.allowed === false ? h("strong", null, "nicht auf der Allowlist") : h("span", { class: "muted" }, "unbekannt (ohne --policy)"),
          e.first && validSid(e.first.sid) ? [sessLink(e.first.sid, undefined, `eg:${e.host}:s`), " seq ", seqLink(e.first.sid, e.first.seq, `eg:${e.host}:q`)] : "–"],
      })), { label: "Ziele" }));
      put(holder, truncNote(m.summary.truncated, "egress"));
      if (cutAllow > 0) {
        holder.appendChild(note(`gekürzt: Die Allowlist hat ${num(cutAllow)} Einträge mehr, als die Policy-Ansicht zeigt. Der Vergleich in dieser Tabelle verwendet die ganze Allowlist.`));
      }
    });
  }
  return { el, refresh };
}

export function viewApprovals(st) {
  const el = h("div", null);
  const holder = h("div", null);
  el.append(h("h2", { id: "h-approvals", tabindex: -1 }, "Freigaben"),
    h("p", { class: "muted" }, "Je Kontrolle: wie oft eine Freigabe verlangt wurde, wie oft sie erteilt oder nur gestempelt (ohne Prüfung durchgelassen) wurde."), holder);
  let lastSig = null;
  function refresh() {
    const m = st.model;
    if (!m) return;
    const sig = stableSig([m.approvals, m.summary.truncated]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(holder, () => {
      clear(holder);
      if (!m.approvals.length) { holder.appendChild(note("Keine Freigaben im Log.", "muted")); return; }
      holder.appendChild(tableOf(["Kontrolle", "gefragt", "freigegeben", "gestempelt", "Quote", "Hinweise"], m.approvals.map((a) => ({ cells: [
        h("code", { class: "ctl" }, a.control || "(leer)"), num(a.asked), num(a.granted), num(a.stamped),
        a.rate_percent === null ? "–" : `${a.rate_percent} %`,
        h("span", null, [
          a.fatigue ? h("strong", { class: "flag" }, "Approval-Fatigue: mindestens 95 % von mindestens 10 Anfragen freigegeben; die Prüfung kann zur Gewohnheit geworden sein. ") : null,
          a.unreviewed ? h("strong", { class: "flag" }, "ohne Prüfung durchgelassen (gestempelt). ") : null,
          !a.fatigue && !a.unreviewed ? h("span", { class: "muted" }, "–") : null]),
      ] })), { label: "Freigaben" }));
      put(holder, truncNote(m.summary.truncated, "approvals"));
    });
  }
  return { el, refresh };
}

export function viewQuarantine(st) {
  const el = h("div", null);
  const holder = h("div", null);
  el.append(h("h2", { id: "h-quarantine", tabindex: -1 }, "Quarantäne"),
    h("p", { class: "muted" }, "Server und Tools, die das Gateway nicht durchgelassen hat (geändert, neu oder nicht geprüft)."), holder);
  let lastSig = null;
  function refresh() {
    const m = st.model;
    if (!m) return;
    const sig = stableSig([m.quarantine, m.summary.truncated]);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(holder, () => {
      clear(holder);
      if (!m.quarantine.length) { holder.appendChild(note("Keine Quarantäne im Log.", "muted")); return; }
      holder.appendChild(tableOf(["Session", "seq", "Art", "Server / Tool", "Grund"], m.quarantine.map((q, i) => ({ cells: [
        sessLink(q.sid, undefined, `q:${i}:s`), seqLink(q.sid, q.seq, `q:${i}:q`), kindText(q.kind) || q.kind, q.server || q.tool || "–", q.reason || "–"] })), { label: "Quarantäne" }));
      put(holder, truncNote(m.summary.truncated, "quarantine"));
    });
  }
  return { el, refresh };
}

// ------------------------------------------------------------------ policy
export function viewPolicy(st) {
  const el = h("div", null);
  const holder = h("div", null);
  el.append(h("h2", { id: "h-policy", tabindex: -1 }, "Policy"), holder);
  let lastSig = null;
  const cutNote = (n, what) => (Number.isInteger(n) && n > 0 ? note(`gekürzt: ${num(n)} weitere ${what} nicht gezeigt.`) : null);
  function refresh() {
    const p = st.policy;
    const sig = stableSig(p === undefined ? "loading" : p);
    if (sig === lastSig) return;
    lastSig = sig;
    keepFocus(holder, () => {
      clear(holder);
      if (p === undefined || p === null) { holder.appendChild(note("Lade die Policy …", "muted")); return; }
      if (p.error) { holder.appendChild(note("Die Policy konnte nicht geladen werden.", "notice")); return; }
      if (!p.known) { holder.appendChild(note("Keine Policy angegeben. Mit --policy gateway.toml gestartet, zeigt diese Ansicht die Policy und vergleicht die Ziele mit der Allowlist.", "notice")); return; }
      holder.appendChild(h("p", { class: "muted" }, "Start-Befehle sind maskiert (Geheimnisse in Argumenten erscheinen als ***); von env stehen nur die Namen da, nie die Werte. Die Maskierung ist eine Heuristik: ein Geheimnis in einer Form, die niemand bedacht hat, würde hier stehen."));
      if (p.size_truncated) holder.appendChild(note("gekürzt: Die Antwort ist auf eine feste Größe begrenzt; zuerst werden die Tool-Listen der Server gekürzt."));
      const kv = (k, v) => h("div", { class: "kv" }, [h("dt", null, k), h("dd", null, v)]);
      holder.appendChild(h("dl", { class: "kvs" }, [
        kv("Besitzer (owner)", p.owner || "–"),
        kv("Allowlist (egress_allow)", p.egress_allow.length ? p.egress_allow.map((x) => h("code", { class: "pill" }, x)) : "leer: kein Ziel erlaubt"),
        kv("Start-Labels", labelChips(p.initial_labels)),
        kv("Grenzen", `max_calls ${num(p.limits.max_calls)}, je Tool ${num(p.limits.max_calls_per_tool)}, abgelehnt ${num(p.limits.max_rejected)}, Freigabe-Timeout ${num(p.limits.approval_timeout)} s`),
        kv("Prüfsumme der Policy", p.source_sha256 ? h("code", { class: "hash" }, p.source_sha256) : "–"),
      ]));
      put(holder, p.egress_allow_truncated > 0
        ? note(`gekürzt: ${num(p.egress_allow_truncated)} weitere Allowlist-Einträge nicht gezeigt. Angewendet und in der Tabelle „Ziele“ verglichen wird die ganze Allowlist.`) : null);
      holder.appendChild(h("h3", null, "Kontrollen"));
      holder.appendChild(tableOf(["Kontrolle", "Wert"], Object.keys(p.controls).sort().map((k) => ({
        cells: [h("code", null, k), p.controls[k] === true ? "an" : p.controls[k] === false ? h("strong", null, "aus") : String(p.controls[k])] })), { label: "Kontrollen" }));
      holder.appendChild(h("h3", null, "Server"));
      p.servers.forEach((s) => {
        holder.appendChild(h("section", { class: "srv", "aria-label": `Server ${s.name}` }, [
          h("h4", null, [s.name, " ", h("span", { class: "muted" }, `(${s.trust === "internal" ? "intern" : "Dritt-Anbieter"})`)]),
          h("dl", { class: "kvs" }, [
            kv("Programm", h("code", null, s.program || "–")), kv("Start (maskiert)", h("code", { class: "cmd" }, s.start.join(" "))),
            kv("env (nur Namen)", s.env_names.length ? s.env_names.join(", ") : "–"),
            kv("env_passthrough", s.env_passthrough.length ? s.env_passthrough.join(", ") : "–")]),
          cutNote(s.start_truncated, "Argumente des Start-Befehls"),
          s.tools.length ? tableOf(["Tool", "Wirkung (effect)", "Labels der Ausgabe", "Empfänger-Argumente", "Pfad-Argumente", "Antwort an Besitzer ok"], s.tools.map((t) => ({ cells: [
            h("code", null, t.name), t.effect || h("span", { class: "muted" }, "Vorgabe"), labelChips(t.labels, "Vorgabe nach Vertrauen"),
            t.recipient_args.join(", ") || "–", (t.path_args || []).join(", ") || "–", t.owner_reply_ok ? "ja" : "nein"] })), { label: `Tools von ${s.name}` })
            : h("p", { class: "muted" }, "Keine Tool-Policies eingetragen (Vorgaben nach Vertrauensstufe)."),
          cutNote(s.tools_truncated, "Tools"),
        ]));
      });
      put(holder, cutNote(p.servers_truncated, "Server"));
      holder.appendChild(h("h3", null, "Profile"));
      holder.appendChild(tableOf(["Profil", "Erlaubte Tools"], p.profiles.map((pr) => ({ cells: [h("code", null, pr.name),
        h("span", null, [pr.allow.join(", ") || "–", pr.allow_truncated > 0 ? ` … gekürzt: ${num(pr.allow_truncated)} weitere nicht gezeigt` : ""])] })), { label: "Profile" }));
      put(holder, cutNote(p.profiles_truncated, "Profile"));
    });
  }
  return { el, refresh };
}
