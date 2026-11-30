// The label strip of a session as SVG (createElementNS only): one segment per stretch of equal
// session labels along the seq axis, a pattern and a letter in each (colour is never the only
// carrier), the mark of the first flow-protection trigger, and the same data again as a table for screen readers.

import { h, s, tableOf, num, own } from "./dom.js";

const W = 1000;          // width of the drawing in its own units (it scales to the page)
const BAR_Y = 26;
const BAR_H = 30;
const MARKS = { none: "–", U: "U", D: "D", UD: "UD", other: "?" };
const NAMES = {
  none: "keine Labels", U: "U: unvertraute Eingabe", D: "D: private Daten",
  UD: "U und D zugleich", other: "andere Labels",
};

function defs() {
  const mk = (state, inner) => {
    const p = s("pattern", { id: `pat-${state}`, patternUnits: "userSpaceOnUse", width: 8, height: 8 }, [
      s("rect", { width: 8, height: 8, class: `pbg pbg-${state}` }), ...inner,
    ]);
    return p;
  };
  const stripes = (state) => [s("path", { d: "M-2,2 l4,-4 M0,8 l8,-8 M6,10 l4,-4", class: `pfg pfg-${state}`, "stroke-width": 2 })];
  const dots = (state) => [s("circle", { cx: 4, cy: 4, r: 1.8, class: `pfgf pfgf-${state}` })];
  const cross = (state) => [
    s("path", { d: "M-2,2 l4,-4 M0,8 l8,-8 M6,10 l4,-4", class: `pfg pfg-${state}`, "stroke-width": 2 }),
    s("path", { d: "M-2,6 l4,4 M0,0 l8,8 M6,-2 l4,4", class: `pfg pfg-${state}`, "stroke-width": 2 }),
  ];
  const check = (state) => [
    s("rect", { width: 4, height: 4, class: `pfgf pfgf-${state}` }),
    s("rect", { x: 4, y: 4, width: 4, height: 4, class: `pfgf pfgf-${state}` }),
  ];
  return s("defs", null, [mk("none", []), mk("U", stripes("U")), mk("D", dots("D")), mk("UD", cross("UD")), mk("other", check("other"))]);
}

export function labelStrip(sess) {
  const strip = sess.strip || {};
  const segs = Array.isArray(strip.segments) ? strip.segments.filter((g) => Number.isFinite(g.from_seq) && Number.isFinite(g.to_seq)) : [];
  const wrap = h("section", { class: "strip", "aria-labelledby": "strip-h" });
  wrap.appendChild(h("h3", { id: "strip-h" }, "Label-Streifen"));
  if (!strip.known || segs.length === 0) {
    wrap.appendChild(h("p", { class: "muted" }, "Der Verlauf der Labels ist für diese Session nicht protokolliert (ältere Logs tragen kein labels-Feld, oder die Session hat keine labelled Ereignisse)."));
    return wrap;
  }
  const r2 = Number.isFinite(sess.flow_trigger_seq) ? sess.flow_trigger_seq : null;
  const r2c = sess.flow_trigger_control === "integrity" || sess.flow_trigger_control === "rule_of_two" ? sess.flow_trigger_control : "unbekannt";
  let lo = Math.min(...segs.map((g) => g.from_seq));
  let hi = Math.max(...segs.map((g) => g.to_seq));
  if (r2 !== null) { lo = Math.min(lo, r2); hi = Math.max(hi, r2); }
  const span = hi - lo + 1;
  const x = (v) => ((v - lo) / span) * W;

  const svg = s("svg", {
    viewBox: `0 0 ${W} 86`, role: "img", preserveAspectRatio: "xMidYMid meet", class: "stripsvg",
    "aria-label": `Label-Streifen der Session, ${segs.length} Abschnitte von seq ${lo} bis ${hi}` +
      (r2 !== null ? `, Flow-Schutz ausgelöst bei seq ${r2} (Kontrolle ${r2c})` : ""),
  });
  svg.appendChild(defs());
  segs.forEach((g) => {
    const state = own(MARKS, g.state) ? g.state : "other";
    const x0 = x(g.from_seq);
    const w = Math.max(3, x(g.to_seq + 1) - x0);
    const grp = s("g", { class: `seg seg-${state}` });
    grp.appendChild(s("title", null, `seq ${g.from_seq} bis ${g.to_seq}: ${own(NAMES, state)}${g.labels && g.labels.length ? ` (${g.labels.join(", ")})` : ""}`));
    grp.appendChild(s("rect", { x: x0, y: BAR_Y, width: w, height: BAR_H, fill: `url(#pat-${state})`, class: "segrect" }));
    if (w >= 26) {
      grp.appendChild(s("text", { x: x0 + w / 2, y: BAR_Y + BAR_H / 2, "text-anchor": "middle", "dominant-baseline": "central", class: "segtext" }, own(MARKS, state)));
    }
    svg.appendChild(grp);
  });
  svg.appendChild(s("text", { x: 0, y: 78, class: "axis" }, `seq ${lo}`));
  svg.appendChild(s("text", { x: W, y: 78, "text-anchor": "end", class: "axis" }, `seq ${hi}`));
  if (r2 !== null) {
    const mx = Math.min(W - 1, x(r2) + 1);
    svg.appendChild(s("g", { class: "r2mark" }, [
      s("title", null, `Flow-Schutz: erster Auslöser bei seq ${r2}, Kontrolle ${r2c}`),
      s("line", { x1: mx, x2: mx, y1: 8, y2: BAR_Y + BAR_H + 6, "stroke-width": 3, class: "r2line" }),
      s("polygon", { points: `${mx - 7},2 ${mx + 7},2 ${mx},14`, class: "r2flag" }),
      s("text", { x: mx + (mx > W - 190 ? -12 : 12), y: 14, "text-anchor": mx > W - 190 ? "end" : "start", class: "r2text" }, `Flow-Schutz: ${r2c} (seq ${r2})`),
    ]));
  }
  wrap.appendChild(svg);
  if (strip.truncated > 0) wrap.appendChild(h("p", { class: "notice" }, `${num(strip.truncated)} weitere Abschnitte nicht gezeigt (höchstens 200).`));

  const legend = h("ul", { class: "legend", "aria-label": "Legende" }, ["none", "U", "D", "UD", "other"].map((k) =>
    h("li", null, [h("span", { class: `key key-${k}`, "aria-hidden": "true" }, own(MARKS, k)), ` ${own(NAMES, k)}`])));
  wrap.appendChild(legend);
  if (r2 !== null) wrap.appendChild(h("p", { class: "muted" }, `Die Marke zeigt den ersten Auslöser des Flow-Schutzes (Kontrolle ${r2c}), nicht jeden.`));

  const rows = segs.slice(0, 60).map((g) => ({ cells: [`${g.from_seq} bis ${g.to_seq}`, own(NAMES, own(MARKS, g.state) ? g.state : "other"), (g.labels || []).join(", ") || "–"] }));
  wrap.appendChild(h("details", null, [
    h("summary", null, "Abschnitte als Tabelle"),
    tableOf(["seq", "Zustand", "Labels"], rows, { label: "Abschnitte des Label-Streifens" }),
    segs.length > 60 ? h("p", { class: "notice" }, `${segs.length - 60} weitere Abschnitte nicht in der Tabelle gezeigt.`) : null,
  ]));
  return wrap;
}
