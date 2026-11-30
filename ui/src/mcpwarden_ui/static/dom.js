// Building the page. Everything that reaches the screen goes through h() and s(): they create
// elements with createElement(NS) and put text in with text nodes only. Attribute names come from a
// fixed list; the only link target allowed is a "#..." made of safe characters (the page's own
// routes and anchors); nothing from the log ever becomes markup, a URL or a handler.

import { num, own, stateText, OUTCOME_TEXT } from "./logic.js";

export { num, own, stateText, OUTCOME_TEXT };

const HTML_TAGS = new Set([
  "a", "article", "aside", "button", "caption", "code", "dd", "details", "dialog", "div", "dl", "dt", "em", "footer",
  "form", "h1", "h2", "h3", "h4", "header", "input", "label", "li", "main", "nav", "ol", "option", "p", "section",
  "select", "small", "span", "strong", "summary", "table", "tbody", "td", "th", "thead", "tr", "ul",
]);
const SVG_TAGS = new Set([
  "svg", "g", "rect", "line", "path", "polygon", "text", "title", "defs", "pattern", "circle",
]);
const HTML_ATTRS = new Set([
  "class", "id", "role", "tabindex", "type", "value", "for", "scope", "colspan", "title", "name",
  "placeholder", "href", "lang", "open", "hidden", "disabled", "checked", "selected", "autocomplete",
  "spellcheck", "maxlength", "aria-label", "aria-labelledby", "aria-describedby", "aria-controls",
  "aria-selected", "aria-pressed", "aria-live", "aria-sort", "aria-current", "aria-hidden", "aria-atomic",
  "aria-expanded", "aria-busy", "aria-roledescription", "data-key", "data-view", "data-sid", "data-anchor",
]);
const SVG_ATTRS = new Set([
  "class", "id", "role", "viewBox", "width", "height", "x", "y", "x1", "x2", "y1", "y2", "cx", "cy", "r", "rx",
  "d", "points", "fill", "stroke", "stroke-width", "stroke-dasharray", "transform", "text-anchor",
  "dominant-baseline", "preserveAspectRatio", "patternUnits", "patternTransform", "focusable", "tabindex",
  "aria-label", "aria-hidden", "aria-labelledby", "font-size", "opacity",
]);
const SVG_NS = "http://www.w3.org/2000/svg";
const SAFE_HREF = /^#[A-Za-z0-9\/_.-]{1,160}$/;
const SAFE_ID = /^[A-Za-z0-9_-]{1,100}$/;

function put(el, attrs, allowed) {
  if (!attrs) return;
  for (const name of Object.keys(attrs)) {
    let value = attrs[name];
    if (name === "on") {                                  // { click: fn, ... }: functions only
      for (const ev of Object.keys(value)) {
        if (typeof value[ev] === "function") el.addEventListener(ev, value[ev]);
      }
      continue;
    }
    if (!allowed.has(name) || value === false || value === null || value === undefined) continue;
    if (value === true) value = "";
    value = String(value);
    if (name === "href" && !SAFE_HREF.test(value)) continue;
    if (name === "id" && !SAFE_ID.test(value)) continue;
    el.setAttribute(name, value);
  }
}

function fill(el, children) {
  if (children === undefined || children === null || children === false) return;
  if (Array.isArray(children)) {
    for (const c of children) fill(el, c);
  } else if (typeof children === "string" || typeof children === "number") {
    el.appendChild(document.createTextNode(String(children)));
  } else if (children instanceof Node) {
    el.appendChild(children);
  }
}

export function h(tag, attrs, children) {
  if (!HTML_TAGS.has(tag)) throw new Error("tag not allowed");
  const el = document.createElement(tag);
  put(el, attrs, HTML_ATTRS);
  fill(el, children);
  return el;
}

export function s(tag, attrs, children) {
  if (!SVG_TAGS.has(tag)) throw new Error("tag not allowed");
  const el = document.createElementNS(SVG_NS, tag);
  put(el, attrs, SVG_ATTRS);
  fill(el, children);
  return el;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

// ------------------------------------------------------------------ small formatting helpers
export function fmtTime(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts)) return "–";
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return "–";
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function fmtRel(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "–";
  const sign = ms < 0 ? "−" : "+";
  const a = Math.abs(ms);
  return a < 1000 ? `${sign}${a} ms` : `${sign}${(a / 1000).toFixed(a < 10000 ? 2 : 1)} s`;
}

const SID = /^(?:[0-9a-f]{16}|n1)$/;
export function validSid(sid) {
  return typeof sid === "string" && SID.test(sid);
}

// the anchors of the model: s-<sid>, s-<sid>-<seq>, s-<sid>-<seq>-<n>, s-<sid>-i<index>
const ANCHOR = /^s-(?:[0-9a-f]{16}|n1)(?:-(?:i?[0-9]{1,10})(?:-[0-9]{1,6})?)?$/;
export function validAnchor(a) {
  return typeof a === "string" && ANCHOR.test(a);
}

export function sessionHref(sid) {
  return validSid(sid) ? `#/session/${sid}` : null;
}

export function anchorHref(anchor) {
  return validAnchor(anchor) ? `#${anchor}` : null;
}

// a label set as text chips; null = the log did not carry the field
export function labelChips(labels, none = "nicht protokolliert") {
  if (labels === null || labels === undefined) return h("span", { class: "muted", title: "Dieses Feld steht nicht im Log." }, none);
  if (!Array.isArray(labels) || labels.length === 0) return h("span", { class: "muted" }, "keine");
  return h("span", { class: "chips" }, labels.map((l) => h("span", { class: `chip chip-${l === "U" || l === "D" ? l : "x"}` }, String(l))));
}

export function tableOf(headers, rows, opts = {}) {
  const head = h("tr", null, headers.map((t) => h("th", { scope: "col" }, t)));
  const body = rows.map((r) => h("tr", r.attrs || null, r.cells.map((c) => h("td", c && c.attrs ? c.attrs : null, c && c.attrs ? c.child : c))));
  return h("div", { class: "tablewrap", tabindex: 0, role: "region", "aria-label": opts.label || "Tabelle", "data-key": `wrap:${opts.label || "table"}` },
    h("table", null, [opts.caption ? h("caption", null, opts.caption) : null, h("thead", null, head), h("tbody", null, body)]));
}

// ------------------------------------------------------------------ rebuilding without losing the place
// Runs build() (which replaces the content of root) and puts back what a person would miss: the element that
// had the keyboard focus (found again by its stable data-key), the scroll position of the page and of the
// scrollable tables. Views call it only when their content changed.
function keyOf(el, root) {
  for (let n = el; n && n !== root; n = n.parentElement) {
    if (n.hasAttribute && n.hasAttribute("data-key")) return n;
  }
  return null;
}

export function keepFocus(root, build) {
  const active = document.activeElement;
  const holder = active && active !== document.body && root.contains(active) ? keyOf(active, root) : null;
  const key = holder ? holder.getAttribute("data-key") : null;
  let sel = null;
  if (holder && typeof holder.selectionStart === "number") sel = [holder.selectionStart, holder.selectionEnd];
  const wraps = Array.from(root.querySelectorAll(".tablewrap")).map((w) => [w.getAttribute("data-key"), w.scrollLeft, w.scrollTop]);
  const pageX = window.scrollX;
  const pageY = window.scrollY;
  build();
  for (const [k, left, top] of wraps) {
    for (const w of root.querySelectorAll(".tablewrap")) {
      if (w.getAttribute("data-key") === k) { w.scrollLeft = left; w.scrollTop = top; break; }
    }
  }
  if (key !== null) {
    for (const el of root.querySelectorAll("[data-key]")) {
      if (el.getAttribute("data-key") === key) {
        el.focus({ preventScroll: true });
        if (sel && typeof el.setSelectionRange === "function") { try { el.setSelectionRange(sel[0], sel[1]); } catch (e) { /* not a text field */ } }
        break;
      }
    }
  }
  if (window.scrollX !== pageX || window.scrollY !== pageY) window.scrollTo(pageX, pageY);
}
