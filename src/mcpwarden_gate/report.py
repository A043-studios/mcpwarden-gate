"""``mcpwarden-gate report``: one self-contained, deterministic HTML file from an audit log.

The report only reads: it shows what the log says (decisions, reasons, labels, destinations,
approvals), never more, and it never decides anything. Chain checks are not done here: the result
of ``evidence.verify_log`` is shown as it is (see docs/SPEC-report.md).

Properties the page keeps by construction:

* deterministic: no clock, no randomness, stable sorting, so the same log gives the same bytes;
* self-contained: one file, inline CSS, inline SVG, no JavaScript, no URL in ``src``/``href``
  (only ``#`` anchors), and a strict Content-Security-Policy ``<meta>``;
* every value that comes from the log passes ``_t`` (shorten, make control and bidi characters
  visible as ``\\uXXXX``, HTML-escape) before it reaches the page, in text and in attributes alike.
"""

from __future__ import annotations

import hashlib
import html
import json
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from . import evidence as ev

REPORT_VERSION = "1"
MAX_VALUE = 200            # characters of one log value shown
MAX_NAME = 80              # characters of a short identifier shown (profile, event name; policy hash: 64)
MAX_TIMELINE = 2000        # timeline rows per session
MAX_PROBLEMS = 100         # chain problems listed in the banner
MAX_TABLE_ROWS = 500       # rows of one table (blocks, egress, quarantine, approvals); the rest is counted
MAX_SEGMENTS = 200         # segments of one label strip; the rest is counted
MAX_DETAIL_BYTES = 4_000_000   # session details (timelines, strips) up to this size; later sessions get a stub
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"

# events that carry a decision or a call result, and the word shown for them
_RESULT = {
    "call_allowed": "erlaubt", "call_blocked": "blockiert", "call_denied": "blockiert",
    "call_unknown": "unbekannt", "call_failed": "fehlgeschlagen",
    "approval_requested": "gefragt", "approval_granted": "freigegeben", "approval_stamped": "gestempelt",
}
_BLOCKED = ("call_blocked", "call_denied")
_CALLS = ("call_allowed", "call_blocked", "call_denied", "call_unknown", "call_failed")
_ESCAPED_CATEGORIES = {"Cc", "Cf", "Zl", "Zp", "Cs"}   # controls, format (bidi, zero width), separators, surrogates
# invisible or blank-looking characters in other categories: Hangul fillers, braille blank, combining
# grapheme joiner (all Zs except the plain space are escaped as well, see _visible)
_ESCAPED_EXTRA = frozenset("\u115f\u1160\u3164\u2800\u034f\uffa0")


# ---------------------------------------------------------------------------------- text helpers
def _s(value) -> str:
    """A log value as plain text (never raises). Not shortened, not escaped."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return repr(value)


def _visible(text: str) -> str:
    """Control, bidi, other invisible format characters and blank look-alikes (every space
    separator except U+0020, Hangul fillers, braille blank, ...) become the text ``\\uXXXX``."""
    if text.isascii() and text.isprintable():
        return text
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in _ESCAPED_CATEGORIES or ch in _ESCAPED_EXTRA or (cat == "Zs" and ch != " "):
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return "".join(out)


def _t(value, limit: int = MAX_VALUE) -> str:
    """The one door for log content: shorten to ``limit`` characters (marked with an ellipsis),
    make invisible characters visible, then HTML-escape (quotes included, so it is safe in
    attributes too). The result is also bounded to ``2 * limit`` characters of output, because
    escapes grow a value (``\\U000e0041`` for one character, ``&quot;`` for one quote) and an
    adversarial log must not be able to blow up the page."""
    text = _s(value)
    if len(text) > limit:
        text = text[:limit] + "…"
    full = html.escape(_visible(text), quote=True)
    budget = 2 * limit
    if len(full) <= budget:
        return full
    out, size = [], 0
    for ch in text:
        piece = html.escape(_visible(ch), quote=True)
        if size + len(piece) > budget - 1:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out) + "…"


def _num(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        f = float(value)
    except OverflowError:
        return None
    return f if f == f and abs(f) != float("inf") else None


def _fmt_ts(ts) -> str:
    f = _num(ts)
    if f is None:
        return "?"
    try:
        return datetime.fromtimestamp(f, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"
    except (OverflowError, OSError, ValueError):
        return "?"


def _rel(ts, t0) -> str:
    a, b = _num(ts), _num(t0)
    if a is None or b is None:
        return "?"
    d = a - b
    if d != d or abs(d) == float("inf"):
        return "?"
    digits = f"{abs(d):.3f}"
    return f"{'-' if d < 0 and digits != '0.000' else '+'}{digits}s"


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _labels(value) -> list[str] | None:
    """A ``labels`` field as a sorted list of strings, or None if the row does not carry one."""
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return sorted(set(value), key=lambda x: (x not in ("U", "D"), x != "U", x))


def _label_text(labels: list[str] | None) -> str:
    if labels is None:
        return "unbekannt"
    return "+".join(labels) if labels else "keine"


def _short(h: str, n: int = 12) -> str:
    return h[:n]


# ---------------------------------------------------------------------------------- model
class _Session:
    def __init__(self, sid: str | None, anchor: str, rows: list[dict], pseudo: bool = False):
        self.sid, self.anchor, self.rows, self.pseudo = sid, anchor, rows, pseudo
        first = [t for t in (_num(r.get("ts")) for r in rows) if t is not None]
        self.t0 = first[0] if first else None
        start = next((r for r in rows if r.get("event") == "session_start"), None)
        self.start_ts = start.get("ts") if start else (rows[0].get("ts") if rows else None)
        head = start or (rows[0] if rows else {})
        self.profile = _s(head.get("profile"))
        self.policy_sha = _s(start.get("policy_sha256")) if start else ""
        self.end = next((r for r in rows if r.get("event") == "session_end"), None)
        self.calls = sum(1 for r in rows if r.get("event") in _CALLS)
        self.blocked = sum(1 for r in rows if r.get("event") in _BLOCKED)
        self.asked = sum(1 for r in rows if r.get("event") == "approval_requested")
        self.granted = sum(1 for r in rows if r.get("event") == "approval_granted")
        # rows that carry ``labels`` (session_end repeats the final state and is not an event of its own)
        self.labelled = [(i, r) for i, r in enumerate(rows)
                         if r.get("event") != "session_end" and _labels(r.get("labels")) is not None]
        if self.end is not None and _labels(self.end.get("labels")) is not None:
            self.final_labels = _labels(self.end.get("labels"))
        elif self.labelled:
            self.final_labels = _labels(self.labelled[-1][1]["labels"])
        else:
            self.final_labels = None
        self.r2 = next((i for i, r in enumerate(rows) if r.get("control") == "rule_of_two"), None)

    def x_of(self, i: int) -> int:
        """Position of row ``i`` on the time axis: its ``seq`` when that is a sane integer, else its index."""
        seq = _int(self.rows[i].get("seq"))
        return seq if seq is not None and 0 <= seq <= 10**9 else i


def _group(records: list) -> tuple[list[_Session], int]:
    """Sessions in a stable order (v1 pseudo-session first, then by start time and id), and the
    number of rows nothing vouches for (they belong to no session)."""
    kinds = ev._kinds(records)
    by_sid: dict[str, list[dict]] = {}
    v1: list[dict] = []
    ignored = 0
    for rec, kind in zip(records, kinds):
        if kind == "v2":
            by_sid.setdefault(rec["session_id"], []).append(rec)
        elif kind == "v1":
            v1.append(rec)
        elif kind in ("v1_late", "nosid"):
            ignored += 1

    def start_key(item):
        ts = [t for t in (_num(r.get("ts")) for r in item[1]) if t is not None]
        return (ts[0] if ts else float("inf"), item[0])

    sessions: list[_Session] = []
    n = 0
    if v1:
        n += 1
        sessions.append(_Session(None, f"s-n{n}", v1, pseudo=True))
    for sid, rows in sorted(by_sid.items(), key=start_key):
        sessions.append(_Session(sid, f"s-{sid}", rows))   # validated: exactly 16 hex characters
    return sessions, ignored


def _allow_list(policy) -> list[str] | None:
    if policy is None:
        return None
    allow = getattr(policy, "egress_allow", policy)
    if isinstance(allow, (list, tuple, set, frozenset)):
        return sorted(str(a).lower() for a in allow)
    return None


# ---------------------------------------------------------------------------------- HTML pieces
_CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--soft:#f6f8fa;--ok:#116329;--okbg:#dafbe1;
--warn:#7d4e00;--warnbg:#fff1c2;--bad:#82071e;--badbg:#ffebe9;--u:#9a6700;--d:#0550ae;--ud:#a40e26}
*{box-sizing:border-box}
body{margin:0;padding:24px 16px 48px;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main,header,footer{max-width:1100px;margin:0 auto}
h1{font-size:1.6rem;margin:0 0 4px}h2{font-size:1.2rem;margin:32px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}
h3{font-size:1rem;margin:20px 0 6px}
p.sub,footer{color:var(--muted);font-size:.85rem}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:.85rem}
th,td{border:1px solid var(--line);padding:3px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--soft)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em}
.banner{border:2px solid;border-radius:6px;padding:10px 14px;margin:16px 0}
.banner h2{border:0;margin:0 0 4px;padding:0;font-size:1.1rem}
.banner ul{margin:4px 0 0 18px;padding:0}
.banner.ok{border-color:var(--ok);background:var(--okbg);color:var(--ok)}
.banner.warn{border-color:var(--warn);background:var(--warnbg);color:var(--warn)}
.banner.broken{border-color:var(--bad);background:var(--badbg);color:var(--bad)}
p.warn{border-left:4px solid var(--warn);background:var(--warnbg);color:var(--warn);padding:4px 8px}
.strip{width:100%;height:auto;max-width:1000px;display:block;margin:4px 0}
.strip text{font:11px ui-monospace,Menlo,monospace;fill:#1b1f24}
.strip .seg-text{stroke:#fff;stroke-width:3px;paint-order:stroke;font-weight:600}
@media print{body{padding:0;font-size:11pt}.banner,table,svg{break-inside:avoid}h2{break-after:avoid}}
"""


_NOT_PROVEN = ("Die Zeilen passen zueinander. Das beweist nicht, dass nichts geändert oder gekürzt wurde "
               "(kein externer Anker).")
_UNREADABLE = "Zeile(n) nicht lesbar (bei laufender Session evtl. halb geschriebene letzte Zeile)"


def _explain(warning: str) -> str | None:
    """A plain-language sentence for a warning code of ``verify_log``, or None for an unknown one."""
    if warning.startswith("unterminated:"):
        sid = warning.split(":", 1)[1].strip()
        sid = sid[len("session "):] if sid.startswith("session ") else sid
        return (f"Session {sid}: kein session_end im Log (Absturz, noch laufende Session oder am Ende "
                "abgeschnittenes Log; nicht unterscheidbar).")
    if warning.startswith("empty_log"):
        return "Das Log enthält keine Session."
    return None


def _banner(verify: dict, sessions: list[_Session], ignored: int, hashes: list[str], has_v1: bool) -> str:
    all_problems = [_s(p) for p in verify.get("problems", [])]
    unreadable = [p for p in all_problems if p.startswith("unparsable_line:")]
    problems = [p for p in all_problems if not p.startswith("unparsable_line:")]   # the chain itself
    warnings = [_s(w) for w in verify.get("warnings", [])]
    notes: list[str] = []
    if len(hashes) > 1:
        notes.append(f"Mehrere Policy-Versionen im Log: {len(hashes)} verschiedene policy_sha256.")
    if has_v1:
        notes.append("keine Kette (v1): Zeilen im Schema v1 haben keine Hash-Kette und sind nicht gegen Änderung geschützt.")
    if ignored:
        notes.append(f"{ignored} nicht belegte Zeile(n) ignoriert (v1-Zeilen nach v2-Zeilen oder v2-Zeilen ohne gültige Session-ID).")
    if problems:
        cls, head = "broken", "Chain-Status: BROKEN"
        lead = "Die Hash-Kette des Logs ist gebrochen. Dieser Bericht ist nicht belegt."
    elif warnings or notes or unreadable:
        cls, head = "warn", "Chain-Status: ok (mit Hinweisen)"
        lead = _NOT_PROVEN + " Es gibt Hinweise."
    else:
        cls, head = "ok", "Chain-Status: ok"
        lead = _NOT_PROVEN
    role = "alert" if problems else "status"
    out = [f'<div class="banner {cls}" role="{role}" id="chain-status"><h2>{head}</h2><p>{lead}</p>']
    if problems:
        out.append(f"<p>Probleme ({len(problems)}):</p><ul>")
        out += [f"<li><code>{_t(p)}</code></li>" for p in problems[:MAX_PROBLEMS]]
        if len(problems) > MAX_PROBLEMS:
            out.append(f"<li>… und {len(problems) - MAX_PROBLEMS} weitere</li>")
        out.append("</ul>")
    if unreadable:
        out.append(f"<p>{len(unreadable)} {_UNREADABLE}:</p><ul>")
        out += [f"<li><code>{_t(p)}</code></li>" for p in unreadable[:MAX_PROBLEMS]]
        if len(unreadable) > MAX_PROBLEMS:
            out.append(f"<li>… und {len(unreadable) - MAX_PROBLEMS} weitere</li>")
        out.append("</ul>")
    if warnings:
        out.append(f"<p>Warnungen ({len(warnings)}):</p><ul>")
        for w in warnings[:MAX_PROBLEMS]:
            why = _explain(w)
            out.append(f'<li>{_t(why, 400)} <span class="sub">(Code: <code>{_t(w)}</code>)</span></li>' if why
                       else f"<li><code>{_t(w)}</code></li>")
        if len(warnings) > MAX_PROBLEMS:
            out.append(f"<li>… und {len(warnings) - MAX_PROBLEMS} weitere</li>")
        out.append("</ul>")
    if notes:
        out.append("<ul>" + "".join(f"<li>{_t(n, 400)}</li>" for n in notes) + "</ul>")
    out.append("</div>")
    return "".join(out)


def _link(s: _Session) -> str:
    if s.pseudo:
        return f'<a href="#{s.anchor}">v1 (ohne Kette)</a>'
    return f'<a href="#{s.anchor}"><code>{_t(s.sid)}</code></a>'


def _unvouched_note(unvouched: int) -> str:
    """Aside to a session count: pseudo-sessions the report ignored (rows nothing vouches for)."""
    return f" (+{unvouched} nicht belegt)" if unvouched else ""


def _session_count(shown: int, unvouched: int) -> str:
    return f"{shown}{_unvouched_note(unvouched)}"


def _overview(sessions: list[_Session], unvouched: int, rows: list[dict]) -> str:
    cnt = lambda *evs: sum(1 for r in rows if r.get("event") in evs)  # noqa: E731
    items = [("Sessions", _session_count(len(sessions), unvouched)), ("Aufrufe", cnt(*_CALLS)),
             ("erlaubt", cnt("call_allowed")), ("blockiert", cnt(*_BLOCKED)),
             ("gefragt", cnt("approval_requested")), ("gestempelt", cnt("approval_stamped")),
             ("freigegeben", cnt("approval_granted")), ("unbekanntes Tool", cnt("call_unknown")),
             ("fehlgeschlagen", cnt("call_failed"))]
    out = ['<section id="uebersicht"><h2>Übersicht</h2><table><tbody>']
    out += [f'<tr><th scope="row">{k}</th><td class="n">{v}</td></tr>' for k, v in items]
    out.append("</tbody></table>")
    out.append('<table><caption class="sub">policy_sha256 je Session (12 Zeichen, voller Wert im Tooltip)</caption>'
               '<thead><tr><th scope="col">Session</th><th scope="col">policy_sha256</th></tr></thead><tbody>')
    for s in sessions:
        h = s.policy_sha
        cell = f'<code title="{_t(h, 64)}">{_t(_short(h), 24)}</code>' if h else "–"
        out.append(f"<tr><td>{_link(s)}</td><td>{cell}</td></tr>")
    out.append("</tbody></table></section>")
    return "".join(out)


def _sessions_table(sessions: list[_Session]) -> str:
    out = ['<section id="sessions"><h2>Sessions</h2>']
    if not sessions:
        return "".join(out) + "<p>Keine Sessions im Log.</p></section>"
    out.append('<table><thead><tr>' + "".join(
        f'<th scope="col"{c}>{h}</th>' for h, c in (
            ("Session", ""), ("Start", ""), ("Profil", ""), ("Policy-Hash", ""), ("Aufrufe", ' class="n"'),
            ("Blockierungen", ' class="n"'), ("Freigaben", ' class="n"'), ("Labels am Ende", ""),
            ("session_end", ""))) + "</tr></thead><tbody>")
    for s in sessions:
        h = s.policy_sha
        pol = f'<code title="{_t(h, 64)}">{_t(_short(h), 24)}</code>' if h else "–"
        ended = "ja" if s.end is not None else "nein"
        out.append(
            f'<tr><td>{_link(s)}</td><td>{_t(_fmt_ts(s.start_ts))}</td><td>{_t(s.profile, MAX_NAME) or "–"}</td><td>{pol}</td>'
            f'<td class="n">{s.calls}</td><td class="n">{s.blocked}</td><td class="n">{s.granted}</td>'
            f'<td>{_t(_label_text(s.final_labels))}</td><td>{ended}</td></tr>')
    out.append("</tbody></table></section>")
    return "".join(out)


def _state(labels: list[str]) -> str:
    """Strip state of a label set: ``""`` (none), ``U``, ``D``, ``U+D``, or ``sonstige`` when it holds
    a label other than U and D (the exact set is always in the title and the list below the strip)."""
    if any(x not in ("U", "D") for x in labels):
        return "sonstige"
    u, d = "U" in labels, "D" in labels
    return "U+D" if u and d else "U" if u else "D" if d else ""


def _strip(s: _Session, k: int) -> tuple[str, list, int]:
    """Label strip: x axis by seq, one segment per stretch with the same labels, text and a pattern
    in every segment (colour is never the only carrier), a marker at the first Rule-of-Two hit.
    At most ``MAX_SEGMENTS`` segments are drawn; the number of the others is returned."""
    W, left, right, top, h = 1000, 20, 20, 24, 28
    pts = [(s.x_of(i), _labels(r["labels"]), r) for i, r in s.labelled]
    r2x = s.x_of(s.r2) if s.r2 is not None else None
    lo = min([p[0] for p in pts] + ([r2x] if r2x is not None else []))
    hi = max([p[0] for p in pts] + ([r2x] if r2x is not None else [])
             + ([s.x_of(len(s.rows) - 1)] if s.rows else []))
    runs: list[list] = []                  # consecutive rows with the same labels form one segment
    for j, (x, labs, _r) in enumerate(pts):
        nxt = pts[j + 1][0] if j + 1 < len(pts) else hi + 1
        if runs and runs[-1][2] == labs:
            runs[-1][1] = max(nxt, runs[-1][1])
        else:
            runs.append([x, max(nxt, x), labs])
    hidden = max(0, len(runs) - MAX_SEGMENTS)
    if hidden:                             # the axis ends where the last drawn segment ends
        runs = runs[:MAX_SEGMENTS]
        hi = max(runs[-1][1] - 1, runs[-1][0])
    lo = min(lo, runs[0][0])
    span = hi - lo + 1
    scale = (W - left - right) / span
    xp = lambda x: left + (x - lo) * scale  # noqa: E731
    colours = {"": "#e6e9ed", "U": "#f5d27a", "D": "#9ec5f2", "U+D": "#f3a0a8", "sonstige": "#d9c7f0"}
    patterns = {
        "U": f'<pattern id="p{k}U" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
             '<line x1="0" y1="0" x2="0" y2="6" stroke="#9a6700" stroke-width="2"/></pattern>',
        "D": f'<pattern id="p{k}D" width="6" height="6" patternUnits="userSpaceOnUse">'
             '<circle cx="3" cy="3" r="1.2" fill="#0550ae"/></pattern>',
        "U+D": f'<pattern id="p{k}UD" width="6" height="6" patternUnits="userSpaceOnUse">'
               '<path d="M0 0L6 6M6 0L0 6" stroke="#a40e26" stroke-width="1"/></pattern>',
        "sonstige": f'<pattern id="p{k}S" width="6" height="6" patternUnits="userSpaceOnUse">'
                    '<path d="M0 1.5H6M0 4.5H6" stroke="#5b2a86" stroke-width="1"/></pattern>',
    }
    used = {_state(labs) for _x, _n, labs in runs}
    out = [f'<svg class="strip" viewBox="0 0 {W} {top + h + 34}" role="img" aria-labelledby="st{k} sd{k}">',
           f'<title id="st{k}">Label-Streifen der Session</title>',
           f'<desc id="sd{k}">Zeitachse nach seq {lo} bis {hi}; Abschnitte ohne Label, mit U, mit D, mit U+D '
           'oder mit sonstigen Labels.</desc>',
           "<defs>" + "".join(v for name, v in patterns.items() if name in used) + "</defs>"]
    segs = []
    for x, nxt, labs in runs:
        x0, x1 = xp(x), xp(nxt)
        w = max(x1 - x0, 1.5)
        state = _state(labs)
        segs.append((x, nxt, labs, state))
        pat = {"U": f"p{k}U", "D": f"p{k}D", "U+D": f"p{k}UD", "sonstige": f"p{k}S"}.get(state)
        out.append(f'<g class="seg" data-state="{_t(state or "none")}">'
                   f'<title>seq {x}–{max(nxt - 1, x)}: {_t(_label_text(labs))}</title>'
                   f'<rect x="{x0:.1f}" y="{top}" width="{w:.1f}" height="{h}" fill="{colours[state]}" stroke="#57606a" stroke-width="0.5"/>')
        if pat:
            out.append(f'<rect x="{x0:.1f}" y="{top}" width="{w:.1f}" height="{h}" fill="url(#{pat})" opacity="0.55"/>')
        if w >= 26:
            shown = ("sonstige" if w >= 60 else "sonst.") if state == "sonstige" else (state or "–")
            out.append(f'<text class="seg-text" x="{x0 + w / 2:.1f}" y="{top + h / 2 + 4:.1f}" text-anchor="middle">'
                       f'{_t(shown, 12)}</text>')
        out.append("</g>")
    out.append(f'<text x="{left}" y="{top + h + 14}" text-anchor="start">seq {lo}</text>'
               f'<text x="{W - right}" y="{top + h + 14}" text-anchor="end">seq {hi}</text>')
    if r2x is not None and lo <= r2x <= hi:
        mx = xp(r2x)
        out.append(f'<g class="r2-marker" data-seq="{r2x}">'
                   f'<title>Erster Rule-of-Two-Treffer bei seq {r2x}</title>'
                   f'<line x1="{mx:.1f}" y1="14" x2="{mx:.1f}" y2="{top + h}" stroke="#a40e26" stroke-width="2"/>'
                   f'<polygon points="{mx - 6:.1f},2 {mx + 6:.1f},2 {mx:.1f},14" fill="#a40e26"/>'
                   f'<text x="{min(max(mx, 70), W - 70):.1f}" y="{top + h + 30}" text-anchor="middle">'
                   f'Rule of Two (seq {r2x})</text></g>')
    out.append("</svg>")
    return "".join(out), segs, hidden


def _strip_svg(s: _Session, k: int) -> tuple[str, list]:
    """The label strip and its segments (``_strip`` also says how many segments were left out)."""
    svg, segs, _hidden = _strip(s, k)
    return svg, segs


def _session_stub(s: _Session) -> str:
    """A session without its details (the report would grow past its size limit): the anchor stays."""
    heading = "Session v1 (ohne Kette)" if s.pseudo else f"Session {_t(s.sid)}"
    return (f'<section id="{s.anchor}"><h3>{heading}</h3><p class="sub">{len(s.rows)} Ereignisse. '
            "Details nicht gezeigt (Größenbegrenzung des Berichts).</p></section>")


def _session_detail(s: _Session, k: int) -> str:
    heading = "Session v1 (ohne Kette)" if s.pseudo else f"Session {_t(s.sid)}"
    out = [f'<section id="{s.anchor}"><h3>{heading}</h3>']
    out.append(f'<p class="sub">Profil: {_t(s.profile, MAX_NAME) or "–"} · {len(s.rows)} Ereignisse · '
               f'Labels am Ende: {_t(_label_text(s.final_labels))}</p>')
    if s.pseudo:
        out.append("<p>keine Kette (v1): kein Label-Streifen, die Zeilen tragen weder Session noch Labels.</p>")
    elif not s.labelled:
        out.append("<p>Labels nicht protokolliert</p>")
    else:
        svg, segs, hidden = _strip(s, k)
        out.append(svg)
        out.append("<p class=\"sub\">Legende: U = unvertrauenswürdige Eingabe, D = private Daten, "
                   "sonstige = andere Labels als U und D. "
                   "Muster: schräg = U, Punkte = D, Kreuz = U+D, Linien = sonstige.</p>")
        out.append('<ul class="sub">' + "".join(
            f"<li>seq {a}–{max(b - 1, a)}: {_t(_label_text(labs))}</li>" for a, b, labs, _state in segs) + "</ul>")
        if hidden:
            out.append(f'<p class="warn">{hidden} weitere Abschnitte nicht gezeigt (höchstens {MAX_SEGMENTS} je Session).</p>')
        if s.r2 is not None:
            on_axis = 'class="r2-marker"' in svg
            out.append(f'<p class="warn">Erster Rule-of-Two-Treffer bei seq {s.x_of(s.r2)}'
                       + ("" if on_axis else " (außerhalb des gezeigten Ausschnitts)") + ".</p>")
    shown = s.rows[:MAX_TIMELINE]
    out.append('<table><thead><tr>' + "".join(f'<th scope="col">{h}</th>' for h in (
        "seq", "Zeit", "Ereignis", "Tool", "Ergebnis", "Kontrolle", "Begründung")) + "</tr></thead><tbody>")
    for i, r in enumerate(shown):
        ev_name = _s(r.get("event"))
        seq = _int(r.get("seq"))
        out.append(f'<tr><td class="n">{seq if seq is not None else _t(r.get("seq"), 20)}</td>'
                   f'<td>{_t(_rel(r.get("ts"), s.t0), 40)}</td><td>{_t(ev_name, MAX_NAME)}</td>'
                   f'<td>{_t(r.get("tool", r.get("server", "")))}</td><td>{_t(_RESULT.get(ev_name, ""))}</td>'
                   f'<td>{_t(r.get("control"))}</td><td>{_t(r.get("reason", r.get("status", "")))}</td></tr>')
    out.append("</tbody></table>")
    if len(s.rows) > MAX_TIMELINE:
        out.append(f'<p class="warn">Zeitleiste gekürzt: {MAX_TIMELINE} von {len(s.rows)} Ereignissen gezeigt.</p>')
    out.append("</section>")
    return "".join(out)


def _counted_rows(sessions: list[_Session]):
    """(session, row) for every row that counts, in session order."""
    for s in sessions:
        for r in s.rows:
            yield s, r


def _more(total: int) -> str:
    """Notice under a table that was cut at ``MAX_TABLE_ROWS`` rows."""
    return (f'<p class="sub">{total - MAX_TABLE_ROWS} weitere nicht gezeigt (höchstens {MAX_TABLE_ROWS} Zeilen je Tabelle).</p>'
            if total > MAX_TABLE_ROWS else "")


def _blocks(sessions: list[_Session]) -> str:
    blocked = [r for _s_, r in _counted_rows(sessions) if r.get("event") in _BLOCKED]
    out = ['<section id="blockierungen"><h2>Blockierungen</h2>']
    if not blocked:
        return "".join(out) + "<p>Keine Blockierungen.</p></section>"
    by_control: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    reasons: dict[str, int] = {}
    for r in blocked:
        for d, key in ((by_control, _s(r.get("control"))), (by_tool, _s(r.get("tool"))), (reasons, _s(r.get("reason")))):
            d[key] = d.get(key, 0) + 1

    def table(title, d, head):
        rows = sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))
        return (f'<table><caption class="sub">{title}</caption><thead><tr><th scope="col">{head}</th>'
                '<th scope="col" class="n">Anzahl</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{_t(k) or "–"}</td><td class="n">{n}</td></tr>' for k, n in rows[:MAX_TABLE_ROWS])
                + "</tbody></table>" + _more(len(rows)))
    out.append(f"<p>{len(blocked)} blockierte Aufrufe.</p>")
    out.append(table("Je Kontrolle", by_control, "Kontrolle"))
    out.append(table("Je Tool", by_tool, "Tool"))
    out.append(table("Begründungen (eindeutige Texte)", reasons, "Begründung"))
    return "".join(out) + "</section>"


def _egress(sessions: list[_Session], allow: list[str] | None) -> str:
    from .sanitize import host_allowed
    hosts: dict[str, dict] = {}
    for s, r in _counted_rows(sessions):
        dest = r.get("destinations")
        if isinstance(dest, str):
            dest = [dest]
        if not isinstance(dest, list):
            continue
        for h in sorted({_s(x) for x in dest}):
            e = hosts.setdefault(h, {"n": 0, "sent": 0, "first": (s, r)})
            e["n"] += 1
            e["sent"] += r.get("event") == "call_allowed"
    out = ['<section id="egress"><h2>Ziele (Egress)</h2>']
    if not hosts:
        return "".join(out) + "<p>Keine Ziele im Log.</p></section>"
    out.append('<table><thead><tr><th scope="col">Host</th><th scope="col" class="n">Ereignisse</th>'
               '<th scope="col" class="n">davon erlaubt</th><th scope="col">Erstsichtung</th>'
               '<th scope="col">in Allowlist</th></tr></thead><tbody>')
    for h in sorted(hosts)[:MAX_TABLE_ROWS]:
        e = hosts[h]
        s, r = e["first"]
        seq = _int(r.get("seq"))
        where = f'{_link(s)} seq {seq if seq is not None else "?"}'
        if allow is None:
            lst = "unbekannt"
        else:
            try:
                lst = "ja" if host_allowed(h, allow) else "nein"
            except Exception:
                lst = "unbekannt"
        out.append(f'<tr><td><code>{_t(h)}</code></td><td class="n">{e["n"]}</td><td class="n">{e["sent"]}</td>'
                   f'<td>{where}</td><td>{lst}</td></tr>')
    out.append("</tbody></table>" + _more(len(hosts)))
    if allow is None:
        out.append('<p class="sub">Allowlist unbekannt: ohne --policy wird nicht geraten.</p>')
    return "".join(out) + "</section>"


def _approvals(sessions: list[_Session]) -> str:
    asked: dict[str, int] = {}
    granted: dict[str, int] = {}
    stamped: dict[str, int] = {}
    for _s_, r in _counted_rows(sessions):
        e, c = r.get("event"), _s(r.get("control"))
        if e == "approval_requested":
            asked[c] = asked.get(c, 0) + 1
        elif e == "approval_granted":
            granted[c] = granted.get(c, 0) + 1
        elif e == "approval_stamped":
            stamped[c] = stamped.get(c, 0) + 1
    out = ['<section id="freigaben"><h2>Freigaben</h2>',
           f"<p>angefragt: {sum(asked.values())} · gestempelt: {sum(stamped.values())} · "
           f"gewährt: {sum(granted.values())}</p>"]
    controls = sorted(set(asked) | set(granted) | set(stamped))
    if not controls:
        return "".join(out) + "<p>Keine Freigaben im Log.</p></section>"
    out.append('<table><thead><tr><th scope="col">Kontrolle</th><th scope="col" class="n">angefragt</th>'
               '<th scope="col" class="n">gestempelt</th><th scope="col" class="n">gewährt</th>'
               '<th scope="col" class="n">Freigabequote</th></tr></thead><tbody>')
    fatigue = []
    for c in controls:
        a, g, st = asked.get(c, 0), granted.get(c, 0), stamped.get(c, 0)
        # never rounded up: the shown percentage is the floor, so display and threshold agree
        rate = "–" if not a else f"{100 * g // a} %"
        if a >= 10 and g * 100 >= 95 * a:
            fatigue.append(c)
        if c in controls[:MAX_TABLE_ROWS]:
            out.append(f'<tr><td>{_t(c) or "–"}</td><td class="n">{a}</td><td class="n">{st}</td>'
                       f'<td class="n">{g}</td><td class="n">{rate}</td></tr>')
    out.append("</tbody></table>" + _more(len(controls)))
    for c in fatigue[:MAX_PROBLEMS]:
        out.append(f'<p class="warn">Approval-Fatigue: Kontrolle {_t(c) or "–"} wurde bei mindestens 10 Anfragen '
                   "zu 95 % oder mehr freigegeben; ein Mensch, der fast immer zustimmt, prüft vermutlich nicht mehr.</p>")
    if len(fatigue) > MAX_PROBLEMS:
        out.append(f'<p class="warn">… und {len(fatigue) - MAX_PROBLEMS} weitere Kontrollen mit Approval-Fatigue.</p>')
    nostamp = sorted(stamped)
    for c in nostamp[:MAX_PROBLEMS]:
        out.append(f'<p class="warn">Kontrolle {_t(c) or "–"}: {stamped[c]} Freigabe(n) gestempelt, also ohne Prüfung '
                   "durchgelassen (Modus stamp: kein Mensch hat zugestimmt).</p>")
    if len(nostamp) > MAX_PROBLEMS:
        out.append(f'<p class="warn">… und {len(nostamp) - MAX_PROBLEMS} weitere Kontrollen mit gestempelten '
                   "Freigaben (ohne Prüfung durchgelassen).</p>")
    return "".join(out) + "</section>"


def _quarantine(sessions: list[_Session]) -> str:
    out = ['<section id="quarantaene"><h2>Quarantäne und Drift</h2>']
    rows = [(s, r) for s, r in _counted_rows(sessions) if r.get("event") in ("server_quarantined", "tool_quarantined")]
    if not rows:
        return "".join(out) + "<p>Keine Quarantäne-Ereignisse.</p></section>"
    out.append('<table><thead><tr><th scope="col">Session</th><th scope="col" class="n">seq</th>'
               '<th scope="col">Ereignis</th><th scope="col">Server / Tool</th><th scope="col">Grund</th></tr></thead><tbody>')
    for s, r in rows[:MAX_TABLE_ROWS]:
        seq = _int(r.get("seq"))
        subject = r.get("server") if r.get("event") == "server_quarantined" else r.get("tool")
        why = r.get("reason") if r.get("event") == "server_quarantined" else r.get("status")
        out.append(f'<tr><td>{_link(s)}</td><td class="n">{seq if seq is not None else "?"}</td>'
                   f'<td>{_t(r.get("event"))}</td><td>{_t(subject)}</td><td>{_t(why)}</td></tr>')
    return "".join(out) + "</tbody></table>" + _more(len(rows)) + "</section>"


# ---------------------------------------------------------------------------------- entry point
def render(records: list[dict], *, verify: dict | None = None, policy=None,
           title: str = "mcpwarden-gate report", source_sha256: str = "") -> str:
    """The report as one HTML document (a ``str``).

    ``records`` come from ``evidence.load_log``. ``verify`` is the result of ``evidence.verify_log``
    for them; if it is None it is computed here (the report never goes without a check result).
    ``policy`` (a ``Policy`` or anything with ``egress_allow``) only supplies the host allowlist;
    without it the allowlist column says "unbekannt". ``source_sha256`` is the SHA-256 of the input
    log bytes, shown in the footer; there is no timestamp, so the same input gives the same bytes."""
    records = list(records)
    if verify is None:
        verify = ev.verify_log(records)
    sessions, ignored = _group(records)
    unvouched = max(0, ev._count_sessions(records) - len(sessions))   # counted by verify_log, shown nowhere
    rows = [r for _s_, r in _counted_rows(sessions)]
    ts = [t for t in (_num(r.get("ts")) for r in records if isinstance(r, dict)) if t is not None]
    period = f"{_fmt_ts(min(ts))} bis {_fmt_ts(max(ts))} (UTC)" if ts else "kein Zeitraum (keine ts im Log)"
    hashes = sorted({s.policy_sha for s in sessions if s.policy_sha})
    has_v1 = any(s.pseudo for s in sessions)
    allow = _allow_list(policy)

    parts = [
        '<!doctype html><html lang="de"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_t(title, 120)}</title><style>{_CSS}</style></head><body>",
        f'<header><h1>{_t(title, 120)}</h1><p class="sub">Zeitraum: {_t(period)} · {len(sessions)} Session(s){_unvouched_note(unvouched)}</p></header>',
        _banner(verify, sessions, ignored, hashes, has_v1),
        "<main>",
        _overview(sessions, unvouched, rows),
        _sessions_table(sessions),
        '<section id="details"><h2>Session-Details</h2>' if sessions else "",
    ]
    details, omitted = [], 0
    used_bytes = 0
    for k, sess in enumerate(sessions):
        d = _session_detail(sess, k)
        if used_bytes + len(d) > MAX_DETAIL_BYTES:       # keep the page small: the anchor stays, the detail goes
            d = _session_stub(sess)
            omitted += 1
        used_bytes += len(d)
        details.append(d)
    if omitted:
        parts.append(f'<p class="warn">Größenbegrenzung: bei {omitted} Session(s) fehlen Zeitleiste und Streifen '
                     f'(Details insgesamt höchstens {MAX_DETAIL_BYTES // 1_000_000} MB). Die Zähler '
                     "oben enthalten alle Ereignisse.</p>")
    parts += details
    parts += ["</section>" if sessions else "", _blocks(sessions), _egress(sessions, allow),
              _approvals(sessions), _quarantine(sessions), "</main>"]
    src = _t(source_sha256) if source_sha256 else "nicht angegeben"
    parts.append(
        f'<footer><p>mcpwarden-gate report {REPORT_VERSION} (mcpwarden-gate {_t(__version__, 20)}) · '
        f'SHA-256 der Eingabelog-Bytes: <code>{src}</code>'
        + ".</p><p>Zeigt nur, was im Log steht. Kein Erzeugungszeitpunkt, damit gleiche Eingabe gleiche Ausgabe ergibt.</p></footer>")
    parts.append("</body></html>\n")
    return "".join(parts)


def source_sha256(path: str | Path) -> str:
    """SHA-256 over the input log bytes: the file's bytes, or for a directory the bytes of its
    session files (``index.jsonl`` excluded) concatenated in ``evidence.load_log`` order."""
    path = Path(path)
    h = hashlib.sha256()
    for f in ev._log_files(path):
        try:
            h.update(ev.read_log_file(f))
        except ev.LogFileError:
            if not path.is_dir():
                raise
    return h.hexdigest()
