"""The data layer under every view of the audit log: one versioned, deterministic JSON model.

``build_model(records, ...)`` turns the records of an audit log (and the result of
``evidence.verify_log`` for them) into plain data: sessions, label strips, a timeline per session,
blocks, destinations, approvals, quarantine. The HTML report, the dashboard and any other client
read the same numbers (docs/SPEC-ui.md, part A).

Properties the model keeps by construction:

* **hostile input**: every string in the model has been through ``_vis``: shortened to a bound,
  control, bidi and other invisible characters made visible as ``\\uXXXX``. A client may show any
  string of the model without further care, though it should still use text nodes, never markup;
* **plain JSON** (dict, list, str, int, float, bool, None; no NaN, no infinity) and
  **deterministic**: the same input gives the same bytes under ``json.dumps(sort_keys=True)``;
* **never more than the log says**: no argument values (the log has none), no guessed state. A field
  the log does not carry is ``None``; a session is never called crashed;
* **bounded**: every cut (events per session, table rows, strip segments, ...) is counted in the
  model (``summary.truncated``, ``sessions[].events_truncated``, ``strip.truncated``), never silent;
* **checked together**: a check result that does not belong to the records never produces a model.
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path

from . import evidence as ev

MODEL_VERSION = 1
MAX_EVENTS = 2000          # timeline events per session
MAX_ROWS = 500             # rows of one table (blocks, egress, approvals, quarantine, findings, ...)
MAX_SEGMENTS = 200         # segments of one label strip
MAX_VALUE = 200            # characters of one value
MAX_NAME = 80              # characters of a short identifier (profile, event name)
MAX_HASH = 64              # characters of a hash field
MAX_LABELS = 32            # labels of one label set
MAX_KINDS = 100            # distinct event names counted per session / in total (the rest: "…")
MAX_FINDING = 300          # characters of a finding's text
MAX_SEQ = 10 ** 9          # a seq above this (or below 0) is not a position

_FLOW_CONTROLS = ("rule_of_two", "integrity")   # the controls of the flow protection
_SEVERITIES = ("info", "notice", "block")

# Every event the gateway writes (and a few it may), with what a view needs: the ``group`` it belongs
# to, a short ``label`` and a ``severity`` for display. An event that is not in the table is "other".
EVENT_CATALOG: dict[str, dict[str, str]] = {
    "session_start": {"group": "session", "label": "Session gestartet", "severity": "info"},
    "session_end": {"group": "session", "label": "Session beendet", "severity": "info"},
    "call_allowed": {"group": "call", "label": "Aufruf erlaubt und weitergeleitet", "severity": "info"},
    "call_blocked": {"group": "decision", "label": "Aufruf blockiert", "severity": "block"},
    "call_denied": {"group": "decision", "label": "Aufruf blockiert (älteres Schema)", "severity": "block"},
    "call_unknown": {"group": "call", "label": "Aufruf eines unbekannten Tools", "severity": "notice"},
    "call_failed": {"group": "call", "label": "Aufruf fehlgeschlagen", "severity": "notice"},
    "approval_requested": {"group": "approval", "label": "Freigabe angefragt", "severity": "notice"},
    "approval_granted": {"group": "approval", "label": "Freigabe erteilt", "severity": "info"},
    "approval_stamped": {"group": "approval", "label": "Freigabe gestempelt, ohne Prüfung durchgelassen",
                         "severity": "notice"},
    "approval_denied": {"group": "approval", "label": "Freigabe abgelehnt", "severity": "block"},
    "result_cleaned": {"group": "result", "label": "Ergebnis bereinigt", "severity": "notice"},
    "result_filtered": {"group": "result", "label": "Fremde Links im Ergebnis entfernt", "severity": "notice"},
    "result_not_delivered": {"group": "result", "label": "Ergebnis nicht ausgeliefert", "severity": "notice"},
    "result_tainted": {"group": "result", "label": "Ergebnis als vertraulich markiert (D)", "severity": "notice"},
    "result_value_tracked": {"group": "result", "label": "Vertrauliche Textwerte erfasst (Wert-Ebene)", "severity": "notice"},
    "outbound_filtered": {"group": "egress", "label": "Fremde Links in Argumenten entfernt", "severity": "notice"},
    "server_failed": {"group": "server", "label": "Server nicht gestartet oder Tool-Liste nicht lesbar",
                      "severity": "notice"},
    "server_quarantined": {"group": "quarantine", "label": "Server in Quarantäne", "severity": "block"},
    "tool_quarantined": {"group": "quarantine", "label": "Tool in Quarantäne", "severity": "block"},
    "circuit_breaker": {"group": "limit", "label": "Sperre nach zu vielen abgelehnten Aufrufen",
                        "severity": "block"},
    "input_limits": {"group": "limit", "label": "Grenze für Eingaben verletzt", "severity": "block"},
    "input_required": {"group": "approval", "label": "Freigabe verlangt (Rückfrage an den Client)",
                       "severity": "notice"},
    "owner_reply": {"group": "call", "label": "Antwort an den eingetragenen Besitzer", "severity": "info"},
}

# the outcome of the events that decide or report a call or an approval
_OUTCOME = {
    "call_allowed": "allowed", "call_blocked": "blocked", "call_denied": "blocked", "call_unknown": "unknown",
    "call_failed": "failed", "approval_requested": "asked", "approval_granted": "granted",
    "approval_stamped": "stamped", "approval_denied": "denied",
}
_BLOCKED = ("call_blocked", "call_denied")
_CALLS = ("call_allowed", "call_blocked", "call_denied", "call_unknown", "call_failed")
_SID_PSEUDO = "n1"          # the pseudo-session of v1 rows (they have no session id)


# ---------------------------------------------------------------------------------- text helpers
_ESCAPED_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}      # controls, format (bidi, zero width), separators, surrogates
# blank-looking characters in other categories: Hangul fillers, braille blank, combining grapheme joiner
_ESCAPED_EXTRA = frozenset("\u115f\u1160\u3164\u2800\u034f\uffa0")


def _invisible_mark(cp: int) -> bool:
    """Variation selectors, the Khmer inherent vowels, the Tifinagh joiner and the musical combining
    marks: marks that draw nothing by themselves."""
    return (0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or 0x180B <= cp <= 0x180F
            or 0x1D167 <= cp <= 0x1D169 or cp in (0x17B4, 0x17B5, 0x2D7F))


def _noncharacter(cp: int) -> bool:
    """U+FDD0 to U+FDEF and the last two code points of every plane (U+FFFE, U+FFFF, U+1FFFE, ...): code points
    that are never assigned and that some programs treat as markers."""
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def _visible(text: str) -> str:
    """Control, bidi and other invisible characters and blank look-alikes become the text
    ``\\uXXXX`` (``\\UXXXXXXXX`` above U+FFFF), and a real backslash becomes ``\\\\``: so a
    value that holds the text ``\\u202e`` and a value that holds the character U+202E can never look
    the same. (``report._visible`` is not used: the report keeps its own rule.)"""
    if text.isascii() and text.isprintable() and "\\" not in text:
        return text
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
            continue
        cat = unicodedata.category(ch)
        cp = ord(ch)
        if cat in _ESCAPED_CATEGORIES or ch in _ESCAPED_EXTRA or (cat == "Zs" and ch != " ") or _invisible_mark(cp) \
                or _noncharacter(cp):
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _s(value) -> str:
    """A log value as plain text (never raises)."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:                    # RecursionError, OverflowError, ...
        try:
            return repr(value)[:MAX_VALUE * 2]
        except Exception:
            return "?"


def _vis(value, limit: int = MAX_VALUE) -> str:
    """The one door for text from the log: shortened to ``limit`` characters (marked with an
    ellipsis), invisible characters made visible (``report._visible``), and the output bounded to
    twice the limit (an escape is longer than the character it replaces)."""
    text = _s(value)
    if len(text) > limit:
        text = text[:limit] + "…"
    out = _visible(text)
    budget = 2 * limit
    if len(out) <= budget:
        return out
    parts, size = [], 0
    for ch in text:
        piece = _visible(ch)
        if size + len(piece) > budget - 1:
            break
        parts.append(piece)
        size += len(piece)
    return "".join(parts) + "…"


def _num(value) -> float | None:
    """A finite number (never a bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        f = float(value)
    except OverflowError:
        return None
    return f if f == f and abs(f) != float("inf") else None


def _seq(value) -> int | None:
    """A ``seq`` that is a position: an int from 0 up to ``MAX_SEQ``, else None."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= MAX_SEQ else None


def _lab_full(value) -> list[str] | None:
    """A ``labels`` field as a sorted list of all distinct, visible labels, or None if the row does
    not carry one (older logs): never a guess."""
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return sorted({_vis(x, MAX_HASH) for x in value})


def _cap(labels: list[str]) -> list[str]:
    """At most ``MAX_LABELS`` labels, sorted. ``U`` and ``D`` come first and are never the ones that
    fall out (they are what the strip is about), then the rest in order."""
    if len(labels) <= MAX_LABELS:
        return labels
    keep = [x for x in ("D", "U") if x in labels]
    rest = [x for x in labels if x not in ("D", "U")][:MAX_LABELS - len(keep)]
    return sorted(keep + rest)


def _lab(value, trunc: dict | None = None) -> list[str] | None:
    """``_lab_full`` cut to ``MAX_LABELS`` (``U`` and ``D`` first); a cut set is counted once in
    ``trunc["labels"]`` when ``trunc`` is given."""
    full = _lab_full(value)
    if full is None:
        return None
    if len(full) > MAX_LABELS and trunc is not None:
        trunc["labels"] = trunc.get("labels", 0) + 1
    return _cap(full)


def _state(labels: list[str]) -> str:
    """Strip state of a label set: ``none``, ``U``, ``D``, ``UD`` or ``other`` (a label besides U and D)."""
    if any(x not in ("U", "D") for x in labels):
        return "other"
    u, d = "U" in labels, "D" in labels
    return "UD" if u and d else "U" if u else "D" if d else "none"


def _bump(table: dict, key: str, cap: int) -> None:
    """Count ``key``; past ``cap`` distinct keys the rest is counted under ``…`` (never dropped)."""
    if key in table or len(table) < cap:
        table[key] = table.get(key, 0) + 1
    else:
        table["…"] = table.get("…", 0) + 1


def _allow_list(policy) -> list[str] | None:
    if policy is None:
        return None
    allow = getattr(policy, "egress_allow", policy)
    if isinstance(allow, (list, tuple, set, frozenset)):
        return sorted(str(a).lower() for a in allow)
    return None


def _origin(origin) -> dict:
    kind = origin.get("kind") if isinstance(origin, dict) else None
    sha = origin.get("sha256") if isinstance(origin, dict) else None
    ok = isinstance(sha, str) and len(sha) <= 64 and all(c in "0123456789abcdef" for c in sha)
    return {"kind": kind if kind in ("file", "directory", "memory") else "memory", "sha256": sha if ok else ""}


# ---------------------------------------------------------------------------------- the check result
def _matched_verify(records: list, verify, directory: bool, origins) -> tuple[dict, int]:
    """``(fresh check result, unreadable)`` of a check result that was handed in, after making sure
    it belongs to ``records``: it is recomputed and every problem, every warning and the session
    count must agree (a result for other records, or a hand-made one, is a ``ValueError``: a wrong
    banner is worse than none). Problems ``unparsable_line:`` (lines ``load_log`` could not read) are
    not part of the chain; they come back as the count ``unreadable``."""
    if not isinstance(verify, dict):
        raise ValueError("verify must be the result of evidence.verify_log")
    try:
        given_problems = [str(p) for p in verify.get("problems", [])]
        given_warnings = [str(w) for w in verify.get("warnings", [])]
        given_sessions, given_ok = verify.get("sessions"), verify.get("ok")
    except TypeError as exc:
        raise ValueError("verify is not a check result") from exc
    unreadable = [p for p in given_problems if p.startswith("unparsable_line:")]
    chain = [p for p in given_problems if not p.startswith("unparsable_line:")]
    use_origins = directory and origins is not None
    fresh = ev.verify_log(records, directory=directory, origins=origins if use_origins else None)
    if not use_origins:                  # foreign_session needs the origins; without them it cannot be judged
        chain = [p for p in chain if not p.startswith("foreign_session:")]
    if (sorted(chain) != sorted(fresh["problems"]) or sorted(given_warnings) != sorted(fresh["warnings"])
            or given_sessions != fresh["sessions"] or given_ok is not (not given_problems)):
        raise ValueError("the check result does not belong to these records "
                         "(compute it with evidence.verify_log(records), or pass verify=None)")
    return fresh, len(unreadable)


def _finding(text, severity: str) -> dict:
    text = _s(text)
    return {"code": ev.finding_code(text), "severity": severity, "text": text,
            "detail": text.split(":", 1)[1].strip() if ":" in text else ""}


def _int(value, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else default


# ---------------------------------------------------------------------------------- the model
def build_model(records, *, verify: dict | None = None, policy=None, unparsable: int = 0, origin: dict | None = None,
                now: float | None = None, stale_after: float | None = None, origins: list | None = None,
                directory: bool | None = None, extra_problems: list | None = None,
                extra_warnings: list | None = None, unparsable_refs: list | None = None,
                extra_truncated: dict | None = None, live: dict | None = None,
                _verified: dict | None = None) -> dict:
    """The model (``model_version`` 1, see docs/SPEC-ui.md) of ``records`` as plain JSON data.

    ``verify`` is the result of ``evidence.verify_log`` for exactly these records; it is computed here
    when None, and a result that does not match the records raises ``ValueError``. ``policy`` (a
    ``Policy``, anything with ``egress_allow``, or a list of hosts) only supplies the host allowlist.
    ``unparsable`` is the number of lines ``load_log`` could not read; ``origin`` is
    ``{"kind": "file"|"directory"|"memory", "sha256": ...}``. ``now`` (seconds since the epoch) and
    ``stale_after`` together allow the state ``stale`` for a session without ``session_end`` whose last
    row is older. ``origins`` (``evidence.load_log_ex``) names the file of every record (``file``, and
    ``foreign_session`` in a directory); it must have one entry per record (``ValueError``
    otherwise); ``directory`` says the log is a directory (default: the ``origin`` kind).
    ``extra_problems`` and ``extra_warnings`` are findings of the reader (``LogTail``: ``log_rewritten``,
    ``file_removed``, ...), ``extra_truncated`` its counters (``files``, ``unread_bytes``, ...),
    ``live`` what only a live reader knows (``live_check``, ``live_checked_at``, ``rewritten_files``,
    ``reset_count``, ``loading``, ``stale_model``: they end up in ``chain``) and ``unparsable_refs`` says
    where unreadable lines are."""
    records = list(records)
    origin_d = _origin(origin)
    if directory is None:
        directory = origin_d["kind"] == "directory"
    if origins is not None and len(origins) != len(records):
        raise ValueError(f"origins has {len(origins)} entries for {len(records)} records")
    if _verified is not None:                       # the caller (LogTail) checked as it read
        res, unreadable = _verified, 0
    elif verify is None:
        res, unreadable = ev.verify_log(records, directory=directory, origins=origins if directory else None), 0
    else:
        res, unreadable = _matched_verify(records, verify, directory, origins)
    base_ordered = res.get("ordered")
    if base_ordered is None:
        base_ordered = ev.order_findings(res["problems"], res["warnings"])
    dropped = _int(res.get("problems_dropped")) + _int(res.get("warnings_dropped"))
    unreadable += max(0, int(unparsable)) if isinstance(unparsable, int) and not isinstance(unparsable, bool) else 0
    allow = _allow_list(policy)
    stale_ok = _num(now) is not None and _num(stale_after) is not None
    trunc: dict[str, int] = {}
    for key, n in (extra_truncated or {}).items():
        if _int(n):
            trunc[_vis(key, MAX_NAME)] = n

    # ----- which rows belong to which session
    kinds = ev._kinds(records)
    by_sid: dict[str, list[int]] = {}
    v1: list[int] = []
    late_rows = nosid_rows = 0
    nosid_keys: set[str] = set()
    for i, (rec, kind) in enumerate(zip(records, kinds)):
        if kind == "v2":
            by_sid.setdefault(rec["session_id"], []).append(i)
        elif kind == "v1":
            v1.append(i)
        elif kind == "v1_late":
            late_rows += 1
        elif kind == "nosid":
            nosid_rows += 1
            nosid_keys.add(type(rec.get("session_id")).__name__ + ":" + _s(rec.get("session_id"))[:MAX_VALUE])

    def start_key(item):
        ts = [t for t in (_num(records[i].get("ts")) for i in item[1]) if t is not None]
        return (ts[0] if ts else float("inf"), item[0])

    groups: list[tuple[str, str, bool, list[int]]] = []     # (sid, anchor, pseudo, row indexes): oldest first
    if v1:
        groups.append((_SID_PSEUDO, "s-n1", True, v1))
    for sid, idxs in sorted(by_sid.items(), key=start_key):
        groups.append((sid, f"s-{sid}", False, idxs))        # a validated id: exactly 16 hex characters
    hidden_sessions = max(0, len(groups) - MAX_ROWS)         # only the newest MAX_ROWS sessions are listed
    if hidden_sessions:
        trunc["sessions"] = hidden_sessions

    sessions: list[dict] = []
    events_out: dict[str, list[dict]] = {}
    total = {"calls": 0, "allowed": 0, "blocked": 0, "asked": 0, "stamped": 0, "granted": 0}
    by_kind: dict[str, int] = {}
    blocks: dict[str, dict] = {}
    hosts: dict[str, dict] = {}
    approvals: dict[str, list[int]] = {}                      # control -> [asked, granted, stamped]
    quarantine: list[dict] = []
    quarantine_total = 0
    policy_hashes: set[str] = set()

    for gi, (sid, anchor, pseudo, idxs) in enumerate(groups):
        shown = gi >= hidden_sessions
        rows = [records[i] for i in idxs]
        stamps = [t for t in (_num(r.get("ts")) for r in rows) if t is not None]
        t0 = stamps[0] if stamps else None
        start = next((r for r in rows if r.get("event") == "session_start"), None)
        head = start or rows[0]
        end = next((r for r in rows if r.get("event") == "session_end"), None)
        policy_sha = _vis(start.get("policy_sha256"), MAX_HASH) if start else ""
        if policy_sha:
            policy_hashes.add(policy_sha)
        last_ts = stamps[-1] if stamps else None
        if end is not None:
            state = "ended"
        elif not pseudo and stale_ok and last_ts is not None and _num(now) - last_ts > _num(stale_after):
            state = "stale"                          # (the pseudo-session of v1 rows is never stale: it is no session)
        else:
            state = "open"
        file = None
        if origins is not None and shown:
            file = _vis(origins[idxs[0]][0], MAX_NAME)
        counts = {"calls": 0, "blocked": 0, "asked": 0, "stamped": 0, "granted": 0}
        kinds_here: dict[str, int] = {}
        timeline: list[dict] = []
        labelled: list[tuple[int, int, list[str]]] = []       # (row index, x, labels): rows that carry labels
        r2: int | None = None
        r2_x: int | None = None
        ft: int | None = None                                 # first row of the flow protection (rule_of_two or integrity)
        ft_x: int | None = None
        ft_control: str | None = None
        window = max(0, len(rows) - MAX_EVENTS)               # the timeline keeps the LAST MAX_EVENTS rows
        seen_seq: dict[int, int] = {}

        def x_of(k: int) -> int:
            q = _seq(rows[k].get("seq"))
            return q if q is not None else k

        for k, r in enumerate(rows):
            name = r.get("event")
            name_s = _vis(name, MAX_NAME)
            # a label is never empty: an event without a name or with a name that is no text says so
            label_s = name_s if isinstance(name, str) and name_s else (
                "(ohne Namen)" if name is None or name == "" else "(kein Text)")
            _bump(kinds_here, name_s, MAX_KINDS)
            _bump(by_kind, name_s, MAX_KINDS)
            control_raw = _s(r.get("control"))
            if name in _CALLS:
                counts["calls"] += 1
            if name in _BLOCKED:
                counts["blocked"] += 1
                b = blocks.setdefault(control_raw, {"count": 0, "tools": set(), "reasons": {}})
                b["count"] += 1
                b["tools"].add(_s(r.get("tool")))
                reason_raw = _s(r.get("reason"))
                b["reasons"][reason_raw] = b["reasons"].get(reason_raw, 0) + 1
            if name == "approval_requested":
                counts["asked"] += 1
                approvals.setdefault(control_raw, [0, 0, 0])[0] += 1
            elif name == "approval_granted":
                counts["granted"] += 1
                approvals.setdefault(control_raw, [0, 0, 0])[1] += 1
            elif name == "approval_stamped":
                counts["stamped"] += 1
                approvals.setdefault(control_raw, [0, 0, 0])[2] += 1
            if name in ("server_quarantined", "tool_quarantined"):
                quarantine_total += 1
                if len(quarantine) < MAX_ROWS:
                    is_server = name == "server_quarantined"
                    tool_raw = r.get("tool")
                    # a tool entry names its server in ``server``, or only as the part of the qualified tool name
                    # (``server.tool``) before the first dot (that is what the gateway writes)
                    server_raw = r.get("server")
                    if not is_server and not (isinstance(server_raw, str) and server_raw) and isinstance(tool_raw, str) \
                            and "." in tool_raw:
                        server_raw = tool_raw.split(".", 1)[0]
                    reason_raw = r.get("reason")
                    if not is_server and not (isinstance(reason_raw, str) and reason_raw):
                        reason_raw = r.get("status")
                    quarantine.append({
                        "sid": sid, "seq": _seq(r.get("seq")), "kind": name_s,
                        "server": _vis(server_raw),
                        "tool": "" if is_server else _vis(tool_raw),
                        "reason": _vis(reason_raw)})
            dest = r.get("destinations")
            if isinstance(dest, str):
                dest = [dest]
            if isinstance(dest, list):
                for h in sorted({_s(x) for x in dest}):
                    e = hosts.get(h)
                    if e is None:
                        e = hosts[h] = {"count": 0, "sent": 0, "first": {"sid": sid, "seq": _seq(r.get("seq"))}}
                    e["count"] += 1
                    e["sent"] += name == "call_allowed"
            if not pseudo and r2 is None and r.get("control") == "rule_of_two":
                r2 = k
                r2_x = x_of(k)
            if not pseudo and ft is None and r.get("control") in _FLOW_CONTROLS:
                ft = k
                ft_x = x_of(k)
                ft_control = r["control"]
            if not shown:
                continue
            labs = r.get("labels")
            full = _lab_full(labs)
            if full is not None:
                if len(full) > MAX_LABELS:
                    trunc["labels"] = trunc.get("labels", 0) + 1
                if name != "session_end" and not pseudo:
                    labelled.append((k, x_of(k), full))
            seq = _seq(r.get("seq"))
            if seq is not None:                               # an anchor names one row: a repeated seq gets -2, -3, ...
                seen_seq[seq] = seen_seq.get(seq, 0) + 1
            if k >= window:
                cat = EVENT_CATALOG.get(name) if isinstance(name, str) else None
                a, b2 = _num(r.get("ts")), t0
                rel = None
                if a is not None and b2 is not None:
                    d = (a - b2) * 1000
                    if d == d and abs(d) < 1e15:
                        rel = int(round(d))
                if seq is None:
                    row_anchor = f"s-{sid}-i{k}"
                else:
                    row_anchor = f"s-{sid}-{seq}" + ("" if seen_seq[seq] == 1 else f"-{seen_seq[seq]}")
                before = _lab_full(r.get("labels_before"))
                if before is not None and len(before) > MAX_LABELS:
                    trunc["labels"] = trunc.get("labels", 0) + 1
                _dur = r.get("duration_ms")
                _dur_ms = _dur if isinstance(_dur, int) and not isinstance(_dur, bool) and _dur >= 0 else None
                timeline.append({
                    "seq": seq, "anchor": row_anchor,
                    "ts": _num(r.get("ts")), "rel_ms": rel, "kind": name_s,
                    "group": cat["group"] if cat else "other", "label": cat["label"] if cat else label_s,
                    "tool": _vis(r.get("tool", r.get("server", ""))),
                    "outcome": _OUTCOME.get(name, "") if isinstance(name, str) else "",
                    "control": _vis(r.get("control")), "reason": _vis(r.get("reason", r.get("status", ""))),
                    "labels": _cap(full) if full is not None else None,
                    "labels_before": _cap(before) if before is not None else None,
                    # "mode / via": the mode of a question (elicitation, mrtr, inbox), or who answered (cli, ui, gateway)
                    "mode": _vis(r.get("mode"), MAX_NAME) if isinstance(r.get("mode"), str)
                    else (_vis(r.get("via"), MAX_NAME) if isinstance(r.get("via"), str) else ""),
                    "duration_ms": _dur_ms})
        for key in counts:
            total[key] += counts[key]
        total["allowed"] += sum(1 for r in rows if r.get("event") == "call_allowed")
        if not shown:
            continue
        end_full = _lab_full(end.get("labels")) if end is not None else None
        if end_full is not None:
            labels_end = _cap(end_full)
        elif labelled:
            labels_end = _cap(sorted(labelled[-1][2]))
        else:
            labels_end = None
        # label strip: x axis by seq, one segment per stretch with the same labels
        runs: list[list] = []
        hidden = 0
        if labelled:
            pts = [(x, labs) for _k, x, labs in labelled]
            hi = max([p[0] for p in pts] + ([r2_x] if r2_x is not None else []) + ([ft_x] if ft_x is not None else []) + [x_of(len(rows) - 1)])
            for j, (x, labs) in enumerate(pts):
                nxt = pts[j + 1][0] if j + 1 < len(pts) else hi + 1
                if runs and runs[-1][2] == labs:
                    runs[-1][1] = max(nxt, runs[-1][1])
                else:
                    runs.append([x, max(nxt, x), labs])
            hidden = max(0, len(runs) - MAX_SEGMENTS)
            runs = runs[:MAX_SEGMENTS]
        segments = [{"from_seq": a, "to_seq": max(b - 1, a), "state": _state(labs), "labels": _cap(labs)}
                    for a, b, labs in runs]
        events_out[sid] = timeline
        sessions.append({
            "sid": sid, "anchor": anchor, "file": file, "state": state,
            "start_ts": _num(start.get("ts")) if start else _num(rows[0].get("ts")),
            "end_ts": _num(end.get("ts")) if end is not None else None,
            "profile": _vis(head.get("profile"), MAX_NAME),
            "policy_sha256": policy_sha,
            "lock_sha256": _vis(start.get("lock_sha256"), MAX_HASH) if start else "",
            "gateway_version": _vis(start.get("gateway_version"), MAX_NAME) if start else "",
            "events": len(rows), "events_truncated": window,
            "first_kept_seq": timeline[0]["seq"] if timeline else None,
            "calls": counts["calls"], "blocked": counts["blocked"], "asked": counts["asked"],
            "stamped": counts["stamped"], "granted": counts["granted"],
            "labels_end": None if pseudo else labels_end,
            "rule_of_two_seq": r2_x, "rule_of_two_in_view": r2 is not None and r2 >= window,
            "flow_trigger_seq": ft_x, "flow_trigger_control": ft_control,
            "flow_trigger_in_view": ft is not None and ft >= window,
            "kinds": kinds_here,
            "strip": {"known": bool(labelled), "segments": segments, "truncated": hidden}})

    # ----- the tables
    def cut(rows: list, name: str) -> list:
        if len(rows) > MAX_ROWS:
            trunc[name] = len(rows) - MAX_ROWS
        return rows[:MAX_ROWS]

    block_rows = []
    for control, b in sorted(blocks.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        reasons = sorted(b["reasons"].items(), key=lambda kv: (-kv[1], kv[0]))
        tools = sorted(b["tools"])
        block_rows.append({
            "control": _vis(control), "count": b["count"],
            "tools": [_vis(t) for t in tools[:MAX_ROWS]], "tools_truncated": max(0, len(tools) - MAX_ROWS),
            "reasons": [{"text": _vis(t), "count": n} for t, n in reasons[:MAX_ROWS]],
            "reasons_truncated": max(0, len(reasons) - MAX_ROWS)})
    egress_rows = []
    for h in sorted(hosts):
        e = hosts[h]
        egress_rows.append({"host": _vis(h), "count": e["count"], "sent": e["sent"], "first": e["first"],
                            "allowed": None if allow is None else _host_allowed(h, allow)})
    approval_rows = []
    for control in sorted(approvals):
        asked, granted, stamped = approvals[control]
        approval_rows.append({
            "control": _vis(control), "asked": asked, "granted": granted, "stamped": stamped,
            "rate_percent": 100 * granted // asked if asked else None,     # never rounded up
            "fatigue": asked >= 10 and granted * 100 >= 95 * asked, "unreviewed": stamped > 0})

    # ----- the chain: the findings of the check, then those of the reader, by severity and code
    extra_p = [_finding(p, "problem") for p in (extra_problems or [])]
    extra_w = [_finding(w, "warning") for w in (extra_warnings or [])]
    if unreadable:
        refs = ", ".join(_vis(x, MAX_NAME) for x in (unparsable_refs or [])[:10])
        extra_w.append(_finding(f"unparsable_line: {unreadable} line(s)" + (f" ({refs})" if refs else ""), "warning"))
    merged = sorted(list(base_ordered) + extra_p + extra_w, key=lambda f: (0 if f["severity"] == "problem" else 1, f["code"]))
    ordered = [{"code": _vis(f["code"], MAX_HASH), "severity": f["severity"], "text": _vis(f["text"], MAX_FINDING),
                "detail": _vis(f["detail"], MAX_FINDING)} for f in merged[:MAX_ROWS]]
    findings_cut = max(0, len(merged) - MAX_ROWS) + dropped
    if findings_cut:
        trunc["findings"] = findings_cut
    chain_hashes = sorted(policy_hashes)
    first_ts = last_ts_all = None
    stamps_all = [t for t in (_num(r.get("ts")) for r in records if isinstance(r, dict)) if t is not None]
    if stamps_all:
        first_ts, last_ts_all = min(stamps_all), max(stamps_all)
    sessions_unvouched = (1 if late_rows else 0) + len(nosid_keys)

    live = live if isinstance(live, dict) else {}
    checked = _num(live.get("live_checked_at"))
    rewritten_files = live.get("rewritten_files")
    summary = {
        "sessions": len(groups), "sessions_unvouched": sessions_unvouched, "unvouched_rows": late_rows + nosid_rows,
        "calls": total["calls"], "allowed": total["allowed"], "blocked": total["blocked"], "asked": total["asked"],
        "stamped": total["stamped"], "granted": total["granted"], "first_ts": first_ts, "last_ts": last_ts_all,
        "by_kind": by_kind, "truncated": trunc}
    chain = {"ok": not res["problems"] and not _int(res.get("problems_dropped")) and not extra_p,
             "ordered": ordered, "unparsable": unreadable, "has_v1": bool(v1),
             "policy_hashes": cut(chain_hashes, "policy_hashes"),
             "live_check": live.get("live_check") if live.get("live_check") in ("full", "partial") else "full",
             "live_checked_at": checked,
             "rewritten_files": [_vis(x, MAX_NAME) for x in rewritten_files[:20]] if isinstance(rewritten_files, list) else [],
             "reset_count": _int(live.get("reset_count")), "loading": live.get("loading") is True,
             "stale_model": live.get("stale_model") is True}
    out = {
        "model_version": MODEL_VERSION, "origin": origin_d, "chain": chain, "summary": summary,
        "sessions": sessions, "events": events_out,
        "blocks": cut(block_rows, "blocks"), "egress": cut(egress_rows, "egress"),
        "approvals": cut(approval_rows, "approvals"),
        "quarantine": quarantine,
        "limits": {"events_per_session": MAX_EVENTS, "table_rows": MAX_ROWS, "strip_segments": MAX_SEGMENTS}}
    if quarantine_total > MAX_ROWS:
        trunc["quarantine"] = quarantine_total - MAX_ROWS
    events_cut = sum(s["events_truncated"] for s in sessions)
    if events_cut:
        trunc["events"] = events_cut
    segs_cut = sum(s["strip"]["truncated"] for s in sessions)
    if segs_cut:
        trunc["strip_segments"] = segs_cut
    return out


def _host_allowed(host: str, allow: list[str]) -> bool | None:
    from .sanitize import host_allowed
    try:
        return bool(host_allowed(host, allow))
    except Exception:
        return None


# public names for clients (the dashboard): the underscore names stay as aliases
visible = _vis
host_allowed = _host_allowed


def load_model(path: str | Path, *, policy=None, now: float | None = None,
               stale_after: float | None = None) -> dict:
    """Load, check and build in one step: ``path`` is a log file or a directory of session files. The
    records, the check result and the ``origin`` digest all come from the same bytes (read once), so
    they cannot disagree. Raises ``OSError`` if the log cannot be read."""
    path = Path(path)
    skipped: list[tuple[str, str]] = []
    records, bad, origins, digest = ev._load_log(path, skipped)
    directory = path.is_dir()
    return build_model(records, policy=policy, unparsable=len(bad), unparsable_refs=bad,
                       origin={"kind": "directory" if directory else "file", "sha256": digest},
                       now=now, stale_after=stale_after, origins=origins, directory=directory,
                       extra_problems=[f"file_skipped: {name} ({why})" for name, why in skipped] or None,
                       extra_truncated={"skipped_files": len(skipped)} if skipped else None)
