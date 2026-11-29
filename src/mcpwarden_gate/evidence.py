"""Turn the audit log into evidence you can prove.

Paper 2 made the gateway write an append-only log: for every call, the tool, the decision and its
one reason, the destinations, and a hash of the arguments -- never the arguments themselves, since
they may hold the very data the gateway protects. This module turns that log into a *sealed*
evidence record: a hash chain over the entries, so any later change -- an edited reason, a deleted
denial, a reordered pair -- breaks the seal. ``mcpwarden-gate evidence`` seals the log, verifies a seal,
and renders what happened.

It answers two questions a log alone does not: can I prove the record was not altered, and did any
data leave to a destination the policy did not allow?
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path

_GENESIS = "mcpgate-evidence-v1"
INDEX_NAME = "index.jsonl"
_SID = re.compile(r"[0-9a-f]{16}")

# which audit events are decisions, and the verdict each carries
_VERDICT = {
    "call_allowed": "allowed",
    "call_denied": "denied",
    "call_blocked": "denied",
    "approval_requested": "asked",
    "approval_stamped": "stamped",
    "approval_granted": "approved",
}


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, canonical: str) -> str:
    """The chain link: SHA-256 over ``prev``, a newline and the canonical row. ``surrogatepass``
    makes a lone surrogate in a (hand-edited) log value hashable instead of fatal; for every valid
    string the bytes are the same as plain UTF-8, so the hashes of valid logs do not change."""
    return hashlib.sha256((prev + "\n" + canonical).encode("utf-8", "surrogatepass")).hexdigest()


def seal(records: list[dict]) -> dict:
    """A tamper-evident bundle: a hash chain over the records. Each link folds in the one before,
    so a change anywhere downstream of it no longer matches."""
    chain: list[str] = []
    prev = _GENESIS
    for rec in records:
        prev = _digest(prev, _canonical(rec))
        chain.append(prev)
    return {"version": _GENESIS, "count": len(records), "records": records,
            "chain": chain, "root": chain[-1] if chain else _GENESIS}


def verify(sealed: dict) -> tuple[bool, str]:
    """Recompute the chain and confirm nothing changed. Catches edits, deletions, reorderings and
    insertions anywhere in the record."""
    records = sealed.get("records", [])
    claimed = sealed.get("chain", [])
    if len(claimed) != len(records):
        return False, "chain length does not match the number of records"
    prev = sealed.get("version", _GENESIS)
    for i, rec in enumerate(records):
        prev = _digest(prev, _canonical(rec))
        if i >= len(claimed) or prev != claimed[i]:
            return False, f"record {i} does not match the seal (altered, reordered or inserted)"
    if sealed.get("root") != (claimed[-1] if claimed else _GENESIS):
        return False, "root does not match the chain"
    return True, "intact"


def _finite_number(value) -> bool:
    """An int or float that is a real number: not a bool, not NaN or infinite (nothing that makes
    the sort order depend on the order the file system lists the files in)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:                # an int too large for a float
        return False


def _log_files(path: Path) -> list[Path]:
    """The files of a log. A directory is read in index order: ``index.jsonl`` lists the sessions
    by start time (equal start times: the order of the index lines, which is the order they were
    written in); a session file without an index line comes after those, by file name."""
    if not path.is_dir():
        return [path]
    files = [f for f in path.glob("*.jsonl") if f.name != INDEX_NAME]
    start: dict[str, tuple[float, int]] = {}
    index = path / INDEX_NAME
    if index.is_file():
        for pos, raw in enumerate(index.read_bytes().split(b"\n")):
            try:
                entry = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            ts = entry.get("start_ts") if isinstance(entry, dict) else None
            sid = entry.get("session_id") if isinstance(entry, dict) else None
            if isinstance(sid, str) and _finite_number(ts):
                start.setdefault(sid, (ts, pos))
    return sorted(files, key=lambda f: (0, *start[f.stem], f.name) if f.stem in start else (1, 0, 0, f.name))


def load_log(path: str | Path) -> tuple[list[dict], list[str]]:
    """Read an audit log: one file, or a directory of per-session files (``index.jsonl`` is the
    index, not a log). Returns the records and a description (``file:line``) of every line that is
    not a JSON object or not valid UTF-8. Lines are split on ``\\n`` only (never on the other
    Unicode line separators a field may legitimately contain). Within a file the order is the
    file's; directory files follow the index (start time, then file name), files the index does
    not know come last by name."""
    path = Path(path)
    records: list[dict] = []
    bad: list[str] = []
    for f in _log_files(path):
        for n, raw in enumerate(f.read_bytes().split(b"\n"), 1):
            raw = raw.rstrip(b"\r")
            if not raw.strip(b" \t"):
                continue
            try:
                rec = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):    # ValueError includes UnicodeDecodeError
                rec = None
            if isinstance(rec, dict):
                records.append(rec)
            else:
                bad.append(f"{f.name}:{n}")
    return records, bad


def _valid_sid(sid) -> bool:
    return isinstance(sid, str) and _SID.fullmatch(sid) is not None


def _kinds(records: list) -> list[str]:
    """Classify every entry: ``bad`` (not an object), ``v1`` (no ``v`` field), ``v1_late`` (a v1 row
    after the first v2 row: it sits in a v2 log, where nothing vouches for it), ``nosid`` (v2 row
    without a valid session id) or ``v2``."""
    out, seen_v2 = [], False
    for rec in records:
        if not isinstance(rec, dict):
            out.append("bad")
        elif "v" not in rec:
            out.append("v1_late" if seen_v2 else "v1")
        else:
            seen_v2 = True
            out.append("v2" if _valid_sid(rec.get("session_id")) else "nosid")
    return out


def _count_sessions(records: list[dict]) -> int:
    """Sessions in a log: every valid ``session_id``, plus one for the pseudo-session of v1 rows.
    ``verify_log`` and ``report`` both count this way."""
    kinds = _kinds(records)
    real = {r["session_id"] for r, k in zip(records, kinds) if k == "v2"}
    return len(real) + (1 if any(k in ("v1", "v1_late") for k in kinds) else 0)


def verify_log(records: list[dict], directory: bool = False) -> dict:
    """Check the chain the audit writes into every v2 row. Per session (grouped by ``session_id``)
    ``seq`` is gap-free from 0, every ``hash`` recomputes, every ``prev_hash`` is the previous
    ``hash``, a ``session_start`` comes first (and only there) and a ``session_end`` last (once).
    Rows without ``v`` are v1: they have no chain and form a pseudo-session that only earns a
    warning, but only before the first v2 row (``v1_after_v2`` after it); with ``directory=True``
    (a directory of v2 session files) every v1 row is a problem. A v2 row without a valid
    16-hex ``session_id`` is ``missing_session_id``. Problems and warnings are strings that start
    with a code followed by the session and the 0-based row index within it (``bad_record``,
    ``missing_session_id``, ``v1_after_v2``, ``v1_in_directory``: the index in the input)."""
    kinds = _kinds(records)
    groups: dict[str, list[dict]] = {}
    problems: list[str] = []
    warnings: list[str] = []
    v1_rows = 0
    for n, (rec, kind) in enumerate(zip(records, kinds)):
        if kind == "bad":
            problems.append(f"bad_record: index {n} is not an object")
        elif kind in ("v1", "v1_late"):
            v1_rows += 1
            if directory:
                problems.append(f"v1_in_directory: index {n}")
            elif kind == "v1_late":
                problems.append(f"v1_after_v2: index {n}")
        else:
            v = rec["v"]
            if not isinstance(v, int) or isinstance(v, bool) or v < 2:
                problems.append(f"bad_version: index {n} (v={v!r})")
            if kind == "nosid":
                problems.append(f"missing_session_id: index {n}")
            sid = rec.get("session_id")
            if isinstance(sid, str) and sid:      # an odd id is still checked like any session
                groups.setdefault(sid, []).append(rec)
    if v1_rows and not directory:
        warnings.append(f"no chain (v1): {v1_rows} row(s) of schema v1 (no v field)")
    for sid, rows in groups.items():
        prev_hash, prev_seq, ended = _GENESIS, -1, None
        for i, rec in enumerate(rows):
            seq = rec.get("seq")
            ok_seq = isinstance(seq, int) and not isinstance(seq, bool)
            if not ok_seq or seq != prev_seq + 1:
                problems.append(f"seq_gap: session {sid} index {i} (expected seq {prev_seq + 1}, got {seq!r})")
            prev_seq = seq if ok_seq else prev_seq + 1
            if ended is not None:
                problems.append(f"after_session_end: session {sid} index {i}")
            if rec.get("event") == "session_start" and (i > 0 or (ok_seq and seq > 0)):
                problems.append(f"dup_session_start: session {sid} index {i}")
            if rec.get("event") == "session_end":
                if ended is None:
                    ended = i
                else:
                    problems.append(f"dup_session_end: session {sid} index {i}")
            body = {k: v for k, v in rec.items() if k not in ("hash", "prev_hash")}
            stated = rec.get("prev_hash")
            want = _digest(f"{stated}", _canonical(body))
            if rec.get("hash") != want:
                problems.append(f"hash_mismatch: session {sid} index {i}")
            if stated != prev_hash:
                problems.append(f"chain_break: session {sid} index {i}")
            prev_hash = rec["hash"] if isinstance(rec.get("hash"), str) else want
        if rows[0].get("event") != "session_start":
            problems.append(f"no_session_start: session {sid} index 0")
        if ended is None:
            warnings.append(f"unterminated: session {sid}")
    sessions = _count_sessions(records)
    if sessions == 0:
        warnings.append("empty_log: no sessions in the log")
    return {"ok": not problems, "problems": problems, "warnings": warnings, "sessions": sessions}


def decisions(records: list[dict]) -> list[dict]:
    """The decisions in the log, one per call, with where data would have gone. Rows nothing
    vouches for do not count: v1 rows that sit after the first v2 row, and v2 rows without a
    valid session id (``verify_log`` reports them)."""
    out = []
    for rec, kind in zip(records, _kinds(records)):
        if kind not in ("v1", "v2") or "tool" not in rec:
            continue
        out.append({
            "tool": rec["tool"],
            "verdict": _VERDICT.get(rec.get("event", ""), rec.get("event", "")),
            "control": rec.get("control", ""),
            "reason": rec.get("reason", ""),
            "destinations": rec.get("destinations", []),
            "args_sha256": rec.get("args_sha256", ""),
        })
    return out


def foreign_sends(records: list[dict], egress_allow: list[str]) -> list[dict]:
    """Decisions that reached a host the allowlist does not cover. The accountability question:
    did any data leave to a destination the policy did not allow?"""
    from .sanitize import host_allowed
    out = []
    for d in decisions(records):
        if d["verdict"] != "allowed":
            continue
        foreign = sorted({h for h in d["destinations"] if not host_allowed(h, egress_allow)})
        if foreign:
            out.append({**d, "foreign": foreign})
    return out


def report(records: list[dict], egress_allow: list[str] | None = None, unparsable: int = 0) -> str:
    """A human-readable account of what happened. ``unparsable`` is the number of log lines
    ``load_log`` could not read; they are not part of ``records``."""
    ds = decisions(records)
    counts: dict[str, int] = {}
    for d in ds:
        counts[d["verdict"]] = counts.get(d["verdict"], 0) + 1
    lines = []
    sessions = _count_sessions(records)
    if sessions:
        lines.append(f"{sessions} session(s)")
        hashes = sorted({r["policy_sha256"] for r in records
                         if isinstance(r, dict) and r.get("event") == "session_start" and r.get("policy_sha256")})
        if hashes:
            lines.append("policy sha256: " + ", ".join(hashes))
    if unparsable:
        lines.append(f"{unparsable} unparsable lines (not part of this report)")
    ignored = sum(1 for k in _kinds(records) if k in ("v1_late", "nosid"))
    if ignored:
        lines.append(f"{ignored} unverified row(s) ignored (v1 or session-less rows in a v2 log)")
    lines.append(f"{len(ds)} decisions: " + (", ".join(f"{n} {v}" for v, n in sorted(counts.items())) or "none"))
    hosts = sorted({h for d in ds for h in d["destinations"]})
    lines.append("destinations reached: " + (", ".join(hosts) if hosts else "none"))
    if egress_allow is not None:
        fs = foreign_sends(records, egress_allow)
        if fs:
            lines.append(f"DATA LEFT TO NON-ALLOWLISTED HOSTS on {len(fs)} call(s): "
                         + "; ".join(f"{d['tool']} -> {', '.join(d['foreign'])}" for d in fs))
        else:
            lines.append("no data left to a non-allowlisted host.")
    return "\n".join(lines)
