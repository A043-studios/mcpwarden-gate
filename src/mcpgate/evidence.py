"""Turn the audit log into evidence you can prove.

Paper 2 made the gateway write an append-only log: for every call, the tool, the decision and its
one reason, the destinations, and a hash of the arguments -- never the arguments themselves, since
they may hold the very data the gateway protects. This module turns that log into a *sealed*
evidence record: a hash chain over the entries, so any later change -- an edited reason, a deleted
denial, a reordered pair -- breaks the seal. ``mcpgate evidence`` seals the log, verifies a seal,
and renders what happened.

It answers two questions a log alone does not: can I prove the record was not altered, and did any
data leave to a destination the policy did not allow?
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

_GENESIS = "mcpgate-evidence-v1"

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


def seal(records: list[dict]) -> dict:
    """A tamper-evident bundle: a hash chain over the records. Each link folds in the one before,
    so a change anywhere downstream of it no longer matches."""
    chain: list[str] = []
    prev = _GENESIS
    for rec in records:
        prev = hashlib.sha256((prev + "\n" + _canonical(rec)).encode()).hexdigest()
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
        prev = hashlib.sha256((prev + "\n" + _canonical(rec)).encode()).hexdigest()
        if i >= len(claimed) or prev != claimed[i]:
            return False, f"record {i} does not match the seal (altered, reordered or inserted)"
    if sealed.get("root") != (claimed[-1] if claimed else _GENESIS):
        return False, "root does not match the chain"
    return True, "intact"


def load_log(path: str | Path) -> tuple[list[dict], list[str]]:
    """Read an audit log: one file, or a directory of per-session files (``index.jsonl`` is the
    index, not a log). Returns the records and a description of every line that is not a JSON
    object. Within a file the order is the file's; directory files are read in name order."""
    path = Path(path)
    files = sorted(f for f in path.glob("*.jsonl") if f.name != "index.jsonl") if path.is_dir() else [path]
    records: list[dict] = []
    bad: list[str] = []
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            if isinstance(rec, dict):
                records.append(rec)
            else:
                bad.append(f"{f.name}:{n}")
    return records, bad


def verify_log(records: list[dict]) -> dict:
    """Check the chain the audit writes into every v2 row. Per session (grouped by ``session_id``;
    rows without one form the pseudo-session "v1", which has no chain and only earns a warning):
    ``seq`` gap-free from 0, every ``hash`` recomputes, every ``prev_hash`` is the previous
    ``hash``, a ``session_start`` first. Problems and warnings are strings that start with a code
    (``seq_gap``, ``hash_mismatch``, ``chain_break``, ``no_session_start``, ``unterminated``,
    ``no chain (v1)``) followed by the session and the 0-based row index within it."""
    groups: dict[str, list[dict]] = {}
    for rec in records:
        sid = rec.get("session_id")
        groups.setdefault(sid if isinstance(sid, str) and sid else "v1", []).append(rec)
    problems: list[str] = []
    warnings: list[str] = []
    for sid, rows in groups.items():
        if sid == "v1":
            warnings.append(f"no chain (v1): {len(rows)} row(s) without session_id")
            continue
        prev_hash, prev_seq = _GENESIS, -1
        for i, rec in enumerate(rows):
            seq = rec.get("seq")
            ok_seq = isinstance(seq, int) and not isinstance(seq, bool)
            if not ok_seq or seq != prev_seq + 1:
                problems.append(f"seq_gap: session {sid} index {i} (expected seq {prev_seq + 1}, got {seq!r})")
            prev_seq = seq if ok_seq else prev_seq + 1
            body = {k: v for k, v in rec.items() if k not in ("hash", "prev_hash")}
            stated = rec.get("prev_hash")
            want = hashlib.sha256((f"{stated}" + "\n" + _canonical(body)).encode()).hexdigest()
            if rec.get("hash") != want:
                problems.append(f"hash_mismatch: session {sid} index {i}")
            if stated != prev_hash:
                problems.append(f"chain_break: session {sid} index {i}")
            prev_hash = rec["hash"] if isinstance(rec.get("hash"), str) else want
        if rows[0].get("event") != "session_start":
            problems.append(f"no_session_start: session {sid} index 0")
        if not any(r.get("event") == "session_end" for r in rows):
            warnings.append(f"unterminated: session {sid}")
    return {"ok": not problems, "problems": problems, "warnings": warnings, "sessions": len(groups)}


def decisions(records: list[dict]) -> list[dict]:
    """The decisions in the log, one per call, with where data would have gone."""
    out = []
    for rec in records:
        if "tool" not in rec:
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


def report(records: list[dict], egress_allow: list[str] | None = None) -> str:
    """A human-readable account of what happened."""
    ds = decisions(records)
    counts: dict[str, int] = {}
    for d in ds:
        counts[d["verdict"]] = counts.get(d["verdict"], 0) + 1
    lines = []
    sessions = {r["session_id"] for r in records if isinstance(r.get("session_id"), str)}
    if sessions:
        lines.append(f"{len(sessions)} session(s)")
        hashes = sorted({r["policy_sha256"] for r in records
                         if r.get("event") == "session_start" and r.get("policy_sha256")})
        if hashes:
            lines.append("policy sha256: " + ", ".join(hashes))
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
