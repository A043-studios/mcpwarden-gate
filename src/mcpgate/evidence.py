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
    lines = [f"{len(ds)} decisions: " + (", ".join(f"{n} {v}" for v, n in sorted(counts.items())) or "none")]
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
