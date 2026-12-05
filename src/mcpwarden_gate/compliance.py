"""Compliance report generator for SOC2 and DORA frameworks.

Reads audit.jsonl and produces structured JSON reports mapping gateway
events to compliance control evidence.

Usage (CLI):
    mcpwarden-gate compliance --format soc2 --since 2026-01-01 --out report.json
    mcpwarden-gate compliance --format dora --since 2026-01-01 --out report.json

Usage (Python):
    from mcpwarden_gate.compliance import generate_report
    report = generate_report(audit_path, format="soc2", since=datetime(...))
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def _safe_row(r: dict) -> dict:
    """Minimal safe representation of an audit row for inclusion in evidence samples."""
    out: dict = {}
    for k in ("ts", "event", "session_id", "tool", "control", "reason", "server"):
        if k in r:
            out[k] = r[k]
    return out


def _filter_rows(
    rows: list[dict],
    since: datetime | None,
    until: datetime | None,
) -> list[dict]:
    """Return only rows within the [since, until] window.

    Rows that are not dicts are always dropped.  When no window is set all
    well-formed dict rows are returned.  When a window is set, rows without a
    numeric ``ts`` field are also dropped (they cannot be placed in time).
    """
    if since is None and until is None:
        return [r for r in rows if isinstance(r, dict)]
    result = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        ts = r.get("ts")
        if not isinstance(ts, (int, float)):
            continue
        if since is not None and ts < since.timestamp():
            continue
        if until is not None and ts > until.timestamp():
            continue
        result.append(r)
    return result


def _read_rows(audit_path: str) -> list[dict]:
    """Read all dict rows from an audit log.  Returns [] when the path does not exist."""
    path = Path(audit_path)
    if not path.exists():
        return []
    from .evidence import load_log  # local import avoids circular deps at module level
    rows, _bad = load_log(path)
    return [r for r in rows if isinstance(r, dict)]


def _soc2_report(
    rows: list[dict],
    since: datetime | None,
    until: datetime | None,
) -> dict:
    now = datetime.now(timezone.utc)

    # CC6.1 — Logical Access Controls: call_blocked events grouped by control
    blocked = [r for r in rows if r.get("event") == "call_blocked"]
    blocked_by_control: dict[str, list] = {}
    for r in blocked:
        ctrl = str(r.get("control") or "unknown")
        blocked_by_control.setdefault(ctrl, []).append(r)

    cc61_evidence = [
        {
            "event": "call_blocked",
            "control": ctrl,
            "count": len(evts),
            "sample": [_safe_row(r) for r in evts[:3]],
        }
        for ctrl, evts in sorted(blocked_by_control.items())
    ]

    # CC7.2 — System Monitoring: total event count
    monitored = ["call_allowed", "call_blocked", "approval_requested", "approval_stamped"]
    total_events = len(rows)

    # CC8.1 — Change Management: quarantine events
    quarantine = [
        r for r in rows
        if r.get("event") in ("server_quarantined", "tool_quarantined")
    ]

    # CC9.2 — Third-Party Risk: egress analysis
    all_hosts: set[str] = set()
    for r in rows:
        for h in (r.get("destinations") or []):
            if isinstance(h, str) and h:
                all_hosts.add(h)
    egress_blocked = sum(
        1 for r in rows
        if r.get("event") == "call_blocked" and r.get("control") == "egress"
    )
    allowlisted = max(0, len(all_hosts) - egress_blocked)

    return {
        "format": "soc2",
        "generated_at": now.isoformat(),
        "period": {
            "from": since.date().isoformat() if since else None,
            "to": until.date().isoformat() if until else None,
        },
        "controls": {
            "CC6.1": {
                "title": "Logical and Physical Access Controls",
                "evidence": cc61_evidence,
                "summary": f"{len(blocked)} access control blocks recorded in period",
            },
            "CC7.2": {
                "title": "System Monitoring",
                "evidence": [{"event_types": monitored, "total_events": total_events}],
            },
            "CC8.1": {
                "title": "Change Management",
                "evidence": [{
                    "event": "quarantine",
                    "count": len(quarantine),
                    "sample": [_safe_row(r) for r in quarantine[:3]],
                }],
            },
            "CC9.2": {
                "title": "Risk Mitigation \u2014 Third-Party",
                "evidence": [{
                    "egress_hosts_seen": len(all_hosts),
                    "allowlisted": allowlisted,
                    "blocked_egress": egress_blocked,
                }],
            },
        },
    }


def _dora_report(
    rows: list[dict],
    since: datetime | None,
    until: datetime | None,
) -> dict:
    now = datetime.now(timezone.utc)

    # Art17 — ICT incident classification: quarantine events
    quarantine = [
        r for r in rows
        if r.get("event") in ("server_quarantined", "tool_quarantined")
    ]
    incidents = [
        {
            "session_id": r.get("session_id", ""),
            "type": r.get("event", ""),
            "timestamp": r.get("ts", ""),
            "detail": r.get("reason") or r.get("server") or r.get("tool") or "",
        }
        for r in quarantine
    ]

    # Art9 — ICT security controls: access management
    blocked = [r for r in rows if r.get("event") == "call_blocked"]
    allowed = [r for r in rows if r.get("event") == "call_allowed"]

    blocks_by_control: dict[str, int] = {}
    for r in blocked:
        ctrl = str(r.get("control") or "unknown")
        blocks_by_control[ctrl] = blocks_by_control.get(ctrl, 0) + 1

    return {
        "format": "dora",
        "generated_at": now.isoformat(),
        "period": {
            "from": since.date().isoformat() if since else None,
            "to": until.date().isoformat() if until else None,
        },
        "articles": {
            "Art17": {
                "title": "ICT-related incident classification",
                "incidents": incidents,
                "total": len(incidents),
            },
            "Art9": {
                "title": "ICT security controls \u2014 access management",
                "blocks_by_control": blocks_by_control,
                "total_blocks": len(blocked),
                "total_allowed": len(allowed),
            },
        },
    }


def generate_report(
    audit_path: str,
    format: str,  # "soc2" or "dora"
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict:
    """Read audit_path, filter by time range, produce compliance report dict."""
    if format not in ("soc2", "dora"):
        raise ValueError(f"Unknown compliance format: {format!r}; use 'soc2' or 'dora'")
    rows = _read_rows(audit_path)
    rows = _filter_rows(rows, since, until)
    if format == "soc2":
        return _soc2_report(rows, since, until)
    return _dora_report(rows, since, until)
