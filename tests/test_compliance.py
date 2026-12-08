"""Tests for src/mcpwarden_gate/compliance.py"""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from mcpwarden_gate.compliance import generate_report


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ts(year: int, month: int = 1, day: int = 1) -> float:
    """Unix timestamp for the given UTC date."""
    return datetime(year, month, day, tzinfo=timezone.utc).timestamp()


def _write_audit(tmp_path: Path, rows: list[dict]) -> str:
    """Write rows as audit.jsonl and return the path string."""
    p = tmp_path / "audit.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return str(p)


# Realistic fixture rows

_BASE_ROWS = [
    # call_allowed
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 0,
        "ts": _ts(2026, 6, 1), "event": "call_allowed",
        "tool": "files.read_file", "control": "least_privilege",
        "profile": "default", "identity": "",
        "destinations": ["files.example.com"],
        "prev_hash": "genesis", "hash": "h0",
    },
    # call_blocked — least_privilege
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 1,
        "ts": _ts(2026, 6, 2), "event": "call_blocked",
        "tool": "files.write_file", "control": "least_privilege",
        "reason": "not in profile",
        "profile": "default", "identity": "",
        "destinations": [],
        "prev_hash": "h0", "hash": "h1",
    },
    # call_blocked — pinning
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 2,
        "ts": _ts(2026, 6, 3), "event": "call_blocked",
        "tool": "files.delete_file", "control": "pinning",
        "reason": "tool not pinned",
        "profile": "default", "identity": "",
        "destinations": [],
        "prev_hash": "h1", "hash": "h2",
    },
    # call_blocked — egress
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 3,
        "ts": _ts(2026, 6, 4), "event": "call_blocked",
        "tool": "web.fetch", "control": "egress",
        "reason": "host not allowlisted",
        "profile": "default", "identity": "",
        "destinations": ["evil.example.com"],
        "prev_hash": "h2", "hash": "h3",
    },
    # server_quarantined
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 4,
        "ts": _ts(2026, 6, 5), "event": "server_quarantined",
        "server": "untrusted_mcp", "reason": "tools changed since last lock",
        "profile": "default", "identity": "",
        "prev_hash": "h3", "hash": "h4",
    },
    # tool_quarantined
    {
        "v": 2, "session_id": "aabbccdd11223344", "seq": 5,
        "ts": _ts(2026, 6, 6), "event": "tool_quarantined",
        "tool": "untrusted_mcp.dangerous_tool", "status": "new",
        "profile": "default", "identity": "",
        "prev_hash": "h4", "hash": "h5",
    },
]


# ---------------------------------------------------------------------------
# Test 1: SOC2 report returns dict with "controls" key
# ---------------------------------------------------------------------------

def test_soc2_returns_controls_key(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "soc2")
    assert isinstance(report, dict)
    assert "controls" in report


# ---------------------------------------------------------------------------
# Test 2: SOC2 report contains CC6.1, CC7.2, CC8.1 keys
# ---------------------------------------------------------------------------

def test_soc2_contains_required_control_keys(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "soc2")
    controls = report["controls"]
    assert "CC6.1" in controls
    assert "CC7.2" in controls
    assert "CC8.1" in controls


# ---------------------------------------------------------------------------
# Test 3: SOC2 CC6.1 evidence lists call_blocked events correctly
# ---------------------------------------------------------------------------

def test_soc2_cc61_counts_blocked_events(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "soc2")
    cc61 = report["controls"]["CC6.1"]
    # We have 3 call_blocked events: least_privilege, pinning, egress
    total_blocked = sum(e["count"] for e in cc61["evidence"])
    assert total_blocked == 3
    controls_in_evidence = {e["control"] for e in cc61["evidence"]}
    assert "least_privilege" in controls_in_evidence
    assert "pinning" in controls_in_evidence


# ---------------------------------------------------------------------------
# Test 4: DORA report returns dict with "articles" key
# ---------------------------------------------------------------------------

def test_dora_returns_articles_key(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "dora")
    assert isinstance(report, dict)
    assert "articles" in report


# ---------------------------------------------------------------------------
# Test 5: DORA Art9 has correct block counts
# ---------------------------------------------------------------------------

def test_dora_art9_block_counts(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "dora")
    art9 = report["articles"]["Art9"]
    assert art9["total_blocks"] == 3   # least_privilege, pinning, egress
    assert art9["total_allowed"] == 1  # one call_allowed row
    assert art9["blocks_by_control"]["least_privilege"] == 1
    assert art9["blocks_by_control"]["pinning"] == 1
    assert art9["blocks_by_control"]["egress"] == 1


# ---------------------------------------------------------------------------
# Test 6: --since filter excludes events before the date
# ---------------------------------------------------------------------------

def test_since_filter_excludes_early_events(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    # Only include events from 2026-06-04 onwards (egress block + quarantine rows)
    since = datetime(2026, 6, 4, tzinfo=timezone.utc)
    report = generate_report(path, "soc2", since=since)
    cc61 = report["controls"]["CC6.1"]
    # Only the egress block (ts = June 4) should be counted; June 1-3 events are excluded
    total_blocked = sum(e["count"] for e in cc61["evidence"])
    assert total_blocked == 1
    assert cc61["evidence"][0]["control"] == "egress"


# ---------------------------------------------------------------------------
# Test 7: --until filter excludes events after the date
# ---------------------------------------------------------------------------

def test_until_filter_excludes_late_events(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    # Only include events up to 2026-06-01 (just the call_allowed row)
    until = datetime(2026, 6, 1, 23, 59, 59, tzinfo=timezone.utc)
    report = generate_report(path, "dora", until=until)
    art9 = report["articles"]["Art9"]
    assert art9["total_blocks"] == 0
    assert art9["total_allowed"] == 1


# ---------------------------------------------------------------------------
# Test 8: Empty audit log returns report with zero counts (no crash)
# ---------------------------------------------------------------------------

def test_empty_audit_log_returns_zero_counts(tmp_path):
    path = _write_audit(tmp_path, [])
    report = generate_report(path, "soc2")
    assert report["controls"]["CC6.1"]["evidence"] == []
    assert report["controls"]["CC7.2"]["evidence"][0]["total_events"] == 0
    assert report["controls"]["CC8.1"]["evidence"][0]["count"] == 0

    report_dora = generate_report(path, "dora")
    assert report_dora["articles"]["Art17"]["total"] == 0
    assert report_dora["articles"]["Art9"]["total_blocks"] == 0


# ---------------------------------------------------------------------------
# Test 9: Malformed audit row is skipped (no crash)
# ---------------------------------------------------------------------------

def test_malformed_rows_skipped(tmp_path):
    p = tmp_path / "audit.jsonl"
    # Mix of a valid row, a non-object JSON value, and invalid JSON
    p.write_text(
        json.dumps(_BASE_ROWS[0]) + "\n"
        + "not-json!!!\n"
        + json.dumps(42) + "\n"          # valid JSON but not a dict
        + json.dumps(_BASE_ROWS[1]) + "\n",
        encoding="utf-8",
    )
    # Should not raise
    report = generate_report(str(p), "soc2")
    cc71 = report["controls"]["CC7.2"]["evidence"][0]
    # The 42 and non-json are skipped; only the two dict rows remain
    assert cc71["total_events"] == 2


# ---------------------------------------------------------------------------
# Test 10: Sample rows in SOC2 CC6.1 evidence are capped at 3 items
# ---------------------------------------------------------------------------

def test_soc2_cc61_sample_capped_at_three(tmp_path):
    # Create 5 call_blocked events with the same control
    rows = []
    for i in range(5):
        rows.append({
            "v": 2, "session_id": "aabbccdd11223344", "seq": i,
            "ts": _ts(2026, 1, i + 1), "event": "call_blocked",
            "tool": f"srv.tool_{i}", "control": "least_privilege",
            "reason": "not in profile",
            "profile": "default", "identity": "",
            "prev_hash": f"h{i}", "hash": f"h{i+1}",
        })
    path = _write_audit(tmp_path, rows)
    report = generate_report(path, "soc2")
    evidence = report["controls"]["CC6.1"]["evidence"]
    assert len(evidence) == 1  # one control
    assert evidence[0]["count"] == 5
    assert len(evidence[0]["sample"]) == 3   # capped at 3


# ---------------------------------------------------------------------------
# Test 11: format="unknown" raises ValueError
# ---------------------------------------------------------------------------

def test_unknown_format_raises_value_error(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    with pytest.raises(ValueError, match="Unknown compliance format"):
        generate_report(path, "unknown")


# ---------------------------------------------------------------------------
# Test 12: generate_report is pure (no file writes, no side effects)
# ---------------------------------------------------------------------------

def test_generate_report_is_pure(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    files_before = set(tmp_path.iterdir())
    generate_report(path, "soc2")
    generate_report(path, "dora")
    files_after = set(tmp_path.iterdir())
    # No new files should have been created
    assert files_before == files_after


# ---------------------------------------------------------------------------
# Test 13: SOC2 report includes CC9.2 key
# ---------------------------------------------------------------------------

def test_soc2_contains_cc92(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "soc2")
    assert "CC9.2" in report["controls"]
    cc92 = report["controls"]["CC9.2"]["evidence"][0]
    assert "egress_hosts_seen" in cc92
    assert "blocked_egress" in cc92
    assert cc92["blocked_egress"] == 1  # one egress-blocked call


# ---------------------------------------------------------------------------
# Test 14: DORA Art17 captures quarantine events
# ---------------------------------------------------------------------------

def test_dora_art17_quarantine_incidents(tmp_path):
    path = _write_audit(tmp_path, _BASE_ROWS)
    report = generate_report(path, "dora")
    art17 = report["articles"]["Art17"]
    assert art17["total"] == 2  # server_quarantined + tool_quarantined
    types = {inc["type"] for inc in art17["incidents"]}
    assert "server_quarantined" in types
    assert "tool_quarantined" in types


# ---------------------------------------------------------------------------
# Test 15: Nonexistent audit log returns empty report (no crash)
# ---------------------------------------------------------------------------

def test_nonexistent_audit_log_no_crash(tmp_path):
    path = str(tmp_path / "does_not_exist.jsonl")
    report = generate_report(path, "soc2")
    assert report["controls"]["CC7.2"]["evidence"][0]["total_events"] == 0

    report_dora = generate_report(path, "dora")
    assert report_dora["articles"]["Art17"]["total"] == 0
