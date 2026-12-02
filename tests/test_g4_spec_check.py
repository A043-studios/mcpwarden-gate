"""G4 Spec-Tests: Audit-Export und Aufbewahrung.

AC1: audit_export_file — each audit row is copied to the export file
AC2: Export file failure does not block gateway or lose local rows
AC3: audit_export_syslog config field is accepted without crashing startup
AC4: audit_max_bytes triggers log rotation; new file starts with chain_continues
AC5: chain_continues.last_hash matches the last hash of the previous segment
AC6: Tampering with a middle segment is detected by verify_rotated_log
AC7: Rotation across 3+ segments: all records loadable, chain ok
AC8: log prune deletes segments older than audit_retention_days, keeps recent ones
AC9: config fields audit_max_bytes and audit_retention_days parse and validate
AC10: AuditExporter.forward is non-blocking when queue is full (no hang)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_audit(tmp_path: Path, max_bytes: int = 0, export_file: str = ""):
    from mcpwarden_gate.audit import Audit
    from mcpwarden_gate.audit_export import AuditExporter

    exporter = None
    if export_file:
        exporter = AuditExporter(syslog=False, file=export_file)
        exporter.start()
    return Audit(tmp_path / "audit.jsonl", max_bytes=max_bytes, exporter=exporter), exporter


# ---------------------------------------------------------------------------
# AC1 — export file receives rows
# ---------------------------------------------------------------------------

class TestAC1ExportFile:
    def test_export_file_receives_every_audit_row(self, tmp_path):
        """Each row written to the local log also appears in the export file."""
        export_path = str(tmp_path / "export.jsonl")
        audit, exporter = _make_audit(tmp_path, export_file=export_path)
        try:
            for i in range(5):
                audit.log("test_event", idx=i)
        finally:
            if exporter:
                exporter.stop(timeout=3)

        lines = Path(export_path).read_text().splitlines()
        events = [json.loads(l).get("event") for l in lines if l.strip()]
        assert events.count("test_event") == 5, (
            f"Expected 5 test_event rows in export, got: {events}"
        )

    def test_export_file_created_with_mode_0600(self, tmp_path):
        """Export file is created with mode 0600."""
        export_path = str(tmp_path / "export.jsonl")
        audit, exporter = _make_audit(tmp_path, export_file=export_path)
        try:
            audit.log("test_event")
        finally:
            if exporter:
                exporter.stop(timeout=3)

        mode = oct(Path(export_path).stat().st_mode)[-4:]
        assert mode == "0600", f"Export file mode should be 0600, got {mode}"


# ---------------------------------------------------------------------------
# AC2 — export failure does not block gateway
# ---------------------------------------------------------------------------

class TestAC2ExportFailureDoesNotBlock:
    def test_export_to_unwritable_path_does_not_crash(self, tmp_path):
        """Export failing silently: local log still receives all rows."""
        # Use a path that cannot be written (a directory as the export file path)
        (tmp_path / "export.jsonl").mkdir()
        export_path = str(tmp_path / "export.jsonl")
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate.audit_export import AuditExporter
        exporter = AuditExporter(syslog=False, file=export_path)
        exporter.start()
        audit = Audit(tmp_path / "audit.jsonl", exporter=exporter)
        try:
            for i in range(5):
                audit.log("test_event", idx=i)
        finally:
            exporter.stop(timeout=3)
        # Local log must have all 5 rows
        lines = (tmp_path / "audit.jsonl").read_text().splitlines()
        events = [json.loads(l).get("event") for l in lines if l.strip()]
        assert events.count("test_event") == 5, (
            f"Local log must have 5 rows despite export failure. Got: {events}"
        )


# ---------------------------------------------------------------------------
# AC3 — syslog config field accepted
# ---------------------------------------------------------------------------

class TestAC3SyslogConfigAccepted:
    def test_audit_export_syslog_field_in_policy_loads(self, tmp_path):
        """Policy with audit_export_syslog = true loads without error."""
        (tmp_path / "mcp.lock.json").write_text("{}")
        policy_text = (
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "audit_export_syslog = true\n"
            "\n[servers]\n"
        )
        (tmp_path / "gateway.toml").write_text(policy_text)
        from mcpwarden_gate.config import Policy
        policy = Policy.from_bytes(tmp_path / "gateway.toml", policy_text.encode())
        assert policy.audit_export_syslog is True


# ---------------------------------------------------------------------------
# AC4 — rotation creates segments with chain_continues
# ---------------------------------------------------------------------------

class TestAC4RotationCreatesSegments:
    def test_rotation_produces_segment_files(self, tmp_path):
        """When audit_max_bytes is exceeded, segment files are created."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        audit = Audit(tmp_path / "audit.jsonl", max_bytes=100)
        for i in range(5):
            audit.log("test_event", idx=i)
        segs = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        assert segs, "Expected at least one rotated segment file"

    def test_new_segment_starts_with_chain_continues(self, tmp_path):
        """The new active file starts with a chain_continues entry after rotation."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        audit = Audit(tmp_path / "audit.jsonl", max_bytes=100)
        for i in range(3):
            audit.log("test_event", idx=i)
        # Active file should have chain_continues as first entry
        active = tmp_path / "audit.jsonl"
        if active.exists():
            lines = [l for l in active.read_text().splitlines() if l.strip()]
            if lines:
                first = json.loads(lines[0])
                assert first.get("event") == "chain_continues", (
                    f"First line of active file should be chain_continues. Got: {first.get('event')}"
                )


# ---------------------------------------------------------------------------
# AC5 — chain_continues.last_hash matches previous segment
# ---------------------------------------------------------------------------

class TestAC5ChainContinuesMatchesPrevious:
    def test_chain_continues_links_to_previous_segment(self, tmp_path):
        """chain_continues.last_hash == hash of last regular row of previous segment."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        audit = Audit(tmp_path / "audit.jsonl", max_bytes=150)
        for i in range(5):
            audit.log("test_event", idx=i)
            time.sleep(0.01)
        result = ev.verify_rotated_log(tmp_path / "audit.jsonl")
        assert result["ok"], (
            f"Cross-segment chain verification failed: {result['problems']}"
        )


# ---------------------------------------------------------------------------
# AC6 — tampering with middle segment is detected
# ---------------------------------------------------------------------------

class TestAC6TamperingDetected:
    def test_modified_middle_segment_is_detected(self, tmp_path):
        """Injecting a row into a middle segment changes the last_hash and breaks verification."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        audit = Audit(tmp_path / "audit.jsonl", max_bytes=150)
        for i in range(6):
            audit.log("test_event", idx=i)
            time.sleep(0.01)
        segs = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        assert len(segs) >= 2, f"Need at least 2 segments for this test, got {len(segs)}"
        # Tamper with first segment: append an extra line (changes last_hash seen by next segment)
        tampered = segs[0]
        orig = tampered.read_text()
        tampered.write_text(orig + json.dumps({"event": "injected", "hash": "aaaaaa"}) + "\n")
        result = ev.verify_rotated_log(tmp_path / "audit.jsonl")
        assert not result["ok"], "Tampering must be detected"
        assert result["problems"], f"Expected problems after tampering, got: {result}"


# ---------------------------------------------------------------------------
# AC7 — load across 3 segments
# ---------------------------------------------------------------------------

class TestAC7LoadAcrossMultipleSegments:
    def test_all_records_loadable_across_three_segments(self, tmp_path):
        """All audit rows are loadable from 3+ rotated segments."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        n_events = 8
        audit = Audit(tmp_path / "audit.jsonl", max_bytes=150)
        for i in range(n_events):
            audit.log("test_event", idx=i)
            time.sleep(0.01)
        segs = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        assert len(segs) >= 2, f"Need at least 2 rotated segments, got {len(segs)}"
        recs, bad = ev.load_rotated_log(tmp_path / "audit.jsonl")
        actual_events = [r for r in recs if r.get("event") == "test_event"]
        assert len(actual_events) == n_events, (
            f"Expected {n_events} test_event records, got {len(actual_events)}. Bad: {bad}"
        )
        result = ev.verify_rotated_log(tmp_path / "audit.jsonl")
        assert result["ok"], f"Chain should be valid: {result['problems']}"


# ---------------------------------------------------------------------------
# AC8 — log prune deletes old segments
# ---------------------------------------------------------------------------

class TestAC8LogPrune:
    def test_log_prune_deletes_segments_older_than_retention(self, tmp_path):
        """log prune deletes segments that are older than audit_retention_days."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        import datetime

        audit = Audit(tmp_path / "audit.jsonl", max_bytes=150)
        for i in range(5):
            audit.log("test_event", idx=i)
            time.sleep(0.01)
        segs_before = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        assert segs_before, "Need at least one segment for prune test"

        # Set mtime of old segments to 10 days ago
        old_time = time.time() - 10 * 86400
        for seg in segs_before[:-1]:  # keep the most recent one "new"
            os.utime(seg, (old_time, old_time))

        # Build a minimal policy stub for log_prune_cmd
        from mcpwarden_gate.__main__ import log_prune_cmd

        class FakePolicy:
            audit_log = tmp_path / "audit.jsonl"
            audit_retention_days = 7

        rc = log_prune_cmd(FakePolicy())
        assert rc == 0

        segs_after = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        # At least one old segment was deleted
        assert len(segs_after) < len(segs_before), (
            f"Expected pruning to delete segments. Before: {len(segs_before)}, after: {len(segs_after)}"
        )

    def test_log_prune_keeps_segments_within_retention(self, tmp_path):
        """log prune does not delete segments newer than retention period."""
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate import evidence as ev
        from mcpwarden_gate.__main__ import log_prune_cmd

        audit = Audit(tmp_path / "audit.jsonl", max_bytes=150)
        for i in range(4):
            audit.log("test_event", idx=i)
            time.sleep(0.01)
        segs_before = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        # All segments are "new" (just created)

        class FakePolicy:
            audit_log = tmp_path / "audit.jsonl"
            audit_retention_days = 30

        rc = log_prune_cmd(FakePolicy())
        assert rc == 0

        segs_after = ev.find_rotated_segments(tmp_path / "audit.jsonl")
        assert len(segs_after) == len(segs_before), (
            f"Recent segments must not be pruned. Before: {len(segs_before)}, after: {len(segs_after)}"
        )


# ---------------------------------------------------------------------------
# AC9 — config parses and validates G4 fields
# ---------------------------------------------------------------------------

class TestAC9ConfigValidation:
    def _make_policy(self, tmp_path: Path, extra: str = "") -> bytes:
        (tmp_path / "mcp.lock.json").write_text("{}")
        text = (
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            + extra +
            "\n[servers]\n"
        )
        (tmp_path / "gateway.toml").write_text(text)
        return text.encode()

    def test_audit_max_bytes_parses(self, tmp_path):
        from mcpwarden_gate.config import Policy
        data = self._make_policy(tmp_path, "audit_max_bytes = 1048576\n")
        policy = Policy.from_bytes(tmp_path / "gateway.toml", data)
        assert policy.audit_max_bytes == 1048576

    def test_audit_retention_days_parses(self, tmp_path):
        from mcpwarden_gate.config import Policy
        data = self._make_policy(tmp_path, "audit_retention_days = 90\n")
        policy = Policy.from_bytes(tmp_path / "gateway.toml", data)
        assert policy.audit_retention_days == 90

    def test_audit_export_file_parses(self, tmp_path):
        from mcpwarden_gate.config import Policy
        data = self._make_policy(tmp_path, 'audit_export_file = "/var/log/mcp-export.jsonl"\n')
        policy = Policy.from_bytes(tmp_path / "gateway.toml", data)
        assert policy.audit_export_file == "/var/log/mcp-export.jsonl"

    def test_negative_audit_retention_days_rejected(self, tmp_path):
        from mcpwarden_gate.config import Policy
        data = self._make_policy(tmp_path, "audit_retention_days = -1\n")
        with pytest.raises(Exception, match="retention"):
            Policy.from_bytes(tmp_path / "gateway.toml", data)

    def test_negative_audit_max_bytes_rejected(self, tmp_path):
        from mcpwarden_gate.config import Policy
        data = self._make_policy(tmp_path, "audit_max_bytes = -1\n")
        with pytest.raises(Exception, match="max_bytes"):
            Policy.from_bytes(tmp_path / "gateway.toml", data)


# ---------------------------------------------------------------------------
# AC10 — AuditExporter.forward is non-blocking when queue is full
# ---------------------------------------------------------------------------

class TestAC10ExporterNonBlocking:
    def test_forward_is_non_blocking_when_queue_is_full(self, tmp_path):
        """forward() must not hang when the export queue is at capacity."""
        from mcpwarden_gate.audit_export import AuditExporter, _QUEUE_MAX
        exporter = AuditExporter(syslog=False, file="")
        # Do NOT start the thread — queue fills up without draining
        start = time.monotonic()
        for _ in range(_QUEUE_MAX + 100):
            exporter.forward({"event": "x"})
        elapsed = time.monotonic() - start
        assert elapsed < 2.0, (
            f"forward() must be non-blocking even when queue is full. Took {elapsed:.2f}s"
        )
        assert exporter._dropped > 0, "Some rows should have been dropped"
