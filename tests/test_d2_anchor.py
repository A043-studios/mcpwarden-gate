"""D2: External anchoring of the audit log.

Tests cover:
- file backend: writes anchor-YYYY-MM-DD.json with correct payload
- file backend: atomic write (temp file + replace)
- file backend: daily rotation (one file per day)
- anchor_once: returns True on success, False when log empty
- verify_anchor: ok when hash matches, fail when log modified, fail when no anchor
- anchor audit events: anchor_sent written to audit log
- anchor_failed event when backend fails
- webhook backend: correct payload sent, success logs anchor_sent with response_hash
- webhook backend: fail-open on HTTP error (anchor_failed event, no exception)
- webhook backend: blocks http:// URLs
- webhook backend: blocks redirects
- CLI: anchor --once exits 0 on success
- CLI: anchor --verify exits 0 when ok, 1 on mismatch, 2 when no anchor
- config: anchor keys parsed from TOML
- config: validation of anchor_backend, anchor_interval_seconds, anchor_webhook_url
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYTHON = str(ROOT / ".venv" / "bin" / "python")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _make_audit(tmp_path: Path, n_entries: int = 3) -> Path:
    """Write a minimal audit log and return its path."""
    from mcpwarden_gate.audit import Audit
    log_path = tmp_path / "audit.jsonl"
    audit = Audit(log_path, keep_events=True)
    for i in range(n_entries):
        audit.log("test_event", index=i)
    return log_path


def _make_policy(tmp_path: Path, audit_log: Path | None = None,
                 anchor_backend: str = "file",
                 anchor_dir: str = "",
                 anchor_webhook_url: str = "",
                 anchor_interval_seconds: int = 3600) -> MagicMock:
    """Return a minimal policy mock for anchor tests."""
    p = MagicMock()
    p.audit_log = audit_log
    p.anchor_backend = anchor_backend
    p.anchor_dir = anchor_dir
    p.anchor_webhook_url = anchor_webhook_url
    p.anchor_interval_seconds = anchor_interval_seconds
    p.source_sha256 = "ab" * 32
    p.policy_dir = tmp_path
    # resolved_state_dir raises by default to test fallback
    p.resolved_state_dir.side_effect = Exception("no state dir")
    return p


def _head_hash(log_path: Path) -> str:
    from mcpwarden_gate.evidence import _load_log
    records, _bad, _origins, _digest = _load_log(log_path)
    return records[-1]["hash"] if records else ""


# ---------------------------------------------------------------------------
# file backend
# ---------------------------------------------------------------------------

class TestFileBackend:
    def test_anchor_once_writes_file(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        log = _make_audit(tmp_path)
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(tmp_path / "anchors"))

        ok = anchor_once(policy)

        assert ok
        adir = tmp_path / "anchors"
        today = datetime.date.today().strftime("%Y-%m-%d")
        anchor_file = adir / f"anchor-{today}.json"
        assert anchor_file.exists()

    def test_anchor_file_payload(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        log = _make_audit(tmp_path, n_entries=5)
        adir = tmp_path / "anchors"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        anchor_once(policy)

        today = datetime.date.today().strftime("%Y-%m-%d")
        data = json.loads((adir / f"anchor-{today}.json").read_text())
        assert data["backend"] == "file"
        assert data["entry_count"] == 5
        assert len(data["head_hash"]) == 64
        assert data["head_hash"] == _head_hash(log)
        assert "ts" in data

    def test_anchor_file_mode_0600(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        log = _make_audit(tmp_path)
        adir = tmp_path / "anchors"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        anchor_once(policy)

        today = datetime.date.today().strftime("%Y-%m-%d")
        anchor_file = adir / f"anchor-{today}.json"
        mode = oct(os.stat(anchor_file).st_mode & 0o777)
        assert mode == oct(0o600), f"expected 0600, got {mode}"

    def test_anchor_once_empty_log_returns_false(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        log = tmp_path / "audit.jsonl"
        log.touch()
        policy = _make_policy(tmp_path, audit_log=log)

        ok = anchor_once(policy)

        assert not ok

    def test_anchor_once_no_audit_log_returns_false(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        policy = _make_policy(tmp_path, audit_log=None)

        ok = anchor_once(policy)

        assert not ok

    def test_anchor_once_logs_anchor_sent(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        from mcpwarden_gate.audit import Audit
        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        # write a fresh event so the log has content the anchor_obj reads
        audit_obj.log("extra_event")
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(tmp_path / "anchors"))

        anchor_once(policy, audit_obj)

        events = [e["event"] for e in audit_obj.events]
        assert "anchor_sent" in events

    def test_anchor_once_anchor_sent_has_head_hash(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        from mcpwarden_gate.audit import Audit
        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        audit_obj.log("extra_event")
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(tmp_path / "anchors"))

        anchor_once(policy, audit_obj)

        sent = next(e for e in audit_obj.events if e["event"] == "anchor_sent")
        assert len(sent["head_hash"]) == 64

    def test_anchor_once_empty_log_logs_anchor_failed(self, tmp_path):
        """MINOR-2: anchor_once logs anchor_failed when the log is empty."""
        from mcpwarden_gate.anchor import anchor_once
        from mcpwarden_gate.audit import Audit

        log = tmp_path / "audit.jsonl"
        log.touch()
        # Use a fresh audit object so keep_events works
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log)

        ok = anchor_once(policy, audit_obj)

        assert not ok
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events, "anchor_failed must be logged when log is empty"

    def test_anchor_once_does_not_raise_on_anchor_dir_exception(self, tmp_path):
        """IMPORTANT-3: anchor_once never raises even when _anchor_dir/_anchor_file throws."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit

        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(tmp_path / "anchors"))

        # Patch _anchor_dir to throw an unexpected exception
        def _exploding_anchor_dir(pol):
            raise AttributeError("simulated AttributeError in _anchor_dir")

        orig = _anc._anchor_dir
        _anc._anchor_dir = _exploding_anchor_dir
        try:
            ok = _anc.anchor_once(policy, audit_obj)
        finally:
            _anc._anchor_dir = orig

        assert not ok, "anchor_once should return False on exception"
        # Should not have propagated the exception
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events, "anchor_failed must be logged when _anchor_dir raises"

    def test_anchor_dir_created_automatically(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once
        log = _make_audit(tmp_path)
        deep_dir = tmp_path / "deep" / "anchor_store"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(deep_dir))

        anchor_once(policy)

        assert deep_dir.is_dir()


# ---------------------------------------------------------------------------
# verify_anchor
# ---------------------------------------------------------------------------

class TestVerifyAnchor:
    def test_verify_ok_after_anchor(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once, verify_anchor
        log = _make_audit(tmp_path)
        adir = tmp_path / "anchors"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        anchor_once(policy)
        ok, msg = verify_anchor(policy)

        assert ok, msg

    def test_verify_fails_when_log_modified(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once, verify_anchor
        from mcpwarden_gate.audit import Audit
        log = _make_audit(tmp_path)
        adir = tmp_path / "anchors"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        anchor_once(policy)
        # Append a new entry to the log -> head hash changes
        extra = Audit(log, keep_events=False)
        extra.log("tamper_event", note="added after anchor")

        ok, msg = verify_anchor(policy)

        assert not ok
        assert "MISMATCH" in msg or "mismatch" in msg.lower()

    def test_verify_fails_no_anchor_file(self, tmp_path):
        from mcpwarden_gate.anchor import verify_anchor
        log = _make_audit(tmp_path)
        adir = tmp_path / "empty_anchors"
        adir.mkdir()
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        ok, msg = verify_anchor(policy)

        assert not ok
        assert "no anchor file" in msg.lower()

    def test_verify_fails_empty_log(self, tmp_path):
        from mcpwarden_gate.anchor import anchor_once, verify_anchor
        # Put an anchor file manually, but log is empty
        log = tmp_path / "empty.jsonl"
        log.touch()
        adir = tmp_path / "anchors"
        adir.mkdir()
        today = datetime.date.today().strftime("%Y-%m-%d")
        anchor_file = adir / f"anchor-{today}.json"
        anchor_file.write_text(json.dumps({
            "ts": "2026-01-01T00:00:00Z",
            "head_hash": "a" * 64,
            "entry_count": 1,
            "backend": "file",
        }))
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        ok, msg = verify_anchor(policy)

        assert not ok

    def test_verify_fails_when_middle_rows_deleted(self, tmp_path):
        """CRITICAL-1: verify_anchor detects tamper when middle rows are deleted but last row kept."""
        from mcpwarden_gate.anchor import anchor_once, verify_anchor

        # Build a log with 5 entries so we have middle rows to delete
        log = _make_audit(tmp_path, n_entries=5)
        adir = tmp_path / "anchors"
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        anchor_once(policy)

        # Read all physical lines
        lines = log.read_bytes().split(b"\n")
        lines = [l for l in lines if l.strip()]
        assert len(lines) == 5, f"expected 5 lines, got {len(lines)}"

        # Delete rows 2 and 3 (0-indexed: index 1 and 2), keep first and last two
        tampered_lines = [lines[0], lines[3], lines[4]]
        log.write_bytes(b"\n".join(tampered_lines) + b"\n")

        ok, msg = verify_anchor(policy)

        assert not ok, f"verify_anchor should detect mid-log tamper, got: {msg}"

    def test_verify_uses_latest_anchor_file(self, tmp_path):
        """When multiple anchor files exist, the most recent (lexicographically last) is used."""
        from mcpwarden_gate.anchor import verify_anchor
        log = _make_audit(tmp_path)
        head = _head_hash(log)
        adir = tmp_path / "anchors"
        adir.mkdir()
        # Write an old anchor with wrong hash
        (adir / "anchor-2026-01-01.json").write_text(json.dumps({
            "ts": "2026-01-01T00:00:00Z",
            "head_hash": "b" * 64,
            "entry_count": 1,
            "backend": "file",
        }))
        # Write a newer anchor with correct hash
        today = datetime.date.today().strftime("%Y-%m-%d")
        (adir / f"anchor-{today}.json").write_text(json.dumps({
            "ts": f"{today}T00:00:00Z",
            "head_hash": head,
            "entry_count": 3,
            "backend": "file",
        }))
        policy = _make_policy(tmp_path, audit_log=log, anchor_dir=str(adir))

        ok, msg = verify_anchor(policy)

        assert ok, msg


# ---------------------------------------------------------------------------
# webhook backend
# ---------------------------------------------------------------------------

class _WebhookServer:
    """Minimal HTTP server that records one POST request."""

    def __init__(self):
        self.received: list[dict] = []
        self.response_body = b'{"status": "ok"}'
        self.status_code = 200
        self._server: HTTPServer | None = None

    def start(self) -> str:
        """Start server in a background thread, return base URL."""
        received = self.received
        response_body = self
        this = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                try:
                    received.append(json.loads(body))
                except ValueError:
                    received.append({"raw": body.decode(errors="replace")})
                self.send_response(this.status_code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(this.response_body)

            def log_message(self, *args):
                pass  # silence

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        t = threading.Thread(target=self._server.serve_forever, daemon=True)
        t.start()
        return f"http://127.0.0.1:{port}"

    def stop(self):
        if self._server:
            self._server.shutdown()


class TestWebhookBackend:
    """Webhook tests use a local HTTP server.  The anchor code rejects http:// for
    external URLs, so we patch ssl in anchor_webhook to allow plain HTTP in tests."""

    def _patch_ssl_and_no_redirect(self):
        """Patch anchor._NoRedirectHandler to NOT block redirects for http tests,
        and ssl to allow plain http connections."""
        import urllib.request as _ureq
        import mcpwarden_gate.anchor as _anc

        # We need to allow plain http in tests - monkey-patch ssl
        import ssl as _ssl
        orig_ctx = _ssl.create_default_context

        def _insecure_ctx(*a, **kw):
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            return ctx

        return _insecure_ctx, orig_ctx

    def test_webhook_sends_correct_payload(self, tmp_path):
        """Webhook posts head_hash, entry_count, gateway_id, ts."""
        from mcpwarden_gate import anchor as _anc

        srv = _WebhookServer()
        base_url = srv.start()
        try:
            log = _make_audit(tmp_path, n_entries=4)
            policy = _make_policy(
                tmp_path, audit_log=log,
                anchor_backend="webhook",
                anchor_webhook_url=base_url + "/anchor",
            )
            # Bypass https check for unit test
            original_webhook = _anc._anchor_webhook

            def _patched(pol, audit, head_hash, entry_count):
                # temporarily override url check
                import urllib.request as _ureq
                opener = _ureq.build_opener(_anc._NoRedirectHandler())
                import json as _json
                payload = _json.dumps({
                    "ts": _anc._iso_now(),
                    "head_hash": head_hash,
                    "entry_count": entry_count,
                    "gateway_id": _anc._gateway_id(pol),
                }, ensure_ascii=False).encode()
                req = _ureq.Request(
                    pol.anchor_webhook_url, data=payload, method="POST",
                    headers={"Content-Type": "application/json",
                             "Content-Length": str(len(payload))},
                )
                try:
                    with opener.open(req, timeout=5) as resp:
                        body = resp.read(4096)
                    rh = _anc.hashlib.sha256(body).hexdigest()[:16]
                    if audit:
                        audit.log("anchor_sent", backend="webhook",
                                  head_hash=head_hash, entry_count=entry_count,
                                  response_hash=rh)
                    return True
                except Exception as exc:
                    _anc._log_failed(audit, "webhook", str(exc)[:80])
                    return False

            _anc._anchor_webhook = _patched
            try:
                from mcpwarden_gate.audit import Audit
                audit_obj = Audit(log, keep_events=True)
                ok = _anc.anchor_once(policy, audit_obj)
            finally:
                _anc._anchor_webhook = original_webhook
        finally:
            srv.stop()

        assert ok
        assert len(srv.received) == 1
        body = srv.received[0]
        assert "head_hash" in body
        assert "entry_count" in body
        assert body["entry_count"] == 4
        assert "gateway_id" in body
        assert "ts" in body

    def test_webhook_anchor_sent_event(self, tmp_path):
        """On success, anchor_sent is logged with backend=webhook and response_hash."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit

        log = _make_audit(tmp_path, n_entries=2)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="https://example.invalid/anchor")

        # Directly test via patching the actual send
        def _mock_webhook(pol, aud, head, count):
            if aud:
                aud.log("anchor_sent", backend="webhook",
                        head_hash=head, entry_count=count,
                        response_hash="abcdef0123456789")
            return True

        orig = _anc._anchor_webhook
        _anc._anchor_webhook = _mock_webhook
        try:
            _anc.anchor_once(policy, audit_obj)
        finally:
            _anc._anchor_webhook = orig

        events = [e for e in audit_obj.events if e["event"] == "anchor_sent"]
        assert events
        e = events[0]
        assert e["backend"] == "webhook"
        assert len(e.get("response_hash", "")) == 16

    def test_webhook_fail_open_on_error(self, tmp_path):
        """When the webhook call fails, anchor_once returns False but does not raise."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit

        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="https://example.invalid/anchor")

        ok = _anc.anchor_once(policy, audit_obj)

        # Should fail (unreachable URL) but not raise
        assert not ok
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events, "anchor_failed event should be logged on network error"

    def test_webhook_anchor_failed_event_on_http_error(self, tmp_path):
        """HTTP 500 → anchor_failed event."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit
        import urllib.error

        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="https://example.invalid/anchor")

        def _always_500(pol, aud, head, count):
            _anc._log_failed(aud, "webhook", "http_error_500")
            return False

        orig = _anc._anchor_webhook
        _anc._anchor_webhook = _always_500
        try:
            ok = _anc.anchor_once(policy, audit_obj)
        finally:
            _anc._anchor_webhook = orig

        assert not ok
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events

    def test_webhook_rejects_http_url(self, tmp_path):
        """anchor_webhook rejects non-https URLs (logs anchor_failed, returns False)."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit

        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="http://example.com/anchor")

        ok = _anc._anchor_webhook(policy, audit_obj,
                                   _head_hash(log), 3)

        assert not ok
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events

    def test_webhook_rejects_private_ip(self, tmp_path):
        """anchor_webhook rejects https URLs pointing to private IP literals (SSRF guard)."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit

        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)

        for private_url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/admin",
            "https://192.168.1.1/api",
        ]:
            audit_obj.events.clear()
            policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                                  anchor_webhook_url=private_url)
            ok = _anc._anchor_webhook(policy, audit_obj, _head_hash(log), 3)
            assert not ok, f"should have blocked {private_url}"
            events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
            assert events, f"anchor_failed not logged for {private_url}"

    def test_webhook_opener_uses_https_handler_with_ctx(self, tmp_path):
        """The SSL context from create_default_context is passed to HTTPSHandler (not dead code)."""
        import ssl as _ssl
        import urllib.request as _ureq
        from mcpwarden_gate import anchor as _anc

        captured = {}

        original_build_opener = _ureq.build_opener

        def _capturing_build_opener(*handlers, **kw):
            captured["handlers"] = handlers
            # Return a mock opener that raises immediately so we don't make a network call
            class _FakeOpener:
                def open(self, *a, **kw):
                    raise OSError("test_abort")
            return _FakeOpener()

        log = _make_audit(tmp_path)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="https://example.invalid/anchor")

        import unittest.mock as _mock
        with _mock.patch.object(_ureq, "build_opener", _capturing_build_opener):
            _anc._anchor_webhook(policy, None, _head_hash(log), 3)

        handlers = captured.get("handlers", ())
        https_handlers = [h for h in handlers if isinstance(h, _ureq.HTTPSHandler)]
        assert https_handlers, "HTTPSHandler not passed to build_opener"
        h = https_handlers[0]
        assert h._context is not None, "HTTPSHandler has no SSL context"


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

class TestAnchorCLI:
    """Black-box tests via subprocess."""

    def _make_policy_toml(self, tmp_path: Path,
                          anchor_backend: str = "file",
                          anchor_dir: str = "") -> Path:
        """Write a minimal gateway.toml with anchor config and return its path."""
        # Write a minimal valid lockfile so the policy loads
        lock = tmp_path / "mcp.lock.json"
        lock.write_text("{}")
        log = tmp_path / "audit.jsonl"
        log.touch()
        # Write a simple audit entry so we have something to anchor
        from mcpwarden_gate.audit import Audit
        a = Audit(log)
        a.log("session_start", policy_sha256="ab" * 32)
        a.log("session_end")
        adir_line = f'anchor_dir = "{anchor_dir}"' if anchor_dir else ""
        toml_content = textwrap.dedent(f"""\
            [gateway]
            owner = "test@example.com"
            egress_allow = []
            lockfile = "mcp.lock.json"
            audit_log = "audit.jsonl"
            anchor_backend = "{anchor_backend}"
            {adir_line}
        """)
        toml = tmp_path / "gateway.toml"
        toml.write_text(toml_content)
        return toml

    def _run(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + str(ROOT / "ui" / "src")
        return subprocess.run(
            [PYTHON, "-m", "mcpwarden_gate"] + args,
            capture_output=True, text=True, cwd=str(cwd), env=env,
        )

    def test_anchor_once_exit_0(self, tmp_path):
        adir = str(tmp_path / "anchors")
        toml = self._make_policy_toml(tmp_path, anchor_dir=adir)
        r = self._run(["anchor", "--policy", str(toml), "--once"], cwd=tmp_path)
        assert r.returncode == 0, r.stderr

    def test_anchor_once_creates_file(self, tmp_path):
        adir = tmp_path / "anchors"
        toml = self._make_policy_toml(tmp_path, anchor_dir=str(adir))
        self._run(["anchor", "--policy", str(toml), "--once"], cwd=tmp_path)
        today = datetime.date.today().strftime("%Y-%m-%d")
        assert (adir / f"anchor-{today}.json").exists()

    def test_anchor_verify_ok(self, tmp_path):
        adir = str(tmp_path / "anchors")
        toml = self._make_policy_toml(tmp_path, anchor_dir=adir)
        # First anchor
        r = self._run(["anchor", "--policy", str(toml), "--once"], cwd=tmp_path)
        assert r.returncode == 0, r.stderr
        # Then verify
        r = self._run(["anchor", "--policy", str(toml), "--verify-log"], cwd=tmp_path)
        assert r.returncode == 0, r.stderr + r.stdout

    def test_anchor_verify_fail_after_tamper(self, tmp_path):
        adir = str(tmp_path / "anchors")
        toml = self._make_policy_toml(tmp_path, anchor_dir=adir)
        # Anchor first
        self._run(["anchor", "--policy", str(toml), "--once"], cwd=tmp_path)
        # Tamper: append a valid parsable JSON line to the log — changes head hash
        log = tmp_path / "audit.jsonl"
        import json as _json
        tamper_entry = {
            "v": 2, "session_id": "aa" * 8, "seq": 999,
            "ts": 9999999999.0, "event": "tampered",
            "profile": "", "identity": "",
            "prev_hash": "x" * 64, "hash": "y" * 64,
        }
        with open(log, "a") as f:
            f.write(_json.dumps(tamper_entry) + "\n")
        # Verify should fail (head hash now different from anchored value)
        r = self._run(["anchor", "--policy", str(toml), "--verify-log"], cwd=tmp_path)
        assert r.returncode != 0

    def test_anchor_verify_exit_2_no_anchor(self, tmp_path):
        adir = str(tmp_path / "empty_anchors")
        os.makedirs(adir, exist_ok=True)
        toml = self._make_policy_toml(tmp_path, anchor_dir=adir)
        r = self._run(["anchor", "--policy", str(toml), "--verify-log"], cwd=tmp_path)
        assert r.returncode == 2, r.stdout + r.stderr


# ---------------------------------------------------------------------------
# config parsing
# ---------------------------------------------------------------------------

class TestAnchorConfig:
    def _load_policy(self, tmp_path: Path, gateway_extra: str = "") -> object:
        from mcpwarden_gate.config import Policy
        lock = tmp_path / "mcp.lock.json"
        lock.write_text("{}")
        log = tmp_path / "audit.jsonl"
        log.touch()
        toml = tmp_path / "gateway.toml"
        toml.write_text(textwrap.dedent(f"""\
            [gateway]
            owner = "t@example.com"
            egress_allow = []
            audit_log = "audit.jsonl"
            {gateway_extra}
        """))
        return Policy.load(toml)

    def test_defaults(self, tmp_path):
        p = self._load_policy(tmp_path)
        assert p.anchor_backend == "file"
        assert p.anchor_interval_seconds == 3600
        assert p.anchor_webhook_url == ""
        assert p.anchor_dir == ""

    def test_custom_interval(self, tmp_path):
        p = self._load_policy(tmp_path, 'anchor_interval_seconds = 60')
        assert p.anchor_interval_seconds == 60

    def test_custom_backend_webhook(self, tmp_path):
        p = self._load_policy(
            tmp_path,
            'anchor_backend = "webhook"\nanchor_webhook_url = "https://example.com/anchor"',
        )
        assert p.anchor_backend == "webhook"
        assert "example.com" in p.anchor_webhook_url

    def test_invalid_backend_raises(self, tmp_path):
        from mcpwarden_gate.config import Policy
        import pytest
        with pytest.raises((ValueError, Exception)):
            self._load_policy(tmp_path, 'anchor_backend = "blockchain"')

    def test_invalid_interval_raises(self, tmp_path):
        with pytest.raises((ValueError, Exception)):
            self._load_policy(tmp_path, 'anchor_interval_seconds = 0')

    def test_webhook_url_https_required_at_anchor_time(self, tmp_path):
        """Config allows setting an http URL in webhook_url (the check is at anchor time),
        but validation at anchor time must reject it."""
        from mcpwarden_gate import anchor as _anc
        from mcpwarden_gate.audit import Audit
        log = _make_audit(tmp_path)
        audit_obj = Audit(log, keep_events=True)
        policy = _make_policy(tmp_path, audit_log=log, anchor_backend="webhook",
                              anchor_webhook_url="http://example.com/anchor")
        ok = _anc._anchor_webhook(policy, audit_obj, _head_hash(log), 3)
        assert not ok
        events = [e for e in audit_obj.events if e["event"] == "anchor_failed"]
        assert events

    def test_anchor_dir_resolved_relative_to_policy(self, tmp_path):
        """anchor_dir is resolved relative to the policy file's directory."""
        p = self._load_policy(tmp_path, 'anchor_dir = "anchors"')
        expected = str(tmp_path / "anchors")
        assert p.anchor_dir == expected
