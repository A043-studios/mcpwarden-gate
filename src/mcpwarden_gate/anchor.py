"""External anchoring of the audit log (D2).

The audit log has an internal hash chain: every row folds in the previous one, so
deleting, editing or reordering a row breaks the chain.  External anchoring goes one
step further: the current chain head (the hash of the last row) is written to an
external reference periodically.  After an anchor is written, any manipulation of the
local log makes ``verify_anchor`` disagree with the stored hash.

Two backends are supported:

* ``file`` -- always available; writes ``anchor-YYYY-MM-DD.json`` in the anchor
  directory (default: ``state_dir`` / policy directory).
* ``webhook`` -- optional; POSTs the hash to a configured HTTPS URL (stdlib only,
  no ``requests``).

Both backends are *fail-open*: if anchoring fails, the gateway continues.  The failure
is recorded in the audit log as an ``anchor_failed`` event.

Public API
----------
anchor_once(policy, audit)      -- compute head hash, call the backend, log the result
verify_anchor(policy)           -- compare newest anchor file with current log head hash
anchor_loop(policy, audit, interval)  -- run anchor_once in a loop every *interval* s
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .audit import Audit
    from .config import Policy

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _head_hash_and_count(audit_log: Path) -> tuple[str, int]:
    """Walk the audit log in reading order and return the hash of the last row
    plus the number of parsable rows.  Returns ``("", 0)`` for an empty or
    missing log.  Uses ``evidence.load_log`` so it handles both file and
    directory mode.

    The hash chain is validated before the hash is returned: if any chain
    break or hash mismatch is detected (indicating that records were deleted,
    edited or reordered), ``("", 0)`` is returned so callers treat the log as
    unverifiable.
    """
    if audit_log is None or not audit_log.exists():
        return "", 0
    from .evidence import _load_log, verify_log
    records, _bad, _origins, _digest = _load_log(audit_log)
    if not records:
        return "", 0
    result = verify_log(records)
    chain_problems = [p for p in result.get("problems", [])
                      if p.startswith(("chain_break:", "hash_mismatch:"))]
    if chain_problems:
        return "", 0
    last = records[-1]
    head = last.get("hash", "")
    return str(head), len(records)


def _anchor_dir(policy: "Policy") -> Path:
    """The directory where anchor files are stored.  Preference:
    1. ``policy.anchor_dir`` (explicit, non-empty)
    2. ``policy.resolved_state_dir()`` if that method exists
    3. ``policy.base_dir``
    """
    anchor_dir_cfg = getattr(policy, "anchor_dir", None)
    if anchor_dir_cfg:
        d = Path(anchor_dir_cfg)
        if not d.is_absolute() and policy.policy_dir:
            d = policy.policy_dir / d
        return d.resolve()
    # Try resolved_state_dir (may raise if inbox not configured)
    try:
        return policy.resolved_state_dir()
    except Exception:
        pass
    if policy.policy_dir:
        return policy.policy_dir.resolve()
    return Path(".").resolve()


def _today_anchor_path(anchor_dir: Path) -> Path:
    day = datetime.date.today().strftime("%Y-%m-%d")
    return anchor_dir / f"anchor-{day}.json"


def _latest_anchor_path(anchor_dir: Path) -> Path | None:
    """The most recently written ``anchor-*.json`` file, or None."""
    if not anchor_dir.is_dir():
        return None
    candidates = sorted(anchor_dir.glob("anchor-*.json"), reverse=True)
    return candidates[0] if candidates else None


def _write_anchor_file(anchor_dir: Path, payload: dict) -> Path:
    """Write the anchor payload atomically (tempfile + os.replace, mode 0600).
    Returns the path written to."""
    anchor_dir.mkdir(parents=True, exist_ok=True)
    dest = _today_anchor_path(anchor_dir)
    data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".anchor-", dir=str(anchor_dir))
    try:
        os.fchmod(fd, 0o600)
        while data:
            written = os.write(fd, data)
            data = data[written:]
        os.close(fd)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return dest


def _iso_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _gateway_id(policy: "Policy") -> str:
    """A short, stable identifier for this gateway instance: 12 hex chars of the
    SHA-256 of the policy source, or of the lockfile path as a fallback."""
    src = getattr(policy, "source_sha256", None) or ""
    if not src:
        src = str(getattr(policy, "lockfile", ""))
    return hashlib.sha256(src.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------
# file backend
# ---------------------------------------------------------------------------

def _anchor_file(policy: "Policy", audit: "Audit | None", head_hash: str,
                 entry_count: int) -> str | None:
    """Write a file anchor.  Returns the path as a string on success, None on failure."""
    adir = _anchor_dir(policy)
    payload = {
        "ts": _iso_now(),
        "head_hash": head_hash,
        "entry_count": entry_count,
        "backend": "file",
    }
    try:
        path = _write_anchor_file(adir, payload)
        return str(path)
    except OSError as exc:
        _log_failed(audit, "file", f"write_error: {exc.strerror or type(exc).__name__}")
        return None


# ---------------------------------------------------------------------------
# webhook backend
# ---------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all redirects: the anchor endpoint must be a fixed, stable URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"redirect_blocked: {code} {newurl[:80]}")


def _anchor_webhook(policy: "Policy", audit: "Audit | None", head_hash: str,
                    entry_count: int) -> bool:
    """POST the hash to the configured webhook URL.  Returns True on success."""
    url = getattr(policy, "anchor_webhook_url", None) or ""
    if not url:
        _log_failed(audit, "webhook", "no_url_configured")
        return False
    if not url.startswith("https://"):
        _log_failed(audit, "webhook", "url_must_be_https")
        return False

    # SSRF guard: reject private/loopback IP literals (mirrors the server-URL check
    # in config.py).  Hostname-based targets are not resolved here (see d2-limits.md).
    try:
        from urllib.parse import urlparse as _urlparse
        from .config import _is_private_host, _is_loopback_host
        _host = (_urlparse(url).hostname or "").strip("[]")
        if _is_private_host(_host) or _is_loopback_host(_host):
            _log_failed(audit, "webhook", "private_ip_blocked")
            return False
    except Exception:
        pass  # config helpers unavailable: skip the check, fail-open

    payload = json.dumps({
        "ts": _iso_now(),
        "head_hash": head_hash,
        "entry_count": entry_count,
        "gateway_id": _gateway_id(policy),
    }, ensure_ascii=False).encode("utf-8")

    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Content-Length": str(len(payload))},
    )
    try:
        with opener.open(req, timeout=10) as resp:
            body = resp.read(4096)
        response_hash = hashlib.sha256(body).hexdigest()[:16]
        if audit is not None:
            audit.log("anchor_sent", backend="webhook",
                      head_hash=head_hash, entry_count=entry_count,
                      response_hash=response_hash)
        return True
    except urllib.error.HTTPError as exc:
        _log_failed(audit, "webhook", f"http_error_{exc.code}")
        return False
    except urllib.error.URLError as exc:
        reason = str(exc.reason)[:80] if exc.reason else str(exc)[:80]
        _log_failed(audit, "webhook", f"url_error: {reason}")
        return False
    except OSError as exc:
        _log_failed(audit, "webhook", f"os_error: {getattr(exc, 'strerror', None) or type(exc).__name__}")
        return False
    except Exception as exc:
        _log_failed(audit, "webhook", f"error: {type(exc).__name__}")
        return False


def _log_failed(audit: "Audit | None", backend: str, reason: str) -> None:
    if audit is not None:
        try:
            audit.log("anchor_failed", backend=backend, reason=reason)
        except Exception:
            pass
    print(f"[mcpwarden-gate] anchor: {backend} failed: {reason}", file=sys.stderr)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def anchor_once(policy: "Policy", audit: "Audit | None" = None) -> bool:
    """Compute the current head hash of the audit log, write an anchor via the
    configured backend, and log the result.  Fail-open: returns False on failure
    but never raises.  Returns True on success."""
    if policy.audit_log is None:
        print("[mcpwarden-gate] anchor: no audit_log configured", file=sys.stderr)
        return False
    try:
        head_hash, entry_count = _head_hash_and_count(policy.audit_log)
    except Exception as exc:
        print(f"[mcpwarden-gate] anchor: cannot read log: {exc}", file=sys.stderr)
        return False

    backend = getattr(policy, "anchor_backend", "file") or "file"

    if not head_hash:
        _log_failed(audit, backend, "empty_log")
        return False

    try:
        if backend == "file":
            path = _anchor_file(policy, audit, head_hash, entry_count)
            if path is None:
                return False
            if audit is not None:
                try:
                    audit.log("anchor_sent", backend="file",
                              head_hash=head_hash, entry_count=entry_count,
                              anchor_path=path)
                except Exception:
                    pass
            print(f"[mcpwarden-gate] anchor: written to {path} (head={head_hash[:16]}...)",
                  file=sys.stderr)
            return True
        elif backend == "webhook":
            return _anchor_webhook(policy, audit, head_hash, entry_count)
        else:
            print(f"[mcpwarden-gate] anchor: unknown backend {backend!r}", file=sys.stderr)
            return False
    except Exception as exc:
        _log_failed(audit, backend, f"error: {type(exc).__name__}")
        return False


def verify_anchor(policy: "Policy") -> tuple[bool, str]:
    """Compare the newest anchor file with the current log head hash.

    Returns ``(ok, message)`` where:
    - ``ok=True, message="ok"`` -- anchor matches log
    - ``ok=False, message=...`` -- anchor missing, log empty, or hash mismatch
    """
    if policy.audit_log is None:
        return False, "no audit_log configured"

    adir = _anchor_dir(policy)
    anchor_path = _latest_anchor_path(adir)
    if anchor_path is None:
        return False, f"no anchor file found in {adir}"

    try:
        raw = anchor_path.read_text(encoding="utf-8")
        anchor_data = json.loads(raw)
    except (OSError, ValueError) as exc:
        return False, f"cannot read anchor file {anchor_path.name}: {exc}"

    if not isinstance(anchor_data, dict):
        return False, "anchor file is not a JSON object"

    stored_hash = anchor_data.get("head_hash", "")
    if not stored_hash:
        return False, "anchor file has no head_hash"

    try:
        head_hash, entry_count = _head_hash_and_count(policy.audit_log)
    except Exception as exc:
        return False, f"cannot read audit log: {exc}"

    if not head_hash:
        return False, "audit log is empty"

    if head_hash == stored_hash:
        stored_count = anchor_data.get("entry_count", entry_count)
        return True, (f"ok (anchor={anchor_path.name}, "
                      f"head={head_hash[:16]}..., entries={stored_count})")
    return False, (f"HASH MISMATCH: anchor has {stored_hash[:16]}..., "
                   f"log now has {head_hash[:16]}... "
                   f"(anchor file: {anchor_path.name})")


def anchor_loop(policy: "Policy", audit: "Audit | None" = None,
                interval: int | None = None) -> None:
    """Run anchor_once every ``interval`` seconds.  Runs until the process is killed.
    ``interval`` defaults to ``policy.anchor_interval_seconds`` or 3600."""
    if interval is None:
        interval = getattr(policy, "anchor_interval_seconds", None) or 3600
    interval = max(1, int(interval))
    print(f"[mcpwarden-gate] anchor: loop starting, interval={interval}s", file=sys.stderr)
    while True:
        anchor_once(policy, audit)
        time.sleep(interval)
