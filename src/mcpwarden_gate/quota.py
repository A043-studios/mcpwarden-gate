"""G3: Per-client quota enforcement (rate limiting and daily caps).

Two independent limits per client:
  max_calls_per_minute  — in-memory token bucket; resets with the process
  max_calls_per_day     — file-backed daily counter; survives restarts

Both are opt-in: 0 means no limit.  Only tool calls (tools/call) are counted.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path


# ---------------------------------------------------------------------------
# Per-minute: token bucket (in-memory, no persistence)
# ---------------------------------------------------------------------------

class _Bucket:
    """Single-client token bucket (thread-safe)."""

    def __init__(self, rate: float) -> None:
        """rate: calls allowed per second (= max_per_minute / 60)."""
        self._rate = rate
        self._tokens = float(rate * 60)   # start full (burst = 1 minute of capacity)
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def consume(self) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            # refill at rate tokens/s, capped at 1 minute's worth
            self._tokens = min(self._rate * 60, self._tokens + elapsed * self._rate)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


# ---------------------------------------------------------------------------
# Per-day: file-backed counter (UTC calendar day)
# ---------------------------------------------------------------------------

def _today_utc() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _quota_dir(policy_path: "Path | None") -> Path:
    """Return (and create) the directory where daily counters are stored."""
    if policy_path is not None:
        key = hashlib.sha256(str(policy_path.resolve()).encode()).hexdigest()[:16]
    else:
        key = "default"
    d = Path(tempfile.gettempdir()) / f"mcpwarden-quota-{key}"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def _daily_count(quota_dir: Path, client_name: str) -> int:
    """Read the counter for today; returns 0 if the file is missing or stale."""
    path = quota_dir / f"{client_name}.json"
    try:
        raw = json.loads(path.read_bytes())
        if raw.get("date") == _today_utc():
            return int(raw.get("count", 0))
    except (OSError, ValueError, KeyError):
        pass
    return 0


def _daily_increment(quota_dir: Path, client_name: str) -> int:
    """Increment today's counter atomically and return the new value."""
    path = quota_dir / f"{client_name}.json"
    today = _today_utc()
    # Read current value
    count = 0
    try:
        raw = json.loads(path.read_bytes())
        if raw.get("date") == today:
            count = int(raw.get("count", 0))
    except (OSError, ValueError, KeyError):
        pass
    count += 1
    # Atomic write via temp file
    fd, tmp = tempfile.mkstemp(dir=str(quota_dir), prefix=f".{client_name}-")
    try:
        os.write(fd, json.dumps({"date": today, "count": count}).encode())
        os.close(fd)
        os.replace(tmp, path)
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
    return count


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

class QuotaTracker:
    """Thread-safe quota tracker for all named clients.

    One instance per server process (created in _McpServer.__init__).
    """

    def __init__(self, policy_path: "Path | None" = None) -> None:
        self._quota_dir = _quota_dir(policy_path)
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def _get_bucket(self, client_name: str, rate: float) -> _Bucket:
        with self._lock:
            if client_name not in self._buckets:
                self._buckets[client_name] = _Bucket(rate)
            return self._buckets[client_name]

    def check_and_consume(
        self,
        client_name: str,
        max_per_minute: int,
        max_per_day: int,
    ) -> "tuple[bool, str, int]":
        """Check quota and consume one call if allowed.

        Returns (allowed, reason, limit):
          - allowed=True  → call is permitted; counters have been incremented
          - allowed=False → call is blocked; reason is 'per_minute' or 'per_day'
                           limit is the configured ceiling that was hit
        """
        # Per-minute check first (cheaper, no I/O)
        if max_per_minute > 0:
            rate = max_per_minute / 60.0
            bucket = self._get_bucket(client_name, rate)
            if not bucket.consume():
                return False, "per_minute", max_per_minute

        # Per-day check (file I/O, but only when per-minute passed or not configured)
        if max_per_day > 0:
            # Peek before incrementing so we don't over-count on rejection
            current = _daily_count(self._quota_dir, client_name)
            if current >= max_per_day:
                return False, "per_day", max_per_day
            _daily_increment(self._quota_dir, client_name)
        elif max_per_minute > 0:
            # Per-minute passed and no daily limit: nothing to persist
            pass

        return True, "", 0
