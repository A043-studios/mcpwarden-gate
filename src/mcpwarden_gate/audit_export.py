"""G4: Audit export — forward each audit row to syslog and/or a secondary file.

The export is a *copy*; the local log with its hash chain remains authoritative.
Export failures are logged to stderr but NEVER block the gateway or lose a local row.

Usage::

    exporter = AuditExporter(syslog=True, file="/var/log/mcp-export.jsonl")
    exporter.start()
    ...
    exporter.forward(record)   # called from Audit.log(); non-blocking
    ...
    exporter.stop()
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import queue
import sys
import threading

_SENTINEL = object()
_QUEUE_MAX = 10_000       # drop exports (not local rows) when back-pressure is too high


def _canonical(record: dict) -> str:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


class AuditExporter:
    """Background exporter: syslog and/or file. Thread-safe; ``forward`` never blocks."""

    def __init__(self, *, syslog: bool = False, file: str = "") -> None:
        self._syslog = syslog
        self._file = file
        self._q: queue.Queue = queue.Queue(maxsize=_QUEUE_MAX)
        self._thread: threading.Thread | None = None
        self._dropped = 0

    # ------------------------------------------------------------------ control

    def start(self) -> None:
        """Start the background export thread."""
        t = threading.Thread(target=self._run, name="audit-export", daemon=True)
        t.start()
        self._thread = t

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the thread to flush and stop; wait at most ``timeout`` seconds."""
        self._q.put(_SENTINEL)
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def forward(self, record: dict) -> None:
        """Enqueue ``record`` for export. Non-blocking: drops silently if the queue is full."""
        try:
            self._q.put_nowait(record)
        except queue.Full:
            self._dropped += 1

    # ------------------------------------------------------------------ internals

    def _run(self) -> None:
        sl = self._setup_syslog() if self._syslog else None
        fh = self._open_file() if self._file else None
        try:
            while True:
                item = self._q.get()
                if item is _SENTINEL:
                    break
                try:
                    line = _canonical(item)
                except Exception:
                    continue
                if sl is not None:
                    try:
                        sl.info(line)
                    except Exception as exc:
                        print(f"[mcpwarden-gate] audit export syslog error: {exc}", file=sys.stderr)
                if fh is not None:
                    try:
                        fh.write(line + "\n")
                        fh.flush()
                    except Exception as exc:
                        print(f"[mcpwarden-gate] audit export file error: {exc}", file=sys.stderr)
        finally:
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass

    def _setup_syslog(self):
        """Return a logger that writes to syslog, or None on failure."""
        try:
            handler: logging.Handler
            if sys.platform == "darwin":
                handler = logging.handlers.SysLogHandler(address="/var/run/syslog")
            elif os.path.exists("/dev/log"):
                handler = logging.handlers.SysLogHandler(address="/dev/log")
            else:
                handler = logging.handlers.SysLogHandler()
            logger = logging.getLogger("mcpwarden-gate.audit")
            logger.setLevel(logging.INFO)
            logger.addHandler(handler)
            logger.propagate = False
            return logger
        except Exception as exc:
            print(f"[mcpwarden-gate] audit export: cannot open syslog: {exc}", file=sys.stderr)
            return None

    def _open_file(self):
        """Open the export file for appending, or return None on failure."""
        try:
            fd = os.open(self._file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            return os.fdopen(fd, "w", encoding="utf-8")
        except Exception as exc:
            print(f"[mcpwarden-gate] audit export: cannot open {self._file!r}: {exc}", file=sys.stderr)
            return None
