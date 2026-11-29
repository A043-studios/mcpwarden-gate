"""Append-only audit log, one JSON object per line (schema v2, see docs/SPEC-audit-v2.md).

Arguments are not stored verbatim (they may contain the very data the gateway is
protecting). The log keeps argument names, a hash of the values and every
destination host, which is enough to reconstruct what happened.

Every row carries the session it belongs to, its position (``seq``) and a hash chain
(``prev_hash`` / ``hash``) written at the moment the row is written, so deleting,
changing or reordering rows is visible in the log itself. The chain definition is the
one in ``evidence.py`` (``seal``); ``evidence.verify_log`` checks it.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

from .sanitize import destinations

SCHEMA_VERSION = 2
GENESIS = "mcpgate-evidence-v1"       # same constant as evidence._GENESIS
INDEX_NAME = "index.jsonl"
_RESERVED = ("v", "session_id", "seq", "ts", "event", "profile", "identity", "prev_hash", "hash")


def _canonical(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _append(path: Path, line: str) -> None:
    """Append one line with a single write; new files are created 0600."""
    data = line.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)


class Audit:
    """One instance is one session. ``path`` is a file (legacy mode: every row goes there) or a
    directory (one ``<session_id>.jsonl`` per session plus ``index.jsonl``). A path is a directory
    if ``directory`` says so, if it is given as a string ending in ``/``, or if it already is one."""

    def __init__(self, path: Path | str | None, echo: bool = False, keep_events: bool | None = None,
                 directory: bool | None = None):
        if directory is None and isinstance(path, str):
            directory = path.endswith(("/", os.sep))
        self.path = Path(path) if path is not None else None
        if directory is None:
            directory = self.path is not None and self.path.is_dir()
        self.is_dir = bool(directory) and self.path is not None
        self.echo = echo
        self.keep_events = (self.path is None) if keep_events is None else keep_events
        self.events: list[dict] = []
        self.session_id = secrets.token_hex(8)
        self.profile = ""                    # set by the gateway; written into every row
        self._seq = 0
        self._prev = GENESIS
        self._lock = threading.Lock()

    @classmethod
    def for_policy(cls, policy, echo: bool = False, keep_events: bool | None = None) -> "Audit":
        return cls(policy.audit_log, echo=echo, keep_events=keep_events,
                   directory=True if getattr(policy, "audit_log_dir", False) else None)

    @property
    def session_file(self) -> Path | None:
        """The file this session's rows go to (None when nothing is written)."""
        if self.path is None:
            return None
        return self.path / f"{self.session_id}.jsonl" if self.is_dir else self.path

    def log(self, event: str, **fields) -> None:
        if "args" in fields:
            args = fields.pop("args") or {}
            fields["arg_names"] = sorted(args)
            fields["args_sha256"] = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
            fields["destinations"] = sorted(set(destinations(args)))
        for key in _RESERVED:                # a caller cannot spoof the framing fields
            fields.pop(key, None)
        with self._lock:
            body = {"v": SCHEMA_VERSION, "session_id": self.session_id, "seq": self._seq,
                    "ts": round(time.time(), 3), "event": event, **fields,
                    "profile": self.profile, "identity": ""}
            digest = hashlib.sha256((self._prev + "\n" + _canonical(body)).encode()).hexdigest()
            record = {**body, "prev_hash": self._prev, "hash": digest}
            if self.path is not None:
                self._write(record)
            self._seq += 1
            self._prev = digest
            if self.keep_events:
                self.events.append(record)
        if self.echo:
            print("[mcpgate] " + json.dumps(record, ensure_ascii=False), file=sys.stderr)

    def _write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False) + "\n"
        if not self.is_dir:
            _append(self.path, line)
            return
        self.path.mkdir(parents=True, exist_ok=True)
        _append(self.path / f"{self.session_id}.jsonl", line)
        if record["seq"] == 0:               # first row of the session: one index line
            entry = {"session_id": self.session_id, "start_ts": record["ts"], "profile": record["profile"],
                     "policy_sha256": record.get("policy_sha256", "")}
            _append(self.path / INDEX_NAME, json.dumps(entry, ensure_ascii=False) + "\n")
