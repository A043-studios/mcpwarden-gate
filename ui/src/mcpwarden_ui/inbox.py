"""The dashboard's side of the approvals inbox (docs/SPEC-inbox.md, 5): only with ``--inbox``.

The one thing in the dashboard that writes: a person's decision on one open request, as a signed file in the state
directory (``mcpwarden_gate.inbox.write_decision``: the same code as ``mcpwarden-gate approve``). What this module
adds is the guard around that one write: the CSRF value of this process, a rate limit, and a cached, bounded
listing of the open requests. Without ``--inbox`` the server never creates an ``InboxService``: no key is read and
no state directory is opened.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from pathlib import Path

from mcpwarden_gate import inbox as core

CACHE_TTL = 0.3            # seconds the listing of the files is reused (the stream and several browsers ask)
POST_LIMIT = 5             # decisions per second and token (one token per server process)


class InboxService:
    def __init__(self, state_dir: Path, clock=time.monotonic, wall=time.time):
        self.state_dir = Path(state_dir)
        self.csrf = secrets.token_urlsafe(16)          # bound to this process, not to a cookie
        self._clock, self._wall = clock, wall
        self._lock = threading.Lock()
        self._cache: tuple[float, list[dict], int] | None = None
        self._hits: deque[float] = deque()
        self._shown: dict[str, dict] = {}              # the requests as the last listing showed them, by id

    def check(self) -> None:
        """At the start: the state directory and the key must be in order (``mcpwarden_gate.inbox.InboxError``)."""
        core.prepare_state_dir(self.state_dir, create=False)
        core.read_key(self.state_dir)
        core.sweep_stale(self.state_dir)               # a gateway that was killed leaves old requests with their preview

    def _read(self) -> tuple[list[dict], int]:
        with self._lock:
            now = self._clock()
            if self._cache is None or now - self._cache[0] > CACHE_TTL:
                reqs, invalid = core.list_requests(self.state_dir, self._wall())
                self._cache = (now, reqs, invalid)
            return self._cache[1], self._cache[2]

    def listing(self) -> dict:
        """The answer of ``GET /api/v1/inbox``: the open requests (soonest expiry first, at most 100) and the number
        of files that could not be used."""
        reqs, invalid = self._read()
        now = self._wall()
        out = []
        shown: dict[str, dict] = {}
        for r in reqs:
            remaining = r["expires_ts"] - now
            if remaining <= 0:
                continue
            shown[r["id"]] = r
            out.append({"id": r["id"], "created_ts": r["created_ts"], "expires_ts": r["expires_ts"], "tool": r["tool"],
                        "control": r["control"], "reason": r["reason"], "labels_before": r["labels_before"],
                        "args_names": r["args_names"], "destinations": r["destinations"], "form": r["form"],
                        "preview": r["preview"], "preview_more": r.get("preview_more", 0),
                        "remaining_s": round(remaining, 1)})
        with self._lock:
            self._shown.update(shown)                  # what a decision made now is signed over: exactly this
            for rid in [k for k, v in self._shown.items() if v["expires_ts"] < now - 300]:
                del self._shown[rid]                   # long gone
            while len(self._shown) > 300:
                self._shown.pop(next(iter(self._shown)))
        return {"requests": out, "pending": len(out), "invalid": invalid}

    def signature(self) -> tuple:
        """What changes when the list a person sees changes: for the stream's hint."""
        reqs, invalid = self._read()
        now = self._wall()
        return tuple(r["id"] for r in reqs if r["expires_ts"] > now), invalid

    def pending(self) -> int:
        return len(self.signature()[0])

    def rate_ok(self) -> bool:
        """At most ``POST_LIMIT`` decisions that got as far as the request in one second."""
        with self._lock:
            now = self._clock()
            while self._hits and now - self._hits[0] >= 1.0:
                self._hits.popleft()
            if len(self._hits) >= POST_LIMIT:
                return False
            self._hits.append(now)
            return True

    def decide(self, request_id: str, decision: str) -> None:
        """Record the decision (``via: "ui"``) over the request as the last listing showed it (the digest of exactly what
        a person could see; nothing is read from the disk again). A request that was never listed is ``not_found``:
        nobody has seen it. ``mcpwarden_gate.inbox.DecisionError`` says why not."""
        with self._lock:
            shown = self._shown.get(request_id)
        if shown is None:
            # never listed: nobody has seen it, so nothing is signed; the answer only says what the file shows
            seen = core.peek_request(self.state_dir, request_id)
            if seen is not None and seen["expires_ts"] <= self._wall():
                raise core.DecisionError("expired")
            if seen is not None and core.has_decision(self.state_dir, request_id):
                raise core.DecisionError("already_decided")
            raise core.DecisionError("not_found")
        try:
            core.write_decision(self.state_dir, shown, decision, "ui", self._wall())
        finally:
            with self._lock:
                self._cache = None
