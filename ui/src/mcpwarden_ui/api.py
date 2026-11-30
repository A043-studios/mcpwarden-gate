"""The data side of the dashboard: one background reader, a cache, and the JSON answers of ``/api/v1``.

Exactly one thread calls ``LogTail.poll()`` (once per interval) and keeps the model as bytes; every
request, however many clients there are, is answered from that cache. Nothing here writes anything.
"""

from __future__ import annotations

import json
import re
import threading
import time
from urllib.parse import parse_qsl

from mcpwarden_gate import logmodel
from mcpwarden_gate.logtail import LogTail

from . import __version__

MAX_PAGE = 500            # events per page of /sessions/<sid>
DEFAULT_PAGE = 200
MAX_BODY = 5 * 1024 * 1024
REFRESH_EVERY = 5.0       # seconds: rebuild the cached model even without news (live-check state, age of sessions)
_SID = re.compile(r"[0-9a-f]{16}\Z")
_DIGITS = re.compile(r"-?[0-9]{1,12}\Z")
_CURSOR = re.compile(r"[0-9]{1,12}\Z")


def dumps(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


class Hub:
    """Reads the log in the background and serves the cached state.

    ``version`` rises whenever the cached model changed; ``rewrites`` counts rewrites seen. Waiters
    (``wait``) are woken at every change and at ``close``."""

    def __init__(self, path, *, stale_after: float = 300.0, interval: float = 1.0, allow: list[str] | None = None):
        self.tail = LogTail(path, stale_after=stale_after)
        self.allow = None if allow is None else sorted(str(a).lower() for a in allow)   # egress allowlist of the policy
        self.interval = interval
        self._cond = threading.Condition()
        self.version = 0
        self.rewrites = 0
        self.polls = 0
        self.errors = 0
        self._closed = False
        self._overview = dumps({"model_version": logmodel.MODEL_VERSION})
        self._events: dict[str, list] = {}
        self._sessions: dict[str, dict] = {}
        self._hint: dict = {"changed": True, "last_seq": {}, "chain_ok": True, "read_errors": 0}
        self._built = 0.0
        self._stale_pending = False
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ the reader
    def start(self) -> None:
        self._step(first=True)                      # a first model before the first request
        self._thread = threading.Thread(target=self._run, name="mcpwarden-ui-reader", daemon=True)
        self._thread.start()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    def _run(self) -> None:
        deadline = time.monotonic()
        while not self._closed:
            more = self._step()
            deadline += self.interval
            if more:                                    # a big log is still being read: no pause
                deadline = time.monotonic()
                continue
            wait = deadline - time.monotonic()
            if wait < -5 * self.interval:               # we fell behind (a slow rebuild): do not burst
                deadline = time.monotonic()
                wait = 0
            with self._cond:
                if not self._closed and wait > 0:
                    self._cond.wait(wait)

    def _step(self, first: bool = False) -> bool:
        """One poll and, if needed, one rebuild of the cache. Returns True while the log is still loading."""
        more = False
        try:
            update = self.tail.poll()
            self.polls += 1
            more = bool(update.more)
            now = time.monotonic()
            if first or update.model_changed or self._stale_pending or now - self._built >= REFRESH_EVERY \
                    or update.rewritten:
                self._rebuild(rewritten=bool(update.rewritten), force=first, throttle=more)
        except Exception:                               # the reader must never die: a failed round is counted
            self._read_failed()
        return more

    def _read_failed(self) -> None:
        """Count a failed round and tell the page (``read_errors``: no text, no path; the display may be stale).
        The stream hears of the first error and then of every tenth, so a log that fails every second does
        not make every client reload every second."""
        with self._cond:
            self.errors += 1
            self._hint = dict(self._hint, read_errors=self.errors)
            if self.errors == 1 or self.errors % 10 == 0:
                self.version += 1
                self._hint["version"] = self.version
                self._cond.notify_all()

    def _rebuild(self, *, rewritten: bool, force: bool, throttle: bool) -> None:
        if throttle and not force and not rewritten and time.monotonic() - self._built < 1.0:
            return                                       # loading a big log: at most one rebuild per second
        model = self.tail.model()
        self._built = time.monotonic()
        self._stale_pending = bool(model.get("chain", {}).get("stale_model"))
        events = model.pop("events", {})
        if self.allow is not None:                         # LogTail knows no policy: the comparison is made here
            for row in model.get("egress", []):
                row["allowed"] = logmodel.host_allowed(row["host"], self.allow)
        overview = dumps(model)
        last_seq = {sid: (evs[-1].get("seq") if evs else None) for sid, evs in events.items()}
        sessions = {s["sid"]: s for s in model.get("sessions", [])}
        with self._cond:
            changed = overview != self._overview or any(self._events.get(k) != v for k, v in events.items()) \
                or set(events) != set(self._events)
            if rewritten:
                self.rewrites += 1
            if changed or rewritten:
                self._overview, self._events, self._sessions = overview, events, sessions
                self.version += 1
                self._hint = {"changed": True, "last_seq": last_seq, "chain_ok": bool(model["chain"]["ok"]),
                              "version": self.version, "read_errors": self.errors}
                self._cond.notify_all()

    # ------------------------------------------------------------------ what clients read
    def wait(self, version: int, timeout: float) -> int:
        """Block until ``version`` has moved on (or the hub is closed or ``timeout`` ran out); the current version."""
        with self._cond:
            if self.version == version and not self._closed:
                self._cond.wait(timeout)
            return self.version

    def snapshot(self) -> tuple[int, int, dict]:
        """``(version, rewrites, hint)`` under one lock."""
        with self._cond:
            return self.version, self.rewrites, dict(self._hint)

    def overview(self) -> bytes:
        with self._cond:
            return self._overview

    def session_page(self, sid: str, after: int | None, limit: int, cursor: int | None = None) -> dict | None:
        """A page of the timeline of one session.

        ``cursor`` counts rows from the first row of the session (``events_truncated`` older rows are no
        longer held, so the first held row has the cursor ``first_cursor``): it is the index of the next row
        to deliver and does not depend on ``seq``, which a log can repeat, omit or garble. ``next_after``
        (the ``seq`` of the last row) stays for older clients; ``after`` pages by ``seq`` as before."""
        with self._cond:
            events = self._events.get(sid)
            sess = self._sessions.get(sid)
        if events is None or sess is None:
            return None
        offset = sess["events_truncated"] if isinstance(sess.get("events_truncated"), int) else 0
        start = 0
        if cursor is not None:
            start = min(len(events), max(0, cursor - offset))
        elif after is not None:                         # the first row whose seq is past ``after``
            start = len(events)
            for i, e in enumerate(events):
                q = e.get("seq")
                if isinstance(q, int) and q > after:
                    start = i
                    break
        page = events[start:start + limit]
        more = start + limit < len(events)
        next_after = page[-1].get("seq") if page else after
        return {"sid": sid, "state": sess["state"], "events": page, "next_after": next_after,
                "next_cursor": offset + start + len(page), "first_cursor": offset, "truncated": more,
                "total": sess["events"], "events_truncated": sess["events_truncated"],
                "first_kept_seq": sess["first_kept_seq"]}


# ---------------------------------------------------------------------------------- routing
class ApiError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def _query(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if len(raw) > 512:
        raise ApiError(400, "bad_request")
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, max_num_fields=8)
    except ValueError:                                  # more than 8 fields, or text that cannot be read
        raise ApiError(400, "bad_request") from None
    for k, v in pairs:
        if k in out:
            raise ApiError(400, "bad_request")
        out[k] = v
    return out


def route(hub: Hub, policy_json: bytes, path: str, query: str, inbox=None) -> bytes:
    """The JSON body for ``path`` (below ``/api/v1``); raises ``ApiError``. ``inbox`` is the ``InboxService`` of
    ``--inbox``; without it the inbox paths do not exist."""
    if inbox is not None and path == "/api/v1/inbox":
        return dumps(inbox.listing())
    if inbox is not None and path == "/api/v1/inbox/csrf":
        return dumps({"csrf": inbox.csrf})
    if path == "/api/v1/health":
        return dumps({"ok": True, "model_version": logmodel.MODEL_VERSION, "version": __version__,
                      "read_errors": hub.errors})
    if path == "/api/v1/model":
        return hub.overview()
    if path == "/api/v1/policy":
        return policy_json
    if path.startswith("/api/v1/sessions/"):
        sid = path[len("/api/v1/sessions/"):]
        if not (_SID.match(sid) or sid == "n1"):
            raise ApiError(404, "not_found")
        q = _query(query)
        if set(q) - {"after", "limit", "cursor"} or ("cursor" in q and "after" in q):
            raise ApiError(400, "bad_request")
        cursor = None
        if "cursor" in q:
            if not _CURSOR.match(q["cursor"]):
                raise ApiError(400, "bad_request")
            cursor = int(q["cursor"])
        after = None
        if "after" in q:
            if not _DIGITS.match(q["after"]):
                raise ApiError(400, "bad_request")
            after = int(q["after"])
        limit = DEFAULT_PAGE
        if "limit" in q:
            if not _DIGITS.match(q["limit"]) or int(q["limit"]) < 1:
                raise ApiError(400, "bad_request")
            limit = min(int(q["limit"]), MAX_PAGE)
        page = hub.session_page(sid, after, limit, cursor)
        if page is None:
            raise ApiError(404, "not_found")
        return dumps(page)
    raise ApiError(404, "not_found")
