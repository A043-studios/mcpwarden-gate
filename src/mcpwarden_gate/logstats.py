"""Statistics over time from the records of an audit log (docs/SPEC-ui2.md, part 3): ``build_stats``.

``logmodel.build_model`` shows sessions and a timeline cut to the last events; this module counts **all**
records, by time: totals, a series of time buckets, the blocking controls, the busiest tools and the
destinations. The counting rules are those of the model, and the helpers are the model's own:

* a **session** is a valid 16-hex ``session_id`` of a ``v`` row, plus the pseudo-session ``n1`` for the
  v1 rows before the first v2 row (``evidence._kinds``: rows after it that carry no vouching, and v2 rows
  without a valid ``session_id``, count nowhere);
* **calls** are ``call_allowed``, ``call_blocked``, ``call_denied`` (an older name, a block),
  ``call_unknown`` and ``call_failed``; ``asked``, ``granted``, ``stamped`` and ``denied`` are the
  ``approval_*`` events; ``blocked`` is ``call_blocked`` plus ``call_denied``;
* **destinations** are the hosts in ``destinations`` of any row (once per row and host); whether one is
  on the allowlist is ``logmodel.host_allowed``; ``foreign_destinations`` counts the distinct hosts that
  are not (without an allowlist: 0, and every ``hosts[].allowed`` is ``None``);
* every string that leaves is made visible and bounded with ``logmodel.visible``; no argument value is
  ever involved (the log has none).

A row without a valid time (missing, not a number, negative, not finite, or beyond the year 9999) is
counted only in ``totals_untimed``, never in the series or in a time range.

Time: UTC; buckets are whole multiples of their size counted from the epoch (a week therefore starts
on a Thursday, 00:00 UTC). The range is closed at both ends (``from <= ts <= to``); the period before
it, ``previous``, is just as long and half-open (``from - length <= ts < from``). Pure numbers: there is
no ratio and no division in the answer.
"""

from __future__ import annotations

import heapq
import math
import time

from . import evidence as ev
from . import logmodel

STATS_VERSION = 1
MAX_BUCKETS = 500            # sections of the series; a finer bucket is made coarser
MAX_DAYS = 366               # longest range that a caller may ask for
MAX_TOP = 20                 # tools and hosts that are listed
MAX_ROWS = 500               # rows of by_control and profiles
MAX_KEYS = 100_000           # distinct controls and distinct FOREIGN hosts that are tracked exactly (the rest is counted)
SS_K = 2_000                 # table size of the heavy-hitter lists (tools, allowed hosts): Space-Saving, see _Heavy
MIN_TS = 946684800.0         # 2000-01-01T00:00:00Z: an earlier time is implausible (a clock that was never set)
FUTURE_SLACK = 86400.0       # a time later than now + 1 day is implausible
TS_MAX = 253402300799.0      # 9999-12-31T23:59:59Z: a later (or earlier than 0) time is no time
BUCKETS = {"hour": 3600, "day": 86400, "week": 604800}
_ORDER = ("hour", "day", "week")
TOTAL_KEYS = ("sessions", "calls", "allowed", "blocked", "asked", "granted", "denied", "stamped", "unknown",
              "failed", "foreign_destinations")

# event -> index of its counter: 0 allowed, 1 blocked, 2 blocked (older name), 3 unknown, 4 failed,
# 5 asked, 6 granted, 7 stamped, 8 denied
_ACT = {"call_allowed": 0, "call_blocked": 1, "call_denied": 2, "call_unknown": 3, "call_failed": 4,
        "approval_requested": 5, "approval_granted": 6, "approval_stamped": 7, "approval_denied": 8}
# index of the counter -> series column (allowed, blocked, asked, unknown, failed) or -1
_SERIES = (0, 1, 1, 3, 4, 2, -1, -1, -1)
_SERIES_KEYS = ("allowed", "blocked", "asked", "unknown", "failed")
_PSEUDO = "n1"


_DUR_CAP = 10_000           # max duration samples stored per tool (caps memory; reservoir not needed at this scale)


def _percentile(vals: list, p: int) -> int | None:
    """Nearest-rank percentile (p in 0..100). Returns None for an empty list."""
    if not vals:
        return None
    s = sorted(vals)
    idx = max(0, math.ceil(p / 100 * len(s)) - 1)
    return s[idx]


def _is_num(v) -> bool:
    return v.__class__ in (int, float) and v == v and abs(v) != float("inf")


def _param_time(name: str, v):
    if v is None:
        return None
    if not _is_num(v):
        raise ValueError(f"{name} must be a number (seconds since the epoch)")
    if v < 0 or v > TS_MAX:
        raise ValueError(f"{name} is out of range")
    return v


def validate(from_, to, bucket, profile) -> tuple:
    """The parameters of ``build_stats`` checked without any records: ``(from, to)`` or ``ValueError``."""
    lo, hi = _param_time("from", from_), _param_time("to", to)
    if bucket is not None and bucket not in BUCKETS:
        raise ValueError("bucket must be hour, day or week")
    if profile is not None and not isinstance(profile, str):
        raise ValueError("profile must be text")
    if lo is not None and hi is not None:
        if lo > hi:
            raise ValueError("from must not be after to")
        if hi - lo > MAX_DAYS * 86400:
            raise ValueError(f"the range must not be longer than {MAX_DAYS} days")
    return lo, hi


_MISSING, _INVALID, _IMPLAUSIBLE = "missing", "invalid", "implausible"


def _classify(records: list, now: float):
    """``(sid per record or None, time per record, session profile (visible))`` in one pass: the same sorting
    of the rows as ``evidence._kinds``. The time is a float, or one of the strings ``missing`` (no ``ts``),
    ``invalid`` (not a number, a truth value, NaN, infinite, negative, after the year 9999) and ``implausible``
    (a number, but before 2000-01-01 or later than ``now`` + 1 day); those rows count as "untimed"."""
    sids: list = []
    tss: list = []
    prof_raw: dict = {}
    started: set = set()
    ok: dict = {}
    seen_v2 = False
    valid = ev._valid_sid
    sa, ta = sids.append, tss.append
    top = now + FUTURE_SLACK
    for rec in records:
        if not isinstance(rec, dict):
            sa(None)
            ta(None)
            continue
        if "v" not in rec:
            if seen_v2:
                sa(None)
                ta(None)
                continue
            sid = _PSEUDO
        else:
            seen_v2 = True
            sid = rec.get("session_id")
            try:
                good = ok[sid]
            except KeyError:
                good = ok[sid] = valid(sid)
            except TypeError:                      # a list or an object as an id
                good = False
            if not good:
                sa(None)
                ta(None)
                continue
        sa(sid)
        t = rec.get("ts")
        if t.__class__ in (int, float) and 0 <= t <= TS_MAX:            # NaN fails both comparisons
            ta(t if MIN_TS <= t <= top else _IMPLAUSIBLE)
        else:
            ta(_MISSING if t is None else _INVALID)
        if rec.get("event") == "session_start":
            if sid not in started:                 # the head of a session: its first session_start, else its first row
                started.add(sid)
                prof_raw[sid] = rec.get("profile")
        elif sid not in prof_raw:
            prof_raw[sid] = rec.get("profile")
    cache: dict = {}
    prof: dict = {}
    for sid, p in prof_raw.items():
        try:
            v = cache[p]
        except KeyError:
            v = cache[p] = logmodel.visible(p, logmodel.MAX_NAME)
        except TypeError:
            v = logmodel.visible(p, logmodel.MAX_NAME)
        prof[sid] = v
    return sids, tss, prof


class _Heavy:
    """The Space-Saving table (Metwally et al.): at most ``k`` keys; a new key at a full table takes the place of
    the key with the smallest first counter and starts from that count (``error`` = that count, the most the
    counter can be too high by). Every key whose true first counter is above ``N / k`` is in the table; a counter
    is never too low by more than 0 and never too high by more than ``error``. An entry is
    ``[first counter, other counters ..., error]``. Below ``k`` keys everything is exact (``error`` 0)."""

    def __init__(self, k: int, width: int):
        self.k, self.width = k, width
        self.tab: dict[str, list[int]] = {}
        self.heap: list = []
        self.dropped = 0                              # events that evicted a key or could not enter a full table

    def hit(self, key: str):
        e = self.tab.get(key)
        if e is not None:
            e[0] += 1
            return e
        if len(self.tab) < self.k:
            e = self.tab[key] = [1] + [0] * self.width
            heapq.heappush(self.heap, (1, key))
            return e
        heap, tab = self.heap, self.tab
        while True:                                   # lazy heap: stale counters are refreshed on the way
            c, victim = heapq.heappop(heap)
            cur = tab.get(victim)
            if cur is None:
                continue
            if cur[0] != c:
                heapq.heappush(heap, (cur[0], victim))
                continue
            break
        del tab[victim]
        e = tab[key] = [c + 1] + [0] * (self.width - 1) + [c]
        heapq.heappush(heap, (c + 1, key))
        self.dropped += 1
        return e

    def touch(self, key: str):
        """An event that does not move the first counter (an approval request): only known keys, or a free slot."""
        e = self.tab.get(key)
        if e is None:
            if len(self.tab) >= self.k:
                self.dropped += 1
                return None
            e = self.tab[key] = [0] * (self.width + 1)
            heapq.heappush(self.heap, (0, key))
        return e


def _choose_bucket(requested: str | None, lo, hi, trunc: dict) -> tuple[str, int, int, int]:
    """``(bucket name, size, first bucket index, number of buckets)`` for the range ``lo..hi`` (None: no range)."""
    if lo is None:
        return requested or "day", BUCKETS[requested or "day"], 0, 0

    def count(size: int) -> int:
        return int(hi // size) - int(lo // size) + 1

    if requested is None:                            # not asked for: the finest one that fits (not "coarsened")
        name = next((n for n in _ORDER if count(BUCKETS[n]) <= MAX_BUCKETS), _ORDER[-1])
    else:
        name = requested
        i = _ORDER.index(name)
        while count(BUCKETS[name]) > MAX_BUCKETS and i < len(_ORDER) - 1:
            i += 1
            name = _ORDER[i]
            trunc["bucket_coarsened"] = 1
    size = BUCKETS[name]
    first, n = int(lo // size), count(size)
    if n > MAX_BUCKETS:                              # even weeks do not fit (an "all" range over decades): the newest
        trunc["buckets_dropped"] = n - MAX_BUCKETS
        first, n = first + (n - MAX_BUCKETS), MAX_BUCKETS
    return name, size, first, n


def build_stats(records, *, from_=None, to=None, bucket: str | None = None, profile: str | None = None,
                allow=None, now: float | None = None) -> dict:
    """The statistics (``stats_version`` 1) of ``records`` as plain JSON data.

    ``from_`` and ``to`` are seconds since the epoch (closed range); a missing one is taken from the data
    (the first or last valid time of the rows that are counted), but a derived end is never more than
    ``MAX_DAYS`` days from the given one (``truncated.range_clamped``). ``bucket`` is ``hour``, ``day`` or
    ``week``; missing: the finest that gives at most ``MAX_BUCKETS`` sections; asked for but too fine: the
    next coarser ones (``truncated.bucket_coarsened``). ``profile`` keeps only the sessions of that profile
    (as ``profiles`` lists it). ``allow`` is the egress allowlist (a list of hosts, or anything with
    ``egress_allow``), or None. Raises ``ValueError`` for a parameter that is not valid (including
    ``from_ > to`` and a range over ``MAX_DAYS`` days). ``now`` is the clock (default ``time.time()``): a row time
    before 2000-01-01 or later than ``now`` + 1 day is "implausible" and counts as untimed (``untimed_reasons``)."""
    lo, hi = validate(from_, to, bucket, profile)
    if not isinstance(records, list):
        records = list(records)
    allow_l = logmodel._allow_list(allow)
    trunc: dict[str, int] = {}

    if now is None:
        now = time.time()
    sids, tss, prof = _classify(records, float(now))
    filt = profile if profile else None
    if filt is not None:
        wanted = {sid for sid, p in prof.items() if p == filt}
    else:
        wanted = None

    # ----- the range
    derived = lo is None or hi is None
    if derived:
        if wanted is None:
            seen = [t for t in tss if t.__class__ is not str and t is not None]
        else:
            seen = [t for s, t in zip(sids, tss) if t.__class__ is not str and t is not None and s in wanted]
        first, last = (min(seen), max(seen)) if seen else (None, None)
        seen = None
        span = MAX_DAYS * 86400
        if lo is None and hi is None:
            lo, hi = first, last
        elif lo is None:                             # only the end is given
            lo = hi if first is None else min(first, hi)
            if hi - lo > span:
                lo, trunc["range_clamped"] = hi - span, 1
        else:                                        # only the start is given
            hi = lo if last is None else max(last, lo)
            if hi - lo > span:
                hi, trunc["range_clamped"] = lo + span, 1
    length = (hi - lo) if lo is not None else 0
    plo = (lo - length) if (lo is not None and length > 0) else None
    bname, size, first_b, n_b = _choose_bucket(bucket, lo, hi, trunc)

    # ----- one pass over the rows that count
    cnt = [[0] * 9 for _ in range(3)]               # per window: current, previous, untimed
    sess = (set(), set(), set())
    reasons = {_MISSING: 0, _INVALID: 0, _IMPLAUSIBLE: 0}
    tool_t = _Heavy(SS_K, 3)                         # calls, blocked, asked (+ error)
    tool_dur: dict[str, list] = {}                   # raw tool name -> duration_ms samples (current window only)
    host_t = _Heavy(SS_K, 1)                         # hosts that count as allowed (all hosts without a policy)
    foreign0: dict[str, int] = {}                    # foreign hosts: exact up to MAX_KEYS, with priority
    foreign_other = (set(), set())                   # previous, untimed
    hmemo: dict[str, bool] = {}
    ctrl: dict[str, int] = {}
    client_c: dict[str, list[int]] = {}   # client_id -> [calls, allowed, blocked, quota_exceeded]
    ser = [dict() for _ in range(5)]
    act_get = _ACT.get
    s_of = logmodel._s
    untracked = {"controls": 0, "foreign": 0}
    cur_lo = lo if lo is not None else float("inf")
    cur_hi = hi if hi is not None else float("-inf")
    prev_lo = plo if plo is not None else float("inf")
    for rec, sid, t in zip(records, sids, tss):
        if sid is None:
            continue
        if wanted is not None and sid not in wanted:
            continue
        if t.__class__ is str:
            w = 2
            reasons[t] += 1
        elif cur_lo <= t <= cur_hi:
            w = 0
        elif prev_lo <= t < cur_lo:
            w = 1
        else:
            continue
        sess[w].add(sid)
        try:
            a = act_get(rec.get("event"))
        except TypeError:                            # an event name that cannot be a key
            a = None
        if a is not None:
            cnt[w][a] += 1
            if w == 0:
                sc = _SERIES[a]
                if sc >= 0:
                    d = ser[sc]
                    k = t // size
                    d[k] = d.get(k, 0) + 1
                if a <= 5:
                    tool = rec.get("tool")
                    if tool.__class__ is not str:
                        tool = s_of(tool)
                    if a < 5:
                        e = tool_t.hit(tool)
                        if a == 1 or a == 2:
                            e[1] += 1
                        # collect duration_ms for allowed/failed calls (a==0 or a==4) in the current window
                        if w == 0 and (a == 0 or a == 4):
                            d_raw = rec.get("duration_ms")
                            if d_raw.__class__ is int and not isinstance(d_raw, bool) and d_raw >= 0:
                                dlist = tool_dur.get(tool)
                                if dlist is None:
                                    tool_dur[tool] = [d_raw]
                                elif len(dlist) < _DUR_CAP:
                                    dlist.append(d_raw)
                    else:
                        e = tool_t.touch(tool)
                        if e is not None:
                            e[2] += 1
                if a == 1 or a == 2:
                    c = rec.get("control")
                    if c.__class__ is not str:
                        c = s_of(c)
                    if c in ctrl or len(ctrl) < MAX_KEYS:
                        ctrl[c] = ctrl.get(c, 0) + 1
                    else:
                        untracked["controls"] += 1
                # O2: per-client call counters (current window only)
                cid = rec.get("client_id")
                if cid.__class__ is str and cid:
                    cv = cid if len(cid) <= 200 else cid[:200]
                    e_c = client_c.get(cv)
                    if e_c is None:
                        client_c[cv] = e_c = [0, 0, 0, 0]
                    e_c[0] += 1               # calls
                    if a == 0:
                        e_c[1] += 1           # allowed
                    elif a == 1 or a == 2:
                        e_c[2] += 1           # blocked
        # O2: track quota_exceeded events per client (not in _ACT, handled separately)
        if w == 0 and rec.get("event") == "quota_exceeded":
            cid = rec.get("client_id")
            if cid.__class__ is str and cid:
                cv = cid if len(cid) <= 200 else cid[:200]
                e_c = client_c.get(cv)
                if e_c is None:
                    client_c[cv] = e_c = [0, 0, 0, 0]
                e_c[3] += 1               # quota_exceeded
        dest = rec.get("destinations")
        if dest is not None:
            if dest.__class__ is str:
                dest = [dest]
            if isinstance(dest, list):
                for h in {h if h.__class__ is str else s_of(h) for h in dest}:
                    if allow_l is None:
                        if w == 0:
                            host_t.hit(h)
                        continue
                    f = hmemo.get(h)
                    if f is None:
                        f = logmodel.host_allowed(h, allow_l) is False
                        if len(hmemo) < 200_000:
                            hmemo[h] = f
                    if not f:
                        if w == 0:
                            host_t.hit(h)
                    elif w == 0:                     # a foreign host: tracked with priority, exactly up to MAX_KEYS
                        if h in foreign0 or len(foreign0) < MAX_KEYS:
                            foreign0[h] = foreign0.get(h, 0) + 1
                        else:
                            untracked["foreign"] += 1
                    else:
                        fo = foreign_other[w - 1]
                        if h in fo or len(fo) < MAX_KEYS:
                            fo.add(h)
                        else:
                            untracked["foreign"] += 1
    untracked["tools"] = tool_t.dropped
    untracked["hosts"] = host_t.dropped

    def foreign(hosts) -> int:                       # the foreign hosts were sorted out while counting
        return len(hosts)

    def totals(w: int, hosts) -> dict:
        c = cnt[w]
        return {"sessions": len(sess[w]), "calls": sum(c[0:5]), "allowed": c[0], "blocked": c[1] + c[2],
                "asked": c[5], "granted": c[6], "denied": c[8], "stamped": c[7], "unknown": c[3], "failed": c[4],
                "foreign_destinations": foreign(hosts)}

    # ----- series: every bucket of the range, also the empty ones
    series = []
    for j in range(n_b):
        b = first_b + j
        key = float(b)
        row = {"t": b * size}
        for name, d in zip(_SERIES_KEYS, ser):
            row[name] = d.get(key, 0)
        series.append(row)

    # ----- the tables
    vis = logmodel.visible
    merged: dict[str, list[int]] = {}
    dur_merged: dict[str, list] = {}                 # visible tool name -> duration_ms samples
    for tool, e in tool_t.tab.items():
        v = vis(tool)
        m = merged.get(v)
        if m is None:
            merged[v] = list(e)
        else:
            for i in range(4):
                m[i] += e[i]
        dlist = tool_dur.get(tool)
        if dlist:
            dm = dur_merged.get(v)
            if dm is None:
                dur_merged[v] = list(dlist)
            else:
                dm.extend(dlist)
    top_tools = heapq.nsmallest(MAX_TOP, merged.items(), key=lambda kv: (-kv[1][0], -kv[1][2], kv[0]))
    if len(merged) > MAX_TOP:
        trunc["tools"] = len(merged) - MAX_TOP
    tool_rows = []
    for t, e in top_tools:
        r = {"tool": t, "calls": e[0], "blocked": e[1], "asked": e[2]}
        if e[3]:
            r["error"] = e[3]                        # calls may be too high by this much (absent: exact)
        dvals = dur_merged.get(t, [])
        if dvals:
            r["duration_p50_ms"] = _percentile(dvals, 50)
            r["duration_p95_ms"] = _percentile(dvals, 95)
        tool_rows.append(r)

    cmerged: dict[str, int] = {}
    for c, n in ctrl.items():
        v = vis(c)
        cmerged[v] = cmerged.get(v, 0) + n
    c_sorted = sorted(cmerged.items(), key=lambda kv: (-kv[1], kv[0]))
    if len(c_sorted) > MAX_ROWS:
        trunc["by_control"] = len(c_sorted) - MAX_ROWS
    control_rows = [{"control": c, "count": n} for c, n in c_sorted[:MAX_ROWS]]

    hmerged: dict[str, list] = {}

    def add_host(h: str, n: int, err: int, allowed) -> None:
        v = vis(h)
        m = hmerged.get(v)
        if m is None:
            hmerged[v] = [n, allowed, err]
        else:                                        # the same visible text: counted together; "allowed" only if all agree
            m[0] += n
            m[2] += err
            m[1] = m[1] if m[1] == allowed else (False if (m[1] is False or allowed is False) else None)

    for h, e in host_t.tab.items():
        add_host(h, e[0], e[1], None if allow_l is None else logmodel.host_allowed(h, allow_l))
    for h, n in foreign0.items():
        add_host(h, n, 0, False)
    top_hosts = heapq.nsmallest(MAX_TOP, hmerged.items(), key=lambda kv: (-kv[1][0], kv[0]))
    if len(hmerged) > MAX_TOP:
        trunc["hosts"] = len(hmerged) - MAX_TOP
    host_rows = []
    for h, v in top_hosts:
        r = {"host": h, "count": v[0], "allowed": v[1]}
        if v[2]:
            r["error"] = v[2]
        host_rows.append(r)

    profiles = sorted({p for p in prof.values() if p})
    if len(profiles) > MAX_ROWS:
        trunc["profiles"] = len(profiles) - MAX_ROWS
        profiles = profiles[:MAX_ROWS]
    for key, n in untracked.items():
        if n:
            trunc[f"{key}_untracked"] = n

    # O2: by_client table (current window only, sorted by calls desc)
    vis_client = logmodel.visible
    client_rows_sorted = sorted(client_c.items(), key=lambda kv: (-kv[1][0], kv[0]))
    if len(client_rows_sorted) > MAX_ROWS:
        trunc["by_client"] = len(client_rows_sorted) - MAX_ROWS
        client_rows_sorted = client_rows_sorted[:MAX_ROWS]
    client_rows = [
        {"client": vis_client(c, logmodel.MAX_NAME), "calls": e[0], "allowed": e[1],
         "blocked": e[2], "quota_exceeded": e[3]}
        for c, e in client_rows_sorted
    ]

    current = totals(0, foreign0)
    previous = totals(1, foreign_other[0]) if sess[1] else None      # null when there is no data in that period
    return {
        "stats_version": STATS_VERSION,
        "range": {"from": lo, "to": hi, "bucket": bname, "buckets": n_b},
        "totals": current,
        "totals_untimed": totals(2, foreign_other[1]),
        "untimed_reasons": dict(reasons),
        "previous": previous,
        "series": series,
        "by_control": control_rows,
        "tools": tool_rows,
        "hosts": host_rows,
        "profiles": profiles,
        "by_client": client_rows,
        "truncated": trunc,
    }
