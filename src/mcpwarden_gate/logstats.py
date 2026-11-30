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

from . import evidence as ev
from . import logmodel

STATS_VERSION = 1
MAX_BUCKETS = 500            # sections of the series; a finer bucket is made coarser
MAX_DAYS = 366               # longest range that a caller may ask for
MAX_TOP = 20                 # tools and hosts that are listed
MAX_ROWS = 500               # rows of by_control and profiles
MAX_KEYS = 100_000           # distinct tools, hosts, controls that are tracked (the rest is counted, not listed)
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


def _classify(records: list):
    """``(sid per record or None, valid time per record or None, session profile (visible), profiles)``
    in one pass: the same sorting of the rows as ``evidence._kinds``."""
    sids: list = []
    tss: list = []
    prof_raw: dict = {}
    started: set = set()
    ok: dict = {}
    seen_v2 = False
    valid = ev._valid_sid
    sa, ta = sids.append, tss.append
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
        ta(t if (t.__class__ in (int, float) and 0 <= t <= TS_MAX) else None)    # NaN fails both comparisons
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
                allow=None) -> dict:
    """The statistics (``stats_version`` 1) of ``records`` as plain JSON data.

    ``from_`` and ``to`` are seconds since the epoch (closed range); a missing one is taken from the data
    (the first or last valid time of the rows that are counted), but a derived end is never more than
    ``MAX_DAYS`` days from the given one (``truncated.range_clamped``). ``bucket`` is ``hour``, ``day`` or
    ``week``; missing: the finest that gives at most ``MAX_BUCKETS`` sections; asked for but too fine: the
    next coarser ones (``truncated.bucket_coarsened``). ``profile`` keeps only the sessions of that profile
    (as ``profiles`` lists it). ``allow`` is the egress allowlist (a list of hosts, or anything with
    ``egress_allow``), or None. Raises ``ValueError`` for a parameter that is not valid (including
    ``from_ > to`` and a range over ``MAX_DAYS`` days)."""
    lo, hi = validate(from_, to, bucket, profile)
    if not isinstance(records, list):
        records = list(records)
    allow_l = logmodel._allow_list(allow)
    trunc: dict[str, int] = {}

    sids, tss, prof = _classify(records)
    filt = profile if profile else None
    if filt is not None:
        wanted = {sid for sid, p in prof.items() if p == filt}
    else:
        wanted = None

    # ----- the range
    derived = lo is None or hi is None
    if derived:
        if wanted is None:
            seen = [t for t in tss if t is not None]
        else:
            seen = [t for s, t in zip(sids, tss) if t is not None and s in wanted]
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
    hosts0: dict[str, int] = {}
    hosts_other = (set(), set())                     # previous, untimed
    tools: dict[str, list[int]] = {}
    ctrl: dict[str, int] = {}
    ser = [dict() for _ in range(5)]
    act_get = _ACT.get
    s_of = logmodel._s
    untracked = {"tools": 0, "hosts": 0, "controls": 0}
    cur_lo = lo if lo is not None else float("inf")
    cur_hi = hi if hi is not None else float("-inf")
    prev_lo = plo if plo is not None else float("inf")
    for rec, sid, t in zip(records, sids, tss):
        if sid is None:
            continue
        if wanted is not None and sid not in wanted:
            continue
        if t is None:
            w = 2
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
                    e = tools.get(tool)
                    if e is None:
                        if len(tools) < MAX_KEYS:
                            e = tools[tool] = [0, 0, 0]
                        else:
                            untracked["tools"] += 1
                    if e is not None:
                        if a < 5:
                            e[0] += 1
                            if a == 1 or a == 2:
                                e[1] += 1
                        else:
                            e[2] += 1
                if a == 1 or a == 2:
                    c = rec.get("control")
                    if c.__class__ is not str:
                        c = s_of(c)
                    if c in ctrl or len(ctrl) < MAX_KEYS:
                        ctrl[c] = ctrl.get(c, 0) + 1
                    else:
                        untracked["controls"] += 1
        dest = rec.get("destinations")
        if dest is not None:
            if dest.__class__ is str:
                dest = [dest]
            if isinstance(dest, list):
                hs = {h if h.__class__ is str else s_of(h) for h in dest}
                if w == 0:
                    for h in hs:
                        if h in hosts0 or len(hosts0) < MAX_KEYS:
                            hosts0[h] = hosts0.get(h, 0) + 1
                        else:
                            untracked["hosts"] += 1
                else:
                    hosts_other[w - 1].update(hs)

    def foreign(hosts) -> int:
        if allow_l is None:
            return 0
        return sum(1 for h in hosts if logmodel.host_allowed(h, allow_l) is False)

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
    for tool, e in tools.items():
        v = vis(tool)
        m = merged.get(v)
        if m is None:
            merged[v] = list(e)
        else:
            for i in range(3):
                m[i] += e[i]
    top_tools = heapq.nsmallest(MAX_TOP, merged.items(), key=lambda kv: (-kv[1][0], -kv[1][2], kv[0]))
    if len(merged) > MAX_TOP:
        trunc["tools"] = len(merged) - MAX_TOP
    tool_rows = [{"tool": t, "calls": e[0], "blocked": e[1], "asked": e[2]} for t, e in top_tools]

    cmerged: dict[str, int] = {}
    for c, n in ctrl.items():
        v = vis(c)
        cmerged[v] = cmerged.get(v, 0) + n
    c_sorted = sorted(cmerged.items(), key=lambda kv: (-kv[1], kv[0]))
    if len(c_sorted) > MAX_ROWS:
        trunc["by_control"] = len(c_sorted) - MAX_ROWS
    control_rows = [{"control": c, "count": n} for c, n in c_sorted[:MAX_ROWS]]

    hmerged: dict[str, list] = {}
    for h, n in hosts0.items():
        v = vis(h)
        m = hmerged.get(v)
        allowed = None if allow_l is None else logmodel.host_allowed(h, allow_l)
        if m is None:
            hmerged[v] = [n, allowed]
        else:                                        # the same visible text: counted together; "allowed" only if all agree
            m[0] += n
            m[1] = m[1] if m[1] == allowed else (False if (m[1] is False or allowed is False) else None)
    top_hosts = heapq.nsmallest(MAX_TOP, hmerged.items(), key=lambda kv: (-kv[1][0], kv[0]))
    if len(hmerged) > MAX_TOP:
        trunc["hosts"] = len(hmerged) - MAX_TOP
    host_rows = [{"host": h, "count": v[0], "allowed": v[1]} for h, v in top_hosts]

    profiles = sorted({p for p in prof.values() if p})
    if len(profiles) > MAX_ROWS:
        trunc["profiles"] = len(profiles) - MAX_ROWS
        profiles = profiles[:MAX_ROWS]
    for key, n in untracked.items():
        if n:
            trunc[f"{key}_untracked"] = n

    current = totals(0, hosts0)
    previous = totals(1, hosts_other[0]) if sess[1] else None      # null when there is no data in that period
    return {
        "stats_version": STATS_VERSION,
        "range": {"from": lo, "to": hi, "bucket": bname, "buckets": n_b},
        "totals": current,
        "totals_untimed": totals(2, hosts_other[1]),
        "previous": previous,
        "series": series,
        "by_control": control_rows,
        "tools": tool_rows,
        "hosts": host_rows,
        "profiles": profiles,
        "truncated": trunc,
    }
