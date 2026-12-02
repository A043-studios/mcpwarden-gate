"""``mcpwarden-gate diff OLD NEW``: what changed between two policy files, and in which direction.

Read only: no network, no process, nothing is written except the report the caller asks for. Both
files go through the strict ``Policy`` loader, so what is compared is what the gateway would run
with; order of keys, order of list entries and comments are not changes (sets are compared as sets).

Every change has a ``kind``, a ``severity`` and a path:

* ``widening``  more rights or less protection (a new server, a lower ``effect``, a control off, a
  new allowed host, ...);
* ``narrowing`` the opposite;
* ``changed``   needs a look, direction unclear (log and lock file paths, environment, a pure rename).

Foreign text (server, tool and host names, start commands) never reaches the output raw: start
commands go through ``scan.protect_argv`` (secrets masked), every string through ``logmodel.visible``
(control and bidi characters made visible). ``env`` values are never shown, only names.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from collections import deque
from dataclasses import dataclass, field, fields
from pathlib import Path

from . import __version__
from .config import Controls, Policy, ToolPolicy, _read_policy
from .logmodel import visible
from .scan import _uri, prog_name, protect_argv, protect_free

DIFF_VERSION = 1
SEVERITIES = ("widening", "changed", "narrowing")
FAIL_LEVELS = ("widening", "changed", "never")
MAX_SHOWN = 160                      # characters of one value in the text report

EFFECT_RANK = {"none": 0, "communication": 1, "state": 2, "destructive": 3}
# What a tool without a policy entry is taken to be (a third-party server: its annotations are ignored).
# For an internal server the real default depends on the server's annotations, which a file comparison
# cannot know: the third-party default is used for both sides (docs/diff-explain-limits.md).
DEFAULT_EFFECT = "communication"
DEFAULT_LABELS = frozenset({"U"})
APPROVAL_RISK = {"deny": 0, "elicit": 1, "inbox": 1, "stamp": 2}      # a higher number asks less of a person
LIMITS = ("max_calls", "max_calls_per_tool", "max_rejected", "approval_timeout")
RULES = {"widening": ("D001", "error", "Policy change that widens rights or lowers protection"),
         "changed": ("D002", "warning", "Policy change that needs review (direction unclear)"),
         "narrowing": ("D003", "note", "Policy change that narrows rights or raises protection")}


class DiffError(Exception):
    """A usage or input problem: the message is safe to print."""


def _v(text, limit: int = 200) -> str:
    """Foreign text for any output: secrets masked, invisible characters made visible."""
    return visible(protect_free(str(text)), limit)


@dataclass
class Change:
    kind: str
    severity: str
    path: str                    # visible dotted path, e.g. servers.fs.tools.write_file.effect
    old: object = None           # JSON value
    new: object = None
    note: str = ""
    section: tuple = ()          # raw section path and key, only to find the line in the new file
    key: str | None = None
    raw: object = None           # the element of a set change as it is (not escaped), only for the manage log


@dataclass
class Side:
    path: str
    policy: Policy
    sha256: str
    text: str
    raw_gateway: dict = field(default_factory=dict)


def side_from_bytes(path: Path, data: bytes) -> Side:
    """One policy from bytes already read (the core of ``load_side``, spec 10.1 point 9). Raises ``DiffError``
    (message without foreign text) if it cannot be used."""
    try:
        policy = Policy.from_bytes(Path(path), data)
        text = data.decode("utf-8")
        raw = tomllib.loads(text)
    except Exception as exc:         # a policy that does not load must not become a traceback
        detail = f": {_v(exc, 300)}" if isinstance(exc, (OSError, ValueError)) else ""
        raise DiffError(f"cannot load the policy {_v(path)}: {type(exc).__name__}{detail}") from None
    gw = raw.get("gateway", {})
    return Side(path=str(path), policy=policy, sha256=hashlib.sha256(data).hexdigest(), text=text,
                raw_gateway=gw if isinstance(gw, dict) else {})


def load_side(path: str) -> Side:
    """Read one policy strictly. Raises ``DiffError`` (message without foreign text) if it cannot be used."""
    p = Path(path)
    try:
        resolved = p.resolve()
        data = _read_policy(resolved)
    except Exception as exc:         # a policy that does not load must not become a traceback
        detail = f": {_v(exc, 300)}" if isinstance(exc, (OSError, ValueError)) else ""
        raise DiffError(f"cannot load the policy {_v(path)}: {type(exc).__name__}{detail}") from None
    side = side_from_bytes(resolved, data)
    side.path = str(path)
    return side


# ----------------------------------------------------------------------------- the comparison
class _Collector:
    def __init__(self, manage: bool = False):
        self.changes: list[Change] = []
        self.manage = manage

    def v(self, x, limit: int = 200) -> str:
        """A name, domain or pattern for output. In manage mode: not shortened and not masked (spec 4.2, 10.1 point 9)."""
        return visible(str(x), 1_000_000) if self.manage else _v(x, limit)

    def add(self, kind, severity, parts, old=None, new=None, note="", section=None, key=None, raw=None):
        """``parts``: the raw path segments; the shown path joins their visible form (manage mode: the raw
        parts, joined by dots)."""
        path = ".".join(str(x) for x in parts) if self.manage else ".".join(_v(x, 80) for x in parts)
        sec = tuple(section) if section is not None else tuple(parts[:-1])
        self.changes.append(Change(kind, severity, path, old, new, note, sec, key if key is not None else str(parts[-1]),
                                   raw))


def _mask_cmd(argv: list[str]) -> list[str]:
    if not argv:
        return []
    masked, _ = protect_argv(list(argv), prog_name(argv[0]), "***", 1)
    return [visible(a) for a in masked]


def _command_note(old: list[str], new: list[str]) -> str:
    changed, added, removed = [], [], []
    for i in range(max(len(old), len(new))):
        name = "command" if i == 0 else f"args[{i - 1}]"
        if i >= len(old):
            added.append(name)
        elif i >= len(new):
            removed.append(name)
        elif old[i] != new[i]:
            same = _mask_cmd(old)[i:i + 1] == _mask_cmd(new)[i:i + 1]
            changed.append(name + (" (masked: a secret may differ)" if same else ""))
    return "; ".join(p for p in (("changed: " + ", ".join(changed)) if changed else "",
                                 ("added: " + ", ".join(added)) if added else "",
                                 ("removed: " + ", ".join(removed)) if removed else "") if p)


_PATH_DEFAULTS = {"lockfile": "mcp.lock.json", "root": ".", "state_dir": "(default: $XDG_STATE_HOME/mcpwarden-gate/<policy hash>)"}


def _norm_path(name: str, raw) -> str | None:
    """A path setting as the text to compare: ``None`` for an unset (or empty) ``audit_log``; the default for a
    missing ``lockfile``/``root`` (missing and explicitly the default are the same); otherwise ``normpath``
    of what is written (a trailing slash of an ``audit_log`` is kept: it says the log is a directory)."""
    if not isinstance(raw, str) or not raw:
        return _PATH_DEFAULTS.get(name)
    norm = os.path.normpath(raw)
    if name == "audit_log" and raw.endswith(("/", "\\")):
        norm += "/"
    return _v(norm, 300)


def _null_device(path: str) -> bool:
    return path.lower().rstrip("/") in ("/dev/null", "nul", "nul:", "\\\\.\\nul")


def _set_changes(c: _Collector, kind: str, parts: tuple, old: set, new: set, *, adding: str, note: str = "",
                 section=None, key=None):
    """One change per element that came or went; ``adding`` is the severity of an element that came."""
    gone = "narrowing" if adding == "widening" else "widening"
    for x in sorted(new - old):
        c.add(kind + "_added", adding, parts, None, c.v(x), note, section, key, x)
    for x in sorted(old - new):
        c.add(kind + "_removed", gone, parts, c.v(x), None, note, section, key, x)


def _eff_labels(t: ToolPolicy | None) -> set[str]:
    return set(t.labels) if t is not None and t.labels is not None else set(DEFAULT_LABELS)


def _eff_effect(t: ToolPolicy | None) -> str:
    return t.effect if t is not None and t.effect else DEFAULT_EFFECT


def _entry_summary(t: ToolPolicy) -> dict:
    return {"effect": t.effect, "labels": sorted(t.labels) if t.labels is not None else None,
            "recipient_args": [_v(x, 80) for x in sorted(t.recipient_args)],
            "path_args": [_v(x, 80) for x in sorted(t.path_args)], "owner_reply_ok": t.owner_reply_ok}


UNSET_NOTE = "unset: the default now comes from the server's annotations (not known to a file comparison)"


def _effect_changes(c: _Collector, base: tuple, o: ToolPolicy | None, n: ToolPolicy | None, internal: bool) -> None:
    set_o = o is not None and o.effect is not None
    set_n = n is not None and n.effect is not None
    if internal and set_o != set_n:
        # the real default of an internal server comes from its annotations: unknown here
        if set_o:
            c.add("tool_effect_unset", "widening", base + ("effect",), o.effect, None, UNSET_NOTE)
        else:
            lowered = EFFECT_RANK[n.effect] < EFFECT_RANK[DEFAULT_EFFECT]
            c.add("tool_effect_lowered" if lowered else "tool_effect_set", "widening" if lowered else "changed",
                  base + ("effect",), None, n.effect,
                  "set where the default came from the server's annotations; "
                  + ("weaker than the third-party default" if lowered else "not weaker than the third-party default"))
        return
    unset = " (unset = default)" if not (set_o and set_n) else ""
    eo, en = _eff_effect(o), _eff_effect(n)
    if eo != en:
        lowered = EFFECT_RANK[en] < EFFECT_RANK[eo]
        c.add("tool_effect_lowered" if lowered else "tool_effect_raised", "widening" if lowered else "narrowing",
              base + ("effect",), eo, en, ("effect weakened" if lowered else "effect strengthened") + unset)


def _label_changes(c: _Collector, base: tuple, o: ToolPolicy | None, n: ToolPolicy | None, internal: bool) -> None:
    set_o = o is not None and o.labels is not None
    set_n = n is not None and n.labels is not None
    if internal and set_o != set_n:
        if set_o:
            c.add("tool_labels_unset", "widening", base + ("labels",), sorted(o.labels), None, UNSET_NOTE)
        else:
            weaker = not DEFAULT_LABELS <= set(n.labels)
            c.add("tool_labels_reduced" if weaker else "tool_labels_set", "widening" if weaker else "changed",
                  base + ("labels",), None, sorted(n.labels),
                  "set where the default came from the server's annotations; "
                  + ("fewer labels than the third-party default" if weaker else "not fewer labels than the third-party default"))
        return
    lo, ln = _eff_labels(o), _eff_labels(n)
    if lo != ln:
        removed = bool(lo - ln)
        c.add("tool_labels_reduced" if removed else "tool_labels_extended", "widening" if removed else "narrowing",
              base + ("labels",), sorted(lo), sorted(ln),
              "the tool's output brings fewer labels into the session" if removed
              else "the tool's output brings more labels into the session")


def _tool_changes(c: _Collector, sname: str, tname: str, o: ToolPolicy | None, n: ToolPolicy | None,
                  owner_changed: bool, internal: bool = False) -> None:
    base = ("servers", sname, "tools", tname)
    if internal and o is not None and n is None:
        c.add("tool_policy_removed", "widening", base, _entry_summary(o), None,
              "the entry is gone: the defaults now come from the server's annotations (not known to a file comparison)",
              section=base[:-1], key=tname)
        return
    before = len(c.changes)
    _effect_changes(c, base, o, n, internal)
    _label_changes(c, base, o, n, internal)
    ro = set(o.recipient_args) if o else set()
    rn = set(n.recipient_args) if n else set()
    if not ro and rn:
        # nothing was classified before: from now on, with a known schema, the other fields are not scanned
        # for hosts, and owner_reply_ok (which needs a non-empty recipient_args) can take effect
        note = "with a known input schema the other fields are no longer scanned for hosts"
        if n.owner_reply_ok:
            note += "; owner_reply_ok becomes effective (a send to the owner needs no approval)"
        for x in sorted(rn):
            c.add("tool_recipient_arg_added", "widening", base + ("recipient_args",), None, _v(x), note)
    else:
        _set_changes(c, "tool_recipient_arg", base + ("recipient_args",), ro, rn, adding="narrowing",
                     note="recipient fields are checked against the allowlist")
    po = set(o.path_args) if o else set()
    pn = set(n.path_args) if n else set()
    _set_changes(c, "tool_path_arg", base + ("path_args",), po, pn, adding="widening",
                 note="path fields are not checked as recipients")
    oo, on = bool(o and o.owner_reply_ok), bool(n and n.owner_reply_ok)
    if oo != on:
        if on:
            c.add("tool_owner_reply_enabled", "widening", base + ("owner_reply_ok",), False, True,
                  "a send to the owner needs no approval")
        else:
            c.add("tool_owner_reply_disabled", "changed" if owner_changed else "narrowing",
                  base + ("owner_reply_ok",), True, False,
                  "the owner changed in the same diff: check both together" if owner_changed else "")
    if (o is None) != (n is None) and len(c.changes) == before:
        c.add("tool_policy_added" if o is None else "tool_policy_removed", "changed", base, None, None,
              "the entry equals the default: no effect on its own", section=base[:-1], key=tname)


def _server_sig(s) -> tuple:
    """What makes two servers the same server under two names (start command, trust, env and tool entries),
    in a form that does not depend on the order of lists and sets."""
    tools = tuple(sorted((k, v.effect, tuple(sorted(v.labels)) if v.labels is not None else None,
                          tuple(sorted(v.recipient_args)), tuple(sorted(v.path_args)), v.owner_reply_ok)
                         for k, v in s.tools.items()))
    return (tuple(s.command), s.trust, tuple(sorted(s.env.items())), tuple(sorted(s.env_passthrough)), tools)


def _server_summary(s) -> dict:
    return {"command": _mask_cmd(s.command), "trust": s.trust, "tools": len(s.tools),
            "env": sorted(_v(k, 80) for k in s.env), "env_passthrough": sorted(_v(k, 80) for k in s.env_passthrough)}


def compare(old: Side, new: Side, *, manage: bool = False) -> list[Change]:
    """The changes from ``old`` to ``new``, sorted (widening first, then by path and kind).

    ``manage=True``: untruncated, unmasked dotted paths and name/domain values (spec 10.1 point 9)."""
    po, pn = old.policy, new.policy
    c = _Collector(manage)
    owner_changed = po.owner != pn.owner

    # ---- servers
    gone = sorted(set(po.servers) - set(pn.servers))
    came = sorted(set(pn.servers) - set(po.servers))
    renamed: dict[str, str] = {}                # old name -> new name (a rename: same server, other name)
    pool: dict[tuple, deque] = {}               # signature -> the new names that have it (sorted): each signature once
    for cn in came:
        pool.setdefault(_server_sig(pn.servers[cn]), deque()).append(cn)
    for g in gone:
        names = pool.get(_server_sig(po.servers[g]))
        if names:
            renamed[g] = names.popleft()
    renamed_new = set(renamed.values())
    renamed_from = {cn: g for g, cn in renamed.items()}
    for name in gone:
        note = f"renamed? same start command, trust and tool policies as new server {_v(renamed[name], 80)}" \
            if name in renamed else ""
        c.add("server_removed", "changed" if name in renamed else "narrowing", ("servers", name),
              _server_summary(po.servers[name]), None, note, section=("servers",), key=name)
    for name in came:
        was = renamed_from.get(name)
        note = f"renamed? same start command, trust and tool policies as removed server {_v(was, 80)}" if was else ""
        c.add("server_added", "changed" if name in renamed_new else "widening", ("servers", name), None,
              _server_summary(pn.servers[name]), note, section=("servers", name), key=None)
    for name in sorted(set(po.servers) & set(pn.servers)):
        so, sn = po.servers[name], pn.servers[name]
        base = ("servers", name)
        if so.trust != sn.trust:
            # neither direction is a gain a file comparison can prove: without annotations the default of an
            # internal tool is `destructive` (flow protection applies), that of a third-party tool `communication`
            up = so.trust == "third_party"
            c.add("trust_raised" if up else "trust_lowered", "widening", base + ("trust",), so.trust, sn.trust,
                  ("its annotations are believed now" if up else "its annotations are ignored now")
                  + ": the defaults of the tools without an entry change")
        if so.command != sn.command:
            c.add("command_changed", "widening", base + ("command",), _mask_cmd(so.command), _mask_cmd(sn.command),
                  _command_note(so.command, sn.command) + " (the lock file pins the start command: lock again after review)")
        _set_changes(c, "env_passthrough", base + ("env_passthrough",), set(so.env_passthrough),
                     set(sn.env_passthrough), adding="widening", note="the server sees this variable of the gateway's environment")
        for k in sorted(set(so.env) | set(sn.env)):
            if k not in so.env or k not in sn.env:
                added = k in sn.env
                c.add("env_name_added" if added else "env_name_removed", "widening" if added else "changed",
                      base + ("env", k), None if added else _v(k, 80), _v(k, 80) if added else None,
                      "the server starts with this variable (env values are never shown)" if added
                      else "env values are never shown", section=base + ("env",), key=k)
            elif so.env[k] != sn.env[k]:
                c.add("env_value_changed", "widening", base + ("env", k), None, None,
                      f"the value of {_v(k, 80)} changed (values are never shown): it can change what the server loads",
                      section=base + ("env",), key=k)
        internal = "internal" in (so.trust, sn.trust)
        for t in sorted(set(so.tools) | set(sn.tools)):
            if so.tools.get(t) != sn.tools.get(t):
                _tool_changes(c, name, t, so.tools.get(t), sn.tools.get(t), owner_changed, internal)

    # ---- profiles
    for p in sorted(set(po.profiles) | set(pn.profiles)):
        a, b = po.profiles.get(p), pn.profiles.get(p)
        base = ("profiles", p, "allow")
        if a is None and not b:
            c.add("profile_added", "changed", ("profiles", p), None, [], "a new profile without tools", section=("profiles",), key=p)
        elif b is None and not a:
            c.add("profile_removed", "changed", ("profiles", p), [], None, "a profile without tools was removed",
                  section=("profiles",), key=p)
        else:
            what = "a new profile" if a is None else ("profile removed" if b is None else "")
            _set_changes(c, "profile_tool", base, set(a or ()), set(b or ()), adding="widening", note=what,
                         section=("profiles", p), key="allow")
    for p in sorted(set(po.profile_resources) | set(pn.profile_resources)):
        _set_changes(c, "profile_resource", ("profiles", p, "allow_resources"), set(po.profile_resources.get(p, ())),
                     set(pn.profile_resources.get(p, ())), adding="widening",
                     note="resource URI patterns the profile may read", section=("profiles", p), key="allow_resources")
    for p in sorted(set(po.profile_prompts) | set(pn.profile_prompts)):
        _set_changes(c, "profile_prompt", ("profiles", p, "allow_prompts"), set(po.profile_prompts.get(p, ())),
                     set(pn.profile_prompts.get(p, ())), adding="widening",
                     note="prompt name patterns the profile may use", section=("profiles", p), key="allow_prompts")

    # ---- gateway table
    _set_changes(c, "egress_allow", ("gateway", "egress_allow"), set(po.egress_allow), set(pn.egress_allow),
                 adding="widening", note="every host on the allowlist may receive data")
    _set_changes(c, "initial_label", ("gateway", "initial_labels"), set(po.initial_labels), set(pn.initial_labels),
                 adding="narrowing", note="labels the session holds before the first call")
    if owner_changed:
        c.add("owner_changed", "widening", ("gateway", "owner"), _v(po.owner), _v(pn.owner),
              "the owner is a recipient that needs no approval")
    for name in LIMITS:
        a, b = getattr(po, name), getattr(pn, name)
        if a != b:
            c.add("limit_raised" if b > a else "limit_lowered", "widening" if b > a else "narrowing",
                  ("gateway", name), a, b)
    rawo, rawn = old.raw_gateway, new.raw_gateway
    for name in ("audit_log", "lockfile", "root", "state_dir"):
        a, b = _norm_path(name, rawo.get(name)), _norm_path(name, rawn.get(name))
        if a == b:
            continue
        if name == "audit_log":
            off = b is None or _null_device(b)
            severity = "widening" if off else "changed"
            note = ("audit log disabled: nothing is recorded any more" if off
                    else ("audit log enabled" if a is None else ""))
        elif name == "lockfile":
            severity = "widening"
            note = "check the lock file: it pins tools and start commands (run `mcpwarden-gate review`)"
        elif name == "state_dir":
            severity = "widening"
            note = ("the inbox key and the requests live here: the directory must be out of reach of the agent's tools "
                    "(rights 0700)")
        else:
            severity, note = "widening", "the directory the servers start in"
        c.add(f"{name}_changed", severity, ("gateway", name), a, b, note)

    # spec 10.1 point 1: a missing key counts as the weakest value (click, escalation off)
    if po.manage_confirm != pn.manage_confirm:
        weaker = pn.manage_confirm == "click"
        c.add("manage_confirm_changed", "widening" if weaker else "narrowing", ("gateway", "manage_confirm"),
              po.manage_confirm, pn.manage_confirm,
              "widening changes are applied by a click in the dashboard, without confirmation in the terminal"
              if weaker else "the dashboard needs the terminal for every change")
    if po.manage_escalate_after != pn.manage_escalate_after:
        def _strength(n: int) -> float:         # 0 means off: the weakest
            return float("inf") if n == 0 else n
        weaker = _strength(pn.manage_escalate_after) > _strength(po.manage_escalate_after)
        c.add("manage_escalate_after_changed", "widening" if weaker else "narrowing",
              ("gateway", "manage_escalate_after"), po.manage_escalate_after, pn.manage_escalate_after,
              "after this many widening entries applied by click the next one needs the terminal (0: off)")

    ua, ub = bool(rawo.get("state_dir_unsafe_ok") is True), bool(rawn.get("state_dir_unsafe_ok") is True)
    if ua != ub:
        c.add("state_dir_unsafe_ok_changed", "widening" if ub else "narrowing", ("gateway", "state_dir_unsafe_ok"),
              ua, ub, "the gateway starts although the inbox key is where a server can reach it" if ub else "")

    # ---- controls
    for f in fields(Controls):
        a, b = getattr(po.controls, f.name), getattr(pn.controls, f.name)
        if a == b:
            continue
        if f.name == "approval":
            worse = APPROVAL_RISK[b] > APPROVAL_RISK[a]
            same = APPROVAL_RISK[b] == APPROVAL_RISK[a]       # elicit <-> inbox: a person decides either way, elsewhere
            note = ("deny: nobody can approve; elicit: a person decides in the client; inbox: a person decides in the "
                    "terminal or the dashboard; stamp: nobody looks")
            if same:
                c.add("approval_changed", "changed", ("controls", "approval"), a, b, note)
            else:
                c.add("approval_relaxed" if worse else "approval_tightened", "widening" if worse else "narrowing",
                      ("controls", "approval"), a, b, note)
        else:
            c.add("control_off" if not b else "control_on", "widening" if not b else "narrowing",
                  ("controls", f.name), a, b)

    return sorted(c.changes, key=lambda x: (SEVERITIES.index(x.severity), x.path, x.kind,
                                            json.dumps([x.old, x.new], sort_keys=True, default=str)))


def summary(changes: list[Change]) -> dict:
    return {s: sum(1 for c in changes if c.severity == s) for s in SEVERITIES}


def fails(changes: list[Change], level: str) -> bool:
    if level == "never":
        return False
    sev = {"widening": ("widening",), "changed": ("widening", "changed")}[level]
    return any(c.severity in sev for c in changes)


# ----------------------------------------------------------------------------- finding the line
_HEADER = re.compile(r"^\s*\[(?!\[)(.*)\]\s*(?:#.*)?$")
_KEYLINE = re.compile(r"^\s*(\"[^\"]*\"|'[^']*'|[A-Za-z0-9_\-]+)\s*=")


def _split_dotted(s: str) -> tuple[str, ...]:
    out, cur, quote = [], "", ""
    for ch in s.strip():
        if quote:
            if ch == quote:
                quote = ""
            else:
                cur += ch
        elif ch in "\"'":
            quote = ch
        elif ch == ".":
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return tuple(out)


def line_index(text: str) -> tuple[dict, dict]:
    """(header lines by section path, key lines by (section path, key)): a hint for SARIF, found by a
    plain scan of the text (a header or key inside a multi-line string may mislead it)."""
    headers: dict[tuple, int] = {}
    keys: dict[tuple, int] = {}
    section: tuple = ()
    for n, line in enumerate(text.splitlines(), 1):
        m = _HEADER.match(line)
        if m:
            section = _split_dotted(m.group(1))
            headers.setdefault(section, n)
            continue
        k = _KEYLINE.match(line)
        if k:
            raw = k.group(1)
            keys.setdefault((section, raw[1:-1] if raw[:1] in "\"'" else raw), n)
    return headers, keys


def locate(index: tuple[dict, dict], change: Change) -> int:
    headers, keys = index
    if change.key is not None and (change.section, change.key) in keys:
        return keys[(change.section, change.key)]
    sec = change.section
    while sec:
        if sec in headers:
            return headers[sec]
        sec = sec[:-1]
    return 1


# ----------------------------------------------------------------------------- output
def _fmt(v) -> str:
    if v is None:
        return "(none)"
    if isinstance(v, bool):
        return "on" if v else "off"
    if isinstance(v, list):
        return "[" + ", ".join(_fmt(x) for x in v) + "]"
    if isinstance(v, dict):
        return json.dumps(v, sort_keys=True, ensure_ascii=False)
    text = str(v)
    return text if len(text) <= MAX_SHOWN else text[:MAX_SHOWN] + "…"


def _short(sha: str) -> str:
    return sha[:12]


def render_text(old: Side, new: Side, changes: list[Change]) -> str:
    out = ["mcpwarden-gate diff",
           f"  old: {_v(old.path, 300)} (sha256 {_short(old.sha256)})",
           f"  new: {_v(new.path, 300)} (sha256 {_short(new.sha256)})", ""]
    if not changes:
        out.append("no changes (order of keys and comments do not count)")
    for sev in SEVERITIES:
        group = [c for c in changes if c.severity == sev]
        if not group:
            continue
        out.append(f"{sev} ({len(group)})")
        for c in group:
            out.append(f"  {c.path}: {_fmt(c.old)} -> {_fmt(c.new)}  [{c.kind}]")
            if c.note:
                out.append(f"      {c.note}")
        out.append("")
    s = summary(changes)
    out.append(f"summary: {s['widening']} widening, {s['changed']} changed, {s['narrowing']} narrowing")
    if any(c.kind == "lockfile_changed" for c in changes):
        out.append("note: the lock file path changed: check the lock file (run `mcpwarden-gate review`)")
    return "\n".join(out) + "\n"


def document(old: Side, new: Side, changes: list[Change]) -> dict:
    return {"diff_version": DIFF_VERSION,
            "old": {"path": _v(old.path, 500), "sha256": old.sha256},
            "new": {"path": _v(new.path, 500), "sha256": new.sha256},
            "changes": [{"kind": c.kind, "severity": c.severity, "path": c.path, "old": c.old, "new": c.new,
                         "note": c.note} for c in changes],
            "summary": summary(changes)}


def render_json(old: Side, new: Side, changes: list[Change]) -> str:
    return json.dumps(document(old, new, changes), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_sarif(old: Side, new: Side, changes: list[Change]) -> str:
    index = line_index(new.text)
    uri = _uri(os.path.abspath(new.path), os.getcwd())
    results = []
    for c in changes:
        if c.severity == "narrowing":
            continue                                   # narrowing is good news: not a result
        rid, level, _ = RULES[c.severity]
        text = f"{c.path}: {_fmt(c.old)} -> {_fmt(c.new)} [{c.kind}]" + (f" ({c.note})" if c.note else "")
        results.append({"ruleId": rid, "level": level, "message": {"text": text},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                            "region": {"startLine": locate(index, c)}}}]})
    rules = [{"id": rid, "shortDescription": {"text": desc}, "defaultConfiguration": {"level": level}}
             for rid, level, desc in (RULES[s] for s in SEVERITIES)]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "mcpwarden-gate", "version": __version__, "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
