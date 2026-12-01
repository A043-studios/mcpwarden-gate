"""The data model of the operations (docs/SPEC-manage.md 3.4 C1).

``apply_ops_model(old_raw, ops)`` is what ``tomllib.loads`` of the NEW policy must equal. It is written
without the editor and the lexer (a test checks that this module does not import them): two implementations of
the same semantics by two paths, so one misreading of "prefix", "tool name with a dot" or "case" is not made
twice the same way.
"""
from __future__ import annotations

import copy

# The paths of the raw data that the operations may change (3.4 C1). ``*`` stands for one name.
WRITABLE = ("gateway.egress_allow", "profiles.*.allow", "profiles.*.allow_resources", "profiles.*.allow_prompts",
            "servers.*")
_PROFILE_KEYS = ("allow", "allow_resources", "allow_prompts")


def _str_list(v) -> list:
    return v if isinstance(v, list) else []


def apply_ops_model(old_raw: dict, ops: list) -> dict:
    """The expected new raw data after ``ops`` (one after the other)."""
    new = copy.deepcopy(old_raw)
    for op in ops:
        name = op.get("op")
        if name == "allow_tool":
            prof = new.setdefault("profiles", {}).setdefault(op["profile"], {})
            prof.setdefault("allow", []).append(op["tool"])
        elif name == "disallow_tool":
            prof = new.get("profiles", {}).get(op["profile"])
            if isinstance(prof, dict) and isinstance(prof.get("allow"), list):
                prof["allow"] = [e for e in prof["allow"] if e != op["tool"]]
        elif name == "add_egress":
            new.setdefault("gateway", {}).setdefault("egress_allow", []).append(op["domain"])
        elif name == "remove_egress":
            gw = new.get("gateway")
            if isinstance(gw, dict) and isinstance(gw.get("egress_allow"), list):
                gw["egress_allow"] = [e for e in gw["egress_allow"]
                                      if not (isinstance(e, str) and e.lower() == op["domain"].lower())]
        elif name == "remove_server":
            s = op["server"]
            servers = new.get("servers")
            if isinstance(servers, dict):
                servers.pop(s, None)
            for prof in (new.get("profiles") or {}).values():
                if not isinstance(prof, dict):
                    continue
                for key in _PROFILE_KEYS:
                    if isinstance(prof.get(key), list):
                        prof[key] = [e for e in prof[key] if not (isinstance(e, str) and e.startswith(s + "."))]
        else:
            raise ValueError("unknown operation")
    return new


def prune_empty(d):
    """Without empty tables: ``servers = {}`` and a missing ``servers`` mean the same (an implicit table)."""
    if not isinstance(d, dict):
        return d
    out = {}
    for k, v in d.items():
        v2 = prune_empty(v)
        if isinstance(v2, dict) and not v2:
            continue
        out[k] = v2
    return out


def changed_paths(old: dict, new: dict, prefix: tuple = ()) -> set[tuple]:
    """The paths at which two raw documents differ: a changed value or list, the leaves of a removed or an added
    table."""
    out: set[tuple] = set()
    for k in set(old) | set(new):
        p = prefix + (k,)
        if k not in new:
            v = old[k]
            if isinstance(v, dict) and v:
                out |= changed_paths(v, {}, p)          # the leaves of a removed table
            else:
                out.add(p)
        elif k not in old:
            v = new[k]
            if isinstance(v, dict) and v:
                out |= changed_paths({}, v, p)
            else:
                out.add(p)
        else:
            a, b = old[k], new[k]
            if isinstance(a, dict) and isinstance(b, dict):
                out |= changed_paths(a, b, p)
            elif a != b or type(a) is not type(b):
                out.add(p)
    return out


def allowed_paths(ops: list, old_raw: dict) -> set[tuple]:
    """The exact paths these ``ops`` may change (the ``WRITABLE`` entries that apply to them)."""
    ok: set[tuple] = set()
    for op in ops:
        name = op.get("op")
        if name in ("allow_tool", "disallow_tool"):
            ok.add(("profiles", op["profile"], "allow"))
        elif name in ("add_egress", "remove_egress"):
            ok.add(("gateway", "egress_allow"))
        elif name == "remove_server":
            ok.add(("servers", op["server"]))
            for p in (old_raw.get("profiles") or {}):
                for key in _PROFILE_KEYS:
                    ok.add(("profiles", p, key))
    return ok


def is_under(path: tuple, allowed: set[tuple]) -> bool:
    """Is ``path`` one of the allowed paths or below one (a leaf of an added table)?"""
    return any(path[:len(a)] == a for a in allowed)
