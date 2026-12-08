"""The expected diff ``E(old_raw, ops)`` (docs/SPEC-manage.md 3.4 C2 and 3.5).

A set of ``(kind, path, severity)``; ``path`` is the dotted string of the raw parts (no masking, no cutting).
It is a function of the OLD raw data and the operations, written from the table in 3.5 and not from the code of
the editor or the model (a test checks that this module imports neither), and it does not call ``policydiff``.
"""
from __future__ import annotations


def _strs(v) -> list[str]:
    return [e for e in v if isinstance(e, str)] if isinstance(v, list) else []


def expected(old_raw: dict, ops: list) -> set[tuple[str, str, str]]:
    """Set of ``(kind, dotted_path, severity)`` the diff must show."""
    out: set[tuple[str, str, str]] = set()
    gw = old_raw.get("gateway") if isinstance(old_raw.get("gateway"), dict) else {}
    egress = {e.lower() for e in _strs(gw.get("egress_allow"))}
    profiles = old_raw.get("profiles") if isinstance(old_raw.get("profiles"), dict) else {}
    servers = old_raw.get("servers") if isinstance(old_raw.get("servers"), dict) else {}
    for op in ops:
        name = op.get("op")
        if name == "add_egress":
            if op["domain"].lower() not in egress:
                out.add(("egress_allow_added", "gateway.egress_allow", "widening"))
        elif name == "remove_egress":
            if op["domain"].lower() in egress:
                out.add(("egress_allow_removed", "gateway.egress_allow", "narrowing"))
        elif name == "allow_tool":
            prof = profiles.get(op["profile"])
            have = _strs(prof.get("allow")) if isinstance(prof, dict) else []
            if op["tool"] not in have:
                out.add(("profile_tool_added", f"profiles.{op['profile']}.allow", "widening"))
        elif name == "disallow_tool":
            prof = profiles.get(op["profile"])
            have = _strs(prof.get("allow")) if isinstance(prof, dict) else []
            if op["tool"] in have:
                out.add(("profile_tool_removed", f"profiles.{op['profile']}.allow", "narrowing"))
        elif name == "remove_server":
            s = op["server"]
            prefix = s + "."
            if s in servers:
                out.add(("server_removed", f"servers.{s}", "narrowing"))
            for p, prof in profiles.items():
                if not isinstance(prof, dict):
                    continue
                for key, kind in (("allow", "profile_tool_removed"), ("allow_resources", "profile_resource_removed"),
                                  ("allow_prompts", "profile_prompt_removed")):
                    if any(e.startswith(prefix) for e in _strs(prof.get(key))):
                        out.add((kind, f"profiles.{p}.{key}", "narrowing"))
        else:
            raise ValueError("unknown operation")
    return out
