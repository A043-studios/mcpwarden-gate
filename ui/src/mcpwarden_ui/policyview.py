"""The policy as the dashboard shows it (``/api/v1/policy``): a summary of a ``Policy``, read once at start.

What is left out on purpose: values of ``env`` (only the names), the lock file and log paths (nothing
outside the policy is named), and every secret in a start command (``scan``'s own masking is used:
``split_command`` / ``resolve`` / ``protect_argv``). A string that cannot be masked is not shown.
All text goes through ``logmodel._vis`` (control, bidi and invisible characters become ``\\uXXXX``).
"""

from __future__ import annotations

from dataclasses import fields

from mcpwarden_gate import scan
from mcpwarden_gate.logmodel import MAX_NAME, MAX_VALUE, _vis

MAX_ITEMS = 500


def _t(value, limit: int = MAX_VALUE) -> str:
    return _vis(value, limit)


def masked_start(command: list[str]) -> tuple[str, list[str]]:
    """``(program name, masked start command)`` of a server: the same masking as ``scan``
    (a flag like ``--token X`` or ``KEY=value`` becomes ``***``). If the masking fails, only the
    program is shown and every argument is replaced."""
    try:
        toks = scan.split_command(command[0]) if command else []
        ncmd = len(toks)
        argv = toks + list(command[1:])
        rest, _prefixes = scan.resolve(argv)
        prog = scan.prog_name(rest[0]) if rest else ""
        masked, _hits = scan.protect_argv(argv, prog, "***", ncmd)
        return _t(prog, MAX_NAME), [_t(a) for a in masked[:MAX_ITEMS]]
    except Exception:
        first = command[0] if command else ""
        return _t(scan.prog_name(first) if isinstance(first, str) else "", MAX_NAME), \
            [_t(first)] + ["***"] * max(0, len(command) - 1)


def summarize(policy) -> dict:
    """The policy summary (``{"known": true, ...}``); ``policy`` is a ``config.Policy``."""
    servers = []
    for name in sorted(policy.servers)[:MAX_ITEMS]:
        srv = policy.servers[name]
        prog, start = masked_start(srv.command)
        tools = []
        for tname in sorted(srv.tools)[:MAX_ITEMS]:
            tp = srv.tools[tname]
            tools.append({"name": _t(tname, MAX_NAME), "effect": _t(tp.effect, MAX_NAME) if tp.effect else None,
                          "labels": None if tp.labels is None else sorted(_t(x, MAX_NAME) for x in tp.labels),
                          "recipient_args": [_t(a, MAX_NAME) for a in tp.recipient_args[:MAX_ITEMS]],
                          "owner_reply_ok": bool(tp.owner_reply_ok)})
        servers.append({"name": _t(name, MAX_NAME), "trust": _t(srv.trust, MAX_NAME), "program": prog,
                        "start": start, "env_names": sorted(_t(k, MAX_NAME) for k in srv.env)[:MAX_ITEMS],
                        "env_passthrough": [_t(k, MAX_NAME) for k in srv.env_passthrough[:MAX_ITEMS]],
                        "tools": tools})
    profiles = [{"name": _t(p, MAX_NAME), "allow": sorted(_t(a) for a in policy.profiles[p])[:MAX_ITEMS]}
                for p in sorted(policy.profiles)[:MAX_ITEMS]]
    controls = {f.name: getattr(policy.controls, f.name) for f in fields(policy.controls)}
    controls["approval"] = _t(controls.get("approval"), MAX_NAME)
    return {"known": True,
            "source_sha256": _t(policy.source_sha256, 64),
            "owner": _t(policy.owner),
            "egress_allow": [_t(h) for h in policy.egress_allow[:MAX_ITEMS]],
            "controls": controls,
            "limits": {"max_calls": policy.max_calls, "max_calls_per_tool": policy.max_calls_per_tool,
                       "max_rejected": policy.max_rejected, "approval_timeout": policy.approval_timeout},
            "initial_labels": sorted(_t(x, MAX_NAME) for x in policy.initial_labels),
            "servers": servers, "profiles": profiles}


def unknown() -> dict:
    return {"known": False}
