"""The policy as the dashboard shows it (``/api/v1/policy``): a summary of a ``Policy``, read once at start.

What is left out on purpose: values of ``env`` (only the names), the lock file and log paths (nothing
outside the policy is named), and every secret in a start command that the masking of ``scan`` recognises
(``split_command`` / ``resolve`` / ``protect_argv``). The masking is a heuristic, and
nicht alles Unmaskierbare ist verborgen (not everything that cannot be masked is hidden): a secret in a
form nobody thought of is shown, so the view says so. If the masking itself fails, only the program is shown.
All text goes through ``logmodel.visible`` (control, bidi, invisible and non-characters become ``\\uXXXX``).

Nothing is cut silently: every list that is shown shorter than the policy has comes with a counter of what
is missing (``servers_truncated``, ``egress_allow_truncated``, ``profiles_truncated``, per server
``tools_truncated`` and so on). The whole answer is bounded (``MAX_BYTES``): tools are cut first, and
``size_truncated`` says so. The allowlist comparison of the targets view uses the whole allowlist, not the
shown part.
"""

from __future__ import annotations

import json
from dataclasses import fields

from mcpwarden_gate import scan
from mcpwarden_gate.logmodel import MAX_NAME, MAX_VALUE, visible

MAX_ITEMS = 500
MAX_BYTES = 2_000_000          # the answer stays far below the limit of the server (5 MB)
# (tools per server, other items per list): tried in this order until the answer fits
_LEVELS = ((MAX_ITEMS, MAX_ITEMS), (250, 250), (100, 100), (50, 50), (20, 20), (10, 10), (5, 5), (0, 5), (0, 0))


def _t(value, limit: int = MAX_VALUE) -> str:
    return visible(value, limit)


def masked_start(command: list[str]) -> tuple[str, list[str]]:
    """``(program name, masked start command)`` of a server: the same masking as ``scan`` (a flag like
    ``--token X``, ``KEY=value`` or a JSON argument with a secret key becomes ``***``). If the masking
    fails, only the program is shown and every argument is replaced."""
    prog, start, _cut = _masked_start(command, MAX_ITEMS)
    return prog, start


def _masked_start(command: list[str], limit: int) -> tuple[str, list[str], int]:
    """``masked_start`` with a limit on the arguments shown and the number left out."""
    try:
        toks = scan.split_command(command[0]) if command else []
        ncmd = len(toks)
        argv = toks + list(command[1:])
        rest, _prefixes = scan.resolve(argv)
        prog = scan.prog_name(rest[0]) if rest else ""
        masked, _hits = scan.protect_argv(argv, prog, "***", ncmd)
        return _t(prog, MAX_NAME), [_t(a) for a in masked[:limit]], max(0, len(masked) - limit)
    except Exception:
        first = command[0] if command and isinstance(command[0], str) else ""
        head = first.split()[0] if first.split() else ""
        n = max(0, len(command) - 1) + max(0, len(first.split()) - 1)
        return _t(scan.prog_name(head), MAX_NAME), ["***"] * min(n, limit), max(0, n - limit)


def _build(policy, tool_limit: int, item_limit: int) -> dict:
    names = sorted(policy.servers)
    servers = []
    for name in names[:MAX_ITEMS]:
        srv = policy.servers[name]
        prog, start, start_cut = _masked_start(srv.command, item_limit)
        tnames = sorted(srv.tools)
        tools = []
        for tname in tnames[:tool_limit]:
            tp = srv.tools[tname]
            tools.append({"name": _t(tname, MAX_NAME), "effect": _t(tp.effect, MAX_NAME) if tp.effect else None,
                          "labels": None if tp.labels is None else sorted(_t(x, MAX_NAME) for x in tp.labels),
                          "recipient_args": [_t(a, MAX_NAME) for a in tp.recipient_args[:item_limit]],
                          "recipient_args_truncated": max(0, len(tp.recipient_args) - item_limit),
                          "path_args": [_t(a, MAX_NAME) for a in tp.path_args[:item_limit]],
                          "path_args_truncated": max(0, len(tp.path_args) - item_limit),
                          "owner_reply_ok": bool(tp.owner_reply_ok)})
        env_names = sorted(_t(k, MAX_NAME) for k in srv.env)
        servers.append({"name": _t(name, MAX_NAME), "trust": _t(srv.trust, MAX_NAME), "program": prog,
                        "start": start, "start_truncated": start_cut,
                        "env_names": env_names[:item_limit], "env_names_truncated": max(0, len(env_names) - item_limit),
                        "env_passthrough": [_t(k, MAX_NAME) for k in srv.env_passthrough[:item_limit]],
                        "env_passthrough_truncated": max(0, len(srv.env_passthrough) - item_limit),
                        "tools": tools, "tools_truncated": max(0, len(tnames) - len(tools))})
    pnames = sorted(policy.profiles)
    profiles = []
    for p in pnames[:MAX_ITEMS]:
        allow = sorted(_t(a) for a in policy.profiles[p])
        profiles.append({"name": _t(p, MAX_NAME), "allow": allow[:item_limit],
                         "allow_truncated": max(0, len(allow) - item_limit)})
    controls = {f.name: getattr(policy.controls, f.name) for f in fields(policy.controls)}
    controls["approval"] = _t(controls.get("approval"), MAX_NAME)
    egress = list(policy.egress_allow)
    webhook_url = getattr(policy, "webhook_url", None)
    webhook_events = getattr(policy, "webhook_events", [])
    otel_endpoint = getattr(policy, "otel_endpoint", "")
    otel_service_name = getattr(policy, "otel_service_name", "mcpwarden-gate")
    return {"known": True,
            "source_sha256": _t(policy.source_sha256, 64),
            "owner": _t(policy.owner),
            "egress_allow": [_t(h) for h in egress[:MAX_ITEMS]],
            "egress_allow_truncated": max(0, len(egress) - MAX_ITEMS),
            "controls": controls,
            "limits": {"max_calls": policy.max_calls, "max_calls_per_tool": policy.max_calls_per_tool,
                       "max_rejected": policy.max_rejected, "approval_timeout": policy.approval_timeout},
            "initial_labels": sorted(_t(x, MAX_NAME) for x in policy.initial_labels),
            "servers": servers, "servers_truncated": max(0, len(names) - len(servers)),
            "profiles": profiles, "profiles_truncated": max(0, len(pnames) - len(profiles)),
            "webhook_url": _t(webhook_url) if webhook_url else None,
            "webhook_events": [_t(e) for e in webhook_events],
            "otel_endpoint": _t(otel_endpoint) if otel_endpoint else None,
            "otel_service_name": _t(otel_service_name) if otel_service_name else None,
            "size_truncated": False}


def _size(obj: dict) -> int:
    return len(json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")))


def summarize(policy) -> dict:
    """The policy summary (``{"known": true, ...}``); ``policy`` is a ``config.Policy``."""
    out: dict = {}
    for i, (tools, items) in enumerate(_LEVELS):
        out = _build(policy, tools, items)
        if _size(out) <= MAX_BYTES:
            out["size_truncated"] = i > 0
            return out
    out["size_truncated"] = True
    return out


def unknown() -> dict:
    return {"known": False}
