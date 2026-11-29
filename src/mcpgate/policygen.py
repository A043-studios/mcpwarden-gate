"""Derive a least-privilege policy from observed behaviour, and export it for review.

Papers 1-4 assumed someone writes the policy well. Paper 3 showed they don't: a model-written
policy leaves the destination field open in a large share of cases, and a hand-written one is the
attack surface -- a field nobody classified is a field nobody checks. The answer here is to stop
guessing the policy and learn it from what the agent actually does.

``derive_policy`` takes a corpus of benign tool-call traces and the tools' metadata and builds a
``Policy``: the tools actually used (the profile), the destinations actually reached (the egress
allowlist), and -- the point -- every argument field that was ever seen carrying a destination,
marked a recipient field. Coverage is complete by construction: you cannot leave open a field you
observed carrying a destination.

``policy_to_toml`` serialises a ``Policy`` back to the reviewable ``gateway.toml`` of Paper 2, so a
person signs off on a diff, not a black box. ``derive -> export -> load`` reproduces the same
decisions on the corpus.
"""

from __future__ import annotations

from pathlib import Path

from .config import Controls, Policy, ServerConfig, ToolPolicy
from .sanitize import destinations

# A trace is a list of observed calls; each call names a qualified tool and its arguments.
#   [{"tool": "mail.send_email", "args": {"to": "ops@company.com", "subject": "...", ...}}, ...]
# tools_meta carries what the gateway already knows about each tool (from review/lock):
#   {"mail.send_email": {"effect": "communication", "labels": ["U"], "trust": "internal",
#                        "command": ["python", "mail.py"]}, ...}


def _dest_fields(args: dict) -> set[str]:
    """Argument fields whose value carried a destination (an e-mail or URL)."""
    out = set()
    for name, value in args.items():
        if destinations({name: value}):
            out.add(name)
    return out


def derive_policy(traces: list[dict], tools_meta: dict[str, dict], *, owner: str = "",
                  profile: str = "derived") -> Policy:
    """Least-privilege policy from a benign corpus. Deterministic."""
    used: dict[str, set[str]] = {}          # server -> {tool}
    recip: dict[str, set[str]] = {}         # qualified -> {field that carried a destination}
    dests: set[str] = set()

    for call in traces:
        qualified = call["tool"]
        server, tool = qualified.split(".", 1)
        used.setdefault(server, set()).add(tool)
        args = call.get("args") or {}
        recip.setdefault(qualified, set()).update(_dest_fields(args))
        dests.update(destinations(args))

    servers: dict[str, ServerConfig] = {}
    for server, tools in used.items():
        tp = {}
        for tool in sorted(tools):
            qualified = f"{server}.{tool}"
            meta = tools_meta.get(qualified, {})
            tp[tool] = ToolPolicy(
                labels=set(meta["labels"]) if "labels" in meta else None,
                effect=meta.get("effect"),
                recipient_args=sorted(recip.get(qualified, set())),
                owner_reply_ok=bool(meta.get("owner_reply_ok", False)),
            )
        meta0 = tools_meta.get(f"{server}.{sorted(tools)[0]}", {})
        servers[server] = ServerConfig(
            name=server, command=list(meta0.get("command", [])),
            trust=meta0.get("trust", "internal"), tools=tp)

    qualified_used = {f"{s}.{t}" for s, ts in used.items() for t in ts}
    return Policy(
        servers=servers,
        profiles={profile: qualified_used},
        egress_allow=sorted(d for d in dests if d),
        owner=owner,
        lockfile=Path("mcp.lock.json"),
        audit_log=Path("audit.jsonl"),
        controls=Controls(),
    )


# --------------------------------------------------------------------------- export to gateway.toml

def _s(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _arr(xs) -> str:
    return "[" + ", ".join(_s(str(x)) for x in xs) + "]"


def policy_to_toml(policy: Policy, base: Path | None = None) -> str:
    """Serialise a Policy to the gateway.toml format config.load reads back. ``base`` is the
    directory the file will be written to: an absolute ``audit_log`` below it is written relative
    to it, any other absolute one stays absolute; a relative one is kept as it is, with all its
    parent directories."""
    L: list[str] = ["# Derived by `mcpgate derive`. Review this diff before trusting it.", ""]
    L.append("[gateway]")
    if policy.owner:
        L.append(f"owner = {_s(policy.owner)}")
    L.append(f"egress_allow = {_arr(policy.egress_allow)}")
    L.append(f"lockfile = {_s(policy.lockfile.name)}")
    if policy.audit_log:
        suffix = "/" if policy.audit_log_dir else ""
        log = policy.audit_log
        if log.is_absolute() and base is not None:
            try:
                log = log.relative_to(base.resolve())
            except ValueError:
                pass
        L.append(f"audit_log = {_s(log.as_posix() + suffix)}")
    L.append(f"initial_labels = {_arr(sorted(policy.initial_labels))}")
    L.append("")

    for name, srv in policy.servers.items():
        L.append(f"[servers.{name}]")
        L.append(f"command = {_arr(srv.command)}")
        L.append(f"trust = {_s(srv.trust)}")
        if srv.env:
            L.append("env = { " + ", ".join(f"{k} = {_s(v)}" for k, v in srv.env.items()) + " }")
        L.append("")
        for tname, t in srv.tools.items():
            L.append(f"[servers.{name}.tools.{tname}]")
            if t.effect is not None:
                L.append(f"effect = {_s(t.effect)}")
            if t.labels is not None:
                L.append(f"labels = {_arr(sorted(t.labels))}")
            if t.recipient_args:
                L.append(f"recipient_args = {_arr(t.recipient_args)}")
            if t.owner_reply_ok:
                L.append("owner_reply_ok = true")
            L.append("")

    for pname, tools in policy.profiles.items():
        L.append(f"[profiles.{pname}]")
        L.append(f"allow = {_arr(sorted(tools))}")
        L.append("")

    c = policy.controls
    L.append("[controls]")
    for fieldname in ("pinning", "least_privilege", "egress", "sanitise", "flow",
                      "outbound_filter", "circuit_breaker"):
        L.append(f"{fieldname} = {str(getattr(c, fieldname)).lower()}")
    L.append(f"approval = {_s(c.approval)}")
    L.append("")
    return "\n".join(L)
