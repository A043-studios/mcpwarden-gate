"""Onboarding commands: init / add / update  (B9).

Extracted from __main__.py so the logic is importable and testable
independently of the CLI argument parser.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Callable

from .config import Policy
from .pinning import (LockFile, command_fingerprint, tool_fingerprint,
                      resource_fingerprint, resource_template_fingerprint, prompt_fingerprint)
from .stdio import Upstream


# ─── module-private helpers ───────────────────────────────────────────────────

def _safe(text) -> str:
    """``text`` made safe for a terminal: control, format (bidi), separator and other unprintable
    characters become ``\\xNN`` / ``\\uNNNN`` escapes."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def _write_atomic(out: str, data: bytes) -> None:
    """Write ``data`` to ``out`` atomically (temp file → os.replace, mode 0600)."""
    abs_out = os.path.abspath(out)
    fd, tmp = tempfile.mkstemp(prefix=".mcpwarden-gate-report-", suffix=".tmp", dir=os.path.dirname(abs_out))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            st = os.lstat(abs_out)
            import stat as _stat
            if _stat.S_ISLNK(st.st_mode):
                raise OSError(f"refusing to overwrite symlink: {abs_out}")
        except FileNotFoundError:
            pass
        os.replace(tmp, abs_out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _refuse_scan_target(out: str, protected: list[str], policy: str | None = None) -> str | None:
    """Why ``out`` must not be written by ``scan``/``init``, or None."""
    if os.path.islink(out):
        return "is a symbolic link"
    target = os.path.realpath(out)
    for p, what in [(q, "a client configuration") for q in protected] + ([(policy, "the policy file")] if policy else []):
        if os.path.realpath(p) == target:
            return f"is {what} ({_safe(os.path.basename(p))})"
        try:
            if os.path.exists(out) and os.path.exists(p) and os.path.samefile(out, p):
                return f"is {what} ({_safe(os.path.basename(p))})"
        except OSError:
            pass
    return None


def _list_safe(up, method: str, key: str) -> list:
    """Call a list method on the upstream, return items or [] on -32601."""
    from .stdio import RpcError
    try:
        result = up.request(method)
        items = result.get(key, [])
        return [x for x in (items if isinstance(items, list) else []) if isinstance(x, dict)]
    except RpcError as e:
        if e.code == -32601:
            return []
        return []


# ─── regex constants ──────────────────────────────────────────────────────────

_SECRET_NAME = re.compile(
    r"(?i)(key|token|secret|password|passwd|pwd|credential|auth|bearer)")
_SHELL_VAR = re.compile(r"\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


# ─── public functions ─────────────────────────────────────────────────────────

def env_hints(srv) -> list[str]:
    """Env-var names that look like secrets and that the server references without
    env_passthrough. Never shows values."""
    already = set(getattr(srv, "env_passthrough", None) or [])
    candidates: set[str] = set()
    for name in (srv.env or {}):
        if _SECRET_NAME.search(name) and name not in already:
            candidates.add(name)
    for token in (srv.command or []):
        for m in _SHELL_VAR.finditer(token):
            var = m.group(1) or m.group(2)
            if var and _SECRET_NAME.search(var) and var not in already:
                candidates.add(var)
    return [v for v in sorted(candidates) if v in os.environ]


def tty_confirm(prompt: str) -> bool:
    """Ask yes/no via /dev/tty (not stdin). Returns True for y/yes."""
    sys.stderr.write(prompt)
    sys.stderr.flush()
    try:
        with open("/dev/tty") as tty:
            answer = tty.readline().strip().lower()
    except OSError:
        sys.stderr.write("\n")
        sys.stderr.flush()
        return False
    return answer in ("y", "yes")


def probe_server(policy: Policy, name: str, timeout: float) -> "tuple[list[dict], str, list[dict], list[dict], list[dict]] | None":
    """Start one server, call tools/list and resource/prompt lists, stop.
    Returns (tools, cmd_fp, resources, resource_templates, prompts) or None."""
    srv = policy.servers.get(name)
    if srv is None:
        return None
    up = None
    try:
        up = Upstream(name, srv.command, env=srv.env, cwd=str(policy.base_dir),
                      env_passthrough=srv.env_passthrough, timeout=timeout)
        up.initialize()
        tools = up.list_tools()
        fp = command_fingerprint(srv.command, srv.env, srv.env_passthrough)
        resources = _list_safe(up, "resources/list", "resources")
        templates = _list_safe(up, "resources/templates/list", "resourceTemplates")
        prompts = _list_safe(up, "prompts/list", "prompts")
        return tools, fp, resources, templates, prompts
    finally:
        if up is not None:
            up.close()


def show_tools_table(name: str, tools: list[dict], cmd_fp: str) -> None:
    """Print tool list + fingerprints; guard against hostile strings."""
    from .scan import esc
    print(f"\n{_safe(name)}: {len(tools)} tool(s)   start-fp: {cmd_fp[:16]}")
    for t in tools:
        tfp = tool_fingerprint(t)[:16]
        tname = esc(t.get("name") or "?")
        desc = esc((t.get("description") or "")[:200])
        print(f"  {tfp}  {tname}")
        if desc:
            print(f"             {desc}")


_CLIENT_CONFIG_PATHS = {
    "claude-desktop": [
        os.path.expanduser("~/Library/Application Support/Claude/claude_desktop_config.json"),
        os.path.expandvars("%APPDATA%\\Claude\\claude_desktop_config.json"),
    ],
    "claude-code": [
        os.path.expanduser("~/.mcp.json"),
    ],
    "cursor": [
        os.path.expanduser("~/.cursor/mcp.json"),
    ],
}


def _detected_clients() -> list[str]:
    """Return list of client names whose config paths exist on this machine."""
    found = []
    for cname, paths in _CLIENT_CONFIG_PATHS.items():
        if any(os.path.exists(p) for p in paths):
            found.append(cname)
    return found


def client_snippets(policy_path: str, name: str, srv=None, clients: "list[str] | None" = None) -> str:
    """Copy-pasteable MCP client config snippets. ``clients`` filters to specific client names."""
    import json as _json
    abs_policy = os.path.abspath(policy_path)
    safe_name = _safe(name)

    base_entry = {"command": "mcpwarden-gate", "args": ["run", "--policy", abs_policy]}

    env_hint = ""
    if srv is not None:
        ep = getattr(srv, "env_passthrough", None) or []
        if ep:
            env_hint = (
                f"\n  # Ensure these env vars are set before launching the client:\n"
                + "".join(f"  #   export {v}=<value>\n" for v in ep)
            )

    def _block(client_label: str, file_hint: str) -> str:
        entry = _json.dumps({name: base_entry}, indent=2)
        sep = "─" * 62
        return (
            f"\n{sep}\n"
            f"{client_label}  ({file_hint})\n"
            f"{sep}\n"
            f"{entry}"
            + (f"\n{env_hint}" if env_hint else "")
        )

    all_sections = [
        ("claude-desktop", _block(
            "Claude Desktop",
            "~/Library/Application Support/Claude/claude_desktop_config.json  (macOS)\n"
            "  or  %APPDATA%\\Claude\\claude_desktop_config.json  (Windows)",
        )),
        ("claude-code", _block(
            "Claude Code  (.mcp.json in project root or ~/.mcp.json globally)",
            "see: https://docs.anthropic.com/claude-code/mcp",
        )),
        ("cursor", _block(
            f"Cursor  ({safe_name})",
            "~/.cursor/mcp.json",
        )),
    ]
    if clients is not None:
        sections = [s for key, s in all_sections if key in clients]
    else:
        sections = [s for _, s in all_sections]
    return "\n── Client config snippets (paste into mcpServers / servers) ──" + "".join(sections) + "\n"


def lock_one(policy: Policy, name: str, tools: list[dict], cmd_fp: str,
             resources: "list[dict] | None" = None,
             resource_templates: "list[dict] | None" = None,
             prompts: "list[dict] | None" = None) -> int:
    """Update lockfile for one server; keep all other entries unchanged."""
    old = LockFile.load(policy.lockfile)
    data: dict = dict(old.servers) if old else {}
    entry: dict = {
        "command": cmd_fp,
        "tools": {t["name"]: tool_fingerprint(t) for t in tools},
    }
    if resources is not None:
        entry["resources"] = {r["uri"]: resource_fingerprint(r) for r in resources
                              if isinstance(r, dict) and isinstance(r.get("uri"), str)}
    if resource_templates is not None:
        entry["resource_templates"] = {t["uriTemplate"]: resource_template_fingerprint(t) for t in resource_templates
                                       if isinstance(t, dict) and isinstance(t.get("uriTemplate"), str)}
    if prompts is not None:
        entry["prompts"] = {p["name"]: prompt_fingerprint(p) for p in prompts
                            if isinstance(p, dict) and isinstance(p.get("name"), str)}
    data[name] = entry
    ordered = {n: data[n] for n in policy.servers if n in data}
    try:
        LockFile(ordered).save(policy.lockfile)
    except OSError as exc:
        print(f"cannot write lockfile {_safe(policy.lockfile)}: {_safe(exc)}", file=sys.stderr)
        return 2
    print(f"Pinned {len(tools)} tool(s) for '{_safe(name)}' in {_safe(policy.lockfile.name)}")
    return 0


def init(a, policy_given: bool) -> int:
    """init: scan client configs, write starter policy, print next step."""
    from . import scan as sc
    # --policy-out takes precedence; fall back to --policy (which the user may pass
    # intending it as the output path, since the file does not need to exist for init).
    policy_out = getattr(a, "policy_out", None) or (a.policy if policy_given else None) or "gateway.toml"
    try:
        root = getattr(a, "root", None) or os.getcwd()
        home = getattr(a, "home", None) or os.path.expanduser("~")
    except OSError as exc:
        print(f"mcpwarden-gate init: cannot determine working directory: {_safe(exc)}", file=sys.stderr)
        return 2
    # Only load an existing policy (for context); a non-existent --policy is fine for init.
    pol = None
    if policy_given and os.path.exists(a.policy):
        try:
            pol = Policy.load(a.policy)
        except Exception as exc:
            print(f"mcpwarden-gate init: cannot load policy {_safe(a.policy)}: {type(exc).__name__}",
                  file=sys.stderr)
            return 2
    res = sc.scan(root, home, paths=getattr(a, "path", None),
                  clients=getattr(a, "client", None), policy=pol)
    if getattr(a, "format", "text") == "json":
        print(sc.render_json(res), end="")
    else:
        print(sc.render_text(res, home), end="")
    if not res.configs:
        print("mcpwarden-gate init: no client configuration found.", file=sys.stderr)
    protected = list(res.examined) + [p for p, _ in sc.sources(os.path.abspath(root), os.path.abspath(home), None)]
    why = _refuse_scan_target(policy_out, protected)
    if why:
        print(f"mcpwarden-gate init: refusing to write {_safe(policy_out)}: it {why}", file=sys.stderr)
        return 2
    if os.path.lexists(policy_out) and not getattr(a, "force", False):
        print(f"mcpwarden-gate init: {_safe(policy_out)} already exists; "
              "use --force to overwrite or --policy-out to choose another path", file=sys.stderr)
        return 2
    try:
        suggestion, n_servers = sc.suggest_policy(res)
    except Exception as exc:
        print(f"mcpwarden-gate init: cannot build policy: {type(exc).__name__}", file=sys.stderr)
        return 2
    if n_servers == 0:
        print("mcpwarden-gate init: no stdio servers found in client configs; nothing written.")
        return 0
    try:
        _write_atomic(policy_out, suggestion.encode("utf-8"))
    except OSError as exc:
        print(f"mcpwarden-gate init: cannot write {_safe(policy_out)}: {_safe(exc)}", file=sys.stderr)
        return 2
    # Exclude the gateway itself — it won't appear in the generated policy
    stdio_names = [s["name"] for s in res.servers
                   if s.get("kind") == "stdio" and not sc.is_gateway(
                       sc.prog_name(s["command"][0]) if s.get("command") else "", s.get("command", [])[1:])]
    status_file = sys.stderr if getattr(a, "format", "text") == "json" else sys.stdout
    print(f"\nmcpwarden-gate init: policy written to {_safe(policy_out)}", file=status_file)
    if stdio_names:
        for srv_name in stdio_names:
            print(f"Next:  mcpwarden-gate add {_safe(srv_name)} --policy {_safe(policy_out)}", file=status_file)
    else:
        print(f"Next:  mcpwarden-gate add <server-name> --policy {_safe(policy_out)}", file=status_file)
    return 0


def add(a, policy: Policy, confirm_fn: "Callable[[str], bool] | None" = None) -> int:
    """add <server>: probe in quarantine, show tools, confirm, pin in lockfile.

    ``confirm_fn`` defaults to ``tty_confirm``; callers may pass a different
    function (e.g. a patched mock) to intercept the yes/no prompt.
    """
    if confirm_fn is None:
        confirm_fn = tty_confirm
    if not a.files:
        print("mcpwarden-gate add: missing <server-name>; usage: add <name> --policy FILE",
              file=sys.stderr)
        return 2
    if len(a.files) > 1:
        print(f"mcpwarden-gate add: expected one server name, got {len(a.files)}: "
              + " ".join(_safe(f) for f in a.files), file=sys.stderr)
        return 2
    name = a.files[0]
    if name not in policy.servers:
        known = ", ".join(_safe(n) for n in policy.servers)
        print(f"mcpwarden-gate add: '{_safe(name)}' not in the policy "
              f"(known: {known or 'none'})", file=sys.stderr)
        return 2
    timeout = getattr(a, "timeout", 15.0)
    print(f"mcpwarden-gate add: starting '{_safe(name)}' in quarantine …", file=sys.stderr)
    try:
        result = probe_server(policy, name, timeout)
    except Exception as exc:
        print(f"mcpwarden-gate add: could not probe '{_safe(name)}': {_safe(exc)}", file=sys.stderr)
        return 1
    if result is None:
        print(f"mcpwarden-gate add: '{_safe(name)}' not in policy", file=sys.stderr)
        return 2
    tools, cmd_fp, resources, resource_templates, prompts = result
    show_tools_table(name, tools, cmd_fp)
    hints = env_hints(policy.servers[name])
    if hints:
        print(f"\nmcpwarden-gate add: '{_safe(name)}' may need env_passthrough for: "
              + ", ".join(_safe(h) for h in hints)
              + "\n  (not set now — the gateway will start but those tools may fail)",
              file=sys.stderr)
    # Warn about P001 (unpinned package) and P002 (auto-install) even with --yes
    srv_obj = policy.servers[name]
    if srv_obj.command:
        from . import scan as _sc
        from .scan import prog_name, resolve, expand
        try:
            toks, _ = resolve(expand(srv_obj.command))
            prog = prog_name(toks[0]) if toks else ""
            pkg_issues = _sc._package_check(prog, toks[1:] if toks else [])
            for pid, sev, evidence, _ in pkg_issues:
                label = "SECURITY WARNING" if sev == "high" else "warning"
                print(f"\n{label} [{pid}]: {_sc.RULES[pid][1]}\n  evidence: {_safe(evidence)}", file=sys.stderr)
            if pkg_issues and getattr(a, "yes", False):
                print("  (--yes is set — pinning anyway; consider pinning an exact version)", file=sys.stderr)
        except Exception:
            pass
    if getattr(a, "yes", False):
        confirmed = True
    else:
        confirmed = confirm_fn(f"\nPin these {len(tools)} tool(s) for '{_safe(name)}'? [y/N] ")
    if not confirmed:
        print("mcpwarden-gate add: aborted (nothing written).")
        return 1
    rc = lock_one(policy, name, tools, cmd_fp, resources, resource_templates, prompts)
    if rc != 0:
        return rc
    print(f"mcpwarden-gate add: '{_safe(name)}' pinned.")
    # Suggest adding tools to a profile allow list
    if tools:
        tool_entries = ", ".join(f'"{_safe(name)}.{_safe(t.get("name", "?"))}"' for t in tools[:30])
        ellipsis = ", ..." if len(tools) > 30 else ""
        print(f"\nAdd to [profiles.default] in {_safe(a.policy)}:")
        print(f"  allow = [{tool_entries}{ellipsis}]")
    # Detect which clients exist and show only relevant snippets
    _detected = _detected_clients()
    if _detected:
        print(client_snippets(a.policy, name, srv=policy.servers.get(name), clients=_detected))
    else:
        print(client_snippets(a.policy, name, srv=policy.servers.get(name)))
    print(f"Next:  mcpwarden-gate run --policy {_safe(a.policy)} --profile default")
    return 0


def update(a, policy: Policy, confirm_fn: "Callable[[str], bool] | None" = None) -> int:
    """update <server>: re-probe, diff vs lockfile, confirm, re-pin.

    ``confirm_fn`` defaults to ``tty_confirm``; callers may pass a different
    function (e.g. a patched mock) to intercept the yes/no prompt.
    """
    if confirm_fn is None:
        confirm_fn = tty_confirm
    if not a.files:
        print("mcpwarden-gate update: missing <server-name>; usage: update <name> --policy FILE",
              file=sys.stderr)
        return 2
    if len(a.files) > 1:
        print(f"mcpwarden-gate update: expected one server name, got {len(a.files)}: "
              + " ".join(_safe(f) for f in a.files), file=sys.stderr)
        return 2
    name = a.files[0]
    if name not in policy.servers:
        print(f"mcpwarden-gate update: '{_safe(name)}' not in the policy", file=sys.stderr)
        return 2
    old_lock = LockFile.load(policy.lockfile)
    if old_lock is None or name not in old_lock.servers:
        print(f"mcpwarden-gate update: '{_safe(name)}' is not pinned yet. "
              "Use 'add' first.", file=sys.stderr)
        return 2
    timeout = getattr(a, "timeout", 15.0)
    print(f"mcpwarden-gate update: starting '{_safe(name)}' in quarantine …", file=sys.stderr)
    try:
        result = probe_server(policy, name, timeout)
    except Exception as exc:
        print(f"mcpwarden-gate update: could not probe '{_safe(name)}': {_safe(exc)}", file=sys.stderr)
        return 1
    if result is None:
        print(f"mcpwarden-gate update: '{_safe(name)}' not in policy", file=sys.stderr)
        return 2
    tools, new_cmd_fp, resources, resource_templates, prompts = result
    old_srv = old_lock.servers[name]
    old_tools: dict = old_srv.get("tools") or {}
    new_tools = {t["name"]: tool_fingerprint(t) for t in tools}
    changes = []
    for tname in sorted(set(old_tools) - set(new_tools)):
        changes.append(("removed", tname, ""))
    for tname in sorted(set(new_tools) - set(old_tools)):
        changes.append(("added", tname, ""))
    for tname in sorted(set(old_tools) & set(new_tools)):
        if old_tools[tname] != new_tools[tname]:
            changes.append(("schema_changed", tname, ""))
    if old_srv.get("command") != new_cmd_fp:
        changes.append(("start_changed", name,
                        f"{old_srv.get('command', '?')[:16]} → {new_cmd_fp[:16]}"))
    if not changes:
        print(f"mcpwarden-gate update: '{_safe(name)}': no changes since last pin.")
        return 0
    if getattr(a, "format", "text") == "json":
        import json as _json
        print(_json.dumps({"server": name, "changes": [
            {"kind": k, "tool": t, "detail": d} for k, t, d in changes
        ]}, indent=2))
    else:
        from .scan import esc
        sym = {"added": "+", "removed": "-", "schema_changed": "~", "start_changed": "~"}
        for kind, t, detail in changes:
            print(f"  {sym.get(kind, '?')}  {kind:20}  {esc(t)}"
                  + (f"  {esc(detail)}" if detail else ""))
    if getattr(a, "yes", False):
        confirmed = True
    else:
        confirmed = confirm_fn(f"\nRe-pin '{_safe(name)}' with {len(changes)} change(s)? [y/N] ")
    if not confirmed:
        print("mcpwarden-gate update: aborted (nothing written).")
        return 1
    rc = lock_one(policy, name, tools, new_cmd_fp, resources, resource_templates, prompts)
    if rc != 0:
        return rc
    print(f"mcpwarden-gate update: '{_safe(name)}' re-pinned.")
    print(f"Next:  mcpwarden-gate run --policy {_safe(a.policy)}")
    return 0
