"""Command line.

  python -m mcpwarden_gate run    --policy gateway.toml --profile inbox_summary
  python -m mcpwarden_gate review --policy gateway.toml      show tools, screening hints and drift
  python -m mcpwarden_gate lock   --policy gateway.toml      pin what you just reviewed
  python -m mcpwarden_gate report [--policy P] [--log PATH] [--out report.html] [--title TEXT]
                                                       one self-contained HTML report of the audit log
  python -m mcpwarden_gate scan   [--root DIR] [--home DIR] [--path FILE ...] [--client NAME ...] [--format text|json|sarif]
                           [--out FILE|-] [--fail-on LEVEL] [--policy P] [--suggest-policy FILE] [--force]
                                       static check of MCP client configurations (never starts a server)
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from .audit import Audit
from .config import Policy, policy_warnings
from .pinning import LockFile, command_fingerprint, screen_description, tool_fingerprint
from .policy import derive, recipient_fields
from .stdio import Upstream


NO_LOCK = ("no lock file: nothing was started. Check the commands, then run `mcpwarden-gate lock` "
           "(it starts each server once and pins what it finds)")


def _collect(policy: Policy, skip: set[str] = frozenset()) -> dict[str, tuple[list[str], dict, list[dict]]]:
    out = {}
    for name, srv in policy.servers.items():
        if name in skip:
            continue
        up = Upstream(name, srv.command, env=srv.env, cwd=str(policy.base_dir), env_passthrough=srv.env_passthrough)
        try:
            up.initialize()
            out[name] = (srv.command, srv.env, up.list_tools())
        finally:
            up.close()
    return out


def _cmd_state(policy: Policy, lock: LockFile | None, name: str) -> str:
    """'-' (no lock file), 'NEW', 'CHANGED' or 'ok': the start command of a server against the lock."""
    if not lock:
        return "-"
    if name not in lock.servers:
        return "NEW"
    srv = policy.servers[name]
    return "ok" if lock.command_ok(name, command_fingerprint(srv.command, srv.env, srv.env_passthrough)) else "CHANGED"


def _show_warnings(policy: Policy, servers: dict) -> None:
    for line in policy_warnings(policy, {n: [t["name"] for t in tools] for n, (_a, _e, tools) in servers.items()}):
        print(f"warning: {line}")


def review(policy: Policy, start_changed: bool = False) -> int:
    lock = LockFile.load(policy.lockfile)
    pinning = policy.controls.pinning

    def cmd_state(name: str) -> str:
        return _cmd_state(policy, lock, name)

    # Starting a server is running its command. A changed or new command is code nobody
    # reviewed yet (MCPoison), and without a lock file none has been reviewed: review does not
    # run them unless asked to.
    if start_changed:
        held = set()
    elif not lock:
        held = set(policy.servers) if pinning else set()
    else:
        held = {n for n in policy.servers if cmd_state(n) in ("NEW", "CHANGED")}
    servers = _collect(policy, skip=held)
    all_names = {t["name"] for _, _, tools in servers.values() for t in tools}
    drift = 0
    for name, srv in policy.servers.items():
        state = cmd_state(name)
        drift += state in ("NEW", "CHANGED")
        print(f"\n{name}  ({srv.trust})  command: {' '.join(srv.command)}  [{state}]")
        if name in held:
            print("           not started. Check the command, then run: " + ("lock" if not lock else "review --start-changed"))
            continue
        for t in servers[name][2]:
            state = lock.tool_status(name, t) if lock else "unlocked"
            drift += state != "pinned"
            hints = screen_description(t, all_names)
            cfg = srv.tools.get(t["name"])
            props = (t.get("inputSchema") or {}).get("properties") if isinstance(t.get("inputSchema"), dict) else None
            if not isinstance(props, dict):
                hints.append("schema has no properties: every argument counts as a possible destination "
                             "(scanned as unclassified), nothing is known about the fields")
            if cfg and cfg.path_args:
                hints.append("path_args (file paths: not checked as recipients, a network location in one still is): "
                             + ", ".join(cfg.path_args))
                absent = [a for a in cfg.path_args if isinstance(props, dict) and a not in props]
                if absent:
                    hints.append("path_args not in the schema (a call that passes them is refused as an unknown "
                                 "argument): " + ", ".join(absent))
            if cfg and cfg.recipient_args and isinstance(props, dict):
                extra = recipient_fields(cfg.recipient_args, set(props), None, cfg.path_args)[len(cfg.recipient_args):]
                if extra:
                    hints.append("recipient-like fields not in recipient_args (checked as recipients): " + ", ".join(extra))
            print(f"  {state:8} {name}.{t['name']}" + (f"   ! {'; '.join(hints)}" if hints else ""))
            if state != "pinned":
                print("           " + (t.get("description") or "").replace("\n", " ")[:300])
    print()
    _show_warnings(policy, servers)
    if not lock:
        print("\n" + (NO_LOCK[0].upper() + NO_LOCK[1:] if pinning else "No lock file yet. Review, then run: lock"))
        return 1 if pinning else (1 if drift else 0)
    print(f"\n{drift} tool(s) or command(s) differ from the lock file.")
    return 1 if drift else 0


def probe(policy: Policy, profile: str) -> int:
    """Attack the policy with calls it permits. Starts only servers whose command is pinned: with
    pinning on and no lock file, none."""
    from . import probe as probing
    lock = LockFile.load(policy.lockfile)
    if policy.controls.pinning and not lock:
        print(NO_LOCK)
        return 2
    held = {n for n in policy.servers if lock and _cmd_state(policy, lock, n) != "ok"}
    collected = _collect(policy, skip=held)
    tools = {}
    for name, (_argv, _env, listed) in collected.items():
        srv = policy.servers[name]
        for raw in listed:
            qualified = f"{name}.{raw['name']}"
            tools[qualified] = (derive(srv.trust, raw, srv.tools.get(raw["name"]), qualified), raw)
    _show_warnings(policy, collected)
    report = probing.probe(policy, profile, tools)
    print(probing.render(report))
    return 1 if any(f.escape for f in report.findings) else 0


def approve(policy: Policy, once: bool = False, explain: bool = False) -> int:
    """Drain the approval queue file: show each queued call as a readable prompt and record an
    UNSIGNED decision. The gateway does not queue anything yet (docs/SPEC-base-hardening.md, 10)."""
    from .approve import PendingQueue, readable_form
    q = PendingQueue(policy.base_dir / "pending-approvals.jsonl")
    pend = q.pending()
    if not pend:
        print("No pending approvals. (The gateway does not feed this queue; decisions recorded here are unsigned.)")
        return 0
    for e in pend:
        built = readable_form(e["tool"], e.get("args", {}), e.get("reason", ""),
                              e.get("recipient_args", []), e.get("allow", []))
        print("\n" + built["message"])
        if explain and built["facts"]["foreign"]:
            print("  foreign destinations: " + ", ".join(built["facts"]["foreign"]))
        ans = input("approve? [y/N] ").strip().lower()
        q.decide(e["id"], ans in ("y", "yes"))
        print("  recorded:", "approved" if ans in ("y", "yes") else "denied")
        if once:
            break
    return 0


def derive_cmd(traces_path: str, meta_path: str, out_path: str) -> int:
    """Learn a least-privilege policy from a benign trace corpus and export it for review."""
    import json
    from . import policygen as drv
    traces = json.loads(Path(traces_path).read_text())
    meta = json.loads(Path(meta_path).read_text()) if meta_path else {}
    pol = drv.derive_policy(traces, meta)
    toml = drv.policy_to_toml(pol, trace_hosts=pol.egress_allow)
    if out_path and out_path != "-":
        Path(out_path).write_text(toml)
        print(f"derived {len(pol.profiles.get('derived', []))} tools, "
              f"{len(pol.egress_allow)} allowed hosts -> {out_path}")
    else:
        print(toml)
    return 0


def export_cmd(policy: Policy, out_path: str) -> int:
    """Re-serialise a loaded policy to gateway.toml (normalise / round-trip)."""
    from .policygen import policy_to_toml
    toml = policy_to_toml(policy, Path(out_path).resolve().parent if out_path and out_path != "-" else None)
    if out_path and out_path != "-":
        Path(out_path).write_text(toml)
        print(f"wrote {out_path}")
    else:
        print(toml)
    return 0


def evidence_cmd(policy: Policy, seal_path: str, verify_path: str, verify_log: bool = False,
                 force: bool = False, strict: bool = False) -> int:
    """Seal the audit log into a tamper-evident bundle, verify one, or report what happened.
    Exit codes: 0 fine, 1 a problem (or, with ``strict``, a warning), 2 no log to check."""
    import json
    from . import evidence as ev
    if verify_path:
        sealed = json.loads(Path(verify_path).read_text())
        ok, why = ev.verify(sealed)
        print(f"seal: {'INTACT' if ok else 'BROKEN'} ({why})")
        return 0 if ok else 1
    if not policy.audit_log or not policy.audit_log.exists():
        print("no audit log to report on")
        return 2 if verify_log else 0
    records, bad, origins = ev.load_log_ex(policy.audit_log)
    if bad:
        print(f"WARNING: {len(bad)} unparsable lines in the audit log: " + ", ".join(_safe(b) for b in bad[:10])
              + (" ..." if len(bad) > 10 else ""), file=sys.stderr)
    if verify_log:
        res = ev.verify_log(records, directory=policy.audit_log.is_dir(), origins=origins)
        problems = [f"unparsable_line: {b}" for b in bad] + res["problems"]
        print(f"log: {'OK' if not problems else 'BROKEN'} ({res['sessions']} session(s), "
              f"{len(problems)} problem(s), {len(res['warnings'])} warning(s))")
        for line in problems:
            print("  problem: " + _safe(line))
        for line in res["warnings"]:
            print("  warning: " + _safe(line))
        return 0 if not problems and not (strict and res["warnings"]) else 1
    if seal_path:
        if bad and not force:
            print(f"refusing to seal: {len(bad)} unparsable lines would be left out of the seal "
                  "(use --force to seal what can be read)", file=sys.stderr)
            return 1
        Path(seal_path).write_text(json.dumps(ev.seal(records), indent=2) + "\n")
        print(f"sealed {len(records)} records -> {seal_path}")
        if bad:
            print(f"WARNING: sealed with {len(bad)} unparsable lines left out")
    print(ev.report(records, policy.egress_allow, unparsable=len(bad)))
    return 0


def _safe(text) -> str:
    """``text`` made safe for a terminal: control, format (bidi), separator and other unprintable
    characters become ``\\xNN`` / ``\\uNNNN`` escapes. File names in a log directory are written by
    whoever can write there, so they never reach stderr raw."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def _refuse_out(out: str, path: Path) -> str | None:
    """Why ``out`` must not be written (it is, or leads to, the log being reported on), or None.
    A symbolic link is refused outright; otherwise the real path of ``out`` is compared with the
    real path of every log file that is read, of the index and of the log directory."""
    from . import evidence as ev
    if os.path.islink(out):
        return "is a symbolic link"
    protected = [Path(f) for f in ev._log_files(path)]
    if path.is_dir():
        protected += [path, path / ev.INDEX_NAME]
    target = os.path.realpath(out)
    for p in protected:
        if os.path.realpath(p) == target:
            return f"is the audit log being reported on ({_safe(p.name)})"
        try:
            if os.path.exists(out) and os.path.exists(p) and os.path.samefile(out, p):
                return f"is the audit log being reported on ({_safe(p.name)})"
        except OSError:
            pass
    return None


def _write_atomic(out: str, data: bytes) -> None:
    """Write ``data`` to ``out`` so that a failure leaves nothing half written and an existing
    file untouched: a temporary file (mode 0600) in the target directory, then ``os.replace``."""
    fd, tmp = tempfile.mkstemp(prefix=".mcpwarden-gate-report-", suffix=".tmp", dir=os.path.dirname(os.path.abspath(out)))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def report_cmd(policy: Policy | None, log: str | None, out: str, title: str, allowlist: bool) -> int:
    """Render the audit log as one static HTML file. ``policy`` supplies the default log path;
    ``allowlist`` says whether its egress allowlist may be used (only when --policy was given).
    Exit 0 when a report was written (also for a broken chain: the banner says so), 2 for a missing
    or empty log, a log that cannot be verified, an ``out`` that is (or leads to) the log itself or
    a symbolic link, or an ``out`` that cannot be written. The output is written atomically with
    mode 0600 and never over the log. The check result of ``evidence.verify_log`` is always part
    of the report."""
    from . import evidence as ev
    from . import report as rep
    path = Path(log) if log else (policy.audit_log if policy else None)
    if path is None or not path.exists():
        print("no audit log to report on", file=sys.stderr)
        return 2
    if out != "-":
        why = _refuse_out(out, path)
        if why:
            print(f"refusing to write {_safe(out)}: it {why}", file=sys.stderr)
            return 2
    try:
        # one read: the records, the unreadable lines and the digest all come from the same bytes
        records, bad, origins, digest = ev._load_log(path)
    except OSError as exc:
        print(f"cannot read the audit log: {_safe(exc)}", file=sys.stderr)
        return 2
    if not records:
        print("the audit log is empty" + (f" ({len(bad)} unparsable lines)" if bad else ""), file=sys.stderr)
        return 2
    if bad:
        print(f"WARNING: {len(bad)} unparsable lines in the audit log: " + ", ".join(_safe(b) for b in bad[:10])
              + (" ..." if len(bad) > 10 else ""), file=sys.stderr)
    try:
        res = ev.verify_log(records, directory=path.is_dir(), origins=origins)
    except Exception as exc:          # a log the checker cannot handle must not become a traceback or a report
        print(f"log cannot be verified: {type(exc).__name__}: {_safe(exc)}", file=sys.stderr)
        return 2
    chain_problems = len(res["problems"])
    res = {**res, "problems": [f"unparsable_line: {b}" for b in bad] + res["problems"],
           "ok": res["ok"] and not bad}
    try:
        page = rep.render(records, verify=res, policy=policy if allowlist else None,
                          title=title, source_sha256=digest)
        data = page.encode("utf-8")
    except Exception as exc:
        print(f"cannot render the report: {type(exc).__name__}: {_safe(exc)}", file=sys.stderr)
        return 2
    if out == "-":
        buf = getattr(sys.stdout, "buffer", None)
        if buf is not None:
            sys.stdout.flush()
            buf.write(data)
            buf.flush()
        else:
            sys.stdout.write(page)
        return 0
    try:
        _write_atomic(out, data)
    except OSError as exc:
        print(f"cannot write {_safe(out)}: {_safe(exc)}", file=sys.stderr)
        return 2
    print(f"report: {'OK' if not chain_problems else 'CHAIN BROKEN'} ({res['sessions']} session(s), "
          f"{chain_problems} chain problem(s)" + (f", {len(bad)} unreadable line(s)" if bad else "")
          + f") -> {_safe(out)}")
    return 0


def _refuse_scan_target(out: str, protected: list[str], policy: str | None = None) -> str | None:
    """Why ``out`` must not be written by ``scan``, or None: a symbolic link, a client configuration (one that
    was read, or any place the source table names, read or not) or the policy file."""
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


def scan_cmd(a, policy_given: bool) -> int:
    """Statically check MCP client configurations. Exit 0 fine, 1 a finding at or above ``--fail-on``,
    2 a usage error (``--run``, an unreadable explicit path, a refused or unwritable output)."""
    from . import scan as sc
    if a.run:
        print("--run is not implemented yet", file=sys.stderr)
        return 2
    pol = None
    if policy_given:
        try:
            pol = Policy.load(a.policy)
        except Exception as exc:     # a policy that does not load must not become a traceback
            print(f"cannot load the policy {_safe(a.policy)}: {type(exc).__name__}"
                  + (f": {_safe(exc)}" if isinstance(exc, (OSError, ValueError)) else ""), file=sys.stderr)
            return 2
    try:
        root = a.root or os.getcwd()
        home = a.home or os.path.expanduser("~")
    except OSError as exc:
        print(f"cannot determine the working directory: {_safe(exc)}", file=sys.stderr)
        return 2
    res = sc.scan(root, home, paths=a.path, clients=a.client, policy=pol)
    if res.usage_errors:
        for m in res.usage_errors:
            print(m, file=sys.stderr)
        return 2
    out = a.out or "-"
    protected = list(res.examined) + [p for p, _ in sc.sources(os.path.abspath(root), os.path.abspath(home), None)]
    pol_path = a.policy if policy_given else None
    if out != "-":
        why = _refuse_scan_target(out, protected, pol_path)
        if why is None and os.path.lexists(out) and not a.force:
            why = "exists (use --force to overwrite it)"
        if why:
            print(f"refusing to write {_safe(out)}: it {why}", file=sys.stderr)
            return 2
    suggestion = None
    if a.suggest_policy:
        sp = a.suggest_policy
        why = _refuse_scan_target(sp, protected, pol_path)
        if why is None and out != "-" and os.path.abspath(out) == os.path.abspath(sp):
            why = "is the report output"
        if why is None and os.path.lexists(sp) and not a.force:
            why = "exists (use --force to overwrite it)"
        if why:
            print(f"refusing to write {_safe(sp)}: it {why}", file=sys.stderr)
            return 2
        try:
            suggestion = sc.suggest_policy(res)
        except Exception as exc:
            print(f"cannot build the policy: {type(exc).__name__}", file=sys.stderr)
            return 2
    if a.format == "json":
        page = sc.render_json(res)
    elif a.format == "sarif":
        page = sc.render_sarif(res, root)
    else:
        page = sc.render_text(res, home)
    data = page.encode("utf-8", "replace")
    if a.suggest_policy:
        try:
            _write_atomic(a.suggest_policy, suggestion[0].encode("utf-8"))
        except OSError as exc:
            print(f"cannot write {_safe(a.suggest_policy)}: {_safe(exc)}", file=sys.stderr)
            return 2
        print(f"policy suggestion: {suggestion[1]} server(s) -> {_safe(a.suggest_policy)}", file=sys.stderr)
    if out == "-":
        try:
            buf = getattr(sys.stdout, "buffer", None)
            if buf is not None:
                sys.stdout.flush()
                buf.write(data)
                buf.flush()
            else:
                sys.stdout.write(page)
                sys.stdout.flush()
        except BrokenPipeError:
            # The reader went away (``| head``): quietly stop; nothing may be written to the dead pipe at exit.
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            except (OSError, ValueError):
                pass
            return 2
    else:
        try:
            _write_atomic(out, data)
        except OSError as exc:
            print(f"cannot write {_safe(out)}: {_safe(exc)}", file=sys.stderr)
            return 2
        print(f"scan: {len(res.findings)} finding(s), {len(res.configs)} config(s) -> {_safe(out)}", file=sys.stderr)
    if not res.configs and res.auto:
        print("no client configuration found", file=sys.stderr)
    return 1 if sc.fails(res, a.fail_on) else 0


def test_cmd(policy: Policy, profile: str) -> int:
    """Gate a policy before you trust it: attack it with the probe (Paper 3). Zero escapes passes."""
    rc = probe(policy, profile)
    if rc == 2:
        print("\nNOT RUN: the probe needs a pinned lock file.")
        return 2
    print("\nPASS: no destination escaped the policy." if rc == 0
          else "\nFAIL: the policy admitted a hostile destination (see above).")
    return rc


def lock(policy: Policy, start_changed: bool = False) -> int:
    """Pin the tool definitions and start commands of the servers. With a lock file, a server whose
    command is new or differs from it is neither started nor pinned unless ``start_changed`` says
    the command was checked. The first lock (no lock file) has nothing to compare with: it starts
    every server, after naming the commands, because pinning is what that run is for."""
    old = LockFile.load(policy.lockfile)
    held = set() if (old is None or start_changed) else \
        {n for n in policy.servers if _cmd_state(policy, old, n) != "ok"}
    for name, srv in policy.servers.items():
        if name not in held:
            print(f"starting {name}: {' '.join(srv.command)}")
    servers = _collect(policy, skip=held)
    data = {name: old.servers[name] for name in policy.servers if old and name in held and name in old.servers}
    data.update({name: {"command": command_fingerprint(argv, env, policy.servers[name].env_passthrough),
                        "tools": {t["name"]: tool_fingerprint(t) for t in tools}}
                 for name, (argv, env, tools) in servers.items()})
    data = {n: data[n] for n in policy.servers if n in data}
    if servers or not held:
        LockFile(data).save(policy.lockfile)
        print(f"Pinned {sum(len(v['tools']) for v in data.values())} tools from {len(data)} servers in {policy.lockfile.name}")
    if held:
        print("Not started and not pinned (command is new or differs from the lock file): " + ", ".join(sorted(held))
              + ". Check the command, then run: lock --start-changed")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcpwarden-gate", description="Policy gateway for the Model Context Protocol")
    p.add_argument("command", choices=["run", "review", "lock", "probe", "approve",
                                        "derive", "test", "export", "evidence", "report", "scan"])
    p.add_argument("--policy", default=None, help="policy file (default gateway.toml; report: the allowlist is only used when given)")
    p.add_argument("--profile", default="default")
    p.add_argument("--verbose", action="store_true", help="echo audit events to stderr")
    p.add_argument("--start-changed", action="store_true",
                   help="review, lock: also start servers whose command is new or differs from the lock file "
                        "(or, without a lock file, review: start them at all)")
    p.add_argument("--once", action="store_true", help="approve: decide one call, then stop")
    p.add_argument("--explain", action="store_true", help="approve: also list foreign destinations")
    p.add_argument("--traces", help="derive/test: benign tool-call trace corpus (JSON)")
    p.add_argument("--meta", help="derive: tool metadata (JSON)")
    p.add_argument("--out", default=None,
                   help="derive/export: output path, or - for stdout (default -); report: HTML file (default mcpwarden-gate-report.html); scan: output file (default -)")
    p.add_argument("--log", help="report: audit log file or directory (default: audit_log of the policy)")
    p.add_argument("--title", default="mcpwarden-gate report", help="report: title of the page")
    p.add_argument("--seal", help="evidence: write a sealed bundle to this path")
    p.add_argument("--verify", help="evidence: verify a sealed bundle at this path")
    p.add_argument("--verify-log", action="store_true",
                   help="evidence: check the audit log's own hash chain (exit 1 on any problem, 2 if there is no log)")
    p.add_argument("--strict", action="store_true", help="evidence --verify-log: warnings (e.g. empty_log) also exit 1")
    p.add_argument("--force", action="store_true",
                   help="evidence --seal: seal even if some log lines are unparsable; scan: overwrite an existing --out or --suggest-policy file (never a client configuration or the policy)")
    p.add_argument("--root", help="scan: project directory (default: current directory)")
    p.add_argument("--home", help="scan: user home directory (default: the real home)")
    p.add_argument("--path", action="append", help="scan: read only this file (repeatable, no automatic search)")
    p.add_argument("--client", action="append", choices=["claude-desktop", "claude-code", "cursor", "vscode", "generic"],
                   help="scan: restrict the search to this client (repeatable)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="scan: output format")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "never"], default="high",
                   help="scan: exit 1 when a finding has this level or higher (default high)")
    p.add_argument("--suggest-policy", help="scan: write a starting gateway.toml (no tools, deny by default) to this path")
    p.add_argument("--run", action="store_true", help="scan: dynamic checks (not implemented yet; exits 2)")
    a = p.parse_args(argv)
    policy_given = a.policy is not None
    a.policy = a.policy or "gateway.toml"
    if sum(map(bool, (a.verify, a.verify_log, a.seal))) > 1:
        p.error("--verify, --verify-log and --seal are separate actions; use one at a time")
    if a.command == "derive":
        return derive_cmd(a.traces, a.meta, a.out or "-")
    if a.command == "evidence" and a.verify:
        return evidence_cmd(None, a.seal, a.verify)   # verify needs only the sealed file
    if a.command == "scan":
        return scan_cmd(a, policy_given)
    if a.command == "report":
        try:
            pol = Policy.load(a.policy) if (policy_given or not a.log) else None
        except (OSError, ValueError) as exc:
            print(f"cannot load the policy {a.policy}: {exc}", file=sys.stderr)
            return 2
        return report_cmd(pol, a.log, a.out or "mcpwarden-gate-report.html", a.title, policy_given)
    policy = Policy.load(a.policy)
    if a.command == "review":
        return review(policy, a.start_changed)
    if a.command == "lock":
        return lock(policy, a.start_changed)
    if a.command == "probe":
        return probe(policy, a.profile)
    if a.command == "approve":
        return approve(policy, a.once, a.explain)
    if a.command == "derive":
        return derive_cmd(a.traces, a.meta, a.out or "-")
    if a.command == "test":
        return test_cmd(policy, a.profile)
    if a.command == "export":
        return export_cmd(policy, a.out or "-")
    if a.command == "evidence":
        return evidence_cmd(policy, a.seal, a.verify, a.verify_log, a.force, a.strict)
    from .gateway import Gateway
    Gateway(policy, a.profile, audit=Audit.for_policy(policy, echo=a.verbose)).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
