"""Command line.

  python -m mcpwarden_gate run    --policy gateway.toml --profile inbox_summary
  python -m mcpwarden_gate review --policy gateway.toml      show tools, screening hints and drift
  python -m mcpwarden_gate lock   --policy gateway.toml      pin what you just reviewed
  python -m mcpwarden_gate report [--policy P] [--log PATH] [--out report.html] [--title TEXT]
                                                       one self-contained HTML report of the audit log
  python -m mcpwarden_gate approve [--policy P] [--init] [--list] [--once] [--explain]
                                       the person's end of the approvals inbox (approval = "inbox"): read, decide, sign
  python -m mcpwarden_gate scan   [--root DIR] [--home DIR] [--path FILE ...] [--client NAME ...] [--format text|json|sarif]
                           [--out FILE|-] [--fail-on LEVEL] [--policy P] [--suggest-policy FILE] [--force]
                                       static check of MCP client configurations (never starts a server)
  python -m mcpwarden_gate diff   OLD.toml NEW.toml  (or --old OLD --new NEW) [--format text|json|sarif]
                           [--out FILE|-] [--fail-on widening|changed|never] [--force]
                                       what changed between two policy files, and in which direction
  python -m mcpwarden_gate explain --policy P --profile X --tool SERVER.TOOL [--args JSON | --args-file FILE]
                           [--labels U,D] [--calls N] [--calls-tool N] [--schema FILE] [--format text|json]
                                       why a call would be allowed, denied or asked (the gateway's own decision)
  python -m mcpwarden_gate explain --log PATH --event s-<sid>-<seq> [--policy P] [--format text|json]
                                       the same for one row of the audit log
  python -m mcpwarden_gate init   [--policy-out FILE] [--force] [--root DIR] [--home DIR]
                           [--path FILE ...] [--client NAME ...] [--format text|json]
                                       scan client configs, write starter gateway.toml, print next step
  python -m mcpwarden_gate add    <server> --policy P [--yes] [--timeout N]
                                       quarantine-probe one server, show tools, confirm, pin in lockfile
  python -m mcpwarden_gate update <server> --policy P [--yes] [--timeout N] [--format text|json]
                                       re-probe, diff vs lockfile, confirm, re-pin
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

from .audit import Audit
from .config import Policy, policy_warnings
from .http_upstream import HttpUpstream, resolve_headers
from .inbox import InboxError
from .pinning import (LockFile, LockFileError, command_fingerprint, url_fingerprint, screen_description,
                      tool_fingerprint, resource_fingerprint, resource_template_fingerprint, prompt_fingerprint)
from .policy import derive, recipient_fields
from .stdio import Upstream


NO_LOCK = ("no lock file: nothing was started. Check the commands, then run `mcpwarden-gate lock` "
           "(it starts each server once and pins what it finds)")


def _list_safe(up, method: str, key: str) -> list:
    """Call a list method, return items or [] on -32601."""
    from .stdio import RpcError
    try:
        result = up.request(method)
        items = result.get(key, [])
        return [x for x in (items if isinstance(items, list) else []) if isinstance(x, dict)]
    except RpcError as e:
        if e.code == -32601:
            return []
        return []


def _collect(policy: Policy, skip: set[str] = frozenset(),
             audit: "Audit | None" = None) -> dict[str, tuple[list[str], dict, list[dict], list[dict], list[dict], list[dict]]]:
    out = {}
    for name, srv in policy.servers.items():
        if name in skip:
            continue
        if srv.transport == "http":
            result = _collect_http(policy, name, srv, audit=audit)
            if result is not None:
                out[name] = result
        else:
            up = Upstream(name, srv.command, env=srv.env, cwd=str(policy.base_dir),
                          env_passthrough=srv.env_passthrough)
            try:
                up.initialize()
                tools = up.list_tools()
                resources = _list_safe(up, "resources/list", "resources")
                templates = _list_safe(up, "resources/templates/list", "resourceTemplates")
                prompts = _list_safe(up, "prompts/list", "prompts")
                out[name] = (srv.command, srv.env, tools, resources, templates, prompts)
                if audit:
                    from .stdio import PROTOCOL_VERSION
                    audit.log("upstream_connected", server=name, transport="stdio",
                              url_fingerprint="", protocol_version=PROTOCOL_VERSION)
            finally:
                up.close()
    return out


def _collect_http(policy: Policy, name: str, srv, audit: "Audit | None" = None):
    """Connect to one HTTP upstream, probe it, return collected data or None on error.
    Writes upstream_connected / upstream_error to audit if provided."""
    from .sanitize import host_allowed
    from urllib.parse import urlparse as _urlparse

    assert srv.url is not None
    url_fp = url_fingerprint(srv.url)

    # Egress check
    parsed = _urlparse(srv.url)
    host = (parsed.hostname or "").lower()
    if not host_allowed(host, policy.egress_allow):
        if audit:
            audit.log("upstream_error", server=name, transport="http",
                      reason="host_not_allowed", url_fingerprint=url_fp)
        print(f"[mcpwarden-gate] error: server '{_safe(name)}': host {host!r} not in egress_allow",
              file=__import__("sys").stderr)
        return None

    # Resolve env headers
    try:
        resolved_headers = resolve_headers(srv.http_headers, srv.env_passthrough, server_name=name)
    except ValueError as exc:
        if audit:
            audit.log("upstream_error", server=name, transport="http",
                      reason="missing_env_var", url_fingerprint=url_fp)
        print(f"[mcpwarden-gate] error: {_safe(str(exc))}", file=__import__("sys").stderr)
        return None

    up = HttpUpstream(name, srv.url, resolved_headers,
                      tls_verify=srv.tls_verify, timeout=float(srv.http_timeout))
    try:
        up.initialize()
        tools = up.list_tools()
        resources = _list_safe(up, "resources/list", "resources")
        templates = _list_safe(up, "resources/templates/list", "resourceTemplates")
        prompts = _list_safe(up, "prompts/list", "prompts")
        if audit:
            from .stdio import PROTOCOL_VERSION
            pv = up.server_info.get("version", "") or PROTOCOL_VERSION
            audit.log("upstream_connected", server=name, transport="http",
                      url_fingerprint=url_fp, protocol_version=pv,
                      **({"tls_insecure": True} if not srv.tls_verify else {}))
        return ([], srv.env, tools, resources, templates, prompts)
    except Exception as exc:
        reason = str(exc)
        for prefix in ("redirect_blocked", "redirect_loop", "tls_error",
                       "connection_refused", "http_error", "protocol_error"):
            if reason.startswith(prefix):
                reason = prefix
                break
        if audit:
            audit.log("upstream_error", server=name, transport="http",
                      reason=reason, url_fingerprint=url_fp)
        print(f"[mcpwarden-gate] error: server '{_safe(name)}': {_safe(str(exc))}", file=__import__("sys").stderr)
        return None
    finally:
        up.close()


def _cmd_state(policy: Policy, lock: LockFile | None, name: str) -> str:
    """'-' (no lock file), 'NEW', 'CHANGED' or 'ok': the start command/url of a server against the lock."""
    if not lock:
        return "-"
    if name not in lock.servers:
        return "NEW"
    srv = policy.servers[name]
    if srv.transport == "http":
        assert srv.url is not None
        return "ok" if lock.url_ok(name, url_fingerprint(srv.url)) else "CHANGED"
    return "ok" if lock.command_ok(name, command_fingerprint(srv.command, srv.env, srv.env_passthrough)) else "CHANGED"


def _show_warnings(policy: Policy, servers: dict) -> None:
    for line in policy_warnings(policy, {n: [t["name"] for t in tools] for n, (_a, _e, tools, *_) in servers.items()}):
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
    all_names = {t["name"] for _, _, tools, *_ in servers.values() for t in tools}
    drift = 0
    for name, srv in policy.servers.items():
        state = cmd_state(name)
        drift += state in ("NEW", "CHANGED")
        if srv.transport == "http":
            print(f"\n{name}  ({srv.trust})  url: {srv.url}  [{state}]")
        else:
            print(f"\n{name}  ({srv.trust})  command: {' '.join(srv.command)}  [{state}]")
        if name in held:
            print("           not started. Check the command, then run: " + ("lock" if not lock else "review --start-changed"))
            continue
        for t in servers[name][2]:  # index 2 = tools (command, env, tools, resources, templates, prompts)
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
    for name, (_argv, _env, listed, *_rest) in collected.items():
        srv = policy.servers[name]
        for raw in listed:
            qualified = f"{name}.{raw['name']}"
            tools[qualified] = (derive(srv.trust, raw, srv.tools.get(raw["name"]), qualified), raw)
    _show_warnings(policy, collected)
    report = probing.probe(policy, profile, tools)
    print(probing.render(report))
    return 1 if any(f.escape for f in report.findings) else 0


def _tty_safe(text: str) -> str:
    """Text from a request file for a terminal: control, bidi and other invisible characters become ``\\uXXXX``
    (the line breaks of the prompt stay). The gateway made the text safe already; a file can be written by anybody
    who reaches the state directory, so the terminal never trusts it."""
    from .scan import _invisible_det
    return "".join(c if c == "\n" or not _invisible_det(c) else (f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}")
                   for c in str(text))


def _left(seconds: float) -> str:
    n = max(0, int(seconds))
    return f"{n // 60} min {n % 60:02d} s" if n >= 60 else f"{n} s"


MIN_DISPLAY = 1.0          # seconds a request is on screen before the prompt shows and keys are taken


def _print_request(req: dict, now: float, explain: bool) -> None:
    facts = req["form"]["facts"]
    print(f"\n=== request {req['id'][:8]}  expires in {_left(req['expires_ts'] - now)}  session {_tty_safe(req['session_id'])[:8]}")
    # what the call reaches that is not yours comes first, whatever else is on the screen
    for label, key in (("FOREIGN destinations (not on the allowlist)", "foreign"), ("HIDDEN destinations (disguised)", "obfuscated")):
        if facts[key]:
            print(f"!! {label}: " + ", ".join(_tty_safe(h) for h in facts[key]))
    total = facts.get("dest_total", 0)
    if total > 20:
        print(f"!! this call names {total} destinations: check every one or decline")
    print(_tty_safe(req["form"]["message"]))
    labels = " ".join(req["labels_before"]) or "none"
    print(f"labels before the call: {_tty_safe(labels)}")
    if req["preview"]:
        print("arguments (shortened, secrets masked):")
        for name, value in req["preview"].items():
            print(f"  {_tty_safe(name)}: {_tty_safe(value)}")
        if req.get("preview_more"):
            print(f"  ... and {req['preview_more']} more field(s)")
    if explain:
        print("foreign destinations: " + (", ".join(_tty_safe(h) for h in facts["foreign"]) or "none"))
        print("hidden destinations:  " + (", ".join(_tty_safe(h) for h in facts["obfuscated"]) or "none"))
        for d in facts["destinations"]:
            print(f"  [{_tty_safe(d['kind'])}] {_tty_safe(d['host'] or d['effective'])}"
                  + (f"  hidden by {_tty_safe(', '.join(d['flags']))}" if d["flags"] else ""))


def _flush_input() -> None:
    """Throw away what was typed ahead (a terminal only): a key pressed before the request was on screen is no answer."""
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except Exception:       # not a terminal, or no termios (Windows): nothing to flush
        pass


def _ask_person() -> str:
    """One answer at the prompt: exactly ``g``/``grant``, ``d``/``deny``/Enter or ``s``/``skip``; anything else asks
    again. No case folding, no blanks removed: `` g`` and ``G`` are not a grant."""
    while True:
        _flush_input()
        ans = input("[g]rant / [d]eny / [s]kip  (Enter = deny): ")
        if ans in ("", "d", "deny", "g", "grant", "s", "skip"):
            return ans
        print("please answer g, d or s")


def approve(policy: Policy, once: bool = False, explain: bool = False, init: bool = False, list_only: bool = False) -> int:
    """The person's end of the approvals inbox (docs/SPEC-inbox.md, 4): show the open requests of the policy's state
    directory as readable prompts and write signed decisions. The default is to deny; without a terminal it decides
    nothing (exit 3); there is no switch and no environment variable that answers for a person."""
    import time
    from . import inbox as ib
    try:
        state = policy.resolved_state_dir()
    except ib.InboxError as exc:
        print(f"error: {_safe(exc)}", file=sys.stderr)
        return 2
    if init:
        from .gateway import check_state_location
        try:
            check_state_location(policy, state)
            path, created = ib.init_state(state)
        except ib.InboxError as exc:
            print(f"error: {_safe(exc)}", file=sys.stderr)
            return 2
        print(f"state directory ready: {_safe(path)} (rights 0700)")
        print("key: " + ("created (approvals.key, rights 0600; it is never printed)" if created else "exists"))
        if ib.in_git_work_tree(path):
            print("warning: the state directory is inside a git work tree: the key could be committed. Add it to "
                  ".gitignore, or move state_dir out of the repository.", file=sys.stderr)
        return 0
    try:
        ib.prepare_state_dir(state, create=False)
        ib.read_key(state)
    except ib.InboxError as exc:
        print(f"error: {_safe(exc)}", file=sys.stderr)
        return 2
    ib.sweep_stale(state)                  # a gateway that was killed leaves requests (with their preview) behind
    requests, invalid = ib.list_requests(state)
    if invalid:
        print(f"{invalid} unusable file(s) in the inbox ignored")
    if not requests:
        print("No open approvals.")
        return 0
    now = time.time()
    if list_only:
        for r in requests:
            _print_request(r, now, explain)
        return 0
    if not sys.stdin.isatty():
        for r in requests:
            _print_request(r, now, explain)
        print("\nneeds a person: there is no terminal, so nothing was decided. Run `mcpwarden-gate approve` in a terminal "
              "or use `mcpwarden-ui --inbox`.", file=sys.stderr)
        return 3
    decided = 0
    try:
        for r in requests:
            now = time.time()
            if r["expires_ts"] <= now:
                print(f"\nrequest {r['id'][:8]} expired; skipped")
                continue
            _print_request(r, now, explain)
            sys.stdout.flush()
            time.sleep(MIN_DISPLAY)         # time to read before the prompt shows; what was typed meanwhile is dropped
            ans = _ask_person()
            if ans in ("s", "skip"):
                print("  skipped")
                continue
            decision = "grant" if ans in ("g", "grant") else "deny"
            try:
                ib.write_decision(state, r, decision, "cli")      # signs the digest of what is on the screen
            except ib.DecisionError as exc:
                print(f"  not recorded: {exc.code}")
                continue
            decided += 1
            print("  recorded:", "granted" if decision == "grant" else "denied")
            if once:
                break
    except (EOFError, KeyboardInterrupt):
        print("\nstopped; no decision was recorded for the request on screen")
        return 130 if decided == 0 else 0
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
    try:
        records, bad, origins = ev.load_log_ex(policy.audit_log)
    except OSError as exc:
        print(f"cannot read the audit log: {_safe(getattr(exc, 'strerror', None) or type(exc).__name__)}", file=sys.stderr)
        return 2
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


def anchor_cmd(policy: Policy, verify: bool = False, once: bool = False) -> int:
    """External anchoring of the audit log (D2).
    Exit codes: 0 OK, 1 mismatch or failure, 2 no log / no anchor file."""
    from . import anchor as _anchor
    if verify:
        ok, msg = _anchor.verify_anchor(policy)
        print(f"anchor: {'OK' if ok else 'FAIL'} ({msg})")
        if not ok:
            if "no anchor file" in msg or "no audit_log" in msg or "empty" in msg:
                return 2
            return 1
        return 0
    if once:
        ok = _anchor.anchor_once(policy)
        return 0 if ok else 1
    # Loop mode
    _anchor.anchor_loop(policy)
    return 0


def client_cmd(policy_path: str, subcommand: str, name: str = "",
               profile: str = "default", expires: str = "") -> int:
    """G1: manage named clients (add / list / revoke).

    ``policy_path`` is the path to the gateway.toml to modify.
    Returns 0 on success, 1 on error, 2 for usage errors.
    """
    import datetime as _dt
    import re as _re
    import tempfile as _tmp
    from .config import _TOKEN_HASH_PREFIX

    path = Path(policy_path).resolve()
    if not path.exists():
        print(f"error: policy file not found: {path}", file=sys.stderr)
        return 1

    raw_bytes = path.read_bytes()
    raw_text = raw_bytes.decode("utf-8")

    if subcommand == "add":
        if not name:
            print("error: --name is required for client add", file=sys.stderr)
            return 2
        if expires and not _re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires):
            print("error: --expires must be YYYY-MM-DD", file=sys.stderr)
            return 2
        # Generate token: 32 bytes → URL-safe base64 without padding
        import base64 as _b64
        token = _b64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
        token_hash = _TOKEN_HASH_PREFIX + hashlib.sha256(token.encode()).hexdigest()
        expires_line = f'\nexpires = "{expires}"' if expires else ""
        new_block = (
            f'\n[[client]]\nname = "{name}"\ntoken_hash = "{token_hash}"\n'
            f'profile = "{profile}"{expires_line}\nstatus = "active"\n'
        )
        new_text = raw_text + new_block
        # Atomic write
        fd, tmp = _tmp.mkstemp(dir=str(path.parent), prefix=".mcpwarden-client-")
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, new_text.encode("utf-8"))
            os.close(fd)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # Print token ONCE — never stored in plaintext
        print(f"Client '{name}' added.")
        print("Token (shown once — save it now):")
        print(token)
        return 0

    elif subcommand == "list":
        try:
            import tomllib as _toml
        except ModuleNotFoundError:
            import tomli as _toml  # type: ignore[no-redef]
        raw = _toml.loads(raw_text)
        clients = raw.get("client", [])
        if not clients:
            print("No clients configured.")
            return 0
        today = _dt.date.today().isoformat()
        print(f"{'NAME':<20} {'PROFILE':<15} {'EXPIRES':<12} {'STATUS':<10} HASH")
        print("-" * 75)
        for c in clients:
            exp = c.get("expires", "–") or "–"
            status = c.get("status", "active")
            if status == "active" and c.get("expires") and c["expires"] < today:
                status = "expired"
            h = c.get("token_hash", "")
            short_hash = h[:22] + "..." if len(h) > 22 else h
            print(f"{c.get('name',''):<20} {c.get('profile','default'):<15} {exp:<12} {status:<10} {short_hash}")
        return 0

    elif subcommand == "revoke":
        if not name:
            print("error: NAME is required for client revoke", file=sys.stderr)
            return 2
        try:
            import tomllib as _toml
        except ModuleNotFoundError:
            import tomli as _toml  # type: ignore[no-redef]
        raw = _toml.loads(raw_text)
        clients = raw.get("client", [])
        found = any(c.get("name") == name for c in clients)
        if not found:
            print(f"error: client '{name}' not found", file=sys.stderr)
            return 1
        # Simple text replacement: set status = "active" → "revoked" for the named client
        # We rebuild the TOML block by scanning for the [[client]] entry with matching name
        import re as _re2
        # Pattern: find [[client]] block containing name = "NAME" and replace its status
        # We do this conservatively: replace only the first status = "active" in a block containing name
        blocks = _re2.split(r'(\[\[client\]\])', raw_text)
        new_parts = []
        for i, part in enumerate(blocks):
            if part == "[[client]]":
                new_parts.append(part)
                continue
            # Check if next part (after [[client]]) contains our name
            if i > 0 and blocks[i - 1] == "[[client]]" and f'name = "{name}"' in part:
                part = _re2.sub(r'status\s*=\s*"active"', 'status = "revoked"', part, count=1)
                if 'status' not in part:
                    part = part.rstrip() + '\nstatus = "revoked"\n'
            new_parts.append(part)
        new_text = "".join(new_parts)
        fd, tmp = _tmp.mkstemp(dir=str(path.parent), prefix=".mcpwarden-client-")
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, new_text.encode("utf-8"))
            os.close(fd)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        print(f"Client '{name}' revoked.")
        return 0

    else:
        print(f"error: unknown client subcommand '{subcommand}' (use add, list, revoke)", file=sys.stderr)
        return 2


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
    abs_out = os.path.abspath(out)
    fd, tmp = tempfile.mkstemp(prefix=".mcpwarden-gate-report-", suffix=".tmp", dir=os.path.dirname(abs_out))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # K2 fix: reject symlink at destination (TOCTOU window is narrow but explicit)
        try:
            st = os.lstat(abs_out)
            import stat as _stat
            if _stat.S_ISLNK(st.st_mode):
                raise OSError(f"refusing to overwrite symlink: {abs_out}")
        except FileNotFoundError:
            pass  # destination does not exist yet — safe to create
        os.replace(tmp, abs_out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise




def log_prune_cmd(policy: Policy) -> int:
    """G4: Delete rotated audit log segments older than ``audit_retention_days``.

    Safe to run repeatedly. Only deletes segment files (not the active log file).
    Verifies cross-segment chain continuity before deleting (warns if broken).
    Exit 0 when done (even if nothing was deleted), 2 when no log is configured."""
    import time
    from . import evidence as ev
    if policy.audit_log is None or not policy.audit_log.exists():
        print("no audit log configured or log does not exist", file=sys.stderr)
        return 2
    if policy.audit_log.is_dir():
        print("log prune: directory-mode logs do not use segment rotation", file=sys.stderr)
        return 0
    if not policy.audit_retention_days:
        print("log prune: audit_retention_days is not set; nothing to prune", file=sys.stderr)
        return 0
    segments = ev.find_rotated_segments(policy.audit_log)
    if not segments:
        print("log prune: no rotated segments found", file=sys.stderr)
        return 0
    # Verify chain before pruning
    result = ev.verify_rotated_log(policy.audit_log)
    if not result["ok"]:
        for p in result["problems"]:
            print(f"WARNING: chain problem: {p}", file=sys.stderr)
        print("log prune: chain problems found; deleting anyway (problems are pre-existing)", file=sys.stderr)
    cutoff = time.time() - policy.audit_retention_days * 86400
    deleted = 0
    for seg in segments:
        try:
            mtime = seg.stat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            try:
                seg.unlink()
                deleted += 1
                print(f"log prune: deleted {seg.name}")
            except OSError as exc:
                print(f"log prune: cannot delete {seg.name}: {exc}", file=sys.stderr)
    print(f"log prune: {deleted} segment(s) deleted, {len(segments) - deleted} kept")
    return 0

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


def _emit_stdout(page: str, data: bytes) -> int:
    """Write a rendered report to stdout. 0, or 2 when the reader went away (``| head``)."""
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
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 2
    return 0


def _same_file(out: str, p) -> bool:
    if os.path.realpath(p) == os.path.realpath(out):
        return True
    try:
        return os.path.exists(out) and os.path.exists(p) and os.path.samefile(out, p)
    except OSError:
        return False


def _refuse_diff_target(out: str, inputs: list[str], policies=()) -> str | None:
    """Why ``diff`` must not write ``out``, or None: a symbolic link, one of the two policy files, the lock
    file or the audit log of either policy (a log directory: the directory and everything in it). Not even
    ``--force`` lifts this."""
    if os.path.islink(out):
        return "is a symbolic link"
    for p in inputs:
        if _same_file(out, p):
            return f"is one of the policy files ({_safe(os.path.basename(p))})"
    target = os.path.realpath(out)
    for pol in policies:
        for what, p in (("lock file", pol.lockfile), ("audit log", pol.audit_log)):
            if p is not None and _same_file(out, p):
                return f"is the {what} of a policy ({_safe(os.path.basename(p))})"
        log = pol.audit_log
        if log is not None and (pol.audit_log_dir or os.path.isdir(log)):
            root = os.path.realpath(log)
            if target.startswith(root.rstrip(os.sep) + os.sep):
                return f"is inside the audit log directory of a policy ({_safe(os.path.basename(str(log)))})"
    return None


def diff_cmd(a, paths: list[str]) -> int:
    """Compare two policy files. Exit 0 no change reaches ``--fail-on``, 1 one does, 2 an unusable
    input or output."""
    from . import policydiff as pd
    sides, failed = [], False
    for which, path in zip(("old", "new"), paths):
        try:
            sides.append(pd.load_side(path))
        except pd.DiffError as exc:
            print(f"{which} policy: {exc}", file=sys.stderr)
            failed = True
    if failed:
        return 2
    old, new = sides
    out = a.out or "-"
    if out != "-":
        why = _refuse_diff_target(out, paths, [side.policy for side in sides])
        if why is None and os.path.lexists(out) and not a.force:
            why = "exists (use --force to overwrite it)"
        if why:
            print(f"refusing to write {_safe(out)}: it {why}", file=sys.stderr)
            return 2
    try:
        changes = pd.compare(old, new)
        render = {"json": pd.render_json, "sarif": pd.render_sarif}.get(a.format, pd.render_text)
        page = render(old, new, changes)
    except Exception as exc:         # a policy the comparison cannot handle must not become a traceback
        print(f"cannot compare the policies: {type(exc).__name__}", file=sys.stderr)
        return 2
    data = page.encode("utf-8", "replace")
    if out == "-":
        if _emit_stdout(page, data):
            return 2
    else:
        try:
            _write_atomic(out, data)
        except OSError as exc:
            print(f"cannot write {_safe(out)}: {_safe(exc)}", file=sys.stderr)
            return 2
        s = pd.summary(changes)
        print(f"diff: {s['widening']} widening, {s['changed']} changed, {s['narrowing']} narrowing -> {_safe(out)}",
              file=sys.stderr)
    return 1 if pd.fails(changes, a.fail_on) else 0


def explain_cmd(a, policy_given: bool) -> int:
    """Explain a call (dry run, ``--tool``) or a row of the audit log (``--event``). Nothing is written.
    Exit 0 allow (dry run, text) or any successful json/log answer, 1 deny or ask (dry run, text), 2 error."""
    from . import explain as ex
    if a.out:
        print("explain does not write files (--out is not supported)", file=sys.stderr)
        return 2
    if a.format == "sarif":
        print("explain: --format is text or json", file=sys.stderr)
        return 2
    if bool(a.tool) == bool(a.event):
        print("explain needs either --tool SERVER.TOOL (a dry run with --policy and --profile) "
              "or --event ANCHOR (a look-back with --log)", file=sys.stderr)
        return 2
    pol = None
    if policy_given or a.tool:
        try:
            pol = Policy.load(a.policy)
        except Exception as exc:     # a policy that does not load must not become a traceback
            print(f"cannot load the policy {_safe(a.policy)}: {type(exc).__name__}"
                  + (f": {_safe(exc)}" if isinstance(exc, (OSError, ValueError)) else ""), file=sys.stderr)
            return 2
    try:
        if a.event:
            from . import logmodel
            log = a.log or (str(pol.audit_log) if pol is not None and pol.audit_log else None)
            if not log:
                raise ex.ExplainError("--event needs --log (or a policy with an audit_log)")
            if len(a.event) > 200:
                raise ex.ExplainError("the event anchor is too long")
            try:
                model = logmodel.load_model(log, policy=pol)
            except OSError as exc:
                raise ex.ExplainError(f"cannot read the audit log: {_safe(exc.strerror or type(exc).__name__)}") from None
            doc = ex.from_log(model, a.event, pol, a.policy if pol is not None else "")
            rc = 0
        else:
            if a.args is not None and a.args_file is not None:
                raise ex.ExplainError("use --args or --args-file, not both")
            if a.args_file is not None:
                args = ex.parse_json_object(ex.read_small_file(a.args_file, "the arguments file"), "the arguments file")
            else:
                args = ex.parse_json_object(a.args, "--args") if a.args is not None else {}
            schema = None
            if a.schema:
                schema = ex.parse_json_object(ex.read_small_file(a.schema, "the schema file"), "the schema file")
            if (a.calls is not None and a.calls < 0) or (a.calls_tool is not None and a.calls_tool < 0):
                raise ex.ExplainError("--calls and --calls-tool are whole numbers of 0 or more")
            labels = ex.parse_labels(a.labels, pol.initial_labels)
            run = ex.dry_run(pol, a.policy, a.profile, a.tool, args, labels=labels, calls=a.calls or 0,
                             calls_tool=a.calls_tool or 0, schema=schema)
            doc = run.doc
            rc = 0 if run.decision == "allow" else 1
    except ex.ExplainError as exc:
        print(f"explain: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:         # hostile input must not become a traceback
        print(f"explain: cannot explain: {type(exc).__name__}", file=sys.stderr)
        return 2
    page = ex.render_json(doc) if a.format == "json" else ex.render_text(doc)
    if _emit_stdout(page, page.encode("utf-8", "replace")):
        return 2
    return 0 if a.format == "json" else rc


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
    """Pin the tool definitions and start commands/URLs of the servers."""
    old = LockFile.load(policy.lockfile)
    held = set() if (old is None or start_changed) else \
        {n for n in policy.servers if _cmd_state(policy, old, n) != "ok"}
    for name, srv in policy.servers.items():
        if name not in held:
            if srv.transport == "http":
                print(f"connecting {name}: {srv.url}")
            else:
                print(f"starting {name}: {' '.join(srv.command)}")

    # Create audit so upstream_connected/upstream_error events are written
    audit = Audit.for_policy(policy) if policy.audit_log else None

    servers = _collect(policy, skip=held, audit=audit)

    # Check if any HTTP server failed (host_not_allowed → exit 2)
    # _collect_http writes to audit and prints stderr; for mandatory egress failures we exit 2
    failed_http: list[str] = []
    for name, srv in policy.servers.items():
        if srv.transport == "http" and name not in held and name not in servers:
            failed_http.append(name)

    data = {name: old.servers[name] for name in policy.servers if old and name in held and name in old.servers}
    for name, (argv, env, tools, resources, templates, prompts) in servers.items():
        srv = policy.servers[name]
        if srv.transport == "http":
            assert srv.url is not None
            entry: dict = {
                "transport": "http",
                "url_fingerprint": url_fingerprint(srv.url),
                "tools": {t["name"]: tool_fingerprint(t) for t in tools},
            }
        else:
            entry = {
                "command": command_fingerprint(argv, env, policy.servers[name].env_passthrough),
                "tools": {t["name"]: tool_fingerprint(t) for t in tools},
            }
        entry["resources"] = {r["uri"]: resource_fingerprint(r) for r in resources
                               if isinstance(r, dict) and isinstance(r.get("uri"), str)}
        entry["resource_templates"] = {t2["uriTemplate"]: resource_template_fingerprint(t2) for t2 in templates
                                        if isinstance(t2, dict) and isinstance(t2.get("uriTemplate"), str)}
        entry["prompts"] = {p["name"]: prompt_fingerprint(p) for p in prompts
                            if isinstance(p, dict) and isinstance(p.get("name"), str)}
        data[name] = entry

    data = {n: data[n] for n in policy.servers if n in data}
    if servers or not held:
        LockFile(data).save(policy.lockfile)
        print(f"Pinned {sum(len(v['tools']) for v in data.values())} tools from {len(data)} servers in {policy.lockfile.name}")
    if failed_http:
        print("Failed to connect (exit 2): " + ", ".join(_safe(n) for n in sorted(failed_http)), file=__import__("sys").stderr)
        return 2
    if held:
        print("Not started and not pinned (command/url is new or differs from the lock file): " + ", ".join(sorted(held))
              + ". Check the command/url, then run: lock --start-changed")
        return 1
    return 0


# ─── B9: onboarding (init / add / update) ────────────────────────────────────

import re as _re
_SECRET_NAME = _re.compile(
    r"(?i)(key|token|secret|password|passwd|pwd|credential|auth|bearer)")
_SHELL_VAR = _re.compile(r"\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _env_hints(srv) -> list[str]:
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


def _tty_confirm(prompt: str) -> bool:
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


def _probe_server(policy: Policy, name: str, timeout: float) -> "tuple[list[dict], str, list[dict], list[dict], list[dict]] | None":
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


def _show_tools_table(name: str, tools: list[dict], cmd_fp: str) -> None:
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


def _client_snippets(policy_path: str, name: str, srv=None) -> str:
    """Copy-pasteable MCP client config snippets — three separate sections."""
    import json as _json
    abs_policy = os.path.abspath(policy_path)
    safe_name = _safe(name)

    base_entry = {"command": "mcpwarden-gate", "args": ["run", "--policy", abs_policy]}

    # env_passthrough hint (shown only when server declares env_passthrough)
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

    sections = [
        _block(
            "Claude Desktop",
            "~/Library/Application Support/Claude/claude_desktop_config.json  (macOS)\n"
            "  or  %APPDATA%\\Claude\\claude_desktop_config.json  (Windows)",
        ),
        _block(
            "Claude Code  (.mcp.json in project root or ~/.mcp.json globally)",
            "see: https://docs.anthropic.com/claude-code/mcp",
        ),
        _block(
            f"Cursor  ({safe_name})",
            "~/.cursor/mcp.json",
        ),
    ]
    return "\n── Client config snippets (paste into mcpServers / servers) ──" + "".join(sections) + "\n"


def _lock_one(policy: Policy, name: str, tools: list[dict], cmd_fp: str,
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


def init_cmd(a, policy_given: bool) -> int:
    """init: scan client configs, write starter policy, print next step."""
    from . import scan as sc
    policy_out = getattr(a, "policy_out", None) or "gateway.toml"
    try:
        root = getattr(a, "root", None) or os.getcwd()
        home = getattr(a, "home", None) or os.path.expanduser("~")
    except OSError as exc:
        print(f"mcpwarden-gate init: cannot determine working directory: {_safe(exc)}", file=sys.stderr)
        return 2
    pol = None
    if policy_given:
        try:
            pol = Policy.load(a.policy)
        except Exception as exc:
            print(f"mcpwarden-gate init: cannot load policy {_safe(a.policy)}: {type(exc).__name__}",
                  file=sys.stderr)
            return 2
    res = sc.scan(root, home, paths=getattr(a, "path", None),
                  clients=getattr(a, "client", None), policy=pol)
    # Render findings to stdout (never fail on level here)
    if getattr(a, "format", "text") == "json":
        print(sc.render_json(res), end="")
    else:
        print(sc.render_text(res, home), end="")
    if not res.configs:
        print("mcpwarden-gate init: no client configuration found.", file=sys.stderr)
    # Write suggested policy — refuse to overwrite a scanned client config
    protected = list(res.examined) + [p for p, _ in sc.sources(os.path.abspath(root), os.path.abspath(home), None)]
    why = _refuse_scan_target(policy_out, protected)   # already checks symlink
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
    first = next((s["name"] for s in res.servers if s.get("kind") == "stdio"), "<server-name>")
    # Status messages go to stderr when format=json so stdout stays valid JSON.
    status_file = sys.stderr if getattr(a, "format", "text") == "json" else sys.stdout
    print(f"\nmcpwarden-gate init: policy written to {_safe(policy_out)}", file=status_file)
    print(f"Next:  mcpwarden-gate add {_safe(first)} --policy {_safe(policy_out)}", file=status_file)
    return 0


def add_cmd(a, policy: Policy) -> int:
    """add <server>: probe in quarantine, show tools, confirm, pin in lockfile."""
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
        result = _probe_server(policy, name, timeout)
    except Exception as exc:
        print(f"mcpwarden-gate add: could not probe '{_safe(name)}': {_safe(exc)}", file=sys.stderr)
        return 1
    if result is None:
        print(f"mcpwarden-gate add: '{_safe(name)}' not in policy", file=sys.stderr)
        return 2
    tools, cmd_fp, resources, resource_templates, prompts = result
    _show_tools_table(name, tools, cmd_fp)
    hints = _env_hints(policy.servers[name])
    if hints:
        print(f"\nmcpwarden-gate add: '{_safe(name)}' may need env_passthrough for: "
              + ", ".join(_safe(h) for h in hints)
              + "\n  (not set now — the gateway will start but those tools may fail)",
              file=sys.stderr)
    if getattr(a, "yes", False):
        confirmed = True
    else:
        confirmed = _tty_confirm(f"\nPin these {len(tools)} tool(s) for '{_safe(name)}'? [y/N] ")
    if not confirmed:
        print("mcpwarden-gate add: aborted (nothing written).")
        return 1
    rc = _lock_one(policy, name, tools, cmd_fp, resources, resource_templates, prompts)
    if rc != 0:
        return rc
    print(_client_snippets(a.policy, name, srv=policy.servers.get(name)))
    print(f"mcpwarden-gate add: '{_safe(name)}' pinned.")
    print(f"Next:  mcpwarden-gate run --policy {_safe(a.policy)}")
    return 0


def update_cmd(a, policy: Policy) -> int:
    """update <server>: re-probe, diff vs lockfile, confirm, re-pin."""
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
        result = _probe_server(policy, name, timeout)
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
        confirmed = _tty_confirm(f"\nRe-pin '{_safe(name)}' with {len(changes)} change(s)? [y/N] ")
    if not confirmed:
        print("mcpwarden-gate update: aborted (nothing written).")
        return 1
    rc = _lock_one(policy, name, tools, new_cmd_fp, resources, resource_templates, prompts)
    if rc != 0:
        return rc
    print(f"mcpwarden-gate update: '{_safe(name)}' re-pinned.")
    print(f"Next:  mcpwarden-gate run --policy {_safe(a.policy)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    _argv = sys.argv[1:] if argv is None else list(argv)
    if _argv[:1] in (["apply-change"], ["manage-log"]):          # the settings page (docs/SPEC-manage.md 4.5, 5)
        from .manage_cli import main as manage_main
        return manage_main(_argv)
    p = argparse.ArgumentParser(prog="mcpwarden-gate", description="Policy gateway for the Model Context Protocol",
                                usage="mcpwarden-gate <command> [options]   (options per command: mcpwarden-gate <command> --help)")
    p.add_argument("command", choices=["run", "review", "lock", "probe", "approve",
                                        "derive", "test", "export", "evidence", "report", "scan", "diff", "explain",
                                        "init", "add", "update", "hook", "serve", "anchor", "client", "log"])
    p.add_argument("files", nargs="*", help="diff: OLD NEW (two policy files; or use --old and --new)")
    p.add_argument("--policy", default=None, help="policy file (default gateway.toml); report: the allowlist is only used when given")
    p.add_argument("--profile", default="default")
    p.add_argument("--verbose", action="store_true", help="echo audit events to stderr")
    p.add_argument("--start-changed", action="store_true",
                   help="review, lock: also start servers whose command is new or differs from the lock file "
                        "(or, without a lock file, review: start them at all)")
    p.add_argument("--once", action="store_true", help="approve: decide one request, then stop")
    p.add_argument("--explain", action="store_true", help="approve: also list foreign destinations")
    p.add_argument("--init", action="store_true", help="approve: create the state directory (0700) and the key (0600)")
    p.add_argument("--list", action="store_true", help="approve: list the open requests and decide nothing")
    p.add_argument("--traces", help="derive/test: benign tool-call trace corpus (JSON)")
    p.add_argument("--meta", help="derive: tool metadata (JSON)")
    p.add_argument("--out", default=None,
                   help="derive/export: output path, or - for stdout (default -); report: HTML file (default mcpwarden-gate-report.html); scan: output file (default -)")
    p.add_argument("--log", help="report: audit log file or directory (default: audit_log of the policy); explain: the log to look in")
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
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text",
                   help="scan, diff: text, json or sarif; explain: text or json")
    p.add_argument("--fail-on", default=None,
                   help="scan: critical|high|medium|low|info|never, exit 1 when a finding has this level or higher "
                        "(default high); diff: widening|changed|never, exit 1 when a change has this stage or higher "
                        "(default widening)")
    p.add_argument("--old", help="diff: the old policy file (instead of the first positional)")
    p.add_argument("--new", help="diff: the new policy file (instead of the second positional)")
    p.add_argument("--tool", help="explain: SERVER.TOOL of the call to explain (dry run)")
    p.add_argument("--args", help="explain: the call's arguments as a JSON object (values are never printed)")
    p.add_argument("--args-file", help="explain: the call's arguments as a JSON file")
    p.add_argument("--labels", help="explain: labels the session holds before the call, e.g. U,D or none (default: initial_labels)")
    p.add_argument("--calls", type=int, help="explain: calls the session already made (circuit breaker)")
    p.add_argument("--calls-tool", type=int, help="explain: of them, calls to this tool (default 0)")
    p.add_argument("--schema", help="explain: the tool's inputSchema as a JSON file (default: unknown)")
    p.add_argument("--event", help="explain: anchor of a row of the audit log (s-<sid>-<seq>), with --log")
    p.add_argument("--suggest-policy", help="scan: write a starting gateway.toml (no tools, deny by default) to this path")
    p.add_argument("--run", action="store_true", help="scan: dynamic checks (not implemented yet; exits 2)")
    p.add_argument("--yes", action="store_true",
                   help="add, update: skip the confirmation prompt and proceed automatically")
    p.add_argument("--timeout", type=float, default=15.0,
                   help="add, update: seconds to wait for the server to respond (default 15)")
    p.add_argument("--policy-out", default=None, dest="policy_out",
                   help="init: path for the generated gateway.toml (default gateway.toml)")
    p.add_argument("--print-config", action="store_true",
                   help="hook: print a Claude Code settings.json snippet for registering this hook, then exit")
    p.add_argument("--host", default="127.0.0.1",
                   help="serve: bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080,
                   help="serve: bind port (default 8080)")
    p.add_argument("--token", default=None,
                   help="serve: bearer token for authentication (also MCPWARDEN_TOKEN env var)")
    p.add_argument("--max-sessions", type=int, default=None, dest="max_sessions",
                   help="serve: override max concurrent sessions (default: from policy, usually 10)")
    # G1: client subcommand args
    p.add_argument("--client-subcommand", default=None, dest="client_subcommand",
                   choices=["add", "list", "revoke"],
                   help="client: subcommand (add|list|revoke)")
    p.add_argument("--name", default=None, dest="client_name",
                   help="client add/revoke: client name")
    p.add_argument("--client-profile", default=None, dest="client_profile",
                   help="client add: profile to assign (default: default)")
    p.add_argument("--expires", default=None, dest="client_expires",
                   help="client add: expiry date YYYY-MM-DD")
    from .cli_help import maybe_help
    shown = maybe_help(argv, p)              # -h/--help: the overview or the page of one command; no command: the overview
    if shown is not None:
        return shown
    a = p.parse_intermixed_args(argv)
    fail_levels = {"diff": ["widening", "changed", "never"]}.get(
        a.command, ["critical", "high", "medium", "low", "info", "never"])
    if a.fail_on is None:
        a.fail_on = "widening" if a.command == "diff" else "high"
    elif a.fail_on not in fail_levels:
        p.error(f"argument --fail-on: invalid choice: {a.fail_on!r} (choose from {', '.join(fail_levels)})")
    if a.files and a.command not in ("diff", "add", "update", "client", "log"):
        p.error("unrecognized arguments: " + " ".join(a.files))
    policy_given = a.policy is not None
    a.policy = a.policy or "gateway.toml"
    if sum(map(bool, (a.verify, a.verify_log, a.seal))) > 1:
        p.error("--verify, --verify-log and --seal are separate actions; use one at a time")
    if a.command == "derive":
        return derive_cmd(a.traces, a.meta, a.out or "-")
    if a.command == "evidence" and a.verify:
        return evidence_cmd(None, a.seal, a.verify)   # verify needs only the sealed file
    if a.command == "hook":
        from . import hook as _hook
        return _hook.run(a.policy, print_config=a.print_config)
    if a.command == "scan":
        return scan_cmd(a, policy_given)
    if a.command == "diff":
        if (a.old or a.new) and a.files:
            p.error("diff: give the two files either as OLD NEW or with --old and --new, not both")
        paths = [a.old, a.new] if (a.old or a.new) else list(a.files)
        if len(paths) != 2 or not all(paths):
            p.error("diff needs two policy files: diff OLD NEW (or --old OLD --new NEW)")
        return diff_cmd(a, paths)
    if a.command == "explain":
        return explain_cmd(a, policy_given)
    if a.command == "init":
        return init_cmd(a, policy_given)
    if a.command == "report":
        try:
            pol = Policy.load(a.policy) if (policy_given or not a.log) else None
        except (OSError, ValueError) as exc:
            print(f"cannot load the policy {a.policy}: {exc}", file=sys.stderr)
            return 2
        return report_cmd(pol, a.log, a.out or "mcpwarden-gate-report.html", a.title, policy_given)
    try:
        policy = Policy.load(a.policy)
    except Exception as exc:         # a policy that does not load must not become a traceback
        print(f"cannot load the policy {_safe(a.policy)}: {type(exc).__name__}"
              + (f": {_safe(exc)}" if isinstance(exc, (OSError, ValueError)) else ""), file=sys.stderr)
        return 2
    try:
        if a.command == "review":
            return review(policy, a.start_changed)
        if a.command == "lock":
            return lock(policy, a.start_changed)
        if a.command == "probe":
            return probe(policy, a.profile)
    except LockFileError as exc:     # a lock file that must not be read: refuse, never wait or traceback
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.command == "approve":
        return approve(policy, a.once, a.explain, a.init, a.list)
    if a.command == "derive":
        return derive_cmd(a.traces, a.meta, a.out or "-")
    if a.command == "test":
        try:
            return test_cmd(policy, a.profile)
        except LockFileError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if a.command == "export":
        return export_cmd(policy, a.out or "-")
    if a.command == "add":
        return add_cmd(a, policy)
    if a.command == "update":
        return update_cmd(a, policy)
    if a.command == "evidence":
        return evidence_cmd(policy, a.seal, a.verify, a.verify_log, a.force, a.strict)
    if a.command == "serve":
        from .http_server import run_serve
        token = a.token or os.environ.get("MCPWARDEN_TOKEN", "")
        return run_serve(policy, a.profile, a.host, a.port, token, max_sessions=a.max_sessions)
    if a.command == "log":
        # G4: log prune
        sub = (a.files or [""])[0]
        if sub == "prune":
            return log_prune_cmd(policy)
        print(f"unknown log subcommand {sub!r}; use: mcpwarden-gate log prune", file=sys.stderr)
        return 2
    if a.command == "anchor":
        return anchor_cmd(policy, verify=a.verify_log, once=a.once)
    if a.command == "client":
        policy_path = a.policy or "gateway.toml"
        # Subcommand is first positional file arg: mcpwarden-gate client <add|list|revoke> [name]
        files = a.files or []
        sub = files[0] if files else (a.client_subcommand or "")
        if not sub:
            print("usage: mcpwarden-gate client <add|list|revoke> [options]", file=sys.stderr)
            return 2
        # Name: second positional (for revoke) or --name flag
        name = files[1] if len(files) > 1 else (a.client_name or "")
        return client_cmd(policy_path, sub, name=name,
                          profile=a.client_profile or "default",
                          expires=a.client_expires or "")
    from .gateway import Gateway
    # G4: set up audit exporter if configured
    _exporter = None
    if getattr(policy, "audit_export_syslog", False) or getattr(policy, "audit_export_file", ""):
        from .audit_export import AuditExporter
        _exporter = AuditExporter(
            syslog=bool(getattr(policy, "audit_export_syslog", False)),
            file=getattr(policy, "audit_export_file", "") or "",
        )
        _exporter.start()
    audit = Audit.for_policy(policy, echo=a.verbose, exporter=_exporter)
    try:
        audit.check()                # the audit log must be writable and a regular file before anything starts
        gateway = Gateway(policy, a.profile, audit=audit)
    except (LockFileError, InboxError, OSError) as exc:
        print(f"error: {exc if isinstance(exc, (LockFileError, InboxError)) else _safe(exc)}", file=sys.stderr)
        return 2
    if policy.controls.approval == "inbox":
        import signal

        def _terminate(*_a):                 # SIGTERM and SIGHUP end the session the normal way: open requests are removed
            raise SystemExit(143)
        for name in ("SIGTERM", "SIGHUP"):
            try:
                signal.signal(getattr(signal, name), _terminate)
            except (AttributeError, ValueError, OSError):
                pass
    gateway.serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
