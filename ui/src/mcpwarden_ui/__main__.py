"""``mcpwarden-ui`` / ``python -m mcpwarden_ui``: start the local, read-only dashboard (docs/SPEC-ui.md, B1).

    mcpwarden-ui [--policy gateway.toml] [--log PATH] [--port 8421] [--no-open] [--stale-after 300]
                 [--inbox [--state-dir DIR]]

Binds to 127.0.0.1 only. ``--bind-in-container`` binds to 0.0.0.0 instead (requires ``/.dockerenv`` or
``MCPWARDEN_IN_CONTAINER=1``); use it only inside a container whose port mapping is ``127.0.0.1:PORT:PORT``
so the host sees only the loopback address. Prints one line with the URL; the token
is in the fragment (``#t=``), so it never reaches a server log, a Referer header or a proxy. The browser
that is started is NOT given the token (it would stand in the argument list of the starter and in the
browser history) but a one-time code (``#c=``, valid 30 seconds, used once) that the page trades for the
token (``Handoff`` in ``server.py``).
With ``--inbox`` the dashboard is NOT read-only any more: it shows the open requests of the approvals inbox
(docs/SPEC-inbox.md) and one POST endpoint lets a person grant or deny one request (a signed decision file in the
state directory). Without ``--inbox`` nothing changes: only GET and HEAD, no key is read, no state directory is opened.
Exit codes: 0 normal end (Ctrl-C, SIGTERM), 2 for a missing log, a policy that cannot be loaded, a
port that is taken or an unusable argument.
"""

from __future__ import annotations

import argparse
import errno
import os
import secrets
import signal
import sys
import threading
import time
from pathlib import Path

from . import __version__


def _safe(text) -> str:
    """Text for a message on the terminal: control characters shown as escapes."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))


def _mask(token: str) -> str:
    """Return first 8 characters of token followed by ellipsis, to avoid logging full tokens."""
    return token[:8] + "…" if len(token) > 8 else token


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcpwarden-ui", description="Local dashboard for the mcpwarden-gate audit log "
                                "(read-only; with --inbox it also records decisions of the approvals inbox).")
    p.add_argument("--policy", help="policy file (allowlist comparison and the policy view; default log path)")
    p.add_argument("--log", help="audit log: a file or a directory (default: audit_log of the policy)")
    p.add_argument("--port", type=int, default=8421, help="port on 127.0.0.1 (default 8421; 0 picks a free one)")
    p.add_argument("--no-open", action="store_true", help="do not open the browser")
    p.add_argument("--stale-after", type=float, default=300.0, help="seconds after which a session without session_end counts as inactive (default 300)")
    p.add_argument("--inbox", action="store_true",
                   help="also show the open approvals of the inbox and let a person decide them (not read-only any more; "
                        "needs --policy or --state-dir)")
    p.add_argument("--state-dir", help="--inbox: the state directory of the gateway (default: state_dir of the policy)")
    p.add_argument("--manage", action="store_true",
                   help="enable the write layer (propose/apply policy changes, run tools); "
                        "POSIX only; requires --policy and a TTY; the dashboard is NOT read-only any more")
    p.add_argument("--manage-dir", default=None,
                   help="override the manage directory (default: ~/.local/state/mcpwarden-gate/manage/<hash>)")
    p.add_argument("--bind-in-container", action="store_true",
                   help="bind to 0.0.0.0 instead of 127.0.0.1 (container use only; requires /.dockerenv or "
                        "MCPWARDEN_IN_CONTAINER=1; map only 127.0.0.1:PORT:PORT on the host)")
    p.add_argument("--viewer-token", metavar="TOKEN",
                   default=os.environ.get("MCPWARDEN_VIEWER_TOKEN"),
                   help="register this token with viewer role (read-only access; or set MCPWARDEN_VIEWER_TOKEN env var)")
    p.add_argument("--approver-token", metavar="TOKEN",
                   default=os.environ.get("MCPWARDEN_APPROVER_TOKEN"),
                   help="register this token with approver role (viewer + inbox decisions; or set MCPWARDEN_APPROVER_TOKEN env var)")
    p.add_argument("--version", action="version", version=f"mcpwarden-ui {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not 0 <= args.port <= 65535:
        print("mcpwarden-ui: --port must be between 0 and 65535", file=sys.stderr)
        return 2
    if not args.stale_after > 0:
        print("mcpwarden-ui: --stale-after must be greater than 0", file=sys.stderr)
        return 2
    bind_host = "127.0.0.1"
    if args.bind_in_container:
        in_container = Path("/.dockerenv").exists() or os.environ.get("MCPWARDEN_IN_CONTAINER") == "1"
        if not in_container:
            print("mcpwarden-ui: --bind-in-container requires /.dockerenv or MCPWARDEN_IN_CONTAINER=1 "
                  "(do not use this flag outside a container)", file=sys.stderr)
            return 2
        bind_host = "0.0.0.0"
    from mcpwarden_gate.config import Policy

    from . import api, policyview, rbac
    from .server import Handoff, StaticError, UIServer, load_static

    try:                                                          # the build of the interface must match its manifest
        static = load_static()
    except StaticError as exc:
        print(f"mcpwarden-ui: {_safe(exc)}; reinstall the package (or run `npm run build:install` in ui/frontend)",
              file=sys.stderr)
        return 2

    if args.manage and not args.policy:
        print("mcpwarden-ui: --manage needs --policy", file=sys.stderr)
        return 2
    if args.state_dir and not args.inbox:
        print("mcpwarden-ui: --state-dir is only for --inbox", file=sys.stderr)
        return 2
    if args.inbox and not (args.policy or args.state_dir):
        print("mcpwarden-ui: --inbox needs --policy (its state_dir) or --state-dir", file=sys.stderr)
        return 2

    manager = None
    tty_fd = -1
    if args.manage:
        # Platform check
        if os.name != "posix":
            print("mcpwarden-ui: --manage is not supported on Windows", file=sys.stderr)
            return 2
        # Policy required
        if not args.policy:
            print("mcpwarden-ui: --manage requires --policy", file=sys.stderr)
            return 2
        # TTY check
        try:
            tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        except OSError:
            print("mcpwarden-ui: --manage requires a terminal: start in the foreground with a TTY",
                  file=sys.stderr)
            return 2
        # Background check
        try:
            if os.tcgetpgrp(tty_fd) != os.getpgrp():
                os.close(tty_fd)
                print("mcpwarden-ui: --manage must run in the foreground (not background)", file=sys.stderr)
                return 2
        except OSError:
            os.close(tty_fd)
            print("mcpwarden-ui: --manage requires a terminal: start in the foreground with a TTY",
                  file=sys.stderr)
            return 2
        # Resolve manage_dir and open manager
        from mcpwarden_gate.manage import resolve_manage_dir, open_manage, ManageStartError
        try:
            manage_dir = resolve_manage_dir(args.policy, args.manage_dir)
        except ManageStartError as exc:
            os.close(tty_fd)
            print(f"mcpwarden-ui: cannot start manage: {_safe(exc.message)}", file=sys.stderr)
            return 2
        try:
            manager = open_manage(args.policy, manage_dir=manage_dir,
                                  state_dir=args.state_dir if args.inbox else None,
                                  inbox=args.inbox, via="ui")
        except ManageStartError as exc:
            os.close(tty_fd)
            print(f"mcpwarden-ui: cannot start manage: {_safe(exc.message)}", file=sys.stderr)
            return 2

    policy = None
    if args.policy:
        try:
            policy = Policy.load(args.policy)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(f"mcpwarden-ui: cannot load the policy: {_safe(exc)}", file=sys.stderr)
            return 2
        except Exception as exc:                                  # tomllib.TOMLDecodeError and the like
            import tomllib as _tomllib  # noqa: PLC0415
            if isinstance(exc, _tomllib.TOMLDecodeError):
                print(f"mcpwarden-ui: TOML syntax error in {_safe(args.policy)}: {_safe(exc)}", file=sys.stderr)
            else:
                print(f"mcpwarden-ui: cannot load the policy: {type(exc).__name__}: {_safe(exc)}", file=sys.stderr)
            return 2
    log = Path(args.log) if args.log else (policy.audit_log if policy else None)
    if log is None:
        print("mcpwarden-ui: no audit log: give --log, or --policy with an audit_log", file=sys.stderr)
        return 2
    if not log.exists():
        print(f"mcpwarden-ui: audit log not found yet ({_safe(log)}); will show events as they appear",
              file=sys.stderr)
    policy_json = api.dumps(policyview.summarize(policy) if policy else policyview.unknown())
    service = None
    if args.inbox:
        from mcpwarden_gate import inbox as core

        from .inbox import InboxService
        try:
            state = Path(args.state_dir) if args.state_dir else policy.resolved_state_dir()
        except core.InboxError as exc:
            print(f"mcpwarden-ui: the inbox cannot be used: {_safe(exc)}", file=sys.stderr)
            return 2
        service = InboxService(state)
        try:
            service.check()                                       # directory 0700 and ours, key readable with 0600
        except core.InboxError as exc:
            print(f"mcpwarden-ui: the inbox cannot be used: {_safe(exc)}", file=sys.stderr)
            return 2

    config_service = api.ConfigService(Path(args.policy)) if args.policy else None
    token = secrets.token_urlsafe(32)
    registry = rbac.TokenRegistry()
    registry.add(token, "admin")
    if args.viewer_token:
        registry.add(args.viewer_token, "viewer")
    if args.approver_token:
        registry.add(args.approver_token, "approver")
    hub = api.Hub(log, stale_after=args.stale_after, allow=policy.egress_allow if policy else None,
                  policy_path=args.policy)
    handoff = Handoff()
    try:
        server = UIServer(args.port, hub, token, policy_json, handoff, service, static, config_service,
                          registry=registry, bind_host=bind_host, manage=manager, policy=policy)
    except OSError as exc:
        why = "port in use" if exc.errno == errno.EADDRINUSE else _safe(exc.strerror or type(exc).__name__)
        if tty_fd >= 0:
            os.close(tty_fd)
        if manager is not None:
            manager.close()
        print(f"mcpwarden-ui: cannot listen on {bind_host}:{args.port}: {why}", file=sys.stderr)
        return 2

    def stop(*_a) -> None:
        threading.Thread(target=server.shutdown_all, daemon=True).start()

    # The handlers go in BEFORE anything is printed: whoever reads the address may send SIGINT at once, and an
    # interrupt that arrives while the start line is written must end the server quietly, not with a traceback.
    # (A shutdown requested before serve_forever starts makes serve_forever return at once.)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, stop)
        except (ValueError, OSError):
            pass
    # SIGHUP: terminal close (also relevant with --manage)
    try:
        signal.signal(signal.SIGHUP, stop)  # type: ignore[attr-defined]
    except (ValueError, OSError, AttributeError):
        pass
    hub.start()                                                   # reads the log once before the first answer
    display_host = "localhost" if bind_host == "0.0.0.0" else "127.0.0.1"
    if args.manage:
        # With --manage: no token in stdout, no browser open
        print(f"mcpwarden-ui listening on http://127.0.0.1:{server.port}/", flush=True)
        print(f"mcpwarden-ui: --manage is on: this dashboard is NOT read-only; it can change "
              f"{_safe(args.policy)}", file=sys.stderr, flush=True)
        print(f"mcpwarden-ui: manage data in {_safe(manage_dir)}", file=sys.stderr, flush=True)
        print("mcpwarden-ui: press Enter in this terminal for a one-time login link "
              "(valid 30 s, single use)", file=sys.stderr, flush=True)
        tty_file = os.fdopen(tty_fd, "r+", buffering=1)
        tty_fd = -1  # ownership transferred to tty_file
        threading.Thread(target=_login_thread, args=(tty_file, handoff, server.port, stop),
                         daemon=True, name="mcpwarden-ui-login").start()
    else:
        url = f"http://{display_host}:{server.port}/#t={token}"
        print(f"Admin:    {url}", flush=True)
        if args.approver_token:
            print(f"Approver: {_mask(args.approver_token)}  (Bearer token — see startup log for full value or use env var)", flush=True)
        if args.viewer_token:
            print(f"Viewer:   {_mask(args.viewer_token)}    (Bearer token — see startup log for full value or use env var)", flush=True)
        if not args.no_open:                                      # the browser gets a one-time code, not the token
            code_url = f"http://127.0.0.1:{server.port}/#c={handoff.issue()}"
            threading.Thread(target=_open, args=(code_url,), daemon=True).start()
    if service is not None:
        print("mcpwarden-ui: --inbox is on: this dashboard is NOT read-only; it can record decisions on approvals "
              f"({_safe(service.state_dir)})", file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        hub.close()
        if manager is not None:
            manager.close()
        server.server_close()
        if manager is not None:
            manager.close()
    return 0


def _open(url: str) -> None:
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass


def _login_thread(tty_file, handoff, port: int, stop_fn) -> None:
    """Reads Enter presses from /dev/tty and prints one-time login links (spec 1.1 point 4)."""
    _last_code: str | None = None
    _last_time: float = 0.0
    try:
        while True:
            try:
                line = tty_file.readline()
            except (OSError, EOFError, ValueError):
                stop_fn()
                return
            if not line:
                stop_fn()
                return
            now = time.monotonic()
            if _last_code is not None and now - _last_time < 2.0:
                code = _last_code  # re-print same code, do not issue a new one
            else:
                code = handoff.issue()
                _last_code = code
            _last_time = now
            msg = f"mcpwarden-ui: open http://127.0.0.1:{port}/#c={code}  (valid 30 s, single use)\n"
            try:
                tty_file.write(msg)
                tty_file.flush()
            except OSError:
                stop_fn()
                return
    finally:
        try:
            tty_file.close()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
