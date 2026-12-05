"""B5: Sandbox wrapper for stdio upstream servers.

``sandbox_command`` prepends a platform sandbox to a server's command list so that
the subprocess cannot exfiltrate data or write outside the state directory.

Platform support:
- macOS: sandbox-exec (deprecated but still present on 15.x)
- Linux:  bwrap (bubblewrap) if in PATH
- Other:  no sandbox available

The function never modifies ``srv.command``; it returns a new list.
"""

from __future__ import annotations

import os
import sys
import shutil
import threading
from pathlib import Path
from typing import Callable


SANDBOXES = ("none", "auto", "strict")

# Monotonic counter to ensure profile filenames are unique even when two
# servers share the same name or the gateway restarts with the same PID.
_counter_lock = threading.Lock()
_counter = 0


def _next_counter() -> int:
    global _counter
    with _counter_lock:
        _counter += 1
        return _counter


class _UnsupportedPlatform(Exception):
    """Internal sentinel: raised when the current platform has no sandbox implementation."""


class SandboxError(RuntimeError):
    """Raised when sandbox = "strict" and no sandbox is available or the profile
    is invalid.  The gateway must not start the server when this is raised."""


# ─── macOS sandbox-exec ───────────────────────────────────────────────────────

_MACOS_PROFILE_TEMPLATE = """\
(version 1)
(deny default)
; Allow process management
(allow process-exec process-fork)
(allow signal (target self))
(allow sysctl-read)
; Allow metadata reads (stat, getattr, readdir) everywhere — content reads restricted below
(allow file-read-metadata)
; Restrict file content reads to system libraries, tools and the server binary
(allow file-read-data
    (subpath "/usr/lib")
    (subpath "/usr/local")
    (subpath "/System/Library")
    (subpath "/opt/homebrew")
    (subpath "/dev")
    (literal "/")    ; dyld reads "/" at process start (macOS 15); without it no child starts at all
    (literal "/private/etc/localtime")
    (literal "/private/var/db/timezone")
    (subpath {binary_path}))
; Allow writes only to the state directory and a few harmless devices. file-write-data MUST stay filtered: an
; unqualified (allow file-write-data) lets the process overwrite/append/truncate EXISTING files anywhere (R2-3).
; stdout/stderr that are inherited pipes need no rule; /dev/stdout, /dev/stderr and /dev/fd/{{1,2}} cover re-opening them.
(allow file-write-data
    (literal "/dev/null")
    (literal "/dev/stdout")
    (literal "/dev/stderr")
    (literal "/dev/fd/1")
    (literal "/dev/fd/2"))
(allow file-write-create (subpath {state_dir}))
(allow file-write* (subpath {state_dir}))
; Allow mach IPC (needed by dyld and Objective-C runtime)
(allow mach-lookup)
; Explicitly deny network (belt-and-suspenders; already covered by default deny)
(deny network*)
"""


def _sb_validate_path(path: str, label: str) -> None:
    """Validate *path* for use in a TinyScheme string literal.

    Only printable ASCII characters are allowed; newlines, carriage returns and
    double-quotes would break the TinyScheme string literal and allow injection
    of arbitrary sandbox directives.  Raises ``SandboxError`` on violation.
    """
    for ch in path:
        if ch in ('\n', '\r', '"') or not ch.isprintable() or ord(ch) > 127:
            raise SandboxError(
                f"sandbox: {label} contains an invalid character {ch!r} "
                f"(only printable ASCII without newlines or double-quotes is allowed); "
                "refusing to start to prevent profile injection"
            )


def _sb_escape(path: str) -> str:
    """Escape a path for a TinyScheme string literal inside sandbox-exec profile."""
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_macos_profile(server_name: str, state_dir: Path, cmd: list[str]) -> Path:
    """Write the sandbox-exec profile and return its path."""
    state_dir_str = str(state_dir)

    # Validate both paths before inserting them into the TinyScheme profile.
    # A newline or quote in either path would break the profile string literal
    # and allow injection of arbitrary sandbox directives.
    _sb_validate_path(state_dir_str, "state_dir")

    sandbox_dir = state_dir / "sandbox"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    # Resolve the binary so sandbox-exec can restrict reads to its subtree.
    binary = shutil.which(cmd[0]) or cmd[0]
    binary_path = os.path.realpath(binary)
    _sb_validate_path(binary_path, "binary_path")

    profile = _MACOS_PROFILE_TEMPLATE.format(
        binary_path=_sb_escape(binary_path),
        state_dir=_sb_escape(state_dir_str),
    )

    # Include gateway PID and a monotonic counter in the filename so that:
    # - parallel starts of the same server never collide (counter)
    # - profiles from different gateway processes are distinct (PID)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in server_name)
    profile_path = sandbox_dir / f"{safe_name}_{os.getpid()}_{_next_counter()}.sb"
    profile_path.write_text(profile, encoding="utf-8")
    return profile_path


def _sandbox_macos(cmd: list[str], server_name: str, state_dir: Path) -> list[str]:
    """Return cmd wrapped with sandbox-exec.

    Raises ``_UnsupportedPlatform`` if ``/usr/bin/sandbox-exec`` is not present
    so that the caller's auto/strict logic can handle the fallback correctly.
    """
    if not os.path.exists("/usr/bin/sandbox-exec"):
        raise _UnsupportedPlatform(
            "sandbox: /usr/bin/sandbox-exec not found; "
            "sandbox-exec is not available on this system"
        )
    profile_path = _write_macos_profile(server_name, state_dir, cmd)
    return ["/usr/bin/sandbox-exec", "-f", str(profile_path)] + cmd


# ─── Linux bwrap ─────────────────────────────────────────────────────────────

def _sandbox_linux(cmd: list[str], state_dir: Path) -> list[str]:
    """Return cmd wrapped with bwrap."""
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise FileNotFoundError("bwrap not found in PATH")
    return [
        bwrap,
        "--ro-bind", "/", "/",
        "--bind", str(state_dir), str(state_dir),
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--",
    ] + cmd


# ─── Public API ──────────────────────────────────────────────────────────────

def sandbox_command(cmd: list[str], config, state_dir: Path, *,
                    on_fallback: Callable[[str], None] | None = None) -> list[str]:
    """Return *cmd* prefixed with the appropriate sandbox wrapper.

    ``config`` is a ``ServerConfig``; only ``config.sandbox`` and ``config.name``
    are used (kept as a plain object so callers need not import the dataclass).

    Raises ``SandboxError`` when ``config.sandbox == "strict"`` and no sandbox
    is available or the profile cannot be written.  For ``"auto"`` the function
    warns on stderr and returns *cmd* unchanged.
    """
    mode = getattr(config, "sandbox", "none")
    if mode == "none":
        return list(cmd)

    server_name = getattr(config, "name", "server")

    try:
        if sys.platform == "darwin":
            return _sandbox_macos(cmd, server_name, state_dir)
        elif sys.platform.startswith("linux"):
            return _sandbox_linux(cmd, state_dir)
        else:
            raise _UnsupportedPlatform(
                f"sandbox: platform {sys.platform!r} has no supported sandbox implementation"
            )
    except _UnsupportedPlatform as exc:
        if mode == "strict":
            raise SandboxError(str(exc)) from exc
        msg = f"sandbox unavailable for server {server_name!r}, running unsandboxed"
        print(f"[mcpwarden-gate] warning: {msg} ({exc})", file=sys.stderr, flush=True)
        if on_fallback:
            on_fallback(msg)
        return list(cmd)
    except SandboxError:
        raise
    except Exception as exc:
        wrapped = SandboxError(
            f"sandbox: could not build sandbox wrapper for server {server_name!r}: {exc}"
        )
        if mode == "strict":
            raise wrapped from exc
        # auto: warn and fall back to no sandbox
        msg = f"sandbox unavailable for server {server_name!r}, running unsandboxed"
        print(f"[mcpwarden-gate] warning: {msg} ({exc})", file=sys.stderr, flush=True)
        if on_fallback:
            on_fallback(msg)
        return list(cmd)


def sandbox_type(cmd: list[str], config, state_dir: Path) -> str:
    """Return the sandbox type name that would be used for *config*, without
    actually modifying *cmd*.  Returns "sandbox-exec", "bwrap", or "none"."""
    mode = getattr(config, "sandbox", "none")
    if mode == "none":
        return "none"
    if sys.platform == "darwin" and os.path.exists("/usr/bin/sandbox-exec"):
        return "sandbox-exec"
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        return "bwrap"
    return "none"


def sandbox_profile_path(cmd: list[str]) -> Path | None:
    """Return the macOS sandbox-exec profile path embedded in *cmd*, or None.

    When *cmd* starts with ``["/usr/bin/sandbox-exec", "-f", <path>, ...]``
    the profile path is returned so the caller can delete it after the process
    has started (sandbox-exec reads the profile once at launch; the file is not
    needed afterwards).
    """
    if (len(cmd) >= 3
            and cmd[0] == "/usr/bin/sandbox-exec"
            and cmd[1] == "-f"):
        return Path(cmd[2])
    return None
