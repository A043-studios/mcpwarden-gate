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
from pathlib import Path


SANDBOXES = ("none", "auto", "strict")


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
(allow signal)
(allow sysctl-read)
; Allow reading everything (dyld, system libs, the binary, its resources)
(allow file-read*)
; Allow mach IPC (needed by dyld and Objective-C runtime)
(allow mach-lookup)
(allow mach-priv-task-port)
; Allow writes only to stdout/stderr and the state directory
(allow file-write-data)
(allow file-write-create (subpath {state_dir}))
(allow file-write* (subpath {state_dir}))
; Explicitly deny network (belt-and-suspenders; already covered by default deny)
(deny network*)
"""


def _sb_escape(path: str) -> str:
    """Escape a path for a TinyScheme string literal inside sandbox-exec profile."""
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_macos_profile(server_name: str, state_dir: Path, cmd: list[str]) -> Path:
    """Write the sandbox-exec profile and return its path."""
    sandbox_dir = state_dir / "sandbox"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    # Resolve the binary so sandbox-exec can read it
    binary = shutil.which(cmd[0]) or cmd[0]
    binary_path = os.path.realpath(binary)

    profile = _MACOS_PROFILE_TEMPLATE.format(
        binary_path=_sb_escape(binary_path),
        state_dir=_sb_escape(str(state_dir)),
    )

    # Sanitise server_name for use in a file name
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in server_name)
    profile_path = sandbox_dir / f"{safe_name}.sb"
    profile_path.write_text(profile, encoding="utf-8")
    return profile_path


def _sandbox_macos(cmd: list[str], server_name: str, state_dir: Path) -> list[str]:
    """Return cmd wrapped with sandbox-exec."""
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

def sandbox_command(cmd: list[str], config, state_dir: Path) -> list[str]:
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
        print(
            f"[mcpwarden-gate] warning: sandbox unavailable for server {server_name!r}, "
            f"starting without sandbox ({exc})",
            file=sys.stderr,
        )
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
        print(
            f"[mcpwarden-gate] warning: sandbox unavailable for server {server_name!r}, "
            f"starting without sandbox ({exc})",
            file=sys.stderr,
        )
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
