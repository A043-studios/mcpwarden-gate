"""install-client: auto-patch Claude Desktop / VS Code / Cursor to route MCP
traffic through the mcpwarden-gate gateway (Roadmap 4.3).

Usage (via __main__):
    mcpwarden-gate install-client [--client {claude-desktop,vscode,cursor,all}]
                                  [--gateway-url URL] [--dry-run]
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple


# ---------------------------------------------------------------------------
# Platform-aware config file locations
# ---------------------------------------------------------------------------

def _appdata() -> str:
    """Return %APPDATA% on Windows, or '' elsewhere."""
    return os.environ.get("APPDATA", "")


def _config_home() -> Path:
    """XDG_CONFIG_HOME or ~/.config."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    if xdg:
        return Path(xdg)
    return Path.home() / ".config"


def _claude_desktop_path() -> Path:
    if sys.platform == "win32":
        return Path(_appdata()) / "Claude" / "claude_desktop_config.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return _config_home() / "Claude" / "claude_desktop_config.json"


def _vscode_settings_path() -> Path:
    if sys.platform == "win32":
        return Path(_appdata()) / "Code" / "User" / "settings.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Code" / "User" / "settings.json"
    return _config_home() / "Code" / "User" / "settings.json"


def _cursor_settings_path() -> Path:
    if sys.platform == "win32":
        return Path(_appdata()) / "Cursor" / "User" / "settings.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Cursor" / "User" / "settings.json"
    return _config_home() / "Cursor" / "User" / "settings.json"


# ---------------------------------------------------------------------------
# Client descriptors
# ---------------------------------------------------------------------------

class ClientSpec(NamedTuple):
    name: str           # human label, e.g. "Claude Desktop"
    key: str            # CLI --client value, e.g. "claude-desktop"
    path_fn: object     # callable() -> Path
    # Where in the JSON the mcpwarden-gate entry lives:
    #   claude-desktop: data["mcpServers"]["mcpwarden-gate"]
    #   vscode/cursor:  data["mcp.servers"]["mcpwarden-gate"]
    servers_key: str    # top-level JSON key


_CLIENTS: list[ClientSpec] = [
    ClientSpec("Claude Desktop", "claude-desktop", _claude_desktop_path, "mcpServers"),
    ClientSpec("VS Code",        "vscode",         _vscode_settings_path, "mcp.servers"),
    ClientSpec("Cursor",         "cursor",         _cursor_settings_path, "mcp.servers"),
]

_CLIENT_BY_KEY: dict[str, ClientSpec] = {c.key: c for c in _CLIENTS}


def _resolve_path(spec: ClientSpec) -> Path:
    """Call the client's path function through the current module so monkeypatching works."""
    import mcpwarden_gate.install_client as _self
    fn = getattr(_self, spec.path_fn.__name__, spec.path_fn)
    return fn()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe(text) -> str:
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii")
        for c in str(text)
    )


def _write_atomic(path: Path, data: bytes) -> None:
    """Write data to path atomically via a temp file (mode 0600)."""
    abs_path = str(path.resolve())
    fd, tmp = tempfile.mkstemp(
        prefix=".mcpwarden-install-",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # Reject symlink at destination
        try:
            import stat as _stat
            st = os.lstat(abs_path)
            if _stat.S_ISLNK(st.st_mode):
                raise OSError(f"refusing to overwrite symlink: {abs_path}")
        except FileNotFoundError:
            pass
        os.replace(tmp, abs_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _diff_lines(old_text: str, new_text: str) -> list[str]:
    """Return unified-diff-style lines (context=3) for display in --dry-run."""
    import difflib
    return list(difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile="current",
        tofile="patched",
        n=3,
    ))


# ---------------------------------------------------------------------------
# Per-client patch logic
# ---------------------------------------------------------------------------

def _patch_claude_desktop(
    path: Path,
    gateway_url: str,
    dry_run: bool,
) -> int:
    """Patch claude_desktop_config.json.  Returns 0 ok, 1 skipped, 2 error."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"  error reading {_safe(path)}: {_safe(exc)}", file=sys.stderr)
        return 2

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"  warning: {_safe(path)} is not valid JSON ({exc}); skipping")
        return 1

    if not isinstance(data, dict):
        print(f"  warning: {_safe(path)} top-level is not an object; skipping")
        return 1

    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        print(f"  warning: mcpServers in {_safe(path)} is not an object; skipping")
        return 1

    entry = {"url": gateway_url, "transport": "http"}

    existing = servers.get("mcpwarden-gate")
    if isinstance(existing, dict) and existing.get("url") == gateway_url:
        print("  already configured, skipping")
        return 0

    servers["mcpwarden-gate"] = entry
    new_text = json.dumps(data, indent=2) + "\n"

    if dry_run:
        for line in _diff_lines(raw, new_text):
            print("  " + line, end="")
        return 0

    # Backup
    bak = Path(str(path) + ".bak")
    try:
        shutil.copy2(str(path), str(bak))
        print(f"  Backup saved: {_safe(path.name)}.bak")
    except OSError as exc:
        print(f"  warning: could not write backup {_safe(bak)}: {_safe(exc)}")

    _write_atomic(path, new_text.encode("utf-8"))
    print(f"  + mcpwarden-gate -> {gateway_url}")
    return 0


def _patch_vscode_like(
    path: Path,
    gateway_url: str,
    dry_run: bool,
) -> int:
    """Patch a VS Code / Cursor settings.json.  Returns 0 ok, 1 skipped, 2 error."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"  error reading {_safe(path)}: {_safe(exc)}", file=sys.stderr)
        return 2

    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        print(f"  warning: {_safe(path)} is not valid JSON ({exc}); skipping")
        return 1

    if not isinstance(data, dict):
        print(f"  warning: {_safe(path)} top-level is not an object; skipping")
        return 1

    mcp_servers = data.setdefault("mcp.servers", {})
    if not isinstance(mcp_servers, dict):
        print(f"  warning: mcp.servers in {_safe(path)} is not an object; skipping")
        return 1

    entry = {"url": gateway_url, "transport": "http"}

    existing = mcp_servers.get("mcpwarden-gate")
    if isinstance(existing, dict) and existing.get("url") == gateway_url:
        print("  already configured, skipping")
        return 0

    mcp_servers["mcpwarden-gate"] = entry
    new_text = json.dumps(data, indent=2) + "\n"

    if dry_run:
        for line in _diff_lines(raw if raw.strip() else "{}", new_text):
            print("  " + line, end="")
        return 0

    # Backup (only when the original file is non-empty)
    if raw.strip():
        bak = Path(str(path) + ".bak")
        try:
            shutil.copy2(str(path), str(bak))
            print(f"  Backup saved: {_safe(path.name)}.bak")
        except OSError as exc:
            print(f"  warning: could not write backup {_safe(bak)}: {_safe(exc)}")

    _write_atomic(path, new_text.encode("utf-8"))
    print(f"  + mcpwarden-gate -> {gateway_url}")
    return 0


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def install_client(
    clients: list[str],
    gateway_url: str,
    dry_run: bool,
) -> int:
    """Patch MCP client config files to route traffic through mcpwarden-gate.

    ``clients`` is a list of client keys (``claude-desktop``, ``vscode``,
    ``cursor``) or ``["all"]``.  Returns 0 on success, non-zero if any
    client failed with an error (skipped clients are not errors).
    """
    if "all" in clients:
        specs = list(_CLIENTS)
    else:
        unknown = [c for c in clients if c not in _CLIENT_BY_KEY]
        if unknown:
            print(f"error: unknown client(s): {', '.join(_safe(c) for c in unknown)}", file=sys.stderr)
            return 2
        specs = [_CLIENT_BY_KEY[c] for c in clients]

    # ── Scan ──────────────────────────────────────────────────────────────
    print("[install-client] Scanning for installed clients...")
    found: list[tuple[ClientSpec, Path]] = []
    not_found: list[ClientSpec] = []

    col = max(len(s.name) for s in specs) + 2

    for spec in specs:
        path: Path = _resolve_path(spec)
        if path.exists():
            label = f"  {spec.name:<{col}} \u2713  found at {_safe(path)}"
            print(label)
            found.append((spec, path))
        else:
            label = f"  {spec.name:<{col}} \u2717  not found"
            print(label)
            not_found.append(spec)

    if not found:
        print("\nNo installed clients found; nothing to patch.")
        return 0

    # ── Patch ─────────────────────────────────────────────────────────────
    errors = 0
    for spec, path in found:
        if dry_run:
            print(f"\n[install-client] Dry-run: {spec.name} ({_safe(path)})")
        else:
            print(f"\n[install-client] Patching {spec.name}...")

        if spec.key == "claude-desktop":
            rc = _patch_claude_desktop(path, gateway_url, dry_run)
        else:
            rc = _patch_vscode_like(path, gateway_url, dry_run)

        if rc == 2:
            errors += 1

    if not dry_run and found:
        print("\nDone. Restart the client(s) to apply changes.")

    return 1 if errors else 0
