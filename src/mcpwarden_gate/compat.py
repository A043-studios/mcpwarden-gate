"""compat command — check whether the current environment is compatible with a catalog server.

Usage:
    mcpwarden-gate compat <server>

Exit codes:
    0  compatible
    1  not compatible (one or more issues)
    2  usage error (server not found in catalog)
"""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
from pathlib import Path


# ---------------------------------------------------------------------------
# Catalog loading
# ---------------------------------------------------------------------------

_CATALOG_PATH = Path(__file__).parent / "catalog" / "servers.toml"


def load_catalog() -> dict:
    """Load the servers catalog from the bundled TOML file."""
    with open(_CATALOG_PATH, "rb") as fh:
        raw = tomllib.load(fh)
    return raw.get("servers", {})


# ---------------------------------------------------------------------------
# Environment checks
# ---------------------------------------------------------------------------

def _check_node(node_min: int) -> tuple[bool, str]:
    """Return (ok, description_string) for the Node.js version check."""
    try:
        result = subprocess.run(
            ["node", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        raw = result.stdout.strip()          # e.g. "v20.11.0"
        if not raw.startswith("v"):
            return False, f"unrecognised output: {raw!r}"
        major_str = raw.lstrip("v").split(".")[0]
        major = int(major_str)
        ok = major >= node_min
        mark = "\u2713" if ok else "\u2717"
        return ok, f"{raw}  {mark}  (requires \u2265 {node_min})"
    except FileNotFoundError:
        mark = "\u2717"
        return False, f"not installed  {mark}  (requires \u2265 {node_min})"
    except (subprocess.TimeoutExpired, ValueError, OSError) as exc:
        return False, f"error: {exc}"


def _check_env(env_required: list[str]) -> list[tuple[bool, str]]:
    """Return a list of (ok, line) for each required env var."""
    results = []
    for var in env_required:
        ok = var in os.environ
        mark = "\u2713" if ok else "\u2717 not set"
        results.append((ok, f"{var}  {mark}"))
    return results


# ---------------------------------------------------------------------------
# Main compat function
# ---------------------------------------------------------------------------

def compat(server_name: str) -> int:
    """Run compatibility checks for one catalog server.  Returns exit code."""
    catalog = load_catalog()

    if server_name not in catalog:
        known = ", ".join(sorted(catalog))
        print(
            f"[compat] error: server {server_name!r} not found in catalog.\n"
            f"Known servers: {known}",
            file=sys.stderr,
        )
        return 2

    entry = catalog[server_name]
    node_min: int = entry.get("node_min", 18)
    env_required: list[str] = entry.get("env_required", [])

    print(f"[compat] {server_name}")

    issues = 0

    # Node.js check
    node_ok, node_line = _check_node(node_min)
    if not node_ok:
        issues += 1
    print(f"  Node.js:  {node_line}")

    # Env var checks
    if env_required:
        env_results = _check_env(env_required)
        for ev_ok, ev_line in env_results:
            if not ev_ok:
                issues += 1
            print(f"  Env vars: {ev_line}")
    else:
        print("  Env vars: (none required)")

    print()
    if issues == 0:
        print("Status: compatible")
        return 0
    else:
        print(f"Status: not compatible \u2014 {issues} issue(s)")
        return 1
