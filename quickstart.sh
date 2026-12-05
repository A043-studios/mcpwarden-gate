#!/usr/bin/env bash
# quickstart.sh — install mcpwarden-gate + mcpwarden-ui and run the interactive demo.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/A043-studios/mcpwarden-gate/main/quickstart.sh | bash
#   # or locally:
#   ./quickstart.sh
#
# What this does:
#   1. Checks Python 3.11+
#   2. Installs mcpwarden-gate + mcpwarden-ui (into a venv if requested)
#   3. Runs the interactive demo (demo/run_demo.py)
#   4. Prints the Claude Desktop snippet for your machine

set -euo pipefail

REPO_URL="https://github.com/A043-studios/mcpwarden-gate"
PYPI_PKG="mcpwarden-gate[ui]"

# ── helpers ───────────────────────────────────────────────────────────────────
green()  { printf '\033[0;32m%s\033[0m\n' "$*"; }
yellow() { printf '\033[0;33m%s\033[0m\n' "$*"; }
red()    { printf '\033[0;31m%s\033[0m\n' "$*" >&2; }
die()    { red "Error: $*"; exit 1; }

# ── 1. Python version check ───────────────────────────────────────────────────
green "==> Checking Python version..."
PYTHON=""
for py in python3 python python3.13 python3.12 python3.11; do
  if command -v "$py" >/dev/null 2>&1; then
    ver=$("$py" -c 'import sys; print(sys.version_info[:2])')
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)' 2>/dev/null; then
      PYTHON="$py"
      break
    fi
  fi
done
[ -n "$PYTHON" ] || die "Python 3.11+ is required. Install it from https://python.org and re-run."
green "   Using $PYTHON ($("$PYTHON" --version))"

# ── 2. Install ────────────────────────────────────────────────────────────────
green "==> Installing $PYPI_PKG ..."
if [ "${MCPWARDEN_NO_VENV:-0}" = "1" ]; then
  "$PYTHON" -m pip install --quiet "$PYPI_PKG"
else
  VENV_DIR="${MCPWARDEN_VENV:-$HOME/.mcpwarden/venv}"
  if [ ! -d "$VENV_DIR" ]; then
    "$PYTHON" -m venv "$VENV_DIR"
    green "   Created venv at $VENV_DIR"
  fi
  "$VENV_DIR/bin/pip" install --quiet --upgrade "$PYPI_PKG"
  GATE="$VENV_DIR/bin/mcpwarden-gate"
  UI="$VENV_DIR/bin/mcpwarden-ui"
  green "   Installed into $VENV_DIR"
fi

GATE="${GATE:-mcpwarden-gate}"
UI="${UI:-mcpwarden-ui}"

# ── 3. Verify ─────────────────────────────────────────────────────────────────
green "==> Installed versions:"
"$GATE" --version 2>/dev/null || "$GATE" --help 2>&1 | head -1
"$UI"   --version 2>/dev/null || "$UI"   --help 2>&1 | head -1

# ── 4. Init (if no gateway.toml in cwd) ───────────────────────────────────────
if [ ! -f gateway.toml ]; then
  green "==> Running 'mcpwarden-gate init' to create gateway.toml..."
  "$GATE" init || yellow "   init found no existing MCP clients — a template gateway.toml was written."
else
  yellow "==> gateway.toml already exists — skipping init."
fi

# ── 5. Claude Desktop snippet ─────────────────────────────────────────────────
GATE_ABS="$(command -v "$GATE" 2>/dev/null || echo "$GATE")"
POLICY_ABS="$(pwd)/gateway.toml"

green ""
green "======================================================================"
green " mcpwarden-gate is ready."
green "======================================================================"
green ""
green "Add this to your Claude Desktop config and restart Claude:"
green ""

case "$(uname -s)" in
  Darwin)  CFG="$HOME/Library/Application Support/Claude/claude_desktop_config.json" ;;
  Linux)   CFG="$HOME/.config/Claude/claude_desktop_config.json" ;;
  MINGW*|MSYS*|CYGWIN*) CFG="$APPDATA/Claude/claude_desktop_config.json" ;;
  *)       CFG="~/.config/Claude/claude_desktop_config.json" ;;
esac

cat <<JSON
{
  "mcpServers": {
    "gateway": {
      "command": "$GATE_ABS",
      "args": ["run", "--policy", "$POLICY_ABS", "--profile", "default"]
    }
  }
}
JSON

green ""
green "Config file location: $CFG"
green ""
green "Next steps:"
green "  mcpwarden-gate add <server> --policy gateway.toml   # pin a server"
green "  mcpwarden-ui --policy gateway.toml                  # open the dashboard"
green "  mcpwarden-gate review --policy gateway.toml         # review tools"
green ""
green "Full docs: $REPO_URL"
