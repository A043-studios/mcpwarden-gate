#!/usr/bin/env bash
# The checks of .github/workflows/ci.yml in one local run. GitHub Actions is switched off on purpose (HANDOVER.md), so
# THIS is the merge gate: a change is merged when this script ends with "all checks passed" (and the pull request text
# says so, and says which checks were skipped).
#
#   ops/check-local.sh                full run (all tests: roughly 15 to 40 minutes, depends on the machine)
#   ops/check-local.sh --quick        only the test files changed against origin/main (plus a small smoke set) and only
#                                     the parts (frontend, docker) whose files changed; for work in progress
#   ops/check-local.sh --no-docker    skip the container check (also skipped automatically when Docker is not running)
#   ops/check-local.sh --no-frontend  skip the frontend check (also skipped when node/npm are missing)
#
# Environment: PYTHON (interpreter, default: .venv/bin/python, else python3.13/3.12/3.11), BASE (default origin/main).
# Exit code: 0 all run checks passed, 1 at least one failed, 2 the tool setup is unusable.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
quick=0; docker_on=1; frontend_on=1
for a in "$@"; do
  case "$a" in
    --quick) quick=1 ;;
    --no-docker) docker_on=0 ;;
    --no-frontend) frontend_on=0 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $a (try --help)" >&2; exit 2 ;;
  esac
done
BASE="${BASE:-origin/main}"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in "$ROOT/.venv/bin/python" python3.13 python3.12 python3.11; do
    command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null && { PY="$c"; break; }
  done
fi
[ -n "$PY" ] || { echo "no Python >= 3.11 found; set PYTHON=..." >&2; exit 2; }
"$PY" -c 'import pytest, mcp' 2>/dev/null || { echo "$PY needs pytest and mcp: $PY -m pip install pytest 'mcp>=2'" >&2; exit 2; }

git rev-parse --verify -q "$BASE" >/dev/null || { echo "base $BASE not found (git fetch origin)" >&2; exit 2; }
changed="$(git diff --name-only "$BASE"...HEAD 2>/dev/null; git diff --name-only HEAD 2>/dev/null; git ls-files --others --exclude-standard 2>/dev/null)"
touched() { printf '%s\n' "$changed" | grep -qE "$1"; }

declare -a NAMES=() RESULTS=()
record() { NAMES+=("$1"); RESULTS+=("$2"); printf '\n==> %s: %s\n' "$1" "$2"; }
step() {  # step "name" command...   (runs in a subshell so that cd and exports stay inside)
  local name="$1"; shift
  printf '\n==> %s\n' "$name"
  if ( "$@" ); then record "$name" ok; else record "$name" FAIL; fi
}
skip() { record "$1" "skipped ($2)"; }

# ---- 1. python tests
run_tests() {
  export PYTHONDONTWRITEBYTECODE=1
  if [ "$quick" = 1 ]; then
    files="$(printf '%s\n' "$changed" | grep -E '^(tests|ui/tests)/test_.*\.py$' | sort -u | while read -r f; do [ -f "$f" ] && echo "$f"; done)"
    smoke="tests/test_cli_help.py tests/test_rename.py"
    # shellcheck disable=SC2086
    "$PY" -m pytest -q -p no:cacheprovider -x $smoke $files
  else
    "$PY" -m pytest -q -p no:cacheprovider -ra --durations=10
  fi
}
step "python tests$([ "$quick" = 1 ] && echo ' (quick)')" run_tests

# ---- 2. demo, ablation, shipped policy
if [ "$quick" = 0 ] || touched '^(src/|demo/|gateway\.toml)'; then
  step "demo, ablation, shipped policy is reviewable" bash -c "
    set -e; export PYTHONDONTWRITEBYTECODE=1
    '$PY' demo/run_demo.py >/dev/null; '$PY' demo/ablation.py >/dev/null
    PYTHONPATH=src '$PY' -m mcpwarden_gate review --policy gateway.toml >/dev/null"
else skip "demo, ablation, shipped policy" "quick: no related file changed"; fi

# ---- 3. policy diff against the base (must not widen what the policy allows)
policy_diff() {
  if git cat-file -e "$BASE:gateway.toml" 2>/dev/null; then
    tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
    git show "$BASE:gateway.toml" > "$tmp"
    PYTHONPATH=src "$PY" -m mcpwarden_gate diff "$tmp" gateway.toml --fail-on widening
  else
    echo "gateway.toml does not exist on $BASE: nothing to compare"
  fi
}
step "policy diff against $BASE" policy_diff

# ---- 4. frontend
if [ "$frontend_on" = 0 ]; then skip "frontend" "--no-frontend"
elif ! command -v npm >/dev/null 2>&1; then skip "frontend" "npm not installed"
elif [ "$quick" = 1 ] && ! touched '^ui/(frontend/|src/mcpwarden_ui/static/|THIRD_PARTY\.md)'; then skip "frontend" "quick: no frontend file changed"
else
  step "frontend (npm ci, lint, types, tests, build, licenses, THIRD_PARTY, reproducible build)" bash -c "
    set -e; cd ui/frontend
    npm ci --ignore-scripts --no-audit --no-fund
    npm run ci
    npm run build:install
    cd ../..
    git diff --exit-code -- ui/src/mcpwarden_ui/static >/dev/null || { echo 'the checked-in build differs from a rebuild: commit ui/src/mcpwarden_ui/static'; exit 1; }
    test -z \"\$(git status --porcelain -- ui/src/mcpwarden_ui/static)\""
fi

# ---- 5. packaging: a clean install of both packages, the commands, the static files
packaging() {
  env="$(mktemp -d)"; trap 'rm -rf "$env"' EXIT
  "$PY" -m venv "$env/v" && "$env/v/bin/pip" install --quiet . ./ui || return 1
  ( cd "$env" || exit 1
    "$env/v/bin/mcpwarden-gate" --help >/dev/null && "$env/v/bin/mcpwarden-ui" --help >/dev/null && "$env/v/bin/mcpwarden-gate" scan --help >/dev/null || exit 1
    "$env/v/bin/python" - <<'PY' || exit 1
import hashlib, json
import importlib.resources as r
root = r.files("mcpwarden_ui").joinpath("static")
manifest = json.loads(root.joinpath("manifest.json").read_text(encoding="utf-8"))
assert manifest["files"], "empty manifest"
for f in manifest["files"]:
    assert hashlib.sha256(root.joinpath(f["path"]).read_bytes()).hexdigest() == f["sha256"], f["path"]
print("static files present and intact:", len(manifest["files"]))
PY
    : > "$env/empty.jsonl"
    "$env/v/bin/mcpwarden-ui" --log "$env/empty.jsonl" --port 0 --no-open > "$env/ui.out" 2>&1 &
    pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q listening "$env/ui.out" 2>/dev/null && break; sleep 1; done
    ok=1; grep -q listening "$env/ui.out" || ok=0
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    [ "$ok" = 1 ] )
}
if [ "$quick" = 1 ] && ! touched '^(src/|ui/src/|ui/pyproject|pyproject\.toml|MANIFEST)'; then skip "packaging" "quick: no related file changed"
else step "packaging (clean install, commands, static files)" packaging; fi

# ---- 6. container
if [ "$docker_on" = 0 ]; then skip "container" "--no-docker"
elif ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then skip "container" "Docker is not running (colima start)"
elif [ "$quick" = 1 ] && ! touched '^(Dockerfile|\.dockerignore|docker-compose|ops/|src/|ui/src/|ui/pyproject)'; then skip "container" "quick: no related file changed"
else step "container (build, run hardened, check promises)" ./ops/docker-smoke.sh; fi

# ---- summary
printf '\n================ summary ================\n'
bad=0
for i in "${!NAMES[@]}"; do printf '  %-8s %s\n' "${RESULTS[$i]%% *}" "${NAMES[$i]}"; case "${RESULTS[$i]}" in FAIL*) bad=1 ;; esac; done
if [ "$bad" = 1 ]; then echo "SOME CHECKS FAILED"; exit 1; fi
if [ "$quick" = 1 ]; then echo "quick checks passed (NOT the full gate: run without --quick before a merge)"; else echo "all checks passed"; fi
