# Contributing

Thank you for your interest in mcpwarden-gate.

## Development setup

**Python (gateway + dashboard server):**

```sh
python3.11 -m venv .venv
.venv/bin/pip install -e ".[dev]" -e "ui/[dev]"
```

The test suite requires `pytest` and optionally `mcp>=2` (for the interop
tests).  Run all tests (~4 000, ~10 minutes):

```sh
PYTHONPATH=src:ui/src .venv/bin/pytest -q -p no:cacheprovider
```

For a fast partial run (single file or keyword):

```sh
PYTHONPATH=src:ui/src .venv/bin/pytest -q -k "test_audit"
```

**Frontend (React dashboard):**

Requires Node 20+ (CI uses Node 22).

```sh
cd ui/frontend
npm ci --ignore-scripts
npm run ci        # lint, types, vitest, build, licence check
```

The build output is checked in (`ui/src/mcpwarden_ui/static/`).  Run
`npm run build:install` to rebuild it locally.

## Workflow

Each feature or fix follows the same cycle (see `AGENTS.md` for details):

1. **Spec first.** Ambiguities are resolved in the spec file (`docs/dev/SPEC-*.md`),
   not silently in the code.
2. **Builder** implements the spec in `src/` or `ui/`.
3. **Spec-tester** writes tests from the spec only (not by reading the
   implementation).
4. **Merge only when `pytest` is fully green.**
5. **Adversarial reviewer** looks for bypasses, injection, race conditions, and
   spec deviations.  Every finding comes with a reproduction.
6. **Fixer** addresses findings (red tests first).

## Code rules

- No new runtime dependencies in the Python kernel (`src/mcpwarden_gate/`).
- Argument values are never written to the audit log in plain text.
- Fail-closed: an error in a check blocks the call, never passes it.
- Dashboard: read-only by default; the inbox endpoint is the only write path
  and requires token + CSRF + Origin + confirmation.
- New limits must be documented in a `docs/*-limits.md` file.

## Pull requests

- Keep one logical change per PR.
- The PR description should say what the spec says the change does and
  reference the relevant `docs/dev/SPEC-*.md` section.
- `ops/check-local.sh` must pass before merge (GitHub Actions is switched off on purpose; the script runs the same checks locally).
- Security-relevant changes (policy logic, audit log, dashboard auth) need an
  adversarial review comment before merge.

## Questions

Open a GitHub Discussion or contact the maintainer listed in `CITATION.cff`.
