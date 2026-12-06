# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

This repository is currently private.  To report a vulnerability, open a
[GitHub Security Advisory](https://github.com/A043-studios/mcpwarden-gate/security/advisories/new)
or send an e-mail to the maintainer listed in `CITATION.cff`.

Include:

- a description of the problem,
- steps to reproduce (command line, policy file, example log if relevant),
- the version or commit SHA you tested against,
- your assessment of severity (can a local attacker read data, escalate
  privileges, bypass a policy control, …?).

**Response timeline:** We aim to acknowledge your report within 3 working days
and to provide an assessment and fix plan within 10 working days.

## Scope

In scope:

- Policy bypass: a blocked tool call gets through, a label is stripped, an
  audit event is suppressed.
- Hash-chain forgery: a modified log passes `evidence --verify-log`.
- Dashboard injection: hostile log content escapes text context and runs as
  script or modifies the DOM in a security-relevant way.
- Authentication or token bypass in the dashboard (host/origin check,
  bearer token, CSRF on the inbox endpoint).
- File-system or state-directory path traversal.
- Denial of service against the gateway or the dashboard that requires only
  local access.

Out of scope (documented limits – see `docs/threat-model.md`):

- An attacker who already has a process running as the same OS user as the
  gateway (the inbox key is on disk, readable to that user).
- Attacks that require the attacker to control the policy file.
- Hash-chain manipulation without an external anchor (Paket D2 is not yet
  implemented).

## Supported versions

We support only the current commit on `main`.  There are no release branches
yet.

## No telemetry

`mcpwarden-gate` and `mcpwarden-ui` collect no data and contact no external
server.  The audit log stays on the machine where the gateway runs.

## Known limits

See `docs/threat-model.md` and the `docs/*-limits.md` files for a complete and
honest list of what the gateway does **not** protect against.
