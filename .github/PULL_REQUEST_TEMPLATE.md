## Summary

<!-- One paragraph describing what this PR does and why. -->

## Changes

-
-

## Test plan

- [ ] `python -m pytest -q` passes locally
- [ ] `mcpwarden-gate review --policy gateway.toml` passes
- [ ] New behaviour is covered by a test (or explain why not)
- [ ] `gateway.toml` changes have been reviewed with `mcpwarden-gate diff`

## Security checklist

- [ ] No new external network calls (gateway contacts no external service)
- [ ] No new secrets in source or test fixtures
- [ ] Audit log emits the right events for new behaviour
- [ ] Threat model in `docs/threat-model.md` is still accurate (or updated)

## Breaking changes

<!-- List any breaking changes to the CLI, policy format, or audit schema, or write "none". -->
