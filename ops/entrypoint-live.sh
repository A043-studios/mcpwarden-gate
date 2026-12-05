#!/bin/sh
# mcpwarden-ui live entrypoint — zero-setup start:
#
#  gateway.toml   created as a skeleton when the file does not yet exist.
#  --inbox        added automatically when the gateway has already created
#                 its approvals.key; silently skipped otherwise.
#
# All other arguments are forwarded to mcpwarden-ui unchanged, so the
# docker-compose.live.yml command list only needs to carry --log.

set -e

POLICY=/data/gateway.toml
STATE=/state

# ── gateway.toml ─────────────────────────────────────────────────────────────
if [ ! -f "$POLICY" ]; then
  printf '[gateway]\nowner = ""\negress_allow = []\nmax_calls = 100\nmax_calls_per_tool = 50\ninitial_labels = []\n\n[controls]\npinning = false\nleast_privilege = false\negress = false\nsanitise = false\nflow = false\noutbound_filter = false\ncircuit_breaker = false\napproval = "elicit"\n' \
    > "$POLICY"
  echo "mcpwarden-ui: gateway.toml not found — created skeleton at $POLICY" >&2
fi

# ── inbox ─────────────────────────────────────────────────────────────────────
INBOX_ARGS=""
if [ -f "$STATE/approvals.key" ]; then
  INBOX_ARGS="--inbox --state-dir $STATE"
else
  echo "mcpwarden-ui: $STATE/approvals.key not found — starting without --inbox" >&2
  echo "mcpwarden-ui: run mcpwarden-gate once so it creates the state directory and key," >&2
  echo "mcpwarden-ui: then restart this container to enable the approvals inbox." >&2
fi

# ── hand off to the real binary ───────────────────────────────────────────────
# shellcheck disable=SC2086
exec mcpwarden-ui \
  --bind-in-container \
  --no-open \
  --port 8421 \
  --policy "$POLICY" \
  $INBOX_ARGS \
  "$@"
