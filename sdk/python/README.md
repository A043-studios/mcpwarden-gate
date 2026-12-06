# mcpwarden-client (Python)

Thin stdlib-only client for the [mcpwarden-gate](https://github.com/A043-studios/mcpwarden-gate) HTTP API.
No external dependencies — uses only `urllib.request`.

## Install

```bash
pip install mcpwarden-client
# or directly from source:
pip install ./sdk/python
```

## Quickstart

```python
from mcpwarden import MCPWardenClient, MCPWardenError

client = MCPWardenClient(base_url="http://localhost:4433", token="optional-token")

# Health check
print(client.health())

# List all sessions
sessions = client.sessions()
for s in sessions:
    print(s["id"], s.get("status"))

# Fetch a single session
session = client.session("abc123")

# Read recent audit log entries
entries = client.audit_log(limit=50)

# Read current policy (returns raw TOML string)
policy_toml = client.get_policy()
print(policy_toml)

# Update policy
result = client.set_policy('[gateway]\nallow_all = false\n')
print(result)

# Cost summary
cost = client.cost()
print(cost)

# Gateway stats
stats = client.stats()
print(stats)
```

## Error handling

```python
try:
    client.session("nonexistent")
except MCPWardenError as e:
    print(e.status_code, e)
```

All methods raise `MCPWardenError(message, status_code)` on non-2xx responses.

## Tests

```bash
pytest sdk/python/tests/
```
