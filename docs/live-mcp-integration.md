# Live MCP Integration Test Results

**Date:** 2026-12-02  
**Node.js:** v20.14.0  
**Test:** `tests/test_live_mcp_servers.py`

## Servers under test

| Server | npm version | Node compat | Status |
|--------|------------|-------------|--------|
| `@modelcontextprotocol/server-everything` | v2.4.0 | 20+ | ✓ |
| `@modelcontextprotocol/server-filesystem` | @2025.1.14 | 20+ | ✓ |
| `@modelcontextprotocol/server-memory` | v2.2.2 | 20+ | ✓ |

> **Note:** `server-filesystem` v2.3.0–v2.4.1 and `@2025.3.28`+ require Node.js ≥24  
> (`getSystemErrorMessage` from `util`). Use `@2025.1.14` on Node 20.

## Results: 25/25 passed

### 1. server-everything

| Check | Result |
|-------|--------|
| initialize handshake | ✓ |
| tools/list filtered to allow list (least_privilege) | ✓ |
| get-sum(7,35) → 42 | ✓ |
| echo → "hello mcpwarden" | ✓ |
| get-tiny-image (not in allow list) → denied | ✓ |

Audit: `session_start → upstream_connected → tool_quarantined×16 → call_allowed×2 → call_blocked → session_end`

**Finding:** `server-everything` advertises 16 tools; with 2 in the allow list, 14 are quarantined
(not hidden from client — `tool_quarantined` is audited). The gateway only forwards the 2 allowed
tools in `tools/list` responses (`least_privilege=true`).

### 2. server-filesystem

| Check | Result |
|-------|--------|
| initialize handshake | ✓ |
| tools/list filtered (11 tools → 2 shown) | ✓ |
| list_directory → hello.txt + secret.txt visible | ✓ |
| read_file → correct content | ✓ |
| write_file (blocked) → denied | ✓ |
| evil.txt NOT created on disk | ✓ |

**Key finding:** The gateway blocks `write_file` *before* it reaches the upstream server —
`evil.txt` does not exist on disk. Policy enforcement is enforced at the gateway, not just audited.

**macOS path note:** `server-filesystem@2025.1.14` requires real (resolved) paths —
`Path.resolve()` needed to avoid macOS `/var/folders` symlink issue.

### 3. server-memory

| Check | Result |
|-------|--------|
| initialize handshake | ✓ |
| tools/list filtered (9 tools → 4 shown) | ✓ |
| create_entities → stored | ✓ |
| read_graph → success | ✓ |
| search_nodes finds created entity | ✓ |
| delete_entities (not in allow list) → denied | ✓ |

### 4. rule_of_two in action

| Check | Result |
|-------|--------|
| create_entities with `initial_labels=["D"]` → first call allowed | ✓ |
| read_graph after first call → `rule_of_two` blocks | ✓ |

**Finding confirmed:** When a session carries private data (`label=D`) and a third_party server
returns untrusted data, subsequent outbound calls are blocked by the `rule_of_two` control.
The error message names the control (`rule_of_two`), making the block transparent to the client.

## Findings during test development

### F1: server-filesystem@2025.1.14 — macOS symlink
`tempfile.TemporaryDirectory()` returns `/var/folders/...` which the server rejects.  
**Fix:** Always use `Path(tmpdir).resolve()` when passing paths to this server.

### F2: rule_of_two with third_party trust + D label
Test policy initially had `initial_labels=["D"]` for all three main test cases.
After the first third_party call, subsequent calls were blocked by rule_of_two — which is
correct security behavior, not a bug. The test was redesigned to use `initial_labels=[]`
for the basic proxy tests and a dedicated `test_rule_of_two` case to verify the control works.

### F3: server-everything tool name: get-sum not add
The server uses hyphenated names (`get-sum`, `get-tiny-image`, `get-annotated-message`).
The gateway passes these through unchanged including the hyphens.
