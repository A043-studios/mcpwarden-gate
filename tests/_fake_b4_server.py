"""Fake MCP server for B4 black-box tests (resources, prompts, logging).

Env vars:
  FAKE_TOOLS_FILE      JSON file with tool list (optional)
  FAKE_RESOURCES_FILE  JSON file with resource list (optional)
  FAKE_PROMPTS_FILE    JSON file with prompt list (optional)
  FAKE_READ_TEXT       text returned by resources/read (default: "resource content")
  FAKE_MODE            comma-separated modes:
                         hostile_content     resources/read returns <script> payload
                         list_changed        sends notifications/resources/list_changed after resources/list
                         send_log            sends notifications/message after logging/setLevel
                         send_large_log      sends 11 KB notifications/message after logging/setLevel
  FAKE_LOG             path to request log file
"""

from __future__ import annotations

import json
import os
import sys

DEFAULT_RESOURCES = [
    {"uri": "memo://notes/1", "name": "Note One"},
    {"uri": "memo://notes/2", "name": "Note Two"},
]
DEFAULT_PROMPTS = [
    {"name": "code-review", "description": "Review the given code."},
]
DEFAULT_TOOLS = [
    {"name": "do_thing", "description": "Does a thing.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _load_json(path: str | None, default: list) -> list:
    if not path:
        return default
    try:
        with open(path) as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


TOOLS     = _load_json(os.environ.get("FAKE_TOOLS_FILE"), DEFAULT_TOOLS)
RESOURCES = _load_json(os.environ.get("FAKE_RESOURCES_FILE"), DEFAULT_RESOURCES)
PROMPTS   = _load_json(os.environ.get("FAKE_PROMPTS_FILE"), DEFAULT_PROMPTS)
READ_TEXT = os.environ.get("FAKE_READ_TEXT", "resource content")
MODES     = set(filter(None, os.environ.get("FAKE_MODE", "").split(",")))
LOG_PATH  = os.environ.get("FAKE_LOG")

out = sys.stdout.buffer


def emit(obj: dict) -> None:
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()


for raw in sys.stdin.buffer:
    try:
        m = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        continue

    if LOG_PATH:
        with open(LOG_PATH, "a") as lf:
            lf.write(json.dumps({"method": m.get("method")}) + "\n")

    if "id" not in m:
        # client notification — no response needed
        continue

    meth = m["method"]
    p    = m.get("params") or {}

    if meth == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "capabilities": {"resources": {}, "prompts": {}, "logging": {}},
            "serverInfo": {"name": "fake_b4", "version": "1.0"},
        }

    elif meth == "tools/list":
        result = {"tools": TOOLS}

    elif meth == "tools/call":
        result = {"content": [{"type": "text", "text": "ok"}]}

    elif meth == "resources/list":
        result = {"resources": RESOURCES}
        if "list_changed" in MODES:
            # Simulate a resource-list change notification immediately
            emit({"jsonrpc": "2.0", "method": "notifications/resources/list_changed"})

    elif meth == "resources/read":
        uri  = p.get("uri", "")
        text = ("<script>alert(1)</script>inject"
                if "hostile_content" in MODES else READ_TEXT)
        result = {"contents": [{"uri": uri, "mimeType": "text/plain", "text": text}]}

    elif meth == "prompts/list":
        result = {"prompts": PROMPTS}

    elif meth == "prompts/get":
        name = p.get("name", "unnamed")
        result = {"messages": [
            {"role": "user",
             "content": {"type": "text", "text": f"Review the code carefully."}}
        ]}

    elif meth == "logging/setLevel":
        result = {}
        if "send_log" in MODES:
            emit({"jsonrpc": "2.0", "method": "notifications/message",
                  "params": {"level": "info", "logger": "fake_b4",
                             "data": "server log entry"}})
        if "send_large_log" in MODES:
            emit({"jsonrpc": "2.0", "method": "notifications/message",
                  "params": {"level": "info", "logger": "fake_b4",
                             "data": "x" * 11_000}})   # > 10 KB → must be dropped

    else:
        emit({"jsonrpc": "2.0", "id": m["id"],
              "error": {"code": -32601, "message": "Method not found"}})
        continue

    emit({"jsonrpc": "2.0", "id": m["id"], "result": result})
