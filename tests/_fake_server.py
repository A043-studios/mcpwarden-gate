"""A scratch MCP server for the base-review tests (not a test itself).

Configured through the environment so one file can play a well-behaved and a hostile upstream:
  FAKE_TOOLS   path of a JSON file with the tool list
  FAKE_LOG     file that gets one JSON line per request the server received
  FAKE_MARKER  file that is created when the server starts (proves a command was run)
  FAKE_MODE    comma list: cursor, badutf8, idlist, big, notiflood, envdump, die, hugeline
  FAKE_N       size for the "big" and "hugeline" modes
"""

import json
import os
import sys

tools = json.load(open(os.environ["FAKE_TOOLS"]))
log = os.environ.get("FAKE_LOG")
modes = set(filter(None, os.environ.get("FAKE_MODE", "").split(",")))
if os.environ.get("FAKE_MARKER"):
    open(os.environ["FAKE_MARKER"], "w").write("started")
out = sys.stdout.buffer


def emit(obj) -> None:
    out.write((json.dumps(obj) + "\n").encode("utf-8", "surrogatepass"))
    out.flush()


for line in sys.stdin.buffer:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if "id" not in m:
        continue
    meth, p = m["method"], m.get("params") or {}
    if log:
        open(log, "a").write(json.dumps({"method": meth, "params": p}) + "\n")
    if "idlist" in modes:
        emit({"jsonrpc": "2.0", "id": [1], "result": {}})
        out.write(b"\xff\xfe not json\n")
        out.flush()
    if "notiflood" in modes:
        for _ in range(20):
            emit({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    if meth == "initialize":
        r = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "fake"}}
    elif meth == "tools/list":
        r = {"tools": tools}
        if "cursor" in modes:
            r["nextCursor"] = "same"
    elif meth == "tools/call":
        if "die" in modes:
            os._exit(3)
        if "badutf8" in modes:
            out.write(b'{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"\xff\xfe bad"}]}}\n'
                      % m["id"])
            out.flush()
            continue
        if "hugeline" in modes:
            out.write(b'{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"' % m["id"]
                      + b"x" * int(os.environ["FAKE_N"]) + b'"}]}}\n')
            out.flush()
            continue
        text = "ok " + json.dumps(p.get("arguments"))
        if "big" in modes:
            text = "x" * int(os.environ["FAKE_N"])
        if "envdump" in modes:
            text = "SECRET=" + os.environ.get("MY_SECRET", "<none>") + " PATH=" + ("yes" if os.environ.get("PATH") else "no")
        r = {"content": [{"type": "text", "text": text}]}
    else:
        r = {}
    emit({"jsonrpc": "2.0", "id": m["id"], "result": r})
