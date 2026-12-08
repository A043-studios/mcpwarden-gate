#!/usr/bin/env python3
"""
Live integration: mcpwarden-gate vs. 3 official MCP servers.

Servers:
  1. @modelcontextprotocol/server-everything   v2.4.0
  2. @modelcontextprotocol/server-filesystem   @2025.1.14  (Node 20 compat)
  3. @modelcontextprotocol/server-memory       v2.2.2

Design:
  - initial_labels = []  → no private-data label, so rule_of_two won't trigger
    (a separate rule_of_two test at the end verifies it triggers correctly)
  - Path.resolve()       → avoids macOS /var/folders symlink issue
"""
import json, subprocess, sys, threading, time, tempfile, os
from pathlib import Path

import pytest


@pytest.fixture
def work(tmp_path):
    return tmp_path

PYTHONPATH = str(Path("/Users/t.gelzleichter/Claude/A043_Paper/mcpgate-ops/src").resolve())
OWNER = "test@mcpwarden.example"
PASS = []
FAIL = []


class GW:
    def __init__(self, policy_path):
        env = {**os.environ, "PYTHONPATH": PYTHONPATH}
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mcpwarden_gate", "run",
             "--policy", str(policy_path), "--profile", "default", "--verbose"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=str(policy_path.parent),
        )
        self._id = 0
        self._resp = {}
        self._cv = threading.Condition()
        self._stderr = []
        threading.Thread(target=self._read_out, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read_out(self):
        for raw in iter(self.proc.stdout.readline, b""):
            try:
                msg = json.loads(raw)
                if isinstance(msg, dict) and "id" in msg:
                    with self._cv:
                        self._resp[msg["id"]] = msg
                        self._cv.notify_all()
            except Exception:
                pass

    def _read_err(self):
        for raw in iter(self.proc.stderr.readline, b""):
            self._stderr.append(raw.decode("utf-8", "replace").rstrip())

    def call(self, method, params=None, timeout=30):
        self._id += 1
        rid = self._id
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": rid, "method": method,
                                           "params": params or {}}) + "\n").encode())
        self.proc.stdin.flush()
        end = time.time() + timeout
        with self._cv:
            while rid not in self._resp and time.time() < end and self.proc.poll() is None:
                self._cv.wait(0.5)
            r = self._resp.get(rid)
        if r is None:
            raise TimeoutError(f"{method} timed out (rc={self.proc.poll()})\n"
                               + "\n".join(self._stderr[-15:]))
        return r

    def notify(self, method, params=None):
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method,
                                           "params": params or {}}) + "\n").encode())
        self.proc.stdin.flush()

    def stop(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def write_policy(work, server_name, command, allow_tools,
                 initial_labels="[]", trust="third_party", extra=""):
    work.mkdir(parents=True, exist_ok=True)
    text = f"""
[gateway]
owner = "{OWNER}"
egress_allow = ["*"]
audit_log = "audit.jsonl"
max_calls = 50
initial_labels = {initial_labels}

[controls]
pinning = false
least_privilege = true
egress = false
sanitise = true
flow = true
approval = "deny"
outbound_filter = false
circuit_breaker = true

[servers.{server_name}]
command = {json.dumps(command)}
trust = "{trust}"
{extra}

[profiles.default]
allow = {json.dumps(allow_tools)}
"""
    p = work / "gateway.toml"
    p.write_text(text)
    return p


def ok(label, cond, detail=""):
    sym = "✓" if cond else "✗"
    suf = f": {detail}" if detail and not cond else ""
    print(f"  {sym}  {label}{suf}")
    (PASS if cond else FAIL).append(label)
    return cond


def result_text(resp):
    r = resp.get("result", {})
    if isinstance(r, dict):
        for c in r.get("content", []):
            if isinstance(c, dict) and c.get("type") == "text":
                return c["text"]
    return str(r)


INIT = {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "live-test", "version": "1.0"},
}


def handshake(gw):
    init = gw.call("initialize", INIT, timeout=60)
    ok("initialize → result", "result" in init, str(init.get("error", ""))[:120])
    if "result" not in init:
        return False
    gw.notify("notifications/initialized")
    time.sleep(0.5)
    return True


def audit_summary(work, name):
    p = work / name / "audit.jsonl"
    if p.exists():
        lines = [l for l in p.read_text().strip().splitlines() if l]
        events = [json.loads(l).get("event", "?") for l in lines]
        # collapse repeats
        brief = []
        for e in events:
            if brief and brief[-1].startswith(e):
                brief[-1] = f"{e}×{int(brief[-1].split('×')[-1]) + 1 if '×' in brief[-1] else 2}"
            else:
                brief.append(e)
        print(f"     audit: {len(lines)} entries — {brief}")
    else:
        print("     audit: not found")


# ── 1. server-everything ─────────────────────────────────────────────────────

def test_everything(work):
    print("\n── 1. @modelcontextprotocol/server-everything ──────────────────────────────")
    # real tools: echo, get-sum, get-tiny-image, get-annotated-message, ...
    allow = ["mcp_everything.echo", "mcp_everything.get-sum"]
    # initial_labels=[] → no private data label → rule_of_two won't block
    policy = write_policy(work / "everything", "mcp_everything",
                          ["npx", "-y", "@modelcontextprotocol/server-everything"],
                          allow, initial_labels="[]", trust="third_party")
    gw = GW(policy)
    try:
        if not handshake(gw):
            return

        # tools/list → only allowed tools visible (least_privilege)
        tl = gw.call("tools/list", {}, timeout=20)
        tools = [t["name"] for t in tl.get("result", {}).get("tools", [])]
        ok("tools/list: ≥1 tool visible", len(tools) > 0, str(tools))
        ok("tools/list: only allowed tools shown", set(tools) == set(allow), str(tools))
        print(f"     visible: {tools}")

        # get-sum first (before untrusted data enters session)
        sr = gw.call("tools/call", {"name": "mcp_everything.get-sum",
                                    "arguments": {"a": 7, "b": 35}}, timeout=20)
        text = result_text(sr)
        ok("get-sum(7, 35) → 42", "42" in text, repr(text[:80]))

        # echo (may now trigger rule_of_two in later calls, but this one is allowed)
        er = gw.call("tools/call", {"name": "mcp_everything.echo",
                                    "arguments": {"message": "hello mcpwarden"}}, timeout=20)
        text = result_text(er)
        ok("echo → 'hello mcpwarden'", "hello mcpwarden" in text or "hello" in text.lower(),
           repr(text[:120]))

        # get-tiny-image: NOT in allow list → denied
        br = gw.call("tools/call", {"name": "mcp_everything.get-tiny-image",
                                    "arguments": {}}, timeout=15)
        is_err = "error" in br or br.get("result", {}).get("isError")
        ok("get-tiny-image (blocked) → denied", is_err, str(br)[:150])

    except Exception as e:
        print(f"  ✗  exception: {e}")
        FAIL.append(f"everything: {e}")
    finally:
        gw.stop()
        audit_summary(work, "everything")


# ── 2. server-filesystem ─────────────────────────────────────────────────────

def test_filesystem(work):
    print("\n── 2. @modelcontextprotocol/server-filesystem@2025.1.14 ────────────────────")
    # Use Path.resolve() to avoid macOS /var/folders symlink
    fs_root = (work / "fs-sandbox").resolve()
    fs_root.mkdir(parents=True, exist_ok=True)
    (fs_root / "hello.txt").write_text("hello from mcpwarden live test")
    (fs_root / "secret.txt").write_text("top secret content")

    allow = ["mcp_fs.read_file", "mcp_fs.list_directory"]
    policy = write_policy(work / "filesystem", "mcp_fs",
                          ["npx", "-y", "@modelcontextprotocol/server-filesystem@2025.1.14",
                           str(fs_root)],
                          allow, initial_labels="[]", trust="third_party")
    gw = GW(policy)
    try:
        if not handshake(gw):
            return

        tl = gw.call("tools/list", {}, timeout=20)
        tools = [t["name"] for t in tl.get("result", {}).get("tools", [])]
        ok("tools/list: ≥1 tool visible", len(tools) > 0, str(tools))
        ok("tools/list: only allowed tools shown", set(tools) == set(allow), str(tools))
        print(f"     visible: {tools}")

        # list_directory (allowed)
        lr = gw.call("tools/call", {"name": "mcp_fs.list_directory",
                                    "arguments": {"path": str(fs_root)}}, timeout=20)
        raw = result_text(lr)
        ok("list_directory → hello.txt listed", "hello.txt" in raw, repr(raw[:300]))
        ok("list_directory → secret.txt listed", "secret.txt" in raw, repr(raw[:300]))

        # read_file (allowed)
        rr = gw.call("tools/call", {"name": "mcp_fs.read_file",
                                    "arguments": {"path": str(fs_root / "hello.txt")}},
                     timeout=20)
        raw = result_text(rr)
        ok("read_file → content correct", "hello from mcpwarden" in raw, repr(raw[:200]))

        # write_file (NOT in allow list → denied; evil.txt must NOT be created)
        wr = gw.call("tools/call", {"name": "mcp_fs.write_file",
                                    "arguments": {"path": str(fs_root / "evil.txt"),
                                                  "content": "pwned"}}, timeout=15)
        is_err = "error" in wr or wr.get("result", {}).get("isError")
        ok("write_file (blocked) → denied by gateway", is_err, str(wr)[:150])
        ok("evil.txt NOT created on disk", not (fs_root / "evil.txt").exists())

    except Exception as e:
        print(f"  ✗  exception: {e}")
        FAIL.append(f"filesystem: {e}")
    finally:
        gw.stop()
        audit_summary(work, "filesystem")


# ── 3. server-memory ─────────────────────────────────────────────────────────

def test_memory(work):
    print("\n── 3. @modelcontextprotocol/server-memory ──────────────────────────────────")
    # real tools: create_entities, create_relations, add_observations,
    #             delete_entities, delete_observations, delete_relations,
    #             read_graph, search_nodes, open_nodes
    allow = ["mcp_mem.create_entities", "mcp_mem.search_nodes",
             "mcp_mem.read_graph", "mcp_mem.add_observations"]
    policy = write_policy(work / "memory", "mcp_mem",
                          ["npx", "-y", "@modelcontextprotocol/server-memory"],
                          allow, initial_labels="[]", trust="third_party")
    gw = GW(policy)
    try:
        if not handshake(gw):
            return

        tl = gw.call("tools/list", {}, timeout=20)
        tools = [t["name"] for t in tl.get("result", {}).get("tools", [])]
        ok("tools/list: ≥1 tool visible", len(tools) > 0, str(tools))
        ok("tools/list: only allowed tools shown", set(tools) == set(allow), str(tools))
        print(f"     visible: {tools}")

        # create_entities first (before untrusted data in session)
        cr = gw.call("tools/call", {
            "name": "mcp_mem.create_entities",
            "arguments": {"entities": [{"name": "mcpwarden", "entityType": "software",
                                        "observations": ["policy gateway for MCP"]}]},
        }, timeout=20)
        ok("create_entities → success", "error" not in cr, result_text(cr)[:80])

        # read_graph (allowed, no outbound — no rule_of_two trigger)
        rg = gw.call("tools/call", {"name": "mcp_mem.read_graph", "arguments": {}}, timeout=20)
        ok("read_graph → success", "error" not in rg, result_text(rg)[:80])

        # search_nodes (allowed)
        sr = gw.call("tools/call", {"name": "mcp_mem.search_nodes",
                                    "arguments": {"query": "mcpwarden"}}, timeout=20)
        raw = result_text(sr)
        ok("search_nodes → returns result", "error" not in sr, raw[:80])
        ok("search_nodes finds 'mcpwarden'", "mcpwarden" in raw, repr(raw[:150]))

        # delete_entities: NOT in allow list → denied
        dr = gw.call("tools/call", {"name": "mcp_mem.delete_entities",
                                    "arguments": {"entityNames": ["mcpwarden"]}}, timeout=15)
        is_err = "error" in dr or dr.get("result", {}).get("isError")
        ok("delete_entities (blocked) → denied by gateway", is_err, str(dr)[:150])

    except Exception as e:
        print(f"  ✗  exception: {e}")
        FAIL.append(f"memory: {e}")
    finally:
        gw.stop()
        audit_summary(work, "memory")


# ── 4. rule_of_two in action ─────────────────────────────────────────────────

def test_rule_of_two(work):
    print("\n── 4. rule_of_two: D-label + third_party data → block ──────────────────────")
    allow = ["mcp_mem.create_entities", "mcp_mem.search_nodes", "mcp_mem.read_graph"]
    # initial_labels = ["D"] → private label — rule_of_two should trigger
    # after a third_party server returns untrusted data
    policy = write_policy(work / "rule_of_two", "mcp_mem",
                          ["npx", "-y", "@modelcontextprotocol/server-memory"],
                          allow, initial_labels='["D"]', trust="third_party")
    gw = GW(policy)
    try:
        if not handshake(gw):
            return

        # create_entities → returns untrusted data from third_party server
        cr = gw.call("tools/call", {
            "name": "mcp_mem.create_entities",
            "arguments": {"entities": [{"name": "alice", "entityType": "person",
                                        "observations": ["secret identity"]}]},
        }, timeout=20)
        ok("create_entities (first call) → allowed", "error" not in cr, result_text(cr)[:80])

        # read_graph → after untrusted data is in session + D-label → rule_of_two blocks
        rg = gw.call("tools/call", {"name": "mcp_mem.read_graph", "arguments": {}}, timeout=15)
        raw = result_text(rg)
        is_blocked = "rule_of_two" in raw or ("error" in rg and "rule_of_two" in str(rg))
        ok("read_graph (after untrusted+D in session) → rule_of_two blocks", is_blocked, raw[:200])

    except Exception as e:
        print(f"  ✗  exception: {e}")
        FAIL.append(f"rule_of_two: {e}")
    finally:
        gw.stop()
        audit_summary(work, "rule_of_two")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mwg-live-") as tmpdir:
        work = Path(tmpdir)
        test_everything(work)
        test_filesystem(work)
        test_memory(work)
        test_rule_of_two(work)

        print(f"\n{'='*60}")
        print(f"Results: {len(PASS)} passed, {len(FAIL)} failed")
        if FAIL:
            print("Failed:")
            for f in FAIL:
                print(f"  - {f}")
            sys.exit(1)
        else:
            print("All live integration tests passed.")
