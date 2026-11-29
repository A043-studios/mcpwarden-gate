"""Core findings of review 4b (docs/SPEC-ui.md, "Entscheidungen (Review 4b)"): A9 (a policy that is no regular file),
A10 (masking of start commands), A13 (non-characters), A14b (public names), B2 (server of a quarantined tool),
B7 (a label is never empty). Everything that can hang runs in a child process with a timeout.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import mcpwarden_gate
from mcpwarden_gate import logmodel, scan
from mcpwarden_gate.config import Policy

SRC = Path(mcpwarden_gate.__file__).resolve().parent.parent
ROOT = SRC.parent


def child(code: str, timeout: float = 15.0) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    try:
        return subprocess.run([sys.executable, "-c", textwrap.dedent(code)], capture_output=True, text=True,
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        pytest.fail("hang: the child process did not end")


# --------------------------------------------------------------------------- A9
def test_a9_policy_load_refuses_a_fifo_without_hanging(tmp_path):
    fifo = tmp_path / "gateway.toml"
    os.mkfifo(fifo)
    r = child(f"""
        from mcpwarden_gate.config import Policy
        try:
            Policy.load({str(fifo)!r})
        except (ValueError, OSError) as e:
            print("error:", type(e).__name__, e)
        else:
            print("loaded")
    """)
    assert r.returncode == 0 and "error:" in r.stdout and "regular" in r.stdout, (r.stdout, r.stderr)


def test_a9_policy_load_refuses_a_device_and_a_directory(tmp_path):
    for target in ("/dev/zero", str(tmp_path)):
        r = child(f"""
            import resource
            resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))     # a device must not eat the machine
            from mcpwarden_gate.config import Policy
            try:
                Policy.load({target!r})
            except (ValueError, OSError) as e:
                print("error:", type(e).__name__, e)
            else:
                print("loaded")
        """)
        assert "error:" in r.stdout and "MemoryError" not in r.stdout + r.stderr, (target, r.stdout, r.stderr[-300:])
        assert "regular" in r.stdout.lower() or "directory" in r.stdout.lower(), (target, r.stdout)


def test_a9_policy_load_has_a_size_limit_of_4_mb(tmp_path):
    ok = tmp_path / "ok.toml"
    ok.write_text("[gateway]\n# " + "x" * (3 * 1024 * 1024) + "\n")
    Policy.load(ok)
    big = tmp_path / "big.toml"
    big.write_text("[gateway]\n# " + "x" * (4 * 1024 * 1024 + 1) + "\n")
    with pytest.raises(ValueError, match="(?i)too large"):
        Policy.load(big)


def test_a9_normal_files_and_links_to_them_still_load(tmp_path):
    real = tmp_path / "real.toml"
    real.write_text(Path(ROOT / "gateway.toml").read_text())
    link = tmp_path / "link.toml"
    os.symlink(real, link)
    a, b = Policy.load(real), Policy.load(link)
    assert a.source_sha256 == b.source_sha256 and a.owner == b.owner
    assert Policy.load(ROOT / "gateway.toml").servers


# --------------------------------------------------------------------------- A10
SECRET = "abc123verysecret"


def masked(argv):
    toks = scan.split_command(argv[0]) if argv else []
    full = toks + list(argv[1:])
    rest, _ = scan.resolve(full)
    prog = scan.prog_name(rest[0]) if rest else ""
    out, hits = scan.protect_argv(full, prog, "***", len(toks))
    return out, hits


LEAKS = [
    ["node", "srv.js", "--config", '{"apiKey":"' + SECRET + '"}'],
    ["node", "srv.js", "--config={\"password\": \"" + SECRET + "\"}"],
    ["node", "srv.js", '[{"name":"a","token":"' + SECRET + '"}]'],
    ["node", "srv.js", '{"outer":{"inner":{"client_secret":"' + SECRET + '"}}}'],
    ["node", "srv.js", "-t", SECRET],
    ["node", "srv.js", "-t" + SECRET],
    ["node", "srv.js", "-pSECRET1x"],
    ["node", "srv.js", "-pSECRET"],
    ["mytool", "-t", SECRET],
    ["mytool", "-k", SECRET],
    ["mytool", "-s", SECRET],
    ["mytool", "-P", SECRET],
    ["mytool", "-t" + SECRET],
    ["mytool", "-k" + SECRET],
    ["mytool", "-s" + SECRET],
    ["mytool", "-P" + SECRET],
    ["mytool", "‮--token", SECRET],
    ["mytool", "​--token", SECRET],
    ["mytool", "‮--token=" + SECRET],
    ["mytool", "--​password", SECRET],
    ["mytool", "﻿--api-key=" + SECRET],
    ["mytool", "⁦--secret", SECRET, "⁩"],
    ["mytool", "-​t", SECRET],
]


@pytest.mark.parametrize("argv", LEAKS, ids=[" ".join(a)[:50] for a in LEAKS])
def test_a10_secret_values_are_masked(argv):
    out, hits = masked(argv)
    flat = " ".join(out)
    assert SECRET not in flat and "SECRET1x" not in flat and "pSECRET" not in flat.replace("-p***", ""), out
    assert "***" in flat and hits


FINE = [
    ["node", "srv.js", "--config", '{"port": 8080, "name": "demo", "debug": true}'],
    ["node", "srv.js", '["a", "b", "c"]'],
    ["node", "srv.js", '{"key_count": 5, "tokens_max": 100}'],
    ["node", "srv.js", "{not json at all"],
    ["python", "-m", "server", "--port", "8080", "-p", "myproj"],
    ["ssh", "-p", "22", "host"],
    ["mytool", "-p", "8080"],
    ["mytool", "-t", "30"],
    ["mytool", "-s", "1"],
    ["mytool", "-k", "true"],
    ["mytool", "-P", "5432:5432"],
    ["mytool", "-t", "$TOKEN"],
    ["mytool", "-t", "${TOKEN}"],
    ["mytool", "-s", "/var/run/app.sock"],
    ["docker", "run", "-it", "--rm", "-p", "8080:80", "img"],
    ["docker", "run", "-t", "img"],
    ["npx", "-y", "pkg@1.2.3", "-t"],
    ["npx", "-y", "pkg@1.2.3", "--port", "8080"],
    ["uvx", "mcp-server", "--verbose"],
    ["node", "srv.js", "-t"],
    ["mytool", "--title", "Hello World"],
]


@pytest.mark.parametrize("argv", FINE, ids=[" ".join(a)[:50] for a in FINE])
def test_a10_harmless_arguments_are_left_alone(argv):
    out, hits = masked(argv)
    assert out == list(argv) and not hits


def test_a10_the_flag_is_still_shown_the_value_is_not():
    out, _ = masked(["mytool", "‮--token", SECRET])
    assert out[2] == "***" and out[0] == "mytool"
    out, _ = masked(["node", "srv.js", "--config", '{"apiKey":"' + SECRET + '"}'])
    assert out[:3] == ["node", "srv.js", "--config"] and out[3] == "***"


def test_a10_protect_free_and_scan_profit_too():
    assert SECRET not in scan.protect_free("mytool -t " + SECRET)
    assert SECRET not in scan.protect_free('node srv.js --config {"apiKey":"' + SECRET + '"}')


def test_a10_the_policy_view_uses_it_and_says_it_is_a_heuristic():
    sys.path.insert(0, str(ROOT / "ui" / "src"))
    from mcpwarden_ui import policyview
    prog, start = policyview.masked_start(["node", "srv.js", "--config", '{"apiKey":"' + SECRET + '"}', "-t", SECRET])
    assert SECRET not in " ".join(start)
    src = (ROOT / "ui" / "src" / "mcpwarden_ui" / "policyview.py").read_text()
    assert "nicht alles Unmaskierbare ist verborgen" in src
    static = (ROOT / "ui" / "src" / "mcpwarden_ui" / "static" / "views.js").read_text()
    assert "Heuristik" in static


# --------------------------------------------------------------------------- A13
@pytest.mark.parametrize("ch", ["￾", "￿", "﷐", "﷯", "\U0001fffe", "\U0001ffff", "\U0010fffe",
                                "\U0010ffff", "\U0002fffe"])
def test_a13_non_characters_become_escapes(ch):
    out = logmodel._vis("a" + ch + "b")
    assert ch not in out
    assert f"\\u{ord(ch):04x}" in out or f"\\U{ord(ch):08x}" in out


def test_a13_ordinary_text_is_unchanged():
    for text in ("plain", "ünï©ødé", "日本語", "emoji \U0001f600", "�", ""):
        assert logmodel._vis(text) == text, text


# --------------------------------------------------------------------------- A14b
def test_a14b_public_aliases():
    assert logmodel.visible is logmodel._vis
    assert logmodel.host_allowed is logmodel._host_allowed
    assert "visible" in logmodel.__all__ if hasattr(logmodel, "__all__") else True


# --------------------------------------------------------------------------- B2 / B7
def _model(records):
    return logmodel.build_model(records)


def chain(sid, items):
    import hashlib
    prev, out = "mcpgate-evidence-v1", []
    seq_items = [("session_start", {"policy_sha256": "0" * 64, "lock_sha256": "", "gateway_version": "1",
                                    "protocol_version": "x"})] + items
    for seq, (event, fields) in enumerate(seq_items):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": 1000.0 + seq, "event": event, **fields,
                "profile": "p", "identity": ""}
        d = hashlib.sha256((prev + "\n" + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode("utf-8",
                                                                                                       "surrogatepass")).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


SID = "0123456789abcdef"


def test_b2_the_server_of_a_quarantined_tool_comes_from_its_name():
    """The gateway writes ``tool_quarantined`` with the qualified tool name and ``status``: the server is the part
    before the first dot."""
    m = _model(chain(SID, [("tool_quarantined", {"tool": "weather.get_forecast", "status": "changed"}),
                           ("tool_quarantined", {"tool": "a.b.c", "status": "new"}),
                           ("tool_quarantined", {"tool": "nodot", "status": "new"}),
                           ("tool_quarantined", {"tool": "mail.send", "server": "other", "reason": "definition changed"}),
                           ("server_quarantined", {"server": "weather", "reason": "start command changed"})]))
    q = m["quarantine"]
    assert [x["server"] for x in q] == ["weather", "a", "", "other", "weather"]
    assert q[0]["tool"] == "weather.get_forecast" and q[0]["reason"] == "changed"
    assert q[3]["reason"] == "definition changed"
    assert q[4]["tool"] == "" and q[4]["reason"] == "start command changed"


@pytest.mark.parametrize("name,label", [("", "(ohne Namen)"), (None, "(ohne Namen)"), (123, "(kein Text)"),
                                        (["a"], "(kein Text)"), ({"k": "v"}, "(kein Text)"), (True, "(kein Text)"),
                                        ("weird_new", "weird_new"), ("a‮b", "a\\u202eb")])
def test_b7_a_label_is_never_empty(name, label):
    recs = chain(SID, [("call_allowed", {"tool": "a.b", "control": "", "reason": "", "destinations": [],
                                         "args_sha256": "0" * 16})])
    odd = dict(recs[-1], event=name)
    m = _model(recs[:-1] + [odd])
    ev = m["events"][SID][-1]
    assert ev["label"] == label and ev["group"] == "other"
