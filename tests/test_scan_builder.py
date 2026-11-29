"""Smoke tests of the builder for ``mcpwarden-gate scan`` (the full suite is written from the spec)."""

from __future__ import annotations

import json
import os

import pytest

from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy

SECRETS = ["supersecretvalue123", "hunter2hunter2", "ghp_abcdefghijklmnop", "abcdef123456"]
CONFIG = """{
  // comment, trailing commas
  "mcpServers": {
    "a": {"command": "npx", "args": ["-y", "pkg@latest", "--token", "supersecretvalue123"],
          "env": {"API_KEY": "hunter2hunter2", "OK": "${X}"}},
    "b\\u001b[31m": {"command": "sudo", "args": ["docker", "run", "--privileged", "img:1.0"]},
    "c": {"url": "http://evil.example/mcp", "headers": {"Authorization": "Bearer abcdef123456"}},
    "d": {"command": "./srv", "args": ["ghp_abcdefghijklmnop"]},
    "e": {"command": 5},
    "f": {"command": "uvx", "args": ["pkg==1.2.3"]},
  },
}
"""


def _run(capsys, *argv):
    rc = main(["scan", *argv])
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


@pytest.fixture
def proj(tmp_path):
    (tmp_path / "home").mkdir()
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / ".mcp.json").write_text(CONFIG)
    return tmp_path


def _args(proj, *extra):
    return ["--root", str(proj / "proj"), "--home", str(proj / "home"), *extra]


def test_findings_and_exit_code(proj, capsys):
    rc, out, _ = _run(capsys, *_args(proj, "--format", "json"))
    doc = json.loads(out)
    ids = {f["id"] for f in doc["findings"]}
    assert {"P001", "P002", "P003", "P004", "P005", "P006", "P007", "P008", "P011", "S002"} - ids == {"P004"}
    assert rc == 1
    assert _run(capsys, *_args(proj, "--fail-on", "never"))[0] == 0


def test_no_secret_in_any_output(proj, capsys, tmp_path):
    pol = tmp_path / "out.toml"
    outs = [_run(capsys, *_args(proj, "--format", f, "--suggest-policy", str(pol), "--force", "--fail-on", "never"))
            for f in ("text", "json", "sarif")]
    blob = "".join(o + e for _, o, e in outs) + pol.read_text()
    for s in SECRETS:
        assert s not in blob and s[:6] not in blob


def test_terminal_injection_and_determinism(proj, capsys):
    rc1, o1, _ = _run(capsys, *_args(proj, "--fail-on", "never"))
    _, o2, _ = _run(capsys, *_args(proj, "--fail-on", "never"))
    assert o1 == o2 and "\x1b" not in o1 and "\\u001b" in o1


def test_policy_roundtrip(proj, capsys, tmp_path):
    pol = tmp_path / "gateway.toml"
    rc, _, _ = _run(capsys, *_args(proj, "--suggest-policy", str(pol), "--fail-on", "never"))
    assert rc == 0
    loaded = Policy.load(pol)
    assert loaded.servers["f"].command == ["uvx", "pkg==1.2.3"]
    assert loaded.profiles["default"] == set()
    assert _run(capsys, *_args(proj, "--suggest-policy", str(pol)))[0] == 2      # exists, no --force
    rc, out, _ = _run(capsys, *_args(proj, "--policy", str(pol), "--format", "json", "--fail-on", "never"))
    assert not [f for f in json.loads(out)["findings"] if f["id"] == "P009"]


def test_refuses_to_overwrite_a_config(proj, capsys):
    cfg = proj / "proj" / ".mcp.json"
    assert _run(capsys, *_args(proj, "--out", str(cfg)))[0] == 2
    assert _run(capsys, *_args(proj, "--suggest-policy", str(cfg), "--force"))[0] == 2
    assert cfg.read_text() == CONFIG


def test_run_flag_starts_nothing(proj, capsys, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("process started"))
    rc, _, err = _run(capsys, *_args(proj, "--run"))
    assert rc == 2 and "--run is not implemented yet" in err


def test_hostile_files(tmp_path, capsys):
    root, home = tmp_path / "p", tmp_path / "h"
    root.mkdir()
    home.mkdir()
    (root / ".mcp.json").write_text("[" * 100 + "]" * 100)
    (home / ".claude.json").write_bytes(b"\xef\xbb\xbf" + b'{"mcpServers": {"x": {"command": "a", "command": "b"}, "n": NaN}}')
    (home / ".cursor").mkdir()
    os.mkfifo(home / ".cursor" / "mcp.json")
    (root / ".vscode").mkdir()
    (root / ".vscode" / "mcp.json").write_bytes(b"\xff\xfe\x00")
    os.symlink(root / ".vscode" / "loop.json", root / ".vscode" / "loop.json")
    rc, out, err = _run(capsys, "--root", str(root), "--home", str(home), "--format", "json", "--fail-on", "never")
    doc = json.loads(out)
    assert rc == 0 and "Traceback" not in err
    status = {os.path.basename(os.path.dirname(c["path"])) + "/" + os.path.basename(c["path"]): c["status"] for c in doc["configs"]}
    assert status[f"{root.name}/.mcp.json"] == "too_deep" and status[".cursor/mcp.json"] == "unreadable"
    assert status[".vscode/mcp.json"] == "invalid"


def test_explicit_missing_path_and_empty_search(tmp_path, capsys):
    assert _run(capsys, "--path", str(tmp_path / "nope.json"))[0] == 2
    rc, out, err = _run(capsys, "--root", str(tmp_path), "--home", str(tmp_path), "--format", "sarif")
    assert rc == 0 and json.loads(out)["runs"][0]["results"] == [] and "no client configuration" in err


def test_sarif_shape(proj, capsys):
    _, out, _ = _run(capsys, *_args(proj, "--format", "sarif", "--fail-on", "never"))
    run = json.loads(out)["runs"][0]
    assert run["tool"]["driver"]["name"] == "mcpwarden-gate"
    r = run["results"][0]
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".mcp.json"
    assert r["level"] in ("error", "warning", "note")
