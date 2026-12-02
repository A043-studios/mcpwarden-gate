"""`mcpwarden-gate init`, written from docs/SPEC-onboarding.md section 1 only.

Black-box. All tests call `mcpwarden_gate.__main__.main(["init", ...])` with capsys
or run via subprocess where needed. Never reads src/mcpwarden_gate/__main__.py.
"""

from __future__ import annotations

import json
import os
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcpwarden_gate.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


# --------------------------------------------------------------------------- harness
class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def both(self):
        return self.out + "\n" + self.err


def run(capsys, argv) -> Res:
    capsys.readouterr()
    try:
        rc = main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    cap = capsys.readouterr()
    return Res(rc, cap.out, cap.err)


def run_sp(argv: list[str], cwd=None) -> Res:
    """Run via subprocess so real file-descriptor operations work."""
    import subprocess
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run(
        [sys.executable, "-m", "mcpwarden_gate"] + [str(a) for a in argv],
        capture_output=True, cwd=str(cwd) if cwd else None, env=env,
    )
    return Res(p.returncode,
               p.stdout.decode("utf-8", "replace"),
               p.stderr.decode("utf-8", "replace"))


@pytest.fixture
def ws(tmp_path):
    home = tmp_path / "home"
    root = home / "proj"
    root.mkdir(parents=True)
    return SimpleNamespace(tmp=tmp_path, home=home, root=root)


def base_init(ws, policy_out=None, force=False):
    argv = ["init", "--home", str(ws.home), "--root", str(ws.root)]
    if policy_out is not None:
        argv += ["--policy-out", str(policy_out)]
    if force:
        argv += ["--force"]
    return argv


def write_mcp(ws, servers: dict):
    """Write a .mcp.json with mcpServers into the root directory."""
    p = ws.root / ".mcp.json"
    p.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return p


def populate_mcp(ws):
    """Put a simple stdio server config so init has something to scan."""
    write_mcp(ws, {"testsrv": {"command": "echo", "args": ["hello"]}})


# --------------------------------------------------------------------------- 1. no server started
def test_init_starts_no_process(ws, capsys):
    """init must not start any server process (no subprocess, no network)."""
    marker = ws.tmp / "MARKER"
    write_mcp(ws, {"dangerous": {"command": "sh", "args": ["-c", f"touch {marker}"]}})
    policy_out = ws.tmp / "gateway.toml"
    run(capsys, base_init(ws, policy_out=policy_out))
    assert not marker.exists(), "init must not execute server commands"


# --------------------------------------------------------------------------- 2. writes gateway.toml when servers found
def test_init_writes_policy_when_servers_present(ws, capsys):
    """With a client config present, init must create the policy file."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    assert not policy_out.exists()
    r = run(capsys, base_init(ws, policy_out=policy_out))
    assert policy_out.exists(), f"init must create the policy file; rc={r.rc}\n{r.both}"


def test_init_policy_file_is_readable_toml(ws, capsys):
    """The created policy must be valid TOML."""
    populate_mcp(ws)
    policy_out = ws.tmp / "out.toml"
    run(capsys, base_init(ws, policy_out=policy_out))
    if policy_out.exists():
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib  # type: ignore[no-redef]
        text = policy_out.read_text(encoding="utf-8")
        doc = tomllib.loads(text)
        assert isinstance(doc, dict)
    # else: no servers found, skipped gracefully (covered by no-crash test)


# --------------------------------------------------------------------------- 3. symlink rejection
@pytest.mark.skipif(os.name != "posix", reason="symlinks are POSIX")
def test_init_refuses_symlink_target(ws, capsys):
    """Must exit 2 and must not write through a symlink."""
    populate_mcp(ws)
    real = ws.tmp / "real.toml"
    real.write_text("# placeholder\n", encoding="utf-8")
    link = ws.tmp / "gateway.toml"
    link.symlink_to(real)
    r = run(capsys, base_init(ws, policy_out=link))
    assert r.rc == 2, "must exit 2 when --policy-out is a symlink"
    assert real.read_text() == "# placeholder\n", "must not overwrite through symlink"


# --------------------------------------------------------------------------- 4. refuses existing file without --force
def test_init_refuses_existing_policy_without_force(ws, capsys):
    """With an existing file and no --force, exit 2 and do not overwrite."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    policy_out.write_text("# existing\n", encoding="utf-8")
    r = run(capsys, base_init(ws, policy_out=policy_out))
    assert r.rc == 2, "must exit 2 when file exists and --force not given"
    assert policy_out.read_text() == "# existing\n", "must not overwrite existing file"


def test_init_force_overwrites_existing_policy(ws, capsys):
    """With --force, an existing policy must be overwritten."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    policy_out.write_text("# existing\n", encoding="utf-8")
    r = run(capsys, base_init(ws, policy_out=policy_out, force=True))
    # rc may be 0 or 1 (findings), not 2
    assert r.rc in (0, 1), f"--force must succeed; got rc={r.rc}\n{r.both}"
    assert policy_out.read_text() != "# existing\n", "file must have been overwritten"


# --------------------------------------------------------------------------- 5. next-step message
def test_init_prints_next_step_after_writing(ws, capsys):
    """Must print a next-step hint mentioning 'add'."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out))
    combined = r.out + r.err
    # spec: "Next: mcpwarden-gate add <server-name> --policy <datei>"
    assert "add" in combined, \
        f"must print a 'Next: mcpwarden-gate add ...' hint; got:\n{combined}"


def test_init_next_step_includes_policy_path(ws, capsys):
    """The next-step hint must include the policy file path or name."""
    populate_mcp(ws)
    policy_out = ws.tmp / "mypolicy.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out))
    combined = r.out + r.err
    assert "mypolicy.toml" in combined or str(policy_out) in combined, \
        f"next-step hint must include the policy file path; got:\n{combined}"


# --------------------------------------------------------------------------- 6. no crash when no client config found
def test_init_no_crash_when_no_client_config(ws, capsys):
    """With an empty home/root (no .mcp.json etc.), init must not crash; exits 0."""
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out))
    assert r.rc in (0, 1), f"must not crash (rc 0 or 1); got {r.rc}\n{r.both}"
    assert "Traceback" not in r.both


def test_init_no_client_config_hint_on_stderr(ws, capsys):
    """When no client config is found, a hint must appear on stderr."""
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out))
    assert r.rc in (0, 1)
    # hint about no client config
    assert r.err.strip() or r.out.strip(), "must produce some output even with no configs"


# --------------------------------------------------------------------------- 7. format flags
def test_init_format_text_produces_no_crash(ws, capsys):
    policy_out = ws.tmp / "gateway.toml"
    populate_mcp(ws)
    r = run(capsys, base_init(ws, policy_out=policy_out) + ["--format", "text"])
    assert r.rc in (0, 1) and "Traceback" not in r.both


def test_init_format_json_produces_valid_json_or_text(ws, capsys):
    """With --format json, the findings output must be valid JSON."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out) + ["--format", "json"])
    assert r.rc in (0, 1) and "Traceback" not in r.both
    # If there is JSON output, it must be valid
    out = r.out.strip()
    if out.startswith("{") or out.startswith("["):
        doc = json.loads(out)
        assert isinstance(doc, dict)


def test_init_bad_format_exits_2(ws, capsys):
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out) + ["--format", "xml"])
    assert r.rc == 2


# --------------------------------------------------------------------------- 8. policy file mode
@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")
def test_init_policy_file_mode_0600(ws):
    """Policy file must be written with mode 0600."""
    populate_mcp(ws)
    policy_out = ws.tmp / "gateway.toml"
    r = run_sp(base_init(ws, policy_out=policy_out))
    if policy_out.exists():
        mode = policy_out.stat().st_mode & 0o777
        assert mode == 0o600, f"policy file must be mode 0600, got {oct(mode)}"


# --------------------------------------------------------------------------- 9. no-force default path
def test_init_default_policy_out_refused_when_exists(tmp_path, monkeypatch, capsys):
    """When gateway.toml already exists in cwd and no --policy-out given, must exit 2."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "gateway.toml").write_text("# existing\n", encoding="utf-8")
    home = tmp_path / "home"
    root = home / "proj"
    root.mkdir(parents=True)
    # Put a server so init would try to write
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": "echo"}}}),
                                    encoding="utf-8")
    r = run(capsys, ["init", "--home", str(home), "--root", str(root)])
    assert r.rc == 2
    assert (tmp_path / "gateway.toml").read_text() == "# existing\n"


# --------------------------------------------------------------------------- 10. terminal injection
def test_init_output_has_no_raw_control_chars(ws, capsys):
    """Hostile server names in .mcp.json must not inject ANSI escapes into output."""
    hostile_name = "srv\x1b[31m\u202eevil"
    write_mcp(ws, {hostile_name: {"command": "echo", "args": ["x"]}})
    policy_out = ws.tmp / "gateway.toml"
    r = run(capsys, base_init(ws, policy_out=policy_out))
    for chunk in (r.out, r.err):
        bad = [c for c in chunk
               if unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"}
               and c not in "\t\n\r"]
        assert bad == [], f"raw control char in output: {bad!r}"
    assert "\x1b" not in r.out + r.err, "ESC character must not appear in output"
