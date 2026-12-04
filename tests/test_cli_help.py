"""The help of the command line: an overview, one page per command, and no command's options on another's page."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def run(*args):
    return subprocess.run([sys.executable, "-m", "mcpwarden_gate", *args], capture_output=True, text=True,
                          env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"}, timeout=60)


def commands():
    from mcpwarden_gate.cli_help import COMMANDS
    return list(COMMANDS)


def test_overview_lists_every_command_with_one_line_and_no_option_dump():
    r = run("--help")
    assert r.returncode == 0 and r.stdout.startswith("usage: mcpwarden-gate")
    for c in commands():
        assert f"\n  {c} " in r.stdout
    assert "--suggest-policy" not in r.stdout and "--fail-on" not in r.stdout
    assert len(r.stdout.splitlines()) < 50  # grows with commands; last checked at 45


def test_every_parser_command_has_a_help_page():
    from mcpwarden_gate.__main__ import main  # noqa: F401  (import must work)
    import re
    src = (SRC / "mcpwarden_gate" / "__main__.py").read_text()
    m = re.search(r'p\.add_argument\("command", choices=\[(.*?)\]\)', src, re.S)
    parser_cmds = set(re.findall(r'"([a-z]+)"', m.group(1)))
    assert parser_cmds == set(commands())


@pytest.mark.parametrize("cmd", commands())
def test_each_command_page_works_and_starts_with_its_own_usage(cmd):
    for flag in ("--help", "-h"):
        r = run(cmd, flag)
        assert r.returncode == 0, r.stderr
        assert r.stdout.startswith(f"usage: mcpwarden-gate {cmd} ")
        assert "Examples:" in r.stdout


def test_a_page_shows_its_options_and_not_the_others():
    scan = run("scan", "--help").stdout
    for opt in ("--root", "--home", "--client", "--suggest-policy", "--fail-on"):
        assert opt in scan
    for opt in ("--traces", "--seal", "--tool", "--yes", "--once"):
        assert opt not in scan
    assert "scan:" not in scan                      # the 'scan:' prefix of the shared help text is dropped
    explain = run("explain", "--help").stdout
    assert "--tool" in explain and "--labels" in explain and "--root" not in explain


def test_option_help_keeps_only_what_is_said_for_the_command():
    diff = run("diff", "--help").stdout
    assert "widening" in diff and "critical|high" not in diff
    scan = run("scan", "--help").stdout
    assert "critical|high" in scan and "widening" not in scan


def test_no_option_is_hidden_everywhere():
    from mcpwarden_gate.__main__ import main  # noqa: F401
    import re
    src = (SRC / "mcpwarden_gate" / "__main__.py").read_text()
    flags = set(re.findall(r'p\.add_argument\("(--[a-z-]+)"', src))
    pages = "\n".join(run(c, "--help").stdout for c in commands())
    missing = [f for f in flags if f not in pages]
    assert not missing, f"options that no command page shows: {missing}"


def test_no_command_prints_the_overview_and_exits_2():
    r = run()
    assert r.returncode == 2 and "usage: mcpwarden-gate <command>" in r.stderr


def test_error_usage_line_is_short():
    r = run("scan", "--format", "nope")
    assert r.returncode == 2
    assert "usage: mcpwarden-gate <command> [options]" in r.stderr
    assert "--suggest-policy" not in r.stderr.splitlines()[0]
