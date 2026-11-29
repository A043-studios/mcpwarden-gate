"""Rename mcpgate -> mcpwarden-gate: names, legacy recognition in scan, version consistency."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

import mcpwarden_gate
from mcpwarden_gate.scan import is_gateway

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


@pytest.mark.parametrize("prog,args", [
    ("mcpwarden-gate", ["run", "--policy", "g.toml"]),
    ("python", ["-m", "mcpwarden_gate", "run"]),
    ("python3", ["-u", "-m", "mcpwarden_gate", "run", "--policy", "g.toml"]),
    ("mcpgate", ["run"]),                                   # legacy names, still in existing configs
    ("python", ["-m", "mcpgate", "run"]),
    ("python3", ["-B", "-m", "mcpgate", "run", "--policy", "g.toml"]),
])
def test_gateway_detected_under_new_and_legacy_names(prog, args):
    assert is_gateway(prog, args)


@pytest.mark.parametrize("prog,args", [
    ("mcpwarden-gate", ["--version"]), ("mcpwarden-gate", ["scan"]), ("mcpgate", ["review"]),
    ("python", ["-m", "mcpwarden_gate"]), ("python", ["-m", "mcpwarden_gate", "review"]),
    ("python", ["-m", "mcpgate"]), ("python", ["evil.py", "-m", "mcpwarden_gate", "run"]),
    ("node", ["x.js", "mcpwarden-gate", "run"]),
])
def test_not_a_gateway_start(prog, args):
    assert not is_gateway(prog, args)


def _run(*args):
    return subprocess.run([sys.executable, "-m", "mcpwarden_gate", *args], capture_output=True, text=True,
                          env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"}, timeout=60)


def test_help_uses_new_command_name():
    r = _run("--help")
    assert r.returncode == 0 and "usage: mcpwarden-gate" in r.stdout
    r = _run("scan", "--help")
    assert r.returncode == 0 and "mcpwarden-gate" in r.stdout


def test_version_is_consistent_everywhere():
    from mcpwarden_gate.gateway import SERVER_INFO
    pyproject = (ROOT / "pyproject.toml").read_text()
    v = re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1)
    assert v == "1.1.0.dev0" == mcpwarden_gate.__version__ == SERVER_INFO["version"]
    assert re.search(r'^name = "mcpwarden-gate"', pyproject, re.M)
    assert 'mcpwarden-gate = "mcpwarden_gate.__main__:main"' in pyproject


def test_old_names_only_in_allowed_places():
    """Allowed: format constants (genesis, approval tag) and the legacy recognition in scan.py."""
    bad = []
    for f in SRC.rglob("*.py"):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for m in re.finditer(r"mcpgate", line):
                if line[m.start():].startswith(("mcpgate-evidence", "mcpgate_approval")):
                    continue
                if f.name == "scan.py" and ("legacy" in line.lower() or "_GATEWAY_" in line or "upstream" in line):
                    continue
                bad.append(f"{f.name}:{n}: {line.strip()}")
    assert not bad, bad
