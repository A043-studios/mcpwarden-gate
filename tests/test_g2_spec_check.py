"""G2 Spec-Tests: Schlüsselverwaltung — secret: sources for http_headers.

AC1: secret:file: reads the value from a 0600 file; value never appears in logs
AC2: secret:file: requires 0600 mode — wrong mode → start error
AC3: secret:file: requires the file to be owned by the current user (skipped on root)
AC4: secret:cmd: runs the command and uses its stdout; value never appears in logs
AC5: secret:cmd: failure (non-zero exit) → start error
AC6: secret:cmd: timeout → start error
AC7: secret: value never appears in any error message (safe errors only)
AC8: ${VAR} env-vars still work alongside secret: (no regression)
AC9: config accepts secret:file: without env_passthrough entry (no validation error)
AC10: secret_age_days returns float for secret:file:, None for other values
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

KNOWN_SECRET = "super-secret-g2-value-xK9z"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_secret_file(path: Path, content: str = KNOWN_SECRET, mode: int = 0o600) -> Path:
    path.write_text(content)
    path.chmod(mode)
    return path


def _resolve(headers: dict, server_name: str = "test-server") -> dict:
    from mcpwarden_gate.http_upstream import resolve_headers
    return resolve_headers(headers, env_passthrough=[], server_name=server_name)


# ---------------------------------------------------------------------------
# AC1 — secret:file: reads value
# ---------------------------------------------------------------------------

class TestAC1FileSecret:
    def test_secret_file_resolves_to_file_content(self, tmp_path):
        """secret:file: resolves to the stripped file content when used as the full header value."""
        f = _write_secret_file(tmp_path / "token.txt", content=KNOWN_SECRET + "\n")
        result = _resolve({"X-Api-Token": f"secret:file:{f}"})
        assert result["X-Api-Token"] == KNOWN_SECRET, (
            f"Expected {KNOWN_SECRET!r}, got {result['X-Api-Token']!r}"
        )

    def test_secret_file_value_not_in_resolve_error_on_missing(self, tmp_path):
        """Error message for a missing file must not contain the path's secret content."""
        path = tmp_path / "missing.txt"
        # path doesn't exist
        from mcpwarden_gate import secret
        with pytest.raises(ValueError) as exc:
            secret.resolve_secret(f"secret:file:{path}", server_name="srv")
        assert KNOWN_SECRET not in str(exc.value)

    def test_secret_file_whole_value_as_header(self, tmp_path):
        """When the entire header value is a secret:file:, the full resolved value is used."""
        f = _write_secret_file(tmp_path / "key.txt", content="  raw-token  \n")
        result = _resolve({"X-Api-Key": f"secret:file:{f}"})
        assert result["X-Api-Key"] == "raw-token"


# ---------------------------------------------------------------------------
# AC2 — file mode must be 0600
# ---------------------------------------------------------------------------

class TestAC2FileModeRequired:
    def test_secret_file_with_0644_is_rejected(self, tmp_path):
        """Files with mode 0644 must be rejected (too permissive)."""
        f = _write_secret_file(tmp_path / "wide.txt", mode=0o644)
        from mcpwarden_gate import secret
        with pytest.raises(ValueError, match="0600"):
            secret.resolve_secret(f"secret:file:{f}", server_name="srv")

    def test_secret_file_with_0640_is_rejected(self, tmp_path):
        """Files with mode 0640 must be rejected."""
        f = _write_secret_file(tmp_path / "group.txt", mode=0o640)
        from mcpwarden_gate import secret
        with pytest.raises(ValueError, match="0600"):
            secret.resolve_secret(f"secret:file:{f}", server_name="srv")

    def test_secret_file_with_0600_is_accepted(self, tmp_path):
        """Files with mode 0600 must be accepted."""
        f = _write_secret_file(tmp_path / "ok.txt", mode=0o600)
        from mcpwarden_gate import secret
        val = secret.resolve_secret(f"secret:file:{f}", server_name="srv")
        assert val == KNOWN_SECRET


# ---------------------------------------------------------------------------
# AC4 — secret:cmd: runs command
# ---------------------------------------------------------------------------

class TestAC4CmdSecret:
    def test_secret_cmd_resolves_to_stdout(self, tmp_path):
        """secret:cmd: resolves to the stripped stdout of the command."""
        cmd = f"{sys.executable} -c \"print('{KNOWN_SECRET}')\""
        result = _resolve({"Authorization": f"secret:cmd:{cmd}"})
        assert result["Authorization"] == KNOWN_SECRET

    def test_secret_cmd_strips_trailing_newline(self):
        """stdout is stripped; a trailing newline is removed."""
        cmd = f"{sys.executable} -c \"import sys; sys.stdout.write('token\\n')\""
        from mcpwarden_gate import secret
        val = secret.resolve_secret(f"secret:cmd:{cmd}", server_name="srv")
        assert val == "token"

    def test_secret_cmd_stderr_is_discarded(self, tmp_path):
        """stderr from the command must not appear in the resolved value."""
        cmd = f"{sys.executable} -c \"import sys; sys.stderr.write('noise'); print('value')\""
        from mcpwarden_gate import secret
        val = secret.resolve_secret(f"secret:cmd:{cmd}", server_name="srv")
        assert val == "value"
        assert "noise" not in val


# ---------------------------------------------------------------------------
# AC5 — secret:cmd: failure → error
# ---------------------------------------------------------------------------

class TestAC5CmdFailure:
    def test_secret_cmd_nonzero_exit_raises(self):
        """Non-zero exit code from the command raises ValueError with safe message."""
        cmd = f"{sys.executable} -c \"import sys; sys.exit(1)\""
        from mcpwarden_gate import secret
        with pytest.raises(ValueError, match="exit"):
            secret.resolve_secret(f"secret:cmd:{cmd}", server_name="srv")

    def test_secret_cmd_empty_output_raises(self):
        """An empty stdout raises ValueError."""
        cmd = f"{sys.executable} -c \"pass\""
        from mcpwarden_gate import secret
        with pytest.raises(ValueError, match="no output"):
            secret.resolve_secret(f"secret:cmd:{cmd}", server_name="srv")


# ---------------------------------------------------------------------------
# AC7 — secret value never in error messages
# ---------------------------------------------------------------------------

class TestAC7SafeErrors:
    def test_error_for_missing_file_contains_no_secret(self, tmp_path):
        """Error messages must not embed the secret value."""
        from mcpwarden_gate import secret
        path = tmp_path / "ghost.txt"
        # Create the path string but don't create the file
        uri = f"secret:file:{path}"
        with pytest.raises(ValueError) as exc:
            secret.resolve_secret(uri, server_name="srv")
        # The path itself may appear in the error, but no secret content
        assert KNOWN_SECRET not in str(exc.value)

    def test_unknown_secret_scheme_raises_safely(self):
        """Unknown secret: scheme raises with a safe message."""
        from mcpwarden_gate import secret
        with pytest.raises(ValueError, match="unknown secret"):
            secret.resolve_secret("secret:vault:some/path", server_name="srv")


# ---------------------------------------------------------------------------
# AC8 — ${VAR} still works (no regression)
# ---------------------------------------------------------------------------

class TestAC8EnvVarRegression:
    def test_env_var_substitution_still_works(self, monkeypatch):
        """${VAR} substitution still resolves from the environment."""
        monkeypatch.setenv("G2_TEST_TOKEN", "legacy-token")
        result = _resolve({"Authorization": "Bearer ${G2_TEST_TOKEN}"})
        assert result["Authorization"] == "Bearer legacy-token"

    def test_env_var_and_secret_file_coexist(self, tmp_path, monkeypatch):
        """A server can have one header using ${VAR} and another using secret:file:."""
        monkeypatch.setenv("G2_OTHER_VAR", "other-value")
        f = _write_secret_file(tmp_path / "tok.txt")
        result = _resolve({
            "Authorization": f"secret:file:{f}",
            "X-Other": "${G2_OTHER_VAR}",
        })
        assert result["Authorization"] == KNOWN_SECRET
        assert result["X-Other"] == "other-value"


# ---------------------------------------------------------------------------
# AC9 — config accepts secret: without env_passthrough
# ---------------------------------------------------------------------------

class TestAC9ConfigAcceptsSecret:
    def test_config_loads_with_secret_file_header_no_env_passthrough(self, tmp_path):
        """Policy with secret:file: in http_headers loads without env_passthrough entry."""
        (tmp_path / "mcp.lock.json").write_text("{}")
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text(KNOWN_SECRET)
        secret_file.chmod(0o600)
        policy_text = (
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "\n[servers.upstream]\n"
            'url = "http://127.0.0.1:19999/mcp"\n'
            f'http_headers = {{ "Authorization" = "secret:file:{secret_file}" }}\n'
        )
        policy_file = tmp_path / "gateway.toml"
        policy_file.write_text(policy_text)
        from mcpwarden_gate.config import Policy
        # Must not raise
        policy = Policy.from_bytes(policy_file, policy_file.read_bytes())
        assert "upstream" in policy.servers

    def test_config_rejects_unknown_secret_scheme(self, tmp_path):
        """Policy with secret:vault: in http_headers must fail to load."""
        (tmp_path / "mcp.lock.json").write_text("{}")
        policy_text = (
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "\n[servers.upstream]\n"
            'url = "http://127.0.0.1:19999/mcp"\n'
            'http_headers = { "Authorization" = "secret:vault:op://my/key" }\n'
        )
        policy_file = tmp_path / "gateway.toml"
        policy_file.write_text(policy_text)
        from mcpwarden_gate.config import Policy
        with pytest.raises(Exception, match="secret"):
            Policy.from_bytes(policy_file, policy_file.read_bytes())


# ---------------------------------------------------------------------------
# AC10 — secret_age_days
# ---------------------------------------------------------------------------

class TestAC10SecretAgeDays:
    def test_secret_age_days_returns_float_for_file(self, tmp_path):
        """secret_age_days returns a non-negative float for a secret:file: URI."""
        f = _write_secret_file(tmp_path / "aged.txt")
        from mcpwarden_gate import secret
        age = secret.secret_age_days(f"secret:file:{f}")
        assert isinstance(age, float)
        assert age >= 0.0

    def test_secret_age_days_returns_none_for_cmd(self):
        """secret_age_days returns None for secret:cmd: URIs."""
        from mcpwarden_gate import secret
        assert secret.secret_age_days("secret:cmd:echo hi") is None

    def test_secret_age_days_returns_none_for_env_var(self):
        """secret_age_days returns None for non-secret URIs."""
        from mcpwarden_gate import secret
        assert secret.secret_age_days("${MY_VAR}") is None

    def test_secret_age_days_returns_none_for_missing_file(self, tmp_path):
        """secret_age_days returns None when the file doesn't exist."""
        from mcpwarden_gate import secret
        path = tmp_path / "ghost.txt"
        assert secret.secret_age_days(f"secret:file:{path}") is None
