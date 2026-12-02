"""G2: Secret-source resolution for http_headers values.

A header value may be a ``secret:`` URI instead of a literal or ``${VAR}``::

    secret:file:/path/to/file        – read from a 0600 file; content stripped
    secret:cmd:op read op://vault/x  – run command via shell, capture stdout

Security:
- Files must be regular, owned by the current user, and have mode 0600.
- Command output is captured, stripped; stderr is discarded.
- Resolved values are NEVER logged or included in error messages.
- ``secret_age_days`` returns the age of a file secret (mtime); used for
  expiry warnings in reports.
"""

from __future__ import annotations

import os
import stat
import subprocess
import time

_FILE_PREFIX = "secret:file:"
_CMD_PREFIX  = "secret:cmd:"


def is_secret(value: str) -> bool:
    """True when ``value`` is a secret: URI."""
    return value.startswith("secret:")


def resolve_secret(value: str, *, server_name: str = "") -> str:
    """Resolve a ``secret:`` URI to the secret string.

    Raises ``ValueError`` with a safe message (no secret content) on failure.
    """
    if value.startswith(_FILE_PREFIX):
        path = value[len(_FILE_PREFIX):]
        return _read_file(path, server_name=server_name)
    if value.startswith(_CMD_PREFIX):
        cmd = value[len(_CMD_PREFIX):]
        return _run_cmd(cmd, server_name=server_name)
    raise ValueError(
        f"server '{server_name}': unknown secret: scheme in http_headers "
        f"(supported: secret:file: and secret:cmd:)"
    )


def secret_age_days(value: str) -> float | None:
    """Return the age of a ``secret:file:`` in days (mtime), or None.

    Returns None for non-file secrets or when the file cannot be stat-ed.
    """
    if not value.startswith(_FILE_PREFIX):
        return None
    path = value[len(_FILE_PREFIX):]
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return None
    return (time.time() - mtime) / 86400.0


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _read_file(path: str, *, server_name: str) -> str:
    where = f"server '{server_name}': secret:file:{path}"
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ValueError(f"{where}: cannot stat file: {exc.strerror}") from None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{where}: not a regular file") from None
    if st.st_uid != os.getuid():
        raise ValueError(f"{where}: file must be owned by the current user") from None
    if st.st_mode & 0o177:                           # any permission bit beyond 0600
        raise ValueError(
            f"{where}: file mode must be 0600 (found {oct(stat.S_IMODE(st.st_mode))})"
        ) from None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError as exc:
        raise ValueError(f"{where}: cannot read file: {exc.strerror}") from None


def _run_cmd(cmd: str, *, server_name: str) -> str:
    where = f"server '{server_name}': secret:cmd:{cmd!r}"
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(f"{where}: command timed out after 10 s") from None
    except OSError as exc:
        raise ValueError(f"{where}: command failed to start: {exc.strerror}") from None
    if result.returncode != 0:
        raise ValueError(
            f"{where}: command exited with code {result.returncode}"
        ) from None
    try:
        out = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ValueError(f"{where}: command output is not valid UTF-8") from None
    if not out:
        raise ValueError(f"{where}: command produced no output") from None
    return out
