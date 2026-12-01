"""Text surgery for gateway.toml (spec 3). STUB (M2a stubs commit)."""
from __future__ import annotations

from pathlib import Path

from .manage import EditResult


def edit(old: bytes, ops: list, policy_path: Path) -> EditResult:
    """Default ``Editor``: apply ``ops`` to the bytes of the policy; raises ManageError(cannot_edit_safely)."""
    raise NotImplementedError
