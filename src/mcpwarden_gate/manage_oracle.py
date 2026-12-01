"""Expected diff E(old_raw, ops) (spec 3.4 C2, 3.5). Must not import editor or model. STUB."""
from __future__ import annotations


def expected(old_raw: dict, ops: list) -> set[tuple[str, str, str]]:
    """Set of ``(kind, dotted_path, severity)`` the diff must show; the path is the dotted string of the raw parts."""
    raise NotImplementedError
