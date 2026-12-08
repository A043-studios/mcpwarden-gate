"""Shared types of the settings page (spec docs/SPEC-manage.md 10.3): errors, result records, the hook table.

The public names live in ``mcpwarden_gate.manage``; they are defined here so the helper modules can import them
without a cycle (``__module__`` is set to ``mcpwarden_gate.manage`` there).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

_HTTP = {"unauthorized": 401, "forbidden": 403, "not_found": 404, "method_not_allowed": 405, "bad_request": 400,
         "not_allowed": 422, "cannot_edit_safely": 422, "stale": 409, "display_mismatch": 409,
         "unsupported_media_type": 415, "too_large": 413, "misdirected": 421, "too_many": 429, "busy": 503,
         "write_failed": 500}


class ManageStartError(Exception):
    """Start refused (1.1, 1.2, 1.3), CLI: exit 2."""
    reason: str      # not_absolute, mode, owner, symlink, location, key_size, key_missing, policy_not_regular,
                     # policy_owner, policy_nlink, policy_size, policy_read_only, policy_load, mountpoint,
                     # state_dir_required, windows
    message: str     # reason and remedy, without input or file content

    def __init__(self, reason: str, message: str = ""):
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


class ManageError(Exception):
    """Failure of a proposal/apply (6.2)."""
    code: str        # bad_request, not_allowed, not_found, stale, display_mismatch, cannot_edit_safely, too_many,
                     # busy, write_failed, too_large
    reason: Optional[str]
    line: Optional[int]
    http: int

    def __init__(self, code: str, reason: Optional[str] = None, line: Optional[int] = None, http: Optional[int] = None):
        super().__init__(f"{code}: {reason}" if reason else code)
        self.code = code
        self.reason = reason
        self.line = line
        self.http = http if http is not None else _HTTP.get(code, 500)


@dataclass(frozen=True)
class Proposal:
    id: str
    base_sha256: str
    new_sha256: str
    changes: list[dict]          # each {"kind","severity","path","old","new","note"}, untruncated
    notes: list[dict]            # each {"kind": <fixed value>, ...} (4.2)
    widening: bool
    unrated: bool
    display_sha256: str
    confirm: str                 # "click" | "terminal"
    confirm_reason: str          # "policy" | "escalation"
    expires_in_s: int
    command: Optional[str]


@dataclass(frozen=True)
class ApplyResult:               # failures are exceptions; a result means: the policy is new
    new_sha256: str
    log: str                     # "written" | "pending"
    dir_fsync: bool


@dataclass(frozen=True)
class Escalation:
    n: int                       # manage_escalate_after
    z: Optional[int]             # counter Z; None means infinity (4.6)


@dataclass(frozen=True)
class LogStatus:
    valid: bool
    lines: int
    torn_tail: bool
    reason: Optional[str]        # None | "bad_mac" | "bad_prev" | "parse" | "no_key"


@dataclass(frozen=True)
class EditResult:
    text: bytes
    edits: list[tuple[int, int, bytes]]      # (start, end, replacement), 3.4 C3


Editor = Callable[[bytes, list, Path], EditResult]      # (old bytes, ops, policy_path)
Model = Callable[[dict, list], dict]                    # (old raw data, ops) -> new raw data (C1)

HOOKS: dict[str, Callable] = {}          # empty in production (10.3)
