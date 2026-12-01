"""Settings page, library part (spec: docs/SPEC-manage.md, stage M2a, section 10.3).

STUB: public interface only, no logic yet. Every function raises NotImplementedError.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, TextIO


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


_HTTP = {"unauthorized": 401, "forbidden": 403, "not_found": 404, "method_not_allowed": 405, "bad_request": 400,
         "not_allowed": 422, "cannot_edit_safely": 422, "stale": 409, "display_mismatch": 409,
         "unsupported_media_type": 415, "too_large": 413, "misdirected": 421, "too_many": 429, "busy": 503,
         "write_failed": 500}


class ManageError(Exception):
    """Failure of a proposal/apply (6.2)."""
    code: str        # bad_request, not_allowed, not_found, stale, display_mismatch, cannot_edit_safely, too_many,
                     # busy, write_failed, too_large
    reason: str | None
    line: int | None
    http: int

    def __init__(self, code: str, reason: str | None = None, line: int | None = None, http: int | None = None):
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
    command: str | None


@dataclass(frozen=True)
class ApplyResult:               # failures are exceptions; a result means: the policy is new
    new_sha256: str
    log: str                     # "written" | "pending"
    dir_fsync: bool


@dataclass(frozen=True)
class Escalation:
    n: int                       # manage_escalate_after
    z: int | None                # counter Z; None means infinity (4.6)


@dataclass(frozen=True)
class LogStatus:
    valid: bool
    lines: int
    torn_tail: bool
    reason: str | None           # None | "bad_mac" | "bad_prev" | "parse" | "no_key"


@dataclass(frozen=True)
class EditResult:
    text: bytes
    edits: list[tuple[int, int, bytes]]      # (start, end, replacement), 3.4 C3


Editor = Callable[[bytes, list, Path], EditResult]      # (old bytes, ops, policy_path)
Model = Callable[[dict, list], dict]                    # (old raw data, ops) -> new raw data (C1)

HOOKS: dict[str, Callable] = {}          # empty in production (10.3)


def resolve_manage_dir(policy_path, manage_dir=None, *, state_dir=None, scan_root=None,
                       cwd=None, environ=None) -> Path:
    """1.2 points 1 to 4; creates an empty directory (0700)."""
    raise NotImplementedError


def open_manage(policy_path, *, manage_dir=None, state_dir=None, inbox: bool = False,
                via: str = "ui", clock: Callable[[], float] = time.time,
                editor: Editor | None = None, model: Model | None = None,
                stderr: TextIO | None = None) -> "Manager":
    """Start: key, reconcile, policy_observed, clean up (4.4, 5)."""
    raise NotImplementedError


def display_sha256(base_sha256: str, new_sha256: str, changes: list[dict], notes: list[dict]) -> str:
    """4.2."""
    raise NotImplementedError


def canonical(obj) -> bytes:
    """4.2."""
    raise NotImplementedError


class Manager:
    manage_dir: Path
    policy_sha256: str           # fresh from the file

    def propose(self, base_sha256: str, ops: list[dict]) -> Proposal:                 # 4.3
        raise NotImplementedError

    def get_proposal(self, proposal_id: str) -> Proposal:                              # recomputed; not_found
        raise NotImplementedError

    def list_proposals(self) -> list[Proposal]:
        raise NotImplementedError

    def apply(self, proposal_id: str, display_sha256: str) -> ApplyResult:             # 4.4
        raise NotImplementedError

    def discard(self, proposal_id: str) -> None:                                       # DELETE
        raise NotImplementedError

    def undo(self) -> Proposal:                                                        # 4.7
        raise NotImplementedError

    def escalation_state(self) -> Escalation:                                          # 4.6
        raise NotImplementedError

    def verify_log(self) -> LogStatus:                                                 # 5
        raise NotImplementedError

    def repair_log(self, *, new_key: bool = False, confirm: Callable[[], bool]) -> None:   # 5 point 2
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
