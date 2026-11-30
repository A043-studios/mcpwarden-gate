"""Tests never write into the real home directory: the default state directory of the approvals inbox
(``$XDG_STATE_HOME/mcpwarden-gate/<policy hash>``, docs/SPEC-inbox.md, "Entscheidungen (Review 5b)") goes to a
temporary directory for the whole run. Subprocesses inherit it."""

from __future__ import annotations

import os
import tempfile

_XDG = tempfile.mkdtemp(prefix="mwg-xdg-")
os.environ["XDG_STATE_HOME"] = _XDG
