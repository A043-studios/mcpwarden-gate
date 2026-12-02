"""Character whitelists for everything the settings page writes (docs/SPEC-manage.md 2.2).

Nothing is escaped, replaced, cut or normalised: a name or domain either fits the grammar or the request is
refused with ``bad_request`` / ``name_grammar``. ``re.fullmatch`` only: ``re.match(r"^...$")`` would accept a
trailing line feed.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from .manage_types import ManageError

_NAME = re.compile(r"[A-Za-z0-9_-]+")
_TOOLNAME = re.compile(r"[A-Za-z0-9_.-]+")
_DOMAIN_CHARS = re.compile(r"[a-z0-9.-]+")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMBERISH = re.compile(r"0x[0-9a-f]*|[0-9]+")


def _bad(reason: str = "name_grammar") -> ManageError:
    return ManageError("bad_request", reason)


def check_name(s, *, what: str = "name") -> str:
    """A server or profile name: ``[A-Za-z0-9_-]+``, 1 to 64 characters, no dot."""
    if not isinstance(s, str) or not 1 <= len(s) <= 64 or not _NAME.fullmatch(s):
        raise _bad()
    return s


def split_tool(s) -> tuple[str, str]:
    """``server.tool`` split at the FIRST dot; both parts checked (the tool part may hold dots)."""
    if not isinstance(s, str) or not 3 <= len(s) <= 129 or "." not in s:
        raise _bad()
    server, _, tool = s.partition(".")
    check_name(server)
    if not 1 <= len(tool) <= 64 or not _TOOLNAME.fullmatch(tool):
        raise _bad()
    return server, tool


@lru_cache(maxsize=1)
def public_suffixes() -> frozenset[str]:
    """The lines of ``public_suffixes.txt`` (the file is the truth, not a list in the code)."""
    path = Path(__file__).with_name("public_suffixes.txt")
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            out.add(line)
    return frozenset(out)


def check_domain(s) -> str:
    """A domain for ``add_egress`` (2.2 points 1 to 6). Returns it unchanged."""
    if not isinstance(s, str) or not 3 <= len(s) <= 253 or not _DOMAIN_CHARS.fullmatch(s):
        raise _bad()
    labels = s.split(".")
    if len(labels) < 2:
        raise _bad()
    for lab in labels:
        if not _LABEL.fullmatch(lab):
            raise _bad()
        if lab.startswith("xn--"):
            raise _bad()
    last = labels[-1]
    if not 2 <= len(last) <= 63 or not any(c.isalpha() for c in last):
        raise _bad()
    if all(_NUMBERISH.fullmatch(lab) for lab in labels):        # readable as an IP address
        raise _bad()
    if s in public_suffixes():
        raise _bad("public_suffix")
    return s


def under_public_suffix(domain: str) -> str | None:
    """The public suffix a domain sits UNDER (not equal to), or None."""
    parts = domain.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in public_suffixes():
            return ".".join(parts[i:])
    return None
