"""PII detector: scan tool arguments for sensitive data before forwarding.

All regex patterns are compiled at import time so the hot path only does
re.findall() calls against already-compiled patterns. No new dependencies:
stdlib only (re, json).
"""
from __future__ import annotations

import json
import re
from typing import Any

# ---------------------------------------------------------------------------
# Luhn validation for credit-card numbers
# ---------------------------------------------------------------------------

def _luhn_ok(digits: str) -> bool:
    """Return True if the digit string passes the Luhn check."""
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_PATTERNS: dict[str, re.Pattern] = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    # Credit card: 13-16 digits with optional spaces/dashes; Luhn-validated below
    "credit_card": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"\b(\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    "ipv4_private": re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3})\b"
    ),
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(
        r"\bghp_[A-Za-z0-9]{36}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{82}\b"
    ),
}


def _redact(match: str) -> str:
    """Return the first 4 chars + '****' so the kind is recognisable but the value is not logged."""
    if len(match) <= 4:
        return match[:1] + "****"
    return match[:4] + "****"


def scan(text: str) -> list[dict]:
    """Scan *text* for PII patterns.

    Returns a list of ``{"kind": str, "match": str, "start": int, "end": int}``
    where ``match`` is already redacted (first 4 chars + ****).
    """
    findings: list[dict] = []
    for kind, pattern in _PATTERNS.items():
        for m in pattern.finditer(text):
            raw = m.group(0)
            # Extra validation for credit cards
            if kind == "credit_card":
                digits = re.sub(r"[ -]", "", raw)
                if len(digits) < 13 or len(digits) > 16:
                    continue
                if not _luhn_ok(digits):
                    continue
            findings.append({
                "kind": kind,
                "match": _redact(raw),
                "start": m.start(),
                "end": m.end(),
            })
    return findings


def scan_arguments(arguments: dict) -> list[dict]:
    """Recursively scan all string values in *arguments* for PII.

    Stringifies the whole arguments dict as JSON and scans that; returns
    a findings list (redacted matches only).
    """
    try:
        text = json.dumps(arguments, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(arguments)
    return scan(text)


def has_pii(arguments: dict) -> bool:
    """Return True if *arguments* contains any PII pattern."""
    return bool(scan_arguments(arguments))
