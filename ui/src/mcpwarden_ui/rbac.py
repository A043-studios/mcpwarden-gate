"""RBAC — Role-based access control for mcpwarden-ui.

Roles (cumulative):
  viewer   — read-only: GET /api/v1/* (no config, no inbox decisions)
  approver — viewer + POST /api/v1/inbox/*
  admin    — full access including POST /api/v1/config/* and DELETE endpoints

Token format: <role>:<secret>  where secret is a random 32-byte hex string.
Example: viewer:a3f8...  approver:9b2c...  admin:7e1d...

The startup token (--token flag or auto-generated) is always admin role.
Additional tokens can be passed via --viewer-token and --approver-token flags.
"""

from __future__ import annotations

import threading

ROLES = ("viewer", "approver", "admin")


def parse_token(raw: str) -> tuple[str, str]:
    """Parse 'role:secret' format. Returns (role, secret). Raises ValueError on bad format."""
    if ":" not in raw:
        raise ValueError(f"invalid token format: expected role:secret, got {raw!r}")
    role, _, secret = raw.partition(":")
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; must be one of {ROLES}")
    if not secret:
        raise ValueError("empty secret in token")
    return (role, secret)


def check_permission(role: str, method: str, path: str) -> bool:
    """Return True if the given role may access method+path."""
    if role == "admin":
        return True
    if role == "viewer":
        return method in ("GET", "HEAD") and path.startswith("/api/v1/")
    if role == "approver":
        if method in ("GET", "HEAD") and path.startswith("/api/v1/"):
            return True
        if method == "POST" and path.startswith("/api/v1/inbox/"):
            return True
        return False
    return False


def min_role_for(method: str, path: str) -> str:
    """Return the minimum role name required for the given method+path."""
    if method in ("GET", "HEAD") and path.startswith("/api/v1/"):
        return "viewer"
    if method == "POST" and path.startswith("/api/v1/inbox/"):
        return "approver"
    return "admin"


class TokenRegistry:
    """Thread-safe registry of active tokens → roles."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[str, str] = {}

    def add(self, token: str, role: str) -> None:
        with self._lock:
            self._tokens[token] = role

    def lookup(self, token: str) -> str | None:
        """Return role for token, or None if not found."""
        with self._lock:
            return self._tokens.get(token)

    def remove(self, token: str) -> None:
        with self._lock:
            self._tokens.pop(token, None)
