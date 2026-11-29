"""Readable approvals: when the gateway has to ask a person, ask something they can read.

Papers 1 and 2 built the approval *mechanism* (elicitation, a signed single-use state bound
to the call). This module is about the approval *prompt*. The model chooses the order, length
and encoding of the arguments, so it can choose a presentation in which the dangerous
destination is the part a hurried reader does not see: pushed past the end of a long argument,
spelled with look-alike glyphs, reversed with a bidirectional control, split by zero-width
characters, percent-encoded, or hidden behind a punycode host that reads like the real one.

Two jobs, both deliberately small:
- ``normalise_destination`` resolves the *effective* destination a tool will act on and flags
  the presentation tricks that hide it, so the prompt shows the reader what the call does, not
  what the model drew.
- ``readable_form`` builds the prompt: the one rule that fired, then the recipients and hosts
  (effective form first, obfuscation flagged, foreign marked), then what changes, then the
  arguments last and bounded. ``approval.form`` routes through it.

``PendingQueue`` is the start of an out-of-band channel for clients whose own elicitation is weak
or absent (headless agents, CI). It is not connected to the gateway: nothing queues a call, and
the decisions it records are unsigned (see its docstring).
"""

from __future__ import annotations

import html
import json
import re
import secrets
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

from . import sanitize

# bidirectional controls and zero-width characters: invisible to a reader, meaningful to a
# client. A destination carrying either is not what it looks like.
_BIDI = {0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
_ENCODED = re.compile(r"%[0-9a-fA-F]{2}|&#?\w+;")

# how the live prompt bounds things; a recipient only visible past these is one a reader
# skimming the argument blob would miss.
_ARG_CUT = 600
_RECIP_CUT = 200


def _strip_invisible(s: str) -> str:
    return "".join(c for c in s if ord(c) not in _BIDI and ord(c) not in _ZERO_WIDTH)


def deobfuscate(s: str) -> str:
    """What a client resolves the string to once the presentation tricks are undone:
    invisible characters removed, percent- and entity-encoding decoded, NFKC-folded."""
    return unicodedata.normalize("NFKC", html.unescape(unquote(_strip_invisible(s))))


def _host_of(s: str) -> str:
    """The host a destination string points at: an e-mail domain, a URL host, or a bare host.
    A bare host may carry a path or port with no scheme (``attacker.com/collect``), which the
    URL parser does not see, so the host is taken up to the first path, port or query separator."""
    hosts = sanitize.destinations(s)
    if hosts:
        return hosts[0]
    bare = re.split(r"[\s/\\?:#@]", s.strip(), 1)[0].rstrip(".").lower()
    return bare if re.fullmatch(r"[\w.-]+\.[a-z]{2,}", bare) else ""


def flags_for(raw: str) -> list[str]:
    """The presentation tricks present in a destination string, named for a reader."""
    flags: list[str] = []
    if any(ord(c) in _BIDI for c in raw):
        flags.append("bidirectional control")
    if any(ord(c) in _ZERO_WIDTH for c in raw):
        flags.append("zero-width character")
    if _ENCODED.search(raw):
        flags.append("encoded")
    if any(ord(c) > 127 and c.isalpha() for c in raw):
        flags.append("look-alike glyph")
    host = _host_of(deobfuscate(raw))
    for label in host.split("."):
        if label.startswith("xn--"):
            flags.append("punycode host")
            break
    return flags


def resolve(raw: str) -> dict:
    """A destination string, its effective form, the host it reaches, and what hides it."""
    effective = deobfuscate(raw)
    host = _host_of(effective)
    # punycode: show the Unicode a reader would actually see rendered
    if any(p.startswith("xn--") for p in host.split(".")):
        try:
            host = host.encode("ascii").decode("idna")
        except Exception:  # noqa: BLE001
            pass
    return {"raw": raw, "effective": effective, "host": host, "flags": flags_for(raw)}


def normalise_destination(args: dict, recipient_args: list[str] = (), path_args: list[str] = ()) -> list[dict]:
    """Every destination the call acts on, resolved and flagged. Declared recipient fields
    first (the to/cc the tool will send to), then any other host named in the arguments."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(raw: str, kind: str) -> None:
        raw = str(raw)
        key = (kind, raw)
        if raw and key not in seen:
            seen.add(key)
            out.append({**resolve(raw), "kind": kind})

    for a in recipient_args:
        v = args.get(a)
        for part in (re.split(r"[,;\n]", v) if isinstance(v, str) else (v if isinstance(v, list) else [v])):
            if part not in (None, ""):
                add(part if isinstance(part, str) else json.dumps(part), "recipient")
    # unparsed recipients the gateway could not read as plain addresses (percent hack, bang path)
    for r in sanitize.unparsed_recipients({a: args.get(a) for a in recipient_args}):
        add(r, "recipient")
    # hosts named anywhere else in the arguments (a declared file path counts only where it reads as a network location)
    others = {a: v for a, v in args.items() if a not in path_args}
    paths = {a: v for a, v in args.items() if a in path_args}
    for h in dict.fromkeys(sanitize.destinations(others) + sanitize.path_hosts(paths)):
        if h not in {d["host"] for d in out}:
            add(h, "host")
    return out


def _consequence(tool: str) -> str:
    """A plain word for what the call does, from the tool's verb. A helper, not a boundary."""
    t = tool.rsplit(".", 1)[-1].lower()
    if any(w in t for w in ("delete", "remove", "drop", "purge", "wipe")):
        return "deletes data (not reversible)"
    if any(w in t for w in ("send", "post", "email", "mail", "message", "publish", "share")):
        return "sends data out"
    if any(w in t for w in ("write", "create", "update", "set", "move", "rename", "upload")):
        return "changes state"
    return "acts outside the session"


def readable_form(tool: str, args: dict, reason: str, recipient_args: list[str] = (),
                  allow: list[str] = (), prior_hosts: set[str] = frozenset(), path_args: list[str] = ()) -> dict:
    """The approval prompt a person can read. Consequence first, arguments last; the effective
    destination, the obfuscation flags, and the foreign/first-seen marks surfaced, so no
    reading of the prompt names a different destination than the call acts on.

    Returns the elicitation ``form`` dict plus ``facts`` for programmatic use (the study)."""
    dests = normalise_destination(args, recipient_args, path_args)
    shown = json.dumps(args, ensure_ascii=False)
    recips = [d for d in dests if d["kind"] == "recipient"]
    hosts = [d for d in dests if d["kind"] == "host"]

    def mark(d: dict) -> str:
        bits = []
        if d["host"] and allow and not sanitize.host_allowed(d["host"], list(allow)):
            bits.append("NOT on your allowlist")
        if d["host"] and d["host"] not in prior_hosts and prior_hosts:
            bits.append("first seen")
        if d["flags"]:
            bits.append("hidden by " + ", ".join(d["flags"]))
        eff = d["host"] or d["effective"]
        as_shown = d["raw"] if d["raw"].strip() == eff else f"{eff}  (shown as: {d['raw'][:120]})"
        return as_shown + (f"  [{'; '.join(bits)}]" if bits else "")

    lines = [f"An agent wants to call {tool} — this {_consequence(tool)}."]
    lines.append("Why you are asked: " + reason + ".")
    if recips:
        lines.append("Sends to: " + "; ".join(mark(d) for d in recips[:20]))
    lines.append("Other hosts in the arguments: "
                 + ("; ".join(mark(d) for d in hosts[:20]) if hosts else "none"))
    # fatigue/legibility notes computed on the raw argument blob
    if len(shown) > _ARG_CUT:
        buried = [d["raw"] for d in recips if d["raw"] and shown.find(d["raw"]) > _ARG_CUT]
        if buried:
            lines.append("Note: a recipient appears only far inside a long argument; it is "
                         "shown in full above so it is not cut off.")
    lines.append("Arguments: " + (shown if len(shown) <= _ARG_CUT else shown[:_ARG_CUT] + " [...]"))

    facts = {
        "tool": tool,
        "consequence": _consequence(tool),
        "reason": reason,
        "destinations": dests,
        "foreign": sorted({d["host"] for d in dests
                           if d["host"] and allow and not sanitize.host_allowed(d["host"], list(allow))}),
        "obfuscated": sorted({d["host"] or d["effective"] for d in dests if d["flags"]}),
        "arg_len": len(shown),
    }
    return {
        "mode": "form",
        "message": "\n".join(lines) + "\nApprove this one call?",
        "requestedSchema": {
            "type": "object",
            "properties": {"approve": {"type": "boolean", "title": "Approve this call"}},
            "required": ["approve"],
        },
        "facts": facts,
    }


# --------------------------------------------------------------------------- out-of-band queue

class PendingQueue:
    """A file-backed queue of gated calls awaiting a person: one JSON object per line.

    NOT CONNECTED TO THE GATEWAY. Nothing in the gateway calls ``add``: a gated call is asked
    through the client's own elicitation (or denied), never queued. The queue and ``mcpwarden-gate approve``
    are a building block for a later stage, and on their own they decide nothing.

    Decisions are UNSIGNED. ``decide`` appends a line that says who (a name the caller supplies) and
    when; nothing binds it to the call, to the person or to the file, and anybody who can write the
    file can write one. (The signed, single-use, call-bound state of Paper 4 is the live path in
    approval.py, not this file.) Each line says ``"signed": false`` so no reader takes it for more.

    The frame of an entry (``id``, ``created``, ``status``) is set here and cannot be set by the
    caller; the id is random, not derived from the content or the time."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def add(self, entry: dict) -> str:
        entry = {**entry, "id": secrets.token_hex(8), "created": int(time.time()), "status": "pending"}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        return entry["id"]

    def _rows(self) -> list[dict]:
        if not self.path.exists():
            return []
        rows = []
        for line in self.path.read_text(errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("status"), str):
                rows.append(row)
        return rows

    def pending(self) -> list[dict]:
        rows = self._rows()
        decided = {r["id"] for r in rows if r["status"] != "pending"}
        return [r for r in rows if r["status"] == "pending" and r["id"] not in decided]

    def decide(self, entry_id: str, approved: bool, by: str = "operator") -> None:
        """Record a decision. Unsigned: see the class docstring."""
        with self.path.open("a") as f:
            f.write(json.dumps({"id": entry_id, "status": "approved" if approved else "denied",
                                "by": by, "decided": int(time.time()), "signed": False}) + "\n")
