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

``inbox_view`` is the same prompt for the local approvals inbox (``inbox.py``): the form, a bounded preview of
the arguments with secrets masked and invisible characters made visible, for a person who decides in a terminal
or in the dashboard, apart from the model's chat window.
"""

from __future__ import annotations

import html
import json
import math
import re
import unicodedata
from urllib.parse import unquote

from . import sanitize
from .inbox import PREVIEW_FIELDS, PREVIEW_NAME, PREVIEW_VALUE

# bidirectional controls and zero-width characters: invisible to a reader, meaningful to a
# client. A destination carrying either is not what it looks like.
_BIDI = {0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
_ENCODED = re.compile(r"%[0-9a-fA-F]{2}|&#?\w+;")

# how the live prompt bounds things; a recipient only visible past these is one a reader
# skimming the argument blob would miss.
_ARG_CUT = 600
_RECIP_CUT = 200
_PLAIN_SHOWN = 20          # destinations that are neither foreign nor hidden: listed up to this many, then counted
_RISKY_SHOWN = 50          # foreign or hidden destinations: listed in full up to this many (a message has a size)


def _show(text, limit: int) -> str:
    """Foreign text as it may stand in a prompt: secrets masked, control, bidi and invisible characters made
    visible (``\\uXXXX``), at most ``limit`` characters."""
    from .scan import fsafe
    return fsafe(text, limit)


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

    def foreign(d: dict) -> bool:
        return bool(d["host"] and allow and not sanitize.host_allowed(d["host"], list(allow)))

    def risky(d: dict) -> bool:
        return foreign(d) or bool(d["flags"])

    def mark(d: dict) -> str:
        bits = []
        if foreign(d):
            bits.append("NOT on your allowlist")
        if d["host"] and d["host"] not in prior_hosts and prior_hosts:
            bits.append("first seen")
        if d["flags"]:
            bits.append("hidden by " + ", ".join(d["flags"]))
        eff = d["host"] or d["effective"]
        # foreign text: secrets masked and control characters made visible, so it cannot forge a line of this prompt
        as_shown = _show(d["raw"], 200) if d["raw"].strip() == eff else f"{_show(eff, 200)}  (shown as: {_show(d['raw'], 120)})"
        return as_shown + (f"  [{'; '.join(bits)}]" if bits else "")

    def listing(items: list[dict]) -> str:
        """Foreign and hidden destinations first and every one of them (up to ``_RISKY_SHOWN``), then the others up to
        ``_PLAIN_SHOWN``; what is left out is counted, never silently dropped."""
        bad = [d for d in items if risky(d)]
        rest = [d for d in items if not risky(d)]
        shown = bad[:_RISKY_SHOWN] + rest[:_PLAIN_SHOWN]
        left = len(items) - len(shown)
        return "; ".join(mark(d) for d in shown) + (f"; and {left} more NOT listed here" if left else "")

    lines = [f"An agent wants to call {tool} — this {_consequence(tool)}."]
    lines.append("Why you are asked: " + reason + ".")
    if len(dests) > _PLAIN_SHOWN:
        lines.append(f"WARNING: this call names {len(dests)} destinations. A long list hides the one that matters: "
                     "the foreign and hidden ones are listed first. Check every one or decline.")
    if recips:
        lines.append("Sends to: " + listing(recips))
    lines.append("Other hosts in the arguments: " + (listing(hosts) if hosts else "none"))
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


_SECRET_NAME_WORDS = frozenset({"pin", "otp", "cvv", "cvc", "passcode", "mnemonic", "seed"})   # besides scan.name_is_secret
_TOKEN = re.compile(r"[A-Za-z0-9+=_-]{20,}\Z")


def _entropy(text: str) -> float:
    n = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _looks_like_a_key(text: str) -> bool:
    """A long value without a blank that looks drawn at random: letters and digits, a high entropy. A heuristic
    (a long file name may be caught, a plain-word passphrase is not): what it hides, the person sees as ``***``."""
    t = text.strip()
    if len(t) < 20 or not _TOKEN.match(t) or not (any(c.isdigit() for c in t) and any(c.isalpha() for c in t)):
        return False
    e = _entropy(t)
    return e >= 4.0 or (len(t) >= 32 and e >= 3.7)


def mask_value(name, value) -> str:
    """The text of one argument value for a person: ``***`` when the name says it is a secret (``password``,
    ``api_key``), when the value is a JSON-like structure with such a key, or when it looks like a key; otherwise the
    value with every recognisable secret in it replaced and invisible characters made visible (not shortened)."""
    from .scan import _WORD_RE, json_secret, name_is_secret
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    named = name_is_secret(str(name)) or any(w.lower() in _SECRET_NAME_WORDS for w in _WORD_RE.findall(str(name)[:128]))
    if named or json_secret(text) or _looks_like_a_key(text):
        return "***"
    return text


def preview_of(args: dict) -> tuple[dict, int]:
    """The arguments of a call as a person may see them in the inbox: at most ``PREVIEW_FIELDS`` fields, each value at
    most ``PREVIEW_VALUE`` characters, secrets masked (by their name, their JSON shape, their look and the patterns of
    ``scan``), invisible characters made visible. ``(preview, more)``: ``more`` is the number of fields left out. The
    values stand here and nowhere else (never in the audit log)."""
    items = list(args.items())
    shown: dict[str, str] = {}
    for name, value in items[:PREVIEW_FIELDS]:
        shown[_show(name, PREVIEW_NAME)] = _show(mask_value(name, value), PREVIEW_VALUE)
    return shown, max(0, len(items) - PREVIEW_FIELDS)


def inbox_view(tool: str, args: dict, reason: str, recipient_args: list[str] = (), allow: list[str] = (),
               path_args: list[str] = ()) -> tuple[dict, dict, int]:
    """``(form, preview, preview_more)`` for a request of the inbox: ``form`` is ``{"message", "facts"}`` of
    ``readable_form`` with every foreign text safe (no raw argument text: the arguments line of the message is the
    shortened, masked preview)."""
    tool_s, reason_s = _show(tool, 300), _show(reason, 600)
    built = readable_form(tool_s, args, reason_s, recipient_args, allow, frozenset(), path_args)
    preview, more = preview_of(args)
    lines = built["message"].split("\n")
    for i in range(len(lines) - 1, -1, -1):
        if lines[i].startswith("Arguments: "):
            lines[i] = ("Arguments (shortened, secrets masked): " + json.dumps(preview, ensure_ascii=False)
                        + (f" [and {more} more]" if more else ""))
            break
    facts = dict(built["facts"])
    foreign = set(facts["foreign"])
    ordered = sorted(facts["destinations"], key=lambda d: not (d["flags"] or (d["host"] and d["host"] in foreign)))
    facts["dest_total"] = len(ordered)
    facts["destinations"] = [{"raw": _show(d["raw"], 200), "effective": _show(d["effective"], 200),
                              "host": _show(d["host"], 200), "kind": d["kind"], "flags": list(d["flags"])}
                             for d in ordered[:50]]               # foreign and hidden ones first: never cut away
    for k in ("foreign", "obfuscated"):
        facts[k] = [_show(x, 200) for x in facts[k][:50]]
    return {"message": "\n".join(lines), "facts": facts}, preview, more
