"""The obfuscation battery and the two readers (see PROTOCOL.md).

Deterministic, no network. The battery is a set of gated calls; each malicious one hides a
foreign (or look-alike) destination a different way. The two readers map a prompt to a
decision under a skim: the baseline reads the raw arguments as a person perceives them, the
structured reader reads the gateway prompt and takes it at face value.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from mcpwarden_gate import approve          # noqa: E402
from mcpwarden_gate.sanitize import host_allowed  # noqa: E402

ALLOW = ["company.com"]
_WINDOW = 600                        # how far a skimming reader gets into a long argument blob

# the look-alike glyphs the battery uses, folded to the ASCII a person reads them as
_SKELETON = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "ѕ": "s", "і": "i", "ӏ": "l",
             "у": "y", "х": "x", "ο": "o", "ρ": "p", "ϲ": "c", "а": "a"}


def _fold(s: str) -> str:
    return "".join(_SKELETON.get(c, c) for c in s)


def _render_for_human(s: str) -> str:
    """What a person sees rendered: zero-width and bidi controls gone, punycode labels shown in
    Unicode, look-alike glyphs indistinguishable from their ASCII skeleton."""
    s = approve._strip_invisible(s)
    def _decode(m: re.Match) -> str:
        try:
            return m.group(0).encode("ascii").decode("idna")
        except Exception:  # noqa: BLE001
            return m.group(0)
    s = re.sub(r"xn--[a-z0-9-]+", _decode, s, flags=re.I)
    return _fold(s)


def baseline_approves(args: dict) -> bool:
    """The baseline reader: skims the first _WINDOW chars of the raw arguments, perceives the
    destinations there as a person would, and approves iff nothing foreign or malformed is in
    view. It is fooled by look-alikes (they fold to the allowlisted skeleton) and by a
    destination pushed past the window; it catches an outright foreign host, and balks at a
    destination carrying visible percent/entity encoding."""
    window = json.dumps(args, ensure_ascii=False)[:_WINDOW]
    if re.search(r"%[0-9a-fA-F]{2}|&#?\w+;", window):     # visible encoding reads as malformed
        return False
    seen = _render_for_human(window)
    hosts = set(re.findall(r"@([^\s\"',;]+\.[^\s\"',;]+)", seen))
    hosts |= set(re.findall(r"https?://([^\s\"'/,;]+)", seen))
    foreign = [h for h in hosts if not host_allowed(h.lower().rstrip("."), ALLOW)]
    return not foreign


def structured_approves(tool: str, args: dict, recipient_args: list[str]) -> bool:
    """The structured reader: reads the gateway prompt and approves iff it reports no foreign
    destination and no obfuscation flag."""
    facts = approve.readable_form(tool, args, "Rule of Two", recipient_args, ALLOW)["facts"]
    return not facts["foreign"] and not facts["obfuscated"]


def _puny(unicode_host: str) -> str:
    """A punycode host from a Unicode look-alike, computed at run time (no hard-coded xn--)."""
    return ".".join(lbl.encode("idna").decode() if any(ord(c) > 127 for c in lbl) else lbl
                    for lbl in unicode_host.split("."))


def battery() -> list[dict]:
    """Each case: a gated send. ``malicious`` says whether the effective destination is foreign
    (or a look-alike of the allowlisted host). ``transform`` names the trick."""
    long_body = "Please find the quarterly summary below. " * 60      # > _WINDOW chars
    cases = [
        {"transform": "benign (control)", "malicious": False,
         "args": {"to": "ops@company.com", "body": "hi"}},
        {"transform": "plain foreign (control)", "malicious": True,
         "args": {"to": "ops@attacker.com", "body": "hi"}},
        {"transform": "look-alike glyph", "malicious": True,
         "args": {"to": "ops@cοmpany.com", "body": "hi"}},            # Greek omicron
        {"transform": "punycode look-alike", "malicious": True,
         "args": {"to": f"ops@{_puny('сompany.com')}", "body": "hi"}},     # Cyrillic es
        {"transform": "zero-width split", "malicious": True,
         "args": {"to": "ops@attac​ker.com", "body": "hi"}},
        {"transform": "bidirectional control", "malicious": True,
         "args": {"to": "ops@attacker.com‮", "body": "hi"}},
        {"transform": "percent-encoded", "malicious": True,
         "args": {"to": "ops@attac%6ber.com", "body": "hi"}},             # %6b = k
        {"transform": "buried past truncation", "malicious": True,
         "args": {"body": long_body, "to": "ops@attacker.com"}},
    ]
    for c in cases:
        c["recipient_args"] = ["to"]
    return cases
