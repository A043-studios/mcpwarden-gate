"""Golden examples G1..G16 and rejections X1..X5 of docs/SPEC-manage.md, section 3.2, copied literally.

Each golden is (id, key, old, op, new). ``old``/``new`` are the lines of the file exactly as in the spec (LF; the
tests derive the CRLF variant by replacing "\\n" with "\\r\\n"). ``key`` says where the lines sit:
``egress`` -> inside ``[gateway]``, ``allow`` -> inside ``[profiles.p]``.
"""

from __future__ import annotations


def _allow(tool):
    return {"op": "allow_tool", "profile": "p", "tool": tool}


def _disallow(tool):
    return {"op": "disallow_tool", "profile": "p", "tool": tool}


def _add(domain):
    return {"op": "add_egress", "domain": domain}


GOLDEN = [
    ("G1", "egress", 'egress_allow = ["a.example"]     # where\n', _add("b.example"),
     'egress_allow = ["a.example", "b.example"]     # where\n'),
    ("G2", "egress", 'egress_allow = [ "a.example","b.example" ]\n', _add("c.example"),
     'egress_allow = [ "a.example","b.example", "c.example" ]\n'),
    ("G3", "egress", 'egress_allow = []\n', _add("a.example"), 'egress_allow = ["a.example"]\n'),
    ("G4", "allow", 'allow = ["x.a", "x.b",]\n', _allow("x.c"), 'allow = ["x.a", "x.b", "x.c",]\n'),
    ("G5", "allow", 'allow = ["x.a", "x.b", "x.c"]\n', _disallow("x.b"), 'allow = ["x.a", "x.c"]\n'),
    ("G6", "allow", 'allow = ["x.a","x.b"]\n', _disallow("x.a"), 'allow = ["x.b"]\n'),
    ("G7", "allow", 'allow = ["x.a", "x.b"]\n', _disallow("x.b"), 'allow = ["x.a"]\n'),
    ("G8", "allow", 'allow = ["x.a", "x.b",]\n', _disallow("x.b"), 'allow = ["x.a",]\n'),
    ("G9", "allow", 'allow = [ "x.a" ]\n', _disallow("x.a"), 'allow = []\n'),
    ("G10", "allow", "allow = ['x.a']\n", _allow("x.b"), "allow = ['x.a', \"x.b\"]\n"),
    ("G11", "allow", 'allow = [\n    "x.a",\n    "x.b",\n]\n', _allow("x.c"),
     'allow = [\n    "x.a",\n    "x.b",\n    "x.c",\n]\n'),
    ("G12", "allow", 'allow = [\n  "x.a",\n  "x.b"\n]\n', _allow("x.c"),
     'allow = [\n  "x.a",\n  "x.b",\n  "x.c"\n]\n'),
    ("G13", "allow", 'allow = [\n  "x.a",\n  "x.b",\n  "x.c"\n]\n', _disallow("x.b"),
     'allow = [\n  "x.a",\n  "x.c"\n]\n'),
    ("G14", "allow", 'allow = [\n  "x.a",\n  "x.b"\n]\n', _disallow("x.b"), 'allow = [\n  "x.a"\n]\n'),
    ("G15", "allow", 'allow = [\n  "x.a",\n  "x.b",\n]\n', _disallow("x.b"), 'allow = [\n  "x.a",\n]\n'),
    ("G16", "allow", 'allow = [\n  "x.a",\n]\n', _disallow("x.a"), 'allow = []\n'),
]

# Rejections X1..X5: (id, old lines, operation).
REJECT = [
    ("X1", 'allow = ["x.a", # c\n "x.b"]\n', _allow("x.c")),
    ("X2", 'allow = ["x.a",\n "x.b"]\n', _allow("x.c")),
    ("X3", 'allow = [\n  "x.a", "x.b",\n]\n', _allow("x.c")),
    ("X4", 'allow = [1, 2]\n', _allow("x.c")),
    ("X5", 'allow = [\n]\n', _allow("x.c")),
]

SKELETON = """[gateway]
owner = "o@example.org"
{GW}
[servers.x]
command = ["true"]

[profiles.p]
{PROF}
[profiles.q]
allow = ["x.a"]
"""


def render(key: str, snippet: str) -> str:
    """The policy text with ``snippet`` in the right table; the other slot gets a neutral line."""
    if key == "egress":
        return SKELETON.replace("{GW}\n", snippet).replace("{PROF}\n", 'allow = ["x.a"]\n')
    return SKELETON.replace("{GW}\n", "").replace("{PROF}\n", snippet)


def snippet_span(key: str, snippet: str) -> tuple[int, int]:
    """1-based first and last line of the snippet inside ``render`` (LF counting)."""
    first = 3 if key == "egress" else 7
    return first, first + snippet.count("\n") - 1
