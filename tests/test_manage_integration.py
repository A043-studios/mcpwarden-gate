"""Integration of M2a (PR "m2a-integrate"): properties that the merge of the builder and the blind spec tests needed
and that no spec test states (docs/SPEC-manage.md 4.1, 4.4, 4.5, 3.2). Written after the merge, with the code in view."""
from __future__ import annotations

import random

import pytest

from mcpwarden_gate import manage_edit

CASES = ["x.a", "x.b", "y.a", "y.b", "z.c"]


def _array(rng: random.Random, n: int) -> bytes:
    vals = [rng.choice(CASES) + str(rng.randrange(3)) for _ in range(n)]
    style = rng.choice(["single", "multi"])
    trailing = rng.random() < 0.5
    if style == "single":
        sep = rng.choice([", ", ",", " ,  ", ",\t"])
        body = sep.join(f'"{v}"' for v in vals)
        lead, tail = rng.choice(["", " "]), rng.choice(["", " "])
        return (b"[" + lead.encode() + body.encode() + (b"," if trailing else b"") + tail.encode() + b"]")
    ind = rng.choice(["  ", "\t", "    "])
    lines = []
    for i, v in enumerate(vals):
        comma = "," if (i < len(vals) - 1 or trailing) else ""
        lines.append(f'{ind}"{v}"{comma}')
        if rng.random() < 0.2:
            lines.append("")
    return b"[\n" + "\n".join(lines).encode() + b"\n]"


@pytest.mark.parametrize("seed", range(40))
def test_removal_in_one_pass_is_byte_identical_to_cutting_one_match_at_a_time(seed):
    rng = random.Random(seed)
    for _ in range(60):
        text = _array(rng, rng.randrange(1, 9))
        for action in (("remove_prefix", "x."), ("remove_prefix", "y."), ("remove_eq", "x.a1", False),
                       ("remove_eq", "z.c0", False), ("remove_prefix", "")):
            try:
                want = manage_edit._remove_all_slow(text, action, b"\n", 1)
            except Exception as exc:                      # refused: the fast path refuses the same input
                with pytest.raises(type(exc)):
                    manage_edit._remove_all(text, action, 1)
                continue
            assert manage_edit._remove_all(text, action, 1) == want, (text, action)


def test_removal_of_thousands_of_entries_is_linear_enough():
    import time
    entries = ", ".join(f'"s.t{i:05d}"' for i in range(20000)).encode()
    text = b"[" + entries + b', "keep.me"]'
    t0 = time.monotonic()
    out = manage_edit.transform_array(text, [("remove_prefix", "s.")], b"\n", 1)
    assert out == b'["keep.me"]' and time.monotonic() - t0 < 1.5
