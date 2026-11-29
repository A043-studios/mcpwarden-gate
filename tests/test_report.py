"""`mcpwarden-gate report`, written from docs/SPEC-report.md (section 5, acceptance) only.

Black-box: every test calls the CLI in a subprocess (`python -m mcpwarden_gate report ...`) and inspects the
HTML with html.parser. The module `mcpwarden_gate.report` is never imported. Input logs are synthetic:
`Audit(...)` for ordinary v2 logs, hand-written chained JSONL for v1, tampered, XSS and label logs.

The spec does not fix headings, ids (other than `#s-<session_id>`), class names or wording of banners
and warnings. Tests therefore match headings by keyword alternatives (German or English), compare
reports differentially where markup is unknown, and mark what the spec leaves open with
xfail(strict=False, reason="spec-unklar: ...").
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest

from mcpwarden_gate import evidence as ev
from mcpwarden_gate.audit import Audit

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
_VENV_PY = Path("/Users/t.gelzleichter/Claude/A043_Paper/mcpgate-ops/.venv/bin/python")
PY = str(_VENV_PY) if _VENV_PY.exists() else sys.executable
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0                      # 2001-09-09, never "today"
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()
POLICY_B = hashlib.sha256(b"policy-b").hexdigest()
SID1, SID2 = "0123456789abcdef", "fedcba9876543210"
SECRET = "S3CR3T-PAYLOAD-VALUE-9f8e7d"
BIDI = "‮‪‫‬‭⁦⁧⁨⁩‎‏؜"
BAD_CHARS = set(BIDI) | {chr(i) for i in range(32) if chr(i) not in "\n\r\t"} | {"\x7f", " ", " ", "\x85"}


# --------------------------------------------------------------------------- log builders
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def rows(sid, specs, profile="inbox_summary", ts0=T0, policy=POLICY_A, start=True, end=True,
         end_labels=("D", "U"), version="2", prefix_prev=GENESIS):
    """Chained v2 rows (hash rule of SPEC-audit-v2 section 2). `specs` = [(event, {fields}), ...]."""
    seq_specs = []
    if start:
        seq_specs.append(("session_start", {"policy_sha256": policy, "lock_sha256": "", "gateway_version": "1.0.0",
                                            "protocol_version": "2025-11-25"}))
    seq_specs += list(specs)
    if end:
        n = len(specs)
        seq_specs.append(("session_end", {"calls": n, "blocked": 0, "approvals": 0, "labels": list(end_labels)}))
    out, prev = [], prefix_prev
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": profile, "identity": ""}
        digest = hashlib.sha256((prev + "\n" + _canon(body)).encode()).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": digest})
        prev = digest
    return out


def write_log(path: Path, records) -> Path:
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    return Path(path)


def allowed(i, labels=None, tool=None, host="yourcompany.example"):
    f = {"tool": tool or f"mail.send_{i}", "control": "egress", "reason": "ok", "destinations": [host],
         "args_sha256": "0" * 16}
    if labels is not None:
        f["labels"] = labels
    return ("call_allowed", f)


def blocked(control="egress", tool="mail.send_email", reason="recipient not allowed", labels=None, host=None):
    f = {"tool": tool, "control": control, "reason": reason}
    if host:
        f["destinations"] = [host]
    if labels is not None:
        f["labels"] = labels
    return ("call_blocked", f)


def simple_specs(n=3):
    return [allowed(i) for i in range(n)]


@pytest.fixture
def log_file(tmp_path):
    return write_log(tmp_path / "audit.jsonl", rows(SID1, simple_specs()))


@pytest.fixture
def policy_file(tmp_path):
    p = tmp_path / "gateway.toml"
    p.write_text('[gateway]\nowner = "tim@yourcompany.example"\negress_allow = ["yourcompany.example"]\n'
                 'audit_log = "audit.jsonl"\n', encoding="utf-8")
    return p


# --------------------------------------------------------------------------- CLI runner
def run(log, out=None, policy=None, extra=(), cwd=None, env=None, timeout=180):
    cmd = [PY, "-m", "mcpwarden_gate", "report"]
    if policy is not None:
        cmd += ["--policy", str(policy)]
    if log is not None:
        cmd += ["--log", str(log)]
    if out is not None:
        cmd += ["--out", str(out)]
    cmd += list(extra)
    full_env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONDONTWRITEBYTECODE": "1"}
    full_env.pop("PYTHONHASHSEED", None)
    full_env.update(env or {})
    return subprocess.run(cmd, capture_output=True, cwd=str(cwd or ROOT), env=full_env, timeout=timeout)


def report(tmp_path, records_or_path, name="r.html", policy=None, extra=(), **kw) -> str:
    """Generate a report for these rows (or this existing log path); return the HTML."""
    if isinstance(records_or_path, (str, Path)):
        log = records_or_path
    else:
        log = write_log(tmp_path / f"log_{name}.jsonl", records_or_path)
    out = tmp_path / name
    cp = run(log, out=out, policy=policy, extra=extra, **kw)
    assert cp.returncode == 0, cp.stderr.decode(errors="replace")
    return out.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- HTML model
class Doc(HTMLParser):
    """Collects start tags (with attrs), visible text tokens, headings, and raw-markup per id."""

    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.html = html
        self.tags = []                 # (tag, {attr: value}, ancestors-tuple-of-ids)
        self.tokens = []               # ("h", level, text) | ("t", text)
        self.stack = []                # (tag, id)
        self.scripts = 0
        self._head_text = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        self.tags.append((tag, a, tuple(i for _, i in self.stack if i)))
        if tag not in ("meta", "br", "hr", "img", "input", "link", "rect", "path", "line", "circle"):
            self.stack.append((tag, a.get("id", "")))
        if tag == "script":
            self.scripts += 1
        if re.fullmatch(r"h[1-6]", tag):
            self._head_text = []

    def handle_startendtag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        self.tags.append((tag, a, tuple(i for _, i in self.stack if i)))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break
        if re.fullmatch(r"h[1-6]", tag) and self._head_text is not None:
            self.tokens.append(("h", int(tag[1]), " ".join("".join(self._head_text).split())))
            self._head_text = None

    def handle_data(self, data):
        if any(t == "style" for t, _ in self.stack):
            return
        if self._head_text is not None:
            self._head_text.append(data)
        elif data.strip():
            self.tokens.append(("t", " ".join(data.split())))

    # helpers
    def find(self, tag):
        return [(a, anc) for t, a, anc in self.tags if t == tag]

    def all_attrs(self):
        return [(t, k, v) for t, a, _ in self.tags for k, v in a.items()]

    def ids(self):
        return [a["id"] for _, a, _ in self.tags if a.get("id")]

    def headings(self):
        return [(lvl, text) for kind, *rest in self.tokens if kind == "h" for lvl, text in [tuple(rest)]]

    def section(self, pattern):
        """Visible text of the first heading matching `pattern` up to the next heading of equal/higher rank."""
        toks = self.tokens
        for i, t in enumerate(toks):
            if t[0] == "h" and re.search(pattern, t[2], re.I):
                lvl, out = t[1], [t[2]]
                for u in toks[i + 1:]:
                    if u[0] == "h" and u[1] <= lvl:
                        break
                    out.append(u[2] if u[0] == "h" else u[1])
                return " ".join(out)
        return None

    def top(self):
        """Head + banner: all text before the first heading of the overview section."""
        out = []
        for t in self.tokens:
            if t[0] == "h" and re.search(r"übersicht|overview|summary", t[2], re.I):
                break
            out.append(t[2] if t[0] == "h" else t[1])
        return " ".join(out)

    def text(self):
        return " ".join(t[2] if t[0] == "h" else t[1] for t in self.tokens)

    def detail_block_markup(self, sid):
        """Raw markup of the element with id s-<sid> (balanced scan on the raw string)."""
        m = re.search(r'<(\w+)\b[^>]*\bid="s-%s"[^>]*>' % re.escape(sid), self.html)
        if not m:
            return None
        tag, i, depth = m.group(1), m.end(), 1
        for mm in re.finditer(r"<(/?)%s\b[^>]*>" % tag, self.html[i:]):
            depth += -1 if mm.group(1) else 1
            if depth == 0:
                return self.html[m.start(): i + mm.end()]
        return self.html[m.start():]


def parse(html) -> Doc:
    return Doc(html)


def svgs(markup):
    return re.findall(r"<svg\b.*?</svg>", markup, re.S)


# --------------------------------------------------------------------------- helper sanity
def test_helper_rows_are_a_valid_v2_chain(tmp_path):
    p = write_log(tmp_path / "l.jsonl", rows(SID1, simple_specs()) + rows(SID2, simple_specs(), policy=POLICY_B))
    recs, bad = ev.load_log(p)
    res = ev.verify_log(recs)
    assert not bad and res["ok"], res


# --------------------------------------------------------------------------- CLI / exit codes
def test_exit_0_and_file_written(tmp_path, log_file):
    out = tmp_path / "out.html"
    cp = run(log_file, out=out)
    assert cp.returncode == 0, cp.stderr
    assert out.read_bytes().lstrip().lower().startswith(b"<!doctype html")


def test_default_out_is_mcpwarden_gate_report_html_in_cwd(tmp_path, log_file, policy_file):
    cp = run(log_file, policy=policy_file, cwd=tmp_path)
    assert cp.returncode == 0, cp.stderr
    assert (tmp_path / "mcpwarden-gate-report.html").is_file()


def test_out_dash_writes_to_stdout_and_creates_no_file(tmp_path, log_file, policy_file):
    cp = run(log_file, out="-", policy=policy_file, cwd=tmp_path)
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.lstrip().lower().startswith(b"<!doctype html")
    assert not (tmp_path / "-").exists()
    assert not (tmp_path / "mcpwarden-gate-report.html").exists()
    # same bytes as the file variant
    out = tmp_path / "f.html"
    assert run(log_file, out=out, policy=policy_file, cwd=tmp_path).returncode == 0
    assert cp.stdout == out.read_bytes()


def test_title_option_is_used_and_escaped(tmp_path, log_file):
    html = report(tmp_path, log_file, extra=["--title", 'Mein <b id="pwn">Titel</b>'])
    d = parse(html)
    assert "pwn" not in d.ids() and not d.find("b")
    assert "Mein" in d.text() and "Titel" in d.text()


def test_missing_log_exit_2(tmp_path):
    out = tmp_path / "o.html"
    cp = run(tmp_path / "nope.jsonl", out=out)
    assert cp.returncode == 2


def test_empty_log_file_exit_2(tmp_path):
    p = tmp_path / "empty.jsonl"
    p.write_bytes(b"")
    assert run(p, out=tmp_path / "o.html").returncode == 2


def test_empty_log_directory_exit_2(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    assert run(d, out=tmp_path / "o.html").returncode == 2


@pytest.mark.xfail(strict=False, reason="spec-unklar: ob bei Exit 2 die Ausgabedatei garantiert nicht entsteht "
                                        "(Spec: 'nie ein Bericht ohne Prüfergebnis')")
def test_no_report_file_on_exit_2(tmp_path):
    out = tmp_path / "o.html"
    run(tmp_path / "nope.jsonl", out=out)
    assert not out.exists()


def test_directory_log_mode(tmp_path):
    d = tmp_path / "logs/"
    for i, (policy, prof) in enumerate([(POLICY_A, "p1"), (POLICY_B, "p2")]):
        a = Audit(str(d) + "/")
        a.log("session_start", policy_sha256=policy, lock_sha256="", gateway_version="1.0.0",
              protocol_version="2025-11-25")
        a.log("call_allowed", tool="mail.send_0", control="egress", reason="ok", destinations=["yourcompany.example"])
        a.log("session_end", calls=1, blocked=0, approvals=0, labels=[])
    html = report(tmp_path, d)
    assert POLICY_A[:12] in html and POLICY_B[:12] in html


# --------------------------------------------------------------------------- 5.2 sections
def rich_rows():
    s1 = [
        allowed(0, labels=[]),
        allowed(1, labels=["D"], host="yourcompany.example"),
        allowed(2, labels=["D", "U"], tool="web.fetch", host="evil.example"),
        blocked("rule_of_two", tool="mail.send_email", reason="private+untrusted+exfil", labels=["D", "U"],
                host="attacker.example"),
        blocked("egress", tool="mail.send_email", reason="recipient not allowed", host="attacker.example"),
        blocked("egress", tool="mail.send_email", reason="recipient not allowed", host="attacker.example"),
        ("approval_requested", {"tool": "mail.send_email", "control": "flow", "mode": "elicitation"}),
        ("approval_granted", {"tool": "mail.send_email", "control": "flow"}),
        ("approval_stamped", {"tool": "files.read_file", "control": "approval"}),
        ("server_quarantined", {"server": "evilsrv", "reason": "start command differs from lock file"}),
        ("tool_quarantined", {"tool": "mail.drifted_tool", "status": "CHANGED"}),
    ]
    s2 = [allowed(0, labels=["D"]), blocked("pinning", tool="weather.get_forecast", reason="tool changed")]
    return (rows(SID1, s1, profile="inbox_summary", policy=POLICY_A, end_labels=("D", "U"))
            + rows(SID2, s2, profile="assistant", policy=POLICY_B, ts0=T0 + 5000, end=False))


SECTION_PATTERNS = {
    "overview": r"übersicht|overview",
    "sessions": r"sessions?\b",
    "blocks": r"blockier|block",
    "egress": r"ziele|egress|destination",
    "approvals": r"freigabe|approval",
    "quarantine": r"quarant|drift",
}


@pytest.fixture
def rich_doc(tmp_path, policy_file):
    html = report(tmp_path, rich_rows(), policy=policy_file)
    return parse(html), html


def test_all_sections_present_as_headings(rich_doc):
    d, _ = rich_doc
    heads = d.headings()
    assert any(l == 1 for l, _ in heads), "one h1 (title)"
    assert sum(1 for l, _ in heads if l == 2) >= 6
    for name, pat in SECTION_PATTERNS.items():
        assert any(re.search(pat, t, re.I) for _, t in heads), f"no heading for {name}: {heads}"


def test_section_order_follows_spec(rich_doc):
    d, _ = rich_doc
    heads = [t for l, t in d.headings() if l == 2]
    pos = []
    for name in ("overview", "sessions", "blocks", "egress", "approvals", "quarantine"):
        idx = next((i for i, t in enumerate(heads) if re.search(SECTION_PATTERNS[name], t, re.I)), None)
        assert idx is not None, name
        pos.append(idx)
    assert pos == sorted(pos), (pos, heads)


def test_session_detail_blocks_have_anchor_per_session(rich_doc):
    d, _ = rich_doc
    ids = d.ids()
    assert f"s-{SID1}" in ids and f"s-{SID2}" in ids
    for sid in (SID1, SID2):
        assert d.detail_block_markup(sid) is not None


def test_session_detail_timeline_lists_every_event_with_fields(rich_doc):
    d, html = rich_doc
    block = parse(f"<div>{d.detail_block_markup(SID1)}</div>")
    text = block.text()
    for needle in ("call_allowed", "call_blocked", "mail.send_email", "web.fetch", "rule_of_two", "egress",
                   "recipient not allowed", "approval_requested", "approval_granted", "server_quarantined"):
        assert needle in text, needle
    rows_ = block.find("tr")
    # header + 1 session_start + 11 specs + session_end = 13 events, each its own row
    assert len(rows_) >= 13


def test_overview_counts_and_policy_hashes(rich_doc):
    d, html = rich_doc
    ov = d.section(SECTION_PATTERNS["overview"])
    assert ov is not None
    assert POLICY_A[:12] in html and POLICY_B[:12] in html
    assert POLICY_A[:13] not in re.sub(r'title="[^"]*"', "", html), "text shows only 12 chars"
    titles = [a.get("title") for _, a, _ in d.tags if a.get("title")]
    assert POLICY_A in titles and POLICY_B in titles, "full hash in title attribute"
    assert re.search(r"\b2\b", ov), "2 sessions"


def test_sessions_table_has_a_row_per_session_with_profile(rich_doc):
    d, _ = rich_doc
    sec = d.section(SECTION_PATTERNS["sessions"])
    assert sec and "inbox_summary" in sec and "assistant" in sec


def test_blocks_section_counts_controls_tools_and_unique_reasons(rich_doc):
    d, _ = rich_doc
    sec = d.section(SECTION_PATTERNS["blocks"])
    assert sec
    for needle in ("egress", "rule_of_two", "pinning", "mail.send_email", "weather.get_forecast",
                   "private+untrusted+exfil", "tool changed"):
        assert needle in sec, needle
    assert sec.count("recipient not allowed") == 1, "unique reasons, frequency as count"
    assert re.search(r"\b3\b", sec), "mail.send_email was blocked 3 times (counts present)"


def test_egress_section_lists_hosts_with_first_sighting(rich_doc):
    d, _ = rich_doc
    sec = d.section(SECTION_PATTERNS["egress"])
    assert sec
    for host in ("yourcompany.example", "evil.example", "attacker.example"):
        assert host in sec, host
    assert SID1[:8] in sec, "first sighting names the session"


def test_egress_allowlist_known_with_policy_unknown_without(tmp_path, policy_file):
    recs = rows(SID1, [allowed(0, host="yourcompany.example"), allowed(1, host="evil.example")])
    with_pol = parse(report(tmp_path, recs, name="a.html", policy=policy_file))
    sec = with_pol.section(SECTION_PATTERNS["egress"])
    assert not re.search(r"unbekannt|unknown", sec, re.I)

    def verdict(doc, host):
        for t, a, _ in doc.tags:
            pass
        m = re.search(r"<tr\b(?:(?!</tr>).)*?%s(?:(?!</tr>).)*?</tr>" % re.escape(host), doc.html, re.S)
        assert m, host
        txt = parse(f"<table>{m.group(0)}</table>").text()
        return re.sub(r"\b[0-9a-f]{8,}\b|\d+|" + re.escape(host), "", txt).strip()

    assert verdict(with_pol, "yourcompany.example") != verdict(with_pol, "evil.example")
    # no explicit --policy: the allowlist is unknown (default gateway.toml of the repo must not be used)
    no_pol_html = report(tmp_path, recs, name="b.html")
    sec2 = parse(no_pol_html).section(SECTION_PATTERNS["egress"])
    assert re.search(r"unbekannt|unknown", sec2, re.I)


def test_approvals_section_counts(rich_doc):
    d, _ = rich_doc
    sec = d.section(SECTION_PATTERNS["approvals"])
    assert sec
    assert re.search(r"\b1\b", sec)
    assert "flow" in sec


def test_quarantine_section_shows_server_tool_and_reason(rich_doc):
    d, _ = rich_doc
    sec = d.section(SECTION_PATTERNS["quarantine"])
    assert sec
    for needle in ("evilsrv", "start command differs from lock file", "mail.drifted_tool", "CHANGED"):
        assert needle in sec, needle


def test_footer_has_sha256_of_input_log_bytes_and_version(tmp_path, policy_file):
    p = write_log(tmp_path / "x.jsonl", rich_rows())
    html = report(tmp_path, p, policy=policy_file)
    assert hashlib.sha256(p.read_bytes()).hexdigest() in html
    d = parse(html)
    assert re.search(r"version|v\d+\.\d+", d.text(), re.I)


def test_header_period_uses_ts_min_max_from_log(tmp_path):
    html = report(tmp_path, rows(SID1, simple_specs(), ts0=T0))          # 2001-09-09
    text = parse(html).top()
    assert "2001" in text


def test_chain_ok_shows_ok_without_broken(tmp_path, log_file):
    top = parse(report(tmp_path, log_file)).top()
    assert re.search(r"\bok\b", top, re.I)
    assert "BROKEN" not in top


def test_unterminated_session_warning_in_banner_area(tmp_path):
    top = parse(report(tmp_path, rows(SID1, simple_specs(), end=False))).top()
    assert "unterminated" in top


# --------------------------------------------------------------------------- 5.2 label strip
def label_rows(r2_index, with_r2=True, n=8):
    specs = []
    for i in range(n):
        labels = [] if i < 2 else (["D"] if i < 4 else ["D", "U"])
        if with_r2 and i == r2_index:
            specs.append(blocked("rule_of_two", tool="mail.send_email", reason="rule of two", labels=labels))
        else:
            specs.append(allowed(i, labels=labels))
    return rows(SID1, specs)


def strip_svg(tmp_path, recs, name):
    html = report(tmp_path, recs, name=name)
    d = parse(html)
    block = d.detail_block_markup(SID1)
    assert block is not None
    found = svgs(block)
    assert found, "label strip must be an inline SVG inside the session detail block"
    return found[0], d


def test_label_strip_svg_in_session_detail(tmp_path):
    svg, _ = strip_svg(tmp_path, label_rows(5), "a.html")
    assert svg.count("<") > 3


def test_label_strip_marker_depends_on_rule_of_two_position(tmp_path):
    a, _ = strip_svg(tmp_path, label_rows(4), "a.html")
    b, _ = strip_svg(tmp_path, label_rows(6), "b.html")
    none, _ = strip_svg(tmp_path, label_rows(0, with_r2=False), "c.html")
    assert a != b, "marker position must move with the first rule_of_two event"
    assert a != none and b != none, "no marker without a rule_of_two hit"


def test_label_strip_marks_first_hit_only(tmp_path):
    specs = [allowed(0, labels=["D", "U"]), blocked("rule_of_two", labels=["D", "U"]), allowed(2, labels=["D", "U"]),
             blocked("rule_of_two", labels=["D", "U"]), allowed(4, labels=["D", "U"])]
    two, _ = strip_svg(tmp_path, rows(SID1, specs), "two.html")
    # the strip of "first hit at seq 2 plus a later hit" must equal the strip of "first hit only"
    only_first = specs[:3] + [allowed(3, labels=["D", "U"]), allowed(4, labels=["D", "U"])]
    ref, _ = strip_svg(tmp_path, rows(SID1, only_first), "ref.html")
    assert two == ref


def test_label_strip_distinguishes_sections_by_label_set(tmp_path):
    flat = rows(SID1, [allowed(i, labels=[]) for i in range(6)])
    mixed = rows(SID1, [allowed(0, labels=[]), allowed(1, labels=["U"]), allowed(2, labels=["D"]),
                        allowed(3, labels=["D", "U"]), allowed(4, labels=["D", "U"]), allowed(5, labels=["D", "U"])])
    a, _ = strip_svg(tmp_path, flat, "flat.html")
    b, _ = strip_svg(tmp_path, mixed, "mixed.html")
    assert a != b


@pytest.mark.xfail(strict=False, reason="spec-unklar: Markup der Marker-Stelle (Element/Klasse/Text) ist nicht festgelegt; "
                                        "geprüft wird nur, dass der SVG-Teilbaum 'rule' nennt oder die seq der Stelle")
def test_label_strip_marker_is_recognisable(tmp_path):
    svg, _ = strip_svg(tmp_path, label_rows(5), "a.html")
    assert re.search(r"rule[\s_-]?of[\s_-]?two|rule_of_two|\bR2\b|data-marker|marker", svg, re.I)


@pytest.mark.xfail(strict=False, reason="spec-unklar: 'Text/Muster' im Label-Streifen: ob Beschriftung U/D als SVG-Text "
                                        "oder als Muster/Legende außerhalb des SVG erscheint, ist offen")
def test_label_strip_not_colour_only(tmp_path):
    svg, _ = strip_svg(tmp_path, label_rows(5), "a.html")
    assert re.search(r">[^<]*\bU\b[^<]*<", svg) and re.search(r">[^<]*\bD\b[^<]*<", svg) or "pattern" in svg


def test_missing_labels_field_says_not_logged(tmp_path):
    specs = [allowed(i) for i in range(4)] + [blocked("rule_of_two")]
    html = report(tmp_path, rows(SID1, specs))
    assert re.search(r"Labels nicht protokolliert|labels not (logged|recorded)", html, re.I)


@pytest.mark.xfail(strict=False, reason="spec-unklar: ob ohne labels-Feld gar kein SVG-Streifen erscheint "
                                        "(Spec: 'zeigt Labels nicht protokolliert statt zu raten')")
def test_missing_labels_field_no_guessed_strip(tmp_path):
    specs = [allowed(i) for i in range(4)] + [blocked("rule_of_two")]
    d = parse(report(tmp_path, rows(SID1, specs)))
    assert not svgs(d.detail_block_markup(SID1))


def test_labels_logged_does_not_claim_missing(tmp_path):
    html = report(tmp_path, label_rows(5))
    assert not re.search(r"Labels nicht protokolliert|labels not (logged|recorded)", html, re.I)


# --------------------------------------------------------------------------- 5.3 XSS corpus
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='alert(1)",
    '" onfocus="alert(1)" autofocus="',
    "</svg><xss-marker id=\"pwn\">",
    "</td></tr></table><xss-marker id=\"pwn\">",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "<a href=\"javascript:alert(1)\">x</a>",
    "&lt;b&gt; &amp; &#x3c;script&#x3e;",
    "a\x00b\x07c\x1bd\x7fe",
    "re" + BIDI + "verse",
    "line sep para\x85nel",
    "x" * 5000,
]


def xss_rows():
    specs = []
    for i, payload in enumerate(XSS_PAYLOADS):
        specs.append(("call_blocked", {"tool": payload, "control": payload, "reason": payload,
                                       "destinations": [payload + ".evil.example"], "labels": [payload[:3]],
                                       "mode": payload}))
        specs.append(("approval_requested", {"tool": payload, "control": payload}))
        specs.append(("server_quarantined", {"server": payload, "reason": payload}))
        specs.append(("tool_quarantined", {"tool": payload, "status": payload}))
    good = rows(SID1, specs, profile="<script>alert('p')</script>", policy=POLICY_A)
    # session ids that try to inject into ids/anchors/attributes
    bad_sids = ['x" id="pwn', "abc\"><xss-marker id=\"pwn\">", "<script>alert(2)</script>", "../../etc",
                "0123456789abcdeg", "0123456789ABCDEF"]
    evil = []
    for k, sid in enumerate(bad_sids):
        evil += rows(sid, [blocked("egress", tool=f"t{k}", reason="r")], profile=f'" onclick="alert({k})',
                     ts0=T0 + 100 * (k + 1), policy='"><script>alert(9)</script>')
    return good + evil


@pytest.fixture(scope="module")
def xss(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("xss")
    p = write_log(tmp / "xss.jsonl", xss_rows())
    out = tmp / "xss.html"
    cp = run(p, out=out)
    assert cp.returncode == 0, cp.stderr.decode(errors="replace")
    html = out.read_text(encoding="utf-8")
    return parse(html), html


def test_xss_no_script_element(xss):
    d, html = xss
    assert d.scripts == 0 and not d.find("script")
    assert "<script" not in html.lower()


def test_xss_no_event_handler_attributes(xss):
    d, _ = xss
    bad = [(t, k) for t, k, _ in d.all_attrs() if k.lower().startswith("on")]
    assert not bad, bad


def test_xss_no_javascript_urls_and_only_anchor_links(xss):
    d, _ = xss
    for t, k, v in d.all_attrs():
        assert not re.sub(r"[\s\x00-\x20]", "", v).lower().startswith(("javascript:", "vbscript:", "data:text/html")), (t, k, v)
    for t, a, _ in d.tags:
        if t == "a":
            assert a.get("href", "#").startswith("#"), a


def test_xss_no_injected_elements_or_ids(xss):
    d, _ = xss
    forbidden = {"script", "xss-marker", "img", "iframe", "object", "embed", "link", "form", "input", "base",
                 "foreignobject", "audio", "video"}
    assert not [t for t, _, _ in d.tags if t.lower() in forbidden]
    assert "pwn" not in d.ids()
    for i in d.ids():
        assert re.fullmatch(r"[A-Za-z0-9_-]+", i), i
    ids = set(d.ids())
    for t, a, _ in d.tags:
        if t == "a" and a.get("href", "").startswith("#") and len(a["href"]) > 1:
            assert a["href"][1:] in ids, a["href"]


def test_xss_no_unescaped_fragments(xss):
    _, html = xss
    for payload in XSS_PAYLOADS:
        if any(c in payload for c in '<>"') and len(payload) < 200:
            assert payload not in html, payload
    assert "<xss-marker" not in html
    assert "onerror=alert(1)>" not in html
    assert "<svg onload" not in html


def test_xss_svg_is_balanced_even_with_closing_svg_payload(xss):
    _, html = xss
    assert len(re.findall(r"<svg\b", html)) == len(re.findall(r"</svg>", html))


def test_xss_control_and_bidi_characters_not_raw_in_output(xss):
    _, html = xss
    leaked = sorted({hex(ord(c)) for c in html if c in BAD_CHARS})
    assert not leaked, leaked


def test_xss_control_characters_visible_as_u_escapes(xss):
    _, html = xss
    for cp_ in ("202e", "2066", "200f", "0000", "001b", "2028"):
        assert re.search(r"\\u%s" % cp_, html, re.I), cp_


def test_xss_long_values_truncated_to_200_with_ellipsis(xss):
    _, html = xss
    assert "x" * 201 not in html.replace("xss-marker", "")
    assert "…" in html or "..." in html


def test_xss_html_entities_in_log_are_shown_literally(xss):
    d, html = xss
    assert "&amp;lt;b&amp;gt;" in html or "&amp;amp;" in html, "'&lt;' from the log must be escaped again"


def test_xss_title_option_escaped(tmp_path, log_file):
    html = report(tmp_path, log_file, extra=["--title", '"><script>alert(1)</script>'])
    d = parse(html)
    assert not d.find("script")
    assert '<script>alert(1)</script>' not in html


# --------------------------------------------------------------------------- 5.4 determinism
def test_deterministic_same_run_twice(tmp_path, policy_file):
    p = write_log(tmp_path / "l.jsonl", rich_rows())
    a, b = tmp_path / "a.html", tmp_path / "b.html"
    assert run(p, out=a, policy=policy_file).returncode == 0
    assert run(p, out=b, policy=policy_file).returncode == 0
    assert a.read_bytes() == b.read_bytes()


def test_deterministic_across_cwd_tz_lang_hashseed(tmp_path, policy_file):
    p = write_log(tmp_path / "l.jsonl", rich_rows() + rows("deadbeefdeadbeef", simple_specs(), ts0=T0 + 9000))
    other = tmp_path / "elsewhere"
    other.mkdir()
    a, b = tmp_path / "a.html", tmp_path / "b.html"
    assert run(p, out=a, policy=policy_file, cwd=ROOT,
               env={"TZ": "UTC", "LANG": "C", "LC_ALL": "C", "PYTHONHASHSEED": "1"}).returncode == 0
    assert run(p, out=b, policy=policy_file, cwd=other,
               env={"TZ": "Pacific/Auckland", "LANG": "de_DE.UTF-8", "LC_ALL": "de_DE.UTF-8",
                    "PYTHONHASHSEED": "12345"}).returncode == 0
    assert a.read_bytes() == b.read_bytes()


def test_deterministic_for_unordered_input_sets(tmp_path):
    """Hosts / tools / reasons come from sets: the order must not follow hash randomisation."""
    specs = [allowed(i, tool=f"srv.tool_{i % 7}", host=f"h{i % 11}.example") for i in range(60)]
    p = write_log(tmp_path / "l.jsonl", rows(SID1, specs))
    outs = []
    for seed in ("0", "7", "99"):
        o = tmp_path / f"o{seed}.html"
        assert run(p, out=o, env={"PYTHONHASHSEED": seed}).returncode == 0
        outs.append(o.read_bytes())
    assert outs[0] == outs[1] == outs[2]


def test_no_generation_time_in_output(tmp_path):
    html = report(tmp_path, rows(SID1, simple_specs(), ts0=T0))
    visible = re.sub(r"\b[0-9a-f]{8,}\b", "", html)                 # hashes may contain digits
    now = datetime.now()
    assert str(now.year) not in visible
    assert now.strftime("%Y-%m-%d") not in visible
    assert now.strftime("%d.%m.%Y") not in visible
    assert not re.search(r"generated|erzeugt am|erstellt am", parse(html).text(), re.I) or "2001" in html


def test_report_changes_when_log_changes(tmp_path):
    a = report(tmp_path, rows(SID1, simple_specs(3)), name="a.html")
    b = report(tmp_path, rows(SID1, simple_specs(4)), name="b.html")
    assert a != b


# --------------------------------------------------------------------------- 5.5 broken chain
def tampered(kind):
    recs = rows(SID1, [allowed(i) for i in range(5)])
    if kind == "hash_mismatch":
        recs[3]["tool"] = "mail.changed_after_the_fact"
    elif kind == "seq_gap":
        del recs[3]
    elif kind == "chain_break":
        recs[3], recs[4] = recs[4], recs[3]
    return recs


@pytest.mark.parametrize("kind", ["hash_mismatch", "seq_gap", "chain_break"])
def test_broken_chain_banner_and_problem_codes_exit_0(tmp_path, kind):
    recs = tampered(kind)
    p = write_log(tmp_path / "l.jsonl", recs)
    expected = ev.verify_log(ev.load_log(p)[0])
    assert not expected["ok"]
    out = tmp_path / "o.html"
    cp = run(p, out=out)
    assert cp.returncode == 0, cp.stderr
    d = parse(out.read_text(encoding="utf-8"))
    top = d.top()
    assert "BROKEN" in top
    codes = {re.match(r"[a-z_0-9]+", str(x)).group(0) for x in expected["problems"]}
    assert kind in codes
    for code in codes:
        assert code in top, (code, top)


def test_broken_chain_report_is_not_silent_in_text_when_whole_line_deleted(tmp_path):
    recs = rows(SID1, [allowed(i) for i in range(5)])
    recs = recs[:2] + recs[3:]
    html = report(tmp_path, recs)
    assert "BROKEN" in parse(html).top()


def test_verify_result_is_shown_even_for_unreadable_lines(tmp_path):
    p = tmp_path / "l.jsonl"
    p.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in rows(SID1, simple_specs())) + b"{not json\n")
    cp = run(p, out=tmp_path / "o.html")
    assert cp.returncode == 0
    top = parse((tmp_path / "o.html").read_text(encoding="utf-8")).top()
    assert re.search(r"unparsable|BROKEN", top)


# --------------------------------------------------------------------------- 5.6 v1
def v1_rows(n=4):
    return [{"ts": T0 + i, "event": "call_allowed", "tool": f"mail.send_{i}", "control": "egress", "reason": "ok",
             "destinations": ["yourcompany.example"]} for i in range(n)] + \
           [{"ts": T0 + 9, "event": "call_blocked", "tool": "mail.send_email", "control": "rule_of_two", "reason": "x"}]


def test_v1_log_exit_0_with_v1_hint_and_no_label_strip(tmp_path):
    p = write_log(tmp_path / "v1.jsonl", v1_rows())
    out = tmp_path / "o.html"
    cp = run(p, out=out)
    assert cp.returncode == 0, cp.stderr
    html = out.read_text(encoding="utf-8")
    d = parse(html)
    assert re.search(r"\(v1\)|\bv1\b", d.top(), re.I), d.top()
    assert re.search(r"keine Kette|no chain", d.text(), re.I)
    assert "<svg" not in html


def test_v1_log_still_shows_sections_from_logged_data(tmp_path):
    d = parse(report(tmp_path, write_log(tmp_path / "v1.jsonl", v1_rows())))
    assert "yourcompany.example" in d.section(SECTION_PATTERNS["egress"])
    assert "rule_of_two" in d.section(SECTION_PATTERNS["blocks"])


def test_v1_rows_before_v2_session_is_warned_not_broken(tmp_path):
    recs = v1_rows(2) + rows(SID1, simple_specs())
    p = write_log(tmp_path / "mix.jsonl", recs)
    assert ev.verify_log(ev.load_log(p)[0])["ok"]
    top = parse(report(tmp_path, p)).top()
    assert re.search(r"\bv1\b", top, re.I)
    assert "BROKEN" not in top


def test_v1_after_v2_is_a_problem(tmp_path):
    recs = rows(SID1, simple_specs()) + v1_rows(1)
    top = parse(report(tmp_path, recs)).top()
    assert "BROKEN" in top and "v1_after_v2" in top


# --------------------------------------------------------------------------- policy hash banner
def test_two_policy_hashes_raise_a_banner(tmp_path):
    two = rows(SID1, simple_specs(), policy=POLICY_A) + rows(SID2, simple_specs(), policy=POLICY_B, ts0=T0 + 100)
    one = rows(SID1, simple_specs(), policy=POLICY_A) + rows(SID2, simple_specs(), policy=POLICY_A, ts0=T0 + 100)
    top_two = parse(report(tmp_path, two, name="two.html")).top()
    top_one = parse(report(tmp_path, one, name="one.html")).top()
    assert re.search(r"polic|richtlinie", top_two, re.I), top_two
    assert top_two != top_one
    assert not re.search(r"BROKEN", top_two), "a policy change alone is a warning, not a broken chain"


def test_same_policy_hash_no_policy_banner_text(tmp_path):
    top = parse(report(tmp_path, rows(SID1, simple_specs()))).top()
    assert not re.search(r"more than one polic|mehr als eine polic|multiple polic|verschiedene polic", top, re.I)


# --------------------------------------------------------------------------- approval rate warning
def approval_rows(requested, granted, control="egress"):
    specs = []
    for i in range(requested):
        specs.append(("approval_requested", {"tool": "mail.send_email", "control": control, "mode": "elicitation"}))
        if i < granted:
            specs.append(("approval_granted", {"tool": "mail.send_email", "control": control}))
    return rows(SID1, specs)


FATIGUE = re.compile(r"fatigue|ermüd|warn|hinweis|achtung|rubber", re.I)


@pytest.mark.parametrize("requested,granted,warn", [
    (10, 10, True),      # 100 %, exactly 10 requests
    (20, 19, True),      # exactly 95 %
    (20, 20, True),
    (10, 9, False),      # 90 %
    (20, 18, False),
    (10, 5, False),
    (9, 9, False),       # 100 % but fewer than 10 requests
    (5, 5, False),
])
def test_approval_fatigue_warning_threshold(tmp_path, requested, granted, warn):
    d = parse(report(tmp_path, approval_rows(requested, granted), name=f"a{requested}_{granted}.html"))
    sec = d.section(SECTION_PATTERNS["approvals"])
    assert sec is not None
    assert bool(FATIGUE.search(sec)) is warn, sec


def test_approval_rate_is_per_control(tmp_path):
    specs = []
    for _ in range(10):
        specs += [("approval_requested", {"tool": "t", "control": "flow"}),
                  ("approval_granted", {"tool": "t", "control": "flow"})]
    for i in range(10):
        specs += [("approval_requested", {"tool": "t", "control": "egress"})]
        if i < 2:
            specs += [("approval_granted", {"tool": "t", "control": "egress"})]
    sec = parse(report(tmp_path, rows(SID1, specs))).section(SECTION_PATTERNS["approvals"])
    assert "flow" in sec and "egress" in sec
    assert FATIGUE.search(sec), "flow control: 10/10 granted"
    assert re.search(r"100\s*%", sec) and re.search(r"20\s*%", sec)


def test_approval_counts_requested_stamped_granted(tmp_path):
    specs = [("approval_requested", {"tool": "t", "control": "flow"})] * 3 + \
            [("approval_granted", {"tool": "t", "control": "flow"})] * 2 + \
            [("approval_stamped", {"tool": "t", "control": "approval"})] * 4
    sec = parse(report(tmp_path, rows(SID1, specs))).section(SECTION_PATTERNS["approvals"])
    nums = re.findall(r"\d+", sec)
    for n in ("3", "2", "4"):
        assert n in nums, (n, sec)


# --------------------------------------------------------------------------- self-contained / CSP / a11y
def test_no_external_urls_no_js_in_markup(tmp_path, policy_file):
    html = report(tmp_path, rich_rows(), policy=policy_file)
    d = parse(html)
    for t, k, v in d.all_attrs():
        if k in ("src", "href", "xlink:href", "action", "data", "poster", "srcset"):
            assert v == "" or v.startswith("#") or v.startswith("data:"), (t, k, v)
            assert not re.match(r"\s*(https?:)?//", v, re.I)
    assert not re.search(r"url\(\s*['\"]?\s*(https?:)?//", html, re.I)
    assert "@import" not in html
    assert not d.find("script") and not d.find("link") and not d.find("iframe")


def test_external_looking_values_in_log_do_not_become_links(tmp_path):
    specs = [allowed(0, tool="http://evil.example/x", host="https://evil.example/path")]
    html = report(tmp_path, rows(SID1, specs))
    for t, k, v in parse(html).all_attrs():
        if k in ("src", "href"):
            assert not v.lower().startswith(("http:", "https:", "//")), v


CSP_SPEC = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"


def test_csp_meta_present_exact_and_without_script_src(tmp_path, log_file):
    d = parse(report(tmp_path, log_file))
    metas = [a for a in d.find("meta") if a[0].get("http-equiv", "").lower() == "content-security-policy"]
    assert len(metas) == 1
    content = " ".join(metas[0][0]["content"].split())
    assert "script-src" not in content
    assert "default-src 'none'" in content
    assert content.rstrip(";") == CSP_SPEC


def test_csp_meta_is_in_head_before_content(tmp_path, log_file):
    html = report(tmp_path, log_file)
    head = re.search(r"<head\b.*?</head>", html, re.S | re.I)
    assert head and re.search(r"Content-Security-Policy", head.group(0), re.I)


def test_semantic_html_th_scope_and_headings(rich_doc):
    d, html = rich_doc
    ths = d.find("th")
    assert ths, "tables use th"
    assert all(a.get("scope") for a, _ in ths), "every th has scope"
    assert d.find("table")
    levels = [l for l, _ in d.headings()]
    assert min(levels) == 1 and max(levels) <= 3
    assert levels[0] == 1


def test_printable_media_query_and_viewport_independent(tmp_path, log_file):
    html = report(tmp_path, log_file)
    assert re.search(r"@media\s+print", html)


def test_title_element_present(tmp_path, log_file):
    d = parse(report(tmp_path, log_file, extra=["--title", "Bericht Nr. 7"]))
    assert "Bericht Nr. 7" in d.html and "Bericht Nr. 7" in d.text()


def test_charset_declared_utf8_and_output_is_utf8(tmp_path):
    p = tmp_path / "o.html"
    run(write_log(tmp_path / "l.jsonl", rows(SID1, [allowed(0, tool="mail.sénd_ünï_日本")])), out=p)
    raw = p.read_bytes()
    text = raw.decode("utf-8")
    assert "sénd_ünï_日本" in text
    assert re.search(r"charset=[\"']?utf-8", text, re.I)


# --------------------------------------------------------------------------- never more than the log says
def test_argument_values_never_appear(tmp_path):
    a = Audit(tmp_path / "audit.jsonl")
    a.log("session_start", policy_sha256=POLICY_A, lock_sha256="", gateway_version="1.0.0", protocol_version="2025-11-25")
    a.log("call_allowed", tool="mail.send_email", control="egress", reason="ok",
          args={"to": "tim@yourcompany.example", "body": SECRET, "secret_token": SECRET})
    a.log("call_blocked", tool="mail.send_email", control="egress", reason="recipient not allowed",
          args={"to": "x@attacker.example", "body": SECRET})
    a.log("session_end", calls=1, blocked=1, approvals=0, labels=[])
    assert SECRET not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    html = report(tmp_path, tmp_path / "audit.jsonl")
    assert SECRET not in html
    assert SECRET.lower() not in html.lower()
    assert "attacker.example" in html, "destinations are part of the log and are shown"


def test_empty_policy_hash_in_session_start_is_handled(tmp_path):
    html = report(tmp_path, rows(SID1, [allowed(0)], policy=""))
    assert "yourcompany.example" in parse(html).text()


# --------------------------------------------------------------------------- limits
def big_rows(n, sid=SID1):
    specs = []
    for i in range(n):
        if i % 5 == 0:
            specs.append(blocked("egress", tool=f"srv.tool_{i % 13}", reason=f"reason {i % 17}", labels=["D", "U"],
                                 host=f"h{i % 29}.example"))
        else:
            specs.append(allowed(i, labels=["D"] if i % 3 else ["D", "U"], tool=f"srv.tool_{i % 13}",
                                 host=f"h{i % 29}.example"))
    return rows(sid, specs)


def test_5000_events_under_10mb_in_reasonable_time(tmp_path):
    recs = big_rows(5000)
    p = write_log(tmp_path / "big.jsonl", recs)
    out = tmp_path / "big.html"
    t = time.time()
    cp = run(p, out=out, timeout=300)
    took = time.time() - t
    assert cp.returncode == 0, cp.stderr.decode(errors="replace")[-500:]
    assert out.stat().st_size < 10 * 1024 * 1024
    assert took < 90, took


def test_5000_events_across_many_sessions(tmp_path):
    recs = []
    for k in range(50):
        sid = f"{k:016x}"
        recs += rows(sid, [allowed(i, labels=["D"]) for i in range(100)], ts0=T0 + k * 1000)
    p = write_log(tmp_path / "many.jsonl", recs)
    out = tmp_path / "many.html"
    cp = run(p, out=out, timeout=300)
    assert cp.returncode == 0, cp.stderr.decode(errors="replace")[-500:]
    assert out.stat().st_size < 10 * 1024 * 1024
    d = parse(out.read_text(encoding="utf-8"))
    assert all(f"s-{k:016x}" in d.ids() for k in range(50))


def timeline_row_count(d, sid):
    return len(parse(f"<div>{d.detail_block_markup(sid)}</div>").find("tr"))


def test_timeline_not_truncated_below_2000_rows(tmp_path):
    d = parse(report(tmp_path, big_rows(1500)))
    assert timeline_row_count(d, SID1) >= 1500


def test_timeline_truncated_from_2000_rows_with_hint(tmp_path):
    d = parse(report(tmp_path, big_rows(2600)))
    n = timeline_row_count(d, SID1)
    assert n < 2600, "timeline must be shortened"
    assert n <= 2010, n
    block = parse(f"<div>{d.detail_block_markup(SID1)}</div>").text()
    assert re.search(r"2[.,  ]?000|gekürzt|truncat|shortened|omitted|ausgeblendet|weitere", block, re.I)


def test_truncation_hint_absent_when_not_truncated(tmp_path):
    d = parse(report(tmp_path, big_rows(30)))
    block = parse(f"<div>{d.detail_block_markup(SID1)}</div>").text()
    assert not re.search(r"gekürzt|truncat|shortened|omitted|ausgeblendet", block, re.I)


def test_truncation_still_counts_all_events_in_overview_and_footer(tmp_path):
    recs = big_rows(2600)
    p = write_log(tmp_path / "t.jsonl", recs)
    html = report(tmp_path, p)
    assert hashlib.sha256(p.read_bytes()).hexdigest() in html
    # 520 blocks (every 5th of 2600) are counted although the timeline is shortened
    sec = parse(html).section(SECTION_PATTERNS["blocks"])
    assert "520" in sec


# --------------------------------------------------------------------------- doc deliverable of 5.7
@pytest.mark.xfail(strict=False, reason="spec-unklar: docs/report-limits.md gehört zur Builder-Lieferung; "
                                        "Spec nennt nur den Titel 'Was das nicht kann', keinen exakten Inhalt")
def test_report_limits_doc_exists():
    doc = ROOT / "docs" / "report-limits.md"
    assert doc.is_file()
    text = doc.read_text(encoding="utf-8")
    assert re.search(r"Was das nicht kann|what this (can't|cannot) do", text, re.I)
    assert re.search(r"Anker|anchor", text, re.I)
    assert re.search(r"Kosten|cost", text, re.I) and re.search(r"Token", text, re.I)
