"""Builder's own tests for ``mcpwarden-gate report`` (the independent spec tests live in test_report.py)."""

import copy
import importlib.util
import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import evidence as ev
from mcpwarden_gate import report
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("make_report_demo", ROOT / "docs/examples/make_report_demo.py")
demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(demo)


@pytest.fixture(scope="module")
def demo_log(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo-log")
    demo.build_log(d)
    return d


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [(tag, k, v) for k, v in attrs]

    handle_startendtag = handle_starttag


def parse(text):
    p = _Tags()
    p.feed(text)
    return p


def assert_inert(text):
    p = parse(text)
    assert "script" not in p.tags and "iframe" not in p.tags and "object" not in p.tags
    for tag, k, v in p.attrs:
        assert not k.startswith("on"), (tag, k)
        if k in ("href", "src", "xlink:href", "action", "formaction"):
            assert v is not None and v.startswith("#"), (tag, k, v)
        assert "javascript:" not in (v or "").lower()


def egress(html):
    return html[html.index('id="egress"'):html.index('id="freigaben"')]


def sample(events=()):
    a = Audit(None)
    a.log("session_start", policy_sha256="a" * 64, lock_sha256="", gateway_version="1", protocol_version="p")
    for name, fields in events:
        a.log(name, **fields)
    a.log("session_end", calls=0, blocked=0, approvals=0, labels=["D"])
    return a.events


# ------------------------------------------------------------------ gateway: the labels field
def test_gateway_events_carry_labels_after_the_event(demo_log):
    records, bad = ev.load_log(demo_log)
    assert not bad and ev.verify_log(records, directory=True)["ok"]
    a = [r for r in records if r["session_id"] == demo.SESSION_IDS[0]]
    by_seq = {r["seq"]: r for r in a}
    assert by_seq[1]["event"] == "call_unknown" and by_seq[1]["labels"] == []
    assert by_seq[2]["event"] == "call_allowed" and by_seq[2]["labels"] == ["D"]
    assert by_seq[3]["event"] == "call_allowed" and by_seq[3]["labels"] == ["D", "U"]     # taint is in "after"
    assert by_seq[3]["session_labels"] == "DU"                                           # old field unchanged
    assert by_seq[4]["event"] == "approval_requested" and by_seq[4]["control"] == "rule_of_two"
    assert all(r["labels"] == ["D", "U"] for r in a if r["seq"] >= 3 and r["event"] != "session_end")
    assert "labels" not in by_seq[0] and by_seq[10]["labels"] == ["D", "U"]               # start: none, end: as before
    for r in records:
        if r["event"].startswith(("call_", "approval_", "result_")) or r["event"] == "outbound_filtered":
            assert r["labels"] == sorted(r["labels"])


def test_other_events_do_not_get_labels(demo_log):
    records, _ = ev.load_log(demo_log)
    q = [r for r in records if r["event"] == "tool_quarantined"]
    assert q and all("labels" not in r for r in q)


# ------------------------------------------------------------------ content
def test_demo_report_has_every_section_and_marks_the_rule_of_two_hit(demo_log):
    records, _ = ev.load_log(demo_log)
    html = report.render(records, policy=Policy.load(ROOT / "tests" / "fixture.toml"), source_sha256="ab" * 32)
    for anchor in ("uebersicht", "sessions", "blockierungen", "egress", "freigaben", "quarantaene"):
        assert f'id="{anchor}"' in html
    for sid in demo.SESSION_IDS:
        assert f'id="s-{sid}"' in html and f'href="#s-{sid}"' in html
    assert 'class="r2-marker" data-seq="4"' in html                  # session A: asked at seq 4
    assert "Chain-Status: ok" in html and "Mehrere Policy-Versionen" in html
    assert "attacker.example" in html and ">nein<" in egress(html) and ">ja<" in egress(html)
    assert "egress_allowlist" in html and "tool_quarantined" in html
    assert "ab" * 32 in html and "Erzeugt" not in html
    assert_inert(html)


def test_example_file_is_current():
    assert (ROOT / "docs/examples/report-demo.html").read_bytes() == demo.build().encode("utf-8")


def test_without_policy_the_allowlist_is_unknown(demo_log):
    records, _ = ev.load_log(demo_log)
    html = report.render(records)
    assert ">unbekannt<" in egress(html) and ">ja<" not in egress(html) and ">nein<" not in egress(html)


def test_logs_without_labels_say_so():
    records = sample([("call_allowed", {"tool": "t", "args": {}, "session_labels": "D"})])
    html = report.render(records)
    assert "Labels nicht protokolliert" in html and "<svg" not in html


def test_v1_log_has_a_notice_and_no_strip():
    v1 = [{"ts": 1.0, "event": "call_allowed", "tool": "a.b"}, {"ts": 2.0, "event": "call_blocked", "tool": "a.c",
                                                                   "control": "egress_allowlist", "reason": "r"}]
    html = report.render(v1)
    assert "keine Kette (v1)" in html and "<svg" not in html and "Chain-Status: ok" in html
    assert 'id="s-n1"' in html


def test_broken_chain_shows_banner_and_codes():
    good = sample([("call_allowed", {"tool": "t", "args": {}}), ("call_allowed", {"tool": "u", "args": {}})])
    bad = copy.deepcopy(good)
    bad[2]["tool"] = "forged"
    html = report.render(bad)
    assert "Chain-Status: BROKEN" in html and "hash_mismatch" in html and 'role="alert"' in html


def test_approval_fatigue_warning_needs_ten_requests():
    def run(n, granted):
        evs = []
        for i in range(n):
            evs.append(("approval_requested", {"tool": "t", "control": "integrity"}))
            if i < granted:
                evs.append(("approval_granted", {"tool": "t", "control": "integrity"}))
        return report.render(sample(evs))
    assert "Approval-Fatigue" in run(10, 10)
    assert "Approval-Fatigue" not in run(9, 9)
    assert "Approval-Fatigue" not in run(10, 8)


def test_long_timeline_is_cut_with_a_note():
    html = report.render(sample([("call_allowed", {"tool": "t", "args": {}})] * 2100))
    assert "Zeitleiste gekürzt: 2000 von 2102" in html


def test_five_thousand_events_stay_small():
    html = report.render(sample([("call_blocked", {"tool": f"t{i % 50}", "control": "c", "reason": "r", "args": {"a": i}})
                                 for i in range(5000)]))
    assert len(html.encode()) < 10 * 1024 * 1024


# ------------------------------------------------------------------ hostile logs
HOSTILE = '<script>alert(1)</script>"\'><img src=x onerror=alert(1)></svg><a href="javascript:alert(1)">'


def test_hostile_values_are_inert_and_visible():
    controls = "a\x00b\x1b[31m‮evil⁦x​﻿ y\ud800z"
    evs = [("call_blocked", {"tool": HOSTILE, "control": HOSTILE, "reason": HOSTILE + controls, "args": {HOSTILE: HOSTILE},
                             "labels": ["U", "D", HOSTILE]}),
           ("call_allowed", {"tool": "t" * 5000, "args": {"to": "https://evil.example/" + HOSTILE}, "labels": ["U"]}),
           ("server_quarantined", {"server": HOSTILE, "reason": HOSTILE}),
           ("tool_quarantined", {"tool": HOSTILE, "status": HOSTILE})]
    records = sample(evs)
    records[1]["destinations"] = [HOSTILE, "evil.example"]
    records[0]["profile"] = HOSTILE
    html = report.render(records, title=HOSTILE, source_sha256=HOSTILE, policy=["<x>"])
    assert_inert(html)
    assert HOSTILE not in html and "<script" not in html
    p = parse(html)
    assert p.tags.count("img") == 0
    for ch in "\x00\x1b‮⁦​﻿ ":
        assert ch not in html
    assert "\\u202e" in html and "\\u0000" in html and "\\u001b" in html and "\\ufeff" in html
    assert "t" * 201 not in html and "…" in html            # shortened to 200 characters


def test_session_id_injection_creates_no_anchor():
    evil = '"><script>x</script>'
    records = sample([("call_allowed", {"tool": "t", "args": {}})])
    forged = copy.deepcopy(records)
    for r in forged:
        r["session_id"] = evil
    html = report.render(records + forged)
    assert evil not in html and "<script" not in html
    assert_inert(html)
    ids = [v for tag, k, v in parse(html).attrs if k == "id" and v.startswith("s-")]
    assert ids == [f"s-{records[0]['session_id']}"]
    assert "missing_session_id" in html and "nicht belegte Zeile" in html


def test_odd_value_types_do_not_break_the_report():
    records = sample([("call_blocked", {"tool": ["a", {"b": 1}], "control": 7, "reason": None, "args": {}, "labels": "DU"})])
    records[1]["ts"] = "yesterday"
    records[1]["destinations"] = {"x": 1}
    records[1]["seq"] = 10**400
    assert_inert(report.render(records))
    assert_inert(report.render([{"v": 2, "session_id": "0" * 16}, 5, "x", None]))
    assert "Chain-Status: BROKEN" in report.render([5])


def test_deterministic_and_pure_ascii_safe_for_stdout(demo_log):
    records, _ = ev.load_log(demo_log)
    a = report.render(records, title="t", source_sha256="x")
    assert a == report.render(copy.deepcopy(records), title="t", source_sha256="x")
    assert "http://" not in a and "https://" not in a and "Content-Security-Policy" in a
    assert "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\"" in a


# ------------------------------------------------------------------ CLI
def test_cli_writes_report_for_a_directory_and_a_file(demo_log, tmp_path, capsys):
    out = tmp_path / "r.html"
    assert cli.main(["report", "--log", str(demo_log), "--out", str(out), "--title", "T<1>"]) == 0
    html = out.read_text(encoding="utf-8")
    assert "<title>T&lt;1&gt;</title>" in html and report.source_sha256(demo_log) in html
    assert ">unbekannt<" in egress(html)                          # no --policy: allowlist not guessed
    one = tmp_path / "one.jsonl"
    one.write_bytes(next(demo_log.glob("a1b2*.jsonl")).read_bytes())
    assert cli.main(["report", "--log", str(one), "--out", str(out)]) == 0
    assert report.source_sha256(one) in out.read_text(encoding="utf-8")
    assert cli.main(["report", "--log", str(one), "--out", str(out), "--policy", str(ROOT / "tests" / "fixture.toml")]) == 0
    assert ">unbekannt<" not in egress(out.read_text(encoding="utf-8"))


def test_cli_stdout_default_log_and_exit_codes(demo_log, tmp_path, capsys, monkeypatch):
    assert cli.main(["report", "--log", str(demo_log), "--out", "-"]) == 0
    assert capsys.readouterr().out.startswith("<!doctype html>")
    assert cli.main(["report", "--log", str(tmp_path / "missing.jsonl")]) == 2
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    assert cli.main(["report", "--log", str(empty), "--out", str(tmp_path / "e.html")]) == 2
    assert not (tmp_path / "e.html").exists()
    junk = tmp_path / "junk.jsonl"
    junk.write_text("not json\n")
    assert cli.main(["report", "--log", str(junk), "--out", str(tmp_path / "e.html")]) == 2
    (tmp_path / "gateway.toml").write_text((ROOT / "tests" / "fixture.toml").read_text().replace(
        'audit_log = "audit.jsonl"', 'audit_log = "logs/"'))
    assert cli.main(["report", "--policy", str(tmp_path / "gateway.toml"), "--out", str(tmp_path / "x.html")]) == 2
    monkeypatch.chdir(tmp_path)                                    # default out: mcpwarden-gate-report.html
    (tmp_path / "logs").mkdir()
    for f in demo_log.glob("*.jsonl"):
        (tmp_path / "logs" / f.name).write_bytes(f.read_bytes())
    assert cli.main(["report", "--policy", str(tmp_path / "gateway.toml")]) == 0
    assert (tmp_path / "mcpwarden-gate-report.html").is_file()


def test_cli_broken_chain_exits_zero_with_banner(demo_log, tmp_path, capsys):
    d = tmp_path / "logs"
    d.mkdir()
    for f in demo_log.glob("*.jsonl"):
        (d / f.name).write_bytes(f.read_bytes())
    victim = d / f"{demo.SESSION_IDS[0]}.jsonl"
    lines = victim.read_text().splitlines()
    del lines[3]
    victim.write_text("\n".join(lines) + "\nbroken line\n")
    out = tmp_path / "r.html"
    assert cli.main(["report", "--log", str(d), "--out", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert "Chain-Status: BROKEN" in html and "seq_gap" in html and "chain_break" in html and "unparsable_line" in html


def test_existing_out_default_still_stdout_for_export(capsys):
    assert cli.main(["export", "--policy", str(ROOT / "tests" / "fixture.toml")]) == 0
    assert "[gateway]" in capsys.readouterr().out
