"""Tests for the findings of the review of ``mcpwarden-gate report`` (I1-I3, P1, P2, N1-N8).

Every test here failed before the fix; see the commit history. Logs are synthetic and chained
by hand (hash rule of SPEC-audit-v2 section 2).
"""

import hashlib
import json
import os
import re
import stat
import unicodedata
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import evidence as ev
from mcpwarden_gate import report as rep
from mcpwarden_gate.config import Policy

ROOT = Path(__file__).resolve().parents[1]
SID = "a1b2c3d4e5f60718"
POLICY = "a" * 64
T0 = 1_790_000_000.0


# ----------------------------------------------------------------------------------- builders
def chain(rows, sid=SID, ts0=T0):
    """Chained v2 records. ``rows`` are bodies (event, fields); v/session_id/seq/ts are filled in."""
    out, prev = [], ev._GENESIS
    for i, r in enumerate(rows):
        body = {"v": 2, "session_id": sid, "seq": i, "ts": ts0 + i, "profile": "p", "identity": ""}
        body.update(r)
        h = hashlib.sha256((prev + "\n" + ev._canonical(body)).encode("utf-8", "surrogatepass")).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": h})
        prev = h
    return out


def session(*rows, end=True, end_labels=(), sid=SID, start=True):
    body = ([{"event": "session_start", "policy_sha256": POLICY}] if start else []) + list(rows)
    if end:
        body.append({"event": "session_end", "labels": list(end_labels)})
    return chain(body, sid=sid)


def write(path, recs):
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8")


def sec(page, ident):
    m = re.search(r'<section id="%s">.*?</section>' % ident, page, re.S)
    assert m, ident
    return m.group(0)


def text(fragment):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", fragment))


def banner(page):
    return re.search(r'<div class="banner.*?</div>', page, re.S).group(0)


def policy_for(path):
    pol = Policy.load(ROOT / "gateway.toml")
    pol.audit_log = path
    return pol


@pytest.fixture
def log(tmp_path):
    p = tmp_path / "audit.jsonl"
    write(p, session({"event": "call_allowed", "tool": "t", "labels": ["D"]}, end_labels=["D"]))
    return p


# ----------------------------------------------------------------------------------- I1
def test_i1_out_equal_to_the_log_file_is_refused_and_the_log_survives(log, capsys):
    before = log.read_bytes()
    assert cli.main(["report", "--log", str(log), "--out", str(log)]) == 2
    assert log.read_bytes() == before
    assert capsys.readouterr().err


def test_i1_out_reaching_the_log_through_a_relative_path_is_refused(log, monkeypatch):
    before = log.read_bytes()
    (log.parent / "sub").mkdir()
    monkeypatch.chdir(log.parent)
    assert cli.main(["report", "--log", str(log), "--out", "sub/../audit.jsonl"]) == 2
    assert log.read_bytes() == before


def test_i1_out_symlink_to_the_log_is_refused(log, tmp_path):
    before = log.read_bytes()
    link = tmp_path / "link.html"
    link.symlink_to(log)
    assert cli.main(["report", "--log", str(log), "--out", str(link)]) == 2
    assert log.read_bytes() == before and link.is_symlink()


def test_i1_any_symlink_as_out_is_refused_and_its_target_untouched(log, tmp_path):
    other = tmp_path / "other.txt"
    other.write_text("keep")
    link = tmp_path / "l.html"
    link.symlink_to(other)
    assert cli.main(["report", "--log", str(log), "--out", str(link)]) == 2
    assert other.read_text() == "keep"
    dangling = tmp_path / "dangling.html"
    dangling.symlink_to(tmp_path / "nowhere")
    assert cli.main(["report", "--log", str(log), "--out", str(dangling)]) == 2
    assert not (tmp_path / "nowhere").exists()


def test_i1_directory_log_session_file_index_and_directory_are_refused(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    write(d / f"{SID}.jsonl", session({"event": "call_allowed", "tool": "t", "labels": []}))
    (d / "index.jsonl").write_text(json.dumps({"session_id": SID, "start_ts": T0}) + "\n")
    snapshot = {f.name: f.read_bytes() for f in d.iterdir()}
    for target in (d / f"{SID}.jsonl", d / "index.jsonl", d):
        assert cli.main(["report", "--log", str(d), "--out", str(target)]) == 2, target
    assert {f.name: f.read_bytes() for f in d.iterdir()} == snapshot
    # a link into the directory is refused as well
    link = tmp_path / "into.html"
    link.symlink_to(d / f"{SID}.jsonl")
    assert cli.main(["report", "--log", str(d), "--out", str(link)]) == 2
    assert {f.name: f.read_bytes() for f in d.iterdir()} == snapshot


def test_i1_new_file_is_mode_0600(log, tmp_path):
    old = os.umask(0o022)
    try:
        out = tmp_path / "r.html"
        assert cli.main(["report", "--log", str(log), "--out", str(out)]) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_i1_write_is_atomic_failure_keeps_the_existing_output(log, tmp_path, monkeypatch, capsys):
    out = tmp_path / "r.html"
    out.write_text("OLD REPORT")

    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    assert cli.main(["report", "--log", str(log), "--out", str(out)]) == 2
    assert out.read_text() == "OLD REPORT"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["audit.jsonl", "r.html"]    # no temp file left
    assert "disk full" in capsys.readouterr().err


def test_i1_unwritable_target_directory_exits_2(log, tmp_path):
    assert cli.main(["report", "--log", str(log), "--out", str(tmp_path / "no" / "dir" / "r.html")]) == 2
    assert cli.main(["report", "--log", str(log), "--out", str(tmp_path)]) == 2


def test_i1_overwriting_an_old_report_still_works(log, tmp_path):
    out = tmp_path / "r.html"
    out.write_text("OLD")
    assert cli.main(["report", "--log", str(log), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")


# ----------------------------------------------------------------------------------- I2
def _stamped_log():
    rows = []
    for _ in range(3):
        rows.append({"event": "approval_stamped", "tool": "mail.send", "control": "rule_of_two", "labels": ["D", "U"]})
        rows.append({"event": "call_allowed", "tool": "mail.send", "control": "rule_of_two",
                     "destinations": ["evil.example"], "labels": ["D", "U"]})
    rows.append({"event": "approval_stamped", "tool": "x", "control": "egress", "labels": ["D"]})
    return chain([{"event": "session_start", "policy_sha256": POLICY}] + rows
                 + [{"event": "session_end", "labels": ["D", "U"]}])


def test_i2_stamped_shows_in_overview_and_per_control():
    page = rep.render(_stamped_log())
    over = text(sec(page, "uebersicht"))
    assert re.search(r"gestempelt\s+4\b", over)
    fr = text(sec(page, "freigaben"))
    assert "Keine Freigaben im Log." not in fr
    assert re.search(r"rule_of_two\s+\d+\s+3\b", fr) or "rule_of_two" in fr
    assert re.search(r"egress[^|]*?\b1\b", fr)


def test_i2_warning_per_control_without_human():
    page = rep.render(_stamped_log())
    fr = sec(page, "freigaben")
    warns = re.findall(r'<p class="warn">(.*?)</p>', fr, re.S)
    texts = [text(w) for w in warns if "ohne Prüfung durchgelassen" in w]
    assert len(texts) == 2
    assert any("rule_of_two" in t and "3" in t for t in texts)
    assert any("egress" in t and "1" in t for t in texts)


def test_i2_no_approvals_at_all_still_says_so_and_has_no_warning():
    page = rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}))
    fr = sec(page, "freigaben")
    assert "Keine Freigaben im Log." in fr
    assert "ohne Prüfung" not in fr
    assert re.search(r"gestempelt\s+0\b", text(sec(page, "uebersicht")))


def test_i2_requested_without_stamps_has_no_stamp_warning():
    rows = [{"event": "approval_requested", "tool": "t", "control": "c", "labels": []},
            {"event": "approval_granted", "tool": "t", "control": "c", "labels": []}]
    fr = sec(rep.render(session(*rows)), "freigaben")
    assert "ohne Prüfung" not in fr and "Keine Freigaben im Log." not in fr


# ----------------------------------------------------------------------------------- I3
def test_i3_ok_banner_does_not_claim_more_than_the_chain_proves():
    page = rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}))
    b = text(banner(page))
    assert "Chain-Status: ok" in b
    assert "Die Zeilen passen zueinander." in b
    assert "beweist nicht" in b and "externer Anker" in b
    assert "wären sichtbar" not in b and "stimmt" not in b


def test_i3_ok_with_hints_uses_the_same_soft_wording():
    page = rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}, end=False))
    b = text(banner(page))
    assert "beweist nicht" in b and "externer Anker" in b and "Hash-Kette stimmt" not in b


def test_i3_unterminated_is_explained_not_raw():
    page = rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}, end=False))
    b = text(banner(page))
    assert "kein session_end" in b
    assert "nicht unterscheidbar" in b          # crash, running session and truncation look alike
    assert SID in b


# ----------------------------------------------------------------------------------- P1
LONE = "x\ud800y"


def test_p1_verify_log_survives_lone_surrogates_in_log_values():
    recs = chain([{"event": "session_start", "policy_sha256": POLICY},
                  {"event": "call_allowed", "tool": LONE, "reason": LONE, "labels": [LONE]},
                  {"event": "session_end", "labels": []}])
    res = ev.verify_log(recs)               # no exception
    assert res["ok"] is True                # surrogatepass hashes consistently
    res2 = ev.verify_log([{**recs[1], "reason": "other"}])
    assert res2["ok"] is False
    assert ev.verify(ev.seal(recs)) == (True, "intact")


def test_p1_valid_logs_keep_their_hashes():
    body = {"v": 2, "session_id": SID, "seq": 0, "ts": 1.5, "event": "session_start", "x": "äö€😀  "}
    want = hashlib.sha256((ev._GENESIS + "\n"
                           + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode("utf-8")).hexdigest()
    rec = {**body, "prev_hash": ev._GENESIS, "hash": want}
    assert ev.verify_log([rec])["problems"] == []
    assert ev.seal([rec])["chain"][0] == hashlib.sha256(
        (ev._GENESIS + "\n" + json.dumps(rec, sort_keys=True, ensure_ascii=False)).encode("utf-8")).hexdigest()


def test_p1_cli_report_on_a_surrogate_log_writes_a_valid_utf8_report(tmp_path):
    recs = chain([{"event": "session_start", "policy_sha256": POLICY},
                  {"event": "call_allowed", "tool": LONE, "labels": []},
                  {"event": "session_end", "labels": []}])
    p = tmp_path / "s.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")       # ensure_ascii: \ud800 escape
    out = tmp_path / "r.html"
    assert cli.main(["report", "--log", str(p), "--out", str(out)]) == 0
    html = out.read_bytes().decode("utf-8")                                           # strict decode works
    assert "\\ud800" in html


def test_p1_unexpected_exception_while_verifying_is_exit_2_not_a_traceback(log, tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(ev, "verify_log", boom)
    out = tmp_path / "r.html"
    assert cli.main(["report", "--log", str(log), "--out", str(out)]) == 2
    assert "log cannot be verified" in capsys.readouterr().err
    assert not out.exists()


def test_p1_deeply_nested_json_line_is_an_unparsable_line_not_a_crash(tmp_path):
    p = tmp_path / "d.jsonl"
    good = session({"event": "call_allowed", "tool": "t", "labels": []})
    p.write_text("[" * 100000 + "\n" + "".join(json.dumps(r) + "\n" for r in good), encoding="utf-8")
    recs, bad = ev.load_log(p)
    assert len(recs) == len(good) and bad == ["d.jsonl:1"]


# ----------------------------------------------------------------------------------- P2
def _dir_with(tmp_path, index_entries, names):
    d = tmp_path / "logs"
    d.mkdir()
    for n in names:
        (d / f"{n}.jsonl").write_text("{}\n")
    (d / "index.jsonl").write_text("".join(
        '{"session_id": "%s", "start_ts": %s}\n' % (n, ts) for n, ts in index_entries))
    return d


@pytest.mark.parametrize("bad_ts", ["NaN", "Infinity", "-Infinity", "true", '"5"', "null", "1e999", "10" + "0" * 400])
def test_p2_non_finite_or_non_numeric_start_ts_is_ignored(tmp_path, bad_ts):
    a, y, z = "00000000000000aa", "00000000000000bb", "00000000000000cc"
    d = _dir_with(tmp_path, [(z, bad_ts), (y, "100")], [a, y, z])
    # y is indexed; a and z are not (z's start_ts does not count): they follow by file name
    assert [f.stem for f in ev._log_files(d)] == [y, a, z]


def test_p2_file_order_does_not_depend_on_the_file_system(tmp_path, monkeypatch):
    names = ["00000000000000a%d" % i for i in range(6)]
    d = _dir_with(tmp_path, [(n, "NaN") for n in names], names)
    results = set()
    real = Path.glob
    for flip in (False, True):
        def glob(self, pattern, flip=flip):
            found = list(real(self, pattern))
            return iter(found[::-1] if flip else found)
        monkeypatch.setattr(Path, "glob", glob)
        results.add(tuple(f.stem for f in ev._log_files(d)))
    assert results == {tuple(sorted(names))}


# ----------------------------------------------------------------------------------- N1
def _ratio_page(asked, granted):
    rows = ([{"event": "approval_requested", "tool": "t", "control": "c", "labels": []}] * asked
            + [{"event": "approval_granted", "tool": "t", "control": "c", "labels": []}] * granted)
    return sec(rep.render(session(*rows)), "freigaben")


def test_n1_rate_never_rounds_up():
    fr = _ratio_page(56, 53)                # 94.64 %
    assert "94 %" in fr and "95 %" not in fr and "Approval-Fatigue" not in fr
    fr = _ratio_page(200, 199)              # 99.5 %
    assert "99 %" in fr and "100 %" not in fr
    fr = _ratio_page(2000, 1899)            # 94.95 %
    assert "94 %" in fr and "Approval-Fatigue" not in fr


def test_n1_threshold_and_display_agree():
    fr = _ratio_page(20, 19)                # exactly 95 %
    assert "95 %" in fr and "Approval-Fatigue" in fr
    fr = _ratio_page(10, 10)
    assert "100 %" in fr and "Approval-Fatigue" in fr


# ----------------------------------------------------------------------------------- N2
def test_n2_only_shown_sessions_are_counted_ignored_ones_are_added_aside():
    recs = session({"event": "call_blocked", "tool": "x", "control": "c", "labels": []}) \
        + [{"event": "call_allowed", "tool": "late-v1", "ts": 1.0}]           # v1 row after v2: shown nowhere
    page = rep.render(recs)
    head = text(re.search(r"<header>.*?</header>", page, re.S).group(0))
    assert "1 Session(s)" in head and "(+1 nicht belegt)" in head
    table_rows = re.findall(r'<td><a href="#s-', sec(page, "sessions"))
    assert len(table_rows) == 1
    over = text(sec(page, "uebersicht"))
    assert re.search(r"Sessions\s+1\s+\(\+1 nicht belegt\)", over)


def test_n2_plain_log_has_no_addendum():
    page = rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}))
    assert "nicht belegt)" not in page


# ----------------------------------------------------------------------------------- N3
def test_n3_unparsable_line_alone_is_not_a_broken_chain():
    recs = session({"event": "call_allowed", "tool": "t", "labels": []})
    verify = ev.verify_log(recs)
    verify = {**verify, "problems": ["unparsable_line: a.jsonl:7"] + verify["problems"], "ok": False}
    page = rep.render(recs, verify=verify)
    b = banner(page)
    t = text(b)
    assert "BROKEN" not in b and "gebrochen" not in b
    assert "1 Zeile(n) nicht lesbar" in t and "halb geschriebene letzte Zeile" in t
    assert "Chain-Status: ok" in t
    assert "a.jsonl:7" in t


def test_n3_chain_problems_still_break_and_unreadable_lines_are_listed_separately():
    recs = session({"event": "call_allowed", "tool": "t", "labels": []})
    recs[1]["reason"] = "tampered"
    verify = ev.verify_log(recs)
    assert verify["problems"]
    verify = {**verify, "problems": ["unparsable_line: a.jsonl:7"] + verify["problems"]}
    t = text(banner(rep.render(recs, verify=verify)))
    assert "Chain-Status: BROKEN" in t and "hash_mismatch" in t
    assert "1 Zeile(n) nicht lesbar" in t


def test_n3_cli_unparsable_alone_reports_the_chain_as_not_broken(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    write(p, session({"event": "call_allowed", "tool": "t", "labels": []}))
    with open(p, "ab") as f:
        f.write(b'{"v": 2, "half')
    out = tmp_path / "r.html"
    assert cli.main(["report", "--log", str(p), "--out", str(out)]) == 0
    assert "CHAIN BROKEN" not in capsys.readouterr().out
    assert "Chain-Status: BROKEN" not in out.read_text(encoding="utf-8")


# ----------------------------------------------------------------------------------- N4
def test_n4_other_labels_are_their_own_state():
    page = rep.render(session({"event": "call_allowed", "tool": "a", "labels": ["X"]},
                              {"event": "call_allowed", "tool": "b", "labels": []},
                              end_labels=[]))
    det = sec(page, "s-" + SID)
    states = re.findall(r'<g class="seg" data-state="([^"]*)"', det)
    assert states == ["sonstige", "none"]
    assert "sonstige" in text(det)
    seg = re.search(r'<g class="seg" data-state="sonstige">.*?</g>', det, re.S).group(0)
    assert "url(#" in seg                          # its own pattern, not the plain "no label" look
    pid = re.search(r'fill="url\(#([^)]+)\)"', seg).group(1)
    assert f'<pattern id="{pid}"' in det         # defined in that strip


def test_n4_u_and_d_states_are_unchanged():
    page = rep.render(session({"event": "call_allowed", "tool": "a", "labels": ["U"]},
                              {"event": "call_allowed", "tool": "a", "labels": ["D", "U"]},
                              {"event": "call_allowed", "tool": "a", "labels": ["D"]}))
    assert re.findall(r'data-state="([^"]*)"', sec(page, "s-" + SID)) == ["U", "U+D", "D"]


# ----------------------------------------------------------------------------------- N5
def test_n5_blocks_and_egress_tables_are_capped():
    rows = [{"event": "call_blocked", "tool": f"t{i}", "control": f"c{i}", "reason": f"r{i}",
             "destinations": [f"h{i:04d}.example"], "labels": []} for i in range(620)]
    page = rep.render(session(*rows))
    bl = sec(page, "blockierungen")
    assert bl.count("<tr>") - 3 <= 3 * rep.MAX_TABLE_ROWS                   # three tables, header rows excluded
    assert "120 weitere nicht gezeigt" in text(bl)
    assert text(bl).count("weitere nicht gezeigt") == 3
    eg = sec(page, "egress")
    assert eg.count("<tr>") - 1 == rep.MAX_TABLE_ROWS
    assert "120 weitere nicht gezeigt" in text(eg)
    assert rep.MAX_TABLE_ROWS == 500


def test_n5_small_tables_have_no_notice():
    page = rep.render(session({"event": "call_blocked", "tool": "t", "control": "c", "reason": "r",
                               "destinations": ["h.example"], "labels": []}))
    assert "nicht gezeigt" not in page


def test_n5_strip_segments_are_capped_with_a_notice():
    rows = [{"event": "call_allowed", "tool": "t", "labels": ["U"] if i % 2 else ["D"]} for i in range(450)]
    page = rep.render(session(*rows))
    det = sec(page, "s-" + SID)
    assert len(re.findall(r'<g class="seg"', det)) == rep.MAX_SEGMENTS == 200
    assert "250 weitere Abschnitte nicht gezeigt" in text(det)
    assert len(re.findall(r"<li>seq ", det)) == 200


def test_n5_rule_of_two_beyond_the_shown_segments_is_still_reported():
    rows = [{"event": "call_allowed", "tool": "t", "labels": ["U"] if i % 2 else ["D"]} for i in range(450)]
    rows.append({"event": "call_blocked", "tool": "t", "control": "rule_of_two", "labels": ["D", "U"]})
    det = sec(rep.render(session(*rows)), "s-" + SID)
    assert "Rule-of-Two-Treffer bei seq 451" in text(det)
    assert "<svg" in det and "</svg>" in det


def test_n5_five_thousand_adversarial_events_stay_under_10_mb():
    nasty = ['"' * 200, "\U000e0041" * 200, "&" * 200, "<" * 200, "\x01" * 200]
    for n_sessions, per in ((1, 5000), (3, 1667), (2500, 2), (5000, 1)):
        recs = []
        for s in range(n_sessions):
            rows = [{"event": "session_start", "policy_sha256": "a" * 64, "profile": nasty[s % 5]}]
            for i in range(per - 2 if per > 2 else 0):
                u = f"{s}-{i}"
                k = (s + i) % 5
                rows.append({"event": "call_blocked",
                             "tool": u + nasty[k], "control": u + nasty[(k + 1) % 5],
                             "reason": u + nasty[(k + 2) % 5], "destinations": [u + nasty[(k + 3) % 5]],
                             "labels": ["U"] if i % 2 else ["D"], "status": nasty[k], "server": nasty[k]})
            if per > 1:
                rows.append({"event": "session_end", "labels": []})
            recs += chain(rows, sid="%016x" % (s + 1))
        recs = recs[:5000]
        page = rep.render(recs, verify={"ok": True, "problems": [], "warnings": [], "sessions": n_sessions})
        assert len(page.encode("utf-8")) < 10_000_000, (n_sessions, per, len(page))


def test_n5_five_thousand_quarantine_and_approval_events_stay_under_10_mb():
    rows = [{"event": "session_start", "policy_sha256": "a" * 64}]
    for i in range(2000):
        u = f"{i}-" + "\"" * 190
        rows.append({"event": "tool_quarantined", "tool": u, "status": u, "labels": []})
        rows.append({"event": "approval_requested", "tool": u, "control": u, "labels": []})
    rows.append({"event": "session_end", "labels": []})
    recs = chain(rows)
    page = rep.render(recs, verify={"ok": True, "problems": [], "warnings": [], "sessions": 1})
    assert len(page.encode("utf-8")) < 10_000_000


# ----------------------------------------------------------------------------------- N6
@pytest.mark.parametrize("ch", [" ", " ", " ", " ", " ", " ", " ", "　",
                                "ᅟ", "ᅠ", "ㅤ", "⠀", "͏", "ﾠ"])
def test_n6_invisible_look_alike_characters_are_shown_as_escapes(ch):
    page = rep.render(session({"event": "call_blocked", "tool": f"a{ch}b", "control": "c", "reason": f"x{ch}y",
                               "labels": []}))
    assert ch not in page
    assert f"a\\u{ord(ch):04x}b" in page


def test_n6_normal_space_and_letters_stay():
    page = rep.render(session({"event": "call_blocked", "tool": "a b", "control": "c", "reason": "ü é", "labels": []}))
    assert "a b" in page and "ü é" in page


# ----------------------------------------------------------------------------------- N7
def test_n7_relative_time_has_the_right_sign():
    rows = chain([{"event": "session_start", "policy_sha256": POLICY},
                  {"event": "call_allowed", "tool": "back", "labels": [], "ts": T0 - 4.0},
                  {"event": "call_allowed", "tool": "fwd", "labels": [], "ts": T0 + 2.5},
                  {"event": "session_end", "labels": []}])
    page = rep.render(rows)
    assert "+-" not in page
    assert "-4.000s" in page
    assert "+0.000s" in page and "+2.500s" in page


def test_n7_rel_helper():
    assert rep._rel(95.0, 100.0) == "-5.000s"
    assert rep._rel(100.0, 100.0) == "+0.000s"
    assert rep._rel(100.0004, 100.0) == "+0.000s"
    assert rep._rel(99.9996, 100.0) == "+0.000s" or rep._rel(99.9996, 100.0) == "-0.000s"
    assert "-0.000" not in rep._rel(99.9999, 100.0)
    assert rep._rel(1e308, -1e308) == "?"
    assert rep._rel(None, 1.0) == "?"


# ----------------------------------------------------------------------------------- N8
def _no_control_chars(s):
    return [c for c in s if c != "\n" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")]


def _hostile_dir(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    write(d / f"{SID}.jsonl", session({"event": "call_allowed", "tool": "t", "labels": []}))
    (d / "ev\x1b[31mil‮.jsonl").write_text("not json\n")
    return d


def test_n8_report_stderr_masks_file_names(tmp_path, capsys):
    d = _hostile_dir(tmp_path)
    assert cli.main(["report", "--log", str(d), "--out", str(tmp_path / "r.html")]) == 0
    cap = capsys.readouterr()
    assert "unparsable" in cap.err
    assert _no_control_chars(cap.err + cap.out) == []
    assert "\\x1b" in cap.err and "\\u202e" in cap.err


def test_n8_evidence_masks_file_names_on_stderr_and_stdout(tmp_path, capsys):
    d = _hostile_dir(tmp_path)
    cli.evidence_cmd(policy_for(d), None, None, verify_log=True)
    cap = capsys.readouterr()
    assert "unparsable" in cap.err and "unparsable_line" in cap.out
    assert _no_control_chars(cap.err + cap.out) == []
    cli.evidence_cmd(policy_for(d), None, None)
    cap = capsys.readouterr()
    assert _no_control_chars(cap.err + cap.out) == []


def test_n5_session_details_beyond_the_size_budget_become_stubs_with_anchors(monkeypatch):
    monkeypatch.setattr(rep, "MAX_DETAIL_BYTES", 6000)
    recs = []
    for s in range(30):
        recs += session({"event": "call_allowed", "tool": "t", "labels": ["U"]}, sid="%016x" % (s + 1))
    page = rep.render(recs)
    ids = re.findall(r'<section id="(s-[0-9a-f]{16})"', page)
    assert len(ids) == 30 and len(set(ids)) == 30            # every anchor of the sessions table still exists
    omitted = page.count("Details nicht gezeigt (Größenbegrenzung des Berichts)")
    assert 0 < omitted < 30
    assert f"bei {omitted} Session(s) fehlen Zeitleiste und Streifen" in page
    assert "Größenbegrenzung: bei" not in rep.render(session({"event": "call_allowed", "tool": "t", "labels": []}))
