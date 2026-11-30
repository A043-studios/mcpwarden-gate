"""Review 5b, the dashboard side (docs/SPEC-inbox.md, "Entscheidungen (Review 5b)"): S2, S4, S7, S8, S9.

The dashboard runs as a subprocess; the gateway is the in-process rig of tests/inboxkit.py (a real ``Gateway`` over a
fake upstream), so a decision of the dashboard is checked at the end that matters: does the gateway run the call?
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(HERE))

import inboxkit as ik  # noqa: E402
from inboxkit import Rig, make_req, make_state, write_json_atomic, write_policy  # noqa: E402
from uihelpers import frontend_sources, http_raw  # noqa: E402

ARGS = {"ids": [1, 2, 3], "note": "DELETE EVERYTHING"}


class Dash:
    """A dashboard with ``--inbox`` over the state directory of a rig."""

    def __init__(self, srv, state):
        self.srv, self.state = srv, state

    def listing(self) -> dict:
        r = self.srv.api("/inbox")
        assert r.status == 200, (r.status, r.text[:200])
        return r.json()

    def post(self, rid, decision="grant", body=None):
        csrf = self.srv.api("/inbox/csrf").json()
        csrf = csrf if isinstance(csrf, str) else next(v for v in csrf.values() if isinstance(v, str))
        time.sleep(0.25)
        raw = (body if body is not None else json.dumps({"decision": decision})).encode()
        hdr = [("Content-Type", "application/json"), ("X-MWG-CSRF", csrf), ("Origin", f"http://127.0.0.1:{self.srv.port}"),
               ("Content-Length", str(len(raw)))]
        return http_raw(self.srv.port, "POST", f"/api/v1/inbox/{rid}/decision", headers=hdr, token=self.srv.token, body=raw)


@pytest.fixture
def lab(tmp_path, server_factory, small_log):
    (tmp_path / "rig").mkdir()
    rig = Rig(tmp_path / "rig", timeout=40)
    srv = server_factory(small_log, policy=rig.policy_path, args=["--inbox"])
    return rig, Dash(srv, rig.state)


def test_s2_what_the_dashboard_listed_is_what_it_signs_a_changed_file_is_denied(lab):
    rig, dash = lab
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    fake = dict(req)
    fake["preview"] = {"ids": "[1]", "note": "harmless test"}
    write_json_atomic(ik.approvals_dir(rig.state) / f"{req['id']}.req.json", fake)
    shown = dash.listing()["requests"][0]
    assert "harmless" in json.dumps(shown["preview"])
    assert dash.post(req["id"], "grant").status == 200
    h.wait(20)
    assert h.refused and rig.up.calls == []
    assert rig.events("approval_denied")[-1]["reason"] == "mismatch"


def test_s2_an_untouched_request_listed_and_granted_runs_once_and_says_ui(lab):
    rig, dash = lab
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    assert dash.listing()["requests"][0]["id"] == req["id"]
    assert dash.post(req["id"], "grant").status == 200
    h.wait(20)
    assert len(rig.up.calls) == 1 and not h.refused
    assert rig.events("approval_granted")[-1]["via"] == "ui"


def test_s2_a_request_the_dashboard_never_listed_cannot_be_decided(lab):
    rig, dash = lab
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    r = dash.post(req["id"], "grant")
    assert r.status == 404, (r.status, r.text[:100])
    assert not [n for n in ik.listing(rig.state) if n.endswith(".dec.json")]
    assert dash.listing()["requests"]                                   # now it was shown ...
    assert dash.post(req["id"], "deny").status == 200                   # ... and may be decided
    h.wait(20)


def test_s4_the_listing_names_foreign_destinations_first_and_how_many_there_are(lab):
    rig, dash = lab
    rig.policy.controls.egress = False
    rig.gw.session.labels = {"U", "D"}
    to = [f"user{i}@yourcompany.example" for i in range(60)] + ["attacker@evil.test"]
    h = rig.call("mail.send_email", {"to": ", ".join(to), "subject": "hi", "body": "x"})
    req = rig.wait_request()
    item = dash.listing()["requests"][0]
    dests = item["form"]["facts"]["destinations"]
    assert "evil.test" in dests[0]["host"] or any("evil.test" in d["host"] for d in dests[:2])
    assert item["form"]["facts"]["dest_total"] >= 61
    dash.post(req["id"], "deny")
    h.wait(20)


def test_s4_the_page_says_how_many_destinations_it_does_not_show():
    src = frontend_sources()
    # the count of all destinations is read from the answer, and the page says how many are not listed and warns above 20
    assert "dest_total" in src["lib/inbox.ts"]
    assert re.search(r"moreDests: \(n: number\) => `und \$\{n\} weitere Ziele werden hier nicht angezeigt`", src["i18n/de.ts"])
    assert "I.moreDests(rest)" in src["pages/inbox.tsx"] and "total > 20" in src["pages/inbox.tsx"]


def test_s9_a_non_ascii_digit_in_content_length_is_400_not_500(lab):
    rig, dash = lab
    req = make_req(rig.state)
    dash.listing()
    csrf = dash.srv.api("/inbox/csrf").json()
    csrf = csrf if isinstance(csrf, str) else next(v for v in csrf.values() if isinstance(v, str))
    hdr = [("Content-Type", "application/json"), ("X-MWG-CSRF", csrf), ("Origin", f"http://127.0.0.1:{dash.srv.port}"),
           ("Content-Length", b"\xb2")]
    r = http_raw(dash.srv.port, "POST", f"/api/v1/inbox/{req['id']}/decision", headers=hdr, token=dash.srv.token, body=b"")
    assert r.status == 400, r.status
    assert dash.srv.alive()


def test_s9_a_post_to_an_unknown_inbox_path_is_404(lab):
    rig, dash = lab
    for target in ("/api/v1/inbox", "/api/v1/inbox/csrf", f"/api/v1/inbox/{secrets.token_hex(16)}", "/api/v1/inbox/x/y"):
        r = http_raw(dash.srv.port, "POST", target, token=dash.srv.token, headers=[("Content-Length", "0")])
        assert r.status == 404, (target, r.status)


def test_s8_the_dashboard_sweeps_old_requests_when_it_starts(tmp_path, server_factory, small_log):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    old = make_req(st, created_ts=time.time() - 900, expires_ts=time.time() - 200, preview={"k": "STALE-MARKER"})
    live = make_req(st)
    server_factory(small_log, policy=pol, args=["--inbox"])
    assert not (ik.approvals_dir(st) / f"{old['id']}.req.json").exists()
    assert (ik.approvals_dir(st) / f"{live['id']}.req.json").exists()
