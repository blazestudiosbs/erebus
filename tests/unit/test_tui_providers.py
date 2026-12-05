"""Pure data providers behind the Textual cockpit — testable without a terminal."""
from __future__ import annotations

import json

from erebus.core.framework import Framework
from erebus.ui import tui


def _seed() -> Framework:
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.op_new("Example")
    fw.store.add_target("a.example.com", "up")
    fw.store.add_target("b.example.com", "up")
    fw.store.add_finding("a.example.com", "m", "RCE", severity="critical")
    fw.store.add_finding("a.example.com", "m", "info leak", severity="low")
    return fw


def test_overview_counts_and_state():
    ov = tui.overview(_seed())
    assert ov["hosts"] == 2 and ov["findings"] == 2
    assert ov["severity"]["critical"] == 1 and ov["severity"]["low"] == 1
    assert ov["gate_on"] is True and ov["rules"] >= 1
    assert ov["op"]["name"] == "Example"


def test_finding_rows_worst_first():
    rows = tui.finding_rows(_seed())
    assert rows[0]["severity"] == "critical" and rows[-1]["severity"] == "low"


def test_host_rows_carry_scope():
    rows = {r["host"]: r for r in tui.host_rows(_seed())}
    assert rows["a.example.com"]["scope"] in ("in", "off")


def test_monitor_delta_needs_two_snapshots():
    fw = _seed()
    assert tui.monitor_delta(fw)["delta"] is None       # zero snapshots
    fw.store.add_snapshot("baseline",
                          json.dumps({"hosts": {"a.example.com": "up"}, "services": {}}))
    fw.store.add_snapshot("cycle 1", json.dumps(
        {"hosts": {"a.example.com": "up", "new.example.com": "up"}, "services": {}}))
    md = tui.monitor_delta(fw)
    assert md["delta"] is not None
    assert md["delta"]["new_hosts"] == ["new.example.com"]
    assert "host" in md["delta"]["summary"]
