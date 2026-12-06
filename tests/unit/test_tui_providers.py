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


def test_job_rows_are_persisted_history_not_just_running():
    fw = _seed()
    j1 = fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                          target="a.example.com")
    fw.store.set_job_status(j1, "done")
    j2 = fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe",
                          target="b.example.com")
    fw.store.set_job_status(j2, "error", error="boom")

    rows = tui.job_rows(fw)
    assert fw.jobs() == {}                               # nothing running in-process
    assert [r["id"] for r in rows] == [j2, j1]           # most-recent-first
    # completed/failed jobs still show — the tab is a history, not a live list
    assert rows[0]["status"] == "error" and rows[1]["status"] == "done"
    assert rows[1]["module"] == "auxiliary/scanner/portscan"
    assert rows[0]["target"] == "b.example.com"
    assert rows[1]["dur"].endswith("s")                  # duration from started+ended


def test_job_rows_scoped_to_current_op():
    fw = _seed()                                         # op "Example" active
    j_prev = fw.store.add_job("m", target="a.example.com")
    fw.op_new("Other")                                   # switches the current op
    j_now = fw.store.add_job("m", target="z.example.com")
    ids = [r["id"] for r in tui.job_rows(fw)]            # scoped to "Other"
    assert j_now in ids and j_prev not in ids


def test_job_rows_relabels_live_running(monkeypatch):
    fw = _seed()
    jid = fw.store.add_job("m", target="a.example.com")  # 'queued' in the store
    monkeypatch.setattr(fw, "jobs", lambda: {jid: object()})   # pretend it's running
    row = tui.job_rows(fw)[0]
    assert row["status"] == "running" and row["dur"] == "…"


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
