"""Continuous recon monitor: a cycle snapshots and diffs against the previous one,
alerts only on change, and stops cleanly. The recon cycle (network) is stubbed."""
from __future__ import annotations

from erebus.core.framework import Framework
from erebus.lib import recondiff
from erebus.lib.reconmonitor import ReconMonitor


def test_interval_floor():
    mon = ReconMonitor(Framework(), ["example.com"], interval=1.0)
    assert mon.interval >= 60.0                       # never hammer a live target


def test_monitor_detects_new_host(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "notes.md"))
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.store.add_target("a.example.com", "up")        # baseline surface

    changes: list[recondiff.ReconDelta] = []
    mon = ReconMonitor(fw, ["example.com"], interval=60.0,
                       on_change=changes.append)

    # the "recon cycle" just reveals a new in-scope host, then asks the monitor to stop
    def fake_cycle() -> None:
        fw.store.add_target("b.example.com", "up")
        mon._stop.set()
    monkeypatch.setattr(mon, "_recon_cycle", fake_cycle)
    # don't actually wait the interval
    monkeypatch.setattr(mon._stop, "wait", lambda _t: None)

    mon._run()
    assert mon.state == "stopped"
    assert mon.cycles == 1 and mon.changes == 1
    assert changes and changes[0].new_hosts == ["b.example.com"]
    assert "b.example.com" in (tmp_path / "notes.md").read_text()   # alert written to notes


def test_monitor_quiet_when_nothing_changes(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "n.md"))
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.store.add_target("a.example.com", "up")

    changes: list[recondiff.ReconDelta] = []
    mon = ReconMonitor(fw, ["example.com"], on_change=changes.append)

    def fake_cycle() -> None:                          # surface unchanged
        mon._stop.set()
    monkeypatch.setattr(mon, "_recon_cycle", fake_cycle)
    monkeypatch.setattr(mon._stop, "wait", lambda _t: None)

    mon._run()
    assert mon.state == "stopped"
    assert mon.cycles == 1 and mon.changes == 0 and not changes
    assert mon.last_summary == "no change"


def test_monitor_only_watches_in_scope(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "n.md"))
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.store.add_target("a.example.com", "up")

    changes: list[recondiff.ReconDelta] = []
    mon = ReconMonitor(fw, ["example.com"], on_change=changes.append)

    def fake_cycle() -> None:
        fw.store.add_target("evil.other.com", "up")    # out of scope -> must not alert
        mon._stop.set()
    monkeypatch.setattr(mon, "_recon_cycle", fake_cycle)
    monkeypatch.setattr(mon._stop, "wait", lambda _t: None)

    mon._run()
    assert mon.changes == 0 and not changes            # the gate kept it off the diff


def test_monitor_background_start_status(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "n.md"))
    fw = Framework()
    fw.scope.allow("*.example.com")
    mon = ReconMonitor(fw, ["example.com"])
    monkeypatch.setattr(mon, "_recon_cycle", lambda: mon._stop.set())
    monkeypatch.setattr(mon._stop, "wait", lambda _t: None)
    mon.start()
    mon.join(timeout=10)
    s = mon.status()
    assert s["state"] == "stopped" and s["domains"] == ["example.com"]
