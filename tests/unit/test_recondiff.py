"""Recon snapshots + diffing: capture, JSON round-trip, the delta (new/gone/changed),
store persistence, and the console diff/snapshot commands."""
from __future__ import annotations

from erebus.core.framework import Framework
from erebus.lib import recondiff


def _seed(fw: Framework, hosts: list[str], services: list[tuple] = ()) -> None:
    for h in hosts:
        fw.store.add_target(h, "up")
    for host, port, *fp in services:
        name, product, version = (list(fp) + ["", "", ""])[:3]
        fw.store.add_service(host, port, "tcp", name=name, product=product, version=version)


def test_capture_and_roundtrip():
    fw = Framework()
    _seed(fw, ["a.example.com", "b.example.com"],
          [("a.example.com", 443, "https", "nginx", "1.25")])
    snap = recondiff.capture(fw.store, label="t1", ts=123.0)
    assert set(snap.hosts) == {"a.example.com", "b.example.com"}
    assert "a.example.com 443/tcp" in snap.services
    back = recondiff.from_json(recondiff.to_json(snap))
    assert back.hosts == snap.hosts and back.services == snap.services and back.label == "t1"


def test_capture_respects_scope_filter():
    fw = Framework()
    _seed(fw, ["in.example.com", "out.other.com"])
    snap = recondiff.capture(fw.store, in_scope=lambda h: h.endswith(".example.com"))
    assert "in.example.com" in snap.hosts and "out.other.com" not in snap.hosts


def test_diff_new_gone_changed():
    old = recondiff.Snapshot(
        hosts={"a.example.com": "up", "b.example.com": "up"},
        services={"a.example.com 443/tcp": "nginx 1.24", "b.example.com 22/tcp": "openssh 8.0"})
    new = recondiff.Snapshot(
        hosts={"a.example.com": "up", "c.example.com": "up"},          # b gone, c new
        services={"a.example.com 443/tcp": "nginx 1.27",               # version bump
                  "c.example.com 443/tcp": "nginx 1.27"})              # new service
    d = recondiff.diff(old, new)
    assert d.new_hosts == ["c.example.com"]
    assert d.gone_hosts == ["b.example.com"]
    assert d.new_services == ["c.example.com 443/tcp"]
    assert d.gone_services == ["b.example.com 22/tcp"]
    assert d.changed_services == [("a.example.com 443/tcp", "nginx 1.24", "nginx 1.27")]
    assert not d.is_empty and d.total() == 5
    assert "+1 host(s)" in d.summary() and "~1 service(s)" in d.summary()


def test_diff_empty_when_identical():
    snap = recondiff.Snapshot(hosts={"a": "up"}, services={"a 443/tcp": "nginx"})
    d = recondiff.diff(snap, snap)
    assert d.is_empty and d.summary() == "no change" and d.total() == 0


def test_render_lists_new_surface():
    d = recondiff.ReconDelta(new_hosts=["new.example.com"],
                             changed_services=[("a 443/tcp", "nginx 1.1", "nginx 1.2")])
    out = recondiff.render(d, "baseline", "cycle 1")
    assert "Recon diff — baseline → cycle 1" in out
    assert "new.example.com" in out and "nginx 1.1`" in out and "nginx 1.2" in out


# --- store persistence -----------------------------------------------------

def test_store_snapshot_roundtrip_and_latest():
    fw = Framework()
    s1 = fw.store.add_snapshot("baseline", '{"hosts":{"a":"up"},"services":{}}')
    s2 = fw.store.add_snapshot("cycle 1", '{"hosts":{"a":"up","b":"up"},"services":{}}')
    assert s2 > s1
    meta = fw.store.snapshots()
    assert [m["id"] for m in meta] == [s2, s1]                 # newest first
    latest = fw.store.latest_snapshot()
    assert latest["id"] == s2 and "b" in latest["data"]
    assert fw.store.get_snapshot(s1)["label"] == "baseline"


def test_store_snapshots_scoped_to_op():
    fw = Framework()
    fw.store.add_snapshot("no-op", "{}")
    fw.op_new("Engagement")                                    # switch current op
    fw.store.add_snapshot("op-snap", "{}")
    ids = {m["label"] for m in fw.store.snapshots()}
    assert ids == {"op-snap"}                                  # only the current op's snapshots


# --- console ---------------------------------------------------------------

def _console(fw: Framework):
    from erebus.console import EreConsole
    return EreConsole(framework=fw, banner=False)


def test_console_snapshot_then_diff(capsys):
    fw = Framework()
    fw.scope.allow("*.example.com")
    con = _console(fw)

    _seed(fw, ["a.example.com"])
    con.do_monitor("snapshot baseline")
    assert "snapshot #" in capsys.readouterr().out

    _seed(fw, ["b.example.com"])              # surface grows
    con.do_monitor("snapshot after")
    capsys.readouterr()

    con.do_monitor("diff")                    # default: last two
    out = capsys.readouterr().out
    assert "Recon diff" in out and "b.example.com" in out


def test_console_monitor_status_idle(capsys):
    con = _console(Framework())
    con.do_monitor("")
    assert "idle" in capsys.readouterr().out


def test_console_monitor_diff_needs_two(capsys):
    fw = Framework()
    _seed(fw, ["a.example.com"])
    con = _console(fw)
    con.do_monitor("snapshot one")
    capsys.readouterr()
    con.do_monitor("diff")
    assert "at least two" in capsys.readouterr().out
