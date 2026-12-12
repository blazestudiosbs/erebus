"""Console wiring: injected framework, file-store persistence, and the
``--serve`` co-host path (the dashboard reads the console's own framework)."""
from __future__ import annotations

import json

import pytest

import erebus.modules.auxiliary.gather.subdomain_enum as se
from erebus.console import EreConsole, build_framework
from erebus.core.framework import Framework


class _Transport:
    """Canned (status, bytes) replies dispatched by host substring (no network)."""

    def __init__(self, by_host: dict) -> None:
        self.by_host = by_host
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict, timeout: float):
        self.calls.append(url)
        for frag, reply in self.by_host.items():
            if frag in url:
                return reply
        return 404, b""


def _wire_subdomains(fw: Framework) -> None:
    fw.http_transport = _Transport({
        "crt.sh": (200, json.dumps(
            [{"name_value": "www.caporia.co", "common_name": "caporia.co"}]).encode()),
        "hackertarget": (200, b"api.caporia.co,203.0.113.2"),
        "otx": (200, json.dumps({"passive_dns": [{"hostname": "vpn.caporia.co"}]}).encode()),
        "jldc": (200, json.dumps(["legacy.caporia.co"]).encode()),
    })


def test_console_uses_injected_framework() -> None:
    fw = Framework()
    assert EreConsole(framework=fw).fw is fw


def test_console_defaults_to_its_own_framework() -> None:
    assert isinstance(EreConsole().fw, Framework)


def test_build_framework_persists_runs_to_file(tmp_path) -> None:
    db = tmp_path / "e.db"
    fw = build_framework(store=str(db))
    fw.store.add_target("10.0.0.5", status="imported")
    fw.store.add_service("10.0.0.5", 443, name="https")
    # a fresh framework on the same file sees the persisted state
    fw2 = build_framework(store=str(db))
    assert "10.0.0.5" in [h["host"] for h in fw2.store.hosts()]
    assert [s["port"] for s in fw2.store.services()] == [443]


def test_cohosted_server_shares_console_state() -> None:
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from erebus.rpc.server import create_app

    fw = build_framework()  # one in-memory framework, shared with the server
    with TestClient(create_app(fw)) as client:
        before = client.get("/graph").json()["meta"]["counts"]["targets"]
        fw.store.add_target("192.168.56.10", status="scanning")
        after = client.get("/graph").json()["meta"]["counts"]["targets"]
    assert after == before + 1


def test_do_subdomains_runs_module_and_records(monkeypatch) -> None:
    monkeypatch.setattr(se, "resolve_ips", lambda h: ["203.0.113.5"])
    fw = Framework()
    _wire_subdomains(fw)
    con = EreConsole(framework=fw, banner=False)
    con.do_subdomains("caporia.co")
    hosts = {dict(h)["host"] for h in fw.store.hosts()}
    # merged across all four passive sources
    assert {"www.caporia.co", "api.caporia.co", "vpn.caporia.co", "legacy.caporia.co"} <= hosts
    assert con.module is None          # shortcut must not clobber the selected module


def test_do_subdomains_sources_arg_limits_sources(monkeypatch) -> None:
    monkeypatch.setattr(se, "resolve_ips", lambda h: ["203.0.113.5"])
    fw = Framework()
    _wire_subdomains(fw)
    con = EreConsole(framework=fw, banner=False)
    con.do_subdomains("caporia.co crtsh")
    calls = " ".join(fw.http_transport.calls)
    assert "crt.sh" in calls
    assert "hackertarget" not in calls and "otx" not in calls and "jldc" not in calls


def test_do_subdomains_usage_on_empty(capsys) -> None:
    con = EreConsole(framework=Framework(), banner=False)
    con.do_subdomains("")
    out = capsys.readouterr().out
    assert "usage: subdomains" in out
    assert not con.fw.store.hosts()    # nothing ran


def test_do_recon_passive_records_hosts(monkeypatch) -> None:
    monkeypatch.setattr(se, "resolve_ips", lambda h: ["203.0.113.5"])
    fw = Framework()
    _wire_subdomains(fw)
    fw.scope.enabled = True
    fw.scope.allow("*.caporia.co")
    con = EreConsole(framework=fw, banner=False)
    con.do_recon("caporia.co")                 # passive: enum only, no network probe
    hosts = {dict(h)["host"] for h in fw.store.hosts()}
    assert {"www.caporia.co", "api.caporia.co"} <= hosts


def test_do_recon_usage_on_empty(capsys) -> None:
    con = EreConsole(framework=Framework(), banner=False)
    con.do_recon("")
    assert "usage: recon" in capsys.readouterr().out


def test_do_recon_probe_offline_touches_no_network() -> None:
    # offline -> enum records nothing -> the probe pass has no in-scope hosts -> no sockets
    fw = Framework(offline=True)
    con = EreConsole(framework=fw, banner=False)
    con.do_recon("caporia.co probe")           # must not raise, must not hit the network
    assert not fw.store.hosts()


# --- scope sync: follow a program's scope as it updates ---------------------

def _scope_file(tmp_path, name, lines):
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def test_scope_sync_reconciles_gate(tmp_path, capsys) -> None:
    fw = Framework()
    fw.scope.allow("*.acme.com")
    fw.scope.allow("legacy.acme.com")
    con = EreConsole(framework=fw, banner=False)
    updated = _scope_file(tmp_path, "acme.txt",
                          ["*.acme.com", "app.acme.com", "!staging.acme.com"])
    con.do_scope(f"sync {updated}")
    out = capsys.readouterr().out
    assert "synced" in out
    # new host usable, dropped host gone, new exclusion enforced
    assert fw.scope.classify("app.acme.com") == "in"
    assert fw.scope.classify("staging.acme.com") == "excluded"
    # legacy.acme.com's own rule is gone but it's still under *.acme.com -> in;
    # a host with no covering wildcard would be dropped. Prove the drop reporting:
    assert "legacy.acme.com" in out  # reported as dropped rule


def test_scope_diff_is_preview_only(tmp_path, capsys) -> None:
    fw = Framework()
    fw.scope.allow("old.example.com")
    con = EreConsole(framework=fw, banner=False)
    newscope = _scope_file(tmp_path, "s.txt", ["new.example.com"])
    con.do_scope(f"diff {newscope}")
    out = capsys.readouterr().out
    assert "preview only" in out
    # nothing changed: old still in, new not added
    assert fw.scope.classify("old.example.com") == "in"
    assert fw.scope.classify("new.example.com") == "out"


def test_scope_sync_in_sync_reports_no_change(tmp_path, capsys) -> None:
    fw = Framework()
    fw.scope.allow("app.example.com")
    con = EreConsole(framework=fw, banner=False)
    same = _scope_file(tmp_path, "same.txt", ["app.example.com"])
    con.do_scope(f"sync {same}")
    assert "already in sync" in capsys.readouterr().out


def test_scope_sync_persists_to_open_op(tmp_path) -> None:
    db = tmp_path / "e.db"
    fw = build_framework(store=str(db))
    fw.op_new("sync-op")
    fw.scope.allow("old.example.com")
    con = EreConsole(framework=fw, banner=False)
    newscope = _scope_file(tmp_path, "s.txt", ["kept.example.com"])
    con.do_scope(f"sync {newscope}")
    # reopen the framework on the same store: the op snapshot must reflect the sync
    fw2 = build_framework(store=str(db))
    assert fw2.scope.classify("kept.example.com") == "in"
    assert fw2.scope.classify("old.example.com") == "out"
