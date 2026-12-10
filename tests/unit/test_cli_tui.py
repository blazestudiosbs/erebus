"""`erebus tui` falls back gracefully: when neither Textual nor curses is available
(e.g. a Windows box without the [tui] extra), it prints guidance and exits non-zero
instead of crashing with a raw `_curses` ImportError."""
from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from erebus import cli


def test_classic_tui_without_curses_is_graceful(monkeypatch, capsys):
    # force the classic path, and make its curses-backed run() fail like Windows does
    import erebus.ui.tui as tui

    def _no_curses(_fw):
        raise ImportError("No module named '_curses'")

    monkeypatch.setattr(tui, "run", _no_curses)
    rc = cli._tui(SimpleNamespace(store=":memory:", classic=True))
    out = capsys.readouterr().out
    assert rc == 2
    assert "_curses" in out and ".[tui]" in out      # names the cause and the fix
    assert "Traceback" not in out


def test_textual_path_is_preferred_when_available(monkeypatch):
    # when the Textual app imports, it's used and the curses path is never touched
    pytest.importorskip("textual")                   # the [tui] extra; CI without it skips
    launched = {}
    import erebus.ui.app as app
    monkeypatch.setattr(app, "run", lambda fw: launched.setdefault("textual", True))
    rc = cli._tui(SimpleNamespace(store=":memory:", classic=False))
    assert rc == 0 and launched.get("textual") is True


def test_tui_subcommand_store_default_is_none(monkeypatch):
    # the `--store` flag must default to None (so _tui resolves the persistent path);
    # a literal ':memory:' default here is what silently made the cockpit amnesic.
    seen = {}

    def _capture(args):
        seen["store"] = args.store
        return 0

    monkeypatch.setattr(cli, "_tui", _capture)
    monkeypatch.setattr(sys, "argv", ["erebus", "tui"])
    with pytest.raises(SystemExit) as ei:
        cli.main()
    assert ei.value.code == 0
    assert seen["store"] is None


def _fake_fw(captured):
    class FakeFW:
        def __init__(self, store_path=None, evidence_dir=None, **_):
            captured["store"] = store_path
            captured["evidence_dir"] = evidence_dir
    return FakeFW


def _run_tui(monkeypatch, captured, **ns):
    monkeypatch.setattr("erebus.core.framework.Framework", _fake_fw(captured))
    import erebus.ui.app as app
    monkeypatch.setattr(app, "run", lambda fw: None)
    return cli._tui(SimpleNamespace(classic=False, **ns))


def test_tui_no_store_persists_to_workstation_db(monkeypatch, tmp_path):
    # regression: `erebus tui` with no --store opens the persistent $EREBUS_HOME/lab.db,
    # not an in-memory DB that drops the engagement when the cockpit closes.
    pytest.importorskip("textual")
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    monkeypatch.delenv("EREBUS_EVIDENCE_DIR", raising=False)
    captured = {}
    rc = _run_tui(monkeypatch, captured, store=None, evidence_dir=None)
    assert rc == 0
    assert captured["store"] == str(tmp_path / "lab.db")   # persistent, honors EREBUS_HOME
    # evidence persists by default too, next to the DB (so http_get bodies are retained)
    assert captured["evidence_dir"] == str(tmp_path / "evidence")


def test_tui_memory_store_keeps_evidence_off(monkeypatch):
    # the amnesic (:memory:) cockpit must keep nothing — including evidence
    pytest.importorskip("textual")
    captured = {}
    rc = _run_tui(monkeypatch, captured, store=":memory:", evidence_dir=None)
    assert rc == 0 and captured["evidence_dir"] is None


def test_tui_evidence_dir_flag_overrides_and_none_disables(monkeypatch, tmp_path):
    pytest.importorskip("textual")
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    # an explicit directory wins over the default
    captured = {}
    _run_tui(monkeypatch, captured, store=None, evidence_dir="/tmp/custom-ev")
    assert captured["evidence_dir"] == "/tmp/custom-ev"
    # 'none' disables persistence even with a persistent DB
    captured = {}
    _run_tui(monkeypatch, captured, store=None, evidence_dir="none")
    assert captured["evidence_dir"] is None


def test_tui_evidence_dir_honours_env(monkeypatch, tmp_path):
    pytest.importorskip("textual")
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    monkeypatch.setenv("EREBUS_EVIDENCE_DIR", "/data/evidence")
    captured = {}
    _run_tui(monkeypatch, captured, store=None, evidence_dir=None)
    assert captured["evidence_dir"] == "/data/evidence"
