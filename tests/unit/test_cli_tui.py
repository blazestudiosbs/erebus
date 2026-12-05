"""`erebus tui` falls back gracefully: when neither Textual nor curses is available
(e.g. a Windows box without the [tui] extra), it prints guidance and exits non-zero
instead of crashing with a raw `_curses` ImportError."""
from __future__ import annotations

from types import SimpleNamespace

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
    import pytest
    pytest.importorskip("textual")                   # the [tui] extra; CI without it skips
    launched = {}
    import erebus.ui.app as app
    monkeypatch.setattr(app, "run", lambda fw: launched.setdefault("textual", True))
    rc = cli._tui(SimpleNamespace(store=":memory:", classic=False))
    assert rc == 0 and launched.get("textual") is True
