"""Version & build identity — surfaced in the TUI header and `erebus --version`."""
from __future__ import annotations

import pytest

from erebus import __version__
from erebus.lib import version


def test_build_info_defaults_to_dev_when_unstamped(monkeypatch):
    monkeypatch.delenv("EREBUS_BUILD", raising=False)
    monkeypatch.delenv("EREBUS_BUILT_AT", raising=False)
    assert version.build_info() == {"version": __version__, "build": "dev", "built_at": ""}
    assert version.badge() == f"{__version__} (dev)"
    assert version.version_line() == f"erebus {__version__} (build dev)"


def test_build_info_reads_stamp_from_env(monkeypatch):
    monkeypatch.setenv("EREBUS_BUILD", "a1b2c3d")
    monkeypatch.setenv("EREBUS_BUILT_AT", "2026-12-09T05:20Z")
    assert version.badge() == f"{__version__} (a1b2c3d)"
    assert version.version_line() == \
        f"erebus {__version__} (build a1b2c3d, 2026-12-09T05:20Z)"


def test_blank_stamp_falls_back_to_dev(monkeypatch):
    monkeypatch.setenv("EREBUS_BUILD", "   ")       # whitespace-only -> treated as unset
    monkeypatch.setenv("EREBUS_BUILT_AT", "")
    assert version.build_info()["build"] == "dev"


def test_cli_version_flag_prints_build(monkeypatch, capsys):
    monkeypatch.setenv("EREBUS_BUILD", "deadbee")
    monkeypatch.setattr("sys.argv", ["erebus", "--version"])
    from erebus import cli
    with pytest.raises(SystemExit) as exc:          # argparse --version exits after printing
        cli.main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "erebus" in out and "deadbee" in out
