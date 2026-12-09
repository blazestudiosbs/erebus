"""`erebus update`: git pull + dependency/template refresh, with subprocess mocked
so no real git/pip/nuclei runs."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

from erebus import cli


def _ns(**kw: object) -> SimpleNamespace:
    kw.setdefault("no_deps", False)
    kw.setdefault("no_templates", True)
    return SimpleNamespace(**kw)


class _FakeRun:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kw):  # type: ignore[no-untyped-def]
        self.calls.append([str(a) for a in argv])
        out = "abc1234\n" if "rev-parse" in argv else ""
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    def joined(self) -> list[str]:
        return [" ".join(c) for c in self.calls]


def test_update_pulls_then_refreshes_deps(monkeypatch):
    fake = _FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    assert cli._update(_ns(no_deps=False, no_templates=True)) == 0
    js = fake.joined()
    assert any("pull" in j and "--ff-only" in j for j in js)      # pulled
    assert any("pip" in j and ".[all]" in j for j in js)          # refreshed deps


def test_update_no_deps_skips_pip(monkeypatch):
    fake = _FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    cli._update(_ns(no_deps=True, no_templates=True))
    assert not any("pip" in j for j in fake.joined())


def test_update_aborts_on_pull_failure(monkeypatch):
    class _Fail(_FakeRun):
        def __call__(self, argv, **kw):  # type: ignore[no-untyped-def]
            self.calls.append([str(a) for a in argv])
            rc = 1 if "pull" in argv else 0
            return subprocess.CompletedProcess(argv, rc, stdout="", stderr="")
    fake = _Fail()
    monkeypatch.setattr(subprocess, "run", fake)
    assert cli._update(_ns()) == 1
    assert not any("pip" in j for j in fake.joined())  # stopped before deps


def test_update_rejects_non_git(monkeypatch, capsys):
    from erebus.lib import updater
    fake = _FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setattr(updater, "repo_root", lambda: None)   # not a git checkout
    assert cli._update(_ns()) == 2
    assert fake.calls == []  # never touched git
    # the terse error is followed by the actionable rebuild hint
    assert "erebus rebuild" in capsys.readouterr().out


def test_update_check_non_git_prints_rebuild_hint(monkeypatch, capsys):
    from erebus.lib import updater
    monkeypatch.setattr(updater, "repo_root", lambda: None)   # e.g. the Docker image
    assert cli._update(_ns(check=True)) == 2
    out = capsys.readouterr().out
    assert "not a git checkout" in out and "erebus rebuild" in out


def test_update_check_reports_without_changing(monkeypatch, capsys):
    from erebus.lib import updater
    monkeypatch.setattr(updater, "check", lambda fetch=True: {
        "is_git": True, "current": "019755d", "upstream": "origin/main", "behind": 2,
        "ahead": 0, "commits": [{"sha": "ece0286", "subject": "x"}],
        "update_available": True, "error": ""})
    called = []
    monkeypatch.setattr(updater, "run_update", lambda **k: called.append(k))
    assert cli._update(_ns(check=True)) == 0
    assert "2 behind" in capsys.readouterr().out
    assert called == []                                        # --check never updates
