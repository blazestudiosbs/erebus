"""Self-update engine: drift check parsing, ff-only update log, and the summary line.
git is stubbed via the injectable _run, so nothing touches a real repo or the network."""
from __future__ import annotations

from erebus.lib import updater


def _fake_git(mapping, default=(0, "")):
    """Return a _run stub that matches on the git subcommand (args after -C <root>)."""
    def run(cmd, cwd=None):
        key = " ".join(cmd[3:]) if cmd[:1] == ["git"] else " ".join(cmd)
        for frag, reply in mapping.items():
            if frag in key:
                return reply
        return default
    return run


def test_check_reports_behind(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "_run", _fake_git({
        "fetch": (0, ""),
        "rev-parse --short HEAD": (0, "019755d\n"),
        "rev-parse --abbrev-ref HEAD": (0, "main\n"),
        "symbolic-full-name": (0, "origin/main\n"),
        "rev-list --count HEAD..@{u}": (0, "3\n"),
        "rev-list --count @{u}..HEAD": (0, "0\n"),
        "log --oneline": (0, "ece0286 Upload scopes\n71fb9be Docker deploy\n"),
    }))
    st = updater.check(root=tmp_path)
    assert st["is_git"] and st["update_available"] is True
    assert st["behind"] == 3 and st["ahead"] == 0
    assert st["current"] == "019755d" and st["upstream"] == "origin/main"
    assert st["commits"][0] == {"sha": "ece0286", "subject": "Upload scopes"}
    assert "3 behind" in updater.summary_line(st)


def test_check_up_to_date(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "_run", _fake_git({
        "symbolic-full-name": (0, "origin/main\n"),
        "rev-list --count HEAD..@{u}": (0, "0\n"),
        "rev-list --count @{u}..HEAD": (0, "0\n"),
        "rev-parse --short HEAD": (0, "ece0286\n"),
    }))
    st = updater.check(root=tmp_path)
    assert st["update_available"] is False
    assert updater.summary_line(st) == "up to date"


def test_check_not_a_git_checkout(monkeypatch):
    monkeypatch.setattr(updater, "repo_root", lambda: None)
    st = updater.check()
    assert st["is_git"] is False and "not a git checkout" in st["error"]
    assert updater.summary_line(st) == "not a git install"


def test_check_no_upstream(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "_run", _fake_git({
        "symbolic-full-name": (1, "fatal: no upstream\n"),
        "rev-parse --short HEAD": (0, "abc1234\n"),
    }))
    st = updater.check(root=tmp_path)
    assert st["update_available"] is False and "no upstream" in st["error"]


def test_run_update_fast_forward(monkeypatch, tmp_path):
    calls = []
    def run(cmd, cwd=None):
        calls.append(cmd)
        if "pull" in cmd:
            return 0, "Fast-forward 019755d..ece0286\n"
        if "rev-parse" in cmd:
            return 0, "ece0286\n"
        return 0, ""
    monkeypatch.setattr(updater, "_run", run)
    seen = []
    res = updater.run_update(root=tmp_path, no_deps=True, no_templates=True,
                             on_log=seen.append)
    assert res["ok"] is True and res["head"] == "ece0286"
    assert any("Fast-forward" in line for line in res["log"])
    assert seen == res["log"]                       # on_log got every line
    # no_deps / no_templates honored -> no pip / nuclei invocation
    assert not any("pip" in " ".join(c) for c in calls)


def test_run_update_pull_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "_run",
                        lambda cmd, cwd=None: (1, "error: local changes") if "pull" in cmd
                        else (0, ""))
    res = updater.run_update(root=tmp_path, no_deps=True, no_templates=True)
    assert res["ok"] is False and "not a fast-forward" in res["error"]


def test_run_update_not_git(monkeypatch):
    monkeypatch.setattr(updater, "repo_root", lambda: None)
    res = updater.run_update()
    assert res["ok"] is False and "not a git checkout" in res["error"]
