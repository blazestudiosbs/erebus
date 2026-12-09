"""Self-update: check whether the checkout is behind its remote, and update in place.

Erebus is an editable git install, so `git pull --ff-only` makes new code live at once;
the dependency refresh only matters when pyproject changed. This is the shared engine
behind `erebus update` (CLI), `GET/POST /update` (API/dashboard) and the TUI's Update
panel, so all three check and update identically.

`check()` fetches and reports drift (behind/ahead, the pending commits) without changing
anything. `run_update()` does the ff-only pull, optional dep refresh and nuclei templates,
collecting a log instead of printing. Safe by construction: fast-forward only (never a
merge/rebase/force), and it never runs on its own — a caller decides.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

_MAX_COMMITS = 20   # cap the pending-commit list we report

# Shown when Erebus isn't a git/editable checkout — e.g. the Docker image, which
# COPYs the code in rather than cloning it, so there is no .git to pull into.
# In-place update can't work there; the node is updated by rebuilding its image on
# the host. Kept here so the cockpit and the CLI give the same actionable guidance.
NOT_GIT_HINT = (
    "In-place update is unavailable: this Erebus build isn't a git checkout.\n"
    "If this is the Docker node, update it from the HOST (not in here):\n"
    "    erebus rebuild        # git pull + rebuild the image, then restart\n"
    "For a bare-metal install, reinstall from a git clone (pip install -e)."
)


def repo_root() -> Path | None:
    """The Erebus checkout root, or None if this isn't a git/editable install."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / ".git").is_dir() else None


# Injectable so tests don't touch a real repo. Returns (returncode, combined output).
def _run(cmd: list[str], cwd: str | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)  # noqa: S603
    except OSError as exc:
        return 1, str(exc)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _git(root: Path, *args: str) -> tuple[int, str]:
    return _run(["git", "-C", str(root), *args])


def check(root: Path | None = None, fetch: bool = True) -> dict[str, Any]:
    """Report update status without changing anything.

    Keys: is_git, current, branch, upstream, behind, ahead, commits (pending, newest
    first as {sha, subject}), update_available, error.
    """
    root = root or repo_root()
    out: dict[str, Any] = {"is_git": root is not None, "current": "", "branch": "",
                           "upstream": "", "behind": 0, "ahead": 0, "commits": [],
                           "update_available": False, "error": ""}
    if root is None:
        out["error"] = "not a git checkout (update needs a git/editable install)"
        return out
    if fetch:
        rc, msg = _git(root, "fetch", "--quiet")
        if rc != 0:
            out["error"] = f"git fetch failed: {msg.strip()[:200]}"
            # keep going — we can still report local state against a stale remote ref
    out["current"] = _git(root, "rev-parse", "--short", "HEAD")[1].strip()
    out["branch"] = _git(root, "rev-parse", "--abbrev-ref", "HEAD")[1].strip()
    rc, up = _git(root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    if rc != 0:
        out["error"] = out["error"] or "no upstream configured for this branch"
        return out
    out["upstream"] = up.strip()
    behind = _git(root, "rev-list", "--count", "HEAD..@{u}")[1].strip()
    ahead = _git(root, "rev-list", "--count", "@{u}..HEAD")[1].strip()
    out["behind"] = int(behind) if behind.isdigit() else 0
    out["ahead"] = int(ahead) if ahead.isdigit() else 0
    rc, log = _git(root, "log", "--oneline", "--no-decorate", f"-{_MAX_COMMITS}", "HEAD..@{u}")
    if rc == 0:
        for line in log.splitlines():
            sha, _, subject = line.partition(" ")
            if sha:
                out["commits"].append({"sha": sha, "subject": subject.strip()})
    out["update_available"] = out["behind"] > 0
    return out


def run_update(root: Path | None = None, no_deps: bool = False, no_templates: bool = False,
               on_log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Fast-forward the checkout, refresh deps/templates. Returns {ok, head, log, error}.

    ff-only by design: if the pull isn't a clean fast-forward (local changes, diverged),
    it stops and says so rather than merging or forcing.
    """
    emit = on_log or (lambda _m: None)
    log: list[str] = []

    def say(msg: str) -> None:
        log.append(msg)
        emit(msg)

    root = root or repo_root()
    if root is None:
        return {"ok": False, "head": "", "log": log,
                "error": "not a git checkout (update needs a git/editable install)"}

    say(f"git pull --ff-only  ({root})")
    rc, msg = _git(root, "pull", "--ff-only")
    if rc != 0:
        say(msg.strip())
        return {"ok": False, "head": "", "log": log,
                "error": "pull failed — local changes or not a fast-forward; "
                         "resolve in the repo and retry"}
    say(msg.strip() or "already up to date")

    if not no_deps:
        say("refreshing dependencies: pip install -e .[all]")
        rc, msg = _run([sys.executable, "-m", "pip", "install", "-e", ".[all]"], cwd=str(root))
        say("deps refreshed" if rc == 0 else f"dep refresh failed: {msg.strip()[:200]}")

    if not no_templates and shutil.which("nuclei"):
        say("nuclei -update-templates")
        _run(["nuclei", "-update-templates"])
        say("templates updated")

    head = _git(root, "rev-parse", "--short", "HEAD")[1].strip()
    say(f"done — now on {head}. Restart Erebus to load the changes.")
    return {"ok": True, "head": head, "log": log, "error": ""}



def summary_line(status: dict[str, Any]) -> str:
    """A one-liner for a header/badge, e.g. 'update ▸ 3 behind' or 'up to date'."""
    if not status.get("is_git"):
        return "not a git install"
    if status.get("error") and not status.get("upstream"):
        return status["error"]
    n = int(status.get("behind") or 0)
    if n > 0:
        return f"update available — {n} behind {status.get('upstream') or 'origin'}"
    ahead = int(status.get("ahead") or 0)
    return f"ahead {ahead}" if ahead else "up to date"
