"""A common drop-folder for scope files.

Download a program's scope (HackerOne CSV/JSON export, or a plain host list) into
one folder and load it into Erebus by name instead of typing a path every time:

    scopes                       # list what's in the folder
    scope import deriv           # resolves deriv.csv / deriv.json / deriv.txt
    engagement new hackerone deriv deriv

The folder is ``$EREBUS_SCOPES`` if set, else ``$EREBUS_HOME/scopes`` (default
``~/.erebus/scopes``). In the Docker deployment it's a host folder mounted in, so
you download on the host and it shows up inside the container.

Pure and stdlib-only; parsing of whatever lands here is still h1scope's job.
"""
from __future__ import annotations

import os
from pathlib import Path

# Extensions we recognise as scope files, in the order resolve() tries them.
SCOPE_EXTS = (".csv", ".json", ".txt", ".scope")


def scopes_dir() -> Path:
    """The scope drop-folder (not created here; use ensure_dir for that)."""
    env = os.environ.get("EREBUS_SCOPES")
    if env:
        return Path(env).expanduser()
    home = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    return home / "scopes"


def ensure_dir() -> Path:
    """Return the scope folder, creating it (0700 — it can name live targets)."""
    d = scopes_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        d.chmod(0o700)
    except OSError:
        pass
    return d


def list_scopes() -> list[Path]:
    """Recognised scope files in the folder, sorted by name. Empty if none/no folder."""
    d = scopes_dir()
    if not d.is_dir():
        return []
    return sorted(
        (p for p in d.iterdir() if p.is_file() and p.suffix.lower() in SCOPE_EXTS),
        key=lambda p: p.name.lower(),
    )


def resolve(name: str) -> Path | None:
    """Resolve ``name`` to a scope file.

    A path (contains a separator, starts with ``~``, or exists as given) is used
    verbatim. Otherwise ``name`` is looked up in the drop-folder: an exact filename
    first, then ``name`` + each known extension, then a case-insensitive stem match.
    Returns None if nothing matches.
    """
    raw = (name or "").strip()
    if not raw:
        return None

    # An explicit path wins (don't second-guess the user).
    if os.sep in raw or (os.altsep and os.altsep in raw) or raw.startswith("~"):
        p = Path(raw).expanduser()
        return p if p.is_file() else None
    direct = Path(raw).expanduser()
    if direct.is_file():
        return direct

    d = scopes_dir()
    if not d.is_dir():
        return None
    exact = d / raw
    if exact.is_file():
        return exact
    for ext in SCOPE_EXTS:
        cand = d / (raw + ext)
        if cand.is_file():
            return cand
    low = raw.lower()
    for p in list_scopes():               # stem match, case-insensitive
        if p.stem.lower() == low:
            return p
    return None
