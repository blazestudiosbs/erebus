"""Version & build identity, so a running node can say which build it is.

``erebus.__version__`` is the package version and rarely moves; the **build** and
**built-at** come from the image, stamped as environment variables at ``docker build``
time by the launcher / compose (``EREBUS_BUILD`` = the git short SHA,
``EREBUS_BUILT_AT`` = the build timestamp). A plain checkout with nothing stamped
reports ``dev``.

This is surfaced in the TUI header and by ``erebus --version`` precisely so you can
tell at a glance whether an ``erebus rebuild`` actually landed — before this, a node
had no way to say which commit it was running.
"""
from __future__ import annotations

import os

from erebus import __version__

__all__ = ["build_info", "version_line", "badge"]


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def build_info() -> dict[str, str]:
    """``{version, build, built_at}``. ``build`` falls back to ``"dev"`` when the image
    carries no stamp; ``built_at`` is ``""`` when unknown."""
    return {
        "version": __version__,
        "build": _env("EREBUS_BUILD") or "dev",
        "built_at": _env("EREBUS_BUILT_AT"),
    }


def badge() -> str:
    """Compact identity for the TUI header, e.g. ``0.1.0 (a1b2c3d)``."""
    bi = build_info()
    return f"{bi['version']} ({bi['build']})"


def version_line() -> str:
    """Full one-line identity for ``erebus --version``, e.g.
    ``erebus 0.1.0 (build a1b2c3d, 2026-12-09T05:20Z)``."""
    bi = build_info()
    tail = f"build {bi['build']}"
    if bi["built_at"]:
        tail += f", {bi['built_at']}"
    return f"erebus {bi['version']} ({tail})"
