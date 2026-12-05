"""Activity transcript: an append-only JSONL record of what the operator did in a
session — primarily the embedded TUI console (every command and its captured output).

This is the lossless "log everything" companion to the engagement *notes* (which are a
concise, report-ready digest): the transcript keeps the full output so a session can be
replayed or audited, while :func:`erebus.lib.engagement.append_note` keeps the one-line
summary the report renders. One file per session, ``<kind>-<stamp>.jsonl`` under
``$EREBUS_HOME/transcripts`` (default ``~/.erebus/transcripts``), owner-only (0700 dir,
0600 file), flushed per line. Nothing here ever raises into the UI.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import IO, Any


def transcripts_dir() -> Path:
    base = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    return base / "transcripts"


def default_path(kind: str = "tui", opened: float | None = None) -> Path:
    opened = time.time() if opened is None else opened
    stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime(opened))
    return transcripts_dir() / f"{kind}-{stamp}.jsonl"


class Transcript:
    """An append-only JSONL activity log. Best-effort: if the file can't be opened the
    recorder is inert (``record`` is a no-op) so logging never breaks the session."""

    def __init__(self, path: str | Path | None = None, kind: str = "tui") -> None:
        self.path = Path(path).expanduser() if path else default_path(kind)
        self._lock = threading.Lock()
        self._fh: IO[str] | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.path.parent, 0o700)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            self._fh = os.fdopen(fd, "a", encoding="utf-8")
            self.record("open", kind=kind)
        except OSError:
            self._fh = None

    def record(self, event: str, **fields: Any) -> None:
        """Append one event line, e.g. ``record("cmd", line=..., ok=True, output=...)``."""
        row: dict[str, Any] = {"ts": time.time(), "event": event, **fields}
        try:
            line = json.dumps(row, default=str)
        except (TypeError, ValueError):
            line = json.dumps({"ts": row["ts"], "event": event, "error": "unserializable"})
        with self._lock:
            if self._fh is None:
                return
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except OSError:
                self._fh = None

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.close()
                finally:
                    self._fh = None
