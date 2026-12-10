"""TUI cockpit: a full-screen 2x2 live view of the engagement.

Panels: TARGETS / FINDINGS (top), SESSIONS / JOBS (bottom). The frame-building is
pure (and tested); the curses loop is a thin driver that redraws on a timer and
quits on 'q'. Read-only — drive the framework from the console; watch it here.
"""
from __future__ import annotations

from typing import Any

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _fit(line: str, w: int) -> str:
    return line[:w].ljust(w)


def render_targets(store: Any) -> list[str]:
    rows = [f"{r['host']:<18} {r['status'] or ''}".rstrip() for r in store.hosts()]
    return rows or ["(no targets)"]


def render_findings(store: Any) -> list[str]:
    ranked = sorted(
        (dict(r) for r in store.findings()),
        key=lambda f: _SEVERITY_ORDER.get(str(f.get("severity") or "info").lower(), 5))
    rows = [f"{str(f.get('severity') or 'info'):<8} {f['host']} {f.get('title') or ''}".rstrip()
            for f in ranked]
    return rows or ["(no findings)"]


def render_sessions(store: Any) -> list[str]:
    rows = [f"{r['id']:<3} {r['host']} {r['type']}/{r['transport']}" for r in store.sessions()]
    return rows or ["(no sessions)"]


def render_jobs(framework: Any) -> list[str]:
    rows = [f"job {jid} running" for jid in framework.jobs()]
    return rows or ["(idle)"]


# --- pure data providers for the Textual cockpit ---------------------------
# These return plain data (no curses, no Textual), so the app's content is unit-
# testable without a terminal. The Textual shell in ui/app.py just renders them.

def overview(framework: Any) -> dict[str, Any]:
    """Headline counts + engagement/scope state for the Overview tab."""
    store = framework.store
    sev = dict.fromkeys(_SEVERITY_ORDER, 0)
    for r in store.findings():
        s = str(r["severity"] or "info").lower()
        sev[s if s in sev else "info"] += 1
    op = store.current_operation()
    scope = framework.scope
    return {
        "op": (dict(op) if op is not None else None),
        "gate_on": bool(getattr(scope, "enabled", False)),
        "rules": len(scope.show()),
        "hosts": len(store.hosts()),
        "services": len(store.services()),
        "findings": sum(sev.values()),
        "severity": sev,
        "sessions": len(store.sessions()),
        "jobs": len(framework.jobs()),
    }


def finding_rows(framework: Any) -> list[dict[str, Any]]:
    """Findings worst-first as dicts (host, severity, title, …) for a table."""
    return sorted(
        (dict(r) for r in framework.store.findings()),
        key=lambda f: _SEVERITY_ORDER.get(str(f.get("severity") or "info").lower(), 5))


def host_rows(framework: Any) -> list[dict[str, Any]]:
    """Discovered hosts with their scope status (for the Recon tab)."""
    classify = getattr(framework.scope, "classify", None)
    out = []
    for r in framework.store.hosts():
        host = str(r["host"])
        scope = str(classify(host)) if callable(classify) else ""
        out.append({"host": host, "status": r["status"] or "", "scope": scope})
    return out


def _job_ts(epoch: Any) -> str:
    """Epoch seconds -> a short 'MM-DD HH:MM' local stamp (blank if unset)."""
    if not epoch:
        return ""
    import time
    try:
        return time.strftime("%m-%d %H:%M", time.localtime(float(epoch)))
    except (TypeError, ValueError, OSError):
        return ""


def _op_tags(store: Any) -> dict[int, str]:
    """id -> short label (codename, else name) for every operation, for the Jobs
    tab's op column. Empty when the store has no operations to list."""
    tags: dict[int, str] = {}
    for o in store.operations():
        tags[o["id"]] = str(o["codename"] or o["name"] or o["id"])
    return tags


def job_rows(framework: Any, limit: int = 200,
             all_ops: bool = False) -> list[dict[str, Any]]:
    """Persisted job history, most-recent-first.

    Reads the *store* (the jobs table on /data), not the live thread list, so
    completed / failed / interrupted jobs survive restarts and show here — the
    tab is a history, not just what happens to be running right now. By default
    it is scoped to the current op (matching the report), so a job run under a
    different engagement is hidden until you switch to that op or pass
    ``all_ops=True`` (the Jobs tab's "all operations" toggle / `jobs all`).
    Jobs still running in this process are relabelled 'running' live.
    """
    store = framework.store
    op_id = getattr(store, "current_op_id", None)
    live = set(framework.jobs())                     # ids running in THIS process
    tags = _op_tags(store)
    out: list[dict[str, Any]] = []
    for r in store.jobs():                            # already ORDER BY id DESC
        rop = r["op_id"]
        if not all_ops and op_id is not None and rop != op_id:
            continue
        jid = r["id"]
        status = "running" if jid in live else (str(r["status"] or "") or "?")
        started, ended = r["started"], r["ended"]
        if started and ended:
            dur = f"{max(0.0, float(ended) - float(started)):.0f}s"
        elif status == "running":
            dur = "…"
        else:
            dur = ""
        out.append({
            "id": jid,
            "op": (tags.get(rop, f"#{rop}") if rop is not None else "-"),
            "module": str(r["key"] or r["module"] or ""),
            "target": str(r["target"] or ""),
            "status": status,
            "started": _job_ts(started),
            "dur": dur,
        })
        if len(out) >= limit:
            break
    return out


# --- console pane helpers (pure, so app.py's Textual shell stays untested) ------
# Module output reaches the TUI with its ANSI colour already stripped, so the only
# signal left to colour by is the CLI's own line prefix ([+]/[*]/[-]/[!]). These map
# a line to a Rich style name; app.py writes each line as a styled Text.
_CONSOLE_PREFIX_STYLE: list[tuple[str, str]] = [
    ("[+]", "bold green"),     # a hit / success
    ("[-]", "bold red"),       # a failure
    ("[x]", "bold red"),
    ("[command error]", "bold red"),
    ("[!]", "bold yellow"),    # a warning
    ("[~]", "yellow"),
    ("[*]", "cyan"),           # progress / status
]


def console_style(line: str) -> str:
    """Rich style for one console line, by its CLI prefix ("" = default colour)."""
    s = line.lstrip()
    if s.startswith("erebus >"):
        return "bold magenta"      # the echoed command itself
    for prefix, style in _CONSOLE_PREFIX_STYLE:
        if s.startswith(prefix):
            return style
    return ""


def split_paste(existing: str, pasted: str) -> tuple[list[str], str]:
    """Split a multi-line paste into commands to run now + the trailing partial line.

    Combines whatever is already in the box with the pasted text, normalises
    newlines, and returns (complete non-blank lines, the last line to leave in the
    box). A paste ending in a newline leaves "" behind, so every line runs — exactly
    like pasting into a shell. This lets a block of commands pasted into Termius run
    cleanly instead of garbling the single-line input.
    """
    text = (existing + pasted).replace("\r\n", "\n").replace("\r", "\n")
    parts = text.split("\n")
    complete = [p.strip() for p in parts[:-1]]
    return [p for p in complete if p], parts[-1]


def console_copy_text(lines: list[str], scope: str = "last") -> str:
    """Join console-pane lines for copy-to-clipboard.

    ``scope="all"`` returns the whole pane; ``scope="last"`` returns just the most
    recent command and its output — from the last echoed ``erebus > `` line to the
    end — which is the usual "run a sweep, copy the result back" need. Returns "" when
    there is nothing to copy (so the caller can say so instead of copying an empty
    clipboard).
    """
    if not lines:
        return ""
    if scope == "all":
        return "\n".join(lines)
    start = 0
    for i, line in enumerate(lines):
        if line.lstrip().startswith("erebus >"):
            start = i
    return "\n".join(lines[start:])


class CommandHistory:
    """Shell-style command recall for the console box (Up = older, Down = newer).

    ``add`` records a submitted command, collapsing an immediate duplicate and dropping
    blanks, with a bounded backlog. ``up``/``down`` walk the backlog newest-first and
    back, like a terminal: ``up`` from the live line stashes whatever you had half-typed,
    so walking back ``down`` past the newest entry restores that draft. Pure state — no
    widget, no terminal — so the navigation rules can be tested directly."""

    def __init__(self, limit: int = 500) -> None:
        self._items: list[str] = []
        self._limit = max(1, limit)
        self._pos: int | None = None   # None = at the live (not-yet-submitted) line
        self._draft = ""

    @property
    def items(self) -> list[str]:
        return list(self._items)

    def add(self, line: str) -> None:
        """Record an executed command and return to the live line."""
        self._pos = None
        self._draft = ""
        line = (line or "").strip()
        if not line:
            return
        if self._items and self._items[-1] == line:
            return                      # collapse an immediate repeat, like bash
        self._items.append(line)
        if len(self._items) > self._limit:
            del self._items[:len(self._items) - self._limit]

    def up(self, current: str = "") -> str | None:
        """The older command to show, or ``None`` to leave the box unchanged."""
        if not self._items:
            return None
        if self._pos is None:
            self._draft = current       # stash the half-typed line before leaving it
            self._pos = len(self._items) - 1
        elif self._pos > 0:
            self._pos -= 1
        return self._items[self._pos]

    def down(self, current: str = "") -> str | None:
        """The newer command to show, the stashed draft at the bottom, or ``None``."""
        if self._pos is None:
            return None                 # already at the live line
        if self._pos < len(self._items) - 1:
            self._pos += 1
            return self._items[self._pos]
        self._pos = None                # stepped past the newest -> restore the draft
        return self._draft


def monitor_delta(framework: Any) -> dict[str, Any]:
    """The last recon-diff between the two most recent snapshots (for Monitor)."""
    from erebus.lib import recondiff
    store = framework.store
    snaps = store.snapshots()
    meta = [{"id": int(s["id"]), "label": str(s["label"] or "")} for s in snaps]
    if len(snaps) < 2:
        return {"snapshots": meta, "delta": None}
    new = recondiff.from_json(str(store.get_snapshot(int(snaps[0]["id"]))["data"]))
    old = recondiff.from_json(str(store.get_snapshot(int(snaps[1]["id"]))["data"]))
    d = recondiff.diff(old, new)
    return {"snapshots": meta, "delta": {
        "summary": d.summary(), "new_hosts": d.new_hosts, "gone_hosts": d.gone_hosts,
        "new_services": d.new_services, "changed": d.changed_services}}


def panel(title: str, rows: list[str], w: int, h: int) -> list[str]:
    """A panel: a title bar then content, exactly ``h`` lines each ``w`` wide."""
    if h < 1 or w < 1:
        return []
    bar = f"[ {title} ]"
    out = [_fit(bar + "-" * max(0, w - len(bar)), w)]
    for i in range(1, h):
        out.append(_fit(rows[i - 1] if i - 1 < len(rows) else "", w))
    return out


def compose(framework: Any, width: int, height: int) -> list[str]:
    """Build the full 2x2 frame: ``height`` lines, each ``width`` wide."""
    store = framework.store
    lw, rw = width // 2, width - width // 2
    th, bh = height // 2, height - height // 2
    tl = panel("TARGETS", render_targets(store), lw, th)
    tr = panel("FINDINGS", render_findings(store), rw, th)
    bl = panel("SESSIONS", render_sessions(store), lw, bh)
    br = panel("JOBS", render_jobs(framework), rw, bh)
    frame = [tl[i] + tr[i] for i in range(th)]
    frame += [bl[i] + br[i] for i in range(bh)]
    return frame


def run(framework: Any) -> None:  # pragma: no cover - needs a real terminal
    """Launch the curses cockpit. Redraws ~2.5x/s; 'q' quits."""
    import curses

    def _loop(scr: Any) -> None:
        curses.curs_set(0)
        scr.nodelay(True)
        scr.timeout(400)
        while True:
            scr.erase()
            h, w = scr.getmaxyx()
            for i, line in enumerate(compose(framework, w, max(4, h - 1))[:h - 1]):
                try:
                    scr.addnstr(i, 0, line, w)
                except curses.error:
                    pass
            try:
                scr.addnstr(h - 1, 0, _fit(" Erebus TUI  ·  q: quit ", w - 1), w - 1,
                            curses.A_REVERSE)
            except curses.error:
                pass
            scr.refresh()
            ch = scr.getch()
            if ch in (ord("q"), ord("Q")):
                break

    curses.wrapper(_loop)
