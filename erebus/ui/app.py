"""Textual cockpit: a full-screen, tabbed live view of the engagement.

Tabs — Overview, Console, Recon, Findings, Monitor, Jobs, Scopes, Update, Companion. The
**Console** tab is a full embedded `ereconsole` that drives the *same* framework (one
shared datastore), so a command run there — `recon …`, `use/set/run`, `engagement new …`
— updates every other tab live, in one window. The rest read the framework on a timer.
Read-and-watch by default otherwise; the actions that do
something confirm/report: `s` on a selected finding writes a HackerOne submission draft,
and the Update tab applies a fast-forward self-update (in a worker, never on its own). The
**Companion** tab is an advisory AI copilot, off by default and toggleable: when on it
reads the engagement state and suggests next steps, but never runs anything itself (it
reuses the read-only ``copilot.Copilot``). The data each tab shows comes from the pure
providers in ``ui/tui.py`` (unit-tested there); this module is the Textual shell.

Needs the optional ``textual`` dependency (``pip install -e ".[tui]"``); the CLI falls
back to the stdlib curses cockpit when it isn't installed.
"""
from __future__ import annotations

from pathlib import Path
from threading import Lock
from typing import Any

from rich.text import Text
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.theme import Theme
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Log,
    RichLog,
    Select,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from erebus.lib import scopes as scopelib
from erebus.lib import updater
from erebus.lib.version import badge as version_badge
from erebus.ui import tui

_SEV = ("critical", "high", "medium", "low", "info")

# Jobs tab: colour-code the persisted job status (theme-agnostic base colours).
_JOB_STATUS_COLOUR = {
    "running": "cyan", "done": "green", "error": "red",
    "interrupted": "yellow", "queued": "blue",
}

# The house colour scheme — a violet accent on near-black, lifted straight from the
# web dashboard mockup (erebus/rpc/dashboard.html) so the cockpit and the dashboard
# look like one product. Registered at mount and offered first in Settings.
EREBUS_THEME = Theme(
    name="erebus",
    primary="#c9a3ff",       # soft violet — the brand accent
    secondary="#9cdbff",     # cyan, for secondary emphasis (console verbs etc.)
    accent="#c9a3ff",        # borders / statusbar text come from $accent
    foreground="#e6e1ff",    # pale lavender-white body text
    background="#05070d",    # near-black with a faint blue cast
    surface="#141022",       # cards / tiles (rgba(20,16,34))
    panel="#1b1630",         # panel borders / statusbar background
    success="#5dffa5",
    warning="#ff9d2e",
    error="#ff6a6a",
    dark=True,
    variables={
        "text-muted": "#8a81ad",
        "border": "#241a3a",
        "border-blurred": "#1b1630",
        "scrollbar": "#241a3a",
        "scrollbar-hover": "#3a2d55",
        "scrollbar-active": "#c9a3ff",
    },
)

# Curated colour schemes offered in Settings (erebus first, then Textual built-ins).
_THEMES = ["erebus", "tokyo-night", "nord", "gruvbox", "dracula", "catppuccin-mocha",
           "monokai", "solarized-dark", "textual-light"]
_DEFAULT_THEME = "erebus"
_LAYOUTS = ["right", "bottom", "tab"]      # where the console lives
# Companion backends. "command" pipes the engagement snapshot to a local command (e.g.
# `claude -p`) and shows its output — nothing leaves the box unless that command sends it.
_PROVIDERS = ["command", "ollama", "anthropic", "openai"]
_DEFAULT_PROVIDER = "command"
_DEFAULT_COMPANION_CMD = "claude -p"


def _cfg_path() -> Path:
    import os
    home = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    return home / "tui.json"


def _load_cfg() -> dict[str, Any]:
    import json
    try:
        data = json.loads(_cfg_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cfg(cfg: dict[str, Any]) -> None:
    import json
    try:
        p = _cfg_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    except OSError:
        pass


class ConsoleInput(Input):
    """The console command box. Textual's single-line Input keeps only a paste's first
    line, which is the 'acting up' when you paste a block of commands into Termius.

    Textual dispatches ``_on_paste`` to every class in the MRO, so the base Input still
    does its own (first-line) insert whatever we do here — we can't suppress it. So for a
    multi-line paste we capture the box as it was *before* the paste and schedule a
    correction (``handle_console_paste``) that runs after the base insert: it queues every
    complete line and overwrites the box with just the trailing partial line. A single-line
    paste is left entirely to the base handler (no double-insert)."""

    def _on_paste(self, event: events.Paste) -> None:  # noqa: D401 - Textual hook
        text = event.text or ""
        if "\n" not in text and "\r" not in text:
            return                      # single-line: let the base Input insert it
        handler = getattr(self.app, "handle_console_paste", None)
        if callable(handler):
            self.app.call_after_refresh(handler, self.value, text)

    def on_key(self, event: events.Key) -> None:  # noqa: D401 - Textual hook
        """Tab completes a command/module/option and Up/Down recall previous commands,
        like a shell prompt. These are handled here, on the focused box, so the key is
        stopped before it reaches the Screen's ``tab``→focus-next binding (and Textual's
        focus navigation) — doing this on the app raced with that binding in a real
        terminal, so Tab just moved focus instead of completing. The actual work lives on
        the app (``_console_key``), called with a typed ``Input`` so nothing here assigns
        this subclass's ``value`` reactive (which confuses mypy's has-type)."""
        if event.key not in ("tab", "up", "down"):
            return
        event.prevent_default()
        event.stop()
        handler = getattr(self.app, "_console_key", None)
        if callable(handler):
            handler(event.key)


class ErebusApp(App):  # pragma: no cover - exercised interactively, logic lives in ui/tui
    TITLE = "Erebus"
    # All colours come from the active Textual theme, so one scheme drives the whole UI
    # and switching the theme in Settings recolours everything consistently.
    CSS = """
    #statusbar { height: 1; background: $panel; color: $accent; padding: 0 1; }
    DataTable { height: 1fr; }
    .tile { width: 1fr; height: 5; border: round $accent; content-align: center middle; }
    .panel { border: round $panel; padding: 0 1; }
    Log { height: 1fr; border: round $panel; }
    #upd_log { height: 12; }
    .act { margin: 1 1 0 0; }
    #main { height: 1fr; }
    TabbedContent { width: 1fr; }
    #console_panel { width: 46%; border-left: solid $accent; padding: 0 1; }
    #console_panel.bottom { width: 1fr; height: 42%; border-top: solid $accent;
        border-left: none; }
    #console_log { height: 1fr; }
    #notes_row { height: 3; }
    #note_input { width: 1fr; }
    #comp_suggestions { height: auto; max-height: 8; color: $text-muted; }
    #comp_cmd { margin: 0 0 1 0; }
    /* Keyboard focus — make it obvious where Tab has landed, the Companion
       on/off Switch most of all. Inputs/Selects already frame on focus; brighten
       that frame to the accent. The Switch has no frame by default, so give it one
       in both states (only the colour changes on focus, so nothing reflows), and
       fill a focused Button with the accent. */
    Input:focus, Select:focus { border: tall $accent; }
    Switch { border: tall $panel; }
    Switch:focus { border: tall $accent; }
    Button:focus { background: $accent; color: $background; text-style: bold; }
    #comp_label { height: 3; content-align: left middle; padding: 0 1 0 0; }
    #comp_teach_label { height: 3; width: auto; content-align: center middle; padding: 0 1 0 2; }
    """
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "refresh", "Refresh"),
        Binding("s", "submission", "H1 draft"),
        Binding("i", "import_scope", "Import scope"),
        Binding("u", "goto_update", "Update"),
        Binding("c", "goto_companion", "Companion"),
        Binding("t", "goto_console", "Console"),
        Binding("g", "goto_settings", "Settings"),
        # Jobs tab: flip between this-op history and every operation's history.
        Binding("a", "jobs_scope", "Jobs: all/one op", show=False),
        Binding("ctrl+y", "copy_console('last')", "Copy output"),
        Binding("ctrl+shift+y", "copy_console('all')", "Copy all", show=False),
        # number keys jump straight to a tab (hidden from the footer to keep it tidy;
        # a legend lives on the Overview tab). Inactive while typing in an Input, which
        # consumes the digit, so they never fight the console.
        Binding("1", "goto_tab('tab_overview')", "Overview", show=False),
        Binding("2", "goto_tab('tab_recon')", "Recon", show=False),
        Binding("3", "goto_tab('tab_findings')", "Findings", show=False),
        Binding("4", "goto_tab('tab_monitor')", "Monitor", show=False),
        Binding("5", "goto_tab('tab_jobs')", "Jobs", show=False),
        Binding("6", "goto_tab('tab_scopes')", "Scopes", show=False),
        Binding("7", "goto_tab('tab_update')", "Update", show=False),
        Binding("8", "goto_tab('tab_companion')", "Companion", show=False),
        Binding("9", "goto_tab('tab_settings')", "Settings", show=False),
    ]

    def __init__(self, framework: Any) -> None:
        super().__init__()
        self.fw = framework
        self._finding_ids: list[dict[str, Any]] = []
        self._scope_names: list[str] = []
        self._companion_on = False
        self._jobs_all_ops = False   # Jobs tab: scope to current op (False) or all ops (True)
        self._suggesting = False     # a companion suggestion is in flight (avoid piling up)
        self._console: Any = None
        self._transcript: Any = None
        # console command queue: a multi-line paste enqueues several commands that run
        # one after another (a single worker drains them), so pasted blocks don't race.
        self._cmd_queue: list[str] = []
        self._cmd_lock = Lock()
        self._draining = False
        # shell-style command recall for the console box (Up = older, Down = newer)
        self._cmd_history = tui.CommandHistory()
        # mirror of the console pane's text, so ctrl+y can copy it out to the user's
        # clipboard (OSC 52) — the counterpart to pasting a block in, for terminals like
        # Termius where you can't select-and-copy out of the app's alternate screen.
        self._clog_lines: list[str] = []
        cfg = _load_cfg()
        self._theme_name: str = str(cfg.get("theme")) if cfg.get("theme") in _THEMES \
            else _DEFAULT_THEME
        self._layout: str = str(cfg.get("layout")) if cfg.get("layout") in _LAYOUTS else "right"
        self._provider: str = str(cfg.get("companion_provider")) \
            if cfg.get("companion_provider") in _PROVIDERS else _DEFAULT_PROVIDER
        self._companion_cmd: str = str(cfg.get("companion_cmd") or _DEFAULT_COMPANION_CMD)
        # teach mode: when on, the companion explains what just happened and why (first
        # principles) in the suggestions panel, and the Explain button gives a deep dive.
        self._teach: bool = bool(cfg.get("companion_teach", False))
        self._last_cmd: str = ""      # most recent console command, the teacher's subject

    def compose(self) -> ComposeResult:
        yield Static(id="statusbar")
        # The console lives beside the tabs (right/bottom), or as its own tab.
        if self._layout == "right":
            with Horizontal(id="main"):
                yield from self._compose_tabs(console_tab=False)
                yield from self._compose_console_panel("")
        elif self._layout == "bottom":
            with Vertical(id="main"):
                yield from self._compose_tabs(console_tab=False)
                yield from self._compose_console_panel("bottom")
        else:
            with Vertical(id="main"):
                yield from self._compose_tabs(console_tab=True)
        yield Footer()

    def _compose_console_panel(self, extra: str) -> ComposeResult:
        with Vertical(id="console_panel", classes=extra):
            yield Static("Console  [dim]— 📝 logging → notes.md · Tab completes · "
                         "note <text>[/]", classes="panel")
            yield RichLog(id="console_log", highlight=False, markup=False, wrap=True)
            yield ConsoleInput(placeholder="erebus console — scope show · recon <domain> probe · "
                        "use/set/run · note <text> · Tab completes · ^Y copies output …",
                        id="console_cmd")
            yield from self._compose_notes_row()

    def _compose_notes_row(self) -> ComposeResult:
        """A note box under the command, a draft-note button, and the companion's live
        suggestions (shown beneath notes when the companion is on)."""
        with Horizontal(id="notes_row"):
            yield Input(placeholder="note — an observation; Enter files it to notes.md",
                        id="note_input")
            yield Button("✎ draft", id="note_suggest", classes="act")
            yield Button("📋 copy", id="console_copy", classes="act")
        yield Static(id="comp_suggestions", classes="panel")

    def _compose_tabs(self, console_tab: bool) -> ComposeResult:
        with TabbedContent(initial="tab_overview"):
            with TabPane("Overview", id="tab_overview"):
                with Horizontal(id="tiles"):
                    for key in ("hosts", "services", "critical", "high", "findings"):
                        yield Static(id=f"tile_{key}", classes="tile")
                yield Static(id="ov_detail", classes="panel")
            if console_tab:
                with TabPane("Console", id="tab_console"):
                    yield Static("[dim]📝 logging → notes.md · Tab completes · note <text>[/]",
                                 classes="panel")
                    yield RichLog(id="console_log", highlight=False, markup=False, wrap=True)
                    yield ConsoleInput(placeholder="erebus console — run a command, Enter to run; "
                                "Tab completes; note <text> to annotate; ^Y copies output",
                                id="console_cmd")
                    yield from self._compose_notes_row()
            with TabPane("Recon", id="tab_recon"):
                yield DataTable(id="recon_tbl")
            with TabPane("Findings", id="tab_findings"):
                yield DataTable(id="find_tbl")
                yield Static(id="find_status")
            with TabPane("Monitor", id="tab_monitor"):
                yield Static(id="mon_delta", classes="panel")
            with TabPane("Jobs", id="tab_jobs"):
                yield Static(id="jobs_hdr", classes="panel")
                yield DataTable(id="jobs_tbl")
            with TabPane("Scopes", id="tab_scopes"):
                yield Static(id="scope_dir", classes="panel")
                with Horizontal():
                    yield Input(placeholder="paste the path to a .csv/.json/.txt scope, "
                                "Enter to load", id="scope_path")
                    yield Button("Load path", id="scope_load", classes="act")
                yield DataTable(id="scope_tbl")
                yield Static(id="scope_status")
            with TabPane("Update", id="tab_update"):
                yield Static(id="upd_status", classes="panel")
                with Horizontal():
                    yield Button("Update now", id="upd_apply", variant="primary", classes="act")
                    yield Button("Re-check", id="upd_check", classes="act")
                yield Log(id="upd_log")
            with TabPane("Companion", id="tab_companion"):
                with Horizontal(id="comp_bar"):
                    yield Static("Companion", id="comp_label")
                    yield Switch(value=False, id="comp_switch")
                    yield Select([(p, p) for p in _PROVIDERS], value=self._provider,
                                 allow_blank=False, id="comp_provider")
                    yield Static("Teach", id="comp_teach_label")
                    yield Switch(value=self._teach, id="comp_teach")
                    yield Button("Suggest next steps", id="comp_suggest", classes="act")
                    yield Button("Explain last", id="comp_explain", classes="act")
                yield Input(value=self._companion_cmd, id="comp_cmd",
                            placeholder="companion command (provider=command), e.g. 'claude -p'")
                yield Static(id="comp_hint", classes="panel")
                yield Input(placeholder="ask the companion about this engagement…",
                            id="comp_input", disabled=True)
                yield Log(id="comp_log")
            with TabPane("Settings", id="tab_settings"):
                yield Static("Colour scheme — applies instantly", classes="panel")
                yield Select([(t, t) for t in _THEMES], value=self._theme_name,
                             allow_blank=False, id="set_theme")
                yield Static("Console layout — saved; applies on next launch", classes="panel")
                yield Select([("console on the right", "right"),
                              ("console on the bottom", "bottom"),
                              ("console as a tab", "tab")],
                             value=self._layout, allow_blank=False, id="set_layout")
                yield Static(id="set_status", classes="panel")

    def on_mount(self) -> None:
        self.register_theme(EREBUS_THEME)   # the house scheme (must precede setting it)
        self.theme = self._theme_name
        for tid, cols in (("#recon_tbl", ("host", "status", "scope")),
                          ("#find_tbl", ("sev", "host", "title")),
                          ("#jobs_tbl",
                           ("job", "op", "status", "module", "target", "started", "dur")),
                          ("#scope_tbl", ("name", "type", "size"))):
            tbl = self.query_one(tid, DataTable)
            if not tbl.columns:
                tbl.add_columns(*cols)
        self.query_one("#comp_hint", Static).update(self._companion_hint())
        self.query_one("#comp_suggestions", Static).update(self._suggestions_idle_hint())
        self.refresh_data()
        self.set_interval(2.5, self.refresh_data)
        self._check_update()

    def on_unmount(self) -> None:
        if self._transcript is not None:
            self._transcript.close()

    # -- refresh ------------------------------------------------------------
    def refresh_data(self) -> None:
        ov = tui.overview(self.fw)
        op = ov["op"]
        gate = "[green]gate ON[/]" if ov["gate_on"] else "[yellow]gate off[/]"
        opname = f"op #{op['id']} {op['name']}" if op else "no engagement"
        handle = self.fw.http_headers.get("X-HackerOne-Handle", "")
        h1_bit = f" · [green]H1:{handle}[/]" if handle else ""
        self.query_one("#statusbar", Static).update(
            f"EREBUS {version_badge()} · {opname} · {gate} · {ov['rules']} rules · "
            f"{ov['hosts']} hosts · {ov['findings']} findings{h1_bit}")
        labels = {"hosts": ov["hosts"], "services": ov["services"],
                  "critical": ov["severity"]["critical"], "high": ov["severity"]["high"],
                  "findings": ov["findings"]}
        for k, v in labels.items():
            self.query_one(f"#tile_{k}", Static).update(f"[b]{v}[/]\n{k}")
        self.query_one("#ov_detail", Static).update(
            f"sessions {ov['sessions']} · running jobs {ov['jobs']}\n"
            f"severity: " + "  ".join(f"{s} {ov['severity'][s]}" for s in _SEV)
            + "\n\n[dim]keys: 1 Overview · 2 Recon · 3 Findings · 4 Monitor · 5 Jobs · "
            "6 Scopes · 7 Update · 8 Companion · 9 Settings · t Console · r refresh · "
            "s H1-draft · q quit[/]")

        rt = self.query_one("#recon_tbl", DataTable)
        rt.clear()
        for r in tui.host_rows(self.fw):
            rt.add_row(r["host"], r["status"], r["scope"])

        ft = self.query_one("#find_tbl", DataTable)
        ft.clear()
        self._finding_ids = tui.finding_rows(self.fw)
        for f in self._finding_ids:
            ft.add_row(str(f.get("severity") or "info"), f.get("host") or "",
                       f.get("title") or "")

        jt = self.query_one("#jobs_tbl", DataTable)
        jt.clear()
        job_rows = tui.job_rows(self.fw, all_ops=self._jobs_all_ops)
        for j in job_rows:
            status = str(j["status"])
            colour = _JOB_STATUS_COLOUR.get(status, "white")
            # status visible early; truncate the op tag and target so a long multi-host
            # RHOSTS list can't push status/started/dur off the right edge.
            op = str(j["op"])
            if len(op) > 14:
                op = op[:13] + "…"
            tgt = str(j["target"])
            if len(tgt) > 40:
                tgt = tgt[:39] + "…"
            jt.add_row(str(j["id"]), op, f"[{colour}]{status}[/]", j["module"],
                       tgt, j["started"], j["dur"])
        self.query_one("#jobs_hdr", Static).update(self._jobs_header(len(job_rows)))

        md = tui.monitor_delta(self.fw)
        if md["delta"] is None:
            self.query_one("#mon_delta", Static).update(
                "no diff yet — take two snapshots (monitor) to compare")
        else:
            d = md["delta"]
            lines = [f"[b]{d['summary']}[/]", ""]
            lines += [f"[green]+ host[/] {h}" for h in d["new_hosts"]]
            lines += [f"[green]+ svc[/]  {s}" for s in d["new_services"]]
            lines += [f"[yellow]~ svc[/]  {k}: {a} -> {b}" for k, a, b in d["changed"]]
            lines += [f"[red]- host[/] {h}" for h in d["gone_hosts"]]
            self.query_one("#mon_delta", Static).update("\n".join(lines))

        st = self.query_one("#scope_tbl", DataTable)
        st.clear()
        self._scope_names = []
        for p in scopelib.list_scopes():
            self._scope_names.append(p.stem)
            st.add_row(p.stem, p.suffix.lstrip("."), f"{max(1, p.stat().st_size // 1024)} KB")
        hint = "select a row + [b]i[/] to import" if self._scope_names else \
            "[dim]none here yet — paste a path above, or drop files in this folder[/]"
        self.query_one("#scope_dir", Static).update(
            f"drop-folder: [b]{scopelib.scopes_dir()}[/]\n{hint}")

    # -- actions ------------------------------------------------------------
    def action_refresh(self) -> None:
        self.refresh_data()

    def action_goto_update(self) -> None:
        self.query_one(TabbedContent).active = "tab_update"

    def action_goto_companion(self) -> None:
        self.query_one(TabbedContent).active = "tab_companion"

    def action_goto_console(self) -> None:
        # only a tab-layout has a Console tab; otherwise focus the side/bottom panel input
        try:
            self.query_one(TabbedContent).active = "tab_console"
        except Exception:  # noqa: BLE001
            self.query_one("#console_cmd", Input).focus()

    def action_goto_settings(self) -> None:
        self.query_one(TabbedContent).active = "tab_settings"

    def action_goto_tab(self, tab_id: str) -> None:
        """Jump to a tab by id (number-key shortcuts); a no-op if it isn't present
        in the current layout (e.g. the Console tab only exists in the 'tab' layout)."""
        try:
            self.query_one(TabbedContent).active = tab_id
        except Exception:  # noqa: BLE001 - unknown/absent tab id is just ignored
            pass

    def action_jobs_scope(self) -> None:
        """Toggle the Jobs tab between this-operation history and every operation's
        history, then jump to the tab so the change is visible. Lets you see jobs from
        a prior engagement without ending or switching the current op."""
        self._jobs_all_ops = not self._jobs_all_ops
        self.action_goto_tab("tab_jobs")
        self.refresh_data()

    def _jobs_header(self, shown: int) -> str:
        """One-line banner above the Jobs table: how many jobs, what they're scoped
        to, and the key to flip scope (so the op filter is never invisible)."""
        if self._jobs_all_ops:
            scope, flip = "all operations", "scope to the current op"
        else:
            op = self.fw.current_op()
            if op is not None:
                scope = f"operation #{op['id']} ({op['codename'] or op['name']})"
            else:
                scope = "no operation open (untagged jobs)"
            flip = "show every operation's jobs"
        return f"[b]{shown}[/] job(s) · scope: [b]{scope}[/]   ·   press [b]a[/] to {flip}"

    # -- settings: theme (live) + layout (persisted, next launch) -----------
    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "set_theme":
            name = str(event.value)
            self.theme = name
            self._theme_name = name
            self._persist()
        elif event.select.id == "set_layout":
            self._layout = str(event.value)
            self._persist()
            self.query_one("#set_status", Static).update(
                f"[green]layout set to '{self._layout}'[/] — relaunch the TUI to apply it")
        elif event.select.id == "comp_provider":
            self._provider = str(event.value)
            self._persist()
            self.query_one("#comp_hint", Static).update(self._companion_hint())

    def _persist(self) -> None:
        _save_cfg({"theme": self._theme_name, "layout": self._layout,
                   "companion_provider": self._provider,
                   "companion_cmd": self._companion_cmd,
                   "companion_teach": self._teach})

    # -- embedded console (drives the SAME framework; tabs update live) ------
    def _get_console(self) -> Any:
        """One EreConsole bound to this app's framework, so `use`/`set`/`run` state
        persists across commands and everything mutates the shared datastore."""
        if self._console is None:
            from erebus.console import EreConsole
            self._console = EreConsole(framework=self.fw, banner=False)
        return self._console

    def _clog_write(self, line: str, style: str | None = None) -> None:
        """Write one colour-coded line to the console pane. Lines are written as Rich
        Text (never markup), so a raw ``[+]`` / ``[*]`` in module output can't be
        mis-parsed as a tag; the colour comes from the line's CLI prefix."""
        s = tui.console_style(line) if style is None else style
        self.query_one("#console_log", RichLog).write(Text(line, style=s) if s else Text(line))
        self._clog_lines.append(line)
        if len(self._clog_lines) > 8000:        # keep the copy buffer bounded on long sessions
            del self._clog_lines[:1000]

    def _run_console(self, line: str) -> None:
        """Enter-submit: clear the box and enqueue one command."""
        self.query_one("#console_cmd", Input).value = ""
        self._enqueue_console(line)

    def _enqueue_console(self, line: str) -> None:
        """Queue a command and make sure the single drain-worker is running."""
        line = (line or "").strip()
        if not line:
            return
        self._cmd_history.add(line)     # record for Up/Down recall
        with self._cmd_lock:
            self._cmd_queue.append(line)
            if self._draining:
                return
            self._draining = True
        self._drain_console()

    @work(thread=True, group="console")
    def _drain_console(self) -> None:
        """Run queued commands one at a time (so a pasted block can't race or cancel
        itself). Echoes each command, then executes it against the shared framework."""
        while True:
            with self._cmd_lock:
                if not self._cmd_queue:
                    self._draining = False
                    return
                line = self._cmd_queue.pop(0)
            if line in ("exit", "quit", "q"):
                self.call_from_thread(
                    self._clog_write,
                    "(use 'q' to quit the whole TUI; the console stays open)", "dim")
                continue
            self.call_from_thread(self._clog_write, f"erebus > {line}")
            self._exec_one(line)

    def _exec_one(self, line: str) -> None:
        """Execute one console command (called on the drain-worker thread)."""
        import contextlib
        import io
        import re
        self._last_cmd = line         # the teacher's subject for the next suggestion
        console = self._get_console()
        buf = io.StringIO()
        ok = True
        try:
            with contextlib.redirect_stdout(buf):
                console.onecmd(line)          # runs the command against the shared framework
        except Exception as exc:  # noqa: BLE001 - never let a command crash the TUI
            ok = False
            buf.write(f"\n[command error] {exc}")
        text = re.sub(r"\x1b\[[0-9;]*m", "", buf.getvalue())   # strip ANSI colour codes
        # Log everything (full output) and take a concise report-ready note. The console's
        # own `note <text>` already files its own richer note, so don't double-journal it.
        self._get_transcript().record("cmd", line=line, ok=ok, output=text)
        if not line.split() or line.split()[0] != "note":
            from erebus.lib.engagement import append_note
            n = len([ln for ln in text.splitlines() if ln.strip()])
            mark = "ok" if ok else "error"
            append_note(f"`{line}` → {mark}" + (f" ({n} line{'s' if n != 1 else ''})"
                                                if n else ""))
        for ln in text.splitlines() or [""]:
            self.call_from_thread(self._clog_write, ln)
        self.call_from_thread(self.refresh_data)   # reflect any new hosts/findings at once
        self.call_from_thread(self._maybe_suggest)  # refresh companion suggestions (if on)

    def _get_transcript(self) -> Any:
        """The per-session activity transcript (lazy; best-effort, never raises)."""
        if self._transcript is None:
            from erebus.reporting.transcript import Transcript
            self._transcript = Transcript(kind="tui")
        return self._transcript

    def handle_console_paste(self, existing: str, text: str) -> None:
        """Run a multi-line paste as a block of commands (scheduled by ``ConsoleInput``).

        ``existing`` is the box content from *before* the paste; we split it together with
        the pasted text, enqueue every complete line, and overwrite the box with just the
        trailing partial line — exactly like pasting into a shell. Overwriting also undoes
        the base Input's first-line insert that ran before this callback.
        """
        complete, remainder = tui.split_paste(existing, text)
        for ln in complete:
            self._enqueue_console(ln)
        inp = self.query_one("#console_cmd", Input)
        inp.value = remainder
        inp.cursor_position = len(remainder)

    def _copy_to_clipboard(self, text: str) -> None:
        """Put ``text`` on the user's clipboard via OSC 52 (works over SSH/Termius,
        where you can't select text out of the app's alternate screen). Uses Textual's
        helper when present, falling back to writing the escape ourselves on older
        Textual (the [tui] extra pins only ``>=0.60``)."""
        helper = getattr(super(), "copy_to_clipboard", None)
        if callable(helper):
            helper(text)
            return
        import base64
        b64 = base64.b64encode(text.encode("utf-8", "replace")).decode("ascii")
        driver = getattr(self, "_driver", None)
        if driver is not None:
            try:
                driver.write(f"\x1b]52;c;{b64}\a")
            except Exception:  # noqa: BLE001 - copying must never crash the cockpit
                pass

    def action_copy_console(self, scope: str = "last") -> None:
        """Copy the console pane to the clipboard: the last command's output
        (``ctrl+y``) or the whole session (``ctrl+shift+y``)."""
        text = tui.console_copy_text(self._clog_lines, scope)
        if not text.strip():
            self.notify("Console is empty — nothing to copy yet.",
                        severity="warning", timeout=3)
            return
        self._copy_to_clipboard(text)
        n = len(text.splitlines())
        what = "whole console" if scope == "all" else "last output"
        self.notify(f"Copied {what} ({n} line{'s' if n != 1 else ''}) to clipboard.",
                    timeout=3)

    def _console_key(self, key: str) -> None:
        """Console-box key actions, invoked by ``ConsoleInput.on_key`` when the box is
        focused: Tab completes a command/module/option (instead of Textual's default focus
        move, which felt like it 'changed tabs'); Up/Down recall previous commands, like a
        shell prompt. The box stops the key itself; this just does the work, with a typed
        ``Input`` so assigning ``value`` can't confuse the reactive's type."""
        inp = self.query_one("#console_cmd", Input)
        if key == "tab":
            from erebus.ui.complete import complete_console
            new_text, options = complete_console(self._get_console(), inp.value)
            if new_text != inp.value:
                inp.value = new_text
                inp.cursor_position = len(new_text)
            elif options:
                self._clog_write("  ".join(options[:60]), style="dim")
        else:  # up / down — shell-style history recall
            recalled = (self._cmd_history.up(inp.value) if key == "up"
                        else self._cmd_history.down(inp.value))
            if recalled is not None:
                inp.value = recalled
                inp.cursor_position = len(recalled)

    # -- companion (advisory AI copilot, off by default, read-only) ---------
    def _companion_hint(self) -> str:
        if self._companion_on:
            teach = ("[green]Teach ON[/] — after each command it explains what just happened "
                     "and why (first principles), not just the next step; press [b]Explain "
                     "last[/] for the full lesson."
                     if self._teach else
                     "[dim]Teach is off — flip it on to learn the 'why' behind each step, "
                     "not just the next move.[/]")
            return (f"[green]Companion ON[/] ([b]{self._provider}[/]) — advisory only; it reads "
                    "the engagement and suggests, it never runs anything. It refreshes "
                    "suggestions under the note box after each command. Ask below, or "
                    f"'Suggest next steps'.\n{teach}")
        return ("[dim]Companion is OFF.[/] Toggle it on for an advisory copilot that, after "
                "each command, suggests next steps under the note box. Default backend "
                "[b]command[/] pipes the engagement snapshot to a local command (e.g. "
                "'claude -p') — nothing leaves the box unless that command sends it; or pick "
                "ollama/anthropic/openai. It only reads and suggests — never acts.")

    def _suggestions_idle_hint(self) -> str:
        return ("[dim]companion off — turn it on (Companion tab, or press 8) for live "
                "next-step suggestions here, and ✎ draft to draft a note[/]")

    def _companion_connector(self, provider: str) -> Any:
        """Build the copilot connector for a provider. 'command' pipes to a local command;
        the others go through the LLM connector (key from the vault)."""
        if provider == "command":
            from erebus.connectors.command import CommandConnector
            cmd = (self.query_one("#comp_cmd", Input).value or self._companion_cmd).strip()
            return CommandConnector(cmd, timeout=120.0)
        from erebus.connectors.llm import LLMConnector
        conf = getattr(self.fw, "config", {})
        return LLMConnector(self.fw.vault, provider=provider, timeout=120.0,
                            offline=bool(conf.get("offline")), tor=bool(conf.get("tor")))

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "comp_switch":
            self._companion_on = event.value
            self.query_one("#comp_input", Input).disabled = not event.value
            self.query_one("#comp_hint", Static).update(self._companion_hint())
            if event.value:
                self._maybe_suggest()                     # first suggestion right away
            else:
                self.query_one("#comp_suggestions", Static).update(
                    self._suggestions_idle_hint())
        elif event.switch.id == "comp_teach":
            self._teach = event.value
            self._persist()
            self.query_one("#comp_hint", Static).update(self._companion_hint())
            # refresh the panel so the mode change is visible right away (if companion on)
            self._maybe_suggest()

    def _ask_companion(self, question: str) -> None:
        if not self._companion_on:
            self.query_one("#comp_log", Log).write_line("companion is off — toggle it on first")
            return
        q = (question or "").strip() or (
            "Given the engagement state, what should I do next? Suggest concrete next steps "
            "and which Erebus modules to run, by exact key. Be brief.")
        self.query_one("#comp_input", Input).value = ""
        log = self.query_one("#comp_log", Log)
        log.write_line(f"you> {q}")
        log.write_line("…thinking")
        self._run_companion(q, self._provider)

    @work(thread=True, exclusive=True, group="companion_ask")
    def _run_companion(self, question: str, provider: str) -> None:
        log = self.query_one("#comp_log", Log)
        try:
            from erebus.copilot import Copilot
            answer = Copilot(self.fw, self._companion_connector(provider)).ask(question)
        except Exception as exc:  # noqa: BLE001 - surface any backend error in the pane
            self.call_from_thread(log.write_line, f"companion error: {exc}")
            return
        self.call_from_thread(log.write_line, f"erebus> {answer}")

    def _explain_companion(self) -> None:
        """Teach, on demand: a full first-principles explanation of the latest activity
        (the last command + current findings) in the log, so you learn the 'why', not
        just the next click. Works whether or not the Teach toggle is on."""
        if not self._companion_on:
            self.query_one("#comp_log", Log).write_line(
                "companion is off — toggle it on first")
            return
        last = self._last_cmd or "the current engagement state"
        subject = (f"the latest activity (`{last}`) and the top findings so far: what just "
                   "happened, the underlying concept and protocol from first principles, and "
                   "why it matters for this engagement")
        log = self.query_one("#comp_log", Log)
        log.write_line(f"teach> explain: {last}")
        log.write_line("…thinking")
        self._run_explain(subject, self._provider)

    @work(thread=True, exclusive=True, group="companion_explain")
    def _run_explain(self, subject: str, provider: str) -> None:
        log = self.query_one("#comp_log", Log)
        try:
            from erebus.copilot import Copilot
            lesson = Copilot(self.fw, self._companion_connector(provider)).explain(
                subject, max_tokens=900)
        except Exception as exc:  # noqa: BLE001 - surface any backend error in the pane
            self.call_from_thread(log.write_line, f"companion error: {exc}")
            return
        self.call_from_thread(log.write_line, f"erebus> {lesson}")

    # -- live suggestions under the note box (when the companion is on) ------
    def _maybe_suggest(self) -> None:
        """Kick a fresh suggestion unless the companion is off or one is already running."""
        if not self._companion_on or self._suggesting:
            return
        self._suggesting = True
        self.query_one("#comp_suggestions", Static).update("[dim]companion — thinking…[/]")
        self._run_suggestion(self._provider)

    @work(thread=True, group="companion_suggest")
    def _run_suggestion(self, provider: str) -> None:
        from rich.markup import escape
        teach = self._teach
        try:
            from erebus.copilot import Copilot
            copilot = Copilot(self.fw, self._companion_connector(provider))
            if teach:
                # Same one-per-command call, but it teaches: what the last step did and why
                # (first principles, briefly — the panel is small), then one next step. The
                # Explain button gives the full depth in the log.
                last = self._last_cmd or "the current engagement state"
                out = copilot.explain(
                    f"what the operator just did (`{last}`) and what the latest findings mean "
                    "— concisely, the panel is small (press Explain for the full lesson). End "
                    "with the single most useful next step and its exact Erebus module key.",
                    max_tokens=500)
                tag = f"[b]companion[/] [dim]({provider} · teach)[/]"
            else:
                out = copilot.ask(
                    "In 2-4 short bullet points, what should I do next in this engagement, and "
                    "which exact Erebus module keys to run? Be brief and concrete.",
                    max_tokens=400)
                tag = f"[b]companion[/] [dim]({provider})[/]"
            body = f"{tag}\n" + escape(out.strip())
        except Exception as exc:  # noqa: BLE001 - idle, not fatal; show why
            body = f"[dim]companion idle — {escape(str(exc))}[/]"

        def show() -> None:
            self._suggesting = False
            self.query_one("#comp_suggestions", Static).update(body)
        self.call_from_thread(show)

    # -- notes (file a note; draft one with the companion) -------------------
    def _file_note(self, text: str) -> None:
        """File a note to notes.md (via the console `note` command, so it's journalled)."""
        text = (text or "").strip()
        if not text:
            return
        self.query_one("#note_input", Input).value = ""
        self._enqueue_console(f"note {text}")

    def _draft_note(self) -> None:
        """Ask the companion to draft a note into the box for review (not auto-filed)."""
        if not self._companion_on:
            self.query_one("#comp_suggestions", Static).update(
                "[yellow]turn the companion on first[/] to draft a note")
            return
        self.query_one("#comp_suggestions", Static).update("[dim]drafting a note…[/]")
        self._run_draft_note(self._provider)

    @work(thread=True, exclusive=True, group="companion_ask")
    def _run_draft_note(self, provider: str) -> None:
        from rich.markup import escape
        try:
            from erebus.copilot import Copilot
            draft = Copilot(self.fw, self._companion_connector(provider)).ask(
                "Draft ONE concise engagement note (one line) capturing the single most "
                "important current finding or next step, to paste into notes.md. Output only "
                "the note text — no preamble, no bullet, no quotes.", max_tokens=200)
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(
                self.query_one("#comp_suggestions", Static).update,
                f"[red]draft failed:[/] {escape(str(exc))}")
            return
        one = next((ln.strip() for ln in draft.splitlines() if ln.strip()), "")[:400]

        def apply() -> None:
            box = self.query_one("#note_input", Input)
            box.value = one
            box.cursor_position = len(one)
            box.focus()
            self.query_one("#comp_suggestions", Static).update(
                "[dim]drafted a note below — edit and press Enter to file it[/]")
        self.call_from_thread(apply)

    def action_submission(self) -> None:
        if self.query_one(TabbedContent).active != "tab_findings":
            return
        tbl = self.query_one("#find_tbl", DataTable)
        if tbl.cursor_row is None or tbl.cursor_row >= len(self._finding_ids):
            return
        from erebus.lib import h1report
        finding = self._finding_ids[tbl.cursor_row]
        op = self.fw.store.current_operation()
        program = str(op["name"]) if op is not None else ""
        asset = self._scope_asset(str(finding.get("host") or ""))
        sub = h1report.render_submission(finding, program=program, asset=asset)
        out = _submissions_dir() / f"{(finding.get('host') or 'finding')}-{tbl.cursor_row + 1}.md"
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(sub.markdown, encoding="utf-8")
            out.chmod(0o600)
        except OSError as exc:
            self.query_one("#find_status", Static).update(f"[red]write failed: {exc}[/]")
            return
        self.query_one("#find_status", Static).update(
            f"[green]H1 draft → {out}[/]  ({sub.severity} · {sub.weakness_id})")
        self.notify(f"submission draft written to {out}")

    def action_import_scope(self) -> None:
        if self.query_one(TabbedContent).active != "tab_scopes":
            return
        tbl = self.query_one("#scope_tbl", DataTable)
        if tbl.cursor_row is None or tbl.cursor_row >= len(self._scope_names):
            return
        path = scopelib.resolve(self._scope_names[tbl.cursor_row])
        if path is not None:
            self._apply_scope(path)

    def _load_scope_path(self, raw: str) -> None:
        """Load a scope the user typed/pasted as a path: copy it into the drop-folder
        (so it's saved and listed), then import it into the gate."""
        import shutil
        raw = (raw or "").strip().strip('"')
        if not raw:
            return
        src = scopelib.resolve(raw)
        if src is None:
            self.query_one("#scope_status", Static).update(
                f"[red]no file at '{raw}'[/] — check the path")
            return
        dest = src
        folder = scopelib.scopes_dir()
        if src.parent.resolve() != folder.resolve():       # copy external files in to persist
            try:
                scopelib.ensure_dir()
                dest = folder / src.name
                shutil.copyfile(src, dest)
            except OSError as exc:
                self.query_one("#scope_status", Static).update(f"[red]copy failed: {exc}[/]")
                return
        self.query_one("#scope_path", Input).value = ""
        self._apply_scope(dest)

    def _apply_scope(self, path: Any) -> None:
        from erebus.lib import h1scope
        try:
            parsed = h1scope.parse(path.read_text())
        except OSError as exc:
            self.query_one("#scope_status", Static).update(f"[red]cannot read {path}: {exc}[/]")
            return
        if not parsed.rules:
            self.query_one("#scope_status", Static).update(
                f"[yellow]{path.name}: no in-scope targets parsed[/] — is it a scope export?")
            return
        # Reconcile the gate to the program's current scope rather than only adding, so
        # a re-import of an updated scope drops hosts the program took out of scope.
        diff = self.fw.scope.sync(parsed.rules, parsed.deny)
        sync = getattr(self.fw, "sync_op_scope", None)
        if callable(sync):
            sync()
        dropped = ""
        if diff.allow_removed or diff.deny_removed:
            gone = diff.allow_removed + ["!" + r for r in diff.deny_removed]
            shown = ", ".join(gone[:4]) + (" …" if len(gone) > 4 else "")
            dropped = (f"\n[yellow]dropped {len(gone)} no longer in scope:[/] {shown} "
                       "— these can no longer be targeted")
        added = len(diff.allow_added) + len(diff.deny_added)
        self.query_one("#scope_status", Static).update(
            f"[green]synced {path.name}: {len(parsed.rules)} in-scope, "
            f"{len(parsed.deny)} excluded[/] "
            f"([b]+{added}[/] added, [b]-{len(diff.allow_removed) + len(diff.deny_removed)}[/] "
            f"dropped) — gate ON · review on the Overview tab" + dropped)
        self.notify(f"scope synced: {len(parsed.rules)} in-scope, "
                    f"{len(diff.allow_removed) + len(diff.deny_removed)} dropped")
        self.refresh_data()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "scope_path":
            self._load_scope_path(event.value)
        elif event.input.id == "comp_input":
            self._ask_companion(event.value)
        elif event.input.id == "console_cmd":
            self._run_console(event.value)
        elif event.input.id == "note_input":
            self._file_note(event.value)
        elif event.input.id == "comp_cmd":
            self._companion_cmd = (event.value or "").strip() or _DEFAULT_COMPANION_CMD
            self._persist()
            self.query_one("#comp_hint", Static).update(self._companion_hint())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "comp_suggest":
            self._ask_companion("")
        elif event.button.id == "comp_explain":
            self._explain_companion()
        elif event.button.id == "note_suggest":
            self._draft_note()
        elif event.button.id == "console_copy":
            self.action_copy_console("last")
        elif event.button.id == "scope_load":
            self._load_scope_path(self.query_one("#scope_path", Input).value)
        elif event.button.id == "upd_check":
            self._check_update()
        elif event.button.id == "upd_apply":
            self.query_one("#upd_log", Log).write_line("applying update…")
            self._apply_update()

    # -- update workers (git/pip block, so run off the app thread) ----------
    # @work(thread=True) guarantees a real worker thread, so the call_from_thread
    # UI updates inside are valid; never invoke these via call_from_thread (that
    # would run them ON the app thread and the call_from_thread calls would fail).
    @work(thread=True, exclusive=True)
    def _check_update(self) -> None:
        st = updater.check()
        if not st.get("is_git"):
            # e.g. the Docker image (no .git) — in-place update can't work here, so
            # say how to update (rebuild on the host) and disable the dead buttons
            # instead of letting the button fail with a bare error.
            self.call_from_thread(self._set_update_unavailable)
            return
        text = f"[b]{updater.summary_line(st)}[/]  (on {st.get('current') or '?'})"
        if st.get("commits"):
            text += "\n\npending:\n" + "\n".join(
                f"  {c['sha']}  {c['subject']}" for c in st["commits"])
        self.call_from_thread(self.query_one("#upd_status", Static).update, text)

    def _set_update_unavailable(self) -> None:
        """Render the rebuild-on-the-host guidance and grey out the update buttons
        (runs on the app thread, via call_from_thread)."""
        self.query_one("#upd_status", Static).update(
            "[b]in-place update unavailable[/]\n\n" + updater.NOT_GIT_HINT)
        for bid in ("upd_apply", "upd_check"):
            try:
                self.query_one(f"#{bid}", Button).disabled = True
            except Exception:  # noqa: BLE001 - button absent in some layout is fine
                pass

    @work(thread=True, exclusive=True)
    def _apply_update(self) -> None:
        log = self.query_one("#upd_log", Log)

        def to_log(msg: str) -> None:
            self.call_from_thread(log.write_line, msg)

        res = updater.run_update(on_log=to_log)
        if not res["ok"]:
            self.call_from_thread(log.write_line, f"FAILED: {res['error']}")
            if updater.repo_root() is None:
                for line in updater.NOT_GIT_HINT.splitlines():
                    self.call_from_thread(log.write_line, line)
                self.call_from_thread(self._set_update_unavailable)
        else:
            self._check_update()   # schedules a fresh worker; not call_from_thread

    # -- helpers ------------------------------------------------------------
    def _scope_asset(self, host: str) -> str:
        host = (host or "").lower()
        best = ""
        for rule in self.fw.scope.show():
            if rule.startswith("!"):
                continue
            apex = rule[2:] if rule.startswith("*.") else rule
            if host == apex or host.endswith("." + apex.lower()):
                if len(rule) > len(best):
                    best = rule
        return best or host


def _submissions_dir() -> Path:
    import os
    home = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    return home / "submissions"


def run(framework: Any) -> None:  # pragma: no cover - needs a real terminal
    ErebusApp(framework).run()
