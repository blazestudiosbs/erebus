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
from typing import Any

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
    Select,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from erebus.lib import scopes as scopelib
from erebus.lib import updater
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
    ]

    def __init__(self, framework: Any) -> None:
        super().__init__()
        self.fw = framework
        self._finding_ids: list[dict[str, Any]] = []
        self._scope_names: list[str] = []
        self._companion_on = False
        self._console: Any = None
        self._transcript: Any = None
        cfg = _load_cfg()
        self._theme_name: str = str(cfg.get("theme")) if cfg.get("theme") in _THEMES \
            else _DEFAULT_THEME
        self._layout: str = str(cfg.get("layout")) if cfg.get("layout") in _LAYOUTS else "right"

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
            yield Log(id="console_log", highlight=False)
            yield Input(placeholder="erebus console — scope show · recon <domain> probe · "
                        "use/set/run · note <text> · Tab completes …", id="console_cmd")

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
                    yield Log(id="console_log", highlight=False)
                    yield Input(placeholder="erebus console — run a command, Enter to run; "
                                "Tab completes; note <text> to annotate", id="console_cmd")
            with TabPane("Recon", id="tab_recon"):
                yield DataTable(id="recon_tbl")
            with TabPane("Findings", id="tab_findings"):
                yield DataTable(id="find_tbl")
                yield Static(id="find_status")
            with TabPane("Monitor", id="tab_monitor"):
                yield Static(id="mon_delta", classes="panel")
            with TabPane("Jobs", id="tab_jobs"):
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
                    yield Select([("ollama", "ollama"), ("anthropic", "anthropic"),
                                  ("openai", "openai")], value="ollama", allow_blank=False,
                                 id="comp_provider")
                    yield Button("Suggest next steps", id="comp_suggest", classes="act")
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
                          ("#jobs_tbl", ("job", "status", "module", "target", "started", "dur")),
                          ("#scope_tbl", ("name", "type", "size"))):
            tbl = self.query_one(tid, DataTable)
            if not tbl.columns:
                tbl.add_columns(*cols)
        self.query_one("#comp_hint", Static).update(self._companion_hint())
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
        self.query_one("#statusbar", Static).update(
            f"EREBUS · {opname} · {gate} · {ov['rules']} rules · "
            f"{ov['hosts']} hosts · {ov['findings']} findings")
        labels = {"hosts": ov["hosts"], "services": ov["services"],
                  "critical": ov["severity"]["critical"], "high": ov["severity"]["high"],
                  "findings": ov["findings"]}
        for k, v in labels.items():
            self.query_one(f"#tile_{k}", Static).update(f"[b]{v}[/]\n{k}")
        self.query_one("#ov_detail", Static).update(
            f"sessions {ov['sessions']} · running jobs {ov['jobs']}\n"
            f"severity: " + "  ".join(f"{s} {ov['severity'][s]}" for s in _SEV))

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
        for j in tui.job_rows(self.fw):
            status = str(j["status"])
            colour = _JOB_STATUS_COLOUR.get(status, "white")
            # status first (always visible); truncate the target so a long multi-host
            # RHOSTS list can't push status/started/dur off the right edge.
            tgt = str(j["target"])
            if len(tgt) > 40:
                tgt = tgt[:39] + "…"
            jt.add_row(str(j["id"]), f"[{colour}]{status}[/]", j["module"],
                       tgt, j["started"], j["dur"])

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

    def _persist(self) -> None:
        _save_cfg({"theme": self._theme_name, "layout": self._layout})

    # -- embedded console (drives the SAME framework; tabs update live) ------
    def _get_console(self) -> Any:
        """One EreConsole bound to this app's framework, so `use`/`set`/`run` state
        persists across commands and everything mutates the shared datastore."""
        if self._console is None:
            from erebus.console import EreConsole
            self._console = EreConsole(framework=self.fw, banner=False)
        return self._console

    def _run_console(self, line: str) -> None:
        line = (line or "").strip()
        log = self.query_one("#console_log", Log)
        if not line:
            return
        self.query_one("#console_cmd", Input).value = ""
        if line in ("exit", "quit", "q"):
            log.write_line("(use 'q' to quit the whole TUI; the console stays open)")
            return
        log.write_line(f"erebus > {line}")
        self._console_exec(line)

    def _get_transcript(self) -> Any:
        """The per-session activity transcript (lazy; best-effort, never raises)."""
        if self._transcript is None:
            from erebus.reporting.transcript import Transcript
            self._transcript = Transcript(kind="tui")
        return self._transcript

    @work(thread=True, exclusive=True, group="console")
    def _console_exec(self, line: str) -> None:
        import contextlib
        import io
        import re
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
        log = self.query_one("#console_log", Log)
        for ln in text.splitlines() or [""]:
            self.call_from_thread(log.write_line, ln)
        self.call_from_thread(self.refresh_data)   # reflect any new hosts/findings at once

    def on_key(self, event: events.Key) -> None:
        """Tab in the console input completes a command/module/option instead of moving
        focus (Textual's default, which felt like it 'changed tabs')."""
        if event.key != "tab":
            return
        focused = self.focused
        if focused is None or getattr(focused, "id", None) != "console_cmd":
            return
        event.prevent_default()
        event.stop()
        inp = self.query_one("#console_cmd", Input)
        from erebus.ui.complete import complete_console
        new_text, options = complete_console(self._get_console(), inp.value)
        if new_text != inp.value:
            inp.value = new_text
            inp.cursor_position = len(new_text)
        elif options:
            self.query_one("#console_log", Log).write_line("  ".join(options[:60]))

    # -- companion (advisory AI copilot, off by default, read-only) ---------
    def _companion_hint(self) -> str:
        if self._companion_on:
            return ("[green]Companion ON[/] — advisory only; it reads the engagement and "
                    "suggests, it never runs anything. Ask below, or 'Suggest next steps'.")
        return ("[dim]Companion is OFF.[/] Toggle it on to enable the advisory copilot "
                "(needs an LLM: ollama by default, or anthropic/openai with a key in the "
                "vault). It only reads engagement state and suggests — never acts.")

    def on_switch_changed(self, event: Switch.Changed) -> None:
        if event.switch.id == "comp_switch":
            self._companion_on = event.value
            self.query_one("#comp_input", Input).disabled = not event.value
            self.query_one("#comp_hint", Static).update(self._companion_hint())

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
        provider = str(self.query_one("#comp_provider", Select).value or "ollama")
        self._run_companion(q, provider)

    @work(thread=True, exclusive=True)
    def _run_companion(self, question: str, provider: str) -> None:
        log = self.query_one("#comp_log", Log)
        try:
            from erebus.connectors.llm import LLMConnector
            from erebus.copilot import Copilot
            conf = getattr(self.fw, "config", {})
            conn = LLMConnector(self.fw.vault, provider=provider, timeout=120.0,
                                offline=bool(conf.get("offline")), tor=bool(conf.get("tor")))
            answer = Copilot(self.fw, conn).ask(question)
        except Exception as exc:  # noqa: BLE001 - surface any backend error in the pane
            self.call_from_thread(log.write_line, f"[red]companion error:[/] {exc}")
            return
        self.call_from_thread(log.write_line, f"erebus> {answer}")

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
        for rule in parsed.rules:
            self.fw.scope.allow(rule)
        for rule in parsed.deny:
            self.fw.scope.deny(rule)
        sync = getattr(self.fw, "sync_op_scope", None)
        if callable(sync):
            sync()
        self.query_one("#scope_status", Static).update(
            f"[green]imported {path.name}: {len(parsed.rules)} in-scope, "
            f"{len(parsed.deny)} excluded[/] — gate ON · review on the Overview tab")
        self.notify(f"scope loaded: {len(parsed.rules)} in-scope rule(s)")
        self.refresh_data()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "scope_path":
            self._load_scope_path(event.value)
        elif event.input.id == "comp_input":
            self._ask_companion(event.value)
        elif event.input.id == "console_cmd":
            self._run_console(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "comp_suggest":
            self._ask_companion("")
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
        text = f"[b]{updater.summary_line(st)}[/]  (on {st.get('current') or '?'})"
        if st.get("commits"):
            text += "\n\npending:\n" + "\n".join(
                f"  {c['sha']}  {c['subject']}" for c in st["commits"])
        self.call_from_thread(self.query_one("#upd_status", Static).update, text)

    @work(thread=True, exclusive=True)
    def _apply_update(self) -> None:
        log = self.query_one("#upd_log", Log)

        def to_log(msg: str) -> None:
            self.call_from_thread(log.write_line, msg)

        res = updater.run_update(on_log=to_log)
        if not res["ok"]:
            self.call_from_thread(log.write_line, f"FAILED: {res['error']}")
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
