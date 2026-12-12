"""Smoke test for the Textual cockpit: it mounts, populates its tables from the live
framework, and the H1-draft action writes a file. Skipped where textual isn't installed
(it's the optional [tui] extra), so CI without it just skips."""
from __future__ import annotations

import pytest

pytest.importorskip("textual")

import asyncio  # noqa: E402

from textual.widgets import DataTable  # noqa: E402

from erebus.core.framework import Framework  # noqa: E402
from erebus.ui.app import ErebusApp  # noqa: E402


def _fw(tmp_path):
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.op_new("Example")
    fw.store.add_target("a.example.com", "up")
    fw.store.add_finding("a.example.com", "gather/secrets_scan",
                         "Possible AWS key leaked (AKIA…MPLE)", severity="critical")
    return fw


def test_app_mounts_and_findings_draft(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    app = ErebusApp(_fw(tmp_path))

    async def drive():
        async with app.run_test() as pilot:
            # findings table populated worst-first from the live store
            ft = app.query_one("#find_tbl", DataTable)
            assert ft.row_count == 1
            assert app._finding_ids[0]["severity"] == "critical"
            # switch to Findings, select the row, fire the H1-draft action
            from textual.widgets import TabbedContent
            app.query_one(TabbedContent).active = "tab_findings"
            await pilot.pause()
            ft.move_cursor(row=0)
            app.action_submission()
            await pilot.pause()

    asyncio.run(drive())
    drafts = list((tmp_path / "submissions").glob("*.md"))
    assert drafts, "H1 submission draft was written"
    text = drafts[0].read_text()
    assert "HackerOne submission" in text and "AKIAIOSFODNN7EXAMPLE" not in text


def test_statusbar_shows_hackerone_handle(tmp_path, monkeypatch):
    # when an engagement header is set, the status bar surfaces the H1 handle as a
    # standing compliance reminder (the attribution header rides every request).
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Static

    fw = Framework()
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            app.refresh_data()
            await pilot.pause()
            return str(app.query_one("#statusbar", Static).render())

    bar = asyncio.run(drive())
    assert "H1:darkl33f1" in bar
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_scope_load_by_path(tmp_path, monkeypatch):
    # the user pastes a path to a CSV sitting outside the drop-folder; the TUI copies it
    # into the folder and imports it into the gate.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path / "scopes"))
    csv = tmp_path / "Downloads" / "newprog.csv"
    csv.parent.mkdir(parents=True)
    csv.write_text("identifier,asset_type,eligible_for_submission\n"
                   "*.newprog.com,WILDCARD,true\nads.newprog.com,URL,false\n")

    from erebus.core.framework import Framework
    fw = Framework()
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test():
            app._load_scope_path(str(csv))

    asyncio.run(drive())
    assert "*.newprog.com" in fw.scope.show()                       # imported into the gate
    assert (tmp_path / "scopes" / "newprog.csv").is_file()          # copied into the drop-folder


def test_scope_reimport_follows_program_update(tmp_path, monkeypatch):
    # the program updated its scope: an old host is gone, a new one is in. Re-importing
    # must reconcile the gate (drop the old host) and SHOW the drop in the status pane.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path / "scopes"))
    from textual.widgets import Static

    fw = Framework()
    fw.scope.allow("old.prog.com")
    fw.scope.allow("keep.prog.com")
    app = ErebusApp(fw)

    updated = tmp_path / "scopes" / "prog.txt"
    updated.parent.mkdir(parents=True)
    updated.write_text("keep.prog.com\nnew.prog.com\n")

    async def drive():
        async with app.run_test() as pilot:
            app._load_scope_path(str(updated))
            await pilot.pause()
            return str(app.query_one("#scope_status", Static).render())

    status = asyncio.run(drive())
    assert fw.scope.classify("new.prog.com") == "in"    # new host usable
    assert fw.scope.classify("old.prog.com") == "out"   # dropped host no longer testable
    assert fw.scope.classify("keep.prog.com") == "in"   # untouched
    assert "dropped" in status and "old.prog.com" in status  # drop is visible to the operator


def test_update_worker_runs_off_app_thread(tmp_path, monkeypatch):
    # regression: the update check/apply must run in a worker thread so their
    # call_from_thread UI updates are valid (not "must run in a different thread").
    from erebus.lib import updater
    monkeypatch.setattr(updater, "check", lambda fetch=True: {
        "is_git": True, "current": "abc1234", "upstream": "origin/main", "behind": 0,
        "ahead": 0, "commits": [], "update_available": False, "error": ""})
    monkeypatch.setattr(updater, "run_update",
                        lambda **k: {"ok": True, "head": "abc1234", "log": ["done"], "error": ""})
    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            await pilot.pause(0.3)       # on_mount's _check_update worker
            app._check_update()
            app._apply_update()          # ends by scheduling another check
            await pilot.pause(0.5)
        return [repr(w.error) for w in app.workers if getattr(w, "error", None)]

    assert asyncio.run(drive()) == []    # no worker raised (no call_from_thread error)


def test_companion_is_off_by_default_and_toggles(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    # stub the LLM so nothing real is contacted; record what the copilot was asked
    asked: list[str] = []
    import erebus.connectors.llm as llm
    import erebus.copilot as copilot

    class _FakeConn:
        def __init__(self, *a, **k): ...
    class _FakeCopilot:
        def __init__(self, fw, conn): ...
        def ask(self, q, max_tokens=512):
            asked.append(q)
            return "run auxiliary/scanner/http_probe next"
    monkeypatch.setattr(llm, "LLMConnector", _FakeConn)
    monkeypatch.setattr(copilot, "Copilot", _FakeCopilot)

    from textual.widgets import Switch

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            # off by default: asking does not reach the copilot
            assert app._companion_on is False
            app._ask_companion("hi")
            await pilot.pause(0.2)
            off_calls = list(asked)
            # toggle on, then ask -> the read-only copilot is consulted
            app.query_one("#comp_switch", Switch).value = True
            await pilot.pause(0.3)
            app._ask_companion("what next?")
            await pilot.pause(0.3)
            return off_calls

    off_calls = asyncio.run(drive())
    assert off_calls == []                       # gated while off
    assert "what next?" in asked                 # ask consulted after toggling on
    # toggling on also kicked a live suggestion through the same read-only copilot
    assert any("what should I do next" in q for q in asked)
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def _console_text(app) -> str:
    """Plain text of the RichLog console pane (Strip.text drops styling + ANSI)."""
    from textual.widgets import RichLog
    return "\n".join(strip.text for strip in app.query_one("#console_log", RichLog).lines)


def test_embedded_console_drives_shared_framework(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))

    from erebus.core.framework import Framework
    fw = Framework()
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            app._run_console("scope allow *.example.com")   # mutates the SHARED framework
            await pilot.pause(0.3)
            app._run_console("scope allow 203.0.113.0/24")  # same console instance → state kept
            await pilot.pause(0.3)
            app._run_console("scope show")                  # output captured into the log
            await pilot.pause(0.3)
            return _console_text(app)

    log_text = asyncio.run(drive())
    rules = fw.scope.show()
    assert "*.example.com" in rules and "203.0.113.0/24" in rules   # both landed on one fw
    assert "*.example.com" in log_text                              # scope show output shown
    assert "\x1b[" not in log_text                                  # ANSI stripped
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_console_logs_and_notes_for_the_report(tmp_path, monkeypatch):
    # every console command lands in the lossless transcript AND a report-ready note;
    # a manual `note` files its own annotation (and isn't double-journalled).
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    notes = tmp_path / "notes.md"
    monkeypatch.setenv("EREBUS_NOTES", str(notes))

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app._run_console("scope allow *.example.com")
            await pilot.pause(0.3)
            app._run_console("note found a juicy endpoint")
            await pilot.pause(0.3)

    asyncio.run(drive())
    text = notes.read_text()
    assert "`scope allow *.example.com` → ok" in text        # command auto-journalled
    assert "NOTE: found a juicy endpoint" in text            # manual note filed
    assert text.count("`note found a juicy endpoint`") == 0  # the note cmd not double-logged
    # the full transcript exists under EREBUS_HOME/transcripts with the command output
    tfiles = list((tmp_path / "transcripts").glob("tui-*.jsonl"))
    assert tfiles, "a session transcript was written"
    body = tfiles[0].read_text()
    assert "scope allow *.example.com" in body
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_tab_in_console_completes_instead_of_switching_tabs(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Input, TabbedContent

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            active_before = app.query_one(TabbedContent).active
            cmd = app.query_one("#console_cmd", Input)
            cmd.focus()
            await pilot.pause()
            cmd.value = "reco"
            await pilot.press("tab")
            await pilot.pause()
            focused_after = getattr(app.focused, "id", None)
            return active_before, app.query_one(TabbedContent).active, cmd.value, focused_after

    active_before, active_after, value, focused_after = asyncio.run(drive())
    assert value == "recon "                      # Tab completed the verb
    assert active_after == active_before          # and did NOT change the open tab
    assert focused_after == "console_cmd"         # and Tab did NOT move focus off the box
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_number_key_jumps_to_tab(tmp_path, monkeypatch):
    # a number key is a shortcut to the matching tab (when not typing in an input)
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import TabbedContent

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app.set_focus(None)              # not in the console input, so digits are shortcuts
            await pilot.pause()
            await pilot.press("3")           # 3 -> Findings
            await pilot.pause()
            return app.query_one(TabbedContent).active

    assert asyncio.run(drive()) == "tab_findings"
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_multiline_paste_runs_each_command(tmp_path, monkeypatch):
    # pasting a block into the console runs each complete line; the trailing partial
    # line is left in the box (the Termius cut/paste fix)
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual import events
    from textual.widgets import Input

    from erebus.core.framework import Framework
    fw = Framework()
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            cmd = app.query_one("#console_cmd", Input)
            cmd.focus()
            await pilot.pause()
            # a paste is delivered to the focused input, like a real terminal paste
            cmd.post_message(events.Paste(
                "scope allow *.a.com\nscope allow *.b.com\nscope sh"))
            await pilot.pause(0.6)
            return cmd.value

    remainder = asyncio.run(drive())
    rules = fw.scope.show()
    assert "*.a.com" in rules and "*.b.com" in rules   # both complete lines ran
    assert remainder == "scope sh"                     # trailing partial kept for review
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_singleline_paste_inserts_once(tmp_path, monkeypatch):
    # a paste with no newline is left to the base Input — inserted exactly once
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual import events
    from textual.widgets import Input

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            cmd = app.query_one("#console_cmd", Input)
            cmd.focus()
            await pilot.pause()
            cmd.post_message(events.Paste("use auxiliary/scanner/http_get"))
            await pilot.pause(0.3)
            return cmd.value

    assert asyncio.run(drive()) == "use auxiliary/scanner/http_get"   # once, not doubled


def test_ctrl_y_copies_last_console_output_to_clipboard(tmp_path, monkeypatch):
    # the counterpart to pasting a block in: copy the last command's output OUT to the
    # clipboard (OSC 52), for terminals where you can't select text off the alt-screen.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app._run_console("scope allow *.a.example.com")
            await pilot.pause(0.3)
            app._run_console("scope show")                 # most recent block
            await pilot.pause(0.3)
            app.action_copy_console("last")
            last = app.clipboard
            app.action_copy_console("all")
            allc = app.clipboard
            return last, allc

    last, allc = asyncio.run(drive())
    # last block = the `scope show` command and its output, not the earlier `allow`
    assert "erebus > scope show" in last
    assert "*.a.example.com" in last                       # scope show listed the rule
    assert "erebus > scope allow *.a.example.com" not in last
    # copy-all includes both command echoes
    assert "erebus > scope allow *.a.example.com" in allc and "erebus > scope show" in allc
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_copy_button_copies_last_output(tmp_path, monkeypatch):
    # the console panel's 📋 copy button copies the last output (same as ctrl+y),
    # which works regardless of focus/terminal unlike a key chord
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Button

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app._run_console("scope allow *.a.example.com")
            await pilot.pause(0.3)
            app._run_console("scope show")
            await pilot.pause(0.3)
            btn = app.query_one("#console_copy", Button)
            app.on_button_pressed(Button.Pressed(btn))     # click the copy button
            return app.clipboard

    clip = asyncio.run(drive())
    assert "erebus > scope show" in clip and "*.a.example.com" in clip
    assert "erebus > scope allow *.a.example.com" not in clip   # just the last block
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_copy_console_when_empty_notifies_and_copies_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            app.action_copy_console("last")                # nothing run yet
            return app.clipboard

    assert asyncio.run(drive()) == ""                      # clipboard untouched


def test_settings_theme_live_and_layout_persisted(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Select

    from erebus.core.framework import Framework
    from erebus.ui import app as appmod
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            assert app.theme == "erebus"                 # house scheme applied on mount
            app.query_one("#set_theme", Select).value = "nord"      # change scheme
            await pilot.pause(0.1)
            theme_now = app.theme
            app.query_one("#set_layout", Select).value = "bottom"   # change layout
            await pilot.pause(0.1)
            return theme_now

    theme_now = asyncio.run(drive())
    assert theme_now == "nord"                          # theme switched live
    cfg = appmod._load_cfg()
    assert cfg["theme"] == "nord" and cfg["layout"] == "bottom"   # both persisted


def test_jobs_tab_shows_persisted_history(tmp_path, monkeypatch):
    # the Jobs tab reads the store, so a finished job from a prior run is visible
    # (not just whatever thread happens to be running now).
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    fw = Framework()
    fw.op_new("hist")
    jid = fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                           target="a.example.com")
    fw.store.set_job_status(jid, "done")
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            from textual.widgets import DataTable, TabbedContent
            app.query_one(TabbedContent).active = "tab_jobs"
            await pilot.pause()
            jt = app.query_one("#jobs_tbl", DataTable)
            return jt.row_count, [str(c) for c in jt.get_row_at(0)]

    rows, first = asyncio.run(drive())
    assert rows == 1
    # columns: job · op · status · module · target · started · dur
    assert str(jid) in first[0] and "hist" in first[1] and "done" in first[2]
    assert "auxiliary/scanner/portscan" in first[3] and "a.example.com" in first[4]
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_jobs_tab_truncates_long_target_so_status_stays_visible(tmp_path, monkeypatch):
    # regression: a long multi-host RHOSTS target must not push status off-screen
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    fw = Framework()
    fw.op_new("hist")
    long_target = ",".join(f"host{i}.corporatetools.com" for i in range(12))
    jid = fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe",
                           target=long_target)
    fw.store.set_job_status(jid, "done")
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            from textual.widgets import DataTable, TabbedContent
            app.query_one(TabbedContent).active = "tab_jobs"
            await pilot.pause()
            jt = app.query_one("#jobs_tbl", DataTable)
            return [str(c) for c in jt.get_row_at(0)]

    first = asyncio.run(drive())
    assert "done" in first[2]                       # status column, still visible
    assert first[4].endswith("…") and len(first[4]) <= 40   # target truncated
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_jobs_tab_toggle_shows_all_operations(tmp_path, monkeypatch):
    # a job run under a prior op is hidden by the current-op scope; the 'a' toggle
    # (action_jobs_scope) widens the Jobs tab to every operation, and the header
    # always says which scope is in effect so the filter is never invisible.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    fw = Framework()
    op_old = fw.op_new("recon-old")
    old_jid = fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                               target="old.example.com")
    fw.store.set_job_status(old_jid, "done")
    fw.op_new("recon-new")        # new op becomes current; the old job is scoped out
    new_jid = fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe",
                               target="new.example.com")
    fw.store.set_job_status(new_jid, "done")
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            from textual.widgets import DataTable, Static, TabbedContent
            app.query_one(TabbedContent).active = "tab_jobs"
            await pilot.pause()
            jt = app.query_one("#jobs_tbl", DataTable)
            scoped = jt.row_count
            hdr_one = str(app.query_one("#jobs_hdr", Static).render())
            app.action_jobs_scope()            # toggle -> all operations
            await pilot.pause()
            all_n = jt.row_count
            hdr_all = str(app.query_one("#jobs_hdr", Static).render())
            targets = {str(jt.get_row_at(i)[4]) for i in range(jt.row_count)}
            return scoped, all_n, hdr_one, hdr_all, targets

    scoped, all_n, hdr_one, hdr_all, targets = asyncio.run(drive())
    assert scoped == 1 and all_n == 2                       # one op -> both ops
    assert "recon-new" in hdr_one and "all operations" in hdr_all
    assert {"old.example.com", "new.example.com"} <= targets
    assert op_old                                           # (old op id used above)
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_erebus_house_theme_matches_the_mockup(tmp_path, monkeypatch):
    # the cockpit ships the dashboard mockup's violet-on-black scheme as the default,
    # registered and live on mount.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    from erebus.ui.app import EREBUS_THEME
    assert (EREBUS_THEME.name, EREBUS_THEME.accent, EREBUS_THEME.background,
            EREBUS_THEME.foreground) == ("erebus", "#c9a3ff", "#05070d", "#e6e1ff")

    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            return app.theme, "erebus" in app.available_themes

    theme_now, registered = asyncio.run(drive())
    assert theme_now == "erebus" and registered          # default + registered on mount


def test_statusbar_shows_version_badge(tmp_path, monkeypatch):
    # the header carries the build stamp, so you can tell which build a node runs
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    monkeypatch.setenv("EREBUS_BUILD", "cafe123")
    from textual.widgets import Static

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            return str(app.query_one("#statusbar", Static).render())

    bar = asyncio.run(drive())
    assert "EREBUS" in bar and "cafe123" in bar     # version badge is in the header
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_companion_switch_has_a_visible_frame_and_takes_focus(tmp_path, monkeypatch):
    # the on/off Switch is frameless by default, so you can't see when Tab lands on
    # it; it now carries a border (which brightens to the accent on focus) and is
    # reachable by focus.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Switch

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            sw = app.query_one("#comp_switch", Switch)
            border_type = sw.styles.border_top[0]        # ("tall", <color>)
            app.set_focus(sw)
            await pilot.pause()
            return border_type, app.focused is sw

    border_type, focused = asyncio.run(drive())
    assert border_type == "tall"                         # a frame is drawn (not frameless)
    assert focused                                       # and the switch can hold focus
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_layout_config_is_read_on_construct(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.ui import app as appmod
    appmod._save_cfg({"theme": "gruvbox", "layout": "tab"})
    from erebus.core.framework import Framework
    app = ErebusApp(Framework())
    assert app._layout == "tab" and app._theme_name == "gruvbox"


def test_note_box_files_a_note_to_notes_md(tmp_path, monkeypatch):
    # typing in the note box (under the command) files a note via the console `note` cmd
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    notes = tmp_path / "notes.md"
    monkeypatch.setenv("EREBUS_NOTES", str(notes))
    from textual.widgets import Input

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            box = app.query_one("#note_input", Input)
            box.value = "id/iam are internal services behind the ALB"
            app._file_note(box.value)
            await pilot.pause(0.4)
            return box.value

    remainder = asyncio.run(drive())
    assert remainder == ""                                           # box cleared after filing
    assert "NOTE: id/iam are internal services behind the ALB" in notes.read_text()


def test_companion_command_provider_pipes_to_local_command(tmp_path, monkeypatch):
    # the 'command' backend pipes the prompt to a local command and shows its stdout.
    # `cat` echoes stdin back, so the question comes back out — a real end-to-end pipe,
    # no LLM involved.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Input, Log, Switch

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app.query_one("#comp_cmd", Input).value = "cat"    # echoes stdin -> stdout
            app._provider = "command"
            app.query_one("#comp_switch", Switch).value = True
            await pilot.pause(0.4)
            app._ask_companion("PINGMARKER-42")
            await pilot.pause(0.7)
            return "\n".join(app.query_one("#comp_log", Log).lines)

    log = asyncio.run(drive())
    assert "PINGMARKER-42" in log            # piped through `cat` and returned as the answer
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_draft_note_fills_the_note_box_for_review(tmp_path, monkeypatch):
    # ✎ draft asks the companion for a one-line note and drops it in the box (not filed)
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    import erebus.copilot as copilot

    class _FakeCopilot:
        def __init__(self, fw, conn): ...
        def ask(self, q, max_tokens=512):
            return "iam.corporatetools.com /health returns 'All gud' (benign liveness)"
    monkeypatch.setattr(copilot, "Copilot", _FakeCopilot)

    from textual.widgets import Input, Switch

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app.query_one("#comp_switch", Switch).value = True
            await pilot.pause(0.2)
            app._draft_note()
            await pilot.pause(0.3)
            return app.query_one("#note_input", Input).value

    assert asyncio.run(drive()) == \
        "iam.corporatetools.com /health returns 'All gud' (benign liveness)"


def test_companion_provider_persisted_on_change(tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from textual.widgets import Select

    from erebus.core.framework import Framework
    from erebus.ui import app as appmod
    app = ErebusApp(Framework())
    assert app._provider == "command"                   # the default backend

    async def drive():
        async with app.run_test() as pilot:
            app.query_one("#comp_provider", Select).value = "ollama"
            await pilot.pause(0.1)

    asyncio.run(drive())
    assert appmod._load_cfg()["companion_provider"] == "ollama"


def test_update_tab_hints_rebuild_when_not_git(tmp_path, monkeypatch):
    # in the Docker image there's no .git, so in-place update can't work; the Update
    # tab must explain how to update (rebuild on the host) and disable the buttons
    # instead of failing with a bare "not a git checkout" error.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.lib import updater
    monkeypatch.setattr(updater, "repo_root", lambda: None)
    from erebus.core.framework import Framework
    fw = Framework()
    app = ErebusApp(fw)

    async def drive():
        async with app.run_test() as pilot:
            from textual.widgets import Button, Static, TabbedContent
            app.query_one(TabbedContent).active = "tab_update"
            await pilot.pause()
            await pilot.pause()
            status = str(app.query_one("#upd_status", Static).render())
            return (status,
                    app.query_one("#upd_apply", Button).disabled,
                    app.query_one("#upd_check", Button).disabled)

    status, apply_disabled, check_disabled = asyncio.run(drive())
    assert "unavailable" in status and "erebus rebuild" in status
    assert apply_disabled and check_disabled
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_companion_teach_mode_and_explain_button(monkeypatch, tmp_path):
    # Teach mode routes the after-command panel through the teaching path, and the
    # Explain button asks the copilot to teach the latest activity — both read-only.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    asked: list[str] = []
    explained: list[str] = []
    import erebus.connectors.llm as llm
    import erebus.copilot as copilot

    class _FakeConn:
        def __init__(self, *a, **k): ...

    class _FakeCopilot:
        def __init__(self, fw, conn): ...
        def ask(self, q, max_tokens=512):
            asked.append(q)
            return "run auxiliary/scanner/http_probe next"
        def explain(self, subject, max_tokens=700):
            explained.append(subject)
            return "A realm is a Keycloak tenant; here's why that matters…"

    monkeypatch.setattr(llm, "LLMConnector", _FakeConn)
    monkeypatch.setattr(copilot, "Copilot", _FakeCopilot)

    from textual.widgets import Switch

    from erebus.core.framework import Framework
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            app.query_one("#comp_switch", Switch).value = True   # companion on
            await pilot.pause(0.3)
            # with teach off, the live suggestion uses the terse next-steps ask
            assert any("what should I do next" in q for q in asked)
            assert explained == []
            # record a last command, then flip Teach on -> the panel now teaches
            app._last_cmd = "run"
            app.query_one("#comp_teach", Switch).value = True
            await pilot.pause(0.3)
            assert app._teach is True
            assert explained, "teach mode routes the suggestion through explain()"
            assert any("`run`" in s for s in explained)          # subject names the last command
            # the Explain button gives an on-demand deep dive
            before = len(explained)
            app._explain_companion()
            await pilot.pause(0.3)
            return before

    before = asyncio.run(drive())
    assert len(explained) > before                      # Explain button consulted explain()
    assert any("first principles" in s for s in explained)   # taught, not just actioned
    assert [repr(w.error) for w in app.workers if getattr(w, "error", None)] == []


def test_console_up_down_arrows_recall_commands(tmp_path, monkeypatch):
    # Up/Down in the console box recall previous commands, like a shell prompt.
    monkeypatch.setenv("EREBUS_HOME", str(tmp_path))
    from erebus.core.framework import Framework
    from erebus.ui.app import ConsoleInput
    app = ErebusApp(Framework())

    async def drive():
        async with app.run_test() as pilot:
            # seed history as if two commands had been submitted
            app._cmd_history.add("scope show")
            app._cmd_history.add("run")
            inp = app.query(ConsoleInput).first()
            inp.focus()
            await pilot.pause()
            await pilot.press("up")                 # newest first
            await pilot.pause()
            assert inp.value == "run"
            await pilot.press("up")                 # older
            await pilot.pause()
            assert inp.value == "scope show"
            await pilot.press("down")               # back toward newest
            await pilot.pause()
            assert inp.value == "run"

    asyncio.run(drive())
