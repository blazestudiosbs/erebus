"""Pure data providers behind the Textual cockpit — testable without a terminal."""
from __future__ import annotations

import json

from erebus.core.framework import Framework
from erebus.ui import tui


def _seed() -> Framework:
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.op_new("Example")
    fw.store.add_target("a.example.com", "up")
    fw.store.add_target("b.example.com", "up")
    fw.store.add_finding("a.example.com", "m", "RCE", severity="critical")
    fw.store.add_finding("a.example.com", "m", "info leak", severity="low")
    return fw


def test_overview_counts_and_state():
    ov = tui.overview(_seed())
    assert ov["hosts"] == 2 and ov["findings"] == 2
    assert ov["severity"]["critical"] == 1 and ov["severity"]["low"] == 1
    assert ov["gate_on"] is True and ov["rules"] >= 1
    assert ov["op"]["name"] == "Example"


def test_finding_rows_worst_first():
    rows = tui.finding_rows(_seed())
    assert rows[0]["severity"] == "critical" and rows[-1]["severity"] == "low"


def test_host_rows_carry_scope():
    rows = {r["host"]: r for r in tui.host_rows(_seed())}
    assert rows["a.example.com"]["scope"] in ("in", "off")


def test_job_rows_are_persisted_history_not_just_running():
    fw = _seed()
    j1 = fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                          target="a.example.com")
    fw.store.set_job_status(j1, "done")
    j2 = fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe",
                          target="b.example.com")
    fw.store.set_job_status(j2, "error", error="boom")

    rows = tui.job_rows(fw)
    assert fw.jobs() == {}                               # nothing running in-process
    assert [r["id"] for r in rows] == [j2, j1]           # most-recent-first
    # completed/failed jobs still show — the tab is a history, not a live list
    assert rows[0]["status"] == "error" and rows[1]["status"] == "done"
    assert rows[1]["module"] == "auxiliary/scanner/portscan"
    assert rows[0]["target"] == "b.example.com"
    assert rows[1]["dur"].endswith("s")                  # duration from started+ended


def test_job_rows_scoped_to_current_op():
    fw = _seed()                                         # op "Example" active
    j_prev = fw.store.add_job("m", target="a.example.com")
    fw.op_new("Other")                                   # switches the current op
    j_now = fw.store.add_job("m", target="z.example.com")
    ids = [r["id"] for r in tui.job_rows(fw)]            # scoped to "Other"
    assert j_now in ids and j_prev not in ids


def test_job_rows_relabels_live_running(monkeypatch):
    fw = _seed()
    jid = fw.store.add_job("m", target="a.example.com")  # 'queued' in the store
    monkeypatch.setattr(fw, "jobs", lambda: {jid: object()})   # pretend it's running
    row = tui.job_rows(fw)[0]
    assert row["status"] == "running" and row["dur"] == "…"


def test_console_style_colours_by_cli_prefix():
    assert tui.console_style("[+] https://x 200") == "bold green"
    assert tui.console_style("[*] probing 4 endpoints") == "cyan"
    assert tui.console_style("  [-] connection refused") == "bold red"   # leading space ok
    assert tui.console_style("[!] throttling") == "bold yellow"
    assert tui.console_style("[command error] boom") == "bold red"
    assert tui.console_style("erebus > scope show") == "bold magenta"
    assert tui.console_style("plain output line") == ""                  # default colour


def test_split_paste_runs_complete_lines_keeps_trailing_partial():
    # a block with no trailing newline: last line stays in the box for review
    complete, remainder = tui.split_paste("", "use x\nset RHOSTS a,b\nru")
    assert complete == ["use x", "set RHOSTS a,b"] and remainder == "ru"


def test_split_paste_trailing_newline_runs_everything():
    complete, remainder = tui.split_paste("", "run\n")
    assert complete == ["run"] and remainder == ""


def test_split_paste_combines_existing_box_and_normalises_crlf():
    # whatever's already typed is prepended; CRLF/CR are normalised; blanks dropped
    complete, remainder = tui.split_paste("use ", "mod\r\n\r\nset PORT 443\n")
    assert complete == ["use mod", "set PORT 443"] and remainder == ""


def test_console_copy_text_last_block_is_the_most_recent_command():
    lines = [
        "erebus > scope show", "  *.example.com",
        "erebus > run", "[+] 200  https://id.example.com  Sign in", "[*] done",
    ]
    # "last" copies from the most recent `erebus >` echo to the end
    assert tui.console_copy_text(lines, "last") == (
        "erebus > run\n[+] 200  https://id.example.com  Sign in\n[*] done")
    # "all" copies the whole pane
    assert tui.console_copy_text(lines, "all") == "\n".join(lines)


def test_console_copy_text_handles_empty_and_no_command_echo():
    assert tui.console_copy_text([], "last") == ""
    assert tui.console_copy_text([], "all") == ""
    # no `erebus >` line yet (e.g. only banner/status): fall back to the whole pane
    assert tui.console_copy_text(["[*] banner", "[*] ready"], "last") == "[*] banner\n[*] ready"


def test_monitor_delta_needs_two_snapshots():
    fw = _seed()
    assert tui.monitor_delta(fw)["delta"] is None       # zero snapshots
    fw.store.add_snapshot("baseline",
                          json.dumps({"hosts": {"a.example.com": "up"}, "services": {}}))
    fw.store.add_snapshot("cycle 1", json.dumps(
        {"hosts": {"a.example.com": "up", "new.example.com": "up"}, "services": {}}))
    md = tui.monitor_delta(fw)
    assert md["delta"] is not None
    assert md["delta"]["new_hosts"] == ["new.example.com"]
    assert "host" in md["delta"]["summary"]


def test_command_history_up_down_walk():
    h = tui.CommandHistory()
    h.add("scope show")
    h.add("recon example.com probe")
    h.add("run")
    # Up walks newest -> oldest, then sticks at the oldest
    assert h.up("") == "run"
    assert h.up("") == "recon example.com probe"
    assert h.up("") == "scope show"
    assert h.up("") == "scope show"            # clamped at the oldest
    # Down walks back toward newest
    assert h.down("") == "recon example.com probe"
    assert h.down("") == "run"


def test_command_history_stashes_and_restores_draft():
    h = tui.CommandHistory()
    h.add("options")
    # Up from a half-typed line stashes it; Down past the newest restores it
    assert h.up("set PATH /au") == "options"
    assert h.down("") == "set PATH /au"
    assert h.down("") is None                  # already back at the live line


def test_command_history_empty_and_down_at_live_line():
    h = tui.CommandHistory()
    assert h.up("") is None                    # nothing recorded yet
    assert h.down("anything") is None          # Down at the live line is a no-op


def test_command_history_dedupes_blanks_and_repeats():
    h = tui.CommandHistory()
    h.add("run")
    h.add("   ")                               # blank: ignored
    h.add("run")                               # immediate repeat: collapsed
    h.add("jobs")
    assert h.items == ["run", "jobs"]


def test_command_history_add_resets_position():
    h = tui.CommandHistory()
    h.add("a")
    h.add("b")
    assert h.up("") == "b"                      # move off the live line
    h.add("c")                                  # a new command resets to the live line
    assert h.up("") == "c"                      # Up now starts from the newest again


def test_command_history_is_bounded():
    h = tui.CommandHistory(limit=3)
    for i in range(10):
        h.add(f"cmd{i}")
    assert h.items == ["cmd7", "cmd8", "cmd9"]  # keeps only the most recent `limit`
