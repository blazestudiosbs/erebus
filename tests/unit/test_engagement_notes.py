"""Auto-journalling: notes the report reads, and the lossless activity transcript."""
from __future__ import annotations

import json

from erebus.console import EreConsole
from erebus.core.framework import Framework
from erebus.lib.engagement import append_note
from erebus.reporting.transcript import Transcript


def test_append_note_creates_file_with_session_log_heading(tmp_path, monkeypatch):
    notes = tmp_path / "notes.md"
    monkeypatch.setenv("EREBUS_NOTES", str(notes))
    p1 = append_note("first thing")
    p2 = append_note("second thing")
    assert p1 == str(notes) and p2 == str(notes)
    text = notes.read_text()
    assert text.count("## Session log") == 1          # heading written exactly once
    assert "first thing" in text and "second thing" in text
    # each note is its own timestamped bullet
    bullets = [ln for ln in text.splitlines() if ln.startswith("- ")]
    assert len(bullets) == 2


def test_append_note_preserves_existing_roe(tmp_path, monkeypatch):
    notes = tmp_path / "notes.md"
    monkeypatch.setenv("EREBUS_NOTES", str(notes))
    notes.write_text("# Rules of Engagement\n\n- in scope only\n")
    append_note("started recon")
    text = notes.read_text()
    assert "# Rules of Engagement" in text            # prior content kept
    assert "## Session log" in text and "started recon" in text


def test_note_command_writes_to_the_report_notes(tmp_path, monkeypatch, capsys):
    notes = tmp_path / "notes.md"
    monkeypatch.setenv("EREBUS_NOTES", str(notes))
    c = EreConsole(framework=Framework(), banner=False)
    c.onecmd("note possible IDOR on /api/users/{id}")
    out = capsys.readouterr().out
    assert "noted" in out
    assert "NOTE: possible IDOR on /api/users/{id}" in notes.read_text()


def test_transcript_records_jsonl_lines(tmp_path):
    t = Transcript(path=tmp_path / "t.jsonl", kind="tui")
    t.record("cmd", line="scope show", ok=True, output="deny-all\n")
    t.close()
    lines = [json.loads(ln) for ln in (tmp_path / "t.jsonl").read_text().splitlines()]
    assert lines[0]["event"] == "open"
    cmd = [ln for ln in lines if ln["event"] == "cmd"][0]
    assert cmd["line"] == "scope show" and cmd["ok"] is True and "deny-all" in cmd["output"]


def test_transcript_is_inert_when_unopenable(tmp_path):
    # pointing at a path whose parent is a file (can't mkdir) must not raise
    clash = tmp_path / "afile"
    clash.write_text("x")
    t = Transcript(path=clash / "sub" / "t.jsonl", kind="tui")
    t.record("cmd", line="noop", ok=True, output="")      # no exception
    t.close()
