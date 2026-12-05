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
