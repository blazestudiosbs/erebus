"""Tab-completion logic for the embedded console (pure; no Textual needed)."""
from __future__ import annotations

from erebus.console import EreConsole
from erebus.core.framework import Framework
from erebus.ui.complete import complete_console


def _console():
    return EreConsole(framework=Framework(), banner=False)


def test_unique_verb_is_filled_in():
    # "reco" has exactly one verb completion (recon) -> filled in with a trailing space
    new, opts = complete_console(_console(), "reco")
    assert new == "recon " and opts == []


def test_ambiguous_prefix_extends_to_shared_prefix():
    # "scop" matches both "scope" and "scopes" -> extend to the shared "scope", no space
    new, opts = complete_console(_console(), "scop")
    assert new == "scope" and opts == []


def test_ambiguous_verb_lists_options_without_changing_text():
    c = _console()
    new, opts = complete_console(c, "s")
    assert new == "s"                       # nothing filled (no shared extension past "s")
    assert len(opts) > 1 and all(o.startswith("s") for o in opts)
    assert "scope" in opts and "set" in opts


def test_empty_line_offers_all_verbs():
    new, opts = complete_console(_console(), "")
    assert new == ""
    assert "use" in opts and "recon" in opts and "note" in opts


def test_module_argument_completes_to_shared_prefix():
    # every module key starts with its type dir; "use aux" -> "use auxiliary/"
    new, opts = complete_console(_console(), "use aux")
    assert new == "use auxiliary/" and opts == []


def test_unknown_argument_context_is_left_untouched():
    # "hosts" takes no completable argument
    new, opts = complete_console(_console(), "hosts foo")
    assert new == "hosts foo" and opts == []


def test_option_completion_uses_selected_module(monkeypatch):
    c = _console()
    keys = [k for k, _ in c.fw.search("")]
    c.module = c.fw.use(keys[0])             # select any module so it has options
    names = sorted(s.name for s in c.module.options)
    assert names, "module exposes options to complete"
    new, _ = complete_console(c, f"set {names[0]}")
    assert new == f"set {names[0]} "         # a full option name fills in with a space
