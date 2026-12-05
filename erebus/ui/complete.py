"""Tab-completion for the embedded console input.

Pure logic (no Textual), so it's unit-testable: given the live ``EreConsole`` and the
current line, return the completed line plus any ambiguous candidates to display. The
TUI binds Tab to this instead of letting Tab change focus/tabs.

Completion is readline-style: a lone candidate is filled in (with a trailing space);
several candidates are collapsed to their longest common prefix silently, and only when
that adds nothing are the options listed.
"""
from __future__ import annotations

import os
from typing import Any

# verb -> what its (first) argument completes against
_MODULE_ARG = {"use", "info", "search", "vuln", "attack", "check", "exploit"}
_OPTION_ARG = {"set", "unset"}


def _verbs(console: Any) -> list[str]:
    return sorted({n[3:] for n in dir(console) if n.startswith("do_")})


def _module_keys(console: Any) -> list[str]:
    fw = getattr(console, "fw", None)
    if fw is None:
        return []
    try:
        return sorted(key for key, _ in fw.search(""))     # empty matches everything
    except Exception:  # noqa: BLE001 - never let completion crash the UI
        reg = getattr(fw, "modules", None)
        return sorted(reg.keys()) if isinstance(reg, dict) else []


def _option_names(console: Any) -> list[str]:
    m = getattr(console, "module", None)
    if not m:
        return []
    try:
        return sorted(s.name for s in m.options)
    except Exception:  # noqa: BLE001
        return []


def _lcp(items: list[str]) -> str:
    """Longest common prefix of a non-empty list of strings."""
    return os.path.commonprefix(items)


def complete_console(console: Any, text: str) -> tuple[str, list[str]]:
    """Complete ``text`` against console verbs / module keys / option names.

    Returns ``(new_text, options)``: ``new_text`` is the line to put back in the input
    (unchanged when nothing applies), and ``options`` is the candidate list to show when
    the completion is ambiguous and can't be extended (otherwise empty)."""
    # token being completed = the trailing word; a trailing space means a fresh token
    trailing_space = text.endswith(" ")
    parts = text.split()

    if not parts or (len(parts) == 1 and not trailing_space):
        token = parts[0] if parts else ""
        pool = _verbs(console)
        prefix = ""
    else:
        verb = parts[0].lower()
        token = "" if trailing_space else parts[-1]
        head = parts[:-1] if not trailing_space else parts
        prefix = " ".join(head) + " "
        if verb in _MODULE_ARG:
            pool = _module_keys(console)
        elif verb in _OPTION_ARG:
            pool = _option_names(console)
        else:
            return text, []

    low = token.lower()
    cands = [c for c in pool if c.lower().startswith(low)]
    if not cands:
        return text, []
    if len(cands) == 1:
        return f"{prefix}{cands[0]} ", []
    common = _lcp([c.lower() for c in cands])
    if len(common) > len(token):
        # extend to the shared prefix, preserving the real casing from the first match
        extended = cands[0][:len(common)]
        return f"{prefix}{extended}", []
    return text, cands
