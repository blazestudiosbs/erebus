"""CommandConnector — pipe the copilot prompt to a local command, return its stdout."""
from __future__ import annotations

import subprocess

import pytest

from erebus.connectors.command import CommandConnector, CommandError


class _Proc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def test_pipes_system_and_prompt_to_stdin_and_returns_stdout():
    seen = {}

    def runner(argv, **kw):
        seen["argv"] = argv
        seen["input"] = kw["input"]
        return _Proc(stdout="  run auxiliary/scanner/http_get next  \n")

    conn = CommandConnector("claude -p", runner=runner)
    out = conn.complete("Question: what next?", system="You are Erebus.")
    assert out == "run auxiliary/scanner/http_get next"      # trimmed stdout
    assert seen["argv"] == ["claude", "-p"]                  # shlex-split command
    assert seen["input"].startswith("You are Erebus.\n\n")   # system then prompt
    assert "Question: what next?" in seen["input"]


def test_empty_command_is_a_clear_error():
    with pytest.raises(CommandError, match="no companion command"):
        CommandConnector("").complete("hi")


def test_missing_binary_is_a_clear_error():
    def runner(argv, **kw):
        raise FileNotFoundError(argv[0])

    with pytest.raises(CommandError, match="not found"):
        CommandConnector("nope-xyz -p", runner=runner).complete("hi")


def test_nonzero_exit_surfaces_stderr():
    conn = CommandConnector("x", runner=lambda a, **k: _Proc(stderr="boom", returncode=2))
    with pytest.raises(CommandError, match="exited 2: boom"):
        conn.complete("hi")


def test_timeout_is_a_clear_error():
    def runner(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw.get("timeout", 0))

    with pytest.raises(CommandError, match="timed out"):
        CommandConnector("slow", timeout=5, runner=runner).complete("hi")


def test_empty_output_is_an_error():
    conn = CommandConnector("x", runner=lambda a, **k: _Proc(stdout="   \n"))
    with pytest.raises(CommandError, match="no output"):
        conn.complete("hi")
