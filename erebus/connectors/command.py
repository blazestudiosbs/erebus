"""Copilot connector that pipes the prompt to a local command (e.g. ``claude -p``).

This is the "pipe to a local command" companion backend: the engagement snapshot and
question the copilot builds are written to the command's **stdin**, and its **stdout**
is taken as the answer. It keeps the companion fully under the operator's control —
nothing leaves the box unless the configured command sends it, and no API key ever
lives in Erebus. Read-only like the rest of the copilot: it only reads engagement state
to build the prompt; it never runs a module.

It implements the same ``complete(prompt, system, max_tokens)`` surface as
``LLMConnector``, so ``copilot.Copilot`` uses it unchanged.
"""
from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable
from typing import Any


class CommandError(RuntimeError):
    """A companion command was missing, misconfigured, failed, or timed out."""


class CommandConnector:
    """Run a local command and return its stdout as the completion.

    ``command`` is a shell-style string split with :func:`shlex.split`, e.g.
    ``"claude -p"`` or ``"ollama run llama3"``. ``runner`` is injectable for tests
    (defaults to :func:`subprocess.run`); ``max_tokens`` is accepted for interface
    parity with ``LLMConnector`` and passed to the command's env as EREBUS_MAX_TOKENS
    so a wrapper script can honour it if it wants to.
    """

    name = "command"

    def __init__(self, command: str, timeout: float = 120.0,
                 runner: Callable[..., Any] = subprocess.run) -> None:
        self.command = (command or "").strip()
        self.timeout = timeout
        self._runner = runner

    def complete(self, prompt: str, system: str | None = None,
                 max_tokens: int = 512) -> str:
        if not self.command:
            raise CommandError(
                "no companion command set — configure one in the Companion tab "
                "(e.g. 'claude -p')")
        try:
            argv = shlex.split(self.command)
        except ValueError as exc:
            raise CommandError(f"bad companion command: {exc}") from exc
        if not argv:
            raise CommandError("companion command is empty")
        stdin = (f"{system}\n\n" if system else "") + prompt
        try:
            proc = self._runner(
                argv, input=stdin, capture_output=True, text=True,
                timeout=self.timeout, env={"EREBUS_MAX_TOKENS": str(max_tokens), **_environ()})
        except FileNotFoundError as exc:
            raise CommandError(f"companion command not found: {argv[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandError(
                f"companion command timed out after {self.timeout:g}s") from exc
        except OSError as exc:  # pragma: no cover - defensive (e.g. exec format error)
            raise CommandError(f"companion command failed to start: {exc}") from exc
        out = (getattr(proc, "stdout", "") or "").strip()
        if getattr(proc, "returncode", 0) != 0:
            err = (getattr(proc, "stderr", "") or "").strip()
            raise CommandError(
                f"companion command exited {proc.returncode}"
                + (f": {err[:300]}" if err else ""))
        if not out:
            raise CommandError("companion command produced no output")
        return out


def _environ() -> dict[str, str]:
    import os
    return dict(os.environ)
