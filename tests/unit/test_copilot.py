"""Copilot: answers are grounded in engagement state, via a fake completer (no LLM)."""
from __future__ import annotations

from erebus.copilot import Copilot, build_context
from erebus.core.framework import Framework


class _Fake:
    def __init__(self) -> None:
        self.prompt = ""
        self.system = ""

    def complete(self, prompt: str, system: str | None = None, max_tokens: int = 512) -> str:
        self.prompt, self.system = prompt, system or ""
        return "suggest: run portscan, then nuclei on the web ports"


def test_copilot_grounds_answer_in_state():
    fw = Framework()
    fw.store.add_target("10.0.0.5", status="scanned")
    fw.store.add_finding("10.0.0.5", "scanner/nuclei", "Reflected XSS", severity="high")
    fake = _Fake()
    answer = Copilot(fw, fake).ask("what next?")
    assert answer.startswith("suggest:")
    assert "10.0.0.5" in fake.prompt and "Reflected XSS" in fake.prompt   # context included
    assert "authorized" in fake.system.lower()                           # guardrail system prompt


def test_build_context_summarizes_store():
    fw = Framework()
    fw.store.add_target("1.2.3.4")
    ctx = build_context(fw.store)
    assert "Hosts (1)" in ctx and "1.2.3.4" in ctx


def test_copilot_context_includes_real_module_keys():
    """The copilot is grounded in the real module catalog, not invented names."""
    fw = Framework()
    fw.store.add_target("10.0.0.5", status="scanned")
    fake = _Fake()
    Copilot(fw, fake).ask("which scanner should I run?")
    assert "Available Erebus modules" in fake.prompt
    keys = [k for k, _ in fw.loader.all()]
    assert keys, "loader should expose modules"
    assert any(k in fake.prompt for k in keys)   # at least one real key reaches the LLM
    assert "exact module keys" in fake.system or "exact key" in fake.system


def test_sessions_context_lists_sessions_and_verbs():
    from erebus.copilot import build_sessions_context
    fw = Framework()
    sid = fw.store.add_session("10.0.0.9", "shell", "tcp")

    class _Live:
        def __init__(self, i): self.id, self.host, self.alive = i, "10.0.0.9", True
    fw.sessions._live[sid] = _Live(sid)
    ctx = build_sessions_context(fw)
    assert f"#{sid} 10.0.0.9 [live]" in ctx
    assert "session verbs" in ctx and "whoami" in ctx


def test_setup_context_summarizes_doctor():
    from erebus.copilot import build_setup_context
    ctx = build_setup_context()
    assert "Setup (erebus doctor)" in ctx


def test_ask_includes_sessions_and_setup():
    fw = Framework()
    fw.store.add_target("10.0.0.5", status="scanned")
    fw.store.add_session("10.0.0.9", "shell", "tcp")
    fake = _Fake()
    Copilot(fw, fake).ask("what's on my sessions and am I set up?")
    assert "Sessions (" in fake.prompt
    assert "Setup (erebus doctor)" in fake.prompt
    assert "session verbs" in fake.prompt.lower() or "whoami" in fake.prompt
    # guardrail: still told not to run things itself
    assert "never run" in fake.system.lower()


def test_osint_context_and_ask_includes_it():
    from erebus.copilot import build_osint_context
    fw = Framework()
    fw.store.add_target("caporia.co", status="scanned")
    ctx = build_osint_context(fw)
    assert "OSINT resources" in ctx and "categories:" in ctx
    assert "caporia.co" in ctx                       # per-target hint
    fake = _Fake()
    Copilot(fw, fake).ask("what OSINT can I run?")
    assert "OSINT resources" in fake.prompt


def test_copilot_explain_uses_teaching_prompt_and_grounds_in_state():
    from erebus.copilot import TEACH_SYSTEM_PROMPT
    fw = Framework()
    fw.store.add_target("id.example.com", status="up")
    fw.store.add_finding("id.example.com", "scanner/http_get", "Keycloak 25.0.6 disclosed",
                         severity="info")
    fake = _Fake()
    out = Copilot(fw, fake).explain("what the version disclosure means")
    # teaching mode uses the pedagogical system prompt, not the terse action one
    assert fake.system == TEACH_SYSTEM_PROMPT
    assert "teaching" in fake.system.lower() and "first principles" in fake.system.lower()
    # still grounded in the real engagement data, and carries the subject
    assert "id.example.com" in fake.prompt and "Keycloak 25.0.6 disclosed" in fake.prompt
    assert "what the version disclosure means" in fake.prompt
    assert out  # the fake's reply is returned verbatim


def test_copilot_explain_and_ask_use_different_system_prompts():
    from erebus.copilot import SYSTEM_PROMPT, TEACH_SYSTEM_PROMPT
    assert SYSTEM_PROMPT != TEACH_SYSTEM_PROMPT
    fw = Framework()
    fw.store.add_target("1.2.3.4")
    ask_fake, teach_fake = _Fake(), _Fake()
    Copilot(fw, ask_fake).ask("next?")
    Copilot(fw, teach_fake).explain("the target")
    assert ask_fake.system == SYSTEM_PROMPT
    assert teach_fake.system == TEACH_SYSTEM_PROMPT
