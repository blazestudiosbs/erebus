"""Find leaked credentials in text (JS bundles, HAR response bodies, saved files).

Passive and report-only: it flags high-signal secret patterns and **redacts** every
match, so the finding records what *kind* of secret leaked and a masked snippet of
context — never the secret itself (the op report must not leak what it found). Pure
functions, no I/O. Module-facing: ``gather/secrets_scan``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# (name, severity, compiled regex). High-confidence, low-false-positive patterns first;
# the generic assignment catch-all is last and rated low because it is the noisiest.
_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Private key", "high", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("AWS access key id", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", "high", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Slack webhook", "high", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+")),
    ("Stripe secret key", "high", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b")),
    ("SendGrid key", "high", re.compile(r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{30,}\b")),
    ("Twilio key", "high", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("Mailgun key", "high", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("npm token", "high", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("Google OAuth token", "high", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}")),
    ("Google API key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("JWT", "medium", re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Stripe publishable key", "low", re.compile(r"\bpk_live_[0-9A-Za-z]{20,}\b")),
    # generic `secret = "…"` / `apiKey: '…'` assignments (noisiest → low)
    ("Hardcoded secret", "low", re.compile(
        r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|"
        r"auth[_-]?token|access[_-]?token)['\"]?\s*[:=]\s*['\"]([0-9A-Za-z._~+/-]{16,})['\"]")),
]

# values that look like secrets but are placeholders / obviously not real
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{6,}|0{6,}|your[_-]?|example|changeme|placeholder|dummy|test|none|null|"
    r"true|false|undefined|redacted|xxx)")


@dataclass(frozen=True)
class SecretHit:
    kind: str
    severity: str
    redacted: str        # masked value, safe to store/report
    context: str         # a short snippet with the secret masked


def _redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return f"{v[:4]}…{v[-4:]} ({len(v)} chars)"


def _mask_context(line: str, value: str, redacted: str) -> str:
    snippet = line.strip()
    if len(snippet) > 160:
        i = snippet.find(value)
        start = max(0, i - 40)
        snippet = ("…" if start else "") + snippet[start:i + len(value) + 20] + "…"
    return snippet.replace(value, redacted)


def scan_text(text: str) -> list[SecretHit]:
    """Return de-duplicated secret hits (by kind + value). Secrets are redacted."""
    if not text:
        return []
    out: list[SecretHit] = []
    seen: set[tuple[str, str]] = set()
    claimed: set[str] = set()        # values a named pattern already matched
    for kind, severity, rx in _PATTERNS:
        for m in rx.finditer(text):
            value = (m.group(1) if m.groups() else m.group(0)).strip()
            if not value or _PLACEHOLDER.match(value):
                continue
            # the generic catch-all shouldn't re-report what a specific pattern caught
            if kind == "Hardcoded secret" and value in claimed:
                continue
            claimed.add(value)
            key = (kind, value)
            if key in seen:
                continue
            seen.add(key)
            line = text[text.rfind("\n", 0, m.start()) + 1:
                        (text.find("\n", m.end()) + 1 or len(text))]
            red = _redact(value)
            out.append(SecretHit(kind, severity, red, _mask_context(line, value, red)))
    return out
