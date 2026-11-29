"""Turn one recorded finding into a ready-to-paste HackerOne submission.

HackerOne's report form wants a title, a severity (qualitative + optional CVSS
vector), the affected in-scope asset, a weakness (CWE), and a Markdown body with
Summary / Steps to Reproduce / Impact / Remediation. This renders exactly that
from a finding row, so reporting a confirmed bug is fill-in-the-blanks, not a
blank page.

Pure and stdlib-only: the console passes a finding dict (plus the program name and
the in-scope asset it maps to) and gets Markdown back. It never invents a proof —
the Steps and Impact are scaffolds the researcher completes and verifies. Values
come straight from the finding, which the scanners already redact, so a leaked
secret stays masked here too.

This is a drafting aid, not a decision: the researcher confirms severity, weakness
and impact against the program policy before submitting.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

# Qualitative rating -> (CVSS v3.1 base-score band, a representative example vector).
# The vector is a STARTING POINT to adjust, never a verdict — H1 computes the score
# from whatever vector the researcher sets.
SEVERITY_CVSS: dict[str, tuple[str, str]] = {
    "critical": ("9.0-10.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    "high":     ("7.0-8.9", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium":   ("4.0-6.9", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    "low":      ("0.1-3.9", "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"),
    "info":     ("0.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}
_SEV_ORDER = ("critical", "high", "medium", "low", "info")

# Keyword -> (CWE id, CWE name). First match on the finding title wins; order matters
# (more specific patterns first). A miss falls back to CWE-noinfo so the researcher picks.
_WEAKNESS: list[tuple[str, str, str]] = [
    (r"\bsql\b|sqli|injection into", "CWE-89", "SQL Injection"),
    (r"\bxxe\b|xml external", "CWE-611", "XML External Entities (XXE)"),
    (r"\bssrf\b|server.?side request", "CWE-918", "Server-Side Request Forgery (SSRF)"),
    (r"\brce\b|remote code|command inj|os command", "CWE-77", "Command Injection"),
    (r"\bssti\b|template inj", "CWE-1336", "Server-Side Template Injection"),
    (r"\bidor\b|insecure direct|broken object|bola", "CWE-639",
     "Authorization Bypass Through User-Controlled Key (IDOR)"),
    (r"privilege escalat|broken access|forced brows|missing author", "CWE-285",
     "Improper Authorization"),
    (r"\bxss\b|cross.?site script", "CWE-79", "Cross-site Scripting (XSS)"),
    (r"\bcsrf\b|cross.?site request", "CWE-352", "Cross-Site Request Forgery (CSRF)"),
    (r"open redirect", "CWE-601", "Open Redirect"),
    (r"path travers|directory travers|lfi\b", "CWE-22", "Path Traversal"),
    (r"deserializ", "CWE-502", "Deserialization of Untrusted Data"),
    (r"\bsecret\b|api key|api.?key|access key|token leaked|hard.?coded|credential",
     "CWE-798", "Use of Hard-coded Credentials"),
    (r"information disclos|sensitive data expos|leak", "CWE-200",
     "Exposure of Sensitive Information"),
    (r"subdomain takeover|dangling", "CWE-1104", "Use of Unmaintained Third Party Components"),
    (r"auth(?:entication)? bypass|broken auth|weak password|no rate", "CWE-287",
     "Improper Authentication"),
    (r"\bssl\b|\btls\b|cipher|certificate", "CWE-326", "Inadequate Encryption Strength"),
    (r"security header|clickjack|cors|misconfig", "CWE-16", "Configuration"),
]
_WEAKNESS_DEFAULT = ("CWE-noinfo", "Other (select the matching CWE on HackerOne)")


@dataclass
class H1Submission:
    title: str
    severity: str
    cvss_band: str
    cvss_vector: str
    asset: str
    weakness_id: str
    weakness_name: str
    markdown: str


def _norm_sev(finding: dict[str, Any]) -> str:
    """The finding's qualitative severity, derived from a CVSS score when one is
    recorded (it's the harder signal), else the stored severity label."""
    cvss = finding.get("cvss")
    try:
        score = float(str(cvss)) if cvss not in (None, "") else None
    except (TypeError, ValueError):
        score = None
    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
        return "info"
    s = str(finding.get("severity") or "info").strip().lower()
    return s if s in SEVERITY_CVSS else "info"


def weakness_for(title: str) -> tuple[str, str]:
    """Best-guess (CWE id, name) from a finding title; a miss returns the default."""
    low = (title or "").lower()
    for pattern, cwe, name in _WEAKNESS:
        if re.search(pattern, low):
            return cwe, name
    return _WEAKNESS_DEFAULT


def _cvss_line(finding: dict[str, Any], severity: str) -> str:
    """Prefer a CVSS score the finding already carries; otherwise suggest the band."""
    band, vector = SEVERITY_CVSS[severity]
    cvss = finding.get("cvss")
    try:
        score = float(str(cvss)) if cvss not in (None, "") else None
    except (TypeError, ValueError):
        score = None
    if score is not None:
        return (f"**{severity.capitalize()}** — CVSS {score:.1f} (recorded). "
                f"Vector to confirm: `{vector}`")
    return (f"**{severity.capitalize()}** — suggested CVSS {band}. "
            f"Starting vector (adjust before submitting): `{vector}`")


def render_submission(finding: dict[str, Any], program: str = "",
                      asset: str = "", researcher: str = "", now: float | None = None,
                      ) -> H1Submission:
    """Render a finding as a HackerOne submission draft.

    ``asset`` is the in-scope identifier the bug affects (the console maps the
    finding host to a scope rule); it falls back to the finding host.
    """
    host = str(finding.get("host") or "").strip()
    raw_title = str(finding.get("title") or "Untitled finding").strip()
    severity = _norm_sev(finding)
    asset = (asset or host or "(asset)").strip()
    cwe_id, cwe_name = weakness_for(raw_title)
    stamp = time.strftime("%Y-%m-%d %H:%M UTC",
                          time.gmtime(time.time() if now is None else now))

    # A concise, platform-friendly title: "<Weakness> on <asset>" unless the finding
    # title already reads like one.
    title = raw_title if host and host in raw_title else f"{raw_title} — {asset}"
    host_note = f" (host `{host}`)" if host and host != asset else ""

    evidence = str(finding.get("evidence_ref") or "").strip()
    cve = str(finding.get("cve") or "").strip()
    attack = str(finding.get("attack") or "").strip()
    module = str(finding.get("module") or "").strip()

    refs: list[str] = []
    if cwe_id != "CWE-noinfo":
        num = cwe_id.split("-", 1)[-1]
        refs.append(f"- [{cwe_id}: {cwe_name}](https://cwe.mitre.org/data/definitions/{num}.html)")
    if cve:
        refs.append(f"- [{cve}](https://nvd.nist.gov/vuln/detail/{cve})")
    if attack:
        for tech in re.findall(r"T\d{4}(?:\.\d{3})?", attack):
            base = tech.split(".", 1)[0]
            suffix = f"/{tech.split('.', 1)[1]}" if "." in tech else ""
            refs.append(f"- [ATT&CK {tech}](https://attack.mitre.org/techniques/{base}{suffix})")
    refs_block = "\n".join(refs) if refs else "- _(add references: CWE, CVE, program docs)_"

    ev_line = f"- Evidence (redacted): `{evidence}`" if evidence else \
        "- _(attach the PoC: request/response, screenshot, or video — redact any real secret)_"
    mod_line = f"\n- Surfaced by Erebus module `{module}`." if module else ""

    body = f"""## Summary
<!-- One or two sentences: what the bug is and why it matters. -->
A **{cwe_name}** ({cwe_id}) issue was identified on `{asset}`{host_note}.

## Affected asset
- **In scope:** `{asset}`
- **Weakness:** {cwe_id} — {cwe_name}

## Steps to Reproduce
<!-- Number every step so triage can reproduce it exactly. Use a demo/test account,
     never a real user's, and never anything that affects availability. -->
1. …
2. …
3. …

## Proof of Concept
{ev_line}{mod_line}

## Impact
<!-- Concretely: what can an attacker do, to whom, and how bad is it? Tie it to the
     program's assets. Do not overstate — triage downgrades inflated impact. -->
…

## Remediation
<!-- The fix you'd recommend. -->
…

## References
{refs_block}

---
_Drafted with Erebus for {program or 'the program'} on {stamp}. Verify every claim and
redact any real data before submitting. Stay within the program's scope and safe harbor._
"""

    band, vector = SEVERITY_CVSS[severity]
    header = f"""# HackerOne submission — draft

> Fill the form fields below, then paste the body into the report. **Confirm severity,
> weakness and impact against the program policy before you submit.**

| Field | Value |
| --- | --- |
| **Program** | {program or '(set the program)'} |
| **Title** | {title} |
| **Asset** | {asset} |
| **Weakness (CWE)** | {cwe_id} — {cwe_name} |
| **Severity** | {_cvss_line(finding, severity)} |
{f'| **Reporter** | {researcher} |' if researcher else ''}

---

"""
    markdown = header + body
    return H1Submission(
        title=title, severity=severity, cvss_band=band, cvss_vector=vector,
        asset=asset, weakness_id=cwe_id, weakness_name=cwe_name, markdown=markdown,
    )


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Worst-severity-first, stable — the order the console numbers for selection."""
    def rank(f: dict[str, Any]) -> tuple[int, str]:
        s = _norm_sev(f)
        return (_SEV_ORDER.index(s) if s in _SEV_ORDER else len(_SEV_ORDER),
                str(f.get("host") or ""))
    return sorted(findings, key=rank)
