"""Safely verify a finding with a minimal, non-destructive, in-scope HTTP PoC and
capture redacted evidence for the report.

This is the "run a real PoC" path for an authorized bug bounty — kept firmly inside
find-and-triage. It issues ONE request (two for a differential access-control check on
your *own* test accounts), strictly scope-gated like every module, and writes a redacted
evidence bundle + a finding so it rolls straight into ``op report``. It is not a weapon:
reads are the default; state-changing methods need an explicit opt-in and are refused
against PCI hosts; and a request carrying a real (non-test) card number is blocked before
a byte leaves. See :mod:`erebus.lib.safepoc` for the enforced envelope.

Typical use (IDOR / broken access control, both accounts yours):

    use auxiliary/verify/safe_poc
    set RHOST id.example.com
    set PATH /api/v2/users/1001/profile
    set HEADERS Authorization:Bearer <YOUR_TEST_ACCOUNT_A>
    set HEADERS_B Authorization:Bearer <YOUR_TEST_ACCOUNT_B>
    run
"""
from __future__ import annotations

from erebus.core.module_base import Auxiliary, Rank
from erebus.core.options import OptionSpec
from erebus.lib import safepoc
from erebus.lib.safepoc import PocRefused, VerifyPlan


def _parse_headers(raw: str) -> dict[str, str]:
    """"K: V; K2: V2" (or newline-separated) -> dict. Tolerant of spaces around : and ;."""
    out: dict[str, str] = {}
    if not raw:
        return out
    parts = raw.replace("\n", ";").split(";")
    for part in parts:
        if not part.strip():
            continue
        k, sep, v = part.partition(":")
        if sep:
            out[k.strip()] = v.strip()
    return out


class SafePoc(Auxiliary):
    name = "verify/safe_poc"
    description = "Safely verify a finding with a minimal in-scope HTTP PoC (evidence capture)"
    authors = ["Erebus"]
    references = []
    attack = ["T1190"]
    rank = Rank.NORMAL
    options = [
        OptionSpec("RHOST", required=True, kind="cidr", desc="single target host (in scope)"),
        OptionSpec("PORT", default=443, kind="port", desc="target port"),
        OptionSpec("SCHEME", default="auto", kind="enum", choices=["auto", "http", "https"],
                   desc="auto|http|https"),
        OptionSpec("METHOD", default="GET", kind="enum",
                   choices=["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                   desc="GET/HEAD read freely; writes need ALLOW_WRITE and never on PCI hosts"),
        OptionSpec("PATH", default="/", kind="string", desc="request path to demonstrate"),
        OptionSpec("HEADERS", default="", kind="string",
                   desc="identity A headers, 'K:V;K2:V2' (e.g. your test-account auth)"),
        OptionSpec("HEADERS_B", default="", kind="string",
                   desc="identity B headers; set to run a 2-account access-control diff"),
        OptionSpec("BODY", default="", kind="string", desc="request body (writes only)"),
        OptionSpec("ALLOW_WRITE", default=False, kind="bool",
                   desc="permit a state-changing method (own test accounts, non-destructive)"),
        OptionSpec("PCI_HOSTS", default="", kind="string",
                   desc="comma-list of payment hosts; writes to these are always refused"),
        OptionSpec("TIMEOUT", default=8.0, kind="float", desc="per-request timeout (s)"),
        OptionSpec("TITLE", default="", kind="string", desc="finding title (optional)"),
        OptionSpec("SEVERITY", default="info", kind="enum",
                   choices=["critical", "high", "medium", "low", "info"],
                   desc="finding severity to record"),
    ]

    def run(self) -> None:
        host = str(self.opt("RHOST"))
        port = int(self.opt("PORT", 443))  # type: ignore[call-overload]
        scheme = safepoc.scheme_for(port, str(self.opt("SCHEME", "auto")))
        method = str(self.opt("METHOD", "GET")).upper()
        path = str(self.opt("PATH", "/")) or "/"
        body = str(self.opt("BODY", "")).encode("utf-8")
        allow_write = bool(self.opt("ALLOW_WRITE", False))
        timeout = float(self.opt("TIMEOUT", 8.0))  # type: ignore[arg-type]
        pci = {h.strip() for h in str(self.opt("PCI_HOSTS", "")).split(",") if h.strip()}
        headers_a = _parse_headers(str(self.opt("HEADERS", "")))
        headers_b = _parse_headers(str(self.opt("HEADERS_B", "")))

        plan_a = VerifyPlan(host, port, scheme, method, path, headers_a, body)
        try:
            safepoc.ensure_safe(plan_a, allow_write=allow_write, pci_hosts=pci)
        except PocRefused as exc:
            self.error(f"refused (safety envelope): {exc}")
            return

        self.info_(f"verifying {method} {scheme}://{host}:{port}{path} (scope-gated, one request)")
        res_a = safepoc.send(plan_a, timeout=timeout, dial=self.dial)
        blocks = [safepoc.evidence_markdown(plan_a, res_a,
                                            label="identity A" if headers_b else "")]
        verdict = ""

        if headers_b:
            plan_b = VerifyPlan(host, port, scheme, method, path, headers_b, body)
            try:
                safepoc.ensure_safe(plan_b, allow_write=allow_write, pci_hosts=pci)
            except PocRefused as exc:
                self.error(f"refused for identity B (safety envelope): {exc}")
                return
            res_b = safepoc.send(plan_b, timeout=timeout, dial=self.dial)
            blocks.append(safepoc.evidence_markdown(plan_b, res_b, label="identity B"))
            verdict = safepoc.differential_verdict(res_a, res_b)
            blocks.append(f"### Differential verdict\n\n{verdict}\n")

        if res_a.error and not headers_b:
            self.warn(f"no response from target: {res_a.error}")
        else:
            self.good(f"captured response {res_a.status} {res_a.reason} ({res_a.elapsed_ms} ms)")
        if verdict:
            self.info_(verdict)

        evidence = "\n".join(blocks)
        ref = self.add_evidence(host, evidence.encode("utf-8"), kind="poc",
                                name=f"verify-{method}-{host}.md",
                                note="safe PoC verification (redacted)")
        title = str(self.opt("TITLE", "")) or f"Verified: {method} {path} on {host}"
        self.add_finding(host, title, severity=str(self.opt("SEVERITY", "info")),
                         attack=",".join(self.attack), evidence_ref=ref)

        # also drop a one-line note into the engagement notes the report reads
        from erebus.lib.engagement import append_note
        summary = verdict or (f"{res_a.status} {res_a.reason}" if not res_a.error
                              else f"no response ({res_a.error})")
        append_note(f"verified `{method} {path}` on {host} → {summary}"
                    + (f" [evidence {ref}]" if ref else ""))
        self.good(f"evidence stored{f' ({ref})' if ref else ''}; finding recorded for the report")
