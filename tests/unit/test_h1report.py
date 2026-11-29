"""HackerOne submission drafting: weakness/severity inference, Markdown shape, redaction
holds, and the console command (list, render, host->scope-asset mapping, write)."""
from __future__ import annotations

from erebus.core.framework import Framework
from erebus.lib import h1report


def _finding(**kw: object) -> dict:
    base = {"host": "app.example.com", "module": "gather/secrets_scan", "title": "finding",
            "severity": "info", "cve": "", "kev": 0, "epss": None, "cvss": None,
            "attack": "", "evidence_ref": ""}
    base.update(kw)
    return base


# --- pure inference --------------------------------------------------------

def test_weakness_inference():
    assert h1report.weakness_for("Reflected XSS in search")[0] == "CWE-79"
    assert h1report.weakness_for("IDOR on /api/orders/{id}")[0] == "CWE-639"
    assert h1report.weakness_for("Possible AWS access key id leaked")[0] == "CWE-798"
    assert h1report.weakness_for("Blind SQL injection")[0] == "CWE-89"
    assert h1report.weakness_for("Something unclassifiable")[0] == "CWE-noinfo"


def test_severity_from_cvss_beats_label():
    # a recorded CVSS score drives the rating even when the label disagrees
    sub = h1report.render_submission(_finding(severity="low", cvss=9.4, title="RCE"))
    assert sub.severity == "critical"
    assert "CVSS 9.4 (recorded)" in sub.markdown
    # with no score, the stored label stands
    assert h1report.render_submission(_finding(severity="high", title="x")).severity == "high"


def test_render_has_h1_sections_and_asset():
    sub = h1report.render_submission(
        _finding(title="Reflected XSS", host="shop.example.com"),
        program="Example BBP", asset="*.example.com")
    md = sub.markdown
    for heading in ("## Summary", "## Steps to Reproduce", "## Impact", "## Remediation",
                    "## References"):
        assert heading in md
    assert "Example BBP" in md and "*.example.com" in md
    assert sub.weakness_id == "CWE-79"
    assert "cwe.mitre.org/data/definitions/79" in md       # CWE reference linked


def test_redaction_passes_through():
    # evidence is already masked by the scanner; the draft must not reconstruct a secret
    sub = h1report.render_submission(_finding(
        title="Possible AWS access key id leaked (AKIA…MPLE (20 chars))",
        evidence_ref="HAR response: const k='AKIA…MPLE (20 chars)'"))
    assert "AKIAIOSFODNN7EXAMPLE" not in sub.markdown
    assert "AKIA…MPLE (20 chars)" in sub.markdown


def test_attack_and_cve_references():
    sub = h1report.render_submission(_finding(
        title="Hard-coded credential", cve="CVE-2023-1234", attack="T1552.001"))
    assert "nvd.nist.gov/vuln/detail/CVE-2023-1234" in sub.markdown
    assert "attack.mitre.org/techniques/T1552/001" in sub.markdown


def test_sort_findings_worst_first():
    rows = [_finding(severity="low", title="a"), _finding(severity="critical", title="b"),
            _finding(severity="medium", title="c")]
    order = [f["severity"] for f in h1report.sort_findings(rows)]
    assert order == ["critical", "medium", "low"]


# --- console command -------------------------------------------------------

def _console(fw: Framework):
    from erebus.console import EreConsole
    return EreConsole(framework=fw, banner=False)


def test_console_lists_and_maps_asset(tmp_path, capsys):
    fw = Framework()
    fw.scope.allow("*.example.com")
    fw.op_new("Example BBP")
    fw.store.add_finding("api.example.com", "gather/secrets_scan",
                         "Possible Stripe secret key leaked (sk_l…Ab12 (32 chars))",
                         severity="high")
    con = _console(fw)

    con.do_submission("")                      # bare -> numbered list
    listing = capsys.readouterr().out
    assert "1" in listing and "api.example.com" in listing

    out_file = tmp_path / "draft.md"
    con.do_submission(f"1 {out_file}")         # write the draft
    assert "wrote HackerOne draft" in capsys.readouterr().out
    md = out_file.read_text()
    assert "*.example.com" in md               # host mapped up to the in-scope wildcard
    assert "Example BBP" in md                 # program from the current op
    assert "CWE-798" in md                     # Stripe key -> hard-coded credential
    assert "sk_l…Ab12 (32 chars)" in md and "sk_live" not in md


def test_console_submission_no_findings(capsys):
    con = _console(Framework())
    con.do_submission("")
    assert "no findings" in capsys.readouterr().out.lower()


def test_console_submission_bad_index(capsys):
    fw = Framework()
    fw.store.add_finding("h", "m", "t", severity="low")
    con = _console(fw)
    con.do_submission("9")
    assert "no finding 9" in capsys.readouterr().out
