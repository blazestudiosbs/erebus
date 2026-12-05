"""Safe-PoC verification: the safety envelope, redaction, request capture, and the
scope-gated module end-to-end against a throwaway local server."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from erebus.lib import safepoc
from erebus.lib.safepoc import PocRefused, VerifyPlan

VISA_TEST = "4111111111111111"
# a Luhn-valid number that is NOT a known test PAN (random valid-looking card)
LIVE_LOOKING = "4716781632249605"


# -- card-data safety -------------------------------------------------------
def test_luhn_and_test_pan_classification():
    assert safepoc.luhn_ok(VISA_TEST) and safepoc.is_test_pan(VISA_TEST)
    assert safepoc.luhn_ok(LIVE_LOOKING) and not safepoc.is_test_pan(LIVE_LOOKING)


def test_find_live_pans_ignores_test_cards_flags_real_looking():
    assert safepoc.find_live_pans(f"card={VISA_TEST}") == []
    assert LIVE_LOOKING in safepoc.find_live_pans(f"pan: {LIVE_LOOKING}")


def test_redact_masks_cards_and_secrets():
    red = safepoc.redact(f"Authorization: Bearer abc.def.ghi; pan {LIVE_LOOKING}")
    assert "abc.def.ghi" not in red and "redacted" in red
    assert LIVE_LOOKING not in red and red.rstrip().endswith("9605")   # last4 kept


def test_redact_headers_blanks_secret_header_names():
    rh = safepoc.redact_headers({"Authorization": "Bearer x", "Accept": "application/json"})
    assert rh["Authorization"] == "‹redacted›" and rh["Accept"] == "application/json"


# -- the envelope -----------------------------------------------------------
def _plan(method="GET", host="app.example.com", body=b"", headers=None):
    return VerifyPlan(host, 443, "https", method, "/x", headers or {}, body)


def test_get_is_allowed():
    safepoc.ensure_safe(_plan("GET"), allow_write=False, pci_hosts=set())   # no raise


def test_write_requires_opt_in():
    with pytest.raises(PocRefused, match="ALLOW_WRITE"):
        safepoc.ensure_safe(_plan("POST"), allow_write=False, pci_hosts=set())
    safepoc.ensure_safe(_plan("POST"), allow_write=True, pci_hosts=set())    # ok with opt-in


def test_write_to_pci_host_is_always_refused():
    plan = _plan("POST", host="tokenizertest.corporatetools.com")
    with pytest.raises(PocRefused, match="PCI"):
        safepoc.ensure_safe(plan, allow_write=True,
                            pci_hosts={"tokenizertest.corporatetools.com"})


def test_real_card_number_blocks_the_request():
    plan = _plan("POST", body=f'{{"pan":"{LIVE_LOOKING}"}}'.encode())
    with pytest.raises(PocRefused, match="card number"):
        safepoc.ensure_safe(plan, allow_write=True, pci_hosts=set())
    # a processor test card is fine
    ok = _plan("POST", body=f'{{"pan":"{VISA_TEST}"}}'.encode())
    safepoc.ensure_safe(ok, allow_write=True, pci_hosts=set())


def test_differential_verdict_flags_idor_and_enforcement():
    same = safepoc.HttpResult(200, "OK", {}, b"secret-profile", 5)
    assert "IDOR" in safepoc.differential_verdict(same, same)
    a = safepoc.HttpResult(200, "OK", {}, b"mine", 5)
    b = safepoc.HttpResult(403, "Forbidden", {}, b"", 5)
    assert "enforced" in safepoc.differential_verdict(a, b)


# -- request capture + module (local server) --------------------------------
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"hello {self.path}".encode())


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


def test_send_and_evidence_against_local_server(server):
    plan = VerifyPlan("127.0.0.1", server, "http", "GET", "/ping")
    res = safepoc.send(plan, timeout=3.0)
    assert res.status == 200 and b"hello /ping" in res.body and not res.error
    md = safepoc.evidence_markdown(plan, res)
    assert "PoC evidence" in md and "`200 " in md and "hello /ping" in md


def test_module_runs_scope_gated_and_records_a_finding(server, tmp_path, monkeypatch):
    monkeypatch.setenv("EREBUS_NOTES", str(tmp_path / "notes.md"))
    from erebus.core.framework import Framework
    fw = Framework()
    fw.scope.allow("127.0.0.1")
    fw.op_new("verify-test")
    m = fw.use("auxiliary/verify/safe_poc")
    for k, v in (("RHOST", "127.0.0.1"), ("PORT", str(server)), ("SCHEME", "http"),
                 ("PATH", "/api/v2/users/1001"), ("SEVERITY", "high")):
        m.set_option(k, v)
    fw.run(m, background=True)
    fw.join()
    findings = [dict(r) for r in fw.store.findings()]
    assert any(f["module"] == "verify/safe_poc" and f["host"] == "127.0.0.1"
               for f in findings)
    assert "verified `GET /api/v2/users/1001` on 127.0.0.1" in \
        (tmp_path / "notes.md").read_text()


def test_module_refuses_out_of_scope_target(server):
    from erebus.core.framework import Framework
    from erebus.core.scope import ScopeError
    fw = Framework()                      # deny-all default: nothing allowed
    fw.op_new("verify-test")
    m = fw.use("auxiliary/verify/safe_poc")
    m.set_option("RHOST", "127.0.0.1")
    m.set_option("PORT", str(server))
    with pytest.raises(ScopeError):
        fw.run(m, background=False)
