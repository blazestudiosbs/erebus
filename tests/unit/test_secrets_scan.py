"""Secret scanning: pattern detection + redaction (pure), and a scope-aware module run
over a HAR / file / URL that records redacted findings and skips out-of-scope hosts."""
from __future__ import annotations

import json

from erebus.core.framework import Framework
from erebus.lib.secretscan import scan_text

_AWS = "AKIAIOSFODNN7EXAMPLE"
_GOOGLE = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
_JS = (
    f"const k='{_AWS}';\n"
    f"var g = \"{_GOOGLE}\";\n"
    "apiKey: 'realLookingSecret1234'\n"
    "token: 'your-api-key-here'\n"       # placeholder -> ignored
)


# --- pure scanner ----------------------------------------------------------

def test_scan_finds_and_redacts():
    hits = scan_text(_JS)
    kinds = {h.kind for h in hits}
    assert "AWS access key id" in kinds and "Google API key" in kinds
    assert "Hardcoded secret" in kinds                 # realLookingSecret1234
    # the raw secrets never appear in the output (redaction holds)
    blob = json.dumps([(h.kind, h.redacted, h.context) for h in hits])
    assert _AWS not in blob and _GOOGLE not in blob and "realLookingSecret1234" not in blob


def test_scan_skips_placeholders_and_empty():
    assert scan_text("token = 'your-api-key-here'") == []
    assert scan_text("password: 'changeme'") == []
    assert scan_text("") == []


def test_generic_not_duplicated_when_named_matches():
    # the AIza key sits in an apiKey= assignment; it must report once (Google API key),
    # not also as a generic "Hardcoded secret"
    hits = scan_text(f"apiKey: '{_GOOGLE}'")
    assert [h.kind for h in hits] == ["Google API key"]


# --- module run (scope-aware) ----------------------------------------------

def test_module_scans_js_file(tmp_path):
    f = tmp_path / "bundle.js"
    f.write_text(_JS)
    fw = Framework()
    m = fw.use("auxiliary/gather/secrets_scan")
    m.set_option("SOURCE", str(f))
    m.set_option("HOST", "app.example.com")
    fw.run(m, background=False)
    finds = [dict(x) for x in fw.store.findings()]
    assert finds and all(f["host"] == "app.example.com" for f in finds)
    assert any("AWS access key id" in f["title"] for f in finds)
    assert all(_AWS not in (f.get("evidence_ref") or "") for f in finds)   # redacted


def test_module_har_is_scope_aware(tmp_path):
    har = {"log": {"entries": [
        {"request": {"url": "https://app.example.com/main.js"},
         "response": {"content": {"text": f"var k='{_AWS}';", "mimeType": "text/javascript"}}},
        {"request": {"url": "https://cdn.thirdparty.net/x.js"},
         "response": {"content": {"text": f"var k='{_GOOGLE}';"}}},
    ]}}
    f = tmp_path / "cap.har"
    f.write_text(json.dumps(har))
    fw = Framework()
    fw.scope.allow("*.example.com")                    # third-party is out of scope
    m = fw.use("auxiliary/gather/secrets_scan")
    m.set_option("SOURCE", str(f))
    fw.run(m, background=False)
    hosts = {dict(x)["host"] for x in fw.store.findings()}
    assert "app.example.com" in hosts
    assert "cdn.thirdparty.net" not in hosts           # out-of-scope leak not recorded


def test_module_fetches_url(monkeypatch):
    fw = Framework()
    fw.http_transport = lambda url, headers, timeout: (200, f"key='{_AWS}'".encode())
    m = fw.use("auxiliary/gather/secrets_scan")
    m.set_option("URL", "https://app.example.com/app.js")
    fw.run(m, background=False)
    finds = [dict(x) for x in fw.store.findings()]
    assert any(f["host"] == "app.example.com" and "AWS" in f["title"] for f in finds)


def test_module_needs_a_source():
    fw = Framework()
    m = fw.use("auxiliary/gather/secrets_scan")
    fw.run(m, background=False)             # no SOURCE/URL -> graceful no-op
    assert not fw.store.findings()
