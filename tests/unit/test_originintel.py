"""CDN/WAF fingerprinting + origin-exposure detection: the pure decision logic and the
module run (fronted probe + direct-by-IP probes stubbed, so it stays offline)."""
from __future__ import annotations

import erebus.lib.dns as dnsmod
from erebus.core.framework import Framework
from erebus.lib import originintel as oi
from erebus.modules.auxiliary.scanner import origin_intel as mod

# --- identify_cdn ----------------------------------------------------------

def test_identify_cdn_markers():
    assert oi.identify_cdn({"CF-RAY": "abc", "Server": "cloudflare"}) == "Cloudflare"
    assert oi.identify_cdn({"X-Amz-Cf-Id": "x"}) == "CloudFront"
    assert oi.identify_cdn({"X-Fastly-Request-ID": "x"}) == "Fastly"
    assert oi.identify_cdn({"Server": "AkamaiGHost"}) == "Akamai"
    assert oi.identify_cdn({"X-Iinfo": "x"}) == "Imperva Incapsula"
    assert oi.identify_cdn({"Server": "nginx"}) == ""          # a plain origin


def test_origin_exposed_logic():
    # fronted by Cloudflare, a direct IP answers 200 as bare nginx -> exposed
    assert oi.origin_exposed("Cloudflare", 200, {"Server": "nginx"}) is True
    # direct IP still shows Cloudflare markers -> it's the edge, not the origin
    assert oi.origin_exposed("Cloudflare", 200, {"cf-ray": "y"}) is False
    # dead/5xx direct response -> not exposure
    assert oi.origin_exposed("Cloudflare", 502, {"Server": "nginx"}) is False
    assert oi.origin_exposed("Cloudflare", 0, {}) is False
    # host isn't fronted at all -> nothing to bypass
    assert oi.origin_exposed("", 200, {"Server": "nginx"}) is False


def test_analyze_reports_exposure():
    rep = oi.analyze(
        "app.example.com", 403, {"server": "cloudflare", "cf-ray": "z"},
        {"203.0.113.9": (200, {"Server": "nginx"}),            # exposed origin
         "203.0.113.10": (200, {"cf-ray": "q"})})              # still the edge
    assert rep.cdn == "Cloudflare" and rep.fronted
    assert rep.exposed and rep.exposed_ips == ["203.0.113.9"]
    assert any("bypasses Cloudflare" in n for n in rep.notes)


def test_analyze_no_cdn():
    rep = oi.analyze("plain.example.com", 200, {"server": "nginx"},
                     {"203.0.113.5": (200, {"server": "nginx"})})
    assert not rep.fronted and not rep.exposed
    assert "No CDN/WAF detected" in rep.notes[0]


# --- module ----------------------------------------------------------------

def test_module_flags_exposed_origin(monkeypatch):
    fw = Framework()
    fw.scope.allow("*.example.com")
    monkeypatch.setattr(dnsmod, "resolve_ips", lambda h: ["203.0.113.9"])

    # fronted probe (connect_to == host) looks like Cloudflare; the IP is bare nginx
    def fake_probe(self, host, connect_to, port, timeout):
        if connect_to == host:
            return 403, {"Server": "cloudflare", "cf-ray": "abc"}
        return 200, {"Server": "nginx"}
    monkeypatch.setattr(mod.OriginIntel, "_probe", fake_probe)

    m = fw.use("auxiliary/scanner/origin_intel")
    m.set_option("RHOSTS", "app.example.com")
    fw.run(m, background=False)

    finds = [dict(x) for x in fw.store.findings()]
    assert any("Origin exposure" in f["title"] and "203.0.113.9" in f["title"] for f in finds)
    svc = [dict(x) for x in fw.store.services()]
    assert any(s["product"] == "Cloudflare" for s in svc)      # CDN recorded as the service


def test_module_quiet_when_origin_is_edge(monkeypatch):
    fw = Framework()
    fw.scope.allow("*.example.com")
    monkeypatch.setattr(dnsmod, "resolve_ips", lambda h: ["203.0.113.9"])
    # both the hostname and the IP answer as the CDN edge -> no exposure
    monkeypatch.setattr(mod.OriginIntel, "_probe",
                        lambda self, host, connect_to, port, timeout: (200, {"cf-ray": "x"}))
    m = fw.use("auxiliary/scanner/origin_intel")
    m.set_option("RHOSTS", "app.example.com")
    fw.run(m, background=False)
    assert not any("Origin exposure" in dict(f)["title"] for f in fw.store.findings())


def test_module_rejects_bare_ip(monkeypatch, capsys):
    fw = Framework()
    fw.scope.allow("203.0.113.0/24")
    m = fw.use("auxiliary/scanner/origin_intel")
    m.set_option("RHOSTS", "203.0.113.9")
    # no network: a bare IP has no name to front, so the module should refuse cleanly
    monkeypatch.setattr(mod.OriginIntel, "_probe",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("probed!")))
    fw.run(m, background=False)
    # the module logs the refusal via the event bus; just assert it recorded nothing
    assert not fw.store.findings() and not fw.store.services()


def test_module_scope_gated():
    import pytest

    from erebus.core.scope import ScopeError
    fw = Framework()
    fw.scope.allow("*.example.com")
    m = fw.use("auxiliary/scanner/origin_intel")
    m.set_option("RHOSTS", "evil.other.com")       # out of scope
    with pytest.raises(ScopeError):
        fw.run(m, background=False)
