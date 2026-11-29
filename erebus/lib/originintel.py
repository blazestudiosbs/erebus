"""CDN/WAF fingerprinting and origin-exposure detection (pure decision logic).

An app behind a CDN/WAF (Cloudflare, Akamai, Fastly, CloudFront…) is only as protected
as its weakest path to the origin. If the origin server also answers *directly* by IP —
serving the same app without the CDN in front — an attacker reaches it past the WAF, past
rate-limits, past the edge. That direct origin is a high-value recon finding (you already
hit one: ``ct.deriv.com`` answering straight from nginx).

This is the decision half: ``identify_cdn`` reads response headers and names the fronting
CDN/WAF from well-known markers; ``origin_exposed`` decides whether a direct-by-IP response
has slipped past that front; ``analyze`` combines a fronted probe with per-IP direct probes
into an ``OriginReport``. Pure and stdlib-only — the module feeds it real HTTP responses,
the tests feed it synthetic ones. It flags exposure; it never exploits it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# (header name, value substring or "" for presence-only, CDN/WAF name). Checked in order;
# a header's value is matched case-insensitively. Presence-only markers are the strongest.
_CDN_MARKERS: list[tuple[str, str, str]] = [
    ("cf-ray", "", "Cloudflare"),
    ("cf-cache-status", "", "Cloudflare"),
    ("server", "cloudflare", "Cloudflare"),
    ("x-amz-cf-id", "", "CloudFront"),
    ("x-amz-cf-pop", "", "CloudFront"),
    ("server", "cloudfront", "CloudFront"),
    ("x-fastly-request-id", "", "Fastly"),
    ("server", "fastly", "Fastly"),
    ("x-akamai-transformed", "", "Akamai"),
    ("x-akamai-request-id", "", "Akamai"),
    ("server", "akamaighost", "Akamai"),
    ("x-sucuri-id", "", "Sucuri"),
    ("x-sucuri-cache", "", "Sucuri"),
    ("x-iinfo", "", "Imperva Incapsula"),
    ("x-cdn", "incapsula", "Imperva Incapsula"),
    ("x-azure-ref", "", "Azure Front Door"),
    ("x-msedge-ref", "", "Azure Front Door"),
    ("server", "ecacc", "Edgecast"),
    ("server", "ecs", "Edgecast"),
    ("x-cache", "cloudfront", "CloudFront"),
    ("x-served-by", "cache-", "Fastly"),
    ("server", "sucuri", "Sucuri"),
    ("x-cdn", "", "a CDN"),               # generic fallback: some CDN announced itself
]


def _lower_headers(headers: dict) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def identify_cdn(headers: dict) -> str:
    """Name the fronting CDN/WAF from response headers, or "" if none is apparent."""
    h = _lower_headers(headers)
    for name, needle, cdn in _CDN_MARKERS:
        if name not in h:
            continue
        if not needle or needle in h[name].lower():
            return cdn
    return ""


def origin_exposed(front_cdn: str, direct_status: int, direct_headers: dict) -> bool:
    """True when a direct-by-IP response has bypassed the CDN that fronts the host.

    Requires that the host is CDN-fronted (``front_cdn``), that the direct IP actually
    answered with an app-like status (200–499, not a dead port or 5xx error page), and
    that the direct response shows no CDN markers — i.e. it is the origin itself, not the
    same edge answered by IP."""
    if not front_cdn:
        return False
    if not (200 <= int(direct_status or 0) < 500):
        return False
    return identify_cdn(direct_headers) == ""


@dataclass
class OriginReport:
    host: str
    cdn: str = ""                                      # fronting CDN/WAF, "" if none
    exposed_ips: list[str] = field(default_factory=list)   # IPs that bypass the CDN
    checked_ips: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def fronted(self) -> bool:
        return bool(self.cdn)

    @property
    def exposed(self) -> bool:
        return bool(self.exposed_ips)


def analyze(host: str, front_status: int, front_headers: dict,
            direct_by_ip: dict[str, tuple[int, dict]]) -> OriginReport:
    """Combine the fronted probe (by hostname) with direct-by-IP probes into a report."""
    cdn = identify_cdn(front_headers)
    rep = OriginReport(host=host, cdn=cdn, checked_ips=sorted(direct_by_ip))
    if cdn:
        rep.notes.append(f"{host} is fronted by {cdn} (status {front_status}).")
    else:
        rep.notes.append(f"No CDN/WAF detected in front of {host} (status {front_status}).")
    for ip in sorted(direct_by_ip):
        status, headers = direct_by_ip[ip]
        if origin_exposed(cdn, status, headers):
            rep.exposed_ips.append(ip)
            server = _lower_headers(headers).get("server", "")
            rep.notes.append(
                f"{ip} serves {host} directly (status {status}"
                + (f", Server: {server}" if server else "") + f") — bypasses {cdn}.")
    return rep
