"""Find the origin behind a CDN/WAF: fingerprint the front, then test whether the
origin IP answers directly, bypassing it.

For each in-scope host this fingerprints the fronting CDN/WAF from response headers,
resolves the host's IPs, and probes each IP *directly* (connecting to the IP but
presenting the real hostname via SNI + Host). If a direct IP serves the app without the
CDN's markers, the origin is exposed — an attacker reaches it past the WAF and its rate
limits. That's a high-signal, easy-to-confirm bug-bounty finding.

Active but light: one request to the host and one per resolved IP, throttled. Scope-gated
(the gate checks the target before anything connects). Report-only — it flags the exposed
origin, never touches it further. Stdlib only. Module key: ``auxiliary/scanner/origin_intel``.
"""
from __future__ import annotations

import http.client
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

from erebus.core.module_base import Auxiliary, Rank
from erebus.core.options import OptionSpec
from erebus.lib import dns, originintel
from erebus.modules.auxiliary.scanner.portscan import expand_hosts, parse_ports

_UA = "erebus-origin_intel/1"


class OriginIntel(Auxiliary):
    name = "scanner/origin_intel"
    description = ("Fingerprint a host's CDN/WAF and flag origin IPs that answer directly, "
                   "bypassing it (scope-gated, report-only)")
    authors = ["Erebus"]
    references = ["https://developers.cloudflare.com/fundamentals/security/protect-origin/"]
    attack = ["T1595.002", "T1590.002"]
    rank = Rank.NORMAL
    options = [
        OptionSpec("RHOSTS", required=True, kind="cidr",
                   desc="target host(s) / ip / cidr, comma-separated"),
        OptionSpec("PORTS", default="443", kind="string", desc="https port(s) to test"),
        OptionSpec("THREADS", default=8, kind="int", desc="concurrent hosts"),
        OptionSpec("TIMEOUT", default=6.0, kind="float", desc="per-request timeout (s)"),
    ]

    def _req_headers(self, host: str) -> dict[str, str]:
        """Headers for the HEAD probe: the engagement-wide headers (e.g. a bug-bounty
        attribution header the program requires on every request) with our own Host and
        User-Agent layered on top, so they can't be clobbered by a stored header."""
        return {**self.framework.http_headers, "Host": host, "User-Agent": _UA}

    def _probe(self, host: str, connect_to: str, port: int,
               timeout: float) -> tuple[int, dict]:
        """One HTTPS HEAD. ``connect_to`` is the address we open the socket to (the host
        itself for the fronted probe, or a specific IP for a direct probe); the real
        ``host`` is always presented via SNI and the Host header, so a direct-by-IP probe
        reaches the origin as if it were the CDN. Returns (status, headers) or (0, {})."""
        ctx = ssl._create_unverified_context()      # recon: don't fail on cert mismatch
        try:
            raw = self.dial(connect_to, port, timeout)
        except OSError:
            return 0, {}
        conn = http.client.HTTPSConnection(connect_to, port, timeout=timeout, context=ctx)
        try:
            conn.sock = ctx.wrap_socket(raw, server_hostname=host)
            conn.request("HEAD", "/", headers=self._req_headers(host))
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders())
        except (OSError, http.client.HTTPException, ssl.SSLError):
            return 0, {}
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _analyze_host(self, host: str, port: int,
                      timeout: float) -> originintel.OriginReport | None:
        front_status, front_headers = self._probe(host, host, port, timeout)
        if front_status == 0 and not front_headers:
            return None
        ips = [ip for ip in dns.resolve_ips(host) if ip and ip != host]
        direct: dict[str, tuple[int, dict]] = {}
        for ip in ips:
            direct[ip] = self._probe(host, ip, port, timeout)
        return originintel.analyze(host, front_status, front_headers, direct)

    def run(self) -> None:
        hosts = [h for h in expand_hosts(str(self.opt("RHOSTS")))
                 if not _looks_like_ip(h)]        # origin-intel is about named hosts
        ports = parse_ports(str(self.opt("PORTS")))
        threads = int(self.opt("THREADS", 8))        # type: ignore[call-overload]
        timeout = float(self.opt("TIMEOUT", 6.0))    # type: ignore[arg-type]
        if not hosts:
            self.error("give at least one hostname in RHOSTS (origin-intel needs a name, "
                       "not a bare IP)")
            return
        jobs = [(h, p) for h in hosts for p in ports]
        self.info_(f"origin-intel: {len(hosts)} host(s) × {len(ports)} port(s)")
        fronted = exposed = 0

        def work(hp: tuple[str, int]) -> tuple[str, int, originintel.OriginReport | None]:
            h, p = hp
            return h, p, self._analyze_host(h, p, timeout)

        with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
            for fut in as_completed([ex.submit(work, hp) for hp in jobs]):
                h, p, rep = fut.result()
                if rep is None:
                    continue
                if rep.fronted:
                    fronted += 1
                    self.add_service(h, p, proto="tcp", name="https", product=rep.cdn)
                    self.info_(f"{h}: fronted by {rep.cdn}")
                else:
                    self.info_(f"{h}: no CDN/WAF detected")
                if rep.exposed:
                    exposed += 1
                    ev = "; ".join(rep.notes)
                    self.add_finding(
                        h, f"Origin exposure: {h} reachable directly past {rep.cdn} "
                        f"({', '.join(rep.exposed_ips)})",
                        severity="medium", attack="T1590.002", evidence_ref=ev)
                    self.good(f"{h}: ORIGIN EXPOSED → {', '.join(rep.exposed_ips)} "
                              f"(bypasses {rep.cdn})")
        self.info_(f"done: {fronted} host(s) CDN-fronted, {exposed} with an exposed origin")


def _looks_like_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return ":" in host          # ipv6 literal
