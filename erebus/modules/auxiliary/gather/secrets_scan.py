"""Scan JS / HAR / saved files for leaked credentials (passive, scope-aware, report-only).

Leaked keys in front-end JavaScript or API responses are common, easy-to-confirm,
high-severity bug-bounty findings. This flags them and records a finding per secret —
with the value **redacted** (kind + masked snippet), so the op report never itself leaks
what it found. Feed it a browser HAR (scans every response body **and every WebSocket frame** —
the real API traffic on a WS-heavy app — tagging each hit to the host it came from)
or a saved .js/text file, or point URL at a live JS bundle.

Scope-aware: a HAR is full of third-party responses, so a secret on an out-of-scope host
is flagged and **not** recorded as your finding. Offline unless URL is set. No key needed.
Module key: ``auxiliary/gather/secrets_scan``.
"""
from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import urlsplit

from erebus.connectors.base import USER_AGENT, urllib_transport
from erebus.core import events as ev
from erebus.core.module_base import Auxiliary, Rank
from erebus.core.options import OptionSpec
from erebus.lib import harws
from erebus.lib.secretscan import SecretHit, scan_text

_MAX_BYTES = 16 * 1024 * 1024    # don't slurp an unbounded file into memory


class SecretsScan(Auxiliary):
    name = "gather/secrets_scan"
    description = "Scan JS/HAR/files for leaked credentials (redacted, scope-aware, offline)"
    authors = ["Erebus"]
    references = ["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"]
    attack = ["T1552.001"]
    rank = Rank.NORMAL
    options = [
        OptionSpec("SOURCE", default="", kind="file", desc="a .har, .js or text file to scan"),
        OptionSpec("URL", default="", kind="string", desc="a JS/text URL to fetch and scan"),
        OptionSpec("HOST", default="secrets-scan", kind="string",
                   desc="host to tag findings to when SOURCE isn't a HAR"),
    ]

    def _should_record(self, host: str) -> tuple[bool, str]:
        """Skip a host only when an engagement is active and it's out of scope, or it's
        explicitly excluded. With no allowlist configured (ad-hoc scan) everything records."""
        classify = getattr(self.framework.scope, "classify", None)
        status = str(classify(host)) if callable(classify) else "off"
        if status == "excluded":
            return False, status
        if status == "out":
            has_allowlist = any(not r.startswith("!") for r in self.framework.scope.show())
            return (not has_allowlist), status
        return True, status

    def _record(self, host: str, hits: list[SecretHit], where: str) -> int:
        """Record hits as findings (scope-aware); return how many were recorded."""
        ok, status = self._should_record(host)
        if not ok:
            if hits:
                self.warn(f"{host}: {len(hits)} secret(s) — out of scope ({status}), not recorded")
            return 0
        n = 0
        for h in hits:
            self.add_finding(
                host, f"Possible {h.kind} leaked ({h.redacted})",
                severity=h.severity, attack="T1552.001",
                evidence_ref=f"{where}: {h.context}")
            self.good(f"{host}  {h.severity:6} {h.kind}  {h.redacted}  [{where}]")
            n += 1
        return n

    def _scan_har(self, data: Any) -> tuple[int, int]:
        """Scan each HAR response body, tagging hits to the host that served them."""
        entries = (data.get("log") or {}).get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return 0, 0
        recorded = skipped = 0
        for i, e in enumerate(entries, 1):
            if not isinstance(e, dict):
                continue
            host = (urlsplit(str((e.get("request") or {}).get("url") or "")).hostname or "").lower()
            content = (e.get("response") or {}).get("content") or {}
            body = str(content.get("text") or "")
            if body and str(content.get("encoding") or "") == "base64":
                try:
                    body = base64.b64decode(body).decode("utf-8", "replace")
                except (ValueError, UnicodeDecodeError):
                    body = ""
            if host and body:
                hits = scan_text(body)
                if hits:
                    got = self._record(host, hits, "HAR response")
                    recorded += got
                    skipped += 0 if got else 1
            # WebSocket frames: the real API traffic on a WS-heavy app (and any token
            # riding in it) lives here, not in response.content.
            if host:
                for frame in harws.ws_frames(e):
                    text = frame.get("text") or ""
                    hits = scan_text(text) if text else []
                    if not hits:
                        continue
                    got = self._record(host, hits, f"HAR WS {frame['direction']}")
                    recorded += got
                    skipped += 0 if got else 1
            self.emit(ev.MODULE_PROGRESS, done=i, total=len(entries))
        return recorded, skipped

    def _fetch(self, url: str) -> str:
        transport = self.framework.http_transport or urllib_transport
        try:
            status, body = transport(url, {"User-Agent": USER_AGENT}, 15.0)
        except OSError as exc:
            self.error(f"fetch {url} failed: {exc}")
            return ""
        if status != 200:
            self.warn(f"{url} returned HTTP {status}")
            return ""
        return body.decode("utf-8", "replace")

    def run(self) -> None:
        source = str(self.opt("SOURCE") or "").strip()
        url = str(self.opt("URL") or "").strip()
        if not source and not url:
            self.error("set SOURCE (a .har/.js/text file) or URL (a JS bundle to fetch)")
            return

        total = 0
        if url:
            host = (urlsplit(url).hostname or str(self.opt("HOST"))).lower()
            text = self._fetch(url)
            if text:
                total += self._record(host, scan_text(text), url)

        if source:
            try:
                raw = open(source, encoding="utf-8", errors="replace").read(_MAX_BYTES)
            except OSError as exc:
                self.error(f"cannot read {source}: {exc}")
                return
            data = None
            if raw.lstrip()[:1] in ("{", "["):
                try:
                    data = json.loads(raw)
                except ValueError:
                    data = None
            if isinstance(data, dict) and "log" in data:        # a HAR export
                rec, skip = self._scan_har(data)
                total += rec
                tail = f", {skip} out-of-scope host(s) skipped" if skip else ""
                self.info_(f"HAR scan: {rec} secret finding(s){tail}")
            else:                                                # a plain JS/text file
                total += self._record(str(self.opt("HOST")), scan_text(raw), source)

        if total:
            self.info_(f"recorded {total} secret finding(s) — review and verify each before "
                       "reporting")
        else:
            self.info_("no secrets found")
