"""Fetch one HTTP(S) path and capture the response body (stdlib only, scope-gated).

Where ``scanner/http_probe`` fingerprints the root and ``scanner/web_content`` maps
*which* paths exist, ``http_get`` pulls back the actual **body** of a single path so
you can read it in-tool — an OIDC discovery document, a ``/health`` payload, an error
page, a leaked config — instead of opening a browser. Read-only: one GET per host,
body truncated to ``MAXBYTES`` (hard-capped), shown inline and stored as evidence
(when an evidence store is configured). It never follows redirects into new hosts and
is gated like every other scan (RHOSTS is scope-checked before it runs).

When the response is a redirect or an auth challenge it surfaces the ``Location`` /
``WWW-Authenticate`` header (and the session-cookie *name*, value redacted) so you can
see where a login portal sends you, and what signs you in, without following the hop —
the single lowest-footprint way to map an identity surface.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from erebus.core.module_base import Auxiliary, Rank
from erebus.core.options import OptionSpec
from erebus.modules.auxiliary.scanner.http_probe import _one, _scheme_for
from erebus.modules.auxiliary.scanner.portscan import expand_hosts

_HARD_CAP = 65536  # never read more than 64 KiB of body, whatever MAXBYTES asks for
_SHOW_LINES = 200  # inline preview: at most this many (wrapped) body lines
_SHOW_COLS = 200   # inline preview: wrap body lines at this many chars


def _charset_of(headers: dict) -> str:
    ctype = str(headers.get("Content-Type") or headers.get("content-type") or "")
    low = ctype.lower()
    if "charset=" in low:
        cs = low.split("charset=", 1)[1].split(";")[0].strip().strip('"')
        if cs:
            return cs
    return "utf-8"


def decode_body(body: bytes, headers: dict) -> str:
    """Best-effort text decode using the Content-Type charset, falling back to utf-8."""
    try:
        return body.decode(_charset_of(headers), "replace")
    except (LookupError, TypeError):
        return body.decode("utf-8", "replace")


def _as_pretty_json(text: str) -> str | None:
    """Pretty-print ``text`` if it parses as a JSON document, else ``None``.

    OIDC discovery docs and JWKS come back as a single minified line, which the inline
    preview would otherwise show only the first ``_SHOW_COLS`` characters of. Expanding
    them to indented, per-field lines makes the whole document readable in-tool. Key
    order is preserved (``issuer`` first, as the server sent it) rather than sorted."""
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, (dict, list)):
        return None  # a bare JSON scalar is already one short line; leave it be
    return json.dumps(obj, indent=2, ensure_ascii=False)


def body_preview_lines(text: str, ctype: str = "", *,
                       max_lines: int = _SHOW_LINES, max_cols: int = _SHOW_COLS) -> list[str]:
    """The decoded body as inline-preview lines.

    JSON is pretty-printed first, so a minified discovery/JWKS document is legible
    instead of a single truncated line. Every line is then *wrapped* to ``max_cols``
    rather than hard-truncated, so no captured bytes vanish silently. The whole preview
    is capped at ``max_lines`` with a trailing marker when there is more (the full body
    is still bounded by MAXBYTES upstream)."""
    if "json" in ctype.lower() or text[:1] in ("{", "["):
        pretty = _as_pretty_json(text)
        if pretty is not None:
            text = pretty

    wrapped: list[str] = []
    for raw in text.splitlines():
        if not raw:
            wrapped.append("")
        else:
            wrapped.extend(raw[i:i + max_cols] for i in range(0, len(raw), max_cols))

    if len(wrapped) <= max_lines:
        return wrapped
    shown = wrapped[:max_lines]
    shown.append(f"… (+{len(wrapped) - max_lines} more preview line(s); capped at {max_lines})")
    return shown


_COOKIE_ATTRS = frozenset({"expires", "path", "domain", "secure", "httponly",
                           "samesite", "max-age"})


def _first_cookie_name(raw: str) -> str:
    """The name of the first ``Set-Cookie`` pair. The value is never parsed, shown or
    stored — only the name, which is what fingerprints the stack (``AUTH_SESSION_ID``,
    ``KEYCLOAK_SESSION``, ``connect.sid``, ``__Host-session`` …)."""
    name = raw.split("=", 1)[0].strip()
    return name if name and name.lower() not in _COOKIE_ATTRS else ""


def notable_headers(status: int, headers: dict) -> list[str]:
    """Identity-recon-relevant response headers, formatted for inline display: the
    redirect target (on a 3xx), the auth challenge, and the session-cookie *name*
    (value redacted). Returns the lines to print; empty when none apply."""
    def h(*names: str) -> str:
        for n in names:
            v = headers.get(n)
            if v:
                return str(v)
        return ""

    out: list[str] = []
    if 300 <= status < 400:
        loc = h("Location", "location")
        if loc:
            out.append(f"-> Location: {loc}")
    chal = h("WWW-Authenticate", "www-authenticate")
    if chal:
        out.append(f"-> WWW-Authenticate: {chal}")
    cookie = h("Set-Cookie", "set-cookie")
    if cookie:
        name = _first_cookie_name(cookie)
        if name:
            out.append(f"-> Set-Cookie: {name}=... (value redacted)")
    return out


class HttpGet(Auxiliary):
    name = "scanner/http_get"
    description = "Fetch one HTTP(S) path and capture the response body (headers + snippet)"
    authors = ["Erebus"]
    references = []
    attack = ["T1595.002"]
    rank = Rank.NORMAL
    options = [
        OptionSpec("RHOSTS", required=True, kind="cidr",
                   desc="target ip / cidr / host(s), comma-separated"),
        OptionSpec("PORT", default=443, kind="int", desc="target port"),
        OptionSpec("PATH", default="/", kind="string", desc="path to GET"),
        OptionSpec("SCHEME", default="auto", kind="string", desc="auto|http|https"),
        OptionSpec("MAXBYTES", default=4096, kind="int",
                   desc="max body bytes to read/show (hard cap 64 KiB)"),
        OptionSpec("THREADS", default=4, kind="int", desc="concurrent requests"),
        OptionSpec("TIMEOUT", default=5.0, kind="float", desc="per-request timeout (s)"),
    ]

    def run(self) -> None:
        hosts = expand_hosts(str(self.opt("RHOSTS")))
        port = int(self.opt("PORT", 443))   # type: ignore[call-overload]
        path = "/" + str(self.opt("PATH", "/")).lstrip("/")
        scheme = _scheme_for(port, str(self.opt("SCHEME", "auto")))
        maxb = max(1, min(int(self.opt("MAXBYTES", 4096)), _HARD_CAP))   # type: ignore[call-overload]
        threads = int(self.opt("THREADS", 4))   # type: ignore[call-overload]
        timeout = float(self.opt("TIMEOUT", 5.0))  # type: ignore[arg-type]
        self.info_(f"GET {path} on {len(hosts)} host(s) :{port} ({scheme}), "
                   f"up to {maxb} body byte(s)")

        hdrs = self.framework.http_headers
        def work(host: str):
            try:
                status, headers, body = _one(host, port, scheme, path, timeout,
                                             dial=self.dial, max_bytes=maxb,
                                             extra_headers=hdrs)
            except Exception:  # noqa: BLE001 - a dead host must not stop the sweep
                return host, None, {}, b""
            return host, status, headers, body

        got = 0
        with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
            for fut in as_completed([ex.submit(work, h) for h in hosts]):
                host, status, headers, body = fut.result()
                url = f"{scheme}://{host}:{port}{path}"
                if status is None:
                    self.warn(f"{url}  no response")
                    continue
                got += 1
                self.add_target(host, "up")
                server = str(headers.get("Server") or headers.get("server") or "")
                ctype = str(headers.get("Content-Type") or headers.get("content-type") or "")
                self.good(f"{status}  {url}  "
                          + "  ".join(x for x in (ctype, server, f"{len(body)}B") if x))
                for line in notable_headers(status, headers):
                    self.info_("  " + line[:_SHOW_COLS])
                text = decode_body(body, headers).strip()
                if text:
                    self.info_("--- body ---")
                    for line in body_preview_lines(text, ctype):
                        self.info_("  " + line)
                    self.info_("--- end ---")
                # persist the full captured body as evidence (sha256 ref); on the Live
                # edition there is no evidence store, so ref is "" and we fall back to url
                safe = f"{host}{path}".replace("/", "_").strip("_") or host
                ref = self.add_evidence(host, body, kind="http_body", name=safe,
                                        note=f"{status} {ctype}".strip())
                sev = "low" if status in (200, 401, 403) else "info"
                self.add_finding(
                    host, f"HTTP body ({status}) {path}" + (f" - {ctype}" if ctype else ""),
                    severity=sev, evidence_ref=ref or url)
        self.info_(f"done: captured {got}/{len(hosts)} response(s)")
