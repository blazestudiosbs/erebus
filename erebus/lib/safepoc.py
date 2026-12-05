"""Safe proof-of-concept verification primitives.

This is the engine behind the ``auxiliary/verify/safe_poc`` module: it issues a
*minimal, non-destructive, in-scope* HTTP request to demonstrate a finding and captures
redacted evidence for the report. It is deliberately NOT an exploit runner — it will not
spray, fuzz, chain, or run attacker payloads. The envelope it enforces:

* **Read by default.** ``GET``/``HEAD`` are allowed; state-changing methods
  (``POST``/``PUT``/``PATCH``/``DELETE``) require an explicit opt-in *and* are refused
  outright against hosts flagged PCI (bounty RoE: test cards only, never a real
  transaction).
* **Never transmit real card data.** Any Luhn-valid card number that isn't a known
  *test* PAN blocks the request before a byte is sent — this protects PCI RoE and keeps
  the operator from sending a real card by mistake.
* **Redact everything stored.** Secrets (Authorization/Cookie/token/api-key values) and
  card-like numbers are masked in the captured request/response before they are written
  to evidence or notes — nothing sensitive is retained.
* **Tiny and sequential.** One request (two for a differential access-control check);
  the module caps and throttles.

Network I/O takes an injectable ``dial`` (a pivot-/scope-aware socket factory), so the
logic is unit-testable without real sockets and real requests always flow through the
framework's gated dialer.
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field

Dial = Callable[[str, int, float], socket.socket]

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_DEFAULT_HTTPS = {443, 8443, 4443, 9443}
_BODY_CAP = 16384

# Well-known *test* card numbers / BINs published by payment processors (Stripe, Visa,
# Adyen, PayPal, etc.). Sending these is fine; a Luhn-valid number outside this set is
# treated as possibly real and blocks the request.
_TEST_PANS = {
    "4111111111111111", "4242424242424242", "4000000000000002", "4012888888881881",
    "5555555555554444", "5105105105105100", "5200828282828210", "2223003122003222",
    "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
    "3530111333300000", "3566002020360505", "30569309025904", "38520000023237",
}
_TEST_PAN_PREFIXES = ("400000", "424242", "411111", "555555", "510510", "222300")

_SECRET_HEADER = re.compile(r"(?i)^(authorization|cookie|set-cookie|x-api-key|api-key|"
                            r"x-auth-token|proxy-authorization)$")
_SECRET_INLINE = re.compile(
    r"(?i)(authorization|cookie|token|api[_-]?key|secret|password|bearer)"
    r"(\s*[:=]\s*|\s+)([^;\n]+)")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


class PocRefused(Exception):
    """Raised before any byte is sent when a request would break the safety envelope."""


# -- card-data safety -------------------------------------------------------
def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) < 12:
        return False
    checksum = 0
    for i, n in enumerate(reversed(d)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


def is_test_pan(pan: str) -> bool:
    digits = re.sub(r"\D", "", pan)
    return digits in _TEST_PANS or digits.startswith(_TEST_PAN_PREFIXES)


def find_live_pans(*texts: str) -> list[str]:
    """Luhn-valid card numbers in the given texts that are NOT known test PANs."""
    live: list[str] = []
    for text in texts:
        for m in _CARD_RE.finditer(text or ""):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and luhn_ok(digits) and not is_test_pan(digits):
                live.append(digits)
    return live


def _mask_card(m: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
        return m.group(0)          # not actually a card number, leave it
    return "•" * (len(digits) - 4) + digits[-4:]


def redact(text: str) -> str:
    """Mask secrets and card numbers in free text (headers, bodies, snippets)."""
    text = _CARD_RE.sub(_mask_card, text or "")
    text = _SECRET_INLINE.sub(lambda m: f"{m.group(1)}{m.group(2)}‹redacted›", text)
    return text


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        out[k] = "‹redacted›" if _SECRET_HEADER.match(k) else redact(v)
    return out


# -- the request ------------------------------------------------------------
@dataclass
class HttpResult:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    elapsed_ms: int
    error: str = ""


@dataclass
class VerifyPlan:
    host: str
    port: int
    scheme: str                       # "http" | "https"
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


def scheme_for(port: int, override: str = "auto") -> str:
    if override in ("http", "https"):
        return override
    return "https" if port in _DEFAULT_HTTPS else "http"


def ensure_safe(plan: VerifyPlan, *, allow_write: bool, pci_hosts: set[str]) -> None:
    """Raise :class:`PocRefused` if ``plan`` would break the envelope. Call before sending."""
    method = plan.method.upper()
    if method not in READ_METHODS and method not in WRITE_METHODS:
        raise PocRefused(f"method {method!r} is not allowed")
    body_text = plan.body.decode("utf-8", "replace")
    header_text = "\n".join(f"{k}: {v}" for k, v in plan.headers.items())
    live = find_live_pans(plan.path, header_text, body_text)
    if live:
        raise PocRefused(
            "request contains a Luhn-valid card number that is not a known test PAN — "
            "refusing to send (use a processor test card; never a real card)")
    host = plan.host.lower()
    is_pci = any(host == h.lower() or host.endswith("." + h.lower()) for h in pci_hosts)
    if method in WRITE_METHODS:
        if is_pci:
            raise PocRefused(
                f"{method} to PCI host {plan.host!r} is refused — RoE allows test cards "
                "only, never a write/transaction against a payment host")
        if not allow_write:
            raise PocRefused(
                f"{method} is a state-changing method; set ALLOW_WRITE=true to permit it "
                "(only on your own test accounts, never destructive)")


def send(plan: VerifyPlan, *, timeout: float = 8.0, dial: Dial | None = None) -> HttpResult:
    """Issue the single request described by ``plan`` and capture the response.

    Does NOT enforce the envelope — call :func:`ensure_safe` first. ``dial`` (when given)
    routes the socket through the framework's gated dialer."""
    conn: http.client.HTTPConnection
    if plan.scheme == "https":
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(plan.host, plan.port, timeout=timeout, context=ctx)
        if dial is not None:
            conn.sock = ctx.wrap_socket(dial(plan.host, plan.port, timeout),
                                        server_hostname=plan.host)
    else:
        conn = http.client.HTTPConnection(plan.host, plan.port, timeout=timeout)
        if dial is not None:
            conn.sock = dial(plan.host, plan.port, timeout)
    headers = {"User-Agent": "erebus-verify/1 (authorized bug-bounty PoC)", **plan.headers}
    started = time.monotonic()
    try:
        conn.request(plan.method.upper(), plan.path or "/", body=plan.body or None,
                     headers=headers)
        resp = conn.getresponse()
        body = resp.read(_BODY_CAP)
        elapsed = int((time.monotonic() - started) * 1000)
        return HttpResult(resp.status, resp.reason or "", dict(resp.getheaders()),
                          body, elapsed)
    except (OSError, http.client.HTTPException) as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        return HttpResult(0, "", {}, b"", elapsed, error=str(exc))
    finally:
        conn.close()


# -- evidence ---------------------------------------------------------------
def _body_snippet(body: bytes, limit: int = 1200) -> str:
    text = body.decode("utf-8", "replace")
    snippet = redact(text[:limit])
    return snippet + ("\n…(truncated)" if len(text) > limit else "")


def evidence_markdown(plan: VerifyPlan, result: HttpResult, *, label: str = "") -> str:
    """A redacted, report-ready evidence block for one request/response."""
    url = f"{plan.scheme}://{plan.host}:{plan.port}{plan.path or '/'}"
    head = f"### PoC evidence{f' — {label}' if label else ''}"
    lines = [
        head,
        f"- **When:** {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime())}",
        f"- **Target:** `{url}`  (in scope — gated)",
        f"- **Request:** `{plan.method.upper()} {plan.path or '/'}`",
    ]
    rh = redact_headers(plan.headers)
    if rh:
        lines.append("- **Request headers:** " + ", ".join(f"`{k}: {v}`"
                                                            for k, v in rh.items()))
    if plan.body:
        lines.append("- **Request body:**\n\n```\n" +
                     redact(plan.body.decode("utf-8", "replace")[:800]) + "\n```")
    if result.error:
        lines.append(f"- **Result:** no response — {redact(result.error)}")
        return "\n".join(lines) + "\n"
    lines += [
        f"- **Response:** `{result.status} {result.reason}` in {result.elapsed_ms} ms",
    ]
    interesting = {k: v for k, v in result.headers.items()
                   if k.lower() in ("server", "content-type", "content-length",
                                    "location", "www-authenticate", "access-control-allow-origin")}
    if interesting:
        lines.append("- **Response headers:** " +
                     ", ".join(f"`{k}: {redact(v)}`" for k, v in interesting.items()))
    lines.append("- **Response body (redacted snippet):**\n\n```\n" +
                 _body_snippet(result.body) + "\n```")
    return "\n".join(lines) + "\n"


def differential_verdict(a: HttpResult, b: HttpResult) -> str:
    """A one-line read on a two-identity access-control check (own test accounts)."""
    if a.error or b.error:
        return "inconclusive — one identity got no response"
    if a.status == b.status and a.status < 400 and a.body and a.body == b.body:
        return (f"⚠ identical {a.status} body for both identities — possible broken "
                "access control / IDOR (verify the data belongs to identity A, not B)")
    if a.status < 400 <= b.status:
        return (f"expected: identity A got {a.status}, identity B was denied "
                f"({b.status}) — access control appears enforced")
    return (f"differing responses: A={a.status} ({len(a.body)}B), "
            f"B={b.status} ({len(b.body)}B) — inspect to confirm impact")
