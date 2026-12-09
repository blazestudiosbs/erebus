"""scanner/http_get — captures a single response body, scope-gated."""
from __future__ import annotations

import socket
import threading

import pytest

from erebus.core import events as ev
from erebus.core.framework import Framework
from erebus.core.scope import ScopeError
from erebus.modules.auxiliary.scanner.http_get import decode_body, notable_headers


def _http_server(body: bytes, ctype: str = "application/json") -> socket.socket:
    """A one-shot HTTP/1.0 server that answers any GET with ``body``."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve() -> None:
        try:
            srv.settimeout(3)
            conn, _ = srv.accept()
            conn.recv(4096)
            resp = (
                b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: " + ctype.encode() + b"\r\n"
                b"Server: test-origin/9\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            conn.sendall(resp)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def _http_server_raw(raw: bytes) -> socket.socket:
    """A one-shot HTTP/1.0 server that answers any GET with a caller-supplied raw
    response (so a test can emit an exact status line and header set)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve() -> None:
        try:
            srv.settimeout(3)
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(raw)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def _collect_logs(fw: Framework) -> list[str]:
    msgs: list[str] = []
    fw.events.subscribe(ev.LOG, lambda e: msgs.append(str(e.data.get("msg", ""))))
    return msgs


def test_http_get_captures_body_and_records_finding():
    body = b'{"issuer":"https://id.example.com","jwks_uri":"https://id.example.com/jwks"}'
    srv = _http_server(body)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    logs = _collect_logs(fw)
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    m.set_option("PATH", "/.well-known/openid-configuration")
    fw.run(m, background=False)

    # the body text is shown inline (so you can read it in-tool, no browser)
    joined = "\n".join(logs)
    assert "issuer" in joined and "jwks_uri" in joined
    # a finding is recorded pointing at the path
    findings = [dict(r) for r in fw.store.findings()]
    assert any("/.well-known/openid-configuration" in f["title"] for f in findings)
    assert any(f["severity"] == "low" for f in findings)   # 200 -> low lead
    # the host is now a known target
    assert "127.0.0.1" in [r["host"] for r in fw.store.hosts()]


def test_http_get_maxbytes_truncates_body():
    body = b"A" * 5000
    srv = _http_server(body, ctype="text/plain")
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    logs = _collect_logs(fw)
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    m.set_option("MAXBYTES", "100")
    fw.run(m, background=False)

    # the "good" line reports the body size actually read, which is capped at MAXBYTES
    assert any("100B" in msg for msg in logs)
    assert not any("5000B" in msg for msg in logs)


def test_http_get_is_scope_gated():
    fw = Framework()
    fw.scope.allow("10.0.0.0/8")          # 127.* is NOT allowed
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    with pytest.raises(ScopeError):
        fw.run(m, background=False)


def test_decode_body_honours_charset():
    assert decode_body(b"caf\xe9", {"Content-Type": "text/plain; charset=latin-1"}) == "café"
    # unknown charset falls back to utf-8 (replacement, never raises)
    assert "x" in decode_body(b"x", {"Content-Type": "text/plain; charset=bogus-xyz"})


def test_notable_headers_surfaces_redirect_and_redacts_cookie():
    lines = notable_headers(302, {
        "Location": "https://login.example.com/authorize?client_id=abc",
        "Set-Cookie": "AUTH_SESSION_ID=deadbeefsecret; Path=/; HttpOnly; Secure",
    })
    joined = "\n".join(lines)
    assert "-> Location: https://login.example.com/authorize?client_id=abc" in lines
    # the cookie NAME fingerprints the IdP stack; its value must never be shown
    assert "AUTH_SESSION_ID" in joined
    assert "deadbeefsecret" not in joined
    assert "(value redacted)" in joined


def test_notable_headers_surfaces_auth_challenge():
    lines = notable_headers(
        401, {"WWW-Authenticate": 'Bearer realm="https://id.example.com/realms/corp"'})
    assert any("WWW-Authenticate" in x and "realms/corp" in x for x in lines)


def test_notable_headers_location_only_on_redirect():
    # Location is a redirect signal — ignore it on a 200 (and stay quiet with nothing notable)
    assert notable_headers(200, {"Location": "/elsewhere"}) == []
    assert notable_headers(200, {"Content-Type": "text/html", "Server": "nginx"}) == []
    # but a 200 that plants a session cookie still names it (login landing pages do)
    assert notable_headers(200, {"Set-Cookie": "connect.sid=s%3Axyz; Path=/"}) == [
        "-> Set-Cookie: connect.sid=... (value redacted)"]


def test_http_get_surfaces_redirect_location_live():
    raw = (b"HTTP/1.0 302 Found\r\n"
           b"Location: https://id.example.com/authorize?client_id=portal\r\n"
           b"Set-Cookie: AUTH_SESSION_ID=topsecretvalue; Path=/; HttpOnly\r\n"
           b"Content-Length: 0\r\n\r\n")
    srv = _http_server_raw(raw)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    logs = _collect_logs(fw)
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    joined = "\n".join(logs)
    assert "id.example.com/authorize?client_id=portal" in joined   # redirect target shown
    assert "AUTH_SESSION_ID" in joined                             # cookie name shown
    assert "topsecretvalue" not in joined                          # value redacted end to end
