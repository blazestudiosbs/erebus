"""scanner/http_get — captures a single response body, scope-gated."""
from __future__ import annotations

import socket
import threading

import pytest

from erebus.core import events as ev
from erebus.core.framework import Framework
from erebus.core.scope import ScopeError
from erebus.modules.auxiliary.scanner.http_get import (
    body_preview_lines,
    decode_body,
    notable_headers,
)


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


def test_body_preview_pretty_prints_minified_json():
    # a real OIDC discovery doc comes back as one long minified line; the preview must
    # expand it so every endpoint is visible, not just the first ~200 chars.
    base = "https://id.example.com/auth/realms/acme.com"
    doc = (
        '{"issuer":"' + base + '",'
        '"authorization_endpoint":"' + base + '/protocol/openid-connect/auth",'
        '"token_endpoint":"' + base + '/protocol/openid-connect/token",'
        '"jwks_uri":"' + base + '/protocol/openid-connect/certs",'
        '"registration_endpoint":"' + base + '/clients-registrations/openid-connect",'
        '"grant_types_supported":["authorization_code","refresh_token","password"]}'
    )
    lines = body_preview_lines(doc, "application/json;charset=UTF-8")
    # one minified line became many readable lines
    assert len(lines) > 5
    # a field that lived far past column 200 of the minified line is now visible…
    assert any("registration_endpoint" in ln for ln in lines)
    assert any("/clients-registrations/openid-connect" in ln for ln in lines)
    # …and the array is expanded element-per-line (so you can read grant types)
    assert any('"password"' in ln for ln in lines)
    # nothing silently dropped: re-parsing the joined preview yields the same object
    import json as _json
    reparsed = _json.loads("\n".join(lines))
    assert reparsed["token_endpoint"] == base + "/protocol/openid-connect/token"


def test_body_preview_wraps_long_non_json_line_without_dropping():
    long_line = "Z" * 650          # one 650-char line, not JSON
    lines = body_preview_lines(long_line, "text/plain")
    assert all(len(ln) <= 200 for ln in lines)        # wrapped, never over the column cap
    assert "".join(lines) == long_line                # and nothing lost


def test_body_preview_falls_back_when_json_is_invalid():
    # looks like JSON (leading brace) but is truncated/broken — must not raise, just wrap
    broken = '{"issuer":"https://id.example.com","authorization_endpoint":"https://id.exam'
    lines = body_preview_lines(broken, "application/json")
    assert lines and "".join(lines) == broken


def test_body_preview_caps_lines_with_marker():
    many = "\n".join(f"line{i}" for i in range(500))
    lines = body_preview_lines(many, "text/plain", max_lines=40)
    assert len(lines) == 41                            # 40 + the marker
    assert "more preview line(s)" in lines[-1]


def test_http_get_shows_deep_json_field_inline():
    # end to end: a minified discovery doc served on one line is readable in the logs,
    # including a field that sits well beyond column 200 of the raw line.
    base = b"https://id.example.com/auth/realms/acme.com"
    body = (b'{"issuer":"' + base + b'","authorization_endpoint":"' + base +
            b'/auth","token_endpoint":"' + base + b'/token","jwks_uri":"' + base +
            b'/certs","end_session_endpoint":"' + base + b'/logout"}')
    srv = _http_server(body, ctype="application/json;charset=UTF-8")
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    logs = _collect_logs(fw)
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    m.set_option("MAXBYTES", "16384")
    m.set_option("PATH", "/.well-known/openid-configuration")
    fw.run(m, background=False)

    joined = "\n".join(logs)
    assert "end_session_endpoint" in joined            # the last field is visible, not truncated
    assert "/logout" in joined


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
