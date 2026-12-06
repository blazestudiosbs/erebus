"""scanner/http_get — captures a single response body, scope-gated."""
from __future__ import annotations

import socket
import threading

import pytest

from erebus.core import events as ev
from erebus.core.framework import Framework
from erebus.core.scope import ScopeError
from erebus.modules.auxiliary.scanner.http_get import decode_body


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
