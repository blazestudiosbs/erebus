"""Engagement-wide headers reach the *scanning* modules too, not just http_get/probe.

A bug-bounty program (e.g. HackerOne) requires an attribution header on EVERY
request. These tests pin that web_content, http_headers, origin_intel and the
nuclei subprocess all carry ``framework.http_headers``.
"""
from __future__ import annotations

import socket
import threading

from erebus.core.framework import Framework


def _capturing_server(received: list[bytes], body: bytes = b"ok") -> socket.socket:
    """One-shot HTTP/1.0 server recording the raw request bytes it received."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve() -> None:
        try:
            srv.settimeout(3)
            conn, _ = srv.accept()
            received.append(conn.recv(4096))
            conn.sendall(
                b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def test_web_content_sends_engagement_header(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n")                       # single path -> one request
    received: list[bytes] = []
    srv = _capturing_server(received)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/web_content")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    m.set_option("WORDLIST", str(wl))
    m.set_option("THREADS", "1")
    fw.run(m, background=False)

    assert received, "server received no request"
    assert b"X-HackerOne-Handle: darkl33f1" in received[0]
    assert b"GET /admin " in received[0]


def test_http_headers_scanner_sends_engagement_header():
    received: list[bytes] = []
    srv = _capturing_server(received)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/http_headers")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORTS", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    assert received
    assert b"X-HackerOne-Handle: darkl33f1" in received[0]


def test_http_headers_scanner_without_header_sends_none():
    received: list[bytes] = []
    srv = _capturing_server(received)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    m = fw.use("auxiliary/scanner/http_headers")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORTS", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    assert received
    assert b"X-HackerOne-Handle" not in received[0]


def test_origin_intel_probe_headers_include_engagement_header():
    fw = Framework()
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/origin_intel")
    h = m._req_headers("app.example.com")
    assert h["X-HackerOne-Handle"] == "darkl33f1"
    assert h["Host"] == "app.example.com"            # our Host/UA are always present
    assert "User-Agent" in h


def test_origin_intel_stored_header_cannot_override_host():
    # a stored header named Host must not clobber the real target host on the probe
    fw = Framework()
    fw.set_http_header("Host", "attacker.example")
    m = fw.use("auxiliary/scanner/origin_intel")
    assert m._req_headers("real.example.com")["Host"] == "real.example.com"


def test_nuclei_passes_engagement_header_via_dash_H(monkeypatch):
    from erebus.lib import tools

    captured: dict[str, list[str]] = {}

    class _Result:
        rc = 0
        stdout = ""
        stderr = ""

    def fake_stream(argv, on_line, timeout=0):   # noqa: ANN001
        captured["argv"] = list(argv)
        return _Result()

    monkeypatch.setattr(tools, "run_tool_stream", fake_stream)

    fw = Framework()
    fw.scope.allow("example.com")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/nuclei")
    m.set_option("RHOST", "example.com")
    fw.run(m, background=False)

    argv = captured.get("argv", [])
    assert "-H" in argv
    i = argv.index("-H")
    assert argv[i + 1] == "X-HackerOne-Handle: darkl33f1"


def test_nuclei_does_not_duplicate_header_already_in_args(monkeypatch):
    from erebus.lib import tools

    captured: dict[str, list[str]] = {}

    class _Result:
        rc = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(tools, "run_tool_stream",
                        lambda argv, on_line, timeout=0: (
                            captured.__setitem__("argv", list(argv)) or _Result()))

    fw = Framework()
    fw.scope.allow("example.com")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/nuclei")
    m.set_option("RHOST", "example.com")
    m.set_option("ARGS", '-H "X-HackerOne-Handle: custom"')   # operator set it by hand
    fw.run(m, background=False)

    argv = captured.get("argv", [])
    # the engagement header is NOT auto-added a second time
    assert argv.count("X-HackerOne-Handle: darkl33f1") == 0
    assert "custom" in " ".join(argv)
