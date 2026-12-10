"""Engagement-wide HTTP headers: set once, sent on every outbound request.

Bug-bounty programs (e.g. HackerOne) require an attribution header such as
``X-HackerOne-Handle`` on every request. The Framework stores it and the HTTP
modules merge it into each request; it persists across restarts.
"""
from __future__ import annotations

import socket
import threading

from erebus.console import EreConsole
from erebus.core import events as ev
from erebus.core.framework import Framework


def _capturing_server(received: list[bytes], body: bytes = b"ok") -> socket.socket:
    """A one-shot HTTP/1.0 server that records the raw request bytes it got, so a
    test can assert which headers were sent."""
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


def test_set_http_header_persists_across_restart(tmp_path):
    store = str(tmp_path / "lab.db")
    fw = Framework(store_path=store)
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    assert fw.http_headers == {"X-HackerOne-Handle": "darkl33f1"}

    # a fresh Framework on the same store reads the header back
    fw2 = Framework(store_path=store)
    assert fw2.http_headers.get("X-HackerOne-Handle") == "darkl33f1"

    # clearing one, then all, persists too
    fw2.set_http_header("X-Extra", "v")
    fw2.clear_http_header("X-Extra")
    assert "X-Extra" not in Framework(store_path=store).http_headers
    fw2.clear_http_header()
    assert Framework(store_path=store).http_headers == {}


def test_http_get_sends_engagement_header():
    received: list[bytes] = []
    srv = _capturing_server(received)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    assert received, "server received no request"
    assert b"X-HackerOne-Handle: darkl33f1" in received[0]


def test_http_get_without_header_sends_none():
    received: list[bytes] = []
    srv = _capturing_server(received)
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    m = fw.use("auxiliary/scanner/http_get")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORT", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    assert received
    assert b"X-HackerOne-Handle" not in received[0]


def test_console_header_set_show_clear(capsys):
    fw = Framework()
    con = EreConsole(framework=fw, banner=False)

    con.do_header("set X-HackerOne-Handle darkl33f1")
    assert fw.http_headers == {"X-HackerOne-Handle": "darkl33f1"}

    con.do_header("show")
    out = capsys.readouterr().out
    assert "X-HackerOne-Handle" in out and "darkl33f1" in out

    con.do_header("clear X-HackerOne-Handle")
    assert fw.http_headers == {}


def test_http_probe_sends_engagement_header():
    received: list[bytes] = []
    srv = _capturing_server(received, body=b"<title>x</title>")
    port = srv.getsockname()[1]

    fw = Framework()
    fw.scope.allow("127.0.0.0/8")
    fw.set_http_header("X-HackerOne-Handle", "darkl33f1")
    seen: list[str] = []
    fw.events.subscribe(ev.LOG, lambda e: seen.append(str(e.data.get("msg", ""))))
    m = fw.use("auxiliary/scanner/http_probe")
    m.set_option("RHOSTS", "127.0.0.1")
    m.set_option("PORTS", str(port))
    m.set_option("SCHEME", "http")
    fw.run(m, background=False)

    assert received
    assert b"X-HackerOne-Handle: darkl33f1" in received[0]
