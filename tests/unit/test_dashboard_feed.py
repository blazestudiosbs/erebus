"""Live-feed resilience: the server keepalive ping on idle, and the dashboard's
reconnect wiring (handler-detach on close, heartbeat watchdog, ping handling,
tab/network reconnect). The dashboard half reads the single-file HTML as text."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

DASH = Path(__file__).resolve().parents[2] / "erebus" / "rpc" / "dashboard.html"


def _html() -> str:
    return DASH.read_text(encoding="utf-8")


# --- server keepalive ------------------------------------------------------

def test_ws_sends_keepalive_ping_on_idle(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from erebus.core.framework import Framework
    from erebus.rpc import server

    monkeypatch.setattr(server, "_STREAM_PING_SECONDS", 0.05)   # ping almost immediately
    app = server.create_app(Framework(), token="tok")
    with TestClient(app) as client, client.websocket_connect("/ws/events?token=tok") as ws:
        assert ws.receive_json()["type"] == "graph.snapshot"
        # no events published -> the next frame must be a keepalive ping
        assert ws.receive_json() == {"type": "ping"}


def test_sse_handler_emits_ping_as_data():
    # the SSE path pings on idle too, delivered as a data frame (so the client watchdog
    # sees it, not a bare comment). Asserted on the source to avoid streaming an infinite
    # generator through the sync test client.
    src = (Path(__file__).resolve().parents[2] / "erebus" / "rpc" / "server.py").read_text()
    assert '_STREAM_PING_SECONDS' in src
    assert src.count('msg = {"type": "ping"}') >= 2         # WS and SSE both ping


# --- dashboard reconnect wiring -------------------------------------------

def test_feed_detaches_handlers_before_close():
    html = _html()
    # the reconnect-button race fix: handlers are nulled before a socket is closed
    assert "function detach(s){" in html
    assert "function killStreams(" in html
    # the reconnect button and tryLive both go through killStreams (not a bare ws.close())
    assert "killStreams(); tryLive();" in html
    assert "function tryLive(){ closing=false; killStreams();" in html


def test_feed_has_heartbeat_watchdog():
    html = _html()
    assert "function startHeartbeat(" in html
    assert "Date.now()-lastMsg>50000" in html        # stale-socket threshold
    assert "startHeartbeat();" in html               # armed on connect


def test_feed_handles_ping_without_activity_row():
    html = _html()
    # a keepalive ping updates liveness but must not create an activity row
    assert "lastMsg=Date.now();" in html
    assert "if(m.type==='ping'){ return; }" in html


def test_feed_reconnects_on_refocus_and_network():
    html = _html()
    assert "visibilitychange" in html and "addEventListener('online'" in html


def test_feed_inline_js_still_parses():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    m = re.search(r"<script>\n(.*?)\n</script>", _html(), re.S)
    assert m, "inline <script> block not found"
    tmp = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8")
    try:
        tmp.write(m.group(1))
        tmp.close()
        res = subprocess.run([node, "--check", tmp.name], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
    finally:
        os.unlink(tmp.name)
