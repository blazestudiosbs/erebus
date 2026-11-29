"""WebSocket frames in a HAR: pure extraction, the secrets scanner reading WS frames
(scope-aware, redacted), and the HAR importer recording WS endpoints without payloads."""
from __future__ import annotations

import json

from erebus.core.framework import Framework
from erebus.lib import harws

_AWS = "AKIAIOSFODNN7EXAMPLE"


def _ws_entry(url: str, frames: list[dict]) -> dict:
    return {"request": {"url": url}, "response": {"content": {}},
            "_webSocketMessages": frames}


# --- pure lib --------------------------------------------------------------

def test_ws_frames_normalise_direction():
    e = _ws_entry("wss://ws.example.com/ws", [
        {"type": "send", "opcode": 1, "data": '{"authorize":"x"}'},
        {"type": "receive", "opcode": 1, "data": '{"balance":10}'},
    ])
    frames = harws.ws_frames(e)
    assert [f["direction"] for f in frames] == ["send", "receive"]
    assert frames[0]["text"] == '{"authorize":"x"}'


def test_is_websocket_detects_scheme_and_frames():
    assert harws.is_websocket(_ws_entry("wss://a.example.com/ws", []))   # wss scheme
    assert harws.is_websocket({"request": {"url": "https://a/x"},
                               "_webSocketMessages": [{"type": "send", "data": "{}"}]})
    assert not harws.is_websocket({"request": {"url": "https://a/x.js"}})


def test_message_keys_are_names_only():
    frames = [{"direction": "send", "text": '{"authorize":"SECRETTOKEN","req_id":1}'},
              {"direction": "receive", "text": '{"balance":"9999.99","msg_type":"balance"}'}]
    keys = harws.message_keys(frames)
    assert keys == ["authorize", "balance", "msg_type", "req_id"]
    assert "SECRETTOKEN" not in "".join(keys) and "9999.99" not in "".join(keys)


def test_message_keys_ignores_non_json():
    assert harws.message_keys([{"direction": "send", "text": "ping"}]) == []


# --- secrets scanner over WS frames ---------------------------------------

def test_secrets_scan_reads_ws_frames(tmp_path):
    har = {"log": {"entries": [
        {"request": {"url": "https://app.example.com/ws"},
         "response": {"content": {}},
         "_webSocketMessages": [
             {"type": "send", "data": f'{{"authorize":"{_AWS}"}}'}]},
    ]}}
    f = tmp_path / "ws.har"
    f.write_text(json.dumps(har))
    fw = Framework()
    m = fw.use("auxiliary/gather/secrets_scan")
    m.set_option("SOURCE", str(f))
    fw.run(m, background=False)
    finds = [dict(x) for x in fw.store.findings()]
    assert any(x["host"] == "app.example.com" and "AWS" in x["title"] for x in finds)
    assert all(_AWS not in (x.get("evidence_ref") or "") for x in finds)       # redacted
    assert any("WS send" in (x.get("evidence_ref") or "") for x in finds)       # tagged WS


def test_secrets_scan_ws_is_scope_aware(tmp_path):
    har = {"log": {"entries": [
        {"request": {"url": "wss://cdn.thirdparty.net/ws"},
         "response": {"content": {}},
         "_webSocketMessages": [{"type": "receive", "data": f'k={_AWS}'}]},
    ]}}
    f = tmp_path / "ws.har"
    f.write_text(json.dumps(har))
    fw = Framework()
    fw.scope.allow("*.example.com")               # third-party WS host is out of scope
    m = fw.use("auxiliary/gather/secrets_scan")
    m.set_option("SOURCE", str(f))
    fw.run(m, background=False)
    hosts = {dict(x)["host"] for x in fw.store.findings()}
    assert "cdn.thirdparty.net" not in hosts       # out-of-scope WS leak not recorded


# --- HAR importer records WS endpoints ------------------------------------

def test_har_import_records_ws_endpoint(tmp_path):
    har = {"log": {"entries": [
        {"request": {"url": "wss://app.example.com/websockets/v3"},
         "response": {"content": {}},
         "_webSocketMessages": [
             {"type": "send", "data": '{"authorize":"TOKEN123","req_id":1}'},
             {"type": "receive", "data": '{"balance":"500","msg_type":"balance"}'},
             {"type": "receive", "data": '{"msg_type":"balance"}'}]},
    ]}}
    f = tmp_path / "cap.har"
    f.write_text(json.dumps(har))
    fw = Framework()
    fw.scope.allow("*.example.com")
    m = fw.use("auxiliary/import/har")
    m.set_option("HARFILE", str(f))
    fw.run(m, background=False)

    finds = [dict(x) for x in fw.store.findings()]
    ev = "\n".join(x.get("evidence_ref") or "" for x in finds)
    assert "WS /websockets/v3" in ev
    assert "↑1 ↓2 frames" in ev                     # frame counts recorded
    assert "authorize" in ev and "msg_type" in ev   # structural keys surfaced
    assert "TOKEN123" not in ev and "500" not in ev  # no payload values leaked
    svc = [dict(x) for x in fw.store.services()]
    assert any(s["host"] == "app.example.com" and s["port"] == 443 for s in svc)


def test_har_parse_ws_row_shape():
    from erebus.modules.auxiliary.importers.har import parse_har
    rows = parse_har({"log": {"entries": [
        {"request": {"url": "wss://a.example.com/ws"},
         "_webSocketMessages": [{"type": "send", "data": "{}"}]}]}})
    assert rows and rows[0]["method"] == "WS" and rows[0]["mime"] == "websocket"
    assert rows[0]["ws"] is True and rows[0]["frames_sent"] == 1
