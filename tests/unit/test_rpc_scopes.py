"""The scope drop-folder over the RPC API: GET /scopes lists it, POST /scopes uploads
into it (token-gated, sanitized), and POST /engagement can set up from a server scope by
name. Lets you push a scope to the box Erebus runs on from a browser / command-center."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from erebus.core.framework import Framework  # noqa: E402
from erebus.rpc.server import create_app  # noqa: E402

_H1_CSV = ("identifier,asset_type,eligible_for_submission\n"
           "*.deriv.com,WILDCARD,true\n"
           "ads.deriv.com,URL,false\n")


def _client(monkeypatch, tmp_path):
    monkeypatch.setenv("EREBUS_SCOPES", str(tmp_path / "scopes"))
    return TestClient(create_app(Framework(), token="tok"))


def test_get_scopes_lists_folder(monkeypatch, tmp_path):
    d = tmp_path / "scopes"
    d.mkdir()
    (d / "deriv.csv").write_text(_H1_CSV)
    with _client(monkeypatch, tmp_path) as c:
        j = c.get("/scopes").json()
        assert any(f["name"] == "deriv.csv" and f["stem"] == "deriv" for f in j["files"])


def test_post_scopes_requires_token(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as c:
        r = c.post("/scopes", json={"name": "x.csv", "content": "a,b\n"})
        assert r.status_code == 401


def test_post_scopes_uploads_then_lists(monkeypatch, tmp_path):
    h = {"Authorization": "Bearer tok"}
    with _client(monkeypatch, tmp_path) as c:
        r = c.post("/scopes", json={"name": "deriv.csv", "content": _H1_CSV}, headers=h)
        assert r.status_code == 200 and r.json()["written"] is True
        # it's on disk in the drop-folder and shows up in the listing
        assert (tmp_path / "scopes" / "deriv.csv").read_text() == _H1_CSV
        assert any(f["name"] == "deriv.csv" for f in c.get("/scopes").json()["files"])


def test_post_scopes_rejects_bad_name_ext_and_size(monkeypatch, tmp_path):
    h = {"Authorization": "Bearer tok"}
    with _client(monkeypatch, tmp_path) as c:
        assert c.post("/scopes", json={"name": "../evil.csv", "content": "x"},
                      headers=h).status_code == 400          # path escape
        assert c.post("/scopes", json={"name": "scope.exe", "content": "x"},
                      headers=h).status_code == 400          # extension not allowed
        assert c.post("/scopes", json={"name": "ok.csv"},   # missing content
                      headers=h).status_code == 400
        big = {"name": "big.txt", "content": "A" * (4 * 1024 * 1024 + 1)}
        assert c.post("/scopes", json=big, headers=h).status_code == 413     # too large


def test_engagement_from_server_scope_by_name(monkeypatch, tmp_path):
    h = {"Authorization": "Bearer tok"}
    with _client(monkeypatch, tmp_path) as c:
        c.post("/scopes", json={"name": "deriv.csv", "content": _H1_CSV}, headers=h)
        r = c.post("/engagement",
                   json={"platform": "hackerone", "program": "Deriv", "scope_name": "deriv"},
                   headers=h)
        assert r.status_code == 200
        j = r.json()
        assert "*.deriv.com" in j["allow"]
        assert c.get("/scope").json()["enabled"] is True        # gate is on


def test_engagement_unknown_server_scope(monkeypatch, tmp_path):
    h = {"Authorization": "Bearer tok"}
    with _client(monkeypatch, tmp_path) as c:
        r = c.post("/engagement",
                   json={"platform": "hackerone", "program": "X", "scope_name": "ghost"},
                   headers=h)
        assert r.status_code == 404
