"""The self-update over the RPC API: GET /update reports status, POST /update is
token-gated and applies. The updater engine is stubbed so no real git/network runs."""
from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from erebus.core.framework import Framework  # noqa: E402
from erebus.lib import updater  # noqa: E402
from erebus.rpc.server import create_app  # noqa: E402


def test_get_update_reports_status(monkeypatch):
    monkeypatch.setattr(updater, "check", lambda fetch=True: {
        "is_git": True, "current": "019755d", "upstream": "origin/main",
        "behind": 3, "ahead": 0, "commits": [{"sha": "ece0286", "subject": "x"}],
        "update_available": True, "error": ""})
    with TestClient(create_app(Framework(), token="tok")) as c:
        j = c.get("/update").json()
        assert j["update_available"] is True and j["behind"] == 3
        assert "3 behind" in j["summary"]


def test_post_update_requires_token():
    with TestClient(create_app(Framework(), token="tok")) as c:
        assert c.post("/update", json={}).status_code == 401


def test_post_update_applies(monkeypatch):
    seen = {}
    def fake_run(no_deps=False, no_templates=False, on_log=None):
        seen["no_deps"] = no_deps
        return {"ok": True, "head": "ece0286", "log": ["pull", "done"], "error": ""}
    monkeypatch.setattr(updater, "run_update", fake_run)
    with TestClient(create_app(Framework(), token="tok")) as c:
        r = c.post("/update", json={"no_deps": True}, headers={"Authorization": "Bearer tok"})
        assert r.status_code == 200
        j = r.json()
        assert j["ok"] is True and j["head"] == "ece0286" and j["restart_required"] is True
        assert seen["no_deps"] is True


def test_post_update_conflict_is_409(monkeypatch):
    monkeypatch.setattr(updater, "run_update",
                        lambda **k: {"ok": False, "head": "", "log": [],
                                     "error": "pull failed — not a fast-forward"})
    with TestClient(create_app(Framework(), token="tok")) as c:
        r = c.post("/update", json={}, headers={"Authorization": "Bearer tok"})
        assert r.status_code == 409 and "fast-forward" in r.json()["detail"]
