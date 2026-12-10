"""The deploy bundle encodes the two-network split correctly: the control-plane
network is internal (no internet), the egress network isn't, the API is not
published to the host, the token is required, and the Dockerfile runs non-root.
Parses the files as text/YAML — no Docker needed."""
from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"


def _compose() -> dict:
    return yaml.safe_load((DEPLOY / "docker-compose.yml").read_text(encoding="utf-8"))


def test_two_networks_control_is_internal_egress_is_not():
    nets = _compose()["networks"]
    assert set(nets) == {"ctrl", "egress"}
    assert nets["ctrl"].get("internal") is True        # control plane: no internet
    assert not nets["egress"].get("internal")          # data plane: has egress


def test_erebus_attached_to_both_planes():
    svc = _compose()["services"]["erebus"]
    assert set(svc["networks"]) == {"ctrl", "egress"}


def test_api_not_published_to_host():
    # segregation: no `ports:` mapping (the API is reachable only on the ctrl net)
    svc = _compose()["services"]["erebus"]
    assert "ports" not in svc, "the API must not be published to the host by default"


def test_token_required_and_no_default():
    raw = (DEPLOY / "docker-compose.yml").read_text(encoding="utf-8")
    # the mandatory-variable form `${EREBUS_RPC_TOKEN:?...}` fails the compose if unset
    assert "${EREBUS_RPC_TOKEN:?" in raw
    svc = _compose()["services"]["erebus"]
    assert "--edition=workstation" in svc["command"]   # not the live/amnesic edition
    # the token is passed both as env and on the command line
    assert "EREBUS_TOKEN" in svc["environment"]


def test_hardening_flags_present():
    svc = _compose()["services"]["erebus"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["cap_drop"] == ["ALL"]                  # NET_RAW only added per-nmap-engagement
    assert any(str(v).startswith("erebus_data:/data") for v in svc["volumes"])


def test_evidence_dir_persisted_on_the_volume():
    # http_get et al. store captured bodies as evidence only when an evidence dir is
    # configured; the deployed container must point it at the persistent /data volume,
    # or every capture is silently a no-op.
    svc = _compose()["services"]["erebus"]
    assert svc["environment"].get("EREBUS_EVIDENCE_DIR") == "/data/evidence"
    assert any(str(v).startswith("erebus_data:/data") for v in svc["volumes"])


def test_scope_dropfolder_mounted():
    svc = _compose()["services"]["erebus"]
    assert svc["environment"].get("EREBUS_SCOPES") == "/data/scopes"
    assert any(str(v).startswith("./scopes:/data/scopes") for v in svc["volumes"])


def test_env_example_has_no_real_token():
    example = (DEPLOY / ".env.example").read_text(encoding="utf-8")
    assert "EREBUS_RPC_TOKEN=" in example and "change-me" in example


def test_compose_sets_truecolor_for_the_cockpit():
    # the Textual cockpit opened via `docker exec` inherits the container env, so
    # COLORTERM=truecolor here makes the theme render 24-bit, not washed-out 256-colour.
    svc = _compose()["services"]["erebus"]
    assert svc["environment"].get("COLORTERM") == "truecolor"


def test_launcher_script_present_safe_and_executable():
    launcher = DEPLOY / "erebus"
    assert launcher.is_file(), "deploy/erebus launcher must exist"
    import os
    assert os.access(launcher, os.X_OK), "deploy/erebus must be executable"
    body = launcher.read_text(encoding="utf-8")
    assert body.startswith("#!"), "must have a shebang"
    assert "erebus tui" in body and "COLORTERM=truecolor" in body
    # it must never wipe the data volume — check the code, not the comments
    code = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("#"))
    assert "down -v" not in code and "down --volumes" not in code
    df = (DEPLOY / "Dockerfile").read_text(encoding="utf-8")
    assert "USER erebus" in df
    assert "EXPOSE 8777" in df
    assert "EREBUS_HOME=/data" in df
    assert 'pip install' in df and '.[rpc,report,intel,tui]' in df
    assert 'tui' in df          # ships the Textual cockpit, not the curses fallback
    # non-root user created with an explicit high uid
    assert "useradd" in df and "10001" in df


def test_launcher_forces_recreate_on_rebuild_and_up():
    # Why this matters: BuildKit tags a rebuilt image with an attestation manifest
    # list that `docker compose up -d` often fails to see as a change, so without
    # --force-recreate it leaves the OLD container running and `erebus rebuild` is a
    # silent no-op. Both the rebuild path and the `up` verb must force the swap; only
    # the cold-start fallback (start the stopped container, else create it) may use a
    # bare `up -d`, since there is no running container there to recreate.
    body = (DEPLOY / "erebus").read_text(encoding="utf-8")
    code = [ln for ln in body.splitlines() if not ln.lstrip().startswith("#")]
    up_lines = [ln for ln in code if "_compose up -d" in ln]
    forced = [ln for ln in up_lines if "up -d --force-recreate" in ln]
    bare = [ln for ln in up_lines if "up -d --force-recreate" not in ln]
    # the rebuild path and the `up` verb both force recreation
    assert len(forced) >= 2, f"expected rebuild + up to force-recreate, saw: {up_lines}"
    # any remaining bare `up -d` must be the cold-start fallback, nothing else
    assert all("docker start" in ln for ln in bare), f"unexpected bare up -d: {bare}"
