"""Phase 3 — engagement lifecycle (operations) + teardown.

An operation is a named work unit. While one is open, every record the store
creates (jobs, findings, sessions, credentials, evidence) is tagged with the
operation's id automatically, and the current op survives a restart. Teardown
closes the Erebus-side resources the op opened (sessions, port-forwards),
fully logged, and lists operator-logged artifacts for manual reversal.
"""
from __future__ import annotations

import json
import socket

import pytest

from erebus.core import events as ev
from erebus.core.datastore import Store
from erebus.core.events import Event
from erebus.core.framework import Framework
from erebus.core.pivot import direct_relay

# ---- datastore: op record + auto-stamping --------------------------------

def test_create_operation_becomes_current_and_stamps_records() -> None:
    st = Store()
    assert st.current_op_id is None
    op_id = st.create_operation("Q4 lab", codename="NIGHTJAR", scope='["10.0.0.0/24"]')
    assert st.current_op_id == op_id

    # records created while the op is open are tagged with its id
    st.add_finding("10.0.0.5", "mod", "finding", severity="low")
    st.add_credential("10.0.0.5", "root", secret="x")
    st.add_session("10.0.0.5")
    st.add_job("portscan")
    st.add_evidence("ref1", "10.0.0.5", "mod")

    assert st.findings()[0]["op_id"] == op_id
    assert st.credentials()[0]["op_id"] == op_id
    assert st.sessions()[0]["op_id"] == op_id
    assert st.jobs()[0]["op_id"] == op_id
    assert st.evidence()[0]["op_id"] == op_id


def test_records_outside_an_operation_are_untagged() -> None:
    st = Store()
    st.add_finding("10.0.0.9", "mod", "orphan", severity="info")
    assert st.findings()[0]["op_id"] is None


def test_end_operation_clears_current_and_closes_row() -> None:
    st = Store()
    op_id = st.create_operation("op")
    st.end_operation(op_id)
    assert st.current_op_id is None
    row = st.operation(op_id)
    assert row is not None and row["status"] == "ended" and row["ended"] is not None
    # records after close are untagged again
    st.add_finding("10.0.0.5", "mod", "post", severity="info")
    assert st.findings()[-1]["op_id"] is None


def test_current_op_persists_across_reopen(tmp_path) -> None:
    db = str(tmp_path / "lab.db")
    st = Store(db)
    op_id = st.create_operation("persisted")
    st2 = Store(db)  # fresh handle on the same file
    assert st2.current_op_id == op_id
    assert st2.current_operation()["name"] == "persisted"


def test_operations_listed_newest_first() -> None:
    st = Store()
    a = st.create_operation("first")
    st.end_operation(a)
    b = st.create_operation("second")
    ids = [o["id"] for o in st.operations()]
    assert ids == [b, a]


# ---- framework: op_new snapshots scope, op_end emits events ---------------

def test_op_new_snapshots_scope_and_sets_current() -> None:
    fw = Framework()
    fw.scope.allow("192.168.56.0/24")
    op_id = fw.op_new("engagement", codename="RAVEN")
    cur = fw.current_op()
    assert cur is not None and cur["id"] == op_id
    snap = json.loads(cur["scope"])
    assert any("192.168.56" in r for r in snap)  # the scope at open time is frozen in


def test_op_new_and_end_publish_events() -> None:
    fw = Framework()
    seen: list[Event] = []
    fw.events.subscribe(ev.OP_START, seen.append)
    fw.events.subscribe(ev.OP_END, seen.append)
    op_id = fw.op_new("e", codename="C")
    ended = fw.op_end()
    assert ended == op_id
    assert [e.type for e in seen] == [ev.OP_START, ev.OP_END]
    assert seen[0].data["codename"] == "C"


def test_op_end_with_no_open_op_is_a_noop() -> None:
    fw = Framework()
    assert fw.op_end() is None


def test_module_run_tags_job_to_current_op() -> None:
    fw = Framework()
    fw.scope.enabled = False  # lab mode: let the passive module run
    fw.op_new("tagged-run")
    mod = fw.use("auxiliary/scanner/portscan")
    mod.set_option("RHOSTS", "127.0.0.1")
    mod.set_option("PORTS", "1")
    fw.run(mod, background=False)
    op_id = fw.current_op()["id"]
    assert all(j["op_id"] == op_id for j in fw.store.jobs())


def test_credential_refound_in_op_is_tagged_to_it() -> None:
    st = Store(":memory:")
    st.add_credential("10.0.0.5", "admin", secret="pw", service="ssh", port=22)
    assert dict(st.credentials()[0])["op_id"] is None        # found outside any op
    op = st.create_operation("run")
    st.add_credential("10.0.0.5", "admin", secret="pw", service="ssh", port=22)
    rows = st.credentials()
    assert len(rows) == 1 and dict(rows[0])["op_id"] == op    # re-find tags it, no dup


def test_credential_existing_op_tag_is_not_stolen() -> None:
    st = Store(":memory:")
    op1 = st.create_operation("op1")
    st.add_credential("10.0.0.5", "admin", secret="pw", service="ssh", port=22)
    st.create_operation("op2")                               # switches current op
    st.add_credential("10.0.0.5", "admin", secret="pw", service="ssh", port=22)
    assert dict(st.credentials()[0])["op_id"] == op1         # COALESCE keeps op1


def test_console_hosts_hides_down_by_default(capsys) -> None:
    con = _console()
    con.fw.store.add_target("10.0.0.1", "up")
    con.fw.store.add_target("10.0.0.2", "down")
    con.do_hosts("")
    out = capsys.readouterr().out
    assert "10.0.0.1" in out and "10.0.0.2" not in out and "hidden" in out
    con.do_hosts("-a")
    out = capsys.readouterr().out
    assert "10.0.0.1" in out and "10.0.0.2" in out           # -a shows 'down' too


def test_console_op_new_takes_one_word_codename(capsys) -> None:
    con = _console()
    con.do_op("new redteam NIGHTJAR and some pasted junk")
    out = capsys.readouterr().out
    assert con.fw.current_op()["codename"] == "NIGHTJAR"     # not the whole trailing line
    assert "ignoring extra text" in out


def test_main_forwards_scope_and_lab_to_launch(monkeypatch) -> None:
    import erebus.console as console
    captured: dict = {}
    monkeypatch.setattr(console, "launch", lambda **kw: captured.update(kw))
    console.main(["--scope", "/tmp/s.txt", "--lab"])
    assert captured.get("scope_file") == "/tmp/s.txt"        # previously dropped
    assert captured.get("lab") is True


def test_scope_change_refreshes_open_op_snapshot() -> None:
    fw = Framework()
    fw.op_new("x")                                  # opens with empty scope (deny-all)
    assert "10.0.0.0/24" not in (fw.current_op()["scope"] or "")
    fw.scope.allow("10.0.0.0/24")
    fw.sync_op_scope()
    assert "10.0.0.0/24" in fw.current_op()["scope"]  # snapshot now reflects live scope


def test_console_scope_load_syncs_open_op(tmp_path, capsys) -> None:
    con = _console()
    con.preloop()                                   # auto-op opens before any scope
    f = tmp_path / "scope.txt"
    f.write_text("10.1.2.0/24\n")
    con.do_scope(f"load {f}")
    capsys.readouterr()
    assert "10.1.2.0/24" in con.fw.current_op()["scope"]


def test_op_teardown_kills_pivot_relays_and_resets_dialer() -> None:
    from erebus.core.dial import SessionDialer

    class FakeSess:
        id, host, alive = 1, "10.0.0.2", True

        def __init__(self) -> None:
            self.commands: list[str] = []

        def command(self, line: str, overall: float = 6.0, settle: float = 0.4) -> str:
            self.commands.append(line)
            return ""

    fw = Framework()
    fw.op_new("teardown-test")
    s = FakeSess()
    fw.sessions._live[1] = s      # type: ignore[assignment]
    d = SessionDialer(s)          # type: ignore[arg-type]
    d._relays[("10.0.0.9", 445)] = 43000      # a relay is up on the pivot
    fw.dialer = d
    fw.op_teardown(confirm=True)
    assert any("pkill" in c for c in s.commands)   # teardown killed the relay
    assert fw.dialer.name == "direct"              # and reset the scan path


# ---- console: the `op` verb ----------------------------------------------

def _console():
    from erebus.console import EreConsole
    return EreConsole(framework=Framework(), banner=False)


# ---- console: auto-open a default operation so every run is reportable ----

def test_preloop_opens_default_operation(capsys) -> None:
    con = _console()
    assert con.fw.current_op() is None            # not opened just by constructing
    con.preloop()                                 # what cmdloop() calls at startup
    capsys.readouterr()
    op = con.fw.current_op()
    assert op is not None and op["name"] == "default"


def test_ensure_operation_is_idempotent() -> None:
    con = _console()
    con._ensure_operation()
    first = con.fw.current_op()["id"]
    con._ensure_operation()                       # second call must not open another
    assert con.fw.current_op()["id"] == first
    assert len(con.fw.store.operations()) == 1


def test_ensure_operation_keeps_a_named_op() -> None:
    con = _console()
    con.do_op("new redteam NIGHTJAR")
    con._ensure_operation()                       # must not replace the user's op
    assert con.fw.current_op()["codename"] == "NIGHTJAR"
    assert len(con.fw.store.operations()) == 1


def test_records_after_auto_op_are_tagged_and_reportable() -> None:
    from erebus.reporting.archive import build_op_archive

    con = _console()
    con.preloop()                                 # default op opens
    op_id = int(con.fw.current_op()["id"])
    # records created during the run now carry the op id (previously op_id was None)
    sid = con.fw.store.add_session("10.10.20.5", kind="shell", transport="ssh")
    con.fw.store.add_credential("10.10.20.5", "devops", secret="x", service="ssh",
                                port=22, source="scanner/ssh_login")
    assert dict(con.fw.store.sessions()[0])["op_id"] == op_id
    bundle = build_op_archive(con.fw.store, op_id)
    assert any(int(s["id"]) == sid for s in bundle["sessions"])   # session in the report
    assert len(bundle["credentials"]) == 1                        # cred in the report


def test_console_op_new_status_end(capsys) -> None:
    con = _console()
    con.do_op("new redteam NIGHTJAR")
    assert con.fw.current_op()["codename"] == "NIGHTJAR"
    capsys.readouterr()

    con.do_op("status")
    out = capsys.readouterr().out
    assert "NIGHTJAR" in out and "job(s)" in out

    con.do_op("end")
    assert con.fw.current_op() is None


def test_console_op_status_when_none(capsys) -> None:
    con = _console()
    con.do_op("")
    assert "no operation open" in capsys.readouterr().out


def test_console_op_list(capsys) -> None:
    con = _console()
    con.do_op("new alpha")
    con.do_op("end")
    con.do_op("new bravo")
    capsys.readouterr()
    con.do_op("list")
    out = capsys.readouterr().out
    assert "alpha" in out and "bravo" in out


# ---- RPC endpoints --------------------------------------------------------

TOKEN = "test-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _client():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from erebus.rpc.server import create_app
    fw = Framework()
    return TestClient(create_app(fw, token=TOKEN)), fw


def test_operations_endpoint_read_and_write() -> None:
    client, fw = _client()
    with client as c:
        # starts empty
        body = c.get("/operations").json()
        assert body["operations"] == [] and body["current"] is None

        # write path needs the token
        assert c.post("/operations", json={"name": "web"}).status_code == 401

        r = c.post("/operations", json={"name": "web app", "codename": "KITE"},
                   headers=AUTH)
        assert r.status_code == 200
        op_id = r.json()["op"]
        assert r.json()["current"]["codename"] == "KITE"

        body = c.get("/operations").json()
        assert body["current"]["id"] == op_id
        assert len(body["operations"]) == 1

        # end it
        assert c.post("/operations/end", headers=AUTH).json()["ended"] == op_id
        assert c.get("/operations").json()["current"] is None


def test_operations_endpoint_rejects_empty_name() -> None:
    client, _ = _client()
    with client as c:
        assert c.post("/operations", json={"name": ""}, headers=AUTH).status_code == 400


# ---- part 2: teardown -----------------------------------------------------

def test_op_log_artifact_requires_open_op() -> None:
    fw = Framework()
    with pytest.raises(RuntimeError):
        fw.op_log_artifact("account", "svc_erebus")
    fw.op_new("e")
    fw.op_log_artifact("account", "svc_erebus", revert_hint="userdel svc_erebus")
    arts = fw.store.op_artifacts(int(fw.current_op()["id"]))
    assert len(arts) == 1 and arts[0]["kind"] == "account" and arts[0]["reverted"] == 0


def test_teardown_plan_lists_op_sessions_forwards_and_artifacts() -> None:
    fw = Framework()
    fw.scope.allow("127.0.0.1")
    fw.op_new("e")
    a, _peer = socket.socketpair()
    fw.sessions.open("127.0.0.1", 4444, a)
    fw.pivots.open("127.0.0.1", 9, relay=direct_relay("127.0.0.1", 9))
    fw.op_log_artifact("file", "/tmp/erebus_drop")
    try:
        plan = fw.op_teardown_plan()
        assert [s["port"] for s in plan["sessions"]] == [4444]
        assert len(plan["forwards"]) == 1
        assert len(plan["artifacts"]) == 1
    finally:
        fw.pivots.close_all()


def test_teardown_preview_closes_nothing() -> None:
    fw = Framework()
    fw.op_new("e")
    a, _peer = socket.socketpair()
    fw.sessions.open("127.0.0.1", 4444, a)
    res = fw.op_teardown(confirm=False)
    assert res["executed"] is False
    assert len(fw.sessions.live()) == 1  # untouched


def test_teardown_confirm_closes_resources_and_emits_event() -> None:
    fw = Framework()
    fw.scope.allow("127.0.0.1")
    op_id = fw.op_new("e")
    a, _peer = socket.socketpair()
    fw.sessions.open("127.0.0.1", 4444, a)
    fw.pivots.open("127.0.0.1", 9, relay=direct_relay("127.0.0.1", 9))
    fw.op_log_artifact("account", "svc_test")
    seen: list[Event] = []
    fw.events.subscribe(ev.OP_TEARDOWN, seen.append)
    res = fw.op_teardown(confirm=True)
    assert res["executed"] is True
    assert len(res["closed_sessions"]) == 1
    assert len(res["closed_forwards"]) == 1
    # target-side artifact is NOT auto-reverted — it stays pending
    assert len(res["pending_artifacts"]) == 1
    assert fw.sessions.live() == []
    assert fw.pivots.list() == []
    assert len(seen) == 1 and seen[0].data["op"] == op_id


def test_teardown_without_op_is_empty() -> None:
    fw = Framework()
    res = fw.op_teardown(confirm=True)
    assert res["op"] is None and res["executed"] is False


class _Sess:
    def __init__(self, sid: int, host: str) -> None:
        self.id, self.host, self.alive = sid, host, True

    def command(self, line: str, overall: float = 6.0, settle: float = 0.4) -> str:
        return ""


def test_teardown_resets_session_dialer_to_direct() -> None:
    from erebus.core.dial import SessionDialer
    fw = Framework()
    fw.op_new("e")
    fw.dialer = SessionDialer(_Sess(1, "10.0.1.5"))       # scans routed through a pivot
    assert fw.dialer.name == "session:1"
    res = fw.op_teardown(confirm=True)
    assert res["reset_dialer"] == "session:1"             # reported
    assert fw.dialer.name == "direct"                     # and actually reset


def test_teardown_leaves_direct_dialer_untouched() -> None:
    fw = Framework()
    fw.op_new("e")
    res = fw.op_teardown(confirm=True)
    assert res["reset_dialer"] == ""                      # nothing to reset
    assert fw.dialer.name == "direct"


def test_teardown_plan_reports_active_scan_path() -> None:
    from erebus.core.dial import SessionDialer
    fw = Framework()
    fw.op_new("e")
    fw.dialer = SessionDialer(_Sess(2, "10.0.2.6"))
    plan = fw.op_teardown_plan()                          # preview only
    assert plan["dialer"] == "session:2"
    assert fw.dialer.name == "session:2"                  # preview changes nothing


def test_console_op_artifact_and_teardown(capsys) -> None:
    con = _console()
    con.do_op("new e")
    con.do_op("artifact account 'svc_erebus test user'")
    capsys.readouterr()
    con.do_op("teardown")
    out = capsys.readouterr().out
    assert "teardown plan" in out and "svc_erebus" in out
    con.do_op("teardown confirm")
    assert "teardown:" in capsys.readouterr().out


def test_teardown_and_artifact_endpoints() -> None:
    client, _ = _client()
    with client as c:
        c.post("/operations", json={"name": "e"}, headers=AUTH)
        assert c.get("/operations/teardown").status_code == 401  # token required
        r = c.post("/operations/artifact",
                   json={"kind": "file", "descr": "/tmp/x"}, headers=AUTH)
        assert r.status_code == 200
        plan = c.get("/operations/teardown", headers=AUTH).json()
        assert len(plan["artifacts"]) == 1
        run = c.post("/operations/teardown", json={"confirm": True}, headers=AUTH).json()
        assert run["executed"] is True
        # artifact with no op open -> 409
        c.post("/operations/end", headers=AUTH)
        assert c.post("/operations/artifact", json={"kind": "f", "descr": "d"},
                      headers=AUTH).status_code == 409


def test_artifact_endpoint_rejects_missing_fields() -> None:
    client, _ = _client()
    with client as c:
        c.post("/operations", json={"name": "e"}, headers=AUTH)
        assert c.post("/operations/artifact", json={"kind": "file"},
                      headers=AUTH).status_code == 400


# ---- part 3: encrypted archival ------------------------------------------

def test_crypto_roundtrip_and_randomized() -> None:
    from erebus import crypto
    pt = b"engagement logbook \x00\xff bytes"
    blob1 = crypto.encrypt(pt, "correct horse")
    blob2 = crypto.encrypt(pt, "correct horse")
    assert blob1 != blob2  # fresh salt + nonce each time
    assert crypto.decrypt(blob1, "correct horse") == pt
    assert crypto.decrypt(blob2, "correct horse") == pt


def test_crypto_wrong_passphrase_and_tamper_fail_closed() -> None:
    from erebus import crypto
    blob = crypto.encrypt(b"secret report", "pw")
    with pytest.raises(crypto.DecryptError):
        crypto.decrypt(blob, "wrong")
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01  # flip a tag bit
    with pytest.raises(crypto.DecryptError):
        crypto.decrypt(bytes(tampered), "pw")
    with pytest.raises(crypto.DecryptError):
        crypto.decrypt(b"not an archive", "pw")


def test_crypto_rejects_empty_passphrase() -> None:
    from erebus import crypto
    with pytest.raises(ValueError):
        crypto.encrypt(b"x", "")


def test_build_archive_redacts_credential_secrets() -> None:
    from erebus.reporting.archive import build_op_archive, seal, unseal
    fw = Framework()
    op_id = fw.op_new("e")
    fw.store.add_finding("10.0.0.5", "mod", "f", severity="high")
    fw.store.add_credential("10.0.0.5", "root", secret="SUPERSECRET")
    bundle = build_op_archive(fw.store, op_id, notes_text="field notes")
    assert len(bundle["findings"]) == 1
    assert bundle["credentials"][0]["username"] == "root"
    assert bundle["credentials"][0]["secret"] == "set"   # value never archived
    assert bundle["notes"] == "field notes"
    # seal/unseal roundtrip, and the plaintext secret is never in the sealed blob
    blob = seal(bundle, "pw")
    assert b"SUPERSECRET" not in blob
    assert unseal(blob, "pw")["operation"]["id"] == op_id


def test_framework_op_archive_writes_encrypted_file(tmp_path) -> None:
    import hashlib

    from erebus.reporting.archive import unseal
    fw = Framework()
    op_id = fw.op_new("e", codename="KITE")
    fw.store.add_finding("10.0.0.5", "mod", "f", severity="high")
    fw.store.add_credential("10.0.0.5", "root", secret="SUPERSECRET")
    seen: list[Event] = []
    fw.events.subscribe(ev.OP_ARCHIVE, seen.append)

    out = tmp_path / "op.enc"
    summary = fw.op_archive("pw", str(out))
    assert summary["op"] == op_id and summary["records"]["findings"] == 1

    blob = out.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == summary["sha256"]
    assert b"SUPERSECRET" not in blob                    # secret never written
    # event carries metadata but no passphrase/secret
    assert len(seen) == 1 and "pw" not in str(seen[0].data)
    # export, not delete: the op's data is still in the store
    assert len(fw.store.findings()) == 1
    # and it decrypts back
    assert unseal(blob, "pw")["operation"]["codename"] == "KITE"


def test_framework_op_archive_requires_op() -> None:
    fw = Framework()
    with pytest.raises(RuntimeError):
        fw.op_archive("pw", "/tmp/should-not-write.enc")


def test_console_op_archive(tmp_path, capsys, monkeypatch) -> None:
    import getpass
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "pw")
    con = _console()
    con.do_op("new e")
    capsys.readouterr()
    out_file = tmp_path / "e.enc"
    con.do_op(f"archive {out_file}")
    out = capsys.readouterr().out
    assert "archived op" in out and out_file.exists()


def test_archive_endpoint(tmp_path) -> None:
    client, _ = _client()
    out = tmp_path / "api.enc"
    with client as c:
        c.post("/operations", json={"name": "e"}, headers=AUTH)
        assert c.post("/operations/archive",
                      json={"passphrase": "pw", "path": str(out)}).status_code == 401
        assert c.post("/operations/archive", json={"path": str(out)},
                      headers=AUTH).status_code == 400  # missing passphrase
        r = c.post("/operations/archive",
                   json={"passphrase": "pw", "path": str(out)}, headers=AUTH)
        assert r.status_code == 200 and out.exists()
        assert r.json()["bytes"] > 0


def test_archive_endpoint_no_op_is_409(tmp_path) -> None:
    client, _ = _client()
    with client as c:
        assert c.post("/operations/archive",
                      json={"passphrase": "pw", "path": str(tmp_path / "x.enc")},
                      headers=AUTH).status_code == 409


# ---- part 4: dashboard Operations tab ------------------------------------

def test_dashboard_serves_operations_tab() -> None:
    """The served cockpit wires in the Operations tab (panel + nav + loader)."""
    client, _ = _client()
    with client as c:
        html = c.get("/").text
    assert 'id="opsview"' in html          # the panel
    assert ">Ops<" in html                 # the top-nav tab
    assert "Ops:'opsview'" in html         # PANELS wiring
    assert "function opsInit(" in html     # the loader
    assert "operations/teardown" in html   # drives the teardown endpoints


def test_scope_gate_restored_from_current_op_on_restart(tmp_path):
    """A server restart drops the in-memory Scope(), but the current op persists its
    snapshot — the new Framework must re-arm the gate from it."""
    from erebus.core.scope import ScopeError

    db = str(tmp_path / "engage.db")
    fw = Framework(store_path=db)
    fw.op_new("arc", codename="HackerOne")        # snapshots empty, like the real flow
    fw.scope.allow("*.arc.io")
    fw.scope.allow("rpc.testnet.arc.network")
    fw.scope.deny("community.arc.io")
    fw.sync_op_scope()                            # record the live scope on the op

    # a fresh process on the same store (the restart)
    fw2 = Framework(store_path=db)
    assert fw2.current_op() is not None           # op still current
    fw2.scope.check(["api.arc.io"])               # restored allow (wildcard)
    fw2.scope.check(["rpc.testnet.arc.network"])  # restored exact host
    with pytest.raises(ScopeError):
        fw2.scope.check(["community.arc.io"])     # restored deny carve-out
    with pytest.raises(ScopeError):
        fw2.scope.check(["example.org"])          # still out of scope


def test_no_current_op_leaves_gate_empty(tmp_path):
    # nothing to restore -> deny-all default (unchanged behaviour)
    from erebus.core.scope import ScopeError

    fw = Framework(store_path=str(tmp_path / "empty.db"))
    fw.op_end()                                   # close the... (there is none) -> no-op
    fw2 = Framework(store_path=str(tmp_path / "empty.db"))
    with pytest.raises(ScopeError):
        fw2.scope.check(["anything.com"])


def test_console_jobs_lists_persisted_history(capsys):
    con = _console()
    con.do_op("new e")
    capsys.readouterr()
    jid = con.fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                               target="a.example.com")
    con.fw.store.set_job_status(jid, "done")
    con.do_jobs("")
    out = capsys.readouterr().out
    assert str(jid) in out and "auxiliary/scanner/portscan" in out
    assert "a.example.com" in out and "done" in out


def test_console_jobs_empty_message(capsys):
    con = _console()
    con.do_op("new e")
    capsys.readouterr()
    con.do_jobs("")
    assert "no jobs yet" in capsys.readouterr().out


# ---- op switch: re-activate a prior operation ----------------------------

def test_store_get_operation_by_id() -> None:
    st = Store()
    oid = st.create_operation("x", codename="X")
    assert st.get_operation(oid)["codename"] == "X"
    assert st.get_operation(99999) is None


def test_op_switch_reactivates_and_rearms_scope(tmp_path) -> None:
    """Switching to a prior op makes it current again and reloads *its* scope
    snapshot — the gate is reset first, so a switch never widens it."""
    from erebus.core.scope import ScopeError

    fw = Framework(store_path=str(tmp_path / "s.db"))
    op_a = fw.op_new("A")
    fw.scope.allow("*.a.example")
    fw.sync_op_scope()
    fw.scope.clear()                      # a fresh engagement loads its own scope
    fw.op_new("B")
    fw.scope.allow("*.b.example")
    fw.sync_op_scope()
    fw.scope.check(["x.b.example"])       # B is current
    with pytest.raises(ScopeError):
        fw.scope.check(["x.a.example"])

    row = fw.op_switch(op_a)
    assert row is not None and int(row["id"]) == op_a
    assert int(fw.current_op()["id"]) == op_a
    fw.scope.check(["x.a.example"])       # A's scope re-armed
    with pytest.raises(ScopeError):
        fw.scope.check(["x.b.example"])   # B's scope dropped (not merged in)


def test_op_switch_unknown_id_is_a_noop() -> None:
    fw = Framework()
    op = fw.op_new("only")
    assert fw.op_switch(99999) is None
    assert int(fw.current_op()["id"]) == op   # current op unchanged


def test_op_switch_publishes_event() -> None:
    fw = Framework()
    op_a = fw.op_new("A")
    fw.op_new("B")
    seen: list[Event] = []
    fw.events.subscribe(ev.OP_START, seen.append)
    fw.op_switch(op_a)
    assert seen and seen[-1].data["op"] == op_a and seen[-1].data.get("switched") is True


def test_job_rows_scope_follows_current_op_and_all_ops_override() -> None:
    from erebus.ui import tui

    fw = Framework()
    op_a = fw.op_new("A")
    ja = fw.store.add_job("portscan", key="auxiliary/scanner/portscan", target="a.example")
    fw.store.set_job_status(ja, "done")
    fw.op_new("B")
    jb = fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe", target="b.example")
    fw.store.set_job_status(jb, "done")

    assert [r["id"] for r in tui.job_rows(fw)] == [jb]           # scoped to current op B
    allrows = tui.job_rows(fw, all_ops=True)
    assert {r["id"] for r in allrows} == {ja, jb}               # every op
    tag = {r["id"]: r["op"] for r in allrows}
    assert tag[ja] == "A" and tag[jb] == "B"                    # op column labels each
    fw.op_switch(op_a)
    assert [r["id"] for r in tui.job_rows(fw)] == [ja]          # switch brings A back


def test_console_op_switch(capsys):
    con = _console()
    con.do_op("new first")
    con.do_op("new second")                 # #2 current
    capsys.readouterr()
    con.do_op("list")
    out = capsys.readouterr().out
    assert "current" in out                 # the active op is marked
    con.do_op("switch 1")
    assert "switched to operation #1" in capsys.readouterr().out
    assert con.fw.store.current_op_id == 1
    con.do_op("switch 99")
    assert "no operation #99" in capsys.readouterr().out
    con.do_op("switch")
    assert "usage: op switch" in capsys.readouterr().out


def test_console_jobs_all_lists_every_op(capsys):
    con = _console()
    con.do_op("new one")
    j1 = con.fw.store.add_job("portscan", key="auxiliary/scanner/portscan",
                              target="a.example.com")
    con.fw.store.set_job_status(j1, "done")
    con.do_op("new two")
    j2 = con.fw.store.add_job("http_probe", key="auxiliary/scanner/http_probe",
                              target="b.example.com")
    con.fw.store.set_job_status(j2, "done")
    capsys.readouterr()
    con.do_jobs("")                          # scoped to current op "two"
    scoped = capsys.readouterr().out
    assert "b.example.com" in scoped and "a.example.com" not in scoped
    con.do_jobs("all")                       # every operation
    allout = capsys.readouterr().out
    assert "a.example.com" in allout and "b.example.com" in allout
    assert "all operations" in allout
