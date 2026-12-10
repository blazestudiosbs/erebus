"""SQLite-backed store: targets, services, findings, sessions, and the event log."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


def default_store_path() -> str:
    """Workstation engagement DB (~/.erebus/lab.db), created on demand."""
    base = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    base.mkdir(parents=True, exist_ok=True)
    return str(base / "lab.db")


def default_evidence_dir() -> str:
    """Workstation evidence store (``$EREBUS_EVIDENCE_DIR`` or ``$EREBUS_HOME/evidence``).

    Mirrors ``default_store_path``: evidence persists next to the engagement DB by
    default, so a captured HTTP body, config dump or screenshot survives closing the
    cockpit. The directory itself is created lazily by ``EvidenceStore`` on first write,
    so calling this has no filesystem side effect. The Live (amnesic) edition never
    builds an evidence store regardless of this path."""
    explicit = os.environ.get("EREBUS_EVIDENCE_DIR")
    if explicit:
        return explicit
    base = Path(os.environ.get("EREBUS_HOME", "~/.erebus")).expanduser()
    return str(base / "evidence")


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, host TEXT UNIQUE, status TEXT,
  first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS services(
  id INTEGER PRIMARY KEY, host TEXT, port INTEGER, proto TEXT,
  name TEXT, product TEXT, version TEXT, banner TEXT,
  UNIQUE(host, port, proto));
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, host TEXT, module TEXT, title TEXT, severity TEXT,
  cve TEXT, kev INTEGER, epss REAL, cvss REAL, attack TEXT, evidence_ref TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY, host TEXT, type TEXT, transport TEXT,
  opened REAL, closed REAL);
CREATE TABLE IF NOT EXISTS events(
  id TEXT PRIMARY KEY, type TEXT, data TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, ref TEXT, host TEXT, module TEXT, kind TEXT,
  name TEXT, size INTEGER, note TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, module TEXT, key TEXT, target TEXT, options TEXT,
  status TEXT, error TEXT, started REAL, ended REAL, attack TEXT);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
CREATE TABLE IF NOT EXISTS credentials(
  id INTEGER PRIMARY KEY, host TEXT, port INTEGER, service TEXT,
  username TEXT, secret TEXT, kind TEXT, source TEXT, ts REAL,
  UNIQUE(host, port, username, secret));
CREATE TABLE IF NOT EXISTS operations(
  id INTEGER PRIMARY KEY, name TEXT, codename TEXT, scope TEXT,
  status TEXT, started REAL, ended REAL);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS op_artifacts(
  id INTEGER PRIMARY KEY, op_id INTEGER, kind TEXT, descr TEXT,
  revert_hint TEXT, reverted INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS recon_snapshots(
  id INTEGER PRIMARY KEY, op_id INTEGER, label TEXT, ts REAL, data TEXT);
"""

# Records tagged with the engagement (operation) that produced them. Nullable:
# rows created outside any operation keep op_id NULL. The current op is stamped
# automatically by the Store, so modules never wire it up by hand.
_OP_TAGGED = ("jobs", "findings", "sessions", "credentials", "evidence")


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()   # re-entrant: a locked write may call a locked read
        # The engagement whose id is stamped onto new rows; None = untagged.
        # Loaded from settings so a "current op" survives a restart.
        self.current_op_id: int | None = None
        with self._lock:
            self.db.executescript(SCHEMA)
            self._migrate()
            self.db.commit()
        cur = self.get_setting("current_op")
        self.current_op_id = int(cur) if cur and cur.isdigit() else None

    def _migrate(self) -> None:
        """Add columns introduced after a store was first created (idempotent)."""
        have = {r[1] for r in self.db.execute("PRAGMA table_info(findings)")}
        if "cvss" not in have:
            self.db.execute("ALTER TABLE findings ADD COLUMN cvss REAL")
        # jobs gained `attack` (the ATT&CK ids of the module run) so a report can
        # show technique coverage from what was actually executed, not only findings
        jcols = {r[1] for r in self.db.execute("PRAGMA table_info(jobs)")}
        if "attack" not in jcols:
            self.db.execute("ALTER TABLE jobs ADD COLUMN attack TEXT")
        # Tag existing record tables with op_id (nullable) for engagement scoping.
        for table in _OP_TAGGED:
            cols = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if "op_id" not in cols:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN op_id INTEGER")

    def add_target(self, host: str, status: str = "discovered") -> None:
        now = time.time()
        with self._lock:
            self.db.execute(
                "INSERT INTO targets(host,status,first_seen,last_seen) VALUES(?,?,?,?) "
                "ON CONFLICT(host) DO UPDATE SET "
                "status=excluded.status, last_seen=excluded.last_seen",
                (host, status, now, now),
            )
            self.db.commit()

    def add_service(
        self, host: str, port: int, proto: str = "tcp", name: str = "",
        product: str = "", version: str = "", banner: str = "", **_: Any,
    ) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO services(host,port,proto,name,product,version,banner) "
                "VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(host,port,proto) DO UPDATE SET "
                "name=excluded.name, product=excluded.product, "
                "version=excluded.version, banner=excluded.banner",
                (host, port, proto, name, product, version, banner),
            )
            self.db.commit()

    # -- recon snapshots (surface diffing / continuous monitoring) -----------
    def add_snapshot(self, label: str, data: str) -> int:
        """Store a recon snapshot (JSON ``data``), tagged to the current op. Returns its id."""
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO recon_snapshots(op_id,label,ts,data) VALUES(?,?,?,?)",
                (self.current_op_id, label, time.time(), data),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def snapshots(self) -> list[sqlite3.Row]:
        """Snapshot metadata (no data blob), newest first, for the current op."""
        return self._all(
            "SELECT id,op_id,label,ts FROM recon_snapshots "
            "WHERE op_id IS ? ORDER BY id DESC", (self.current_op_id,))

    def get_snapshot(self, snap_id: int) -> sqlite3.Row | None:
        return self._one("SELECT * FROM recon_snapshots WHERE id=?", (snap_id,))

    def latest_snapshot(self) -> sqlite3.Row | None:
        """The most recent snapshot for the current op, with its data."""
        return self._one(
            "SELECT * FROM recon_snapshots WHERE op_id IS ? ORDER BY id DESC LIMIT 1",
            (self.current_op_id,))

    def add_finding(
        self, host: str, module: str, title: str, severity: str = "info",
        cve: str = "", kev: bool = False, epss: float | None = None,
        cvss: float | None = None, attack: str = "", evidence_ref: str = "", **_: Any,
    ) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO findings"
                "(host,module,title,severity,cve,kev,epss,cvss,attack,evidence_ref,ts,op_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (host, module, title, severity, cve, int(bool(kev)), epss, cvss, attack,
                 evidence_ref, time.time(), self.current_op_id),
            )
            self.db.commit()

    def log_event(self, event: Any) -> None:
        with self._lock:
            self.db.execute(
                "INSERT OR IGNORE INTO events(id,type,data,ts) VALUES(?,?,?,?)",
                (event.id, event.type, json.dumps(event.data, default=str), event.ts),
            )
            self.db.commit()

    def _all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        """A locked SELECT. The one connection is shared with writer threads
        (check_same_thread=False), so a read must hold the same lock as writes or
        SQLite raises 'disk I/O error' when a poll races a background job's commit."""
        with self._lock:
            return self.db.execute(sql, params).fetchall()

    def _one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        """A locked single-row SELECT (see ``_all``)."""
        with self._lock:
            return self.db.execute(sql, params).fetchone()

    def hosts(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM targets ORDER BY host")

    def services(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM services ORDER BY host, port")

    def findings(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM findings ORDER BY ts")

    def add_session(self, host: str, kind: str = "shell", transport: str = "tcp") -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO sessions(host,type,transport,opened,op_id) VALUES(?,?,?,?,?)",
                (host, kind, transport, time.time(), self.current_op_id),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def close_session(self, sid: int) -> None:
        with self._lock:
            self.db.execute("UPDATE sessions SET closed=? WHERE id=?", (time.time(), sid))
            self.db.commit()

    def sessions(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM sessions ORDER BY id").fetchall()

    def add_evidence(self, ref: str, host: str, module: str, kind: str = "file",
                     name: str = "", size: int = 0, note: str = "") -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO evidence(ref,host,module,kind,name,size,note,ts,op_id) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (ref, host, module, kind, name, size, note, time.time(), self.current_op_id),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def evidence(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM evidence ORDER BY id")

    def event_rows(self) -> list[sqlite3.Row]:
        """The append-only event log, oldest first."""
        return self._all("SELECT * FROM events ORDER BY ts, rowid")

    def recent_events(self, limit: int = 200) -> list[sqlite3.Row]:
        """The most recent events, returned oldest-first for replay on reconnect."""
        rows = self._all(
            "SELECT * FROM events ORDER BY ts DESC, rowid DESC LIMIT ?", (int(limit),))
        return list(reversed(rows))

    # -- jobs ---------------------------------------------------------------
    def add_job(self, module: str, key: str = "", target: str = "",
                options: Any = None, attack: str = "") -> int:
        """Record a newly-queued job and return its persistent id.

        ``attack`` is the comma-separated ATT&CK ids of the module being run, stored
        so a report can show technique coverage from what was executed.
        """
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO jobs(module,key,target,options,status,started,op_id,attack) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (module, key, target, json.dumps(options or {}, default=str),
                 "queued", time.time(), self.current_op_id, attack),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def set_job_status(self, jid: int, status: str, error: str | None = None) -> None:
        """Advance a job's status; stamp ``ended`` for terminal states."""
        terminal = status in ("done", "error", "interrupted")
        with self._lock:
            self.db.execute(
                "UPDATE jobs SET status=?, error=?, ended=? WHERE id=?",
                (status, error, time.time() if terminal else None, int(jid)),
            )
            self.db.commit()

    def jobs(self) -> list[sqlite3.Row]:
        """All jobs, most recent first."""
        return self._all("SELECT * FROM jobs ORDER BY id DESC")

    def mark_running_interrupted(self) -> int:
        """On startup, any job left 'queued'/'running' from a prior process is stale."""
        with self._lock:
            cur = self.db.execute(
                "UPDATE jobs SET status='interrupted', ended=? "
                "WHERE status IN ('queued','running')",
                (time.time(),),
            )
            self.db.commit()
            return int(cur.rowcount or 0)

    # -- credentials --------------------------------------------------------
    def add_credential(self, host: str, username: str, secret: str = "",
                       kind: str = "password", service: str = "", port: int = 0,
                       source: str = "") -> int:
        """Record a discovered credential (deduped on host/port/user/secret).

        If the same credential already exists but was recorded outside any operation
        (op_id NULL), re-finding it during an operation tags it to the current one, so
        it appears in that op's report. An existing op tag is never overwritten.
        """
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO credentials"
                "(host,port,service,username,secret,kind,source,ts,op_id) "
                "VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(host,port,username,secret) DO UPDATE SET "
                "op_id=COALESCE(credentials.op_id, excluded.op_id)",
                (host, int(port or 0), service, username, secret, kind, source,
                 time.time(), self.current_op_id),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def credentials(self) -> list[sqlite3.Row]:
        return self._all("SELECT * FROM credentials ORDER BY id")

    # -- settings (small key/value store) -----------------------------------
    def get_setting(self, key: str) -> str | None:
        row = self._one("SELECT value FROM settings WHERE key=?", (key,))
        return str(row["value"]) if row is not None else None

    def set_setting(self, key: str, value: str | None) -> None:
        with self._lock:
            if value is None:
                self.db.execute("DELETE FROM settings WHERE key=?", (key,))
            else:
                self.db.execute(
                    "INSERT INTO settings(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, value),
                )
            self.db.commit()

    # -- operations (engagement lifecycle) ----------------------------------
    def create_operation(self, name: str, codename: str = "", scope: str = "") -> int:
        """Open a new operation (status 'active') and make it the current op."""
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO operations(name,codename,scope,status,started) "
                "VALUES(?,?,?,?,?)",
                (name, codename, scope, "active", time.time()),
            )
            self.db.commit()
            op_id = int(cur.lastrowid or 0)
        self.set_current_op(op_id)
        return op_id

    def update_operation_scope(self, op_id: int, scope: str) -> None:
        """Update an operation's recorded scope (e.g. after the scope changes while
        the op is open, so a report reflects the scope actually in effect)."""
        with self._lock:
            self.db.execute("UPDATE operations SET scope=? WHERE id=?",
                            (scope, int(op_id)))
            self.db.commit()

    def end_operation(self, op_id: int, status: str = "ended") -> None:
        """Close an operation; if it was current, clear the current-op pointer."""
        with self._lock:
            self.db.execute(
                "UPDATE operations SET status=?, ended=? WHERE id=? AND ended IS NULL",
                (status, time.time(), int(op_id)),
            )
            self.db.commit()
        if self.current_op_id == int(op_id):
            self.set_current_op(None)

    def set_current_op(self, op_id: int | None) -> None:
        """Point new records at this operation (persisted across restarts)."""
        self.current_op_id = int(op_id) if op_id is not None else None
        self.set_setting("current_op", str(op_id) if op_id is not None else None)

    def current_operation(self) -> sqlite3.Row | None:
        if self.current_op_id is None:
            return None
        return self._one("SELECT * FROM operations WHERE id=?", (self.current_op_id,))

    def get_operation(self, op_id: int) -> sqlite3.Row | None:
        """One operation by id (any status), or None when there is no such op."""
        return self._one("SELECT * FROM operations WHERE id=?", (int(op_id),))

    def operations(self) -> list[sqlite3.Row]:
        """All operations, most recent first."""
        return self._all("SELECT * FROM operations ORDER BY id DESC")

    def operation(self, op_id: int) -> sqlite3.Row | None:
        return self._one("SELECT * FROM operations WHERE id=?", (int(op_id),))

    # -- op artifacts (things an op created that teardown should surface) ----
    def add_op_artifact(self, op_id: int, kind: str, descr: str,
                        revert_hint: str = "") -> int:
        """Log something an operation created (a test account, a dropped file)
        so teardown can list it. Erebus never auto-reverts target-side state;
        the operator reverts it and marks it done."""
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO op_artifacts(op_id,kind,descr,revert_hint,reverted,ts) "
                "VALUES(?,?,?,?,?,?)",
                (int(op_id), kind, descr, revert_hint, 0, time.time()),
            )
            self.db.commit()
            return int(cur.lastrowid or 0)

    def op_artifacts(self, op_id: int | None = None) -> list[sqlite3.Row]:
        if op_id is None:
            return self._all("SELECT * FROM op_artifacts ORDER BY id")
        return self._all(
            "SELECT * FROM op_artifacts WHERE op_id=? ORDER BY id", (int(op_id),))

    def mark_artifact_reverted(self, aid: int, reverted: bool = True) -> None:
        with self._lock:
            self.db.execute(
                "UPDATE op_artifacts SET reverted=? WHERE id=?",
                (1 if reverted else 0, int(aid)),
            )
            self.db.commit()
