"""Continuous recon monitoring: re-run recon on an interval and alert on what's new.

Attack surface drifts — a team ships a new subdomain, exposes a new service, bumps a
version. This runs a light recon cycle (subdomain enum on each in-scope apex, and
optionally a throttled http_probe of in-scope hosts) on a fixed interval, snapshots the
result, diffs it against the previous snapshot, and surfaces the delta: new hosts, new
services, changed fingerprints. New surface is freshly-exposed and rarely tested — the
best place to point the next session.

Runs in a background thread you can stop any time. Scope-bounded (every host is checked
against the gate before it's touched), throttled, and it never raises out of the worker —
one bad cycle can't sink the monitor. Each changed cycle is written to the engagement
notes and stored as a snapshot, so the history survives a restart.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable

from . import engagement as _eng
from . import recondiff

_MIN_INTERVAL = 60.0          # don't hammer a live target; a monitor is not a scanner


class ReconMonitor:
    def __init__(self, framework: Any, domains: list[str], interval: float = 3600.0,
                 probe: bool = False, on_log: Callable[[str], None] | None = None,
                 on_change: Callable[[recondiff.ReconDelta], None] | None = None) -> None:
        self.fw = framework
        self.domains = [d.strip().lower().lstrip("*.").strip(".") for d in domains if d.strip()]
        self.interval = max(_MIN_INTERVAL, float(interval))
        self.probe = probe
        self._on_log = on_log or (lambda _m: None)
        self._on_change = on_change or (lambda _d: None)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.state = "idle"          # idle|running|stopped|error
        self.cycles = 0
        self.changes = 0
        self.started = 0.0
        self.last_run = 0.0
        self.last_summary = ""
        self.error = ""

    # -- control ------------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self.state = "running"
        self.started = time.time()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="reconmonitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def join(self, timeout: float | None = None) -> None:
        if self._thread:
            self._thread.join(timeout)

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state, "domains": list(self.domains), "interval": self.interval,
            "probe": self.probe, "cycles": self.cycles, "changes": self.changes,
            "last_summary": self.last_summary, "error": self.error,
            "elapsed": round(time.time() - self.started, 1) if self.started else 0.0,
        }

    # -- internals ----------------------------------------------------------
    def _log(self, msg: str) -> None:
        self._on_log(msg)

    def _in_scope(self, host: str) -> bool:
        classify = getattr(self.fw.scope, "classify", None)
        if classify is None:
            return False
        return str(classify(host)) in ("in", "off")

    def _under_domains(self, host: str) -> bool:
        h = (host or "").lower()
        return any(h == d or h.endswith("." + d) for d in self.domains)

    def _run_module(self, key: str, **opts: str) -> None:
        try:
            m = self.fw.use(key)
            for k, v in opts.items():
                m.set_option(k, v)
            self.fw.run(m, background=False)
        except Exception as exc:  # noqa: BLE001 - keep the monitor alive
            self._log(f"[mon] {key}: {exc}")

    def _hosts_in_scope(self) -> list[str]:
        return sorted({
            str(h["host"]) for h in self.fw.store.hosts()
            if self._under_domains(str(h["host"])) and self._in_scope(str(h["host"]))
        })

    def _recon_cycle(self) -> None:
        """One light recon pass: enum each apex, then (optionally) probe in-scope hosts."""
        for d in self.domains:
            if self._stop.is_set():
                return
            self._run_module("auxiliary/gather/subdomain_enum", DOMAIN=d)
        if not self.probe:
            return
        for host in self._hosts_in_scope():
            if self._stop.is_set():
                return
            self._run_module("auxiliary/scanner/http_probe", RHOSTS=host, PORTS="443,80",
                             THREADS="2")

    def _snapshot(self, label: str) -> recondiff.Snapshot:
        snap = recondiff.capture(self.fw.store, in_scope=self._in_scope, label=label,
                                 ts=time.time())
        try:
            self.fw.store.add_snapshot(label, recondiff.to_json(snap))
        except Exception as exc:  # noqa: BLE001
            self._log(f"[mon] snapshot store failed: {exc}")
        return snap

    def _baseline(self) -> recondiff.Snapshot:
        """Start from the last stored snapshot if there is one, else capture now."""
        try:
            row = self.fw.store.latest_snapshot()
        except Exception:  # noqa: BLE001
            row = None
        if row is not None:
            return recondiff.from_json(str(row["data"]))
        return self._snapshot("baseline")

    def _run(self) -> None:
        try:
            prev = self._baseline()
            self._log(f"[mon] baseline: {len(prev.hosts)} host(s), "
                      f"{len(prev.services)} service(s)")
            while not self._stop.is_set():
                self._stop.wait(self.interval)          # interruptible sleep first
                if self._stop.is_set():
                    break
                self._recon_cycle()
                self.cycles += 1
                self.last_run = time.time()
                cur = self._snapshot(f"cycle {self.cycles}")
                delta = recondiff.diff(prev, cur)
                self.last_summary = delta.summary()
                if not delta.is_empty:
                    self.changes += 1
                    self._log(f"[mon] cycle {self.cycles}: {delta.summary()}")
                    self._write_notes(delta, prev.label or "previous", cur.label)
                    self._on_change(delta)
                    prev = cur                           # advance baseline only on change
                else:
                    self._log(f"[mon] cycle {self.cycles}: no change")
            self.state = "stopped"
        except Exception as exc:  # noqa: BLE001 - a worker never crashes the process
            self.state = "error"
            self.error = str(exc)
            self._log(f"[mon] error: {exc}")

    def _write_notes(self, delta: recondiff.ReconDelta, old_label: str, new_label: str) -> None:
        stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
        block = f"\n<!-- recon monitor {stamp} -->\n" + recondiff.render(
            delta, old_label, new_label)
        try:
            path = _eng.notes_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(block)
        except OSError:
            pass
