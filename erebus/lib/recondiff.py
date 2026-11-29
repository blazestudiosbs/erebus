"""Recon snapshots and diffing: what changed on the attack surface since last time.

A snapshot is the recon state (in-scope hosts + their services) frozen at a moment.
Diffing two snapshots surfaces exactly the things worth a second look on a live
target: a **new host** that appeared, a host that **went away**, a **new service**
on a known host, and a service whose **fingerprint changed** (a version bump, a new
banner — often a redeploy worth re-testing).

Pure and stdlib-only: ``capture`` reads a Store into a Snapshot, ``to_json`` /
``from_json`` persist it, ``diff`` compares two, and ``render`` writes the delta as
Markdown. The monitor (``lib/reconmonitor.py``) and the console drive these; nothing
here touches the network or the clock beyond an optional stamp.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1


def _svc_key(host: str, port: Any, proto: str) -> str:
    return f"{host} {port}/{proto}"


def _fingerprint(svc: dict[str, Any]) -> str:
    """A service's identifying string — what a version bump or redeploy changes."""
    return " ".join(str(svc.get(k) or "").strip()
                    for k in ("name", "product", "version", "banner")).strip()


@dataclass
class Snapshot:
    hosts: dict[str, str] = field(default_factory=dict)         # host -> status
    services: dict[str, str] = field(default_factory=dict)      # "host port/proto" -> fingerprint
    label: str = ""
    ts: float = 0.0


def capture(store: Any, in_scope: Any = None, label: str = "", ts: float = 0.0) -> Snapshot:
    """Freeze the store's recon state. ``in_scope`` (optional callable host->bool)
    keeps the snapshot to hosts the gate allows, so a diff never flags surface you
    aren't authorized to look at."""
    keep = in_scope if callable(in_scope) else (lambda _h: True)
    snap = Snapshot(label=label, ts=ts)
    for row in store.hosts():
        host = str(row["host"])
        if keep(host):
            snap.hosts[host] = str(row["status"] or "")
    for row in store.services():
        host = str(row["host"])
        if keep(host):
            snap.services[_svc_key(host, row["port"], str(row["proto"] or "tcp"))] = \
                _fingerprint(dict(row))
    return snap


def to_json(snap: Snapshot) -> str:
    return json.dumps({
        "v": SCHEMA_VERSION, "label": snap.label, "ts": snap.ts,
        "hosts": snap.hosts, "services": snap.services,
    }, sort_keys=True)


def from_json(data: str) -> Snapshot:
    try:
        d = json.loads(data)
    except (TypeError, ValueError):
        d = {}
    if not isinstance(d, dict):
        d = {}
    raw_hosts = d.get("hosts")
    raw_services = d.get("services")
    hosts = raw_hosts if isinstance(raw_hosts, dict) else {}
    services = raw_services if isinstance(raw_services, dict) else {}
    return Snapshot(
        hosts={str(k): str(v) for k, v in hosts.items()},
        services={str(k): str(v) for k, v in services.items()},
        label=str(d.get("label") or ""), ts=float(d.get("ts") or 0.0),
    )


@dataclass
class ReconDelta:
    new_hosts: list[str] = field(default_factory=list)
    gone_hosts: list[str] = field(default_factory=list)
    new_services: list[str] = field(default_factory=list)
    gone_services: list[str] = field(default_factory=list)
    changed_services: list[tuple[str, str, str]] = field(default_factory=list)  # key, old, new

    @property
    def is_empty(self) -> bool:
        return not (self.new_hosts or self.gone_hosts or self.new_services
                    or self.gone_services or self.changed_services)

    def total(self) -> int:
        return (len(self.new_hosts) + len(self.gone_hosts) + len(self.new_services)
                + len(self.gone_services) + len(self.changed_services))

    def summary(self) -> str:
        if self.is_empty:
            return "no change"
        bits = []
        if self.new_hosts:
            bits.append(f"+{len(self.new_hosts)} host(s)")
        if self.gone_hosts:
            bits.append(f"-{len(self.gone_hosts)} host(s)")
        if self.new_services:
            bits.append(f"+{len(self.new_services)} service(s)")
        if self.gone_services:
            bits.append(f"-{len(self.gone_services)} service(s)")
        if self.changed_services:
            bits.append(f"~{len(self.changed_services)} service(s)")
        return ", ".join(bits)


def diff(old: Snapshot, new: Snapshot) -> ReconDelta:
    """What changed from ``old`` to ``new``. New surface is the interesting half."""
    d = ReconDelta()
    d.new_hosts = sorted(set(new.hosts) - set(old.hosts))
    d.gone_hosts = sorted(set(old.hosts) - set(new.hosts))
    d.new_services = sorted(set(new.services) - set(old.services))
    d.gone_services = sorted(set(old.services) - set(new.services))
    for key in sorted(set(old.services) & set(new.services)):
        if old.services[key] != new.services[key]:
            d.changed_services.append((key, old.services[key], new.services[key]))
    return d


def render(delta: ReconDelta, old_label: str = "previous", new_label: str = "current") -> str:
    """A Markdown block describing the delta — the heart of a monitoring alert."""
    lines = [f"## Recon diff — {old_label} → {new_label}", "", f"**{delta.summary()}**", ""]
    if delta.is_empty:
        return "\n".join(lines) + "\n"

    def section(title: str, items: list[str]) -> None:
        if items:
            lines.append(f"### {title} ({len(items)})")
            lines.extend(f"- `{i}`" for i in items)
            lines.append("")

    section("New hosts", delta.new_hosts)
    section("New services", delta.new_services)
    if delta.changed_services:
        lines.append(f"### Changed services ({len(delta.changed_services)})")
        for key, old_fp, new_fp in delta.changed_services:
            lines.append(f"- `{key}`: `{old_fp or '(none)'}` → `{new_fp or '(none)'}`")
        lines.append("")
    section("Gone hosts", delta.gone_hosts)
    section("Gone services", delta.gone_services)
    return "\n".join(lines).rstrip() + "\n"
