"""ereconsole — the interactive REPL (the command grammar everything else reuses)."""
from __future__ import annotations

import argparse
import cmd
import os
import shlex
import time

from .core import events as ev
from .core.framework import Framework
from .core.module_base import Module
from .core.options import OptionError
from .core.scope import ScopeError

NO_COLOR = bool(os.environ.get("NO_COLOR"))
_C = {
    "info": "\033[36m", "good": "\033[32m", "warn": "\033[33m", "error": "\033[31m",
    "accent": "\033[35m", "dim": "\033[2m", "reset": "\033[0m",
}
_GLYPH = {"info": "[*]", "good": "[+]", "warn": "[!]", "error": "[-]"}


def col(s: str, key: str) -> str:
    if NO_COLOR:
        return s
    return f"{_C.get(key, '')}{s}{_C['reset']}"


BANNER = """
███████╗██████╗ ███████╗██████╗ ██╗   ██╗███████╗
██╔════╝██╔══██╗██╔════╝██╔══██╗██║   ██║██╔════╝
█████╗  ██████╔╝█████╗  ██████╔╝██║   ██║███████╗
██╔══╝  ██╔══██╗██╔══╝  ██╔══██╗██║   ██║╚════██║
███████╗██║  ██║███████╗██████╔╝╚██████╔╝███████║
╚══════╝╚═╝  ╚═╝╚══════╝╚═════╝  ╚═════╝ ╚══════╝"""


def print_banner(fw: Framework) -> None:
    """The startup splash: the Erebus wordmark, then a one-line status."""
    counts: dict[str, int] = {}
    for key, _cls in fw.loader.all():
        t = key.split("/", 1)[0]
        counts[t] = counts.get(t, 0) + 1
    summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "no modules"
    print(col(BANNER, "accent"))
    print(col("     primordial dark · authorized security-research framework", "dim"))
    print(col(f"     modules: {summary}  ·  scope gate ENABLED (deny-all until configured)",
              "dim"))
    print()


class EreConsole(cmd.Cmd):
    prompt = "erebus > "

    def __init__(self, framework: Framework | None = None, banner: bool = True) -> None:
        super().__init__()
        self.fw = framework if framework is not None else Framework()
        self.module: Module | None = None
        self.fw.events.subscribe(ev.LOG, self._on_log)
        self._refresh_prompt()
        if banner:
            self._banner()

    def preloop(self) -> None:
        """Runs once when the interactive loop starts: make sure an operation is
        open so the whole run is captured and reportable. Without this a user can
        scan, open sessions and crack creds, then find `op report` has nothing to
        report because no op was ever opened (records tag to the current op, which
        was None). Mirrors a default workspace; `op new <name>` starts a named one.
        """
        self._ensure_operation()

    def _ensure_operation(self) -> None:
        """Open a default operation if none is current (idempotent)."""
        if self.fw.current_op() is not None:
            return
        op_id = self.fw.op_new("default")
        print(col(f"[*] operation #{op_id} 'default' opened — this run is tracked for "
                  "reporting (op report <file>); use 'op new <name>' for a named one",
                  "dim"))

    def _close_dialer(self) -> None:
        """Release the current scan dialer's relays (best-effort) before swapping it,
        so a pivot's socat/nc listeners don't linger on the pivot host."""
        closer = getattr(self.fw.dialer, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:  # noqa: BLE001 - cleanup is best-effort
                pass

    # --- presentation ---
    def _banner(self) -> None:
        counts: dict[str, int] = {}
        for key, _ in self.fw.loader.all():
            t = key.split("/", 1)[0]
            counts[t] = counts.get(t, 0) + 1
        print(col("◆ EREBUS", "accent"))
        summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "no modules"
        print(col(f"  modules: {summary}", "dim"))
        print(col("  authorized testing only · scope gate ENABLED "
                  "(deny-all until configured)", "dim"))

    def _on_log(self, e: ev.Event) -> None:
        level = e.data.get("level", "info")
        print(f"{col(_GLYPH.get(level, '[*]'), level)} {e.data.get('msg', '')}")

    def _refresh_prompt(self) -> None:
        if self.module:
            ctx = f"{self.module.type.value}({self.module.name})"
            self.prompt = f"{col('erebus', 'accent')} {col(ctx, 'info')} > "
        else:
            self.prompt = f"{col('erebus', 'accent')} > "

    def _status(self) -> None:
        s = self.fw
        op = s.current_op()
        op_part = f"· op: {op['codename'] or op['name']} " if op is not None else ""
        line = (f"[ {s.config['edition']} · scope: {len(s.scope.show())} rule(s) "
                f"· sessions: {len(s.sessions.live())} · jobs: {len(s.jobs())} "
                f"{op_part}· Tor: {'on' if s.config['tor'] else 'off'} ]")
        print(col(line, "dim"))

    # --- commands ---
    def do_search(self, arg: str) -> None:
        """search <text>  — find modules by name/description/ATT&CK."""
        for key, cls in self.fw.search(arg):
            print(f"  {key:40} {cls.rank.name:9} {','.join(cls.attack)}")

    def do_use(self, arg: str) -> None:
        """use <module>  — select a module."""
        try:
            self.module = self.fw.use(arg.strip())
        except KeyError as e:
            print(col(str(e), "error"))
            return
        self._refresh_prompt()

    def do_back(self, arg: str) -> None:
        """back  — deselect the current module."""
        self.module = None
        self._refresh_prompt()

    def do_info(self, arg: str) -> None:
        """info  — show metadata + options for the selected module."""
        m = self.module
        if not m:
            print("no module selected")
            return
        print(f"  {m.type.value}/{m.name}\n  {m.description}")
        print(f"  attack: {','.join(m.attack)}   rank: {m.rank.name}")
        self.do_options("")

    def do_options(self, arg: str) -> None:
        """options  — show the module's option values."""
        m = self.module
        if not m:
            print("no module selected")
            return
        print(f"  {'NAME':12} {'VALUE':22} REQ  DESCRIPTION")
        for s in m.options:
            val = m.datastore.get(s.name, "")
            print(f"  {s.name:12} {str(val):22} {'yes' if s.required else 'no ':3}  {s.desc}")

    def do_set(self, arg: str) -> None:
        """set <KEY> <VALUE>  — set an option."""
        m = self.module
        if not m:
            print("no module selected")
            return
        try:
            k, v = arg.split(None, 1)
        except ValueError:
            print("usage: set KEY VALUE")
            return
        try:
            m.set_option(k, v)
            print(f"{k.upper()} => {m.datastore.get(k)}")
        except OptionError as e:
            print(col(str(e), "error"))

    def do_unset(self, arg: str) -> None:
        """unset <KEY>  — clear an option."""
        if self.module:
            self.module.datastore.unset(arg.strip())

    def do_run(self, arg: str) -> None:
        """run  — validate options, check scope, execute."""
        m = self.module
        if not m:
            print("no module selected")
            return
        try:
            self.fw.run(m, background=True)
            self.fw.join()
        except (OptionError, ScopeError) as e:
            print(col(str(e), "error"))
        self._status()

    do_exploit = do_run

    def do_check(self, arg: str) -> None:
        """check  — run the selected module's vulnerability check (scope-gated)."""
        m = self.module
        if not m:
            print("no module selected")
            return
        try:
            result = self.fw.check(m)
        except (OptionError, ScopeError) as e:
            print(col(str(e), "error"))
            return
        val = getattr(result, "value", str(result))
        colour = {"vulnerable": "good", "safe": "info",
                  "unsupported": "warn"}.get(str(val), "dim")
        print(col(f"  check: {val}", colour))

    def do_subdomains(self, arg: str) -> None:
        """subdomains <domain> [sources]  — passive multi-source subdomain enum (shortcut).
        Runs auxiliary/gather/subdomain_enum without selecting it; [sources] is an optional
        comma list (e.g. crtsh,otx). Fully passive; discovered out-of-scope hosts are flagged."""
        parts = arg.split()
        if not parts:
            print("usage: subdomains <domain> [sources]   e.g. subdomains example.com crtsh,otx")
            return
        try:
            m = self.fw.use("auxiliary/gather/subdomain_enum")
        except KeyError as e:
            print(col(str(e), "error"))
            return
        try:
            m.set_option("DOMAIN", parts[0])
            if len(parts) > 1:
                m.set_option("SOURCES", parts[1])
            self.fw.run(m, background=True)
            self.fw.join()
        except (OptionError, ScopeError) as e:
            print(col(str(e), "error"))
        self._status()

    def _run_module(self, key: str, **opts: str) -> bool:
        """use/set/run a module in one shot (scope-gated). True if it ran."""
        try:
            m = self.fw.use(key)
            for k, v in opts.items():
                m.set_option(k, v)
            self.fw.run(m, background=True)
            self.fw.join()
            return True
        except KeyError as e:
            print(col(str(e), "error"))
        except (OptionError, ScopeError) as e:
            print(col(f"  {key}: {e}", "warn"))
        return False

    _RECON_PROBE_CAP = 50

    def do_recon(self, arg: str) -> None:
        """recon <domain> [probe]  — one-shot recon sweep. Passive multi-source subdomain
        enum (all sources) → resolve + scope-flag. Add 'probe' to also run a throttled
        http_probe + tls_scan fingerprint of the IN-SCOPE live hosts (active, opt-in)."""
        parts = arg.split()
        if not parts:
            print("usage: recon <domain> [probe]   (add 'probe' for a throttled active "
                  "fingerprint of in-scope hosts)")
            return
        domain = parts[0].strip().lower().lstrip("*.").strip(".")
        do_probe = any(p.lower() in ("probe", "active", "fingerprint") for p in parts[1:])

        print(col(f"[*] recon {domain}: passive subdomain enum (all sources)…", "accent"))
        if not self._run_module("auxiliary/gather/subdomain_enum", DOMAIN=domain):
            return

        base = "." + domain
        hosts = sorted({
            h["host"] for h in self.fw.store.hosts()
            if (h["host"] == domain or h["host"].endswith(base)) and self._recon_in_scope(h["host"])
        })
        print(col(f"[*] {len(hosts)} in-scope host(s) under {domain}", "info"))
        if not do_probe:
            print(col("    (passive only — add 'probe' to fingerprint them)", "dim"))
            self._status()
            return
        if not hosts:
            self._status()
            return

        targets = hosts[: self._RECON_PROBE_CAP]
        if len(hosts) > self._RECON_PROBE_CAP:
            print(col(f"[!] probing the first {self._RECON_PROBE_CAP}; re-run targeted for "
                      f"the other {len(hosts) - self._RECON_PROBE_CAP}", "warn"))
        print(col(f"[*] fingerprinting {len(targets)} in-scope host(s) — throttled, "
                  "https…", "accent"))
        for name in targets:
            self._run_module("auxiliary/scanner/http_probe", RHOSTS=name, PORTS="443,80",
                             THREADS="2")
            self._run_module("auxiliary/scanner/tls_scan", RHOSTS=name, THREADS="2")
        print(col(f"[+] recon sweep complete for {domain}", "good"))
        self._status()

    def _recon_in_scope(self, host: str) -> bool:
        """True when the gate would allow this host (so the probe pass never touches an
        out-of-scope one). 'off' (gate disabled) counts as in-scope."""
        classify = getattr(self.fw.scope, "classify", None)
        if callable(classify):
            return str(classify(host)) in ("in", "off")
        try:
            self.fw.scope.check([host])
            return True
        except ScopeError:
            return False

    def _scope_apex_domains(self) -> list[str]:
        """Apex domains to enumerate, from the scope's ``*.`` wildcard rules."""
        out: list[str] = []
        for rule in self.fw.scope.show():
            if rule.startswith("*."):
                base = rule[2:].strip().lower()
                if base and base not in out:
                    out.append(base)
        return out

    def do_autorecon(self, arg: str) -> None:
        """autorecon [<domains…>] [deep] | autorecon stop | autorecon status
        Unattended recon over every in-scope host: subdomain enum (all apexes) → throttled
        fingerprint → service→CVE correlation. Add 'deep' to also run nuclei (active).
        Runs in the background, scope-bounded; stop it any time with 'autorecon stop'.
        With no domains it uses the engagement scope's ``*.`` apexes."""
        from erebus.lib.autorecon import AutoRecon
        parts = arg.split()
        head = parts[0].lower() if parts else ""
        ar = getattr(self, "_autorecon", None)

        if head == "stop":
            if ar and ar.status()["state"] == "running":
                ar.stop()
                print(col("[*] autorecon: stopping after the current step…", "warn"))
            else:
                print("no autorecon is running")
            return
        if head == "status":
            if not ar:
                print("autorecon: idle (not started)")
                return
            s = ar.status()
            print(col(f"[auto] {s['state']} · {s['phase'] or '—'} · "
                      f"{s['done_hosts']}/{s['total_hosts']} host(s) · {s['elapsed']}s"
                      + (" · deep" if s['deep'] else ""), "info"))
            return

        if ar and ar.status()["state"] == "running":
            print(col("autorecon already running (autorecon status | autorecon stop)", "warn"))
            return
        tokens = parts[1:] if head == "start" else parts
        deep = any(t.lower() == "deep" for t in tokens)
        domains = [t for t in tokens if t.lower() != "deep"]
        if not domains:
            domains = self._scope_apex_domains()
        if not domains:
            print(col("no domains — pass them (autorecon example.com) or set up an "
                      "engagement first", "error"))
            return
        ar = AutoRecon(self.fw, domains, deep=deep, delay=0.5,
                       on_log=lambda m: print(col(m, "dim")))
        self._autorecon = ar
        ar.start()
        print(col(f"[+] autorecon started: {', '.join(domains)}"
                  + (" (deep/nuclei)" if deep else "")
                  + " — background; 'autorecon status' / 'autorecon stop'", "good"))

    def do_monitor(self, arg: str) -> None:
        """monitor | monitor status | monitor stop
           monitor start [<domains…>] [probe] [every <sec>]
           monitor snapshot [label]   — freeze the current recon surface now
           monitor diff [<id> <id>]   — what changed between two snapshots (default: last two)
        Continuous recon: re-run enum (+optional probe) on an interval and alert on new
        surface (new hosts/services, changed fingerprints). Background, scope-bounded."""
        from erebus.lib import recondiff
        from erebus.lib.reconmonitor import ReconMonitor

        parts = shlex.split(arg)
        head = parts[0].lower() if parts else "status"
        mon = getattr(self, "_monitor", None)

        if head in ("status", ""):
            if not mon:
                print("monitor: idle (not started)")
                return
            s = mon.status()
            print(col(f"[mon] {s['state']} · {', '.join(s['domains']) or '—'} · "
                      f"every {int(s['interval'])}s · {s['cycles']} cycle(s), "
                      f"{s['changes']} with changes · last: {s['last_summary'] or '—'}"
                      + (" · probe" if s['probe'] else ""), "info"))
            return
        if head == "stop":
            if mon and mon.status()["state"] == "running":
                mon.stop()
                print(col("[*] monitor: stopping after the current step…", "warn"))
            else:
                print("no monitor is running")
            return
        if head == "snapshot":
            label = parts[1] if len(parts) > 1 else "manual"
            snap = recondiff.capture(self.fw.store, in_scope=self._recon_in_scope,
                                     label=label, ts=time.time())
            sid = self.fw.store.add_snapshot(label, recondiff.to_json(snap))
            print(col(f"[+] snapshot #{sid} '{label}': {len(snap.hosts)} host(s), "
                      f"{len(snap.services)} service(s)", "good"))
            return
        if head == "diff":
            self._monitor_diff(parts[1:])
            return
        if head == "start":
            if mon and mon.status()["state"] == "running":
                print(col("monitor already running (monitor status | monitor stop)", "warn"))
                return
            tokens = parts[1:]
            interval = 3600.0
            if "every" in [t.lower() for t in tokens]:
                i = [t.lower() for t in tokens].index("every")
                try:
                    interval = float(tokens[i + 1])
                except (IndexError, ValueError):
                    print(col("  'every' needs a number of seconds", "error"))
                    return
                tokens = tokens[:i] + tokens[i + 2:]
            probe = any(t.lower() == "probe" for t in tokens)
            domains = [t for t in tokens if t.lower() != "probe"] or self._scope_apex_domains()
            if not domains:
                print(col("no domains — pass them (monitor start example.com) or set up an "
                          "engagement first", "error"))
                return
            mon = ReconMonitor(self.fw, domains, interval=interval, probe=probe,
                               on_log=lambda m: print(col(m, "dim")))
            self._monitor = mon
            mon.start()
            print(col(f"[+] monitor started: {', '.join(domains)} every {int(mon.interval)}s"
                      + (" (with probe)" if probe else "")
                      + " — background; 'monitor status' / 'monitor stop'", "good"))
            return
        print("usage: monitor [status|start|stop|snapshot|diff]")

    def _monitor_diff(self, args: list[str]) -> None:
        from erebus.lib import recondiff
        store = self.fw.store
        if len(args) >= 2:
            try:
                a, b = int(args[0]), int(args[1])
            except ValueError:
                print(col("  usage: monitor diff <old-id> <new-id>", "error"))
                return
            ra, rb = store.get_snapshot(a), store.get_snapshot(b)
        else:
            snaps = store.snapshots()
            if len(snaps) < 2:
                print(col("  need at least two snapshots (monitor snapshot) to diff", "dim"))
                return
            rb = store.get_snapshot(int(snaps[0]["id"]))     # newest
            ra = store.get_snapshot(int(snaps[1]["id"]))     # previous
        if ra is None or rb is None:
            print(col("  no such snapshot id", "error"))
            return
        old = recondiff.from_json(str(ra["data"]))
        new = recondiff.from_json(str(rb["data"]))
        delta = recondiff.diff(old, new)
        print(recondiff.render(delta, old.label or f"#{ra['id']}", new.label or f"#{rb['id']}"))

    def _notes_text(self) -> str:
        """The engagement notes file's content, if any (same path the RPC uses)."""
        env = os.environ.get("EREBUS_NOTES")
        path = env if env else os.path.join(os.path.expanduser("~/.erebus"), "notes.md")
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return ""

    def _op_report(self, args: list[str]) -> None:
        """op report <out.md|.html|.pdf>            — report the CURRENT op (live data)
           op report <archive.enc> <out.md|.html|.pdf> — report from a sealed archive"""
        from .reporting import archive, op_report
        from .reporting import report as rpt

        if len(args) == 1:
            out_path = args[0]
            cur = self.fw.current_op()
            if cur is None:
                print(col("  no operation open — pass an archive, or open an op", "dim"))
                return
            bundle = archive.build_op_archive(self.fw.store, int(cur["id"]),
                                              notes_text=self._notes_text())
        elif len(args) == 2:
            arc_path, out_path = args
            import getpass
            try:
                pw = getpass.getpass("archive passphrase: ")
            except (EOFError, KeyboardInterrupt):
                print()
                return
            try:
                with open(os.path.expanduser(arc_path), "rb") as fh:
                    blob = fh.read()
                bundle = archive.unseal(blob, pw)
            except (OSError, archive.crypto.DecryptError) as exc:
                print(col(f"  cannot read archive: {exc}", "error"))
                return
        else:
            print("usage: op report <out.md|out.html> | op report <archive.enc> <out>")
            return

        low = out_path.lower()
        try:
            if low.endswith(".pdf"):
                path = rpt.write_report_bytes(out_path, op_report.render_pdf(bundle),
                                              overwrite=True)
            else:
                content = (op_report.render_html(bundle) if low.endswith(".html")
                           else op_report.render_markdown(bundle))
                path = rpt.write_report(out_path, content, overwrite=True)
        except RuntimeError as exc:  # optional PDF dependency missing
            print(col(f"  {exc}", "error"))
            return
        except OSError as exc:
            print(col(f"  write failed: {exc}", "error"))
            return
        print(col(f"[+] wrote operation report → {path}", "good"))

    def _op_counts(self, op_id: int) -> str:
        """A one-line tally of what an operation has produced so far."""
        st = self.fw.store
        n_find = sum(1 for r in st.findings() if r["op_id"] == op_id)
        n_cred = sum(1 for r in st.credentials() if r["op_id"] == op_id)
        n_sess = sum(1 for r in st.sessions() if r["op_id"] == op_id)
        n_jobs = sum(1 for r in st.jobs() if r["op_id"] == op_id)
        return (f"{n_jobs} job(s) · {n_find} finding(s) · "
                f"{n_sess} session(s) · {n_cred} credential(s)")

    def do_op(self, arg: str) -> None:
        """op [status] | op new <name> [codename] | op end | op list
           op switch <id> | op artifact <kind> <description> | op teardown [confirm]
           op archive <path> | op report <out> | op report <archive> <out>
        Wrap work as a named operation; new records are tagged to it."""
        parts = shlex.split(arg)
        verb = parts[0] if parts else "status"

        if verb == "new":
            if len(parts) < 2:
                print("usage: op new <name> [codename]")
                return
            name = parts[1]
            codename = parts[2] if len(parts) > 2 else ""  # one-word codename
            if len(parts) > 3:
                # extra tokens are almost always a multi-line paste that collapsed
                # onto one line; ignore them rather than absorb them into the codename
                print(col("  note: ignoring extra text after the codename", "dim"))
            op_id = self.fw.op_new(name, codename=codename)
            label = codename or name
            print(col(f"[+] operation #{op_id} '{label}' opened — "
                      f"scope snapshotted, new records tagged to it", "good"))
            return

        if verb == "end":
            ended = self.fw.op_end()
            if ended is None:
                print(col("  (no operation open)", "dim"))
            else:
                print(col(f"[+] operation #{ended} closed", "good"))
            return

        if verb == "list":
            ops = self.fw.store.operations()
            if not ops:
                print(col("  (no operations — start one with: op new <name>)", "dim"))
            for o in ops:
                mark = col("●", "good") if o["status"] == "active" else col("○", "dim")
                tag = o["codename"] or o["name"]
                cur = col("  ← current", "accent") if o["id"] == self.fw.store.current_op_id else ""
                print(f"  {mark} #{o['id']:<3} {tag:24} {o['status']}{cur}")
            print(col("  switch back to one with: op switch <id>", "dim"))
            return

        if verb in ("switch", "resume", "use"):
            ref = parts[1].lstrip("#") if len(parts) > 1 else ""
            if not ref.isdigit():
                print("usage: op switch <id>   (see the ids in: op list)")
                return
            row = self.fw.op_switch(int(ref))
            if row is None:
                print(col(f"  no operation #{ref} — see `op list`", "error"))
                return
            tag = row["codename"] or row["name"]
            print(col(f"[+] switched to operation #{row['id']} '{tag}' — scope re-armed; "
                      f"jobs/findings/report now scoped to it", "good"))
            return

        if verb == "artifact":
            if self.fw.current_op() is None:
                print(col("  no operation open — start one with: op new <name>", "dim"))
                return
            if len(parts) < 3:
                print("usage: op artifact <kind> <description>")
                return
            kind = parts[1]
            descr = " ".join(parts[2:])
            aid = self.fw.op_log_artifact(kind, descr)
            print(col(f"[+] logged artifact #{aid} ({kind}) — teardown will list it "
                      f"for manual reversal", "good"))
            return

        if verb == "teardown":
            confirm = len(parts) > 1 and parts[1] == "confirm"
            res = self.fw.op_teardown(confirm=confirm)
            if res["op"] is None:
                print(col("  no operation open", "dim"))
                return
            if not confirm:
                print(col("◆ teardown plan (preview — add 'confirm' to execute)", "accent"))
                reset = ("" if res.get("dialer", "direct") == "direct"
                         else f", reset scan path ({res['dialer']} → direct)")
                print(col(f"  close {len(res['sessions'])} live session(s), "
                          f"{len(res['forwards'])} port-forward(s){reset}", "dim"))
                if res["artifacts"]:
                    print(col(f"  {len(res['artifacts'])} operator-logged artifact(s) "
                              f"to revert BY HAND (Erebus won't touch targets):", "warn"))
                    for a in res["artifacts"]:
                        hint = f" — {a['revert_hint']}" if a["revert_hint"] else ""
                        print(col(f"    · [{a['kind']}] {a['descr']}{hint}", "dim"))
                return
            reset = (f", reset scan path ({res['reset_dialer']} → direct)"
                     if res.get("reset_dialer") else "")
            sx = ", closed socks proxy" if res.get("closed_socks") else ""
            print(col(f"[+] teardown: closed {len(res['closed_sessions'])} session(s), "
                      f"{len(res['closed_forwards'])} forward(s){reset}{sx}", "good"))
            if res["pending_artifacts"]:
                print(col(f"  [!] {len(res['pending_artifacts'])} artifact(s) still need "
                          f"manual reversal (listed; targets untouched)", "warn"))
            return

        if verb == "archive":
            if self.fw.current_op() is None:
                print(col("  no operation open — start one with: op new <name>", "dim"))
                return
            if len(parts) < 2:
                print("usage: op archive <path>")
                return
            import getpass
            try:
                pw = getpass.getpass("archive passphrase: ")
                if pw != getpass.getpass("confirm passphrase: "):
                    print(col("  passphrases did not match", "error"))
                    return
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not pw:
                print(col("  empty passphrase — aborted", "error"))
                return
            try:
                summary = self.fw.op_archive(pw, parts[1], notes_text=self._notes_text())
            except (OSError, RuntimeError) as exc:
                print(col(f"  archive failed: {exc}", "error"))
                return
            print(col(f"[+] archived op #{summary['op']} → {summary['path']} "
                      f"({summary['bytes']} bytes, encrypted)", "good"))
            print(col(f"  sha256: {summary['sha256']}", "dim"))
            print(col(f"  records: {summary['records']}", "dim"))
            return

        if verb == "report":
            self._op_report(parts[1:])
            return

        if verb == "status":
            op = self.fw.current_op()
            if op is None:
                print(col("  no operation open — start one with: op new <name>", "dim"))
                return
            tag = op["codename"] or op["name"]
            print(col(f"◆ operation #{op['id']} — {tag}", "accent"))
            if op["codename"] and op["name"] != op["codename"]:
                print(col(f"  name: {op['name']}", "dim"))
            print(col(f"  status: {op['status']}", "dim"))
            print(col(f"  {self._op_counts(int(op['id']))}", "dim"))
            return

        print("usage: op [status | new <name> [codename] | end | list | "
              "switch <id> | artifact <kind> <descr> | teardown [confirm] | "
              "archive <path> | report <out> | report <archive> <out>]")

    def do_scope(self, arg: str) -> None:
        """scope [show | allow <cidr> | deny <cidr> | load <file>
                 | import <h1-scope-file> | diff <h1-scope-file> | sync <h1-scope-file>].

        `import` reads a HackerOne scope (structured JSON/CSV or a plain list) and
        *adds* the in-scope network targets. `diff` previews what re-importing an
        updated scope would change (what it adds and what it removes) without touching
        the gate; `sync` applies it — reconciling the gate to the program's current
        scope, so a host the program took out of scope stops being testable."""
        parts = shlex.split(arg)
        if not parts or parts[0] == "show":
            rules = self.fw.scope.show()
            if rules:
                for r in rules:
                    print("  " + r)
            else:
                print(col("  (empty — deny all; add with: scope allow <cidr>)", "dim"))
        elif parts[0] == "allow" and len(parts) > 1:
            self.fw.scope.allow(parts[1])
            self.fw.sync_op_scope()            # keep the open op's recorded scope current
            print(f"allowed {parts[1]}")
        elif parts[0] == "deny" and len(parts) > 1:
            self.fw.scope.deny(parts[1])
            self.fw.sync_op_scope()
            print(f"excluded {parts[1]}")
        elif parts[0] == "load" and len(parts) > 1:
            self.fw.scope.load(parts[1])
            self.fw.sync_op_scope()
            print("loaded")
        elif parts[0] == "import" and len(parts) > 1:
            self._scope_import(parts[1])
        elif parts[0] == "diff" and len(parts) > 1:
            self._scope_sync(parts[1], apply=False)
        elif parts[0] == "sync" and len(parts) > 1:
            self._scope_sync(parts[1], apply=True)
        else:
            print("usage: scope [show | allow <cidr> | deny <cidr> | load <file> "
                  "| import <h1-scope-file> | diff <h1-scope-file> "
                  "| sync <h1-scope-file>]")

    def do_scopes(self, arg: str) -> None:
        """scopes | scopes dir
        List scope files in the common drop-folder ($EREBUS_SCOPES, default
        ~/.erebus/scopes) — download a program's HackerOne CSV/JSON there and load it
        by name: `scope import <name>` or `engagement new <platform> <program> <name>`.
        `scopes dir` prints the folder path (creating it)."""
        from erebus.lib import scopes
        parts = shlex.split(arg)
        if parts and parts[0] == "dir":
            print(col(str(scopes.ensure_dir()), "info"))
            return
        files = scopes.list_scopes()
        print(col(f"  scope folder: {scopes.scopes_dir()}", "dim"))
        if not files:
            print(col("  (empty — drop a .csv/.json/.txt scope here, then "
                      "`scope import <name>`)", "dim"))
            return
        for p in files:
            kb = max(1, p.stat().st_size // 1024)
            print(f"  {p.stem:24} {p.suffix.lstrip('.'):5} {kb:>4} KB")
        print(col("  load one:  scope import <name>   |   "
                  "engagement new <platform> <program> <name>", "dim"))

    def _scope_load_file(self, path: str):  # type: ignore[no-untyped-def]
        """Resolve a scope name/path and parse it. Returns the parsed scope, or None
        (printing the reason) if it can't be resolved or read."""
        from erebus.lib import h1scope, scopes
        resolved = scopes.resolve(path)
        if resolved is None:
            print(col(f"  no scope '{path}' (a path, or a file in `scopes`); "
                      "see `scopes`", "error"))
            return None
        try:
            text = resolved.read_text()
        except OSError as exc:
            print(col(f"  cannot read {resolved}: {exc}", "error"))
            return None
        return h1scope.parse(text)

    def _scope_import(self, path: str) -> None:
        """Import a HackerOne scope file: add in-scope network targets, report skips."""
        parsed = self._scope_load_file(path)
        if parsed is None:
            return
        for rule in parsed.rules:
            self.fw.scope.allow(rule)
        for rule in parsed.deny:
            self.fw.scope.deny(rule)
        self.fw.sync_op_scope()
        print(col(f"  imported {len(parsed.rules)} in-scope rule(s), "
                  f"{len(parsed.deny)} exclusion(s)", "good"))
        for rule in parsed.rules:
            print(col(f"    + {rule}", "dim"))
        for rule in parsed.deny:
            print(col(f"    ! excluded {rule} (out of scope — enforced)", "accent"))
        for ident, reason in parsed.skipped:
            print(col(f"    - skipped {ident} — {reason}", "warn"))
        print(col("  review `scope show` against the program policy — and its "
                  "prohibited-activities list — before running anything", "warn"))

    def _scope_sync(self, path: str, apply: bool) -> None:
        """Preview (``apply=False``) or apply (``apply=True``) reconciling the gate to
        a program's current scope: add what's new, drop what the program no longer
        lists. Keeps the operator inside scope as the program updates it."""
        parsed = self._scope_load_file(path)
        if parsed is None:
            return
        diff = self.fw.scope.diff(parsed.rules, parsed.deny)
        if diff.empty():
            print(col("  already in sync — the gate matches this scope "
                      "(no rules added or removed)", "good"))
            for ident, reason in parsed.skipped:
                print(col(f"    - skipped {ident} — {reason}", "warn"))
            return

        verb = "sync would" if not apply else "synced:"
        print(col(f"  {verb} +{len(diff.allow_added)} in-scope, "
                  f"-{len(diff.allow_removed)} in-scope, "
                  f"+{len(diff.deny_added)} exclusion(s), "
                  f"-{len(diff.deny_removed)} exclusion(s)",
                  "good" if apply else "info"))
        for rule in diff.allow_added:
            print(col(f"    + allow {rule}", "dim"))
        for rule in diff.allow_removed:
            print(col(f"    - drop  {rule} (no longer in program scope — "
                      "will stop being testable)", "accent"))
        for rule in diff.deny_added:
            print(col(f"    ! exclude {rule} (newly out of scope — enforced)", "accent"))
        for rule in diff.deny_removed:
            print(col(f"    - unexclude {rule} (no longer excluded by the program)", "dim"))
        for ident, reason in parsed.skipped:
            print(col(f"    - skipped {ident} — {reason}", "warn"))

        if apply:
            self.fw.scope.sync(parsed.rules, parsed.deny)
            self.fw.sync_op_scope()
            print(col("  gate reconciled — review `scope show` against the program "
                      "policy before running anything", "warn"))
        else:
            print(col("  preview only — nothing changed; apply with "
                      f"`scope sync {path}`", "dim"))

    def do_engagement(self, arg: str) -> None:
        """engagement new <platform> <program> <scope-file> | show | platforms

        Set up a bounty engagement in one step: open a named operation, import the
        program's scope into the deny-all gate, attach the platform's rules of
        engagement, and record them in the report. platform = bugcrowd|hackerone|generic."""
        from erebus.lib import engagement as eng
        parts = shlex.split(arg)
        if not parts or parts[0] == "platforms":
            for p in eng.PLATFORMS.values():
                print(f"  {p.key:10} {p.name}")
            return
        if parts[0] == "show":
            self._engagement_show()
            return
        if parts[0] == "new" and len(parts) >= 4:
            self._engagement_new(parts[1], parts[2], parts[3])
            return
        print("usage: engagement new <platform> <program> <scope-file> | show | platforms")

    def _engagement_new(self, platform_key: str, program: str, scopefile: str) -> None:
        from erebus.lib import engagement as eng
        from erebus.lib import scopes
        resolved = scopes.resolve(scopefile)
        if resolved is None:
            print(col(f"  no scope '{scopefile}' (a path, or a file in `scopes`); "
                      "see `scopes`", "error"))
            return
        try:
            text = resolved.read_text()
        except OSError as exc:
            print(col(f"  cannot read {resolved}: {exc}", "error"))
            return
        try:
            res = eng.setup(self.fw, platform_key, program, text)
        except ValueError as exc:
            print(col(f"  {exc}", "error"))
            return

        print(col(f"[+] engagement #{res['op']}: {res['platform_name']} / {program}",
                  "good"))
        print(col(f"    scope: {len(res['allow'])} in-scope, {len(res['deny'])} excluded",
                  "dim"))
        for rule in res["allow"]:
            print(col(f"      + {rule}", "dim"))
        for rule in res["deny"]:
            print(col(f"      ! {rule} (excluded — enforced)", "accent"))
        for s in res["skipped"]:
            print(col(f"      - skipped {s['identifier']} — {s['reason']}", "warn"))
        if res["notes_path"]:
            print(col(f"    rules of engagement → {res['notes_path']} "
                      "(included in op report)", "dim"))
        print(col("  ── pre-flight rules ──", "accent"))
        for rule in res["rules"]:
            print(col(f"   • {rule}", "warn"))
        print(col("  the program brief/policy supersedes these — read it first", "warn"))

    def _engagement_show(self) -> None:
        op = self.fw.current_op()
        if op is None:
            print(col("  no engagement open — start one with: "
                      "engagement new <platform> <program> <scope-file>", "dim"))
            return
        print(col(f"◆ engagement #{op['id']} — {op['codename'] or '?'} / {op['name']}",
                  "accent"))
        rules = self.fw.scope.show()
        print(col("  scope:" if rules else "  scope: (empty)", "dim"))
        for r in rules:
            print("    " + r)

    def do_header(self, arg: str) -> None:
        """header set <Name> <value> | show | clear [<Name>]

        Set an engagement-wide HTTP header sent on EVERY outbound request a module makes
        — e.g. the attribution header bug-bounty programs require
        (`header set X-HackerOne-Handle your-handle`). Persisted across restarts."""
        parts = shlex.split(arg)
        if not parts or parts[0] == "show":
            hdrs = self.fw.http_headers
            if not hdrs:
                print(col("  no engagement headers set", "dim"))
            for k, v in hdrs.items():
                print(f"  {k}: {v}")
            return
        if parts[0] == "set" and len(parts) >= 3:
            name = parts[1]
            value = " ".join(parts[2:])
            self.fw.set_http_header(name, value)
            print(col(f"[+] header set — sent on every request: {name}: {value}", "good"))
            return
        if parts[0] == "clear":
            if len(parts) >= 2:
                self.fw.clear_http_header(parts[1])
                print(col(f"  cleared header {parts[1]}", "dim"))
            else:
                self.fw.clear_http_header()
                print(col("  cleared all engagement headers", "dim"))
            return
        print("usage: header set <Name> <value> | show | clear [<Name>]")

    def do_hosts(self, arg: str) -> None:
        """hosts [-a]  — list discovered targets (hides 'down' hosts; -a shows all)."""
        show_all = arg.strip() in ("-a", "--all", "all")
        rows = self.fw.store.hosts()
        shown = [r for r in rows if show_all or r["status"] != "down"]
        if not shown:
            print(col("  (no hosts)" if show_all else "  (no live hosts — 'hosts -a' "
                      "to include 'down')", "dim"))
        for r in shown:
            print(f"  {r['host']:18} {r['status']}")
        hidden = len(rows) - len(shown)
        if hidden and not show_all:
            print(col(f"  … {hidden} 'down' host(s) hidden — 'hosts -a' to show all", "dim"))

    def do_services(self, arg: str) -> None:
        """services  — list discovered services."""
        for r in self.fw.store.services():
            print(f"  {r['host']:18} {r['port']}/{r['proto']:4} {r['banner']}")

    def do_findings(self, arg: str) -> None:
        """findings  — list findings."""
        for r in self.fw.store.findings():
            print(f"  {r['host']:18} {r['severity']:8} {r['title']}")

    def do_jobs(self, arg: str) -> None:
        """jobs [all]  — this engagement's job history, newest first (from the store,
        so completed/failed/interrupted runs show too, not just what's running).
        `jobs all` ignores the op filter and lists every operation's jobs (the op
        each ran under is shown), so history from a prior engagement is visible."""
        from .ui import tui
        all_ops = arg.strip().lower() in ("all", "-a", "--all")
        rows = tui.job_rows(self.fw, all_ops=all_ops)
        if not rows:
            print(col("  (no jobs yet — run a module, or `jobs all` to see other ops)"
                      if not all_ops else "  (no jobs recorded yet)", "dim"))
            return
        print(col(f"  job history — {'all operations' if all_ops else 'this operation'}"
                  f" ({len(rows)})", "accent"))
        key = {"running": "info", "done": "good", "error": "error",
               "interrupted": "warn", "queued": "dim"}
        for r in rows:
            status = col(f"{r['status']:11}", key.get(r["status"], "dim"))
            print(f"  {r['id']:<4} {status} {str(r['op']):14} {r['module']:28} "
                  f"{r['target']:24} {r['started']:12} {r['dur']}")

    def _scope_asset_for(self, host: str) -> str:
        """The in-scope rule that covers ``host`` (so an H1 report names the listed
        asset, not just the sub-host); falls back to the host itself."""
        host = (host or "").strip().lower()
        if not host:
            return host
        best = ""
        for rule in self.fw.scope.show():
            if rule.startswith("!"):
                continue
            r = rule.lower()
            apex = r[2:] if r.startswith("*.") else r
            if host == apex or host.endswith("." + apex):
                if len(rule) > len(best):     # prefer the most specific covering rule
                    best = rule
        return best or host

    def do_submission(self, arg: str) -> None:
        """submission | submission <n> [out.md]
        Draft a HackerOne report from a finding. No arg lists findings numbered
        worst-first; `submission <n>` prints the draft; add a path to write it."""
        from .lib import h1report

        findings = h1report.sort_findings([dict(r) for r in self.fw.store.findings()])
        if not findings:
            print(col("  no findings recorded yet", "dim"))
            return

        parts = shlex.split(arg)
        if not parts:
            print(col("  pick a finding, then: submission <n> [out.md]", "dim"))
            for i, f in enumerate(findings, 1):
                print(f"  {i:>3}  {str(f.get('severity') or 'info'):8} "
                      f"{str(f.get('host') or ''):18} {f.get('title') or ''}")
            return

        try:
            n = int(parts[0])
        except ValueError:
            print(col("  usage: submission <n> [out.md]", "error"))
            return
        if not 1 <= n <= len(findings):
            print(col(f"  no finding {n} (have 1..{len(findings)})", "error"))
            return

        finding = findings[n - 1]
        op = self.fw.current_op()
        program = str(op["name"]) if op is not None else ""
        asset = self._scope_asset_for(str(finding.get("host") or ""))
        sub = h1report.render_submission(finding, program=program, asset=asset)

        if len(parts) >= 2:
            from .reporting import report as rpt
            try:
                path = rpt.write_report(parts[1], sub.markdown, overwrite=True)
            except OSError as exc:
                print(col(f"  write failed: {exc}", "error"))
                return
            print(col(f"[+] wrote HackerOne draft → {path}", "good"))
            print(col(f"    {sub.severity} · {sub.weakness_id} {sub.weakness_name} · "
                      f"asset {sub.asset}", "dim"))
            return

        print(sub.markdown)

    def do_sessions(self, arg: str) -> None:
        """sessions | sessions -i <id> | sessions -k <id>
        List live sessions, interact with one, or kill one."""
        parts = shlex.split(arg)
        mgr = self.fw.sessions
        if not parts:
            live = mgr.live()
            if not live:
                print(col("  (no live sessions)", "dim"))
            for s in live:
                print(f"  {s.id:<3} {s.kind:6} {s.host}:{s.port}  {s.transport}")
            return
        if parts[0] == "-k" and len(parts) > 1:
            mgr.close(int(parts[1]))
            print(f"closed session {parts[1]}")
            return
        if parts[0] == "-i" and len(parts) > 1:
            self._interact(int(parts[1]))
            return
        print("usage: sessions [-i <id> | -k <id>]")

    def _interact(self, sid: int) -> None:
        sess = self.fw.sessions.get(sid)
        if sess is None or not sess.alive:
            print(col(f"  no live session {sid}", "error"))
            return
        print(col(f"  session {sid} ({sess.host}:{sess.port}) — commands run on the "
                  f"target; 'background' to leave", "dim"))
        banner = sess.recv(timeout=0.3)
        if banner:
            print(banner.decode(errors="replace"), end="")
        while True:
            try:
                line = input(col(f"session {sid} > ", "accent"))
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if line.strip() in ("background", "bg", "exit"):
                return
            if not sess.alive:
                print(col("  session closed", "warn"))
                return
            try:
                out = sess.command(line)
            except OSError as exc:
                print(col(f"  session error: {exc}", "error"))
                self.fw.sessions.close(sid)
                return
            if out:
                print(out, end="" if out.endswith("\n") else "\n")

    def do_pivot(self, arg: str) -> None:
        """pivot | pivot open <rhost> <rport> [-s <sid>] [-r <sid,sid,..>] [-l <lport>]
               | pivot auto <target> <rport> | pivot close <id>
               | pivot via <sid> | pivot via off
        List/open/close scope-gated port-forwards; `auto` picks the shortest pivot
        chain to a target from live sessions and opens it; `via` routes module
        scans through a pivot session (reaching hosts only the pivot can see).
        """
        from .core.autoroute import plan_route
        from .core.dial import DirectDialer, SessionDialer
        from .core.pivot import session_socat_relay

        parts = shlex.split(arg)
        pm = self.fw.pivots
        if not parts or parts[0] in ("list", "ls"):
            fwds = pm.list()
            if not fwds:
                print(col("  (no active pivots)", "dim"))
            for f in fwds:
                chain = " -> ".join([f"{f.lhost}:{f.lport}", *f.hops,
                                     f"{f.rhost}:{f.rport}"])
                print(f"  {f.id:<3} {chain}  [{f.via}]  conns={f.conns}")
            via = getattr(self.fw.dialer, "name", "direct")
            print(col(f"  scan path: {via}", "dim"))
            return
        if parts[0] == "via" and len(parts) > 1:
            if parts[1] in ("off", "direct", "none"):
                self._close_dialer()        # kill any relays before going direct
                self.fw.dialer = DirectDialer()
                print(col("  scans now dial downstreams directly", "good"))
                return
            sess = self.fw.sessions.get(int(parts[1]))
            if sess is None or not sess.alive:
                print(col(f"  no live session {parts[1]}", "error"))
                return
            self._close_dialer()            # tear down the previous pivot's relays first
            self.fw.dialer = SessionDialer(sess)
            print(col(f"  scans now route through session {sess.id} ({sess.host})", "good"))
            return
        if parts[0] == "auto" and len(parts) >= 3:
            target, rport = parts[1], int(parts[2])
            live_sessions = self.fw.sessions.live()
            plan = plan_route(target, live_sessions)   # type: ignore[arg-type]
            if plan is None:
                print(col(f"  no route to {target} — no live session shares its subnet "
                          f"(get a shell closer to it first)", "warn"))
                return
            if not plan:
                print(col(f"  {target} is already a live session host — no pivot needed",
                          "good"))
                return
            chain = " -> ".join(f"{s.id}:{s.host}" for s in plan)
            print(col(f"  route: erebus -> {chain} -> {target}:{rport}", "dim"))
            try:
                fwd = pm.open_route(plan, target, rport)   # type: ignore[arg-type]
            except ScopeError as exc:
                print(col(f"  refused (out of scope): {exc}", "error"))
                return
            except OSError as exc:
                print(col(f"  could not bind: {exc}", "error"))
                return
            print(col(f"  pivot {fwd.id}: {fwd.lhost}:{fwd.lport} -> {target}:{rport} "
                      f"[{fwd.via}]", "good"))
            return
        if parts[0] == "reconnect":
            res = self.fw.pivot_reconnect()
            rc, pend, fail = res["reconnected"], res["pending"], res["failed"]
            sx = res.get("socks", {})
            print(col(f"  reconnected {len(rc)} forward(s)"
                      + (f", socks on :{sx['lport']}" if sx.get("restarted") else ""), "good"))
            for spec in pend:
                print(col(f"  pending {spec['rhost']}:{spec['rport']} [{spec['via']}] "
                          f"— needs its session(s) live again", "warn"))
            for spec in fail:
                print(col(f"  failed {spec['rhost']}:{spec['rport']} [{spec['via']}]",
                          "error"))
            return
        if parts[0] == "close" and len(parts) > 1:
            ok = pm.close(int(parts[1]))
            print(f"closed pivot {parts[1]}" if ok else col(f"  no pivot {parts[1]}", "warn"))
            return
        if parts[0] == "open" and len(parts) >= 3:
            rhost, rport = parts[1], int(parts[2])
            lport, sid, route = 0, None, None
            i = 3
            while i < len(parts):
                if parts[i] == "-l" and i + 1 < len(parts):
                    lport = int(parts[i + 1])
                    i += 2
                elif parts[i] == "-s" and i + 1 < len(parts):
                    sid = int(parts[i + 1])
                    i += 2
                elif parts[i] == "-r" and i + 1 < len(parts):
                    route = [int(x) for x in parts[i + 1].split(",") if x.strip()]
                    i += 2
                else:
                    i += 1
            try:
                if route:
                    sessions = [self.fw.sessions.get(s) for s in route]
                    if any(s is None or not s.alive for s in sessions):
                        print(col("  one or more route sessions are not live", "error"))
                        return
                    fwd = pm.open_route(sessions, rhost, rport, lport=lport)  # type: ignore[arg-type]
                elif sid is not None:
                    sess = self.fw.sessions.get(sid)
                    if sess is None or not sess.alive:
                        print(col(f"  no live session {sid}", "error"))
                        return
                    relay = session_socat_relay(sess, rhost, rport, rport)
                    fwd = pm.open(rhost, rport, lport=lport, relay=relay, via=f"session:{sid}")
                else:
                    fwd = pm.open(rhost, rport, lport=lport)
            except ScopeError as exc:
                print(col(f"  refused (out of scope): {exc}", "error"))
                return
            except OSError as exc:
                print(col(f"  could not bind: {exc}", "error"))
                return
            chain = " -> ".join([f"{fwd.lhost}:{fwd.lport}", *fwd.hops,
                                 f"{fwd.rhost}:{fwd.rport}"])
            print(col(f"  pivot {fwd.id}: {chain}  [{fwd.via}]", "good"))
            return
        print("usage: pivot [list | open <rhost> <rport> [-s sid|-r sid,sid][-l lport] "
              "| auto <target> <rport> | reconnect | close <id> | via <sid>|off]")

    def do_socks(self, arg: str) -> None:
        """socks | socks on [lport] | socks off
        Run a scope-gated SOCKS5 proxy. Point a browser / curl / proxychains at it
        and every CONNECT is scope-checked then routed through the active scan path
        (direct, or a pivot session set with `pivot via`).
        """
        parts = shlex.split(arg)
        sx = self.fw.socks
        if not parts or parts[0] in ("status", "list"):
            if sx.running:
                via = getattr(self.fw.dialer, "name", "direct")
                print(col(f"  socks5 {sx.lhost}:{sx.lport}  via {via}  conns={sx.conns}",
                          "good"))
            else:
                print(col("  socks proxy not running — 'socks on [port]'", "dim"))
            return
        if parts[0] in ("off", "stop"):
            print("socks proxy stopped" if sx.stop() else col("  not running", "warn"))
            return
        if parts[0] in ("on", "start"):
            if sx.running:
                print(col(f"  already running on {sx.lhost}:{sx.lport}", "warn"))
                return
            lport = int(parts[1]) if len(parts) > 1 else 1080
            try:
                host, port = sx.start(lport=lport)
            except OSError as exc:
                print(col(f"  could not bind: {exc}", "error"))
                return
            via = getattr(self.fw.dialer, "name", "direct")
            print(col(f"  socks5 on {host}:{port}  via {via}  "
                      f"(scope-gated; e.g. curl --socks5-hostname {host}:{port} ...)", "good"))
            return
        print("usage: socks [status | on [lport] | off]")

    def do_vuln(self, arg: str) -> None:
        """vuln <product> [version]  — correlate against the intel DB (NVD/KEV/EPSS)."""
        parts = arg.split()
        if not parts:
            print("usage: vuln <product> [version]")
            return
        from .intel import default_db_path
        from .intel.db import IntelStore

        store = IntelStore(default_db_path())
        if store.count() == 0:
            print(col("  intel DB empty — run: erebus intel update", "warn"))
            return
        rows = store.correlate(parts[0], parts[1] if len(parts) > 1 else "")
        if not rows:
            print("  no matching CVEs")
        for r in rows[:15]:
            kev = col(" KEV", "error") if r["kev"] else ""
            epss = f" EPSS={r['epss']:.2f}" if r["epss"] is not None else ""
            print(f"  {r['id']:16} {r['severity'] or '-':9} CVSS={r['cvss']}{epss}{kev}")

    def do_attack(self, arg: str) -> None:
        """attack  — ATT&CK coverage matrix: what the modules cover vs what's been run."""
        from .attackmatrix import build_attack_matrix
        m = build_attack_matrix(self.fw.loader, self.fw.store)
        s = m["stats"]
        print(col(f"◆ ATT&CK coverage — {s['techniques_covered']} technique(s) across "
                  f"{s['tactics_touched']} tactic(s); {s['techniques_exercised']} exercised",
                  "accent"))
        for tac in m["tactics"]:
            print(col(f"  {tac['tactic']}  ({tac['exercised']}/{len(tac['techniques'])} "
                      f"exercised)", "info"))
            for e in tac["techniques"]:
                mark = (col("●", "good") if e["exercised"]
                        else (col("○", "dim") if e["covered"] else col("·", "dim")))
                subs = e.get("subtechniques") or []
                sub_s = (" " + col("[" + ", ".join(s.split(".", 1)[1] for s in subs) + "]",
                                   "accent")) if subs else ""
                print(f"    {mark} {e['id']:10} {e['name']}{sub_s}")
                ds = e.get("data_sources") or []
                if ds:
                    print(col(f"        detect: {', '.join(ds)}", "dim"))

    def do_detections(self, arg: str) -> None:
        """detections | detections <Txxxx> | detections log | detections export <path>
        Purple-team companion: per technique, what to watch and a Sigma-style rule.
        `<Txxxx>` prints one rule; `log` prints the "what to log" onboarding for the
        data sources in play; `export <path>` writes the full set as Markdown.
        """
        from .reporting.detections import build_detections, render_markdown
        data = build_detections(self.fw.loader, self.fw.store)
        parts = shlex.split(arg)
        if parts and parts[0] in ("log", "logging", "sources"):
            guidance = data.get("guidance") or []
            if not guidance:
                print(col("  no data sources in play yet", "dim"))
                return
            print(col("◆ What to log — turn these on so the detections have data", "accent"))
            for g in guidance:
                print(f"  {g['source']}  " + col(f"({g['category']})", "info"))
                print(col(f"      {g['what']}", "dim"))
                for step in g["enable"]:
                    print(col(f"      · {step}", "dim"))
            return
        if parts and parts[0] == "export" and len(parts) > 1:
            from pathlib import Path
            path = Path(parts[1]).expanduser()
            path.write_text(render_markdown(data), encoding="utf-8")
            print(col(f"[+] wrote {data['stats']['techniques']} detection(s) → {path}",
                      "good"))
            return
        if parts:
            want = parts[0].upper()
            hit = next((d for d in data["detections"] if d["id"] == want), None)
            if hit is None:
                print(col(f"  no covered technique {want}", "warn"))
                return
            print(hit["sigma"], end="")
            return
        s = data["stats"]
        print(col(f"◆ Detections — {s['techniques']} technique(s); {s['exercised']} "
                  f"exercised; {s['data_sources']} data source(s)", "accent"))
        for d in data["detections"]:
            mark = col("●", "good") if d["exercised"] else col("○", "dim")
            print(f"  {mark} {d['id']:10} {d['name']}  "
                  + col(f"[{d['tactic']}]", "info"))
            print(col(f"      watch: {d['watch']}  ·  logsource: {d['logsource']['category']}",
                      "dim"))
        print(col("  detections <Txxxx> for a rule · detections log · "
                  "detections export <path>", "dim"))

    def do_remediation(self, arg: str) -> None:
        """remediation | remediation export <path>
        Risk-scored fix plan: findings ranked by severity × exposure × reachability,
        each with a priority (P1-P4) and concrete remediation guidance.
        """
        from .reporting.remediation import build_remediation, render_markdown
        data = build_remediation(self.fw.store)
        parts = shlex.split(arg)
        if parts and parts[0] == "export" and len(parts) > 1:
            from pathlib import Path
            path = Path(parts[1]).expanduser()
            path.write_text(render_markdown(data), encoding="utf-8")
            print(col(f"[+] wrote remediation plan ({data['stats']['findings']} finding(s)) "
                      f"→ {path}", "good"))
            return
        s = data["stats"]
        print(col(f"◆ Remediation — {s['findings']} finding(s): P1 {s['P1']} · P2 {s['P2']} "
                  f"· P3 {s['P3']} · P4 {s['P4']}", "accent"))
        pri_col = {"P1": "error", "P2": "warn", "P3": "info", "P4": "dim"}
        for i in data["items"][:40]:
            f = i["factors"]
            print(f"  {col(i['priority'], pri_col.get(i['priority'], 'dim'))} "
                  f"{i['score']:>6}  {str(i['severity']):8} {i['host']:16} {i['title']}")
            print(col(f"        exposure={f['exposure']} reach={f['reachability']}"
                      + (f" cvss={f['cvss']}" if f['cvss'] is not None else "")
                      + (" KEV" if f['kev'] else "")
                      + f"  ·  fix: {i['guidance']}", "dim"))
        if len(data["items"]) > 40:
            print(col(f"  … and {len(data['items']) - 40} more "
                      f"(remediation export <path> for all)", "dim"))

    def do_ask(self, arg: str) -> None:
        """ask <question>  — ask the LLM copilot about the current engagement."""
        import os

        from .connectors.base import ConnectorError
        from .connectors.llm import LLMConnector
        from .copilot import Copilot

        question = arg.strip()
        if not question:
            print("usage: ask <question>")
            return
        provider = os.environ.get("EREBUS_LLM", "anthropic")
        try:
            connector = LLMConnector(self.fw.vault, provider=provider,
                                     offline=bool(self.fw.config.get("offline")),
                                     tor=bool(self.fw.config.get("tor")))
            answer = Copilot(self.fw, connector).ask(question)
        except ConnectorError as exc:
            print(col(f"copilot unavailable: {exc}", "warn"))
            return
        print(col(answer.strip(), "info"))

    def do_note(self, arg: str) -> None:
        """note <text>  — add a timestamped note to the engagement notes (goes into the
        report's Notes section). With no text, shows where notes are written."""
        from .lib.engagement import append_note, notes_path
        text = arg.strip()
        if not text:
            print(col(f"  notes file: {notes_path()}", "dim"))
            print("  usage: note <text>")
            return
        wrote = append_note(f"NOTE: {text}")
        print(col(f"[+] noted → {wrote or notes_path()}", "good"))

    def do_reload(self, arg: str) -> None:
        """reload  — re-scan the modules/ tree."""
        self.fw.loader.discover()
        print("reloaded")

    def do_exit(self, arg: str) -> bool:
        """exit  — quit."""
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def emptyline(self) -> bool:
        return False


def add_console_args(p: argparse.ArgumentParser) -> None:
    """Register the console's options on ``p`` (shared by ereconsole and `erebus console`)."""
    p.add_argument("--store", default=None, metavar="PATH",
                   help="framework datastore file; persists runs "
                        "(default: ~/.erebus/lab.db; pass :memory: for amnesic)")
    p.add_argument("--edition", choices=["workstation", "live"], default="workstation",
                   help="live keeps no logs/journal/evidence/vault on disk")
    p.add_argument("--log", default=None, metavar="PATH",
                   help="append every event to this JSONL activity log (workstation only)")
    p.add_argument("--journal-dir", default=None, metavar="DIR",
                   help="write a JSONL transcript per session here (workstation only)")
    p.add_argument("--evidence-dir", default=None, metavar="DIR",
                   help="store hashed evidence artifacts here (workstation only)")
    p.add_argument("--token", default=None, metavar="TOKEN",
                   help="RPC bearer token for --serve (generated if unset)")
    p.add_argument("--serve", action="store_true",
                   help="also serve the live 3D dashboard, sharing THIS console's state")
    p.add_argument("--host", default="127.0.0.1", help="dashboard bind host (with --serve)")
    p.add_argument("--port", type=int, default=8777, help="dashboard port (with --serve)")
    p.add_argument("--scope", default=None, metavar="FILE",
                   help="preload scope guardrails from a file (one target per line)")
    p.add_argument("--enable-session-exec", action="store_true",
                   help="allow the web API to run commands on caught sessions "
                        "(opt-in, audited; off by default)")
    p.add_argument("--lab", action="store_true",
                   help="LAB MODE: disable the scope gate (allow-all) — isolated lab networks only")


def build_framework(store: str = ":memory:", edition: str = "workstation",
                    log: str | None = None, journal_dir: str | None = None,
                    evidence_dir: str | None = None) -> Framework:
    """Construct the console's Framework from the console options."""
    return Framework(store_path=store, edition=edition, log_path=log,
                     journal_dir=journal_dir, evidence_dir=evidence_dir)


def launch(store: str | None = None, edition: str = "workstation", log: str | None = None,
           journal_dir: str | None = None, evidence_dir: str | None = None,
           serve: bool = False, host: str = "127.0.0.1", port: int = 8777,
           token: str | None = None, scope_file: str | None = None,
           lab: bool = False, enable_session_exec: bool = False) -> None:
    """Build the framework, optionally co-host the dashboard, and run the REPL."""
    if store is None:
        from .core.datastore import default_store_path
        store = ":memory:" if edition == "live" else default_store_path()
    fw = build_framework(store, edition, log, journal_dir, evidence_dir)
    print_banner(fw)
    if store != ":memory:":
        print(col(f"  datastore: {store} (persists across restarts)", "dim"))
    if scope_file:
        fw.scope.load(scope_file)
        print(col(f"  scope: loaded {len(fw.scope.show())} rule(s) from {scope_file}", "dim"))
    if lab:
        fw.scope.enabled = False
        print(col("  [!] LAB MODE — scope gate OFF (allow-all); isolated lab only", "warn"))
    server = None
    if serve:
        from .rpc.server import serve_in_thread
        try:
            server, _, tok = serve_in_thread(fw, host=host, port=port, token=token,
                                             enable_session_exec=enable_session_exec)
            print(col(f"  RPC token: {tok}", "dim"))
            from .lib.term import link as _link
            print(col(f"◆ dashboard → {_link(f'http://{host}:{port}')}  "
                      f"(live; shares this console)", "accent"))
        except RuntimeError as exc:
            print(col(f"[!] dashboard not started: {exc}", "warn"))
    try:
        EreConsole(framework=fw, banner=False).cmdloop()
    except KeyboardInterrupt:
        print()
    finally:
        if server is not None:
            server.should_exit = True


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="ereconsole",
                                description="Erebus interactive console (authorized use only)")
    add_console_args(p)
    ns = p.parse_args(argv)
    launch(store=ns.store, edition=ns.edition, log=ns.log, journal_dir=ns.journal_dir,
           evidence_dir=ns.evidence_dir, serve=ns.serve, host=ns.host, port=ns.port,
           token=ns.token, scope_file=ns.scope, lab=ns.lab,
           enable_session_exec=ns.enable_session_exec)
