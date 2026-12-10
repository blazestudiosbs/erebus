"""`erebus` CLI entry point."""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from typing import Any

from .console import add_console_args
from .console import launch as console_launch
from .intel import default_db_path
from .intel import ingest as intel_ingest
from .intel.db import IntelStore
from .lib.version import version_line


def _fmt(r: sqlite3.Row, store: IntelStore, short: bool = False) -> str:
    kev = " KEV" if r["kev"] else ""
    epss = f" EPSS={r['epss']:.2f}" if r["epss"] is not None else ""
    cvss = f" CVSS={r['cvss']}" if r["cvss"] is not None else ""
    head = f"{r['id']:16} {r['severity'] or '-':9}{cvss}{epss}{kev}"
    if short:
        return "  " + head
    edb = store.edb_for(r["id"])
    lines = [head, f"  {r['summary']}"]
    if edb:
        lines.append("  EDB: " + ", ".join(edb))
    if r["cwe"]:
        lines.append(f"  {r['cwe']}")
    return "\n".join(lines)


def _vault_key(name: str) -> str | None:
    """A key from the vault, or None if it's missing or no vault backend is installed."""
    from .connectors.vault import VaultError, open_vault
    try:
        return open_vault().get(name)
    except VaultError:
        return None


def _vault(args: argparse.Namespace, vault: Any = None) -> int:
    """Manage connector API keys. Values are prompted for (hidden), never taken as arguments."""
    import getpass

    from .connectors.vault import VaultError, open_vault

    if args.edition == "live":
        print("error: the live edition keeps no secrets on disk; keys live only in memory")
        return 2
    v = vault if vault is not None else open_vault()
    try:
        if args.vault_cmd == "list":
            names = v.names()
            print("\n".join(names) if names else "(vault is empty)")
        elif args.vault_cmd == "set":
            if args.stdin:
                value = sys.stdin.readline().rstrip("\r\n")
            else:
                value = getpass.getpass(f"value for {args.name} (hidden): ")
            v.set(args.name, value)
            print(f"stored {args.name} in the {v.backend} vault")
        elif args.vault_cmd == "delete":
            print(f"deleted {args.name}" if v.delete(args.name) else f"{args.name} not found")
    except VaultError as exc:
        print(f"error: {exc}")
        return 2
    return 0


def _intel(args: argparse.Namespace) -> None:
    store = IntelStore(args.db or default_db_path())
    if args.intel_cmd == "update":
        api_key = args.api_key or _vault_key("nvd")  # NVD key: flag, else the vault
        counts = intel_ingest.update(store, keyword=args.keyword, api_key=api_key)
        errs = counts.get("errors")
        errors: dict[str, str] = errs if isinstance(errs, dict) else {}
        print(f"nvd={counts['nvd']} kev={counts['kev']} epss={counts['epss']}  "
              f"total={store.count()}")
        for src, msg in errors.items():
            print(f"  ! {src} unavailable: {msg}")
        if errors and not (counts["nvd"] or counts["kev"]):
            print("  (all feeds failed — check connectivity; NVD throttles without --api-key)")
    elif args.intel_cmd == "lookup":
        r = store.get(args.cve)
        print(_fmt(r, store) if r else "not found")
    elif args.intel_cmd == "correlate":
        rows = store.correlate(args.product, args.version or "")
        print(f"{len(rows)} match(es):")
        for r in rows:
            print(_fmt(r, store, short=True))
    elif args.intel_cmd == "search":
        for r in store.search(args.query):
            print(_fmt(r, store, short=True))


def _report_fmt(args: argparse.Namespace) -> str:
    out_l = str(args.out).lower()
    if args.format:
        return str(args.format)
    if out_l.endswith(".md"):
        return "md"
    if out_l.endswith(".pdf"):
        return "pdf"
    return "html"


def _report_op(args: argparse.Namespace, fmt: str) -> int:
    """Report a single operation rebuilt from its sealed archive."""
    import os
    from pathlib import Path

    from .reporting import archive, op_report
    from .reporting import report as rpt

    arc = Path(args.op).expanduser()
    if not arc.is_file():
        print(f"error: no archive at {args.op}")
        return 2
    # passphrase from the environment (for automation) or an interactive prompt —
    # never on the command line, where it would show in the process list.
    pw = os.environ.get("EREBUS_ARCHIVE_PASSPHRASE")
    if not pw:
        import getpass
        try:
            pw = getpass.getpass("archive passphrase: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 2
    if not pw:
        print("error: empty passphrase")
        return 2
    try:
        bundle = archive.unseal(arc.read_bytes(), pw)
    except (OSError, archive.crypto.DecryptError) as exc:
        print(f"error: cannot read archive: {exc}")
        return 2
    try:
        if fmt == "pdf":
            path = rpt.write_report_bytes(
                args.out, op_report.render_pdf(bundle), overwrite=args.force)
        else:
            content = (op_report.render_markdown(bundle) if fmt == "md"
                       else op_report.render_html(bundle, theme=args.theme))
            path = rpt.write_report(args.out, content, overwrite=args.force)
    except RuntimeError as exc:  # optional PDF dependency missing
        print(f"error: {exc}")
        return 2
    except FileExistsError:
        print(f"error: {args.out} exists; use --force to overwrite")
        return 2
    op = bundle.get("operation") or {}
    tag = op.get("codename") or op.get("name") or "operation"
    print(f"wrote {fmt} operation report: {path}  "
          f"(op {tag}, {len(bundle.get('findings', []))} finding(s))")
    return 0


def _report(args: argparse.Namespace) -> int:
    from pathlib import Path

    from .core.framework import Framework
    from .reporting import report as rpt
    from .reporting.evidence import EvidenceStore

    if args.edition == "live":
        print("error: reporting is not available in the live edition")
        return 2
    fmt = _report_fmt(args)

    if args.op:
        return _report_op(args, fmt)

    if not args.store:
        print("error: --store is required (or use --op ARCHIVE to report one operation)")
        return 2
    if not Path(args.store).expanduser().is_file():
        print(f"error: no datastore at {args.store}")
        return 2
    fw = Framework(store_path=str(Path(args.store).expanduser()))
    evidence = EvidenceStore(args.evidence_dir) if args.evidence_dir else None
    data = rpt.collect(fw.store, loader=fw.loader, evidence_store=evidence)
    try:
        if fmt == "pdf":
            path = rpt.write_report_bytes(
                args.out, rpt.render_pdf(data, title=args.title), overwrite=args.force)
        else:
            content = (rpt.render_markdown(data, title=args.title) if fmt == "md"
                       else rpt.render_html(data, title=args.title, theme=args.theme))
            path = rpt.write_report(args.out, content, overwrite=args.force)
    except RuntimeError as exc:  # optional PDF dependency missing
        print(f"error: {exc}")
        return 2
    except FileExistsError:
        print(f"error: {args.out} exists; use --force to overwrite")
        return 2
    print(f"wrote {fmt} report: {path}  "
          f"({len(data.findings)} finding(s), {len(data.hosts)} host(s))")
    return 0


def _sandbox(args: argparse.Namespace) -> int:
    """Detonate a local (untrusted) script inside the isolated sandbox."""
    from pathlib import Path

    from .sandbox import SandboxError, SandboxSpec, SandboxUnavailable, open_sandbox

    path = Path(args.file).expanduser()
    if not path.is_file():
        print(f"error: no such file: {args.file}")
        return 2
    try:
        sb = open_sandbox()
    except SandboxUnavailable as exc:
        print(f"error: {exc}")
        return 2
    spec = SandboxSpec(artifact=str(path), interpreter=args.interpreter, image=args.image,
                       timeout=args.timeout, network=args.network, argv=args.poc_args or [])
    print(f"detonating {path.name} in the {sb.name} sandbox "
          f"(network {'on' if args.network else 'off'}, timeout {args.timeout:.0f}s) ...")
    try:
        res = sb.run(spec)
    except SandboxError as exc:
        print(f"error: {exc}")
        return 2
    print(f"exit={res.rc} timed_out={res.timed_out}")
    if res.stdout:
        print("--- stdout ---")
        print(res.stdout.rstrip())
    if res.stderr:
        print("--- stderr ---")
        print(res.stderr.rstrip())
    return 124 if res.timed_out else res.rc


def _fuzz(args: argparse.Namespace) -> int:
    """Fuzz an authorized lab target and print a triage summary of the crashes."""
    from .research import FuzzRunner, FuzzSpec, ResearchError, bucket_crashes, summarize

    spec = FuzzSpec(target=args.target, input_dir=args.input, output_dir=args.output,
                    fuzzer=args.fuzzer, timeout=args.timeout, extra=args.extra or [])
    print(f"fuzzing {args.target} with {args.fuzzer} for ~{args.timeout:.0f}s "
          "(authorized lab targets only) ...")
    try:
        res = FuzzRunner().run(spec)
    except ResearchError as exc:
        print(f"error: {exc}")
        return 2
    buckets = bucket_crashes(res.crashes)
    print(f"rc={res.rc} timed_out={res.timed_out} crashes={len(res.crashes)}")
    print(summarize(buckets))
    return 0


def _tui(args: argparse.Namespace) -> int:
    """Launch the terminal cockpit: the Textual app when available, else curses."""
    from .core.datastore import default_store_path
    from .core.framework import Framework

    # Persist by default: no --store means the workstation DB ($EREBUS_HOME/lab.db),
    # so an engagement run in the cockpit survives closing it. ':memory:' (passed
    # explicitly) is the opt-in amnesic mode. Historically this defaulted to
    # ':memory:', which silently dropped every job/finding/op when the TUI exited.
    store = args.store or default_store_path()
    # Persist evidence alongside the DB by default so a captured body/screenshot
    # survives closing the cockpit — unless this is the amnesic (:memory:) cockpit,
    # which keeps nothing. An explicit --evidence-dir overrides; "" / "none" disables.
    from .core.datastore import default_evidence_dir
    ev = getattr(args, "evidence_dir", None)
    if ev is None:
        evidence_dir = None if store == ":memory:" else default_evidence_dir()
    elif ev.strip().lower() in ("", "none"):
        evidence_dir = None
    else:
        evidence_dir = ev
    fw = Framework(store_path=store, evidence_dir=evidence_dir)
    if not getattr(args, "classic", False):
        try:
            from .ui.app import run as run_app
        except ModuleNotFoundError:
            print("[tui] textual not installed — trying the classic cockpit. "
                  'For the full cockpit: pip install -e ".[tui]"')
        else:
            run_app(fw)
            return 0
    try:
        from .ui.tui import run
    except ImportError as exc:                      # curses is absent on Windows
        print(f"[tui] the classic cockpit is unavailable ({exc}). "
              'Install the full Textual cockpit instead: pip install -e ".[tui]" '
              "(or, on Windows, add windows-curses for the classic one).")
        return 2
    try:
        run(fw)
    except ImportError as exc:                       # curses imported lazily inside run()
        print(f"[tui] no terminal UI backend available ({exc}). "
              'Install the full cockpit: pip install -e ".[tui]".')
        return 2
    return 0


def _update(args: argparse.Namespace) -> int:
    """Check for or apply a self-update (git ff-only + deps + nuclei templates).

    Erebus is an editable install, so pulled code is live immediately; the
    dependency refresh only matters when pyproject changed. `--check` only reports
    whether the checkout is behind its remote, without changing anything.
    """
    from .lib import updater

    if getattr(args, "check", False):
        st = updater.check()
        if not st["is_git"]:
            print(f"error: {st['error']}")
            print(updater.NOT_GIT_HINT)
            return 2
        print(f"[update] {updater.summary_line(st)} (on {st['current']})")
        for c in st["commits"]:
            print(f"  {c['sha']}  {c['subject']}")
        return 0

    res = updater.run_update(no_deps=args.no_deps, no_templates=args.no_templates,
                             on_log=lambda m: print(f"[update] {m}"))
    if not res["ok"]:
        print(f"error: {res['error']}")
        if updater.repo_root() is None:
            print(updater.NOT_GIT_HINT)
        return 1 if res["error"].startswith("pull failed") else 2
    return 0


def _doctor(args: object) -> int:
    from .doctor import collect, render
    print(render(collect()))
    return 0


def _osint(args: argparse.Namespace) -> int:
    from .osint import Catalog
    c = Catalog()
    if args.osint_cmd == "categories":
        for name, n in c.categories():
            print(f"{n:4}  {name}")
        print(f"\n{len(c.all())} tools across {len(c.categories())} categories")
        return 0
    tools = c.search(args.query) if args.osint_cmd == "search" else c.by_category(args.category)
    kw = {f: True for f in ("free", "api", "passive", "live") if getattr(args, f, False)}
    tools = c.filter(tools, **kw)
    for t in tools[:200]:
        print(f"  {t.name} {t.markers}".rstrip())
        meta = " · ".join(x for x in (t.category, t.input or None, t.opsec or None) if x)
        print(f"      {meta}  {t.url}")
    shown = min(len(tools), 200)
    more = f" (showing {shown})" if len(tools) > 200 else ""
    print(f"\n{len(tools)} tool(s){more}")
    return 0


def _module(args: argparse.Namespace) -> int:
    from pathlib import Path

    from .scaffold import write_module
    tool = None
    if args.from_osint:
        from .osint import Catalog
        hits = Catalog().search(args.from_osint)
        if not hits:
            print(f"error: no OSINT catalog tool matches {args.from_osint!r}")
            return 2
        tool = hits[0]
        print(f"seeding from: {tool.name} ({tool.url})")

    drafted_body = None
    if getattr(args, "draft", False):
        drafted_body = _draft_body(args, tool)
        if drafted_body is None:
            print("  (drafting unavailable - writing the plain TODO stub instead)")

    try:
        path = write_module(args.key, out_dir=Path(args.out) if args.out else None,
                            author=args.author, osint_tool=tool, force=args.force,
                            drafted_body=drafted_body)
    except (ValueError, FileExistsError) as exc:
        print(f"error: {exc}")
        return 2
    print(f"wrote {path}")
    if drafted_body is not None:
        print("NOTE: the run() body was AI-DRAFTED - review every line, confirm it is "
              "passive and in-scope, and test it before trusting it.")
    print("It loads from your private module path (EREBUS_MODULE_PATH / ~/.erebus/"
          "modules). Edit run() to implement it, then restart ereconsole / --serve.")
    return 0


def _draft_body(args: argparse.Namespace, tool: Any) -> str | None:
    """Build an LLM connector and draft the run() body; None on any failure."""
    from .connectors.llm import LLMConnector
    from .connectors.vault import open_vault
    from .drafting import DraftRejected, draft_run_body
    from .scaffold import resolve_option

    provider = (args.provider or "ollama").strip()
    mtype = args.key.strip().strip("/").split("/")[0].lower()
    is_post = mtype == "post"
    option_name = "SESSION" if is_post else resolve_option(mtype, tool)[0]

    try:
        vault = open_vault()
    except Exception:  # pragma: no cover - vault backend optional
        vault = None
    if vault is None:
        print("  draft: no vault backend available for API keys")
        return None

    base_url = args.url or None
    if provider == "ollama" and not base_url:
        from .connectors.ollama_detect import NoEndpoint, autodetect
        cands = []
        env = os.environ.get("EREBUS_OLLAMA_URL", "")
        if env:
            cands.append(env)
        cands += ["http://msi:11434", "http://localhost:11434", "http://127.0.0.1:11434"]
        try:
            base_url, model, _models, _tried = autodetect(vault, cands)
            print(f"  draft: using {base_url} \u00b7 {model}")
            args.model = args.model or model
        except NoEndpoint:
            print("  draft: could not auto-detect a local Ollama endpoint "
                  "(set --url http://host:11434)")
            return None
        except Exception as exc:  # network off, etc.
            print(f"  draft: endpoint detection failed ({exc})")
            return None

    try:
        conn = LLMConnector(vault, provider=provider, model=args.model,
                            base_url=base_url, timeout=120.0)
    except Exception as exc:
        print(f"  draft: {exc}")
        return None

    print("  draft: asking the model to fill run() \u2026")
    try:
        return draft_run_body(conn, key=args.key, option_name=option_name,
                              is_post=is_post, osint_tool=tool)
    except DraftRejected as exc:
        print(f"  draft rejected: {exc}")
        return None


def main() -> None:
    p = argparse.ArgumentParser(prog="erebus", description="Erebus security research framework")
    p.add_argument("--version", action="version", version=version_line())
    sub = p.add_subparsers(dest="cmd")
    consolep = sub.add_parser("console", help="launch the interactive console (ereconsole)")
    add_console_args(consolep)

    intel = sub.add_parser("intel", help="CVE intel (NVD/KEV/EPSS/EDB)")
    intel.add_argument("--db", default=None, help="intel sqlite path")
    isub = intel.add_subparsers(dest="intel_cmd", required=True)
    up = isub.add_parser("update", help="pull NVD + KEV + EPSS")
    up.add_argument("--keyword", default=None, help="NVD keyword filter")
    up.add_argument("--api-key", default=None,
                    help="NVD API key (higher rate limit); default: 'nvd' from the vault")
    lk = isub.add_parser("lookup", help="show a CVE")
    lk.add_argument("cve")
    co = isub.add_parser("correlate", help="find CVEs for a product/version")
    co.add_argument("product")
    co.add_argument("version", nargs="?", default="")
    se = isub.add_parser("search", help="keyword search")
    se.add_argument("query")

    rpc = sub.add_parser("rpc", help="serve live state to the 3D dashboard")
    rpc.add_argument("--host", default="127.0.0.1")
    rpc.add_argument("--port", type=int, default=8777)
    rpc.add_argument("--store", default=None,
                     help="framework store path (default: ~/.erebus/lab.db; "
                          ":memory: for amnesic)")
    rpc.add_argument("--enable-session-exec", action="store_true",
                     help="allow web API to run commands on caught sessions "
                          "(opt-in, audited; off by default)")
    rpc.add_argument("--edition", choices=["workstation", "live"], default="workstation",
                     help="live keeps no logs")
    rpc.add_argument("--log", default=None, metavar="PATH",
                     help="append every event to this JSONL activity log (workstation only)")
    rpc.add_argument("--journal-dir", default=None, metavar="DIR",
                     help="write a JSONL transcript per session here (workstation only)")
    rpc.add_argument("--evidence-dir", default=None, metavar="DIR",
                     help="store hashed evidence artifacts here (workstation only)")
    rpc.add_argument("--scope", default=None, metavar="FILE",
                     help="preload scope guardrails from a file (one target per line)")
    rpc.add_argument("--lab", action="store_true",
                     help="LAB MODE: disable the scope gate (allow-all) — isolated lab only")
    rpc.add_argument("--token", default=None, metavar="TOKEN",
                     help="bearer token for the control API (generated if unset)")
    rpc.add_argument("--cors-origin", action="append", default=None,
                     dest="cors_origin", metavar="ORIGIN",
                     help="allow cross-origin reads from ORIGIN (repeatable)")

    rep = sub.add_parser("report", help="generate an HTML or Markdown report from a datastore")
    rep.add_argument("--store", help="framework datastore file to report on (whole engagement)")
    rep.add_argument("--op", metavar="ARCHIVE", default=None,
                     help="report a single operation from its sealed archive "
                          "(.md/.html/.pdf; passphrase via EREBUS_ARCHIVE_PASSPHRASE "
                          "or an interactive prompt)")
    rep.add_argument("--out", required=True, metavar="FILE", help="report file to write")
    rep.add_argument("--format", choices=["html", "md", "pdf"], default=None,
                     help="default: md if --out ends in .md, else html")
    rep.add_argument("--title", default="Engagement report")
    rep.add_argument("--theme", choices=["dark", "light"], default="dark",
                     help="HTML theme (printing always uses a light page)")
    rep.add_argument("--evidence-dir", default=None, metavar="DIR",
                     help="check evidence integrity against this store")
    rep.add_argument("--edition", choices=["workstation", "live"], default="workstation",
                     help="live has no reporting")
    rep.add_argument("--force", action="store_true", help="overwrite an existing --out file")

    vlt = sub.add_parser("vault", help="manage connector API keys (OS keychain)")
    vlt.add_argument("--edition", choices=["workstation", "live"], default="workstation")
    vsub = vlt.add_subparsers(dest="vault_cmd", required=True)
    vsub.add_parser("list", help="list stored key names (never values)")
    vset = vsub.add_parser("set", help="store a key; the value is prompted for, hidden")
    vset.add_argument("name", help="e.g. shodan, nvd")
    vset.add_argument("--stdin", action="store_true",
                      help="read the value from stdin instead of prompting")
    vdel = vsub.add_parser("delete", help="remove a key")
    vdel.add_argument("name")

    sbx = sub.add_parser("sandbox",
                         help="detonate a local PoC/script in an isolated sandbox")
    sbx.add_argument("--file", required=True, help="path to the (untrusted) script to run")
    sbx.add_argument("--interpreter", default="python3",
                     help="interpreter inside the sandbox (python3, bash, ...)")
    sbx.add_argument("--image", default="python:3.12-slim", help="container image")
    sbx.add_argument("--network", action="store_true",
                     help="allow network access (default: fully isolated)")
    sbx.add_argument("--timeout", type=float, default=30.0,
                     help="seconds before the run is killed")
    sbx.add_argument("poc_args", nargs="*", help="arguments passed to the script")

    fz = sub.add_parser("fuzz",
                        help="fuzz an authorized lab target and triage the crashes")
    fz.add_argument("--target", required=True,
                    help="the lab program to fuzz (must be yours or authorized)")
    fz.add_argument("--input", required=True, help="seed corpus directory")
    fz.add_argument("--output", required=True, help="directory for fuzzer findings")
    fz.add_argument("--fuzzer", default="afl-fuzz", help="fuzzer binary (AFL++ default)")
    fz.add_argument("--timeout", type=float, default=60.0, help="fuzzing duration seconds")
    fz.add_argument("extra", nargs="*", help="extra fuzzer flags (placed before -- target)")

    tui = sub.add_parser("tui",
                         help="live terminal cockpit (Textual; falls back to curses)")
    tui.add_argument("--store", default=None,
                     help="framework datastore (default: $EREBUS_HOME/lab.db, which "
                          "persists; pass ':memory:' for an amnesic cockpit)")
    tui.add_argument("--classic", action="store_true",
                     help="force the minimal stdlib-curses cockpit (no textual)")
    tui.add_argument("--evidence-dir", default=None, metavar="DIR",
                     help="store captured bodies/artifacts here (default: "
                          "$EREBUS_EVIDENCE_DIR or $EREBUS_HOME/evidence; "
                          "'none' disables; always off for a ':memory:' cockpit)")

    upd = sub.add_parser("update",
                         help="pull the latest Erebus from git and refresh deps/templates")
    upd.add_argument("--check", action="store_true",
                     help="only report whether the checkout is behind its remote (no changes)")
    upd.add_argument("--no-deps", action="store_true",
                     help="skip the dependency refresh (code-only update)")
    upd.add_argument("--no-templates", action="store_true",
                     help="skip the nuclei template refresh")

    sub.add_parser("doctor", help="preflight: check tools, deps, intel DB, workspace")

    osint = sub.add_parser("osint", help="browse the OSINT Framework directory")
    osub = osint.add_subparsers(dest="osint_cmd", required=True)
    osub.add_parser("categories", help="list categories with tool counts")
    os_s = osub.add_parser("search", help="search tools by keyword")
    os_s.add_argument("query")
    os_l = osub.add_parser("list", help="list tools in a category")
    os_l.add_argument("category")
    for sp in (os_s, os_l):
        sp.add_argument("--free", action="store_true", help="only free tools")
        sp.add_argument("--api", action="store_true", help="only tools with an API")
        sp.add_argument("--passive", action="store_true", help="only passive-opsec tools")
        sp.add_argument("--live", action="store_true", help="only live (not down/deprecated)")

    mod = sub.add_parser("module", help="scaffold a new module (auxiliary/post only)")
    msub = mod.add_subparsers(dest="module_cmd", required=True)
    mnew = msub.add_parser("new", help="write a module skeleton to the private module path")
    mnew.add_argument("key", help="<type>/<name>, e.g. auxiliary/gather/foo or post/bar")
    mnew.add_argument("--from-osint", default=None, metavar="TOOL",
                      help="seed metadata from an OSINT Framework catalog tool (by name)")
    mnew.add_argument("--out", default=None, metavar="DIR",
                      help="output dir (default: the private module path)")
    mnew.add_argument("--author", default="you")
    mnew.add_argument("--force", action="store_true", help="overwrite if the file exists")
    mnew.add_argument("--draft", action="store_true",
                      help="use the LLM copilot to draft the run() body (AI-DRAFTED, "
                           "validated passive/read-only, never auto-run)")
    mnew.add_argument("--provider", default="ollama",
                      help="LLM provider for --draft: ollama (default), anthropic, openai")
    mnew.add_argument("--model", default=None, help="model for --draft (optional)")
    mnew.add_argument("--url", default=None,
                      help="Ollama base URL for --draft (default: auto-detect)")

    args = p.parse_args()
    if args.cmd == "intel":
        _intel(args)
    elif args.cmd == "vault":
        raise SystemExit(_vault(args))
    elif args.cmd == "report":
        raise SystemExit(_report(args))
    elif args.cmd == "sandbox":
        raise SystemExit(_sandbox(args))
    elif args.cmd == "fuzz":
        raise SystemExit(_fuzz(args))
    elif args.cmd == "tui":
        raise SystemExit(_tui(args))
    elif args.cmd == "update":
        raise SystemExit(_update(args))
    elif args.cmd == "doctor":
        raise SystemExit(_doctor(args))
    elif args.cmd == "osint":
        raise SystemExit(_osint(args))
    elif args.cmd == "module":
        raise SystemExit(_module(args))
    elif args.cmd == "rpc":
        from .core.framework import Framework
        from .rpc.server import serve
        if args.edition == "live":
            raise SystemExit("error: the live (amnesic) edition does not serve the dashboard")
        from .core.datastore import default_evidence_dir, default_store_path
        _store = args.store or default_store_path()
        if _store != ":memory:":
            print(f"datastore: {_store} (persists across restarts)")
        # persist evidence by default (next to the DB) unless amnesic or disabled
        _ev = args.evidence_dir or (None if _store == ":memory:" else default_evidence_dir())
        fw = Framework(store_path=_store, edition=args.edition, log_path=args.log,
                       journal_dir=args.journal_dir, evidence_dir=_ev)
        from .lib.term import link as _link
        _url = f"http://{args.host}:{args.port}"
        print(f"Erebus RPC → {_link(_url)}  "
              f"(/graph, /ws/events)  edition={fw.config.get('edition')}")
        if args.scope:
            fw.scope.load(args.scope)
            print(f"scope: loaded {len(fw.scope.show())} rule(s) from {args.scope}")
        if args.lab:
            fw.scope.enabled = False
            print("[!] LAB MODE — scope gate OFF (allow-all); isolated lab only")
        if args.edition == "live" and (args.log or args.journal_dir or args.evidence_dir):
            print("note: the live edition keeps no logs; "
                  "--log/--journal-dir/--evidence-dir were ignored")
        serve(fw, host=args.host, port=args.port, token=args.token,
              cors_origins=args.cors_origin,
              enable_session_exec=getattr(args, 'enable_session_exec', False))
    elif args.cmd == "console":
        console_launch(store=args.store, edition=args.edition, log=args.log,
                       journal_dir=args.journal_dir, evidence_dir=args.evidence_dir,
                       serve=args.serve, host=args.host, port=args.port,
                       token=args.token, scope_file=args.scope, lab=args.lab,
                       enable_session_exec=getattr(args, 'enable_session_exec', False))
    else:
        console_launch()


if __name__ == "__main__":
    main()
