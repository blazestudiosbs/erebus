# Changelog

All notable changes to Erebus. Format based on [Keep a Changelog](https://keepachangelog.com);
this project uses [Semantic Versioning](https://semver.org).

## [Unreleased]
### Added
- **Follow a program's scope as it updates — `scope diff` / `scope sync`.** Re-importing
  a changed scope export only ever *added* rules, so a host the program took **out** of
  scope stayed allowed in the gate — an RoE risk. `scope diff <file>` now previews what
  re-importing an updated scope would change (what it adds *and what it drops*) without
  touching the gate; `scope sync <file>` applies it, reconciling the gate to the program's
  current scope so a removed host stops being testable. The cockpit's scope re-import does
  the same and surfaces the dropped hosts in the status pane. The reconciled scope is
  persisted to the open operation. (`scope import` still does an additive first load.)
- **Engagement-wide headers now ride the scanner modules too, not just
  `http_get`/`http_probe`.** A bug-bounty program requires its attribution header
  (e.g. HackerOne's `X-HackerOne-Handle`) on *every* request, but `scanner/web_content`,
  `scanner/http_headers`, `scanner/origin_intel` and the `scanner/nuclei` subprocess
  sent none — so a content sweep or template scan was unattributed and off-policy.
  All four now carry `header set` headers: the in-process scanners merge them into each
  request, and `nuclei` gets them as `-H "Name: value"` (skipped if you already set that
  header by hand in `ARGS`). The modules' own `Host`/`User-Agent` still win on conflict.
- **Engagement-wide HTTP headers, sent on every outbound request.** Bug-bounty
  programs require an attribution header on *every* request (e.g. HackerOne's
  `X-HackerOne-Handle: <you>`), and Erebus sent none — so recon traffic wasn't
  attributable or policy-compliant. Set one once with `header set X-HackerOne-Handle
  <you>` (also `header show` / `header clear`); it's stored, survives a restart, and is
  merged into every request the HTTP modules make (`http_get`, `http_probe`). The
  cockpit status bar shows `H1:<handle>` when it's set, as a standing reminder.
- **Up/Down recall previous commands in the console box, like a shell.** The command
  prompt now keeps a per-session history: press Up to walk back through commands you've
  run and Down to walk forward, with a half-typed line stashed and restored when you step
  past the newest entry. Immediate duplicates and blanks are collapsed; the backlog is
  bounded. (Tab still completes commands/modules/options.)
- **The Companion can teach, not just tell.** A new **Teach** toggle on the Companion tab:
  when on, the after-command suggestion panel explains *what just happened and why* — the
  underlying protocol/mechanism, from first principles, tied to the actual host/finding —
  and then gives the next step, instead of only a terse next-step list. It reuses the same
  one-call-per-command cadence, so teaching adds no extra LLM calls. An **Explain last**
  button gives a deeper, on-demand first-principles walkthrough of the latest command and
  findings in the log. Teaching is read-only and advisory like the rest of the companion —
  it explains mechanisms and risk, never a weaponization recipe, and never runs anything.
  The toggle persists across sessions.

### Fixed
- **Tab again completes in the console box instead of jumping focus.** Tab is a
  screen-level binding in Textual (focus-next), and the completion handler lived on the
  app — the last stop in the key's path — so in a real terminal the focus move won the
  race and Tab just hopped off the box. The console box now intercepts Tab (and the
  Up/Down history keys) on the input widget itself, stopping the key before focus
  navigation can act. (The in-harness test didn't reproduce the race; it now also asserts
  focus stays on the box after Tab.)
- **`http_get` bodies are readable when they're minified JSON.** An OIDC discovery doc
  or JWKS comes back as one long single-line document, and the inline preview truncated
  every line at 200 chars — so you saw `{"issuer":"…` and nothing else, even though the
  full body was captured. The preview now pretty-prints JSON (indented, one field per
  line, key order preserved) and *wraps* long lines instead of hard-truncating them, so
  no captured bytes are silently hidden. The per-line width is unchanged; the line budget
  is raised and a clear marker shows when a preview is capped.
- **Captured evidence is actually kept now.** `http_get` (and any module that calls
  `add_evidence`) stores the full captured body — but only when an evidence store is
  configured, and the cockpit never configured one (and the deployed container passed no
  `--evidence-dir`), so every capture was silently a no-op: a 7 KB OIDC discovery doc was
  read, shown truncated, and then dropped. The cockpit and dashboard now default the
  evidence store to `$EREBUS_EVIDENCE_DIR` or `$EREBUS_HOME/evidence` (persisted on the
  `/data` volume in the container), so captures survive closing the cockpit. A `:memory:`
  cockpit stays amnesic (no evidence), `erebus tui --evidence-dir none` opts out, and an
  explicit `--evidence-dir DIR` overrides. The Live edition still keeps nothing.
- **`erebus rebuild` actually swaps the container now.** BuildKit tags the rebuilt image
  with an attestation manifest list, which `docker compose up -d` often fails to detect as
  a change — so the old container kept running and every rebuild was a silent no-op (the
  cockpit header and `erebus --version` stayed on the old build). The launcher's `rebuild`
  and `up` now pass `--force-recreate`, forcing the new image in. The cold-start path
  (start a stopped container, else create one) is untouched — there's nothing to recreate
  there.
- **You can see where keyboard focus is now.** The focus ring was too faint against the
  house theme, and the Companion on/off `Switch` had no frame at all, so tabbing to it was
  a guess. Focused `Input`s/`Select`s now brighten their frame to the accent, the `Switch`
  carries a frame that turns accent on focus (colour-only, so nothing reflows), and a
  focused `Button` fills with the accent — so Tab's position is always obvious.

### Added
- **A build stamp, so you can tell which build a node is running.** `erebus.__version__`
  is a static `0.1.0` that never moved, so after an `erebus rebuild` there was no way to
  confirm the new code was actually live. The image is now stamped at build time with the
  git short SHA + build timestamp (`EREBUS_BUILD` / `EREBUS_BUILT_AT`, injected by the
  launcher/compose), surfaced in the **cockpit header** (`EREBUS 0.1.0 (a1b2c3d) · …`) and
  by **`erebus --version`** (`erebus 0.1.0 (build a1b2c3d, <time>)`); an unstamped checkout
  reports `dev`. And **`erebus rebuild` now pulls latest first** (fast-forward only, and only
  when the checkout is clean — it never clobbers local edits), stamps the image, and prints
  the build id, so a rebuild reliably picks up merged changes instead of silently rebuilding
  the same commit.
- **`scanner/http_get` now surfaces the redirect target and auth challenge.** A login
  portal usually answers `/` with a `302` into its IdP, but `http_get` only printed the
  status and body — so the `Location` header (where it sends you, often with the
  `client_id`) was captured and then thrown away. It now prints `Location` on a 3xx,
  `WWW-Authenticate` on an auth challenge, and the session-cookie *name* (which
  fingerprints the stack — `AUTH_SESSION_ID`, `KEYCLOAK_SESSION`, `connect.sid` …). The
  cookie **value is never parsed, shown or stored** — only the name. This is the
  lowest-footprint way to map an identity surface: one GET reveals the hop instead of
  guessing login paths. Still read-only and never follows the redirect.
- **Copy console output out of the cockpit (📋 copy button + `ctrl+y`).** The cockpit
  already fixes pasting a block of commands *in* (multi-line paste runs each line); this
  adds the other direction — a **📋 copy** button in the console panel and `ctrl+y` both
  copy the **last command's output** (`ctrl+shift+y` copies the whole console) to your
  clipboard over OSC 52. That works even in a terminal like Termius where you can't select
  text off the app's alternate screen, so the "run a sweep, copy the result" loop no longer
  needs a shell-side `docker exec` workaround. The button works regardless of focus, the
  shortcut bubbles up even while the command box is focused, and a toast confirms how much
  was copied.

### Changed
- **The `deploy/erebus` launcher pins the cockpit to the `/data` volume.** `erebus` /
  `erebus tui` now runs `erebus tui --store /data/lab.db`, so the shorthand persists job
  history regardless of whether the running container image predates the persist-by-default
  fix below (mirrors the launcher's existing `COLORTERM` guard for older images).

### Fixed
- **The cockpit's Update tab explains itself on a container build instead of just failing.**
  In-place update is a `git pull`, which can't work in the Docker image (it `COPY`s the code in,
  no `.git`), so pressing *Update now* failed with a bare "not a git checkout". The Update tab
  now detects the non-git case, shows how to update instead (`erebus rebuild` on the host), and
  greys out the dead buttons; `erebus update`/`--check` print the same hint. (Nothing changed
  about how updates actually happen — the Docker node is still updated by rebuilding its image.)
- **`erebus tui` now persists by default.** The cockpit's `--store` defaulted to `:memory:`,
  so opening it with `erebus tui` (e.g. `docker exec … erebus tui`, as the deploy docs show)
  ran on an in-memory datastore — every job, finding and operation was dropped when the TUI
  closed, even though the deploy mounts `/data` precisely so the engagement persists. `--store`
  now defaults to the workstation DB (`$EREBUS_HOME/lab.db`); pass `--store :memory:` for the
  amnesic cockpit explicitly. Nothing else changes: the `rpc` server already used the
  persistent store.

### Added
- **Switch back to a prior operation, and a Jobs tab that can show every op.** Opening a new
  engagement (`engagement new` / `op new`) mints a new current operation, and the Jobs/Findings
  views and the report scope to it — so an earlier engagement's job history quietly dropped out
  of sight with no way back. Two fixes: (1) **`op switch <id>`** (aliases `resume`/`use`)
  re-activates a prior operation — it becomes current again and the live scope gate is **reset
  then re-armed from that op's snapshot**, so switching engagements never widens the deny-all
  gate; `op list` now marks the current op and prints the hint. (2) The **Jobs tab gained an
  "all operations" toggle** (press **`a`**) with a header banner that always states the scope in
  effect and an **op column** labelling which operation each job ran under; the console mirrors
  it with **`jobs all`**. Your job history was never lost — it was scoped out.
- **Notes box + a companion that keeps suggesting, backed by a local command.** The console
  now has a **note box under the command** — type an observation, press Enter, and it's filed
  to `notes.md` (via the `note` command, so it's journalled into the engagement report). A
  **✎ draft** button asks the companion to draft a one-line note into the box for you to edit
  and file. The **companion** gained a `command` backend (now the default): instead of calling
  an LLM API, it pipes the engagement snapshot to a **local command you configure** (e.g.
  `claude -p`) and shows the reply — nothing leaves the box unless that command sends it, and
  no API key lives in Erebus (`CommandConnector`, same `complete()` surface as `LLMConnector`,
  so the read-only `Copilot` is unchanged). When the companion is **on**, it refreshes
  **next-step suggestions under the note box after every console command** (guarded so runs
  can't pile up) — the in-tool version of running an engagement with an assistant alongside.
  ollama/anthropic/openai remain available; the provider and command are saved in `tui.json`.
- **TUI polish — colour-coded console, tab shortcuts, and paste that works in Termius.**
  Three cockpit quality-of-life fixes: (1) the Console pane now colours each line by its
  CLI prefix — `[+]` hits green, `[*]` progress cyan, `[-]`/errors red, `[!]` warnings
  yellow, the echoed command magenta — so a run's output is scannable at a glance (it moved
  from a plain `Log` to a `RichLog`; lines are written as styled Rich `Text`, never markup,
  so a literal `[*]` in output can't be mis-parsed). (2) Number keys **1–9 jump straight to
  a tab** (Overview…Settings), with a legend on the Overview tab; they're inert while you're
  typing in an input, so they never fight the console. (3) Pasting a **block of commands**
  into the console now runs each complete line in order and leaves the trailing partial line
  in the box — like pasting into a shell — instead of the single-line input keeping only the
  first line and garbling the rest. Pasted commands run through a serial queue so they can't
  race or cancel each other.
- **`scanner/http_get` — capture a response body, not just its status.** `http_probe`
  fingerprints the root and `web_content` tells you *which* paths exist, but neither
  shows you what a path actually returns. `http_get` does one GET of a single `PATH`,
  decodes the body (honouring the `Content-Type` charset), prints the first ~40 lines
  inline so you can read an OIDC discovery doc / `/health` payload / error page in-tool
  instead of opening a browser, and stores the full body (capped at `MAXBYTES`, hard
  limit 64 KiB) as evidence with a finding pointing at it. Read-only, pivot-aware, and
  scope-gated like every scan; no redirect-following into new hosts.
- **Jobs tab now shows persisted history, not just what's running.** Every module run is
  recorded in the store (module, target, redacted options, status, start/end, ATT&CK ids)
  and survives restarts — but the TUI Jobs tab only rendered the live in-process threads,
  so it looked empty the moment a job finished. It now reads the store for the active
  engagement, newest-first, with columns **job · status · module · target · started · dur**
  and colour-coded status (running/done/error/interrupted/queued); jobs still running in
  this process are shown live, and a long multi-host target is truncated so the status
  column stays on screen. Reopen the cockpit after a disconnect and your prior runs are
  right there. New `jobs` **console command** lists the same history from the CLI.
- **`deploy/erebus` launcher**: a host-side wrapper so you never have to remember the
  `docker exec` incantation — `erebus` opens the cockpit (auto-starting the container),
  `erebus console` the CLI, plus `up` / `rebuild` / `logs` / `stop` / `dash` / `exec` and
  `help`. Symlink it onto your `PATH` (`sudo ln -sf "$PWD/deploy/erebus" /usr/local/bin/erebus`).
  It passes `COLORTERM=truecolor` so the theme renders 24-bit over tmux/SSH, and never runs
  `docker compose down -v`, so the `/data` volume is never wiped by it. The compose file now
  sets `COLORTERM=truecolor` too, so the cockpit's colours are correct out of the box.
- **House "erebus" TUI theme, now the default**: the cockpit ships the web dashboard
  mockup's colour scheme — a soft-violet accent (`#c9a3ff`) on near-black (`#05070d`)
  with pale-lavender text — so the Textual cockpit and the web dashboard look like one
  product. It's registered on mount and listed first in Settings (the eight built-in
  Textual schemes remain selectable). A saved theme choice still wins; this only changes
  the out-of-the-box default.
- **Safe PoC verification** (`auxiliary/verify/safe_poc`): run a *real*, minimal,
  non-destructive, in-scope proof of concept for a finding and capture redacted evidence
  straight into the report — the "actually prove it" step of a bounty, kept inside
  find-and-triage. It issues **one** request (two for a two-account access-control/IDOR
  differential on your *own* test accounts), is scope-gated like every module, and writes
  a redacted evidence bundle + a finding + a notes line. Enforced safety envelope
  (`erebus/lib/safepoc.py`): reads (`GET`/`HEAD`) by default; state-changing methods need
  an explicit `ALLOW_WRITE` and are **always refused against PCI hosts** (`PCI_HOSTS`);
  a request carrying a **real (non-test) card number is blocked before a byte is sent**;
  and secrets (Authorization/Cookie/token) and card numbers are masked in everything
  stored. It is not an exploit runner — no spray, fuzz, chain, or attacker payloads.
- **Everything in the console is logged and noted for the report**: each command run in the
  embedded TUI console is now auto-journalled two ways — a concise, timestamped bullet into the
  engagement **notes** (``$EREBUS_NOTES`` / ``~/.erebus/notes.md``, the same file the operation
  report reads, so activity shows up in the report's Notes section automatically), and the full
  command + captured output into a lossless **session transcript** (JSONL under
  ``$EREBUS_HOME/transcripts/``) for replay/audit. A new ``note <text>`` console command (works
  in the CLI too) drops a manual annotation into the same report notes. The console header shows
  a 📝 cue so it's clear logging is on.
- **Tab completion in the TUI console**: pressing **Tab** in the console input now completes the
  command verb, a module key (after ``use``/``search``/``info``/…), or an option name (after
  ``set``/``unset``) — readline-style (fills a unique match, extends to the shared prefix, or
  lists choices) — instead of moving focus/changing tabs.
- **TUI themes, layouts and a Settings tab**: the cockpit now has one unified colour scheme
  driven by the active theme (all colours come from theme variables, so nothing is off-palette),
  and a **Settings** tab (`g`) to change it. Pick from 8 built-in colour schemes (tokyo-night
  default, nord, gruvbox, dracula, catppuccin-mocha, monokai, solarized-dark, textual-light) —
  applies instantly. Choose where the **console** lives: **on the right** (new default, a
  persistent side panel beside the tabs), on the bottom, or as a tab — the layout is saved and
  applies on next launch. Settings persist to `~/.erebus/tui.json`.
- **Console inside the TUI**: a new **Console tab** (`t`) is a full embedded `ereconsole` that
  drives the *same* framework the cockpit shows — one process, one datastore. Run a command
  there (`scope show`, `recon <domain> probe`, `use/set/run`, `engagement new …`) and every
  other tab (Overview, Recon, Findings, Monitor…) updates live from it, in one window — no
  second terminal, no shared-file juggling. One `EreConsole` instance is kept so `use`/`set`/
  `run` state persists across commands; each command runs in a worker thread (long ones like
  `recon` don't freeze the UI), output is captured and shown with ANSI stripped, and a command
  that errors can't crash the TUI.

### Fixed
- **Multi-host `RHOSTS` (`set RHOSTS a.com,b.com,c.com`) now works** instead of failing with
  `RHOSTS: invalid cidr`. The `cidr` option kind accepts a comma- and/or whitespace-separated
  list, validating every element (one bad entry rejects the whole list) and normalising it to a
  single space-separated value. `expand_hosts()` splits the list, expands any CIDRs, and flattens
  + de-duplicates (first-seen order); `nmap` passes each host as its own argument. Crucially, the
  scope gate now checks **every** host in the list independently, so an in-scope entry can't
  smuggle an out-of-scope sibling past the gate. Single-host usage is unchanged.
- **`erebus tui` crashed with a raw `_curses` error on Windows without the `[tui]` extra**. The
  classic curses cockpit is the fallback when Textual isn't installed, but curses is absent on
  Windows, so the fallback blew up with a traceback. It now catches the missing backend and
  prints clear guidance (`pip install -e ".[tui]"`, or `windows-curses` for the classic one) and
  exits non-zero. (The real fix on Windows is to install the Textual cockpit — `.[tui]`/`.[all]`.)

### Added
- **Companion tab in the TUI**: an advisory AI copilot you toggle on/off (`c` jumps to it), off
  by default. When on, it reads the live engagement state and suggests next steps / which Erebus
  modules to run — it **never runs anything itself** (it reuses the read-only `copilot.Copilot`).
  Pick the provider (ollama default, or anthropic/openai with a key in the vault); ask a question
  or hit "Suggest next steps". The LLM call runs in a worker thread and errors surface in the pane.

### Fixed
- **Scope gate: glob exclusions were silently ignored** (safety-critical). HackerOne-style
  mid-name wildcard exclusions like `*test*.acme.com`, `*api-v3*.acme.com`, `*staging*.acme.com`
  (and wildcard-TLD forms like `*api-v3*.acme.*`) matched nothing, so hosts a program lists **out
  of scope** fell through a broad in-scope `*.acme.com` allow and would have been scanned. The
  matcher now handles general glob patterns (via `fnmatch`) on both allow and deny. Also fixed
  **precedence to most-specific-wins**: an explicitly-listed in-scope host (e.g. a program's
  `tokenizertest.acme.com` exception to `*test*`) now beats a wildcard/glob exclusion, while the
  exclusion still blocks everything else under the wildcard; an explicit deny host still wins
  outright. `scope show` lists glob rules too.
- **TUI crashed on launch** (`erebus tui`): the update-status check ran on the app thread, so
  its `call_from_thread` UI update raised "must run in a different thread from the app". The
  update check/apply now run under `@work(thread=True)`, and `_apply_update` schedules the
  follow-up check as its own worker instead of via `call_from_thread`, so the cockpit starts
  cleanly and the Update tab works.

### Added
- **Load a scope by path from the TUI Scopes tab**: a terminal can't accept an OS drag-and-drop,
  so the Scopes tab now has a path field — paste the full path to a `.csv`/`.json`/`.txt` scope
  (e.g. a HackerOne export in your Downloads), press Enter or "Load path", and Erebus copies it
  into the drop-folder (so it's saved and listed) and imports it into the gate. The tab also shows
  the drop-folder path, so you know where to drop files for the existing select-row-then-`i` flow.
- **Textual TUI cockpit (`erebus tui`)**: a full-screen, tabbed live view of the engagement —
  Overview (counts + scope/op state), Recon (hosts with scope flags), Findings, Monitor (the last
  recon diff), Jobs, Scopes, and Update. Read-and-watch by default; two actions do something and
  report: `s` on a selected finding writes a redacted **HackerOne submission draft**, and the
  Update tab applies a fast-forward self-update in a worker (reusing `lib/updater`). Refreshes on
  a timer off the live framework. Needs the optional `textual` dependency (`pip install -e
  ".[tui]"`); without it `erebus tui` falls back to the original stdlib-curses cockpit (also
  reachable with `--classic`). The data each tab shows comes from pure providers in `ui/tui.py`,
  unit-tested without a terminal.
- **Self-update from the CLI, API and dashboard**: one shared engine (`lib/updater.py`) checks
  whether the checkout is behind its remote and applies a **fast-forward-only** update (never a
  merge/rebase/force), refreshing deps and nuclei templates. `erebus update --check` reports drift
  without changing anything; `erebus update` applies it (as before, now via the shared engine).
  The RPC server gains `GET /update` (status) and token-gated `POST /update` (apply), and the
  dashboard shows an **"update ▸ N behind"** button in the header that applies on a confirm click
  and reports the log. It never updates on its own. (The TUI's Update panel will reuse this.)
- **Upload scopes to the server over the API/dashboard**: push a scope file to the box Erebus
  runs on without shell access to it. `GET /scopes` lists the drop-folder; token-gated
  `POST /scopes` ({name, content}) writes a file into it (basename-only, extension-whitelisted,
  4 MiB cap, 0600). `POST /engagement` now also accepts `scope_name` to set up straight from a
  server-side scope by name. The dashboard's New Engagement panel gains an "Upload file →
  server" button, a "scopes on server" picker, and a "Set up from this" button — so from your
  browser (or command-center, or a curl one-liner) you drop a HackerOne export onto the server
  and load it, then `scope import <name>` / the picker uses it.
- **Common scope drop-folder (`scopes` console command)**: download a program's scope into
  one folder and load it by name instead of typing a path. The folder is `$EREBUS_SCOPES`
  (default `~/.erebus/scopes`). `scopes` lists what's in it; `scope import <name>` and
  `engagement new <platform> <program> <name>` now resolve a bare name against it (exact
  filename, then `name.csv`/`.json`/`.txt`/`.scope`, then a case-insensitive stem match) while
  still accepting a literal path. In the Docker deployment the host's `deploy/scopes/` is
  mounted to `/data/scopes`, so you download on the host and it appears in the container. Scope
  files are engagement data and are gitignored. Pure `lib/scopes.py`; stdlib only.
- **Segregated Docker deployment (`deploy/`)**: run Erebus as its own container with a
  **two-network split** — a single pane of glass with real isolation. The token-gated REST+WS
  API (what command-center / a CLI drives) sits on an **internal** control-plane network with
  no route to the internet; scan traffic goes out a **separate** egress network. Targets can't
  reach the control plane and the control plane can't be used as a scan path; the bearer token
  is still enforced on top (defense in depth). Ships a `Dockerfile` (non-root, no bundled
  external scanners, `/health` check), a `docker-compose.yml` (internal `ctrl` + `egress`
  networks, persisted `erebus_data` volume, `no-new-privileges`, all caps dropped, API not
  published to the host), `.env.example`, and `DEPLOY.md` (command-center attach, one-container-
  per-engagement, egress/attribution, the `NET_RAW`-for-nmap note). Pure-Python image; no new
  runtime deps.

### Fixed
- **Dashboard live-feed resilience**: the graph/activity feed now recovers cleanly instead
  of getting stuck on "offline". Root cause of the broken reconnect button: clicking it
  closed the WebSocket, whose `onclose` then fired *asynchronously* after a fresh connection
  had already started, flipping the dot back to offline and spawning a duplicate reconnect
  loop that fought the new socket. Fixed by detaching a socket's handlers before closing it
  (a new `killStreams()`), so a stale close can't stomp live state. Also added: a server
  keepalive **ping** every ~25s on both the WS and SSE streams (so proxies don't cull an idle
  feed), a client **heartbeat watchdog** that drops and reconnects a half-open socket after
  >50s of silence (catching the "shows live but dead" case), and prompt reconnection on tab
  refocus / network-restored instead of waiting out the backoff.

### Added
- **CDN/WAF origin intel (`scanner/origin_intel`)**: find the origin behind a CDN/WAF and
  flag when it's exposed. For each in-scope host it fingerprints the fronting CDN/WAF from
  response headers (Cloudflare, CloudFront, Fastly, Akamai, Imperva, Azure Front Door,
  Edgecast, Sucuri…), resolves the host's IPs, and probes each IP *directly* — connecting to
  the IP but presenting the real hostname via SNI + Host. If a direct IP serves the app
  without the CDN's markers, the origin is reachable past the WAF (its rate limits and edge
  rules too) — a high-signal, easy-to-confirm finding (you already hit one: `ct.deriv.com`
  answering straight from nginx). Active but light (one request to the host + one per IP,
  throttled), scope-gated (the gate checks the target before anything connects), and
  report-only — it flags the exposed origin, never touches it. Pure decision logic in
  `lib/originintel.py`; stdlib only.
- **WebSocket HAR support** (`lib/harws.py`, wired into `gather/secrets_scan` and
  `import/har`): read the channel a plain HAR reader misses. Chrome DevTools records
  WebSocket traffic under a non-standard `_webSocketMessages` array, which standard HAR
  tooling ignores — so on a WS-heavy app (trading, chat, live quotes) the real API
  traffic and any token riding in it were invisible. Now the **secrets scanner** scans
  every WS frame (tagging each hit to the serving host, scope-filtered and redacted like
  everything else, labelled `HAR WS send`/`HAR WS receive`), and the **HAR importer**
  records each WebSocket exchange as a `WS` endpoint with its frame counts (↑sent
  ↓received) and the structural message-key surface (the app's method names, e.g.
  `authorize`/`balance`/`proposal`) — names only, never frame payloads, keeping the
  importer secret-free. Pure, stdlib-only, offline.
- **Recon diffing & continuous monitoring (`monitor` console command)**: surface the
  *new* attack surface — a freshly-exposed subdomain, a new service, a redeployed
  version — which is where under-tested bugs live. A snapshot freezes the in-scope recon
  state (hosts + service fingerprints); diffing two snapshots reports new/gone hosts, new/
  gone services, and changed fingerprints. `monitor snapshot [label]` freezes now;
  `monitor diff [<id> <id>]` compares two (default: the last two); `monitor start [domains…]
  [probe] [every <sec>]` runs it continuously in the background — re-enumerate (and
  optionally probe) on an interval, snapshot, diff against the previous, and write the delta
  to the engagement notes on every change. Scope-bounded (the gate is checked before any host
  is touched), throttled (min 60s interval), stoppable (`monitor stop`), and the history
  survives a restart (snapshots persist to a new `recon_snapshots` table, scoped to the op).
  Pure `lib/recondiff.py` + background `lib/reconmonitor.py`; no new dependencies.
- **HackerOne submission template (`submission` console command)**: turn a confirmed finding
  into a ready-to-paste HackerOne report instead of starting from a blank page. `submission`
  lists findings worst-first and numbered; `submission <n>` prints the draft; `submission <n>
  out.md` writes it (0600). The draft carries the form fields H1 asks for — program, title,
  affected **in-scope asset** (the finding's host mapped up to the scope rule that covers it),
  a best-guess **CWE weakness** inferred from the title, and a **severity** (driven by a
  recorded CVSS score when present, else the label) with a starting CVSS v3.1 vector to adjust
  — plus a Markdown body scaffold (Summary / Steps to Reproduce / PoC / Impact / Remediation /
  References with CWE, CVE and ATT&CK auto-linked). Redaction holds: evidence is passed through
  already-masked, so a leaked secret stays masked in the report. It drafts, it never decides —
  the researcher confirms severity, weakness and impact against the program policy and completes
  the PoC before submitting. Pure `lib/h1report.py`; no new dependencies.
- **Secret scanner (`gather/secrets_scan`)**: find leaked credentials in front-end JS, HAR
  response bodies, or saved files — AWS/GCP keys, Stripe/Slack/GitHub/SendGrid/Twilio tokens,
  JWTs, private-key blocks and hardcoded `secret = "…"` assignments. Leaked keys are common,
  easy-to-confirm, high-severity bounty findings. Every match is **redacted** (kind + masked
  value + a masked context snippet) so the op report never itself leaks the secret, and it's
  **scope-aware** — a HAR is full of third-party responses, so a secret on an out-of-scope
  host is flagged and not recorded as yours (with no engagement configured it records
  everything, for ad-hoc scanning). Feed it a HAR (scans each response body, tagging hits to
  the host that served them), a `.js`/text file, or a live JS `URL`. Offline unless `URL` is
  set; pure-function pattern library with placeholder filtering to cut false positives.
- **Unattended recon pipeline (`autorecon`)**: start it before work, come home to a mapped
  target with notes and findings. It runs the whole chain over **every in-scope host** in a
  background thread — subdomain enum on each in-scope apex → a throttled fingerprint of each
  host (http_probe, tls_scan, http_headers, web_content) → service→CVE correlation (vulnmap,
  offline) — appends an auto-recon summary to the engagement notes, and stops cleanly when
  you run `autorecon stop`, when it has covered every in-scope host, or if a phase errors.
  Safe to leave running on a live target: scope-bounded (every host is gate-checked before
  it's touched), throttled (2 threads + a per-host delay), and it never raises out of the
  worker. `autorecon status` shows progress; `autorecon <domains…>` overrides the scope
  apexes; `deep` additionally runs nuclei (active, rate-limited) — opt-in per run.

### Fixed
- **Datastore "disk I/O error" under load**: the store shares one SQLite connection across
  threads (`check_same_thread=False`) and locked its writes but not its reads — so when the
  dashboard polled `/hosts` / `/findings` while a background job (e.g. a big subdomain enum)
  was committing, the two raced on the connection and SQLite raised "disk I/O error". All
  reads now take the store lock (via `_all`/`_one` helpers), and the lock is an `RLock` so a
  locked write can still call a locked read. A concurrency test hammers reads against writes.

### Added
- **Dashboard Recon Sweep panel**: the web button for `recon` — a Recon-group tile with a
  domain field and an "active fingerprint" toggle that runs the whole sweep (via the
  `/console` endpoint) and shows its output, with results flowing into the graph and
  Targets. Passive by default; the fingerprint pass stays in-scope-only as on the console.
- **One-command recon sweep (`recon <domain> [probe]`)**: chains the recon you'd otherwise
  run by hand — passive multi-source subdomain enum (all six sources) → resolve + scope-flag.
  Add `probe` to also run a **throttled** `http_probe` + `tls_scan` fingerprint of the
  **in-scope** live hosts (active, opt-in, 2 threads, https/80, capped at 50 hosts). Passive
  by default; the probe pass only ever touches hosts the gate allows.

### Fixed
- **File-path options didn't expand `~`** — `set HARFILE ~/Downloads/x.har` (and any other
  `file` option) failed with "No such file or directory: '~/Downloads/x.har'", because the
  tilde was passed to `open()` literally. The `file` option kind now expands `~` and
  `$VARS`, so a path with a home-relative or env-var prefix just works.

### Added
- **Browser HAR import (`import/har`)**: a CDN/WAF-fronted app only answers your real,
  logged-in browser, so the richest recon (the API the app actually calls) happens in
  DevTools — invisible to the op report. This pulls it back in: export the Network tab as a
  HAR and Erebus records the **in-scope** hosts as targets, their web services, and the
  de-duplicated endpoints (method + path) the app hit, as an op finding per host. Scope-aware
  (a HAR is full of third-party calls — analytics, CDNs, fonts — so only in-scope hosts are
  recorded, the rest flagged and skipped) and **secret-safe** (stores only method, host,
  path, query-parameter *names*, status and content-type — never header values, cookies,
  tokens, query values or bodies). Offline, stdlib only.
- **Scope gate restored on restart**: the current operation already persists its scope
  snapshot across restarts, but the in-memory gate started empty — so after restarting
  `ereconsole --serve` you had to re-import the scope or active modules were silently
  deny-all'd. The framework now re-arms the live gate from the current op's snapshot at
  startup, so a server restart keeps its guardrails with no re-import. No-op when there's
  no current op; it only adds the op's rules, never overriding scope you loaded yourself.

### Fixed
- **Scanner `RHOSTS` rejected hostnames** (`invalid cidr: 'portal.arc.io'`). The web
  scanners (`http_probe`, `http_headers`, `tls_scan`, `web_content`) and `portscan` all
  document `RHOSTS` as "ip / cidr / host" and resolve hostnames via `expand_hosts`, but the
  `cidr` option kind only accepted an IP/CIDR — so you couldn't probe a hostname at all,
  which is exactly what you need for a CDN-fronted target (an IP would break vhost routing).
  The `cidr` kind now also accepts a valid hostname (still rejecting garbage, URLs and
  wildcards).
- **Dashboard "Set up engagement" and "Enumerate" buttons did nothing** (threw
  `engSetup is not defined` / `subRun is not defined` in the browser console). The whole
  dashboard script is one IIFE, so its functions aren't global, but these two buttons used
  inline `onclick="fn()"` — which resolves against global scope — while every other button
  wires via `.onclick` inside the IIFE. Wired both the same way and removed the inline
  handlers; a test now asserts the page carries no inline `onclick`.

### Added
- **HackerOne CSV scope import**: the scope parser now reads the CSV that HackerOne's
  "Export scopes" button produces, not just the JSON API shape or a plain list — so you can
  paste or upload the export straight from HackerOne. It uses the `csv` module (quoted
  `instruction` fields carry commas and newlines that would otherwise corrupt the rows),
  coerces the string `eligible_for_submission` to a bool (`"false"` denies, not "truthy
  string → in scope"), and runs the same eligibility logic as the JSON path: eligible
  network assets allowed, ineligible ones denied as carve-outs, source-code/mobile assets
  skipped. The dashboard Engagement hint now says CSV or JSON.
- **Two more passive subdomain sources — Certspotter & RapidDNS**: `gather/subdomain_enum`
  now fans out across six free, keyless datasets. SSLMate **Certspotter** adds a second
  certificate-transparency view (JSON issuances → `dns_names`); **RapidDNS** adds a
  passive-DNS set parsed resiliently by scanning the HTML for in-domain FQDNs (no JSON API,
  so the parser doesn't depend on the page's markup). Both are in the default source set and
  degrade gracefully if rate-limited. New keyless connectors + pure parsers, with
  injected-transport tests.
- **Scope flags in the dashboard Subdomains list**: each discovered host is now coloured by
  its authoritative scope status — green **in scope**, amber **out of scope — do not test**,
  red **excluded — do not test** (deny-list) — with an in/out tally, so out-of-scope hosts
  can't be mistaken for fair game. Status comes from a new non-raising `Scope.classify()`
  that shares the gate's exact matching (so a label can never drift from what `check()`
  enforces), surfaced as a `scope` field on each `GET /hosts` row.
- **Dashboard Subdomains panel**: a Recon-group web tile that runs the passive
  multi-source subdomain enum from the browser — domain + optional sources + a resolve
  toggle, posted to the existing `POST /jobs` endpoint (no new backend). Discovered hosts
  stream into a live list (and the graph) as the job runs, with the job's status surfaced.
  Inline JS is syntax-checked in tests via `node --check` (skipped where node is absent).
- **Console `subdomains <domain> [sources]` shortcut**: one-liner that runs
  `gather/subdomain_enum` without `use`/`set`/`run`, with an optional comma-list of sources
  (e.g. `subdomains example.com crtsh,otx`). Runs on a throwaway module instance so it never
  clobbers the currently-selected module.
- **Multi-source passive subdomain enum (`gather/subdomain_enum`)**: fans a domain out
  across several free, keyless OSINT datasets and merges them — certificate-transparency
  logs (crt.sh), HackerTarget's host CSV, AlienVault OTX passive DNS, and the Anubis/jldc
  subdomain set — for far wider discovery than any single source while staying fully
  passive (no packets to the target, what bounty programs want for recon). Each host is
  tagged with the source(s) that saw it; hosts outside the scope allowlist are flagged
  "do not test"; `RESOLVE` keeps only live names; a source that errors or rate-limits is
  skipped, not fatal. `SOURCES` selects the subset. Complements the crt.sh-only
  `gather/dns_enum`. New keyless connectors (`connectors/passive.py`) and a `get_text`
  helper on the connector base for CSV endpoints; every source has pure, injected-transport
  parser tests.
- **Remediation & risk scoring (Phase 6)**: findings become a prioritized fix plan. `reporting/remediation.py` scores each finding as **severity x exposure x reachability** (sharpened by CVSS/KEV/EPSS), where exposure is the services on the host and reachability is its blast radius from reused accounts (Homefield graph); findings are ranked and bucketed P1-P4, each with concrete fix guidance (CVE -> patch, creds -> rotate + MFA, headers -> set them, SUID/sudo -> least privilege, open port -> firewall, ...). Surfaced on the console `remediation [| export <path>]`, `GET /remediation` (`?op=` scopes it), a **Remediation** dashboard tab, and a Remediation-plan section folded into the per-operation report. Derived/read-only.
- **"What to log" onboarding (completes Phase 5)**: each detection now comes with the concrete, per-platform steps to produce the telemetry it needs. `data_source_guidance()` maps every ATT&CK data source (Process Creation, Authentication Logs, File Access, Cloud Service, …) to what it is and how to turn it on (Sysmon EIDs, auditd rules, PowerShell script-block logging, CloudTrail, …). Surfaced on the console `detections log`, in the `GET /detections` payload, as a "what to log" panel on the Detections tab, and folded into the per-operation report and the Markdown export.
- **Detections in the per-operation report**: the per-op report now carries a **Detections (purple-team)** section — for every technique the operation exercised (from its findings' ATT&CK tags), the telemetry to watch and a Sigma-style rule, rendered in the Markdown and HTML exports (full rules) and the PDF (a compact watch/logsource table). Built loader-free via `detections_for_techniques()` so it works from an unsealed archive. Completes the Phase 5 follow-up.
- **Purple-team detection export (Phase 5)**: closes the purple-team loop — turns ATT&CK
  *coverage* into defensive *output*. `reporting/detections.py` builds, for every covered
  technique (exercised first), the telemetry to watch and a portable **Sigma-style** rule
  skeleton from the bundled technique→tactic/name/data-source maps (honest framing: tuning
  starting points, not turnkey rules), with `render_markdown` exporting the set as a
  companion doc. Surfaced through the console `detections [| <Txxxx> | export <path>]`, a
  read `GET /detections`, and a **Detections** dashboard tab paired with ATT&CK coverage.
- **Pivot persistence & reconnect (`pivot reconnect`)**: pivots and the SOCKS proxy are
  in-memory, so a process restart dropped them. Now `PivotManager` saves each open forward's
  reconnect spec to the settings store (and `SocksProxy` its listen port), and
  `Framework.pivot_reconnect()` re-establishes them: direct forwards and the SOCKS listener
  come straight back, while a session/route forward returns as **pending** until its shell is
  caught again (re-run once sessions are live). Driven by the console `pivot reconnect` and
  the RPC `POST /pivots/reconnect`; `op teardown` still clears the saved specs so a torn-down
  op leaves nothing to restore. Reconnecting is scope-gated like any open.
- **Field Guide: "Lateral movement: pivoting & proxying"**: a new in-house methodology
  page (`pivoting-and-proxying`) that ties the whole pivot toolchain together — a pivot
  reaches but doesn't exploit, chaining hops for segmented networks (`pivot auto` /
  multi-hop routes + the Homefield route-graph), routing the toolset through the foothold
  (the scan dialer via `pivot via`, and the SOCKS5 proxy for external tools), and staying
  in scope then tearing it down. Shown on the Guide tab and available to the copilot, in
  Erebus's own wording.
- **Scope-gated SOCKS5 proxy (`socks`)**: the pivot as a *proxy*. `core/socks.py`'s
  `SocksProxy` binds a local SOCKS5 listener; every CONNECT is scope-checked (an
  out-of-scope target is refused with SOCKS reply `0x02`) and then opened through the active
  framework **dialer** — directly, or relayed through a pivot session when `pivot via` is
  set — so a browser, `curl`, or `proxychains` reaches the same internal hosts an Erebus
  scan can. CONNECT-only, no-auth, IPv4/IPv6/domain. Driven by the console
  `socks [on [lport] | off | status]`, the RPC `GET/POST /socks`, and a status line on the
  dashboard Pivots tab. `op teardown` closes the proxy with the rest of the op's Erebus-side
  infrastructure (`closed_socks`). It moves the operator's own traffic and runs no code on a
  target.

### Fixed
- **Op teardown resets the scan dialer**: tearing down an operation already closed its
  sessions and port-forwards, but left `Framework.dialer` pointing at a `SessionDialer`
  whose pivot session had just been closed — so a later scan would silently relay through a
  torn-down pivot. `op_teardown` now resets the dialer to direct when it was routed through
  a pivot and reports it (`reset_dialer`); the teardown plan surfaces the active scan path
  (`dialer`), and the console prints the reset. Direct dialers are left untouched.

### Added
- **Pivot-aware web recon**: the web scanners now follow the active pivot too. `_one`
  (and `probe`) in `scanner/http_probe` take an optional dialer and open their TCP socket
  through it — wrapping it in TLS for https — so `scanner/http_probe` and
  `scanner/http_headers` route every request through `self.dial()` and reach web services
  only a pivot host can see. Both label the path they took (`… via session:N`); with the
  default direct dialer their behaviour is unchanged. Scope still gates RHOSTS.
- **Session auto-routing (`pivot auto`)**: Erebus can now pick the pivot to a target for
  you. `core/autoroute.py`'s `plan_route(target, sessions)` finds the live session that can
  relay to a target by subnet adjacency (a controlled host reaches any host on its own
  `/prefix` network) via a breadth-first search, returning the shortest session chain (one
  hop with single-homed hosts), `[]` when the target is already a session host, or `None`
  when no session can reach it. The console gains `pivot auto <target> <rport>`, which plans
  the chain, prints it, and opens the route — still scope-gated on the downstream and every
  hop. Pure/advisory planner; it opens nothing by itself.
- **Pivot-aware scanning**: modules now open their TCP connections through a framework
  **dialer**, so a scan can be routed over a controlled pivot and reach a downstream only
  the pivot host can see. `core/dial.py` adds `DirectDialer` (the default — dials from the
  Erebus host, unchanged) and `SessionDialer` (relays each connection through a pivot
  session's socat/nc, a fresh relay port per connection). `scanner/portscan` dials via
  `self.dial()` and labels the path it took; the console gains `pivot via <sid>` /
  `pivot via off` to route scans through a session or go back to direct, and `GET /pivots`
  reports the active `dialer` (shown as a "scan path" badge on the dashboard). Scope is not
  widened: `Framework.run()` still scope-gates the module's RHOSTS, so the dialer only
  changes *where a connection originates*, never *what is in scope*.
- **Live pivot routes on the Homefield graph**: active forwards now show up in the
  knowledge graph as ordered **operator → hop → … → target** chains. `graph.pivot_routes()`
  derives them from the live forwards (nothing new stored), flagging each chain host that
  is already a discovered estate host, and `GET /homefield` carries a `routes` array beside
  the nodes/edges. The Homefield tab renders a "pivot routes — live tunnels" panel: each
  route as coloured host pills (operator/hop/target) with its `via` badge and connection
  count, and a known host pill links straight to its blast radius — so a tunnel reads as the
  lateral-movement path it is. Derived/read-only, in keeping with the rest of the graph.
- **Multi-hop pivot routes & console `pivot` command**: the pivot layer can now reach a
  downstream through an ordered **chain** of controlled hosts, not just one. `PivotManager.
  open_route(sessions, rhost, rport)` starts a socat/nc relay on every hop (last-first so
  each is listening before the hop ahead dials it) and scope-gates the downstream **and
  every hop host** before anything binds — a chain touching an out-of-scope host is refused
  with `ScopeError`. A pure `route_relay_commands()` builds the per-hop relay commands for
  review/tests. The console gains a `pivot` command (`list` / `open <rhost> <rport>
  [-s sid | -r sid,sid,…] [-l lport]` / `close <id>`) for direct, single-session, or
  multi-hop forwards, and `POST /pivots` accepts a `route` of session ids. The dashboard
  Pivots tab renders the full hop chain (`local → hop → … → downstream`) for routes. Still
  just a scope-gated byte relay: it moves the operator's own traffic and runs no implant.
- **Audit scanner & post modules (read-only)**: two new advisory modules.
  `auxiliary/scanner/http_headers` audits a web service's HTTP security response headers
  (HSTS, CSP, X-Frame-Options/`frame-ancestors`, `X-Content-Type-Options: nosniff`,
  Referrer-Policy, Permissions-Policy, version disclosure and cookie flags) via a pure,
  testable `audit_headers()` core; it is scope-gated through `RHOSTS` and only does one
  GET per endpoint. `post/linux_persistence_audit` surveys the Linux autostart surface
  over an existing session — cron, enabled systemd services/timers, per-user units, SSH
  `authorized_keys`, shell rc files and `/etc/rc.local` — through a pure
  `audit_persistence()` core, emitting an `info`-severity inventory for blue-team
  baselining. Both are strictly read-only: they install nothing and change nothing on the
  target.
- **Fuzz bench deepening (researcher role)**: the fuzzing bench now drives three backends
  — AFL++, **libFuzzer** (the instrumented target is the fuzzer) and **honggfuzz** — via a
  `build_argv` dispatcher and per-backend crash-layout collection (`crashes/`, `crash-*`,
  `*.fuzz`, with signal names parsed from filenames). `parse_coverage` pulls `cov:`/`ft:`
  edges/features out of a fuzzer log into `FuzzResult.coverage`, and `minimize_input`
  does **ddmin test-case minimisation** against an injected still-crashes predicate
  (re-execution belongs in the sandbox). Still find-and-triage — it discovers, collects
  and shrinks crashes; it builds no exploit.
- **Research dashboard surface (researcher role)**: the Research tab is now the
  **vulnerability bench** — it renders the whole researcher loop as a pipeline
  (fuzz → reproduce & triage → exploitability → PoC harness → coordinated disclosure)
  with per-stage **tool-readiness** badges, and `GET /research` reports `gdb_available`,
  `sandbox_available` and the pipeline alongside the crash/fuzz findings. Analysis only —
  the copy makes clear re-execution always runs in the sandbox, never on the host.
- **Coordinated-disclosure advisory drafting (researcher role)**: `research/disclosure.py`
  renders a responsible-disclosure **advisory draft** (Markdown) from a candidate
  vulnerability — summary, affected/fixed versions, severity, CWE, reproduction, and a
  disclosure **timeline** with a planned public-disclosure date from a configurable
  embargo (default 90 days). `advisory_from_crash` pre-fills severity, summary and the
  repro pointer straight from a triaged `CrashAnalysis`. It is disclosure paperwork — it
  contains no exploit, and severity is the triage label, not a CVSS score.
- **PoC reproduction-harness scaffold (researcher role)**: `research/poc.py` turns a
  triaged `CrashAnalysis` into a standalone, parseable **reproduction harness** — a
  script that re-runs the target against the crashing input *inside `erebus.sandbox`*
  (never on the host) with the triage (signal, exploitability, stack hash, frames)
  already filled in and TODOs for minimisation and coordinated disclosure. It is a
  reproduction harness, **not an exploit**: it triggers and documents a crash (what you
  attach to a disclosure report); it never gains control, builds a payload or
  weaponises anything. Mechanical codegen, written owner-only (0600).
- **Exploit module type (red-team role)**: the module scaffolder now emits an **empty,
  scope-gated `exploit` skeleton** — `check()` + `exploit()` as TODOs, `RHOSTS` so the
  framework's deny-all scope gate applies automatically, and `Rank.MANUAL` — for an
  operator to implement against a target they are authorized to test. The framework
  gained a scope-gated `check(module)` and the console a `check` verb (run a module's
  vulnerability probe). `payload`/`encoder` generation stays refused (no shellcode or
  evasion encoders), and the AI drafter still never writes an exploit body — an exploit
  skeleton is always the plain mechanical stub for the operator to fill in by hand.
- **Crash reproduction + exploitability triage (researcher role)**: `research/reproduce.py`
  closes the loop `triage.py` flagged — root-cause dedup by **stack hash** instead of
  input bytes. It parses a debugger's output (signal, faulting address, backtrace),
  hashes the top frames, and labels **exploitability** with a crashwalk/`!exploitable`-style
  heuristic (stack-smash → high, write-to-controlled-address → high, invalid PC → high,
  null deref → low, abort/assert → low, generic SIGSEGV → medium). `bucket_by_root_cause`
  groups analysed crashes and ranks exploitable buckets first. Re-execution is **injected**
  (`build_gdb_argv` runs gdb batch inside `erebus.sandbox`, never on the host); this is
  read-only analysis — it classifies a crash, it does not build an exploit.
- **Operation filter extended to the Homefield graph**: the shared operation dropdown
  now also scopes the Homefield knowledge graph. `build_graph(store, op_id=…)` restricts
  the estate to the hosts an operation touched (its op-tagged findings/credentials/
  sessions), the services on those hosts and the accounts its own credentials found;
  `GET /homefield?op=<id>` serves the scoped graph, and the Homefield tab refetches
  through the same global filter as the data tabs. Blast-radius stays cross-op (reuse
  across engagements is the signal). The whole estate is still the default.
- **Operation-aware dashboard filtering**: a shared **operation** dropdown on the
  Findings, Jobs, Sessions and Credentials tabs narrows each to a single engagement,
  using the `op_id` those records already carry. The selection is global — it persists
  as you move between tabs — and each tab shows an op-aware empty state when a filter
  hides everything. Filtering is client-side; no new endpoints or data are exposed.
- **Deeper ATT&CK coverage**: the coverage matrix now goes beyond base techniques.
  Each technique entry carries the specific **sub-techniques** observed (from module tags
  and findings, e.g. `T1595` → `.002`, `.003`) and its ATT&CK **detection data sources**
  (a bundled subset in `reporting/attack.py`, the telemetry a blue team would watch).
  The dashboard **ATT&CK** tab shows sub-technique chips under each cell and lists data
  sources in the tooltip, with new "sub-techniques" and "detection sources" stat tiles;
  the console `attack` command shows sub-techniques and a `detect:` line per technique.
- **Per-operation reports as PDF + a dashboard download**: op reports can now be rendered
  as **PDF** (`op_report.render_pdf`, optional `fpdf2`), wired into console `op report
  <out.pdf>` and CLI `erebus report --op … --out report.pdf`. The **Operations** dashboard
  tab gains **Report** (opens the HTML report in a tab) and **PDF** (downloads) buttons,
  backed by a token-gated `GET /operations/report?format=html|md|pdf` that renders the
  current op from live data. Secret values stay absent from every format.
- **Per-operation reporting**: render a report scoped to a single operation, rebuilt
  from its archived logbook. `erebus/reporting/op_report.py` turns an archive bundle
  (op record + findings, sessions, evidence, redacted credentials, artifacts, notes,
  jobs) into Markdown or self-contained HTML, reusing the engagement report's helpers
  for a consistent look: an Operation header with the scope snapshot, severity summary,
  findings (worst-first), sessions, credentials (username only — secret values are
  never in an archive, so never in a report), evidence, an ATT&CK heatmap, teardown
  artifacts with their revert hints, notes, and reproduction steps. Console
  `op report <out.md|out.html>` reports the current op from live data;
  `op report <archive.enc> <out>` unseals a sealed archive (passphrase prompted) and
  reports from it. CLI: `erebus report --op <archive.enc> --out <file.md|.html>` does the
  same from the shell (passphrase via `EREBUS_ARCHIVE_PASSPHRASE` or an interactive
  prompt — never on the command line).
- **ATT&CK coverage matrix (platform roadmap Phase 4)**: a purple-team view over the
  module catalogue. `erebus/attackmatrix.py` reads every module's declared `attack`
  technique tags (capability) against job history and findings (exercised) and groups
  them by MITRE ATT&CK tactic in the standard order — showing, per technique, which
  modules cover it and whether it has actually been run. A new **ATT&CK** dashboard tab
  renders it Navigator-style (tactics as columns, techniques as cells; green = exercised,
  dim = covered-not-run), plus a console `attack` command and a read `GET /attack`
  endpoint. The technique→tactic/name maps are the single bundled subset in
  `erebus/reporting/attack.py` (extended with the techniques Erebus's own modules use).
- **Operations dashboard tab (platform roadmap Phase 3, part 4)**: a new **Ops** tab in
  the 3D cockpit completes the engagement lifecycle in the UI. It shows operation stat
  tiles, the current op with its scope snapshot, the list of all operations, and a live
  teardown preview; and it drives the token-gated write path — open an op, end it, run
  teardown, and archive to an encrypted file — reusing the existing tile/card/button
  styling. Reads `/operations` and `/operations/teardown`; posts to `/operations`,
  `/operations/end`, `/operations/teardown` and `/operations/archive`.
- **Encrypted engagement archival (platform roadmap Phase 3, part 3)**: export an
  operation's logbook — its record, findings, jobs, sessions, evidence metadata, logged
  artifacts, discovered accounts and the engagement notes — to a single encrypted file
  for long-term storage. Archival is an **export**: nothing is deleted and the audit
  trail stays intact. Credential **secret values are never written** (redacted to `"set"`
  as over the API). Encryption is stdlib-only (`erebus/crypto.py`): `scrypt` KDF with a
  random salt, an HMAC-SHA256 counter-mode keystream, and **encrypt-then-MAC** with an
  independent key — a wrong passphrase or any tampering fails closed before any plaintext
  is produced. Console `op archive <path>` (passphrase prompted, confirmed); token-gated
  `POST /operations/archive`. The summary and `op.archive` event carry the path, size and
  SHA-256 — never the passphrase or a secret.
- **Engagement teardown (platform roadmap Phase 3, part 2)**: a reversible, fully-logged
  "leave the lab as you found it" step for an operation. Teardown closes the Erebus-side
  resources the op opened — live sessions and port-forwards — recording what it closed
  (`op.teardown` event). Target-side state is **never** auto-reverted and target logs are
  never touched: artifacts the operator logs (`op artifact <kind> <descr>`, stored in a
  new `op_artifacts` table) are **listed** for manual reversal, not executed. Console
  `op teardown` (preview) / `op teardown confirm` (execute); token-gated `GET`/`POST
  /operations/teardown` and `POST /operations/artifact`. This is engagement hygiene, not
  anti-forensics.
- **Engagement lifecycle — operations (platform roadmap Phase 3, part 1)**: work can
  now be wrapped as a named **operation**. An `operations` table records id, name,
  codename, a **scope snapshot** taken when the op opens, status and start/end times;
  jobs, findings, sessions, credentials and evidence carry a nullable `op_id`. The
  store stamps the current op onto every new record automatically (no module wiring,
  same pattern as the Homefield graph), and the current op is persisted in a small
  `settings` table so it survives a restart. Console verbs `op new <name> [codename]`,
  `op status`, `op list` and `op end`, plus a current-op marker in the status line.
  Served at `GET /operations` (read) with token-gated `POST /operations` and
  `POST /operations/end`. Existing databases migrate in place (idempotent `ALTER`).
- **Credential-attack modules (platform roadmap Phase 2)**: two active, scope-gated
  modules - `auxiliary/creds/spray` (lockout-safe password spray: one password across
  all users per round, with a delay) and `auxiliary/creds/reuse` (test known/stored
  credentials against in-scope hosts = reuse blast radius). Backends: http-basic
  (stdlib) and ssh (optional paramiko, new `creds` extra). Valid logins are recorded
  as credentials (secret stored, redacted over the API) so they flow straight into the
  Credentials tab and the Homefield reuse graph. Orchestration in `erebus/lib/
  credattack.py` with injected attempts, fully unit-tested without network.
- **Homefield knowledge graph (platform roadmap Phase 1)**: `erebus/graph.py`
  assembles the estate as host/service/account nodes with exposes/has-cred edges,
  modelling credential **reuse** as one account node linked to every host it
  unlocks (a lateral-movement path). `blast_radius()` reports, from a host, which
  accounts are present and what other hosts they reach via reuse. Served at
  token-gated `GET /homefield` and `/homefield/blast?host=`; a new **Homefield**
  dashboard tab shows estate stats, the reuse pivot paths, and a blast-radius query.
### Changed
- Dashboard consolidated from 13 flat tabs to 9 grouped tabs with a 3D sub-nav:
  Flow, Recon (Scope&Run + Modules), Findings, OSINT, Access (Sessions/Pivots/
  Credentials), Jobs, Research, Report (Export + Notes), Console.
- 3D visual treatment across the cockpit: raised/pressable buttons, keycap-style
  tiles and cards, bevelled chips and colour swatches.
- OSINT tab rebuilt as an interactive 3D list: expandable resource cards (opsec
  glyph, API/registration/install badges, input/output/pricing/status grid),
  open + copy-URL actions, and free/passive/API/live filter toggles.

### Added
- Field Guide expanded to 16 pages, covering the rest of the source: progressive operations, a deeper knowledge-graph page (admin-vs-use, blast radius, cloud), credential stores/memory/cookies, living-off-the-land automation, protecting the operator, traps & deception, and blue-team tooling. Copilot primer updated to match. Still Erebus's own wording, book cited, not reproduced.
- **Field Guide tab + copilot methodology primer**: an in-house offensive-security
  methodology (the offensive loop, scope/RoE, the attack plan, recon, credential
  hunting, attack graphs, metrics/CVSS, ATT&CK mapping, knowledge graphs, modes &
  ethics), each page mapped to the Erebus feature that supports it. Lives in
  `erebus/fieldguide.py` as one source of truth, served read-only at `GET /wiki`
  and rendered as a browsable 3D-card Guide tab; a compact paraphrased primer is
  folded into the copilot's system prompt so "what next?" advice follows the loop
  and scope rules. Content is Erebus's own wording; it cites Johann Rehberger's
  "Cybersecurity Attacks - Red Team Strategies" (Packt, 2020) as recommended
  reading rather than reproducing it.
- **DNS tab (dnsdumpster-style)**: a passive DNS report for a domain, grouped the
  way dnsdumpster presents it — DNS Servers (NS), MX, TXT, and Host (A/AAAA)
  records — with each host enriched with its IP, reverse DNS and ASN / netblock
  owner. New `erebus/dnsview.py` builder (network hooks injected, unit-tested) and
  a token-gated `GET /dns?domain=` endpoint; queries hit a resolver and a public
  BGP API, never the target. Lives under Recon → DNS.
- Copilot LLM auto-detect: `POST /copilot/ollama/autodetect` finds a working
  raw-Ollama endpoint (accepts a candidate only if native `/api/tags` answers,
  so Open WebUI / nginx proxies that 405 the chat path are skipped) and picks a
  sane default model (prefers instruct/known chat families, avoids reasoning
  models). Dashboard auto-detects on first open and self-heals a failed ask;
  shared `erebus/connectors/ollama_detect.py` powers both the endpoint and CLI.
- `erebus module new … --draft`: copilot-assisted drafting of a module's `run()`
  body via the LLM connector. The draft is validated (must parse; no banned
  imports/calls — subprocess/os/socket/eval/exec/file-writes), written to the
  private module path marked **AI-DRAFTED — REVIEW BEFORE USE**, and — like every
  scaffolded module — never auto-loaded or run. Falls back to the TODO stub if
  drafting is unavailable or the draft is rejected. For ollama with no `--url`,
  the endpoint is auto-detected.

## [0.3.0] — 2026-11-23
### Added
- `gather/username_enum` (flagship OSINT automation): check a username across
  many sites, WhatsMyName `wmn-data.json`-compatible, with a built-in starter list;
  passive (not scope-gated).
- Module scaffolder: `erebus module new <type>/<name>` writes a ready-to-edit
  skeleton to the private module path, `--from-osint "<tool>"` seeds it from a
  catalog entry (url/description/input->option). auxiliary/post only — refuses
  exploit/payload.
- **CVSS score** on findings: new `cvss` column (with a migration for existing
  DBs), populated by `vulnmap` + the privesc kernel-CVE check from the intel DB,
  and shown in the HTML/PDF/Markdown reports and the dashboard finding detail.
- OSINT Framework directory ingested (`erebus/osint/`, vendored MIT `arf.json`,
  1,171 tools / 33 categories) with an `erebus osint` CLI (categories/search/list,
  `--free/--api/--passive/--live`).
- OSINT target-aware + surfaces: `catalog.for_target()` (detects domain/ip/
  username/email/phone/name), RPC `/osint/{categories,search,for}`, a dashboard
  **OSINT tab**, and copilot OSINT-resource awareness.

## [0.2.0] — 2026-11-23
### Added
- Web-recon scanners: `http_probe`, `tls_scan`, `web_content`.
- OSINT collectors: `dns_records`, `whois_rdap`, `asn`; importers: `masscan`,
  `httpx`, `subfinder`.
- Lab range (`labrange/docker-compose.yml`) + opt-in integration tests.
- Docs: architecture + writing-a-module guide; issue/PR templates; changelog.
### Changed
- Report module docstring corrected (ATT&CK heatmap already groups by tactic);
  verified the sandbox "never runs untrusted code on the host" guarantee.

## [0.1.0] — 2026-11-23
First milestone — a usable, tested, authorized-use security research framework.
### Added
- **Core:** stdlib framework, deny-all scope gate, SQLite datastore with
  persistence + job history, event bus, module loader with external/private
  module paths.
- **Modules:** streaming scanners (`nmap`, `nuclei`, `portscan`), passive OSINT
  (`shodan_*`, `dns_enum`), service→CVE correlation (`vulnmap`), importers,
  reverse-TCP handlers, and full post-exploitation across Linux/Windows/macOS
  (enum + advisory privesc + credential harvest).
- **Lateral:** credential store, neighbour discovery, scope-gated session
  port-forward (direct + session-socat pivot).
- **Surfaces:** `ereconsole`, FastAPI RPC + live 3D dashboard (Flow/Targets/
  Modules/Findings/Jobs/Sessions/Pivots/Creds/Research/Reports/Notes/Terminal),
  read-only session verbs, opt-in audited session exec, LLM copilot (incl. local
  Ollama), reporting (ATT&CK heatmap + repro steps), intel DB, `erebus doctor`.
- **Safety:** deny-all scope, find+triage research bench, no OS shell over HTTP
  by default, vault-only secrets, audit logging. CI across Python 3.9–3.13.
