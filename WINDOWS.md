# Running Erebus on Windows

Erebus is pure Python (no compiled dependencies, no Unix-only modules), so it
runs natively on Windows with Python 3.9+ — the interactive console, the CVE
intel tooling, reporting, and the live 3D dashboard all work. The passive-recon
toolkit (subdomain enum, `recon`, `monitor`, `secrets_scan`, `origin_intel`, the
HAR importer, `submission`) needs nothing beyond Python.

Only a few **active** scanner modules shell out to external tools (`nmap`,
`nuclei`, `searchsploit`, `afl-fuzz`); those are optional and install separately.
`erebus doctor` tells you exactly what's present.

## Setup (PowerShell)

1. **Install Python 3.9+** from <https://python.org> — tick *"Add python.exe to
   PATH"* in the installer.

2. **Clone and create a virtual environment:**

   ```powershell
   git clone https://github.com/blazestudiosbs/erebus.git
   cd erebus
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If activation is blocked by the execution policy, run this once, then
   re-activate:

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   ```

3. **Install Erebus** (everything needed to run it):

   ```powershell
   py -m pip install -e ".[all]"
   ```

   `".[all]"` pulls FastAPI/uvicorn, keyring, fpdf2 and requests. On Windows,
   uvicorn's `uvloop` speedup is skipped automatically (it's Unix-only) and
   uvicorn falls back to the stdlib event loop — the dashboard still works.

4. **Verify, then launch:**

   ```powershell
   erebus doctor      # preflight: deps, tools, intel DB, workspace
   erebus console     # interactive console
   erebus rpc         # live 3D dashboard at http://127.0.0.1:8777
   ```

## Notes & caveats

- **`erebus doctor` is your go/no-go.** "all essentials present" means you're
  ready. Warnings for `nmap` / `nuclei` / `searchsploit` / `afl-fuzz` are the
  optional external tools above — they only affect the modules that call them.
- **Console line editing:** arrow-key history and tab-completion need a readline
  backend, which Windows lacks by default. Install it for the full experience:

  ```powershell
  py -m pip install pyreadline3
  ```

  The console runs fine without it; you just won't get history/completion.
- **TUI:** `erebus tui` is the full Textual cockpit and runs natively on Windows
  (Textual is cross-platform — it's in the `.[all]`/`.[tui]` install, no curses
  needed). Only the `--classic` fallback cockpit uses curses, which on Windows
  needs `pip install windows-curses`; you won't need it for the normal TUI.
- **Workspace location:** Erebus stores its datastore, intel DB and notes under
  `C:\Users\<you>\.erebus` (override with the `EREBUS_*` environment variables).
- **External tools (optional):** install `nmap` from <https://nmap.org/download>,
  and `nuclei` from the ProjectDiscovery releases, if you want the active scanner
  modules that use them. Everything else works without them.

## Quick smoke test

```powershell
erebus doctor
erebus intel update        # populate the CVE intel DB (needs network)
erebus console
#   subdomains example.com         (passive, no external tools)
```
