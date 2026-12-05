# Deploying Erebus as a segregated engagement node

Run Erebus in its own container with a **two-network split** so you get a single
pane of glass (your command-center / CLI drives it over one API) **and** hard
segregation (scan traffic never touches your control plane or main LAN).

```
  ┌──────────────────┐   ctrl network (internal, no internet)   ┌──────────┐
  │  command-center  │ ───────────────────────────────────────► │  erebus  │
  │   / your CLI     │        token-gated REST + WebSocket       │   API    │
  └──────────────────┘                                           └────┬─────┘
                                                                       │ egress network
                                                                       ▼
                                                                targets / internet
```

- **Control plane** (`erebus_ctrl`, `internal: true`): the API channel. No route
  to the internet. command-center reaches `http://erebus:8777` here with a bearer
  token. This is the only way in.
- **Data plane** (`erebus_egress`): the only network with egress. Erebus reaches
  targets from here. Targets can't reach the control plane; the control plane
  can't be used as a scan path.
- The **bearer token** is still enforced on every API call — network isolation
  and the token are layered (defense in depth).

## Quickstart

```bash
cd deploy
cp .env.example .env
# set EREBUS_RPC_TOKEN to a long random value:
python -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up -d --build
```

Check it:

```bash
docker compose ps
docker compose logs -f erebus        # look for "RPC token: ..." and uvicorn startup
```

## Connecting command-center

If command-center runs in its own compose project, join the same control-plane
network by declaring it external there (keeps it off the internet):

```yaml
networks:
  erebus_ctrl:
    external: true
```

Then command-center calls the API at `http://erebus:8777` with:

```
Authorization: Bearer <EREBUS_RPC_TOKEN>
```

Useful endpoints (all GET except `/jobs`): `/health`, `/graph`, `/hosts`,
`/services`, `/findings`, `/modules`, `/scope`, and `POST /jobs` to start a module
(runs through the scope gate). Live updates stream over `WS /ws/events` (or
`GET /events` for SSE). This is exactly what the bundled dashboard consumes, so
command-center is just another client of the same contract.

If command-center runs on a **different host**, do not publish `8777` to the
world — front it with your own mTLS / VPN / reverse proxy and keep the token.

## One container per engagement

For hard separation between programs, run one Erebus service per engagement, each
with its own `erebus_data` volume and its own egress network. command-center
aggregates them all — same pane of glass, isolated data and egress per program.
Copy the compose file, rename the service, volume and networks.

## Persisted data

The `erebus_data` volume holds the workspace at `/data` (`EREBUS_HOME`): the
datastore, scope, engagement notes and recon snapshots. It survives container
rebuilds. Back it up / wipe it per your retention policy — it can contain scope
and findings (secrets are vaulted/redacted by Erebus, never stored raw).

## Scope drop-folder

`deploy/scopes/` on the host is mounted into the container at `/data/scopes`
(`EREBUS_SCOPES`). Download a program's scope there — a HackerOne CSV/JSON export,
or a plain host list as `.txt` — and load it in the console by name, no path needed:

```
scopes                                   # list what's in the folder
scope import deriv                       # resolves deriv.csv / deriv.json / deriv.txt
engagement new hackerone deriv deriv     # open a full engagement from it
```

Scope files are engagement data — they're gitignored, so the folder is tracked but
its contents aren't.

**Uploading without server shell access.** You don't need to SCP into the box: the API
takes uploads. `GET /scopes` lists the folder and token-gated `POST /scopes` writes to it.
From the **dashboard**, the New Engagement panel has *Upload file → server*, a *scopes on
server* picker and *Set up from this*. From a shell (e.g. Windows PowerShell), a one-liner:

```powershell
$body = @{ name = "deriv.csv"; content = (Get-Content -Raw .\deriv.csv) } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://<host>:8777/scopes `
  -Headers @{ Authorization = "Bearer $env:EREBUS_RPC_TOKEN" } `
  -ContentType application/json -Body $body
```

Then in the console: `scopes` → `scope import deriv`, or set up straight from it with
`POST /engagement {"scope_name":"deriv", ...}` (the dashboard's *Set up from this* does this).

## Pinning scope at boot

Drop a scope file at `deploy/scope.txt`, then uncomment the `--scope=/data/scope.txt`
line and the matching volume mount in `docker-compose.yml`, so the gate is on
before anything can run.

## Egress / attribution

The dedicated egress network gives you a stable source for bounty traffic — useful
for HackerOne RoE ("identify your traffic") and for blast-radius containment
(downloaded HARs, untrusted responses and discovered creds stay off your main LAN).
Route the egress network through whatever source IP / proxy your program expects.

## Optional external scanners

The image deliberately does **not** bundle `nmap` / `nuclei` / `searchsploit` —
the whole passive toolkit (subdomain enum, `recon`, `monitor`, `secrets_scan`,
`origin_intel`, HAR import, `submission`) needs none of them. If an engagement
needs the `nmap` module specifically, note its SYN scan needs raw sockets: add
`cap_add: [NET_RAW]` to that service (it's commented in the compose file). Add the
binaries via your own image layer built `FROM erebus:latest`.

## Security posture

- Runs as a non-root user (`uid 10001`), `no-new-privileges`, all capabilities
  dropped by default.
- The API is never published to the host by default — only to the `ctrl` network.
- `--enable-session-exec` is **off**; leave it off unless you explicitly need
  session command exec over the API.
