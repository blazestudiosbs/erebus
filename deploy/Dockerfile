# Erebus — containerized RPC/API node for a segregated engagement.
#
# Pure-Python, no compiled dependencies. Runs the token-gated REST+WebSocket API
# (the "single pane of glass" seam your command-center / CLI talks to) and the
# dashboard. Build context is the REPO ROOT:
#
#   docker build -f deploy/Dockerfile -t erebus:latest .
#
# but you normally let deploy/docker-compose.yml build it for you.
FROM python:3.12-slim AS base

# No apt packages are required to RUN Erebus. (The optional external scanners —
# nmap/nuclei/searchsploit — are deliberately NOT baked in; add them only to an
# engagement that needs them, together with the matching capability. See DEPLOY.md.)
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    EREBUS_HOME=/data

# Non-root by construction; /data is the persisted workspace (datastore, scope,
# notes, snapshots) and is owned by the runtime user.
RUN useradd --create-home --uid 10001 erebus \
    && mkdir -p /data \
    && chown -R erebus:erebus /data

WORKDIR /app

# Install dependencies first (better layer caching), then the package itself.
# ".[rpc,report,intel,tui]" = the API server + report rendering + CVE-intel fetch +
# the Textual cockpit. Without the `tui` extra, `erebus tui` silently falls back to
# the bare curses UI (no console/logging/verify/themes), so ship textual in the image.
# keyring (the connectors extra) is intentionally left out: a headless container
# has no OS keychain — feed connector keys via the vault/env, not the keyring.
COPY pyproject.toml README.md ./
COPY erebus ./erebus
RUN pip install --no-cache-dir -e ".[rpc,report,intel,tui]"

# Build stamp: which commit is this image? Passed by the launcher / compose at build
# time (EREBUS_BUILD = git short SHA, EREBUS_BUILT_AT = timestamp) and surfaced by the
# TUI header and `erebus --version`, so you can tell whether a rebuild actually landed.
# Kept LAST so a new SHA only rebuilds this tiny layer, never the dependency install.
ARG EREBUS_BUILD=dev
ARG EREBUS_BUILT_AT=""
ENV EREBUS_BUILD=$EREBUS_BUILD \
    EREBUS_BUILT_AT=$EREBUS_BUILT_AT

USER erebus
VOLUME ["/data"]
EXPOSE 8777

# Liveness: the API's /health, checked with stdlib (no curl in the slim image).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8777/health',timeout=3).status==200 else 1)"

# Bind to all interfaces INSIDE the container; segregation is enforced by the
# compose networks (control plane only), not by binding to localhost. The token
# is still required on every write/stream endpoint. Override the command in
# compose to pass --token / --scope / --edition.
CMD ["erebus", "rpc", "--host", "0.0.0.0", "--port", "8777"]
