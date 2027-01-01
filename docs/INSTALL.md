# Install — bulletproof-markdown-for-agents

> **1.1:** this guide was first written for 1.0 (HTML only). 1.1 adds prompt-injection detection, the untrusted-content envelope and PDF/DOCX/PPTX/XLSX conversion, and needs a 2 GB memory limit. In 1.1.1 the statements an operator acts on (memory limit, base image, health check, sidecar mode, error statuses, timeouts, samples) were corrected to the 1.1 code; the page does not cover every 1.1 feature. The [README](../README.md), [CONFIGURATION.md](CONFIGURATION.md) and [DEPLOYMENT.md](DEPLOYMENT.md) are the complete references; where they differ from this page, they win.

The service ships as a Docker image built from this repository. The supported deploy
path is **Docker Compose**. Running it directly with Python is possible for local
development and is documented at the end.

## Prerequisites

- Docker Engine 24+ and the Docker Compose plugin (`docker compose`, not the legacy
  `docker-compose` binary).
- Outbound HTTPS from the container to the sites you want to convert.
- ~2 GB RAM available to the container (the Compose file caps it at `memory: 2G` / 1.5 CPUs).
  Chromium needs shared memory; the Compose file sets `shm_size: 256m`.

## Quick start (Docker Compose)

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-markdown-for-agents.git
cd bulletproof-markdown-for-agents
docker compose up -d
```

This pulls the release image, pinned by digest in `docker-compose.yml` (built on the
digest-pinned `mcr.microsoft.com/playwright/python:v1.50.0-noble` base, which carries
Chromium and its system libraries, with the hash-locked Python dependencies; the first
pull is large, allow a few minutes) and starts one container named `markdown-for-agents`.

By default the service binds to **`127.0.0.1:8090`** only — it is not exposed to the
network. Confirm it is healthy:

```bash
curl http://localhost:8090/health
# {"status":"ok","version":"1.2.1","playwright":"active", ... }  (full field list in the README)
```

Convert your first page:

```bash
curl http://localhost:8090/https://example.com/
```

## What the container runs

- **Base image:** `mcr.microsoft.com/playwright/python:v1.50.0-noble`, pinned by digest in the `Dockerfile`.
- **Process:** `uvicorn main:app --host 0.0.0.0 --port 8090 --workers 1`.
- **User:** the image runs as the non-root user `mfa` (verified in the security scan).
- **Healthcheck:** the Compose service probes `GET /health` every 30 s. The image
  itself has no `HEALTHCHECK`; outside Compose, add your own probe.
- **DNS:** the Compose file pins `1.1.1.1` and `8.8.8.8` so name resolution does not
  depend on the host's resolver.

## Configuration

All configuration is via environment variables. `docker-compose.yml` sets the defaults;
put your own values in `.env` or a `docker-compose.override.yml` (below). Defaults in the
compose file:

| Var | Compose default | Purpose |
|-----|-----------------|---------|
| `ORIGIN_BACKEND` | *(unset)* | Sidecar mode: base URL of your origin app (must have a public address; private and loopback backends get 403) |
| `MAX_HTML_BYTES` | `5000000` | Reject HTML larger than this before converting |
| `CONTENT_SIGNAL` | `ai-train=yes, search=yes, ai-input=yes` | `content-signal` response header value |
| `REQUEST_TIMEOUT` | `15` | Upstream fetch timeout (seconds) |
| `PLAYWRIGHT_ENABLED` | `true` | Enable the headless-Chromium render fallback |
| `PLAYWRIGHT_TIMEOUT` | `20000` | Playwright navigation timeout (ms) |
| `MIN_CONTENT_TOKENS` | `30` | Below this token count, static output is treated as empty and Playwright is tried |

Additional variables the application reads (not set in the compose file — defaults apply):

| Var | Default | Purpose |
|-----|---------|---------|
| `RATE_LIMIT_REQUESTS` | `60` | Requests allowed per window, per client IP |
| `RATE_LIMIT_WINDOW` | `60` | Rate-limit window (seconds) |
| `CACHE_TTL` | `3600` | Cache entry lifetime (seconds) |
| `CACHE_MAX_SIZE` | `1000` | Max cached responses (oldest evicted at capacity) |
| `SSL_CERT_FILE` | `/etc/ssl/certs/ca-certificates.crt` (set in image) | CA bundle for TLS verification |

> **Note:** the application default for `PLAYWRIGHT_ENABLED` in code is `false`; the
> shipped `docker-compose.yml` turns it **on**. If you run the app outside Compose and
> want the JS-render fallback, set `PLAYWRIGHT_ENABLED=true` explicitly.

To change a setting that is in `.env.example`, set it in a `.env` file next to
`docker-compose.yml`. To change any other, set it in the `environment:` block of a
`docker-compose.override.yml` (not in `docker-compose.yml` itself). Then re-run
`docker compose up -d`.

## Exposing the service

Binding to `127.0.0.1` is deliberate. To make the converter reachable from other
hosts, front it with a reverse proxy (nginx config is provided — see
[ADMINISTRATOR.md](ADMINISTRATOR.md)) rather than changing the port binding to
`0.0.0.0`. The service has no authentication of its own.

## Updating

```bash
git pull                # moves the image pin to the new release
docker compose up -d
```

## Uninstall

```bash
docker compose down --rmi all   # also removes the pulled image
```

## Running without Docker (development only)

```bash
cd app
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium          # only if you want the JS-render fallback
PLAYWRIGHT_ENABLED=true uvicorn main:app --host 127.0.0.1 --port 8090
```

This path is unsupported for production; use the Docker image, which pins the OS
libraries Chromium needs.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
