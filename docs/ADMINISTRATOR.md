# Administrator guide — bulletproof-markdown-for-agents

> **1.1:** this guide was first written for 1.0 (HTML only). 1.1 adds prompt-injection detection, the untrusted-content envelope and PDF/DOCX/PPTX/XLSX conversion, and needs a 2 GB memory limit. In 1.1.1 the statements an operator acts on (memory limit, base image, health check, sidecar mode, error statuses, timeouts, samples) were corrected to the 1.1 code; the page does not cover every 1.1 feature. The [README](../README.md), [CONFIGURATION.md](CONFIGURATION.md) and [DEPLOYMENT.md](DEPLOYMENT.md) are the complete references; where they differ from this page, they win.

Operational reference for running the converter in production: configuration,
reverse-proxy integration, security posture, tuning, and troubleshooting.

## Deployment model

- One stateless container (`markdown-for-agents`) running the release image, built from
  this repo's `Dockerfile` and pinned by digest in `docker-compose.yml`.
- Single uvicorn worker, FastAPI app, listening on `8090` inside the container.
- Compose publishes it to `127.0.0.1:8090` — **host-local only** by design.
- Runs as the non-root user `mfa`. No volumes, no database, no secrets.
- Resource caps in `docker-compose.yml`: `memory: 2G`, `cpus: 1.5`, `pids: 512`, `shm_size: 256m`.

## Configuration reference

Set via environment; put per-host values in `.env` (the settings in `.env.example`) or a
`docker-compose.override.yml` rather than editing `docker-compose.yml`. Values marked "code default" are read by the app but not set in
the shipped compose file. The full list is in [CONFIGURATION.md](CONFIGURATION.md).

| Var | Default | Notes |
|-----|---------|-------|
| `ORIGIN_BACKEND` | unset | Sidecar mode base URL. When set, requests are appended to it. It must have a public address: the SSRF guard refuses private and loopback backends (403). |
| `MAX_HTML_BYTES` | `5000000` | Upstream HTML above this is rejected (413) before conversion. |
| `CONTENT_SIGNAL` | `ai-train=yes, search=yes, ai-input=yes` | Verbatim value of the `content-signal` response header. |
| `REQUEST_TIMEOUT` | `15` (s) | httpx upstream fetch timeout. |
| `PLAYWRIGHT_ENABLED` | compose `true`, code `false` | Enables the headless-Chromium render fallback. |
| `PLAYWRIGHT_TIMEOUT` | `20000` (ms) | Per-navigation timeout for the render fallback. |
| `MIN_CONTENT_TOKENS` | `30` | Static output below this token count triggers the Playwright fallback. |
| `RATE_LIMIT_REQUESTS` | `60` (code default) | Requests per window, per client IP. |
| `RATE_LIMIT_WINDOW` | `60` (s, code default) | Sliding rate-limit window. |
| `CACHE_TTL` | `3600` (s, code default) | Per-URL cache lifetime. |
| `CACHE_MAX_SIZE` | `1000` (code default) | Max cached entries; oldest evicted at capacity. |
| `SSL_CERT_FILE` | image-set CA bundle | TLS trust store used for upstream verification. |

After editing, apply with `docker compose up -d`. Compose runs the pinned release image; to
run changed code or a changed Dockerfile, build your own image ([DEPLOYMENT.md](DEPLOYMENT.md#build)).

## Security posture

The service is designed to be pointed at arbitrary URLs, so SSRF is the primary
threat. Defenses (all in `app/main.py`):

- **URL validation** (`validate_url`): scheme must be `http`/`https`; the hostname is
  DNS-resolved and rejected if any resolved address is loopback, RFC1918, link-local
  (`169.254.0.0/16` — cloud metadata), or the IPv6 equivalents.
- **DNS-rebinding defense** (`SSRFSafeTransport`): the resolved IP is re-checked at
  TCP connect time, so a hostname that passes validation but re-resolves to an
  internal IP is still blocked.
- **Playwright sub-resource filtering**: every request Chromium makes while rendering
  is intercepted and validated with the same rules; internal targets are aborted.
- **Rate limiting**: per-client-IP sliding window (429 on exceed).
- **Response discipline**: non-200 upstream statuses and content types other than HTML
  and the four allowed document types are never proxied verbatim; the client gets a
  generic error. YAML frontmatter values are
  sanitized to prevent frontmatter injection.

### Operator responsibilities

- **Authentication.** The service has none. If it must be reachable beyond localhost,
  put it behind a gateway that authenticates callers (reverse proxy, mTLS, API key at
  the edge, or a private network).
- **Rate-limit granularity.** Limiting is by `request.client.host`. Behind a reverse
  proxy this is the proxy's IP unless you terminate limiting at the edge. Prefer
  enforcing rate limits at your gateway for per-user fairness.
- **Egress.** The container can fetch any public URL a caller supplies. Restrict
  outbound network egress at the host/firewall if your threat model requires it.

## nginx content-negotiation integration

The repo ships `nginx/markdown-agents.conf`. It routes requests that ask for
`text/markdown` through the converter.

Pattern:

1. In your `server { }` block, when a request's `Accept` header matches
   `text/markdown`, internally rewrite to `/markdown-convert$uri`.
2. The provided `location /markdown-convert/` block (marked `internal`) forwards to the
   converter on `127.0.0.1:8090`, passing `X-Original-URL`, `X-Forwarded-Host`, and
   `X-Forwarded-Proto` (mode 2 — header proxy).

```nginx
map $http_accept $wants_markdown { default 0; ~text/markdown 1; }

upstream markdown_converter { server 127.0.0.1:8090; keepalive 8; }

server {
    listen 443 ssl;
    server_name example.com;
    # ... your TLS config ...

    location / {
        if ($wants_markdown) { rewrite ^ /markdown-convert$uri last; }
        proxy_pass http://127.0.0.1:8080;   # your real app
    }

    include /etc/nginx/conf.d/markdown-agents-location.conf;  # the internal block
}
```

> The bundled snippet is meant to be included **inside** an existing `server { }` that
> already terminates TLS. It does not define TLS itself. Two static-analysis notes on
> this file (`request-host-used`, `missing-ssl-version`) are addressed in
> [scan/scan-report.md](scan/scan-report.md) — they are expected for an include-only
> fragment that relies on the host's own TLS termination.

## Operations

### Health

```bash
curl http://localhost:8090/health
```

`playwright` is `active` (browser up), `failed` (enabled but Chromium didn't start),
or `disabled` (`PLAYWRIGHT_ENABLED` off). The Compose healthcheck probes this endpoint
every 30 s; the image has no `HEALTHCHECK` of its own.

### Metrics

`GET /stats` exposes request counts, cache hit rate, error count, average latency,
cache occupancy, and the injection (`injection_*`, `detector_errors`,
`classifier_errors`) and document (`doc_*`) counters listed in the README. Scrape it on an interval or wire it into your monitoring. Metrics are
in-process and reset on restart.

### Logs

```bash
docker logs -f markdown-for-agents
```

The app logs at INFO: fetch attempts, native-vs-converted-vs-rendered decisions,
Playwright render outcomes, and SSRF blocks.

No log line carries a page URL's query string or credentials. Wherever a line names a
URL (the uvicorn access line, the `mfa-injection` line's `url=` field, render and
error lines, exception text) it is `scheme://host[:port]/path`, with any query shown as
`?[redacted]` and no fragment: the form the a2a-gateway records. A `/md?url=...`
request appears in the access line as `/md?[redacted]`. The `Fetching` and `doc` lines
carry the host and `urlhash` only: a digest of the full URL keyed per process, so it
matches lines about one URL until the service restarts and cannot be used to guess a
token. A URL with credentials
(`https://user:password@host/...`) is refused with `400` before it is fetched or
logged.

## Tuning

- **Cache.** Raise `CACHE_MAX_SIZE`/`CACHE_TTL` for read-heavy, slowly-changing
  content. The cache is per-container and not shared across replicas.
- **Playwright cost.** Rendering is the expensive path. Concurrent renders are capped
  at 3 (semaphore in code). If you convert mostly static pages, consider
  `PLAYWRIGHT_ENABLED=false` to save memory.
- **Scaling.** The app runs a single uvicorn worker. To scale, run multiple containers
  behind your reverse proxy; each keeps an independent cache and rate-limit table.
- **Timeouts.** A page fetch is bounded by `ORIGIN_DEADLINE` (30 s, the whole fetch;
  `REQUEST_TIMEOUT` bounds each read), plus `PLAYWRIGHT_TIMEOUT` (20 s) on the render
  fallback: give clients more than 50 s for pages. A document can take up to about
  90 s (see [DEPLOYMENT.md](DEPLOYMENT.md)); give clients more than that for documents.

## Troubleshooting

| Symptom | Likely cause / fix |
|---------|--------------------|
| `403` on a valid public URL, with a text body | Hostname resolves to a blocked range, or non-http(s) scheme. Check DNS. |
| `403` with an empty body and `X-Injection-Blocked` | The injection scan blocked the page (`policy`, `truncated`, `scan_timeout` or `detector_error`). The score and signals are in the `mfa-injection` log stream, never in the response. For a host you own, use `INJECTION_TRUSTED_HOSTS` in header mode. |
| `health` shows `playwright: failed` | Chromium libraries or `shm_size` insufficient; check `docker logs`. Ensure `shm_size: 256m`. |
| Frequent `429` | Raise `RATE_LIMIT_REQUESTS`, or enforce limits at your gateway (client IP is the proxy's IP behind nginx). |
| Empty / `422` output on JS pages | Enable Playwright (`PLAYWRIGHT_ENABLED=true`) or raise `PLAYWRIGHT_TIMEOUT`. |
| `504` timeouts | Slow origin; raise `ORIGIN_DEADLINE` (whole fetch) and/or `REQUEST_TIMEOUT` (per read). For documents, `DOC_CONVERT_TIMEOUT`. |
| Container unhealthy | `GET /health` failing — inspect logs; confirm outbound DNS (`1.1.1.1`/`8.8.8.8`) works. |

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
