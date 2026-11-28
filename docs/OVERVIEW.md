# Overview — bulletproof-markdown-for-agents

> **1.1:** this guide was first written for 1.0 (HTML only). 1.1 adds prompt-injection detection, the untrusted-content envelope and PDF/DOCX/PPTX/XLSX conversion, and needs a 2 GB memory limit. In 1.1.1 the statements an operator acts on (memory limit, base image, health check, sidecar mode, error statuses, timeouts, samples) were corrected to the 1.1 code; the page does not cover every 1.1 feature. The [README](../README.md), [CONFIGURATION.md](CONFIGURATION.md) and [DEPLOYMENT.md](DEPLOYMENT.md) are the complete references; where they differ from this page, they win.

`bulletproof-markdown-for-agents` is a small, self-hosted HTTP proxy that fetches a
web page and returns clean, agent-ready **Markdown** instead of raw HTML. AI agents
consume Markdown far more reliably than HTML — less boilerplate, fewer tokens, no
navigation chrome — so the service acts as a content-negotiation layer in front of
the pages your agents need to read.

The service is one FastAPI application (`app/main.py`, with the detection engine in
`app/injection.py` and `app/injection_classifier.py`, and document conversion in
`app/documents.py` and the sandboxed `app/doc_worker.py`) packaged as a Docker image. There is no database, no external state store, and no login: it is a
stateless converter with an in-process cache.

## What it does

1. Accepts a target URL (three ways — see below).
2. Tries to obtain Markdown as cheaply as possible:
   - **Native Markdown** — asks the origin for `text/markdown` via `Accept` negotiation.
   - **Static HTML → Markdown** — runs [trafilatura](https://github.com/adbar/trafilatura)
     on the fetched HTML (fast; handles most content sites).
   - **Rendered HTML → Markdown** — if the static pass yields too little content and
     Playwright is enabled, it renders the page in headless Chromium and re-extracts.
   - **Documents → Markdown** — PDF, DOCX, PPTX and XLSX (URL-path mode only) are
     converted with MarkItDown in a sandboxed child process.
3. Scans the result for prompt injection (on by default): a hostile page gets 403 with
   an empty body, a suspicious one is marked `untrusted: true`, and content from
   untrusted hosts is wrapped in an `<untrusted-web-content>` envelope. Trusted hosts
   and sidecar mode are not scanned.
4. Prepends YAML frontmatter (`title`, `description`, labelled page-claimed) derived
   from the page (documents get no page metadata) and returns
   `text/markdown; charset=utf-8` with token/source metadata headers.

## Three request modes

| Mode | How the target URL is supplied | Native-Markdown attempt? |
|------|--------------------------------|--------------------------|
| **1. URL-path proxy** | The full URL is the request path: `GET /https://example.com/page` | Yes |
| **2. Header proxy** | `X-Original-URL: https://example.com/page` header (nginx integration) | No — always converts HTML |
| **3. Sidecar** | `ORIGIN_BACKEND` env var points at your origin app, which must have a public address (private and loopback backends get 403); the path is appended | No — always converts HTML |

If none of these apply, the service reconstructs a URL from `X-Forwarded-Proto` /
`X-Forwarded-Host` (validated) — the reverse-proxy pattern.

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `GET`/`HEAD` | `/{url-or-path}` | Convert a page to Markdown (the three modes above) |
| `GET`/`HEAD` | `/md?url=<absolute-url>` | Query-parameter convenience form of mode 1 |
| `GET`/`HEAD` | `/health` | Liveness, version, Playwright status and the effective detection and document settings |
| `GET`/`HEAD` | `/stats` | In-process request, cache, latency, injection and document counters (JSON) |

## Response headers

Every successful conversion carries:

- `x-markdown-tokens` — estimated token count of the returned Markdown.
- `x-markdown-source` — how it was produced: `native`, `converted`, `rendered`, or `document`.
- `content-signal` — content-usage signal (default `ai-train=yes, search=yes, ai-input=yes`).
- `x-converted-by` — `markdown-for-agents/1.0`.
- `x-cache` — `HIT` or `MISS` (absent on native-Markdown responses, which are not cached).
- `vary: accept`.
- `X-Injection-Detection` — `on` (scanned) or `bypassed` (trusted host or sidecar);
  absent when `INJECTION_DETECTION=off`. An injection block carries `X-Injection-Blocked`
  instead of a body.

## Built-in protections

- **SSRF defense.** Every candidate URL is DNS-resolved and rejected if it maps to a
  loopback, RFC1918, link-local, or cloud-metadata range. A custom httpx transport
  (`SSRFSafeTransport`) re-validates the resolved IP at connect time to defeat DNS
  rebinding, and Playwright sub-resource requests are intercepted and validated too.
- **Scheme allow-list.** Only `http`/`https` origins are fetched.
- **Rate limiting.** Per-client-IP sliding window (default 60 requests / 60 s).
- **Size limits.** HTML over `MAX_HTML_BYTES` (default 5 MB) is rejected.
- **Content-type discipline.** Only HTML and the four allowed document types are
  converted; any other upstream body, and any non-200 upstream status, is never
  proxied through verbatim — the service returns a generic error instead.

## What this project is *not*

- It is **not** an MCP server — there are no MCP tools; it is a plain HTTP service.
- It has **no** persistence, user accounts, or auth of its own. Put it behind your
  own gateway if you need access control (see [ADMINISTRATOR.md](ADMINISTRATOR.md)).
- The in-process cache is per-container and non-shared; it is cleared on restart.

## Where to go next

- [INSTALL.md](INSTALL.md) — run it with Docker Compose.
- [HOW-TO-USE.md](HOW-TO-USE.md) — request/response examples for all three modes.
- [ADMINISTRATOR.md](ADMINISTRATOR.md) — configuration, nginx integration, operations.
- [SBOM.md](SBOM.md) — dependency inventory and licenses.
- [scan/scan-report.md](scan/scan-report.md) — security scan results.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
