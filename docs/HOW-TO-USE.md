# How to use — bulletproof-markdown-for-agents

> **1.1:** this guide was first written for 1.0 (HTML only). 1.1 adds prompt-injection detection, the untrusted-content envelope and PDF/DOCX/PPTX/XLSX conversion, and needs a 2 GB memory limit. In 1.1.1 the statements an operator acts on (memory limit, base image, health check, sidecar mode, error statuses, timeouts, samples) were corrected to the 1.1 code; the page does not cover every 1.1 feature. The [README](../README.md), [CONFIGURATION.md](CONFIGURATION.md) and [DEPLOYMENT.md](DEPLOYMENT.md) are the complete references; where they differ from this page, they win.

This service converts a web page into clean Markdown. All examples assume the
container is running and reachable at `http://localhost:8090` (the default local
binding — see [INSTALL.md](INSTALL.md)).

## Mode 1 — URL-path proxy (the common case)

Put the full target URL directly in the request path. The proxy first asks the origin
for native Markdown, then falls back to HTML conversion.

```bash
curl http://localhost:8090/https://example.com/some/article
```

Query strings on the target are preserved:

```bash
curl "http://localhost:8090/https://example.com/search?q=agents&page=2"
```

### `/md?url=` convenience form

The same behaviour as mode 1, but the URL is a query parameter — handy when a client
library dislikes URLs embedded in paths:

```bash
curl "http://localhost:8090/md?url=https://example.com/some/article"
```

`?url=` must be an absolute `http(s)` URL, otherwise the service returns **400**.

In the URL-path, `/md?url=`, header and forwarded modes a target URL with credentials
(`https://user:password@host/...`) is refused with **400** before anything is fetched.
In URL-path mode the server decodes the path first, so a path with `%2F`, `%3F` or
`%23` before an `@` is refused the same way; send such a URL as `/md?url=`. A URL whose
password is read as a port (`https://user:secret/p`) is refused as invalid (**403**).
The sidecar `ORIGIN_BACKEND` is operator configuration and is not checked. The query
string is sent to the origin but never logged: logs show it as `?[redacted]`.

## Mode 2 — Header proxy

Send any path and supply the real URL in `X-Original-URL`. This mode always fetches
HTML and converts it (it does not attempt native Markdown). It is what the bundled
nginx config uses.

```bash
curl http://localhost:8090/ \
  -H "X-Original-URL: https://example.com/some/article"
```

## Mode 3 — Sidecar

Start the container with `ORIGIN_BACKEND` pointing at your app. The request path is
appended to that backend, fetched, and converted. The backend must resolve to a public (globally routable) address: the SSRF guard refuses loopback, private (RFC 1918), link-local and compose-network backends with 403, the same as any other fetch. Every mode
fetches through the same guard, so an app reachable only on a private address cannot be
converted in any mode; serve it under a public hostname and use header mode, where nginx
passes that public URL.

```yaml
# docker-compose.override.yml
services:
  markdown-converter:
    environment:
      ORIGIN_BACKEND: "https://origin.example.com"
```

```bash
# fetches https://origin.example.com/blog/post-1 and returns Markdown
curl http://localhost:8090/blog/post-1
```

## Understanding the response

A successful conversion returns `text/markdown; charset=utf-8`, with YAML frontmatter
prepended when a `<title>`/`description` was found. Values are double-quoted, and they are
labelled `frontmatter_source: "page-claimed"` because the page wrote them. With the default
`INJECTION_ENVELOPE=on`, the body of an untrusted page is wrapped in an envelope whose id is
a fresh nonce:

```markdown
---
frontmatter_source: "page-claimed"
title: "Example Domain"
description: "A page describing the example domain."
---

<untrusted-web-content id="3f9c0a1b2c4d5e6f">
# Example Domain

This domain is for use in illustrative examples...
</untrusted-web-content id="3f9c0a1b2c4d5e6f">
```

A suspicious page also carries `untrusted: true` as the first frontmatter key.

Inspect the metadata headers to see how the page was produced and how large it is:

```bash
curl -sD - -o /dev/null http://localhost:8090/https://example.com/
```

| Header | Meaning |
|--------|---------|
| `x-markdown-source` | `native` (origin served Markdown), `converted` (static HTML → Markdown), `rendered` (Playwright render → Markdown), or `document` (PDF/DOCX/PPTX/XLSX) |
| `x-markdown-tokens` | Estimated token count of the returned Markdown |
| `x-cache` | `HIT` if served from the in-process cache, else `MISS`; absent on native-Markdown responses, which are not cached |
| `content-signal` | Content-usage signal string (configurable) |
| `x-converted-by` | Always `markdown-for-agents/1.0` |

`HEAD` requests return the same headers with an empty body — useful for a cheap
token-count / cache probe.

## Health and metrics

```bash
curl http://localhost:8090/health
# {"status":"ok","version":"1.2.1","playwright":"active", ... }   # "degraded" + playwright "failed" when the browser is down

curl http://localhost:8090/stats
```

`/stats` returns a JSON snapshot of the current process. An excerpt (the full key list,
including the injection and document counters, is in the README's Endpoints table):

```json
{
  "total_requests": 128,
  "cache_hit_rate": 0.42,
  "cache_hits": 54,
  "cache_misses": 74,
  "errors": 3,
  "avg_response_time_ms": 210.5,
  "active_playwright_sessions": 0,
  "uptime_seconds": 3600.2,
  "cache_size": 74,
  "cache_max_size": 1000,
  "cache_ttl_seconds": 3600
}
```

Metrics are per-container and reset on restart.

## Error responses

The service returns constant plain-text error bodies with meaningful status codes
(an injection block has an empty body). It never proxies raw upstream HTML or binary
bodies through on error.

| Status | When |
|--------|------|
| `400` | `/md` called without a valid absolute `?url=`; an invalid target URL; a target URL with credentials (`user:password@`); a control character in a request header |
| `403` | URL blocked by SSRF/scheme validation (private IP, non-http(s) scheme): text body. Or an injection block: empty body plus `X-Injection-Blocked` (`policy`, `truncated`, `scan_timeout` or `detector_error`) |
| `413` | Upstream page larger than `MAX_HTML_BYTES`, or a document over the document limits |
| `415` | Upstream returned a content type that is neither HTML nor an allowed PDF/DOCX/PPTX/XLSX document (documents are converted in URL-path mode only) |
| `422` | All conversion methods produced no usable output, or a document could not be converted |
| `429` | Per-IP rate limit exceeded |
| `502` | Origin unreachable, or the origin URL could not be determined |
| `503` | Service still starting (HTTP client not ready), or `Document conversion busy` with `Retry-After: 5` |
| `504` | Upstream fetch timed out, or a document conversion timed out |

The document cases and their exact bodies are in the README's
[Documents](../README.md#documents) table.

A non-200 upstream status is answered with `502` and the constant body
`Origin returned an error`; the origin's own code is in the `X-Origin-Status` header
(an origin `404` becomes a `502` with `X-Origin-Status: 404`).

## Using it from an agent / code

Point your agent's fetch tool at the proxy instead of the origin:

```python
import httpx

# instead of GET https://example.com/article
r = httpx.get("http://localhost:8090/https://example.com/article", timeout=60)
markdown = r.text
tokens = int(r.headers["x-markdown-tokens"])
```

Because JS-heavy pages may trigger a Playwright render, give the client a timeout longer
than `ORIGIN_DEADLINE` + `PLAYWRIGHT_TIMEOUT` (more than 50 s with the defaults), and more
than 90 s for documents (see [DEPLOYMENT.md](DEPLOYMENT.md)).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
