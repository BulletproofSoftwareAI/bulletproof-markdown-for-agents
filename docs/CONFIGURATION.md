# Configuration

Every setting is an environment variable. "Code default" is what the service
uses when the variable is unset; `docker-compose.yml` sets most of them
explicitly (the compose value is shown where it differs).

Do not edit the base file for per-host values. Compose takes these from the shell or
from a `.env` file next to `docker-compose.yml` (`.env.example` is a template), and an
empty value means the default: `INJECTION_DETECTION`, `INJECTION_ENVELOPE`,
`INJECTION_TRUSTED_HOSTS`, `INJECTION_CLASSIFIER`, `OLLAMA_BASE_URL`, `DOC_CONVERSION`,
`ORIGIN_BACKEND` and `PLAYWRIGHT_ENABLED`, plus the host port `MFA_PORT` and the
container name `MFA_CONTAINER_NAME` (default `markdown-for-agents`). Every other setting
goes into the `environment:` block of a compose override file
(`docker-compose.override.yml`), which also wins over `.env`.

Boolean flags accept `true`, `1`, `yes`, `on` or `enabled`, and `false`, `0`, `no`, `off`
or `disabled` (case-insensitive). Any other value, a blank one included, logs a warning
at start (`warning=unknown_flag_value`) that names the setting. `INJECTION_DETECTION` and
`INJECTION_ENVELOPE` then stay **on**; every other flag is off. Numeric timeouts must be finite and greater than zero
(`inf`/`nan` are refused at start).

## Fetching and conversion

| Variable | Code default | Purpose |
|---|---|---|
| `ORIGIN_BACKEND` | *(unset)* | Sidecar mode: the origin app the request path is fetched from. Sidecar requests are trusted and not scanned. The backend must resolve to a public (globally routable) address: the SSRF guard refuses loopback, private (RFC 1918), link-local and compose-network backends with 403, the same as any other fetch. |
| `MAX_HTML_BYTES` | `5000000` | Largest HTML page converted. With detection on, a page whose HTML or Markdown is over 2 × `INJECTION_MAX_SCAN_BYTES` (2 MB by default) is blocked as `truncated`. |
| `REQUEST_TIMEOUT` | `15` | Upstream fetch timeout (seconds). |
| `ORIGIN_DEADLINE` | `30` | Overall deadline for one origin fetch, redirects included (seconds). |
| `DNS_RESOLVE_TIMEOUT` | `5.0` | Bound on each DNS lookup made by the SSRF guard (seconds). |
| `PLAYWRIGHT_ENABLED` | `false` (compose: `true`) | Headless-Chromium fallback for JavaScript-heavy pages. |
| `PLAYWRIGHT_TIMEOUT` | `20000` | Render timeout (milliseconds). |
| `PLAYWRIGHT_SUBRESOURCE_MAX_BYTES` | `2000000` | Cap on each sub-resource the browser fetches through the SSRF-guarded client. |
| `MIN_CONTENT_TOKENS` | `30` | Below this, static extraction counts as empty and Playwright is tried. |
| `CONVERT_WORKERS` | `4` | Thread pool for trafilatura conversion. |
| `CONTENT_SIGNAL` | `ai-train=yes, search=yes, ai-input=yes` | Value of the `content-signal` response header. |
| `SSL_CERT_FILE` | httpx's bundled certifi CA set | CA bundle for upstream TLS (the image sets the Ubuntu system bundle, `/etc/ssl/certs/ca-certificates.crt`). |

## Cache and rate limit

| Variable | Code default | Purpose |
|---|---|---|
| `CACHE_TTL` | `3600` | Seconds a converted page stays cached. Blocked pages are never cached. |
| `CACHE_MAX_SIZE` | `1000` | Maximum cached entries. |
| `CACHE_MAX_BYTES` | `64000000` | Byte bound on the whole cache. |
| `RATE_LIMIT_REQUESTS` | `60` | Requests allowed per client per window. |
| `RATE_LIMIT_WINDOW` | `60` | Rate-limit window (seconds). |

## Prompt-injection detection

| Variable | Code default | Purpose |
|---|---|---|
| `INJECTION_DETECTION` | `on` | Scan fetched content before returning it. Hostile pages get 403 with an empty body. |
| `INJECTION_ENVELOPE` | `on` | Wrap untrusted content in `<untrusted-web-content id="<nonce>">`. |
| `INJECTION_TRUSTED_HOSTS` | *(empty)* | Comma-separated hosts **you own** that are served unscanned and unwrapped in header mode (`X-Original-URL` / `X-Forwarded-Host`). Exact host match, case-insensitive; a redirect to an unlisted host, a scheme downgrade or a port change revokes trust (a redirect to another listed host keeps it). Path mode (`/<url>`, `/md?url=`) is always scanned. Keep it empty unless you need it: empty fails closed (everything scanned). |
| `INJECTION_BLOCK_THRESHOLD` | `70` | Score at or above which a page is blocked (also needs signals from two families). |
| `INJECTION_ANNOTATE_THRESHOLD` | `25` | Score at or above which a page is returned with `untrusted: true`. |
| `INJECTION_MAX_SCAN_BYTES` | `1000000` | The detectors scan a head window and a tail window of this many bytes each. Content over 2 × this value is blocked as `truncated` rather than served partly scanned. |
| `INJECTION_PARSE_MAX_CHARS` | `250000` | No CommonMark parse above this size (fails closed: image openers escaped). |
| `INJECTION_SCAN_TIMEOUT` | `5.0` | Wall-clock bound on one scan; exceeding it blocks with `scan_timeout`. |
| `INJECTION_SCAN_WORKERS` | `4` | Thread pool for scans, separate from conversion. |

### Optional embedding classifier (off by default)

| Variable | Code default | Purpose |
|---|---|---|
| `INJECTION_CLASSIFIER` | `off` | Embedding-similarity tier. The threshold is uncalibrated: run `tools/build_corpus.py` against your own Ollama and calibrate before enabling. |
| `INJECTION_CLASSIFIER_TIMEOUT` | `3.0` | Seconds per classifier call. On error or timeout the deterministic verdict stands. |
| `INJECTION_CLASSIFIER_MAX_SPANS` | `3` | Spans embedded per page. |
| `INJECTION_CLASSIFIER_THRESHOLD` | `0.72` | Similarity threshold, in (0, 1]. |
| `OLLAMA_BASE_URL` | `http://172.19.0.1:11434` | Ollama endpoint as seen from inside the container (default: a compose network gateway). The classifier's HTTP client can reach only this host and port. |

## Document conversion (PDF, DOCX, PPTX, XLSX)

Documents are converted only in path mode, and only when `INJECTION_DETECTION`
is on.

| Variable | Code default | Purpose |
|---|---|---|
| `DOC_CONVERSION` | `on` | Kill switch. `off` returns 415 for every document. |
| `MAX_DOC_BYTES` | `20000000` | Download cap after Content-Encoding is decoded (413 above it). |
| `DOC_ZIP_MAX_ENTRIES` | `2000` | OOXML zip pre-check: entry count. |
| `DOC_ZIP_MAX_UNCOMPRESSED_BYTES` | `100000000` | OOXML zip pre-check: declared total size. |
| `DOC_ZIP_MAX_RATIO` | `100` | OOXML zip pre-check: compression ratio. |
| `DOC_CONVERT_TIMEOUT` | `45.0` | Wall clock per conversion child; SIGKILL and 504 on expiry. |
| `DOC_CONVERT_CONCURRENCY` | `2` | Conversion children at once. |
| `DOC_QUEUE_TIMEOUT` | `10.0` | Wait for a conversion slot before 503 + `Retry-After: 5`. |
| `DOC_CONVERT_MEMORY_MB` | `512` | `RLIMIT_DATA` per child. |
| `DOC_MAX_OUTPUT_BYTES` | `2000000` | Output cap; clamped to 2 x `INJECTION_MAX_SCAN_BYTES` (413 above it). |

## Test-only

| Variable | Purpose |
|---|---|
| `MFA_SPEC_MIRROR` | Path to a mirrored copy of `docs/markitdown-spec.md` (for example in a notes vault). When set, `tests/test_documents_isolation.py` checks the mirror matches; unset, that test is skipped. |

## Upgrading from 1.0.x

1.1.0 adds prompt-injection detection, the untrusted-content envelope and
document conversion, all **on by default**. If you relied on 1.0 returning
every page verbatim:

- Pages you own and want served unchanged through nginx header mode: list them
  in `INJECTION_TRUSTED_HOSTS`.
- Agents consuming the output should treat the `<untrusted-web-content>`
  envelope as data. To turn it off, set `INJECTION_ENVELOPE=off`.
- To keep 1.0's 415 for documents, set `DOC_CONVERSION=off`.
- The container needs `memory: 2G` (was 1G) and, on Linux,
  `kernel.yama.ptrace_scope >= 1` for the document sandbox selftest.
- Recreate the container after changing environment (`docker compose up -d`);
  `docker restart` keeps the old environment.
