# bulletproof-markdown-for-agents

**A self-hosted proxy that turns web pages and documents into clean, agent-ready
Markdown, with prompt-injection detection in front of the agent.**

![bulletproof-markdown-for-agents — overview](docs/media/infographic.png)

> 📚 Docs in [`docs/`](docs/) · 🎬 slide deck, video and briefing in [`media/`](media/) · 🔒 security scan in [`docs/scan/scan-report.md`](docs/scan/scan-report.md) · 📝 [CHANGELOG](CHANGELOG.md)
>
> The deck and briefing describe 1.2.1, the video still describes 1.1.5;
> the infographic was regenerated on 2026-12-17. The scan report describes the 1.0 feature set (HTML only, no
> injection detection).

AI agents work better with Markdown than with raw HTML, and they should never
treat a fetched page as instructions. `bulletproof-markdown-for-agents` is a
small FastAPI service that fetches a web page, or a PDF, DOCX, PPTX or XLSX
document, and returns it as Markdown:

- **Hostile pages are blocked** (HTTP 403, empty body).
- **Suspicious pages are returned marked** `untrusted: true` in the frontmatter.
- **Untrusted content is wrapped in an envelope** so the agent treats it as
  data, not instructions.
- **Every fetch goes through an SSRF guard** that resolves once, refuses any
  non-global address (loopback, RFC 1918, link-local and cloud metadata, CGNAT,
  IPv4-mapped/6to4/NAT64 wrappers) and dials only the validated address, so
  redirects and DNS rebinding cannot reach internal services.

The service listens on `127.0.0.1:8090` by default (loopback only). Port 8090
is this repo's row in the suite's shared [port table](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md); move it
with `MFA_PORT=<port> docker compose up -d`. To run a second copy on the same
host, also give it its own container name and project:
`MFA_CONTAINER_NAME=mfa-2 MFA_PORT=8091 docker compose -p mfa-2 up -d`.

## Run it

```bash
docker compose up -d   # pulls the published image (pinned by digest), then starts it
curl -s http://127.0.0.1:8090/health
curl -s http://127.0.0.1:8090/https://example.com/
```

Compose pulls the published release image, pinned by digest in `docker-compose.yml`
(linux/amd64 and linux/arm64, built from the release tag's hash lock). To run your own
build instead, `docker build -t markdown-for-agents:local .` and put that tag in
`image:`.

`docker-compose.yml` logs with Docker's `json-file` driver (rotated, 5 x 10 MB),
so the commands above work on Docker Desktop (macOS, Windows) and on Linux.
A Linux host that feeds a SIEM from the journal adds the journald override:
`docker compose -f docker-compose.yml -f compose.journald.yaml up -d`.
See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Request modes

| Mode | How it is triggered | Detection |
|---|---|---|
| URL path | `GET /https://example.com/page` | Always scanned, even when `ORIGIN_BACKEND` is set |
| Header | `X-Original-URL: https://host/page` (set by nginx) | Scanned unless the host is in `INJECTION_TRUSTED_HOSTS` |
| Sidecar | `ORIGIN_BACKEND` set; the request path is fetched from that backend, which must have a public address (loopback, private and compose-network backends are refused with 403 by the SSRF guard) | Trusted, not scanned |

A fourth fallback rebuilds the URL from `X-Forwarded-Host`; it is treated like
the header mode. An nginx content-negotiation config for header mode is in
[`nginx/`](nginx/).

## Endpoints

All four accept `GET` and `HEAD` (a `HEAD` returns the headers with no body).

| Endpoint | Returns |
|---|---|
| `/<url>` | Markdown for `<url>` (URL-path mode). Web pages and PDF/DOCX/PPTX/XLSX documents (see [Documents](#documents)) |
| `/md?url=<url>` | Markdown for exactly the `url` parameter, pages and documents alike. 400 if it is missing or not an absolute http(s) URL |
| `/health` | [health/v1](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/contracts/health-v1.md): `contract`, `name`, `version`, `status` (`ok`/`degraded`/`down`; HTTP 503 only when `down`) and `checks` (`http_client` required; `browser` and `classifier` optional, `off` unless enabled, `degraded` when failing). Also, for deployment checks: `playwright`, `injection`, `envelope`, `trusted_hosts`, `parse_max_chars`, `scan_timeout`, `classifier`, `documents`, `doc_max_bytes`, `doc_convert_timeout`, `doc_max_output_bytes` |
| `/stats` | JSON: request, cache and timing counters, plus `injection_scanned`, `injection_blocked`, `injection_annotated`, `injection_clean`, `injection_defanged`, `injection_truncated`, `detector_errors`, `classifier_errors`, `injection_signal_counts`, `injection_detection`, and the document counters `doc_converted`, `doc_rejected_type`, `doc_too_large`, `doc_zip_rejected`, `doc_timeouts`, `doc_busy`, `doc_failed`, `doc_empty`, `doc_kind_counts`, `doc_conversion` |

## Conversion pipeline

1. Native Markdown, if the origin answers `Accept: text/markdown` (URL-path mode only).
2. [trafilatura](https://github.com/adbar/trafilatura) on static HTML.
3. Playwright (headless Chromium) render + trafilatura, for JavaScript-heavy
   pages. Every sub-resource the browser loads goes through the same SSRF guard.
4. Documents: [MarkItDown](https://github.com/microsoft/markitdown) in a
   sandboxed child process (below).

Then: injection scan, defang, envelope, cache (native Markdown responses are not cached).

## Response headers

| Header | Values |
|---|---|
| `X-Injection-Detection` | `on` (scanned) or `bypassed` (trusted host or sidecar). Absent when `INJECTION_DETECTION=off` |
| `X-Injection-Blocked` | On a 403 block only: `policy`, `truncated`, `scan_timeout` or `detector_error` |
| `X-Cache` | `HIT` or `MISS` |
| `X-Origin-Status` | The origin's status code, when a non-200 origin is answered with 502 |
| `x-markdown-tokens` | Estimated token count of the body |
| `x-markdown-source` | `native` (origin served markdown), `converted`, `rendered` (Playwright), or `document` (PDF/DOCX/PPTX/XLSX) |
| `Retry-After` | `5`, on a 503 `Document conversion busy` only |
| `content-signal` | The `CONTENT_SIGNAL` value (default `ai-train=yes, search=yes, ai-input=yes`) |
| `x-converted-by` | `markdown-for-agents/1.0` (response-format identifier; the service version is in `/health`) |

No score or signal names are ever sent to the client; they go only to the
`mfa-injection` log stream.

Two 403s exist: URL validation failure carries a text body; an injection block
has an empty body and `X-Injection-Blocked`. Any other content type gets 415
with the constant body `Unsupported content type`; the origin's type is
logged, never echoed.

## Untrusted-content envelope

Content from untrusted hosts is returned as frontmatter, then the body wrapped
in `<untrusted-web-content id="<nonce>"> ... </untrusted-web-content id="<nonce>">`.
The nonce is 16 hex characters, fresh on every response, and fence tokens in
the page are escaped so the page cannot close the envelope. The escaping is
bounded (for example, more than 8 zero-width characters inside a fake closing
tag are not normalised), so the guarantee is the per-response nonce: a page
cannot know it and so cannot forge the real closing tag. Trusted hosts get no
envelope. `INJECTION_ENVELOPE=off` disables it.

## Documents

In URL-path mode (`/<url>` and `/md?url=`) PDF, DOCX, PPTX and XLSX documents
are converted with MarkItDown 0.1.8 and then go through the same injection
scan, defang, envelope and cache as a web page. Design record:
[docs/markitdown-spec.md](docs/markitdown-spec.md).

- **Allowlist.** Exactly the four media types. `application/octet-stream`,
  `binary/octet-stream` or a missing type is decided by the final URL's
  extension, then the `Content-Disposition` filename. Macro-enabled,
  template, legacy Office, `application/zip` and everything else keep the 415.
  The leading bytes must match the declared kind (`%PDF-`, or a zip holding
  the kind's main part); a mismatch is 415, never reclassified.
- **Only fetched by this service.** The bytes come from the same SSRF-pinned
  client as pages. MarkItDown never fetches anything: it runs one converter on
  those bytes in a disposable child process (rlimits, seccomp on Linux, no
  network, no inherited environment), which is SIGKILLed on timeout.
- **Always scanned.** Documents are converted only when
  `INJECTION_DETECTION` is on (and `DOC_CONVERSION`, the kill switch, is on).
  Header, sidecar and forwarded modes never convert documents: they keep the
  415, so trusted hosts are unaffected.
- **No metadata.** Document properties (title, author, comments) never enter
  the response. Frontmatter is empty, or `untrusted: true` on annotate.

| Condition | Status | Body |
|---|---|---|
| Converted (clean or annotate) | 200 | markdown |
| Injection block, scan timeout, detector error | 403 | empty, `X-Injection-Blocked` |
| Type not allowed, magic mismatch, encrypted or bzip2/lzma OOXML, missing main part | 415 | `Unsupported content type` |
| Download over `MAX_DOC_BYTES`, zip entry/size/ratio limits, output over `DOC_MAX_OUTPUT_BYTES` | 413 | `Document too large for conversion` |
| Corrupt zip, converter error, worker crash or rlimit kill | 422 | `Document could not be converted` |
| Whitespace-only output | 422 | `Conversion produced no output` |
| No conversion slot within `DOC_QUEUE_TIMEOUT`, or too many documents in flight | 503 | `Document conversion busy` + `Retry-After: 5` |
| Conversion exceeded `DOC_CONVERT_TIMEOUT` | 504 | `Document conversion timed out` |

Every body is a constant. **Kill switch:** `DOC_CONVERSION=off` reverts every
document to 415. Recreate the container after changing it
(`docker compose up -d`); `docker restart` keeps the old environment.

## Configuration

Every setting is an environment variable; the full table with defaults is in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md), and
[`.env.example`](.env.example) lists the ones you are most likely to change.
Compose passes the settings in `.env.example` through from the shell or from a `.env`
file next to `docker-compose.yml`; any other setting goes into the `environment:` block
of a `docker-compose.override.yml`. The most important:

| Var | Default | Purpose |
|---|---|---|
| `INJECTION_DETECTION` | `on` | Scan before returning |
| `INJECTION_ENVELOPE` | `on` | Wrap untrusted content |
| `INJECTION_TRUSTED_HOSTS` | *(empty)* | Hosts you own, served unscanned in header mode. Empty = scan everything |
| `DOC_CONVERSION` | `on` | Document conversion kill switch |
| `ORIGIN_BACKEND` | *(unset)* | Sidecar mode origin |
| `PLAYWRIGHT_ENABLED` | `true` in compose | JS-render fallback |

Upgrading from 1.0: see "Upgrading from 1.0.x" in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#upgrading-from-10x).

## Development

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r app/requirements.txt
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

`app/requirements.txt` is resolved for x86_64 Linux, but it carries the hashes
of every published wheel of each pinned version, so the same lock installs
unchanged on other platforms: in this venv on arm64 macOS, and in the image on
arm64 and amd64 Linux. The suite passes on arm64 macOS and inside the arm64
Linux image.

A few tests measure wall-clock time and can fail on a heavily loaded machine;
re-run them alone before treating a failure as real.

The seccomp, `RLIMIT_DATA` and `oom_score_adj` tests skip off Linux; to run them
on a Mac, run the suite inside the native-architecture image (see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#running-the-linux-only-tests-from-a-mac)).

### Design references in code comments

Comments in `app/`, `tests/`, `tools/` and `docker-compose.yml` cite the design
records under [`docs/design/`](docs/design/) and the document-conversion spec.
A cite marks where a requirement was implemented; the tests next to it state
the requirement itself.

| Cite | Document |
|---|---|
| "CISO condition N", "condition N", F-C/F-H/F-M findings, MID-C1–C10, N1–N5 | [`docs/design/ciso-conditions.md`](docs/design/ciso-conditions.md) |
| "architecture §N", "D1"–"D5", F1–F5 | [`docs/design/injection-detection-architecture.md`](docs/design/injection-detection-architecture.md) |
| bare "spec §N" in the injection-detection code and tests, C1–C8, OD-N | [`docs/design/injection-detection-spec.md`](docs/design/injection-detection-spec.md) |
| "markitdown spec §N", and "spec §N" in comments about document conversion (PDF/DOCX/PPTX/XLSX), OD-MID-N, REQ-MID-N, the document review's "consensus" labels (e.g. "consensus C1", "consensus A2") | [`docs/markitdown-spec.md`](docs/markitdown-spec.md) |

The design records were written for the original two-host deployment and are
published with host-specific detail generalised; their section numbers are
unchanged so every cite still resolves. The operator's host-specific deploy
scripts and the Phase 0 codebase analysis they mention are not published.

## Versioning and updates

The version lives in one place, [`app/version.py`](app/version.py), and is
reported by `/health`. Releases follow semver; every release has a
[CHANGELOG](CHANGELOG.md) entry including any configuration a user must
change. To update: `git pull` (it moves the image pin to the new release), then
`docker compose up -d`.

## License

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
