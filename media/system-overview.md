# Comprehensive Briefing Document: bulletproof-markdown-for-agents

This briefing document describes `bulletproof-markdown-for-agents` version 1.1.5 in Bulletproof suite v1.0.0, released 2026-11-28, public at `github.com/BulletproofSoftwareAI/bulletproof-markdown-for-agents`, open for anyone to install.

---

## Executive Summary

`bulletproof-markdown-for-agents` is a self-hosted HTTP proxy designed to ingest web pages (HTML) and document formats (PDF, DOCX, PPTX, XLSX) and transform them into clean, agent-ready Markdown while positioning deterministic prompt-injection detection directly in front of AI agents. AI agents process Markdown significantly more reliably than raw HTML—consuming fewer context tokens while eliminating boilerplate code and navigation chrome—but must never interpret fetched external web content or documents as untrusted instructions.

The service operates as a stateless FastAPI application (`app/main.py`) running inside a single, non-root Docker container (`mfa` user) listening locally on `127.0.0.1:8090`. Content is retrieved through a strict single-resolution Server-Side Request Forgery (SSRF) guard, evaluated against 22 deterministic prompt-injection detectors, wrapped in a cryptographically nonced data envelope, and converted via static parsers (`trafilatura`), headless Chromium (`playwright`), or a sandboxed child subprocess utilizing Microsoft `MarkItDown` 0.1.8. 

Copyright for the project is held by Bulletproof Software under the Apache-2.0 license. In Bulletproof suite v1.0.0 (tagged 2026-11-28), `bulletproof-markdown-for-agents` is deployed at version 1.1.5 (source commit `9cd4c73`), incorporating critical URL log-privacy enhancements alongside full document conversion and multi-layer threat defense features.

---

## Detailed Analysis of Key Themes

### 1. Product Overview: What It Is
`bulletproof-markdown-for-agents` provides a dedicated content-negotiation layer between untrusted external web resources and automated AI workflows. 

* **Core Function**: Converts arbitrary web URLs and binary office/PDF documents into normalized UTF-8 Markdown text with YAML frontmatter.
* **Architectural Boundaries**: Operates without external databases, user accounts, or persistent state stores. Includes an in-process, non-shared byte-bounded cache (`CACHE_MAX_BYTES`, default 64 MB).
* **Network Binding**: Bound deliberately to `127.0.0.1:8090` (loopback only). Authentication and edge transport must be handled by an upstream reverse proxy (such as nginx).
* **Component Layout**:
  * `app/main.py`: FastAPI server handling routing, HTTP requests, caching, and fallback orchestration.
  * `app/injection.py` & `app/injection_classifier.py`: Deterministic prompt-injection engine and optional local embedding classifier.
  * `app/documents.py`: Document type verification, zip pre-checking, and subprocess execution manager.
  * `app/doc_worker.py`: Disposable child process containing isolated `MarkItDown` converter modules.

### 2. Operational Mechanics: How It Works
The request pipeline executes through distinct acquisition modes, conversion fallbacks, and security gates.

#### Request Modes
| Mode | Trigger / Signature | Detection Behavior | Document Support |
| --- | --- | --- | --- |
| **URL-path** | `GET /https://example.com/page` or `/md?url=...` | Always scanned | Yes (PDF, DOCX, PPTX, XLSX) |
| **Header** | `X-Original-URL: https://host/page` (or `X-Forwarded-Host`) | Scanned unless host in `INJECTION_TRUSTED_HOSTS` | No (Returns 415) |
| **Sidecar** | `ORIGIN_BACKEND` env var configured | Trusted (Bypasses injection scan) | No (Returns 415) |

#### Conversion Pipeline
1. **Native Markdown Attempt**: In URL-path mode, the proxy first requests `Accept: text/markdown` from the origin. If served natively, content is returned unwrapped and uncached (`x-markdown-source: native`).
2. **Static HTML Extraction**: Fetches static HTML via an SSRF-pinned client and executes `trafilatura` (version 2.0.0).
3. **Playwright JavaScript Rendering**: If static extraction yields fewer than `MIN_CONTENT_TOKENS` (default 30 tokens) and `PLAYWRIGHT_ENABLED=true`, the service launches headless Chromium to render dynamic content before executing `trafilatura`.
4. **Document Sandboxing**: Downloads binary files matching allowed document types into memory and passes them to a restricted child process running `MarkItDown` 0.1.8.
5. **Security Gate & Post-Processing**: Evaluates content through prompt-injection detectors, defangs exfiltration links/images, applies the untrusted data envelope, and caches clean responses.

### 3. Design and Safety Properties

#### SSRF Defense & Pinned Transport
Every upstream fetch—including Playwright sub-resources—passes through `SSRFSafeTransport` (`httpcore`/`anyio`). The hostname is resolved via DNS once:
* **Blocked Address Ranges**: Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private IP ranges, link-local addresses (`169.254.0.0/16` cloud metadata), CGNAT, benchmarking, reserved ranges, and IPv4-mapped/6to4/NAT64 wrappers.
* **TCP Connect Pinning**: The socket connects strictly to the pre-validated IP address, neutralizing DNS rebinding attacks. Control characters inside candidate URLs trigger immediate refusal.
* **Public Backend Rule**: In sidecar mode (`ORIGIN_BACKEND`), the target backend must resolve to a globally routable public address; internal compose or loopback backend URLs are rejected with HTTP 403.

#### Prompt-Injection Detection & Data Envelope
The proxy inspects all fetched HTML and document bodies using 22 deterministic detectors categorized by signal family:
* **Hostile Content (Score $\ge 70$ with $\ge 2$ signal families)**: Triggers HTTP 403, an empty response body, and header `X-Injection-Blocked: policy|truncated|scan_timeout|detector_error`. Scores and detector names go exclusively to the `mfa-injection` log stream.
* **Suspicious Content (Score $\ge 25$)**: Returns HTTP 200 with `untrusted: true` set in the YAML frontmatter.
* **Untrusted Data Envelope**: Untrusted output is wrapped in an HTML envelope:
  `<untrusted-web-content id="<nonce>"> ... </untrusted-web-content id="<nonce>">`
  A fresh 16-hexadecimal character nonce is generated per response. Fence tokens within the body are escaped to prevent tag escapes; the cryptographically randomized nonce ensures the agent treats the wrapped payload strictly as data.
* **Trusted Hosts**: Hosts configured in `INJECTION_TRUSTED_HOSTS` bypass scanning and envelope wrapping in header mode only. Trust is immediately revoked upon any off-host redirect, scheme downgrade, or port change.

#### Sandboxed Document Isolation (`MarkItDown` 0.1.8)
Document processing converts PDF, DOCX, PPTX, and XLSX files under strict isolation rules (`docs/markitdown-spec.md`):
* **Allowlist & Magic Bytes**: Verifies MIME types and leading bytes (`%PDF-` for PDF; `PK\x03\x04` for OOXML zip archives). Unrecognized or legacy formats (such as `.doc`, `.xls`, `.zip`) keep HTTP 415. Mismatched magic bytes are never reclassified.
* **Zip Bomb Pre-checks**: Before spawning a converter, `zip_precheck` analyzes OOXML archives for zip bomb markers:
  * Maximum zip entries: `DOC_ZIP_MAX_ENTRIES` (default 2,000).
  * Maximum uncompressed size: `DOC_ZIP_MAX_UNCOMPRESSED_BYTES` (default 100 MB).
  * Maximum compression ratio: `DOC_ZIP_MAX_RATIO` (default 100:1).
  * Enforces `ZIP_STORED` or `ZIP_DEFLATED` compression methods; rejects encrypted entries.
* **Subprocess Execution Restrictions**:
  * Executed in a single-use child process (`app/doc_worker.py`) using `python -I` (isolated mode) with zero inherited environment variables (`WORKER_ENV`).
  * Enforces process resource limits: `RLIMIT_DATA` (`DOC_CONVERT_MEMORY_MB`, default 512 MB), `RLIMIT_FSIZE=0` (disables file creation), `RLIMIT_NOFILE=64`, and `RLIMIT_CORE=0`.
  * Sets `oom_score_adj=1000` and `prctl(PR_SET_DUMPABLE, 0)` before importing libraries so sibling processes cannot inspect memory.
  * Loads a Linux `seccomp` system call filter (`PR_SET_NO_NEW_PRIVS`), denying network operations (`socket`, `connect`), process creation (`execve`, `fork`), and cross-process tracing (`ptrace`, `prlimit64`).
  * Python audit hooks block socket binding and subprocess invocation.
  * Process is hard-killed via `SIGKILL` if runtime exceeds `DOC_CONVERT_TIMEOUT` (default 45.0 s).
* **Metadata Exclusion**: Document metadata (authors, titles, revision histories, comments) is stripped completely and never emitted in frontmatter. Output size is hard-capped at `DOC_MAX_OUTPUT_BYTES` (default 2 MB).

#### Container Security Posture
* **User & Filesystem**: Runs as non-root user `mfa` with a read-only application directory (`/app`).
* **Resource Caps**: `memory: 2G`, `cpus: "1.5"`, `pids_limit: 512`, `shm_size: 256m`, `security_opt: [no-new-privileges:true]`.
* **Host Prerequisites**: Host kernel must enforce `kernel.yama.ptrace_scope >= 1`.
* **Telemetry Suppression**: `ORT_DISABLE_TELEMETRY=1` disables `onnxruntime` native telemetry gathering.

### 4. Installation
Deployment is standard via Docker Compose.

#### Requirements
* Docker Engine 24+ with the Docker Compose plugin.
* Outbound HTTPS connectivity to target web addresses.
* Host system with $\ge 1.5$ GB available memory beyond base utilization, supporting a 2 GB container allocation.

#### Commands
To clone and deploy:
```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-markdown-for-agents.git
cd bulletproof-markdown-for-agents
docker compose up -d --build
```
This builds the image using base image `mcr.microsoft.com/playwright/python:v1.50.0-noble` (Ubuntu 24.04, Python 3.12, pinned by digest) and tags it as `markdown-for-agents:local`.

To verify operational health:
```bash
curl http://localhost:8090/health
```

### 5. Usage & Endpoints

#### Service Endpoints (Accept GET and HEAD)
* `/<url>`: Path-mode conversion for web URLs and documents.
* `/md?url=<url>`: Query-parameter proxy form (returns HTTP 400 if `url` is missing or invalid).
* `/health`: Returns JSON status including Playwright liveness, version (`1.1.5`), injection settings, and document engine status.
* `/stats`: Exposes JSON process metrics (total requests, cache hit rate, error counts, latency averages, Playwright sessions, injection statistics, and document conversion counters).

#### Response Headers
* `x-markdown-source`: Method of generation (`native`, `converted`, `rendered`, or `document`).
* `x-markdown-tokens`: Estimated token count of the returned Markdown body.
* `x-cache`: `HIT` or `MISS` (absent on native Markdown responses).
* `content-signal`: Usage signal string (default `ai-train=yes, search=yes, ai-input=yes`).
* `x-converted-by`: Identifier string `markdown-for-agents/1.0`.
* `X-Injection-Detection`: `on` (scanned) or `bypassed`.
* `X-Origin-Status`: Relays upstream HTTP status codes when responding with HTTP 502.

#### Primary HTTP Status Codes
* `200`: Successful conversion (returns Markdown).
* `400`: Invalid parameters (e.g., missing absolute URL in `/md`).
* `403`: Request blocked by SSRF/scheme validation or prompt-injection policy.
* `413`: Upstream HTML exceeds `MAX_HTML_BYTES` (5 MB) or document exceeds `MAX_DOC_BYTES` (20 MB) / `DOC_MAX_OUTPUT_BYTES` (2 MB).
* `415`: Unsupported content type, magic byte mismatch, or encrypted OOXML file.
* `422`: Conversion produced no output or encountered corrupted file structures.
* `429`: Per-client IP rate limit exceeded.
* `502`: Origin unreachable or returned an error status.
* `503`: Conversion concurrency slots full (includes `Retry-After: 5`).
* `504`: Origin fetch timeout or document conversion timeout.

### 6. Configuration & Administration
All operational settings are controlled via environment variables, typically managed within `docker-compose.override.yml`.

#### Key Configuration Settings
| Variable | Code Default | Purpose |
| --- | --- | --- |
| `INJECTION_DETECTION` | `on` | Master switch for prompt-injection scanning |
| `INJECTION_ENVELOPE` | `on` | Wraps untrusted content in nonced `<untrusted-web-content>` tag |
| `INJECTION_TRUSTED_HOSTS` | *(empty)* | Comma-separated hosts served unscanned in header proxy mode |
| `DOC_CONVERSION` | `on` | Master kill switch for document conversion (PDF, DOCX, PPTX, XLSX) |
| `MAX_DOC_BYTES` | `20000000` | Maximum allowed document download size (20 MB) |
| `DOC_CONVERT_TIMEOUT` | `45.0` | Maximum wall-clock execution time (seconds) per document child worker |
| `DOC_CONVERT_CONCURRENCY` | `2` | Maximum concurrent sandboxed document conversions |
| `DOC_CONVERT_MEMORY_MB` | `512` | `RLIMIT_DATA` memory cap (MB) per document child worker |
| `DOC_MAX_OUTPUT_BYTES` | `2000000` | Hard cap on generated document Markdown output (2 MB) |
| `MAX_HTML_BYTES` | `5000000` | Maximum allowed upstream HTML download size (5 MB) |
| `REQUEST_TIMEOUT` | `15` | Upstream HTTP fetch timeout (seconds per read) |
| `ORIGIN_DEADLINE` | `30` | Overall deadline (seconds) for an entire origin fetch |
| `PLAYWRIGHT_ENABLED` | `false` (compose: `true`) | Enables headless Chromium fallback rendering |
| `PLAYWRIGHT_TIMEOUT` | `20000` | Playwright navigation timeout (milliseconds) |
| `CACHE_TTL` | `3600` | Seconds converted pages stay cached |
| `CACHE_MAX_SIZE` | `1000` | Maximum cached items in memory |
| `RATE_LIMIT_REQUESTS` | `60` | Client request ceiling per sliding window |
| `RATE_LIMIT_WINDOW` | `60` | Duration of rate-limit window in seconds |

#### Operational Verification Tools
1. **Container Selftest**: Executes structural sandbox verification inside the container:
   ```bash
   docker exec markdown-for-agents python -I /app/doc_worker.py --selftest 512
   ```
   Validates memory limits (`VmData`), `expat` version ($\ge 2.6$), `seccomp` state (`on`), audit hook enforcement, and host kernel `ptrace_scope` ($\ge 1$). Returns `SELFTEST PASS` on success.
2. **MID-C3 Memory Benchmark**: Script `tools/mid_c3_measure.sh` evaluates cgroup memory usage while running simultaneous PDF conversions, a Playwright render, and FlateDecode zip bomb stress tests to ensure memory usage remains under 90% of the 2 GB limit (1.8 GiB).

### 7. What is New in Version 1.1.5 (Released 2026-11-14)
Version 1.1.5 addresses one key security and logging privacy issue identified during low-findings triage (row 13):

* **URL Privacy in Fetch Logs**:
  * **Previous Behavior**: Every fetch logged the caller's full percent-encoded URL twice across container logs—once on the `mfa` logger (`Fetching <url>`) and once on `httpx`'s logger (`HTTP Request: GET <url>`).
  * **Updated Behavior**: The `mfa` `Fetching` line now obfuscates the path, logging strictly `Fetching host=<host> urlhash=<16 hex>`. The `urlhash` fingerprint matches the hash used on document and injection detection log lines, preserving SIEM line-joining capabilities without exposing raw URLs.
  * **`httpx` Logger Suppression**: `httpx` logging is set to `WARNING`, suppressing routine `HTTP Request: ... INFO` lines from container logs while preserving critical upstream transport warnings and errors.
  * **Test Coverage**: Verified in `tests/test_url_log_privacy.py` covering HTML fetches, document fetches, and `httpx` log outputs.
  * **Specification Reference**: Recorded in `docs/markitdown-spec.md` under requirement `REQ-MID-018`.
  * **Known Limitation**: The `mfa-injection` scan log line retains the percent-encoded `url=` (up to 512 characters) for responses scoring $\ge 10$ to satisfy documented SIEM ingestion format requirements (`docs/design/injection-detection-architecture.md`).

#### Summary of Preceding 1.1.x Releases
* **1.1.4 (2026-11-10)**: Fixed a vulnerability where popups opened via `window.open()` bypassed SSRF guards during Playwright rendering. Installed route guards at the browser context level and configured auto-closing for extra popups.
* **1.1.3 (2026-11-05)**: Upgraded `opentelemetry-api` to 1.45.1 to resolve GHSA-xcq7-p3pf-p88h. Regenerated image SBOM (`docs/sbom/2026-11-05-markdown-for-agents-image.cdx.json`, 86 components).
* **1.1.2 (2026-11-04)**: Documentation sync correcting memory limits (2 GB) and timeout specifications.
* **1.1.1 (2026-11-04)**: Enforced positive finite numbers for timeouts at startup; introduced periodic sweeping of idle client IPs from the rate-limiting table.
* **1.1.0 (2026-10-29)**: Major release introducing prompt-injection detection (22 detectors), untrusted content nonced envelopes, trusted host bypass rules, and sandboxed document conversion (PDF, DOCX, PPTX, XLSX) via `MarkItDown` 0.1.8.

---

## Important Quotes with Context

1. > **"A self-hosted proxy that turns web pages and documents into clean, agent-ready Markdown, with prompt-injection detection in front of the agent."**
   * **Source**: `README.md`
   * **Context**: Defines the fundamental mission statement of the service. It emphasizes that converting HTML and office documents into Markdown is coupled directly with protective prompt-injection detection before untrusted web content reaches downstream AI models.

2. > **"AI agents work better with Markdown than with raw HTML, and they should never treat a fetched page as instructions."**
   * **Source**: `README.md`
   * **Context**: Establishes the core security paradigm of the application. While Markdown minimizes token usage and structural noise for LLMs, fetched web data must remain strictly isolated as passive data rather than executable instructions.

3. > **"Every fetch goes through an SSRF guard that resolves once, refuses any non-global address ... and dials only the validated address, so redirects and DNS rebinding cannot reach internal services."**
   * **Source**: `README.md`
   * **Context**: Describes the multi-layered SSRF protection mechanism (`SSRFSafeTransport`). By resolving hostnames once and binding TCP socket connections exclusively to validated public IPs, the proxy eliminates time-of-check to time-of-use (TOCTOU) DNS rebinding vulnerabilities.

4. > **"The per-fetch log lines no longer carry the caller's URL."**
   * **Source**: `CHANGELOG.md` (Version 1.1.5)
   * **Context**: Highlights the primary security update in release 1.1.5. To prevent sensitive parameter leaks in log aggregators, routine fetch logs replace raw URLs with a hostname and a truncated cryptographic `urlhash`.

5. > **"markitdown never fetches anything: it runs one converter on those bytes in a disposable child process ... which is SIGKILLed on timeout."**
   * **Source**: `README.md` / `docs/markitdown-spec.md`
   * **Context**: Details the sandbox boundary for document processing. The `MarkItDown` library is denied network access and instance-level guessing; it operates strictly on pre-fetched byte streams within a resource-capped, `seccomp`-filtered subprocess.

6. > **"No score or signal names are ever sent to the client; they go only to the mfa-injection log stream."**
   * **Source**: `README.md`
   * **Context**: Outlines the security response discipline. To prevent malicious actors from probing or gaming the detection thresholds, detailed score breakdowns and detector names are stripped from HTTP headers and directed solely to secure host journal logs.

7. > **"Never roll back by setting INJECTION_DETECTION=off."**
   * **Source**: `docs/DEPLOYMENT.md`
   * **Context**: Provides critical operational guidance for administrators. Disabling injection detection removes the primary defense layer and disables document processing completely (`DOCUMENTS_ENABLED` requires `INJECTION_DETECTION=on`). Rollbacks must be executed by re-deploying previous container image tags.

---

## Actionable Insights

### Operational & Deployment Recommendations
1. **Enforce Reverse Proxy Authentication**: Because `bulletproof-markdown-for-agents` deliberately lacks internal authentication mechanisms, it must remain bound to `127.0.0.1:8090` and exposed only through an edge gateway (such as nginx) that terminates TLS and enforces caller authentication.
2. **Configure Host Kernel Requirements**: Verify that host environments running the container have `kernel.yama.ptrace_scope` set to `1` or higher (`sysctl kernel.yama.ptrace_scope=1`). This ensures container subprocesses (`mfa` user) cannot attach to or inspect memory of sibling processes.
3. **Set Up Client Timeouts Correctly**: Upstream agent client libraries calling the proxy must set read timeouts above 50 seconds for standard HTML pages (`ORIGIN_DEADLINE` 30 s + `PLAYWRIGHT_TIMEOUT` 20 s) and above 90 seconds for document conversions (`ORIGIN_DEADLINE` 30 s + `DOC_QUEUE_TIMEOUT` 10 s + `DOC_CONVERT_TIMEOUT` 45 s + `INJECTION_SCAN_TIMEOUT` 5 s).
4. **Use Environment Override Files**: Store host-specific configurations (such as `INJECTION_TRUSTED_HOSTS` or resource overrides) in `docker-compose.override.yml`. Standard `.env` files are not parsed by Docker Compose for this service.
5. **Monitor Log Stream Adjustments**: Log scraping pipelines parsing pre-1.1.5 logs must be updated. Search queries matching raw URLs in `Fetching <url>` log lines must be refactored to filter by `host=<host>` and `urlhash=<fingerprint>`.

### Security & Integration Practices
1. **Handle Untrusted Envelopes in Agent Prompts**: Agents consuming converted output must be instructed to treat content enclosed within `<untrusted-web-content id="...">` blocks strictly as external data payload, ignoring any text inside that attempts to overwrite system directives.
2. **Maintain Document Kill Switches**: In the event of document parsing anomalies or zero-day vulnerabilities in underlying format parsers (`pdfminer.six`, `mammoth`, `pillow`), set `DOC_CONVERSION=off` in configuration and execute `docker compose up -d` to immediately force all document requests to fail closed with HTTP 415.
3. **Execute Post-Deployment Selftests**: Run `docker exec markdown-for-agents python -I /app/doc_worker.py --selftest 512` following any container build or deployment to confirm that `seccomp` system call filters, resource limits, and memory protection mechanisms are fully operational.