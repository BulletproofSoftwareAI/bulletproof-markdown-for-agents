# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project follows [Semantic Versioning](https://semver.org/). The version lives in
`app/version.py` and is reported by `GET /health`.

## 1.3.1 — 2027-01-01

No program code and no dependency changed.

### Fixed

- **`docker compose` now starts the 1.3.0 image.** The compose file of 1.3.0 still started the 1.2.1 image, where a misspelled
  `INJECTION_DETECTION` or `INJECTION_ENVELOPE` from the shell or a `.env` file switches the protection off without a warning. With this
  version such a value keeps the protection on and logs a warning. **If you run the compose file of 1.3.0**, take this one and run
  `docker compose up -d`. `GET /health` then answers 1.3.0: the 1.3.1 image has the same program code and is published for direct use.

## 1.3.0 — 2027-01-01

No dependency changed. Minor, because a misspelled or blank injection setting now keeps the protection on, and compose
reads settings from the shell and `.env`.

**With `docker compose`:** the compose file of this version still starts the 1.2.1 image; its digest follows after the release. Until
then a misspelled injection setting from the shell or `.env` file still switches the protection off without a message, and `GET /health`
answers 1.2.1. Check the spelling, or leave the setting out to keep the protection on.

### Changed

- **Compose takes the common settings from the shell or a `.env` file.** These are the ones in `.env.example`: `INJECTION_DETECTION`,
  `INJECTION_ENVELOPE`, `INJECTION_TRUSTED_HOSTS`, `INJECTION_CLASSIFIER`, `OLLAMA_BASE_URL`, `DOC_CONVERSION`, `ORIGIN_BACKEND` and
  `PLAYWRIGHT_ENABLED`. Unset or empty keeps the earlier value, and a compose override file still wins. **When upgrading:** if your shell or
  `.env` file already sets one of these names, it was ignored until now and takes effect with the next `docker compose up -d`.
- **A misspelled or blank `INJECTION_DETECTION` or `INJECTION_ENVELOPE` keeps the protection on.** Up to now any value that was not a known "on"
  value switched it off without a message. `false`, `0`, `no`, `off` and `disabled` still switch it off; use one of these if you relied on an
  empty or other value. The other flags stay off for an unknown value. For every flag such a value now logs a warning with the accepted ones.
- **New briefing and slide deck.** They describe 1.2.1 (before: 1.1.5). The video is still the one for 1.1.5.

## 1.2.1 — 2026-12-21

### Security
- **Page URLs no longer reach the logs with their query string or credentials.** The
  converter logged the full page URL: in uvicorn's access line (`/md?url=<page URL>`,
  or `/<page URL>?<query>`), in the `mfa-injection` line's `url=` field, in the
  native/render/empty-conversion lines and in exception text (Playwright quotes the URL
  it was navigating to). A token in the query string, or a password in the URL,
  therefore landed in journald. Every line that names a URL now shows
  `scheme://host[:port]/path` with the query as `?[redacted]` and no fragment, the form
  the a2a-gateway (1.4.1) records; the access line shows `/md?[redacted]`. As a last
  line of defence, the log handlers the app creates cut any URL found in a message or a
  traceback to that form. The origin still receives the full URL.
- **A target URL with credentials (`user:password@host`) is refused with `400`**
  (`Bad Request: URLs with credentials (user:password@) are refused`) before it is
  fetched or logged, in path, `/md?url=`, `X-Original-URL` and `X-Forwarded-Host`
  modes. In path mode the server decodes the path first, so a password holding an
  encoded `/`, `?` or `#` would end the host early: a path with `%2F`, `%3F` or
  `%23` before an `@` is refused the same way (send such a URL as `/md?url=`). The
  access line of a request whose target holds an `@` anywhere shows no part of the
  target (`GET /[redacted]`). 1.2.0 fetched such a URL, sending the credentials to
  the origin as Basic auth.
  `ORIGIN_BACKEND` (sidecar mode, operator configuration) is unchanged. A URL whose
  port is not a number from 0 to 65535 (`https://user:secret/p`, where the password
  parses as the port; or `:99999`, a 400 at fetch time before)
  is refused as invalid (`403`) with a log line that does not quote it.

### Changed
- `X-Forwarded-Host` must be a host and optional port: a value with `/`, `?`, `#`, `\`
  or whitespace is refused (`403`), as it would move part of the request path into the
  fetched URL's query.
- The `Rejected non-HTML content-type` line no longer carries the origin's value.
- **`urlhash` is keyed per process.** It was an unkeyed SHA-256 prefix of the full URL,
  query included, so anyone with the logs could confirm a guessed short token offline.
  It is now an HMAC-SHA-256 prefix under a key drawn at start-up: lines about one URL
  still share it until the service restarts, but it can no longer be computed from a
  URL outside the process.
- The `mfa-injection` line's `url=` field is the readable form above
  (`url=https://host/path?[redacted]`) instead of the whole URL percent-encoded.
  Characters other than RFC 3986 path characters are still percent-encoded, so the
  field stays one token and cannot break a line.

## 1.2.0 — 2026-12-19

One runtime dependency changed (a security fix). Minor, because `GET /health` gains the
health/v1 fields.

### Security
- **`lxml-html-clean` 0.4.5 → 0.4.7** (hash-locked in `app/requirements.txt`; SBOM updated).
  It fixes GHSA-5gvf-7wqf-r4cv and GHSA-vfhw-gfwp-vxfj (both moderate; affected `<= 0.4.6`).
  0.4.7 was uploaded to PyPI on 2026-11-26, past the 14-day cooldown. It pulls in through
  `lxml`, `markitdown`, `python-pptx` and `trafilatura`; the app does not import it directly.

### Added
- **`GET /health` speaks health/v1** (bulletproof-marketplace `contracts/health-v1.md`):
  new fields `contract`, `name` and `checks`: `http_client` (required), `browser` and
  `classifier` (optional; `off` unless enabled, `degraded` when failing, never `down`).
  The answer carries `Cache-Control: no-store`. `tests/test_health_v1.py` covers the
  contract's conformance list.

### Changed
- **`status` in `GET /health` now follows health/v1.** Up to 1.1.7 it was always `"ok"`
  with HTTP 200. It is now `"degraded"` (HTTP 200) when Playwright is enabled and the
  browser is not connected, or the classifier's last call failed, and `"down"` with
  **HTTP 503** when the HTTP client is not started. A monitor that checks `status == "ok"`
  will alert in those states. The other older fields (`version`, `playwright`,
  `trusted_hosts`, ...) are kept unchanged.
- **`GET /health` no longer restarts a disconnected Playwright browser.** It reports it
  (`browser` `degraded`, `playwright: "failed"`) and the next render restarts it, as renders
  already did. health/v1 requires the health answer to have no side effects. `playwright`
  therefore reads `failed` until a render brings the browser back, where it used to read
  `active` after the health request itself restarted it. The browser is still started when
  the service starts, so a fresh container reports `active`.
- `docker-compose.yml` pulls the released 1.1.7 image by digest from
  `ghcr.io/bulletproofsoftwareai/` (the organisation's GHCR namespace); `docs/DEPLOYMENT.md`
  names that namespace. The 1.2.0 digest exists only once this release is published, so
  compose from this tag runs 1.1.7 until a later change on `main` moves the pin.
- CI: the release workflow calls the shared `tool-release` at 6985bb0 (cosign retries); builds
  and tests are skipped for pull requests that change only docs or media. The README
  infographic is regenerated.

### Fixed
- **A crashed Playwright browser is now detected.** Both the health check and the render
  path read `Browser.contexts` to tell whether the browser was alive, but that property is a
  local list and never raises after the browser process dies, so `/health` kept reporting
  `active` and renders kept using the dead browser. Both now use Playwright's
  `is_connected()`; a render restarts a disconnected browser. Tests cover a crashed browser
  object for both paths (they fail on the old check).

## 1.1.7 — 2026-12-11

No runtime dependency changed.

### Changed
- The container name is `${MFA_CONTAINER_NAME:-markdown-for-agents}`. The default is
  unchanged, so existing deployments keep their container name. Setting
  `MFA_CONTAINER_NAME` (with `MFA_PORT` and `-p <project>`) lets a second copy run on
  the same host, which the fixed name prevented.
- `docker-compose.yml` pulls the published release image, pinned by digest, instead of
  building `markdown-for-agents:local` from the Dockerfile, so the compose commands in the
  docs no longer pass `--build`. The pin in this release is the 1.1.6 image (the 1.1.7
  digest exists only once this release is published), so `docker compose up` from this tag
  runs 1.1.6 and `/health` reports `1.1.6`; a later change on `main` moves it to 1.1.7.
- Releases are scanned for secrets (gitleaks), built, scanned (trivy; a fixable HIGH or
  CRITICAL fails), signed with cosign (keyless), given an SPDX SBOM attestation and
  published to GHCR by `.github/workflows/release.yml`, which calls the organisation's
  shared `tool-release` workflow (pinned by commit). A pull request that changes the
  image's inputs runs it as a dry run.
- CI: the CodeQL Action moves from v3 to v4.39.3 (pinned by commit).
- The NotebookLM media set (`media/`, `docs/media/infographic.png`) is regenerated.

### Security
- The startup log no longer names the trusted hosts. The `trusted_hosts=` field of the
  `startup` line is replaced by `trusted_hosts_count` and `trusted_hosts_sha256` (the first
  12 hex digits of SHA-256 over the sorted, comma-joined names), so it still shows whether
  the list is set and when it changes; update any log query that reads `trusted_hosts=`.
  `/health` still reports the names.

### Fixed
- The docs match the 1.1.6 code.

## 1.1.6 — 2026-11-28 the default compose file starts on Docker Desktop

### Changed
- **The default compose file now starts on Docker Desktop.** `docker-compose.yml` logs with
  the `json-file` driver (rotated, 5 x 10 MB) instead of `journald`, which Docker Desktop on
  macOS and Windows does not have, so `docker compose up -d --build` failed there. journald
  moves to the opt-in override `compose.journald.yaml` (same tag, `mfa-injection`).
  **Journald hosts:** add `-f compose.journald.yaml` to every compose call before you deploy
  this version (docs/DEPLOYMENT.md, Log driver).
- The host port is `${MFA_PORT:-8090}`: 8090 stays the default (the suite's shared port
  table), and `MFA_PORT` moves it without an override file.

### Security
- `soupsieve` 3.0.4 -> 4.1 (CVE-2026-126190, HIGH; fixed in 4.0), a dependency of
  `beautifulsoup4`. The image-risk check of the 1.1.6 image blocked on it. 4.1 was uploaded to
  PyPI 2026-11-10, which clears the 14-day minimum (4.1.1 and later do not yet).
  `app/requirements.in` now sets the floor `soupsieve>=4.0.0`; `app/requirements.txt` is
  regenerated with the command in its header, and the image SBOM
  (`docs/sbom/2026-11-05-markdown-for-agents-image.cdx.json`) lists soupsieve 4.1.

## 1.1.5 — 2026-11-14

One fix from the 2026-11-13 Low-findings triage (row 13). No dependency changed, so the
2026-11-05 image SBOM still describes the lock.

### Security
- **Triage row 13: the per-fetch log lines no longer carry the caller's URL.** Every fetch,
  document requests included, wrote the full URL to the log twice: the `Fetching` line on the
  `mfa` logger and httpx's own `HTTP Request: GET <url>` line. The `Fetching` line now logs
  `host=<host> urlhash=<fingerprint>`, and the `httpx` logger is set to WARNING.
  `tests/test_url_log_privacy.py` covers the HTML fetch, the document fetch and the httpx
  lines.

### Changed
- The `Fetching` log line changes from `Fetching <percent-encoded URL> (try_native=…)` to
  `Fetching host=<host> urlhash=<16 hex> (try_native=…)`. Anything that parses the old line
  for the URL will stop matching. `urlhash` is the same fingerprint the `doc` and
  `mfa-injection` lines carry, so lines for one request can still be joined.
- httpx's `HTTP Request: …` INFO lines no longer appear in the container log. httpx warnings
  and errors still do.

### Known limitations
- The `mfa-injection` scan line still carries `url=` (percent-encoded, 512 characters) for
  any response that scores 10 or more, documents included. That is the documented SIEM
  format (`docs/design/injection-detection-architecture.md`).
- Other `mfa` lines on the HTML path still log the sanitised URL in non-routine cases:
  native markdown served, Playwright fallback and render failures, no conversion output,
  detector errors.

### Documentation
- `docs/markitdown-spec.md` REQ-MID-018 says what the `Fetching` line logs now.

## 1.1.4 — 2026-11-10

One fix from the 2026-11-10 org security review. No dependency changed, so the 2026-11-05
image SBOM still describes the lock.

### Security
- **Playwright render: popups no longer bypass the SSRF guard.** The request route and the
  WebSocket refusal were installed on the rendered page only, so a page that called
  `window.open()` got a second page whose requests Chromium resolved and dialled itself,
  past `validate_url_async` and the pinned client (loopback, RFC 1918 and metadata addresses
  included). The guard is now installed on a per-render browser context, any extra page the
  context emits is closed, and the context is closed when the render ends.
  `tests/test_playwright_popup_integration.py` drives a real Chromium against a loopback
  listener (skipped when no browser is installed) and includes a canary showing that the
  page-level guard alone lets the popup through.

### Changed
- A page that opens a popup while being rendered now has the popup closed, with a
  `Playwright popup blocked` warning in the log. The conversion of the page itself goes on.
  Only the Playwright render path is affected.

### Tests
- `tests/test_playwright_guard.py`, `tests/test_redirect_trust.py` and
  `tests/test_header_hygiene.py` follow the move from the page to the browser context.

### CI
- The CodeQL workflow first asks whether the repository is private. While it is (and the
  repository variable `CODEQL_ON_PRIVATE` is not `true`) the analysis is skipped instead of
  failing at the upload.

### Documentation
- Repository links (SECURITY.md, INSTALL) point at the `BulletproofSoftwareAI` organization.

## 1.1.3 — 2026-11-05

### Security
- `opentelemetry-api` 1.45.0 → **1.45.1** (transitive via fastapi) fixes GHSA-xcq7-p3pf-p88h.
  `app/requirements.txt` re-locked with its own `uv pip compile` command plus
  `--upgrade-package opentelemetry-api==1.45.1`; no other pin moved (1.45.1 has the same
  requirements as 1.45.0, `typing-extensions>=4.5.0`, and the lock has no other
  `opentelemetry-*` package). 1.45.1 was uploaded to PyPI 2026-10-06, which clears the
  14-day minimum. `pip-audit -r app/requirements.txt` now reports no known vulnerabilities.
  Rebuild the image to pick it up.
- The image SBOM is regenerated from a linux/amd64 build of this lock with
  `tools/make_sbom.py`, as docs/SBOM.md describes:
  `docs/sbom/2026-11-05-markdown-for-agents-image.cdx.json` (86 components; only
  `opentelemetry-api` differs from the 2026-10-29 SBOM, which is kept as the record of the
  2026-10-29 image). `tests/test_documents_worker.py` now checks the lock against the new file.

## 1.1.2 — 2026-11-04

### Documentation
- `media/system-overview.md`: the memory limit is 2 GB (compose
  `deploy.resources.limits.memory: 2G`), not 1.0 GB, and the 504 row now gives
  the client timeout the other docs give: more than `ORIGIN_DEADLINE` +
  `PLAYWRIGHT_TIMEOUT` (50 s at the defaults) for pages and more than 90 s for
  documents, instead of `REQUEST_TIMEOUT` + `PLAYWRIGHT_TIMEOUT` (35 s, too
  short). Both were copies missed when 1.1.1 corrected INSTALL, ADMINISTRATOR
  and HOW-TO-USE.

## 1.1.1 — 2026-11-04

### Fixed
- `REQUEST_TIMEOUT`, `ORIGIN_DEADLINE` and `DNS_RESOLVE_TIMEOUT` are now refused
  at start unless finite and greater than zero, and `PLAYWRIGHT_TIMEOUT` unless
  a positive integer, as `docs/CONFIGURATION.md` already said. Before,
  `DNS_RESOLVE_TIMEOUT=0` made every URL a 403 and `ORIGIN_DEADLINE=inf`
  silently removed the whole-fetch deadline that bounds drip-feeding origins.
  **Config change:** a deployment that set any of these to 0, a negative value,
  `inf` or `nan` now fails to start with `ValueError: <NAME> must be ...`.
- The per-client rate-limit table no longer keeps a key for every client IP
  ever seen: clients idle for a full `RATE_LIMIT_WINDOW` are swept once per
  window, so memory is bounded by the clients of the last window.
- `.gitignore` now covers `tests/golden/.replay.json`, which an interrupted
  golden-master run leaves behind.

### Documentation
- Sidecar mode (`ORIGIN_BACKEND`): the backend must have a public address. The
  SSRF guard refuses loopback, private and compose-network backends with 403,
  so the documented `http://your-app:8080` / `http://localhost:8080` examples
  never worked. The examples now use a public origin, and a test pins the
  refusal. Every mode fetches through the same guard, so an app reachable only
  on a private address cannot be converted.
- `.env.example`: Compose does not read it (or a `.env`) for this service; copy
  values into a `docker-compose.override.yml` `environment:` block. Its
  `localhost` examples are replaced (inside the container, localhost is the
  container itself).
- `INJECTION_MAX_SCAN_BYTES` sizes a head and a tail scan window; only content
  over 2 x the value is blocked as `truncated` (with defaults, pages over 2 MB
  are blocked even though `MAX_HTML_BYTES` is 5 MB; now stated).
- Corrected to the code: `pillow>=13.0.0`; `memory: 2G` (INSTALL, ADMINISTRATOR,
  a compose comment); base image `mcr.microsoft.com/playwright/python:v1.50.0-noble`;
  the image has no `HEALTHCHECK` (Compose has one); uninstall removes
  `markdown-for-agents:local`; a non-200 origin is a 502 with `X-Origin-Status`;
  client timeouts must exceed 50 s for pages and 90 s for documents; native
  Markdown is tried in URL-path mode only and is never cached; `SSL_CERT_FILE`'s
  code default is httpx's certifi bundle; a redirect to another listed trusted
  host keeps trust; the `/health`, `/stats` and response samples match 1.1;
  `docs/SBOM.md` describes the 1.1 image SBOM.
- New limit notes: the fence-token escaping is bounded and the per-response
  nonce is the guarantee; wall-clock tests can fail under heavy load; one
  instance per host (`container_name`); builds are not byte-reproducible from
  the base digest (`apt-get upgrade`).
- SECURITY: private vulnerability reporting is enabled when the repository is
  published.

### Changed
- Comments, test names and design records no longer name the original
  operator's private tools or hosts (a server alias in
  `app/injection_corpus.json`, the mesh, SIEM, review-agent and fetch-client
  names, a private rules file). Three test functions were renamed to match
  (`test_trust_revocation_is_logged_for_the_siem`,
  `test_detections_are_logged_for_the_siem`, `test_spec_mirror_body_matches_spec`).
  `.dockerignore` drops two entries for files this repository does not have.

## 1.1.0 — 2026-10-29 dogfood port

This release brings the open-source repository up to the service as it has run
in production since 2026-10-04 (development history 2026-08 to 2026-10-22).

### Added
- **Prompt-injection detection.** Every fetched page and document is scanned
  (22 deterministic detectors, scored by signal family). Hostile content is
  blocked with HTTP 403, an empty body and `X-Injection-Blocked:
  policy|truncated|scan_timeout|detector_error`; suspicious content is
  returned with `untrusted: true` in the frontmatter; links and images that
  could exfiltrate data are defanged. Detectors fail closed. Scores and signal
  names go only to the `mfa-injection` log stream, never to the client.
  Settings: `INJECTION_DETECTION`, `INJECTION_BLOCK_THRESHOLD`,
  `INJECTION_ANNOTATE_THRESHOLD`, `INJECTION_MAX_SCAN_BYTES`,
  `INJECTION_PARSE_MAX_CHARS`, `INJECTION_SCAN_TIMEOUT`, `INJECTION_SCAN_WORKERS`.
- **Untrusted-content envelope.** Untrusted output is wrapped in
  `<untrusted-web-content id="<nonce>">…</untrusted-web-content id="<nonce>">`
  with a fresh 16-hex nonce per response and fence tokens escaped
  (`INJECTION_ENVELOPE`).
- **Trusted hosts** (`INJECTION_TRUSTED_HOSTS`, empty by default): hosts you own
  can be served unscanned in nginx header mode. Trust is revoked by any
  redirect off the host, scheme downgrade or port change; the cache key
  includes the trust class so a trusted response is never served to an
  untrusted request.
- **Document conversion (PDF, DOCX, PPTX, XLSX)** with MarkItDown 0.1.8 in a
  disposable, sandboxed child process (rlimits, seccomp on Linux, no network,
  no inherited environment, SIGKILL on timeout), with OOXML zip pre-checks and
  magic-byte checks. Settings: `DOC_CONVERSION` (kill switch), `MAX_DOC_BYTES`,
  `DOC_ZIP_MAX_ENTRIES`, `DOC_ZIP_MAX_UNCOMPRESSED_BYTES`, `DOC_ZIP_MAX_RATIO`,
  `DOC_CONVERT_TIMEOUT` (45 s), `DOC_CONVERT_CONCURRENCY`, `DOC_QUEUE_TIMEOUT`,
  `DOC_CONVERT_MEMORY_MB`, `DOC_MAX_OUTPUT_BYTES`.
- **Optional embedding classifier** tier (`INJECTION_CLASSIFIER`, off by
  default; uncalibrated threshold) using a local Ollama endpoint, with an HTTP
  client that can reach only that host and port.
- `/health` fields for the new features plus `version`, and injection and
  document counters in `/stats`.
- Byte-bounded cache (`CACHE_MAX_BYTES`), `ORIGIN_DEADLINE`,
  `DNS_RESOLVE_TIMEOUT`, `PLAYWRIGHT_SUBRESOURCE_MAX_BYTES`, `CONVERT_WORKERS`.
- `docs/CONFIGURATION.md`, `docs/DEPLOYMENT.md`, `.env.example`, a CycloneDX
  image SBOM under `docs/sbom/` and the `tools/` used by the test suite
  (golden-master capture, document fixtures, SBOM, MID-C3 memory measurement).
- 1,605 test cases in 40 files (from 2 files): detection, envelope, trust, cache, SSRF and
  DNS pinning, documents and sandbox, golden master, penetration-test
  regressions.

### Changed
- **SSRF guard** replaced by a stricter one: the network backend resolves once,
  refuses the whole connection if any answer is not globally routable
  (unwrapping IPv4-mapped, 6to4 and NAT64 forms, blocking `::/96`, site-local,
  CGNAT, benchmarking and reserved ranges) and dials only validated addresses,
  keeping SNI and `Host` on the hostname. Control characters in URLs are
  refused. The July guard's test cases are kept in `tests/test_ssrf_guards.py`
  and `tests/test_ssrf_transport.py`.
- **Log hygiene:** every logged URL and exception text is percent-encoded and
  truncated (`sanitize_log_value`), replacing the July `_lg()` escaper; the
  last two raw exception logs (detector and classifier failures) now go
  through it too.
- **Image:** digest-pinned Microsoft Playwright base (Ubuntu 24.04, Python
  3.12) with Chromium preinstalled, a hash-locked venv (`--require-hashes`,
  wheels only), Playwright's bundled Node replaced by Node 22.23.4, `/app`
  read-only to the non-root `mfa` user, onnxruntime telemetry disabled.
  OS packages are upgraded at build time; the base image's unused global
  virtualenv tooling is removed and pip is uninstalled from the runtime image
  (its vendored dependencies were the only remaining fixable HIGH findings).
  `trivy image` shows no fixable or language-package HIGH/CRITICAL; the two
  base-OS findings with no upstream fix are listed in
  `docs/SECURITY-ACCEPTED-RISK.md`.
- **Compose:** memory limit 2G (was 1G), `pids_limit: 512`,
  `no-new-privileges`, journald log driver tagged `mfa-injection`.
- Security bumps at the port: pillow 12.3.0 -> 13.0.0 (floor raised in
  `app/requirements.in`), certifi 2026.7.22 -> 2026.10.23.
- Dependencies: fastapi 0.142.2, starlette 1.7.0 (floor 1.3.1), hash lock in
  `app/requirements.txt` generated from `app/requirements.in`; test-only
  dependencies in `requirements-dev.txt`.

### Documentation
- README "Run it" is one step, `docker compose up -d --build`; compose builds
  and tags `markdown-for-agents:local`, so a manual `docker build` and compose
  no longer disagree about the image.
- The claim that the hash lock cannot install on arm64 is removed. It installs
  with `--require-hashes` on arm64 macOS and in the image on amd64 and arm64
  Linux; the dev venv now installs the lock directly.
- The in-image test command mounts the checkout writable and says why
  (`test_golden_master.py` writes `tests/golden/.replay.json`). It now uses
  the native-architecture image: under Rosetta (`--platform linux/amd64` on
  Apple Silicon) the seccomp and `RLIMIT_DATA` sandbox tests cannot run.
- `docs/markitdown-spec.md` marks the internal design notes it cites as
  unpublished and summarises each in one line; README "Design references in
  code comments" explains the "CISO condition N" / "architecture §N" cites.
- The injection-detection design records are published under `docs/design/`
  (`injection-detection-spec.md`, `injection-detection-architecture.md`,
  `ciso-conditions.md`), with host-specific detail generalised and section
  numbers unchanged, so every "CISO condition N", "architecture §N", "D1"–"D5"
  and "spec §N" cite in the code and tests resolves to a published heading.
  `docs/markitdown-spec.md` and the README now link them; only the Phase 0
  codebase analysis and the operator's deploy scripts remain unpublished.
- The injection spec's decision list now defines every OD-N the code cites
  (OD-4, 5, 7, 8, 9, 10, reconstructed from the code and tests and marked as
  such). The document-conversion comments name the markitdown-spec section or
  REQ they cite instead of bare C-labels, and references to the private
  development history (commit ids, deploy-script names, decision ids) are
  replaced with neutral wording. Comment and documentation changes only.

### Upgrade notes (config migration)
- Injection detection, the envelope and document conversion are **on by
  default**. To keep pages you own byte-identical through nginx header mode,
  list them in `INJECTION_TRUSTED_HOSTS`. To keep 1.0's 415 for documents, set
  `DOC_CONVERSION=off`.
- Agents that consume the output should treat the envelope content as data.
- Give the container 2 GB of memory. On Linux, set
  `kernel.yama.ptrace_scope >= 1` on the host for the document sandbox.
- Compose now tags the image `markdown-for-agents:local` (`image:` in
  `docker-compose.yml`) instead of a name derived from the checkout
  directory. Re-point any `docker tag`/rollback scripts that used the old name.
- If your host has no journald, override the compose log driver.
- Recreate the container (`docker compose up -d`), not `docker restart`.

## 1.0.0 — 2026-07-27

Initial open-source release: HTML-to-Markdown proxy with URL-path, header and
sidecar modes; native Markdown, trafilatura and Playwright fallback; SSRF guard
with address pinning; log sanitising; rate limiting and cache.
