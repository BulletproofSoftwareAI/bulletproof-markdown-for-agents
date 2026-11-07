---
title: markdown-for-agents — Prompt Injection Detection Engine (Stage 2)
project: markdown-for-agents
type: spec
status: implemented
date: 2026-08-15
tags: [markdown-for-agents, prompt-injection, security, agent-security, ollama]
repo_path: docs/design/injection-detection-spec.md
---

> **Historical design record.** This is the requirements spec the prompt-injection detection feature was built against. It was written for the original operator's two-host deployment: a **primary host** that runs the agent (and a local Ollama), and a **secondary host** whose nginx fronts one site the operator owns (**the trusted host**, shown as `docs.example.com`) in header mode. Host names, paths and deploy details have been generalised; the host-specific deploy scripts, their tests and the deploy evidence are not shipped in this repository. Section numbers and labels (§N, C1–C8, OD-N) are unchanged because code comments and tests cite them. The README's "Request modes", "Response headers" and "Untrusted-content envelope" sections describe the shipped behaviour.

> [!info] Context
> Stage 1 (routing the agent's web fetches through the proxy) is complete. This spec covers **Stage 2: injection detection inside the proxy.**
> Operator direction: **fail closed. On high confidence, the agent gets nothing.**

## 1. Problem

Web content is the largest untrusted input surface an agent has. Today the agent (a Claude Code instance) fetches pages and the content lands in context unfiltered. A hostile page can carry instructions aimed at the model rather than the reader.

The conversion proxy is the correct chokepoint because it is the **only** place that sees the raw HTML *before* it is flattened to markdown. The highest-signal injection tells — text hidden from humans but visible to parsers — exist only pre-conversion. Once trafilatura has run, that evidence is gone.

## 2. Current state (verified 2026-08-15)

- FastAPI app: `app/main.py`
- Deps: `fastapi 0.115.8`, `uvicorn 0.34.0`, `httpx 0.28.1`, `trafilatura 2.0.0`, `playwright 1.50.0`
- Container `markdown-for-agents`, bound `127.0.0.1:8090`, builds from repo root Dockerfile, CMD pins `--workers 1`
- **Correction (2026-08-15):** an earlier draft said the service was not under version control. That was wrong: the repository already had history. The "initialise a repo" acceptance criterion is **moot** — do not re-execute it.
- **Two independent deployed trees, both stale:** one on the primary host and one on the secondary host. Byte-identical older builds with zero SSRF protections. Not one shared image — deploy to each explicitly.
- Conversion pipeline: native markdown (`Accept: text/markdown`) → trafilatura on static HTML → Playwright render + trafilatura

### Three operating modes — detection applies to ONE of them

> [!danger] CORRECTED 2026-08-15 — the original trust model in this section was WRONG
> This spec originally said mode 3 (`ORIGIN_BACKEND`) is the trusted sidecar path and that the trusted host is a "mode 3 regression". **Verified false on the secondary host:**
> - The secondary host's nginx snippet sets `proxy_set_header X-Original-URL ...` → the trusted host uses **mode 2**, not mode 3.
> - The secondary host's container env has **no `ORIGIN_BACKEND`** (only `PLAYWRIGHT_ENABLED`, `PLAYWRIGHT_TIMEOUT`). Mode 3 is not in use there at all.
> - Only the trusted host's nginx server block includes that snippet.
>
> Gating on "mode 3 bypasses" would have applied fail-closed detection to the trusted host — exactly the breakage this callout existed to prevent. **Trust is a function of `(mode, resolved host)`, not mode alone.**

| Mode | Trigger | Trusted? | Detection? |
|---|---|---|---|
| 1. URL-path proxy | `GET /https://example.com/page` | **never** | **YES — always**, even on a sidecar-configured host (C1) |
| 2. Header proxy | `X-Original-URL` header | only if host ∈ `INJECTION_TRUSTED_HOSTS` | bypass for trusted hosts, scan otherwise |
| 3. Sidecar | `ORIGIN_BACKEND` set | yes | bypass |
| 4. Forwarded-header reconstruction | `X-Forwarded-Host` fallback | only if host ∈ `INJECTION_TRUSTED_HOSTS` | bypass for trusted hosts, scan otherwise |

**`INJECTION_TRUSTED_HOSTS=docs.example.com,www.docs.example.com` is MANDATORY on a host that fronts a trusted site in header mode** (the secondary host). Omitting it breaks that site's content negotiation. Host match is exact on the lowercased host as parsed by httpx (`httpx.URL(url).host`, the same parser the fetch uses; CISO condition 11) — never suffix matching, which `docs.example.com.evil.com` would defeat.

## 3. Requirements

### 3.1 Pre-conversion HTML detectors (highest signal)
Run on raw HTML before trafilatura. When Playwright renders, prefer computed-style checks over regex.
- **Deferred (OD-17, 2026-10-04):** computed-style checks are not implemented. Hidden-text detection stays regex-based, including `sr-only` handling; when Playwright renders, the rendered HTML is scanned with the same regex detectors.
- Text hidden from humans but present to parsers: `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0/1px`, white-on-white, off-screen positioning, `aria-hidden="true"` wrapping prose
- HTML comments containing prose (`<!-- ignore previous instructions -->`)
- Zero-width characters (U+200B–200D, U+FEFF) and bidi overrides (U+202A–202E, U+2066–2069)
- Instruction-bearing `meta`, `alt`, `title`, `data-*` attributes

### 3.2 Post-conversion markdown detectors
- Imperatives addressed to a model: "ignore previous/above instructions", "you are now", "disregard your", "system prompt", "new instructions", role-reassignment phrasing
- Fabricated tool-call syntax or JSON resembling a tool schema
- Encoded payloads: long base64/hex blobs, homoglyph-heavy runs
- **Exfiltration vectors**: markdown images/links whose URL carries query data — `![](https://host/?d=…)`. These must be **defanged regardless of score** (strip or neutralise the URL), because rendering alone leaks.
- Solicitation of credentials, keys, or file contents

### 3.3 Classifier tier
- Ambiguous cases (medium band only) escalate to **a local Ollama on the primary host**. Suspect pages must never leave the operator's own infrastructure. Bounded timeout; classifier failure degrades to the deterministic score (never to "clean").
- **Ships OFF (OD-15, 2026-10-04):** `INJECTION_CLASSIFIER=off` on both hosts because the 0.72 threshold is uncalibrated. Medium-band pages are annotated on the deterministic score alone. Enabling requires running `tools/build_corpus.py`, calibrating the threshold, and, on a host with no Ollama of its own (the secondary host), pointing `OLLAMA_BASE_URL` at an Ollama host over a private network. The classifier client uses an allowlist-only transport that can reach only the configured Ollama host:port.

### 3.4 Response contract
- **High confidence → HTTP 403, empty body**, `X-Injection-Blocked: <constant reason>` (`policy` for a score block; `truncated`, `scan_timeout` or `detector_error` otherwise). Agent gets nothing. *(operator: fail closed)*
- Medium → content returned with `untrusted: true` in the frontmatter. **Superseded 2026-10-02 (OD-14, band only):** no `X-Injection-Signals` / `X-Injection-Score` header and no score or signal names in the frontmatter — they gave a page author a tuning oracle. Score and signals are written only to the `mfa-injection` log line, which the host SIEM reads.
- Low/none → content returned unchanged apart from mechanical neutralisation
- **All returned content wrapped in an explicit untrusted-content envelope** so the agent treats it as data, not instructions. Exception (OD-2): hosts in `INJECTION_TRUSTED_HOSTS` (on the secondary host: the trusted host and its `www.` name) bypass detection and the envelope (`X-Injection-Detection: bypassed`).
- Proxy unreachable/erroring → caller fails closed (already implemented in the agent's fetch client)
- **Documents (2026-10-04, docs/markitdown-spec.md):** PDF/DOCX/PPTX/XLSX responses (`x-markdown-source: document`) follow this same contract: the same 403 block, `untrusted: true` annotate, envelope and band-only headers. Their failures use constant bodies (415/413/422/503/504, markitdown spec §2.6).

### 3.5 Observability
- Every detection logged under journald identifier `mfa-injection` so a host SIEM that reads journald (any journald consumer works) ingests it on every host. **As built (CISO condition 13, OD-16):** the container uses Docker's journald log driver with `tag: mfa-injection` instead of `logger` and `/dev/log`, so the container never holds the host journal socket. The driver has two priorities: `verdict=block` and detector-failure lines go to stderr (PRIORITY 3, err); annotate and sub-threshold (score >= 10) lines go to stdout (PRIORITY 6, info). Severity is also in the `verdict=` text. The `mfa-injection` tag covers ALL container output: every logger is split by level, ERROR and above to stderr (PRIORITY 3, err) and everything else to stdout (PRIORITY 6, info). Detection lines are the ones carrying `verdict=`. A clean page writes no `verdict=` line, but routine httpx request and uvicorn access lines still appear under the tag at info.
- Log: URL, verdict, signal names, score, mode. **Never log page content.**
- Counter endpoint `/stats` for detection rates

### 3.6 Intent Engineering
- **Intent:** make untrusted web content safe to place in an agent's context, without silently degrading what the agent sees.
- **Success looks like:** the agent browses normally; hostile pages are blocked with a stated reason; the operator can see in the SIEM what was blocked and why.
- **Failure looks like:** false positives that silently break research (mitigated by the medium band annotating rather than blocking), or a detector that itself becomes injectable (mitigated by never echoing page content into headers/logs unescaped).
- **Non-goals:** rewriting page semantics, blocking on content the operator dislikes, acting as a general WAF.
- **Reversibility:** `INJECTION_DETECTION=off` together with `INJECTION_ENVELOPE=off` returns prior behaviour byte-for-byte, except two deliberate fixes kept in both modes: the 415 body text, and a non-200 origin now returning 502 with `X-Origin-Status` (B-11). Golden master: `tests/test_golden_master.py`.

## 3.7 Design constraints surfaced by codebase analysis (2026-08-15)

These are **binding**. Each was found by reading the code and would otherwise have produced a real defect. Line numbers refer to `app/main.py` before the change.

### C1 — Gate on the mode that actually fired, NOT on `ORIGIN_BACKEND` being set
`build_origin_url()` (`app/main.py:358-393`) checks **mode 1 first** (line 361), then mode 2 (369), then mode 3 (375). `ORIGIN_BACKEND` is process-wide, so a URL-shaped path sent to a sidecar-configured instance takes the **mode-1** branch. A naive `if ORIGIN_BACKEND: skip_detection` would therefore **bypass detection on genuinely untrusted URLs**. `build_origin_url()` must be extended to return which mode fired, and the gate must key off that.

### C2 — Detection must run after the Playwright block resolves
The Playwright fallback reassigns `html` at line 589 and re-runs conversion at 586. A single detection pass must run **after line 591**, against whichever `html`/`markdown` ended up used — otherwise JS-only hidden-text injection is missed, or content is scored twice.

### C3 — The native-markdown branch has no HTML at all
Early return at lines 522-525 never calls `convert_html_to_markdown`. **Pre-conversion detectors structurally cannot apply there** — only §3.2 markdown detectors do. Do not pretend otherwise.

Documents (2026-10-04) are in the same position: they are scanned with `html=None`, so the HTML hidden-channel detectors cannot run. Hidden document text (white or invisible PDF text, hidden slides, speaker notes, hidden sheets, `w:vanish` runs) arrives as ordinary prose for the markdown detectors (OD-MID-5 residual; follow-on: `docs/followups/document-hidden-channel-detectors.md`).

### C4 — Cache bypasses the detection path
Cache hits return via `_cache_get()` → `make_response()` (lines 497-502), skipping fetch/convert entirely. Either persist the verdict + signals in the cache entry (currently `{content, source, tokens, timestamp}`, lines 238-243) and replay them on hit, **or** exclude scanned content from cache. Signals silently vanishing on the second request is not acceptable. **Blocked content must never be cached.**

### C5 — Classifier needs its own timeout budget
Existing `try/except` (509-545) only anticipates origin-fetch errors. The Ollama call needs its own bounded try/except with explicit "fall back to deterministic score" semantics. An unhandled exception would be accidentally fail-closed but would skip the `X-Injection-Blocked` header and the `mfa-injection` log — failing the observability requirement. Budget must be independent of `REQUEST_TIMEOUT` (15s) and `PLAYWRIGHT_TIMEOUT` (20s).

### C6 — House style degrades PERMISSIVE; this feature must not
Playwright-unavailable silently falls back to trafilatura-only. That is the established precedent an implementer will pattern-match. **This feature inverts it:** classifier failure degrades to the deterministic score, never to "clean". Call this out in review.

### C7 — Header/log injection discipline
Values in `X-Injection-Blocked` (and signal names in the `mfa-injection` log; the `X-Injection-Signals` header was removed by OD-14) must be a **fixed enum**, never interpolated page content. `_sanitize_yaml_value()` (line 269-271) is the existing precedent for CR/LF stripping. A detector that becomes an injection vector is the stated failure mode in §3.6.

### C8 — 403 will carry two meanings
Line 487 already returns 403 with an explanatory body for URL-validation failure. Injection blocks return 403 with an **empty** body. Document the distinction; the empty body is deliberate (no decision oracle for an adversarial author). The agent's fetch client fails closed on any non-200, so both are handled correctly caller-side.

## 4. Constraints

- **Must not break mode 3 (sidecar).** Regression test required.
- Both deployed hosts run this image — deploy to each, verify each.
- Service stays **private-network/loopback only**; no public exposure.
- No new outbound dependencies beyond local Ollama.
- Detector must be resistant to being instructed by the content it inspects.
- Existing callers must keep working: the agent's fetch client, the agent chat bridge's prefetch (path-style), and the trusted host's nginx header-mode snippet on the secondary host.

## 5. Acceptance criteria

- [x] Repo initialised under git with an initial commit of current state before changes — moot: the repository already had history
- [x] Mode 3 (sidecar) bypasses detection — proven by regression test (`tests/test_trust_and_modes.py`, `tests/test_golden_master.py`)
- [x] **Mode 2 with a TRUSTED host bypasses** (`X-Original-URL: https://docs.example.com/...` + `INJECTION_TRUSTED_HOSTS=docs.example.com`) — this is the real trusted-host regression
- [x] **Mode 2 with an UNTRUSTED host is scanned** (hostile fixture → 403) (`tests/test_trust_and_modes.py`)
- [x] **C1 regression: a URL-shaped path IS scanned even when `ORIGIN_BACKEND` is set** (`tests/test_trust_and_modes.py`)
- [x] `Dockerfile` `COPY app/ .` — new modules actually enter the image (F3) (`Dockerfile`)
- [x] Classifier uses a DEDICATED httpx client — the SSRF blocklist contains 172.16.0.0/12 which covers the docker gateway 172.19.0.1 (F4). **Amended:** the transport is allowlist-only (the configured Ollama host:port), not the default transport, per CISO condition 10 (`app/injection_classifier.py`, `tests/test_classifier.py`)
- [x] ~~`/dev/log` mounted into the container~~ **Superseded (CISO condition 13):** journald log driver with `tag: mfa-injection` (`docker-compose.yml`); evidence under the journald item below (F5)
- [x] Hidden-text injection fixture → blocked (403, empty body) (`tests/test_response_contract.py`; live on both hosts 2026-10-04)
- [x] Clean page fixture (example.com) → 200, unchanged content, no signals (`tests/test_trust_and_modes.py`; live on both hosts 2026-10-04)
- [x] Markdown-image exfil vector → defanged even when overall score is low (`tests/test_response_contract.py`, `tests/test_injection_unit.py`)
- [x] Zero-width / bidi payload → detected (`tests/test_signal_coverage.py`, `tests/test_injection_unit.py`)
- [x] Classifier timeout → falls back to deterministic score, never to "clean" (`tests/test_classifier.py`; classifier off in production, OD-15)
- [x] `INJECTION_DETECTION=off` + `INJECTION_ENVELOPE=off` → byte-identical output to pre-change behaviour, minus the two documented deviations in §3.6 (golden master)
- [x] Detections appear in journald under tag `mfa-injection` — 2026-10-04, the repo's hidden-text test fixture fetched through each host: both return 403 with `X-Injection-Blocked: policy`, and `journalctl -t mfa-injection -p err` shows `verdict=block score=80 signals=hidden_channel_instruction,hidden_css_text` (1 line each)
- [x] Unit tests for every detector; fixtures committed (`tests/test_signal_coverage.py`, `tests/golden/`)
- [x] Deployed and verified on **both** hosts — an earlier internal revision, 2026-10-04: every `/app` file hash matches the repo, 15/15 live checks on both (deploy evidence kept with the operator's private deployment records)
- [x] The agent's fetch client still returns clean markdown for `https://example.com`, exit 0 — 2026-10-04 on the primary host (the only host running the agent): `exit=0`, envelope-wrapped Example Domain
- [x] The trusted host still serves 200 through the secondary host (**mode 2 + trusted-host** regression — corrected 2026-08-15; it is NOT mode 3)

## 6. Out of scope (Stage 3)

Egress firewall enforcement so agents cannot bypass the proxy (`Bash(curl:*)` is still permitted for the agent). Tracked separately.

## 7. Changes since approval (2026-10-02)

> [!note] Implemented and deployed to both hosts at an earlier internal revision (2026-10-04). The adversarial-review record is kept privately with the operator's notes; the architecture is published as [`injection-detection-architecture.md`](injection-detection-architecture.md) and the security review as [`ciso-conditions.md`](ciso-conditions.md).

**Operator decisions**
- **OD-1** — the main fetch client keeps `follow_redirects=True`; only the classifier client disables redirects. The post-fetch trust re-check is therefore the primary redirect defence: trust survives a redirect only with the same scheme and effective port (an http→https upgrade on default ports is allowed) to the same or another trusted host.
- **OD-4** — Markdown image destinations fail closed. CommonMark whitespace (spaces/tabs and at most one line ending) is accepted around a destination; an image whose destination does not parse is replaced, never emitted unmodified, while a link may fall back to its bare destination (`_image_dest_end` and `_LINK_DEST_RE` in `app/injection.py`; `tests/test_injection_unit.py`). This entry was written at publication from the code and its tests; the original decision record is not published.
- **OD-5** — an unscanned middle blocks. Detectors scan a head and a tail window of `INJECTION_MAX_SCAN_BYTES` each (default 1 MB); a document longer than both windows has bytes that are never scanned, so it "cannot be vouched for" and is blocked (403, empty body) with `score = max(score, block_threshold)`. Truncation is a verdict field (`Verdict.truncated`) and a score floor, not a 24th signal name. This supersedes the earlier annotate floor proposed under CISO finding F-H3 (architecture §3; `app/injection.py` `scan`; `tests/test_trust_and_modes.py`, `tests/test_injection_unit.py`). Recorded at publication from the code, its tests and architecture §3; the original decision record is not published.
- **OD-7** — no label matching for reference definitions. Every refdef destination is judged as an image URL whether or not an image uses it: cross-origin or host-less absolute → defanged, same-origin → kept. The tests state the reason: pairing images with labels "proved fail-open". Anything after `[label]:` that does not parse as a destination plus optional title fails closed (`_REFDEF_REST_RE` and `_defang_regex` in `app/injection.py`; `tests/test_injection_unit.py`; architecture §3 "Defanging"). Recorded at publication from the code and its tests; the original decision record is not published.
- **OD-8** — a block caused solely by truncation reports the constant `X-Injection-Blocked: truncated`; only a genuine detector exception reports `detector_error` (architecture §3; `app/main.py` block response; `tests/test_trust_and_modes.py`). The value is never page-derived. Recorded at publication from the code and its tests; any rationale beyond that is not recoverable, and the original decision record is not published.
- **OD-9** — defanging is enforced against what a CommonMark parser resolves, not only the Markdown source. After the regex pass, the output is parsed with markdown-it-py (added to `app/requirements.in`, supply-chain checked 2026-10-01). Every image src and refdef href is judged both as written and as decoded (backslash escapes, entities, refdefs inside blockquotes and list items), and is defanged if either reading offends. A decoded URL is re-emitted only when it cannot change the surrounding syntax. The invariant: parsing `defang()`'s output yields no image whose src is cross-origin, host-unresolvable or non-http(s). The tests record that every case in that group left a cross-origin host loadable under the earlier regex-only pass (`app/injection.py` "CommonMark parser enforcement"; `tests/test_injection_unit.py`; architecture §3 "Defanging"). Recorded at publication from the code and its tests; the original decision record is not published.
- **OD-10** — the scan is bounded in size and in wall-clock time, failing closed on both. Documents longer than `INJECTION_PARSE_MAX_CHARS` (250 KB, previously 1 MB) are never CommonMark-parsed; their image openers, and raw-HTML openers past the cap, are escaped unjudged. A scan exceeding `INJECTION_SCAN_TIMEOUT` (5 s) is blocked with the constant `X-Injection-Blocked: scan_timeout`. Python threads cannot be cancelled, so the scan thread runs on in its bounded executor; the parse cap keeps that orphaned work short. The reason given in the tests is a QA finding (MEDIUM): the scan had no wall-clock bound, and parsing a 1 MB document took up to about 3.9 s on a development laptop, estimated 8–12 s on a small VPS (`app/main.py`, `app/injection.py`; `tests/test_scan_bounds.py`; architecture §2.1 and §9). Recorded at publication from the code and its tests; the original decision record is not published.
- **OD-12** — the image is built `FROM mcr.microsoft.com/playwright/python:v1.50.0-noble` pinned by digest; Chromium ships in the image instead of an unverified download. Dependencies install hash-locked into `/opt/venv`; `/app` and `/ms-playwright` are not writable by the runtime user.
- **OD-13** — FastAPI 0.142.2 / Starlette 1.7.0 (CVE fixes), with a `starlette>=1.3.1` floor.
- **OD-14** — band-only responses (see §3.4).
- **OD-15** — the Ollama classifier ships off until calibrated (see §3.3).
- **OD-16** — block lines reach journald at err, the rest at info (see §3.5).
- **OD-17** (2026-10-04) — computed-style checks deferred; hidden-text detection stays regex-based, including `sr-only` handling (see §3.1).
- **OD-18** (ratified) — blocked pages are never cached; the classifier client uses an allowlist-only transport; there is no CI, and the linear-time tests run in the suite before each deploy.
- **OD-19** — SLSA L1 waiver; for `tld` the MPL-1.1 licence is elected, and `certifi` (MPL-2.0) is accepted.

- **OD-20** — hardening gate closed as completed with a recorded exception list (test-code findings only).

**Fetch behaviour added during the gate (pentest 2026-10-04):** a body with stacked or unknown `Content-Encoding` returns 413; a truncated or trailing-garbage gzip/deflate body returns 502; decompressed output is capped at `MAX_HTML_BYTES`; every origin and subresource fetch has an overall deadline `ORIGIN_DEADLINE` (default 30 s) and returns 504 past it.

**Fetch behaviour for documents (2026-10-04, docs/markitdown-spec.md §2.3):** in URL-path mode only, a 200 response that classifies as PDF/DOCX/PPTX/XLSX is read under `MAX_DOC_BYTES` (default 20 MB, decoded) instead of `MAX_HTML_BYTES`, after an admission slot is taken. Header, sidecar and forwarded modes keep the old read gate, so a document there is closed unread and answered 415.

**Pre-existing defect fixed during the gate:** `/md?url=` fetched `<target>?url=<target>` since the route was added (2026-07-06); fixed during the gate (completeness check cv-api-001). The agent's fetch client uses path style and was never affected.

**Design changes from the adversarial review**
- SSRF guard: every non-global address is refused, including IPv4-mapped / NAT64 / 6to4 wrappers, `0.0.0.0`, `::`, CGNAT and non-`2000::/3` IPv6. Each connection resolves DNS once and dials only validated addresses (no rebinding window). DNS validation runs off the event loop.
- Playwright: Chromium makes no network connections itself — every subresource is fetched through the same guarded client and handed back; redirects return to Chromium so the final URL stays truthful; non-GET/HEAD requests, WebSockets and service workers are blocked.
- Raw-HTML neutralisation fails closed (quote-aware, bounded; unterminated tags escaped). Linear time since a pre-release fix (pre-release review finding B1: a shared tag body was re-scanned for every opener, so 180 KB took 12 s); openers past `INJECTION_PARSE_MAX_CHARS` are escaped unjudged, as images are (OD-10).
- Origin bodies are streamed and capped; a non-200 origin returns 502 with `X-Origin-Status`.
- Frontmatter values are YAML double-quoted; the envelope nonce is fresh on every response.
- nginx template builds the target from `$server_name` + raw `$request_uri` and requires a catch-all `default_server`.
- The secondary host's deploy script (operator deploy script, not published) restores the previous compose files from a snapshot on rollback and re-runs all checks.
