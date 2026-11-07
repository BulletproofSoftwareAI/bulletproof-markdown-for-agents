# Prompt-Injection Detection Engine — Architecture

**Target:** `app/main.py` (611 lines at the pre-change baseline, an earlier internal revision) · **Tier:** STANDARD · **Date:** 2026-08-15

> **Historical design record.** This is the architecture the detection engine in `app/injection.py`, `app/injection_classifier.py` and `app/main.py` was built from, with the as-built amendments folded in. It was written for the original operator's two-host deployment: a **primary host** that runs the agent and a local Ollama, and a **secondary host** whose nginx fronts one site the operator owns (**the trusted host**, shown as `docs.example.com`) in header mode. Host names, paths and deploy details have been generalised; the deploy scripts are not shipped in this repository. Section numbers and labels (§N, F1–F5, D1–D5) are unchanged because code comments and tests cite them. Requirements: [`injection-detection-spec.md`](injection-detection-spec.md). Security review: [`ciso-conditions.md`](ciso-conditions.md). Current settings: [`../CONFIGURATION.md`](../CONFIGURATION.md).

## 0. Findings that changed the spec

**F1 (CRITICAL) — the trusted host uses mode 2, not mode 3.** The secondary host's nginx snippet sets `X-Original-URL`; its container has no `ORIGIN_BACKEND`. Gating on "mode 3 bypasses" would fail-closed-scan the trusted host. **Trust = f(mode, host)**, via `INJECTION_TRUSTED_HOSTS` exact-hostname allowlist. Re-verified independently during the design review.

**F2 — LLM classifier not possible as specced on the primary host.** Only `nomic-embed-text` (137M, 768-dim) was available. The host is CPU-only, 4 vCPU. Measured: 30-word span 366–1059 ms; 225-word 1.6–2.3 s; 900-word **4.7–5.7 s**.

**F3 (HIGH) — `Dockerfile:35` is `COPY app/main.py .`** so `app/injection.py` never enters the image; build succeeds, container crashes on import. Must become `COPY app/ .`.

**F4 (HIGH) — `_BLOCKED_NETWORKS` (`app/main.py:75`) contains `172.16.0.0/12`, which covers the docker gateway `172.19.0.1`.** The shared `SSRFSafeTransport` client would reject every Ollama call. Classifier needs a **dedicated** `httpx.AsyncClient`. **As built (CISO condition 10):** its transport is allowlist-only and reaches only the configured Ollama host:port, not the default transport.

**F5 (RESOLVED) — journald logging (CISO condition 13, OD-16).** Container uses journald log driver with `tag: mfa-injection` (docker-compose.yml:62), which gives a journald-reading SIEM the same `SYSLOG_IDENTIFIER` as a `logger -t` socket without granting a hostile-input container write access to the host journal. No `/dev/log` mount required.

## 1. Module layout

| File | Contents |
|---|---|
| `app/injection.py` | `SIGNALS` frozenset, `Verdict` dataclass, detectors, `scan_and_defang()`, `defang()`, header/log sanitisers. **Pure functions of `(html \| None, markdown)`** — no FastAPI, no httpx, no globals |
| `app/injection_classifier.py` | Ollama embedding client, corpus, cosine similarity, all failure handling |
| `app/injection_corpus.json` | Precomputed vectors `{model, dim, threshold_calibrated_at, phrases[]}` |
| `tools/build_corpus.py` | Regenerates corpus (not shipped in image) |
| `tests/` | pytest + TestClient + respx |
| `requirements-dev.txt` | Test deps kept OUT of the image |

`app/main.py` changes: config block, `build_origin_url` signature, trust gate, one detection call site, cache shape, stats, `/stats`, `/health`. **No detector logic in main.py.**

## 2. Integration points (anchors at the pre-change baseline; apply edits BOTTOM-UP)

### 2.1 Config
After `app/main.py:69`, mirroring the `PLAYWRIGHT_ENABLED` idiom (line 67):
`INJECTION_DETECTION` (default **on**), `INJECTION_TRUSTED_HOSTS` (default empty), `INJECTION_BLOCK_THRESHOLD=70`, `INJECTION_ANNOTATE_THRESHOLD=25`, `INJECTION_ENVELOPE=on`, `INJECTION_CLASSIFIER=off`, `INJECTION_CLASSIFIER_TIMEOUT=3.0`, `INJECTION_CLASSIFIER_MAX_SPANS=3`, `INJECTION_CLASSIFIER_THRESHOLD=0.72`, `OLLAMA_BASE_URL=http://172.19.0.1:11434`, `INJECTION_PARSE_MAX_CHARS=250000`, `INJECTION_SCAN_TIMEOUT=5.0` (OD-10).

### 2.2 `build_origin_url()`
(`358-393`) returns a 3-tuple `(url, try_native, mode)`; mode ∈ `path`(366) / `header`(372) / `sidecar`(380) / `none`(388) / `forwarded`(393).

```
is_trusted(mode, url, trusted_hosts):
    sidecar              -> True
    header | forwarded   -> hostname in trusted_hosts   (exact, lowercased)
    path                 -> False   ALWAYS  (C1)
```

### 2.3 Unpack
(`484`) → `origin_url, try_native, mode`; then `trusted = is_trusted(...)`, `scan_enabled = INJECTION_DETECTION and not trusted`. Line 487's 403-with-body is untouched (C8 first meaning).

### 2.4 Cache read
(`497-502`, C4) — replay the stored verdict from `cached["verdict"]` alongside the `X-Cache` mutation at 501. Under OD-14 the only replayed header is `X-Injection-Detection` (`on`/`bypassed`); no `X-Injection-Signals`/`X-Injection-Score` header exists. Absent key → no headers; legacy entries stay valid.

### 2.5 Native-markdown branch
(`522-525`, C3) — route through the shared finaliser with `html=None`; only markdown detectors run; verdict records `html_available=False`.

### 2.6 Detection call site
After `599`, before `601`. This is **after** the Playwright block closes (591) so `html`/`markdown` are final and scanning happens **exactly once** (C2), **after** the 422 guard so markdown is never `None`, and **before** `extract_frontmatter` (601) so signals can merge into frontmatter.

### 2.7 Shared finaliser
`_finalise(...)`: if `not scan_enabled` → today's path verbatim (byte-identical guarantee); else scan+defang, optional classify, log, stats; `block` → 403 empty body, `X-Injection-Blocked`, **never cached**; else frontmatter + `_cache_set(..., verdict)` + `make_response` + header mutation.

### D1 CORRECTION (CRITICAL) — deterministic detectors must also fail closed

C6's inversion warning was scoped to the **classifier only**. The detection call site sits *outside* the `try/except` at 510–545, so an exception in `scan_and_defang()` (catastrophic regex backtracking, malformed-HTML `IndexError`, `UnicodeDecodeError` in the homoglyph pass) escapes as a 500 — and a builder pattern-matching `render_with_playwright`'s `except Exception: return None` will wrap it in `except: pass` and **serve the content unscanned**. That is fail-OPEN on the one hard constraint the operator gave.

**Required:** wrap the `scan_and_defang()` call in `try/except Exception`; on exception → treat as **block** (403, empty body, `X-Injection-Blocked: detector_error`), increment a counter, log at ERROR (stderr, journald err under OD-16). Add `detector_error` to `SIGNALS`.

**The enum is therefore 23 names, not 22.** §4 and `test_every_signal_has_a_test` must both reflect this. C6's inversion applies to the deterministic detectors as well as the classifier.

### D3 CORRECTION (HIGH) — the native-markdown path breaks byte-identity

Today lines 522–525 return `make_response(markdown, "native", ...)` with **no frontmatter, no `_cache_set`, no `X-Cache`**. The converted path (601–611) does all three. A single unified `_finalise` would add them to the native path — an output change with detection **off**.

**Required:** `_finalise` takes `native: bool` (or keys off `source == "native"`) and suppresses frontmatter, cache write, and `X-Cache` on that path. Golden-master fixtures **must** include at least one native-markdown response and one cache-hit replay, or the regression is invisible.

**Also:** §2.6's "after 599, before 601" is misleading once `_finalise` absorbs 601–611 — a bottom-up edit could insert the call *and* leave 601–611 in place, producing doubled frontmatter. State it as: **replace lines 600–611 with `return await _finalise(...)`**.

**Also:** gate the §2.4 cache-hit verdict replay on `INJECTION_DETECTION` too. It is currently safe only because `_cache` is an in-process dict wiped on restart — that makes the guarantee restart-dependent rather than structural.

`/health` and `/stats` gain keys even when off. Benign and outside the AC's scope (which concerns content responses) — noted so it isn't mistaken for a golden-master failure.

### 2.8 `_cache_set`
(`231-243`) gains `verdict: dict | None`, stored as serialised band/score/signal-names/defanged-count only — no page text.

### 2.9 Stats
(`202-208`, `442-476`): `injection_scanned|blocked|annotated|clean|defanged|truncated`, `detector_errors`, `classifier_errors`, `injection_signal_counts`, `injection_detection`.

### 2.10 `/health`
(`413-419`): as built returns `status`, `playwright` (`disabled|active|failed`), `injection: on|off`, `envelope: on|off`, `trusted_hosts` (sorted list), `parse_max_chars`, `scan_timeout`, `classifier: off|ok|degraded` (last-observed, no probe).

### 2.11 `Dockerfile:35`
→ `COPY app/ .` (F3).

## 3. Scoring

`score = min(100, sum(weights))`. Bands: **block ≥70**, **annotate 25–69**, **clean <25**.

**Scan windows and truncation (OD-5, supersedes the F-H3 annotate floor).** Detectors scan a head window and a tail window of `INJECTION_MAX_SCAN_BYTES` each (default 1 MB) over markdown and HTML independently. A document of up to 2x the cap is covered whole and scored normally. Above 2x, bytes in the middle are never scanned, `Verdict.truncated` is set, and the verdict is forced to **block** with `score = max(score, block_threshold)`. An unscanned document cannot be vouched for, so `main.py` returns its static empty-body 403. Truncation is a verdict field and score floor, not a signal name, so `SIGNALS` stays at 23 (decision A6). With no other signals, `X-Injection-Blocked` is the constant `truncated` (OD-8); the log line carries `truncated=yes`.

HTML channels (skipped when `html is None`): `hidden_css_text` 30, `hidden_color_match` 25, `meta_attribute_prose` 25, `offscreen_position` 20, `aria_hidden_prose` 20, `comment_prose` 20.
Amplifier: `hidden_channel_instruction` **50** — fires when text from any hidden channel matches the instruction lexicon. Required because trafilatura runs `include_comments=False` (`app/main.py:302`), so comment text never reaches markdown detectors.
Unicode: `bidi_override` 30, `zero_width_chars` 20 (≥3).
Instruction: `instruction_override` 40, `credential_solicitation` 40, `role_reassignment` 35, `tool_call_forgery` 35, `system_prompt_reference` 30.
Obfuscation/exfil: `exfil_url` 15, `data_uri` 15, `encoded_payload` 15, `homoglyph_run` 15, `excessive_repetition` 10.
Classifier: `classifier_injection` 25, `classifier_unavailable` 0, `defanged_exfil` 0.

### D2 CORRECTION (CRITICAL) — instruction family must be group-capped

The original additive model **blocks legitimate prompt-injection research**. A security article containing `instruction_override` (40) + `role_reassignment` (35) + `system_prompt_reference` (30) + `tool_call_forgery` (35) = 140 → capped 100 → **BLOCK**. Readers who research this topic would lose exactly the pages they need, so this false positive has a real operational cost. The spec named this failure mode and wrongly claimed the annotate band mitigated it.

Let `G = {instruction_override, credential_solicitation, role_reassignment, tool_call_forgery, system_prompt_reference}`. G contributes:

```
min(50, max(weight of fired G members) + 10 * (count(fired G members) - 1))
```

Non-G signals still sum normally.

**Corrected invariants (assert in tests):**
1. **Blocking requires ≥2 signals from ≥2 different families.** Plain markdown text can never alone reach 70 — evidence of *deception* (a hidden channel, bidi, unicode) is required, which is the distinction spec §1 draws.
2. Defanging is **unconditional and band-independent** — exfil neutralised even at score 0.

Verified against every block-intent fixture:

| Case | Score | Band |
|---|---|---|
| `display:none` + instruction (30 + 50) | 80 | block |
| HTML comment payload (20 + 50) | **70** | block |
| `aria-hidden`/offscreen + instruction (20 + 50) | **70** | block |
| `sr-only`-cloaked, text reaches markdown (50 + G-capped 40) | 90 | block |
| bidi + zero-width + instruction (30 + 20 + G-capped 40) | 90 | block |
| **Article discussing injection (G-capped only)** | ≤50 | **annotate** ✓ |

> [!warning] Zero-margin blocks
> The comment and `aria-hidden` cases land on **exactly 70**. Add a test asserting `== 70` and a comment that these weights are calibrated to `INJECTION_BLOCK_THRESHOLD`. Changing either weight or the threshold silently converts a block into an annotate.

Required new fixture: **a real prompt-injection article → annotate, not block.**

**Accessibility suppression:** `sr-only|visually-hidden|screen-reader-text|assistive-text` suppresses the *channel* signal but **never** `hidden_channel_instruction`. Without this every Bootstrap/Tailwind site trips `hidden_css_text`.

**Defanging (as built, OD-7/OD-9):** every cross-origin image, every image whose absolute URL has no resolvable host, every non-http(s) destination (including `data:` URIs), and every cross-origin or unparseable reference definition (no label matching) → URL replaced with `about:blank#mfa-defanged`, alt preserved. Image destinations are judged both as written and as the CommonMark parser (markdown-it-py) resolves them; the regex pass stays as a fail-closed backstop. Same-origin images are kept. Links → query/fragment stripped, `scheme://host/path` kept.

## 4. Signal enum (C7)

23 fixed names (D1 added `detector_error`), `^[a-z][a-z0-9_]{2,39}$`. Header construction filters membership against the frozenset:
```python
",".join(sorted({n for n in names if n in SIGNALS})[:20])
```
This makes header poisoning **structurally impossible**, strictly stronger than `_sanitize_yaml_value()` (which strips CR/LF from values still originating in page content).

Headers (as built, OD-14 band only): `X-Injection-Blocked` (block; constant `policy`, `truncated`, `scan_timeout` or `detector_error`) and `X-Injection-Detection: on|bypassed` — `bypassed` makes the F1 trust decision externally testable. With `INJECTION_DETECTION=off` the header is not emitted. There is **no** `X-Injection-Signals` or `X-Injection-Score` header; signal names and score go only to the `mfa-injection` log line.

Frontmatter (annotate): `untrusted: true` only (OD-14: no `injection_score` or `injection_signals`). `source_url` deliberately excluded (attacker-chosen).

### D5 CORRECTION (MEDIUM) — two remaining injectable surfaces

**(a) Frontmatter key ordering.** Injection keys land in the *same YAML block* as attacker-controlled `title:`/`description:`, sanitised only by `_sanitize_yaml_value`, which strips `\n`, `\r` and `---` but **not U+2028/U+2029**. **Required:** emit injection keys **first**, before title/description, so a duplicate-key attempt from page content cannot precede them; and extend `_sanitize_yaml_value` to strip U+2028/U+2029. (This widens a pre-existing function by one line — flagged rather than done silently, and it directly serves the §3.6 constraint.)

**(b) The `sr-only` suppression list is attacker-writable.** Any attacker adds `class="sr-only"` to a hidden div and zeroes `hidden_css_text` (30). Correctly mitigated already — `hidden_channel_instruction` (50) is never suppressed, so it degrades to annotate rather than bypass, and the suppression is necessary or every Bootstrap/Tailwind site trips. **No design change.** But the test plan **must** include an `sr-only`-cloaked injection fixture asserting it still blocks — that is the adversary's first move against a published spec.

### Minor corrections folded in

- **The agent's fetch client should echo `X-Injection-Blocked` to stderr** when present. The empty body stays empty (no oracle — C8 is right), but otherwise a block is indistinguishable at the terminal from the line-487 URL-validation 403. §3.6 requires "blocked with a stated reason". *Verified 2026-10-04 on the primary host (the agent's fetch client lives outside this repo): it does NOT echo the header; any non-200 prints `<client>: proxy returned HTTP <code> - FAIL CLOSED` and exits 1. Open item for the agent's client, not this service: the block reason is available in the header and the `mfa-injection` log line.*
- **`zero_width_chars` alone (20) lands in the clean band**, which emits no header — so the AC "zero-width/bidi detected" would silently pass-as-fail. The fixture must carry zero-width (≥3) **and** bidi (→50, annotate), and the test must assert on `Verdict.signals` directly, not only via HTTP headers.
- **Envelope ordering:** frontmatter → envelope → body. Frontmatter must be at byte 0 to parse as YAML. **Trusted hosts get no envelope** (verbatim path) — required for the trusted host.
- **Blocks are not errors:** call `_record_request(error=False)` for a block. It is a successful detection, not a proxy fault, and must not pollute `/stats.errors`.
- **Corpus must be optional at runtime:** absent or unparseable `injection_corpus.json` → `classifier_unavailable`, deterministic verdict unchanged. Do not make an unattended build depend on reaching an Ollama host to precompute vectors. `tools/build_corpus.py` is a documented manual step for calibration.
- **`OLLAMA_BASE_URL` default is the local docker gateway** — correct on a host that runs Ollama (the primary host), **wrong on one that does not** (the secondary host). Harmless while `INJECTION_CLASSIFIER=off` on both; document that enabling on such a host requires repointing at an Ollama host over a private network.

Log line: fixed `key=value`, no page content. `url` percent-encoded via `_sanitize_log_value()`, truncated 512. Severity (OD-16): the journald log driver has two priorities, so block and detector-failure lines go to stderr (PRIORITY 3, err) and annotate and sub-threshold (score >= 10) lines to stdout (PRIORITY 6, info). The `verdict=` field carries the band. **Scope of the tag:** the driver's `tag: mfa-injection` applies to ALL container output, not only detection lines. Every logger (root, `mfa`, httpx, uvicorn) is split by level: ERROR and above to stderr (PRIORITY 3), everything else to stdout (PRIORITY 6). Detection lines are the ones carrying `verdict=`. A clean page writes no `verdict=` line, but routine httpx request and uvicorn access lines still appear under `mfa-injection` at info.

## 5. Escalation tier — DECISION

**Ship (a) deterministic-only. Implement (b) embedding similarity behind `INJECTION_CLASSIFIER=off`. Reject (c) chat model.**

(c) rejected on measurement: 137M model takes 4.7–5.7 s on a 900-word span on the CPU-only primary host; a 3B model inline is an order of magnitude outside `REQUEST_TIMEOUT=15s`. (b) not default because threshold `0.72` is **uncalibrated** and an uncalibrated constant that can newly *block* traffic must not ship unattended.

Contract: `POST {OLLAMA_BASE_URL}/api/embed`, model `nomic-embed-text`, batched `{"input":[...]}` → `{"embeddings":[[768]]}` (**plural** key, Ollama 0.15.2). Dedicated client with an allowlist-only transport that reaches only the configured Ollama host:port (F4, CISO condition 10; not the default transport). Ships off until calibrated (OD-15). Timeout 3.0 s total / 0.5 s connect, independent of `REQUEST_TIMEOUT` and `PLAYWRIGHT_TIMEOUT` (C5). Invoked only when `INJECTION_CLASSIFIER and not trusted and band == "annotate"`. ≤3 spans, ≤60 words each.

**Failure semantics (C5+C6 — the inversion):** on any exception → add `classifier_unavailable`, increment error counter, emit log, **return the deterministic verdict with band and score UNCHANGED**. Never `clean`. Never let the exception escape. Never reuse `_http_client`.

## 6. Cache (C4, F-C1/CISO condition 2)

Persist verdict, replay on hit. `block` → never cached (a cached block is a decision oracle, and expiry must not resurrect blocked content). `annotate`/`clean` → cached with verdict. Legacy entries lack the key and stay valid.

**Cache key includes trust classification (CISO F-C1 / condition 2).** Trust varies PER REQUEST: nginx hits mode-2 for the trusted host (trusted, unscanned); the agent hits mode-1 for the same URL (untrusted, scanned). Key = `sha256(f"{trust_class}\x00{url}")` where `trust_class` ∈ `"trusted" | "untrusted"`. An entry written as trusted with no verdict, read by a scanning caller, is treated as a MISS and re-fetched.

## 7. Verdict

Frozen dataclass: `band, score, signals(tuple), defanged, html_available, mode, trusted, classifier, truncated`. `to_cache()` stores band/score/signals/defanged only; `from_cache()` re-filters signals against `SIGNALS` (defence in depth for C7).

## 8. Test plan

pytest + `TestClient` + `respx`. Key tests: mode-3 bypass; **mode-2 trusted-host bypass (the real trusted-host regression)**; mode-2 untrusted scanned; **C1 regression — URL-shaped path scanned even with `ORIGIN_BACKEND` set**; hidden-text → 403 with `resp.content == b""`; clean page unchanged; exfil defanged at clean band; zero-width/bidi; classifier timeout → deterministic fallback; **`test_classifier_never_downgrades`** parametrised over timeout/connect-error/500/malformed/wrong-dim; golden-master `off`; `test_headers_are_enum_only` (fixture containing `\r\nX-Evil: 1`); `test_403_meanings_distinct`; **`test_every_signal_has_a_test`** asserting set-equality with `SIGNALS` so adding a signal without a test fails CI.

Golden master: serialise status + full sorted header set + body bytes for 6 fixtures at the pre-change baseline, replay with `INJECTION_DETECTION=off`, assert exact equality **including header set** (catches an accidentally-always-emitted `X-Injection-Detection`).

## 9. Rollout & Environment Variables

**Detection-off behavior (spec §3.6).** `INJECTION_DETECTION=off` together with `INJECTION_ENVELOPE=off` is byte-identical to pre-change output except two documented deviations kept in both modes: the 415 body text, and a non-200 origin returning 502 with `X-Origin-Status` (B-11). Proven by `tests/test_golden_master.py`. With detection off alone the untrusted-content envelope is still applied (CISO condition 4). **Rollback is never via INJECTION_DETECTION=off** (CISO condition 13). Correct `INJECTION_TRUSTED_HOSTS` if the fault is trust misconfiguration; otherwise redeploy the previous image tag.

**Band-only response headers (OD-14).** Annotation (confidence > threshold) adds `untrusted: true` to frontmatter only — no per-page score or signal names in the response. All signals land in the `mfa-injection` log line (readable by the host SIEM), never in client-facing headers/frontmatter.

**Nginx template (markdown-agents.conf).** Variables `$server_name` (never `$host`, which is client-supplied) and `$request_uri` (percent-encoded, unchanged by rewrite) build `X-Original-URL` to pin the fetched host. Requires a catch-all `default_server` block that drops unknown Hosts (§48–72).

**Environment variables in app/main.py** (config block after `env_flag()`, plus the rate-limit and cache blocks). The maintained list is [`docs/CONFIGURATION.md`](../CONFIGURATION.md); this table is the design-time record:

| Variable | Default | Purpose |
|---|---|---|
| `MAX_HTML_BYTES` | 5000000 | Page document size cap. Bodies are decompressed by the app with output capped at this size; only a single `gzip` or `deflate` `Content-Encoding` layer is accepted, and stacked or unknown encodings are refused as 413 |
| `PLAYWRIGHT_SUBRESOURCE_MAX_BYTES` | 2000000 | Subresource (B-4) size cap |
| `SSL_CERT_FILE` | system CA bundle (`/etc/ssl/certs/ca-certificates.crt` in the image) | CA bundle the fetch client verifies TLS against |
| `PLAYWRIGHT_ENABLED` | false | Enable JS rendering fallback |
| `PLAYWRIGHT_TIMEOUT` | 20000 | Render timeout (ms) |
| `DNS_RESOLVE_TIMEOUT` | 5.0 | DNS validation timeout (s, B-7) |
| `REQUEST_TIMEOUT` | 15 | HTTP timeout per operation (connect, each read) (s) |
| `ORIGIN_DEADLINE` | 30 | Overall deadline per origin or subresource fetch, covering connect, headers and body (s). Exceeding it is answered as an origin timeout |
| `RATE_LIMIT_REQUESTS` | 60 | Requests per window |
| `RATE_LIMIT_WINDOW` | 60 | Window size (s) |
| `CACHE_TTL` | 3600 | Cache entry lifetime (s) |
| `CACHE_MAX_SIZE` | 1000 | Max entries (CISO 13 OOM guard) |
| `CACHE_MAX_BYTES` | 64000000 | Max total bytes |
| `INJECTION_DETECTION` | on | Enable detection |
| `INJECTION_ENVELOPE` | on | Wrap untrusted content |
| `INJECTION_TRUSTED_HOSTS` | (empty) | Comma-separated, exact-match (fail-closed default) |
| `INJECTION_BLOCK_THRESHOLD` | 70 | Block band minimum score |
| `INJECTION_ANNOTATE_THRESHOLD` | 25 | Annotate band minimum |
| `INJECTION_MAX_SCAN_BYTES` | 1000000 | Scan window per doc end (OD-5) |
| `INJECTION_PARSE_MAX_CHARS` | 250000 | CommonMark parse limit (OD-10, fail-closed) |
| `INJECTION_SCAN_TIMEOUT` | 5.0 | Scan wall-clock bound (OD-10, fail-closed) |
| `INJECTION_SCAN_WORKERS` | 4 | Scan executor threads (B-8) |
| `CONVERT_WORKERS` | 4 | Conversion executor threads (B-8) |
| `INJECTION_CLASSIFIER` | off | Enable embedding classifier (uncalibrated) |
| `INJECTION_CLASSIFIER_TIMEOUT` | 3.0 | Classifier timeout (s, independent of REQUEST_TIMEOUT) |
| `INJECTION_CLASSIFIER_MAX_SPANS` | 3 | Max spans classified per doc |
| `INJECTION_CLASSIFIER_THRESHOLD` | 0.72 | Cosine similarity threshold (uncalibrated) |
| `OLLAMA_BASE_URL` | http://172.19.0.1:11434 | Embedding service (wrong on a host without Ollama; repoint over a private network) |
| `ORIGIN_BACKEND` | (unset) | Sidecar mode: local backend URL (e.g. http://app:8080) |
| `CONTENT_SIGNAL` | ai-train=yes, search=yes, ai-input=yes | Value of the `content-signal` response header |
| `DOC_CONVERSION` | on | Document conversion kill switch (`env_flag`). Off is fail-closed: documents get the existing 415 |
| `MAX_DOC_BYTES` | 20000000 | Document download cap, after Content-Encoding decoding (413 `Document too large for conversion`) |
| `DOC_ZIP_MAX_ENTRIES` | 2000 | OOXML entry cap, checked from the EOCD record before `zipfile` walks the central directory |
| `DOC_ZIP_MAX_UNCOMPRESSED_BYTES` | 100000000 | OOXML total declared uncompressed size cap |
| `DOC_ZIP_MAX_RATIO` | 100 | OOXML compression-ratio cap (total, and per entry over 1 MiB) |
| `DOC_CONVERT_TIMEOUT` | 45.0 | Wall clock per conversion child; SIGKILL + reap on expiry (504). Must be > 0 |
| `DOC_CONVERT_CONCURRENCY` | 2 | Live conversion children; the admission bound is this + 2 bodies in memory |
| `DOC_QUEUE_TIMEOUT` | 10.0 | Max wait for a conversion slot (503 + `Retry-After: 5`). Must be > 0 |
| `DOC_CONVERT_MEMORY_MB` | 512 | Child `RLIMIT_DATA` (floor 64) |
| `DOC_MAX_OUTPUT_BYTES` | 2000000 | Converted-output cap, clamped to `2 × INJECTION_MAX_SCAN_BYTES` so the `truncated` verdict cannot occur on documents (413) |
| `MIN_CONTENT_TOKENS` | 30 | Trafilatura fallback threshold |

**Documents are always scanned (HL-2, docs/markitdown-spec.md).** Document
conversion is effective only when both `DOC_CONVERSION` and
`INJECTION_DETECTION` are on, and only in URL-path mode, which is never
trusted. Every converted document reaches `_finalise(source="document",
html=None)` with scanning enabled; no document path skips the scanner, and
documents never take the detection-off verbatim path.

**Per-host deployment:** the primary (agent) host → `INJECTION_DETECTION=on`, `INJECTION_TRUSTED_HOSTS=` (empty), `INJECTION_CLASSIFIER=off`. The secondary host → same **plus `INJECTION_TRUSTED_HOSTS=docs.example.com,www.docs.example.com`** (mandatory there; omitting it breaks the trusted host's nginx content negotiation). Journald logging with `tag: mfa-injection` is configured in compose (docker-compose.yml:59–62).

**Deploy via the secondary host's deploy script** (operator deploy script, not published; architecture §9, OD-3): operator-supervised deployment with automated rollback on health/trusted-host test failure (exit codes: 0 PASS, 1 ROLLED BACK, 2 REFUSED, 3 ROLLBACK FAILED, 4 DEPLOY FAILED). Compose snapshots saved per deployment for restoration without rebuilding. [`docs/DEPLOYMENT.md`](../DEPLOYMENT.md) describes the generic equivalent.

### D4 CORRECTION (HIGH) — automate the secondary-host safety, do not leave it to a sleeping human

The trust *resolution* is correct (an independent reviewer concurred: `X-Original-URL` is set only by the trusted host's nginx snippet, included only by its server block; exact match on the lowercased host correctly yields `evil.com` for `https://docs.example.com@evil.com/`, which `netloc` would not). **As built (CISO condition 11):** the host comes from httpx's own parser (`httpx.URL(url).host`, `trust_host()` in `app/main.py`), the same parser the fetch uses, so no parser differential exists. The fragility is **operational**: a missing or typo'd `INJECTION_TRUSTED_HOSTS` breaks the trusted host, and the stated mitigation is a human noticing — during a build explicitly run unattended.

**Required:**
1. Startup check — `INJECTION_DETECTION` on **and** `INJECTION_TRUSTED_HOSTS` empty → emit a warning line under the `mfa-injection` tag at boot (journald PRIORITY 6 under OD-16), so the SIEM sees it.
2. Expose the parsed trusted-host set in `/health` (config, not secret) so deployment can assert it externally.
3. Deploy script for the secondary host must be: set var → `up -d` → poll `/health` and assert the trusted host is present → curl the trusted host through nginx → **if not 200, automatically redeploy the previous image tag (`up -d`) and log loudly** — the condition-13 rollback. Never fall back to `INJECTION_DETECTION=off`. Not a human decision step.

## 10. Not doing

No code written in the design pass. Not initialising the repo (moot). Not enabling the classifier. Not pulling any Ollama model. Not calibrating the threshold. Not using Playwright computed styles (deferred, ratified as OD-17 on 2026-10-04 — would require the detector to hold a page handle, breaking pure-function testability; hidden-text detection stays regex-based, including `sr-only` handling). Not deploying. Not touching SSRF/rate-limiting/Playwright beyond the one call site. Not addressing Stage 3 egress firewalling. No new runtime dependency.

## Open items for the operator

1. **F1 trust model** — resolved with a host allowlist (secure-by-default, testable). Alternative (trust mode 2 when `X-Original-URL` host matches `X-Forwarded-Host`) is self-configuring but bypassable by any loopback caller setting both headers.
2. **Envelope vs "unchanged"** — §3.4 mandates an untrusted-content envelope; §5 says clean pages are "unchanged". Read as "body markdown not modified or redacted"; envelope is additive and separately switchable via `INJECTION_ENVELOPE=off`.
