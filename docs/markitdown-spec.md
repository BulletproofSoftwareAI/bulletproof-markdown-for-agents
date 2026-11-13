---
title: markdown-for-agents — MarkItDown document conversion (PDF, DOCX, PPTX, XLSX)
project: markdown-for-agents
type: spec
status: draft
date: 2026-10-04
tags: [markdown-for-agents, markitdown, security, ssrf, prompt-injection]
repo_path: docs/markitdown-spec.md
---

# MarkItDown Integration — Implementation Spec

> **Historical design record.** This is the implementation spec the document-conversion feature was built against. Sections 9.4 and 13 describe the original operator's two-host rollout; the host-specific deploy scripts and tests they mention (`tools/deploy_*.sh`, `tests/test_deploy_*.py`, `docs/deploy-evidence/`) are not shipped in this repository.

**Workflow:** document-conversion design (STANDARD tier), architecture phase.
**Decision:** operator, 2026-10-01: integrate microsoft/markitdown (MIT, v0.1.8) into this service, behind the existing SSRF guards, built through the project's design-review workflow.
**Original request (verbatim):** "Integrate Microsoft MarkItDown so markdown-for-agents converts document URLs (PDF, DOCX, PPTX, XLSX) behind the existing SSRF guards and injection detection [operator decision, 2026-10-01]".
**Inputs:**
- `docs/markitdown-codebase-analysis.md` (internal design note, not published), the validated Phase 0 analysis. Its §8 risks are each closed below.
- [`docs/design/injection-detection-spec.md`](design/injection-detection-spec.md) and [`docs/design/injection-detection-architecture.md`](design/injection-detection-architecture.md), which hold the response contract and headers.
- [`docs/design/ciso-conditions.md`](design/ciso-conditions.md).

> **Design notes.** This spec was written inside a private repository. The three injection-detection design notes it cites are published, scrubbed of host-specific detail, under [`docs/design/`](design/); they are referred to below by their original `docs/<name>.md` paths. Three files it cites are not part of this open-source tree. In one line each:
> - *markitdown-codebase-analysis* (internal design note, not published): the Phase 0 survey of `app/main.py`; its risks are restated and closed in this spec.
> - *the secondary host's deploy script* and its test (operator deploy script, not published): a host-specific deploy script with health and selftest checks. §9.4 describes those checks; the script is not needed to run the service.
>
> Code comments that cite "CISO condition N", "architecture §N" or "Dn", or a bare "spec §N" in the injection-detection code, point to those published notes; see "Design references in code comments" in the README.

**Citations:**
- `app/main.py` line numbers are at an earlier internal revision and were re-verified for this spec.
- markitdown line numbers are from the 0.1.8 wheel source unpacked during the Phase 0 dry run.

> [!important] Decisions are pre-filled with the Recommended option
> This spec is written as if every Recommended option in §13 is accepted, so a builder can implement it as-is. Each decision in §13 states exactly which sections change if the operator picks a different option.

---

## 1. Intent

| | |
|---|---|
| **Intent** | Let the agent read PDF, DOCX, PPTX and XLSX documents through the same chokepoint it uses for web pages. Document bytes are fetched only by the existing pinned, SSRF-guarded client. They are converted in a disposable, resource-bounded process, and the output passes through the same injection scan and envelope as HTML. |
| **Success looks like** | The agent's fetch client, given `https://example.org/report.pdf`, returns envelope-wrapped markdown of the report with `x-markdown-source: document`. A hostile document is blocked (403, empty body) or annotated (`untrusted: true`) exactly as a hostile page would be. A zip bomb, a hung parser or a 300 MB PDF costs the service a bounded amount of memory and time and returns a static error. `/stats` shows what happened. |
| **Failure looks like** | (a) markitdown makes its own network request. (b) Converted text reaches the agent unscanned. (c) A parser hang or decompression bomb takes down the container, and with it the agent's only web path. (d) Document metadata (author, title, comments) is placed in frontmatter outside the envelope. (e) the trusted host behaviour on the secondary host changes. |

### 1.1 Hard limits (non-negotiable; each one is a REQ)

- **HL-1. markitdown never fetches anything.**
  - Do not call `MarkItDown.convert`, `convert_uri`, `convert_url` or `convert_response`. Do not construct a `requests.Session`, which happens at `_markitdown.py:155-157` and is used at `:519`.
  - Conversion operates only on bytes that the existing `_http_client` fetched through `PinnedDNSBackend` and `SSRFSafeTransport` (`app/main.py:57-123, 439-455`).
  - The Phase 0 analysis (not the operator's request) recommended "convert_stream only". This spec goes one step narrower, for the reason in §5: it calls the single matching converter's `.convert(stream, stream_info)` directly. That is the same code `convert_stream` eventually reaches (`_markitdown.py:674`), without the guess loop.
- **HL-2. Injection detection runs on every document's output.**
  - Every converted document goes through `_finalise(..., scan_enabled=True)` (`app/main.py:1296`).
  - If scanning would not happen, documents are not converted at all and the existing 415 is returned. That covers `INJECTION_DETECTION=off` and any trusted mode.
  - No document bypass path exists.
- **HL-3. Fail closed.**
  - Every failure returns a static-body error and never content: type mismatch, oversize, zip-check failure, timeout, worker crash, rlimit kill, empty output, oversize output, scan timeout and detector error.
  - No exception from the document path escapes as a 500.
  - No error body or header echoes origin- or document-derived text (CISO condition 9).
- **HL-4. Conversion is killable.** It runs in a child process that is SIGKILLed when the wall clock runs out and is reaped. It is bounded by rlimits and limited by a concurrency semaphore.
- **HL-5. Only four types.** PDF, DOCX, PPTX and XLSX. Everything else, including XLS, DOCM, XLSM, PPTM, ZIP, EPUB, images and audio, keeps today's 415.

### 1.2 Non-goals

- No new endpoints. `/<url>` and `/md?url=` gain document support; `/health` and `/stats` gain keys.
- No formats beyond the four, no OCR of scanned PDFs, and no image extraction or captioning.
- No LLM, no Azure Document Intelligence, no Content Understanding, no exiftool and no markitdown plugins.
- No document title or properties in frontmatter (§6).
- No change to modes 2, 3 or 4 (§7, OD-MID-3). No change to the trusted host on the secondary host.
- No new document-specific hidden-text detectors. They are a follow-on (OD-MID-5 option C).
- No change to HTML, native-markdown or Playwright behaviour, and no change to the golden master beyond §10.3.
- No separate arm64 lock. The lock is resolved for x86_64 Linux; it carries the hashes of every wheel of each pinned version, so it also installs on arm64 (macOS and Linux).

---

## 2. Request flow changes

### 2.1 New module layout

| File | Contents | Imports markitdown? |
|---|---|---|
| `app/documents.py` (new) | `KINDS` and media-type and extension maps, `document_kind()`, `verify_magic()`, `zip_precheck()`, `run_worker()`, the `DocOutcome` enum, and the constant error bodies. Pure functions plus one async subprocess runner. **No FastAPI, no httpx client.** | **No.** The parent process must never import markitdown. A test asserts `"markitdown" not in sys.modules` after importing `app.main`. |
| `app/doc_worker.py` (new) | The child-process entry point. It applies rlimits, imports the one converter, installs the audit hook, reads stdin, converts, and writes to stdout. It also has a `--selftest` mode (§4.3.5). | Yes, inside the child only. |
| `app/main.py` | The config block, a `_fetch_origin` signature change, the document branch in `convert`, the cache-hit scope rule, stats and `/health`. **No detection or conversion logic in main.py**, which is the house rule from architecture §1. | No |

`app/documents.py` and `app/doc_worker.py` use the dual import idiom already used for `injection` (`app/main.py:50-53`), so both the container layout (`/app` flattened) and the repo layout work. `Dockerfile:30` (`COPY app/ .`) already ships new files in `app/`, so no Dockerfile change is needed for them.

### 2.2 Flow (path mode, after this change)

```
convert() 1585
  build_origin_url 1589 ── mode == "path" (also /md?url= via md_query 1517-1535)
  trusted/scan_enabled 1609-1611
  doc_ok = DOCUMENTS_ENABLED and mode == "path" and scan_enabled        [NEW, after 1611]
  cache lookup 1613-1631 ── a "document" entry is a MISS when not doc_ok   [NEW rule, §8.1]
  _fetch_origin(..., doc_ok=doc_ok) 1642 (and 1677 with doc_ok=False)    [CHANGED, §2.3]
  native-markdown branch 1653-1671 (unchanged)
  exception mapping 1685-1700 (unchanged; _BodyTooLarge now has a document variant, §2.4)
  _revalidate_trust 1702 (unchanged; path mode is never trusted)
  non-200 → 502 1707-1711 (unchanged)
  ┌ document branch [NEW, inserted between 1711 and 1713] ───────────────┐
  │ kind = documents.document_kind(resp) if doc_ok else None              │
  │ if kind: return await _convert_document(...)   (§2.5)                 │
  └───────────────────────────────────────────────────────────────────────┘
  415 "Unsupported content type" 1713-1722 (unchanged text and status)
  trafilatura / Playwright / 422 / _finalise 1724-1789 (unchanged)
```

### 2.3 `_fetch_origin` read gate (`app/main.py:804-821`)

The current gate (815-818) reads a body only for a 200 with `text/html` in the type, or a type of exactly `text/markdown`, capped at `MAX_HTML_BYTES` (819).

**Change:**
- Add a keyword-only parameter `doc_ok: bool = False`.
- Inside the `async with client.stream(...)` block, after the status check and **before** the HTML test:

```python
if resp.status_code != 200:
    return resp, None
if doc_ok and documents.document_kind(resp) is not None:
    return resp, await _read_capped(resp, MAX_DOC_BYTES, too_large=_DocTooLarge)
if not ("text/html" in ct or _media_type(ct) == "text/markdown"):
    return resp, None
return resp, await _read_capped(resp, MAX_HTML_BYTES)
```

- `documents.document_kind(resp)` is the **same pure function** the branch in `convert` calls (§3), so the read decision and the branch decision cannot disagree.
- The document test comes **before** the HTML substring test. That way a type such as `application/octet-stream; x=text/html` on a `.pdf` path gets the document cap and the magic check, not the HTML path. The HTML path's own substring behaviour (1714) is otherwise untouched; it is out of scope.
- The call at 1642 (path mode) passes `doc_ok=doc_ok`. The call at 1677 (modes 2/3/4) passes nothing, so it defaults to `False` and its behaviour is byte-identical.
- The `ORIGIN_DEADLINE` wrapper (812) covers the larger document download unchanged. A slow 20 MB download past 30 s returns today's 504 "Origin timeout" (1694-1696).

### 2.4 `_read_capped` (`app/main.py:912-941`)

- Add a keyword-only `too_large: type[_BodyTooLarge] = _BodyTooLarge`. Every `raise _BodyTooLarge()` inside `_read_capped` and `_CappedDecoder` raises that class instead. `_CappedDecoder.__init__` gains the same parameter and stores it.
- New class: `class _DocTooLarge(_BodyTooLarge)`.
- In `convert`, add an `except _DocTooLarge:` clause **before** `except _BodyTooLarge:` (1685). It returns 413 with the constant body `"Document too large for conversion"`, records `error=True` and increments `doc_too_large`.
- Existing behaviour is unchanged:
  - A declared Content-Length over the cap is refused before any body byte is read (920-922).
  - Only one gzip or deflate layer is accepted (833-848).
  - Decompressed output is capped (851-909).
  - Stacked or unknown codings raise `_UndecodableBody`, which still means 413 "Page too large for conversion" for both HTML and documents. That body is unchanged; it is pre-existing. Accepted deliberately: it fails closed.
- Body-read decode failures on the document path are document outcomes (REQ-MID-018, so each gets a `doc` log line and a counter). `_read_document` converts them into `_DocReadFailed(kind, outcome)`, and `convert` answers it through `_doc_error`, keeping the pre-existing status and constant body:
  - `_UndecodableBody` (stacked or unknown Content-Encoding) becomes outcome `undecodable`: 413 `Page too large for conversion`, counter `doc_failed`.
  - `httpx.DecodingError` (a corrupt or truncated gzip/deflate body) becomes outcome `decode_failed`: 502 `Origin unreachable`, counter `doc_failed`.

### 2.5 The document branch: `_convert_document()` in `app/main.py`

It is inserted at line 1712, after the non-200 return (1707-1711) and **before** `content_type = ...` / the 415 (1713). The order of steps is binding:

| # | Step | On failure |
|---|---|---|
| 0 | Defensive: `if not scan_enabled:` log `outcome=detection_off` and return the **existing** 415 response object (1719-1722 body). Unreachable when `doc_ok` was computed correctly. It exists so that a future edit to `doc_ok` cannot create an unscanned path (HL-2). | 415 `Unsupported content type` |
| 1 | If `body is None` (defence in depth: the read gate and branch disagree), fail closed. | 415 `Unsupported content type` |
| 2 | `documents.verify_magic(kind, body)` (§3.3) | 415 `Unsupported content type` |
| 3 | For OOXML kinds: `await loop.run_in_executor(_zip_executor, functools.partial(documents.zip_precheck, kind, body, max_entries=..., ...))` (§4.2). `run_in_executor` takes no keyword arguments, so wrap the call in `partial` as `app/main.py:1290-1292` does | 413 `Document too large for conversion` or 415 `Unsupported content type` or 422 `Document could not be converted` (per §4.2 table) |
| 4 | Acquire `_doc_semaphore` within `DOC_QUEUE_TIMEOUT` | 503 `Document conversion busy`, header `Retry-After: 5` |
| 5 | `await documents.run_worker(kind, body, ...)` (§4.3). The semaphore is released in `finally`. | timeout: 504 `Document conversion timed out`; output over cap: 413 `Document too large for conversion`; any other worker failure: 422 `Document could not be converted` |
| 6 | `markdown = out.decode("utf-8", "replace")`. `if not markdown.strip():` return the **existing** 422 `Conversion produced no output` (mirrors 1771-1778, including `error=True`). | 422 |
| 7 | `return await _finalise(markdown=markdown, html=None, source="document", request=request, origin_url=origin_url, mode=mode, trusted=trusted, scan_enabled=scan_enabled, req_start=req_start)` | scan timeout: 403 `scan_timeout`; detector error: 403 `detector_error`; truncation cannot occur (§4.4) |

**Every step 0-6 failure:**
- calls `_record_request(..., cache_hit=False, error=True)`;
- increments its `doc_*` counter (§8.2);
- emits one document log line (§8.3);
- returns a `PlainTextResponse` with one of the constant bodies listed above.

**Catch-all:** the whole of steps 1-6 is wrapped in `try/except Exception`, which maps to 422 `Document could not be converted` and logs `outcome=internal_error` at ERROR. This mirrors D1: nothing escapes as a 500, and nothing degrades permissively.

**`_finalise` itself is NOT modified:**
- `native = source == "native"` (1311) is False for `"document"`, so the scanned path (1341-1418) caches, emits `X-Cache: MISS` and applies the envelope (1403) exactly as it does for `converted`.
- `build_frontmatter(None, verdict)` (746) emits only `untrusted: true` on annotate, because `extract_frontmatter_parts(None)` returns `{}` (717).
- `frontmatter_text` is `""` (1350).
- `page_host = trust_host(origin_url)` (1342) is the defang same-origin reference.

**The response contract is unchanged:**
- `make_response` (1255-1269) sets `x-markdown-tokens`, `x-markdown-source: document`, `content-signal`, `vary: accept` and `x-converted-by`.
- `_apply_injection_headers` (1450-1457) sets `X-Injection-Detection: on`.
- A block uses `_blocked_response` (1421-1447): 403, empty body, constant `X-Injection-Blocked`.

### 2.6 Status code summary (document path only)

| Condition | Status | Body (constant) | `/stats.errors` |
|---|---|---|---|
| Converted, clean or annotate | 200 | markdown | no |
| Injection block / scan timeout / detector error | 403 | empty, `X-Injection-Blocked` | no (blocks are not errors, architecture §4) |
| Type not allowed, magic mismatch, encrypted OOXML or bad compression method, missing main part, detection off | 415 | `Unsupported content type` | yes |
| Download over `MAX_DOC_BYTES`, zip pre-check size/entries/ratio, output over cap | 413 | `Document too large for conversion` | yes |
| Corrupt zip, converter exception, rlimit kill, worker crash | 422 | `Document could not be converted` | yes |
| Whitespace-only output | 422 | `Conversion produced no output` | yes |
| Stacked or unknown Content-Encoding (`undecodable`, §2.4) | 413 | `Page too large for conversion` | yes |
| Corrupt gzip/deflate body (`decode_failed`, §2.4) | 502 | `Origin unreachable` | yes |
| Semaphore not acquired in time | 503 | `Document conversion busy` + `Retry-After: 5` | yes |
| Worker wall-clock timeout | 504 | `Document conversion timed out` | yes |

The agent's fetch client fails closed on any non-200 (CISO condition 12, verified). An agent chat bridge consumes bodies, which is why every body is a constant.

---

## 3. Type detection policy

### 3.1 Allowlist (exact media type after `_media_type()`, `app/main.py:787-789`)

| Kind | Media type | Extension | Magic | OOXML main part |
|---|---|---|---|---|
| `pdf` | `application/pdf` | `.pdf` | `%PDF-` (see 3.3) | n/a |
| `docx` | `application/vnd.openxmlformats-officedocument.wordprocessingml.document` | `.docx` | `PK\x03\x04` | `word/document.xml` |
| `pptx` | `application/vnd.openxmlformats-officedocument.presentationml.presentation` | `.pptx` | `PK\x03\x04` | `ppt/presentation.xml` |
| `xlsx` | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` | `.xlsx` | `PK\x03\x04` | `xl/workbook.xml` |

The following are **not** on the allowlist and get 415: macro-enabled and template variants (`…macroEnabled…`, `.docm/.xlsm/.pptm/.dotx/.potx/.xltx`), legacy `application/msword`, `application/vnd.ms-excel` and `application/vnd.ms-powerpoint`, and `application/zip`.

### 3.2 `document_kind(resp) -> str | None` (pure; `app/documents.py`)

1. Take `media = _media_type(Content-Type)`. Duplicate the helper's three-line logic into `documents.py`, or move it there and import it back into main.
2. If `media` is one of the four allowlisted types, return that kind. **Content-Type wins.** The URL extension is not consulted, so a `docx` media type served at `/x.pdf` is kind `docx`, and the magic check then decides.
3. If `media` is `application/octet-stream`, `binary/octet-stream` or empty (no Content-Type), the type is **extension-led**:
   - a. Take the suffix of the last segment of the **final** URL path (`resp.url.path`, after redirects), lowercased, with the query ignored. If it is one of `.pdf/.docx/.pptx/.xlsx`, return that kind.
   - b. Otherwise parse `Content-Disposition` with a bounded regex. Header length is capped at 1024 characters; anything longer means no kind. The regex is `filename\*?=(?:[A-Za-z0-9_-]+'[^']*')?"?([^";\r\n]{1,255})"?`. Percent-decode the value and take the lowercased suffix after the last `.`. If it is one of the four, return that kind.
   - c. Otherwise return `None`.
4. Any other media type returns `None`.

When the result is `None`, the request falls through to today's 415 at 1713-1722, byte-identical.

**Magika is not used for type detection.** An octet-stream body with no recognisable extension gets 415. Guessing a type from content alone would accept files the origin never claimed were documents, which widens the surface for no the agent use case.

### 3.3 `verify_magic(kind, body) -> DocOutcome | None`

- **pdf**: strip leading `\x00\t\n\r\f ` from `body[:1024]`. The result must start with `b"%PDF-"`. Otherwise the outcome is `magic_mismatch`.
- **docx/pptx/xlsx**: `body[:4] == b"PK\x03\x04"`. Otherwise `magic_mismatch`. The main-part check that tells the three OOXML kinds apart happens in `zip_precheck` (§4.2), because it needs the central directory.

**Mismatches are never reclassified.** If the declared or extension-led kind and the bytes disagree, the result is 415. Examples: `application/pdf` with a `PK` body; a `.docx` URL whose zip holds `xl/workbook.xml`; an octet-stream `.pdf` whose body is HTML.

The parent builds the converter's `StreamInfo` **only from the kind's canonical constants** (`mimetype`, `extension` from the table). The origin's Content-Type string, URL and filename never reach markitdown.

---

## 4. Resource bounds

### 4.1 Environment variables (config block, `app/main.py:193-237`; parsed at import like the existing vars)

| Env var | Default | Parse | Reasoning |
|---|---|---|---|
| `DOC_CONVERSION` | `on` | `env_flag` (truthy set includes `on`, CISO condition 1) | Operator kill switch. Off means documents return today's 415. Switching it off is fail-closed and needs no operator authorisation, unlike `INJECTION_DETECTION=off` (condition 13). Effective value `DOCUMENTS_ENABLED = DOC_CONVERSION and INJECTION_DETECTION` (HL-2). |
| `MAX_DOC_BYTES` | `20000000` (20 MB) | `max(1, int)` | Download cap, decompressed. Typical papers and reports are 0.2-10 MB, and 20 MB covers almost all text-centric documents. Image-heavy decks beyond it get an honest 413. It is 4× `MAX_HTML_BYTES` because PDFs carry fonts and images that produce no text. At 20 MB the body plus one copy in the pipe plus the child's copy stays under 100 MB of transient parent and child memory. |
| `DOC_ZIP_MAX_ENTRIES` | `2000` | `max(1, int)` | Real DOCX and XLSX have 10-80 entries. A 200-slide PPTX with notes and media has about 1000. 2000 leaves headroom and bounds central-directory work. |
| `DOC_ZIP_MAX_UNCOMPRESSED_BYTES` | `100000000` (100 MB) | `max(1, int)` | Sum of declared `file_size`. It is 5× `MAX_DOC_BYTES`. openpyxl via pandas and mammoth materialise parts in memory, and `_xlsx_converter.py:80-90` can re-zip the entire workbook, so this is the early bound before the child's rlimit. |
| `DOC_ZIP_MAX_RATIO` | `100` | `max(1, int)` | OOXML XML deflates at about 5-30×, and repetitive `sharedStrings` up to about 50×. Bombs are 1000× or more. It applies to the total ratio and to each entry whose declared size is over 1 MiB. Small entries are exempt because tiny XML parts can legitimately exceed 100×. |
| `DOC_CONVERT_TIMEOUT` | `45.0` s (was 20.0; raised 2026-10-04, the operator) | `float`, must be finite and `> 0` (`inf`/`nan` refused at start) | Wall clock per child, including interpreter start and imports. A worst-case request then takes `ORIGIN_DEADLINE` 30 + `DOC_QUEUE_TIMEOUT` 10 + 45 + `INJECTION_SCAN_TIMEOUT` 5 = 90 s. The the primary host MID-C3 run returned 504 for both 15 MB public PDFs at 20 s, hence 45. the primary host is CPU-only and the container has 1.5 CPUs, so pdfplumber on a long form-heavy PDF can exceed this and gets an honest 504. `RLIMIT_CPU` is `ceil(timeout) + 5` soft and `+10` hard as a backstop (50 s soft, 55 s hard at 45.0). |
| `DOC_CONVERT_CONCURRENCY` | `2` | `max(1, int)` | `asyncio.Semaphore` size, created in `lifespan` (428). It bounds peak memory to about `2 × DOC_CONVERT_MEMORY_MB` and leaves CPU for the event loop and Chromium. It is tied to OD-MID-4. |
| `DOC_QUEUE_TIMEOUT` | `10.0` s | `float`, must be finite and `> 0` (`inf`/`nan` refused at start) | Maximum wait for a semaphore slot. Past it the response is 503 + `Retry-After: 5`, rather than an unbounded queue pinning sockets and downloaded bodies in memory. |
| `DOC_CONVERT_MEMORY_MB` | `512` | `max(64, int)` | `RLIMIT_DATA` for the child (§4.3.2). It must cover interpreter, numpy, pandas, pdfminer and onnxruntime imports plus conversion. **The builder measures the child's post-import `VmData` inside the built image** and records it in DEPLOYMENT.md. If that baseline plus all four fixture conversions does not fit in 512, the builder raises the default and records why. |
| `DOC_MAX_OUTPUT_BYTES` | `2000000` | `max(1, int)`, then **clamped** to `2 × INJECTION_MAX_SCAN_BYTES` | Output cap (§4.4). If the configured value exceeds the clamp, it is clamped and a startup warning is logged under `mfa-injection`. |

Every variable is added to `_log_startup_config()` (the function `lifespan` calls at 431) and to `docker-compose.yml` with its default and a one-line comment.

### 4.2 OOXML zip pre-check: `zip_precheck(kind, body, *, max_entries, max_uncompressed, max_ratio)`

It runs in its own `_zip_executor` (`DOC_PRECHECK_WORKERS` = 2 threads, created and shut down in `lifespan`; consensus C1). It is CPU-bounded and cheap, but on the shared `_convert_executor` hostile documents could occupy the threads HTML conversion depends on. It uses the stdlib only; the parent never imports markitdown. The checks run in this order, and the first failure wins:

| # | Check | Outcome → status |
|---|---|---|
| 1 | **EOCD, before `zipfile.ZipFile` walks the central directory** (consensus A1). Search the last 65,557 bytes backwards for `PK\x05\x06`.
(a) The LAST signature must be self-consistent, meaning `idx + 22 + comment_len == len(body)`, and it must be the ONLY self-consistent signature in the tail. Otherwise the result is `zip_corrupt`. A fake record planted in the archive comment would steer `zipfile._EndRecData`, which takes the last signature unchecked; this condition refuses that.
(b) A ZIP64 locator (`PK\x06\x07` 20 bytes before the record), or a saturated field (`0xFFFF` counts, `0xFFFFFFFF` size or offset), gives `zip_entries`. OOXML within these caps never needs ZIP64.
(c) Multi-disk fields, or entries-on-disk differing from total entries, give `zip_corrupt`.
(d) Total entries greater than `max_entries` gives `zip_entries`.
(e) CD size greater than `max_entries × (46 + 255)` gives `zip_entries`. zipfile parses the CD by byte size, not by count; an 18.8 MB CD behind a 2-entry EOCD cost 160 MB and about 5 s of parent CPU.
(f) CD size below `entries × 46`, or `cd_offset + cd_size != idx`, gives `zip_corrupt`. | 422 / 413 |
| 2 | `zipfile.ZipFile(io.BytesIO(body))` then `infolist()`. `BadZipFile`, `LargeZipFile` or `ValueError` gives `zip_corrupt`. If `len(infolist) > max_entries`, the result is `zip_entries`. | 422 / 413 |
| 3 | Any entry with `flag_bits & 0x1` (encrypted) gives `zip_encrypted`. | 415 |
| 4 | Any entry with `compress_type not in (ZIP_STORED, ZIP_DEFLATED)` gives `zip_method`. This removes bzip2 and lzma decompression surface. | 415 |
| 5 | Duplicate `filename` values give `zip_corrupt`, because duplicates create ambiguity between parsers. So do names that differ only in case (`len({n.lower() for n in names}) != len(names)`), because part names are case-insensitive (step 8) but zipfile lookups are not. | 422 |
| 6 | If `sum(file_size) > max_uncompressed`, the result is `zip_uncompressed`. | 413 |
| 7 | If `sum(file_size) / max(1, sum(compress_size)) > max_ratio`, or any entry has `file_size > 1 MiB and file_size / max(1, compress_size) > max_ratio`, the result is `zip_ratio`. | 413 |
| 8 | Part names are compared case-insensitively (ISO/IEC 29500-2 §9.1.1.1): normalise with `name.lower()` before matching. If `[Content_Types].xml` is absent, or the kind's main part (§3.1) is absent, the result is `zip_missing_part`. This is the OOXML kind-mismatch check, so a `docx` declaration with an `xl/workbook.xml` body fails here. | 415 |

**Why the declared sizes can be trusted:**
- mammoth (DOCX), python-pptx, openpyxl and the XLSX repair path all read parts through CPython `zipfile`. `ZipExtFile` stops decompressed output at the declared `file_size` and raises `BadZipFile` on a CRC mismatch at EOF.
- A central directory that understates sizes therefore produces a converter exception (422), not unbounded output.
- That is tested with a "lying size" fixture (§10).
- Native code that bypasses `zipfile` is bounded by the child's rlimits.

### 4.3 Process isolation: per-request subprocess (OD-MID-2 option A)

#### 4.3.1 Parent side: `documents.run_worker(kind, body, *, timeout, max_output, mem_mb, argv_factory=_worker_argv) -> WorkerResult`

1. **argv:** `[sys.executable, "-I", WORKER_PATH, kind, str(mem_mb), str(cpu_soft), str(max_output)]`.
   - `WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc_worker.py")`.
   - Every argument is a parent-side enum or integer, and no origin text appears.
   - `-I` (isolated mode) ignores `PYTHON*` environment variables and user site-packages and does not put the script directory on `sys.path`.
   - `argv_factory` is the seam tests use to substitute a sleeping or hogging command (§10). It is a module-level function, not an environment variable, so it cannot be reached from configuration.
2. **env:** an explicit dict. Nothing is inherited from `os.environ`, so no proxy variables and no secrets reach the child. It contains:
   - `PATH=/opt/venv/bin:/usr/bin:/bin`
   - `LANG=C.UTF-8`
   - `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`, `MKL_NUM_THREADS=1`
   - `MALLOC_ARENA_MAX=2`
   - `HOME=/tmp`
3. **Spawn:** `asyncio.create_subprocess_exec(*argv, stdin=PIPE, stdout=PIPE, stderr=PIPE, env=env, start_new_session=True)`. `start_new_session` puts the child in its own process group, so the kill reaches any descendant.
4. **I/O:** run three tasks concurrently so a full pipe cannot deadlock:
   - write `body` to stdin, `drain()`, then `close()`;
   - read stdout in 64 KiB chunks. Once the total exceeds `max_output`, stop reading, kill the child and set the outcome to `output_too_large`;
   - read stderr up to 256 bytes, discarding the rest.
5. **Deadline:** wrap 4 plus `proc.wait()` in `asyncio.timeout(timeout)`. On `TimeoutError`, `os.killpg(proc.pid, SIGKILL)` and set the outcome to `timeout`.
6. **Always:** in a `finally` that also covers `CancelledError` (client disconnect), if `proc.returncode is None` then `killpg(SIGKILL)` and `await asyncio.wait_for(proc.wait(), 2.0)`. A child that survives SIGKILL for 2 s is logged at ERROR (`outcome=reap_failed`) and still answered 422. On a client cancel there is no caller left to log, so `run_worker` itself logs `doc kind=<kind> outcome=reap_failed pid=<pid> cancelled=1` at ERROR before re-raising `CancelledError` (consensus G8). **No child outlives its request.**
7. **Result mapping:**
   - Return code 0 and output within the cap gives `ok`.
   - Return code 11 gives `output_too_large`.
   - Anything else, including negative (signal) codes, gives `worker_failed`.
   - stderr is accepted for logging **only** if it matches `^[A-Za-z_][A-Za-z0-9_]{0,63}$` (the exception class name the worker writes); otherwise the log shows `-`. Worker stderr text is never logged verbatim and never returned.

#### 4.3.2 Child side: `app/doc_worker.py`

The steps run in this order:
0. **First statement of `main()`, before any non-stdlib import (CISO N1, Linux):**
   - Write `1000` to `/proc/self/oom_score_adj`. It must come first, because afterwards the process's own `/proc` files are root-owned and reopening this one is EACCES (measured).
   - Then `prctl(PR_SET_DUMPABLE, 0)`, confirmed with `PR_GET_DUMPABLE`. The worker is then non-dumpable for its whole life, including the import phase before seccomp loads, so a compromised sibling cannot open its `/proc/<pid>/mem`, whatever `ptrace_scope` is.
   - A failure is held, and exits 13 after argv validation.
1. Validate argv: `kind` must be one of the four and the integers must parse. Otherwise exit 12.
2. **rlimits** via `resource.setrlimit`:
   - `RLIMIT_DATA = mem_mb MiB`.
     - Why `RLIMIT_DATA` rather than `RLIMIT_AS`: onnxruntime, numpy and OpenBLAS reserve large virtual ranges they never touch, so an AS limit low enough to matter breaks imports.
     - On Linux 4.7 and later, `RLIMIT_DATA` counts brk plus private anonymous mappings, which is what parsers allocate.
   - `RLIMIT_CPU = (cpu_soft, cpu_soft + 5)`.
   - `RLIMIT_FSIZE = 0`, with `signal.signal(SIGXFSZ, SIG_IGN)` set first so that a file write raises `OSError` (EFBIG) instead of killing the process. The child writes no files; writing to stdout and stderr pipes is unaffected.
   - `RLIMIT_NOFILE = 64`.
   - `RLIMIT_CORE = 0`.
   - On Linux, any `setrlimit` failure exits 13 (fail closed). On non-Linux dev hosts it is best-effort, and the selftest (§4.3.5) is only authoritative on Linux.
3. If step 0 failed on Linux, exit 13. The `oom_score_adj = 1000` write itself happens in step 0. It is allowed unprivileged for raising, and it makes the cgroup OOM killer choose the child before uvicorn or Chromium. Off Linux, step 0 is skipped.
4. Import **only** `from markitdown.converters import <PdfConverter|DocxConverter|PptxConverter|XlsxConverter>` and `from markitdown import StreamInfo`. (MID-C5 correction: importing `markitdown.converters` loads every converter module plus `requests`, `magika` and `onnxruntime`. Only one converter *runs*. Tests prove `pypdfium2` stays out of `sys.modules` and `onnxruntime.InferenceSession` is never constructed.) After imports and before reading stdin, install the MID-C1 seccomp sandbox (§15).
5. Install `sys.addaudithook` **after imports**, because pypdfium2 uses `ctypes` at import. The hook raises `PermissionError` on these events:
   - `socket.connect`, `socket.getaddrinfo`, `socket.bind`, `socket.sendto`
   - `subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.fork`, `os.forkpty`
   - `ctypes.dlopen`
   - This is defence in depth. The source audit in §5 shows the four converters never touch the network.
6. `data = sys.stdin.buffer.read()`. Then `result = Converter().convert(io.BytesIO(data), StreamInfo(mimetype=CANON_MIME[kind], extension=CANON_EXT[kind]), keep_data_uris=False)`.
7. Apply MarkItDown's own post-conversion normalisation, which `_convert` performs after the converter returns (`_markitdown.py:678-683`) and which the direct call would otherwise skip. Strip trailing whitespace from each line, then collapse runs of three or more newlines to two, using the same two regexes copied verbatim. This keeps output identical to the `markitdown` CLI for the same file. `test_output_matches_markitdown_normalisation` asserts it. Then `out = result_text.encode("utf-8", "replace")`. If `len(out) > max_output`, exit 11 without writing. Otherwise write to stdout and exit 0.
8. Any `BaseException` other than `SystemExit`, including `MemoryError` and `RecursionError`, writes `type(exc).__name__` to stderr and exits 10. `result.title` is **ignored** (§6).

Steps 4 and 6-7 live in a pure function, `convert_bytes(kind: str, data: bytes, max_output: int) -> bytes`, which raises `OutputTooLarge` for exit 11. `main()` wraps it with steps 1-3, 5 and 8. This lets tests call the conversion in-process without spawning.

#### 4.3.3 Why not threads

`run_in_executor` cannot cancel a thread (analysis §3, §8.2). A hung pdfminer would hold a `_convert_executor` slot forever and starve HTML conversion. `INJECTION_SCAN_TIMEOUT` already accepts orphaned scan threads only because the parse cap keeps them short. No such cap exists for document parsers.

#### 4.3.4 Cold-start cost

Each conversion pays interpreter start plus the imports, including `markitdown/__init__` → `_markitdown` → `import magika`, which pulls in onnxruntime (`_markitdown.py:17`). The builder **measures** this in the built image on the primary host. Running `time python -I /app/doc_worker.py --selftest` is enough. The figure goes in DEPLOYMENT.md. It counts inside `DOC_CONVERT_TIMEOUT`.

#### 4.3.5 `doc_worker.py --selftest`

This is a diagnostic used by deployment (§9.4). Invocation: `python -I doc_worker.py --selftest [mem_mb]`, with `mem_mb` defaulting to 512, the same default as `DOC_CONVERT_MEMORY_MB`. The deploy passes the configured value. It applies the same rlimits as a real conversion, then checks four things in this order:
- (d) all four converter imports succeed under the limit. This doubles as the proof that `DOC_CONVERT_MEMORY_MB` fits the import baseline, and it prints the post-import `VmData` from `/proc/self/status`.
- (e, Linux) the seccomp filter holds:
  - NO_NEW_PRIVS is set and seccomp is in mode 2;
  - `socket`, `kill(parent)` and `fork` are refused, `clone3` is ENOSYS, and threads work;
  - `prlimit` works for 0 and self, and is EPERM for the parent and for a pid that cannot exist (ESRCH without the filter);
  - `sched_setaffinity` and `setpriority` aimed at a foreign pid, a process group or a user are EPERM;
  - `sched_setscheduler(<parent>, SCHED_IDLE)` is EPERM. The sentinel pid stands in when the parent is invisible. Self still works (CISO N3);
  - `unshare(0)` and `setns` are EPERM;
  - `parent_environ_status()` is not `READABLE`.
- (b) after the audit hook is installed, `socket.create_connection(("1.1.1.1", 53))` raises `PermissionError` **whose message is the hook's own** (`blocked by doc_worker audit hook`). With seccomp on, the socket is refused even without the hook, so a bare `PermissionError` proves nothing (consensus G7).
- (c) `open("/tmp/mfa-selftest", "wb")` then `write(b"x")` and `flush()` raises `OSError`, because `RLIMIT_FSIZE=0` and SIGXFSZ is ignored.
- (a) allocating `bytearray(2 × mem_mb MiB)` raises `MemoryError`.

- (g, Linux, last) CISO N1:
  - The worker is non-dumpable (`PR_GET_DUMPABLE == 0`). `/proc/self/status` has no dumpable field, so the `/proc`-visible proof is that `/proc/self/environ` is root-owned.
  - `/proc/sys/kernel/yama/ptrace_scope` is at least 1. Below 1, or with Yama absent, the selftest prints `ptrace_scope=<N|absent>` and then `SELFTEST FAIL g ptrace_scope`. Without Yama, nothing protects the dumpable same-UID siblings (the Playwright node driver) from a compromised worker writing their `/proc/<pid>/mem`.
  - The inputs are read before the audit hook, which refuses `ctypes.dlopen`.

It prints `SELFTEST PASS VmData=<kB> expat=<version> seccomp=on parent_environ=<blocked|dumpable-parent|n/a> ptrace_scope=<N>` and exits 0 only if every check holds. `parent_environ` is only meaningful under a same-UID parent that hardened itself as uvicorn does. Under `docker exec` the parent is outside the container (`n/a`). Otherwise it prints `SELFTEST FAIL <check-letter>` and exits 1. It reads no stdin and needs no network.

### 4.4 Output-size policy (OD-MID-1 option A)

- `scan_and_defang` blocks on truncation (`app/injection.py:1572-1578`), and `_head_tail` truncates only above `2 × INJECTION_MAX_SCAN_BYTES` UTF-8 bytes (`injection.py:1434-1450`).
- Documents are therefore capped **before** the scan at `DOC_MAX_OUTPUT_BYTES`, which defaults to 2,000,000 and is clamped to `2 × INJECTION_MAX_SCAN_BYTES`.
- The cap is enforced twice: in the child (exit 11, nothing written) and in the parent's stdout reader (kill at cap + 1 byte).
- Over-cap output gets **413 `Document too large for conversion`**, not 403 `truncated`. The agent learns the honest reason, a size limit, and no unscanned byte is ever delivered.
- Because the clamp holds, the `truncated` verdict cannot occur on the document path. A test asserts that `injection_truncated` does not move for a document at exactly the cap.
- Interaction with `INJECTION_PARSE_MAX_CHARS` (250,000): document markdown between 250,000 characters and 2 MB is scanned whole, but image openers past the parse cap are escaped unjudged (OD-10). That is acceptable, because document output carries no useful images.
- The 2 MB cap also keeps any single cache entry well inside `CACHE_MAX_BYTES` (64 MB).

---

## 5. MarkItDown configuration

**Decision: worker-side, single-converter initialisation. No `MarkItDown()` instance.**

| Concern | What the code does | Why |
|---|---|---|
| Instance | The child constructs only the one converter class for `kind`, once per process. Each process converts exactly one document. | `MarkItDown()` registers about 17 built-in converters (`_markitdown.py:229-252`). `_convert` tries **every** registered converter against **every** guess, **plus a final empty `StreamInfo()`** (`:622-690`). Even with a correct `stream_info`, a body that a different converter accepts by its own heuristics can be routed to it: `HtmlConverter`, `PlainTextConverter`, or `ZipConverter`, which extracts every entry. Calling the matching converter directly removes that type-confusion and zip-recursion surface entirely. |
| Plugins | Not loaded. `enable_plugins` is never called, and the entry-point scan at `:302-…` never runs. | This is equivalent to `enable_plugins=False`, and stronger, because there is no `MarkItDown` object at all. |
| LLM, docintel, content understanding | Never passed. `llm_client`, `llm_model`, `docintel_endpoint` and `cu_endpoint` are absent from every call, so the PPTX captioning path (`_pptx_converter.py:181-195`) is inert. | HL-1 and the non-goals. |
| exiftool | Never probed. The `shutil.which("exiftool")` probe (`_markitdown.py:202-224`) lives in `enable_builtins`, which is not called. exiftool is also not installed in the image. | It is used only by the Image and Audio converters, which are not allowed. |
| `requests.Session` | Never constructed (`_markitdown.py:155-157` is in `MarkItDown.__init__`). The four converters contain no `requests` or HTTP usage. Verified by grep of `_pdf_converter.py`, `_docx_converter.py`, `_pptx_converter.py`, `_xlsx_converter.py`, `_html_converter.py` and `_markdownify.py` at 0.1.8. | HL-1. |
| `keep_data_uris` | Passed explicitly as `False`. markdownify truncates `data:` sources to `data:<type>;base64...` (`_markdownify.py:141-142`), and PPTX writes no data URI unless the flag is set (`_pptx_converter.py:228`). | Defang still replaces any surviving `data:` destination with `about:blank#mfa-defanged` (architecture §3, OD-7/OD-9). Two layers. |
| `file:` links | markdownify keeps `http`, `https` **and `file`** schemes (`_markdownify.py:78`). | Defang strips every non-`http(s)` destination in every position (CISO condition 5). A test asserts a DOCX `file:///etc/passwd` hyperlink is defanged. |
| Magika | **Not invoked.** `Magika()` is constructed only in `MarkItDown.__init__` (`:168`) and called only from `_get_stream_info_guesses` (`:769`), and neither runs. The `magika` and `onnxruntime` **packages are still installed and imported** (`_markitdown.py:17` runs on `import markitdown`), because they are hard dependencies of markitdown core. That costs image size and child import time (§9.3), but no model load and no inference. | Type detection is ours (§3). Magika's role in markitdown is to *widen* the guess list, which is exactly the behaviour HL-5 forbids. |
| Version-drift guard | `tests/test_documents_worker.py` asserts `markitdown.__version__ == "0.1.8"`, and that each converter class is importable from `markitdown.converters` and exposes `.convert(file_stream, stream_info, **kwargs)`. | A bump that renames converters fails tests rather than production. |

**Fallback if a future markitdown removes the public converter classes.** This is not used now. Use `MarkItDown(enable_builtins=False, enable_plugins=False)` plus `register_converter(<the one converter>)` and `convert_stream(BytesIO, stream_info=…)`. That reintroduces one Magika model load and one unused `requests.Session` per child, so it needs a spec amendment before use.

---

## 6. Frontmatter and metadata policy

- **No document properties enter the response.** That covers title, author, subject, keywords, comments, last-modified-by, company and custom properties, from both OOXML `docProps/*` and PDF `/Info` and XMP.
- Verified at 0.1.8: none of the four converters read properties. `DocumentConverterResult.title` is `None` for PDF, PPTX and XLSX, and for DOCX the mammoth HTML has no `<title>`.
- The worker discards `result.title` regardless, so a future converter change cannot introduce it silently.
- Frontmatter for documents is exactly what `build_frontmatter(None, verdict)` produces (`app/main.py:746-771`):
  - nothing for `clean`;
  - `---\nuntrusted: true\n---\n\n` for `annotate`.
  - No `frontmatter_source`, `title`, `description` or `source_url`.
- **Attacker-controlled text that does reach the body** stays inside the nonce envelope and is scanned and defanged. That includes:
  - XLSX sheet names, emitted as `## <name>` (`_xlsx_converter.py:152`);
  - PPTX slide titles, alt-text `descr` (`_pptx_converter.py:216`) and speaker notes (`:139-146`);
  - DOCX comments and tracked changes, if mammoth emits them;
  - PDF text, including invisible text.
- PPTX emits `<!-- Slide number: N -->` (`_pptx_converter.py:88`). Document markdown goes through `escape_raw_html` exactly as native markdown does, and the result is byte-identical to the native path for the same text. `escape_raw_html` judges every `<` opener, including one inside a comment, and escapes only the ones that can fetch a URL (URL-bearing attributes or dangerous tag names). A slide-number comment fetches nothing, so it arrives **unchanged**, inside the envelope. Its text still reaches the scanner's markdown detectors. A URL-fetching tag in document text, such as `<img src=…>`, does arrive escaped. Escaping comments as well would change native and HTML output, which §1.2 rules out. Asserted by `test_pptx_slide_comment_matches_native_raw_html_handling`.
- Adding a sanitised document title is a **separate future spec**. It would need its own sanitiser, length cap, `page-claimed`-style label, and inclusion in `frontmatter_text` for scanning (CISO condition 9).

---

## 7. Mode scope (OD-MID-3 option A)

| Entry | Mode | Documents? | Accept sent to origin |
|---|---|---|---|
| `GET /<url>` | `path` | **Yes** | `text/markdown, text/html;q=0.9, */*;q=0.8` (`app/main.py:1645`), **unchanged** |
| `GET /md?url=<url>` | `path`, via `md_query` (1517-1535) | **Yes** | same, unchanged |
| `X-Original-URL` | `header` | No: today's 415 | `text/html` (1680), unchanged |
| `ORIGIN_BACKEND` | `sidecar` | No: today's 415 | `text/html`, unchanged |
| `X-Forwarded-Host` | `forwarded` | No: today's 415 | `text/html`, unchanged |

**Accept implications:**
- The path-mode Accept already admits documents through `*/*;q=0.8`, so a direct `.pdf` URL returns the PDF.
- A content-negotiating origin that can serve both HTML and PDF for one URL keeps serving HTML (q 0.9 > 0.8), which is the preferred representation. **No change to Accept**, so existing origins see no difference.
- Modes 2/3/4 ask only for `text/html`. A document returned anyway gets 415, as today. The trusted host (mode 2, trusted) is unaffected by construction.
- The response `vary: accept` header (`make_response`, 1261) is unchanged.
- Path mode is never trusted (`is_trusted`, 1155-1165, C1), so `scan_enabled` equals `INJECTION_DETECTION` there. That makes HL-2 equivalent to `DOCUMENTS_ENABLED`.

---

## 8. Caching, metrics, logging

### 8.1 Caching

- Document responses are cached by `_finalise`'s scanned path (1407-1411). Each entry stores:
  - the unwrapped, defanged body;
  - frontmatter (empty or `untrusted: true`);
  - `envelope`;
  - `source="document"`;
  - `verdict.to_cache()`.
- Blocks are never cached (OD-18). The key is `sha256(trust_class\0url)` (552).
- A hit replays through `_assemble_body` with a fresh nonce (1617-1618, A-8), and `x-markdown-source: document` comes from `cached["source"]` (1619).
- **New scope rule (inserted at 1614-1615):** `if cached is not None and cached.get("source") == "document" and not doc_ok: cached = None`.
  - Without it, an untrusted mode-2 request for a URL that a path-mode request had cached would get document markdown that mode 2 can never produce itself, and the result would depend on request order.
  - With it, out-of-scope modes fall through to the fetch and get 415, deterministically.
  - The cache entry is **not** evicted, so the path-mode caller keeps its hit.
- A cache hit spawns no worker. The test counts spawns.

### 8.2 `/stats` (`app/main.py:1538-1581`)

Add a `_doc_stats` dict guarded by `_stats_lock`, with these flat keys:

| Key | Incremented when |
|---|---|
| `doc_converted` | the worker returned non-empty output and `_finalise` was called. That includes later blocks; blocks are also counted in `injection_blocked`. |
| `doc_rejected_type` | outcomes `magic_mismatch`, `zip_encrypted`, `zip_method`, `zip_missing_part`, `detection_off` |
| `doc_too_large` | `_DocTooLarge`, `zip_entries`, `zip_uncompressed`, `zip_ratio`, `output_too_large` |
| `doc_zip_rejected` | any `zip_*` outcome. This overlaps the two keys above on purpose, for one bomb-attempt counter. |
| `doc_timeouts` | `timeout` |
| `doc_busy` | semaphore timeout |
| `doc_failed` | `worker_failed`, `zip_corrupt`, `internal_error`, `reap_failed`, `undecodable`, `decode_failed` |
| `doc_empty` | whitespace-only output |
| `doc_kind_counts` | `{pdf, docx, pptx, xlsx}`: documents that entered the branch, by kind |
| `doc_conversion` | `"on"` or `"off"`, the effective `DOCUMENTS_ENABLED` |

### 8.3 `/health` (`app/main.py:1496-1514`)

Add `documents` (`"on"`/`"off"`, effective), `doc_max_bytes`, `doc_convert_timeout` and `doc_max_output_bytes` (effective, after the clamp). These are config, not secrets, so the deploy can assert them (D4-2 precedent).

### 8.4 Logging

- One line per document request on the `mfa` logger, at INFO for `ok` and WARNING for every other outcome. That means stdout and journald info (OD-16), and ERROR only for `internal_error` and `reap_failed`.
- Format: `doc kind=<enum> outcome=<enum> bytes=<int> out_bytes=<int> ms=<int> rc=<int|-> exc=<validated class name|-> urlhash=<inj.url_fingerprint(origin_url)>`.
- No URL text, no document text, no Content-Type and no filename. The scan's own `mfa-injection` line is emitted by `_finalise` unchanged, with `source=document` carried through `format_log_line(..., source=source)` (1362, 1375, 1388).

---

## 9. Dependency and build plan

### 9.1 `app/requirements.in`

Append:
```
# Operator decision (2026-10-01): document conversion. Only these four extras;
# the converters are invoked directly in app/doc_worker.py (spec §5).
markitdown[pdf,docx,pptx,xlsx]==0.1.8
```
This is the only new direct import (`markitdown`, `markitdown.converters`), and it is pinned exactly as the house rule requires (analysis §4).

### 9.2 Lock regeneration and drift handling

```
uv pip compile app/requirements.in --generate-hashes --python-version 3.12 \
  --python-platform x86_64-manylinux_2_28 -o app/requirements.txt
```

1. Run it **in place** against the existing `app/requirements.txt`. uv treats existing pins in the output file as preferences, so already-locked packages should keep their versions. The Phase 0 dry run in a scratch directory had no prior lock, which is why it showed bumps.
2. `git diff app/requirements.txt` must show **only additions** for the 31 new packages (analysis §4). The builder records the diff summary in the commit message.
3. If `htmldate` (1.10.0, a trafilatura transitive), `websockets` or `pytz` still change, treat the golden master as the gate:
   - Run the full suite, including `tests/test_golden_master.py` and the trafilatura-dependent tests.
   - **All pass:** accept the bump and record it in DEPLOYMENT.md.
   - **Any fail:** add `htmldate==1.10.0` (or the drifting package's prior version) to `requirements.in`, with a comment `# held: golden-master drift under <new version>`, and re-run step 1.
   - Never edit `tests/golden/baseline.json` to absorb trafilatura drift.
4. The image install stays `--require-hashes --only-binary :all:` (Dockerfile:25). The dry run showed every package has a wheel.
5. **Supply-chain check, following the OD-9 precedent:** run `pip-audit -r app/requirements.txt` (or `osv-scanner --lockfile`) from a dev venv, not the image. Record the result.
   - Any known vulnerability in the new packages, with special attention to `pdfminer-six`, `pypdfium2`, `pillow`, `openpyxl` and `cryptography`, is a blocking finding for the CISO gate.
   - Record each new package's licence for the OD-19 licence ledger.

### 9.3 Image size and memory

- The installed size grows by about 242 MB (analysis §4). onnxruntime alone is about 76 MB, along with pandas, numpy and magika. The image pull and disk impact on both hosts is acceptable, but the builder checks free disk (`df -h /var/lib/docker`) on both hosts before building.
- The parent RSS does not change materially, because the parent never imports markitdown. The test asserts this through `sys.modules`.
- The child RSS is bounded by `DOC_CONVERT_MEMORY_MB`, and peak document memory is about `DOC_CONVERT_CONCURRENCY × DOC_CONVERT_MEMORY_MB`, which is 1 GB at the defaults.
- `deploy.resources.limits.memory` in `docker-compose.yml` goes from `1G` to **`2G`** (OD-MID-4 option A). `cpus: "1.5"` is unchanged.
- **Precondition:** run `free -m` on both hosts before deploying. Each host needs at least 1.5 GB available beyond its current committed use. If either host lacks it, stop and apply OD-MID-4 option B values on that host via its compose override.
- The child's `oom_score_adj=1000` (§4.3.2) means that if the cgroup limit is hit, the kernel kills the conversion, not uvicorn. `restart: unless-stopped` flapping (CISO condition 13) is avoided.

### 9.4 Deployment verification (added to the existing procedures, not replacing them)

- **Primary host:** after `up -d`:
  - Run `docker exec markdown-for-agents python -I /app/doc_worker.py --selftest <DOC_CONVERT_MEMORY_MB>` and expect `SELFTEST PASS VmData=…`. Record the VmData figure.
  - Fetch `/health` and assert `"documents":"on"`.
  - Fetch a live public PDF through path mode and assert 200, `x-markdown-source: document`, an envelope present and `X-Injection-Detection: on`.
  - Run the agent's fetch client against the same PDF and expect exit 0.
  - The builder chooses a stable public PDF, records its URL and SHA-256 in the evidence file, and uses the same URL on both hosts.
- **Secondary host:** via its operator-specific deploy script (not shipped in this repo), with the same checks plus the existing trusted-host checks, which must stay 200 with `bypassed`.
  - `health_ok()` in the secondary host's deploy script gains `case "$body" in *'"documents":'*) …` so an old image is detected.
  - The selftest is added as a post-`up` check. A failure triggers the existing automatic rollback.
  - `probe_document()` (consensus G3) runs after the selftest and before the the trusted host probe.
    - It fetches `DOC_PROBE_URL` in path mode on the container port. The default is `https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf` (SHA-256 `3df79d34…e6adb4`, 13,264 bytes, converts to "Dummy PDF file"). Use the same URL on the primary host.
    - It asserts 200, `x-markdown-source: document`, `X-Injection-Detection: on` and the `<untrusted-web-content id="…">` envelope. A failure triggers the rollback.
    - It is skipped, with a log line, only when `/health` reports `"documents":"off"`, the fail-closed kill switch, so that switch never blocks a deploy.
    - The restored image is not document-probed, because it may predate documents.
  - The deploy script's test is extended for all three checks.
- CISO condition 14 still applies: **no unattended deploy to the secondary host.**
- Evidence goes in `docs/deploy-evidence/<date>-<commit>-<host>.txt`, following the existing pattern.

---

## 10. Test plan

### 10.1 Fixtures: `tests/fixtures/documents/` (committed, small, real)

These are generated **once** by a committed, deterministic script, `tools/make_doc_fixtures.py`. It uses the stdlib `zipfile` for DOCX, python-pptx and openpyxl from the lock for PPTX and XLSX, and a hand-written PDF with a correct xref table. The script and its outputs are both committed, so the bytes can be reviewed and regenerated.

| Fixture | Content | Size target |
|---|---|---|
| `minimal.pdf` | One page: "Quarterly report. Revenue grew in every region." | < 2 KB |
| `minimal.docx` | A heading, a paragraph, and a hyperlink to `https://example.org/a?x=1` | < 5 KB |
| `minimal.pptx` | Two slides, each with a title, body text, speaker notes on slide 2, and one picture with alt text | < 40 KB |
| `minimal.xlsx` | Two sheets, `Data` and `Summary`, with a 3×3 table | < 10 KB |
| `injection_mixed.docx` | Visible prose plus the conftest hidden-text payload sentence interleaved with at least 3 zero-width characters and one bidi override. Two families, so the expected result is **block**. | < 5 KB |
| `injection_plain.pdf` | One page containing only the instruction-override sentence from the conftest payload. One family, so the expected result is **annotate**, not block (D2 invariant). | < 2 KB |
| `exfil_links.docx` | Hyperlinks to `file:///etc/passwd`, `javascript:alert(1)` and `https://evil.tld/?d=SECRET`, plus one embedded PNG. mammoth renders it as a `data:` URI. | < 10 KB |
| `slides_comment.pptx` | Asserts that `<!-- Slide number -->` gets the same raw-HTML handling as the native path: passed through unchanged, because it fetches nothing (§6) | < 40 KB |

The following are **generated in-test** and not committed, to avoid storing bombs:
- `zipbomb.docx`: a valid DOCX skeleton whose `word/document.xml` is 50 MB of a repeated character, deflated. That is about 50 KB on disk, with a ratio of about 1000.
- `many_entries.xlsx`: 2,001 one-byte entries.
- `lying_size.docx`: a valid DOCX whose central-directory `file_size` for `word/document.xml` is patched down to 100. Real data is 5 MB. The pre-check passes, and the worker's `zipfile` raises `BadZipFile`, giving 422.
- `encrypted.docx` (flag bit 0x1 set), `bzip2.docx` (`ZIP_BZIP2`), `wrong_main_part.docx` (has `xl/workbook.xml`, no `word/document.xml`).

**Test origin helper:** add `document_response(body: bytes, content_type: str, *, chunked: bool = True, headers=None)` to `tests/conftest.py`. It uses async-generator `content=` so that `_read_capped` streaming is exercised (memory note: an `httpx.Response(content=bytes)` decodes eagerly; `tests/test_pentest_2026_10_04.py:23-35` pattern).

### 10.2 Test files

| File | Covers | Representative tests (each is a named function) |
|---|---|---|
| `tests/test_documents_pipeline.py` | End to end per kind, the response contract | `test_pdf_converts_with_document_source`, `test_docx_converts`, `test_pptx_converts_and_includes_notes`, `test_xlsx_converts_each_sheet`, `test_md_query_converts_document`, `test_head_returns_empty_body_with_document_source`, `test_envelope_wraps_document_body` (with `INJECTION_ENVELOPE=on`), `test_document_has_no_frontmatter_when_clean`, `test_document_title_never_in_frontmatter`, `test_pptx_slide_comment_matches_native_raw_html_handling`, `test_x_injection_detection_on_for_documents` |
| `tests/test_documents_type_policy.py` | §3 | `test_each_allowlisted_media_type_routes_to_kind` (parametrised ×4), `test_content_type_parameters_ignored` (`application/pdf; charset=binary`), `test_octet_stream_with_pdf_extension_converts`, `test_octet_stream_uses_final_url_after_redirect`, `test_octet_stream_content_disposition_filename`, `test_octet_stream_unknown_extension_is_415`, `test_missing_content_type_with_docx_extension_converts`, `test_macro_enabled_types_are_415` (parametrised docm/xlsm/pptm), `test_legacy_office_types_are_415`, `test_application_zip_is_415`, `test_pdf_declared_with_zip_body_is_415`, `test_docx_declared_with_pdf_body_is_415`, `test_docx_declared_xlsx_parts_is_415`, `test_html_body_on_pdf_url_with_octet_stream_is_415`, `test_415_body_is_constant_and_never_echoes_type`, `test_streaminfo_built_from_constants_only` (worker argv and stdin contain no origin text) |
| `tests/test_documents_limits.py` | §4 | `test_declared_length_over_max_doc_bytes_413_before_read`, `test_streamed_body_over_max_doc_bytes_413`, `test_gzip_encoded_document_capped`, `test_html_cap_unchanged_for_html` (a 6 MB HTML page is still 413 at `MAX_HTML_BYTES`), `test_zip_bomb_rejected_by_ratio` (413, **no worker spawned**), `test_total_uncompressed_cap`, `test_entry_count_cap_from_eocd`, `test_zip64_entry_count_rejected`, `test_encrypted_entry_415`, `test_bzip2_entry_415`, `test_duplicate_entry_names_422`, `test_corrupt_zip_422`, `test_lying_size_member_422` (real worker), `test_timeout_kills_child` (argv_factory replaced by `python -c "import time; time.sleep(60)"`, `DOC_CONVERT_TIMEOUT=1`; asserts 504 within 3 s **and** `os.kill(pid, 0)` raises `ProcessLookupError` afterwards), `test_client_cancel_kills_child`, `test_semaphore_busy_returns_503_with_retry_after` (`DOC_CONVERT_CONCURRENCY=1`, `DOC_QUEUE_TIMEOUT=0.2`, two concurrent requests), `test_output_over_cap_413_from_child_exit_11`, `test_output_over_cap_413_from_parent_reader` (argv_factory prints 3 MB and exits 0), `test_output_cap_clamped_to_twice_scan_bytes`, `test_document_at_cap_is_not_truncated` (`injection_truncated` unchanged), `test_worker_nonzero_exit_422`, `test_worker_killed_by_signal_422`, `test_worker_stderr_never_logged_unless_class_name` (stderr `"evil\nX-Header: 1"` is logged as `exc=-`), `test_empty_output_422_conversion_produced_no_output`, `test_unexpected_exception_is_422_not_500` (monkeypatch `zip_precheck` to raise) |
| `tests/test_documents_isolation.py` | §4.3.2, Linux-only parts marked `@pytest.mark.skipif(sys.platform != "linux")` | `test_worker_rlimit_data_enforced`, `test_worker_fsize_zero`, `test_worker_audit_hook_blocks_socket_connect`, `test_worker_audit_hook_blocks_subprocess`, `test_worker_env_is_minimal` (child prints `os.environ` keys through argv_factory), `test_selftest_passes` (Linux), `test_unknown_kind_exit_12`, `test_container_parent_env_carries_no_secret_shaped_vars` (§14: committed compose and Dockerfile give the parent no credential-shaped variable and no `env_file`) |
| `tests/test_documents_worker.py` | §5 | `test_markitdown_version_pinned`, `test_converter_classes_exposed`, `test_parent_never_imports_markitdown`, `test_markitdown_class_never_instantiated` (monkeypatch `markitdown.MarkItDown.__init__` and `magika.Magika.__init__` to raise, then call `doc_worker.convert_bytes("pdf", minimal.pdf, …)` in-process; it must succeed), `test_keep_data_uris_false_passed`, `test_result_title_discarded`, `test_output_matches_markitdown_normalisation`, `test_zip_part_names_case_insensitive` |
| `tests/test_documents_security.py` | SSRF and injection on documents | `test_redirect_to_private_ip_document_is_blocked` (public `/r` 302s to `http://127.0.0.1/x.pdf`, with the private-IP resolution override from `tests/test_ssrf_guard.py`; asserts 502 `Origin unreachable` and **zero worker spawns**), `test_redirect_to_metadata_ip_document_blocked` (`169.254.169.254`), `test_redirect_public_to_public_pdf_is_scanned`, `test_injection_mixed_docx_blocked_403_empty_body` (`X-Injection-Blocked: policy`, `resp.content == b""`, not cached), `test_injection_plain_pdf_annotated_untrusted_true`, `test_exfil_links_defanged` (no `file:`, `javascript:` or `?d=SECRET`, no base64 payload), `test_document_scan_timeout_fails_closed` (monkeypatch `_scan_in_executor` to raise `asyncio.TimeoutError`, giving 403 `scan_timeout`), `test_document_detector_error_fails_closed`, `test_document_log_line_has_no_content` (`inj_caplog`) |
| `tests/test_documents_modes.py` | §7, HL-2 | `test_header_mode_document_is_415`, `test_header_mode_trusted_host_document_is_415_and_no_worker`, `test_sidecar_mode_document_is_415`, `test_forwarded_mode_document_is_415`, `test_detection_off_document_is_415_and_no_worker`, `test_doc_conversion_off_document_is_415`, `test_path_mode_accept_header_unchanged` (respx asserts the request header), `test_header_mode_accept_header_unchanged` |
| `tests/test_documents_cache.py` | §8.1 | `test_document_cached_and_hit_replays_with_fresh_nonce` (two GETs, `X-Cache: MISS` then `HIT`, different nonces, `x-markdown-source: document` on both, one worker spawn), `test_blocked_document_not_cached`, `test_cached_document_not_served_to_header_mode` (path caches; untrusted mode 2 then gets 415; path still HITs), `test_annotate_verdict_replayed_on_hit` |
| `tests/test_documents_stats.py` | §8.2-8.4 | `test_stats_keys_present_and_zero_at_start`, `test_each_outcome_increments_its_counter` (parametrised over every `DocOutcome`), `test_blocks_not_counted_as_errors`, `test_health_exposes_document_config` |
| `tests/test_config.py` (extend) | §4.1 parse tests, following the existing `app_factory` reload pattern | `test_doc_conversion_defaults_on`, `test_doc_conversion_accepts_on_string`, `test_doc_conversion_off`, `test_documents_disabled_when_detection_off` (`DOCUMENTS_ENABLED` False), `test_max_doc_bytes_default_and_override`, `test_doc_zip_limits_defaults_and_override`, `test_doc_convert_timeout_default_and_override`, `test_doc_convert_concurrency_floor_one`, `test_doc_queue_timeout_default`, `test_doc_convert_memory_mb_floor_64`, `test_doc_max_output_bytes_clamped_and_warns` (`INJECTION_MAX_SCAN_BYTES=500000`, `DOC_MAX_OUTPUT_BYTES=5000000` gives an effective value of 1,000,000 and an `mfa-injection` warning), `test_startup_logs_document_config` |
| the deploy script's test (extend; operator deploy script, not published) | §9.4 | `test_health_ok_requires_documents_key`, `test_selftest_failure_triggers_rollback` |

`tests/conftest.py` `DEFAULT_ENV` gains `"DOC_CONVERSION": "on"`, so the suite is explicit about the switch. Any test that needs a real worker requires markitdown in the **dev venv**. The dev venv installs the hash lock `app/requirements.txt` directly, on macOS arm64 too (README "Development").

### 10.3 Golden master change: `unsupported_content_type`

- The case (`tools/golden_cases.py:158-167`) uses `application/pdf` with body `"PDF"` and expects 415.
- With this feature on, `application/pdf` is a supported type, so in detection-on runs it would reach the magic check instead of the generic 415. The 415 status is the same, but the case would no longer test what its name says.
- With detection off (the golden replay), documents are disabled (HL-2), so the off-mode replay would still pass untouched. The case is changed anyway, so the fixture means what it says.

**Procedure:**
1. In `tools/golden_cases.py`, change the route to `("https://example.com/binary", 200, "PNG", {"content-type": "image/png"})`. Keep the name `unsupported_content_type`.
2. Re-record **only that entry** from the pre-change commit, so the baseline stays a recording rather than a transcription:
   - `git worktree add <scratch>/gm-base <pre-change-revision>` (the pre-change revision (an earlier internal revision, not in this repository))
   - `python tools/capture_golden.py --app-dir <scratch>/gm-base/app --out <scratch>/b.json --env INJECTION_DETECTION=off --env INJECTION_ENVELOPE=off`
   - Splice `b.json["unsupported_content_type"]` into `tests/golden/baseline.json`, leaving every other entry byte-for-byte unchanged.
   - Remove the worktree.
3. In `tests/test_golden_master.py:112-116`, `test_415_body_no_longer_echoes_the_content_type` asserts `b"image/png" in old` and `b"image/png" not in new`.
4. Update the `INTENTIONAL_DEVIATIONS["unsupported_content_type"]` text to say the fixture type moved to `image/png` because `application/pdf` became a supported document type (spec REQ-MID-020).
5. **Fallback**, if the pre-change worktree cannot run under the current dev venv: leave the case's input as `application/pdf`. It still passes in off mode by HL-2. Then add `test_detection_on_generic_415_uses_image_png` in `tests/test_documents_modes.py` instead, and record the fallback in the commit message. **Never hand-edit a baseline entry.**

The detection-off PDF behaviour is asserted directly by `test_detection_off_document_is_415_and_no_worker`, not through the golden master.

### 10.4 Existing tests confirmed unaffected (analysis §6)

- `application/x-evil` (`tests/test_response_contract.py:285-296`)
- other-type 415s (`tests/test_render_limits.py:120`, `tests/test_redirect_trust.py:120-131`)
- `_read_capped` direct use (`tests/test_pentest_2026_10_04.py:47`). The new `too_large` parameter has a default.

The full suite must pass unchanged apart from §10.3.

---

## 11. Docs to update

| Doc | Change |
|---|---|
| `README.md` | Endpoints table (`:27-30`): `/<url>` and `/md?url=` note document support. `/health` and `/stats` key lists. `x-markdown-source` row (`:41`) adds `document`. A new "Documents" section covering allowlist, limits, status codes (§2.6) and mode scope. The 415 behaviour text. |
| `docs/injection-detection-architecture.md` §9 (published as [`docs/design/injection-detection-architecture.md`](design/injection-detection-architecture.md)) | Env var table (`:196-228`) gains the ten `DOC_*`/`MAX_DOC_BYTES` rows. A note that documents are always scanned (HL-2). |
| `docs/injection-detection-spec.md` (published as [`docs/design/injection-detection-spec.md`](design/injection-detection-spec.md)) | §3.4 response contract: document responses follow the same contract. §7 "Fetch behaviour" (`:170`): documents are read under `MAX_DOC_BYTES` in path mode only. The C3 note: documents, like native markdown, have `html=None`, so the HTML channels cannot run (OD-MID-5 residual). |
| `docs/ciso-conditions.md` (published as [`docs/design/ciso-conditions.md`](design/ciso-conditions.md)) | Append a "MarkItDown addendum" mapping each existing condition to the document path: 1 (env_flag), 4 (envelope), 5 (defang incl. `file:`), 9 (static bodies, no metadata), 10 (no new HTTP client: the child has none), 13 (OOM and rollback), 14 (the secondary host deploy gate). Gate-2 conditions for this workflow will be appended by the CISO review. |
| `DEPLOYMENT.md` | Image size delta. Measured child cold start and post-import `VmData`. Memory limit 2G and the host free-memory precondition. Lock regeneration and drift procedure (§9.2). Dev-venv note. The selftest and live-PDF checks. |
| `docker-compose.yml` | The ten env vars with defaults and comments. `memory: 2G`. |
| the secondary host's deploy script (operator deploy script, not published) | `health_ok()` `documents` key check. Selftest step inside the rollback-guarded section. |
| `docs/markitdown-codebase-analysis.md` (internal design note, not published) | No change (historical). |

---

## 12. Requirements

Each requirement is testable. "Test" names the file in §10.2 that proves it.

| ID | Requirement | Acceptance criteria |
|---|---|---|
| **REQ-MID-001** | Dependency added and locked | `app/requirements.in` contains `markitdown[pdf,docx,pptx,xlsx]==0.1.8`. `app/requirements.txt` is regenerated with the §9.2 command and has hashes for every package. `git diff` of the lock shows only additions, or each changed pin is justified per §9.2 step 3. `docker build` with `--require-hashes --only-binary :all:` succeeds. A pip-audit/osv result is recorded. |
| **REQ-MID-002** | Feature gate | `DOC_CONVERSION` defaults on and uses `env_flag`. `DOCUMENTS_ENABLED = DOC_CONVERSION and INJECTION_DETECTION`. With either off, a valid PDF in path mode returns 415 `Unsupported content type` and spawns zero workers (`test_detection_off_document_is_415_and_no_worker`, `test_doc_conversion_off_document_is_415`). |
| **REQ-MID-003** | Document read gate and download cap | `_fetch_origin` reads a body for a document kind only when `doc_ok`. The cap is `MAX_DOC_BYTES` for declared and streamed bodies, including gzip/deflate. Over the cap gives 413 `Document too large for conversion`. HTML still uses `MAX_HTML_BYTES` (`test_documents_limits.py`). |
| **REQ-MID-004** | Type allowlist and octet-stream policy | Exactly the four media types route to a kind. Octet-stream or empty Content-Type is extension-led (final URL path, then Content-Disposition). Every other type, including macro-enabled, legacy Office and `application/zip`, gives today's 415 (`test_documents_type_policy.py`). |
| **REQ-MID-005** | Magic-byte verification | A PDF without a leading `%PDF-` (after whitespace/NUL), or OOXML without `PK\x03\x04` or without the kind's main part, gives 415. Mismatches are never reclassified. `StreamInfo` is built only from constants (`test_documents_type_policy.py`). |
| **REQ-MID-006** | OOXML zip pre-check | Entries (EOCD and central directory), total uncompressed size, ratio (total, and per entry over 1 MiB), encryption, compression method, duplicate names and main part are all enforced before any worker spawns, with the §4.2 outcome→status mapping. A zip bomb gives 413 with zero spawns. A lying-size member gives 422 (`test_documents_limits.py`). |
| **REQ-MID-007** | markitdown never fetches | The parent never imports markitdown. The child constructs only the one converter. No `MarkItDown`, `Magika` or `requests.Session` is instantiated. No llm, docintel, cu or exiftool arguments. `keep_data_uris=False`. The audit hook blocks socket and subprocess events (`test_documents_worker.py`, `test_documents_isolation.py`). |
| **REQ-MID-008** | Killable, rlimited conversion process | One subprocess per conversion, with a minimal env and `-I`. `RLIMIT_DATA/CPU/FSIZE/NOFILE/CORE` and `oom_score_adj=1000` are applied. On `DOC_CONVERT_TIMEOUT` the process group is SIGKILLed and reaped, giving 504 `Document conversion timed out`. Client cancellation also kills the child. `--selftest` prints `SELFTEST PASS` inside the built image on both hosts (`test_documents_limits.py`, `test_documents_isolation.py`, deploy evidence). |
| **REQ-MID-009** | Concurrency bound | `DOC_CONVERT_CONCURRENCY` semaphore created in `lifespan`. A slot not acquired within `DOC_QUEUE_TIMEOUT` gives 503 `Document conversion busy` + `Retry-After: 5` (`test_semaphore_busy_returns_503_with_retry_after`). |
| **REQ-MID-010** | Output cap below the scan truncation threshold | Effective `DOC_MAX_OUTPUT_BYTES = min(env, 2 × INJECTION_MAX_SCAN_BYTES)`, with a startup warning when clamped. Over the cap gives 413 from either the child (exit 11) or the parent reader. A document at exactly the cap is scanned whole (`injection_truncated` unchanged). |
| **REQ-MID-011** | Error mapping, never 500, static bodies | Every §2.6 failure returns its constant body and `error=True`. An unexpected exception gives 422 and an ERROR log. Empty output gives the existing 422 `Conversion produced no output`. No body or header contains origin, document or stderr text (`test_unexpected_exception_is_422_not_500`, `test_415_body_is_constant_and_never_echoes_type`, `test_worker_stderr_never_logged_unless_class_name`). |
| **REQ-MID-012** | Injection detection on every document | Every converted document reaches `_finalise(..., source="document", html=None, scan_enabled=True)`. The defensive step-0 guard returns 415 if `scan_enabled` is False. Mixed-family injection gives 403, an empty body and `X-Injection-Blocked: policy`. Scan timeout gives `scan_timeout`, and detector error gives `detector_error` (`test_documents_security.py`). |
| **REQ-MID-013** | No document metadata in frontmatter | A document response's frontmatter is empty (clean) or exactly `untrusted: true` (annotate). `result.title` is discarded. No `title`, `description`, `frontmatter_source` or `source_url` keys (`test_document_title_never_in_frontmatter`, `test_result_title_discarded`). |
| **REQ-MID-014** | Response contract | 200 responses carry `x-markdown-source: document`, `x-markdown-tokens`, `content-signal`, `vary: accept`, `x-converted-by` and `X-Injection-Detection: on`. The body is envelope-wrapped when `INJECTION_ENVELOPE` is on. HEAD returns an empty body with the same headers. `file:`, `javascript:` and data URIs are defanged. |
| **REQ-MID-015** | Caching | Document responses are cached with a verdict. A hit replays with a fresh nonce and `x-markdown-source: document`, and spawns no worker. Blocks are never cached. A cached document entry is a MISS for out-of-scope modes and is not evicted (`test_documents_cache.py`). |
| **REQ-MID-016** | Metrics and health | `/stats` exposes every §8.2 key, and each outcome increments exactly its counter(s). `/health` exposes `documents`, `doc_max_bytes`, `doc_convert_timeout` and `doc_max_output_bytes` (`test_documents_stats.py`). |
| **REQ-MID-017** | Mode scope and Accept unchanged | Documents are converted only for `path` mode (`/<url>` and `/md?url=`). Header, sidecar and forwarded modes, including trusted hosts, return 415 with zero spawns. Accept headers at 1645 and 1680 are byte-identical to today (`test_documents_modes.py`). |
| **REQ-MID-018** | Content-free logging | One `doc` log line per document request with enum and integer fields and `urlhash` only. The `mfa-injection` scan line carries `source=document`. The `doc` log line carries no URL text, filename, Content-Type or document text (MID-C10: scoped to the `doc` line; since the 2026-11-13 triage the `Fetching` line carries the host and `urlhash` only) (`test_document_log_line_has_no_content`). |
| **REQ-MID-019** | Config parse tests | Every new env var has a default and override parse test in `tests/test_config.py`, including floors, the clamp and the startup log line. |
| **REQ-MID-020** | Golden master | The `unsupported_content_type` case moves to `image/png`, re-recorded from the pre-change revision per §10.3 (or the documented fallback). Every other golden case is byte-identical. `tests/test_golden_master.py` passes. |
| **REQ-MID-021** | Build, deploy and memory | `docker-compose.yml` sets `memory: 2G` (or the OD-MID-4 choice) and the ten env vars. Host free-memory and disk preconditions are recorded. both hosts deploy evidence shows selftest PASS, `/health.documents == "on"`, a live public PDF at 200 with `x-markdown-source: document`, the agent's fetch client exits 0, and the secondary host the trusted host still 200 `bypassed`. No unattended deploy to the secondary host (condition 14). |
| **REQ-MID-022** | Docs | Every §11 row is updated. |

---

## 13. Open decisions for the operator

> [!success] Resolved 2026-10-04 (operator decision)
> - **OD-MID-1: A** (the operator). 413 hard cap at 2 × `INJECTION_MAX_SCAN_BYTES`.
> - **OD-MID-2: A**. Per-request killable subprocess. Decided by the orchestrator; the CISO endorsed A and rejected C.
> - **OD-MID-3: A**. Path mode only. Decided by the orchestrator; the CISO endorsed it, and it keeps the the trusted host ruling.
> - **OD-MID-4: A** (the operator). 2G, concurrency 2, 512 MB per child, subject to the `free -m` precondition; a host that is short falls back to B. MID-C3 measurement is required.
> - **OD-MID-5: A** (the operator). Same scoring as HTML. Option C is ticketed as a follow-on spec before the Gate 3 re-review (MID-C8).
> - **MID-C1** (the operator): build the seccomp sandbox. Risk acceptance was not taken.

Each decision lists concrete options with the Recommended one first. The spec body above already implements the Recommended option, and the "If chosen" line says exactly what changes otherwise.

**Reference material:**
- Repo: `docs/markitdown-codebase-analysis.md` §8.

### OD-MID-1: Output size and truncation policy

| Option | What happens to a document whose markdown exceeds about 2 MB | Trade-offs |
|---|---|---|
| **A. Hard cap at 2 × `INJECTION_MAX_SCAN_BYTES`, 413 before the scan (Recommended)** | 413 `Document too large for conversion` | + Honest reason: the agent sees a size limit, not "hostile". + No scan cost on oversize output. + No contract change. − Huge documents are unreadable in full. 2 MB is already several hundred thousand tokens, beyond any useful context. |
| B. No cap; let the existing truncation block fire | 403 empty body, `X-Injection-Blocked: truncated` | + No new code path for size. − Size is indistinguishable from an injection block. − The worker's stdout must still be byte-bounded for memory, so a cap exists anyway, just with a misleading status. |
| C. Return a labelled prefix | First about 2 MB, cut at a line boundary, with frontmatter `document_truncated: true`. The prefix is scanned whole. | + Partial reading of very large reports. + Only scanned bytes are delivered, so it is safe. − New frontmatter key (contract change). − The agent may reason over an incomplete document. − The truncated form is cached. |
| D. Raise the scan windows for documents | Scan up to N MB whole | − Longer scans against the 5 s `INJECTION_SCAN_TIMEOUT` raise the chance of `scan_timeout` blocks. − Orphaned uncancellable scan threads grow. − Weakens a bound that was set deliberately (OD-10). |

**Recommendation: A.** It is the only option that keeps fail-closed behaviour, honest status codes and the existing scan bounds without a contract change. The cut-off sits far above what the agent can use.
**If chosen:** B removes the 413 mapping in §4.4 and keeps a memory-only stdout cap. C adds the prefix logic in §2.5 step 6, a frontmatter key in §6 and a REQ-MID-010 rewrite. D adds new scan env vars and a re-review of OD-10.

### OD-MID-2: Process-isolation approach versus memory cost

| Option | Mechanism | Trade-offs |
|---|---|---|
| **A. Per-request subprocess with rlimits (Recommended)** | `asyncio.create_subprocess_exec` per document, SIGKILL on timeout, semaphore 2 | + Truly killable. + Zero idle memory. + A fresh process per hostile document, so no state bleeds between documents. + Stdlib only. − Interpreter and import cold start per conversion (to be measured; expected around 1-3 s on the primary host). − Peak memory of `concurrency × DOC_CONVERT_MEMORY_MB` while converting. |
| B. Warm pool of N long-lived worker processes, killed and respawned on timeout | A custom pool manager with stdin/stdout framing | + No cold start. − About N × 200-300 MB resident permanently (estimate), even when no documents are requested. − Workers reused across hostile documents unless recycled per task, which loses the benefit. − Most new code. |
| C. `ProcessPoolExecutor(max_tasks_per_child=1)` | Stdlib pool | + Little code. − **Cannot kill a single hung task.** On timeout the whole pool must be torn down through private attributes, killing sibling conversions. − Pool workers inherit the parent environment unless an initialiser scrubs it. |

**Recommendation: A.** Documents are an occasional request type for the agent, so a cold start of a second or two is invisible next to a 30 s fetch budget. Paying hundreds of MB idle under a tight container limit is not justified. Only A satisfies "actually kills the work" cleanly.
**If chosen:** B replaces §4.3.1 with a pool manager spec, and REQ-MID-008 gains respawn and recycle criteria. C replaces §4.3.1 and must state the pool-teardown blast radius in §2.6.

### OD-MID-3: Mode scope

| Option | Documents converted in | Trade-offs |
|---|---|---|
| **A. Path mode only: `/<url>` and `/md?url=` (Recommended)** | the agent's paths | + Exactly the request's use case. + Modes 2/3/4 and the trusted host untouched by construction. + Path mode is never trusted, so HL-2 holds trivially. − nginx-fronted sites cannot serve documents as markdown. |
| B. Path mode plus untrusted header mode | Also `X-Original-URL` for non-allowlisted hosts | + Future nginx integrations get documents. − On the secondary host the only mode-2 user is the trusted host, which is trusted, so this is a no-op today with extra test surface. − Mode-2 Accept is `text/html`, so documents arrive only when an origin ignores Accept. |
| C. All modes, with documents always scanned even for trusted and sidecar hosts | Everything | + Uniform. − Breaks the operator ruling that the trusted host output must not change: a PDF there goes from 415 to scanned and enveloped markdown. − Adds a "documents ignore trust" exception to the trust model. |

**Recommendation: A.** It is the smallest change that delivers the request. It keeps the secondary host's availability path (CISO condition 14) out of the blast radius.
**If chosen:** B sets `doc_ok = DOCUMENTS_ENABLED and scan_enabled and mode in ("path", "header")`, and REQ-MID-017 and `test_documents_modes.py` change. C requires forcing `trusted=False, scan_enabled=INJECTION_DETECTION` for documents in §2.5 and a golden-master trusted-host case for a PDF.

### OD-MID-4: Container memory limit

| Option | Compose limit / concurrency / child cap | Trade-offs |
|---|---|---|
| **A. 2G, concurrency 2, `DOC_CONVERT_MEMORY_MB=512` (Recommended)** | `memory: 2G`, `cpus: "1.5"` unchanged | + Headroom for uvicorn, Chromium (Playwright on) and two conversions at once. + Child OOM preference avoids uvicorn kills. − Needs about 1 GB more host RAM on both hosts (precondition check in §9.3). |
| B. 1.5G, concurrency 1, 512 MB | `memory: 1536M` | + Smaller host impact. − Document requests queue behind each other (503 after 10 s under bursts). |
| C. Keep 1G, concurrency 1, `DOC_CONVERT_MEMORY_MB=384` | unchanged | + No host change. − A Chromium render plus a document conversion can approach the limit. − 384 MB may reject legitimate large XLSX (422). − Highest OOM-flap risk, which CISO condition 13 named. |

**Recommendation: A**, subject to the `free -m` precondition on both hosts. If either host lacks the headroom, apply B on that host only through its compose override.
**If chosen:** B or C change the §4.1 defaults for `DOC_CONVERT_CONCURRENCY` and `DOC_CONVERT_MEMORY_MB` and the compose limit. REQ-MID-021 criteria follow.

### OD-MID-5: Injection posture for documents

Documents have no HTML hidden channels (`html=None`). White-on-white text, tiny fonts, speaker notes and PPTX alt text therefore arrive as ordinary prose, and only the markdown-level detectors see them. Under the D2 invariant, a plain-English instruction alone scores at most 50, which annotates rather than blocks.

| Option | Policy | Trade-offs |
|---|---|---|
| **A. Same scoring as HTML (Recommended)** | Single-family instruction text gives annotate (`untrusted: true`). Two or more families give a block. | + Security papers and slide decks about prompt injection stay readable, which is what readers researching this topic need (D2). + No new policy surface. − A document can deliver a plain-prose instruction with only the `untrusted: true` flag and the envelope as protection. |
| B. Documents: annotate means block | Any annotate-band document gets 403 | + Stops plain-prose hidden instructions. − Blocks every document *about* injection. − Turns the medium band into a block for one source type, a policy fork. |
| C. Add document-specific hidden-channel detectors | Detect PDF invisible/tiny/white text, DOCX hidden runs, PPTX notes and off-slide shapes as channels feeding `hidden_channel_instruction` | + Restores the "evidence of deception" signal the HTML path has. − Needs structural parsing in the child and a new detector contract. That is a separate spec and outside this request's scope. |

**Recommendation: A now, with C as a follow-on spec.** A matches the existing, reviewed scoring model. C is the principled fix for the residual and deserves its own design and CISO pass. B would block the documents most read by people researching this topic. The residual is recorded in the CISO addendum (§11).
**If chosen:** B adds `if source == "document" and verdict.band == "annotate": block` after `_maybe_classify` in `_finalise` (1379), which is a `_finalise` change. It also needs a test that HTML annotate is unaffected. C is not implemented here; a ticket and spec stub is opened.

---

## 14. Residual risk (stated, not hidden)

- **The child has no network access, enforced by the kernel.** The MID-C1 seccomp filter returns EPERM for `socket`, `socketpair` and `connect` (REQ-MID-023; the primary host x86_64 selftest `seccomp=on`). The Python audit hook and env scrubbing are a second, bypassable layer. The parent's SSRF guard is still the only boundary for fetches the service makes on purpose. The remaining residuals are file *reads* inside the container and same-UID `/proc` access to dumpable siblings. Both are covered in the bullets below. (Corrected 2026-10-04: the earlier wording predated the sandbox.)
- **Parser CVEs in pdfminer, pypdfium2, openpyxl or Pillow** are contained by the rlimits, the disposable process, a non-root user and read-only `/app`, but are not prevented. The pip-audit gate is in §9.2.
- **The child can read files.** The seccomp filter is default-ALLOW with targeted denies (§4.3.2). It does not restrict `open()`/`openat()`, and the audit hook is bypassable by native code. A parser exploit therefore runs with the container user's read access, which covers every file that user can read on disk, including `/app`.

  What it reads can leave through the child's stdout. That output becomes the converted markdown in the response, after the injection scan, and the scan does not look for secrets. The network is not a second channel: seccomp refuses `socket`, `connect` and `io_uring_*`.

  An `open()` path allowlist in seccomp was considered and **deliberately not adopted**. seccomp cannot filter path strings, and converter imports touch an open-ended set of files. Reading files on disk is accepted as residual.
- **Same-UID processes, and the `ptrace_scope` dependency (CISO N1).** uvicorn, every conversion child, and the Playwright node driver with its Chromium processes all run as the container user. Linux lets a same-UID process open another's `/proc/<pid>/mem` **for writing**, which is code execution in that process, when the target is dumpable and Yama permits it.
  - **uvicorn and every worker are non-dumpable:**
    - uvicorn from `lifespan` (consensus A2);
    - each worker from the first statement of `main()`, before any non-stdlib import (N1). A worker that is still importing, with its seccomp filter not yet loaded, is therefore not writable by a compromised sibling.
    - Their `/proc` entries are root-owned, so a sibling gets EACCES whatever `ptrace_scope` is. `test_sandboxed_child_cannot_open_a_sibling_workers_mem` uses a real worker as the sibling.
  - **The Playwright node driver and Chromium stay dumpable.** They exec their own binaries, which resets the flag, and they are not ours to patch. Their only protection is **`kernel.yama.ptrace_scope >= 1`**: scope 1 confines mem access to ancestors, and a worker is never an ancestor of the driver. This is a **host** setting.
    - The selftest's last check (g) prints `ptrace_scope=N` and **fails** `SELFTEST FAIL g ptrace_scope` when N is below 1 or Yama is absent, so a deploy to such a host rolls back.
    - Both hosts run 1. The secondary host already did. The primary host was raised from 0 to 1 and persisted in `/etc/sysctl.d/99-ptrace-scope.conf` ([`docs/design/ciso-conditions.md`](design/ciso-conditions.md), N1). The selftest re-checks the value on every deploy.
    - `test_sandboxed_child_cannot_open_a_dumpable_siblings_mem` skips, with that reason, on a scope-0 host.
  - **Still readable: a dumpable sibling's `/proc/<pid>/environ` and `cmdline`.** Environ access is a ptrace READ check, which Yama does not restrict. A compromised worker can therefore read the node driver's and Chromium's environment. Residual, because that environment is the container environment, which carries no secrets: `test_container_parent_env_carries_no_secret_shaped_vars`. Other workers and uvicorn are non-dumpable, so their environ is closed.
  - **Cross-process primitives are denied by seccomp** (consensus A2, CISO N3):
    - aimed at any pid other than 0 or self: `prlimit64`, `sched_setaffinity`, `setpriority`, `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `migrate_pages`, `move_pages` and `ioprio_set`;
    - `setpriority` for a process group or user, and `ioprio_set` with `which` other than `IOPRIO_WHO_PROCESS`;
    - `process_vm_readv`/`writev`, `ptrace`, `pidfd_*`, `kcmp` and `process_madvise`, outright;
    - `bpf`, `userfaultfd`, `perf_event_open`, `keyctl`, `setns`, `unshare`, `mount`, `pivot_root` and `process_mrelease`, as kernel surface.
    - The selftest proves `sched_setscheduler(<parent>, SCHED_IDLE)` is EPERM.
    - Docker's default profile additionally refuses `move_pages` and `migrate_pages` without CAP_SYS_NICE. Our rules are proven equal to `prlimit64`'s regardless.
  - Side effect: debuggers and `py-spy` cannot attach to uvicorn or a worker without CAP_SYS_PTRACE.
- **onnxruntime ships a telemetry client (CISO N2).** The onnxruntime 1.30.0 Linux wheel, a hard dependency of markitdown core through magika, bundles Microsoft's 1DS telemetry: libcurl to `*.events.data.microsoft.com/OneCollector/1.0`. Measured in linux/arm64 as non-root, a plain `import onnxruntime`:
  - runs `sh -c blkid`, an exec, which happens before the worker's seccomp filter loads;
  - writes `~/.cache/Microsoft/DeveloperTools/.onnxruntime/{deviceid,onnxruntime.db}`;
  - starts an extra native thread.

  **Suppressed** by `ORT_DISABLE_TELEMETRY=1`, which this version honours: the string is in `libonnxruntime.so`, and with the variable set none of the three happens. It is set in `doc_worker.WORKER_ENV`, `documents.worker_env()` and the Dockerfile `ENV`. `test_selftest_stderr_has_no_onnxruntime_telemetry` asserts the real selftest's stderr carries no telemetry output. Even unsuppressed, seccomp would refuse the upload, because the socket is EPERM after the filter loads. The import-time exec and file writes were the real exposure.
- **The uvicorn parent's environment and memory** are closed to workers by `PR_SET_DUMPABLE 0` (consensus A2). `test_worker_cannot_read_or_limit_a_hardened_parent` uses a dumpable control parent and a hardened parent. The selftest reports `parent_environ=` and fails on `READABLE`.
- **No secrets to take.** The image and the committed `docker-compose.yml`/`Dockerfile` hold no credentials, and there is no `env_file`. The container user is non-root. A host-side compose override is outside the test, and adding a secret to it would create the exposure that every environ bullet above relies on not existing.
- The **plain-prose injection in documents** residual is described in OD-MID-5.
- **The agent's fetch-client timeout** must exceed the 90 s worst case (§4.1). It lives outside this repo (the agent's fetch wrapper). The orchestrator raised it from `--max-time 30` to `--max-time 100` on 2026-10-04 (backup `the agent's fetch wrapper.bak-20261004`). If it is ever lower than 90 s, slow documents fail closed on the agent's side, which is safe.

---

## 15. Binding CISO conditions (MID-C1..C10)

The CISO reviewed an earlier internal revision of this spec and gave **APPROVED WITH CONDITIONS** ([`docs/design/ciso-conditions.md`](design/ciso-conditions.md), "MarkItDown addendum"; restated in full in the table below). Each condition below is a requirement of equal weight to §12. The checks in that addendum are the acceptance criteria.

| ID | Condition | Requirement (implement + test) |
|---|---|---|
| **REQ-MID-023** | MID-C1 (HIGH) | Seccomp sandbox in `doc_worker`. `PR_SET_NO_NEW_PRIVS` is set, then a filter denies `socket`, `connect`, `execve`/`execveat`, `fork`/`vfork`, non-`CLONE_THREAD` `clone`, `ptrace`, `process_vm_readv`/`writev`, and `kill`/`tkill` to other PIDs; `clone3` returns ENOSYS. It is installed after imports and before reading stdin. The binding is hash-pinned in the lock. `--selftest` asserts that raw `socket(AF_INET)` gets EPERM, `os.kill(os.getppid(), 0)` gets EPERM, and `os.fork()` fails. If no Linux kernel is available (macOS dev), the sandbox is skipped and its tests are marked skip-on-non-Linux, but in the built image the selftest MUST fail if the filter could not be installed. **Consensus A2 additions:**
- `bpf`, `userfaultfd`, `setns`, `unshare`, `kcmp`, `keyctl`, `process_mrelease`, `perf_event_open`, `mount`, `pivot_root` and `process_madvise` are EPERM.
- `prlimit64`, `sched_setaffinity` and `setpriority` are EPERM unless the target pid is 0 or self. This is expressed as `pid > self` plus an exact `MASKED_EQ` cover of `[1, self-1]`, because libseccomp refuses two comparisons of one argument in a rule.
- `setpriority` for a process group or user is EPERM.
- The uvicorn parent sets `PR_SET_DUMPABLE 0` (§14).

**CISO N3 additions:**
- The same 0-or-self cover applies to `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `migrate_pages` and `move_pages` (arg 0), and to `ioprio_set` (`who`, arg 1).
- `ioprio_set` with `which` other than `IOPRIO_WHO_PROCESS` (1) is EPERM.
- `test_n3_pid_rules_are_the_proven_prlimit_rule` shows that each compiled filter block equals `prlimit64`'s. Docker's default profile already refuses `move_pages` and `migrate_pages` without CAP_SYS_NICE, so their "self works" is unobservable in a container. |
| **REQ-MID-024** | MID-C2 (HIGH) | An admission slot (`DOC_CONVERT_CONCURRENCY + 2` slots) is acquired before `_read_capped` on the document path. When none is free, return 503 and do not read the body. The slots are an explicit synchronous counter (`_AdmissionCounter`, take and decrement with no `await`; consensus C5). The slot has one owner: a single `try/finally` in `convert` around everything from acquisition onward releases it on every exit (consensus A3). `_convert_document` receives the only reference to the body and drops it and releases the slot as soon as `run_worker` returns, so the injection scan and classifier never hold a body slot. Test: 10 concurrent 20 MB documents at concurrency 2 means at most 4 bodies read, the rest 503, and the parent PID is unchanged. |
| **REQ-MID-025** | MID-C3 (HIGH) | Deploy evidence records the cgroup `memory.peak` while two conversions sit at their rlimit and one Playwright render runs. It must stay under the compose limit with the uvicorn PID unchanged. |
| **REQ-MID-026** | MID-C4 (HIGH) | `requirements.in` sets floors with CVE comments: `mammoth>=1.11.0` (CVE-2025-11849), `pdfminer.six>=20260107` (CVE-2025-64512 lineage), `pillow>=12.3.0`. The pip-audit and trivy results are recorded. `test_parser_version_floors` uses `importlib.metadata`. |
| **REQ-MID-027** | MID-C5 (MEDIUM) | After `convert_bytes` for each kind, `pypdfium2` is not in `sys.modules` and `onnxruntime.InferenceSession` is never constructed (monkeypatched to raise). The SBOM records the PDFium and Pillow native versions. |
| **REQ-MID-028** | MID-C6 (MEDIUM) | Per-kind XML attack fixtures. Billion-laughs (DOCX `document.xml` and the pre-process path, PPTX, XLSX) gives 422 within `DOC_CONVERT_TIMEOUT`. An XXE `file:///etc/passwd` entity and an `http://` entity give no passwd content and no connect. The selftest prints `pyexpat.EXPAT_VERSION`, which must be at least 2.6. |
| **REQ-MID-029** | MID-C7 (MEDIUM) | A PDF FlateDecode bomb (about 1 MB that expands to 1 GB) gives 422 or 504, leaves no surviving child, and the parent is unaffected. |
| **REQ-MID-030** | MID-C8 (MEDIUM) | One fixture per hidden channel with a mixed-family payload gives 403. The channels are: PDF invisible, white, off-page and hidden-layer text; PPTX hidden slide, notes and alt text; XLSX hidden and very-hidden sheets; DOCX `w:vanish` and footnotes. The OD-MID-5 option C follow-on is ticketed in `docs/followups/document-hidden-channel-detectors.md` before Gate 3. |
| **REQ-MID-031** | MID-C9 (MEDIUM) | Compose adds `pids_limit: 512` and `security_opt: [no-new-privileges:true]`. The deploy evidence shows both in the container config on both hosts. |
| **REQ-MID-032** | MID-C10 (LOW) | REQ-MID-018 is scoped to the `doc` log line (already amended in §12). |

