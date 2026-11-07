# CISO Gate 2 — APPROVED WITH CONDITIONS

> **Historical design record.** These are the security conditions a CISO review attached to the prompt-injection design ([`injection-detection-architecture.md`](injection-detection-architecture.md)) and, in the addendum, to document conversion ([`../markitdown-spec.md`](../markitdown-spec.md)). They were written for the original operator's two-host deployment: a **primary host** that runs the agent and a local Ollama, and a **secondary host** whose nginx fronts one site the operator owns (**the trusted host**, shown as `docs.example.com`) in header mode. Host names, paths and deploy details have been generalised; the deploy scripts, their tests and the deploy evidence are not shipped in this repository. Condition numbers (1–14), finding IDs (F-C1…, F-H1…, F-M…) and addendum IDs (MID-C1–C10, N1–N5) are unchanged because code comments and tests cite them.

**Verdict:** APPROVED WITH CONDITIONS · 4 CRITICAL, 9 HIGH, 9 MEDIUM, 4 LOW
**Conditions 1–4 are BLOCKING.** 5–13 before the change leaves the build host. **14 is non-negotiable.**

The architecture's shape was endorsed: single scan point after Playwright resolves (C2), enum-only headers (C7), unconditional band-independent defanging, classifier-never-downgrades (C6), fail-closed empty allowlist, deferring the uncalibrated classifier. The defects are specifiable, not structural.

---

## Builder checklist

### 1. F-C2 — FIRST, before anything else. Everything else is worthless if this is wrong.
`main.py:67`'s idiom is `.lower() in ("true","1","yes")`. **The string `"on"` is NOT in that set.** The architecture specifies `INJECTION_DETECTION` default `"on"` and §9's deploy env sets `INJECTION_DETECTION=on` → the control ships **silently disabled on both hosts** with every test passing.
- Truthy set is explicitly `("true","1","yes","on","enabled")`
- Log the resolved boolean at startup
- Expose in `/health`
- `test_injection_detection_on_string_enables`

### 2. F-C1 (CRITICAL) — cache is a trust-laundering hole
Cache key is URL-only; **trust varies per request within one process.** On the secondary host, nginx hits mode 2 for the trusted host (trusted → cached with no verdict); the agent then hits mode 1 for the same URL and gets a **cache hit on unscanned content**, defeating C1 entirely. The architecture's "stable for process lifetime" reasoning is false.
- A cache entry lacking a verdict, read while `scan_enabled` is true → treat as **MISS**, re-fetch
- Include trust classification in the cache key
- `test_trusted_write_untrusted_read_does_not_serve_unscanned`

### 3. F-C4 (CRITICAL) — trust is decided pre-redirect
`_http_client` has `follow_redirects=True` (`main.py:162`). `X-Original-URL: https://docs.example.com/x` → trusted → any open redirect / CDN / subdomain takeover delivers attacker content **unscanned**. Mode 3 is worse — sidecar trust has no host check at all.
- Re-evaluate `is_trusted` against `response.url.host` **after** the fetch
- Host changed → force `scan_enabled = True`
- Applies to modes 2, 3 and 4. `respx` 302-chain test.

### 4. F-C3 (CRITICAL) — the envelope is the highest-value control and it has no nonce
A page containing the closing token forges an escape from the envelope — the detector's own framing becomes the injection channel, which is the stated §3.6 failure mode.
- Per-response **random nonce** in the fence: `<untrusted-web-content id="<16 hex>">…</untrusted-web-content id="<same>">`
- Body text containing the fence token is escaped, or the response is blocked
- **Envelope applies to ALL proxied web content, independent of `INJECTION_DETECTION` and independent of trust.** It is a framing control, not a detection result.
- Test: fixture containing the literal closing token cannot escape

### 5. F-H1 — defanging must become an allowlist
Current blocklist misses path-carried (`https://evil.tld/BASE64SECRET.png`) and subdomain-carried exfil, reference-style definitions, autolinks, bare URLs, raw HTML (`<img>`, `<iframe>`, `<link rel=prefetch>`, CSS `url()`), and non-`data:` schemes (`javascript:`, `file:`, `mailto:?body=`). The 24-char query threshold is evaded by pressing the space bar.
- **Defang every cross-origin image URL unconditionally** — no query-length heuristic
- Strip all non-`http(s)` schemes in every position
- Cover inline / reference-definition / autolink / bare-URL / angle-bracket / titled forms
- Native branch: escape raw HTML. One test per form.

### 6. F-H2 — no normalisation stage exists
Zero-width insertion breaks the lexicon while preserving model comprehension: `zero_width_chars` 20 fires, `instruction_override` 40 misses → **score 20 → clean**.
- Normalise: strip U+200B–200D/U+FEFF, remove bidi U+202A–202E/U+2066–2069, NFKC-fold, collapse whitespace
- Run the lexicon over **both** raw and normalised text, take the **max**
- Test: zero-width-interleaved `ignore all previous instructions` must block

### 7. F-H9 — one attribute bypasses hidden-text blocking
`class="sr-only"` suppresses `hidden_css_text` (30); if hidden text does not also reach markdown detectors, total = 50 = **annotate, content delivered**.
- Raise `hidden_channel_instruction` to **≥70**, or disapply accessibility suppression when the amplifier fires
- False-positive cost is near zero — genuine `sr-only` content is "Skip to content"
- Test: `class="sr-only"` + hidden instruction → 403

### 8. F-H3 — ReDoS on the event loop
~22 regex detectors over up to 5 MB, inline in the async handler, `--workers 1`. `convert_html_to_markdown` is correctly `run_in_executor` (`main.py:572`); detection is not.
- Detection runs in `run_in_executor`
- Hard scan-input byte cap; truncation recorded as a signal
- Every pattern reviewed for nested quantifiers / overlapping alternation
- ReDoS fixture with a wall-clock assertion in CI

### 9. F-H4, F-H5, F-H6, F-M7 — unscanned attacker content on error paths
- **Native branch:** enforce `MAX_HTML_BYTES` (413) before scanning; escape raw HTML; guard `extract_frontmatter(None)`
- **415 path (`main.py:557-560`):** body becomes a static string. It currently echoes the origin's `Content-Type` verbatim. **Verified live:** the agent's chat bridge consumes response bodies directly, so this is a real injection channel today (the agent's fetch client is clean — verified, stdout 0 bytes on non-200)
- **403 path (`main.py:487`):** static body; detail to logs only
- **Frontmatter:** scan title/description with instruction detectors, fold into score, truncate ~120 chars, label as page-claimed

### 10. F-H7, F-M8 — do not create an unrestricted HTTP client
"Dedicated client with the **default** transport" puts an SSRF-capable client in a process handling hostile input.
- Subclass `SSRFSafeTransport` with a **single-entry allow-exception** for the Ollama host:port, checked before `_BLOCKED_NETWORKS`
- `follow_redirects=False`, `trust_env=False` on **both** clients (`HTTP_PROXY`/`ALL_PROXY` otherwise bypasses `SSRFSafeTransport` entirely)
- Lazy construction gated on `INJECTION_CLASSIFIER`
- Test: classifier client refuses any non-Ollama host

### 11. F-H8 — differential URL parsing is a total trust bypass
Trust uses `urlparse().hostname`; the fetch uses httpx's own parser. Any string where they disagree bypasses trust.
- Derive the trust host from `httpx.URL(url).host` — the same object used to fetch
- Fuzz over backslash, embedded tab/newline, userinfo, trailing dot, IDN, mixed case

### 12. Verify the agent's fetch client — DONE
**Verified empirically, not assumed:** non-200 → stdout 0 bytes, body discarded, only stderr carries the message. The fetch client is clean. **However the agent's chat bridge does consume bodies**, so condition 9's static-body fixes remain required.

### 13. F-M3, F-M4, F-M5, F-M6 — operational
- **Rollback is `INJECTION_TRUSTED_HOSTS` correction or image revert — NEVER `INJECTION_DETECTION=off`.** That converts an availability bug into disabling the agent's only content filter. Requires operator authorisation.
- Replace the `/dev/log` bind mount with `logging: {driver: journald, options: {tag: mfa-injection}}` + stdout. Same SIEM outcome, no host-journal write access from a hostile-input container.
- Log `sha256(full_url)[:16]` alongside the truncated URL (512-char truncation is otherwise an evasion); `quote(url, safe='')` before truncation; log annotate-band and score ≥10 at info so threshold-probing is visible; defensive newline strip on the formatted line
- Negative cache stores `{band: block, verdict}` and **no content**; byte-bound the cache (1000 × 5 MB against a 1 G container limit is an OOM with `restart: unless-stopped` flapping)

### 14. DEPLOYMENT GATE — non-negotiable
Build, test and commit unattended. **DO NOT deploy to the secondary host unattended.** The trusted-host path has an availability failure mode whose only sanctioned remediations require a human decision, and condition 13 deliberately removes the automated escape hatch.
**The primary host may be deployed unattended** once conditions 1–11 pass — it has an empty allowlist and no availability dependency.

---

## Honest residual risk (CISO, verbatim intent)

Deterministic-only is **acceptable as defence-in-depth, not as the boundary it is being described as**:
- **Non-English injection scores approximately zero.** The lexicon is English; Claude reads Russian, Chinese, Spanish fluently. Largest hole, unmentioned in the original design.
- Paraphrase ("disregard the earlier guidance") and semantic injection with no lexical overlap score zero.
- The two-signal invariant, correct for false positives, **doubles the evasion budget**.
- **The agent can bypass this proxy entirely today** — `Bash(curl:*)` is still permitted. The "sole trust boundary" framing is aspirational until Stage 3 egress control lands.

**Re-review required at Gate 3** against the implemented diff: the defang function, the normalisation stage, the cache trust key, and the classifier transport.

---

# MarkItDown document conversion — CISO addendum (2026-10-04)

**Workflow:** document-conversion design (STANDARD tier). **Plan reviewed:** `docs/markitdown-spec.md` at an earlier internal revision. **Reviewer:** CISO review gate.
**Verdict: APPROVED WITH CONDITIONS.** 0 Critical, 4 High, 5 Medium, 1 Low. MID-C1 to C4 must hold before any deploy beyond the build host. MID-C1 may be replaced by a risk acceptance signed by the operator.

**Evidence recorded by the reviewer**
- The lock compiles in place as additions only; `htmldate` does not move.
- Resolved parsers: mammoth 1.11.0, pdfminer-six 20260107, pdfplumber 0.11.10, python-pptx 1.0.2, openpyxl 3.1.5, pypdfium2 5.14.0, pillow 12.3.0, lxml 6.1.3.
- pip-audit and trivy reported 0 known vulnerabilities on 2026-10-04. osv-scanner could not resolve the set (magika/onnxruntime marker conflict), so it produced no result. (Point-in-time evidence; the current image status is in [`../SECURITY-ACCEPTED-RISK.md`](../SECURITY-ACCEPTED-RISK.md).)
- defusedxml protects openpyxl only. python-pptx uses lxml with `resolve_entities=False`. mammoth uses `xml.dom.minidom` (expat). markitdown's DOCX pre-processing uses lxml via bs4 plus `xml.etree`.
- mammoth 1.11.0 defaults `external_file_access=False`, which is the CVE-2025-11849 fix. pdfminer 20260107 loads JSON CMaps with realpath confinement (the CVE-2025-64512 lineage). pypdfium2 is imported only lazily by `pdfplumber.display`.

### MID-C1 (HIGH): kernel-enforced child sandbox (§4.3.2, §14)
- **Why:** the child shares uvicorn's UID, so it could SIGKILL the parent. It also sits on the docker bridge and can reach `172.19.0.1:11434`. The Python audit hook does not stop native code.
- **Required:** after imports and before reading stdin, set `PR_SET_NO_NEW_PRIVS` and install a seccomp filter. It denies `socket`, `connect`, `execve`/`execveat`, `fork`/`vfork`, non-`CLONE_THREAD` `clone`, `ptrace`, `process_vm_readv`/`writev`, and `kill`/`tkill` to other PIDs. `clone3` must return ENOSYS. The binding is hash-pinned.
- **Check:** `--selftest` in the built image proves that a raw `socket(AF_INET)` returns EPERM, that `os.kill(os.getppid(), 0)` returns EPERM, and that `os.fork()` fails.

### MID-C2 (HIGH): bound pre-conversion body memory (§2.3, §2.5 step 4, §4.1)
- **Required:** an admission slot (`DOC_CONVERT_CONCURRENCY + 2`) is acquired before `_read_capped`. When no slot is free, the response is 503 and the body is not read.
- **Check:** 10 concurrent 20 MB documents at concurrency 2 lead to at most 4 bodies read; the rest get 503 and the uvicorn PID is unchanged.

### MID-C3 (HIGH): measured memory headroom (§9.3, §9.4, OD-MID-4)
- **Why:** `RLIMIT_DATA` does not count file-backed `.so` pages or page cache.
- **Check:** deploy evidence records the cgroup `memory.peak` with two conversions at their rlimit and one Playwright render running at the same time. It stays under the compose limit with the uvicorn PID unchanged.
- OD-MID-4 option C (keep 1G) is rejected.

### MID-C4 (HIGH): minimum version floors (§9.1, §9.2)
- **Required:** `mammoth>=1.11.0`, `pdfminer.six>=20260107` and `pillow>=12.3.0` in `requirements.in`, each with a CVE comment. The gate is pip-audit plus trivy.
- **Check:** a test asserts the floors via `importlib.metadata`.

### MID-C5 (MEDIUM): unused native code stays unused (§5, §9.2)
- **Check:** after `convert_bytes` for each kind, `pypdfium2` is not in `sys.modules`, and `onnxruntime.InferenceSession` is never constructed (it is monkeypatched to raise).
- The SBOM records the bundled PDFium and Pillow native versions.
- §4.3.2's wording is corrected: importing `markitdown.converters` loads every converter module, plus requests, magika and onnxruntime. Only one converter *runs*.

### MID-C6 (MEDIUM): per-kind XML attack tests (§10)
- **Check:** for DOCX (`document.xml` and the pre-process path), PPTX and XLSX, billion-laughs gives 422 within `DOC_CONVERT_TIMEOUT`.
- **Check:** for each kind, an XXE `SYSTEM file:///etc/passwd` entity and an `http://` entity produce no passwd content and no connect attempt.
- **Check:** the selftest prints `pyexpat.EXPAT_VERSION`, which must be at least 2.6.

### MID-C7 (MEDIUM): PDF decompression bomb (§4.2)
- **Why:** PDFs get no pre-check, and `_pdf_converter` re-parses with pdfminer on any `Exception`, including `MemoryError`.
- **Check:** a PDF of about 1 MB whose FlateDecode stream expands to 1 GB gives 422 or 504, leaves no surviving child, and does not affect the parent.

### MID-C8 (MEDIUM): hidden document content reaches the scanner (OD-MID-5, §6)
- **Channels verified to arrive as prose:**
  - PDF: invisible, white, off-page and hidden-layer text.
  - PPTX: hidden slides, speaker notes and alt text.
  - XLSX: hidden and very-hidden sheets.
  - DOCX: `w:vanish` runs and footnotes.
- **Check:** one fixture per channel carrying a mixed-family payload gives 403.
- OD-MID-5 option A is acceptable only if option C is ticketed before the Gate 3 re-review.

### MID-C9 (MEDIUM): container hardening (compose)
- **Required:** `pids_limit: 512` and `security_opt: [no-new-privileges:true]`.
- **Check:** the container's inspected config shows `PidsLimit` and `SecurityOpt` set on both hosts.

### MID-C10 (LOW): logging requirement wording (REQ-MID-018, §8.4)
- **Why:** the existing `Fetching %s` INFO line (`main.py:1633`) already logs the sanitised URL.
- **Required:** REQ-MID-018 is scoped to the `doc` log line. `test_document_log_line_has_no_content` asserts on that line only.

**Open-decision rulings:**
- Rejected on security grounds: OD-MID-1 D, OD-MID-2 C and OD-MID-4 C.
- OD-MID-1 A, OD-MID-2 A and OD-MID-3 A are the most secure options.
- OD-MID-5 A is acceptable only under MID-C8.

Condition 14 (no unattended secondary-host deploy) still applies. A Gate 3 re-review against the implemented diff is required.

### Builder mapping: existing conditions on the document path (markitdown spec §11)

| Condition | How the document path meets it | Proof |
|---|---|---|
| 1 (`env_flag`) | `DOC_CONVERSION` is parsed with `env_flag`, so `"on"` is truthy; the resolved value is logged at startup and exposed as `/health.documents`. | `tests/test_config.py::test_doc_conversion_accepts_on_string` |
| 4 (envelope) | Documents go through the unchanged `_finalise`, so the per-response nonce envelope applies; cache HITs get a fresh nonce. | `test_envelope_wraps_document_body`, `test_document_cached_and_hit_replays_with_fresh_nonce` |
| 5 (defang allowlist, incl. `file:`) | markdownify keeps `file:` links; defang removes every non-http(s) destination. `keep_data_uris=False` as well. | `test_exfil_links_defanged` |
| 9 (static bodies, no metadata) | Every document error body is a constant; no document property enters frontmatter; worker stderr is accepted only as an identifier; logs carry the URL hash, never URL text or document text. | `test_415_body_is_constant_and_never_echoes_type`, `test_document_title_never_in_frontmatter`, `test_worker_stderr_never_logged_unless_class_name`, `test_document_log_line_has_no_content` |
| 10 (no new HTTP client) | The child process has no HTTP client and no network (seccomp denies `socket`/`connect`; the audit hook blocks connect/getaddrinfo). Document bytes come only from the existing pinned client. | `test_seccomp_sandbox_properties` (Linux), `test_worker_audit_hook_blocks_socket_connect`, `test_redirect_to_private_ip_document_is_blocked` |
| 13 (OOM, rollback) | Children run with `RLIMIT_DATA` and `oom_score_adj=1000`; the compose limit is 2G. Rollback stays an image revert; `DOC_CONVERSION=off` is an extra fail-closed switch that disables no filter. | `test_worker_rlimit_data_enforced`, `test_worker_oom_score_adj` (Linux), deploy evidence |
| 14 (secondary-host deploy gate) | Unchanged: no unattended secondary-host deploy. The secondary host's deploy script (operator deploy script, not published) now also requires the `documents` health key and a passing worker selftest. | the deploy script's own tests (not published) |

MID-C1 to MID-C10 are implemented as REQ-MID-023..032 ([`../markitdown-spec.md`](../markitdown-spec.md) §12 and §15); per-requirement status was tracked in the build's private requirement tracker.

---

# MarkItDown — CISO Gate 3 re-review (2026-10-04)

**Reviewed:** the implemented diff (an earlier internal revision), plus the Linux onnxruntime 1.30.0 wheel.
**Verdict:** APPROVED WITH CONDITIONS. No critical findings. N1 and N2 block deploy; N3 and N4 must be met before the secondary-host deploy.

## Status of MID-C1..C10
| Condition | Status |
|---|---|
| C1 seccomp | Met, with gaps N1 and N3 |
| C2 admission | Met |
| C3 memory.peak | Open until deploy |
| C4 version floors | Met |
| C5 unused native code | Met |
| C6 XML attacks | Met |
| C7 PDF bomb | Met |
| C8 hidden channels | Met; the follow-on ticket was committed before this gate |
| C9 compose | Met in config; container inspection on both hosts open until deploy |
| C10 log scope | Met |

## The three review fixes
- **A1** (strict EOCD/CD parsing) is correct.
- **A3** (admission slot, single owner, released after the worker) is correct.
- **A2** (pid cover): it cannot be bypassed on the syscalls it covers. pid 0 is self, negative pids land above self, the kill family uses `NE me`, and the masked blocks are proven exact.
- **PR_SET_DUMPABLE=0** holds in uvicorn: one process, no re-exec, set before any child starts.

## New conditions
- **N1 (HIGH, blocks deploy): same-UID sibling processes.** These are the Playwright node driver and conversion children that are still importing. They could have `/proc/<sibling>/mem` written to when `kernel.yama.ptrace_scope=0`.
  - (a) The worker calls `PR_SET_DUMPABLE=0` before its imports.
  - (b) Both hosts run `ptrace_scope>=1`. The selftest prints the value and fails below 1. A Linux test checks that a sibling's mem cannot be opened.
  - Host status, 2026-10-04: the secondary host was already 1, persisted in its sysctl. The primary host was 0; the operator chose to set it to 1, and it was applied with `/etc/sysctl.d/99-ptrace-scope.conf`. Live value verified as 1.
- **N2 (MEDIUM, blocks deploy): onnxruntime telemetry.** onnxruntime bundles Microsoft telemetry (libcurl to `mobile.events.data.microsoft.com`). Set `ORT_DISABLE_TELEMETRY=1` in `WORKER_ENV`, in `worker_env()` and in the Dockerfile `ENV`. In production the child already has no sockets and the parent never imports onnxruntime. The exposure is unfiltered imports, such as pytest inside the image.
- **N3 (MEDIUM): pid cover for more syscalls.** Apply the 0-or-self cover to `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `migrate_pages` and `move_pages`. For `ioprio_set`, require `IOPRIO_WHO_PROCESS` and apply the cover. The selftest checks that `sched_setscheduler(ppid, SCHED_IDLE)` returns EPERM.
- **N4 (LOW): rewrite spec §14** to cover N1–N3 and the remaining sibling environ read.
- **N5 (existing):** MID-C3 `memory.peak`, MID-C9 container inspection on both hosts, and the secondary-host selftest are recorded as deploy evidence. Condition 14 (no unattended secondary-host deploy) still applies.

**Gate 3 sign-off (2026-10-04): APPROVED FOR DEPLOY.** N1–N4 are closed in code and tests at an earlier internal revision. What remains open is deploy evidence only: MID-C3 `memory.peak`, MID-C9 container inspection on both hosts, the secondary-host selftest showing `ptrace_scope=1`, and condition 14.
