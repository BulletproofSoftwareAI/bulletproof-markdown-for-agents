# Software Bill of Materials — bulletproof-markdown-for-agents

The current, authoritative SBOM is the image SBOM
[`sbom/2026-11-05-markdown-for-agents-image.cdx.json`](sbom/2026-11-05-markdown-for-agents-image.cdx.json)
(CycloneDX 1.5, 86 components), generated on 2026-11-05 from a linux/amd64 build of the 1.1.3
lock and updated in place for each later dependency bump (`opentelemetry-api` 1.45.2,
`soupsieve` 4.1 in 1.1.6, `lxml-html-clean` 0.4.7 in 1.2.0), so it lists the current lock: every Python distribution installed in
the image from the
hash-locked [`app/requirements.txt`](../app/requirements.txt), with its declared licence, plus
the native code bundled inside wheels that package scanners miss (PDFium in pypdfium2, the
Pillow codecs, expat, libseccomp). `tests/test_documents_worker.py` fails if it drifts from
the lock. [`sbom/2026-10-29-markdown-for-agents-image.cdx.json`](sbom/2026-10-29-markdown-for-agents-image.cdx.json)
describes the 2026-10-29 image (1.1.0 to 1.1.2) and is kept as a historical record; it differs
from the 2026-11-05 SBOM in three packages: `opentelemetry-api` (1.45.0 there, 1.45.2 now),
`soupsieve` (2.10 there, 4.1 now) and `lxml-html-clean` (0.4.5 there, 0.4.7 now). The older [`markdown-for-agents.cyclonedx.json`](markdown-for-agents.cyclonedx.json)
describes the 1.0 image (five dependencies, not locked) and is kept only as a historical record.

## Direct Python dependencies

Source of truth: [`app/requirements.in`](../app/requirements.in), resolved and hash-locked in
`app/requirements.txt`. Versions below are the locked ones; licences are as declared in the
image SBOM.

| Package | Locked version | Declared licence | Role in the service |
|---------|----------------|------------------|---------------------|
| fastapi | 0.142.2 | MIT | Web framework / routing |
| starlette | 1.7.0 | BSD-3-Clause | ASGI toolkit under FastAPI (floor `>=1.3.1`) |
| uvicorn[standard] | 0.34.0 | BSD | ASGI server |
| httpx | 0.28.1 | BSD | Async HTTP client for upstream fetches (SSRF-pinned transport) |
| httpcore | 1.0.9 | BSD-3-Clause | httpx transport layer; imported directly by the pinned-DNS backend |
| anyio | 4.15.1 | MIT | Async runtime; imported directly by the SSRF guard |
| trafilatura | 2.0.0 | Apache-2.0 | HTML → Markdown extraction |
| playwright | 1.50.0 | Apache-2.0 | Headless-Chromium render fallback |
| markdown-it-py | 4.2.0 | MIT | CommonMark parser used by the defang step |
| mdurl | 0.1.2 | MIT | URL helpers for markdown-it-py |
| markitdown[pdf,docx,pptx,xlsx] | 0.1.8 | MIT | Document conversion (one converter per sandboxed child) |
| mammoth | 1.11.0 | BSD | DOCX parser (floor) |
| pdfminer.six | 20260107 | MIT | PDF parser (floor) |
| pillow | 13.0.0 | MIT-CMU | Image codecs (floor `>=13.0.0`) |
| pyseccomp | 0.1.2 | MIT | seccomp binding for the conversion child |

Fifteen direct requirements; with their transitive closure the image installs the 86
components in the image SBOM. Licence metadata there is as each package declares it
(SPDX ids, trove classifiers or free text); 13 components declare none in their metadata.

## Runtime / container components

| Component | Version | Notes |
|-----------|---------|-------|
| Base image | `mcr.microsoft.com/playwright/python:v1.50.0-noble` (Ubuntu 24.04), pinned by digest | Declared in [`Dockerfile`](../Dockerfile); carries Chromium and its system libraries |
| Chromium | Bundled with Playwright 1.50.0 | Used only when the render fallback runs |
| Node.js | 22.23.4 (copied from a digest-pinned `node:22.23.4-bookworm-slim` stage) | Replaces the Playwright driver's bundled Node |

The image runs as the non-root user `mfa`. Base-OS findings with no published fix are listed in
[SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md).

## Regenerating the SBOM

Regenerate the image SBOM from the built image after any lock change (see
[DEPLOYMENT.md](DEPLOYMENT.md)):

```bash
docker run --rm --platform linux/amd64 -v "$PWD/tools:/tools:ro" markdown-for-agents:<tag> \
  python /tools/make_sbom.py > docs/sbom/<date>-markdown-for-agents-image.cdx.json
```

## Notes on scanner "Unknown License" findings

The security scan reports low-severity `SBOM-LICENSE-UNKNOWN` entries for the pip
packages and for the two GitHub Actions (`actions/checkout`, `actions/setup-python`).
These reflect that license metadata is not embedded in `requirements.txt` / the
workflow file — not a missing license. Actual licenses are: pip packages as declared
in the image SBOM; both GitHub Actions are MIT-licensed by GitHub. See
[scan/scan-report.md](scan/scan-report.md).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
