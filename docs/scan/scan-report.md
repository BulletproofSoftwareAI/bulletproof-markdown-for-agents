# Security Scan Report — bulletproof-markdown-for-agents

> **Historical (2026-07-27, version 1.0.0 source tree).** The zero critical/high result below is for the July code scan only. It does not cover the current container image: base-OS packages with no upstream fix are listed, with dates, in [../SECURITY-ACCEPTED-RISK.md](../SECURITY-ACCEPTED-RISK.md).


Independent security scan performed with **Code Hardener** using the `standard` scan
profile (12 code-appropriate scanners: trivy, gitleaks, opengrep, checkov, grype,
syft, oxlint, ruff, bandit, dockle, hadolint).

## Result

| Metric | Value |
|--------|-------|
| **Score** | **927 / 1000** (quality level: *excellent*) |
| **Critical** | **0** |
| **High** | **0** |
| Medium | 11 |
| Low | 10 |
| Info | 0 |
| Secret scan (gitleaks) | **PASS** — no secrets detected |
| Scan profile | `standard` |
| Branch | `main` |

At that scan: zero critical and zero high findings. Every critical/high identified in the initial
scan was fixed and verified in a re-scan.

## What was fixed

The initial `standard` scan surfaced two **HIGH** findings and several lower-severity
items. All highs were remediated and confirmed by re-scan.

| Severity | Tool / rule | File | Fix |
|----------|-------------|------|-----|
| HIGH | opengrep `dockerfile.security.missing-user` | `Dockerfile` | Re-affirmed the non-root user `mfa` as the explicit, final `USER` directive immediately before `CMD`, removing any ambiguity about the runtime user. |
| HIGH | dockle `DS-0002` — *Image user should not be 'root'* | `Dockerfile` | Same fix. The built image's config user is now unambiguously `mfa` (verified: `docker inspect --format '{{.Config.User}}'` → `mfa`; `docker run … id -un` → `mfa`). |
| MEDIUM | opengrep `github-actions-mutable-action-tag` | `.github/workflows/ci.yml` | Pinned `actions/checkout` and `actions/setup-python` to full 40-character commit SHAs (keeping a `# v4` / `# v5` comment for readability). |
| LOW | dockle `DS-0026` — *No HEALTHCHECK defined* | `Dockerfile` | Added a `HEALTHCHECK` instruction probing `GET /health`, so a plain `docker run` also gets liveness monitoring (Compose already defined one). |

### Verification of the container fix

```text
$ docker inspect <image> --format '{{.Config.User}}'
mfa
$ docker run --rm --entrypoint sh <image> -c 'id -un'
mfa
```

## What remains (low-risk, documented — not blocking)

The residual medium/low findings below are intentional, false positives, or informational.
None represent an exploitable weakness in the shipped service.

### Mediums

- **`github-actions-mutable-action-tag` on `ci.yml:11–12` (2×).** These persist in the
  scan output even though the workflow is now pinned to full commit SHAs
  (`actions/checkout@11d5960…`, `actions/setup-python@a26af69…`). The opengrep rule
  keys off the trailing `# v4` / `# v5` **comment**, not the actual `uses:` reference —
  a false positive. Full-SHA pinning is exactly the recommended mitigation, and keeping
  the version comment is standard practice. No action needed.
- **`nginx request-host-used` (3×) and `missing-ssl-version` (1×) on the nginx config
  fragment(s).** `nginx/markdown-agents.conf` (and its identical repo-root copy) is an
  **include-only** snippet designed to be dropped **inside** an operator's existing
  `server { }` block that already terminates TLS. It therefore does not define
  `ssl_protocols`, and it forwards `$host`/`$scheme` on purpose (the whole point of the
  content-negotiation route). The [Administrator guide](../ADMINISTRATOR.md#nginx-content-negotiation-integration)
  documents that TLS is the host's responsibility. Expected for a fragment.
- **`python-logger-credential-disclosure` on `app/main.py:591`.** This is a
  `log.info(...)` line that logs the **token count and origin URL** of a successful
  Playwright render (`"Playwright fallback produced %d tokens for %s"`). No credential,
  secret, or user data is logged — the heuristic fires on the word/pattern, not on an
  actual secret. False positive.

### Lows

- **`SBOM-LICENSE-UNKNOWN` (7×).** License metadata is not embedded in
  `requirements.txt` or the workflow file. Actual licenses are documented in
  [SBOM.md](../SBOM.md): the pip packages are MIT / BSD-3-Clause / Apache-2.0, and both
  GitHub Actions are MIT (published by GitHub). No missing license.
- **`LICENSE-Apache-2.0` / `LICENSE-BSD-3-Clause` (informational).** These merely note
  the presence of permissive licenses for review — all are compatible with this
  project's Apache-2.0 license.

> Note (§ residual policy): mediums/lows here are not chased to zero because doing so
> would mean editing include-only fragments to satisfy a rule that does not apply to
> them, or suppressing verifiable false positives. They are documented honestly instead.

## Artifacts

Signed, machine-readable outputs from the final clean scan:

- **[bulletproof-markdown-for-agents-scan-report.pdf](bulletproof-markdown-for-agents-scan-report.pdf)** —
  full assurance report (12 pages). Page 1 is the cryptographically-signed attestation
  certificate (in-toto, Ed25519) with the 927/1000 score.
- **[attestation.json](attestation.json)** — in-toto attestation (Ed25519 signature,
  subject digest).
- **[scan-report.sarif.json](scan-report.sarif.json)** — SARIF 2.1.0 findings (paths
  normalized).
- **[scan-report-full.md](scan-report-full.md)** — full Markdown findings report.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [../LICENSE](../../LICENSE) and [../NOTICE](../../NOTICE).
