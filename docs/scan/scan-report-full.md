# Security Scan Report: bulletproof-markdown-for-agents

**Scan ID:** `ee23115d-fb91-4dd6-8f83-a2e031b9b186`
**Date:** 2026-07-24T19:24:36.954Z
**Score:** 1000/1000 (excellent)
**Branch:** main | **Commit:** `N/A`
**Profile:** standard

## Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 11 |
| Low | 10 |
| Info | 0 |
| **Total (open)** | **21** |

> **Note:** The counts above reflect _open_ findings only.
> 2 scanner(s) were skipped — see "Skipped Scanners" below.

## Scanners Executed

| Scanner | Status | Findings | Duration | Notes |
|---------|--------|----------|----------|-------|
| trivy | pass | 3 | 1.3s |  |
| gitleaks | pass | 0 | 0.4s |  |
| opengrep | pass | 11 | 5.0s |  |
| checkov | pass | 0 | 1.9s |  |
| grype | pass | 0 | 1.3s |  |
| syft | pass | 7 | 1.5s |  |
| package-validator | skipped | 0 | 0.0s |  |
| oxlint | skipped | 0 | 0.0s | _skipped: no_matching_files_ |
| ruff | pass | 0 | 0.0s |  |
| actionlint | pass | 0 | 0.0s |  |
| jscpd | pass | 0 | 0.0s |  |
| typos | pass | 0 | 0.0s |  |
| _file_inventory | pass | 0 | 0.0s |  |

## Medium Findings (11)

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `nginx/markdown-agents.conf:60`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `nginx/markdown-agents.conf:59`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `nginx/markdown-agents.conf:54`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Explicitly specify 'ssl_protocols TLSv1.2 TLSv1.3' to use secure TLS versions.

- **File:** `nginx/markdown-agents.conf:32`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.missing-ssl-version.missing-ssl-version`
- **CWE:** [CWE-326: Inadequate Encryption Strength](https://cwe.mitre.org/data/definitions/326.html)
- **OWASP:** A03:2017 - Sensitive Data Exposure

**What's wrong:** This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Explicitly specify 'ssl_protocols TLSv1.2 TLSv1.3' to use secure TLS versions.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Expl

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `markdown-agents.conf:60`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `markdown-agents.conf:59`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

- **File:** `markdown-agents.conf:54`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.request-host-used.request-host-used`
- **CWE:** [CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
- **OWASP:** A07:2021 - Identification and Authentication Failures

**What's wrong:** '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: '$http_host' and '$host' variables may contain a malicious value from attacker controlled 'Host' request header. Use an explicitly configured host value or a allow list for validation.

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Explicitly specify 'ssl_protocols TLSv1.2 TLSv1.3' to use secure TLS versions.

- **File:** `markdown-agents.conf:32`
- **Scanner:** opengrep
- **Rule:** `generic.nginx.security.missing-ssl-version.missing-ssl-version`
- **CWE:** [CWE-326: Inadequate Encryption Strength](https://cwe.mitre.org/data/definitions/326.html)
- **OWASP:** A03:2017 - Sensitive Data Exposure

**What's wrong:** This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Explicitly specify 'ssl_protocols TLSv1.2 TLSv1.3' to use secure TLS versions.

**Code:**
```
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: This server configuration is missing the 'ssl_protocols' directive. By default, this server will use 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2', and versions older than TLSv1.2 are known to be broken. Expl

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] Detected a python logger call with a potential hardcoded secret "Playwright fallback produced %d tokens for %s" being logged. This may lead to secret credentials being exposed. Make sure that the logger is not logging  sensitive information.

- **File:** `app/main.py:591`
- **Scanner:** opengrep
- **Rule:** `python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure`
- **CWE:** [CWE-532: Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html)
- **OWASP:** A09:2021 - Security Logging and Monitoring Failures

**What's wrong:** Detected a python logger call with a potential hardcoded secret "Playwright fallback produced %d tokens for %s" being logged. This may lead to secret credentials being exposed. Make sure that the logger is not logging  sensitive information.

**Code:**
```python
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: Detected a python logger call with a potential hardcoded secret "Playwright fallback produced %d tokens for %s" being logged. This may lead to secret credentials being exposed. Make sure that the logg

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-github-action compromises. Pin the reference to a full 40-character commit SHA instead, e.g. \`uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608\`.

- **File:** `.github/workflows/ci.yml:12`
- **Scanner:** opengrep
- **Rule:** `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag`
- **CWE:** [CWE-1357: Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)
- **OWASP:** A08:2021 - Software and Data Integrity Failures

**What's wrong:** GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-github-action compromises. Pin the reference to a full 40-character commit SHA instead, e.g. `uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608`.

**Code:**
```yaml
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-gi

**Action:** Plan to fix this issue in your next sprint or release.

---

### [MEDIUM] GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-github-action compromises. Pin the reference to a full 40-character commit SHA instead, e.g. \`uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608\`.

- **File:** `.github/workflows/ci.yml:11`
- **Scanner:** opengrep
- **Rule:** `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag`
- **CWE:** [CWE-1357: Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)
- **OWASP:** A08:2021 - Software and Data Integrity Failures

**What's wrong:** GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-github-action compromises. Pin the reference to a full 40-character commit SHA instead, e.g. `uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608`.

**Code:**
```yaml
requires login
```

**How to fix:** Review this finding and apply the appropriate fix based on the description: GitHub Actions step uses a mutable tag or branch reference. Tags and branch names can be silently repointed by the action owner, enabling supply-chain attacks — as seen in the trivy-action and kics-gi

**Action:** Plan to fix this issue in your next sprint or release.

---

## Low Findings (10)

- **SBOM-LICENSE-UNKNOWN**: Unknown License: uvicorn@0.34.0 (`/app/requirements.txt`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: trafilatura@2.0.0 (`/app/requirements.txt`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: playwright@1.50.0 (`/app/requirements.txt`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: httpx@0.28.1 (`/app/requirements.txt`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: fastapi@0.115.8 (`/app/requirements.txt`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: actions/setup-python@v5 (`/.github/workflows/ci.yml`)
- **SBOM-LICENSE-UNKNOWN**: Unknown License: actions/checkout@v4 (`/.github/workflows/ci.yml`)
- **LICENSE-Apache-2.0**: License Compliance: Apache-2.0 in  (`LICENSE`)
- **LICENSE-BSD-3-Clause**: License Compliance: BSD-3-Clause in httpx (`app/requirements.txt`)
- **DS-0026**: No HEALTHCHECK defined (`Dockerfile`)

## Skipped Scanners (2)

Scanners that did not run on this scan, with the reason why and how to enable them.

| Scanner | Reason | How to enable |
|---------|--------|---------------|
| `oxlint` | no_matching_files | No .js/.ts files found — Oxlint requires a JavaScript/TypeScript project |
| `package-validator` | unknown | _(no hint)_ |

## Recommendations

1. Update 3 vulnerable dependency/dependencies -- run `npm audit fix` or equivalent

---
*Generated by Code Hardener v0.1.0 | 2026-07-24T19:27:59.242Z*