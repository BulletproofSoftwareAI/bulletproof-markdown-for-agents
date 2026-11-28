# Accepted security risk — container image — bulletproof-markdown-for-agents

Generated 2026-11-28 by `image-risk.py` from `trivy image --severity HIGH,CRITICAL` on the release image.
Base OS: ubuntu 24.04.

These HIGH/CRITICAL findings are in **base operating-system packages for which the distribution has published no fixed version**. They cannot be removed by upgrading. They are accepted until a fix ships; rebuilding the image picks the fix up automatically if the Dockerfile upgrades OS packages at build time (check that it does).
Any vulnerability that HAS a fix, and any vulnerability in an application (language) dependency, blocks a release instead and is never listed here.

Accepted: **2** (CRITICAL 0, HIGH 2).

| Severity | Package | Installed | CVE |
|---|---|---|---|
| HIGH | gstreamer1.0-plugins-bad | 1.24.2-1ubuntu4 | CVE-2025-3887 |
| HIGH | libgstreamer-plugins-bad1.0-0 | 1.24.2-1ubuntu4 | CVE-2025-3887 |
