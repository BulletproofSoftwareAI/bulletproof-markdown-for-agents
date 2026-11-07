# C-15 (adversarial review, operator decision 2026-10-02): Microsoft's Playwright
# image pinned by digest ships Chromium + its system libraries at /ms-playwright,
# replacing an unverified runtime `playwright install chromium` download.
# v1.50.0-noble = Ubuntu 24.04 / Python 3.12, matching playwright==1.50.0 and the
# lockfile's --python-version 3.12. Bump tag AND digest together with playwright.
# Node.js security release 2026-10-21 (CVE-2026-111497 Brotli RCE et al., fixed in
# 22.23.4): playwright 1.50.0's driver bundles Node 22.13.1 and no playwright release
# ships a patched Node yet, so the driver binary is replaced with the official glibc
# build below. Drop this stage and the COPY once playwright is bumped to a release whose
# driver bundles Node >= 22.23.4.
FROM node:22.23.4-bookworm-slim@sha256:de170b39439eb0e5a3444ad7d60b015614a381e10fecae2e30ec9e735122f38d AS patched-node
FROM mcr.microsoft.com/playwright/python:v1.50.0-noble@sha256:706130e55f22d2c81e272e0bf987be194bbbca232ab554b440f3116e74b00b60

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
# C-14: /app is read-only to mfa, so Python must not try to write __pycache__ there.
ENV PYTHONDONTWRITEBYTECODE=1
# CISO N2: onnxruntime's Linux wheel bundles Microsoft telemetry (libcurl to
# *.events.data.microsoft.com; at import it runs `sh -c blkid` and writes a
# device ID under $HOME/.cache). Honoured by 1.30.0 — measured, not assumed.
ENV ORT_DISABLE_TELEMETRY=1

WORKDIR /app

COPY app/requirements.txt .
# Hash-locked from app/requirements.in; every dependency ships a wheel. Ubuntu's
# system Python is externally managed (PEP 668), so install into a venv. The base
# image omits python3.12-venv (ensurepip); it comes from Ubuntu's signed archive.
# A venv rather than --break-system-packages: pip skips hash checks for packages
# the base image already ships (playwright, greenlet, ...), a venv does not.
# Release rule (2026-10-29): OS packages are upgraded at build time so every
# fixed Ubuntu CVE is picked up on rebuild; the base image's unused global
# virtualenv tooling (/usr/local/lib/python3.12/dist-packages: virtualenv,
# distlib, filelock, platformdirs) is removed; pip/setuptools/wheel are current
# in both the system Python and the app venv.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends python3.12-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip uninstall -y --break-system-packages virtualenv distlib filelock platformdirs \
    && python3 -m pip install --no-cache-dir --break-system-packages --upgrade pip setuptools wheel \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt \
    && /opt/venv/bin/python -m pip uninstall -y pip \
    && python3 -m pip uninstall -y --break-system-packages pip
# ^ pip is not needed at runtime. Removing it (venv and system) also removes
#   the dependencies it vendors (pip/_vendor/vendor.txt pins urllib3, msgpack
#   and setuptools versions that image scanners report as HIGH). To install
#   test tools into the image, bootstrap pip first: `python -m ensurepip`.
COPY --from=patched-node /usr/local/bin/node /opt/venv/lib/python3.12/site-packages/playwright/driver/node
ENV PATH=/opt/venv/bin:$PATH

# F3: `COPY app/main.py .` shipped an image without app/injection.py —
# the build succeeded and the container crashed on import.
COPY app/ .

# Create the non-root runtime user.
# C-14: /app stays root-owned and unwritable by mfa (dirs 0755, files 0644) so a
# parser/Chromium compromise cannot persist by rewriting the filter. mfa owns
# only its home (useradd -m); the browsers in /ms-playwright are root-owned, read-only.
RUN useradd -m -s /bin/bash mfa \
    && chown -R root:root /app \
    && find /app -type d -exec chmod 0755 {} + \
    && find /app -type f -exec chmod 0644 {} + \
    && chmod -R go-w /ms-playwright
# ^ the base image ships /ms-playwright world-writable (drwxrwxrwx, verified
#   2026-10-02); left that way mfa could replace the Chromium binary itself.
USER mfa

EXPOSE 8090

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1", "--log-level", "info"]
