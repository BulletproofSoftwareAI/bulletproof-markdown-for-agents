# Deployment

The service is a single container. `docker-compose.yml` is the reference
deployment: loopback-only port `127.0.0.1:8090`, non-root user, `pids_limit`,
`no-new-privileges`, a 2 GB memory limit and the rotated `json-file` log driver
(journald through `compose.journald.yaml`).

## Build

Compose pulls the published release image, pinned by digest in `docker-compose.yml`
(`ghcr.io/bulletproofsoftwareai/bulletproof-markdown-for-agents`, linux/amd64 and
linux/arm64, built from the release tag):

    docker compose pull

`app/requirements.txt` is resolved for `x86_64-manylinux_2_28` (see its
header) but carries the hashes of every published wheel of each pinned
version, so the same lock installs on amd64 and arm64: the image builds on
both, and the dev venv installs it on arm64 macOS. The full suite passes on
arm64 macOS and inside the arm64 Linux image. To run your own
build, `docker build -t markdown-for-agents:local .` and put that tag in `image:`.

## Run

    docker compose up -d          # pulls the pinned image if it is not there yet, then starts it
    curl -s http://127.0.0.1:8090/health

- **Port.** `127.0.0.1:8090` is this repo's row in the suite's shared
  [port table](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md).
  Move the host side with `MFA_PORT=<port>` (shell or a `.env` file next to
  `docker-compose.yml`); the container always listens on 8090.
- **Log driver.** The base compose file uses `json-file` with rotation
  (`max-size: 10m`, `max-file: 5`), which every Docker host has, Docker
  Desktop included. A Linux host whose SIEM reads the journal adds
  `compose.journald.yaml` to every compose call:
  `docker compose -f docker-compose.yml -f compose.journald.yaml up -d`. It
  sets `logging: driver: journald` with the tag `mfa-injection`, so injection
  verdicts reach the host journal (and the SIEM) without giving the container
  the journal socket. **Upgrading a journald host from 1.1.5 or earlier:** add
  `-f compose.journald.yaml` to your deploy commands before you pull this
  version, or the container starts logging to json-file and the journal (and
  any SIEM rule on `mfa-injection`) goes quiet.
- **Per-host settings** belong next to `docker-compose.yml`, not in it: the ones in
  `.env.example` (`INJECTION_TRUSTED_HOSTS`, `OLLAMA_BASE_URL`, ...) in a `.env` file,
  everything else (a smaller memory profile, other variables) in a compose override
  file. See `docs/CONFIGURATION.md`.
- **Container name.** The container is named `markdown-for-agents` unless
  `MFA_CONTAINER_NAME` is set (shell or a `.env` file next to
  `docker-compose.yml`). The `docker exec`/`docker logs`/`docker inspect`
  commands in these docs use the default name; substitute yours if you set it.
  A second copy on the same host needs its own name, port and project:
  `MFA_CONTAINER_NAME=mfa-2 MFA_PORT=8091 docker compose -p mfa-2 up -d`.
- **Host prerequisite for document conversion:** `kernel.yama.ptrace_scope >= 1`
  (`sysctl kernel.yama.ptrace_scope=1`, persisted under `/etc/sysctl.d/`).
  The worker selftest (below) fails otherwise.
- **Rollback.** The image is pinned by digest, so rolling back is putting the
  previous release's `image:` line back (for example
  `git checkout <previous tag> -- docker-compose.yml`) and
  `docker compose up -d --force-recreate`. Never roll back by
  setting `INJECTION_DETECTION=off`. The compose files of 1.3.0 and older
  start images where a misspelled `INJECTION_DETECTION` or
  `INJECTION_ENVELOPE` switches the protection off without a warning: after
  going back to one of them, check both spellings.

## Document conversion (markitdown, docs/markitdown-spec.md)

### Build and dependencies
- Builds are not byte-reproducible from the base-image digest alone: the
  Dockerfile runs `apt-get upgrade` at build time and then removes pip, so two
  builds on different days can differ in OS package versions.
- `app/requirements.in` pins `markitdown[pdf,docx,pptx,xlsx]==0.1.8`, the
  parser floors (`mammoth>=1.11.0`, `pdfminer.six>=20260107`,
  `pillow>=13.0.0`, MID-C4) and `pyseccomp==0.1.2` (the seccomp binding; a
  pure-ctypes `py3-none-any` wheel over the image's `libseccomp.so.2`).
- Lock regeneration is unchanged and runs IN PLACE, so existing pins are kept:
  `uv pip compile app/requirements.in --generate-hashes --python-version 3.12
  --python-platform x86_64-manylinux_2_28 -o app/requirements.txt`.
  The 2026-10-04 regeneration added 27 packages and changed no existing pin
  (`htmldate`, `websockets`, `pytz` unchanged). If a later regeneration moves a
  trafilatura transitive, run the full suite including
  `tests/test_golden_master.py`; on any failure pin the previous version in
  `requirements.in` with `# held: golden-master drift under <version>`. Never
  edit `tests/golden/baseline.json` to absorb drift.
- Supply chain: run `pip-audit -r app/requirements.txt --require-hashes` and
  `trivy fs --severity HIGH,CRITICAL .` after every lock change; the release
  gate is 0 HIGH/CRITICAL in the Python dependencies. The image itself is
  scanned with `trivy image`; base-OS findings with no upstream fix are
  recorded in [SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md).
- Image size grows by roughly 240 MB (onnxruntime, numpy, pandas, magika are
  hard dependencies of markitdown core even though only one converter runs).
  The local linux/amd64 build of 2026-10-04 is 1.62 GB. Check
  `df -h /var/lib/docker` on the host before building.
- SBOM and licence ledger (MID-C5, OD-19): `docs/sbom/<date>-markdown-for-agents-image.cdx.json`
  lists every Python distribution with its licence, plus the native code
  bundled inside wheels that package scanners miss (PDFium in pypdfium2, the
  Pillow codecs, expat, libseccomp). Regenerate it from the built image after
  any lock change; `tests/test_documents_worker.py` fails if it drifts from
  the lock:
  `docker run --rm --platform linux/amd64 -v "$PWD/tools:/tools:ro" markdown-for-agents:<tag> python /tools/make_sbom.py > docs/sbom/<date>-markdown-for-agents-image.cdx.json`

### Memory (OD-MID-4 A, MID-C3)
- Compose limit `memory: 2G` (was 1G), `cpus: "1.5"`, `pids_limit: 512`,
  `security_opt: no-new-privileges:true` (MID-C9).
- Precondition on every host: `free -m` shows at least 1.5 GB available beyond
  current use. A short host uses OD-MID-4 B (`memory: 1536M`,
  `DOC_CONVERT_CONCURRENCY: "1"`) through its compose override.
- Each conversion child has `RLIMIT_DATA = DOC_CONVERT_MEMORY_MB` (512) and
  `oom_score_adj=1000`, so a cgroup OOM kills a conversion, not uvicorn.
- MID-C3 evidence comes from `tools/mid_c3_measure.sh`, run ON the host
  (from your deploy script, or standalone against a running container). It prints `MID-C3 ...` lines:
  - `uvicorn_pid_before=` / `uvicorn_pid_after=` (container PID 1, checked to
    be uvicorn, plus its start time);
  - `worker cold start <N> ms; SELFTEST PASS VmData=<kB> ...` (one timed
    selftest);
  - `memory.peak reset=yes`, or normally `reset=no baseline=<bytes>`: Docker
    mounts the container cgroup read-only, so the baseline is the peak since
    the deploy recreated the container, and the final `memory.peak` covers
    startup and the load together;
  - `rlimit phase started <N> s into the load`, then one
    `RLIMIT worker=<n> round=<r> pid=<pid> outcome=<MemoryError(exit 10)|killed(signal N)|timeout> rc=<rc> exc=<name> peak_VmData_kB=<kB> peak_VmHWM_kB=<kB>`
    line per worker and `RLIMIT PASS rounds=<r> workers=<n> max_peak_VmData_kB=<kB> max_peak_VmHWM_kB=<kB> rlimit_kB=524288`;
  - `load pdf1=<code> pdf2=<code> html=<code> worker_peak_VmHWM_kB=<kB>`;
  - `playwright_renders=<n> health_after=<code>`, `memory.peak=<bytes>`, and
    `PASS ...` or `FAIL: <reason>` (exit 1).
- The load, all at the same time:
  - two public PDFs and one HTML page through path mode: two service workers
    plus one Playwright render;
  - the **rlimit phase**, started as soon as the first service worker exists.
    `tools/mid_c3_rlimit.py` is piped from the deploy tree into the container
    (`docker exec -i -u mfa markdown-for-agents python -I - /app 45`). Nothing
    is fetched or hosted for it. It calls the service's own
    `documents.run_worker` (same argv, `WORKER_ENV`, `-I`, new session, stdin
    feed) two at a time on the MID-C7 PDF Flate bomb, generated in memory
    (about 1 MB inflating to 1 GiB), round after round for
    `MID_C3_RLIMIT_SECONDS` (45, the DOC_CONVERT_TIMEOUT window).
- PASS requires all of:
  - `memory.peak` < 1,932,735,283 bytes (1.8 GiB, 90% of the 2G limit;
    `MID_C3_LIMIT_BYTES`);
  - the uvicorn PID and start time unchanged;
  - both public documents reaching a worker (HTTP 200, 422 or 504);
  - the page returning 200, and the container log showing
    `trying Playwright render` for it;
  - every rlimit worker ending in MemoryError (exit 10), killed or timed out,
    with sampled peak VmData of at least 50% of the rlimit;
  - `/health` returning 200 afterwards.
- Measured on linux/arm64 at the former DOC_CONVERT_TIMEOUT 20 s, with a 20 s
  rlimit window, as `mfa` in a 2G cgroup (uvicorn from this tree,
  both PDFs and the rlimit phase concurrent; that image had no Chromium, so
  no render). Every rlimit worker ended MemoryError with peak VmData
  428,740 kB of 524,288 kB (VmHWM up to 453 MB). Both PDFs hit their 504
  timeout, and `memory.peak` was 1,325,129,728 bytes (1263 MiB). The
  Chromium render adds to that on the host; the margin to 1843 MiB is about
  580 MiB.
- Load URLs (overridable; public only, never localhost, and no test files
  hosted on third-party services):
  - `MID_C3_PDF_1` `https://www.unicode.org/versions/Unicode15.0.0/UnicodeStandard-15.0.pdf`
    (15,310,249 bytes, SHA-256 `0e0fa571fab937c4427ed1bc8112ef85c16dafe2ee73ea1ee94fff358743fd85`)
  - `MID_C3_PDF_2` `https://www.govinfo.gov/content/pkg/BUDGET-2024-APP/pdf/BUDGET-2024-APP.pdf`
    (15,932,155 bytes, SHA-256 `6e0b3dc5f2f3f5bbab8ae5032bbc29207a8dbb290ba25ebafe3feb20dfe13c1e`)
  - `MID_C3_HTML_URL` `https://excalidraw.com/`: a JavaScript application
    whose static HTML gives trafilatura 7 tokens (below `MIN_CONTENT_TOKENS`
    30), so the service renders it in Playwright. If it ever stops qualifying,
    MID-C3 fails with "no Playwright render ran"; `https://example.com/` (18
    tokens) also qualifies. Wikipedia does not work: it answers the service's
    fetcher with 403.

### Selftest
`docker exec markdown-for-agents python -I /app/doc_worker.py --selftest 512`
prints `SELFTEST PASS VmData=<kB> expat=<version> seccomp=on
parent_environ=<blocked|dumpable-parent|n/a> ptrace_scope=<N>` and exits 0 only if, inside the
container: every converter imports under the memory limit (d), the seccomp
filter is installed with NO_NEW_PRIVS and a raw socket, `kill(parent)`,
`fork`, `unshare`, `setns` and foreign-pid `prlimit`/`setpriority`/
`sched_setaffinity` are refused, and `clone3` is ENOSYS, while threads still
work (e). The audit hook itself, identified by its own message, blocks an
outbound connect (b), a file write fails with EFBIG
(c), allocating twice the limit fails (a), expat is at least 2.6 (f), and
(g) the worker is non-dumpable and the HOST's `kernel.yama.ptrace_scope` is
at least 1. Below 1, or with Yama absent, it prints `ptrace_scope=<N|absent>`
then `SELFTEST FAIL g ptrace_scope`, and the deploy rolls back. Fix the host
(`sysctl kernel.yama.ptrace_scope=1`, persisted) before deploying.
Otherwise it prints `SELFTEST FAIL <letter>` and exits 1. Run it with stdout
on a pipe or terminal (as `docker exec` does): `RLIMIT_FSIZE=0` makes writes
to a regular file fail, so `... > file` exits 120 with no output.

### Operational side effects (CISO Gate 3)
- **Debuggers cannot attach to uvicorn.** At startup uvicorn calls `prctl(PR_SET_DUMPABLE, 0)` and refuses to start if that fails (adversarial-review A2). After that, `gdb`, `strace -p` and `py-spy` need `CAP_SYS_PTRACE` (for example `docker exec --privileged`, or root on the host with `nsenter`) to attach. Each conversion worker is made non-dumpable before it imports anything (N1).
- **onnxruntime telemetry is off.** `ORT_DISABLE_TELEMETRY=1` is set in the image `ENV` and in the worker environment (N2). Without it, `import onnxruntime` runs `sh -c blkid`, writes a device ID under `~/.cache`, and holds a Microsoft telemetry client. Do not remove it.

### Post-deploy checks
- Selftest PASS (above); `/health` shows `"documents":"on"`.
- A stable public PDF through path mode returns 200 with
  `x-markdown-source: document`, an envelope and `X-Injection-Detection: on`.
  Record the URL and its SHA-256 with your deploy evidence and use the same
  URL on every host.
- `docker inspect markdown-for-agents` shows `PidsLimit` 512 and
  `SecurityOpt` `no-new-privileges:true`.
- If you set `INJECTION_TRUSTED_HOSTS`: a request for a trusted host through
  your nginx header mode still returns 200 with `X-Injection-Detection: bypassed`.
- **MID-C3:** `tools/mid_c3_measure.sh` PASS (see "Memory" above).
- Worst-case document request time is ORIGIN_DEADLINE 30 + DOC_QUEUE_TIMEOUT
  10 + DOC_CONVERT_TIMEOUT 45 + INJECTION_SCAN_TIMEOUT 5 = 90 s.
  DOC_CONVERT_TIMEOUT was raised from 20 to 45 s (2026-10-04) after a
  MID-C3 run returned 504 for both 15 MB public PDFs at 20 s.
  Any client in front of the service (an agent's fetch wrapper, a deploy
  probe) needs a timeout above that 90 s worst case, e.g. `curl --max-time 100`.

### Running the Linux-only tests from a Mac
The seccomp, RLIMIT_DATA and oom_score_adj tests skip off Linux. Build the
image for your Mac's native architecture and run the suite inside it (the dev
dependencies install into the image's venv; the worker itself ignores them
because it runs `-I`):

    docker build -t markdown-for-agents:mid-test .
    docker run --rm --user root -v "$PWD":/src:rw -w /src \
      markdown-for-agents:mid-test sh -c \
      '/opt/venv/bin/python -m ensurepip >/dev/null && /opt/venv/bin/python -m pip install -q -r requirements-dev.txt && /opt/venv/bin/python -m pytest -q -o addopts= -rs'

The checkout must be mounted **writable** (`:rw`, the default; never `:ro`).
`tests/test_golden_master.py::test_detection_off_is_byte_identical` (the
`replay_off` fixture) runs `tools/capture_golden.py`, which writes
`tests/golden/.replay.json` into the tree and deletes it after reading. On a
read-only mount its 25 cases error and the rest pass. Because the container
runs as root, pytest's `.pytest_cache` is left root-owned on the host; to keep
your checkout untouched, mount a throwaway copy of it instead.

Do not add `--platform linux/amd64` on Apple Silicon. Under Rosetta the
sandbox cannot be exercised: installing the seccomp filter fails with
`OSError: [Errno 95] Operation not supported`, and `RLIMIT_DATA` makes Rosetta
itself abort (`rosetta error: mmap_anonymous_rw mmap failed`). Measured
2026-10-29: 22 of the `tests/test_documents_isolation.py` cases fail that way
under amd64 emulation and pass in the native arm64 image. The authoritative
x86_64 check is the selftest on a real x86_64 Linux host. The dev venv on
macOS installs the same hash lock as the image (README "Development").
