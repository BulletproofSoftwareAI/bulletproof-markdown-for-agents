#!/usr/bin/env bash
# MID-C3 / REQ-MID-025 memory evidence for a running markdown-for-agents
# container (markitdown spec §9.4, OD-MID-4 A). Run ON the deploy host; the
# deploy scripts call it (a host's deploy script with
# MID_C3=1). It never deploys or changes anything except, where the kernel
# allows it, resetting the container cgroup's memory.peak counter.
#
# What it does:
#   1. records the uvicorn PID (container PID 1 = the uvicorn CMD; checked by
#      reading /proc/1/cmdline inside the container) and its start time,
#      then times one worker selftest (child cold start) and records its
#      SELFTEST PASS line, which carries VmData;
#   2. resets /sys/fs/cgroup/memory.peak (cgroup v2, namespace root inside the
#      container; writable reset needs kernel >= 6.12 and a writable mount) or,
#      if it cannot, records the baseline peak (the container was just
#      (re)created by the deploy, so the baseline covers only this deploy);
#   3. concurrently requests two large public PDFs and one HTML page through
#      path mode (two service conversion workers + one Playwright render),
#      sampling the workers' VmHWM while they run;
#   4. rlimit phase, started as soon as the first service worker exists while
#      that load is in flight: tools/mid_c3_rlimit.py is piped from the deploy
#      tree into the container (`docker exec -i -u mfa ... python -I -`) and
#      runs two workers at a time through the service's own run_worker (same
#      argv, WORKER_ENV, -I) on a generated PDF Flate bomb that inflates past
#      RLIMIT_DATA, round after round for MID_C3_RLIMIT_SECONDS. Nothing is
#      fetched or hosted for it. Each worker must end MemoryError (exit 10),
#      killed, or timed out; its peak VmData/VmHWM is printed;
#   5. reads memory.peak again, the uvicorn PID, the container log (a
#      Playwright render must have run) and /health.
#
# PASS (exit 0): memory.peak < MID_C3_LIMIT_BYTES (default 1.8 GiB = 90% of
# the 2G compose limit); the uvicorn PID and start time unchanged; both
# documents reached a conversion worker (HTTP 200, 422 or 504 — not
# 413/415/502/503, which never spawn one); the page returned 200 and the log
# shows "trying Playwright render"; every rlimit worker ended with the memory
# outcome; /health returns 200 afterwards.
# FAIL (exit 1) otherwise, with one "MID-C3 FAIL: <reason>" line.
#
# Documents: public, stable, 10-20 MB (under MAX_DOC_BYTES 20,000,000), so
# pdfminer works for most or all of the DOC_CONVERT_TIMEOUT budget (45 s;
# at the former 20 s both returned 504 on the reference host). Measured on linux/arm64 as the
# container user at 20 s: each worker reached ~200-250 MB VmHWM before the
# timeout (the timeout, not the 512 MB rlimit, bounds these two).
# The SSRF guard refuses loopback, so nothing can be served locally.
#   MID_C3_PDF_1   Unicode Standard 15.0 core spec, 15,310,249 bytes,
#                  sha256 0e0fa571fab937c4427ed1bc8112ef85c16dafe2ee73ea1ee94fff358743fd85
#   MID_C3_PDF_2   Budget of the U.S. Government FY2024, Appendix (GovInfo),
#                  15,932,155 bytes,
#                  sha256 6e0b3dc5f2f3f5bbab8ae5032bbc29207a8dbb290ba25ebafe3feb20dfe13c1e
#   MID_C3_HTML_URL a public page whose static HTML gives trafilatura fewer
#                  than MIN_CONTENT_TOKENS (30), so the service renders it in
#                  Playwright (default https://excalidraw.com/, a JavaScript
#                  application: 7 tokens static, measured 2026-10-04;
#                  https://example.com/ gives 18 if it ever stops qualifying).
#                  Wikipedia is unusable: it answers the service's fetcher 403.
# Docker mounts the container cgroup read-only, so the memory.peak reset is
# normally refused and the baseline (peak since the deploy recreated the
# container) is recorded instead; memory.peak after the load covers both.
# Tunables: CONTAINER, APP_BASE, MID_C3_LIMIT_BYTES, SAMPLE_INTERVAL (s),
# LOAD_TIMEOUT (s, per request), MID_C3_RLIMIT_SECONDS (default 45 = DOC_CONVERT_TIMEOUT, so the
# rlimit workers span the whole window the service workers can run),
# MID_C3_APP_DIR (service code in the container, default /app),
# RLIMIT_START_WAIT (s to wait for the first service worker, default 15).

set -euo pipefail

CONTAINER="${CONTAINER:-markdown-for-agents}"
APP_BASE="${APP_BASE:-http://127.0.0.1:8090}"
MID_C3_PDF_1="${MID_C3_PDF_1:-https://www.unicode.org/versions/Unicode15.0.0/UnicodeStandard-15.0.pdf}"
MID_C3_PDF_2="${MID_C3_PDF_2:-https://www.govinfo.gov/content/pkg/BUDGET-2024-APP/pdf/BUDGET-2024-APP.pdf}"
MID_C3_HTML_URL="${MID_C3_HTML_URL:-https://excalidraw.com/}"
MID_C3_LIMIT_BYTES="${MID_C3_LIMIT_BYTES:-1932735283}"   # floor(1.8 * 2^30)
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"
LOAD_TIMEOUT="${LOAD_TIMEOUT:-120}"
MID_C3_RLIMIT_SECONDS="${MID_C3_RLIMIT_SECONDS:-45}"
MID_C3_APP_DIR="${MID_C3_APP_DIR:-/app}"
RLIMIT_START_WAIT="${RLIMIT_START_WAIT:-15}"
RLIMIT_DRIVER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/mid_c3_rlimit.py"
PEAK_FILE="/sys/fs/cgroup/memory.peak"

say() { printf 'MID-C3 %s\n' "$*"; }
fail() { say "FAIL: $*"; exit 1; }

uvicorn_id() {
    docker inspect -f '{{.State.Pid}} {{.State.StartedAt}}' "$CONTAINER"
}

read_peak() {
    docker exec "$CONTAINER" cat "$PEAK_FILE"
}

worker_hwm_kb() {
    # Largest VmHWM among live doc_worker.py processes (0 if none). status and
    # cmdline stay world-readable for the non-dumpable workers.
    # shellcheck disable=SC2016 # expanded by the container's sh, not here
    docker exec "$CONTAINER" sh -c '
        m=0
        for p in /proc/[0-9]*; do
            case "$(tr "\0" " " < "$p/cmdline" 2>/dev/null)" in
                *doc_worker.py*)
                    h=$(awk "/^VmHWM/{print \$2}" "$p/status" 2>/dev/null)
                    [ -n "$h" ] && [ "$h" -gt "$m" ] && m=$h ;;
            esac
        done
        echo "$m"' 2>/dev/null || echo 0
}

[ -f "$RLIMIT_DRIVER" ] || fail "missing $RLIMIT_DRIVER (sync the whole tools/ dir)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- 1. uvicorn identity ---------------------------------------------------
cmd1="$(docker exec "$CONTAINER" cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ')" \
    || fail "cannot read PID 1 cmdline in $CONTAINER"
case "$cmd1" in *uvicorn*) ;; *) fail "container PID 1 is not uvicorn ($cmd1)" ;; esac
before="$(uvicorn_id)" || fail "docker inspect failed"
say "uvicorn_pid_before=${before% *} started=${before#* }"

# --- 1b. worker cold start (selftest VmData + wall time) ---------------------
now_ms() {  # GNU date (the deploy hosts); empty where %N is unsupported
    local n
    n="$(date +%s%N 2>/dev/null)" || n=""
    case "$n" in ''|*[!0-9]*) echo "" ;; *) echo $((n / 1000000)) ;; esac
}
t0="$(now_ms)"
# shellcheck disable=SC2016 # expanded by the container's sh
st="$(docker exec "$CONTAINER" sh -c \
    'python -I /app/doc_worker.py --selftest "${DOC_CONVERT_MEMORY_MB:-512}"' 2>&1)" \
    || fail "worker selftest failed: $(printf '%s' "$st" | tail -n 1)"
t1="$(now_ms)"
st="$(printf '%s' "$st" | tail -n 1)"
case "$st" in "SELFTEST PASS "*) ;; *) fail "worker selftest did not pass: $st" ;; esac
if [ -n "$t0" ] && [ -n "$t1" ]; then cold="$((t1 - t0)) ms"; else cold="unmeasured (no date %N)"; fi
say "worker cold start $cold; $st"

# --- 2. memory.peak reset or baseline --------------------------------------
limit_max="$(docker exec "$CONTAINER" cat /sys/fs/cgroup/memory.max 2>/dev/null || echo unknown)"
# shellcheck disable=SC2016
if docker exec "$CONTAINER" sh -c 'echo 0 > "$1"' sh "$PEAK_FILE" 2>/dev/null; then
    say "memory.peak reset=yes memory.max=$limit_max"
else
    baseline="$(read_peak)" || fail "$PEAK_FILE unreadable (cgroup v2 required)"
    say "memory.peak reset=no baseline=$baseline (peak since container start) memory.max=$limit_max"
fi

# --- 3+4. concurrent load + rlimit phase -------------------------------------
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
load() {  # $1 name, $2 target URL
    curl -sS -o /dev/null -w '%{http_code}' --max-time "$LOAD_TIMEOUT" \
        "${APP_BASE}/$2" > "$TMP/$1" 2>/dev/null || echo 000 > "$TMP/$1"
}
load pdf1 "$MID_C3_PDF_1" &
p1=$!
load pdf2 "$MID_C3_PDF_2" &
p2=$!
load html "$MID_C3_HTML_URL" &
p3=$!
start_rlimit() {
    docker exec -i -u mfa "$CONTAINER" python -I - "$MID_C3_APP_DIR" "$MID_C3_RLIMIT_SECONDS" \
        < "$RLIMIT_DRIVER" > "$TMP/rlimit" 2>&1
}
alive() { local p; for p in "$@"; do kill -0 "$p" 2>/dev/null && return 0; done; return 1; }
hwm=0
p4=""
load_start=$SECONDS
while alive "$p1" "$p2" "$p3" ${p4:+"$p4"}; do
    h="$(worker_hwm_kb)"
    case "$h" in ''|*[!0-9]*) h=0 ;; esac
    [ "$h" -gt "$hwm" ] && hwm=$h
    if [ -z "$p4" ] && alive "$p1" "$p2" \
        && { [ "$h" -gt 0 ] || [ $((SECONDS - load_start)) -ge "$RLIMIT_START_WAIT" ]; }; then
        say "rlimit phase started $((SECONDS - load_start)) s into the load"
        start_rlimit &
        p4=$!
    fi
    sleep "$SAMPLE_INTERVAL"
done
wait "$p1" "$p2" "$p3" || true
rl_rc=1
if [ -n "$p4" ]; then
    if wait "$p4"; then rl_rc=0; else rl_rc=$?; fi
fi
c1="$(cat "$TMP/pdf1")"; c2="$(cat "$TMP/pdf2")"; c3="$(cat "$TMP/html")"
say "load pdf1=$c1 pdf2=$c2 html=$c3 worker_peak_VmHWM_kB=$hwm (rlimit $((512 * 1024)) kB)"
if [ -f "$TMP/rlimit" ]; then
    while IFS= read -r line; do say "$line"; done < "$TMP/rlimit"
fi

# --- 5. verdict --------------------------------------------------------------
peak="$(read_peak)" || fail "$PEAK_FILE unreadable after load"
after="$(uvicorn_id)" || fail "docker inspect failed after load"
say "uvicorn_pid_after=${after% *} started=${after#* }"
renders="$(docker logs --since "$since" "$CONTAINER" 2>&1 | grep -c "trying Playwright render" || true)"
health="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$APP_BASE/health" 2>/dev/null || echo 000)"
say "playwright_renders=$renders health_after=$health"
say "memory.peak=$peak bytes ($((peak / 1048576)) MiB) limit=$MID_C3_LIMIT_BYTES bytes ($((MID_C3_LIMIT_BYTES / 1048576)) MiB)"

[ "$before" = "$after" ] || fail "uvicorn PID or start time changed ($before -> $after)"
for c in "$c1" "$c2"; do
    case "$c" in
        200|422|504) ;;
        *) fail "a document never reached a conversion worker (HTTP $c); the load proves nothing" ;;
    esac
done
[ "$c3" = "200" ] || fail "HTML request returned HTTP $c3"
[ "${renders:-0}" -ge 1 ] || fail "no Playwright render ran for $MID_C3_HTML_URL (set MID_C3_HTML_URL to a page trafilatura finds thin)"
[ -n "$p4" ] || fail "the load ended before any service worker started; the rlimit phase never overlapped it"
[ "$rl_rc" -eq 0 ] || fail "rlimit phase failed (exit $rl_rc): $(tail -n 1 "$TMP/rlimit" 2>/dev/null)"
[ "$health" = "200" ] || fail "/health returned HTTP $health after the load"
[ "$peak" -lt "$MID_C3_LIMIT_BYTES" ] || fail "memory.peak $peak >= $MID_C3_LIMIT_BYTES"
say "PASS memory.peak=$peak < $MID_C3_LIMIT_BYTES; uvicorn PID ${before% *} unchanged; two workers at RLIMIT_DATA alongside two documents and a Playwright render; /health 200"
