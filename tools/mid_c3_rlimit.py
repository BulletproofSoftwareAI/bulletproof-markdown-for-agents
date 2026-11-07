"""MID-C3 rlimit phase (REQ-MID-025): two conversion workers driven to their
RLIMIT_DATA at the same time, inside the running container.

Not run directly: tools/mid_c3_measure.sh pipes this file from the deploy tree
into the container, as the container user, with nothing fetched or hosted:

    docker exec -i -u mfa <container> python -I - /app <seconds> < tools/mid_c3_rlimit.py

The workers are started by the service's own ``documents.run_worker`` (imported
from /app), so the argv (``sys.executable -I /app/doc_worker.py pdf <mem_mb>
<cpu_soft> <max_output>``), the WORKER_ENV-only environment, the new session
and the stdin feed are exactly what a request gets. Limits come from the
container's own env with the service defaults (DOC_CONVERT_TIMEOUT 45,
DOC_CONVERT_MEMORY_MB 512, DOC_MAX_OUTPUT_BYTES 2,000,000).

Input: the MID-C7 PDF Flate bomb (tests/test_documents_security.py
``_flate_bomb``, tools/make_doc_fixtures.py ``pdf_bytes(raw_stream=...)``),
generated here: a ~1 MB one-page PDF whose content stream inflates to
2 x DOC_CONVERT_MEMORY_MB MiB of zeros, so pdfminer's zlib.decompress grows
its buffer until RLIMIT_DATA refuses it.

Rounds of two concurrent workers repeat until <seconds> have passed (at least
one round), so workers sit at the rlimit for the whole window the caller's
public-document and HTML load is in flight. A sampler reads every live
worker's /proc/<pid>/status (world-readable even for non-dumpable processes)
every 20 ms for its peak VmData and VmHWM.

Each worker must end with the memory outcome: exit 10 with exception name
MemoryError, killed by a signal (cgroup OOM), or the conversion timeout.
Anything else (it converted, a non-memory exception, a sandbox failure) means
the rlimit was not what stopped it, and the phase fails. The sampled peak
VmData must also reach AT_RLIMIT_FRACTION of the rlimit, so "at the rlimit" is
observed, not inferred (measured on linux/arm64: 428,740 of 524,288 kB, 82%;
the refused allocation is the next zlib output block, not the first one).

Output: one ``RLIMIT worker ...`` line per worker, then ``RLIMIT PASS ...``
(exit 0) or ``RLIMIT FAIL: <reason>`` (exit 1). Exit 2: bad arguments or
the service module cannot be imported.
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
import zlib

SAMPLE_SECONDS = 0.02
AT_RLIMIT_FRACTION = 0.5
CHUNK = 1 << 20


def flate_bomb(expanded: int) -> bytes:
    """Same construction as tests/test_documents_security.py::_flate_bomb."""
    comp = zlib.compressobj(9)
    zeros = b"\x00" * CHUNK
    parts = [comp.compress(zeros) for _ in range(expanded // CHUNK)]
    parts.append(comp.flush())
    return b"".join(parts)


def bomb_pdf(stream: bytes) -> bytes:
    """tools/make_doc_fixtures.py::pdf_bytes(b"", raw_stream=stream): a
    one-page PDF with a correct xref and a /FlateDecode content stream."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << "
        b"/Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream
        + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for num, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % num + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, xref)
    return bytes(out)


def _status_kb(pid: int, field: str) -> int:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith(field + ":"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _child_workers(me: int) -> list[int]:
    pids = []
    try:
        names = os.listdir("/proc")
    except OSError:  # no procfs (not Linux): nothing observable
        return pids
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                if b"doc_worker.py" not in fh.read():
                    continue
        except OSError:
            continue
        if _status_kb(pid, "PPid") == me:
            pids.append(pid)
    return pids


async def _sample(stop: asyncio.Event, peaks: dict[int, list[int]]) -> None:
    me = os.getpid()
    while not stop.is_set():
        for pid in _child_workers(me):
            data, hwm = _status_kb(pid, "VmData"), _status_kb(pid, "VmHWM")
            cur = peaks.setdefault(pid, [0, 0])
            cur[0], cur[1] = max(cur[0], data), max(cur[1], hwm)
        await asyncio.sleep(SAMPLE_SECONDS)


def classify(documents, res) -> str | None:
    """The memory outcome, or None if something else stopped the worker."""
    if res.outcome is documents.DocOutcome.TIMEOUT:
        return "timeout"
    if res.returncode is not None and res.returncode < 0:
        return f"killed(signal {-res.returncode})"
    if res.returncode == documents.EXIT_EXCEPTION and res.exc_name == "MemoryError":
        return "MemoryError(exit 10)"
    return None


async def run(documents, seconds: float) -> int:
    timeout = float(os.environ.get("DOC_CONVERT_TIMEOUT", "45"))
    mem_mb = max(64, int(os.environ.get("DOC_CONVERT_MEMORY_MB", "512")))
    max_output = max(1, int(os.environ.get("DOC_MAX_OUTPUT_BYTES", "2000000")))
    body = bomb_pdf(flate_bomb(2 * mem_mb * CHUNK))
    print(f"RLIMIT input flate-bomb pdf {len(body)} bytes inflating to "
          f"{2 * mem_mb} MiB; rlimit {mem_mb * 1024} kB; timeout {timeout:g} s", flush=True)

    peaks: dict[int, list[int]] = {}
    stop = asyncio.Event()
    sampler = asyncio.create_task(_sample(stop, peaks))
    results = []
    start = time.monotonic()
    try:
        while True:
            pair = await asyncio.gather(*(
                documents.run_worker("pdf", body, timeout=timeout, max_output=max_output,
                                     mem_mb=mem_mb) for _ in range(2)))
            results.extend(pair)
            if time.monotonic() - start >= seconds:
                break
    finally:
        stop.set()
        await sampler

    failures = []
    max_data = max_hwm = 0
    for n, res in enumerate(results, start=1):
        data, hwm = peaks.get(res.pid, [0, 0])
        max_data, max_hwm = max(max_data, data), max(max_hwm, hwm)
        verdict = classify(documents, res)
        print(f"RLIMIT worker={n} round={(n + 1) // 2} pid={res.pid} "
              f"outcome={verdict or res.outcome.value} rc={res.returncode} "
              f"exc={res.exc_name} peak_VmData_kB={data} peak_VmHWM_kB={hwm}", flush=True)
        if verdict is None:
            failures.append(f"worker {n} ended {res.outcome.value} rc={res.returncode} "
                            f"exc={res.exc_name}, not a memory outcome")
    summary = (f"rounds={len(results) // 2} workers={len(results)} "
               f"max_peak_VmData_kB={max_data} max_peak_VmHWM_kB={max_hwm} "
               f"rlimit_kB={mem_mb * 1024}")
    if not failures and max_data < AT_RLIMIT_FRACTION * mem_mb * 1024:
        failures.append(f"sampled peak VmData {max_data} kB is below "
                        f"{AT_RLIMIT_FRACTION:.0%} of the rlimit; workers never observed at it")
    if failures:
        print(f"RLIMIT FAIL: {failures[0]} ({summary})", flush=True)
        return 1
    print(f"RLIMIT PASS {summary}", flush=True)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("RLIMIT FAIL: usage: python -I - <app-dir> <seconds>", flush=True)
        return 2
    app_dir, raw_seconds = argv
    try:
        seconds = float(raw_seconds)
    except ValueError:
        print(f"RLIMIT FAIL: seconds not a number: {raw_seconds!r}", flush=True)
        return 2
    sys.path.insert(0, app_dir)
    try:
        import documents  # noqa: PLC0415 - the service's own module, from app_dir
    except ImportError as exc:
        print(f"RLIMIT FAIL: cannot import documents from {app_dir}: {exc}", flush=True)
        return 2
    return asyncio.run(run(documents, seconds))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
