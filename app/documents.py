"""Document (PDF/DOCX/PPTX/XLSX) policy and the conversion-process runner.

Spec: docs/markitdown-spec.md §2-§4. Everything here runs in the PARENT
(uvicorn) process and therefore uses the stdlib only:

* the parent must never import markitdown (HL-1, REQ-MID-007) — conversion
  happens in ``doc_worker.py``, a disposable child process;
* no FastAPI and no httpx client here (house rule, architecture §1). The
  functions that look at a response only read ``.headers`` and ``.url.path``.

Nothing in this module ever returns or logs origin- or document-derived text
(CISO condition 9): outcomes are enum members, bodies are constants.
"""

from __future__ import annotations

import asyncio
import enum
import io
import logging
import math
import os
import re
import signal
import struct
import sys
import time
import zipfile
from dataclasses import dataclass
from typing import Callable, NamedTuple
from urllib.parse import unquote

# --------------------------------------------------------------------------
# §3.1 allowlist
# --------------------------------------------------------------------------

KINDS = ("pdf", "docx", "pptx", "xlsx")

CANON_MIME = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
CANON_EXT = {kind: f".{kind}" for kind in KINDS}

MEDIA_TO_KIND = {mime: kind for kind, mime in CANON_MIME.items()}
EXT_TO_KIND = {ext: kind for kind, ext in CANON_EXT.items()}

# Media types for which the kind is decided by the URL extension or the
# Content-Disposition filename instead of the declared type (§3.2 step 3).
EXTENSION_LED_MEDIA = frozenset({"application/octet-stream", "binary/octet-stream", ""})

# OOXML main part per kind (§3.1); compared case-insensitively (§4.2 #8).
OOXML_MAIN_PART = {
    "docx": "word/document.xml",
    "pptx": "ppt/presentation.xml",
    "xlsx": "xl/workbook.xml",
}
OOXML_CONTENT_TYPES = "[content_types].xml"

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"

# §3.2 step 3b: bounded Content-Disposition parse.
_CD_MAX_LEN = 1024
_CD_FILENAME = re.compile(r"""filename\*?=(?:[A-Za-z0-9_-]+'[^']*')?"?([^";\r\n]{1,255})"?""")

# --------------------------------------------------------------------------
# Outcomes, constant bodies and the status each one maps to (§2.6)
# --------------------------------------------------------------------------


class DocOutcome(str, enum.Enum):
    """Every way a document request can end. Values are logged verbatim."""

    OK = "ok"
    DETECTION_OFF = "detection_off"
    READ_GATE_MISMATCH = "read_gate_mismatch"
    MAGIC_MISMATCH = "magic_mismatch"
    TOO_LARGE = "too_large"
    ZIP_CORRUPT = "zip_corrupt"
    ZIP_ENTRIES = "zip_entries"
    ZIP_ENCRYPTED = "zip_encrypted"
    ZIP_METHOD = "zip_method"
    ZIP_UNCOMPRESSED = "zip_uncompressed"
    ZIP_RATIO = "zip_ratio"
    ZIP_MISSING_PART = "zip_missing_part"
    BUSY = "busy"
    TIMEOUT = "timeout"
    OUTPUT_TOO_LARGE = "output_too_large"
    WORKER_FAILED = "worker_failed"
    REAP_FAILED = "reap_failed"
    UNDECODABLE = "undecodable"
    DECODE_FAILED = "decode_failed"
    EMPTY = "empty"
    INTERNAL_ERROR = "internal_error"


BODY_UNSUPPORTED = "Unsupported content type"
BODY_TOO_LARGE = "Document too large for conversion"
BODY_NOT_CONVERTED = "Document could not be converted"
BODY_NO_OUTPUT = "Conversion produced no output"
BODY_BUSY = "Document conversion busy"
BODY_TIMEOUT = "Document conversion timed out"
# §2.4: pre-existing bodies kept for the two body-read failures that are not
# about the document itself (a refused Content-Encoding; a corrupt one).
BODY_PAGE_TOO_LARGE = "Page too large for conversion"
BODY_ORIGIN_UNREACHABLE = "Origin unreachable"

RETRY_AFTER_SECONDS = "5"

# outcome -> (status, constant body). OK is not here: it goes to _finalise.
ERROR_RESPONSES: dict[DocOutcome, tuple[int, str]] = {
    DocOutcome.DETECTION_OFF: (415, BODY_UNSUPPORTED),
    DocOutcome.READ_GATE_MISMATCH: (415, BODY_UNSUPPORTED),
    DocOutcome.MAGIC_MISMATCH: (415, BODY_UNSUPPORTED),
    DocOutcome.ZIP_ENCRYPTED: (415, BODY_UNSUPPORTED),
    DocOutcome.ZIP_METHOD: (415, BODY_UNSUPPORTED),
    DocOutcome.ZIP_MISSING_PART: (415, BODY_UNSUPPORTED),
    DocOutcome.TOO_LARGE: (413, BODY_TOO_LARGE),
    DocOutcome.ZIP_ENTRIES: (413, BODY_TOO_LARGE),
    DocOutcome.ZIP_UNCOMPRESSED: (413, BODY_TOO_LARGE),
    DocOutcome.ZIP_RATIO: (413, BODY_TOO_LARGE),
    DocOutcome.OUTPUT_TOO_LARGE: (413, BODY_TOO_LARGE),
    DocOutcome.ZIP_CORRUPT: (422, BODY_NOT_CONVERTED),
    DocOutcome.WORKER_FAILED: (422, BODY_NOT_CONVERTED),
    DocOutcome.REAP_FAILED: (422, BODY_NOT_CONVERTED),
    DocOutcome.INTERNAL_ERROR: (422, BODY_NOT_CONVERTED),
    DocOutcome.EMPTY: (422, BODY_NO_OUTPUT),
    DocOutcome.UNDECODABLE: (413, BODY_PAGE_TOO_LARGE),
    DocOutcome.DECODE_FAILED: (502, BODY_ORIGIN_UNREACHABLE),
    DocOutcome.BUSY: (503, BODY_BUSY),
    DocOutcome.TIMEOUT: (504, BODY_TIMEOUT),
}

# §8.2: outcome -> the /stats counters it increments (doc_converted and
# doc_kind_counts are handled by the caller).
STAT_KEYS = (
    "doc_converted", "doc_rejected_type", "doc_too_large", "doc_zip_rejected",
    "doc_timeouts", "doc_busy", "doc_failed", "doc_empty",
)
OUTCOME_COUNTERS: dict[DocOutcome, tuple[str, ...]] = {
    DocOutcome.OK: ("doc_converted",),
    DocOutcome.DETECTION_OFF: ("doc_rejected_type",),
    DocOutcome.READ_GATE_MISMATCH: ("doc_rejected_type",),
    DocOutcome.MAGIC_MISMATCH: ("doc_rejected_type",),
    DocOutcome.ZIP_ENCRYPTED: ("doc_rejected_type", "doc_zip_rejected"),
    DocOutcome.ZIP_METHOD: ("doc_rejected_type", "doc_zip_rejected"),
    DocOutcome.ZIP_MISSING_PART: ("doc_rejected_type", "doc_zip_rejected"),
    DocOutcome.TOO_LARGE: ("doc_too_large",),
    DocOutcome.ZIP_ENTRIES: ("doc_too_large", "doc_zip_rejected"),
    DocOutcome.ZIP_UNCOMPRESSED: ("doc_too_large", "doc_zip_rejected"),
    DocOutcome.ZIP_RATIO: ("doc_too_large", "doc_zip_rejected"),
    DocOutcome.OUTPUT_TOO_LARGE: ("doc_too_large",),
    DocOutcome.ZIP_CORRUPT: ("doc_failed", "doc_zip_rejected"),
    DocOutcome.WORKER_FAILED: ("doc_failed",),
    DocOutcome.REAP_FAILED: ("doc_failed",),
    DocOutcome.INTERNAL_ERROR: ("doc_failed",),
    DocOutcome.UNDECODABLE: ("doc_failed",),
    DocOutcome.DECODE_FAILED: ("doc_failed",),
    DocOutcome.EMPTY: ("doc_empty",),
    DocOutcome.BUSY: ("doc_busy",),
    DocOutcome.TIMEOUT: ("doc_timeouts",),
}

# --------------------------------------------------------------------------
# §3.2 type detection
# --------------------------------------------------------------------------


def media_type(content_type: str) -> str:
    """The bare media type: parameters dropped, stripped, lower-cased (B-12)."""
    return (content_type or "").split(";", 1)[0].strip().lower()


def _suffix(name: str) -> str:
    name = name.rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[1].strip().lower()


def _disposition_kind(value: str) -> str | None:
    if not value or len(value) > _CD_MAX_LEN:
        return None
    match = _CD_FILENAME.search(value)
    if not match:
        return None
    return EXT_TO_KIND.get(_suffix(unquote(match.group(1))))


def document_kind(resp) -> str | None:
    """The document kind a response declares, or None (§3.2).

    Pure: reads only ``resp.headers`` and ``resp.url.path`` (the FINAL URL,
    after redirects). Called both by the read gate in ``_fetch_origin`` and by
    the branch in ``convert`` so the two decisions cannot disagree.
    """
    media = media_type(resp.headers.get("content-type", ""))
    kind = MEDIA_TO_KIND.get(media)
    if kind is not None:
        return kind  # Content-Type wins; the magic check decides the rest.
    if media not in EXTENSION_LED_MEDIA:
        return None
    try:
        path = resp.url.path or ""
    except Exception:
        path = ""
    kind = EXT_TO_KIND.get(_suffix(path))
    if kind is not None:
        return kind
    return _disposition_kind(resp.headers.get("content-disposition", ""))


# --------------------------------------------------------------------------
# §3.3 magic bytes
# --------------------------------------------------------------------------


def verify_magic(kind: str, body: bytes) -> DocOutcome | None:
    """None when the leading bytes match the kind; mismatches never reclassify."""
    if kind == "pdf":
        ok = body[:1024].lstrip(b"\x00\t\n\r\f ").startswith(PDF_MAGIC)
    elif kind in OOXML_MAIN_PART:
        ok = body[:4] == ZIP_MAGIC
    else:
        ok = False
    return None if ok else DocOutcome.MAGIC_MISMATCH


# --------------------------------------------------------------------------
# §4.2 OOXML zip pre-check (stdlib only, runs in a thread)
# --------------------------------------------------------------------------

_EOCD_SIG = b"PK\x05\x06"
_EOCD_MIN = 22
_EOCD_SEARCH = 65_557  # 22-byte record + the maximum 65,535-byte comment
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_ZIP64_LOCATOR_LEN = 20
# Upper bound on one central-directory record for the size sanity check:
# 46 fixed bytes + a 255-byte name budget (OOXML part names are short).
_CD_RECORD_BUDGET = 46 + 255
_LARGE_ENTRY = 1 << 20  # per-entry ratio applies above 1 MiB declared size


class _Eocd(NamedTuple):
    idx: int
    disk: int
    cd_disk: int
    entries_disk: int
    entries: int
    cd_size: int
    cd_offset: int


def _locate_eocd(body: bytes) -> DocOutcome | _Eocd:
    """The ONE end-of-central-directory record, or the failure.

    zipfile._EndRecData takes the LAST ``PK\\x05\\x06`` in the tail without
    checking its comment length, so a fake record planted in the archive
    comment would steer it (A1-b). Searching backwards the same way, the
    last signature must be self-consistent (``idx + 22 + comment_len`` is
    exactly the body length) and no earlier signature in the tail may also
    be consistent — otherwise which record is "the" EOCD is ambiguous.
    """
    n = len(body)
    start = max(0, n - _EOCD_SEARCH)
    consistent: list[int] = []
    last = -1
    idx = body.rfind(_EOCD_SIG, start)
    while idx >= 0:
        if last < 0:
            last = idx
        if n - idx >= _EOCD_MIN:
            (comment_len,) = struct.unpack_from("<H", body, idx + 20)
            if idx + _EOCD_MIN + comment_len == n:
                consistent.append(idx)
        idx = body.rfind(_EOCD_SIG, start, idx)
    if last < 0 or consistent != [last]:
        return DocOutcome.ZIP_CORRUPT
    rec = _Eocd(last, *struct.unpack_from("<4H2L", body, last + 4))
    # ZIP64 (locator present or any field saturated): OOXML within our caps
    # never needs it, and its 64-bit counts bypass the 16-bit checks.
    loc = last - _ZIP64_LOCATOR_LEN
    if (loc >= 0 and body[loc:loc + 4] == _ZIP64_LOCATOR_SIG) or \
            0xFFFF in (rec.entries, rec.entries_disk) or \
            0xFFFFFFFF in (rec.cd_size, rec.cd_offset):
        return DocOutcome.ZIP_ENTRIES
    if rec.disk or rec.cd_disk or rec.entries_disk != rec.entries:
        return DocOutcome.ZIP_CORRUPT  # multi-disk archives are not OOXML
    return rec


def zip_precheck(kind: str, body: bytes, *, max_entries: int,
                 max_uncompressed: int, max_ratio: int) -> DocOutcome | None:
    """None when the container is acceptable; otherwise the FIRST failure.

    Declared sizes are trusted because every OOXML parser in the worker reads
    through CPython ``zipfile``, which stops at the declared size and raises
    on a CRC mismatch — a central directory that understates sizes yields a
    converter exception (422), not unbounded output.
    """
    # 1. EOCD BEFORE zipfile walks the central directory: one unambiguous
    #    record, entry count, and a central directory whose byte size and
    #    position are consistent with it. zipfile parses the CD by BYTE SIZE,
    #    not by the declared count, so an 18.8 MB CD behind a "2 entries"
    #    EOCD once cost 160 MB and 4-5 s of parent CPU (A1-a).
    eocd = _locate_eocd(body)
    if isinstance(eocd, DocOutcome):
        return eocd
    if eocd.entries > max_entries:
        return DocOutcome.ZIP_ENTRIES
    if eocd.cd_size > max_entries * _CD_RECORD_BUDGET:
        return DocOutcome.ZIP_ENTRIES
    if eocd.cd_size < eocd.entries * 46 or eocd.cd_offset + eocd.cd_size != eocd.idx:
        return DocOutcome.ZIP_CORRUPT

    # 2. Central directory.
    try:
        infos = zipfile.ZipFile(io.BytesIO(body)).infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, struct.error):
        return DocOutcome.ZIP_CORRUPT
    if len(infos) > max_entries:
        return DocOutcome.ZIP_ENTRIES

    # 3. Encryption.
    if any(info.flag_bits & 0x1 for info in infos):
        return DocOutcome.ZIP_ENCRYPTED
    # 4. Only stored / deflated (no bzip2 or lzma surface).
    if any(info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
           for info in infos):
        return DocOutcome.ZIP_METHOD
    # 5. Duplicate names are parser-differential ambiguity — including names
    #    that differ only in case, because OOXML part names are
    #    case-insensitive (step 8) while zipfile lookups are not (G1).
    names = [info.filename for info in infos]
    if len(set(names)) != len(names) or len({n.lower() for n in names}) != len(names):
        return DocOutcome.ZIP_CORRUPT
    # 6. Total declared uncompressed size.
    total = sum(info.file_size for info in infos)
    if total > max_uncompressed:
        return DocOutcome.ZIP_UNCOMPRESSED
    # 7. Ratio: total, and per entry above 1 MiB.
    compressed = sum(info.compress_size for info in infos)
    if total / max(1, compressed) > max_ratio:
        return DocOutcome.ZIP_RATIO
    for info in infos:
        if info.file_size > _LARGE_ENTRY and \
                info.file_size / max(1, info.compress_size) > max_ratio:
            return DocOutcome.ZIP_RATIO
    # 8. Part names are case-insensitive (ISO/IEC 29500-2 §9.1.1.1).
    lowered = {name.lower() for name in names}
    if OOXML_CONTENT_TYPES not in lowered or OOXML_MAIN_PART.get(kind) not in lowered:
        return DocOutcome.ZIP_MISSING_PART
    return None


# --------------------------------------------------------------------------
# §4.3.1 the conversion process
# --------------------------------------------------------------------------

WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc_worker.py")

# Child exit codes (doc_worker.py).
EXIT_OK = 0
EXIT_EXCEPTION = 10
EXIT_OUTPUT_TOO_LARGE = 11
EXIT_BAD_ARGV = 12
EXIT_SANDBOX = 13

_READ_CHUNK = 64 * 1024
_STDERR_KEEP = 256
_REAP_TIMEOUT = 2.0
_log = logging.getLogger("mfa")
_EXC_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def worker_env() -> dict[str, str]:
    """The child's ENTIRE environment: nothing is inherited (no proxies, no
    secrets). PATH keeps the container venv first; locally sys.executable is
    passed by absolute path, so PATH is only used by library-internal lookups.

    MALLOC_ARENA_MAX and the *_NUM_THREADS values are required, not tuning:
    without them onnxruntime cannot even import under RLIMIT_DATA=512 MB
    (measured on Linux: std::bad_alloc). Mirrored by doc_worker.WORKER_ENV,
    which the selftest re-execs under."""
    return {
        "PATH": "/opt/venv/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "MALLOC_ARENA_MAX": "2",
        "HOME": "/tmp",  # nosec B108 - spec §4.3.1: a value, never opened as a path here
        # N2: onnxruntime 1.30's Linux wheel ships Microsoft 1DS telemetry
        # (libcurl to *.events.data.microsoft.com). At import it shells out to
        # `blkid` and writes a device ID; this variable stops all of it.
        "ORT_DISABLE_TELEMETRY": "1",
    }


def cpu_soft_limit(timeout: float) -> int:
    """RLIMIT_CPU soft limit: ceil(wall-clock timeout) + 5 (hard is +10)."""
    return int(math.ceil(timeout)) + 5


def _worker_argv(kind: str, mem_mb: int, cpu_soft: int, max_output: int) -> list[str]:
    """Default argv. Every element is a parent-side enum or integer; no origin
    text ever appears. ``-I``: ignore PYTHON* env vars and user site-packages,
    and keep the script directory off sys.path."""
    return [sys.executable, "-I", WORKER_PATH, kind, str(mem_mb), str(cpu_soft),
            str(max_output)]


@dataclass(frozen=True)
class WorkerResult:
    outcome: DocOutcome
    output: bytes = b""
    returncode: int | None = None
    exc_name: str = "-"
    pid: int | None = None


def validated_exc_name(raw: bytes) -> str:
    """The worker writes ``type(exc).__name__`` to stderr. Accept it only if it
    is exactly an identifier; anything else (attacker-influenced text from a
    library warning, a traceback) is reported as ``-`` and never logged."""
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return "-"
    return text if _EXC_NAME.fullmatch(text) else "-"


def _killpg(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


async def run_worker(kind: str, body: bytes, *, timeout: float, max_output: int,
                     mem_mb: int,
                     argv_factory: Callable[[str, int, int, int], list[str]] | None = None,
                     ) -> WorkerResult:
    """Convert ``body`` in a fresh, killable child process (§4.3.1).

    No child outlives its request: timeout, output overflow, client
    cancellation and any exception all end in SIGKILL to the child's process
    group followed by a bounded reap.
    """
    if kind not in KINDS:
        raise ValueError("unknown document kind")
    factory = argv_factory or _worker_argv
    argv = factory(kind, mem_mb, cpu_soft_limit(timeout), max_output)
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=worker_env(),
        start_new_session=True,
    )
    out_chunks: list[bytes] = []
    err_buf = bytearray()
    overflow = False

    async def _feed() -> None:
        try:
            proc.stdin.write(body)
            await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the child exited early; its exit status tells the story
        finally:
            try:
                proc.stdin.close()
            except (BrokenPipeError, ConnectionResetError):
                pass

    async def _read_stdout() -> None:
        nonlocal overflow
        total = 0
        while True:
            chunk = await proc.stdout.read(_READ_CHUNK)
            if not chunk:
                return
            total += len(chunk)
            if total > max_output:
                overflow = True
                _killpg(proc.pid)
                return
            out_chunks.append(chunk)

    async def _read_stderr() -> None:
        while True:
            chunk = await proc.stderr.read(_READ_CHUNK)
            if not chunk:
                return
            if len(err_buf) < _STDERR_KEEP:
                err_buf.extend(chunk[:_STDERR_KEEP - len(err_buf)])

    outcome: DocOutcome | None = None
    cancelled = False
    try:
        try:
            async with asyncio.timeout(timeout):
                await asyncio.gather(_feed(), _read_stdout(), _read_stderr())
                await proc.wait()
        except TimeoutError:
            _killpg(proc.pid)
            outcome = DocOutcome.TIMEOUT
    except asyncio.CancelledError:
        cancelled = True
        raise
    finally:
        # Covers CancelledError (client disconnect) and every other exit.
        if proc.returncode is None:
            _killpg(proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), _REAP_TIMEOUT)
            except TimeoutError:
                outcome = DocOutcome.REAP_FAILED
                if cancelled:
                    # G8: no caller survives a cancellation to log this
                    # (the client is gone), so the un-reaped child is
                    # recorded here, before the CancelledError propagates.
                    # Content-free: kind, outcome and pid only (REQ-MID-018).
                    _log.error("doc kind=%s outcome=%s pid=%d cancelled=1",
                               kind, DocOutcome.REAP_FAILED.value, proc.pid)

    rc = proc.returncode
    exc_name = validated_exc_name(bytes(err_buf))
    if outcome is None:
        if overflow or rc == EXIT_OUTPUT_TOO_LARGE:
            outcome = DocOutcome.OUTPUT_TOO_LARGE
        elif rc == EXIT_OK:
            outcome = DocOutcome.OK
        else:
            outcome = DocOutcome.WORKER_FAILED
    output = b"".join(out_chunks) if outcome is DocOutcome.OK else b""
    return WorkerResult(outcome=outcome, output=output, returncode=rc,
                        exc_name=exc_name, pid=proc.pid)


_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4


def make_process_non_dumpable() -> bool:
    """A2: prctl(PR_SET_DUMPABLE, 0) on the uvicorn parent (Linux only).

    A conversion child runs as the same UID. While the parent is dumpable,
    the child can read ``/proc/<ppid>/environ`` (and, ptrace scope
    permitting, ``mem``) whatever its own scrubbed environment says. A
    non-dumpable parent's /proc entries are root-owned and ptrace-mode
    access from a same-UID process is refused. Children re-exec, which
    resets the flag for them, so the workers and Chromium are unaffected.
    Returns True when applied, False off Linux; raises OSError if the
    kernel refuses (the caller fails closed).
    """
    if not sys.platform.startswith("linux"):
        return False
    import ctypes  # noqa: PLC0415

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "prctl(PR_SET_DUMPABLE, 0) failed")
    if libc.prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(0, "process is still dumpable after PR_SET_DUMPABLE 0")
    return True


def elapsed_ms(start: float) -> int:
    return int((time.time() - start) * 1000)
