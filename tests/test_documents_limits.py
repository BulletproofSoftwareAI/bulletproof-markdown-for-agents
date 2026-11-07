"""Resource bounds for documents (markitdown spec §4; REQ-MID-003, 006, 008,
009, 010, 011).

Hostile containers (bombs, lying sizes, encryption flags) are generated here
rather than committed.
"""

import asyncio
import concurrent.futures
import gzip
import io
import logging
import os
import struct
import sys
import time
import zipfile

import httpx
import pytest

from app import documents
from tests.conftest import DOC_MIME, doc_fixture, document_response
from tools.make_doc_fixtures import docx_bytes, w_par, zip_bytes

DOCX = DOC_MIME["docx"]
XLSX = DOC_MIME["xlsx"]
URL = "https://example.org/doc"


def _docx_with_document_xml(document_xml: bytes) -> bytes:
    """A valid DOCX skeleton whose word/document.xml is ``document_xml``."""
    return docx_bytes("", document_xml=document_xml.decode("latin-1"))


def zipbomb_docx() -> bytes:
    """word/document.xml is 50 MB of one character, deflated (~50 KB, ratio ~1000)."""
    return docx_bytes("", document_xml="A" * 50_000_000)


def many_entries_xlsx(n: int = 2001) -> bytes:
    return zip_bytes([(f"x/{i}.bin", b"x") for i in range(n)])


def _patch_central_entry(data: bytes, name: bytes, *, offset: int, fmt: str, value) -> bytes:
    """Patch one field of ``name``'s central-directory record."""
    pos = data.find(b"PK\x01\x02")
    while pos >= 0:
        name_len = struct.unpack_from("<H", data, pos + 28)[0]
        if data[pos + 46:pos + 46 + name_len] == name:
            buf = bytearray(data)
            struct.pack_into(fmt, buf, pos + offset, value)
            return bytes(buf)
        pos = data.find(b"PK\x01\x02", pos + 4)
    raise AssertionError("entry not found")


def lying_size_docx() -> bytes:
    """Central-directory file_size of word/document.xml patched down to 100;
    the real member is ~5 MB. The pre-check passes; zipfile in the worker
    stops at 100 bytes and fails the CRC (BadZipFile) -> 422."""
    para = w_par("Line of perfectly ordinary text in a long document.") * 80_000
    data = docx_bytes(para)
    return _patch_central_entry(data, b"word/document.xml", offset=24, fmt="<I", value=100)


def _set_eocd_count(data: bytes, value: int) -> bytes:
    idx = data.rfind(b"PK\x05\x06")
    buf = bytearray(data)
    struct.pack_into("<H", buf, idx + 8, value)
    struct.pack_into("<H", buf, idx + 10, value)
    return bytes(buf)


def encrypted_docx() -> bytes:
    data = doc_fixture("minimal.docx")
    return _patch_central_entry(data, b"word/document.xml", offset=8, fmt="<H", value=0x1)


def bzip2_docx() -> bytes:
    return docx_bytes(w_par("bzip2 member"), compress_type=zipfile.ZIP_BZIP2)


def duplicate_names_docx() -> bytes:
    buf = io.BytesIO(doc_fixture("minimal.docx"))
    out = io.BytesIO()
    with zipfile.ZipFile(buf) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info.filename))
        with pytest.warns(UserWarning):
            dst.writestr("word/document.xml", b"<w:document/>")
    return out.getvalue()


def _serve(mock_origin, body, ct=DOCX, url=URL, **kwargs):
    """A FRESH streamed response per request (a generator body streams once)."""
    mock_origin.get(url).mock(
        side_effect=lambda request: document_response(body, ct, **kwargs))


def _probe_argv(code: str):
    def _argv(kind, mem_mb, cpu_soft, max_output):
        return [sys.executable, "-c", code]
    return _argv


# ------------------------------------------------------------- download cap


def test_declared_length_over_max_doc_bytes_413_before_read(app_factory, mock_origin,
                                                            worker_spawns):
    _main, client = app_factory(MAX_DOC_BYTES="1000")
    pulled = []

    async def _body():
        pulled.append(True)
        yield b"%PDF-" + b"x" * 5000

    mock_origin.get(URL).mock(return_value=httpx.Response(
        200, content=_body(), headers={"content-type": DOC_MIME["pdf"],
                                       "content-length": "5005"}))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"
    assert pulled == []
    assert worker_spawns == []


def test_streamed_body_over_max_doc_bytes_413(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory(MAX_DOC_BYTES="100000")
    _serve(mock_origin, b"%PDF-1.4\n" + b"0" * 300_000, ct=DOC_MIME["pdf"])
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"
    assert worker_spawns == []
    assert client.get("/stats").json()["doc_too_large"] == 1


def test_gzip_encoded_document_capped(app_factory, mock_origin, worker_spawns):
    """Content-Encoding is decoded under the DOCUMENT cap: a small gzip that
    expands past MAX_DOC_BYTES is 413; one that fits converts."""
    _main, client = app_factory(MAX_DOC_BYTES="200000")
    bomb = gzip.compress(b"%PDF-1.4\n" + b"\x00" * 5_000_000)
    mock_origin.get("https://example.org/big.pdf").mock(return_value=document_response(
        bomb, DOC_MIME["pdf"], headers={"content-encoding": "gzip"}))
    mock_origin.get("https://example.org/ok.pdf").mock(return_value=document_response(
        gzip.compress(doc_fixture("minimal.pdf")), DOC_MIME["pdf"],
        headers={"content-encoding": "gzip"}))
    resp = client.get("/https://example.org/big.pdf")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"
    ok = client.get("/https://example.org/ok.pdf")
    assert ok.status_code == 200
    assert "Quarterly report" in ok.text
    assert worker_spawns == ["pdf"]


@pytest.mark.parametrize("encoding, body, status, text, outcome", [
    # Stacked coding: refused before a byte is decoded (pentest F1).
    ("gzip, gzip", gzip.compress(gzip.compress(b"%PDF-1.4\n")), 413,
     "Page too large for conversion", "undecodable"),
    # Unknown coding.
    ("br", b"%PDF-1.4\n", 413, "Page too large for conversion", "undecodable"),
    # Corrupt gzip: valid magic, garbage deflate stream -> httpx.DecodingError.
    ("gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 64, 502,
     "Origin unreachable", "decode_failed"),
], ids=["stacked_coding", "unknown_coding", "corrupt_gzip"])
def test_document_decode_failure_is_a_document_outcome(app_factory, mock_origin, caplog,
                                                       worker_spawns, encoding, body,
                                                       status, text, outcome):
    """REQ-MID-018: a refused or corrupt Content-Encoding on a document body
    keeps its pre-existing status and constant body, but is answered through
    _doc_error: one `doc` line with the outcome and kind, and doc_failed."""
    _main, client = app_factory()
    mock_origin.get("https://example.org/x.pdf").mock(side_effect=lambda r: document_response(
        body, DOC_MIME["pdf"], headers={"content-encoding": encoding}))
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get("/https://example.org/x.pdf")
    assert resp.status_code == status
    assert resp.text == text
    assert f"doc kind=pdf outcome={outcome} " in caplog.text
    assert worker_spawns == []
    stats = client.get("/stats").json()
    assert stats["doc_failed"] == 1
    assert stats["doc_too_large"] == 0
    assert stats["errors"] == 1
    assert stats["doc_kind_counts"]["pdf"] == 0  # never entered the branch
    # The admission slot came back: a good document still converts.
    mock_origin.get("https://example.org/ok.pdf").mock(side_effect=lambda r: document_response(
        doc_fixture("minimal.pdf"), DOC_MIME["pdf"]))
    assert client.get("/https://example.org/ok.pdf").status_code == 200


def test_html_decode_failures_unchanged(app_factory, mock_origin):
    """The HTML path keeps its pre-existing answers and gets no doc counter."""
    _main, client = app_factory()
    mock_origin.get("https://example.org/a").mock(side_effect=lambda r: document_response(
        b"<html></html>", "text/html", headers={"content-encoding": "gzip, gzip"}))
    mock_origin.get("https://example.org/b").mock(side_effect=lambda r: document_response(
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 64, "text/html",
        headers={"content-encoding": "gzip"}))
    a = client.get("/https://example.org/a")
    b = client.get("/https://example.org/b")
    assert (a.status_code, a.text) == (413, "Page too large for conversion")
    assert (b.status_code, b.text) == (502, "Origin unreachable")
    assert client.get("/stats").json()["doc_failed"] == 0


def test_html_cap_unchanged_for_html(app_factory, mock_origin):
    _main, client = app_factory()
    page = "<html><body><p>" + "a" * 6_000_000 + "</p></body></html>"
    mock_origin.get("https://example.org/page").mock(return_value=document_response(
        page.encode(), "text/html"))
    resp = client.get("/https://example.org/page")
    assert resp.status_code == 413
    assert resp.text == "Page too large for conversion"


def test_html_cap_still_413_when_document_cap_larger(app_factory, mock_origin):
    """An HTML response in path mode never borrows the larger document cap."""
    _main, client = app_factory(MAX_HTML_BYTES="1000", MAX_DOC_BYTES="10000000")
    mock_origin.get("https://example.org/page.pdf").mock(return_value=document_response(
        b"<html>" + b"a" * 5000 + b"</html>", "text/html"))
    assert client.get("/https://example.org/page.pdf").status_code == 413


# ----------------------------------------------------------- zip pre-check


def test_zip_bomb_rejected_by_ratio(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    bomb = zipbomb_docx()
    assert len(bomb) < 200_000
    _serve(mock_origin, bomb)
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"
    assert worker_spawns == []
    stats = client.get("/stats").json()
    assert stats["doc_zip_rejected"] == 1 and stats["doc_too_large"] == 1


def test_total_uncompressed_cap(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory(DOC_ZIP_MAX_UNCOMPRESSED_BYTES="1000")
    _serve(mock_origin, doc_fixture("minimal.docx"))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert worker_spawns == []


def test_entry_count_cap_from_eocd(app_factory, mock_origin, worker_spawns, monkeypatch):
    """The EOCD count is checked BEFORE zipfile walks the central directory."""
    def _never(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not run for an over-count EOCD")

    _main, client = app_factory()
    data = many_entries_xlsx()
    monkeypatch.setattr(documents.zipfile, "ZipFile", _never)
    _serve(mock_origin, data, ct=XLSX)
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert worker_spawns == []


def test_entry_count_cap_from_central_directory():
    """EOCD understating the count is caught by the central-directory walk."""
    data = _set_eocd_count(many_entries_xlsx(30), 3)
    assert documents.zip_precheck("xlsx", data, max_entries=10, max_uncompressed=10**9,
                                  max_ratio=100) in (documents.DocOutcome.ZIP_ENTRIES,
                                                     documents.DocOutcome.ZIP_CORRUPT)


def test_zip64_entry_count_rejected(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, _set_eocd_count(doc_fixture("minimal.docx"), 0xFFFF))
    assert client.get(f"/{URL}").status_code == 413
    assert worker_spawns == []


def _precheck(kind, data, max_entries=2000):
    return documents.zip_precheck(kind, data, max_entries=max_entries,
                                  max_uncompressed=100_000_000, max_ratio=100)


def _eocd_parts(data: bytes) -> tuple[bytes, list[int]]:
    """(everything before the EOCD, its 7 fields after the signature)."""
    idx = data.rfind(b"PK\x05\x06")
    return data[:idx], list(struct.unpack_from("<4H2LH", data, idx + 4))


def _eocd(fields) -> bytes:
    return struct.pack("<4s4H2LH", b"PK\x05\x06", *fields)


def cd_size_bomb(n: int = 400_000) -> bytes:
    """A1-a: the EOCD declares 2 entries, the central directory holds ``n``
    (one-byte names). zipfile parses the CD by byte size, not by count."""
    rec = struct.pack(zipfile.structCentralDir, b"PK\x01\x02", 20, 0, 20, 0, 0, 0, 0, 0,
                      0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"a"
    cd = rec * n
    return b"PK\x03\x04" + cd + _eocd([0, 0, 2, 2, len(cd), 4, 0])


def test_cd_size_bomb_rejected_fast_with_bounded_memory():
    import tracemalloc

    data = cd_size_bomb()
    assert len(data) > 18_000_000
    tracemalloc.start()
    try:
        start = time.perf_counter()
        outcome = _precheck("docx", data)
        elapsed = time.perf_counter() - start
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert outcome is documents.DocOutcome.ZIP_ENTRIES
    assert elapsed < 0.1, elapsed          # was ~5 s
    assert peak < 1_000_000, peak          # was ~156 MB


def test_cd_size_bomb_413_no_spawn(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, cd_size_bomb(50_000))
    assert client.get(f"/{URL}").status_code == 413
    assert worker_spawns == []


def test_cd_offset_inconsistent_with_body_rejected():
    head, f = _eocd_parts(doc_fixture("minimal.docx"))
    for offset, size in ((f[5] + 1, f[4]), (f[5], f[4] - 1), (f[5] - 1, f[4])):
        data = head + _eocd([*f[:4], size, offset, 0])
        assert _precheck("docx", data) is documents.DocOutcome.ZIP_CORRUPT, (offset, size)


def test_eocd_spoof_in_comment_rejected():
    """A1-b: a fake EOCD planted in the archive comment. zipfile takes the
    LAST signature without checking its comment length, so either form would
    steer it; both are rejected before zipfile runs."""
    head, f = _eocd_parts(doc_fixture("minimal.docx"))
    # A spoof zipfile ACCEPTS: the comment smuggles a second central
    # directory followed by a fake EOCD pointing at it. zipfile reads the CD
    # ending at whichever record it picked, so the archive other parsers see
    # (real CD) and the one zipfile sees (smuggled CD) can differ.
    smuggled_cd = head[f[5]:f[5] + f[4]]
    smuggled_at = len(head) + 22

    def _spoof(trailer: bytes) -> bytes:
        fake = _eocd([0, 0, f[2], f[3], f[4], smuggled_at, 0])
        comment = smuggled_cd + fake + trailer
        return head + _eocd([*f[:6], len(comment)]) + comment

    # (i) the fake is self-consistent at the very end: two candidate records.
    ambiguous = _spoof(b"")
    # (ii) bytes follow the fake: the LAST signature is inconsistent.
    inconsistent = _spoof(b"y" * 9)
    for data in (ambiguous, inconsistent):
        # zipfile itself is steered by the fake and does not complain...
        assert len(zipfile.ZipFile(io.BytesIO(data)).infolist()) == f[2]
        # ...the pre-check refuses the ambiguity before zipfile runs.
        assert _precheck("docx", data) is documents.DocOutcome.ZIP_CORRUPT


def test_eocd_comment_length_must_reach_end_of_body():
    head, f = _eocd_parts(doc_fixture("minimal.docx"))
    short = head + _eocd([*f[:6], 10]) + b"abc"          # claims 10, has 3
    trailing = head + _eocd([*f[:6], 0]) + b"junk"       # bytes after the record
    for data in (short, trailing):
        assert _precheck("docx", data) is documents.DocOutcome.ZIP_CORRUPT


def test_zip64_locator_rejected():
    head, f = _eocd_parts(doc_fixture("minimal.docx"))
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, 0, 1)
    assert len(locator) == 20
    data = head + locator + _eocd([*f[:5], f[5], 0])
    assert _precheck("docx", data) is documents.DocOutcome.ZIP_ENTRIES


@pytest.mark.parametrize("name", ["minimal.docx", "minimal.pptx", "minimal.xlsx",
                                  "exfil_links.docx", "injection_mixed.docx",
                                  "slides_comment.pptx"])
def test_legit_fixtures_pass_eocd_checks(name):
    assert _precheck(name.rsplit(".", 1)[1], doc_fixture(name)) is None


def test_legit_archive_comment_still_accepted():
    head, f = _eocd_parts(doc_fixture("minimal.docx"))
    data = head + _eocd([*f[:6], 5]) + b"hello"
    assert _precheck("docx", data) is None
    assert zipfile.ZipFile(io.BytesIO(data)).comment == b"hello"


def test_encrypted_entry_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, encrypted_docx())
    resp = client.get(f"/{URL}")
    assert resp.status_code == 415
    assert worker_spawns == []


def test_bzip2_entry_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, bzip2_docx())
    assert client.get(f"/{URL}").status_code == 415
    assert worker_spawns == []


def test_duplicate_entry_names_422(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, duplicate_names_docx())
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"
    assert worker_spawns == []


def case_duplicate_names_docx() -> bytes:
    """`word/document.xml` and `WORD/Document.xml`: distinct to zipfile, the
    same part to an OOXML consumer (G1)."""
    buf = io.BytesIO(doc_fixture("minimal.docx"))
    out = io.BytesIO()
    with zipfile.ZipFile(buf) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info.filename))
        dst.writestr("WORD/Document.xml", b"<w:document/>")
    return out.getvalue()


def test_case_insensitive_duplicate_names_422(app_factory, mock_origin, worker_spawns):
    data = case_duplicate_names_docx()
    names = [i.filename for i in zipfile.ZipFile(io.BytesIO(data)).infolist()]
    assert len(set(names)) == len(names)  # exact names are all distinct
    assert _precheck("docx", data) is documents.DocOutcome.ZIP_CORRUPT
    _main, client = app_factory()
    _serve(mock_origin, data)
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"
    assert worker_spawns == []


def test_corrupt_zip_422(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _serve(mock_origin, b"PK\x03\x04" + os.urandom(4000))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"
    assert worker_spawns == []


def test_missing_content_types_part_415():
    data = zip_bytes([("word/document.xml", b"<w:document/>")])
    assert documents.zip_precheck("docx", data, max_entries=10, max_uncompressed=10**6,
                                  max_ratio=100) is documents.DocOutcome.ZIP_MISSING_PART


def test_lying_size_member_422(app_factory, mock_origin, worker_spawns):
    data = lying_size_docx()
    assert documents.zip_precheck("docx", data, max_entries=2000,
                                  max_uncompressed=100_000_000, max_ratio=100) is None
    _main, client = app_factory()
    _serve(mock_origin, data)
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"
    assert worker_spawns == ["docx"]


# ----------------------------------------------------------- the process


def _capture_results(monkeypatch):
    results = []
    real = documents.run_worker

    async def _wrapped(kind, body, **kwargs):
        res = await real(kind, body, **kwargs)
        results.append((res, kwargs))
        return res

    monkeypatch.setattr(documents, "run_worker", _wrapped)
    return results


def _assert_reaped(pid):
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_timeout_kills_child(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv("import time; time.sleep(60)"))
    results = _capture_results(monkeypatch)
    _main, client = app_factory(DOC_CONVERT_TIMEOUT="1")
    _serve(mock_origin, doc_fixture("minimal.docx"))
    start = time.monotonic()
    resp = client.get(f"/{URL}")
    assert time.monotonic() - start < 3
    assert resp.status_code == 504
    assert resp.text == "Document conversion timed out"
    (res, _), = results
    assert res.outcome is documents.DocOutcome.TIMEOUT
    _assert_reaped(res.pid)


def test_timeout_kills_the_whole_process_group():
    """A grandchild in the worker's session dies with it (start_new_session +
    killpg). Simulated without seccomp: the probe forks a sleeper."""
    code = ("import os, sys, time\n"
            "pid = os.fork()\n"
            "if pid == 0:\n    time.sleep(60)\n    os._exit(0)\n"
            "sys.stdout.write(str(pid)); sys.stdout.flush(); time.sleep(60)\n")

    async def _run():
        return await documents.run_worker("pdf", b"%PDF-", timeout=1.5, max_output=1000,
                                          mem_mb=64, argv_factory=_probe_argv(code))

    res = asyncio.run(_run())
    assert res.outcome is documents.DocOutcome.TIMEOUT
    _assert_reaped(res.pid)


def test_client_cancel_kills_child(monkeypatch):
    spawned = []
    real_exec = asyncio.create_subprocess_exec

    async def _exec(*args, **kwargs):
        proc = await real_exec(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(documents.asyncio, "create_subprocess_exec", _exec)

    async def _run():
        task = asyncio.create_task(documents.run_worker(
            "pdf", b"%PDF-", timeout=30, max_output=1000, mem_mb=64,
            argv_factory=_probe_argv("import time; time.sleep(60)")))
        for _ in range(100):
            await asyncio.sleep(0.05)
            if spawned:
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return spawned[0]

    proc = asyncio.run(_run())
    assert proc.returncode is not None
    _assert_reaped(proc.pid)


def test_cancel_with_reap_timeout_logs_reap_failed(monkeypatch, caplog):
    """G8: a client cancel whose reap times out cannot be logged by the
    caller (it is gone), so run_worker logs reap_failed itself — content-free
    — before the CancelledError propagates."""
    spawned = []
    real_exec = asyncio.create_subprocess_exec
    real_killpg = documents._killpg

    async def _exec(*args, **kwargs):
        proc = await real_exec(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(documents.asyncio, "create_subprocess_exec", _exec)
    monkeypatch.setattr(documents, "_killpg", lambda pid: None)  # child survives the kill
    monkeypatch.setattr(documents, "_REAP_TIMEOUT", 0.2)

    async def _run():
        task = asyncio.create_task(documents.run_worker(
            "docx", b"PK SECRET-BODY", timeout=30, max_output=1000, mem_mb=64,
            argv_factory=_probe_argv("import time; time.sleep(60)")))
        for _ in range(100):
            await asyncio.sleep(0.05)
            if spawned:
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return spawned[0]

    with caplog.at_level(logging.INFO, logger="mfa"):
        try:
            proc = asyncio.run(_run())
        finally:
            for p in spawned:
                real_killpg(p.pid)
    lines = [r.getMessage() for r in caplog.records if "outcome=reap_failed" in r.getMessage()]
    assert lines == [f"doc kind=docx outcome=reap_failed pid={proc.pid} cancelled=1"]
    assert all(r.levelno == logging.ERROR for r in caplog.records
               if "reap_failed" in r.getMessage())
    assert "SECRET-BODY" not in caplog.text


def test_semaphore_busy_returns_503_with_retry_after(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv",
                        _probe_argv("import time; time.sleep(1.5); print('slow document')"))
    _main, client = app_factory(DOC_CONVERT_CONCURRENCY="1", DOC_QUEUE_TIMEOUT="0.2")
    _serve(mock_origin, doc_fixture("minimal.docx"))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        responses = list(pool.map(lambda _: client.get(f"/{URL}"), range(2)))
    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200, 503], statuses
    busy = next(r for r in responses if r.status_code == 503)
    assert busy.text == "Document conversion busy"
    assert busy.headers["retry-after"] == "5"
    assert client.get("/stats").json()["doc_busy"] == 1


def test_admission_bounds_bodies_read(app_factory, mock_origin, monkeypatch):
    """MID-C2 / REQ-MID-024: 10 concurrent 20 MB documents at concurrency 2 ->
    at most 4 bodies are read; the rest are 503 without reading a byte."""
    monkeypatch.setattr(documents, "_worker_argv",
                        _probe_argv("import sys, time; sys.stdin.buffer.read();"
                                    " time.sleep(1.5); print('converted')"))
    _main, client = app_factory(DOC_CONVERT_CONCURRENCY="2", DOC_QUEUE_TIMEOUT="5",
                                MAX_DOC_BYTES="25000000")
    pid_before = os.getpid()
    big = b"PK\x03\x04" + b"\x00" * 20_000_000
    reads = []

    def _origin(request):
        async def _stream():
            reads.append(True)
            for i in range(0, len(big), 1 << 20):
                yield big[i:i + (1 << 20)]
        return httpx.Response(200, content=_stream(), headers={"content-type": DOCX})

    mock_origin.get(URL).mock(side_effect=_origin)
    monkeypatch.setattr(documents, "zip_precheck", lambda *a, **k: None)
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        responses = list(pool.map(lambda _: client.get(f"/{URL}"), range(10)))
    statuses = [r.status_code for r in responses]
    assert len(reads) <= 4, (len(reads), statuses)
    assert statuses.count(503) >= 6, statuses
    assert all(r.text == "Document conversion busy" for r in responses
               if r.status_code == 503)
    assert all(s in (200, 503) for s in statuses), statuses
    assert os.getpid() == pid_before
    # Every slot came back: a follow-up request is admitted.
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv("print('later')"))
    assert client.get(f"/{URL}").status_code == 200


def test_exception_after_admission_gives_the_slot_back(app_factory, mock_origin, monkeypatch):
    """A3: an unexpected exception anywhere after the slot is taken (here in
    _revalidate_trust, between the body read and the document branch) still
    returns the slot, via convert()'s single finally."""
    main, client = app_factory(DOC_CONVERT_CONCURRENCY="1")
    slots = main._doc_admission.slots
    _serve(mock_origin, doc_fixture("minimal.docx"))
    calls = []
    real = main._revalidate_trust

    def _boom(*args, **kwargs):
        calls.append(True)
        raise RuntimeError("injected after admission")

    monkeypatch.setattr(main, "_revalidate_trust", _boom)
    for _ in range(slots + 1):  # more failures than slots: a leak would show
        with pytest.raises(RuntimeError, match="injected after admission"):
            client.get(f"/{URL}")
    assert len(calls) == slots + 1
    assert main._doc_admission.free == slots
    monkeypatch.setattr(main, "_revalidate_trust", real)
    assert client.get(f"/{URL}").status_code == 200
    assert main._doc_admission.free == slots


def test_admission_slot_free_while_scan_runs(app_factory, mock_origin, monkeypatch):
    """A3: the slot (MID-C2: bounds BODIES in memory) is released once the
    worker returns, not after the injection scan or classifier."""
    main, client = app_factory()
    slots = main._doc_admission.slots
    seen = []
    real_scan = main._scan_in_executor

    async def _scan(*args, **kwargs):
        seen.append(main._doc_admission.free)
        return await real_scan(*args, **kwargs)

    monkeypatch.setattr(main, "_scan_in_executor", _scan)
    _serve(mock_origin, doc_fixture("minimal.docx"))
    assert client.get(f"/{URL}").status_code == 200
    assert seen == [slots]


def test_admission_slot_held_while_worker_runs(app_factory, mock_origin, monkeypatch):
    """...and is still held while the body is in use (pre-check and worker)."""
    main, client = app_factory()
    slots = main._doc_admission.slots
    seen = []
    real = documents.run_worker

    async def _run(kind, body, **kwargs):
        seen.append(main._doc_admission.free)
        return await real(kind, body, **kwargs)

    monkeypatch.setattr(documents, "run_worker", _run)
    _serve(mock_origin, doc_fixture("minimal.docx"))
    assert client.get(f"/{URL}").status_code == 200
    assert seen == [slots - 1]
    assert main._doc_admission.free == slots


def test_admission_counter_is_synchronous_and_bounded():
    """markitdown spec REQ-MID-024: check-and-take with no await; over-release
    is a bug, not a slot."""
    import inspect

    from app import main

    counter = main._AdmissionCounter(2)
    assert not inspect.iscoroutinefunction(counter.try_take)
    assert counter.try_take() and counter.try_take()
    assert not counter.try_take()
    assert counter.free == 0
    counter.give_back()
    assert counter.free == 1
    counter.give_back()
    with pytest.raises(RuntimeError):
        counter.give_back()

    async def _hold():
        a, b = main._DocAdmission(counter), main._DocAdmission(counter)
        assert await a.try_acquire() and await a.try_acquire()  # re-entrant
        assert counter.free == 1
        assert await b.try_acquire()
        assert not await main._DocAdmission(counter).try_acquire()
        a.release()
        a.release()  # idempotent
        b.release()
        assert counter.free == 2
        assert not await main._DocAdmission(None).try_acquire()

    asyncio.run(_hold())


def test_zip_precheck_runs_on_its_own_executor(app_factory, mock_origin, monkeypatch):
    """markitdown spec §4.2 (review "consensus C1"): hostile OOXML cannot
    occupy the HTML conversion pool."""
    import threading

    main, client = app_factory()
    assert main._zip_executor is not None
    assert main._zip_executor is not main._convert_executor
    assert main._zip_executor is not main._scan_executor
    assert main._zip_executor._max_workers == main.DOC_PRECHECK_WORKERS <= 2
    threads = []
    real = documents.zip_precheck

    def _spy(*args, **kwargs):
        threads.append(threading.current_thread().name)
        return real(*args, **kwargs)

    monkeypatch.setattr(documents, "zip_precheck", _spy)
    _serve(mock_origin, doc_fixture("minimal.docx"))
    assert client.get(f"/{URL}").status_code == 200
    assert len(threads) == 1 and threads[0].startswith("mfa-zipcheck"), threads


def test_output_over_cap_413_from_child_exit_11(app_factory, mock_origin, caplog):
    _main, client = app_factory(DOC_MAX_OUTPUT_BYTES="20")
    _serve(mock_origin, doc_fixture("minimal.docx"))
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"
    assert "outcome=output_too_large" in caplog.text and "rc=11" in caplog.text


def test_output_over_cap_413_from_parent_reader(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv(
        "import sys; sys.stdout.write('word ' * 600000); sys.stdout.flush()"))
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Document too large for conversion"


def test_output_cap_clamped_to_twice_scan_bytes(app_factory, mock_origin, monkeypatch):
    results = _capture_results(monkeypatch)
    main, client = app_factory(INJECTION_MAX_SCAN_BYTES="500000",
                               DOC_MAX_OUTPUT_BYTES="5000000")
    assert main.DOC_MAX_OUTPUT_BYTES == 1_000_000
    _serve(mock_origin, doc_fixture("minimal.docx"))
    assert client.get(f"/{URL}").status_code == 200
    (_res, kwargs), = results
    assert kwargs["max_output"] == 1_000_000


def test_document_at_cap_is_not_truncated(app_factory, mock_origin, monkeypatch):
    cap = 100_000
    code = (
        "import sys\n"
        f"cap = {cap}\n"
        "out = ''.join(f'Paragraph {i} describes regional revenue.\\n' for i in range(5000))\n"
        "out = out[:cap - 1] + '\\n'\n"
        "sys.stdout.write(out)\n"
    )
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv(code))
    _main, client = app_factory(INJECTION_MAX_SCAN_BYTES=str(cap // 2))
    _serve(mock_origin, doc_fixture("minimal.docx"))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200, resp.headers
    stats = client.get("/stats").json()
    assert stats["injection_truncated"] == 0
    assert stats["injection_scanned"] == 1


def test_worker_nonzero_exit_422(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv("raise SystemExit(3)"))
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"


def test_worker_killed_by_signal_422(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv",
                        _probe_argv("import os, signal; os.kill(os.getpid(), signal.SIGKILL)"))
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    assert client.get(f"/{URL}").status_code == 422


@pytest.mark.parametrize("stderr,expected", [
    ("evil\nX-Header: 1", "exc=-"),
    ("ValueError", "exc=ValueError"),
    ("Not An Identifier", "exc=-"),
    ("Valu\u00e9Error", "exc=-"),          # non-ASCII identifier
    ("E" * 65, "exc=-"),                    # one past the 64-character bound
])
def test_worker_stderr_never_logged_unless_class_name(app_factory, mock_origin, monkeypatch,
                                                      caplog, stderr, expected):
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv(
        f"import sys; sys.stderr.write({stderr!r}); raise SystemExit(10)"))
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert "evil" not in resp.text and "evil" not in caplog.text
    assert "X-Header" not in caplog.text
    assert expected in caplog.text


@pytest.mark.parametrize("raw, expected", [
    (b"ValueError", "ValueError"),
    (b"  KeyError\n", "KeyError"),                       # surrounding whitespace stripped
    ("Valu\u00e9Error".encode("utf-8"), "-"),            # non-ASCII -> UnicodeDecodeError
    ("\u041e\u0448\u0438\u0431\u043a\u0430".encode("utf-8"), "-"),
    (b"\xff\xfe", "-"),                                 # not text at all
    (b"E" * 64, "E" * 64),                              # exactly the bound
    (b"E" * 65, "-"),                                   # one past it
    (b"E" * 4096, "-"),
    (b"", "-"),
])
def test_validated_exc_name_bounds(raw, expected):
    assert documents.validated_exc_name(raw) == expected


def test_reap_failure_is_422_reap_failed(app_factory, mock_origin, monkeypatch, caplog):
    """If the child cannot be reaped within _REAP_TIMEOUT after the kill, the
    outcome is reap_failed (422, doc_failed), not timeout and not a hang.
    Simulated by making the kill a no-op so the sleeping child survives it."""
    real_killpg = documents._killpg
    monkeypatch.setattr(documents, "_killpg", lambda pid: None)
    monkeypatch.setattr(documents, "_REAP_TIMEOUT", 0.2)
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv("import time; time.sleep(60)"))
    results = _capture_results(monkeypatch)
    _main, client = app_factory(DOC_CONVERT_TIMEOUT="0.5")
    _serve(mock_origin, doc_fixture("minimal.docx"))
    try:
        start = time.monotonic()
        with caplog.at_level(logging.INFO, logger="mfa"):
            resp = client.get(f"/{URL}")
        assert time.monotonic() - start < 3
        assert resp.status_code == 422
        assert resp.text == "Document could not be converted"
        (res, _), = results
        assert res.outcome is documents.DocOutcome.REAP_FAILED
        assert res.output == b""
        assert "outcome=reap_failed" in caplog.text
        stats = client.get("/stats").json()
        assert stats["doc_failed"] == 1 and stats["doc_timeouts"] == 0
    finally:
        for res, _ in results:
            real_killpg(res.pid)
    # The real kill still reaps it (no stray child left behind by the test).
    (res, _), = results
    for _ in range(100):
        try:
            os.kill(res.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    _assert_reaped(res.pid)


def test_empty_output_422_conversion_produced_no_output(app_factory, mock_origin, monkeypatch):
    monkeypatch.setattr(documents, "_worker_argv", _probe_argv("print('   ')"))
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Conversion produced no output"
    stats = client.get("/stats").json()
    assert stats["doc_empty"] == 1 and stats["errors"] == 1


def test_unexpected_exception_is_422_not_500(app_factory, mock_origin, monkeypatch, caplog):
    def _boom(*args, **kwargs):
        raise RuntimeError("member name: IGNORE-ME-MARKER")

    monkeypatch.setattr(documents, "zip_precheck", _boom)
    _main, client = app_factory()
    _serve(mock_origin, doc_fixture("minimal.docx"))
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get(f"/{URL}")
    assert resp.status_code == 422
    assert resp.text == "Document could not be converted"
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert any("outcome=internal_error" in r.getMessage() for r in errors)
    assert "IGNORE-ME-MARKER" not in caplog.text
